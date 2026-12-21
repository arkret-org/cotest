//! Live Coauth issuer-ledger recovery after a committed response is lost.
//!
//! The scenario owns real Coauth/HTTPS Station children and isolated PostgreSQL.
//! Coauth verifies the Station through its normal trust preflight, then pauses
//! only after its issuer-ledger transaction commits; Cotest kills the process,
//! restarts it from the same config/key material, and sends the exact same
//! canonical request twice. The two replay responses must be byte-identical.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cotest::scenarios::_helpers::coauth_bootstrap::{
    CoauthChaosConfig, spawn_coauth_with_station_and_chaos,
};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

const BREAKPOINT: &str = "session_grant_issue_post_commit_pre_response";

/// Run the destructive, opt-in live fault scenario.
pub async fn coauth_session_grant_response_loss_run() -> Result<()> {
    let marker_dir = tempfile::tempdir().context("create Coauth chaos marker directory")?;
    let marker = marker_dir.path().join("post-commit.reached");
    let (mut coauth, station) = spawn_coauth_with_station_and_chaos(CoauthChaosConfig {
        breakpoint: BREAKPOINT.to_owned(),
        request_identity: None,
        delay_ms: 30_000,
        reached_file: Some(marker.clone()),
    })
    .await?;

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(40))
        .build()
        .context("build Coauth fault-test client")?;
    // This case exercises issuer durability, not product onboarding. Seed its
    // isolated private account through the actual repository using the owning
    // storage crate's signed SDK fixture; no retired HTTP provisioning seam.
    wait_for_station_trust(&http, coauth.base_url()).await?;
    let audience = station.service_id().as_str();
    let actor_id = seed_bound_account(&coauth.pg.connect_url, audience).await?;

    let holder = SigningKey::from_bytes(&[0x5a; 32]);
    let issue_body = json!({
        "actor_id": actor_id,
        "device_id": "ak:device:019b0000-0000-7000-8000-00000000f001",
        "dpop_jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(holder.verifying_key().as_bytes()),
            "use": "sig",
            "key_ops": ["verify"],
            "alg": "Ed25519"
        },
        "audience_id": audience,
    });
    let canonical_request = arkret_canonical::canonical_json_bytes(&issue_body)?;
    let issue_url = format!(
        "{}/_coauth/account/test/debug/issue-dpop-grant",
        coauth.base_url()
    );
    let first_attempt = tokio::spawn({
        let http = http.clone();
        let issue_url = issue_url.clone();
        let canonical_request = canonical_request.clone();
        async move {
            http.post(issue_url)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(canonical_request)
                .send()
                .await
        }
    });

    wait_for_marker(&marker, Duration::from_secs(20)).await?;
    coauth.kill_immediately()?;
    let first_result = first_attempt
        .await
        .context("join interrupted Coauth issue request")?;
    if let Ok(response) = first_result {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!("post-commit response unexpectedly escaped process kill: {status} {body}");
    }

    coauth.restart_same_config().await?;
    wait_for_station_trust(&http, coauth.base_url()).await?;
    let replay_one = post_exact(&http, &issue_url, &canonical_request).await?;
    let replay_two = post_exact(&http, &issue_url, &canonical_request).await?;
    ensure!(
        replay_one == replay_two,
        "issuer-ledger replay changed canonical response bytes after restart"
    );
    let outcome: Value =
        serde_json::from_slice(&replay_one).context("decode replayed debug grant outcome")?;
    let id = arkret_identifiers::SessionGrantId::new(
        outcome["grant_id"]
            .as_str()
            .context("replayed grant id absent")?,
    )?;
    let secret: arkret_identifiers::SessionGrantSecret =
        serde_json::from_value(outcome["session_grant"].clone())?;
    let expected_account =
        arkret_wire::AccountId::new(actor_id.parse()?, station.service_id().clone());
    let expected_ref = arkret_identifiers::SessionGrantRef::new(station.service_id().clone(), id);
    let held_jwk = arkret_models_identity::CanonicalSessionPublicJwk::new(serde_json::to_string(
        &issue_body["dpop_jwk"],
    )?)?;
    let held_jkt = arkret_signatures::dpop::dpop_jwk_thumbprint(
        &arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&holder.verifying_key()),
    )?;
    let expected_scopes = vec![
        "ak.self.account.read.viewer.v1".to_owned(),
        format!(
            "urn:arkret:client:device:{}",
            issue_body["device_id"].as_str().unwrap()
        ),
    ];
    let database_url = coauth.pg.connect_url.clone();
    let issuer = station.service_id().to_string();
    let presented = arkret_canonical::sha256_bytes(secret.as_str().as_bytes()).to_vec();
    let (metadata_bytes, sealed_outcome, outcome_digest, stored, count) = tokio::task::spawn_blocking(
        move || -> Result<(Vec<u8>, Vec<u8>, Vec<u8>, Value, i64)> {
            let mut db = postgres::Client::connect(&database_url, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT g.canonical_metadata, o.canonical_outcome, o.outcome_digest, to_jsonb(g)
                 FROM oauth_session_grants g JOIN oauth_session_grant_operations o ON o.id=g.issuance_operation_id
                 WHERE g.issuer_id=$1 AND g.credential_digest=$2 AND o.state='committed'",
                &[&issuer, &presented],
            )?;
            let count = db.query_one(
                "SELECT count(*) FROM oauth_session_grants WHERE issuer_id=$1 AND subject_id=$2",
                &[&issuer, &actor_id],
            )?.get(0);
            Ok((row.get(0), row.get(1), row.get(2), row.get(3), count))
        },
    ).await??;
    let metadata: arkret_models_identity::SessionGrantMetadata =
        serde_json::from_slice(&metadata_bytes)?;
    metadata.validate_request_binding(
        &expected_ref,
        &expected_account,
        station.service_id(),
        arkret_canonical::Timestamp::now(),
    )?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&metadata)? == metadata_bytes
            && sealed_outcome != replay_one
            && outcome_digest == arkret_canonical::sha256_bytes(&replay_one)
            && count == 1,
        "process restart changed the canonical issuer originals or minted another grant"
    );
    ensure!(
        metadata.session_public_key == held_jwk
            && metadata.cnf_jkt == held_jkt
            && metadata
                .device_id
                .as_ref()
                .map(arkret_identifiers::DeviceId::as_str)
                == issue_body["device_id"].as_str()
            && metadata.scopes == expected_scopes
            && metadata.credential_class
                == arkret_models_identity::SessionGrantCredentialClass::Standard,
        "replayed issuer record changed the requested holder, Device or scope"
    );
    ensure!(
        outcome["account_id"] == json!(expected_account)
            && outcome["principal_id"] == json!(expected_account.principal_id)
            && outcome["audience_id"] == json!(station.service_id())
            && outcome["dpop_jkt"] == json!(held_jkt)
            && outcome["scopes"] == json!(expected_scopes)
            && outcome["expires_at"]
                == json!(arkret_canonical::format_timestamp_canonical(
                    metadata.expires_at
                ))
            && outcome["local_account_id"] == stored["local_account_id"]
            && stored["session_grant"]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s != secret.as_str())
            && stored["issuer_id"] == json!(expected_ref.issuer_id)
            && stored["lifecycle_state"] == "active"
            && stored["successor_grant_id"].is_null(),
        "public opaque outcome is not bound to the independent request and immutable issuer record"
    );
    Ok(())
}

async fn wait_for_station_trust(http: &reqwest::Client, base_url: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let response = http
            .get(format!("{base_url}/_coauth/self/viewer"))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED || response.status().is_success()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    bail!("Coauth owning Station trust never enabled business routes")
}

async fn wait_for_marker(path: &std::path::Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(marker) = std::fs::read_to_string(path)
            && marker.contains(&format!("breakpoint={BREAKPOINT}"))
            && marker.contains("request_identity=")
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    bail!(
        "Coauth never reached the durable post-commit breakpoint at {}",
        path.display()
    )
}

async fn post_exact(
    http: &reqwest::Client,
    url: &str,
    canonical_request: &[u8],
) -> Result<Vec<u8>> {
    let response = http
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(canonical_request.to_vec())
        .send()
        .await
        .context("replay exact Coauth request")?;
    let status = response.status();
    let body = response.bytes().await?.to_vec();
    ensure!(
        status.is_success(),
        "Coauth exact replay returned {status}: {}",
        String::from_utf8_lossy(&body)
    );
    Ok(body)
}

async fn seed_bound_account(database_url: &str, audience: &str) -> Result<String> {
    use coauth_data::user::{PrincipalDidRepository as _, UserRepository as _};
    use coauth_data::{RepositoryAccess as _, RepositoryFactory as _, SystemClock};
    use coauth_storage_postgres::{PgRepositoryFactory, test_utils};
    use rand_core_06::SeedableRng as _;

    let config = serde_json::from_value(json!({ "uri": database_url }))?;
    let pool = coauth_backend::util::diesel_pool_from_config(&config).await?;
    let factory = PgRepositoryFactory::new(pool);
    let mut repo = factory.create().await?;
    let mut rng = rand_chacha_03::ChaChaRng::seed_from_u64(906);
    let clock = SystemClock::default();
    let user = repo
        .user()
        .add(&mut rng, &clock, "coauth-ledger-chaos".to_owned())
        .await?;
    let (actor_id, head) = test_utils::principal_binding_test_material("coauthledgerchaos");
    let mut input = test_utils::verified_principal_binding_input(
        "did:web:fixture.example",
        audience,
        actor_id.clone(),
        head,
    );
    // The authenticated registration channel owns this closed metadata. Check
    // the local ledger coordinates before seeding it. No portable receipt
    // signature is defined; Station preflight and grant proofs remain live.
    let receipt = &input.binding_receipt;
    receipt.validate_shape()?;
    ensure!(
        receipt.binding_state == arkret_models_identity::AccountBindingState::Bound
            && receipt.binding_kind == arkret_models_identity::AccountBindingKind::IdentityCreation
            && receipt.operation_status
                == arkret_models_identity::IdentityCreationOperationStatus::Accepted
            && receipt.account_authority_id
                == test_utils::account_authority_core_id("did:web:fixture.example")
            && receipt.principal_id == input.principal_id
            && receipt.did == input.verified_did
            && receipt.did_version_id == input.verified_version_id
            && input.account_id == test_utils::account_id(&actor_id, audience)
            && input.accepted_id == input.audience_id,
        "issuer-ledger fixture does not bind the accepted identity and Station"
    );
    let mut retired = serde_json::to_value(receipt)?;
    ensure!(retired.get("proof").is_none());
    retired["proof"] = json!({});
    ensure!(
        serde_json::from_value::<arkret_models_identity::AccountBindingReceipt>(retired).is_err()
    );
    input.binding_receipt_digest =
        arkret_identifiers::Hash::new(arkret_canonical::canonical_sha256(receipt)?)?;
    repo.principal_did()
        .add_verified(&mut rng, &clock, &user, input)
        .await?;
    repo.save().await?;
    Ok(actor_id)
}
