//! Native human SessionGrant issuance and rotation use a genuinely admitted Device.
use arkret_canonical::Timestamp;
use arkret_models_identity::SessionGrantMetadata;
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_wire::ProtocolTimeToleranceScenario as Clock;
use cotest_test_support::provisioning::{self, FoundingDeviceKey};
use ed25519_dalek::{Signer as _, SigningKey};
use jiff::SignedDuration;
use serde::Serialize;

use super::*;

const SCOPE: [&str; 3] = [
    "ak.gate.account.session_grant.command.issue.v1",
    "ak.gate.account.session_grant.command.refresh.v1",
    "ak.gate.account.command.logout.v1",
];
const REFRESH_PATH: &str = "/_arkret/gate/account/session-grants/refresh";
type Deployment = crate::harness::deployment::ActualAgentDeployment;

pub(super) async fn post<T: Serialize>(
    deployment: &Deployment,
    path: &str,
    operation: &str,
    token: &str,
    holder: &SigningKey,
    body: &T,
) -> Result<Value> {
    let request = signed_post(deployment, path, token, holder, body, Timestamp::now())?;
    let request = if matches!(
        operation,
        arkret_wire::ServiceOperationId::GATE_ACCOUNT_DEVICE_PAIRING_COMMAND_CREATE_V1
    ) {
        request.header(
            "Idempotency-Key",
            arkret_canonical::canonical_sha256(&(operation, body))?,
        )
    } else {
        request
    };
    cotest_test_support::operation_observation::send_json_exchange(operation, request).await
}

pub(super) fn signed_post<T: Serialize>(
    deployment: &Deployment,
    path: &str,
    token: &str,
    holder: &SigningKey,
    body: &T,
    dpop_at: Timestamp,
) -> Result<reqwest::RequestBuilder> {
    let url = format!("{}{path}", deployment.coauth.base_url());
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("POST", &url)
            .access_token(token)
            .issued_at(dpop_at),
        holder,
    )?
    .proof_jwt;
    Ok(deployment
        .http
        .post(url)
        .header("Authorization", format!("DPoP {token}"))
        .header("DPoP", proof)
        .json(body))
}

async fn rejected_refresh(
    deployment: &Deployment,
    issued: &SessionGrantResponseBody,
    holder: &SigningKey,
    request: &SessionGrantRefreshRequestBody,
    dpop_at: Timestamp,
    expected: &str,
) -> Result<Value> {
    let response = signed_post(
        deployment,
        REFRESH_PATH,
        issued.session_grant.as_str(),
        holder,
        request,
        dpop_at,
    )?
    .send()
    .await?;
    let status = response.status().as_u16();
    ensure!(
        status == 401,
        "expected {expected} from refresh, got HTTP {status}"
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem.status == status
            && problem.code() == arkret_wire::ErrorCode::SIGNATURE_INVALID
            && problem
                .extensions
                .get("reason_code")
                .and_then(Value::as_str)
                == (expected == arkret_wire::ReasonCode::PROOF_INVALID).then_some(expected),
        "expected {expected} from refresh, got {}",
        problem.code()
    );
    let SessionGrantRefreshRequestBody::Human(body) = request else {
        anyhow::bail!("expected a human Device proof");
    };
    let proof = &body.accepted_device_possession_proof;
    Ok(json!({
        "request_digest": arkret_canonical::canonical_sha256(request)?,
        "issued_at": proof.issued_at,
        "expires_at": proof.expires_at,
        "dpop_iat": dpop_at.as_second(),
        "status": status,
        "code": problem.code(),
        "reason_code": problem.extensions.get("reason_code"),
    }))
}

async fn exercise_refresh(
    deployment: &Deployment,
    issued: &SessionGrantResponseBody,
    claims: &SessionGrantMetadata,
    holder_key: &SigningKey,
) -> Result<(SessionGrantResponseBody, Value, SessionGrantMetadata, Value)> {
    let principal = deployment
        .controller
        .principal
        .as_ref()
        .context("founding Device custody absent")?;
    let lifetime = SignedDuration::from_millis(
        Clock::AcceptedDevicePossession
            .rule()
            .max_lifetime_ms
            .context("device proof lifetime missing")?,
    );
    let sign = |issued_at: Timestamp| -> Result<SessionGrantRefreshRequestBody> {
        let unsigned = arkret_wire::UnsignedAcceptedDeviceRefreshPossessionProof {
            context: arkret_wire::AcceptedDevicePossessionProofContext::V1,
            purpose: arkret_wire::AcceptedDeviceRefreshPossessionPurpose::SessionGrantRefresh,
            predecessor_session_grant_ref: claims.grant_ref(),
            account_id: claims.account_id.clone(),
            device_id: principal.device_id.clone(),
            audience_id: claims.audience_id.clone(),
            holder_jkt: claims.cnf_jkt.clone(),
            session_intent_digest:
                arkret_models_kernel::session_grant_bodies::session_grant_refresh_request_digest(
                    &issued.session_grant,
                    &claims.grant_ref(),
                    &claims.account_id.principal_id,
                    &principal.device_id,
                    &claims.audience_id,
                    &claims.cnf_jkt,
                )?,
            issued_at,
            expires_at: (issued_at + lifetime).min(claims.expires_at),
            verification_method: arkret_wire::DidUrl::new(format!(
                "{}#{}",
                principal.did, principal.device_id
            ))
            .map_err(anyhow::Error::msg)?,
        };
        let signature = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            principal
                .device_signing_key
                .sign(&unsigned.canonical_signing_bytes()?)
                .to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?;
        let possession = unsigned.attach_signature(signature)?;
        Ok(arkret::session_grant::human_session_grant_refresh_request(
            &issued.session_grant,
            Some(claims.audience_id.clone()),
            principal.device_id.clone(),
            possession,
        )?)
    };

    // Each invalid first admission must leave the same predecessor usable.
    // A fresh DPoP cannot repair a future or expired signed Device proof.
    let too_early = sign(Timestamp::now() + SignedDuration::from_secs(90))?;
    let future = rejected_refresh(
        deployment,
        issued,
        holder_key,
        &too_early,
        Timestamp::now(),
        arkret_wire::ReasonCode::PROOF_INVALID,
    )
    .await?;
    let expired = sign(Timestamp::now() - lifetime)?;
    let stale = rejected_refresh(
        deployment,
        issued,
        holder_key,
        &expired,
        Timestamp::now(),
        arkret_wire::ReasonCode::PROOF_INVALID,
    )
    .await?;

    // The very same signed Device original must fail under fast DPoP and
    // pass with fresh transport through both Coauth and Coland.
    let device_at = Timestamp::now()
        + SignedDuration::from_millis(Clock::AcceptedDevicePossession.rule().tolerance_ms() / 2);
    let request = sign(device_at)?;
    let transport = rejected_refresh(
        deployment,
        issued,
        holder_key,
        &request,
        Timestamp::now() + SignedDuration::from_millis(Clock::Dpop.rule().tolerance_ms() * 3),
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
    )
    .await?;
    let refreshed = post(
        deployment,
        REFRESH_PATH,
        SCOPE[1],
        issued.session_grant.as_str(),
        holder_key,
        &request,
    )
    .await?;
    let retry = post(
        deployment,
        REFRESH_PATH,
        SCOPE[1],
        issued.session_grant.as_str(),
        holder_key,
        &request,
    )
    .await?;
    ensure!(
        refreshed == retry,
        "native refresh retry changed its accepted original"
    );
    let refreshed: SessionGrantResponseBody = serde_json::from_value(refreshed)?;
    refreshed.validate_refresh_binding(issued, arkret_canonical::Timestamp::now())?;
    ensure!(
        refreshed.previous_session_grant_id.as_ref() == Some(&issued.session_grant_id),
        "native refresh lost its exact predecessor"
    );
    let refreshed_proof = verify_issued(deployment, &refreshed, holder_key).await?;
    let refreshed_metadata: SessionGrantMetadata =
        serde_json::from_value(refreshed_proof["metadata"].clone())?;
    let lead_ms = device_at.as_millisecond() - refreshed_metadata.not_before.as_millisecond();
    ensure!(
        lead_ms > 0 && lead_ms <= Clock::AcceptedDevicePossession.rule().tolerance_ms(),
        "accepted refresh did not exercise independent transport and Device windows: {lead_ms} ms"
    );
    let clock = json!({"device_lead_ms":lead_ms,"device_future":future,"device_expired":stale,"dpop_future":transport});
    Ok((refreshed, refreshed_proof, refreshed_metadata, clock))
}

async fn verify_issued(
    deployment: &Deployment,
    grant: &SessionGrantResponseBody,
    holder: &SigningKey,
) -> Result<Value> {
    let database_url = deployment.coauth.pg.connect_url.clone();
    let secret = grant.session_grant.as_str().to_owned();
    let issuer = deployment.station.service_id().as_str().to_owned();
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
        Ok(database
            .query_one(
                "SELECT canonical_metadata FROM oauth_session_grants WHERE credential_digest=$1 AND issuer_id=$2",
                &[&arkret_canonical::sha256_bytes(secret.as_bytes()).as_slice(), &issuer],
            )?
            .get(0))
    })
    .await??;
    let metadata: SessionGrantMetadata = serde_json::from_slice(&bytes)?;
    metadata.validate()?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&metadata)? == bytes,
        "issuer metadata differs from its canonical original"
    );
    let now = arkret_canonical::Timestamp::now();
    let holder_jwk =
        arkret_models_identity::CanonicalSessionPublicJwk::new(serde_json::to_string(&json!({
            "crv": "Ed25519",
            "kty": "OKP",
            "x": arkret_canonical::base64url_encode(holder.verifying_key().to_bytes()),
        }))?)?;
    grant.validate_binding(
        deployment.station.service_id(),
        &deployment.account,
        deployment.station.service_id(),
        &holder_jwk,
        now,
    )?;
    metadata.validate_request_binding(
        &grant.grant_ref(),
        &deployment.account,
        &deployment.account.station_id,
        now,
    )?;
    let principal = deployment
        .controller
        .principal
        .as_ref()
        .context("accepted Device custody absent")?;
    let device = metadata
        .device_binding
        .as_ref()
        .context("issuer omitted accepted Device binding")?;
    let expected_jkt = arkret_signatures::dpop::dpop_jwk_thumbprint(
        &arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&holder.verifying_key()),
    )?;
    ensure!(
        metadata.id == grant.session_grant_id
            && metadata.issuer_id == grant.issuer_id
            && metadata.session_public_key == grant.session_public_key
            && metadata.scopes == grant.granted_scope
            && metadata.expires_at == grant.expires_at
            && metadata.cnf_jkt == expected_jkt
            && grant.device_id.as_ref() == Some(&principal.device_id)
            && device.device_id == principal.device_id
            && device.authorization_event_id == principal.founding_authorize_event_id,
        "opaque response changed the exact issuer record or accepted holder"
    );
    let key = holder.clone();
    let client = deployment
        .station
        .sdk_builder_for(deployment.station.base_url().clone())?
        .auth(arkret_http_client::Auth::Dpop(
            arkret_http_client::DpopAuth::with_dpop_token(
                grant.session_grant.as_str().to_owned(),
                move |request| {
                    garth::session::dpop::build_http_dpop_proof(request, &key)
                        .map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
                },
            ),
        ))
        .build()?;
    let viewer = client.account_viewer().await?;
    ensure!(
        viewer.principal_id == deployment.account.principal_id,
        "Station consumed another opaque grant subject"
    );
    Ok(
        json!({"metadata":metadata,"verified_at":arkret_canonical::format_timestamp_canonical(now),
        "station_viewer":viewer,"credential_digest":arkret_canonical::sha256_digest(grant.session_grant.as_str().as_bytes()),"holder_jkt":expected_jkt}),
    )
}

async fn ledger(deployment: &Deployment, issued: &str, refreshed: &str) -> Result<Value> {
    let database = deployment.coauth.pg.connect_url.clone();
    let tokens = [issued.to_owned(), refreshed.to_owned()];
    let issuer = deployment.station.service_id().as_str().to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut database = postgres::Client::connect(&database, postgres::NoTls)?;
        let mut rows = Vec::new();
        for token in tokens {
            let row = database.query_one("SELECT to_jsonb(g), to_jsonb(o), o.canonical_outcome, g.canonical_metadata, o.outcome_digest FROM oauth_session_grants g JOIN oauth_session_grant_operations o ON o.id=g.issuance_operation_id WHERE g.credential_digest=$1 AND g.issuer_id=$2", &[&arkret_canonical::sha256_bytes(token.as_bytes()).as_slice(), &issuer])?;
            let bytes: Vec<u8> = row.get(2);
            let outcome_digest: Vec<u8> = row.get(4);
            ensure!(bytes.starts_with(b"sg1:") && !bytes.windows(token.len()).any(|part| part == token.as_bytes()));
            ensure!(row.get::<_,Value>(0)["session_grant"].as_str().is_some_and(|secret| secret.starts_with("sg1:") && secret != token));
            let preimage: Vec<u8> = row.get(3);
            let original: arkret_models_identity::SessionGrantMetadata = serde_json::from_slice(&preimage)?;
            original.validate()?;
            rows.push(json!({"grant":row.get::<_,Value>(0),"operation":row.get::<_,Value>(1),
                "canonical_outcome_base64url":arkret_canonical::base64url_encode(&bytes),
                "outcome_digest":arkret_canonical::base64url_encode(&outcome_digest),
                "canonical_metadata_base64url":arkret_canonical::base64url_encode(&preimage),"metadata":original}));
        }
        let count: i64 = database.query_one("SELECT count(*) FROM oauth_session_grants", &[])?.get(0);
        Ok(json!({"issued":rows[0],"refreshed":rows[1],"total_grants":count}))
    }).await?
}

/// Issue a Device-bound grant for the browser login currently in the cookie jar.
pub(super) async fn issue_for_current_login(
    deployment: &Deployment,
    verify_replay: bool,
) -> Result<(SessionGrantResponseBody, SigningKey, Value)> {
    let principal = deployment
        .controller
        .principal
        .as_ref()
        .context("founding Device custody absent")?;
    let holder = FoundingDeviceKey::generate("native-human-session-holder")?;
    let authorization = provisioning::authorize_with_current_account(
        &deployment.http,
        deployment.coauth.base_url(),
        &deployment.oidc_client_id,
    )
    .await?;
    let handoff = provisioning::create_returning_account_handoff(
        &deployment.http,
        deployment.coauth.base_url(),
        deployment.station.service_id().as_str(),
        &authorization,
        holder.clone(),
        &principal.core_id,
        &principal.did,
    )
    .await?;
    let holder_key = holder.signing_key();
    let jkt = arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
        holder.canonical_public_jwk()?.as_bytes(),
    ));
    let request: SessionGrantRequestBody = serde_json::from_value(
        cotest_test_support::wire::human_session_grant_request(json!({
            "principal_did":principal.did,"account_id":deployment.account,"device_id":principal.device_id,"holder_jkt":jkt,
            "account_subject":handoff.account_subject,"account_handoff_grant":handoff.account_handoff_grant,
            "handoff_expires_at":handoff.expires_at,"device_signing_seed_b64url":arkret_canonical::base64url_encode(principal.device_signing_key.to_bytes()),
        }))?,
    )?;
    let issue_url = "/_arkret/gate/account/session-grants";
    let issued = post(
        deployment,
        issue_url,
        SCOPE[0],
        &handoff.account_handoff_grant,
        &holder_key,
        &request,
    )
    .await?;
    if verify_replay {
        let retry = post(
            deployment,
            issue_url,
            SCOPE[0],
            &handoff.account_handoff_grant,
            &holder_key,
            &request,
        )
        .await?;
        ensure!(
            issued == retry,
            "native issue retry changed its accepted original"
        );
    }
    let issued: SessionGrantResponseBody = serde_json::from_value(issued)?;
    ensure!(
        issued.previous_session_grant_id.is_none(),
        "fresh human issuance carried a predecessor"
    );
    ensure!(
        issued.granted_scope == arkret_models_identity::standard_initial_session_grant_scope(),
        "human issuance changed the registered standard scope"
    );
    let issued_proof = verify_issued(deployment, &issued, &holder_key).await?;
    Ok((issued, holder_key, issued_proof))
}

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(async {
        let deployment =
            crate::harness::deployment::actual_agent_deployment("native-human-session-grants")
                .await?;
        let (issued, holder_key, issued_proof) = issue_for_current_login(&deployment, true).await?;
        let claims: SessionGrantMetadata =
            serde_json::from_value(issued_proof["metadata"].clone())?;
        let (refreshed, refreshed_proof, refreshed_metadata, clock) =
            exercise_refresh(&deployment, &issued, &claims, &holder_key).await?;
        ensure!(
            refreshed_metadata.session_chain_handle == claims.session_chain_handle
                && refreshed_metadata.session_anchor_at == claims.session_anchor_at
                && refreshed_metadata.scope_details == claims.scope_details
                && refreshed_metadata.holder_binding == claims.holder_binding
                && refreshed_metadata.device_binding == claims.device_binding,
            "refresh changed the immutable session authority bindings"
        );
        let originals = ledger(
            &deployment,
            issued.session_grant.as_str(),
            refreshed.session_grant.as_str(),
        )
        .await?;
        ensure!(
            originals["total_grants"] == 3
                && originals["issued"]["grant"]["lifecycle_state"] == "superseded"
                && originals["refreshed"]["grant"]["lifecycle_state"] == "active",
            "native replay minted extra grants or failed to supersede its predecessor"
        );
        ensure!(
            originals["issued"]["outcome_digest"]
                == arkret_canonical::base64url_encode(&arkret_canonical::sha256_bytes(
                    &arkret_canonical::canonical_json_bytes(&issued)?
                ))
                && originals["refreshed"]["outcome_digest"]
                    == arkret_canonical::base64url_encode(&arkret_canonical::sha256_bytes(
                        &arkret_canonical::canonical_json_bytes(&refreshed)?
                    )),
            "native response differs from the issuer's immutable original"
        );
        let audit = deployment
            .controller
            .sdk()
            .principal_resolution_audit(
                &arkret_models_identity::PrincipalResolutionAuditRequestBody::new(
                    deployment.account.clone(),
                ),
            )
            .await?;
        let logout = super::account_logout::exercise(
            &deployment,
            issued.session_grant.as_str(),
            refreshed.session_grant.as_str(),
            &holder_key,
            &audit,
        )
        .await?;
        Ok::<_, anyhow::Error>((
            deployment,
            originals,
            issued_proof,
            refreshed_proof,
            audit,
            logout,
            clock,
        ))
    })
    .await;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        std::fs::write(
            directory.join(format!(
                "attempt-account-device-sessions-{}.json",
                arkret_canonical::Timestamp::now().as_millisecond()
            )),
            serde_json::to_vec_pretty(&json!({
                "status":"observed_not_verified", "observations":observations,
            }))?,
        )?;
    }
    let (deployment, originals, issued, refreshed, audit, logout, clock) = result?;
    ensure!(
        originals["issued"]["metadata"] == issued["metadata"]
            && originals["refreshed"]["metadata"] == refreshed["metadata"],
        "issuer replay changed its immutable canonical metadata"
    );
    validate_exchange_schemas(&observations, &SCOPE)?;
    super::account_logout::verify(&observations, &logout, &refreshed["metadata"])?;
    ensure!(
        !observations.accepted_identity_material.is_empty(),
        "session proof lacks the accepted PCR/DID prerequisite"
    );
    let evidence = json!({"case":"account_device_sessions","scope":SCOPE,
        "observations":observations,"authority_originals":originals,"issued_verification":issued,"refreshed_verification":refreshed,
        "station_readback":audit,"logout":logout,"refresh_clock":clock,"processes":[deployment.coauth.server.native_process_identity()?,deployment.station.native_process_identity()?]});
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory)?;
        std::fs::write(
            directory.join("account-device-sessions.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
