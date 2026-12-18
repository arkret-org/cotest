//! Real single-use MIMI claim and the destination native CAS ledger.
use arkret_models_crypto::*;

use super::*;
use crate::harness::{ArkretServer, expect_json};
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

pub(super) async fn exercise(
    station: &ArkretServer,
    alice: &Member,
    bob: &Member,
    membership: &arkret_wire::StreamCommit,
    accepted_add: &arkret_wire::CommittedEventFullView,
    room: &str,
) -> Result<Value> {
    let identity = bob.mls_identity().await?;
    let material = identity.key_package_record()?;
    let upload = identity
        .signed_key_packages_upload_request(std::slice::from_ref(&material), bob.method.as_str())?;
    let uploaded = expect_json(
        bob.client
            .post("/_arkret/self/keys/keypackages/upload")
            .json(&upload),
        reqwest::StatusCode::OK,
    )
    .await?;
    let accepted: KeyPackagesUploadResponseBody = serde_json::from_value(uploaded.clone())?;
    ensure!(
        accepted.accepted_count == 1 && accepted.rejections.is_empty(),
        "MIMI package original was not accepted"
    );
    let mut entropy = [0u8; 16];
    getrandom::fill(&mut entropy).context("native MIMI claim entropy")?;
    let base = crate::scenarios::agent_runtime_live::current_group(
        &alice.client,
        &accepted_add.event.scope_ref,
    )
    .await?;
    ensure!(
        base.current_mls_commit_event_ref == accepted_add.event.event_id,
        "MIMI replacement must use the current accepted single-member Add"
    );
    let group = base.effective_scope.canonical_mls_group_id()?;
    let mut request = mls::claim_request_between(
        alice,
        station,
        station,
        bob,
        &accepted_add.event.require_realm_id()?,
        group.as_str(),
        entropy,
        jiff::SignedDuration::from_mins(4),
    )?;
    request.required_capabilities = vec![
        arkret_wire::NonEmptyString::new("ak.content.v1").map_err(anyhow::Error::msg)?,
        arkret_wire::NonEmptyString::new("mimi.content.v1").map_err(anyhow::Error::msg)?,
    ];
    request.target_keypackage_ref = Some(
        arkret_wire::KeyPackageRef::new(material.keypackage_ref.as_str())
            .map_err(anyhow::Error::msg)?,
    );
    crate::scenarios::cross_station_mls_welcome::authorize_leaf_request(
        &mut request,
        alice,
        bob,
        &base,
        membership,
        Some(arkret_wire::MlsReplacedLeaf {
            commit_event_ref: accepted_add.event.event_id.clone(),
            consumed_proposal_ordinal: Some(0),
        }),
    )?;
    let request_wire = json!(request);
    let post = || {
        crate::scenarios::mimi_facade_live::signed_post_inner(
            station,
            "/_arkret/peer/mimi/key-material/request",
            Some(room),
            station.service_id().as_str(),
            &request_wire,
            None,
        )
    };
    let (status, accepted) = post().await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "MIMI material was refused: {status} {accepted}"
    );
    let (status, replay) = post().await?;
    ensure!(
        status == reqwest::StatusCode::OK && replay == accepted,
        "MIMI claim retry changed its original"
    );
    let typed: PeerKeyPackagesClaimQueryResponseBody = serde_json::from_value(accepted.clone())?;
    typed.validate_shape().map_err(anyhow::Error::msg)?;
    ensure!(
        typed.state == PeerKeyPackagesClaimQueryState::Claimed
            && typed.claim_request_id == request.claim_request_id,
        "MIMI did not reach the actual claimed state"
    );
    let outcome = typed
        .claim_outcome
        .context("actual material-bearing outcome")?;
    let [claim] = outcome.claims.as_slice() else {
        anyhow::bail!("MIMI must reserve exactly its actual single-use package")
    };
    ensure!(
        claim.keypackage_ref == material.keypackage_ref.as_str()
            && claim.device_id.as_ref() == Some(&bob.device)
            && claim.actor_id == bob.actor
            && claim.device_authorize_event_id.as_ref() == Some(&bob.authorize_event_id),
        "MIMI changed actual package or endpoint binding"
    );
    let database = station
        .owned_database_url()
        .context("owned MIMI ledger")?
        .to_owned();
    let claim_id = request.claim_request_id.to_string();
    let source = station.service_id().to_string();
    let reference = material.keypackage_ref.to_string();
    let originals=tokio::task::spawn_blocking(move||->Result<Value>{let mut db=postgres::Client::connect(&database,postgres::NoTls)?;let ledger:Value=db.query_one("SELECT to_jsonb(c) FROM peer_keypackage_claims c WHERE source_id=$1 AND claim_request_id=$2",&[&source,&claim_id])?.get(0);let package:Value=db.query_one("SELECT to_jsonb(k) FROM mls_key_packages k WHERE keypackage_ref=$1",&[&reference])?.get(0);Ok(json!({"ledger":ledger,"package":package}))}).await??;
    ensure!(
        originals["ledger"]["state"] == "claimed"
            && originals["ledger"]["outcome"] == json!(outcome)
            && originals["package"]["claimed_by_mls_group_id"] == json!(group),
        "MIMI native CAS did not retain its actual accepted original"
    );
    Ok(
        json!({"room":room,"trust_domain":station.trust_domain(),"upload":upload,"uploaded":uploaded,"material":material,"request":request,"accepted":accepted,"replay":replay,"originals":originals}),
    )
}
pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    let accepted: PeerKeyPackagesClaimQueryResponseBody =
        serde_json::from_value(evidence["accepted"].clone())?;
    let outcome = accepted
        .claim_outcome
        .context("actual MIMI claim original")?;
    let request: KeyPackagesClaimRequestBody = serde_json::from_value(evidence["request"].clone())?;
    outcome
        .validate_for_request(&request)
        .map_err(anyhow::Error::msg)
        .context("MIMI claim receipt changed signed participant request")?;
    use arkret_signatures::http_signature::Component;
    for exchange in observations
        .exchanges
        .iter()
        .filter(|row| row.operation_id.as_str() == "ak.peer.mimi.key_material.exchange.request.v1")
    {
        let required = [
            "source-trust-domain",
            "destination-trust-domain",
            "idempotency-key",
            "provider-id",
            "mimi-room-uri",
        ]
        .map(|name| Component::Header(name.into()));
        verify_native_station_http_request(observations, exchange, &required)?;
        let headers = &exchange.explicit_request_headers;
        ensure!(
            headers.get("source-trust-domain").map(String::as_str)
                == evidence["trust_domain"].as_str()
                && headers.get("destination-trust-domain").map(String::as_str)
                    == evidence["trust_domain"].as_str(),
            "MIMI claim changed its actual deployment trust domain"
        );
        ensure!(
            headers.get("idempotency-key").map(String::as_str)
                == Some(request.claim_request_id.as_str())
                && headers.get("provider-id") == headers.get("source-service-id")
                && headers.get("mimi-room-uri").map(String::as_str) == evidence["room"].as_str(),
            "MIMI claim changed its exact ledger key, source or accepted room"
        );
    }
    verify_native_station_keypackage_signature(
        observations,
        &outcome.claim_receipt.signature,
        outcome.claim_receipt.claimed_at,
        &peer_keypackage_claim_receipt_signing_bytes(&outcome.claim_receipt)?,
    )
}
