//! A package comes only from the actual native physical worker completion.

use arkret_models_kernel::governance::erasure::{
    ErasureReceiptAcceptanceStatus, ErasureReceiptPackage,
};

use super::*;

/// A configured federation peer alone is not a recipient. Join a Realm
/// governed by the receiver so the source discovers the actual affected site.
pub(super) async fn qualify_receiver(source: &Deployment, target: &Deployment) -> Result<Value> {
    use crate::scenarios::human_device_producer_live as live;
    let realm = live::create_realm_with_join_rule(
        &target.controller,
        "Native receipt holder",
        "public",
        &[&source.station, &target.station],
    )
    .await?;
    live::prepare_join(
        &source.controller,
        &realm,
        &target.station,
        &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
        arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent::MemberJoin,
    )
    .await?;
    let principal = source
        .controller
        .principal
        .as_ref()
        .context("missing erasure controller")?;
    ensure!(
        arkret_wire::AccountId::new(
            principal.core_id.clone(),
            source.station.service_id().clone()
        ) == source.account,
        "erasure holder relationship changed Account"
    );
    let join = source
        .controller
        .author_event(
            &realm,
            arkret_wire::EventKind::MemberState.as_str(),
            live::membership_payload(
                &realm,
                source.account.clone(),
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,
                "native erasure status recipient",
            )?,
        )
        .await?;
    let commit = live::submit_and_expect_commit(
        &source.controller,
        &source.account,
        principal.device_id.as_str(),
        &join,
    )
    .await?;
    let held = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        &target.controller,
        &join.event_id,
    )
    .await?;
    ensure!(
        held.event == join && held.commit == commit,
        "remote holder lost the exact accepted membership"
    );
    Ok(json!({"realm_id":realm,"membership":held}))
}

/// Wait for actual propagation. The receipt is never used to fabricate its trigger.
pub(super) async fn verified_receiver_trigger(
    target: &Deployment,
    terminal: &arkret_models_kernel::account_status::AccountStatusRecord,
    resolution: &arkret_models_identity::AuthenticatedServiceResolution,
) -> Result<Value> {
    use arkret_models_kernel::account_status::AccountStatusReceipt;
    let url = target
        .station
        .owned_database_url()
        .context("receiver database unavailable")?
        .to_owned();
    let id = terminal.account_status_record_id.to_string();
    let row = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            if let Some(row) = db.query_opt(
                "SELECT record,receipt FROM account_status_replica_records WHERE record_id=$1",
                &[&id],
            )? {
                return Ok(json!({"record":row.get::<_,Value>(0),"receipt":row.get::<_,Value>(1)}));
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "receiver has no durable erasure_pending trigger {id}"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })
    .await??;
    ensure!(
        row["record"] == json!(terminal),
        "receiver changed the signed trigger"
    );
    let receipt: AccountStatusReceipt = serde_json::from_value(row["receipt"].clone())?;
    receipt.validate_for_record(terminal)?;
    ensure!(
        receipt.receiver_id == resolution.service_id,
        "wrong status receiver"
    );
    let document = arkret_identity::authenticated_service_document_at(
        resolution,
        &resolution.service_id,
        receipt.accepted_at,
    )?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &receipt.proof.verification_method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    let key = arkret_identity::public_key_material_from_document(
        &document,
        &receipt.proof.verification_method,
    )?;
    arkret_signatures::account_status::verify_account_status_receipt(&receipt, &key)?;
    Ok(row)
}

pub(super) async fn exercise(
    source: &mut Deployment,
    target: &mut Deployment,
    package: &ErasureReceiptPackage,
    source_resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    target_resolution: &arkret_models_identity::AuthenticatedServiceResolution,
) -> Result<Value> {
    transport::verify_package(package, source_resolution)?;
    // The native worker and this explicit retransmission have one delivery
    // identity, regardless of which request arrives first.
    let key = format!("ak:outbox:erasure-receipt:{}", package.receipt.receipt_id);
    let (first_bytes, accepted) = transport::post(
        &target.station,
        &source.station,
        "/_arkret/peer/erasure-receipts",
        package,
        &key,
    )
    .await?;
    let first = transport::verify_acceptance(package, &accepted, target_resolution)?;
    ensure!(
        first.status == ErasureReceiptAcceptanceStatus::Accepted,
        "first receipt was not a new actual receiver acceptance"
    );
    target.station.restart_external_process().await?;
    let (replay_bytes, replay) = transport::post(
        &target.station,
        &source.station,
        "/_arkret/peer/erasure-receipts",
        package,
        &key,
    )
    .await?;
    ensure!(
        first_bytes == replay_bytes && accepted == replay,
        "same-key receipt retry changed original acknowledgement bytes"
    );
    let different_key = arkret_identifiers::new_prefixed_uuid7("ak:request:");
    let (_, duplicate) = transport::post(
        &target.station,
        &source.station,
        "/_arkret/peer/erasure-receipts",
        package,
        &different_key,
    )
    .await?;
    let duplicate_typed = transport::verify_acceptance(package, &duplicate, target_resolution)?;
    ensure!(
        duplicate_typed.status == ErasureReceiptAcceptanceStatus::Duplicate
            && duplicate_typed.receipt_id == first.receipt_id,
        "new-key duplicate changed its receipt identity or status"
    );
    let issuer = &package.receipt.issuer_id;
    let id = &package.receipt.receipt_id;
    let resource = format!("/_arkret/peer/erasure-receipts/{id}");
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("issuer_id", issuer.as_str())
        .finish();
    let path = format!("{resource}?{query}");
    let mut refused_reads = Vec::new();
    for (request_path, expected) in [
        (resource.clone(), "param_missing"),
        (format!("{resource}?issuer_id=invalid"), "param_invalid"),
        (format!("{path}&{query}"), "query_invalid"),
    ] {
        let request = target.station.signed_peer_get_request(
            &source.station,
            &request_path,
            target.station.service_id(),
        )?;
        let (status, bytes) = transport::send(&target.station, request).await?;
        let problem: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            status == 400 && problem["reason_code"] == expected,
            "malformed receipt selector returned {status} {problem}"
        );
        refused_reads.push(problem);
    }
    let request = target.station.signed_peer_get_request(
        &source.station,
        &path,
        target.station.service_id(),
    )?;
    let (status, bytes) = transport::send(&target.station, request).await?;
    ensure!(
        status == 200,
        "qualified receiver package lookup returned {status}"
    );
    let fetched: ErasureReceiptPackage = serde_json::from_slice(&bytes)?;
    ensure!(
        fetched == *package,
        "receiver lookup changed the original physical package"
    );
    let receiver_originals = originals::receiver(&target.station, issuer, id).await?;
    let before_refusal = receiver_originals.clone();
    let mut invalid = package.clone();
    invalid.receipt.proofs[0].signature = arkret_canonical::base64url_encode([0_u8; 64]);
    let raw = arkret_canonical::canonical_json_bytes(&invalid)?;
    let invalid_key = arkret_identifiers::new_prefixed_uuid7("ak:request:");
    let mut conflicts = Vec::new();
    for retry in [&key, &invalid_key] {
        let request = target
            .station
            .signed_peer_post_request_with_idempotency_key(
                &source.station,
                "/_arkret/peer/erasure-receipts",
                &raw,
                target.station.service_id(),
                Some(retry),
            )?;
        let (status, body) = transport::send(&target.station, request).await?;
        let problem: Value = serde_json::from_slice(&body)?;
        ensure!(
            status == 409 && problem["type"] == "https://arkret.org/problems/duplicate_conflict",
            "same issuer and receipt with changed bytes returned {status}: {problem}"
        );
        conflicts.push(json!({"key": retry,"body":problem}));
    }

    // A well-shaped but unverifiable new document must freeze a rejection,
    // without ever entering the accepted issuer and receipt partition.
    invalid.receipt.receipt_id = arkret_identifiers::new_prefixed_uuid7("ak:receipt:");
    let mut rejected = Vec::new();
    for _ in 0..2 {
        let (bytes, reply) = transport::post(
            &target.station,
            &source.station,
            "/_arkret/peer/erasure-receipts",
            &invalid,
            &invalid_key,
        )
        .await?;
        ensure!(
            reply
                == json!({"status":"rejected","receipt_id":invalid.receipt.receipt_id,
            "reason_code":"erasure_receipt_proof_invalid"}),
            "unexpected proof rejection {reply}"
        );
        rejected.push(bytes);
    }
    ensure!(
        rejected[0] == rejected[1],
        "rejection changed on exact replay"
    );
    let other_issuer = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("issuer_id", target.station.service_id().as_str())
        .finish();
    let mut hidden = Vec::new();
    for path in [
        format!(
            "/_arkret/peer/erasure-receipts/{}?{query}",
            invalid.receipt.receipt_id
        ),
        format!("{resource}?{other_issuer}"),
    ] {
        let request = target.station.signed_peer_get_request(
            &source.station,
            &path,
            target.station.service_id(),
        )?;
        let (status, bytes) = transport::send(&target.station, request).await?;
        ensure!(
            status == 404,
            "receipt lookup leaked a rejected or unrelated partition"
        );
        hidden.push(bytes);
    }
    ensure!(hidden[0] == hidden[1], "hidden receipt responses differ");
    let hidden_problem: Value = serde_json::from_slice(&hidden[0])?;
    let refusal_slots =
        originals::receiver(&target.station, issuer, &invalid.receipt.receipt_id).await?;
    let rejection: Value = serde_json::from_slice(&rejected[0])?;
    ensure!(
        refusal_slots.as_array().is_some_and(|rows| rows.len() == 1
            && rows[0]["response_body"] == rejection
            && rows[0]["idempotency_key"] == invalid_key),
        "proof rejection leaked into the accepted receipt ledger"
    );
    let after_refusal = originals::receiver(&target.station, issuer, id).await?;
    ensure!(
        before_refusal == after_refusal,
        "forged receipt changed original acceptance or lookup custody"
    );
    Ok(json!({
        "source_id":source.station.service_id(),"receiver_id":target.station.service_id(),"package":package,
        "accepted":accepted,"replay":replay,"duplicate":duplicate,"fetched":fetched,
        "receiver_originals":receiver_originals,"refused_reads":refused_reads,
        "conflicts":conflicts,"hidden":hidden_problem,
        "invalid":{"status":200,"body":rejection,"slots":refusal_slots,
            "originals_before":before_refusal,"originals_after":after_refusal}
    }))
}
