//! The home registers a real outbound audience. The relay loses the only
//! preview before admission, so the peer has no business or status history.
use arkret_models_kernel::governance::erasure::{ErasureAttemptOutcome, ErasureStorageBoundary};
use arkret_models_kernel::governance::realm_join_intake::{
    AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind, RealmJoinTarget,
    SelfRealmJoinPreviewRequestBody,
};
use cotest_test_support::operation_observation::send_json_exchange;
use garth::account_erasure::{VerifiedErasureStatus, verify_account_erasure_status};

use super::*;
use crate::harness::{CanonicalJsonBody, ServiceRouteRelay};

mod mixed;

const STATUS: &str = arkret_wire::ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1;
const FEEDBACK: &str = "/_arkret/peer/erasure-receipts";
const WINDOW_MS: u64 = 30_000;
const PREVIEW: &str = "/_arkret/peer/realm-joins/preview";

#[derive(Clone, Copy, PartialEq)]
enum Inventory {
    Empty,
    HeldBlob,
    HeldBlobAndSearch,
}

pub async fn inflight_peer_status() -> Result<()> {
    observed_status(Inventory::Empty).await
}

pub async fn retained_peer_status() -> Result<()> {
    observed_status(Inventory::HeldBlob).await
}

pub async fn mixed_peer_status() -> Result<()> {
    observed_status(Inventory::HeldBlobAndSearch).await
}

async fn observed_status(inventory: Inventory) -> Result<()> {
    validate_registered_schema_bindings()?;
    let (result, observations) = observe(heap_future(|| exercise(inventory))).await;
    result?;
    validate_registered_exchange_schemas(&observations, &[STATUS, RESOLVE, SUBMIT])?;
    for exchange in &observations.exchanges {
        if matches!(exchange.operation_id.as_str(), RESOLVE | SUBMIT) {
            verify_native_station_http_request(&observations, exchange, &[])?;
        }
    }
    Ok(())
}

async fn check_history(home: &Deployment, peer: &Deployment, indexed: bool) -> Result<()> {
    let origin = feedback::database(home)?;
    let receiver = feedback::database(peer)?;
    let owner = home.account.clone();
    let principal = owner.principal_id.to_string();
    let station = owner.station_id.to_string();
    let service = peer.station.service_id().to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut h = postgres::Client::connect(&origin, postgres::NoTls)?;
        let known: bool = h
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM erasure_peer_history
                WHERE principal_id=$1 AND station_id=$2 AND service_id=$3)",
                &[&principal, &station, &service],
            )?
            .get(0);
        ensure!(known == indexed, "in-flight audience registration differs");
        let mut r = postgres::Client::connect(&receiver, postgres::NoTls)?;
        let seen: bool = r
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM account_status_replica_records WHERE account_id=$1)
                OR EXISTS(SELECT 1 FROM accounts WHERE principal_id=$2 AND station_id=$3)",
                &[&json!(owner), &principal, &station],
            )?
            .get(0);
        ensure!(
            !seen,
            "receiver already has the remote Account or its status chain"
        );
        Ok(())
    })
    .await?
}

async fn issued_original(
    peer: &Deployment,
    terminal: &AccountStatusRecord,
    held: &feedback::Delivery,
) -> Result<Value> {
    let receiver = feedback::database(peer)?;
    let trigger = terminal.account_status_record_id.to_string();
    let issuer = peer.station.service_id().to_string();
    let has_hold = held.package.receipt.outcome == ErasureAttemptOutcome::BlockedByLegalHold;
    let owner = arkret_wire::ActorId::account(terminal.account_id.clone()).to_string();
    let original = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&receiver, postgres::NoTls)?;
        // Select by issuer and trigger, not by the expected receipt ID. Any
        // second local original, even under a different key, fails query_one.
        let row = db.query_one(
            "SELECT to_jsonb(r), EXISTS(SELECT 1 FROM idempotency_keys
                WHERE operation='coland://internal/idempotency'
                AND response_body->>'triggering_status_record_id'=$1
                AND response_body ? 'storage_boundary')
             FROM idempotency_keys r WHERE operation='coland://internal/idempotency'
             AND idempotency_key LIKE 'erasure-receipt:lookup:%'
             AND response_body#>>'{package,trigger,account_status_record_id}'=$1
             AND response_body#>>'{package,issuer_id}'=$2",
            &[&trigger, &issuer],
        )?;
        ensure!(row.get::<_,bool>(1)==has_hold,"execution custody differs from the receiver inventory");
        if has_hold {
            let retained:bool=db.query_one("SELECT EXISTS(SELECT 1 FROM blobs WHERE uploaded_by=$2 AND id='retained-peer-blob' AND legal_hold)
                AND (SELECT COUNT(*) FROM idempotency_keys WHERE response_body->>'triggering_status_record_id'=$1
                     AND response_body ? 'storage_boundary')=1
                AND EXISTS(SELECT 1 FROM idempotency_keys WHERE idempotency_key=$1||':blob_store:intent'
                     AND response_body->>'storage_boundary'='blob_store' AND response_body->>'state'='pending')
                AND EXISTS(SELECT 1 FROM idempotency_keys WHERE idempotency_key=$1||':legal_holds'
                     AND response_body->'boundaries'=jsonb_build_array('blob_store'::text))",&[&trigger,&owner])?.get(0);
            ensure!(retained,"held Blob, frozen inventory or execution intent changed");
        }
        Ok(row.get(0))
    })
    .await??;
    let receipt = &held.package.receipt;
    let lookup = format!(
        "erasure-receipt:lookup:{}:{}",
        receipt.issuer_id, receipt.receipt_id
    );
    let body = &original["response_body"];
    ensure!(
        original["authenticated_actor"]
            == json!(arkret_wire::ActorId::service(receipt.issuer_id.clone()))
            && original["idempotency_key"] == lookup
            && original["request_hash"] == held.package.computed_receipt_digest()?.as_str()
            && original["response_status"] == 200
            && body["package"] == json!(held.package)
            && body["acceptance"] == json!({"status":"accepted","receipt_id":receipt.receipt_id})
            && body["authorized_requester_id"] == json!(terminal.account_authority_id),
        "issuer custody differs from the signed outbox original"
    );
    Ok(original)
}

async fn miss_preview(
    home: &Deployment,
    peer: &Deployment,
    relay: &ServiceRouteRelay,
) -> Result<()> {
    let realm = live::create_realm_with_join_rule(
        &peer.controller,
        "Private candidate",
        "public",
        &[&home.station, &peer.station],
    )
    .await?;
    let request = SelfRealmJoinPreviewRequestBody {
        request_id: arkret_identifiers::new_prefixed_uuid7("ak:request:").parse()?,
        target: RealmJoinTarget {
            realm_id: arkret_wire::RealmId::new(realm)?,
            invite_id: None,
            realm_invite_link_id: None,
            authority_locator_hints: vec![RealmJoinCandidate {
                service_kind: RealmJoinCandidateServiceKind::Station,
                service_id: peer.station.service_id().clone(),
                endpoint_url: None,
                source: AuthorityLocatorSource::Directory,
            }],
        },
        link_proof: None,
    };
    request.validate()?;
    check_history(home, peer, false).await?;
    let control = relay.control();
    control.reply(PREVIEW, 503, Vec::new());
    let result = crate::harness::expect_api_error(
        home.controller
            .post("/_arkret/self/realm-joins/preview")
            .canonical_json(&request)?,
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    control.clear();
    result?;
    ensure!(
        control.requests(PREVIEW) == 1 && relay.forwarded_requests(&peer.station, PREVIEW)? == 0,
        "outbound preview was not cut before the receiver"
    );
    check_history(home, peer, true).await
}

async fn holder_status(
    home: &Deployment,
    cut: &Cut,
    histories: &std::collections::BTreeMap<arkret_wire::DidCoreId, AuthenticatedServiceResolution>,
) -> Result<VerifiedErasureStatus> {
    let path = format!(
        "{}/_arkret/gate/account/erasure-requests/{}",
        home.coauth.base_url().trim_end_matches('/'),
        cut.accepted.application.request_id
    );
    let grant = &cut.accepted.read_grant.erasure_status_token;
    let page =
        async |cursor: Option<&arkret_wire::Cursor>| -> Result<AccountErasureStatusResponseBody> {
            let mut url = reqwest::Url::parse(&path)?;
            if let Some(cursor) = cursor {
                url.query_pairs_mut().append_pair("cursor", cursor.as_str());
            }
            let proof = arkret_signatures::dpop::build_dpop_proof(
                &arkret_signatures::dpop::DpopProofRequest::new("GET", &path).access_token(grant),
                &cut.holder,
            )?;
            let value = send_json_exchange(
                STATUS,
                home.http
                    .get(url)
                    .header("Authorization", format!("DPoP {grant}"))
                    .header("DPoP", proof.proof_jwt),
            )
            .await?;
            let page: AccountErasureStatusResponseBody = serde_json::from_value(value)?;
            page.validate_shape()?;
            Ok(page)
        };
    let first = page(None).await?;
    ensure!(first.peers == cut.seal.peers && first.receipts.len() == 1);
    let mut pages = vec![first];
    if let Some(cursor) = pages[0].next_cursor.as_ref() {
        let last = page(Some(cursor)).await?;
        ensure!(last.peers.is_empty() && (1..=2).contains(&last.receipts.len()) && !last.has_more);
        pages.push(last);
    }
    let result = verify_account_erasure_status(
        home.station.service_id(),
        &cut.accepted.application,
        pages,
        histories,
    )?;
    let evidence = result.status();
    ensure!(
        evidence.affected_peer_manifest.as_ref() == Some(&cut.seal.manifest)
            && evidence.peers == cut.seal.peers
            && evidence.receipts.contains(&cut.primary.receipt)
    );
    Ok(result)
}

async fn restart(peer: &mut Deployment) -> Result<()> {
    let before = peer.station.native_process_identity()?;
    peer.station.restart_external_process().await?;
    let after = peer.station.native_process_identity()?;
    ensure!(
        before["pid"] != after["pid"]
            && before["origin"] == after["origin"]
            && before["sha256"] == after["sha256"],
        "receiver did not restart with the same executable and origin"
    );
    Ok(())
}

// One autonomous submission and two explicit replay probes at each checkpoint.
// Neither a second worker submission nor an extra failed attempt may hide
// behind the origin's idempotent acknowledgement.
fn check_submissions(relay: &ServiceRouteRelay, home: &Deployment, expected: usize) -> Result<()> {
    ensure!(
        relay.control().requests(FEEDBACK) == expected
            && relay.forwarded_requests(&home.station, FEEDBACK)? == expected,
        "unexpected feedback transmission count (expected {expected})"
    );
    Ok(())
}

// The protocol does not provide a peer hold command. Supply the local
// storage precondition only. Neither an intent nor any proof is seeded.
async fn retain_blob(home: &Deployment, peer: &Deployment) -> Result<()> {
    let database = feedback::database(peer)?;
    let actor = arkret_wire::ActorId::account(home.account.clone()).to_string();
    tokio::task::spawn_blocking(move || ->Result<()>{
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        ensure!(db.execute("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,legal_hold,visibility)
            VALUES('retained-peer-blob',repeat('a',64),'application/octet-stream',$1,2,'local','retained-peer-key',TRUE,'actor_private')",&[&actor])?==1);
        Ok(())
    }).await?
}

async fn exercise(inventory: Inventory) -> Result<()> {
    let mut home = crate::harness::deployment::paged_account_erasure_deployment_with_window(
        "inflight-home",
        std::num::NonZeroUsize::new(2).unwrap(),
        std::num::NonZeroU64::new(WINDOW_MS).unwrap(),
    )
    .await?;
    let config: Value = serde_saphyr::from_reader(std::fs::File::open(home.coauth.config.path())?)?;
    let window = config["arkret"]["erasure_propagation_window_ms"]
        .as_i64()
        .context("feedback window")?;
    ensure!(window == WINDOW_MS as i64 && config["arkret"]["erasure_status_page_items"] == 2);
    drop(config);
    let mut peer = crate::harness::deployment::actual_agent_deployment("inflight-peer").await?;
    home.station
        .restart_with_federation_mesh(&[peer.station.url("")])
        .await?;
    peer.station
        .restart_with_federation_mesh(&[home.station.url("")])
        .await?;
    let origin_relay = home.station.install_service_route_relay().await?;
    let relay = peer.station.install_service_route_relay().await?;
    let issuer = resolution(&home).await?;
    let receiver = resolution(&peer).await?;
    ensure!(issuer.service_id != receiver.service_id);
    let request = first_request(&home);
    let unrelated = hidden(&home, &peer, &request).await?;
    heap_future(|| miss_preview(&home, &peer, &relay)).await?;
    ensure!(hidden(&home, &peer, &request).await? == unrelated);
    if inventory != Inventory::Empty {
        retain_blob(&home, &peer).await?;
    }
    if inventory == Inventory::HeldBlobAndSearch {
        mixed::seed(&home, &peer).await?;
    }
    feedback::defer_delivery(&peer).await?;
    let cut = heap_future(|| erase(&home)).await?;
    cut.seal.validate()?;
    ensure!(
        cut.seal.peers.len() == 1
            && cut.seal.peers[0].service_id == receiver.service_id
            && cut.seal.peers[0].mandatory_storage_boundaries.is_empty()
    );
    let terminal = cut.ledger.last().context("missing terminal")?;
    ensure!(
        terminal.status.is_terminal()
            && terminal.status_sequence == cut.ledger.len() as u64
            && cut.ledger.len() >= 2
    );
    let home_cut = receipts::verified_receiver_trigger(&home, terminal, &issuer).await?;
    let acceptance: AccountStatusReceipt = serde_json::from_value(home_cut["receipt"].clone())?;
    cut.seal
        .manifest
        .validate_for_record(terminal, acceptance.accepted_at)?;
    transport::verify_package(&cut.primary, &issuer)?;
    ensure!(cut.primary.receipt.outcome == ErasureAttemptOutcome::Completed);
    let histories = std::collections::BTreeMap::from([
        (issuer.service_id.clone(), issuer.clone()),
        (receiver.service_id.clone(), receiver.clone()),
    ]);
    let deadline = cut.seal.manifest.issued_at.as_millisecond() + window;
    let waiting = heap_future(|| holder_status(&home, &cut, &histories)).await?;
    ensure!(
        arkret_canonical::Timestamp::now().as_millisecond() < deadline,
        "first holder read missed the propagation window"
    );
    ensure!(
        !waiting.feedback_complete()
            && !waiting.is_complete()
            && waiting.status().erasure_state == ErasureState::ErasurePending
            && waiting.status().receipts.len() == 1
            && waiting
                .missing_issuers()
                .is_some_and(|ids| ids.eq([peer.station.service_id()]))
            && waiting
                .missing_boundaries()
                .is_some_and(|mut slots| slots.next().is_none())
            && waiting.empty_peer_proofs().next().is_none(),
        "no feedback was mistaken for an empty peer proof"
    );
    heap_future(|| verify_status_chain(&home, &peer, &cut.ledger, &issuer, &receiver)).await?;
    if inventory == Inventory::HeldBlobAndSearch {
        return heap_future(|| mixed::verify(&home, &mut peer, &cut, &histories, &origin_relay))
            .await;
    }
    let held = feedback::wait_for_delivery(&peer, terminal, false).await?;
    transport::verify_package(&held.package, &receiver)?;
    let routes = feedback::routes(&home, &peer, &cut.primary, &held).await?;
    check_submissions(&origin_relay, &home, 0)?;
    ensure!(feedback::origin_rows(&home, &held).await? == json!([]));
    let proof = &held.package.receipt;
    ensure!(proof.supersedes_receipt_id.is_none() && proof.verification_linkage.is_none());
    match inventory {
        Inventory::Empty => ensure!(
            proof.outcome == ErasureAttemptOutcome::NoApplicableBoundaries
                && proof.scope.is_none()
                && proof.applicable_storage_boundaries.is_empty()
                && proof.erased_classes.is_none()
                && proof.legal_hold_ref.is_none(),
            "the receiver issued an execution receipt for an undelivered preview"
        ),
        Inventory::HeldBlob | Inventory::HeldBlobAndSearch => {
            ensure!(
                proof.outcome == ErasureAttemptOutcome::BlockedByLegalHold
                    && proof
                        .scope
                        .as_ref()
                        .is_some_and(|s| s.storage_boundary == ErasureStorageBoundary::BlobStore)
                    && proof.applicable_storage_boundaries == [ErasureStorageBoundary::BlobStore]
                    && proof.erased_classes.as_ref().is_some_and(Vec::is_empty)
                    && proof
                        .legal_hold_ref
                        .as_ref()
                        .is_some_and(|r| r.starts_with("sha256:")),
                "receiver failed to disclose a blocked Blob boundary"
            );
            ensure!(!serde_json::to_string(proof)?.contains("retained-peer-"));
        }
    }
    let original = issued_original(&peer, terminal, &held).await?;
    // The durable deferral remains in force while the process is down and
    // through cold startup. Only the new process may send the original.
    heap_future(|| restart(&mut peer)).await?;
    ensure!(feedback::wait_for_delivery(&peer, terminal, false).await? == held);
    ensure!(feedback::routes(&home, &peer, &cut.primary, &held).await? == routes);
    ensure!(issued_original(&peer, terminal, &held).await? == original);
    let remaining = deadline.saturating_sub(arkret_canonical::Timestamp::now().as_millisecond());
    if remaining > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(remaining as u64)).await;
    }
    ensure!(arkret_canonical::Timestamp::now().as_millisecond() >= deadline);
    ensure!(
        heap_future(|| holder_status(&home, &cut, &histories)).await? == waiting,
        "timeout changed the verified missing-feedback evidence"
    );
    check_submissions(&origin_relay, &home, 0)?;
    ensure!(feedback::origin_rows(&home, &held).await? == json!([]));
    feedback::resume_delivery(&peer, &held).await?;
    let delivered = feedback::wait_for_delivery(&peer, terminal, true).await?;
    ensure!(held == delivered);
    check_submissions(&origin_relay, &home, 1)?;
    let complete = heap_future(|| holder_status(&home, &cut, &histories)).await?;
    ensure!(
        complete.feedback_complete()
            && complete.status().receipts.len() == 2
            && complete
                .missing_issuers()
                .is_some_and(|mut ids| ids.next().is_none())
            && complete
                .missing_boundaries()
                .is_some_and(|mut slots| slots.next().is_none())
    );
    match inventory {
        Inventory::Empty => ensure!(
            complete.is_complete()
                && complete.status().erasure_state == ErasureState::Completed
                && complete.empty_peer_proofs().eq(std::iter::once(proof))
                && complete.legal_holds().next().is_none(),
            "the holder did not receive the unique signed empty proof after the deadline"
        ),
        Inventory::HeldBlob | Inventory::HeldBlobAndSearch => ensure!(
            !complete.is_complete()
                && complete.status().erasure_state == ErasureState::ErasurePending
                && complete.empty_peer_proofs().next().is_none()
                && complete.legal_holds().eq(std::iter::once(proof)),
            "the holder conflated blocked erasure with absent feedback or completion"
        ),
    }
    let accepted = heap_future(|| feedback::replay(&home, &peer, &delivered)).await?;
    check_submissions(&origin_relay, &home, 3)?;
    heap_future(|| restart(&mut peer)).await?;
    check_submissions(&origin_relay, &home, 3)?;
    ensure!(feedback::wait_for_delivery(&peer, terminal, true).await? == delivered);
    ensure!(heap_future(|| feedback::replay(&home, &peer, &delivered)).await? == accepted);
    ensure!(heap_future(|| holder_status(&home, &cut, &histories)).await? == complete);
    ensure!(feedback::routes(&home, &peer, &cut.primary, &delivered).await? == routes);
    ensure!(issued_original(&peer, terminal, &held).await? == original);
    check_submissions(&origin_relay, &home, 5)?;
    ensure!(relay.forwarded_requests(&peer.station, PREVIEW)? == 0);
    let result = match inventory {
        Inventory::Empty => "late_verified_empty",
        Inventory::HeldBlob | Inventory::HeldBlobAndSearch => "late_verified_hold",
    };
    println!(
        "[erasure-feedback] preview_forwarded=0 backfilled={} missing_before_deadline=1 missing_after_deadline=1 held_over_restart=1 {result}=1 worker_sends=1 explicit_replays=4 duplicate_outbox=0 holder_pages=2",
        cut.ledger.len()
    );
    Ok(())
}
