//! Actual AA acceptance, native publication/resolve and physical receipt custody.
mod active_gateway;
mod departed;
mod feedback;
mod feedback_crash;
mod originals;
mod private_seed;
mod receipts;
mod transport;
mod uploads;

pub use departed::{inflight_peer_status, mixed_peer_status, retained_peer_status};

use super::*;
use crate::harness::{expect_json, expect_response};

type Deployment = crate::harness::deployment::ActualAgentDeployment;

pub async fn departed_peer_status() -> Result<()> {
    validate_registered_schema_bindings()?;
    crate::harness::heap_future(departed::run).await
}

const SCOPE: [&str; 7] = [
    "ak.gate.account.erasure_request.command.create.v1",
    "ak.peer.account_status.command.submit.v1",
    "ak.peer.account_status.read.resolve.v1",
    "ak.peer.erasure_receipt.command.submit.v1",
    "ak.peer.erasure_receipt.resource.get.v1",
    "ak.gate.account.erasure_request.command.recover.v1",
    "ak.gate.account.erasure_request.resource.get.v1",
];

async fn completed(source: &Deployment) -> Result<Value> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let state = originals::station(source).await?;
        if state["completions"]
            .as_array()
            .is_some_and(|rows| rows.len() == 1)
        {
            return Ok(state);
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "native physical worker did not produce one durable completion: {state}"
        );
        // Observe durable job completion only. No business HTTP operation is
        // repeated, and no credential/window/TTL is changed to make it pass.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

fn verify_continuity(evidence: &Value) -> Result<()> {
    let mut phases = Vec::new();
    for phase in ["before", "after", "restarted"] {
        let floor = crate::scenarios::_helpers::native_issuer_binding::verify(&evidence[phase])?;
        phases.push((
            floor,
            evidence[phase]["originals"]["enrollments"][0].clone(),
        ));
    }
    ensure!(
        phases[0].0.service_id == phases[1].0.service_id
            && phases[1].0.service_id == phases[2].0.service_id
            && phases[1].0.did == phases[2].0.did
            && phases[1].0.method_history_head == phases[2].0.method_history_head
            && phases[1].0.version_id == phases[2].0.version_id,
        "issuer relocation changed identity or cold native floor"
    );
    ensure!(
        phases[0].0.method_history_head != phases[1].0.method_history_head
            && phases[0].0.version_id != phases[1].0.version_id,
        "native method history did not advance at actual endpoint relocation"
    );
    ensure!(
        phases[0].1["name"] == phases[1].1["name"]
            && phases[0].1["enrolled_at"] == phases[1].1["enrolled_at"]
            && phases[1].1["enrolled_at"] == phases[2].1["enrolled_at"],
        "issuer enrollment was replaced instead of advanced"
    );
    ensure!(
        phases[0].1["canonical_endpoint"] != phases[1].1["canonical_endpoint"]
            && phases[1].1["canonical_endpoint"] == phases[2].1["canonical_endpoint"],
        "issuer endpoint did not actually move or survive restart"
    );
    ensure!(
        evidence["preflight"]["status"] == "preflight"
            && evidence["applied"]["status"] == "migrated",
        "native migration reports are absent"
    );
    let successor: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(evidence["after"]["resolution"].clone())?;
    arkret_identity::verify_service_resolution_floor(&successor, &phases[0].0)?;
    let audits = evidence["after"]["originals"]["audits"]
        .as_array()
        .context("actual native relocation audits")?;
    ensure!(
        audits
            .iter()
            .any(|row| row["action"] == "endpoint_relocated"
                && row["service_id"] == json!(phases[1].0.service_id))
            && evidence["after"]["originals"]["audits"]
                == evidence["restarted"]["originals"]["audits"],
        "native endpoint audit was omitted or repeated on cold restart"
    );
    Ok(())
}

async fn exercise() -> Result<Value> {
    let mut source = crate::harness::deployment::paged_account_erasure_deployment(
        "native-account-erasure-source",
        std::num::NonZeroUsize::new(2).unwrap(),
    )
    .await?;
    let mut target =
        crate::harness::deployment::actual_agent_deployment("native-account-erasure-receiver")
            .await?;
    let actual_configuration = std::fs::read(source.coauth.config.path())?;
    let configuration: Value = serde_saphyr::from_reader(actual_configuration.as_slice())?;
    let max_auth_age = configuration["arkret"]["erasure_request_max_auth_age"]
        .as_u64()
        .context("actual explicit sensitive-authentication policy")?;
    ensure!(
        max_auth_age == 300,
        "dedicated native deployment did not retain its configured authentication policy"
    );
    ensure!(
        source.station.service_id() != target.station.service_id(),
        "receipt receiver reused the source authority"
    );
    let page_items = configuration["arkret"]["erasure_status_page_items"]
        .as_u64()
        .context("actual issuer erasure page limit")?;
    ensure!(page_items == 2, "holder page limit changed");
    let original_source_process = source.station.native_process_identity()?;
    let old_route = source.station.install_service_route_relay().await?;
    let retired_describe_url = source.station.url("/_arkret/describe");
    let before =
        crate::scenarios::_helpers::native_issuer_binding::capture(&source.coauth, &source.station)
            .await?;
    let (_new_route, preflight, applied) = source
        .station
        .move_service_endpoint_with_reports(&old_route.control())
        .await?;
    source.controller = source.station.rebind_actor_client(&source.controller)?;
    source
        .coauth
        .bind_station(
            &source.station,
            crate::harness::deployment::REAL_INTERNAL_SECRET,
        )
        .await?;
    source
        .coauth
        .wait_for_owning_station(std::time::Duration::from_secs(60))
        .await?;
    let after =
        crate::scenarios::_helpers::native_issuer_binding::capture(&source.coauth, &source.station)
            .await?;
    source.coauth.restart_same_config().await?;
    source
        .coauth
        .wait_for_owning_station(std::time::Duration::from_secs(60))
        .await?;
    let restarted =
        crate::scenarios::_helpers::native_issuer_binding::capture(&source.coauth, &source.station)
            .await?;
    let continuity = json!({"before":before,"after":after,"restarted":restarted,"preflight":preflight,"applied":applied});
    verify_continuity(&continuity)?;
    ensure!(
        source
            .station
            .http()
            .get(retired_describe_url)
            .send()
            .await?
            .status()
            == reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "retired service API still served the old endpoint"
    );
    source
        .station
        .restart_with_federation_mesh(&[target.station.url("")])
        .await?;
    target
        .station
        .restart_with_federation_mesh(&[source.station.url("")])
        .await?;
    let source_binding =
        crate::scenarios::_helpers::native_issuer_binding::capture(&source.coauth, &source.station)
            .await?;
    let target_binding =
        crate::scenarios::_helpers::native_issuer_binding::capture(&target.coauth, &target.station)
            .await?;
    let source_resolution: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(source_binding["resolution"].clone())?;
    let target_resolution: arkret_models_identity::AuthenticatedServiceResolution =
        serde_json::from_value(target_binding["resolution"].clone())?;
    let relationship =
        crate::harness::heap_future(|| receipts::qualify_receiver(&source, &target)).await?;
    let mut live_gateway = active_gateway::register(&mut source).await?;
    let mut seed = private_seed::seed(&mut source).await?;
    let staged = uploads::prepare(&source).await?;
    seed["before"] = originals::station(&source).await?;
    ensure!(
        seed["before"]["canonical_pcr"]["events"]
            .as_array()
            .is_some_and(|rows| !rows.is_empty())
            && seed["before"]["canonical_pcr"]["commits"]
                .as_array()
                .is_some_and(|rows| !rows.is_empty()),
        "native erasure has no actual canonical PCR originals"
    );
    for class in ["data", "backups", "private_events", "routes"] {
        ensure!(
            seed["before"][class]
                .as_array()
                .is_some_and(|rows| !rows.is_empty()),
            "no actual native {class} before erasure"
        );
    }
    // Re-authenticate through the existing actual product login after the
    // relocation/seed work. No authentication timestamp is rewritten.
    cotest_test_support::provisioning::coauth_account::login(
        &source.http,
        source.coauth.base_url(),
        "alice",
        "1amTester!",
    )
    .await?;
    // The cookie identifies a new browser session. The onboarding grant still
    // points at the original session, so it cannot prove this authentication.
    let (grant, holder, _) = crate::harness::heap_future(|| {
        super::session_grants::issue_for_current_login(&source, false)
    })
    .await?;
    let signing_key = &holder;
    let request = arkret_models_identity::AccountRequestErasureRequestBody {
        request_id: arkret_identifiers::new_prefixed_uuid7("ak:request:").parse()?,
    };
    let endpoint = "/_arkret/gate/account/erasure-requests";
    let path = format!(
        "{}{endpoint}",
        source.coauth.base_url().trim_end_matches('/')
    );
    let signed_request = || {
        super::session_grants::signed_post(
            &source,
            endpoint,
            grant.session_grant.as_str(),
            signing_key,
            &request,
            arkret_canonical::Timestamp::now(),
        )
    };
    let crash = feedback_crash::Gate::arm(&target).await?;
    feedback::defer_delivery(&target).await?;
    live_gateway.hold_revoke(&source).await?;
    let first = expect_response(signed_request()?, reqwest::StatusCode::ACCEPTED).await?;
    let accepted: Value = serde_json::from_slice(&first.body)?;
    let accepted_typed: arkret_models_identity::AccountRequestErasureResponseBody =
        serde_json::from_value(accepted.clone())?;
    accepted_typed.validate()?;
    live_gateway
        .await_failed_revoke_and_release(&source)
        .await?;
    ensure!(
        accepted_typed.application.request_id == request.request_id
            && accepted_typed.application.account_id == source.account
            && accepted_typed
                .application
                .withdrawal_window_ends_at
                .is_none(),
        "native acceptance changed the exact request/Account or invented a window"
    );
    let original = originals::issuer(&source, &request, &grant).await?;
    ensure!(
        original["authentications"]
            .as_array()
            .context("real issuer authentication facts")?
            .iter()
            .any(|fact| {
                fact["created_at"]
                    .as_str()
                    .and_then(|at| at.parse::<arkret_canonical::Timestamp>().ok())
                    .is_some_and(|at| {
                        let age = accepted_typed.application.recorded_at.duration_since(at);
                        age >= jiff::SignedDuration::ZERO
                            && age <= jiff::SignedDuration::from_secs(60)
                    })
            }),
        "native erasure lacks real authentication within sixty seconds of recording"
    );
    ensure!(
        original["intent"]["request_id"] == request.request_id.as_str()
            && original["issuer_id"] == source_resolution.service_id.as_str(),
        "issuer recorded another erasure request or Station"
    );
    let replay = expect_response(signed_request()?, reqwest::StatusCode::UNAUTHORIZED).await?;
    let refusal: Value = serde_json::from_slice(&replay.body)?;
    ensure!(
        serde_json::from_value::<arkret_wire::Problem>(refusal.clone())?.diagnostic_code()
            == "account_erased",
        "signed terminal status did not fence exact HTTP replay"
    );
    let status_url = format!("{path}/{}", request.request_id);
    let token = &accepted_typed.read_grant.erasure_status_token;
    // Exercise public error precedence with real holder proof and no
    // writes to the issuer's handle table. Never decode a received cursor.
    use arkret_server::cursor::Cursor as IssuerCursor;
    use reqwest::StatusCode;
    let now = arkret_canonical::Timestamp::now();
    let past = now - jiff::SignedDuration::from_secs(60);
    let mut rejections = Vec::new();
    for (input, expected, reason, code) in [
        (
            IssuerCursor::new_at(past, 1000)?.with_barrier().encode()?,
            StatusCode::BAD_REQUEST,
            "cursor_invalid",
            "invalid_request",
        ),
        (
            IssuerCursor::new_at(past, 1000)?.encode()?,
            StatusCode::CONFLICT,
            "cursor_expired",
            "stream_resync_required",
        ),
        (
            IssuerCursor::new_at(now, 300_000)?.encode()?,
            StatusCode::BAD_REQUEST,
            "cursor_integrity_invalid",
            "stream_resync_required",
        ),
    ] {
        let mut url = reqwest::Url::parse(&status_url)?;
        url.query_pairs_mut().append_pair("cursor", &input);
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("GET", &status_url).access_token(token),
            signing_key,
        )?;
        let problem = crate::harness::expect_api_error(
            source
                .http
                .get(url)
                .header("Authorization", format!("DPoP {token}"))
                .header("DPoP", proof.proof_jwt),
            expected,
            reason,
        )
        .await?;
        ensure!(
            problem.code() == code,
            "unexpected holder continuation problem"
        );
        rejections.push(json!(problem));
    }
    let after_refusal = originals::issuer(&source, &request, &grant).await?;
    for field in [
        "intent",
        "sealed_outcome",
        "page_handle_count",
        "records",
        "intents",
        "bindings",
    ] {
        ensure!(
            after_refusal[field] == original[field],
            "rejected post-issuance replay changed original {field}"
        );
    }
    let completion = completed(&source).await?;
    let package: arkret_models_kernel::governance::erasure::ErasureReceiptPackage =
        serde_json::from_value(completion["completions"][0]["package"].clone())?;
    ensure!(
        package.receipt.outcome
            == arkret_models_kernel::governance::erasure::ErasureAttemptOutcome::Completed,
        "worker did not actually complete physical erasure"
    );
    let active_gateway = live_gateway.completed(&source, &package).await?;
    seed["uploads"] = staged.erased(&source).await?;
    for class in [
        "data",
        "backups",
        "private_events",
        "routes",
        "data_changes",
        "global_versions",
    ] {
        ensure!(
            completion[class] == json!([]),
            "actual Completed retained private {class}"
        );
    }
    ensure!(
        completion["canonical_pcr"] == seed["before"]["canonical_pcr"],
        "physical erasure changed canonical PCR originals"
    );
    let originals = originals::issuer(&source, &request, &grant).await?;
    ensure!(
        originals["sealed_outcome"] == original["sealed_outcome"],
        "physical erasure changed the protected issuer outcome"
    );
    let terminal_record: arkret_models_kernel::account_status::AccountStatusRecord =
        serde_json::from_value(
            originals["records"]
                .as_array()
                .and_then(|rows| rows.last())
                .context("missing terminal record")?["record"]
                .clone(),
        )?;
    let receiver_trigger =
        receipts::verified_receiver_trigger(&target, &terminal_record, &target_resolution).await?;
    let checkpoint = crate::harness::heap_future(|| {
        crash.restart_at_insert(&mut target, &terminal_record, &target_resolution)
    })
    .await?;
    use arkret_models_kernel::governance::erasure::{
        AccountErasureStatusResponseBody, ErasureReceiptPackage,
    };
    use cotest_test_support::operation_observation::send_json_exchange;
    use garth::account_erasure::verify_account_erasure_status;

    ensure!(terminal_record.account_authority_id == source_resolution.service_id);
    let histories = std::collections::BTreeMap::from([
        (
            source_resolution.service_id.clone(),
            source_resolution.clone(),
        ),
        (
            target_resolution.service_id.clone(),
            target_resolution.clone(),
        ),
    ]);
    let read_page = async |grant: &str,
                           cursor: Option<&arkret_wire::Cursor>|
           -> Result<AccountErasureStatusResponseBody> {
        let mut url = reqwest::Url::parse(&status_url)?;
        if let Some(previous) = cursor {
            url.query_pairs_mut()
                .append_pair("cursor", previous.as_str());
        }
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("GET", &status_url).access_token(grant),
            signing_key,
        )?;
        let value = send_json_exchange(
            arkret_wire::ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_RESOURCE_GET_V1,
            source
                .http
                .get(url)
                .header("Authorization", format!("DPoP {grant}"))
                .header("DPoP", proof.proof_jwt),
        )
        .await?;
        let page: AccountErasureStatusResponseBody = serde_json::from_value(value)?;
        page.validate_shape()?;
        ensure!(
            page.application == accepted_typed.application,
            "holder read another erasure request"
        );
        Ok(page)
    };
    let held = feedback::wait_for_delivery(&target, &terminal_record, false).await?;
    let feedback_restart = checkpoint.verify(&target, &terminal_record, &held).await?;
    let read_started_at = arkret_canonical::Timestamp::now();
    let pending = read_page(token, None).await?;
    ensure!(!pending.has_more && pending.peers.len() == 1 && pending.receipts.len() == 1);
    let pending_status = verify_account_erasure_status(
        &source_resolution.service_id,
        &accepted_typed.application,
        [pending],
        &histories,
    )?;
    let partial = pending_status.status();
    let sealed_at = partial
        .affected_peer_manifest
        .as_ref()
        .context("missing home seal")?
        .issued_at;
    let window = configuration["arkret"]["erasure_propagation_window_ms"]
        .as_i64()
        .context("feedback window")?;
    ensure!(
        window == 100 && read_started_at.as_millisecond() - sealed_at.as_millisecond() >= window
    );
    ensure!(
        partial.erasure_state
            == arkret_models_kernel::governance::erasure::ErasureState::ErasurePending
            && !pending_status.feedback_complete()
            && !pending_status.is_complete()
            && partial.receipts == [package.receipt.clone()],
        "a local completion or remote status acceptance closed a missing feedback slot"
    );
    let original_routes = feedback::routes(&source, &target, &package, &held).await?;
    ensure!(
        feedback::origin_rows(&source, &held).await? == json!([]),
        "feedback was already accepted while the only delivery was suspended"
    );
    feedback::resume_delivery(&target, &held).await?;
    let delivered = feedback::wait_for_delivery(&target, &terminal_record, true).await?;
    ensure!(
        delivered == held,
        "receipt or idempotency key changed during delayed delivery"
    );
    let original_feedback =
        crate::harness::heap_future(|| feedback::replay(&source, &target, &delivered)).await?;
    let first = read_page(token, None).await?;
    ensure!(first.has_more && first.peers.len() == 1 && first.receipts.len() == 1);
    let cursor = first
        .next_cursor
        .as_ref()
        .context("missing holder continuation")?;
    ensure!(
        verify_account_erasure_status(
            &source_resolution.service_id,
            &accepted_typed.application,
            [first.clone()],
            &histories,
        )
        .is_err(),
        "an intermediate page was accepted as a complete holder cut"
    );

    // Sign only after receiving the opaque cursor. The replacement ticket
    // carries the original holder key across the same frozen cut.
    use ed25519_dalek::Signer as _;
    let mut recovery = arkret_models_identity::AccountErasureRecoverRequestBody {
        purpose: arkret_models_identity::ErasureRecoveryPurpose::Recover,
        target_service_id: serde_json::from_value(original["issuer_id"].clone())?,
        request_id: request.request_id.clone(),
        account_id: source.account.clone(),
        issued_at: arkret_canonical::Timestamp::now(),
        holder_public_key: arkret_canonical::base64url_encode(
            signing_key.verifying_key().as_bytes(),
        ),
        signature: String::new(),
    };
    recovery.signature = arkret_canonical::base64url_encode(
        &signing_key.sign(&recovery.signing_bytes()?).to_bytes(),
    );
    let recovered: arkret_models_identity::AccountRequestErasureResponseBody =
        serde_json::from_value(
            send_json_exchange(
                arkret_wire::ServiceOperationId::GATE_ACCOUNT_ERASURE_REQUEST_COMMAND_RECOVER_V1,
                source.http.post(format!("{path}/recover")).json(&recovery),
            )
            .await?,
        )?;
    recovered.validate()?;
    ensure!(
        recovered.application == accepted_typed.application
            && recovered.read_grant.erasure_status_token
                != accepted_typed.read_grant.erasure_status_token,
        "recovery changed the application or reused the previous capability"
    );
    let last = read_page(&recovered.read_grant.erasure_status_token, Some(cursor)).await?;
    ensure!(!last.has_more && last.peers.is_empty() && last.receipts.len() == 1);
    let verified = verify_account_erasure_status(
        &source_resolution.service_id,
        &accepted_typed.application,
        [first, last],
        &histories,
    )?;
    let evidence = verified.status();
    ensure!(
        evidence.erasure_state
            == arkret_models_kernel::governance::erasure::ErasureState::Completed
            && verified.feedback_complete()
            && verified.is_complete()
            && evidence.affected_peer_manifest == partial.affected_peer_manifest
            && evidence.peers == partial.peers
            && evidence.receipts.len() == 2
            && evidence.receipts.contains(&held.package.receipt)
            && evidence.receipts.contains(&package.receipt),
        "late authenticated feedback did not complete the same sealed holder cut"
    );
    println!(
        "[erasure-feedback] missing_after_deadline=1 late_exact_delivery=1 verified_winners=2 physical_completion=1 holder_pages=2 recovered_continuation=1"
    );
    let manifest = evidence
        .affected_peer_manifest
        .as_ref()
        .context("terminal fanout before home seal")?;
    ensure!(
        evidence
            .peers
            .iter()
            .any(|p| &p.service_id == target.station.service_id()),
        "missing actual receiver"
    );
    let frozen = json!({"manifest":manifest,"peers":evidence.peers});
    ensure!(
        completion["home_seal"] == frozen && originals["home_seal"] == frozen,
        "holder pages differ from independently retained Station or Account Authority seal"
    );
    transport::verify_object_signature(
        &source_resolution,
        &manifest.proof.verification_method,
        manifest.issued_at,
        &manifest.canonical_proof_input()?,
        &manifest.proof.signature,
    )?;
    for receipt in &evidence.receipts {
        let resolution = if receipt.issuer_id == source_resolution.service_id {
            &source_resolution
        } else {
            &target_resolution
        };
        transport::verify_package(
            &ErasureReceiptPackage {
                receipt: receipt.clone(),
            },
            resolution,
        )?;
    }
    let mut publications = Vec::new();

    for row in originals["records"]
        .as_array()
        .context("actual issuer records")?
    {
        let record: arkret_models_kernel::account_status::AccountStatusRecord =
            serde_json::from_value(row["record"].clone())?;
        let document = arkret_identity::authenticated_service_document_at(
            &source_resolution,
            &source_resolution.service_id,
            record.issued_at,
        )?;
        arkret_identity::validate_verification_method_relationship(
            &document,
            &record.proof.verification_method,
            &document.id,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )?;
        let public = arkret_identity::public_key_material_from_document(
            &document,
            &record.proof.verification_method,
        )?;
        arkret_signatures::account_status::verify_account_status_record(&record, &public)?;
        let job = originals["jobs"]
            .as_array()
            .context("actual publication jobs")?
            .iter()
            .find(|job| job["payload"]["body"]["record"] == row["record"])
            .context("original immutable publication job")?;
        let body: arkret_models_kernel::account_lifecycle::AccountStatusPublicationRequestBody =
            serde_json::from_value(job["payload"]["body"].clone())?;
        let key = job["payload"]["idempotency_key"]
            .as_str()
            .context("original publication identity")?;
        let actual = completion["replica"]
            .as_array()
            .context("actual replica originals")?
            .iter()
            .find(|original| original["record"] == row["record"])
            .context("actual record was not durably published")?;
        let receipt: arkret_models_kernel::account_status::AccountStatusReceipt =
            serde_json::from_value(actual["receipt"].clone())?;
        receipt.validate_for_record(&record)?;
        let document = arkret_identity::authenticated_service_document_at(
            &source_resolution,
            &source_resolution.service_id,
            receipt.accepted_at,
        )?;
        arkret_identity::validate_verification_method_relationship(
            &document,
            &receipt.proof.verification_method,
            &document.id,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )?;
        let receipt_key = arkret_identity::public_key_material_from_document(
            &document,
            &receipt.proof.verification_method,
        )?;
        arkret_signatures::account_status::verify_account_status_receipt(&receipt, &receipt_key)?;
        if record == terminal_record {
            manifest.validate_for_record(&record, receipt.accepted_at)?;
        }
        // A historical record retains its original receipt but can no longer
        // be republished once the receiver has advanced its status head.
        if originals["records"].as_array().and_then(|rows| rows.last()) != Some(row) {
            let request = target
                .station
                .signed_peer_post_request_with_idempotency_key(
                    &source.station,
                    "/_arkret/peer/account-status",
                    &arkret_canonical::canonical_json_bytes(&body)?,
                    target.station.service_id(),
                    Some(key),
                )?;
            let (status, bytes) = transport::send(&target.station, request).await?;
            let problem: Value = serde_json::from_slice(&bytes)?;
            ensure!(
                status == 409
                    && problem["type"] == "https://arkret.org/problems/failed_precondition"
                    && problem["reason_code"] == "account_status_record_stale"
                    && problem.get("receipt").is_none(),
                "older account status was not fenced"
            );
            publications.push(json!({"body":body,"key":key,"refusal":problem}));
            continue;
        }
        let (bytes, published) = transport::post(
            &target.station,
            &source.station,
            "/_arkret/peer/account-status",
            &body,
            key,
        )
        .await?;
        let (replayed, replay) = transport::post(
            &target.station,
            &source.station,
            "/_arkret/peer/account-status",
            &body,
            key,
        )
        .await?;
        ensure!(
            bytes == replayed && published == replay,
            "publication replay changed its frozen receiver original"
        );
        ensure!(
            published["receipt"] == receiver_trigger["receipt"],
            "HTTP publication substituted the original durable receiver receipt"
        );
        publications.push(json!({"body":body,"key":key,"accepted":published,"replay":replay}));
    }
    let resolve_request =
        arkret_models_kernel::account_lifecycle::AccountStatusResolveRequestBody {
            account_authority_id: source.station.service_id().clone(),
            account_id: source.account.clone(),
            from_status_sequence: 1,
            limit: 128,
        };
    let resolve_http = source
        .station
        .signed_peer_post_request_with_idempotency_key(
            &target.station,
            "/_arkret/peer/account-status/resolve",
            &arkret_canonical::canonical_json_bytes(&resolve_request)?,
            source.station.service_id(),
            None,
        )?;
    let (resolve_status, resolved_body) = transport::send(&source.station, resolve_http).await?;
    ensure!(
        resolve_status == 200,
        "sealed receiver cannot resolve its status gap"
    );
    let resolved: Value = serde_json::from_slice(&resolved_body)?;
    let resolved_typed: arkret_models_kernel::account_lifecycle::AccountStatusResolveResponseBody =
        serde_json::from_value(resolved.clone())?;
    resolved_typed.validate_for_erasure(&resolve_request, &terminal_record)?;
    ensure!(
        !resolved_typed.has_more
            && resolved_typed.records.len() == originals["records"].as_array().unwrap().len(),
        "qualified resolve omitted original issuer chain"
    );
    let terminal = resolved_typed
        .records
        .last()
        .context("missing signed terminal record")?;
    ensure!(
        terminal == &terminal_record,
        "source and remote terminal records differ"
    );
    let mut receipt_evidence = receipts::exercise(
        &mut source,
        &mut target,
        &package,
        &source_resolution,
        &target_resolution,
    )
    .await?;
    let final_routes = feedback::routes(&source, &target, &package, &delivered).await?;
    let final_feedback = feedback::origin_rows(&source, &delivered).await?;
    ensure!(
        final_routes == original_routes && final_feedback == original_feedback,
        "receipt delivery, replay or receiver restart created an echo or changed custody"
    );
    receipt_evidence["single_hop"] = json!({
        "before":original_routes,"after":final_routes,
        "origin_originals":original_feedback,"origin_after":final_feedback
    });
    receipt_evidence["relationship"] = relationship;
    receipt_evidence["receiver_trigger"] = receiver_trigger;
    receipt_evidence["seed"] = seed;
    receipt_evidence["completion"] = json!({"package":package,"after":completion});
    Ok(
        json!({"request":request,"accepted":accepted["application"],"cursor_rejections":rejections,"post_issuance_replay":{"status":401,"body":refusal},
        "originals":originals,"originals_after_refusal":after_refusal,"sealed_outcome_before":original["sealed_outcome"],
        "erasure_request_max_auth_age":max_auth_age,"deployment_policy":{"config_sha256":arkret_canonical::sha256_digest(&actual_configuration),"configured_erasure_request_max_auth_age":configuration["arkret"]["erasure_request_max_auth_age"],"configured_erasure_status_page_items":page_items},"original_pcr":source.controller.principal.as_ref().unwrap().pcr_realm_id,
        "publications":publications,"replica":completion["replica"],"resolved":resolved,"resolve_request":resolve_request,
        "receipt_evidence":receipt_evidence,"feedback_restart":feedback_restart,"delayed_feedback":{"idempotency_key":held.key,
            "window_ms":window,"read_started_at":read_started_at,"before":partial.receipts,
            "after":evidence.receipts,"delivered":delivered.package},
        "active_gateway":active_gateway,"issuer_continuity":continuity,"issuer_bindings":[source_binding,target_binding],
        "processes":[original_source_process,source.coauth.server.native_process_identity()?,source.station.native_process_identity()?,target.coauth.server.native_process_identity()?,target.station.native_process_identity()?]}),
    )
}

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(crate::harness::heap_future(exercise)).await;
    retain_attempt("account-erasure-status", &observations)?;
    let mut artifact = result?;
    // Receipt replay restarts the receiver once more after the outbox
    // recovery probe. Retain both intermediate identities for independent
    // binary verification alongside the final process.
    let extra_processes = [
        artifact["feedback_restart"]["before"].clone(),
        artifact["feedback_restart"]["restarted"].clone(),
        artifact["active_gateway"]["gateway"]["process"].clone(),
    ];
    artifact["processes"]
        .as_array_mut()
        .context("actual process originals")?
        .extend(extra_processes);
    validate_exchange_schemas(&observations, &SCOPE)?;
    verify_native_issuer_bindings(&observations)?;
    // Frozen startup observations remain immutable. Current routing proof is
    // the independently verified AA enrollment/complete native successor above.
    let mut current_cut = observations.clone();
    for material in &mut current_cut.accepted_identity_material {
        let service = material["station_resolution"]["service_id"].clone();
        if let Some(binding) = artifact["issuer_bindings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|binding| binding["resolution"]["service_id"] == service)
        {
            crate::scenarios::_helpers::native_issuer_binding::verify(binding)?;
            material["station_resolution"] = binding["resolution"].clone();
        }
    }
    active_gateway::verify_transports(&artifact["active_gateway"], &current_cut)?;
    for exchange in &observations.exchanges {
        if exchange.operation_id.as_str().starts_with("ak.peer.")
            && SCOPE.contains(&exchange.operation_id.as_str())
        {
            verify_native_station_http_request(&current_cut, exchange, &[])?;
        }
    }
    artifact["case"] = json!("account_erasure_status");
    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = json!(observations);
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("account-erasure-status.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
