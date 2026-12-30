//! A governor loses ordinary status reads when the remote member leaves. Only the
//! signed home seal reopens the exact Account's chain through the terminal.
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_models_kernel::account_lifecycle::{
    AccountStatusResolveRequestBody as Request, AccountStatusResolveResponseBody as Page,
};
use arkret_models_kernel::account_status::{AccountStatusReceipt, AccountStatusRecord};
use arkret_models_kernel::governance::erasure::{
    AccountErasureHomeSeal, AccountErasureStatusResponseBody, ErasureReceiptPackage, ErasureState,
};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;

use super::*;
use crate::harness::heap_future;
use crate::scenarios::_helpers::native_issuer_binding;
use crate::scenarios::human_device_producer_live as live;
use crate::scenarios::native_operation_contracts::session_grants;

mod inflight;
pub use inflight::{inflight_peer_status, mixed_peer_status, retained_peer_status};

const RESOLVE: &str = "ak.peer.account_status.read.resolve.v1";
const SUBMIT: &str = "ak.peer.erasure_receipt.command.submit.v1";

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(heap_future(exercise)).await;
    result?;
    validate_registered_exchange_schemas(&observations, &[RESOLVE, SUBMIT])?;
    for exchange in &observations.exchanges {
        if matches!(exchange.operation_id.as_str(), RESOLVE | SUBMIT) {
            verify_native_station_http_request(&observations, exchange, &[])?;
        }
    }
    Ok(())
}

async fn resolve(
    home: &Deployment,
    peer: &Deployment,
    request: &Request,
) -> Result<(u16, Vec<u8>)> {
    request.validate()?;
    let signed = home.station.signed_peer_post_request_with_idempotency_key(
        &peer.station,
        "/_arkret/peer/account-status/resolve",
        &arkret_canonical::canonical_json_bytes(request)?,
        home.station.service_id(),
        None,
    )?;
    transport::send(&home.station, signed).await
}

async fn read(home: &Deployment, peer: &Deployment, request: &Request) -> Result<Page> {
    let (status, bytes) = resolve(home, peer, request).await?;
    ensure!(status == 200, "qualified status read returned {status}");
    let page: Page = serde_json::from_slice(&bytes)?;
    page.validate_for_request(request)?;
    Ok(page)
}

async fn hidden(home: &Deployment, peer: &Deployment, request: &Request) -> Result<Vec<u8>> {
    let (status, bytes) = resolve(home, peer, request).await?;
    let problem: arkret_wire::Problem = serde_json::from_slice(&bytes)?;
    problem.validate()?;
    ensure!(
        status == 404 && problem.error_code() == Some(arkret_wire::ErrorCode::NotFound),
        "unqualified status request was not hidden"
    );
    // The standard renderer adds a fresh request identifier to every
    // rejection. Validate it, then compare the entire remaining Problem.
    let mut value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let id = value["instance"].as_str().context("request instance")?;
    arkret_wire::RequestId::new(id.to_owned())?;
    value.as_object_mut().context("Problem")?.remove("instance");
    Ok(arkret_canonical::canonical_json_bytes(&value)?)
}

async fn leave(home: &Deployment, peer: &Deployment) -> Result<AccountStatusRecord> {
    let relationship = receipts::qualify_receiver(home, peer).await?;
    let realm = relationship["realm_id"].as_str().context("joined Realm")?;
    let joined: arkret_wire::CommittedEventFullView =
        serde_json::from_value(relationship["membership"].clone())?;
    live::wait_for_signed_member_cut(
        &home.controller,
        &peer.controller,
        peer.station.service_id(),
        realm,
        &joined.commit,
    )
    .await?;
    // Keep the authenticated pre-departure observation for exact comparison
    // with the first page after sealing.
    let active = read(home, peer, &first_request(home)).await?;
    ensure!(active.records.len() == 1 && !active.records[0].status.is_terminal());
    let leave = home
        .controller
        .author_event(
            realm,
            arkret_wire::EventKind::MemberState.as_str(),
            live::membership_payload(
                realm,
                home.account.clone(),
                MembershipPayloadState::Leave,
                "historical status peer",
            )?,
        )
        .await?;
    let commit = live::submit_and_expect_commit(
        &home.controller,
        &home.account,
        &home.controller.device_id,
        &leave,
    )
    .await?;
    live::ensure_commit_signed_by(&commit, &peer.station)?;
    let held =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&peer.controller, &leave.event_id)
            .await?;
    ensure!(held.event == leave && held.commit == commit);
    // Wait only for the accepted departure to be installed at the member's
    // Station. Do not poll the protected read until a refusal eventually wins.
    let url = feedback::database(home)?;
    let actor = arkret_wire::ActorId::account(home.account.clone()).to_string();
    let realm = realm.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while db.query_one(
            "SELECT EXISTS (SELECT 1 FROM account_status_joined_members WHERE realm_id=$1 AND member_id=$2)",
            &[&realm, &actor],
        )?.get::<_, bool>(0) {
            ensure!(std::time::Instant::now() < deadline, "membership remained active at home");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Ok(())
    }).await??;
    Ok(active.records[0].clone())
}

fn first_request(home: &Deployment) -> Request {
    Request {
        account_authority_id: home.station.service_id().clone(),
        account_id: home.account.clone(),
        from_status_sequence: 1,
        limit: 1,
    }
}

struct Cut {
    accepted: arkret_models_identity::AccountRequestErasureResponseBody,
    holder: ed25519_dalek::SigningKey,
    ledger: Vec<AccountStatusRecord>,
    seal: AccountErasureHomeSeal,
    primary: ErasureReceiptPackage,
}

async fn erase(home: &Deployment) -> Result<Cut> {
    cotest_test_support::provisioning::coauth_account::login(
        &home.http,
        home.coauth.base_url(),
        "alice",
        "1amTester!",
    )
    .await?;
    let (grant, holder, _) =
        heap_future(|| session_grants::issue_for_current_login(home, false)).await?;
    let request = arkret_models_identity::AccountRequestErasureRequestBody {
        request_id: arkret_identifiers::new_prefixed_uuid7("ak:request:").parse()?,
    };
    let signed = session_grants::signed_post(
        home,
        "/_arkret/gate/account/erasure-requests",
        grant.session_grant.as_str(),
        &holder,
        &request,
        arkret_canonical::Timestamp::now(),
    )?;
    let response = expect_response(signed, reqwest::StatusCode::ACCEPTED).await?;
    let accepted: arkret_models_identity::AccountRequestErasureResponseBody =
        serde_json::from_slice(&response.body)?;
    accepted.validate()?;
    ensure!(
        accepted.application.account_id == home.account
            && accepted.application.request_id == request.request_id
    );
    let completion = completed(home).await?;
    let ledger = originals::issuer(home, &request, &grant).await?;
    ensure!(ledger["home_seal"] == completion["home_seal"]);
    ensure!(
        ledger["intent"]["request_id"] == accepted.application.request_id.as_str()
            && ledger["issuer_id"] == home.station.service_id().as_str()
            && ledger["intent"]["request_digest"] == request.canonical_request_digest()?.as_str()
    );
    Ok(Cut {
        accepted,
        holder,
        ledger: ledger["records"]
            .as_array()
            .context("signed AA records")?
            .iter()
            .map(|row| serde_json::from_value(row["record"].clone()))
            .collect::<serde_json::Result<_>>()?,
        seal: serde_json::from_value(ledger["home_seal"].clone())?,
        primary: serde_json::from_value(completion["completions"][0]["package"].clone())?,
    })
}

async fn resolution(deployment: &Deployment) -> Result<AuthenticatedServiceResolution> {
    let binding = native_issuer_binding::capture(&deployment.coauth, &deployment.station).await?;
    Ok(serde_json::from_value(binding["resolution"].clone())?)
}

async fn verify_status_chain(
    home: &Deployment,
    peer: &Deployment,
    ledger: &[AccountStatusRecord],
    issuer: &AuthenticatedServiceResolution,
    receiver: &AuthenticatedServiceResolution,
) -> Result<()> {
    let terminal = ledger.last().context("missing terminal")?;
    let mut request = first_request(home);
    // Confirm durable automatic publication before directing any manual
    // historical reads. The harness never inserts or republishes an ancestor.
    receipts::verified_receiver_trigger(peer, terminal, receiver).await?;
    let mut previous: Option<AccountStatusRecord> = None;
    for row in ledger {
        let page = read(home, peer, &request).await?;
        page.validate_for_erasure(&request, terminal)?;
        let [record] = page.records.as_slice() else {
            anyhow::bail!("expected one signed record per bounded page")
        };
        ensure!(
            record == row
                && record.principal_control_realm_id == terminal.principal_control_realm_id
        );
        if let Some(prior) = &previous {
            ensure!(
                record.previous_account_status_record_id.as_ref()
                    == Some(&prior.account_status_record_id)
                    && record.binding_revision >= prior.binding_revision
                    && !prior.status.is_terminal()
                    && prior.status.can_transition_to(record.status),
                "broken inter-page predecessor chain"
            );
        }
        transport::verify_object_signature(
            issuer,
            &record.proof.verification_method,
            record.issued_at,
            &record.canonical_proof_binding_bytes()?,
            record
                .proof
                .signature
                .as_deref()
                .context("unsigned status record")?,
        )?;
        receipts::verified_receiver_trigger(peer, record, receiver).await?;
        previous = Some(record.clone());
        request.from_status_sequence = page
            .next_status_sequence
            .unwrap_or(terminal.status_sequence + 1);
    }
    ensure!(previous.as_ref() == Some(terminal));
    let beyond = read(home, peer, &request).await?;
    beyond.validate_for_erasure(&request, terminal)?;
    ensure!(beyond.records.is_empty() && !beyond.has_more);
    Ok(())
}

async fn exercise() -> Result<()> {
    let mut home =
        crate::harness::deployment::actual_account_erasure_deployment("departed-home").await?;
    let mut peer = crate::harness::deployment::actual_agent_deployment("departed-peer").await?;
    ensure!(home.station.service_id() != peer.station.service_id());
    home.station
        .restart_with_federation_mesh(&[peer.station.url("")])
        .await?;
    peer.station
        .restart_with_federation_mesh(&[home.station.url("")])
        .await?;
    let issuer = resolution(&home).await?;
    let receiver = resolution(&peer).await?;
    let request = first_request(&home);
    let unrelated = hidden(&home, &peer, &request).await?;
    let active = heap_future(|| leave(&home, &peer)).await?;
    ensure!(
        hidden(&home, &peer, &request).await? == unrelated,
        "historical participation disclosed the status before sealing"
    );
    let Cut {
        accepted,
        holder,
        ledger,
        seal,
        primary,
    } = heap_future(|| erase(&home)).await?;
    ensure!(
        ledger.first() == Some(&active),
        "active genesis changed on sealing"
    );
    let terminal = ledger.last().context("missing terminal")?;
    ensure!(
        terminal.status.is_terminal()
            && terminal.status_sequence == ledger.len() as u64
            && ledger.len() >= 2
    );
    seal.validate()?;
    ensure!(seal.peers.len() == 1 && seal.peers[0].service_id == receiver.service_id);
    let home_cut = receipts::verified_receiver_trigger(&home, terminal, &issuer).await?;
    let acceptance: AccountStatusReceipt = serde_json::from_value(home_cut["receipt"].clone())?;
    seal.manifest
        .validate_for_record(terminal, acceptance.accepted_at)?;
    transport::verify_object_signature(
        &issuer,
        &seal.manifest.proof.verification_method,
        seal.manifest.issued_at,
        &seal.manifest.canonical_proof_input()?,
        &seal.manifest.proof.signature,
    )?;
    heap_future(|| verify_status_chain(&home, &peer, &ledger, &issuer, &receiver)).await?;
    let mut alternate = first_request(&home);
    alternate.account_id.station_id = receiver.service_id.clone();
    ensure!(hidden(&home, &peer, &alternate).await? == unrelated);
    transport::verify_package(&primary, &issuer)?;
    let delivered = feedback::wait_for_delivery(&peer, terminal, true).await?;
    transport::verify_package(&delivered.package, &receiver)?;
    let routes = feedback::routes(&home, &peer, &primary, &delivered).await?;
    let before = feedback::replay(&home, &peer, &delivered).await?;
    let status_url = format!(
        "{}/_arkret/gate/account/erasure-requests/{}",
        home.coauth.base_url().trim_end_matches('/'),
        accepted.application.request_id
    );
    let token = &accepted.read_grant.erasure_status_token;
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("GET", &status_url).access_token(token),
        &holder,
    )?;
    let page: AccountErasureStatusResponseBody = serde_json::from_value(
        expect_json(
            home.http
                .get(&status_url)
                .header("Authorization", format!("DPoP {token}"))
                .header("DPoP", proof.proof_jwt),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    // Two stations and two short originals must fit on one complete page.
    let evidence = AccountErasureStatusResponseBody::assemble(vec![page])?;
    ensure!(
        evidence.application == accepted.application
            && evidence.affected_peer_manifest.as_ref() == Some(&seal.manifest)
            && evidence.peers == seal.peers
            && evidence.receipts.len() == 2
            && evidence.receipts.contains(&primary.receipt)
            && evidence.receipts.contains(&delivered.package.receipt)
            && evidence.erasure_state == ErasureState::Completed
            && evidence
                .validate_coverage(&issuer.service_id)?
                .erasure_complete,
        "holder did not receive the exact seal and both verified originals"
    );
    peer.station.restart_external_process().await?;
    ensure!(feedback::wait_for_delivery(&peer, terminal, true).await? == delivered);
    ensure!(feedback::replay(&home, &peer, &delivered).await? == before);
    ensure!(feedback::routes(&home, &peer, &primary, &delivered).await? == routes);
    println!(
        "[erasure-history] joined=200 departed=404 sealed_pages={} page_limit=1 exact_feedback_after_restart=1",
        ledger.len()
    );
    Ok(())
}
