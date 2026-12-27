//! The issuer caps both credentials at the accepted key deadline. A genuine
//! replay and an unused predecessor must still report the authorization loss.

use arkret_models_kernel::session_grants::SessionGrantResponseBody;
use arkret_wire::{ErrorCode, ReasonCode, RecoveryClass};
use coauth_session_evidence as issuer;
use content_session_evidence::{content_refresh_request, observed_issued_metadata};

use super::*;
use crate::harness::heap_future;

pub async fn run_agent_authorization_expiry() -> Result<()> {
    heap_future(exercise).await
}

async fn require_expired(response: reqwest::Response, gate: &str) -> Result<()> {
    let status = response.status();
    ensure!(
        status == StatusCode::FORBIDDEN,
        "{gate}: expected 403, got {status}"
    );
    let problem: arkret_wire::Problem = response.json().await?;
    problem.validate()?;
    ensure!(
        problem.status == status.as_u16()
            && problem.code() == ErrorCode::ENDPOINT_REVOKED_OR_FENCED
            && problem.diagnostic_code() == ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED
            && problem.recovery_class == RecoveryClass::ReauthenticateOrRecover,
        "{gate}: incorrect expiry dispatch: {}",
        problem.diagnostic_code()
    );
    Ok(())
}

async fn exercise() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("agent-key-expiry").await?;
    let station = &deployment.station;
    let base = deployment.coauth.base_url();
    let db = &deployment.coauth.pg.connect_url;
    let operations = runtime_operations();
    let scope = requested_scope(&operations)?;
    let mut agent = heap_future(|| {
        AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::Coauth {
                base,
                database_url: db,
            },
            &deployment.controller,
            &deployment.account,
            "expiring-agent",
            scope,
            None,
        )
    })
    .await?;
    // Shorten only the signed authorization. Keep the valid certificate,
    // original key, controller, and issuer clock unchanged.
    let deadline = heap_future(|| {
        renewal_claim::renew(
            station,
            &deployment.controller,
            &mut agent,
            Some(jiff::SignedDuration::from_secs(40)),
        )
    })
    .await?;
    let key = &agent.runtime_key;
    let (credential, issued) = heap_future(|| {
        issuer::issue_runtime_session(
            station,
            base,
            db,
            &agent.agent_account.principal_id,
            &agent.key_authorization,
            &agent.verification_method,
            key,
            &operations,
        )
    })
    .await?;
    let first = observed_issued_metadata(db, &credential).await?;
    ensure!(
        first.expires_at == deadline,
        "initial credential escaped key deadline"
    );
    let prior = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        "expiring-prior",
        credential,
        key.clone(),
    )?;
    let issue_url = format!("{base}/_arkret/gate/account/session-grants");
    let url = format!("{issue_url}/refresh");
    let request = content_refresh_request(station, &agent, prior.session().credential())?;
    let rotate = || {
        prior
            .authorize(station.http().post(&url))
            .canonical_json(&request)
    };
    let response = rotate()?.send().await?;
    ensure!(
        response.status() == StatusCode::OK,
        "valid refresh: {}",
        response.status()
    );
    let successor: SessionGrantResponseBody = response.json().await?;
    let second = observed_issued_metadata(db, successor.session_grant.as_str()).await?;
    ensure!(
        second.id != first.id
            && second.session_chain_handle == first.session_chain_handle
            && second.expires_at == deadline,
        "refresh changed the chain or key deadline"
    );
    let current = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        "expiring-successor",
        successor.session_grant.into_string(),
        key.clone(),
    )?;
    let now = arkret_canonical::Timestamp::now();
    ensure!(
        now < deadline,
        "authorization expired before the positive refresh control"
    );
    tokio::time::sleep(Duration::try_from(deadline - now)?).await;
    ensure!(arkret_canonical::Timestamp::now() >= deadline);
    let before = issuer::issuer_state(db).await?;
    let arkret_models_kernel::session_grants::SessionGrantRefreshRequestBody::Agent(signed) =
        &request
    else {
        bail!("missing signed Agent refresh");
    };
    ensure!(
        arkret_canonical::Timestamp::now() < signed.agent_session_refresh_proof.expires_at,
        "refresh proof itself expired"
    );
    require_expired(rotate()?.send().await?, "accepted refresh replay").await?;
    let fresh = content_refresh_request(station, &agent, current.session().credential())?;
    require_expired(
        current
            .authorize(station.http().post(&url))
            .canonical_json(&fresh)?
            .send()
            .await?,
        "unused expired predecessor",
    )
    .await?;
    for body in [
        &issued,
        &issuer::fresh_session_request(&issued, &issue_url, key)?,
    ] {
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("POST", &issue_url),
            key,
        )?;
        require_expired(
            station
                .http()
                .post(&issue_url)
                .header("DPoP", proof.proof_jwt)
                .canonical_json(body)?
                .send()
                .await?,
            "expired issue",
        )
        .await?;
    }
    ensure!(
        issuer::issuer_state(db).await? == before,
        "expiry changed issuer ledgers"
    );
    println!(
        "[agent-key-expiry] capped_grants=2 refresh_replay_refused=1 unused_refresh_refused=1 issue_refused=2 issuer_state_unchanged=1"
    );
    Ok(())
}

/// A fixture issuer keeps the outer credential valid past the key deadline.
/// This isolates Coland's independent check, which a production issuer's
/// capped grant would otherwise mask with ordinary credential expiry.
pub(super) async fn station_expiry(
    station: &ArkretServer,
    controller: &TestActorClient,
    agent: &mut AgentRuntimeSession,
    issuer: &MockCoauthIntrospectionServer,
    database: &str,
) -> Result<()> {
    use arkret_models_collaboration::signal_operations::SignalBatchSubmitRequestBody;
    use arkret_models_collaboration::signal_plaintext::PresenceState;

    use crate::scenarios::mls_lifecycle_live::upload_durable_cut;
    let founded = heap_future(|| direct_evidence::found(controller, agent, station)).await?;
    let deadline = heap_future(|| {
        renewal_claim::renew(
            station,
            controller,
            agent,
            Some(jiff::SignedDuration::from_secs(100)),
        )
    })
    .await?;
    let runtime =
        heap_future(|| terminal_evidence::bind_runtime(station, controller, agent, issuer)).await?;
    let credential_end = issuer
        .own_station_session_state(runtime.session().credential(), station.service_id())?
        .expires_at;
    let mut pending = heap_future(|| {
        direct_mls_evidence::prepare_join(station, controller, agent, &runtime, founded)
    })
    .await?;
    ensure!(pending.consume.authorization_event_id == agent.key_authorization);
    let head = crate::scenarios::websocket_live::realm_head(controller, pending.realm.as_str())
        .await?
        .commit_id;
    let mut make_signal = |sequence| {
        presence_evidence::envelope(
            agent,
            &pending.realm,
            &pending.state_ref,
            &mut pending.agent,
            &head,
            PresenceState::Online,
            sequence,
        )
    };
    let control = make_signal(1)?;
    let accepted = runtime.sdk().signal_send(&control).await?;
    ensure!(accepted.accepted && accepted.envelope_digest == control.envelope_digest()?);
    let now = arkret_canonical::Timestamp::now();
    ensure!(
        now < deadline && deadline < credential_end && deadline < pending.claim_deadline,
        "the active control did not isolate the key deadline"
    );
    tokio::time::sleep(Duration::try_from(deadline - now)?).await;
    let before = upload_durable_cut(database).await?;
    let relay = terminal_evidence::relay_positions(database).await?;
    let batch = SignalBatchSubmitRequestBody {
        signals: vec![make_signal(2)?, make_signal(3)?],
    };
    ensure!(arkret_canonical::Timestamp::now() >= deadline);
    require_expired(
        runtime
            .post("/_arkret/self/signals")
            .canonical_json(&batch)?
            .send()
            .await?,
        "Signal batch",
    )
    .await?;
    require_expired(
        runtime
            .post("/_arkret/self/keys/keypackages/consume")
            .canonical_json(&pending.consume)?
            .send()
            .await?,
        "KeyPackage consume",
    )
    .await?;
    let end = arkret_canonical::Timestamp::now();
    ensure!(
        end < credential_end
            && end < pending.claim_deadline
            && batch.signals.iter().all(|signal| end < signal.expires_at)
    );
    ensure!(terminal_evidence::relay_positions(database).await? == relay);
    ensure!(upload_durable_cut(database).await? == before);
    println!(
        "[agent-station-expiry] fixture_issuer=1 live_grant=1 active_signal=1 refused_batch_size=2 live_claim=1 relay_and_package_state_unchanged=1"
    );
    Ok(())
}
