//! Hold a single authority read on a disposable Station database. Coauth and
//! Coland keep using their ordinary private HTTP channel and independent stores.

use arkret_models_kernel::session_grants::{
    AgentSessionGrantRequestBody, SessionGrantResponseBody,
};
use arkret_wire::{ErrorCode, RecoveryClass};
use coauth_session_evidence as issuer;
use content_session_evidence::{content_refresh_request, observed_issued_metadata};

use super::*;
use crate::harness::{CanonicalJsonBody, heap_future};

#[derive(Clone, Copy)]
pub(super) enum Source {
    Runtime,
    Policy,
}

/// Observe a real blocked read, then roll back even when the caller fails.
/// The watchdog also releases the lock if the test or its HTTP client stalls.
pub(super) async fn during_outage<T>(
    station: &ArkretServer,
    source: Source,
    attempt: impl Future<Output = Result<T>>,
) -> Result<T> {
    let database = station
        .owned_database_url()
        .context("owned Station database")?
        .to_owned();
    let (table, lock) = match source {
        Source::Runtime => (
            "agent_principals",
            "LOCK TABLE agent_principals IN ACCESS EXCLUSIVE MODE",
        ),
        Source::Policy => (
            "policy_current_states",
            "LOCK TABLE policy_current_states IN ACCESS EXCLUSIVE MODE",
        ),
    };
    let (ready, waiting) = tokio::sync::oneshot::channel();
    let (release, done) = std::sync::mpsc::channel();
    let blocker = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let mut tx = db.transaction()?;
        tx.batch_execute("SET LOCAL lock_timeout='5s'")?;
        tx.batch_execute(lock)?;
        let _ = ready.send(());
        let start = Instant::now();
        let mut observed = false;
        loop {
            observed |= tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted
                 AND database=(SELECT oid FROM pg_database WHERE datname=current_database())
                 AND relation=to_regclass($1) AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))",
                    &[&table],
                )?
                .get::<_, bool>(0);
            match done.recv_timeout(Duration::from_millis(25)) {
                Ok(()) => break,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => bail!("request cancelled"),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    ensure!(
                        start.elapsed() < Duration::from_secs(45),
                        "{table} lock watchdog"
                    );
                }
            }
        }
        tx.rollback()?;
        ensure!(
            observed,
            "no blocked {table} read from the requested operation"
        );
        Ok(())
    });
    if waiting.await.is_err() {
        blocker.await??;
        bail!("authority lock was not established");
    }
    let result = attempt.await;
    let _ = release.send(());
    blocker.await??;
    result
}

pub(super) fn require_unavailable(problem: &arkret_wire::Problem) -> Result<()> {
    problem.validate()?;
    ensure!(
        problem.status == 503
            && problem.code() == ErrorCode::TEMPORARILY_UNAVAILABLE
            && problem.recovery_class == RecoveryClass::RetryExactBackoff,
        "expected temporary authority failure, got {} {}",
        problem.status,
        problem.diagnostic_code()
    );
    Ok(())
}

pub(super) async fn blocked(
    deployment: &ActualAgentDeployment,
    source: Source,
    request: reqwest::RequestBuilder,
    operation: &str,
) -> Result<()> {
    let db = &deployment.coauth.pg.connect_url;
    let before = issuer::issuer_state(db).await?;
    let response = during_outage(&deployment.station, source, async {
        Ok(request.send().await?)
    })
    .await
    .with_context(|| format!("{operation} authority read"))?;
    ensure!(
        response.status() == StatusCode::SERVICE_UNAVAILABLE,
        "{operation}: expected 503, got {}",
        response.status()
    );
    let problem = response.json().await?;
    require_unavailable(&problem)?;
    if matches!(source, Source::Policy) {
        issuer::validate_issue_problem(&problem)?;
        ensure!(problem.diagnostic_code() == arkret_wire::ReasonCode::SERVICE_UNAVAILABLE);
    }
    ensure!(
        before == issuer::issuer_state(db).await?,
        "{operation}: authority outage changed session, grant, operation or proof rows"
    );
    println!(
        "[agent-authority] operation={operation} blocked_read=1 status=503 issuer_state_unchanged=1"
    );
    Ok(())
}

pub(super) async fn accepted(request: reqwest::RequestBuilder) -> Result<Vec<u8>> {
    let response = request.send().await?;
    ensure!(
        response.status().is_success(),
        "recovery request returned {}",
        response.status()
    );
    Ok(response.bytes().await?.to_vec())
}

pub(super) fn issue_request(
    station: &ArkretServer,
    url: &str,
    key: &ed25519_dalek::SigningKey,
    body: &AgentSessionGrantRequestBody,
) -> Result<reqwest::RequestBuilder> {
    let dpop = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("POST", url),
        key,
    )?;
    station
        .http()
        .post(url)
        .header("DPoP", dpop.proof_jwt)
        .canonical_json(body)
}

pub async fn run_agent_authority_outage() -> Result<()> {
    heap_future(exercise).await
}

async fn exercise() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("agent-authority-outage").await?;
    let station = &deployment.station;
    let base = deployment.coauth.base_url();
    let db = &deployment.coauth.pg.connect_url;
    let scope = requested_scope(&runtime_operations())?;
    let agent = heap_future(|| {
        AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::Coauth {
                base,
                database_url: db,
            },
            &deployment.controller,
            &deployment.account,
            "authority-outage",
            scope,
            None,
        )
    })
    .await?;
    let url = format!("{base}/_arkret/gate/account/session-grants");
    let refresh_url = format!("{url}/refresh");
    let key = &agent.runtime_key;
    let issue = |body: &AgentSessionGrantRequestBody| issue_request(station, &url, key, body);
    let original = agent
        .issuer_request
        .as_ref()
        .context("original issued request")?;
    let fresh = issuer::fresh_session_request(original, &url, key)?;
    blocked(
        &deployment,
        Source::Runtime,
        issue(original)?,
        "issue_replay",
    )
    .await?;
    blocked(&deployment, Source::Runtime, issue(&fresh)?, "issue_new").await?;
    let prior = &agent.runtime;
    let original_response: SessionGrantResponseBody =
        serde_json::from_slice(&accepted(issue(original)?).await?)?;
    ensure!(
        original_response.session_grant.as_str() == prior.session().credential(),
        "original issue replay lost its credential"
    );
    let issued = accepted(issue(&fresh)?).await?;
    ensure!(
        accepted(issue(&fresh)?).await? == issued,
        "recovered issue replay changed the receipt"
    );
    let second: SessionGrantResponseBody = serde_json::from_slice(&issued)?;
    ensure!(second.session_grant.as_str() != prior.session().credential());

    let first = observed_issued_metadata(db, prior.session().credential()).await?;
    let proof = content_refresh_request(station, &agent, prior.session().credential())?;
    let rotate =
        |runtime: &TestActorClient,
         body: &arkret_models_kernel::session_grants::SessionGrantRefreshRequestBody| {
            runtime
                .authorize(station.http().post(&refresh_url))
                .canonical_json(body)
        };
    blocked(
        &deployment,
        Source::Runtime,
        rotate(prior, &proof)?,
        "refresh_active",
    )
    .await?;
    let rotated = accepted(rotate(prior, &proof)?).await?;
    let successor: SessionGrantResponseBody = serde_json::from_slice(&rotated)?;
    let current = observed_issued_metadata(db, successor.session_grant.as_str()).await?;
    ensure!(current.id != first.id && current.session_chain_handle == first.session_chain_handle);

    // Even an independently signed fork must hit the live authority gate
    // before the issuer can revoke the chain for predecessor reuse.
    blocked(
        &deployment,
        Source::Runtime,
        rotate(prior, &proof)?,
        "refresh_replay",
    )
    .await?;
    let fork = content_refresh_request(station, &agent, prior.session().credential())?;
    ensure!(fork.refresh_request_digest()? != proof.refresh_request_digest()?);
    blocked(
        &deployment,
        Source::Runtime,
        rotate(prior, &fork)?,
        "refresh_fork",
    )
    .await?;
    ensure!(
        accepted(rotate(prior, &proof)?).await? == rotated,
        "lost exact successor replay"
    );
    let live = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        "surviving-successor",
        successor.session_grant.into_string(),
        key.clone(),
    )?;
    expect_json(live.get("/_arkret/self/device-messages"), StatusCode::OK).await?;
    let next = content_refresh_request(station, &agent, live.session().credential())?;
    let result: SessionGrantResponseBody =
        serde_json::from_slice(&accepted(rotate(&live, &next)?).await?)?;
    let last = observed_issued_metadata(db, result.session_grant.as_str()).await?;
    ensure!(
        last.id != current.id
            && last.id != first.id
            && last.session_chain_handle == first.session_chain_handle
    );
    println!(
        "[agent-authority] exact_issue_recovered=1 exact_refresh_recovered=1 surviving_chain_rotated=1"
    );
    Ok(())
}
