//! Session evidence from owned deployments.
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use serde_json::json;

use crate::harness::ArkretServer;
use crate::harness::deployment::{REAL_INTERNAL_SECRET, actual_agent_deployment};

pub async fn run_agent_session_grant_replay_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    run_agent_issuer_boundary(false).await
}

pub async fn run_agent_longevity_session_boundary() -> Result<()> {
    run_agent_issuer_boundary(true).await?;
    println!(
        "[agent-longevity-session] real_issuer_conjunction=1 canonical_case_completion_claim=0"
    );
    Ok(())
}

async fn run_agent_issuer_boundary(
    longevity: bool,
) -> Result<crate::conformance::SuiteExecutionResult> {
    use base64::Engine as _;
    let deployment = actual_agent_deployment("agent-real-coauth").await?;
    let station = &deployment.station;
    let coauth = &deployment.coauth;
    let controller = &deployment.controller;
    let account = &deployment.account;
    let mut agent = super::AgentRuntimeSession::establish_observed(
        station,
        super::AgentSessionIssuer::Coauth {
            base: coauth.base_url(),
            database_url: &coauth.pg.connect_url,
        },
        controller,
        account,
        "real-coauth-agent",
        super::requested_scope(&super::runtime_operations())?,
        None,
    )
    .await
    .context("real Coauth Agent pairing and session issuance")?;
    let response = agent
        .runtime
        .get("/_arkret/self/device-messages")
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status();
        let problem: arkret_wire::Problem = response.json().await?;
        anyhow::bail!(
            "real Agent session was refused: {status} {}",
            problem.detail
        );
    }
    verify_private_runtime_key(station, &coauth.pg.connect_url, &agent).await?;
    if longevity {
        super::longevity_evidence::renew_with_real_issuer(station, coauth, controller, &mut agent)
            .await?;
    }
    lifecycle_refusals(station, coauth, controller, &agent).await?;
    let issue_url = format!("{}/_arkret/gate/account/session-grants", coauth.base_url());
    let header = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("POST", &issue_url),
        &agent.runtime_key,
    )?
    .proof_jwt;
    let (protected, _) = header.rsplit_once('.').context("DPoP is not compact JWS")?;
    let corrupted = format!(
        "{protected}.{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64])
    );
    expect_issue_refusal(
        station,
        &coauth.pg.connect_url,
        &issue_url,
        agent
            .issuer_request
            .as_ref()
            .context("actual accepted issuer request")?,
        &agent.runtime_key,
        Some(&corrupted),
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
        Some(arkret_wire::ReasonCode::PROOF_INVALID),
    )
    .await
    .context("bad HTTP DPoP signature")?;
    println!(
        "[agent-session] normal_product_onboarding=1 real_issuer_grant=1 exact_replay=1 actual_station_consumer=1 native_issuer_view=1"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: "agent_session_grant_replay".to_owned(),
            assertions: 4,
        }],
    })
}

async fn verify_private_runtime_key(
    station: &ArkretServer,
    database_url: &str,
    agent: &super::AgentRuntimeSession,
) -> Result<()> {
    use arkret_deployment_contracts::agent_runtime_key::{
        AGENT_RUNTIME_KEY_PATH, AgentRuntimeKeyRequest, AgentRuntimeKeySnapshot, RuntimeKeyStatus,
    };
    let before = issuer_state(database_url).await?;
    let target = AgentRuntimeKeyRequest {
        agent_account_id: agent.agent_account.clone(),
        account_authority_id: station.service_id().clone(),
        authorization_event_id: Some(agent.key_authorization.clone()),
    };
    use crate::harness::CanonicalJsonBody as _;
    let read = |request: &AgentRuntimeKeyRequest| {
        station
            .http()
            .post(station.url(AGENT_RUNTIME_KEY_PATH))
            .canonical_json(request)
    };
    for request in [
        read(&target)?,
        read(&target)?.bearer_auth("wrong-station-channel"),
    ] {
        let status = request.send().await?.status();
        ensure!(
            status == reqwest::StatusCode::UNAUTHORIZED,
            "private Agent call without a valid channel credential returned {status}, expected 401"
        );
    }
    let foreign = "ak:did_core:web:other.example".parse::<arkret_wire::DidCoreId>()?;
    let mut wrong_authority = target.clone();
    wrong_authority.account_authority_id = foreign.clone();
    let mut wrong_station = target.clone();
    wrong_station.agent_account_id.station_id = foreign;
    let mut not_an_agent = target.clone();
    not_an_agent.agent_account_id = agent.controller_account.clone();
    let mut hidden = None;
    for other in [not_an_agent, wrong_authority, wrong_station] {
        let response = read(&other)?
            .bearer_auth(REAL_INTERNAL_SECRET)
            .send()
            .await?;
        ensure!(
            response.status() == reqwest::StatusCode::NOT_FOUND,
            "cross-station runtime authorization did not hide the account"
        );
        let body: serde_json::Value = response.json().await?;
        ensure!(
            body.get("current_key_authorization").is_none()
                && body.get("evaluated_authorization").is_none()
                && body.get("verified_birth").is_none(),
            "cross-station response disclosed Agent evidence"
        );
        let mut problem: arkret_wire::Problem = serde_json::from_value(body)?;
        problem.validate()?;
        ensure!(problem.status == 404);
        // Only the per-request identifier may differ from an absent Agent.
        problem.instance = None;
        ensure!(
            hidden.get_or_insert_with(|| problem.clone()) == &problem,
            "private Agent refusal distinguishes authority, Station or missing Agent"
        );
    }
    let snapshot: AgentRuntimeKeySnapshot = read(&target)?
        .bearer_auth(REAL_INTERNAL_SECRET)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    snapshot.validate_for_request(target.authorization_event_id.as_ref())?;
    let evaluated = snapshot
        .evaluated_authorization
        .context("missing Agent authorization")?;
    ensure!(
        snapshot.agent_account_id == agent.agent_account
            && snapshot.controller_account_id == agent.controller_account
            && snapshot.principal_control_realm_id == agent.agent_pcr
            && evaluated.status == RuntimeKeyStatus::Current
            && evaluated.verification_method.as_ref() == Some(&agent.verification_method)
            && evaluated
                .public_key
                .context("runtime key absent")?
                .key
                .as_str()
                == arkret_canonical::base64url_encode(agent.runtime_key.verifying_key().as_bytes()),
        "private runtime evidence differs from the actual issued Agent session"
    );
    ensure!(
        issuer_state(database_url).await? == before,
        "reading private Agent evidence changed the issuance ledger"
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn issue_runtime_session(
    station: &crate::harness::ArkretServer,
    base: &str,
    database_url: &str,
    agent: &arkret_wire::DidCoreId,
    authorization: &arkret_wire::EventId,
    method: &arkret_wire::DidUrl,
    key: &ed25519_dalek::SigningKey,
    operations: &[&str],
) -> Result<(
    String,
    arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
)> {
    issue_runtime_session_with_scope(
        station,
        base,
        database_url,
        agent,
        authorization,
        method,
        key,
        operations,
        arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
            realm_ids: Vec::new(),
            strand_ids: Vec::new(),
            track_names: Vec::new(),
        },
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_runtime_session_request(
    station: &crate::harness::ArkretServer,
    base: &str,
    agent: &arkret_wire::DidCoreId,
    authorization: &arkret_wire::EventId,
    method: &arkret_wire::DidUrl,
    key: &ed25519_dalek::SigningKey,
    operations: &[&str],
    scope_request: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
) -> Result<arkret_models_kernel::session_grants::AgentSessionGrantRequestBody> {
    use arkret_models_kernel::session_grants::{
        AgentSessionGrantProofInput, AgentSessionGrantSigningInput, AgentSessionGrantTarget,
        SessionGrantRequestBody,
    };
    use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let url = format!("{base}/_arkret/gate/account/session-grants");
    let binding = build_dpop_proof(&DpopProofRequest::new("POST", &url), key)?;
    let issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let unsigned = AgentSessionGrantSigningInput::new(
        arkret_wire::AccountId::new(agent.clone(), station.service_id().clone()),
        operations
            .iter()
            .map(|operation| (*operation).to_owned())
            .collect(),
        authorization.clone(),
        scope_request,
        AgentSessionGrantTarget {
            holder_jkt: binding.jkt,
            issuer_id: station.service_id().clone(),
            canonical_target_uri: url,
        },
        AgentSessionGrantProofInput {
            challenge: random_session_challenge()?,
            audience_id: station.service_id().clone(),
            issued_at,
            expires_at: issued_at + jiff::SignedDuration::from_mins(5),
            verification_method: method.clone(),
        },
    )?;
    let mut request = unsigned.attach_signature(
        arkret_wire::NonEmptyString::new("pending").map_err(anyhow::Error::msg)?,
    )?;
    let SessionGrantRequestBody::Agent(body) = &mut request else {
        unreachable!()
    };
    body.proof.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(key.sign(&body.proof.canonical_signing_bytes()?).to_bytes());
    request.validate()?;
    let SessionGrantRequestBody::Agent(body) = request else {
        unreachable!()
    };
    Ok(body)
}

/// Validate the public receipt independently of test-only issuer database observations.
fn validate_agent_issued_receipt(
    outcome: &arkret_models_kernel::session_grants::SessionGrantResponseBody,
    account: &arkret_wire::AccountId,
    requested_scope: &[String],
    held_key: &ed25519_dalek::VerifyingKey,
    now: arkret_canonical::Timestamp,
) -> Result<()> {
    let holder = arkret_models_identity::CanonicalSessionPublicJwk::new(serde_json::to_string(
        &arkret_signatures::JsonWebKey::from_ed25519_verifying_key(held_key),
    )?)?;
    outcome.validate_binding(
        &account.station_id,
        account,
        &account.station_id,
        &holder,
        now,
    )?;
    ensure!(
        outcome.device_id.is_none() && outcome.previous_session_grant_id.is_none(),
        "fresh Agent receipt contains Human Device or predecessor binding"
    );
    ensure!(
        outcome
            .granted_scope
            .iter()
            .all(|scope| requested_scope.contains(scope)),
        "Agent receipt exceeds the exact signed request scope ceiling"
    );
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "Session fixture binds the accepted Agent authority, signing key, and requested scope"
)]
pub(super) async fn issue_runtime_session_with_scope(
    station: &crate::harness::ArkretServer,
    base: &str,
    database_url: &str,
    agent: &arkret_wire::DidCoreId,
    authorization: &arkret_wire::EventId,
    method: &arkret_wire::DidUrl,
    key: &ed25519_dalek::SigningKey,
    operations: &[&str],
    scope_request: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
) -> Result<(
    String,
    arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
)> {
    let (outcome, request) = issue_runtime_session_outcome(
        station,
        base,
        database_url,
        agent,
        authorization,
        method,
        key,
        operations,
        scope_request,
    )
    .await?;
    Ok((outcome.session_grant.into_string(), request))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Session fixture binds the accepted Agent authority, signing key, and requested scope"
)]
pub(super) async fn issue_runtime_session_outcome(
    station: &crate::harness::ArkretServer,
    base: &str,
    database_url: &str,
    agent: &arkret_wire::DidCoreId,
    authorization: &arkret_wire::EventId,
    method: &arkret_wire::DidUrl,
    key: &ed25519_dalek::SigningKey,
    operations: &[&str],
    scope_request: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
) -> Result<(
    arkret_models_kernel::session_grants::SessionGrantResponseBody,
    arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
)> {
    use arkret_models_kernel::session_grants::{SessionGrantRequestBody, SessionGrantResponseBody};
    use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let url = format!("{base}/_arkret/gate/account/session-grants");
    let request = SessionGrantRequestBody::Agent(build_runtime_session_request(
        station,
        base,
        agent,
        authorization,
        method,
        key,
        operations,
        scope_request,
    )?);
    let bytes = arkret_canonical::canonical_json_bytes(&request)?;
    let http_proof = build_dpop_proof(&DpopProofRequest::new("POST", &url), key)?;
    let response = station
        .http()
        .post(&url)
        .header("DPoP", &http_proof.proof_jwt)
        .header("Content-Type", "application/json")
        .body(bytes.clone())
        .send()
        .await?;
    let status = response.status();
    let first = response.bytes().await?;
    ensure!(
        status.is_success(),
        "real Agent issue failed: {status} {}",
        String::from_utf8_lossy(&first)
    );
    let replay_proof = build_dpop_proof(&DpopProofRequest::new("POST", &url), key)?;
    let response = station
        .http()
        .post(&url)
        .header("DPoP", replay_proof.proof_jwt)
        .header("Content-Type", "application/json")
        .body(bytes.clone())
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "real Agent exact issue replay failed: {}",
        response.status()
    );
    ensure!(
        response.bytes().await? == first,
        "real issuer replay changed the recorded outcome"
    );
    let outcome: SessionGrantResponseBody = serde_json::from_slice(&first)?;
    let SessionGrantRequestBody::Agent(original) = request else {
        unreachable!()
    };
    let expected_account = arkret_wire::AccountId::new(agent.clone(), station.service_id().clone());
    validate_agent_issued_receipt(
        &outcome,
        &expected_account,
        &original.requested_scope,
        &key.verifying_key(),
        arkret_canonical::Timestamp::now(),
    )?;
    expect_issue_refusal(
        station,
        database_url,
        &url,
        &original,
        key,
        Some(&http_proof.proof_jwt),
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
        Some(arkret_wire::ReasonCode::PROOF_INVALID),
    )
    .await?;
    for (negative, expected_code, expected_reason) in [
        (
            "conflicting_intent",
            arkret_wire::ErrorCode::DUPLICATE_CONFLICT,
            None,
        ),
        (
            "bad_signature",
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            Some(arkret_wire::ReasonCode::PROOF_INVALID),
        ),
        (
            "wrong_audience",
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            Some(arkret_wire::ReasonCode::PROOF_INVALID),
        ),
        (
            "wrong_principal",
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            Some(arkret_wire::ReasonCode::PROOF_INVALID),
        ),
    ] {
        let mut body = original.clone();
        if negative != "conflicting_intent" {
            body.proof.challenge = random_session_challenge()?;
        }
        match negative {
            "conflicting_intent" => body
                .requested_scope
                .push(arkret_wire::ServiceOperationId::SELF_ACCOUNT_READ_VIEWER_V1.to_owned()),
            "wrong_audience" => body.proof.audience_id = agent.clone(),
            "wrong_principal" => {
                body.proof.verification_method =
                    arkret_wire::DidUrl::new(format!("{}#wrong-runtime", station.service_did()))
                        .map_err(anyhow::Error::msg)?
            }
            _ => {}
        }
        body.proof.request_canonical_digest = body.canonical_request_digest()?;
        body.proof.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(key.sign(&body.proof.canonical_signing_bytes()?).to_bytes());
        if negative == "bad_signature" {
            body.proof.signature =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 64]);
        }
        expect_issue_refusal(
            station,
            database_url,
            &url,
            &body,
            key,
            None,
            expected_code,
            expected_reason,
        )
        .await
        .with_context(|| format!("real Agent {negative} rejection"))?;
    }
    Ok((outcome, original))
}

pub(super) async fn issuer_state(url: &str) -> Result<serde_json::Value> {
    let url = url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let mut state = serde_json::Map::new();
        for table in ["oauth_sessions", "oauth_session_grants", "oauth_session_grant_operations", "agent_session_proof_replay"] {
            let query = format!("SELECT coalesce(jsonb_agg(v ORDER BY v::text),'[]'::jsonb) FROM (SELECT to_jsonb(r) v FROM {table} r) rows");
            state.insert(table.to_owned(), db.query_one(&query, &[])?.get(0));
        }
        Ok(serde_json::Value::Object(state))
    }).await?
}

pub(super) async fn grant_ledger(database_url: &str) -> Result<serde_json::Value> {
    let url = database_url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        Ok(db.query_one("SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.id),'[]'::jsonb) FROM oauth_session_grants r", &[])?.get(0))
    }).await?
}

async fn lifecycle_refusals(
    station: &ArkretServer,
    coauth: &crate::scenarios::_helpers::coauth_bootstrap::SpawnedCoauth,
    controller: &crate::harness::TestActorClient,
    agent: &super::AgentRuntimeSession,
) -> Result<()> {
    use arkret_wire::{ActorId, ErrorCode, EventAdmissionSubmission, ReasonCode, ScopeRef};

    use crate::harness::expect_json;
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller custody")?;
    let method = arkret_wire::DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let request = agent
        .issuer_request
        .as_ref()
        .context("actual accepted issuer request")?;
    let issue_url = format!("{}/_arkret/gate/account/session-grants", coauth.base_url());
    let pause_expected_commit_id =
        super::current_agent_status_commit_id(controller, &agent.agent_pcr).await?;
    let paused = super::sign(
        arkret_event_draft::build_agent_pause_intent(
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(agent.controller_account.clone()),
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            agent.delegation.clone(),
            pause_expected_commit_id,
            None,
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    let pause_started = std::time::Instant::now();
    expect_json(
        controller
            .post("/_arkret/self/events")
            .json(&EventAdmissionSubmission::new(paused)),
        reqwest::StatusCode::OK,
    )
    .await?;
    expect_issue_refusal(
        station,
        &coauth.pg.connect_url,
        &issue_url,
        &fresh_session_request(request, &issue_url, &agent.runtime_key)?,
        &agent.runtime_key,
        None,
        ErrorCode::ACCOUNT_STATE_BLOCKED,
        Some(ReasonCode::AGENT_PAUSED),
    )
    .await
    .context("paused Agent fresh issuance")?;
    wait_runtime_rejected(
        &agent.runtime,
        "paused actual issuer credential",
        pause_started,
    )
    .await?;
    let resume_expected_commit_id =
        super::current_agent_status_commit_id(controller, &agent.agent_pcr).await?;
    let resumed = super::sign(
        arkret_event_draft::build_agent_resume_intent(
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(agent.controller_account.clone()),
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            agent.delegation.clone(),
            resume_expected_commit_id,
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    expect_json(
        controller
            .post("/_arkret/self/events")
            .json(&EventAdmissionSubmission::new(resumed)),
        reqwest::StatusCode::OK,
    )
    .await?;
    let (resumed_grant, _) = issue_runtime_session(
        station,
        coauth.base_url(),
        &coauth.pg.connect_url,
        &agent.agent_account.principal_id,
        &agent.key_authorization,
        &agent.verification_method,
        &agent.runtime_key,
        &super::runtime_operations(),
    )
    .await
    .context("resumed Agent actual fresh issuer credential")?;
    let resumed_runtime = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        "actual-resumed-lifecycle",
        resumed_grant,
        agent.runtime_key.clone(),
    )?;
    ensure!(
        resumed_runtime
            .get("/_arkret/self/device-messages")
            .send()
            .await?
            .status()
            .is_success()
    );
    set_accountability(
        controller,
        agent,
        arkret_models_kernel::governance::accountability::AccountabilityGrantStatus::Revoked,
    )
    .await?;
    expect_issue_refusal(
        station,
        &coauth.pg.connect_url,
        &issue_url,
        &fresh_session_request(request, &issue_url, &agent.runtime_key)?,
        &agent.runtime_key,
        None,
        ErrorCode::CAPABILITY_DENIED,
        Some(ReasonCode::ACCOUNTABILITY_GRANT_MISSING),
    )
    .await
    .context("revoked accountability refuses fresh issuance")?;
    set_accountability(
        controller,
        agent,
        arkret_models_kernel::governance::accountability::AccountabilityGrantStatus::Active,
    )
    .await?;
    let deactivate_expected_commit_id =
        super::current_agent_status_commit_id(controller, &agent.agent_pcr).await?;
    let deactivated = super::sign(
        arkret_event_draft::build_agent_deactivate_intent(
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(agent.controller_account.clone()),
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            agent.delegation.clone(),
            deactivate_expected_commit_id,
            arkret_event_draft::AgentLifecycleState::Active,
            None,
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    let deactivate_started = std::time::Instant::now();
    expect_json(
        controller
            .post("/_arkret/self/events")
            .json(&EventAdmissionSubmission::new(deactivated)),
        reqwest::StatusCode::OK,
    )
    .await?;
    expect_issue_refusal(
        station,
        &coauth.pg.connect_url,
        &issue_url,
        &fresh_session_request(request, &issue_url, &agent.runtime_key)?,
        &agent.runtime_key,
        None,
        ErrorCode::ACCOUNT_STATE_BLOCKED,
        Some(ReasonCode::AGENT_DEACTIVATED),
    )
    .await
    .context("deactivated Agent fresh issuance")?;
    wait_runtime_rejected(
        &resumed_runtime,
        "deactivated actual resumed issuer credential",
        deactivate_started,
    )
    .await?;
    println!(
        "[agent-lifecycle-issuer] actual_paused_fresh_issue_refused=1 actual_issued_session_refused_within_60s=1 actual_resume_fresh_grant_consumer=1 actual_terminal_fresh_issue_refused=1 actual_resumed_grant_terminal_refused_within_60s=1"
    );
    Ok(())
}

pub(super) async fn wait_runtime_rejected(
    runtime: &crate::harness::TestActorClient,
    label: &str,
    start: std::time::Instant,
) -> Result<()> {
    loop {
        let response = runtime.get("/_arkret/self/device-messages").send().await?;
        if matches!(
            response.status(),
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN
        ) {
            ensure!(
                start.elapsed() <= Duration::from_secs(60),
                "{label} exceeded the independent freshness window"
            );
            return Ok(());
        }
        ensure!(
            response.status().is_success() && start.elapsed() < Duration::from_secs(60),
            "{label} did not fail closed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn random_session_challenge() -> Result<String> {
    use base64::Engine as _;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("OS Agent challenge generation failed: {error}"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

pub(super) fn fresh_session_request(
    original: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
    url: &str,
    key: &ed25519_dalek::SigningKey,
) -> Result<arkret_models_kernel::session_grants::AgentSessionGrantRequestBody> {
    use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let mut body = original.clone();
    let binding = build_dpop_proof(&DpopProofRequest::new("POST", url), key)?;
    body.proof.holder_jkt = binding.jkt;
    body.proof.canonical_target_uri = url.to_owned();
    body.proof.challenge = random_session_challenge()?;
    body.proof.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    body.proof.expires_at = body.proof.issued_at + jiff::SignedDuration::from_mins(5);
    body.proof.request_canonical_digest = body.canonical_request_digest()?;
    body.proof.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(key.sign(&body.proof.canonical_signing_bytes()?).to_bytes());
    body.validate()?;
    Ok(body)
}

async fn set_accountability(
    controller: &crate::harness::TestActorClient,
    agent: &super::AgentRuntimeSession,
    status: arkret_models_kernel::governance::accountability::AccountabilityGrantStatus,
) -> Result<()> {
    set_accountability_for_agent(
        controller,
        &agent.agent_account.principal_id,
        &agent.controller_account,
        status,
    )
    .await
}

pub(super) async fn set_accountability_for_agent(
    controller: &crate::harness::TestActorClient,
    agent_id: &arkret_wire::DidCoreId,
    controller_account: &arkret_wire::AccountId,
    status: arkret_models_kernel::governance::accountability::AccountabilityGrantStatus,
) -> Result<()> {
    set_accountability_with_source(controller, agent_id, controller_account, status).await?;
    Ok(())
}

pub(super) async fn set_accountability_with_source(
    controller: &crate::harness::TestActorClient,
    agent_id: &arkret_wire::DidCoreId,
    controller_account: &arkret_wire::AccountId,
    status: arkret_models_kernel::governance::accountability::AccountabilityGrantStatus,
) -> Result<arkret_wire::CommittedEventView> {
    use arkret_models_kernel::governance::accountability::{
        AccountabilityGrantPayload, AccountabilityScope, AccountabilityScopeKind,
    };
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller custody")?;
    let method = arkret_wire::DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut grant = AccountabilityGrantPayload::new(
        principal.core_id.clone(),
        agent_id.clone(),
        AccountabilityScope::Single(AccountabilityScopeKind::AgentOperator),
        created_at - jiff::SignedDuration::from_secs(1),
        None,
        arkret_wire::PayloadProof {
            verification_method: method.clone(),
            payload_digest: None,
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
        },
    );
    grant.grant_status = status;
    grant.proof.payload_digest = Some(grant.payload_digest()?);
    grant.proof.signature = Some(arkret_signatures::sign_native_ed25519(
        &principal.device_signing_key,
        &grant.canonical_proof_binding_bytes()?,
    ));
    let event = super::sign(
        arkret_event_draft::accountability_grant_intent(
            &grant,
            arkret_wire::ScopeRef::Realm {
                realm_id: principal.pcr_realm_id.clone(),
            },
            arkret_wire::ActorId::account(controller_account.clone()),
            created_at,
            None,
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    let outcome: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
        crate::harness::expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &arkret_wire::EventAdmissionSubmission::new(event.clone()),
                )?),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(
            outcome,
            arkret_wire::AuthoritySubmitResponseBody::Accepted { .. }
        ),
        "controller accountability Event was refused"
    );
    let source = controller
        .sdk()
        .committed_event_get(&event.event_id)
        .await?;
    ensure!(source.reducer_input() == Some(&event));
    source.commit().validate_content_address()?;
    Ok(source)
}

/// Validate an actual issue reply against its canonical operation binding.
/// This is evidence metadata validation, never an authorization evaluator.
pub(super) fn validate_issue_problem(problem: &arkret_wire::Problem) -> Result<()> {
    static MAPPING: std::sync::OnceLock<serde_json::Value> = std::sync::OnceLock::new();
    if MAPPING.get().is_none() {
        let path = crate::conformance::spec_artifacts_root()
            .join("registry/operations-error-mapping.json");
        let value = serde_json::from_slice(&std::fs::read(path)?)?;
        let _ = MAPPING.set(value);
    }
    let mapping = MAPPING.get().context("canonical operation error mapping")?;
    let universal_rule = mapping["rules"]["universal_codes"]
        .as_str()
        .context("canonical universal error rule")?;
    let listed = universal_rule
        .strip_prefix("Every protected operation MAY additionally return any of: ")
        .and_then(|rule| rule.split_once(". These ").map(|(codes, _)| codes))
        .context("review changed universal error rule format")?;
    let universal = listed.split(", ").collect::<Vec<_>>();
    ensure!(
        !universal.is_empty()
            && universal
                .iter()
                .all(|selector| arkret_wire::error_codes::problem_projection(selector).is_some()),
        "universal error rule must name registered codes or diagnostic reasons"
    );
    let operation = arkret_wire::ServiceOperationId::from_wire(
        "ak.gate.account.session_grant.command.issue.v1",
    )
    .context("canonical issue operation")?;
    let specific = operation.operation_specific_errors();
    let code = arkret_wire::ErrorCode::from_wire(problem.code())
        .context("registered actual error code")?;
    let reason = problem
        .extensions
        .get("reason_code")
        .map(|value| value.as_str().context("reason_code must be a string"))
        .transpose()?;
    if let Some(reason) = reason {
        ensure!(
            arkret_wire::ReasonCode::is_registered(reason),
            "actual reason_code is unregistered"
        );
        if reason == arkret_wire::ReasonCode::HUMAN_APPROVAL_REQUIRED {
            ensure!(
                problem.agent_human_approval_details()?.is_some(),
                "human approval reason requires its exact SDK error parent and closed extensions"
            );
        }
    } else {
        ensure!(
            problem.status
                == code.http_status_in(arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh),
            "actual reason-free status differs from the registered session error"
        );
    }
    ensure!(
        serde_json::to_value(problem)?["type"] == code.type_uri(),
        "actual error type URI differs from registry"
    );
    ensure!(
        universal.contains(&code.as_str())
            || universal.contains(&problem.diagnostic_code())
            || specific.iter().any(|entry| match entry {
                arkret_wire::OperationSpecificError::Code(allowed) => *allowed == code,
                arkret_wire::OperationSpecificError::Reason(allowed) =>
                    reason == Some(allowed.as_str()),
            }),
        "actual issue reply is outside its operation error binding: {}",
        code.as_str()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn send_refused_issue(
    station: &crate::harness::ArkretServer,
    url: &str,
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
    key: &ed25519_dalek::SigningKey,
    retained_http_proof: Option<&str>,
    code: &str,
    reason: Option<&str>,
) -> Result<arkret_wire::Problem> {
    use arkret_signatures::dpop::{DpopProofRequest, build_dpop_proof};
    let fresh = build_dpop_proof(&DpopProofRequest::new("POST", url), key)?;
    let response = station
        .http()
        .post(url)
        .header("DPoP", retained_http_proof.unwrap_or(&fresh.proof_jwt))
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?)
        .send()
        .await?;
    let status = response.status();
    ensure!(!status.is_success(), "negative Agent issuance was accepted");
    let problem: arkret_wire::Problem = response.json().await?;
    validate_issue_problem(&problem)?;
    ensure!(
        problem.status == status.as_u16(),
        "Problem status differs from its HTTP status"
    );
    ensure!(
        problem.code() == code,
        "Agent issue returned wrong error: {problem:?}"
    );
    if let Some(reason) = reason {
        ensure!(
            problem
                .extensions
                .get("reason_code")
                .and_then(serde_json::Value::as_str)
                == Some(reason),
            "Agent issue omitted its formal reason {reason}: {problem:?}"
        );
    }
    Ok(problem)
}

/// A temporary Station lookup failure occurs after durable reservation but
/// before proof consumption. Exact retries must keep the same budget start,
/// grant identity and intent without creating any usable session.
pub(super) async fn expect_unavailable_content_issue(
    station: &crate::harness::ArkretServer,
    database_url: &str,
    url: &str,
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
    key: &ed25519_dalek::SigningKey,
) -> Result<()> {
    let before = issuer_state(database_url).await?;
    let code = arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE;
    let reason = Some(arkret_wire::ReasonCode::SERVICE_UNAVAILABLE);
    let problem = send_refused_issue(station, url, body, key, None, code, reason).await?;
    super::issuer_outage::require_unavailable(&problem)?;
    let mut after = issuer_state(database_url).await?;
    let identity =
        arkret_canonical::sha256_digest(arkret_canonical::canonical_json_bytes(&json!({
            "proof_kind": "agent_key_proof",
            "agent_account_id": body.agent_account_id,
            "authorization_ref": body.agent_key_authorization_ref,
            "verification_method": body.proof.verification_method,
            "challenge": body.proof.challenge,
        }))?);
    let operations = after["oauth_session_grant_operations"]
        .as_array_mut()
        .context("issuer operations")?;
    let index = operations
        .iter()
        .position(|row| row["request_identity"] == identity)
        .context("issuer did not reserve the exact Agent intent")?;
    let row = operations.remove(index);
    ensure!(
        row["state"] == "reserved"
            && row["operation_kind"] == "issue"
            && row["proof_kind"] == "agent_key_proof"
            && row["reserved_grant_id"].is_string()
            && row["grant_not_before"].is_string()
            && row["grant_expires_at"].is_string()
            && row["canonical_outcome"].is_null()
            && row["result_grant_id"].is_null()
            && row["proof_authorization_checkpoint"].is_null()
            && row["proof_authorization_ref"].is_null()
            && row["affected_grant_ids"] == json!([]),
        "unavailable authority must only leave a pending, unissued reservation"
    );
    ensure!(
        before == after,
        "unavailable authority changed issuer state beyond the exact reservation"
    );
    expect_issue_refusal(station, database_url, url, body, key, None, code, reason).await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn expect_issue_refusal(
    station: &crate::harness::ArkretServer,
    database_url: &str,
    url: &str,
    body: &arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
    key: &ed25519_dalek::SigningKey,
    retained_http_proof: Option<&str>,
    code: &str,
    reason: Option<&str>,
) -> Result<()> {
    let before = issuer_state(database_url).await?;
    let problem =
        send_refused_issue(station, url, body, key, retained_http_proof, code, reason).await?;
    let after = issuer_state(database_url).await?;
    if after != before {
        let changed_tables = before
            .as_object()
            .context("issuer state object")?
            .keys()
            .filter(|table| before[*table] != after[*table])
            .cloned()
            .collect::<Vec<_>>();
        anyhow::bail!(
            "refused Agent request changed issuer session, grant, operation or proof state; tables={changed_tables:?}"
        );
    }
    println!(
        "[agent-session] refused_code={} reason={reason:?} status={} full_issuer_state_unchanged=1",
        problem.code(),
        problem.status
    );
    Ok(())
}

#[cfg(test)]
mod issued_receipt_tests {
    use super::*;

    #[test]
    fn agent_receipt_uses_independent_station_account_holder_and_signed_scope() -> Result<()> {
        use arkret_models_kernel::session_grants::SessionGrantResponseBody;
        let now =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let account = arkret_wire::AccountId::new(
            "ak:did_core:web:agent.example".parse()?,
            "ak:did_core:web:station.example".parse()?,
        );
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]);
        let holder =
            arkret_models_identity::CanonicalSessionPublicJwk::new(serde_json::to_string(
                &arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&key.verifying_key()),
            )?)?;
        let scopes = vec!["ak.event.read".to_owned()];
        let outcome = SessionGrantResponseBody {
            account_id: account.clone(),
            issuer_id: account.station_id.clone(),
            device_id: None,
            session_grant: arkret_wire::SessionGrantSecret::from_bytes([0x53; 32]),
            expires_at: now + jiff::SignedDuration::from_mins(10),
            session_grant_id: arkret_wire::SessionGrantId::new_v7_at(
                now.as_millisecond().try_into()?,
            ),
            session_public_key: holder,
            audience_id: account.station_id.clone(),
            granted_scope: scopes.clone(),
            previous_session_grant_id: None,
        };
        validate_agent_issued_receipt(&outcome, &account, &scopes, &key.verifying_key(), now)?;
        let mut changed = outcome.clone();
        changed.issuer_id = "ak:did_core:web:another-issuer.example".parse()?;
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        changed = outcome.clone();
        changed.account_id.principal_id = "ak:did_core:web:another-agent.example".parse()?;
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        changed = outcome.clone();
        changed.audience_id = "ak:did_core:web:another-station.example".parse()?;
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        let wrong_holder = ed25519_dalek::SigningKey::from_bytes(&[0x54; 32]);
        ensure!(
            validate_agent_issued_receipt(
                &outcome,
                &account,
                &scopes,
                &wrong_holder.verifying_key(),
                now
            )
            .is_err()
        );
        changed = outcome.clone();
        changed.device_id = Some("ak:device:01904100-0000-7000-8000-0000000000a1".parse()?);
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        changed = outcome.clone();
        changed.granted_scope.push("ak.message.create".to_owned());
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        changed = outcome.clone();
        changed.previous_session_grant_id = Some(outcome.session_grant_id.clone());
        ensure!(
            validate_agent_issued_receipt(&changed, &account, &scopes, &key.verifying_key(), now)
                .is_err()
        );
        ensure!(
            validate_agent_issued_receipt(
                &outcome,
                &account,
                &scopes,
                &key.verifying_key(),
                outcome.expires_at
            )
            .is_err()
        );
        Ok(())
    }
}

#[cfg(test)]
mod operation_error_tests {
    use super::*;

    fn problem(code: arkret_wire::ErrorCode, reason: Option<&str>) -> Result<arkret_wire::Problem> {
        let mut value = serde_json::to_value(
            arkret_wire::Problem::from_code(
                code.as_str(),
                "Operation error binding metadata fixture",
            )
            .with_status(
                code.http_status_in(arkret_wire::ErrorStatusContext::SessionIssuanceOrRefresh),
            ),
        )?;
        if let Some(reason) = reason {
            value["reason_code"] = serde_json::json!(reason);
            if reason == "human_approval_required" {
                value["approval_request_handle"] =
                    serde_json::json!("opaque_metadata_contract_request");
            }
        }
        Ok(serde_json::from_value(value)?)
    }

    #[test]
    fn issue_error_binding_rejects_endpoint_errors_and_wrong_status() -> Result<()> {
        use arkret_wire::ErrorCode;
        validate_issue_problem(&problem(ErrorCode::CapabilityDenied, None)?)?;
        validate_issue_problem(&problem(ErrorCode::TemporarilyUnavailable, None)?)?;
        validate_issue_problem(&problem(
            ErrorCode::ClaimRequired,
            Some("human_approval_required"),
        )?)?;
        ensure!(
            validate_issue_problem(&problem(ErrorCode::EndpointRevokedOrFenced, None)?).is_err()
        );
        ensure!(
            problem(ErrorCode::CapabilityDenied, Some("human_approval_required"))
                .and_then(|reply| validate_issue_problem(&reply))
                .is_err()
        );
        let mut wrong = problem(ErrorCode::CapabilityDenied, None)?;
        wrong.status = 503;
        ensure!(validate_issue_problem(&wrong).is_err());
        Ok(())
    }

    #[test]
    fn actual_session_policy_renderer_uses_registered_operation_errors() -> Result<()> {
        use coauth_backend::handlers::account::agents::AgentAuthRejection;
        for rejection in [
            AgentAuthRejection::PolicyViolation,
            AgentAuthRejection::PolicyUnavailable,
        ] {
            let mut reply =
                arkret_wire::Problem::from_code(rejection.code(), "Agent issuer policy rejection")
                    .with_status(rejection.http_status().as_u16());
            if let Some(reason) = rejection.reason_code() {
                reply = reply.with_extension("reason_code", serde_json::json!(reason));
            }
            validate_issue_problem(&reply)?;
        }
        Ok(())
    }
}
