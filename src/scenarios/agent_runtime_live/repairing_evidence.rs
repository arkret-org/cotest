//! Direct key replacement claims, exact authorization dots and superseded sessions.

use arkret_models_collaboration::agent_operations::{
    AgentControllerView, AgentGetResponseBody, AgentLifecycleState,
};
use arkret_models_collaboration::events_payloads::agent::AgentKeySupersession;
use serde_json::Value;

use super::*;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

async fn authority_facts(url: &str) -> Result<Value> {
    let snapshot = acceptance_rows_with_agent_stores(url, true).await?;
    let mut facts = serde_json::Map::new();
    for table in [
        "canonical_events",
        "stream_commits",
        "agent_status_current_states",
        "agent_key_current_states",
        "capability_grant_current_states",
    ] {
        facts.insert(
            table.to_owned(),
            snapshot
                .get(table)
                .with_context(|| format!("authority snapshot has no {table}"))?
                .clone(),
        );
    }
    Ok(Value::Object(facts))
}

async fn view(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
) -> Result<AgentControllerView> {
    let response: AgentGetResponseBody = serde_json::from_value(
        expect_json(
            controller.get(&format!(
                "/_arkret/self/agents/{}",
                agent.agent_account.principal_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AgentGetResponseBody::Controller(ctrl_view) = response else {
        bail!("expected controller Agent projection");
    };
    Ok(*ctrl_view)
}

fn supersedes_request(
    material: &pairing_expiry_evidence::ReplacementMaterial,
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    supersedes: Vec<AgentKeySupersession>,
) -> Result<arkret_wire::EventAdmissionSubmission> {
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let mut payload = AgentKeyAuthorizePayload::try_from(&material.submission.event)?;
    payload.supersedes = if supersedes.is_empty() {
        Default::default()
    } else {
        supersedes.into()
    };
    let event = sign(
        arkret_event_draft::build_agent_key_authorize_intent(
            &payload,
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(agent.controller_account.clone()),
            agent.delegation.clone(),
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?;
    Ok(
        arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
            event,
            material.claim.clone(),
        ),
    )
}

async fn refused_supersedes(
    controller: &TestActorClient,
    url: &str,
    submission: &arkret_wire::EventAdmissionSubmission,
    label: &str,
) -> Result<()> {
    let before = acceptance_rows_with_agent_stores(url, true).await?;
    let response = controller
        .post("/_arkret/self/events")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(submission)?)
        .send()
        .await?;
    ensure!(
        response.status().is_client_error(),
        "{label} supersedes was not rejected: {}",
        response.status()
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        acceptance_rows_with_agent_stores(url, true).await? == before,
        "{label} supersedes refusal changed full accepted/Agent state"
    );
    let conn_url = url.to_owned();
    let event_id = submission.event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&conn_url, postgres::NoTls)?;
        let count: i64 = db
            .query_one(
                "SELECT count(*) FROM audit_logs WHERE action='ak.agent.key.authorize' AND outcome='accepted' AND payload->>'event_id'=$1",
                &[&event_id],
            )?
            .get(0);
        ensure!(count == 0, "refused replacement left an accepted reducer audit");
        Ok(())
    })
    .await??;
    println!(
        "[agent-repairing] rejected_supersedes={label}:{} full_business_footprint_unchanged=1",
        problem.code()
    );
    Ok(())
}

pub(super) async fn lifecycle(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    action: &str,
) -> Result<()> {
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let actor = ActorId::account(agent.agent_account.clone());
    let executor = ActorId::account(agent.controller_account.clone());
    let scope = ScopeRef::Realm {
        realm_id: agent.agent_pcr.clone(),
    };
    let intent = match action {
        "pause" => arkret_event_draft::build_agent_pause_intent(
            actor,
            executor,
            scope,
            agent.delegation.clone(),
            None,
            arkret_canonical::Timestamp::now(),
        )?,
        "resume" => arkret_event_draft::build_agent_resume_intent(
            actor,
            executor,
            scope,
            agent.delegation.clone(),
            arkret_canonical::Timestamp::now(),
        )?,
        "deactivate" => arkret_event_draft::build_agent_deactivate_intent(
            actor,
            executor,
            scope,
            agent.delegation.clone(),
            arkret_event_draft::AgentLifecycleState::Active,
            None,
            arkret_canonical::Timestamp::now(),
        )?,
        _ => bail!("unsupported lifecycle action"),
    };
    let submission = arkret_wire::EventAdmissionSubmission::new(sign(
        intent.author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )?);
    let url = "/_arkret/self/events";
    let bytes = arkret_canonical::canonical_json_bytes(&submission)?;
    expect_json(
        controller
            .post(url)
            .header("Content-Type", "application/json")
            .body(bytes),
        StatusCode::OK,
    )
    .await?;
    Ok(())
}

pub async fn run_agent_repairing_production() -> Result<crate::conformance::SuiteExecutionResult> {
    let name = "agent-repairing-production";
    let home = crate::harness::deployment::actual_agent_deployment(name).await?;
    let station = &home.station;
    let coauth = &home.coauth;
    let database_url = station
        .owned_database_url()
        .context("real PostgreSQL required")?
        .to_owned();
    let controller = &home.controller;
    let account = &home.account;
    let scope = requested_scope(&runtime_operations())?;
    let agent = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_direct_observed(
            station,
            AgentSessionIssuer::Coauth {
                base: coauth.base_url(),
                database_url: &coauth.pg.connect_url,
            },
            controller,
            account,
            "repairing-agent",
            scope,
        )
    })
    .await?;
    lifecycle(&controller, &agent, "pause").await?;
    let paused = authority_facts(&database_url).await?;
    let _first =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    ensure!(
        authority_facts(&database_url).await? == paused,
        "paused claim preparation changed lifecycle, keys, grants or accepted Events"
    );
    lifecycle(&controller, &agent, "resume").await?;
    let active = authority_facts(&database_url).await?;
    let pending =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    let wait = std::time::Duration::try_from(
        pending
            .claim
            .proof_of_possession
            .expires_at
            .duration_since(arkret_canonical::Timestamp::now()),
    )
    .unwrap_or_default();
    ensure!(wait <= Duration::from_secs(9), "unexpected long claim TTL");
    tokio::time::sleep(wait + Duration::from_millis(50)).await;
    let after_expiry = view(&controller, &agent).await?;
    ensure!(
        after_expiry.agent.lifecycle == AgentLifecycleState::Active
            && after_expiry.agent.readiness.blockers.is_empty()
            && after_expiry
                .key_state
                .active_authorizations
                .iter()
                .any(|dot| dot.authorized_event_ref == agent.key_authorization),
        "unused claim expiry removed a current key or yielded a readiness blocker"
    );
    ensure!(
        authority_facts(&database_url).await? == active,
        "unused claim expiry changed accepted authority"
    );
    ensure!(
        agent
            .runtime
            .get("/_arkret/self/device-messages")
            .send()
            .await?
            .status()
            == StatusCode::OK,
        "unused claim expiry invalidated the old session"
    );

    let replacement =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    let original = AgentKeyAuthorizePayload::try_from(&replacement.submission.event)?
        .supersedes
        .into_value();
    let wrong_ref = controller
        .principal
        .as_ref()
        .context("controller")?
        .founding_authorize_event_id
        .clone();
    let mut extra = original.clone();
    extra.push(AgentKeySupersession {
        key_id: NonEmptyString::new("unknown-runtime-key").map_err(anyhow::Error::msg)?,
        authorized_event_ref: wrong_ref.clone(),
    });
    let mut wrong = original.clone();
    wrong[0].authorized_event_ref = wrong_ref;
    for (label, set) in [
        ("partial", Vec::new()),
        ("extra", extra),
        ("wrong_authorized_event_ref", wrong),
    ] {
        let invalid = supersedes_request(&replacement, &controller, &agent, set)?;
        refused_supersedes(&controller, &database_url, &invalid, label).await?;
    }
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &replacement.submission,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("replacement ak.agent.key.authorize was not accepted: {outcome:?}");
    };
    let authorize_event_ref = commit.event_ref;
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &replacement.submission,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        commit: replay_commit,
        ..
    } = replay
    else {
        bail!("exact replacement retry was not accepted: {replay:?}");
    };
    ensure!(
        replay_commit.event_ref == authorize_event_ref,
        "exact replacement retry did not recover the same committed authorization"
    );
    let replaced = view(&controller, &agent).await?;
    let dots = &replaced.key_state.active_authorizations;
    ensure!(
        dots.len() == 1
            && dots[0].authorized_event_ref == authorize_event_ref
            && dots[0].verification_method == replacement.verification_method,
        "replacement did not atomically replace the exact old dot"
    );
    let conn_url = database_url.clone();
    let superseded = serde_json::to_value(&original)?;
    let replacement_ref = authorize_event_ref.to_string();
    let expected_agent = agent.agent_account.principal_id.to_string();
    let expected_realm = agent.agent_pcr.to_string();
    let expected_executor =
        serde_json::to_value(ActorId::account(agent.controller_account.clone()))?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&conn_url, postgres::NoTls)?;
        let rows = db.query(
            "SELECT payload FROM audit_logs WHERE action='ak.agent.key.authorize' AND outcome='accepted' AND payload->>'event_id'=$1",
            &[&replacement_ref],
        )?;
        let committed: Value = db
            .query_one(
                "SELECT c.commit_json FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1",
                &[&replacement_ref],
            )?
            .get(0);
        let commit: arkret_wire::StreamCommit = serde_json::from_value(committed)?;
        ensure!(
            rows.len() == 1
                && rows.iter().any(|row| {
                    let value: Value = row.get(0);
                    value.get("supersedes") == Some(&superseded)
                        && value.get("commit_id")
                            == Some(&serde_json::to_value(&commit.commit_id).expect("typed commit id"))
                        && value.get("agent_id").and_then(Value::as_str)
                            == Some(expected_agent.as_str())
                        && value.get("realm_id").and_then(Value::as_str)
                            == Some(expected_realm.as_str())
                        && value.get("executed_by") == Some(&expected_executor)
                        && value.get("reason_code").and_then(Value::as_str)
                            == Some(arkret_wire::ReasonCode::SUPERSEDED)
                }),
            "replacement lacks its unique exact-set superseded reducer audit"
        );
        Ok(())
    })
    .await??;
    let payload = AgentKeyAuthorizePayload::try_from(&replacement.submission.event)?;
    let (outcome, request) = coauth_session_evidence::issue_runtime_session_outcome(
        station,
        coauth.base_url(),
        &coauth.pg.connect_url,
        &agent.agent_account.principal_id,
        &authorize_event_ref,
        &payload.verification_method,
        &replacement.key,
        &runtime_operations(),
        arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
            realm_ids: Vec::new(),
            strand_ids: Vec::new(),
            track_names: Vec::new(),
        },
    )
    .await?;
    let current = station
        .client_with_issued_agent_session(
            agent.agent_did.as_str(),
            "replacement-runtime",
            replacement.key.clone(),
            coauth.base_url(),
            request,
            outcome,
        )
        .await?;
    ensure!(
        current
            .get("/_arkret/self/device-messages")
            .send()
            .await?
            .status()
            == StatusCode::OK,
        "replacement runtime cannot use its accepted key"
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let response = agent
            .runtime
            .get("/_arkret/self/device-messages")
            .send()
            .await?;
        if !response.status().is_success() {
            ensure!(
                matches!(
                    response.status(),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ),
                "old runtime failed for a non-authorization reason: {}",
                response.status()
            );
            let problem: arkret_wire::Problem = response.json().await?;
            println!(
                "[agent-repairing] superseded_session_status={} code={} freshness_max_seconds=60",
                problem.status,
                problem.code()
            );
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "superseded runtime session exceeded the 60s refusal window"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stale =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    // The fixture now reads the current exact set when preparing a fresh
    // candidate. Reuse the superseded original dots explicitly, while keeping
    // the fresh candidate proof and current CAS coordinate.
    let stale_request = supersedes_request(&stale, controller, &agent, original.clone())?;
    refused_supersedes(&controller, &database_url, &stale_request, "stale").await?;
    lifecycle(&controller, &agent, "deactivate").await?;
    let deactivated =
        pairing_expiry_evidence::replacement_material(station, &controller, &account, &agent)
            .await?;
    let before = acceptance_rows_with_agent_stores(&database_url, true).await?;
    let response = controller
        .post("/_arkret/self/events")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &deactivated.submission,
        )?)
        .send()
        .await?;
    ensure!(
        !response.status().is_success(),
        "deactivated Agent admitted a key authorization"
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem
            .extensions
            .get("reason_code")
            .and_then(Value::as_str)
            == Some(arkret_wire::ReasonCode::AGENT_DEACTIVATED),
        "deactivated key authorization omitted its formal reason: {problem:?}"
    );
    ensure!(
        acceptance_rows_with_agent_stores(&database_url, true).await? == before,
        "deactivated key authorization changed full state"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: "agent_repairing_supersede".to_owned(),
            assertions: 8,
        }],
    })
}
