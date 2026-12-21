//! Direct Agent runtime key claim failure classifications on accepted controller authority.
use arkret_models_collaboration::agent_operations::AgentGetResponseBody;
use arkret_models_collaboration::events_payloads::agent::AgentKeySupersession;

use super::*;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

async fn replacement(
    station: &ArkretServer,
    controller: &TestActorClient,
    account: &AccountId,
    agent: &AgentRuntimeSession,
) -> Result<(
    arkret_wire::EventAdmissionSubmission,
    arkret_canonical::Timestamp,
)> {
    let material = replacement_material(station, controller, account, agent).await?;
    Ok((
        material.submission,
        material.claim.proof_of_possession.expires_at,
    ))
}

pub(super) struct ReplacementMaterial {
    pub(super) endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    pub(super) submission: arkret_wire::EventAdmissionSubmission,
    pub(super) claim: arkret_wire::AgentRuntimeKeyClaim,
    pub(super) verification_method: DidUrl,
    pub(super) key: SigningKey,
}

pub(super) async fn replacement_material(
    station: &ArkretServer,
    controller: &TestActorClient,
    account: &AccountId,
    agent: &AgentRuntimeSession,
) -> Result<ReplacementMaterial> {
    replacement_material_with_ttl(station, controller, account, agent, 8000).await
}

pub(super) async fn replacement_material_with_ttl(
    station: &ArkretServer,
    controller: &TestActorClient,
    account: &AccountId,
    agent: &AgentRuntimeSession,
    claim_ttl_ms: u64,
) -> Result<ReplacementMaterial> {
    replacement_material_with_scope(station, controller, account, agent, claim_ttl_ms, None).await
}

pub(super) async fn replacement_material_with_scope(
    station: &ArkretServer,
    controller: &TestActorClient,
    account: &AccountId,
    agent: &AgentRuntimeSession,
    claim_ttl_ms: u64,
    scope: Option<AgentKeyScope>,
) -> Result<ReplacementMaterial> {
    let view: AgentGetResponseBody = serde_json::from_value(
        expect_json(
            controller.get(&format!(
                "/_arkret/self/agents/{}",
                agent.agent_account.principal_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AgentGetResponseBody::Controller(ctrl_view) = view else {
        bail!("expected controller Agent projection");
    };
    ctrl_view.key_state.validate_signer_evidence_delivery()?;
    ensure!(
        &account.station_id == station.service_id()
            && agent.agent_account.station_id == account.station_id
            && &agent.controller_account == account
            && &ctrl_view.key_state.controller_account_id == account
            && ctrl_view.key_state.agent_id == agent.agent_account.principal_id
            && ctrl_view.key_state.principal_control_realm_id == agent.agent_pcr,
        "replacement differs from the Agent's verified account and PCR"
    );
    let method = DidUrl::new(format!(
        "{}#runtime-replace-{}",
        agent.agent_did.as_str(),
        unique_uuid7()
    ))
    .map_err(anyhow::Error::msg)?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|error| anyhow::anyhow!("runtime key entropy: {error}"))?;
    let key = SigningKey::from_bytes(&seed);
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let claim_expires_at =
        now + jiff::SignedDuration::from_millis(i64::try_from(claim_ttl_ms).unwrap_or(8000));
    let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
        &key,
        agent.agent_account.clone(),
        account.clone(),
        agent.agent_pcr.clone(),
        None,
        now,
        claim_expires_at,
    )?;
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    let controller_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let accepted = controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let original = accepted
        .reducer_input()
        .context("accepted original key authorization")?;
    let mut authorization: AgentKeyAuthorizePayload = AgentKeyAuthorizePayload::try_from(original)?;
    if let Some(scope) = scope {
        authorization.agent_key_scope = scope;
    }
    let supersedes: Vec<_> = ctrl_view
        .key_state
        .active_authorizations
        .iter()
        .map(|dot| AgentKeySupersession {
            key_id: dot.key_id.clone(),
            authorized_event_ref: dot.authorized_event_ref.clone(),
        })
        .collect();
    authorization.supersedes = if supersedes.is_empty() {
        Default::default()
    } else {
        supersedes.into()
    };
    authorization.key_id = NonEmptyString::new(
        method
            .as_str()
            .split_once('#')
            .context("replacement key fragment")?
            .1,
    )
    .map_err(anyhow::Error::msg)?;
    authorization.verification_method = method.clone();
    authorization.public_key = arkret_models_collaboration::agent_scope::AgentRuntimePublicKey {
        kty: NonEmptyString::new("OKP").map_err(anyhow::Error::msg)?,
        verification_method: method.clone(),
        algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
        key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            key.verifying_key().as_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
    };
    authorization.issued_at = now;
    authorization.expected_control_commit_id = ctrl_view.key_state.control_commit_id;
    let endpoint_bundle = certify_runtime(controller, account, &mut authorization, |exchange| {
        runtime_proof(exchange, &key)
    })
    .await?;
    let event = sign(
        arkret_event_draft::build_agent_key_authorize_intent(
            &authorization,
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(account.clone()),
            agent.delegation.clone(),
            now,
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &controller_method,
        principal.device_signing_key.to_bytes(),
    )?;
    Ok(ReplacementMaterial {
        endpoint_bundle,
        submission: arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
            event,
            claim.clone(),
        ),
        claim,
        verification_method: method,
        key,
    })
}

async fn refusal(
    controller: &TestActorClient,
    url: &str,
    submission: &arkret_wire::EventAdmissionSubmission,
    expected: &str,
    code: &str,
    expected_reason: Option<&str>,
) -> Result<(String, bool)> {
    let before = acceptance_rows_with_agent_stores(url, true).await?;
    let response = controller
        .post("/_arkret/self/events")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(submission)?)
        .send()
        .await?;
    ensure!(!response.status().is_success(), "{expected} was admitted");
    let status = response.status();
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem.status == status.as_u16(),
        "registered Problem status"
    );
    let value = serde_json::to_value(&problem)?;
    ensure!(
        acceptance_rows_with_agent_stores(url, true).await? == before,
        "{expected} refusal changed accepted/Agent state"
    );
    let reason = value.get("reason_code").and_then(serde_json::Value::as_str);
    let matched = reason == expected_reason && problem.code() == code;
    println!(
        "[agent-pairing] case={expected} code={} actual_reason={reason:?} full_business_footprint_unchanged=1",
        problem.code()
    );
    Ok((expected.to_owned(), matched))
}

pub async fn run_agent_pairing_expiry_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    let name = "agent-pairing-classification-production";
    let database = database(name)?.context("real PostgreSQL required")?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let group = TestServerGroup::try_multi_external_with_node_envs(
        name,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    .context("actual Station process required")?;
    let station = group.server(0);
    let (controller, account) =
        standard_client(station, &coauth, "pairing-controller", CONTROLLER_DEVICE).await?;
    let agent = AgentRuntimeSession::establish(
        station,
        &coauth,
        &controller,
        &account,
        "pairing-reason-agent",
    )
    .await?;
    let (submission, expires) = replacement(station, &controller, &account, &agent).await?;
    let claim = submission
        .agent_runtime_key_claim
        .as_deref()
        .context("fresh replacement proof")?;
    arkret_signatures::agent::verify_agent_runtime_key_claim(
        claim,
        arkret_canonical::Timestamp::now(),
    )?;
    let mut observations = Vec::new();
    let mut invalid = submission.clone();
    let proof = invalid
        .event
        .producer_proof
        .as_mut()
        .context("controller producer proof")?;
    let mut raw = arkret_canonical::base64url_decode(proof.ed25519_signature()?)?;
    raw[0] ^= 1;
    proof.signature = Some(arkret_canonical::base64url_encode(raw));
    observations.push(
        refusal(
            &controller,
            &database.connect_url,
            &invalid,
            "tampered_event_signature",
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            None,
        )
        .await?,
    );
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    let controller_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let mut mismatch = submission.clone();
    let mut payload: AgentKeyAuthorizePayload =
        AgentKeyAuthorizePayload::try_from(&submission.event)?;
    payload.verification_method = controller_method.clone();
    payload.public_key.verification_method = controller_method.clone();
    let mut raw = arkret_wire::test_support::raw_event_for_actor_at(
        arkret_wire::EventKind::AgentKeyAuthorize.as_str(),
        ScopeRef::Realm {
            realm_id: agent.agent_pcr.clone(),
        },
        ActorId::account(agent.agent_account.clone()),
        serde_json::to_value(payload)?,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )?;
    raw.executed_by = Some(ActorId::account(account.clone()));
    raw.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(agent.delegation.as_str())
            .map_err(anyhow::Error::msg)?,
    );
    mismatch.event = sign(
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            raw,
            arkret_canonical::DigestSuite::Sha256,
        )?,
        &controller_method,
        principal.device_signing_key.to_bytes(),
    )?;
    observations.push(
        refusal(
            &controller,
            &database.connect_url,
            &mismatch,
            "foreign_agent_method",
            arkret_wire::ErrorCode::SCHEMA_VIOLATION,
            None,
        )
        .await?,
    );
    let wait = std::time::Duration::try_from(expires - arkret_canonical::Timestamp::now())
        .unwrap_or_default()
        + Duration::from_millis(50);
    ensure!(wait <= Duration::from_secs(9));
    tokio::time::sleep(wait).await;
    ensure!(
        arkret_signatures::agent::verify_agent_runtime_key_claim(
            claim,
            arkret_canonical::Timestamp::now()
        )
        .is_err(),
        "expired runtime proof remained usable"
    );
    observations.push(
        refusal(
            &controller,
            &database.connect_url,
            &submission,
            "expired_runtime_proof",
            arkret_wire::ErrorCode::SIGNATURE_INVALID,
            None,
        )
        .await?,
    );
    let event = sign(
        arkret_event_draft::build_agent_deactivate_intent(
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(account.clone()),
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            agent.delegation.clone(),
            arkret_event_draft::AgentLifecycleState::Active,
            None,
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &controller_method,
        principal.device_signing_key.to_bytes(),
    )?;
    expect_json(
        controller
            .post("/_arkret/self/events")
            .json(&arkret_wire::EventAdmissionSubmission::new(event)),
        StatusCode::OK,
    )
    .await?;
    let deactivated_material = replacement_material(station, &controller, &account, &agent).await?;
    observations.push(
        refusal(
            &controller,
            &database.connect_url,
            &deactivated_material.submission,
            "agent_deactivated",
            arkret_wire::ErrorCode::FAILED_PRECONDITION,
            Some("agent_deactivated"),
        )
        .await?,
    );
    let missing = observations
        .iter()
        .filter(|(_, passed)| !passed)
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    ensure!(
        missing.is_empty(),
        "actual claim failure classifications missing {missing:?}"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: "agent_pairing_expiry".into(),
            assertions: 9,
        }],
    })
}
