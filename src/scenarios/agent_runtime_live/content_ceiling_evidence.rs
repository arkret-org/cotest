//! Accepted runtime key ceilings, replacement and explicit reissuance.

use super::*;
use crate::harness::CanonicalJsonBody;

pub const REVIEWED_CEILING_CONTENT_CASES: [&str; 2] =
    ["key_omits_content", "holder_authorization_replaced"];

pub async fn run_agent_content_ceiling_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    let fixture = crate::conformance::load_fixture_value("agent-vectors-fixture.json")?;
    let contract = &fixture["session_content_authority_contract"];
    ensure!(
        arkret_canonical::sha256_hex(arkret_canonical::canonical_json_bytes(
            &contract["defaults"]
        )?) == "81740f063d43f55975172f774f0f49511ac901797aca49c8b534cfdc513038d9"
    );
    for (name, input) in [
        ("key_omits_content", json!({"key_allows":false})),
        (
            "holder_authorization_replaced",
            json!({"holder_current":false}),
        ),
    ] {
        let case = contract["cases"]
            .as_array()
            .context("content cases")?
            .iter()
            .find(|case| case["name"] == name)
            .context("ceiling case")?;
        ensure!(
            case["input"] == input && case["expected"] == "deny",
            "review changed ceiling obligation: {name}"
        );
    }
    let scene = content_grant_evidence::GrantFixture::establish().await?;
    let deployment = &scene.deployment;
    let station = &deployment.station;
    let controller = &deployment.controller;
    let agent = &scene.agent;
    let (before, claims) = scene.issue().await?;
    ensure!(claims.scopes.iter().any(|action| action == "ak.event.read"));
    scene.read_exact(&before).await?;
    let original = controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let original = AgentKeyAuthorizePayload::try_from(
        original.reducer_input().context("accepted content key")?,
    )?;
    ensure!(
        original
            .agent_key_scope
            .actions
            .iter()
            .any(|action| action == "ak.event.read")
    );
    let mut service_scope = original.agent_key_scope.clone();
    service_scope
        .actions
        .retain(|action| ServiceOperationId::from_wire(action).is_some());
    ensure!(
        !service_scope
            .actions
            .iter()
            .any(|action| action == "ak.event.read")
    );
    let service_actions = service_scope
        .actions
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let replacement = pairing_expiry_evidence::replacement_material_with_scope(
        station,
        controller,
        &deployment.account,
        agent,
        60_000,
        Some(service_scope.clone()),
    )
    .await?;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&replacement.submission)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("replacement ak.agent.key.authorize was not accepted: {outcome:?}");
    };
    let authorize_event_ref = commit.event_ref;
    coauth_session_evidence::assert_native_authorization_not_mirrored(
        &deployment.coauth.pg.connect_url,
        &authorize_event_ref,
    )
    .await?;
    let method = &replacement.verification_method;
    let view: arkret_models_collaboration::agent_operations::AgentGetResponseBody =
        serde_json::from_value(
            expect_json(
                controller.get(&format!(
                    "/_arkret/self/agents/{}",
                    agent.agent_account.principal_id
                )),
                StatusCode::OK,
            )
            .await?,
        )?;
    let arkret_models_collaboration::agent_operations::AgentGetResponseBody::Controller(ctrl_view) =
        view
    else {
        bail!("expected controller Agent projection");
    };
    let dots = &ctrl_view.key_state.active_authorizations;
    ensure!(
        ctrl_view
            .key_state
            .requested_scope
            .actions
            .iter()
            .any(|action| action == "ak.event.read")
    );
    ensure!(
        dots.len() == 1
            && dots[0].authorized_event_ref == authorize_event_ref
            && &dots[0].verification_method == method
    );
    let accepted = controller
        .sdk()
        .committed_event_get(&authorize_event_ref)
        .await?;
    let accepted = AgentKeyAuthorizePayload::try_from(
        accepted.reducer_input().context("replacement original")?,
    )?;
    ensure!(
        serde_json::to_value(&accepted.agent_key_scope)? == serde_json::to_value(&service_scope)?
    );
    ensure!(
        accepted.supersedes.len() == 1
            && accepted.supersedes[0].authorized_event_ref == agent.key_authorization
    );
    let (credential, _) = coauth_session_evidence::issue_runtime_session(
        station,
        deployment.coauth.base_url(),
        &deployment.coauth.pg.connect_url,
        &agent.agent_account.principal_id,
        &authorize_event_ref,
        method,
        &replacement.key,
        &service_actions,
    )
    .await?;
    let new_claims = content_session_evidence::observed_issued_metadata(
        &deployment.coauth.pg.connect_url,
        &credential,
    )
    .await?;
    ensure!(
        !new_claims
            .scopes
            .iter()
            .any(|action| action == "ak.event.read")
    );
    let current = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        accepted.key_id.as_str(),
        credential,
        replacement.key.clone(),
    )?;
    expect_json(current.get("/_arkret/self/device-messages"), StatusCode::OK).await?;
    let actions = scene
        .operations
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let issue_url = format!(
        "{}/_arkret/gate/account/session-grants",
        deployment.coauth.base_url()
    );
    let missing_key = coauth_session_evidence::build_runtime_session_request(
        station,
        deployment.coauth.base_url(),
        &agent.agent_account.principal_id,
        &authorize_event_ref,
        method,
        &replacement.key,
        &actions,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        station,
        &deployment.coauth.pg.connect_url,
        &issue_url,
        &missing_key,
        &replacement.key,
        None,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
        None,
    )
    .await?;
    let replaced_holder = coauth_session_evidence::build_runtime_session_request(
        station,
        deployment.coauth.base_url(),
        &agent.agent_account.principal_id,
        &agent.key_authorization,
        &agent.verification_method,
        &agent.runtime_key,
        &actions,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        station,
        &deployment.coauth.pg.connect_url,
        &issue_url,
        &replaced_holder,
        &agent.runtime_key,
        None,
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
        Some(arkret_wire::ReasonCode::PROOF_INVALID),
    )
    .await?;
    scene.read_exact(controller).await?;
    println!(
        "[agent-content-ceiling] accepted_content_key_positive=1 original_content_full=1 signed_key_supersedes_exact_dot=1 current_service_holder_works=1 key_missing_content_issue_denied=1 old_holder_fresh_issue_denied=1 no_op_issuer_ledger=1"
    );

    // The second Agent is born without content actions. The initial key and
    // session remain service-only until the controller authorizes a new key.

    let second = AgentRuntimeSession::establish_observed(
        station,
        AgentSessionIssuer::Coauth {
            base: deployment.coauth.base_url(),
            database_url: &deployment.coauth.pg.connect_url,
        },
        controller,
        &deployment.account,
        "service-only-birth",
        service_scope.clone(),
        None,
    )
    .await?;
    let mut join = MembershipPayload::join(
        scene.realm.clone(),
        ActorId::account(second.agent_account.clone()),
        "service-only Agent joins before a new authorization",
    );
    join.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: deployment.account.clone(),
        controller_membership_generation_ref: scene.generation.clone(),
        controller_terminal_event_ref: None,
    });
    let joined: AuthoritySubmitResponseBody = serde_json::from_value(
        controller
            .submit_event(scene.realm.as_str(), "ak.member.state", join.to_value()?)
            .await?,
    )?;
    ensure!(matches!(
        joined,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            ..
        }
    ));
    let second_id = &second.agent_account.principal_id;
    let initial = controller.sdk().agent_get(second_id.as_str()).await?;
    ensure!(
        initial
            .key_state
            .context("service-only birth")?
            .requested_scope
            == service_scope
    );
    let interaction: AuthoritySubmitResponseBody = serde_json::from_value(
        controller.submit_event(scene.realm.as_str(), "ak.agent.interaction.set", serde_json::to_value(
            arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
                agent_account_id: second.agent_account.clone(),
                interaction_mode: arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
                expected_commit_id: None,
            })?).await?,
    )?;
    ensure!(matches!(
        interaction,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            ..
        }
    ));
    // Use a fresh post-join original. The first Agent's message may be below
    // this member's history floor.
    let message = controller
        .author_event(
            scene.realm.as_str(),
            "ak.message.create",
            json!({
                "strand_id":scene.a,"track_name":"discussion",
                "content":{"kind":"ak.content.text","body":"Post-join authorization control"}
            }),
        )
        .await?;
    let message_result: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&arkret_wire::EventAdmissionSubmission::new(message.clone()))?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(message_result, AuthoritySubmitResponseBody::Accepted{status:AuthorityCommitStatus::Committed,commit} if commit.event_ref == message.event_id)
    );
    let read_path = format!("/_arkret/self/committed-events/{}", message.event_id);
    ensure!(
        controller
            .sdk()
            .committed_event_get(&message.event_id)
            .await?
            .reducer_input()
            == Some(&message)
    );
    let request = coauth_session_evidence::build_runtime_session_request(
        station,
        deployment.coauth.base_url(),
        &second.agent_account.principal_id,
        &second.key_authorization,
        &second.verification_method,
        &second.runtime_key,
        &actions,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        station,
        &deployment.coauth.pg.connect_url,
        &issue_url,
        &request,
        &second.runtime_key,
        None,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
        None,
    )
    .await?;
    expect_json(
        second.runtime.get("/_arkret/self/device-messages"),
        StatusCode::OK,
    )
    .await?;
    let denied = second.runtime.get(&read_path).send().await?;
    ensure!(denied.status() == StatusCode::FORBIDDEN);
    let problem: arkret_wire::Problem = denied.json().await?;
    ensure!(problem.code() == arkret_wire::ErrorCode::CAPABILITY_DENIED);

    let mut wider = service_scope.clone();
    wider.actions.push("ak.event.read".to_owned());
    let expanded = pairing_expiry_evidence::replacement_material_with_scope(
        station,
        controller,
        &deployment.account,
        &second,
        60_000,
        Some(wider.clone()),
    )
    .await?;
    let submitted_id = &expanded.submission.event.event_id;
    let started = Instant::now();
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&expanded.submission)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(outcome,AuthoritySubmitResponseBody::Accepted{status:AuthorityCommitStatus::Committed,commit} if &commit.event_ref == submitted_id)
    );
    let state = controller
        .sdk()
        .agent_get(second_id.as_str())
        .await?
        .key_state
        .context("expanded current key")?;
    ensure!(
        state.requested_scope == service_scope
            && state.active_authorizations.len() == 1
            && &state.active_authorizations[0].authorized_event_ref == submitted_id
            && state.active_authorizations[0].verification_method == expanded.verification_method
    );
    let arkret_wire::CommittedEventView::Full(full) =
        controller.sdk().committed_event_get(submitted_id).await?
    else {
        bail!("expanded authorization was withheld");
    };
    pcr_originals::verify_control(
        &full,
        &second,
        &controller
            .principal
            .as_ref()
            .context("controller")?
            .device_signing_key
            .verifying_key(),
    )?;
    ensure!(full.event == expanded.submission.event);
    let actual = AgentKeyAuthorizePayload::try_from(&full.event)?;
    ensure!(
        actual.agent_key_scope == wider
            && actual.supersedes.len() == 1
            && actual.supersedes[0].authorized_event_ref == second.key_authorization
    );
    coauth_session_evidence::assert_native_authorization_not_mirrored(
        &deployment.coauth.pg.connect_url,
        submitted_id,
    )
    .await?;
    let read_actions = wider.actions.iter().map(String::as_str).collect::<Vec<_>>();
    let (credential, issued_request) = coauth_session_evidence::issue_runtime_session_with_scope(
        station,
        deployment.coauth.base_url(),
        &deployment.coauth.pg.connect_url,
        second_id,
        submitted_id,
        &expanded.verification_method,
        &expanded.key,
        &read_actions,
        scene.selectors(),
    )
    .await?;
    let serialized = serde_json::to_string(&issued_request)?;
    ensure!(
        !serialized.contains("requested_scope_disclosure")
            && !serialized.contains("requested_scope_digest"),
        "runtime issuance carried private disclosure material"
    );
    let claims = content_session_evidence::observed_issued_metadata(
        &deployment.coauth.pg.connect_url,
        &credential,
    )
    .await?;
    ensure!(
        claims.scopes.iter().any(|a| a == "ak.event.read")
            && !claims.scopes.iter().any(|a| a == "ak.message.create")
    );
    let reader = station.client_with_agent_runtime_grant(
        second.agent_did.as_str(),
        actual.key_id.as_str(),
        credential,
        expanded.key.clone(),
    )?;
    let read: arkret_wire::CommittedEventView =
        serde_json::from_value(expect_json(reader.get(&read_path), StatusCode::OK).await?)?;
    ensure!(read.reducer_input() == Some(&message));
    coauth_session_evidence::wait_runtime_rejected(
        &second.runtime,
        "superseded service-only holder",
        started,
    )
    .await?;
    let denied = second.runtime.get(&read_path).send().await?;
    ensure!(matches!(
        denied.status(),
        StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED
    ));
    let _: arkret_wire::Problem = denied.json().await?;
    let old_request = coauth_session_evidence::build_runtime_session_request(
        station,
        deployment.coauth.base_url(),
        second_id,
        &second.key_authorization,
        &second.verification_method,
        &second.runtime_key,
        &read_actions,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        station,
        &deployment.coauth.pg.connect_url,
        &issue_url,
        &old_request,
        &second.runtime_key,
        None,
        arkret_wire::ErrorCode::SIGNATURE_INVALID,
        Some(arkret_wire::ReasonCode::PROOF_INVALID),
    )
    .await?;
    println!(
        "[agent-content-ceiling] service_only_birth_unchanged=1 initial_content_denied=1 new_signed_authorization_verified=1 fresh_read_session_consumed=1 old_session_refused=1 old_key_reissue_refused=1"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: REVIEWED_CEILING_CONTENT_CASES
            .iter()
            .map(|name| crate::conformance::CaseExecutionResult {
                case_id: (*name).to_owned(),
                assertions: 1,
            })
            .collect(),
    })
}
