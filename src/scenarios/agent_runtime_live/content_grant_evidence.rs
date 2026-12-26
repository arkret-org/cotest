//! Real grant alternatives, action/resource correlation and current membership.

use super::*;
use crate::harness::CanonicalJsonBody;

pub const REVIEWED_GRANT_CONTENT_CASES: [&str; 8] = [
    "literal_write_grant",
    "action_resource_cannot_be_spliced",
    "one_complete_path_among_alternatives",
    "revoked_grant_path_cannot_restore",
    "revoked_literal_read_does_not_erase_membership",
    "source_stale_or_unknown",
    "condition_not_satisfied",
    "quota_exhausted",
];

pub(super) struct GrantFixture {
    pub(super) deployment: crate::harness::deployment::ActualAgentDeployment,
    pub(super) agent: AgentRuntimeSession,
    pub(super) realm: RealmId,
    pub(super) generation: EventId,
    pub(super) a: arkret_wire::StrandId,
    pub(super) b: arkret_wire::StrandId,
    pub(super) operations: Vec<String>,
    pub(super) message: Event,
}

impl GrantFixture {
    pub(super) async fn establish() -> Result<Self> {
        Self::establish_scoped(false, &[]).await
    }

    pub(super) async fn establish_with_mls() -> Result<Self> {
        Self::establish_scoped(true, &[]).await
    }

    async fn establish_scoped(mls: bool, station_env: &[(String, String)]) -> Result<Self> {
        let label = if mls {
            "agent-content-mls"
        } else {
            "agent-content-grants"
        };
        let deployment = crate::harness::heap_future(|| {
            crate::harness::deployment::actual_agent_deployment_configured(
                label,
                false,
                None,
                station_env,
            )
        })
        .await?;
        let station = &deployment.station;
        let controller = &deployment.controller;
        let created = controller
            .create_realm_with(json!({
                "title":"Grant source correlation", "public":false, "join_rule":"public",
                "plaintext_visible_services":[station.service_id()]
            }))
            .await?;
        let realm = RealmId::new(created["realm_id"].as_str().context("grant Realm")?)?;
        let a =
            arkret_wire::StrandId::new(created["default_strand_id"].as_str().context("Strand A")?)?;
        let generation = EventId::new(
            created["event_response"]["commits"]
                .as_array()
                .and_then(|rows| rows.last())
                .and_then(|row| row["event_id"].as_str())
                .context("controller join generation")?,
        )?;
        let b = arkret_wire::StrandId::new(
            controller
                .create_strand(realm.as_str(), "Independent grant resource B")
                .await?,
        )?;
        controller
            .grant_realm_actions_to(
                realm.as_str(),
                &controller.actor,
                &["ak.event.read", "ak.message.create"],
            )
            .await?;
        let mut draft = runtime_operations().to_vec();
        draft.extend([
            ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
            "ak.event.read",
            "ak.message.create",
        ]);
        if mls {
            draft.extend([
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
                ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
                ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
                ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1,
                ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
                ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
                ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
            ]);
        }
        let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(draft)?;
        let actions = operations.iter().map(String::as_str).collect::<Vec<_>>();
        let mut scope = requested_scope(&actions)?;
        if mls {
            scope.resources.push(serde_json::from_value(
                json!({"kind":"realm","realm_id":realm}),
            )?);
        } else {
            for strand in [&a, &b] {
                scope.resources.push(serde_json::from_value(
                    json!({"kind":"strand","realm_id":realm,"resource_ref":strand}),
                )?);
            }
        }
        let agent = AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::Coauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            controller,
            &deployment.account,
            "grant-content-agent",
            scope,
            None,
        )
        .await?;
        let mut join = MembershipPayload::join(
            realm.clone(),
            ActorId::account(agent.agent_account.clone()),
            "accepted grant source member",
        );
        join.agent_controller_binding = Some(AgentControllerMembershipBinding {
            controller_account_id: deployment.account.clone(),
            controller_membership_generation_ref: generation.clone(),
            controller_terminal_event_ref: None,
        });
        committed(
            controller
                .submit_event(realm.as_str(), "ak.member.state", join.to_value()?)
                .await?,
        )?;
        committed(controller.submit_event(realm.as_str(), "ak.agent.interaction.set", serde_json::to_value(
            arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
                agent_account_id:agent.agent_account.clone(),
                interaction_mode:arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
                expected_commit_id:None,
            })?).await?)?;
        controller
            .set_agent_participation(&AgentParticipationSetPayload {
                agent_id: agent.agent_account.principal_id.clone(),
                target_scope: arkret::ParticipationScope::Realm {
                    realm_id: realm.clone(),
                },
                selection: arkret::ParticipationBits {
                    message_creation_allowed: true,
                    ..arkret::ParticipationBits::NONE
                },
                expected_server_revision: 0,
            })
            .await?;
        let message = controller
            .author_event(
                realm.as_str(),
                "ak.message.create",
                json!({
                    "strand_id":a,"track_name":"discussion",
                    "content":{"kind":"ak.content.text","body":"Exact resource A content"}
                }),
            )
            .await?;
        let accepted: AuthoritySubmitResponseBody = serde_json::from_value(
            expect_json(
                controller
                    .post("/_arkret/self/events")
                    .canonical_json(&arkret_wire::EventAdmissionSubmission::new(message.clone()))?,
                StatusCode::OK,
            )
            .await?,
        )?;
        ensure!(
            matches!(accepted, AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Committed,commit} if commit.event_ref==message.event_id)
        );
        Ok(Self {
            deployment,
            agent,
            realm,
            generation,
            a,
            b,
            operations,
            message,
        })
    }

    pub(super) fn selectors(
        &self,
    ) -> arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
        arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
            realm_ids: Vec::new(),
            strand_ids: vec![self.a.clone()],
            track_names: vec![arkret_wire::NonEmptyString::new("discussion").expect("fixed track")],
        }
    }

    pub(super) async fn issue(
        &self,
    ) -> Result<(
        TestActorClient,
        arkret_models_identity::SessionGrantMetadata,
    )> {
        let operations = self
            .operations
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        self.issue_for(&operations, self.selectors()).await
    }

    pub(super) async fn issue_for(
        &self,
        operations: &[&str],
        selectors: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
    ) -> Result<(
        TestActorClient,
        arkret_models_identity::SessionGrantMetadata,
    )> {
        let (client, claims, _) = self.issue_for_refresh(operations, selectors).await?;
        Ok((client, claims))
    }

    async fn issue_for_refresh(
        &self,
        operations: &[&str],
        selectors: arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope,
    ) -> Result<(
        TestActorClient,
        arkret_models_identity::SessionGrantMetadata,
        String,
    )> {
        let (outcome, request) = coauth_session_evidence::issue_runtime_session_outcome(
            &self.deployment.station,
            self.deployment.coauth.base_url(),
            &self.deployment.coauth.pg.connect_url,
            &self.agent.agent_account.principal_id,
            &self.agent.key_authorization,
            &self.agent.verification_method,
            &self.agent.runtime_key,
            operations,
            selectors,
        )
        .await?;
        let credential = outcome.session_grant.as_str().to_owned();
        let claims = super::content_session_evidence::observed_issued_metadata(
            &self.deployment.coauth.pg.connect_url,
            &credential,
        )
        .await?;
        let client = self
            .deployment
            .station
            .client_with_issued_agent_session(
                self.agent.agent_did.as_str(),
                "grant-content-runtime",
                self.agent.runtime_key.clone(),
                self.deployment.coauth.base_url(),
                request,
                outcome,
            )
            .await?;
        Ok((client, claims, credential))
    }

    pub(super) async fn read_exact(&self, client: &TestActorClient) -> Result<()> {
        let response = expect_json(
            client.get(&format!(
                "/_arkret/self/committed-events/{}",
                self.message.event_id
            )),
            StatusCode::OK,
        )
        .await?;
        let view: arkret_wire::CommittedEventView = serde_json::from_value(response)?;
        ensure!(
            matches!(view,arkret_wire::CommittedEventView::Full(ref full) if full.event==self.message)
        );
        Ok(())
    }

    pub(super) async fn grant(
        &self,
        strand: &arkret_wire::StrandId,
        actions: &[&str],
    ) -> Result<arkret_wire::GrantId> {
        self.grant_with_constraints(strand, actions, Vec::new())
            .await
    }

    pub(super) async fn grant_with_constraints(
        &self,
        strand: &arkret_wire::StrandId,
        actions: &[&str],
        extra: Vec<arkret_models_kernel::governance::grant_constraint::GrantConstraint>,
    ) -> Result<arkret_wire::GrantId> {
        let mut body =
            arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody {
                schema: SchemaId::CAPABILITY_V1.to_owned(),
                realm_id: Some(self.realm.clone()),
                issuer_id: ActorId::account(self.deployment.account.clone()),
                subject:
                    arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
                        ActorId::account(self.agent.agent_account.clone()),
                    ),
                actions: actions.iter().map(|action| (*action).to_owned()).collect(),
                resources: vec![arkret_wire::WireResourceSelector::strand(
                    self.realm.clone(),
                    strand.clone(),
                )],
                constraints: vec![serde_json::from_value(
                    json!({"constraint_kind":"scope_limitation","effect":"allow",
                "allowed_strand_ids":[strand],"allowed_tracks":["discussion"]}),
                )?]
                .into(),
                issuer_authority_refs: vec![arkret::IssuerAuthorityRef::RealmRoot {
                    realm_id: self.realm.clone(),
                    authority_event_ref: self.realm.event_id(),
                    authority_generation: 0,
                }],
                issued_at: arkret_canonical::Timestamp::now(),
            };
        body.constraints.make_present().extend(extra);
        let controller = &self.deployment.controller;
        let event = controller
            .author_event(
                self.realm.as_str(),
                "ak.capability.grant",
                serde_json::to_value(
                    arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload {
                        grant: body,
                    },
                )?,
            )
            .await?;
        crate::scenarios::human_device_producer_live::submit_and_expect_commit(
            controller,
            &self.deployment.account,
            &controller.device_id,
            &event,
        )
        .await?;
        let accepted = controller
            .sdk()
            .committed_event_get(&event.event_id)
            .await?;
        ensure!(accepted.reducer_input() == Some(&event));
        Ok(arkret_wire::GrantId::from_event_id(&event.event_id))
    }

    pub(super) fn message(
        &self,
        strand: &arkret_wire::StrandId,
        grant: &arkret_wire::GrantId,
        text: &str,
    ) -> Result<Event> {
        let message =
            arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::MessageCreate>::new(
                ScopeRef::Realm {
                    realm_id: self.realm.clone(),
                },
                ActorId::account(self.agent.agent_account.clone()),
                arkret_models_collaboration::events_payloads::MessageCreatePayload::with_content(
                    strand.clone(),
                    "discussion",
                    arkret_models_collaboration::events_payloads::ContentBlock::text(text),
                ),
            )?
            .with_semantic_ref(arkret_wire::SemanticRef::new(
                grant.to_string(),
                arkret_wire::SEMANTIC_REF_ROLE_AUTHORIZED_BY,
            ))
            .author_with_digest_suite(
                arkret_canonical::Timestamp::now(),
                arkret_canonical::DigestSuite::Sha256,
            )?;
        sign(
            message,
            &self.agent.verification_method,
            self.agent.runtime_key.to_bytes(),
        )
    }

    pub(super) async fn commit_message(
        &self,
        runtime: &TestActorClient,
        strand: &arkret_wire::StrandId,
        grant: &arkret_wire::GrantId,
        text: &str,
    ) -> Result<Event> {
        let message = self.message(strand, grant, text)?;
        let id = committed(
            expect_json(
                runtime
                    .post("/_arkret/self/events")
                    .canonical_json(&arkret_wire::EventAdmissionSubmission::new(message.clone()))?,
                StatusCode::OK,
            )
            .await?,
        )?;
        ensure!(id == message.event_id);
        let stored = self
            .deployment
            .controller
            .sdk()
            .committed_event_get(&id)
            .await?;
        ensure!(stored.reducer_input() == Some(&message));
        Ok(message)
    }

    pub(super) async fn revoke(&self, grant: &arkret_wire::GrantId) -> Result<()> {
        let id = committed(
            self.deployment
                .controller
                .revoke_realm_grant(self.realm.as_str(), grant.as_str())
                .await?,
        )?;
        let view = self
            .deployment
            .controller
            .sdk()
            .committed_event_get(&id)
            .await?;
        let event = view.reducer_input().context("accepted grant revoke")?;
        ensure!(
            event.kind == arkret_wire::EventKind::CapabilityRevoke
                && event.payload["grant_id"] == grant.as_str()
        );
        Ok(())
    }
}

fn committed(value: serde_json::Value) -> Result<EventId> {
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(value)?;
    match outcome {
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        } => Ok(commit.event_ref),
        other => bail!("controller source event was not committed: {other:?}"),
    }
}

fn read_without_write(claims: &arkret_models_identity::SessionGrantMetadata) -> Result<()> {
    ensure!(claims.scopes.iter().any(|action| action == "ak.event.read"));
    ensure!(
        !claims
            .scopes
            .iter()
            .any(|action| action == "ak.message.create"),
        "cross-resource grant spliced into write authority"
    );
    ensure!(
        claims
            .scope_details
            .as_ref()
            .context("read scope details")?
            .capability_grant_refs
            .is_empty(),
        "membership read fabricated a literal source ref"
    );
    Ok(())
}

pub async fn run_agent_content_grant_production() -> Result<crate::conformance::SuiteExecutionResult>
{
    let fixture = crate::conformance::load_fixture_value("agent-vectors-fixture.json")?;
    let contract = &fixture["session_content_authority_contract"];
    ensure!(
        arkret_canonical::sha256_hex(arkret_canonical::canonical_json_bytes(
            &contract["defaults"]
        )?) == "81740f063d43f55975172f774f0f49511ac901797aca49c8b534cfdc513038d9",
        "review changed grant-source baseline"
    );
    let declared = contract["cases"]
        .as_array()
        .context("canonical grant source cases")?;
    for (name, input) in [
        (
            "literal_write_grant",
            json!({"action":"ak.message.create","paths":[{"kind":"capability_grant","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}]}),
        ),
        (
            "one_complete_path_among_alternatives",
            json!({"paths":[{"kind":"capability_grant","actions":["ak.event.read"],"resources":["B"],"complete":true,"active":true},{"kind":"membership_read","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true}]}),
        ),
        (
            "action_resource_cannot_be_spliced",
            json!({"action":"ak.message.create","paths":[{"kind":"capability_grant","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true},{"kind":"capability_grant","actions":["ak.message.create"],"resources":["B"],"complete":true,"active":true}]}),
        ),
        (
            "revoked_literal_read_does_not_erase_membership",
            json!({"paths":[{"kind":"capability_grant","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":false},{"kind":"membership_read","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true}]}),
        ),
        (
            "revoked_grant_path_cannot_restore",
            json!({"paths":[{"kind":"capability_grant","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":false}]}),
        ),
        ("source_stale_or_unknown", json!({"source_current":false})),
        (
            "condition_not_satisfied",
            json!({"phase":"payload","action":"ak.message.create","conditions_allow":false,
                "paths":[{"kind":"capability_grant","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}]}),
        ),
        (
            "quota_exhausted",
            json!({"phase":"payload","action":"ak.message.create","quota_available":false,
                "paths":[{"kind":"capability_grant","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}]}),
        ),
    ] {
        let rows = declared
            .iter()
            .filter(|case| case["case_id"] == name)
            .collect::<Vec<_>>();
        ensure!(
            rows.len() == 1 && rows[0]["input"] == input,
            "review changed grant case {name}"
        );
        let expected = if matches!(
            name,
            "action_resource_cannot_be_spliced"
                | "revoked_grant_path_cannot_restore"
                | "source_stale_or_unknown"
                | "condition_not_satisfied"
                | "quota_exhausted"
        ) {
            "deny"
        } else {
            "allow"
        };
        ensure!(
            rows[0]["expected"] == expected,
            "review changed expected grant outcome {name}"
        );
    }
    let scene = GrantFixture::establish().await?;
    super::content_limit_evidence::run_payload_limits(&scene).await?;
    let _b = scene
        .grant(&scene.b, &["ak.event.read", "ak.message.create"])
        .await?;
    let (runtime, claims) = scene.issue().await?;
    read_without_write(&claims)?;
    scene.read_exact(&runtime).await?;
    let read_a = scene.grant(&scene.a, &["ak.event.read"]).await?;
    let (runtime, claims) = scene.issue().await?;
    read_without_write(&claims)?;
    scene.read_exact(&runtime).await?;
    scene.revoke(&read_a).await?;
    let (runtime, claims) = scene.issue().await?;
    read_without_write(&claims)?;
    scene.read_exact(&runtime).await?;
    let write_a = scene.grant(&scene.a, &["ak.message.create"]).await?;
    let (runtime, claims) = scene.issue().await?;
    ensure!(
        claims
            .scopes
            .iter()
            .any(|action| action == "ak.message.create"),
        "exact current write grant omitted"
    );
    ensure!(
        claims
            .scope_details
            .as_ref()
            .context("write scope details")?
            .capability_grant_refs
            .iter()
            .any(|value| value.as_str() == write_a.as_str())
    );
    scene
        .commit_message(
            &runtime,
            &scene.a,
            &write_a,
            "Exact literal grant on resource A",
        )
        .await?;
    scene.revoke(&write_a).await?;
    let (_, claims) = scene.issue().await?;
    read_without_write(&claims)?;
    committed(
        scene
            .deployment
            .controller
            .submit_event(
                scene.realm.as_str(),
                "ak.member.state",
                json!({
        "member_actor_id":ActorId::account(scene.agent.agent_account.clone()),"membership":"leave"}),
            )
            .await?,
    )?;
    scene.read_exact(&scene.deployment.controller).await?;
    let url = format!(
        "{}/_arkret/gate/account/session-grants",
        scene.deployment.coauth.base_url()
    );
    let operations = scene
        .operations
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let request = coauth_session_evidence::build_runtime_session_request(
        &scene.deployment.station,
        scene.deployment.coauth.base_url(),
        &scene.agent.agent_account.principal_id,
        &scene.agent.key_authorization,
        &scene.agent.verification_method,
        &scene.agent.runtime_key,
        &operations,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        &scene.deployment.station,
        &scene.deployment.coauth.pg.connect_url,
        &url,
        &request,
        &scene.agent.runtime_key,
        None,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
        None,
    )
    .await?;
    // With membership withdrawn, the revoked read grant is the only former
    // source on A. Request EventRead alone so no missing write action can mask it.
    let read_operations = operations
        .iter()
        .copied()
        .filter(|action| *action != "ak.message.create")
        .collect::<Vec<_>>();
    let request = coauth_session_evidence::build_runtime_session_request(
        &scene.deployment.station,
        scene.deployment.coauth.base_url(),
        &scene.agent.agent_account.principal_id,
        &scene.agent.key_authorization,
        &scene.agent.verification_method,
        &scene.agent.runtime_key,
        &read_operations,
        scene.selectors(),
    )?;
    coauth_session_evidence::expect_issue_refusal(
        &scene.deployment.station,
        &scene.deployment.coauth.pg.connect_url,
        &url,
        &request,
        &scene.agent.runtime_key,
        None,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
        None,
    )
    .await?;
    println!(
        "[agent-grant-content] actual_current_grants=1 exact_resource_alternatives=1 no_action_resource_splice=1 revoked_read_keeps_membership=1 literal_write_committed=1 withdrawn_source_cannot_restore=1"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: declared
            .iter()
            .filter_map(|case| {
                let name = case["case_id"].as_str()?;
                REVIEWED_GRANT_CONTENT_CASES.contains(&name).then(|| {
                    crate::conformance::CaseExecutionResult {
                        case_id: name.to_owned(),
                        assertions: 1,
                    }
                })
            })
            .collect(),
    })
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires independent Coland and Coauth processes and a authorized Agent"]
async fn agent_first_issuance_preserves_original_session_deadline() -> Result<()> {
    use crate::scenarios::session_budget_live::{SessionBudgetOperation, observation};
    // As in session_budget_live, both processes run on this host. A session
    // duration can only be checked against a bounded, authenticated issuer sample.
    let bounds = [
        ("COLAND_ISSUER_RATE_ERROR_PPM".to_owned(), "100".to_owned()),
        ("COLAND_ISSUER_SAMPLE_ERROR_MS".to_owned(), "2".to_owned()),
    ];
    let scene = GrantFixture::establish_scoped(false, &bounds).await?;
    let limit = serde_json::from_value(
        json!({"constraint_kind":"temporal","effect":"allow","max_session_duration_ms":60000}),
    )?;
    let zero = vec![serde_json::from_value(
        json!({"constraint_kind":"temporal","effect":"allow","max_session_duration_ms":0}),
    )?];
    let expired = scene
        .grant_with_constraints(&scene.a, &["ak.message.create"], zero.clone())
        .await?;
    // The independent read lets the refusal check confirm the same member can still read.
    scene.grant(&scene.a, &["ak.event.read"]).await?;
    let (initial, ceiling) = scene.issue().await?;
    ensure!(
        !ceiling
            .scopes
            .iter()
            .any(|action| action == "ak.message.create"),
        "unproved fresh-session budget was advertised as message authority"
    );
    let denied = scene.message(
        &scene.a,
        &expired,
        "Zero-duration source cannot authorize a message",
    )?;
    let issuer = scene.deployment.coauth.base_url();
    let denied_op = SessionBudgetOperation {
        grant: ceiling.grant_ref(),
        audience_id: ceiling.audience_id.clone(),
        account_id: ceiling.account_id.clone(),
        event_id: denied.event_id.clone(),
        event_kind: denied.kind.clone(),
    };
    let initial_budget = observation(&scene.deployment.coauth.pg.connect_url, &denied_op).await?;
    super::content_limit_evidence::refused_message(
        &scene,
        &initial,
        &denied,
        StatusCode::FORBIDDEN,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
    )
    .await?;
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &denied_op).await? == initial_budget,
        "the missing-scope refusal advanced the initial Agent session"
    );
    scene.revoke(&expired).await?;
    let grant = scene
        .grant_with_constraints(&scene.a, &["ak.message.create"], vec![limit])
        .await?;
    let ops = scene
        .operations
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    // Hold only the final grant insert. Authentication and Station reads can run normally.
    let issuer_db = scene.deployment.coauth.pg.connect_url.clone();
    let (ready, locked) = tokio::sync::oneshot::channel();
    let pending = tokio::task::spawn_blocking(move || -> Result<(String, i64)> {
        let mut issuer = postgres::Client::connect(&issuer_db, postgres::NoTls)?;
        let mut fence = issuer.transaction()?;
        fence.batch_execute(
            "SET LOCAL lock_timeout='10s'; LOCK TABLE oauth_session_grants IN SHARE MODE",
        )?;
        ready
            .send(())
            .map_err(|_| anyhow::anyhow!("fixture ended before reservation"))?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if let Some(row) = fence.query_opt(
                "SELECT reserved_grant_id::text, floor(extract(epoch FROM grant_not_before) * 1000)::bigint,
                    EXISTS(SELECT 1 FROM oauth_session_grants g WHERE g.grant_id=o.reserved_grant_id)
                 FROM oauth_session_grant_operations o WHERE proof_kind='agent_key_proof' AND state='reserved'",
                &[])? {
                ensure!(!row.get::<_,bool>(2), "the pending Agent credential was already issued");
                fence.commit()?;
                return Ok((row.get(0),row.get(1)));
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "issuer failed to persist a reservation before grant insertion"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });
    locked.await?;
    let (issued, observed) =
        tokio::join!(scene.issue_for_refresh(&ops, scene.selectors()), pending);
    let (reserved_id, reserved_start) = observed??;
    let (runtime, claims, credential) = issued?;
    ensure!(
        reserved_id == claims.id.uuid().to_string()
            && reserved_start == claims.not_before.as_millisecond(),
        "issuance changed the durable reservation's identity or start"
    );
    ensure!(
        claims.account_id == scene.agent.agent_account
            && claims.scopes.iter().any(|s| s == "ak.message.create"),
        "issuer did not include the sole bounded Agent message source"
    );
    let event = scene.message(&scene.a, &grant, "Activity on the Agent session")?;
    let operation = SessionBudgetOperation {
        grant: claims.grant_ref(),
        audience_id: claims.audience_id.clone(),
        account_id: claims.account_id.clone(),
        event_id: event.event_id.clone(),
        event_kind: event.kind.clone(),
    };
    let controller = &scene.deployment.controller;
    let controller_ref = controller
        .sdk()
        .own_station_result_client()?
        .context("controller holder")?
        .session()?
        .grant_ref()
        .clone();
    let controller_op = SessionBudgetOperation {
        grant: controller_ref,
        account_id: scene.deployment.account.clone(),
        ..operation.clone()
    };
    let before = observation(&scene.deployment.coauth.pg.connect_url, &operation).await?;
    ensure!(
        before == claims.not_before,
        "first Agent lineage did not retain the original issuance reservation"
    );
    let owner_before = observation(&scene.deployment.coauth.pg.connect_url, &controller_op).await?;
    let id = committed(
        expect_json(
            runtime
                .post("/_arkret/self/events")
                .canonical_json(&arkret_wire::EventAdmissionSubmission::new(event.clone()))?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        id == event.event_id
            && controller
                .sdk()
                .committed_event_get(&id)
                .await?
                .reducer_input()
                == Some(&event)
    );
    ensure!(observation(&scene.deployment.coauth.pg.connect_url, &operation).await? == before);
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &controller_op).await? == owner_before
    );
    let station = &scene.deployment.station;
    let refresh = super::content_session_evidence::content_refresh_request(
        station,
        &scene.agent,
        &credential,
    )?;
    let url = format!("{issuer}/_arkret/gate/account/session-grants/refresh");
    let rotated: arkret_models_kernel::session_grants::SessionGrantResponseBody = runtime
        .authorize(station.http().post(url))
        .canonical_json(&refresh)?
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let metadata = super::content_session_evidence::observed_issued_metadata(
        &scene.deployment.coauth.pg.connect_url,
        rotated.session_grant.as_str(),
    )
    .await?;
    ensure!(metadata.scopes == claims.scopes && metadata.scope_details == claims.scope_details);
    let operation = SessionBudgetOperation {
        grant: metadata.grant_ref(),
        ..operation
    };
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &operation).await? == before,
        "refresh reset Agent anchors"
    );
    let runtime = station.client_with_agent_runtime_grant(
        scene.agent.agent_did.as_str(),
        "refreshed-budget",
        rotated.session_grant.as_str().to_owned(),
        scene.agent.runtime_key.clone(),
    )?;
    let deadline = before + jiff::SignedDuration::from_secs(60);
    if let Ok(remaining) =
        std::time::Duration::try_from(deadline - arkret_canonical::Timestamp::now())
    {
        tokio::time::sleep(remaining).await;
    }
    let late = scene.message(
        &scene.a,
        &grant,
        "Credential still carries the action after its source expires",
    )?;
    super::content_limit_evidence::refused_message(
        &scene,
        &runtime,
        &late,
        StatusCode::FORBIDDEN,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
    )
    .await?;
    ensure!(observation(&scene.deployment.coauth.pg.connect_url, &operation).await? == before);
    scene.revoke(&grant).await?;
    scene
        .grant_with_constraints(&scene.a, &["ak.message.create"], zero)
        .await?;
    let grant = scene.grant(&scene.a, &["ak.message.create"]).await?;
    let (runtime, alternative) = scene.issue().await?;
    ensure!(alternative.scopes.iter().any(|s| s == "ak.message.create"));
    let operation = SessionBudgetOperation {
        grant: alternative.grant_ref(),
        ..operation
    };
    let allowed = scene.message(&scene.a, &grant, "An independent source allows this write")?;
    let operation = SessionBudgetOperation {
        event_id: allowed.event_id.clone(),
        ..operation
    };
    let before_alternative =
        observation(&scene.deployment.coauth.pg.connect_url, &operation).await?;
    let id = committed(
        expect_json(
            runtime
                .post("/_arkret/self/events")
                .canonical_json(&arkret_wire::EventAdmissionSubmission::new(allowed.clone()))?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(id == allowed.event_id);
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &operation).await?
            == before_alternative
    );
    let deny = serde_json::from_value(
        json!({"constraint_kind":"temporal","effect":"deny","max_session_duration_ms":7200000}),
    )?;
    let deny_grant = scene
        .grant_with_constraints(&scene.a, &["ak.message.create"], vec![deny])
        .await?;
    let refused = scene.message(
        &scene.a,
        &grant,
        "Current refusal on the active Agent session",
    )?;
    super::content_limit_evidence::refused_message(
        &scene,
        &runtime,
        &refused,
        StatusCode::FORBIDDEN,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
    )
    .await?;
    scene.revoke(&deny_grant).await?;
    scene.revoke(&grant).await?;
    let revoked = scene.message(&scene.a, &grant, "Previously usable source was revoked")?;
    super::content_limit_evidence::refused_message(
        &scene,
        &runtime,
        &revoked,
        StatusCode::FORBIDDEN,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
    )
    .await?;
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &operation).await?
            == before_alternative
    );
    ensure!(
        observation(&scene.deployment.coauth.pg.connect_url, &controller_op).await? == owner_before
    );
    Ok(())
}
