//! Actual foreign Contact intervals remain usable without a fresh origin result.
use arkret_models_collaboration::contact_operations::*;
use arkret_models_collaboration::direct_conversation::*;
use arkret_models_collaboration::objects::direct_conversation::*;
use arkret_models_kernel::authority_commit::{
    AggregateAcceptanceStatus, DirectConversationFoundingUnitKind,
    DirectConversationFoundingUnitSubmission,
};

use super::*;

pub const REVIEWED_DIRECT_INTERVAL_CONTENT_CASES: [&str; 1] =
    ["direct_verified_interval_without_origin_poll"];

async fn contact(
    client: &TestActorClient,
    peer: &ActorId,
    state: ContactState,
    required_scope: Option<ContactScope>,
    phase: &str,
) -> Result<ContactView> {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let observed = client
            .sdk()
            .contacts_list()
            .await
            .with_context(|| format!("Contact list phase {phase}"))?
            .contacts;
        let summary = observed
            .iter()
            .map(|row| {
                json!({
                    "peer":row.peer,"state":row.state,
                    "granted_to_peer_scopes":row.granted_to_peer_scopes,
                    "granted_by_peer_scopes":row.granted_by_peer_scopes,
                    "bidirectional_scopes":row.bidirectional_scopes,
                    "request_event_id":row.request_event_ref,
                    "response_event_id":row.response_event_ref,
                    "next_prepare_input":row.next_prepare_input
                })
            })
            .collect::<Vec<_>>();
        if let Some(row) = observed.into_iter().find(|row| {
            row.peer.contact_actor_id() == *peer
                && row.state == state
                && required_scope.is_none_or(|scope| {
                    row.granted_to_peer_scopes.contains(&scope)
                        && row.granted_by_peer_scopes.contains(&scope)
                        && row.bidirectional_scopes.contains(&scope)
                })
        }) {
            println!("[agent-direct-interval-step] phase={phase} expected_state_reached=1");
            return Ok(row);
        }
        ensure!(
            Instant::now() < deadline,
            "normal peer Contact did not converge: phase={phase} expected={state:?} required_scope={required_scope:?} observed={summary:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn capture_contact_diagnostics(
    local: &crate::harness::deployment::ActualAgentDeployment,
    foreign: &crate::harness::deployment::ActualAgentDeployment,
) -> Result<()> {
    let mut result = serde_json::Map::new();
    for (name, deployment) in [("local", local), ("foreign", foreign)] {
        let url = deployment
            .station
            .owned_database_url()
            .context("owned Contact database")?
            .to_owned();
        let value = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
            let mut connection = postgres::Client::connect(&url, postgres::NoTls)?;
            let mut transaction = connection.transaction()?;
            transaction.batch_execute("SET TRANSACTION READ ONLY")?;
            let value = transaction.query_one("SELECT jsonb_build_object('contacts',(SELECT COALESCE(jsonb_agg(to_jsonb(t)),'[]'::jsonb) FROM contacts t),'mirrors',(SELECT COALESCE(jsonb_agg(to_jsonb(t)),'[]'::jsonb) FROM contact_verified_mirrors t),'completions',(SELECT COALESCE(jsonb_agg(to_jsonb(t)),'[]'::jsonb) FROM contact_completion_intents t),'outbox',(SELECT COALESCE(jsonb_agg(to_jsonb(t)),'[]'::jsonb) FROM federation_outbox t),'dead_letters',(SELECT COALESCE(jsonb_agg(to_jsonb(t)),'[]'::jsonb) FROM federation_outbox_dead_letter t),'accounts',(SELECT COALESCE(jsonb_agg(jsonb_build_object('pk',a.pk,'principal_id',a.principal_id,'station_id',a.station_id)),'[]'::jsonb) FROM accounts a),'quota_keys',(SELECT COALESCE(jsonb_agg(jsonb_build_object('account_pk',k.account_pk,'key_length',octet_length(k.key_bytes))),'[]'::jsonb) FROM invite_new_source_hmac_keys k),'principal_resolutions',(SELECT COALESCE(jsonb_agg(to_jsonb(p)),'[]'::jsonb) FROM principal_resolutions p),'pcr_genesis_units',(SELECT COALESCE(jsonb_agg(jsonb_build_object('realm_id',p.realm_id,'principal_id',p.principal_id,'station_id',p.station_id)),'[]'::jsonb) FROM pcr_genesis_units p),'roots',(SELECT COALESCE(jsonb_agg(to_jsonb(r)),'[]'::jsonb) FROM realm_authority_root_current_states r))", &[])?.get(0);
            transaction.rollback()?;
            Ok(value)
        }).await??;
        result.insert(name.to_owned(), value);
    }
    let directory =
        std::env::var_os("COTEST_SERVICE_LOG_DIR").context("owned diagnostic directory")?;
    std::fs::write(
        std::path::PathBuf::from(directory).join("direct-contact-private-diagnostic.json"),
        serde_json::to_vec_pretty(&result)?,
    )?;
    Ok(())
}

fn verify_contact<T: arkret::PublicationRequest>(
    request: T,
    agent: &AgentRuntimeSession,
) -> Result<arkret::VerifiedSubmission<T>> {
    let producer = arkret::ProducerVerificationContext {
        actor: ActorId::account(agent.agent_account.clone()),
        verification_method: agent.verification_method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: agent.runtime_key.verifying_key().to_bytes().to_vec(),
        },
        digest_suite: arkret_canonical::DigestSuite::Sha256,
    };
    Ok(arkret::VerifiedSubmission::verify(request, |_| {
        Ok(producer.clone())
    })?)
}

async fn accept(
    runtime: &TestActorClient,
    agent: &AgentRuntimeSession,
    row: ContactView,
) -> Result<()> {
    let payload = runtime
        .contact_accept_payload(agent.agent_account.clone(), row)
        .await?;
    let signed_event = authored(
        agent,
        arkret_wire::event_kind_str::CONTACT_ACCEPTED,
        ScopeRef::Realm {
            realm_id: agent.agent_pcr.clone(),
        },
        serde_json::to_value(&payload)?,
        Vec::new(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )?;
    let id = signed_event.event_id.clone();
    let request = verify_contact(ContactAcceptRequestBody { signed_event }, agent)?;
    let outcome = runtime.sdk().contacts_respond(&request).await?;
    ensure!(
        matches!(&outcome, ContactOperationResponseBody::Accepted{outcome:ContactAcceptedResponseBody::Response{head_event_id,revision,..}} if head_event_id==&id && *revision==payload.revision),
        "Agent response was not accepted: {outcome:?}"
    );
    Ok(())
}

fn authored(
    agent: &AgentRuntimeSession,
    kind: &str,
    scope: ScopeRef,
    payload: serde_json::Value,
    refs: Vec<arkret_wire::SemanticRef>,
    at: arkret_canonical::Timestamp,
) -> Result<Event> {
    let mut event = arkret_wire::test_support::raw_event_at(
        kind,
        scope,
        agent.agent_account.principal_id.clone(),
        agent.agent_account.station_id.clone(),
        payload,
        at,
    )?;
    event.semantic_refs = refs;
    if kind == "ak.mls.genesis" {
        event.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(
                arkret_wire::AuthoritySourceId::DIRECT_CONVERSATION_BOOTSTRAP_PARTICIPANT_V1,
            )
            .map_err(anyhow::Error::msg)?,
        );
    }
    let signer = arkret_test_kit::seeded_signer_for_seed(
        agent.runtime_key.to_bytes(),
        agent.agent_did.clone(),
        agent.verification_method.clone(),
    );
    Ok(arkret_test_kit::sign_verifiable_event(
        event,
        &signer,
        arkret_canonical::DigestSuite::Sha256,
    )?
    .expect_verifiable())
}

pub async fn run_agent_content_direct_interval_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    let fixture = crate::conformance::load_fixture_value("agent-vectors-fixture.json")?;
    ensure!(
        arkret_canonical::sha256_hex(arkret_canonical::canonical_json_bytes(
            &fixture["session_content_authority_contract"]["defaults"]
        )?) == "81740f063d43f55975172f774f0f49511ac901797aca49c8b534cfdc513038d9",
        "review changed content-authority defaults"
    );
    let cases = fixture["session_content_authority_contract"]["cases"]
        .as_array()
        .context("canonical cases")?;
    let rows = cases
        .iter()
        .filter(|row| row["name"] == REVIEWED_DIRECT_INTERVAL_CONTENT_CASES[0])
        .collect::<Vec<_>>();
    ensure!(
        rows.len() == 1
            && rows[0]["expected"] == "allow"
            && rows[0]["input"]
                == json!({"resource_profile":"direct","fresh_origin_poll":false,"paths":[{"kind":"direct_participant","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true}]})
    );
    let mut local =
        crate::harness::deployment::actual_agent_deployment("agent-direct-interval").await?;
    let mut foreign =
        crate::harness::deployment::actual_agent_deployment("agent-contact-origin").await?;
    ensure!(local.station.service_id() != foreign.station.service_id());
    local
        .station
        .restart_with_federation_mesh(&[foreign.station.base_url().to_string()])
        .await?;
    foreign
        .station
        .restart_with_federation_mesh(&[local.station.base_url().to_string()])
        .await?;
    let execution = async {
    let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_CONTACT_COMMAND_RESPOND_V1,
        ServiceOperationId::SELF_CONTACT_PRESTATE_READ_RESOLVE_V1,
        ServiceOperationId::SELF_CONTACT_READ_LIST_V1,
        ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        "ak.event.read",
    ])?;
    let actions = operations.iter().map(String::as_str).collect::<Vec<_>>();
    let agent = AgentRuntimeSession::establish_observed(
        &local.station,
        AgentSessionIssuer::Coauth {
            base: local.coauth.base_url(),
            database_url: &local.coauth.pg.connect_url,
        },
        &local.controller,
        &local.account,
        "foreign-contact-interval",
        requested_scope(&actions)?,
        None,
    )
    .await?;
    let holder_url = local.station.owned_database_url().context("native Agent holder database")?.to_owned();
    let holder = agent.agent_account.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut connection = postgres::Client::connect(&holder_url, postgres::NoTls)?;
        let row = connection.query_one("SELECT a.pk,octet_length(k.key_bytes),p.pcr_realm_id FROM accounts a JOIN invite_new_source_hmac_keys k ON k.account_pk=a.pk JOIN principal_resolutions p ON p.principal_id=a.principal_id AND p.station_id=a.station_id WHERE a.principal_id=$1 AND a.station_id=$2", &[&holder.principal_id.as_str(), &holder.station_id.as_str()])?;
        ensure!(row.get::<_,i32>(1) == 32 && !row.get::<_,String>(2).is_empty());
        Ok(())
    }).await??;
    println!("[agent-direct-interval-step] native_holder_account_and_immutable_quota_key_created_with_genesis=1");
    let peer = ContactPeer::Agent {
        actor_id: ActorId::account(agent.agent_account.clone()),
        controller_account_id: local.account.clone(),
    };
    foreign.controller.request_contact_with_peer(peer.clone(),
        arkret_models_collaboration::governance::peer_contact::ContactIntroductionEvidence::ExplicitAddress).await?;
    let incoming = contact(
        &agent.runtime,
        &ActorId::account(foreign.account.clone()),
        ContactState::PendingIncoming,
        None,
        "local_pending_incoming",
    )
    .await?;
    accept(&agent.runtime, &agent, incoming).await.context("Agent Contact respond")?;
    println!("[agent-direct-interval-step] agent_response_accepted=1");
    let accepted = contact(
        &agent.runtime,
        &ActorId::account(foreign.account.clone()),
        ContactState::Accepted,
        // Accepted can have an empty scope set (Contact §3). Wait for the
        // actual two directional grants before using this local snapshot.
        Some(ContactScope::DirectMessage),
        "local_accepted",
    )
    .await?;
    contact(
        &foreign.controller,
        &ActorId::account(agent.agent_account.clone()),
        ContactState::Accepted,
        None,
        "foreign_accepted",
    )
    .await?;
    ensure!(
        accepted
            .bidirectional_scopes
            .contains(&ContactScope::DirectMessage)
    );
    let round = accepted
        .next_prepare_input
        .context("accepted round")?
        .contact_round_id;
    let resolved = agent
        .runtime
        .sdk()
        .direct_conversation_resolve(&DirectConversationResolveRequestBody {
            peer: ContactPeer::Human {
                account_id: foreign.account.clone(),
            },
        })
        .await?;
    let DirectConversationResolveResponseBody::CreationRequired {
        next_founding_input,
    } = resolved
    else {
        bail!("real Agent responder is not founder: {resolved:?}")
    };
    let DirectConversationFoundingAuthorityEvidence::Human {
        contact_round_evidence,
        ..
    } = next_founding_input.founding_authority_evidence
    else {
        bail!("foreign pair incorrectly used controller exception")
    };
    ensure!(
        contact_round_evidence.contact_round_id == round
            && contact_round_evidence.current_proofs.len() == 2
    );
    let expiry = contact_round_evidence
        .current_proofs
        .iter()
        .filter(|proof| proof.issuer_id == *foreign.station.service_id())
        .map(|proof| proof.cache_expires_at)
        .max()
        .context("real foreign source proof")?;
    let (realm,unit,group)=agent_founding_unit(&agent,&local.station,&foreign.account,&round)?;
    let create=&unit.events[0].event;
    let outcome=crate::scenarios::direct_conversation_founding_live::accepted_founding(&agent.runtime,&unit).await?;
    outcome.validate()?;
    verify_accepted_group(&group,&unit,&outcome.commits[4])?;
    ensure!(outcome.status == AggregateAcceptanceStatus::Committed && outcome.commits.len() == 5);
    for (index, commit) in outcome.commits.iter().enumerate() {
        ensure!(
            commit.event_ref == unit.events[index].event.event_id
                && commit.realm_id() == Some(&realm)
                && commit.stream_position == index as u64
        );
    }
    let (before, claims) = content_direct_evidence::issue(&local, &agent, &actions, &realm).await?;
    ensure!(
        claims.scopes.iter().any(|action| action == "ak.event.read")
            && claims.scope_details.as_ref().context("Direct scope")?.capability_grant_refs.is_empty()
    );
    ensure!(
        before
            .sdk()
            .committed_event_get(&create.event_id)
            .await?
            .reducer_input()
            == Some(create)
    );
    foreign.station.stop_external_process().await?;
    ensure!(
        foreign
            .station
            .http()
            .get(foreign.station.url("/_arkret/describe"))
            .send()
            .await
            .is_err(),
        "foreign origin is still reachable"
    );
    println!(
        "[agent-direct-interval] real_contact_both_directions=1 agent_is_normal_round_founder=1 accepted_five_commit_unit=1 initial_read_full=1 foreign_origin_stopped=1 waiting_for_actual_signed_lease_expiry=1"
    );
    while arkret_canonical::Timestamp::now() <= expiry {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let (after, claims) = content_direct_evidence::issue(&local, &agent, &actions, &realm).await?;
    ensure!(
        claims.scopes.iter().any(|action| action == "ak.event.read")
            && claims.scope_details.as_ref().context("Direct scope")?.capability_grant_refs.is_empty()
    );
    ensure!(
        after
            .sdk()
            .committed_event_get(&create.event_id)
            .await?
            .reducer_input()
            == Some(create)
    );
    foreign.station.start_external_process().await?;
    println!(
        "[agent-direct-interval] actual_foreign_signed_contact_lease_expired=1 origin_offline_during_fresh_issue_and_read=1 exact_pair_accepted_interval_used=1 real_coauth_content_issue=1 no_literal_read_grant=1 same_accepted_original_full=1 no_clock_or_database_rewrite=1 origin_restarted=1"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: REVIEWED_DIRECT_INTERVAL_CONTENT_CASES[0].to_owned(),
            assertions: 1,
        }],
    })
    }.await;
    if execution.is_err() {
        let captured = capture_contact_diagnostics(&local, &foreign).await;
        eprintln!(
            "[agent-direct-interval-diagnostic] read_only_snapshot_saved={} raw_local_only=1",
            captured.is_ok()
        );
    }
    execution
}

fn verify_accepted_group(
    group: &arkret::ArkretMlsGroup,
    unit: &DirectConversationFoundingUnitSubmission,
    commit: &arkret_wire::StreamCommit,
) -> Result<()> {
    let (info, tree) = group.public_group_state_bytes()?;
    ensure!(
        commit.stream_position == 4
            && commit.event_ref == unit.events[4].event.event_id
            && unit.events[4].mls_group_state_material.as_ref()
                == Some(&arkret_wire::MlsGroupStateMaterial::from_bytes(
                    &info, &tree
                ))
    );
    Ok(())
}

fn agent_founding_unit(
    agent: &AgentRuntimeSession,
    governor: &crate::harness::ArkretServer,
    peer: &arkret_wire::AccountId,
    round: &arkret_wire::Hash,
) -> Result<(
    RealmId,
    DirectConversationFoundingUnitSubmission,
    arkret::ArkretMlsGroup,
)> {
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let create = authored(
        agent,
        "ak.realm.create",
        ScopeRef::RealmGenesis,
        serde_json::to_value(direct_conversation_realm_create_payload(
            arkret_wire::GenesisSalt::generate()?,
            governor.trust_domain().clone(),
            governor.service_id().clone(),
            at,
        )?)?,
        vec![arkret_wire::SemanticRef::new(
            round.to_string(),
            "direct_conversation_contact_round",
        )],
        at,
    )?;
    let realm = RealmId::from_event_id(&create.event_id);
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let founder = authored(
        agent,
        "ak.member.state",
        scope.clone(),
        serde_json::to_value(direct_conversation_member_join_payload(
            realm.clone(),
            agent.agent_account.clone(),
        ))?,
        vec![],
        at,
    )?;
    let member = authored(
        agent,
        "ak.member.state",
        scope.clone(),
        serde_json::to_value(direct_conversation_peer_membership_bootstrap(
            realm.clone(),
            &agent.agent_account,
            [agent.agent_account.clone(), peer.clone()],
        )?)?,
        vec![],
        at,
    )?;
    let strand = authored(
        agent,
        "ak.strand.create",
        scope.clone(),
        serde_json::to_value(direct_conversation_main_strand_create_payload(
            realm.clone(),
            ActorId::account(agent.agent_account.clone()),
            at,
        ))?,
        vec![],
        at,
    )?;
    let actor = ActorId::account(agent.agent_account.clone());
    let identity = ArkretMlsIdentity::new_agent(
        actor.clone(),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
    )?
    .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
    let binding = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut group = identity.create_group_with_governance_binding(&scope, &binding)?;
    group.install_local_creator_binding(actor, None)?;
    let (payload, material) = direct_mls_evidence::genesis_material(
        &group,
        binding,
        arkret_wire::EndpointId::AgentRuntime {
            verification_method: agent.verification_method.clone(),
        },
        agent.key_authorization.clone(),
    )?;
    let genesis = authored(
        agent,
        "ak.mls.genesis",
        scope,
        payload,
        vec![arkret_wire::SemanticRef::new(
            create.event_id.to_string(),
            "direct_conversation_founding_unit",
        )],
        at,
    )?;
    let [create, founder, member, strand] =
        [create, founder, member, strand].map(arkret_wire::EventAdmissionSubmission::new);
    let unit = DirectConversationFoundingUnitSubmission {
        unit_kind: DirectConversationFoundingUnitKind::DirectConversationFounding,
        idempotency_key: arkret_wire::UuidV7::new(unique_uuid7().parse()?)?,
        events: [
            create,
            founder,
            member,
            strand,
            arkret_wire::EventAdmissionSubmission::with_genesis_material(genesis, material),
        ],
    };
    unit.validate()?;

    Ok((realm, unit, group))
}

/// The Agent signs each original at H_other; the Human responder's Station owns G_0.
pub async fn cross_station_agent_forwards_direct_founding() -> Result<()> {
    use arkret_models_collaboration::governance::peer_contact::ContactIntroductionEvidence;

    use crate::scenarios::direct_conversation_founding_live::accepted_founding;
    let mut local =
        crate::harness::deployment::actual_agent_deployment("agent-direct-author").await?;
    let mut foreign =
        crate::harness::deployment::actual_agent_deployment("agent-direct-governor").await?;
    ensure!(local.station.service_id() != foreign.station.service_id());
    local
        .station
        .restart_with_federation_mesh(&[foreign.station.base_url().to_string()])
        .await?;
    foreign
        .station
        .restart_with_federation_mesh(&[local.station.base_url().to_string()])
        .await?;
    let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_CONTACT_COMMAND_REQUEST_V1,
        ServiceOperationId::SELF_CONTACT_PRESTATE_READ_RESOLVE_V1,
        ServiceOperationId::SELF_CONTACT_READ_LIST_V1,
        ServiceOperationId::SELF_DIRECT_CONVERSATION_READ_RESOLVE_V1,
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
    ])?;
    let actions = operations.iter().map(String::as_str).collect::<Vec<_>>();
    let agent = AgentRuntimeSession::establish_observed(
        &local.station,
        AgentSessionIssuer::Coauth {
            base: local.coauth.base_url(),
            database_url: &local.coauth.pg.connect_url,
        },
        &local.controller,
        &local.account,
        "remote-direct-author",
        requested_scope(&actions)?,
        None,
    )
    .await?;
    let peer = ContactPeer::Human {
        account_id: foreign.account.clone(),
    };
    let state = agent.runtime.contact_prestate(peer.clone()).await?;
    ensure!(state.state == ContactPrestateState::NeverWritten);
    let introduction = ContactIntroductionEvidence::ExplicitAddress;
    let payload = arkret::ContactRequestedPayload {
        trust_domain_id: state.trust_domain,
        peer: peer.clone(),
        initial_contact_round_id: None,
        revision: 1,
        predecessor_event_ref: None,
        granted_to_peer_scopes: vec![ContactScope::DirectMessage],
        message: None,
        introduction_evidence_digest: arkret_wire::Hash::new(
            arkret_canonical::domain_prefixed_canonical_sha256(
                "ak.contact.introduction-evidence.v1",
                &introduction,
            )?,
        )?,
    };
    let signed_event = authored(
        &agent,
        arkret_wire::event_kind_str::CONTACT_REQUESTED,
        ScopeRef::Realm {
            realm_id: agent.agent_pcr.clone(),
        },
        serde_json::to_value(payload)?,
        vec![],
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )?;
    let request = verify_contact(
        ContactOperationRequestBody {
            signed_event,
            introduction_evidence: Some(introduction),
        },
        &agent,
    )?;
    ensure!(matches!(
        agent.runtime.sdk().contacts_request(&request).await?,
        ContactOperationResponseBody::Accepted {
            outcome: ContactAcceptedResponseBody::Request { .. }
        }
    ));
    let pending = contact(
        &foreign.controller,
        &ActorId::account(agent.agent_account.clone()),
        ContactState::PendingIncoming,
        None,
        "foreign_pending",
    )
    .await?;
    ensure!(
        pending.peer
            == (ContactPeer::Agent {
                actor_id: ActorId::account(agent.agent_account.clone()),
                controller_account_id: local.account.clone(),
            }),
        "foreign Contact list lost the requesting Agent's controller binding"
    );
    foreign.controller.accept_contact(&agent.runtime).await?;
    contact(
        &agent.runtime,
        &ActorId::account(foreign.account.clone()),
        ContactState::Accepted,
        Some(ContactScope::DirectMessage),
        "agent_accepted",
    )
    .await?;
    let DirectConversationResolveResponseBody::CreationRequired {
        next_founding_input,
    } = crate::scenarios::direct_conversation_founding_live::resolve_after_contact(
        &agent.runtime,
        peer,
    )
    .await?
    else {
        bail!("authorized remote Agent cannot author Direct founding")
    };
    let (_, governor) = next_founding_input
        .founding_authority_evidence
        .participants_and_founder()?;
    ensure!(governor.as_account_id() == Some(&foreign.account));
    let DirectConversationFoundingAuthorityEvidence::Human {
        contact_round_evidence,
    } = next_founding_input.founding_authority_evidence
    else {
        bail!("foreign participant cannot use controller authority")
    };
    let (realm, unit, group) = agent_founding_unit(
        &agent,
        &foreign.station,
        &foreign.account,
        &contact_round_evidence.contact_round_id,
    )?;
    for submission in &unit.events {
        ensure!(
            submission.event.actor_id.as_account_id() == Some(&agent.agent_account)
                && submission
                    .event
                    .producer_proof
                    .as_ref()
                    .is_some_and(|proof| proof.verification_method == agent.verification_method)
        );
    }
    let outcome = accepted_founding(&agent.runtime, &unit).await?;
    ensure!(outcome.status == AggregateAcceptanceStatus::Committed);
    verify_accepted_group(&group, &unit, &outcome.commits[4])?;
    let replay = accepted_founding(&agent.runtime, &unit).await?;
    ensure!(
        replay.status == AggregateAcceptanceStatus::Duplicate
            && replay.commits[4].committed_at == outcome.commits[4].committed_at
            && arkret_canonical::canonical_json_bytes(&replay.commits)?
                == arkret_canonical::canonical_json_bytes(&outcome.commits)?
    );
    crate::scenarios::direct_conversation_founding_live::forward::verify_forward(
        (
            &local.station,
            local
                .station
                .owned_database_url()
                .context("Agent database")?,
        ),
        (
            &foreign.station,
            foreign
                .station
                .owned_database_url()
                .context("governance database")?,
        ),
        &unit,
        &outcome,
    )
    .await?;
    for server in [&local.station, &foreign.station] {
        crate::scenarios::direct_conversation_founding_live::wait_for_peer_founding_commits(
            server
                .owned_database_url()
                .context("Direct founding database")?,
            &realm,
            &outcome.commits,
        )
        .await?;
    }
    Ok(())
}
