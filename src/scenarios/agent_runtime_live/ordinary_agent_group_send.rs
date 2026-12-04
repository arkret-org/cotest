//! Send an ordinary Realm message from an admitted Agent leaf and verify the
//! exact accepted message at the controller's independently installed leaf.

use super::*;
use crate::harness::heap_future;

pub async fn run_ordinary_agent_group_send() -> Result<()> {
    let deployment =
        coauth_session_evidence::actual_agent_deployment("ordinary-agent-group-send").await?;
    let station = &deployment.station;
    let controller = &deployment.controller;
    let account = &deployment.account;
    let created = controller
        .create_realm_with(json!({
            "title": "Ordinary Agent group messages", "public": false, "join_rule": "public",
            "plaintext_visible_services": [station.service_id()],
        }))
        .await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("created Realm")?)?;
    let generation = EventId::new(
        created["event_response"]["commits"]
            .as_array()
            .and_then(|commits| commits.last())
            .and_then(|commit| commit["event_ref"].as_str())
            .context("controller membership in the accepted founding unit")?,
    )?;
    let strand = controller.default_strand_id(realm.as_str())?;

    controller
        .grant_realm_actions_to(
            realm.as_str(),
            &controller.actor,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    let completed = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_UPLOAD_CREATE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_READ_CLAIM_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_READ_MANIFEST_HEAD_V1,
        ServiceOperationId::SELF_MLS_READ_ROSTER_AUTHORITY_V1,
        ServiceOperationId::SELF_MLS_READ_GROUP_STATE_MATERIAL_V1,
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        "ak.event.read",
        "ak.message.create",
    ])?;
    let actions = completed.iter().map(String::as_str).collect::<Vec<_>>();
    let mut scope = requested_scope(&actions)?;
    scope.resources.push(serde_json::from_value(
        json!({"kind":"realm","realm_id":realm}),
    )?);
    let mut agent = heap_future(|| {
        AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::BusinessCoauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            controller,
            account,
            "ordinary-group-agent",
            scope,
            None,
        )
    })
    .await?;
    let mut membership = MembershipPayload::join(
        realm.clone(),
        ActorId::account(agent.agent_account.clone()),
        "controller enables its Agent in the project",
    );
    membership.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: account.clone(),
        controller_membership_generation_ref: generation,
        controller_terminal_event_ref: None,
    });
    controller
        .submit_event(realm.as_str(), "ak.member.state", membership.to_value()?)
        .await?;
    let selection = arkret::ParticipationReplaceRequestBody {
        target_scope: arkret::ParticipationScope::Realm {
            realm_id: realm.clone(),
        },
        selection: arkret::ParticipationBits {
            message_creation_allowed: true,
            ..arkret::ParticipationBits::NONE
        },
        expected_version: 0,
    };
    let selected = controller
        .sdk()
        .agent_participation_replace(agent.agent_account.principal_id.as_str(), &selection)
        .await?;
    ensure!(
        selected
            .participation_entries
            .iter()
            .any(|entry| entry.target_scope == selection.target_scope
                && entry.version == 1
                && entry.selection == selection.selection),
        "controller selection was not accepted"
    );
    let mode = arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
        agent_account_id: agent.agent_account.clone(),
        controller_account_id: account.clone(),
        interaction_mode:
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
        expected_commit_id: None,
    };
    controller
        .submit_event(
            realm.as_str(),
            arkret_wire::EventKind::AgentInteractionSet.as_str(),
            serde_json::to_value(mode)?,
        )
        .await?;
    controller
        .grant_realm_actions_to(
            realm.as_str(),
            agent.agent_did.as_str(),
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    let (reader, _) =
        heap_future(|| business_session(station, &deployment.coauth, &agent, &actions, &realm))
            .await?;
    agent.runtime = reader;
    let groups = heap_future(|| {
        direct_mls_evidence::enroll_ordinary_group(station, controller, &agent, &realm)
    })
    .await?;
    let (writer, claims) =
        heap_future(|| business_session(station, &deployment.coauth, &agent, &actions, &realm))
            .await?;
    for required in [
        "ak.event.read",
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        "ak.message.create",
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
    ] {
        ensure!(
            claims
                .scopes
                .iter()
                .any(|granted| granted.as_str() == required),
            "missing active sender authority for {required}"
        );
    }
    ensure!(!claims.scopes.iter().any(
        |granted| granted.as_str() == ServiceOperationId::SELF_KEYS_BACKUPS_RESOURCE_REPLACE_V1
    ));
    agent.runtime = writer;
    heap_future(|| send_and_read(controller, &agent, &realm, &strand, groups)).await
}

pub(super) async fn business_session(
    station: &ArkretServer,
    issuer: &crate::scenarios::_helpers::coauth_bootstrap::SpawnedCoauth,
    agent: &AgentRuntimeSession,
    actions: &[&str],
    realm: &RealmId,
) -> Result<(
    TestActorClient,
    arkret_models_identity::SessionGrantMetadata,
)> {
    let base = issuer.base_url();
    let request = coauth_session_evidence::build_runtime_session_request(
        station,
        base,
        &agent.agent_account.principal_id,
        &agent.key_authorization,
        &agent.verification_method,
        &agent.runtime_key,
        actions,
        arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope {
            realm_ids: vec![realm.clone()],
            strand_ids: vec![],
            track_names: vec![],
        },
    )?;
    let outcome = coauth_session_evidence::issue_native_business_grant(
        station,
        base,
        &request,
        &agent.runtime_key,
    )
    .await?;
    let claims = content_session_evidence::observed_issued_metadata(
        &issuer.pg.connect_url,
        outcome.session_grant.as_str(),
    )
    .await?;
    let runtime = station
        .client_with_issued_agent_session(
            agent.agent_did.as_str(),
            RUNTIME_FRAGMENT,
            agent.runtime_key.clone(),
            base,
            request,
            outcome,
        )
        .await?;
    Ok((runtime, claims))
}

/// Publish the first message using the controller's own admitted leaf, device and backup series.
/// The opposite endpoint receives only the public Event identifier through this fixture.
pub(super) async fn publish_controller_message(
    controller: &TestActorClient,
    group: &mut arkret::ArkretMlsGroup,
    reference: &EventId,
    realm: &RealmId,
    strand: &str,
    direct_binding: Option<&EventId>,
) -> Result<EventId> {
    let content = arkret::ContentBlock::text("Project discussion is open");
    let principal = controller
        .principal
        .as_ref()
        .context("onboarded controller Device")?;
    let method = arkret_wire::DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let station = arkret_wire::DidCoreId::new(controller.service_id().to_owned())?;
    let mut event = crate::harness::event_envelope_with_signing_identity(
        &controller.actor,
        realm.as_str(),
        arkret_wire::EventKind::MessageCreate.as_str(),
        json!({"strand_id":strand,"track_name":"discussion","content":content}),
        principal.device_signing_key.to_bytes(),
        &method,
        Some(&station),
    );
    if let Some(binding) = direct_binding {
        event.authorization_ref = Some(
            arkret::AuthorizationRef::new(
                "ak.authority.direct_conversation_participant.v1".to_owned(),
            )
            .map_err(anyhow::Error::msg)?,
        );
        event.semantic_refs.push(arkret::SemanticRef::new(
            binding.to_string(),
            "direct_conversation_binding",
        ));
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut event,
            principal.device_signing_key.to_bytes(),
        )?;
    }
    let (event, _) =
        crate::harness::content::seal_device_message(controller, group, reference, event).await?;
    let account = event
        .actor_id
        .as_account_id()
        .context("controller Device author")?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        controller,
        account,
        &controller.device_id,
        &event,
    )
    .await?;
    Ok(event.event_id)
}

pub(super) async fn seal_agent_reply(
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    state_ref: &EventId,
    first: &EventId,
    event: Event,
    plaintext: &[u8],
) -> Result<Event> {
    // content-history §§2–3 and 8.2: the Agent PCR's custody does not authorize
    // publication of a business root. Only use signed public protection references
    // from a group original that this Agent can independently read and decrypt.
    let opened =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&agent.runtime, first).await?;
    ensure!(
        &opened.event.event_id == first
            && opened.event.kind == arkret_wire::EventKind::MessageCreate
            && opened.event.scope_ref == event.scope_ref
            && opened.event.actual_signer() == &ActorId::account(agent.controller_account.clone())
    );
    let envelope: arkret::EncryptedEnvelope =
        serde_json::from_value(opened.event.payload["encrypted_content"].clone())?;
    ensure!(envelope.encryption_context.group_state_ref() == state_ref);
    let original =
        content_sidecar_evidence::open_message(&agent.runtime, group, &opened.event).await?;
    ensure!(
        original
            == arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(
                "Project discussion is open"
            ))?
    );
    let mut material =
        crate::harness::content::original_material(&agent.runtime, group, &opened.event, &envelope)
            .await?;
    let root = group.export_content_root(&material.content_context.root_context)?;
    let reference = arkret_crypto::content_history::content_root_ref(
        &root,
        &material.content_context.root_context,
    )?;
    ensure!(
        material.content_context.root_ref == reference
            && material.protection.root_refs == [reference]
            && !material.protection.backup_refs.is_empty()
            && material.protection.blob_refs.is_empty()
    );
    material.content_context.producer = group.local_content_endpoint()?;
    ensure!(
        material.content_context.producer.actor_id == ActorId::account(agent.agent_account.clone())
            && matches!(&material.content_context.producer.endpoint,
            arkret::MlsWelcomeRecipientEndpoint::AgentRuntime { verification_method } if verification_method == &agent.verification_method)
    );
    material.content_context.content_key_salt =
        arkret_crypto::content_history::fresh_content_key_salt()?;
    let key = arkret_crypto::content_history::derive_content_key(&root, &material.content_context)?;
    material.key_commitment =
        arkret_crypto::content_history::content_key_commitment(&material.content_context, &key)?;
    material.outer_event = arkret_models_crypto::EventContentMaterial::outer_event_for(&event)?;
    let mut reply = event;
    crate::harness::content::seal_message(group, &mut reply, state_ref, plaintext, material)?;
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut reply,
        agent.runtime_key.to_bytes(),
    )?;
    Ok(reply)
}

async fn send_and_read(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    realm: &RealmId,
    strand: &str,
    mut groups: direct_mls_evidence::MemberGroups,
) -> Result<()> {
    let content = arkret::ContentBlock::text("Agent reply to the project");
    let plaintext = arkret::canonical::canonical_json_bytes(&content)?;
    let event = actor_private_event(
        arkret_wire::EventKind::MessageCreate,
        &agent.agent_account,
        realm,
        json!({"strand_id":strand,"track_name":"discussion","content":content}),
        &agent.verification_method,
        agent.runtime_key.to_bytes(),
    )?;
    ensure!(
        groups.agent.epoch() == 1
            && groups.controller.epoch() == 1
            && groups.agent.verified_leaf_bindings()?.len() == 2
            && groups.controller.verified_leaf_bindings()?.len() == 2
    );
    let first = heap_future(|| {
        publish_controller_message(
            controller,
            &mut groups.controller,
            &groups.state_ref,
            realm,
            strand,
            None,
        )
    })
    .await
    .context("controller publishes the first protected project message")?;
    let reply = heap_future(|| {
        seal_agent_reply(
            agent,
            &mut groups.agent,
            &groups.state_ref,
            &first,
            event,
            &plaintext,
        )
    })
    .await?;
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &agent.runtime,
        "/_arkret/self/events",
        &crate::publication::initial_submission(reply.clone(), "")?,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Agent group message rejected: {status} {result}"
    );
    let response: AuthoritySubmitResponseBody = serde_json::from_value(result)?;
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = response
    else {
        bail!("expected a newly committed message");
    };
    let accepted =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(controller, &reply.event_id)
            .await?;
    ensure!(
        accepted.event == reply
            && accepted.commit == commit
            && accepted.event.actor_id == ActorId::account(agent.agent_account.clone())
    );
    verify_accepted_sender(controller, agent, &accepted).await?;
    let received: arkret::EncryptedEnvelope = serde_json::from_value(
        accepted
            .event
            .payload
            .get("encrypted_content")
            .context("accepted Agent ciphertext")?
            .clone(),
    )?;
    ensure!(received.encryption_context.group_state_ref() == &groups.state_ref);
    let sender = arkret::mls_basic_credential_identity(accepted.event.actual_signer())?;
    let header = received.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        accepted.event.scope_ref.clone(),
        accepted.event.kind.as_str(),
        std::str::from_utf8(&sender)?,
        None,
        crate::harness::content::original_material(
            controller,
            &groups.controller,
            &accepted.event,
            &received,
        )
        .await?,
    )?;
    let received =
        arkret::mls::encrypted_envelope_to_payload_with_verified_header(&received, header)?;
    ensure!(
        groups.controller.decrypt_payload(&received)? == plaintext,
        "controller did not recover the authenticated Agent message"
    );
    eprintln!(
        "[ordinary-agent-group-send] epoch=1 verified_leaves=2 decrypted_message={}",
        accepted.event.event_id
    );
    Ok(())
}

async fn verify_accepted_sender(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    accepted: &arkret_wire::CommittedEventFullView,
) -> Result<()> {
    let original = arkret::CommittedEventRef {
        event_id: accepted.event.event_id.clone(),
        commit_id: accepted.commit.commit_id.clone(),
        stream_ref: accepted.commit.stream_ref.clone(),
        stream_position: accepted.commit.stream_position,
    };
    let query = arkret::SignerKeysQueryRequestBody {
        request_id: RequestId::new(format!("ak:request:{}", unique_uuid7()))?,
        realm_id: accepted.event.realm_id.clone(),
        recipient_account_id: Some(agent.controller_account.clone()),
        recipient_actor_id: None,
        queries: vec![arkret::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret::HistoricalSignerKeyQuerySender::Agent {
                actor: accepted.event.actor_id.clone(),
                verification_method: agent.verification_method.clone(),
                committed_event_ref: original,
            },
        }],
    };
    let evidence = controller.sdk().signer_keys_query(&query).await?;
    evidence.validate_for_request(&query)?;
    let [arkret::SignerKeyResolution::HistoricalResolved { key, .. }] =
        evidence.resolutions.as_slice()
    else {
        bail!("missing historical Agent signing key for the accepted message")
    };
    let bytes = arkret::base64url_decode(key.public_key_base64url.as_str().as_bytes())?;
    ensure!(
        key.authorization_ref.event_id == agent.key_authorization
            && key.authorization_ref.stream_ref.realm_id() == &agent.agent_pcr
            && bytes == agent.runtime_key.verifying_key().to_bytes()
    );
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        accepted
            .event
            .producer_proof
            .as_ref()
            .context("Agent message proof")?,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(&accepted.event)?,
        &accepted.event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw { bytes },
        arkret::canonical::DigestSuite::Sha256,
    )?;
    Ok(())
}
