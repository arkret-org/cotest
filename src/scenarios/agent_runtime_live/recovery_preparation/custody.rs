//! Cold replacement verifies its own history grant and signs completion only
//! after decrypting the original profile and reading the addressed cleanup.
use arkret_event_draft::{EventContentEnvelopesExt as _, EventPayloadExt as _};
use arkret_models_crypto::{
    ContentCleanupInventory, ContentRecoveryCheckpoint, ContentRecoveryState,
    ContentRootBackupEntry, ContentRootSecret, ContentScopeCleanup, EventContentMaterial,
    HistoryRequest,
};
use arkret_wire::{CommittedEventFullView, CommittedEventRef, EventKind};

use super::*;
use crate::harness::CanonicalJsonBody as _;
use crate::scenarios::mls_lifecycle_live::{Member, accepted_full_view};

pub(super) struct Enrollment {
    add: CommittedEventFullView,
    controller_group: arkret::ArkretMlsGroup,
}

pub(super) async fn enroll(
    deployment: &ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    initial: &pcr_backup::InitialBackup,
) -> Result<Enrollment> {
    let controller =
        Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let mut group = arkret::ArkretMlsGroup::restore_from_state_record(&initial.controller_group)?;
    let genesis = initial
        .packet
        .contents
        .iter()
        .find_map(|i| i.root_context.as_ref())
        .context("Agent first root")?;
    let original = accepted_full_view(&controller.client, &genesis.genesis_event_ref).await?;
    let (add, enrolled) = crate::harness::heap_future(|| {
        crate::scenarios::sidecar_authority_live::private_reply::join_agent(
            &controller,
            agent,
            &mut group,
            &original.event,
        )
    })
    .await?;
    ensure!(
        enrolled.local_content_endpoint()?.actor_id
            == ActorId::account(agent.agent_account.clone())
    );
    // The old runtime's private group is dropped here; only the established controller keeps a
    // group.
    Ok(Enrollment {
        add,
        controller_group: group,
    })
}

fn reference(full: &CommittedEventFullView) -> CommittedEventRef {
    CommittedEventRef {
        event_id: full.event.event_id.clone(),
        commit_id: full.commit.commit_id.clone(),
        stream_ref: full.commit.stream_ref.clone(),
        stream_position: full.commit.stream_position,
    }
}

async fn submit(client: &TestActorClient, event: Event) -> Result<CommittedEventFullView> {
    let body = arkret_wire::AuthoritySubmitRequestBody::Event(
        crate::publication::initial_submission(event.clone(), "")?,
    );
    let result: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            client.post("/_arkret/self/events").canonical_json(&body)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    result.validate_for_request(&body)?;
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
        ..
    } = result
    else {
        bail!("native history event did not commit")
    };
    let original = accepted_full_view(client, &event.event_id).await?;
    ensure!(original.commit == commit && original.event == event);
    Ok(original)
}

async fn upload_final_root(
    agent: &AgentRuntimeSession,
    initial: &pcr_backup::InitialBackup,
    rekey: &recovery_roster::RekeyedRuntime,
) -> Result<ContentScopeCleanup> {
    let prior = initial
        .packet
        .contents
        .iter()
        .find_map(|i| i.root_context.as_ref())
        .context("PCR root context")?;
    let mut context = prior.clone();
    context.epoch = rekey.group.epoch();
    context.group_state_ref = rekey.removed.event.event_id.clone();
    let secret = rekey.group.export_content_root(&context)?;
    let root_ref = arkret_crypto::content_history::content_root_ref(&secret, &context)?;
    let root = ContentRootBackupEntry {
        item_kind: arkret_models_crypto::ContentRootItemKind::ContentEpochRoot,
        secret_id: format!("root_{}", root_ref.as_str().trim_start_matches("sha256:")),
        root_ref: root_ref.clone(),
        root_context: context.clone(),
        root_base64url: secret,
    };
    let packet = pcr_backup::packet(
        agent,
        &initial.series,
        Some(&initial.packet),
        vec![root],
        &agent.runtime_key,
    )?;
    let own = agent
        .runtime
        .sdk()
        .own_station_result_client()?
        .context("activated Agent runtime")?;
    let ack = own.put_own_key_backup(&packet).await?;
    ensure!(
        ack.value()?.backup_id == packet.backup_id
            && ack.value()?.ciphertext_digest == packet.ciphertext_digest
    );
    Ok(ContentScopeCleanup::Rekeyed {
        effective_scope: context.effective_scope,
        genesis_event_ref: context.genesis_event_ref,
        winning_commit: reference(&rekey.removed),
        remaining_old_leaf_count: 0,
        root_refs: vec![root_ref],
        backup_refs: vec![packet.backup_id],
    })
}

async fn publish_grant(
    deployment: &ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    prepared: &ContentRecoveryPreparation,
    request: &EventId,
    add: &CommittedEventFullView,
    root: &ContentRootBackupEntry,
) -> Result<EventId> {
    let controller =
        Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let provision = accepted_full_view(&controller.client, &agent.custody_authorization).await?;
    let authorized = accepted_full_view(&controller.client, &agent.key_authorization).await?;
    let request = accepted_full_view(&controller.client, request).await?;
    let grant = garth::mls::content_history::seal_agent_pcr_root_for_replacement(
        &provision,
        &authorized,
        prepared,
        &request,
        add,
        root,
        Utc::now(),
    )?;
    let scope = ScopeRef::realm(agent.agent_pcr.clone());
    let mut raw = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::MlsHistoryGrant.as_str(),
        scope.clone(),
        ActorId::account(agent.agent_account.clone()),
        serde_json::to_value(grant)?,
        arkret_canonical::normalize_timestamp_canonical(Utc::now()),
    )?;
    raw.executed_by = Some(controller.actor.clone());
    raw.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(agent.delegation.as_str())
            .map_err(anyhow::Error::msg)?,
    );
    // A valid Device signature with the runtime's key authorization cannot
    // substitute for the original controller delegation.
    let mut wrong = raw.clone();
    wrong.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(agent.key_authorization.as_str())
            .map_err(anyhow::Error::msg)?,
    );
    let wrong = sign(
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            wrong,
            agent.agent_pcr.digest_suite_code().digest_suite(),
        )?,
        &controller.method,
        controller.key.to_bytes(),
    )?;
    let attempt = arkret_wire::AuthoritySubmitRequestBody::Event(
        crate::publication::initial_submission(wrong.clone(), "")?,
    );
    let response = controller
        .client
        .post("/_arkret/self/events")
        .canonical_json(&attempt)?
        .send()
        .await?;
    ensure!(
        matches!(
            response.status(),
            StatusCode::FORBIDDEN | StatusCode::CONFLICT
        ),
        "a different authorization reference must reject a correctly signed grant: {}",
        response.status()
    );
    ensure!(
        controller
            .client
            .get(&format!(
                "/_arkret/self/committed-events/{}",
                wrong.event_id
            ))
            .send()
            .await?
            .status()
            == StatusCode::NOT_FOUND,
        "rejected grant acquired a committed original"
    );
    let event = sign(
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            raw,
            agent.agent_pcr.digest_suite_code().digest_suite(),
        )?,
        &controller.method,
        controller.key.to_bytes(),
    )?;
    Ok(submit(&controller.client, event).await?.event.event_id)
}

async fn reopen_profile(
    agent: &AgentRuntimeSession,
    grant_ref: &EventId,
    request: &garth::mls::content_history::PendingHistoryRequest,
    profile: &arkret_wire::CommittedEventView,
    producer: &arkret_models_crypto::ContentEndpoint,
) -> Result<()> {
    let original = accepted_full_view(&agent.runtime, grant_ref).await?;
    let grant = original.event.as_mls_history_grant()?;
    let [entry] = grant.entries.as_slice() else {
        bail!("expected the original Agent PCR epoch only")
    };
    let arkret_models_crypto::HistoryKeySelector::EpochRoot {
        root_context,
        root_ref,
        ..
    } = &entry.selector
    else {
        bail!("expected a closed PCR root")
    };
    let key = request.open_entry(&grant, entry, Utc::now())?;
    let root = ContentRootSecret::new(key.as_slice().try_into()?);
    let received = agent
        .runtime
        .sdk()
        .committed_event_get(&profile.commit().event_ref)
        .await?;
    ensure!(
        &received == profile
            && arkret_crypto::content_history::content_root_ref(&root, root_context)? == *root_ref
    );
    let event = received
        .reducer_input()
        .context("original encrypted profile")?;
    let slots = event.event_content_envelopes()?;
    let [slot] = slots.as_slice() else {
        bail!("original single encrypted profile slot")
    };
    let envelope = &slot.envelope;
    let material = EventContentMaterial::from_original(
        event,
        envelope,
        root_context.clone(),
        producer.clone(),
    )?;
    let domain = arkret::mls_basic_credential_identity(event.actual_signer())?;
    let header = envelope.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        event.scope_ref.clone(),
        event.kind.as_str(),
        std::str::from_utf8(&domain)?,
        None,
        material,
    )?;
    ensure!(
        arkret_crypto::content_history::open_content(&root, &header, &envelope.ciphertext)?
            == pcr_backup::PRIVATE_FIELDS
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn complete(
    deployment: &ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    prepared: &ContentRecoveryPreparation,
    inventory: &ContentRecoveryInventory,
    initial: &pcr_backup::InitialBackup,
    mut enrolled: Enrollment,
    custodian_root: &ContentRootBackupEntry,
    mut state: ContentRecoveryCheckpoint,
    old: &TestActorClient,
) -> Result<()> {
    let rekey = crate::harness::heap_future(|| {
        recovery_roster::replace_runtime_leaf(
            deployment,
            agent,
            inventory,
            &enrolled.add,
            &mut enrolled.controller_group,
        )
    })
    .await?;
    let hpke = arkret_crypto::hpke::generate_x25519_keypair()?;
    let body = HistoryRequest {
        recipient: rekey.group.local_content_endpoint()?,
        recipient_hpke_key_base64url: arkret_canonical::base64url_encode(hpke.public_key()),
        history_cut: reference(&rekey.removed),
        expires_at: arkret_canonical::normalize_timestamp_canonical(
            Utc::now() + chrono::Duration::minutes(8),
        ),
        current_list_space_ids: None,
    };
    ensure!(body.recipient == prepared.replacement);
    let event = agent.author_scoped_event(
        EventKind::MlsHistoryRequest,
        ScopeRef::realm(agent.agent_pcr.clone()),
        serde_json::to_value(body)?,
        vec![],
    )?;
    let pending =
        garth::mls::content_history::PendingHistoryRequest::new(event.clone(), hpke.private_key())?;
    let request = submit(&agent.runtime, event).await?;
    let grant = publish_grant(
        deployment,
        agent,
        prepared,
        &request.event.event_id,
        &enrolled.add,
        custodian_root,
    )
    .await?;
    let stale = old
        .get(&format!("/_arkret/self/committed-events/{grant}"))
        .send()
        .await?;
    ensure!(
        matches!(
            stale.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "superseded runtime history grant read returned {}",
        stale.status()
    );
    let stale_body = stale.bytes().await?;
    ensure!(
        !String::from_utf8_lossy(&stale_body).contains("sealed_key_base64url"),
        "superseded runtime received sealed history material"
    );
    reopen_profile(agent, &grant, &pending, &initial.profile, &initial.producer).await?;
    let cleanup = ContentCleanupInventory {
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
        scope_cleanups: vec![upload_final_root(agent, initial, &rekey).await?],
    };
    let bytes = arkret_canonical::canonical_json_bytes(&cleanup)?;
    let cleanup_ref = arkret_wire::BlobRef::new(format!(
        "ak:blob:sha256:{}",
        arkret_canonical::sha256_hex(&bytes)
    ))?;
    ensure!(
        agent
            .runtime
            .sdk()
            .blob_download(&cleanup_ref, None)
            .await?
            == bytes
    );
    let coverage = checkpoint::verify_coverage(&agent.runtime, inventory).await?;
    ensure!(coverage.head == state.coverage_head_digest);
    ensure!(
        coverage.protected_originals.as_slice()
            == std::slice::from_ref(&initial.profile.commit().event_ref),
        "Agent ready requires reopening every encrypted original in the frozen PCR"
    );
    state.state = ContentRecoveryState::Ready;
    state.cleanup_completed = true;
    state.restored_event_count = coverage.originals;
    state.cleanup_inventory_digest = Some(arkret_crypto::content_history::recovery_cleanup_digest(
        inventory, &cleanup,
    )?);
    state.cleanup_blob_ref = Some(cleanup_ref);
    state.validate()?;
    let signed = checkpoint::runtime_event(agent, &state)?;
    let ready = submit(&agent.runtime, signed.clone()).await?;
    ensure!(ready.event.executed_by.is_none() && submit(&agent.runtime, signed).await? == ready);
    Ok(())
}
