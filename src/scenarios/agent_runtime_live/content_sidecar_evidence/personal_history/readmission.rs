//! A new MLS enrollment for the same Agent must produce a new usable private checkpoint.
use super::*;

/// A normal client retains its own Account cursor and snapshot reference alongside its Garth head.
#[derive(serde::Serialize, serde::Deserialize)]
struct ResumePoint {
    account: AccountId,
    verification_method: DidUrl,
    stream: CommitStreamRef,
    snapshot: arkret_wire::RealmSnapshotId,
    after: String,
}

async fn remove_agent_leaf(
    owner: &Member,
    agent: &AgentRuntimeSession,
    messages: &mut ControllerMessages<'_>,
    sidecar: &SidecarId,
    base: &arkret_wire::MlsGroupValue,
) -> Result<(
    arkret_wire::CommittedEventFullView,
    arkret_wire::MlsGroupValue,
)> {
    let scope = &messages.state.event.scope_ref;
    ensure!(&base.effective_scope == scope);
    ensure!(
        base.current_mls_commit_event_ref == messages.state.event.event_id
            && base.epoch == messages.group.epoch()
    );
    let withdrawn = owner.client.sdk().agent_sidecar_get(sidecar).await?;
    ensure!(withdrawn.desired_agent_ids.is_empty() && withdrawn.effective_agent_ids.is_empty());
    ensure!(
        withdrawn.mls_context.epoch == Some(base.epoch)
            && withdrawn.mls_context.genesis_event_ref.as_deref()
                == Some(base.genesis_event_ref.as_str())
    );
    let epoch = base.epoch.checked_add(1).context("next Remove epoch")?;
    let binding = arkret::MlsGovernanceBindingPayload::sidecar(
        scope.realm_id().clone(),
        sidecar.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        epoch,
        base.current_key_access_revision,
        withdrawn.mls_context.participant_authority_digest,
    )?;
    let actor = ActorId::account(agent.agent_account.clone());
    let removed = messages
        .group
        .remove_members_by_actor_with_governance_binding(std::slice::from_ref(&actor), &binding)?;
    ensure!(removed.removed_actors == [actor] && removed.removed_leaves.len() == 1);
    let payload = crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
        &owner.client,
        messages.group,
        base.current_mls_commit_event_ref.clone(),
        base.current_key_access_revision,
        &removed.commit,
        binding,
    )
    .await?;
    let mut event = owner
        .client
        .author_event(
            scope.realm_id().as_str(),
            "ak.mls.commit",
            serde_json::to_value(payload)?,
        )
        .await?;
    event.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof_with_signing_seed(&mut event, owner.key.to_bytes())?;
    crate::scenarios::cross_station_mls_welcome::submit_mls_commit(owner, &event, &[]).await?;
    let accepted =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&owner.client, &event.event_id)
            .await?;
    let installed = private_reply::install_history_commit(messages.group, &accepted, base)?;
    ensure!(installed.epoch == epoch);
    install_roster(
        &owner.client,
        owner.actor.clone(),
        messages.group,
        &accepted,
        2, // Genesis and the historical Add remain in the authenticated roster.
    )
    .await?;
    let active = messages.group.verified_leaf_bindings()?;
    ensure!(active.len() == 1 && active[0].actor_id == owner.actor);
    Ok((accepted, installed))
}

pub(in crate::scenarios::agent_runtime_live::content_sidecar_evidence) async fn verify_readmission(
    station: &crate::harness::ArkretServer,
    owner: &Member,
    agent: &AgentRuntimeSession,
    create: &Event,
    enroll: &Event,
    mut messages: ControllerMessages<'_>,
    first: &private_reply::ConsumedAdmission,
) -> Result<()> {
    use std::io::Write as _;
    let ScopeRef::Sidecar {
        realm_id: realm,
        sidecar_id: sidecar,
    } = &enroll.scope_ref
    else {
        bail!("expected a Sidecar enrollment");
    };
    let stream = CommitStreamRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let mode = owner.client.sdk().agent_sidecar_get(sidecar).await?;
    let principal = std::slice::from_ref(&agent.agent_account.principal_id);
    ensure!(mode.desired_agent_ids == principal && mode.effective_agent_ids == principal);
    ensure!(first.receiver.epoch() == 1 && messages.group.epoch() == 1);
    let previous = Box::pin(recipient_windows(
        station,
        owner,
        agent,
        create,
        &stream,
        &mut messages,
    ))
    .await?;
    let directory = tempfile::tempdir()?;
    let db = directory.path().join("agent-stream.json");
    let journal = directory.path().join("agent-resume.json");
    let scope = CursorScope::CommitStream {
        service_id: Some(agent.agent_account.station_id.clone()),
        stream_ref: stream.clone(),
    };
    let original_head = persist_window(&agent.runtime, realm, &previous.agent_window, &db).await?;
    let mut file = std::fs::File::create_new(&journal)?;
    file.write_all(&serde_json::to_vec(&ResumePoint {
        account: agent.agent_account.clone(),
        verification_method: agent.verification_method.clone(),
        stream: stream.clone(),
        snapshot: previous.agent_cut.snapshot_id.clone(),
        after: previous.agent_after,
    })?)?;
    file.sync_all()?;
    drop(file);

    let leave = membership(owner, agent, realm, sidecar, &enroll.event_id, false).await?;
    let (removed, current) = Box::pin(remove_agent_leaf(
        owner,
        agent,
        &mut messages,
        sidecar,
        &first.installed,
    ))
    .await?;
    let rejoin = membership(owner, agent, realm, sidecar, &leave, true).await?;
    ensure!(rejoin != enroll.event_id);
    let pending = owner.client.sdk().agent_sidecar_get(sidecar).await?;
    ensure!(pending.desired_agent_ids == principal && pending.effective_agent_ids.is_empty());
    ensure!(
        pending.mls_context.epoch == Some(current.epoch)
            && pending.mls_context.genesis_event_ref.as_deref()
                == Some(current.genesis_event_ref.as_str())
    );
    ensure!(current.epoch == 2 && current.current_mls_commit_event_ref == removed.event.event_id);
    let next = Box::pin(private_reply::join_history_generation(
        owner,
        agent,
        messages.group,
        &removed.event,
        Some(&current),
    ))
    .await?;
    ensure!(
        first.claim != next.claim
            && first.keypackage != next.keypackage
            && first.welcome != next.welcome
            && first.state.event.event_id != next.state.event.event_id
    );
    let effective = owner.client.sdk().agent_sidecar_get(sidecar).await?;
    ensure!(
        effective.desired_agent_ids == principal
            && effective.effective_agent_ids == principal
            && next.receiver.epoch() == 3
            && messages.group.epoch() == 3
    );

    let old: ResumePoint = serde_json::from_slice(&std::fs::read(&journal)?)?;
    ensure!(
        old.account == agent.agent_account
            && old.verification_method == agent.verification_method
            && old.stream == stream
    );
    let mut current_messages = ControllerMessages {
        group: messages.group,
        state: &next.state,
        strand: messages.strand,
    };
    let fresh = Box::pin(recipient_windows(
        station,
        owner,
        agent,
        create,
        &stream,
        &mut current_messages,
    ))
    .await?;
    let [old_floor] = previous
        .agent_cut
        .retention_and_history_floor
        .stream_floors
        .as_slice()
    else {
        bail!("first Agent floor")
    };
    let [new_floor] = fresh
        .agent_cut
        .retention_and_history_floor
        .stream_floors
        .as_slice()
    else {
        bail!("second Agent floor")
    };
    ensure!(
        fresh.agent_cut.snapshot_id != old.snapshot
            && fresh.agent_after != old.after
            && new_floor.stream_ref == old_floor.stream_ref
            && new_floor.oldest_position > old_floor.oldest_position
    );
    require_unavailable_snapshot(&agent.runtime, &old.snapshot, realm).await?;
    let filter = String::from_utf8(arkret_canonical::canonical_json_bytes(&window_filter(
        realm,
        &old.stream,
    ))?)?;
    let response = agent
        .runtime
        .get("/_arkret/self/account/subscribe")
        .query(&[
            ("filter", filter.as_str()),
            ("catchup", "true"),
            ("after", old.after.as_str()),
        ])
        .send()
        .await?;
    let status = response.status();
    ensure!(
        status.as_u16() == arkret_wire::ErrorCode::CursorRevoked.http_status(),
        "H returned {status} when resuming the previous enrollment's Account cursor"
    );
    let problem: serde_json::Value = response.json().await?;
    ensure!(problem["type"].as_str() == Some("https://arkret.org/problems/cursor_revoked"));
    ensure!(FileStore::open(&db)?.load(scope.clone()).await?.as_ref() == Some(&original_head));
    let new_head = persist_window(&agent.runtime, realm, &fresh.agent_window, &db).await?;
    ensure!(
        new_head != original_head && FileStore::open(&db)?.load(scope).await? == Some(new_head)
    );
    println!(
        "[personal-sidecar-readmission] effective_generations=2 removed_epoch=2 installed_epoch=3 distinct_claims=2 consumed_welcomes=2 old_snapshot_denied=1 old_after_denied=1 checkpoint_retained=1 new_cut_installed=1 create={}",
        create.event_id
    );
    Ok(())
}
