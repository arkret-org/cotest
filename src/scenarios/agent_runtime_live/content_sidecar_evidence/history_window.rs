use std::path::Path;

use arkret_models_collaboration::sidecar::SidecarHistorySnapshotExt as _;
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AccountFilter, AccountSubscribeParameters,
};
use arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow;
use arkret_wire::{CommittedEventFullView, CommittedEventView, RealmStateSnapshot, StreamRef};
use garth::{CursorScope, CursorStore, FileStore};

use super::*;

async fn verify_window_audience(
    expected: &StreamRef,
    station: &crate::harness::ArkretServer,
    entry: &arkret_models_collaboration::sync_frames::account_subscribe::SidecarSyncEntry,
) -> Result<()> {
    ensure!(&entry.window.stream_ref == expected);
    let resolution = serde_json::from_value(
        crate::harness::expect_json(
            station.http().get(station.url(&format!(
                "/_arkret/open/services/{}/resolution",
                station.service_id()
            ))),
            StatusCode::OK,
        )
        .await?,
    )?;
    garth::verify_sidecar_audience_state(
        entry
            .audience_state
            .as_ref()
            .context("missing current audience")?,
        expected,
        station.service_id(),
        &resolution,
        None,
    )?;
    Ok(())
}

async fn window(
    station: &crate::harness::ArkretServer,
    reader: &TestActorClient,
    stream: &StreamRef,
) -> Result<RealmStreamWindow> {
    let request = AccountSubscribeParameters {
        filter: Some(window_filter(stream)),
        ..Default::default()
    };
    let batch = reader
        .sdk()
        .account_subscribe_batch(&request)
        .await
        .context("subscribe to the selected personal Sidecar")?;
    let window = batch
        .frames
        .iter()
        .flat_map(|f| f.sidecar_windows.iter().flatten())
        .find(|entry| &entry.window.stream_ref == stream)
        .context("missing selected personal history window")?;
    verify_window_audience(stream, station, window).await?;
    Ok(window.window.clone())
}

fn window_filter(stream: &StreamRef) -> AccountFilter {
    AccountFilter {
        stream_refs: Some(vec![stream.clone()]),
        max_window_event_count: Some(1),
        ..Default::default()
    }
}

async fn websocket_window(
    station: &crate::harness::ArkretServer,
    reader: &TestActorClient,
    expected: &RealmStreamWindow,
    agent: bool,
) -> Result<String> {
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketDataPayload, WebSocketOpenParameters,
        WebSocketServerFrame,
    };
    use arkret_wire::websocket_binding::WebSocketOperationId;

    use crate::scenarios::websocket_live as ws;

    let mut socket = ws::authenticated(station, reader).await?.0;
    let channel = "sidecar-history";
    ws::open(
        &mut socket,
        channel,
        WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            filter: Some(window_filter(&expected.stream_ref)),
            ..Default::default()
        }),
        WebSocketOperationId::AccountStreamSubscribe,
    )
    .await?;
    let next = ws::until(&mut socket, |frame| {
        matches!(frame, WebSocketServerFrame::Data {
        channel_id, payload: WebSocketDataPayload::Account(frame)
    } if channel_id == channel && frame.sidecar_windows.as_ref().is_some_and(|windows| !windows.is_empty()))
    })
    .await?;
    let WebSocketServerFrame::Data {
        payload: WebSocketDataPayload::Account(frame),
        ..
    } = next
    else {
        bail!("missing private WebSocket window");
    };
    frame.validate()?;
    if agent {
        ensure!(frame.realms_page.is_none());
    }
    let [detail] = frame
        .sidecar_windows
        .as_deref()
        .context("missing private WebSocket window")?
    else {
        bail!("unexpected private WebSocket streams")
    };
    verify_window_audience(&expected.stream_ref, station, detail).await?;
    let actual = &detail.window;
    ensure!(
        actual.stream_ref == expected.stream_ref
            && actual.head_commit_ref == expected.head_commit_ref
            && actual.preview_only != Some(true)
    );
    let delivered = actual
        .window_start_basis
        .as_ref()
        .context("missing signed WebSocket start")?;
    let prior = expected
        .window_start_basis
        .as_ref()
        .context("missing signed HTTP start")?;
    ensure!(
        delivered.accepted_dependency_refs == prior.accepted_dependency_refs
            && delivered.governance_generation == prior.governance_generation
    );
    let signed = reader
        .sdk()
        .realm_state_snapshot_by_ref(&actual.stream_ref, &delivered.snapshot_ref)
        .await?;
    signed.validate_purpose()?;
    let basis = signed
        .history_basis
        .as_ref()
        .context("missing signed WebSocket history basis")?;
    ensure!(
        signed.snapshot_id == delivered.snapshot_ref
            && basis.stream_ref == actual.stream_ref
            && basis.anchor_commit_ref == delivered.anchor_commit_ref
            && basis.anchor_position == delivered.anchor_position
            && Some(basis.accepted_dependency_refs.as_slice())
                == delivered.accepted_dependency_refs.as_deref()
    );
    let rows = detail.committed_events.as_slice();
    let mut previous = &delivered.anchor_commit_ref;
    let mut position = delivered.anchor_position;
    for row in rows {
        let commit = row.commit();
        position = position
            .checked_add(1)
            .context("stream position overflow")?;
        ensure!(
            commit.stream_ref == actual.stream_ref
                && commit.stream_position == position
                && commit.previous_commit_ref.as_ref() == Some(previous)
        );
        previous = &commit.commit_id;
    }
    ensure!(
        previous == &actual.head_commit_ref
            && position.checked_add(1) == Some(actual.next_position)
    );
    let native = reader
        .sdk()
        .own_station_result_client()?
        .context("missing WebSocket recipient session")?;
    ensure!(&basis.account_id == native.session()?.account_id());
    let mut replica = garth::own_station_results::OwnStationReplica::for_sidecar(
        actual
            .stream_ref
            .realm_id()
            .context("private stream missing realm")?
            .clone(),
    );
    crate::harness::heap_future(|| {
        garth::history_recovery::window_pages(&native, None, &mut replica, actual)
    })
    .await?
    .context("could not replay the WebSocket window from its own signed start")?;
    ensure!(
        replica
            .head(&actual.stream_ref)
            .is_some_and(|h| h.commit_id == actual.head_commit_ref)
    );
    let cursor = frame.cursor.clone().context("private WebSocket cursor")?;
    ws::finish(&mut socket).await?;
    Ok(cursor)
}

async fn resume_after_sibling_creation(
    station: &crate::harness::ArkretServer,
    reader: &TestActorClient,
    target: &StreamRef,
    cursor: String,
) -> Result<()> {
    use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind;
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketChannelControlPayload, WebSocketDataPayload,
        WebSocketOpenParameters, WebSocketServerFrame,
    };
    use arkret_wire::websocket_binding::WebSocketOperationId;

    use crate::scenarios::websocket_live as ws;

    let channel = "resume-private-sidecar";
    let mut socket = ws::authenticated(station, reader).await?.0;
    ws::open(
        &mut socket,
        channel,
        WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            after: Some(cursor),
            catchup: Some(true),
            filter: Some(window_filter(target)),
            ..Default::default()
        }),
        WebSocketOperationId::AccountStreamSubscribe,
    )
    .await?;
    tokio::time::timeout(ws::WAIT, async {
        let mut refreshed = false;
        loop {
            match ws::next(&mut socket).await? {
                WebSocketServerFrame::Data {
                    channel_id,
                    payload: WebSocketDataPayload::Account(frame),
                } if channel_id == channel => {
                    frame.validate()?;
                    ensure!(frame.realms_page.is_none());
                    for entry in frame.sidecar_windows.iter().flatten() {
                        verify_window_audience(target, station, entry).await?;
                        refreshed = true;
                        ensure!(
                            &entry.window.stream_ref == target
                                && entry
                                    .committed_events
                                    .iter()
                                    .all(|e| &e.commit().stream_ref == target)
                        );
                    }
                }
                WebSocketServerFrame::ChannelControl {
                    channel_id,
                    payload: WebSocketChannelControlPayload::Account(frame),
                    ..
                } if channel_id == channel => {
                    frame.validate()?;
                    ensure!(frame.interrupt()?.is_none());
                    if frame.kind == AccountSubscribeFrameKind::CatchupComplete {
                        ensure!(refreshed, "reconnect finished without audience");
                        return Ok::<_, anyhow::Error>(());
                    }
                }
                WebSocketServerFrame::ChannelControl {
                    channel_id,
                    payload: WebSocketChannelControlPayload::Heartbeat(_),
                    ..
                } if channel_id == channel => {}
                WebSocketServerFrame::ChannelError { error, .. } => {
                    bail!("Agent continuation refused: {}", error.code)
                }
                _ => bail!("unexpected frame on the Agent continuation"),
            }
        }
    })
    .await??;
    ws::finish(&mut socket).await
}

pub(super) async fn verify_current_creation(
    reader: &TestActorClient,
    account: &AccountId,
    stream: &StreamRef,
    station: &crate::harness::ArkretServer,
) -> Result<()> {
    // A first subscription can only reserve a previously issued anchor.
    // Resolve the Agent's narrow head first. The actual read must still use
    // the window reservation, verify the by-ref signature and match the cut.
    let head = reader.sdk().realm_state_snapshot_head(stream).await?;
    head.validate_purpose()?;
    let (_, reserved, _) = reserve_creation(reader, account, stream, station).await?;
    ensure!(
        reserved == head,
        "private history reservation changed the current anchor"
    );
    Ok(())
}

async fn reserve_creation(
    reader: &TestActorClient,
    account: &AccountId,
    stream: &StreamRef,
    station: &crate::harness::ArkretServer,
) -> Result<(
    RealmStreamWindow,
    RealmStateSnapshot,
    CommittedEventFullView,
)> {
    let window = window(station, reader, stream).await?;
    let basis = window
        .window_start_basis
        .as_ref()
        .context("private history is preview only")?;
    let snapshot = reader
        .sdk()
        .realm_state_snapshot_by_ref(stream, &basis.snapshot_ref)
        .await?;
    snapshot.validate_purpose()?;
    ensure!(
        snapshot.snapshot_id == basis.snapshot_ref
            && snapshot.governance_generation == basis.governance_generation
    );
    let signed = snapshot
        .history_basis
        .as_ref()
        .context("missing signed history basis")?;
    ensure!(
        signed.stream_ref == *stream
            && signed.account_id == *account
            && signed.anchor_position == basis.anchor_position
            && signed.anchor_commit_ref == basis.anchor_commit_ref
            && basis.accepted_dependency_refs.as_deref()
                == Some(&signed.accepted_dependency_refs[..])
    );
    ensure!(signed.accepted_dependency_refs.is_empty());
    let (create, _) = snapshot.sidecar_history_definition()?;
    ensure!(create.stream_ref == *stream && create.stream_position == 0);
    let CommittedEventView::Full(full) = reader.sdk().committed_event_get(&create.event_id).await?
    else {
        bail!("the cited create was withheld")
    };
    let notary = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: station
            .federation_signing_key()?
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    for (signature, unsigned, context) in [
        (
            &snapshot.signature,
            arkret_canonical::unsigned_value(&snapshot, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
        ),
        (
            &full.commit.signature,
            arkret_canonical::unsigned_value(&full.commit, &["signature"])?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
        ),
    ] {
        ensure!(
            &arkret_identity::verification_method_did(signature.verification_method.as_str())?
                == station.service_did()
        );
        arkret_signatures::detached_object::verify_detached_object_signature(
            signature, &unsigned, context, &notary,
        )?;
    }
    snapshot.validate_sidecar_history_create(&full)?;
    Ok((window, snapshot, full))
}

async fn original(
    reader: &TestActorClient,
    account: &AccountId,
    stream: &StreamRef,
    station: &crate::harness::ArkretServer,
    checkpoint_file: &Path,
) -> Result<(RealmStateSnapshot, CommittedEventFullView, String)> {
    let (window, snapshot, full) = reserve_creation(reader, account, stream, station).await?;
    let cursor = websocket_window(
        station,
        reader,
        &window,
        full.event.actor_id.as_account_id() != Some(account),
    )
    .await
    .context("deliver the signed private window over WebSocket")?;
    let native = reader
        .sdk()
        .own_station_result_client()?
        .context("missing bound recipient session")?;
    let mut replica = garth::own_station_results::OwnStationReplica::for_sidecar(
        stream
            .realm_id()
            .context("private stream missing realm")?
            .clone(),
    );
    let pages = crate::harness::heap_future(|| {
        garth::history_recovery::window_pages(&native, None, &mut replica, &window)
    })
    .await?
    .context("signed personal window did not replay")?;
    ensure!(
        !pages.is_empty()
            && replica
                .head(stream)
                .is_some_and(|h| h.commit_id == window.head_commit_ref)
    );
    ensure!(full.event.producer_proof.is_some(), "unsigned create");
    let keys = signer_query(account, &full)?;
    let result = reader.sdk().signer_keys_query(&keys).await?;
    let [arkret::SignerKeyResolution::HistoricalResolved { key, .. }] =
        result.resolutions.as_slice()
    else {
        bail!("historical create signer was unavailable")
    };
    ensure!(key.authorization_ref.stream_ref != *stream && key.governance_generation == 0);
    let pcr = &key.authorization_ref.stream_ref;
    ensure!(
        replica.head(pcr).is_none(),
        "exact create advanced the PCR checkpoint"
    );
    let head = replica
        .head(stream)
        .context("missing verified Sidecar head")?;
    let scope = |stream: &StreamRef| CursorScope::CommitStream {
        service_id: Some(account.station_id.clone()),
        stream_ref: stream.clone(),
    };
    FileStore::open(checkpoint_file)?
        .save(scope(stream), serde_json::to_string(head)?)
        .await?;
    let disk = FileStore::open(checkpoint_file)?;
    let saved = disk
        .load(scope(stream))
        .await?
        .context("missing saved Sidecar head")?;
    ensure!(disk.load(scope(pcr)).await?.is_none());
    let mut reopened = garth::own_station_results::OwnStationReplica::for_sidecar(
        stream
            .realm_id()
            .context("private stream missing realm")?
            .clone(),
    );
    reopened
        .restore_checkpoint_head(&native, &serde_json::from_str(&saved)?)
        .await?;
    ensure!(reopened.head(stream) == Some(head) && reopened.head(pcr).is_none());

    let proof = full
        .event
        .producer_proof
        .as_ref()
        .context("unsigned create")?;
    let keys = signer_query(account, &full)?;
    let result = reader.sdk().signer_keys_query(&keys).await?;
    let [arkret::SignerKeyResolution::HistoricalResolved { key, .. }] =
        result.resolutions.as_slice()
    else {
        bail!("historical create signer was unavailable")
    };
    ensure!(key.authorization_ref.stream_ref == *pcr && key.governance_generation == 0);
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(&full.event)?,
        &full.event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret::base64url_decode(key.public_key_base64url.as_str().as_bytes())?,
        },
        full.event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok((snapshot, full, cursor))
}

fn signer_query(
    account: &AccountId,
    full: &CommittedEventFullView,
) -> Result<arkret::SignerKeysQueryRequestBody> {
    let proof = full
        .event
        .producer_proof
        .as_ref()
        .context("unsigned private create")?;
    let device = full
        .event
        .account_device_producer()?
        .context("missing controller device")?;
    Ok(arkret::SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: Vec::new(),
        request_id: RequestId::new(format!("ak:request:{}", unique_uuid7()))?,
        stream_ref: full.commit.stream_ref.clone(),
        recipient_account_id: Some(account.clone()),
        recipient_actor_id: None,
        queries: vec![arkret::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret::HistoricalSignerKeyQuerySender::AccountDevice {
                actor: full.event.actor_id.clone(),
                device_id: device.device_id,
                verification_method: proof.verification_method.clone(),
                committed_event_ref: arkret::HistoricalTargetRef {
                    event_id: full.event.event_id.clone(),
                    commit_id: full.commit.commit_id.clone(),
                    stream_position: full.commit.stream_position,
                },
            },
        }],
    })
}

async fn assert_signer_withheld(
    reader: &TestActorClient,
    account: &AccountId,
    full: &CommittedEventFullView,
) -> Result<()> {
    let request = signer_query(account, full)?;
    let result = reader.sdk().signer_keys_query(&request).await?;
    result.validate_for_request(&request)?;
    ensure!(
        matches!(
            result.resolutions.as_slice(),
            [arkret::SignerKeyResolution::Unavailable { .. }]
        ),
        "unexpected historical signer disclosure"
    );
    Ok(())
}

async fn remove_agent_leaf(
    owner: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    state: &CommittedEventFullView,
    base: &arkret_wire::MlsGroupValue,
    sidecar: &arkret_wire::RealmId,
) -> Result<arkret_wire::CommittedEventFullView> {
    let scope = &state.event.scope_ref;
    ensure!(
        base.current_mls_commit_event_ref == state.event.event_id && base.epoch == group.epoch()
    );
    let withdrawn = owner.client.sdk().sidecar_get(sidecar).await?;
    ensure!(
        withdrawn
            .participant_authority
            .desired_agents
            .as_deref()
            .is_none_or(<[_]>::is_empty)
            && withdrawn.effective_endpoints.is_empty()
    );
    let epoch = base.epoch.checked_add(1).context("next Remove epoch")?;
    let binding = arkret::MlsGovernanceBindingPayload::sidecar(
        sidecar.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        epoch,
        base.current_key_access_revision,
        withdrawn.participant_authority.digest()?,
    )?;
    let actor = ActorId::account(agent.agent_account.clone());
    let removed = group
        .remove_members_by_actor_with_governance_binding(std::slice::from_ref(&actor), &binding)?;
    ensure!(removed.removed_actors == [actor] && removed.removed_leaves.len() == 1);
    let (payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            group,
            base.current_mls_commit_event_ref.clone(),
            base.current_key_access_revision,
            &removed.commit,
            binding,
        )?;
    let mut event = owner
        .client
        .author_event(
            owner
                .client
                .sdk()
                .sidecar_get(scope.require_realm_id().context("Sidecar group")?)
                .await?
                .sidecar
                .source_realm_id
                .as_str(),
            "ak.mls.commit",
            serde_json::to_value(payload)?,
        )
        .await?;
    event.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof_with_signing_seed(&mut event, owner.key.to_bytes())?;
    crate::scenarios::cross_station_mls_welcome::submit_mls_commit(&material, owner, &event, &[])
        .await?;
    let accepted =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&owner.client, &event.event_id)
            .await?;
    ensure!(group.install_accepted_commit(&accepted, base)? == epoch);
    install_roster(&owner.client, owner.actor.clone(), group, &accepted, 2).await?;
    Ok(accepted)
}

pub(super) struct AcceptedHistory<'a> {
    pub add: &'a CommittedEventFullView,
    pub strand: &'a arkret_wire::StrandId,
    pub enrollment: &'a Event,
}

pub(super) async fn verify(
    station: &crate::harness::ArkretServer,
    controller: &Member,
    reader: &TestActorClient,
    agent: &AccountId,
    group: &mut arkret::ArkretMlsGroup,
    history: AcceptedHistory<'_>,
    readmission: Option<(&AgentRuntimeSession, &private_reply::ConsumedAdmission)>,
) -> Result<()> {
    let AcceptedHistory {
        add,
        strand,
        enrollment,
    } = history;
    let stream = &add.commit.stream_ref;
    let enrollment_project = enrollment.require_realm_id()?;
    let parent = StreamRef::Realm {
        realm_id: enrollment_project.clone(),
    };
    let owner = &controller.client;
    // Reserve the first cuts, advance the private stream once, then recover its one-row tail.
    window(station, reader, stream).await?;
    window(station, owner, stream).await?;
    let (message, _) = controller_message(controller, group, add, strand).await?;
    let CommittedEventView::Full(message_original) =
        owner.sdk().committed_event_get(&message.event_id).await?
    else {
        bail!("owner could not read the original private message");
    };
    ensure!(message_original.event == message && message_original.commit.stream_ref == *stream);
    ensure!(
        message_original
            .commit
            .producer_signer_fact_digest
            .is_some(),
        "original private message omitted its device signer fact digest"
    );
    let checkpoint_dir = tempfile::tempdir()?;
    let (agent_original, agent_create, cursor) = original(
        reader,
        agent,
        stream,
        station,
        &checkpoint_dir.path().join("agent.json"),
    )
    .await
    .context("consume Agent's exact private window")?;
    let [only] = &agent_original.visible_stream_heads[..] else {
        bail!("Agent saw the PCR head")
    };
    ensure!(&only.stream_ref == stream);
    let [floor] = &agent_original.retention_and_history_floor.stream_floors[..] else {
        bail!("Agent saw a PCR floor")
    };
    ensure!(&floor.stream_ref == stream && floor.oldest_position == add.commit.stream_position);

    // Create an unrelated private stream for the same controller.
    let project = owner
        .create_realm_with(
            json!({"title":"Other Sidecar history","public":false,"join_rule":"invite"}),
        )
        .await?;
    let project_id = RealmId::new(project["realm_id"].as_str().context("other Realm")?)?;
    let context = arkret_wire::StrandId::new(
        project["default_strand_id"]
            .as_str()
            .context("other Strand")?,
    )?;
    let (other, ..) =
        ensure_controller_sidecar(owner, &controller.account, &project_id, &context).await?;
    let sibling = owner
        .sdk()
        .committed_event_get(&other.create_event.event_id)
        .await?;
    ensure!(sibling.commit().stream_ref == other.create_event.stream_ref()?);
    let CommittedEventView::Full(ref sibling_create) = sibling else {
        bail!("owner cannot read sibling original");
    };
    assert_signer_withheld(reader, agent, sibling_create)
        .await
        .context("sibling private create signer visibility")?;
    let mut mixed = window_filter(stream);
    mixed.stream_refs = Some(vec![stream.clone(), parent.clone()]);
    // client-sync authorizes each channel separately. A mixed filter
    // must neither grant parent details nor drop the eligible private cut.
    let batch = reader
        .sdk()
        .account_subscribe_batch(&AccountSubscribeParameters {
            filter: Some(mixed),
            ..Default::default()
        })
        .await?;
    let mut delivered = false;
    for frame in &batch.frames {
        frame.validate()?;
        ensure!(
            frame.realms_page.is_none() && frame.to_device.is_none(),
            "a private Agent subscription disclosed unrelated Realm or Device data"
        );
        for detail in frame.sidecar_windows.iter().flatten() {
            ensure!(
                &detail.window.stream_ref == stream,
                "mixed filter disclosed another stream"
            );
            verify_window_audience(stream, station, detail).await?;
            delivered = true;
        }
    }
    ensure!(delivered, "mixed filter lost the authorized private window");
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: parent.clone(),
        direction: arkret_wire::StreamScanDirection::Before(None),
        limit: 1,
    };
    // This Agent is independently joined to the project. Its ordinary
    // membership permits the enrolled project head, never a sibling private stream.
    let page = reader
        .post("/_arkret/self/streams/scan")
        .canonical_json(&scan)?
        .send()
        .await?
        .error_for_status()?
        .json::<arkret_wire::StreamScanResponseBody>()
        .await?;
    page.validate_for_request(&scan)?;
    ensure!(
        page.committed_events.len() == 1
            && page.committed_events[0].commit().stream_ref == parent
            && page.committed_events[0].reducer_input() == Some(enrollment),
        "project history did not return the exact current enrollment"
    );
    let sibling_scan = arkret_wire::StreamScanRequestBody {
        stream_ref: sibling_create.commit.stream_ref.clone(),
        ..scan
    };
    crate::harness::expect_api_error(
        reader
            .post("/_arkret/self/streams/scan")
            .canonical_json(&sibling_scan)?,
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    crate::harness::expect_api_error(
        reader.get(&format!(
            "/_arkret/self/committed-events/{}",
            other.create_event.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        reader
            .sdk()
            .realm_state_snapshot_by_ref(stream, &agent_original.snapshot_id)
            .await?
            == agent_original
    );

    resume_after_sibling_creation(station, reader, stream, cursor)
        .await
        .context(
            "resume the original Agent WebSocket cursor after unrelated private stream creation",
        )?;

    // Give the post-update cut a unique Sidecar head before reserving its successor.
    controller_message(controller, group, add, strand).await?;
    window(station, owner, stream).await?;
    controller_message(controller, group, add, strand).await?;
    let (owner_original, ..) = original(
        owner,
        &controller.account,
        stream,
        station,
        &checkpoint_dir.path().join("owner.json"),
    )
    .await
    .context("consume controller's exact private window")?;
    ensure!(
        owner_original
            .visible_stream_heads
            .iter()
            .all(|h| &h.stream_ref == stream)
    );
    ensure!(
        owner_original
            .retention_and_history_floor
            .stream_floors
            .iter()
            .any(|f| &f.stream_ref == stream && f.oldest_position == 0)
    );
    let agent_checkpoint = FileStore::open(checkpoint_dir.path().join("agent.json"))?
        .load(CursorScope::CommitStream {
            service_id: Some(agent.station_id.clone()),
            stream_ref: stream.clone(),
        })
        .await?
        .context("missing durable Agent checkpoint")?;
    let saved_head = serde_json::from_str(&agent_checkpoint)?;
    let native = reader
        .sdk()
        .own_station_result_client()?
        .context("missing Agent session")?;
    let mut request = AccountSubscribeParameters {
        filter: Some(window_filter(stream)),
        ..Default::default()
    };
    let initial = owner.sdk().account_subscribe_batch(&request).await?;
    let prior = initial
        .frames
        .iter()
        .flat_map(|f| f.sidecar_windows.iter().flatten())
        .next()
        .context("owner initial window")?;
    verify_window_audience(stream, station, prior).await?;
    request.after = Some(initial.cursor);
    request.catchup = Some(true);
    let resumed = owner.sdk().account_subscribe_batch(&request).await?;
    let same = resumed
        .frames
        .iter()
        .flat_map(|f| f.sidecar_windows.iter().flatten())
        .next()
        .context("owner reconnect window")?;
    verify_window_audience(stream, station, same).await?;
    let before = prior.audience_state.as_ref().context("initial audience")?;
    let reconnected = same
        .audience_state
        .as_ref()
        .context("reconnected audience")?;
    garth::check_sidecar_audience_successor(before, reconnected)?;
    ensure!(
        before.audience_revision == reconnected.audience_revision
            && before.confirmation_pending == reconnected.confirmation_pending
    );
    ensure!(
        same.window.head_commit_ref == prior.window.head_commit_ref
            && same.committed_events.is_empty()
    );
    request.after = Some(resumed.cursor);
    request.catchup = Some(false);
    let mut removed = None;
    for membership in ["leave", "join"] {
        let mut payload = json!({"realm_id":enrollment_project,"member_actor_id":ActorId::account(agent.clone()),"membership":membership});
        if membership == "join" {
            payload["agent_controller_binding"] =
                enrollment.payload["agent_controller_binding"].clone();
        }
        let revision = owner
            .author_event(enrollment_project.as_str(), "ak.member.state", payload)
            .await?;
        crate::scenarios::human_device_producer_live::submit_and_expect_commit(
            owner,
            &controller.account,
            &owner.device_id,
            &revision,
        )
        .await?;
        if membership == "leave" {
            // Only the parent enrollment changed. No Remove or private business Event yet.
            let changed = owner.sdk().account_subscribe_batch(&request).await?;
            let next = changed
                .frames
                .iter()
                .flat_map(|f| f.sidecar_windows.iter().flatten())
                .next()
                .context("missing audience-only update")?;
            verify_window_audience(stream, station, next).await?;
            ensure!(
                next.window.stream_ref == *stream
                    && next.window.head_commit_ref == same.window.head_commit_ref
                    && next.committed_events.is_empty()
            );
            let updated = next.audience_state.as_ref().context("updated audience")?;
            garth::check_sidecar_audience_successor(reconnected, updated)?;
            ensure!(updated.audience_revision > reconnected.audience_revision);
            crate::harness::expect_api_error(
                reader
                    .post("/_arkret/self/account/subscribe")
                    .json(&serde_json::json!({"filter":window_filter(stream)})),
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::CAPABILITY_DENIED,
            )
            .await?;
        }
        if membership == "leave"
            && let Some((runtime, first)) = readmission
        {
            let arkret_wire::StreamRef::Realm {
                realm_id: sidecar_id,
            } = stream
            else {
                bail!("expected Sidecar")
            };
            removed = Some(
                remove_agent_leaf(
                    controller,
                    runtime,
                    group,
                    add,
                    &first.installed,
                    sidecar_id,
                )
                .await?,
            );
        }
        assert_prior_basis_refused(reader, &agent_original).await?;
        assert_signer_withheld(reader, agent, &agent_create).await?;
        assert_signer_withheld(reader, agent, &message_original).await?;
        let mut reopened = garth::own_station_results::OwnStationReplica::for_sidecar(
            stream
                .realm_id()
                .context("private stream missing realm")?
                .clone(),
        );
        ensure!(
            reopened
                .restore_checkpoint_head(&native, &saved_head)
                .await
                .is_err()
        );
        ensure!(reopened.head(stream).is_none());
    }
    if let Some((runtime, first)) = readmission {
        let removed = removed.context("missing accepted Remove")?;
        let current = private_reply::installed_group_value(&first.installed, &removed)?;
        ensure!(
            current.epoch == 2 && current.current_mls_commit_event_ref == removed.event.event_id
        );
        let second = Box::pin(private_reply::join_history_generation(
            controller,
            runtime,
            group,
            &removed.event,
            Some(&current),
        ))
        .await?;
        ensure!(
            first.claim != second.claim
                && first.keypackage != second.keypackage
                && first.welcome != second.welcome
                && second.receiver.epoch() == 3
        );
        let StreamRef::Realm {
            realm_id: sidecar_id,
        } = stream
        else {
            bail!("expected Sidecar")
        };
        ensure!(
            owner
                .sdk()
                .sidecar_get(sidecar_id)
                .await?
                .effective_endpoints
                .iter()
                .map(|endpoint| &endpoint.agent_account_id)
                .collect::<Vec<_>>()
                == vec![agent]
        );
        // The create is shared across both generations and may become readable again.
        let refused = reader
            .get(&format!(
                "/_arkret/self/realm-state-snapshots/{}",
                agent_original.snapshot_id
            ))
            .send()
            .await?;
        let status = refused.status();
        let problem = refused.json::<arkret_wire::Problem>().await?;
        ensure!(
            (status == StatusCode::FORBIDDEN
                && problem.code() == arkret_wire::ErrorCode::CAPABILITY_DENIED)
                || (status == StatusCode::SERVICE_UNAVAILABLE
                    && problem.code() == arkret_wire::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE)
        );
        window(station, reader, stream).await?;
        controller_message(controller, group, &second.state, strand).await?;
        let mut reopened = garth::own_station_results::OwnStationReplica::for_sidecar(
            stream
                .realm_id()
                .context("private stream missing realm")?
                .clone(),
        );
        ensure!(
            reopened
                .restore_checkpoint_head(&native, &saved_head)
                .await
                .is_err()
                && reopened.head(stream).is_none()
        );
        let (fresh, create, _) = original(
            reader,
            agent,
            stream,
            station,
            &checkpoint_dir.path().join("agent.json"),
        )
        .await?;
        ensure!(fresh.snapshot_id != agent_original.snapshot_id && create == agent_create);
        let [floor] = fresh.retention_and_history_floor.stream_floors.as_slice() else {
            bail!("unexpected second floor")
        };
        ensure!(
            floor.oldest_position == second.state.commit.stream_position
                && floor.oldest_position > saved_head.stream_position
        );
    }
    Ok(())
}

async fn assert_prior_basis_refused(
    reader: &TestActorClient,
    agent_original: &RealmStateSnapshot,
) -> Result<()> {
    let response = reader
        .get(&format!(
            "/_arkret/self/realm-state-snapshots/{}",
            agent_original.snapshot_id
        ))
        .send()
        .await?;
    let status = response.status();
    let problem = response.json::<arkret_wire::Problem>().await?;
    ensure!(
        (status == StatusCode::FORBIDDEN
            && problem.code() == arkret_wire::ErrorCode::CAPABILITY_DENIED)
            || (status == StatusCode::SERVICE_UNAVAILABLE
                && problem.code() == arkret_wire::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE),
        "revoked Agent by-ref returned {status} {}",
        problem.code()
    );
    let (create, _) = agent_original.sidecar_history_definition()?;
    crate::harness::expect_api_error(
        reader.get(&format!(
            "/_arkret/self/committed-events/{}",
            create.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    Ok(())
}
