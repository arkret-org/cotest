//! Verify the home Station's immutable private history cut with each recipient's own session.
use std::path::Path;

use arkret_models_collaboration::agent_sidecar::SidecarHistorySnapshotExt;
use arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow;
use arkret_wire::{CommitStreamRef, CommittedEventView, RealmStateSnapshot, SidecarId};
use garth::own_station_results::OwnStationReplica;
use garth::{CursorScope, CursorStore, FileStore};

use super::*;
use crate::scenarios::protocol_payloads::snapshot_head_disclosure::{
    account_detail_frame, by_ref_request, realm_detail,
};

mod readmission;
pub(super) use readmission::verify_readmission;

fn window_filter(realm: &RealmId, stream: &CommitStreamRef) -> serde_json::Value {
    json!({"realm_ids":[realm], "stream_refs":[stream], "max_window_event_count":1})
}

/// The first limited window can only preview a cut whose predecessor H has never issued.
fn check_window(
    entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    stream: &CommitStreamRef,
    event: &EventId,
    preceding: Option<&RealmStreamWindow>,
    recipient: &str,
    transport: &str,
) -> Result<RealmStreamWindow> {
    let [window] = entry
        .streams
        .as_deref()
        .context("missing private stream windows")?
    else {
        bail!("{recipient} {transport}: expected only the selected personal stream");
    };
    let rows = entry
        .committed_events
        .as_deref()
        .context("missing private window rows")?;
    eprintln!(
        "[personal-sidecar-window] recipient={recipient} transport={transport} selected={} limited={} complete={} preview={:?} basis={} rows={} next={} head={} first_event={:?} anchor={:?} target={}",
        &window.stream_ref == stream,
        window.limited,
        window.complete,
        window.preview_only,
        window.window_start_basis.is_some(),
        rows.len(),
        window.next_position,
        window.head_commit_ref,
        rows.first().map(|row| row.commit().event_ref.as_str()),
        window
            .window_start_basis
            .as_ref()
            .map(|basis| (basis.anchor_position, basis.anchor_commit_ref.as_str())),
        serde_json::to_string(&window.stream_ref)?
    );
    ensure!(
        &window.stream_ref == stream
            && window.limited
            && window.complete
            && window.max_window_event_count == 1,
        "{recipient} {transport}: selected a different or incomplete window"
    );
    let [tail] = rows else {
        bail!("{recipient} {transport}: expected the newly accepted message");
    };
    let commit = tail.commit();
    ensure!(
        &commit.stream_ref == stream
            && &commit.event_ref == event
            && commit.commit_id == window.head_commit_ref
            && commit.stream_position.checked_add(1) == Some(window.next_position),
        "{recipient} {transport}: window did not end at the new message"
    );
    if let Some(prior) = preceding {
        let basis = window.window_start_basis.as_ref().with_context(|| {
            format!("{recipient} {transport}: missing previously issued anchor")
        })?;
        ensure!(
            window.preview_only != Some(true)
                && commit.previous_commit_ref.as_ref() == Some(&prior.head_commit_ref)
                && commit.stream_position == prior.next_position
                && basis.anchor_commit_ref == prior.head_commit_ref
                && basis.anchor_position.checked_add(1) == Some(prior.next_position),
            "{recipient} {transport}: basis is not the observed predecessor"
        );
    } else {
        ensure!(
            window.preview_only == Some(true) && window.window_start_basis.is_none(),
            "{recipient} {transport}: the initial limited window must not advertise an unissued anchor"
        );
    }
    Ok(window.clone())
}

async fn issued(
    client: &TestActorClient,
    stream: &CommitStreamRef,
    event: &EventId,
    prior: Option<&RealmStreamWindow>,
    recipient: &str,
) -> Result<RealmStreamWindow> {
    let realm = stream.realm_id();
    let frame = account_detail_frame(client, window_filter(realm, stream)).await?;
    let entry = realm_detail(&frame, realm.as_str())?;
    check_window(&entry, stream, event, prior, recipient, "http")
}

/// Exercise physical delivery on a fresh authenticated WSS connection for this endpoint.
async fn delivered(
    station: &crate::harness::ArkretServer,
    client: &TestActorClient,
    http_cut: &RealmStateSnapshot,
    requested: &RealmStreamWindow,
    event: &EventId,
    owner: bool,
) -> Result<(RealmStreamWindow, String)> {
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketDataPayload, WebSocketOpenParameters,
        WebSocketServerFrame,
    };
    use arkret_wire::websocket_binding::WebSocketOperationId;

    use crate::scenarios::websocket_live as socket;

    let realm = &http_cut.realm_id;
    let target = &requested.stream_ref;
    let (mut connection, _) = socket::authenticated(station, client).await?;
    let channel = if owner {
        "private-history-owner"
    } else {
        "private-history-agent"
    };
    let params = WebSocketAccountOpenParameters {
        filter: Some(serde_json::from_value(window_filter(realm, target))?),
        ..Default::default()
    };
    socket::open(
        &mut connection,
        channel,
        WebSocketOpenParameters::Account(params),
        WebSocketOperationId::AccountStreamSubscribe,
    )
    .await?;
    let frame = socket::until(&mut connection, |f| {
        matches!(f,
        WebSocketServerFrame::Data{channel_id,payload:WebSocketDataPayload::Account(frame)}
            if channel_id==channel && frame.realms.as_ref().is_some_and(|r|!r.entries.is_empty()))
    })
    .await?;
    let WebSocketServerFrame::Data {
        payload: WebSocketDataPayload::Account(frame),
        ..
    } = frame
    else {
        bail!("expected an Account data delivery");
    };
    frame.validate()?;
    ensure!(
        frame.realms.as_ref().is_some_and(|r| r.entries.len() == 1),
        "unrequested Realm detail on the private channel"
    );
    let entry = realm_detail(&frame, realm.as_str())?;
    let window = check_window(
        &entry,
        target,
        event,
        Some(requested),
        if owner { "owner" } else { "agent" },
        "wss",
    )?;
    check_selected_detail(&entry, http_cut, target, owner)?;
    if owner {
        ensure!(
            entry
                .current
                .as_ref()
                .is_some_and(|state| state.stream_heads.iter().any(|h| &h.stream_ref == target)),
            "missing owner's selected private head"
        );
    }
    let after = frame.cursor.context("original Account window cursor")?;
    eprintln!(
        "[personal-sidecar-window] channel={channel} account_cursor_sha256={}",
        arkret_canonical::sha256_hex(after.as_bytes())
    );
    socket::finish(&mut connection).await?;
    Ok((window, after))
}

fn check_selected_detail(
    entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
    http_cut: &RealmStateSnapshot,
    target: &CommitStreamRef,
    owner: bool,
) -> Result<()> {
    ensure!(
        entry.unavailable.is_none()
            && entry.member_roster.is_none()
            && entry.account_data.is_none()
            && entry.state_at_window_start.is_none()
            && entry.event_states.is_none()
            && entry.summary.is_none()
            && entry.unread_notifications.is_none(),
        "unrelated or unavailable projection in a selected private window"
    );
    ensure!(
        entry
            .streams
            .iter()
            .flatten()
            .all(|window| &window.stream_ref == target)
            && entry
                .committed_events
                .iter()
                .flatten()
                .all(|row| &row.commit().stream_ref == target),
        "private window returned an unselected stream or committed event"
    );
    if !owner {
        ensure!(
            entry.current.is_none() && entry.baseline.is_none(),
            "Agent private delivery contains a PCR state projection"
        );
    }
    let Some(state) = &entry.current else {
        return Ok(());
    };
    let [reference] = http_cut
        .history_basis
        .as_ref()
        .context("verified source cut")?
        .accepted_dependency_refs
        .as_slice()
    else {
        bail!("expected one verified creation dependency");
    };
    ensure!(state.realm_id==http_cut.realm_id && state.stream_heads.iter().all(|h|&h.stream_ref==target || (owner && h.stream_ref==reference.stream_ref)),
            "physical current advertised an unreadable stream head");
    for current in &state.entries {
        let arkret_wire::CurrentState::Value {
            source_stream_ref,
            selector,
            revision,
            ..
        } = current;
        if source_stream_ref != target {
            ensure!(
                *source_stream_ref == reference.stream_ref
                    && revision.commit_id == reference.commit_id
                    && revision.stream_position == reference.stream_position
                    && matches!(selector,arkret_wire::CurrentSelector::Sidecar{sidecar_id}
                    if matches!(target,CommitStreamRef::Sidecar{sidecar_id:id,..} if id==sidecar_id)),
                "physical current disclosed an unrelated source row"
            );
        }
    }
    Ok(())
}

/// Resume the original Account cursor on the same endpoint after a different Sidecar was created.
async fn resume_agent_window(
    station: &crate::harness::ArkretServer,
    client: &TestActorClient,
    cut: &RealmStateSnapshot,
    target: &CommitStreamRef,
    after: String,
) -> Result<()> {
    use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind;
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketAccountOpenParameters, WebSocketChannelControlPayload, WebSocketDataPayload,
        WebSocketOpenParameters, WebSocketServerFrame,
    };
    use arkret_wire::websocket_binding::WebSocketOperationId;

    use crate::scenarios::websocket_live as socket;

    let (mut connection, _) = socket::authenticated(station, client).await?;
    let channel = "private-history-agent-resume";
    socket::open(
        &mut connection,
        channel,
        WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            after: Some(after),
            catchup: Some(true),
            filter: Some(serde_json::from_value(window_filter(
                &cut.realm_id,
                target,
            ))?),
            ..Default::default()
        }),
        WebSocketOperationId::AccountStreamSubscribe,
    )
    .await?;
    tokio::time::timeout(socket::WAIT, async {
        loop {
            match socket::next(&mut connection).await? {
                WebSocketServerFrame::Data {
                    channel_id,
                    payload: WebSocketDataPayload::Account(frame),
                } if channel_id == channel => {
                    frame.validate()?;
                    if let Some(details) = &frame.realms {
                        for (realm_id, entry) in &details.entries {
                            ensure!(
                                realm_id == cut.realm_id.as_str(),
                                "unselected Realm in Agent continuation"
                            );
                            check_selected_detail(entry, cut, target, false)?;
                        }
                    }
                }
                WebSocketServerFrame::ChannelControl {
                    channel_id,
                    payload: WebSocketChannelControlPayload::Account(frame),
                    ..
                } if channel_id == channel => {
                    frame.validate()?;
                    ensure!(
                        frame.interrupt()?.is_none(),
                        "Agent continuation interrupted: {:?}",
                        frame.kind
                    );
                    if frame.kind == AccountSubscribeFrameKind::CatchupComplete {
                        return Ok::<(), anyhow::Error>(());
                    }
                }
                WebSocketServerFrame::ChannelControl {
                    channel_id,
                    payload: WebSocketChannelControlPayload::Heartbeat(_),
                    ..
                } if channel_id == channel => {}
                _ => bail!("unexpected frame on the Agent Account continuation"),
            }
        }
    })
    .await??;
    socket::finish(&mut connection).await
}

async fn verify_home_signature(
    client: &TestActorClient,
    snapshot: &RealmStateSnapshot,
) -> Result<()> {
    let signer_did =
        arkret_identity::verification_method_did(snapshot.signature.verification_method.as_str())?;
    ensure!(
        signer_did.as_str().starts_with("did:webvh:"),
        "the Station must sign with a method-native historical DID: {signer_did}"
    );
    let signer_id = arkret_wire::project_did_to_core_id(&signer_did)?;
    ensure!(
        signer_id.as_str() == client.service_id(),
        "the Snapshot signer must be the governing Station"
    );
    let resolution = client
        .sdk()
        .open_service_resolution(&signer_id)
        .await
        .context("live Station service resolution")?;
    let document = arkret_identity::authenticated_service_document_at(
        &resolution,
        &signer_id,
        snapshot.signature.created_at,
    )
    .context("Station history at the Snapshot signing time")?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &snapshot.signature.verification_method,
        &signer_did,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    let key = arkret_identity::resolve_verification_method_key_from_document(
        &document,
        snapshot.signature.verification_method.as_str(),
    )?
    .public_key;
    let unsigned = arkret_canonical::unsigned_value(snapshot, &["signature"])?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &key,
    )
    .context("Snapshot must verify under the historical Station key")?;
    Ok(())
}

async fn verify_cut(
    client: &TestActorClient,
    realm: &RealmId,
    window: &RealmStreamWindow,
    create: &Event,
    owner: bool,
) -> Result<RealmStateSnapshot> {
    let native = client
        .sdk()
        .own_station_result_client()?
        .context("recipient's own Station session")?;
    let basis = window
        .window_start_basis
        .as_ref()
        .context("exact window basis")?;
    let bound = native.snapshot_by_ref(realm, &basis.snapshot_ref).await?;
    garth::own_station_results::consume_bound_snapshot(&bound, realm)?;
    let snapshot = bound.value()?;
    verify_home_signature(client, snapshot).await?;
    let history = snapshot
        .history_basis
        .as_ref()
        .context("signed recipient basis")?;
    ensure!(
        &history.account_id == native.session()?.account_id()
            && history.stream_ref == window.stream_ref
    );
    let [reference] = history.accepted_dependency_refs.as_slice() else {
        bail!("personal history must cite exactly the accepted creation");
    };
    let pcr = CommitStreamRef::Realm {
        realm_id: realm.clone(),
    };
    ensure!(reference.stream_ref == pcr && reference.event_id == create.event_id);
    let response = native.committed_event_get(&reference.event_id).await?;
    let row = response.value()?;
    let CommittedEventView::Full(original) = row else {
        bail!("H withheld the authorized creation");
    };
    ensure!(
        reference.matches(row)
            && arkret_canonical::canonical_json_bytes(&original.event)?
                == arkret_canonical::canonical_json_bytes(create)?
    );
    snapshot.validate_sidecar_history_create(original)?;
    let heads = &snapshot.visible_stream_heads;
    let floors = &snapshot.retention_and_history_floor.stream_floors;
    let count = if owner { 2 } else { 1 };
    ensure!(heads.len() == count && floors.len() == count);
    for stream in std::iter::once(&window.stream_ref).chain(owner.then_some(&pcr)) {
        let head = heads
            .iter()
            .find(|h| &h.stream_ref == stream)
            .context("signed head of readable stream")?;
        let floor = floors
            .iter()
            .find(|f| &f.stream_ref == stream)
            .context("signed floor of readable stream")?;
        ensure!(floor.oldest_position <= head.stream_position);
        let scan = native
            .scan_commit_stream(&arkret_wire::StreamScanRequestBody {
                realm_id: realm.clone(),
                stream_ref: stream.clone(),
                direction: arkret_wire::StreamScanDirection::After(
                    head.stream_position.checked_sub(1),
                ),
                limit: 1,
            })
            .await?;
        let scan = scan.value()?;
        ensure!(
            scan.readable_floor
                .as_ref()
                .context("real readable floor")?
                .oldest_position
                == floor.oldest_position
        );
        let [ending] = scan.committed_events.as_slice() else {
            bail!("could not verify the signed stream head");
        };
        ensure!(
            ending.commit().commit_id == head.commit_id
                && ending.commit().stream_position == head.stream_position
        );
    }
    Ok(snapshot.clone())
}

/// Run Garth's bound original, historical signer and window verifier before writing a stream
/// checkpoint. Each endpoint has its own store. Reopening verifies that the result survived the
/// live session.
async fn persist_window(
    client: &TestActorClient,
    realm: &RealmId,
    window: &RealmStreamWindow,
    path: &Path,
) -> Result<String> {
    let native = client
        .sdk()
        .own_station_result_client()?
        .context("live native session")?;
    let mut replica = OwnStationReplica::new(realm.clone());
    garth::history_recovery::window_pages(&native, realm, None, &mut replica, window)
        .await?
        .context("verified private window")?;
    let head = replica
        .head(&window.stream_ref)
        .context("verified Sidecar head")?;
    ensure!(
        head.commit_id == window.head_commit_ref
            && head.stream_position.checked_add(1) == Some(window.next_position)
    );
    let cursor = serde_json::to_string(head)?;
    let scope = CursorScope::CommitStream {
        service_id: Some(native.session()?.account_id().station_id.clone()),
        stream_ref: window.stream_ref.clone(),
    };
    FileStore::open(path)?
        .save(scope.clone(), cursor.clone())
        .await?;
    let stored = FileStore::open(path)?
        .load(scope)
        .await?
        .context("persisted stream head")?;
    ensure!(stored == cursor);
    let mut reopened = OwnStationReplica::new(realm.clone());
    reopened
        .restore_checkpoint_head(&native, &serde_json::from_str(&stored)?)
        .await?;
    ensure!(reopened.head(&window.stream_ref) == Some(head));
    Ok(cursor)
}

async fn advance_owner_pcr(owner: &Member) -> Result<EventId> {
    let client = &owner.client;
    let project = client
        .create_realm_with(
            json!({"title":"Independent private history source","public":false,
        "join_rule":"public","plaintext_visible_services":[client.service_id()]}),
        )
        .await?;
    let realm = RealmId::new(project["realm_id"].as_str().context("new project")?)?;
    let strand = arkret_wire::StrandId::new(
        project["default_strand_id"]
            .as_str()
            .context("new project Strand")?,
    )?;
    let (request, _accepted) =
        ensure_controller_sidecar(client, &owner.account, &realm, &strand).await?;
    let SidecarEnsureRequestBody::Commit(unit) = request else {
        bail!("expected a new independent Sidecar");
    };
    Ok(unit.create_event.event_id)
}

async fn membership(
    owner: &Member,
    agent: &AgentRuntimeSession,
    realm: &RealmId,
    sidecar: &SidecarId,
    predecessor: &EventId,
    joined: bool,
) -> Result<EventId> {
    let mut payload = json!({"agent_account_id":agent.agent_account,"membership":if joined {"join"} else {"leave"},
                           "predecessor_event_ref":predecessor});
    if joined {
        payload["private_reply_allowed"] = json!(true);
    }
    let mut change = owner
        .client
        .author_event(realm.as_str(), "ak.sidecar.member.state", payload)
        .await?;
    change.scope_ref = ScopeRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    crate::harness::refresh_typed_event_proof_with_signing_seed(&mut change, owner.key.to_bytes())?;
    let accepted = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &owner.client,
        &owner.account,
        owner.device.as_str(),
        &change,
    )
    .await?;
    ensure!(accepted.event_ref == change.event_id);
    Ok(change.event_id)
}

pub(super) struct ControllerMessages<'a> {
    pub group: &'a mut arkret::ArkretMlsGroup,
    pub state: &'a arkret_wire::CommittedEventFullView,
    pub strand: &'a arkret_wire::StrandId,
}

impl ControllerMessages<'_> {
    async fn publish(&mut self, owner: &Member) -> Result<EventId> {
        let (accepted, _) = controller_message(owner, self.group, self.state, self.strand).await?;
        Ok(accepted.event_id)
    }
}

struct RecipientWindows {
    agent_window: RealmStreamWindow,
    agent_after: String,
    owner_window: RealmStreamWindow,
    agent_cut: RealmStateSnapshot,
    owner_cut: RealmStateSnapshot,
}

async fn recipient_windows(
    station: &crate::harness::ArkretServer,
    owner: &Member,
    agent: &AgentRuntimeSession,
    create: &Event,
    stream: &CommitStreamRef,
    messages: &mut ControllerMessages<'_>,
) -> Result<RecipientWindows> {
    let h = &owner.client;
    let a = &agent.runtime;
    let realm = &create.realm_id;
    // Put a new, never requested predecessor above the enrollment floor.
    messages.publish(owner).await?;
    let first = messages.publish(owner).await?;
    let agent_preview = issued(a, stream, &first, None, "agent").await?;
    let owner_preview = issued(h, stream, &first, None, "owner").await?;
    let second = messages.publish(owner).await?;
    let agent_http = issued(a, stream, &second, Some(&agent_preview), "agent").await?;
    let owner_http = issued(h, stream, &second, Some(&owner_preview), "owner").await?;
    let agent_source = verify_cut(a, realm, &agent_http, create, false).await?;
    let owner_source = verify_cut(h, realm, &owner_http, create, true).await?;
    // The freshly published message makes a one-row WSS window above the separately issued HTTP
    // cut.
    let third = messages.publish(owner).await?;
    let (agent_window, agent_after) =
        delivered(station, a, &agent_source, &agent_http, &third, false).await?;
    let (owner_window, _) = delivered(station, h, &owner_source, &owner_http, &third, true).await?;
    let agent_cut = verify_cut(a, realm, &agent_window, create, false).await?;
    let owner_cut = verify_cut(h, realm, &owner_window, create, true).await?;
    ensure!(agent_cut.snapshot_id != owner_cut.snapshot_id);
    Ok(RecipientWindows {
        agent_window,
        agent_after,
        owner_window,
        agent_cut,
        owner_cut,
    })
}

pub(super) async fn verify(
    station: &crate::harness::ArkretServer,
    owner: &Member,
    agent: &AgentRuntimeSession,
    create: &Event,
    enroll: &Event,
    mut messages: ControllerMessages<'_>,
) -> Result<()> {
    let ScopeRef::Sidecar {
        realm_id: realm,
        sidecar_id: sidecar,
    } = &enroll.scope_ref
    else {
        bail!("expected the accepted Sidecar enrollment");
    };
    let stream = CommitStreamRef::Sidecar {
        realm_id: realm.clone(),
        sidecar_id: sidecar.clone(),
    };
    let h = &owner.client;
    let a = &agent.runtime;
    let RecipientWindows {
        agent_window,
        agent_after,
        owner_window,
        agent_cut,
        owner_cut,
    } = Box::pin(recipient_windows(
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
    let checkpoint = persist_window(a, realm, &agent_window, &db).await?;
    persist_window(
        h,
        realm,
        &owner_window,
        &directory.path().join("owner-stream.json"),
    )
    .await?;
    let independent = advance_owner_pcr(owner).await?;
    let owner_native = h
        .sdk()
        .own_station_result_client()?
        .context("owner session")?;
    let update = owner_native.committed_event_get(&independent).await?;
    let pcr_head = owner_cut
        .visible_stream_heads
        .iter()
        .find(|v| matches!(v.stream_ref, CommitStreamRef::Realm { .. }))
        .context("owner's original PCR head")?;
    ensure!(
        update.value()?.commit().stream_ref == pcr_head.stream_ref
            && update.value()?.commit().stream_position > pcr_head.stream_position
    );
    ensure!(verify_cut(a, realm, &agent_window, create, false).await? == agent_cut);
    ensure!(verify_cut(h, realm, &owner_window, create, true).await? == owner_cut);
    resume_agent_window(station, a, &agent_cut, &stream, agent_after).await?;
    let leave = membership(owner, agent, realm, sidecar, &enroll.event_id, false).await?;
    let scope = CursorScope::CommitStream {
        service_id: Some(agent.agent_account.station_id.clone()),
        stream_ref: stream,
    };
    for enabled in [false, true] {
        if enabled {
            membership(owner, agent, realm, sidecar, &leave, true).await?;
        }
        let mode = h.sdk().agent_sidecar_get(sidecar).await?;
        ensure!(
            mode.desired_agent_ids
                .contains(&agent.agent_account.principal_id)
                == enabled
        );
        require_unavailable_snapshot(a, &agent_cut.snapshot_id, realm).await?;
        // The owner's independently issued historic object is still available from H in the same
        // state.
        ensure!(
            owner_native
                .snapshot_by_ref(realm, &owner_cut.snapshot_id)
                .await?
                .value()?
                == &owner_cut
        );
        ensure!(persist_window(a, realm, &agent_window, &db).await.is_err());
        ensure!(FileStore::open(&db)?.load(scope.clone()).await?.as_ref() == Some(&checkpoint));
    }
    println!(
        "[personal-sidecar-history] preview_recipients=2 http_exact_recipients=2 ws_owner=1 ws_agent=1 ws_agent_resume=1 agent_source=1 owner_ranges=2 independent_pcr=1 durable_checkpoint=1 old_refs_denied=2 create={}",
        create.event_id
    );
    Ok(())
}

async fn require_unavailable_snapshot(
    client: &TestActorClient,
    snapshot: &arkret_wire::RealmSnapshotId,
    realm: &RealmId,
) -> Result<()> {
    let rejection = by_ref_request(client, snapshot, realm.as_str())
        .send()
        .await?;
    let status = rejection.status();
    let problem: serde_json::Value = rejection.json().await?;
    ensure!(
        matches!(
            (status, problem["type"].as_str()),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some("https://arkret.org/problems/realm_state_snapshot_unavailable")
            ) | (
                StatusCode::FORBIDDEN,
                Some("https://arkret.org/problems/capability_denied")
            )
        ),
        "unexpected old-generation by-ref problem {status}: {problem}"
    );
    Ok(())
}
