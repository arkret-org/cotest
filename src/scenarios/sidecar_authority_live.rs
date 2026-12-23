//! Real signed Sidecar ensure and independent private stream reads.

use anyhow::{Context, Result, bail, ensure};
use arkret_models_collaboration::sidecar_operations::SidecarEnsureResponseBody;
use arkret_wire::{EventKind, RealmId, StreamRef, StreamScanDirection, StreamScanRequestBody};
use serde_json::json;

use crate::harness::{CanonicalJsonBody, TestServerGroup, expect_json};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::cross_station_mls_welcome::genesis_creator_leaf_authority;
use crate::scenarios::human_device_producer_live::{
    database, membership_payload, station_env, submit_and_expect_commit,
};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;
use crate::scenarios::mls_lifecycle_live::{ACTIVE_SUITE, Member, canonical};

const GROUP: &str = "sidecar-authority-live";

pub(crate) mod private_reply;

pub async fn run() -> Result<()> {
    run_with_genesis_observer(None).await
}

pub async fn run_pending_agent_disclosure() -> Result<()> {
    run_with_options(None, None, true).await
}

pub async fn run_with_genesis_observer(
    observer: Option<&dyn crate::scenarios::mls_lifecycle_live::MlsGenesisObserver>,
) -> Result<()> {
    run_with_observers(observer, None).await
}

pub struct PrivateAgentReadyContext<'a> {
    pub source_realm_id: &'a RealmId,
    pub coauth: &'a MockCoauthIntrospectionServer,
    pub database_url: &'a str,
}

#[async_trait::async_trait(?Send)]
pub trait SidecarSyncObserver {
    fn requires_private_agent_reply(&self) -> bool {
        false
    }

    async fn private_agent_ready(
        &self,
        _controller: &Member,
        _agent: &crate::scenarios::agent_runtime_live::AgentRuntimeSession,
        _controller_group: &mut arkret::ArkretMlsGroup,
        _agent_group: &mut arkret::ArkretMlsGroup,
        _accepted: &arkret_wire::CommittedEventFullView,
        _context: PrivateAgentReadyContext<'_>,
    ) -> Result<()> {
        Ok(())
    }
    async fn before_station(&self, _station: &mut crate::harness::ArkretServer) -> Result<()> {
        Ok(())
    }

    fn recipient_queue_capacity(&self) -> Option<usize> {
        None
    }

    fn requires_recovery_peer(&self) -> bool {
        false
    }

    async fn after_station_checks(
        &self,
        _controller: &Member,
        _genesis: &arkret_wire::Event,
        _coauth: &MockCoauthIntrospectionServer,
        _database_url: &str,
        _recovery_database_url: Option<&str>,
        _servers: &mut TestServerGroup,
    ) -> Result<()> {
        Ok(())
    }

    async fn before_genesis(
        &self,
        controller: &Member,
        scope: &arkret_wire::ScopeRef,
    ) -> Result<()>;
    async fn after_genesis(
        &self,
        controller: &Member,
        other_recipient: &Member,
        genesis: &arkret_wire::Event,
        creator_group: &arkret::ArkretMlsGroup,
        database_url: &str,
    ) -> Result<()>;
}

pub async fn run_with_sync_observer(observer: &dyn SidecarSyncObserver) -> Result<()> {
    run_with_options(
        None,
        Some(observer),
        observer.requires_private_agent_reply(),
    )
    .await
}

async fn run_with_observers(
    observer: Option<&dyn crate::scenarios::mls_lifecycle_live::MlsGenesisObserver>,
    sync_observer: Option<&dyn SidecarSyncObserver>,
) -> Result<()> {
    run_with_options(observer, sync_observer, false).await
}

async fn run_with_options(
    observer: Option<&dyn crate::scenarios::mls_lifecycle_live::MlsGenesisObserver>,
    sync_observer: Option<&dyn SidecarSyncObserver>,
    pending_agent: bool,
) -> Result<()> {
    let Some(database) = database(GROUP)? else {
        ensure!(
            observer.is_none() && sync_observer.is_none(),
            "timestamp evidence requires isolated PostgreSQL"
        );
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let mut node_env = station_env(&database.connect_url, &coauth);
    if let Some(capacity) = sync_observer.and_then(|observer| observer.recipient_queue_capacity()) {
        ensure!(
            capacity > 0,
            "recipient queue fixture capacity must be nonzero"
        );
        node_env.push((
            "COLAND_TO_DEVICE_QUEUE_CAPACITY".into(),
            capacity.to_string(),
        ));
    }
    let recovery_database = if sync_observer.is_some_and(|probe| probe.requires_recovery_peer()) {
        Some(
            crate::scenarios::human_device_producer_live::database(GROUP)?
                .context("Sync recovery requires a distinct governance database")?,
        )
    } else {
        None
    };
    let mut node_envs = vec![node_env];
    if let Some(peer_database) = &recovery_database {
        node_envs.push(station_env(&peer_database.connect_url, &coauth));
    }
    let Some(mut servers) =
        TestServerGroup::try_multi_external_with_node_envs(GROUP, &node_envs).await?
    else {
        ensure!(
            observer.is_none() && sync_observer.is_none(),
            "timestamp evidence requires a real Coland binary"
        );
        return skip_or_fail(GROUP, "prebuilt Coland unavailable");
    };
    if let Some(probe) = sync_observer {
        probe.before_station(servers.server_mut(0)).await?;
    }
    let station = servers.server(0);
    let (client, account) = super::human_device_producer_live::standard_client(
        station,
        &coauth,
        "sidecar-controller",
        "ak:device:01904100-0000-7000-8000-000000002871",
    )
    .await?;
    let controller = Member::from_client(client, account)?;
    let outsider = Member::provision(
        station,
        &coauth,
        "sidecar-outsider",
        "ak:device:01904100-0000-7000-8000-000000002872",
    )
    .await?;
    let created=controller.client.create_realm_with(json!({"title":"Private Sidecar","public":false,"join_rule":"public","plaintext_visible_services":[station.service_id()]})).await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("source Realm")?)?;
    let generation = arkret_wire::EventId::new(
        created["event_response"]["commits"]
            .as_array()
            .and_then(|v| v.last())
            .and_then(|v| v["event_id"].as_str())
            .context("controller join")?,
    )?;
    let join = outsider
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            membership_payload(
                realm.as_str(),
                outsider.account.clone(),
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,
                "Sidecar privacy must exclude another current Realm member",
            )?,
        )
        .await?;
    submit_and_expect_commit(
        &outsider.client,
        &outsider.account,
        outsider.device.as_str(),
        &join,
    )
    .await?;
    let agent = if pending_agent {
        use arkret_wire::ServiceOperationId as Op;
        let mut requested = vec![
            Op::SELF_COMMITTED_EVENT_READ_SCAN_V1,
            Op::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
            Op::SELF_REALM_STREAM_READ_LIST_V1,
            Op::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
            Op::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1,
            Op::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
            Op::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
            Op::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
            Op::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
            Op::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
            Op::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
            Op::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            Op::SELF_CURRENT_STATE_READ_EXACT_V1,
            Op::SELF_DEVICE_MESSAGES_READ_LIST_V1,
            Op::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
            "ak.event.read",
            "ak.object.read",
            "ak.strand.read",
        ];
        if sync_observer.is_some_and(|probe| probe.requires_private_agent_reply()) {
            requested.extend([
                Op::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
                Op::SELF_EVENTS_COMMAND_SUBMIT_V1,
                "ak.message.create",
            ]);
        }
        let operations =
            arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(requested)?;
        let operations = operations.iter().map(String::as_str).collect::<Vec<_>>();
        let scope = serde_json::from_value(serde_json::json!({
            "actions":operations,
            "resources":operations.iter().filter(|action| Op::from_wire(action).is_some())
                .map(|action| serde_json::json!({"kind":"operation","operation":action}))
                .chain(std::iter::once(serde_json::json!({"kind":"realm","realm_id":realm})))
                .collect::<Vec<_>>()
        }))?;
        let mut agent =
            crate::scenarios::agent_runtime_live::AgentRuntimeSession::establish_with_scope(
                station,
                &coauth,
                &controller.client,
                &controller.account,
                "sidecar-pending-reader",
                scope,
            )
            .await?;
        agent.runtime = station
            .bind_native_host_session(agent.runtime.clone(), &coauth)
            .await?;
        Some(agent)
    } else {
        None
    };
    let desired = agent
        .as_ref()
        .map(|agent| vec![agent.agent_account.principal_id.clone()])
        .unwrap_or_default();
    let strand = controller
        .client
        .default_strand_id(realm.as_str())?
        .parse()?;
    let request = controller
        .client
        .sidecar_unit(&realm, "sidecar-live-0001")
        .await?;
    let create = request
        .body
        .create_event
        .as_ref()
        .context("Sidecar founding slot absent")?
        .clone();
    let main = request
        .body
        .main_strand_event
        .as_ref()
        .context("Sidecar founding slot absent")?
        .clone();
    let sidecar_id = arkret_wire::RealmId::from_event_id(&create.event_id);
    let accepted = controller
        .client
        .sdk()
        .sidecar_ensure(&controller.client.verify_publication(request.clone())?)
        .await?;
    accepted.validate_for_request(&request)?;
    ensure!(matches!(
        accepted,
        SidecarEnsureResponseBody::Committed { .. }
    ));
    let view = controller.client.sdk().sidecar_get(&sidecar_id).await?;
    ensure!(view.main_strand_id == arkret_wire::StrandId::from_event_id(&main.event_id));
    ensure!(
        view.participant_authority
            .desired_agents
            .as_deref()
            .is_none_or(<[_]>::is_empty)
            && view.effective_endpoints.is_empty()
    );
    ensure!(
        view.mls_context.is_none(),
        "an accepted ensure without MLS must not fabricate controller readiness"
    );
    expect_json(
        outsider
            .client
            .get(&format!("/_arkret/self/sidecars/{}", sidecar_id)),
        reqwest::StatusCode::NOT_FOUND,
    )
    .await?;
    let replay = controller
        .client
        .sdk()
        .sidecar_ensure(&controller.client.verify_publication(request.clone())?)
        .await?;
    replay.validate_for_request(&request)?;
    ensure!(matches!(
        replay,
        SidecarEnsureResponseBody::Duplicate { .. }
    ));
    let project = realm.clone();
    let stream = StreamRef::Realm {
        realm_id: sidecar_id.clone(),
    };
    let owner_snapshot = controller
        .client
        .sdk()
        .realm_state_snapshot_head(&stream)
        .await?;
    ensure!(
        owner_snapshot
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == stream),
        "controller snapshot omitted its private native head"
    );
    let outsider_snapshot = outsider
        .client
        .sdk()
        .realm_state_snapshot_head(&arkret_wire::StreamRef::Realm {
            realm_id: (project).clone(),
        })
        .await?;
    ensure!(
        !outsider_snapshot
            .visible_stream_heads
            .iter()
            .any(|head| matches!(&head.stream_ref, StreamRef::Realm { realm_id } if *realm_id == sidecar_id)),
        "another Realm member received private native inventory"
    );
    ensure!(
        !outsider_snapshot
            .current_state_entries
            .iter()
            .any(|entry| matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Sidecar { .. }
                        | arkret_wire::CurrentSelector::SidecarContext { .. },
                    ..
                }
            )),
        "another Realm member received private Sidecar typed currents"
    );
    let parent_query = StreamScanRequestBody {
        stream_ref: StreamRef::Realm {
            realm_id: project.clone(),
        },
        direction: StreamScanDirection::After(None),
        limit: 50,
    };
    let public_page = outsider
        .client
        .sdk()
        .scan_commit_stream(&parent_query)
        .await?;
    public_page.validate_for_request(&parent_query)?;
    ensure!(
        public_page
            .committed_events
            .iter()
            .all(|row| row.commit().event_ref != create.event_id
                && row.commit().event_ref != main.event_id),
        "source project stream disclosed a private creation or context association"
    );
    for direction in [
        StreamScanDirection::After(None),
        StreamScanDirection::Before(None),
    ] {
        let query = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction,
            limit: 50,
        };
        let outcome = controller.client.sdk().scan_commit_stream(&query).await?;
        outcome.validate_for_request(&query)?;
        ensure!(
            outcome.committed_events.len() == 2 && !outcome.truncated,
            "private ensure commits"
        );
        for (position, expected) in [(0, &create), (1, &main)] {
            let row = outcome
                .committed_events
                .iter()
                .find(|r| r.commit().stream_position == position)
                .context("missing native position")?;
            ensure!(
                row.commit().stream_ref == stream
                    && row.commit().event_ref == expected.event_id
                    && row.reducer_input().is_some_and(|e| e == expected),
                "private stream original differs"
            );
        }
        let denial = expect_json(
            outsider
                .client
                .post("/_arkret/self/streams/scan")
                .canonical_json(&query)?,
            reqwest::StatusCode::NOT_FOUND,
        )
        .await?;
        ensure!(
            denial["type"] == "https://arkret.org/problems/not_found",
            "another Realm member must receive the universal private scan denial"
        );
    }
    // Activate a real native OpenMLS group after proving the plaintext
    // context unit alone never claims MLS readiness.
    let sidecar = match &stream {
        StreamRef::Realm { realm_id, .. } => realm_id.clone(),
        _ => unreachable!(),
    };
    if let Some(agent) = &agent {
        crate::scenarios::agent_runtime_live::join_controller_agent(
            &controller.client,
            &controller.account,
            &project,
            generation,
            &agent.agent_account,
        )
        .await?;
    }
    let view = controller.client.sdk().sidecar_get(&sidecar).await?;
    let scope = arkret_wire::ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    let binding = arkret::MlsGovernanceBindingPayload::sidecar(
        sidecar.clone(),
        None,
        0,
        0,
        0,
        view.participant_authority.digest()?,
    )?;
    let mut group = controller
        .mls_identity()
        .await?
        .create_group_with_governance_binding(&scope, &binding)?;
    let leaf = genesis_creator_leaf_authority(&mut group, &controller)?;
    let (group_info, tree) = group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let mut genesis=controller.client.author_event(realm.as_str(),EventKind::MlsGenesis.as_str(),canonical(json!({
        "cipher_suite":ACTIVE_SUITE,"group_info_ref":group_info_ref,"ratchet_tree_ref":tree_ref,
        "governance_binding":binding,"creator_leaf_authority":leaf,
    }))?).await?;
    genesis.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof(&mut genesis)?;
    if let Some(probe) = observer {
        probe
            .before(
                &controller,
                &mut genesis,
                &genesis_public,
                &database.connect_url,
            )
            .await?;
    }
    if let Some(probe) = sync_observer {
        probe.before_genesis(&controller, &scope).await?;
    }
    let accepted_genesis =
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &controller.client,
            &controller.account,
            controller.device.as_str(),
            &genesis,
            &genesis_public,
        )
        .await?;
    if let Some(probe) = sync_observer {
        probe
            .after_genesis(
                &controller,
                &outsider,
                &genesis,
                &group,
                &database.connect_url,
            )
            .await?;
    }
    if let Some(probe) = observer {
        probe
            .after(&controller, &genesis, &database.connect_url)
            .await?;
        servers.server_mut(0).restart_external_process().await?;
        probe.after_restart(&controller).await?;
    }
    ensure!(
        accepted_genesis.stream_ref == stream && accepted_genesis.stream_position == 2,
        "Sidecar MLS Genesis reused parent coordinates"
    );
    let ready = controller.client.sdk().sidecar_get(&sidecar).await?;
    ensure!(
        ready
            .mls_context
            .as_ref()
            .is_some_and(|ctx| ctx.current_controller_device_ready && ctx.epoch == 0)
            && ready
                .participant_authority
                .desired_agents
                .as_deref()
                .into_iter()
                .flatten()
                .map(|entry| entry.agent_account_id.principal_id.clone())
                .collect::<Vec<_>>()
                == desired
            && ready.effective_endpoints.is_empty(),
        "native Genesis creator is not ready at its accepted participant cut"
    );
    let material=arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody{
        effective_scope:scope.clone(),epoch:Default::default(),
        group_state_event_id:genesis.event_id.clone(),caller_actor_id:controller.actor.clone(),target_commit_event_ref:genesis.event_id.clone(),target_epoch:0,
        group_info_ref:arkret_wire::BlobRef::new(group_info_ref)?,ratchet_tree_ref:arkret_wire::BlobRef::new(tree_ref)?,max_response_bytes:None,
    };
    if let Some(agent) = &agent {
        verify_desired_agent_without_add(
            agent,
            &controller
                .client
                .principal
                .as_ref()
                .context("controller PCR")?
                .pcr_realm_id,
            &stream,
        )
        .await?;
    }
    let response = expect_json(
        controller
            .client
            .post("/_arkret/self/mls/group-state-material/resolve")
            .canonical_json(&material)?,
        reqwest::StatusCode::OK,
    )
    .await?;
    let response:arkret_models_kernel::mls_group_state_material::MlsGroupStateMaterialResponseBody=serde_json::from_value(response)?;
    let validated = response.validate_for_request(&material.as_peer_request())?;
    ensure!(
        validated.group_info_bytes == group_info && validated.ratchet_tree_bytes == tree,
        "native Sidecar material changed accepted bytes"
    );
    let roster =
        arkret_models_kernel::mls_roster_authority::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: scope.clone(),
            target_commit_event_ref: genesis.event_id.clone(),
            target_epoch: 0,
            caller_actor_id: controller.actor.clone(),
            cursor: None,
        };
    let roster_response = controller
        .client
        .sdk()
        .self_mls_roster_authority(&roster)
        .await?;
    let selected = arkret::verify_mls_member_roster_authority_pages(
        std::slice::from_ref(&roster_response),
        &roster,
    )?;
    let roster_response = roster_response.roster;
    ensure!(
        selected.genesis_event_ref == genesis.event_id,
        "member roster selected another accepted Genesis"
    );
    ensure!(
        roster_response.records.len() == 1
            && roster_response.manifest.total_record_count == 1
            && roster_response.next_cursor.is_none(),
        "native Sidecar Genesis roster is partial"
    );
    if let Some(agent) = &agent {
        let pending = PendingAgentDisclosure {
            create: &create,
            source_strand: &strand,
            material: &material,
        };
        let (accepted, mut agent_group) = private_reply::join_agent_with_observer(
            &controller,
            agent,
            &mut group,
            &genesis,
            Some(&pending),
        )
        .await?;
        if let Some(probe) = sync_observer.filter(|probe| probe.requires_private_agent_reply()) {
            probe
                .private_agent_ready(
                    &controller,
                    agent,
                    &mut group,
                    &mut agent_group,
                    &accepted,
                    PrivateAgentReadyContext {
                        source_realm_id: &project,
                        coauth: &coauth,
                        database_url: &database.connect_url,
                    },
                )
                .await?;
        }
    }
    if let Some(probe) = sync_observer {
        probe
            .after_station_checks(
                &controller,
                &genesis,
                &coauth,
                &database.connect_url,
                recovery_database
                    .as_ref()
                    .map(|database| database.connect_url.as_str()),
                &mut servers,
            )
            .await?;
    }
    Ok(())
}

struct PendingAgentDisclosureEvents<'a> {
    attach: &'a arkret_wire::Event,
    handshake: &'a arkret_wire::CommittedEventFullView,
}

async fn verify_desired_agent_without_add(
    agent: &crate::scenarios::agent_runtime_live::AgentRuntimeSession,
    realm: &RealmId,
    stream: &StreamRef,
) -> Result<()> {
    let http = agent.runtime.sdk();
    ensure!(
        http.realm_state_snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone()
        })
        .await
        .is_err(),
        "Agent received the owner's private PCR snapshot"
    );
    crate::harness::expect_api_error(
        agent
            .runtime
            .post("/_arkret/self/streams/scan")
            .canonical_json(&StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction: StreamScanDirection::After(None),
                limit: 50,
            })?,
        reqwest::StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    Ok(())
}

struct PendingAgentDisclosure<'a> {
    create: &'a arkret_wire::Event,
    source_strand: &'a arkret_wire::StrandId,
    material: &'a arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
}

#[async_trait::async_trait(?Send)]
impl private_reply::JoinObserver for PendingAgentDisclosure<'_> {
    async fn before_consume(
        &self,
        controller: &Member,
        agent: &crate::scenarios::agent_runtime_live::AgentRuntimeSession,
        _controller_group: &mut arkret::ArkretMlsGroup,
        _agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        durable_state_path: &std::path::Path,
    ) -> Result<()> {
        let arkret_wire::ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &accepted.event.scope_ref
        else {
            bail!("accepted Sidecar Add required")
        };
        let view = controller.client.sdk().sidecar_get(sidecar_id).await?;
        ensure!(
            view.participant_authority
                .desired_agents
                .as_deref()
                .into_iter()
                .flatten()
                .map(|entry| &entry.agent_account_id)
                .collect::<Vec<_>>()
                == vec![&agent.agent_account]
                && view.effective_endpoints.is_empty()
                && durable_state_path.is_file(),
            "the real Welcome must be durable while its consume is still pending"
        );
        let mut private = controller
            .client
            .author_event(
                view.sidecar.source_realm_id.as_str(),
                EventKind::SidecarContextAttach.as_str(),
                canonical(json!({
                "source_context_ref":{"kind":"strand","strand_id":self.source_strand},
                "revision":1}))?,
            )
            .await?;
        private.scope_ref = accepted.event.scope_ref.clone();
        private.semantic_refs = vec![arkret_wire::SemanticRef::new(
            self.create.event_id.to_string(),
            "after",
        )];
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut private,
            controller.key.to_bytes(),
        )?;
        let committed = submit_and_expect_commit(
            &controller.client,
            &controller.account,
            controller.device.as_str(),
            &private,
        )
        .await?;
        ensure!(
            committed.stream_ref == accepted.commit.stream_ref
                && committed.stream_position == accepted.commit.stream_position + 1
        );
        let mut material = self.material.clone();
        material.target_commit_event_ref = accepted.event.event_id.clone();
        material.target_epoch = 1;
        verify_pending_agent_reads(
            agent,
            controller,
            &controller
                .client
                .principal
                .as_ref()
                .context("controller PCR")?
                .pcr_realm_id,
            &accepted.commit.stream_ref,
            PendingAgentDisclosureEvents {
                attach: &private,
                handshake: accepted,
            },
            &material,
        )
        .await
    }
}

async fn verify_pending_agent_reads(
    agent: &crate::scenarios::agent_runtime_live::AgentRuntimeSession,
    controller: &Member,
    realm: &RealmId,
    stream: &StreamRef,
    events: PendingAgentDisclosureEvents<'_>,
    material: &arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody,
) -> Result<()> {
    let PendingAgentDisclosureEvents { attach, handshake } = events;
    let http = agent.runtime.sdk();
    ensure!(
        http.realm_state_snapshot_head(&StreamRef::Realm {
            realm_id: realm.clone()
        })
        .await
        .is_err(),
        "pending Agent received the owner's private PCR snapshot"
    );
    for direction in [
        StreamScanDirection::After(None),
        StreamScanDirection::Before(None),
    ] {
        let query = StreamScanRequestBody {
            stream_ref: stream.clone(),
            direction,
            limit: 50,
        };
        // Before consume the endpoint has no private history interval,
        // even for a page containing its Add (models/sidecar.md §6.1).
        crate::harness::expect_api_error(
            agent
                .runtime
                .post("/_arkret/self/streams/scan")
                .canonical_json(&query)?,
            reqwest::StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::NOT_FOUND,
        )
        .await?;
    }
    let public_handshake = http
        .committed_event_get(&handshake.event.event_id)
        .await
        .context("pending Agent Add read")?;
    ensure!(
        public_handshake.reducer_input() == Some(&handshake.event)
            && public_handshake.commit() == &handshake.commit,
        "pending Agent cannot verify its exact accepted MLS Add"
    );
    crate::harness::expect_api_error(
        agent.runtime.get(&format!(
            "/_arkret/self/committed-events/{}",
            attach.event_id
        )),
        reqwest::StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    crate::harness::expect_api_error(
        agent
            .runtime
            .post("/_arkret/self/streams/scan")
            .canonical_json(&StreamScanRequestBody {
                stream_ref: StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                direction: StreamScanDirection::After(None),
                limit: 200,
            })?,
        reqwest::StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    let mut request = material.clone();
    request.caller_actor_id = arkret_wire::ActorId::account(agent.agent_account.clone());
    http.self_mls_group_state_material(&request)
        .await
        .context("pending Agent public group-state material")?
        .validate_for_request(&request.as_peer_request())?;
    // Another Account's issued object remains unavailable even when both know
    // the same public handshake head.
    let owner = controller
        .client
        .sdk()
        .realm_state_snapshot_head(stream)
        .await
        .context("controller Sidecar snapshot for isolation test")?;
    let original = controller
        .client
        .sdk()
        .realm_state_snapshot_by_ref(stream, &owner.snapshot_id)
        .await?;
    ensure!(original == owner, "owner snapshot changed on exact read");
    crate::harness::expect_api_error(
        agent.runtime.get(&format!(
            "/_arkret/self/realm-state-snapshots/{}",
            owner.snapshot_id
        )),
        reqwest::StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
    )
    .await?;
    Ok(())
}
