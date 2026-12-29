//! Actual Coauth ceilings and endpoint-specific Sidecar bootstrap/payload gates.

use arkret_models_collaboration::sidecar_operations::*;

use super::*;
use crate::harness::CanonicalJsonBody;
use crate::scenarios::mls_lifecycle_live::Member;
use crate::scenarios::sidecar_authority_live::private_reply::{self, JoinObserver};

mod first_publication;
mod history_window;
mod offline_home;
pub use first_publication::agent_first_crypto_worker;

pub const REVIEWED_SIDECAR_CONTENT_CASES: [&str; 18] = [
    "sidecar_read_without_literal_grant",
    "sidecar_read_does_not_grant_write",
    "issue_pending_mls_is_only_ceiling",
    "bootstrap_desired_not_yet_effective",
    "bootstrap_wrong_endpoint",
    "bootstrap_missing_add_welcome_claim_lineage",
    "desired_cannot_read_payload",
    "effective_sidecar_payload",
    "wrong_sidecar_binding",
    "queued_welcome_after_desired_revoke",
    "future_epoch_material_after_desired_revoke",
    "valid_future_epoch_material",
    "realm_grant_cannot_replace_sidecar_authority",
    "sidecar_explicit_write_grant",
    "sidecar_write_grant_without_effective",
    "sidecar_write_grant_after_desired_loss",
    "sidecar_material_not_a_write_grant_operation",
    "project_grant_cannot_authorize_private_reply",
];

async fn diagnose_first_mode_failure(
    station: &ArkretServer,
    client: &TestActorClient,
    realm: &RealmId,
    agent: &AccountId,
    accepted_generation: u64,
) {
    let mut diagnostic = json!({
        "phase":"first_public_mode_failed",
        "sql_capture_ok":false,
        "same_sql_readonly_cut":false,
        "sql_is_failed_admission_cut":false,
        "sql_snapshot_sha256":null,
        "sql_head_position":null,
        "sql_head_sha256":null,
        "sql_head_generation":null,
        "sql_prefix_rows":null,
        "sql_prefix_distinct_positions":null,
        "sql_prefix_min":null,
        "sql_prefix_max":null,
        "sql_canonical_mode_originals":null,
        "sql_accepted_mode_originals":null,
        "sql_mode_projection_rows":null,
        "exact_current_kind":"unavailable",
        "exact_current_head_position":null,
        "exact_current_head_sha256":null,
        "exact_current_expected_generation":accepted_generation,
        "http_read_shares_sql_cut":false
    });
    if let Some(database) = station.configured_database_url() {
        let database = database.to_owned();
        let realm = realm.to_string();
        let agent = json!(agent);
        let captured = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
            let mut config = database.parse::<postgres::Config>()?;
            config
                .connect_timeout(Duration::from_secs(2))
                .options("-c default_transaction_read_only=on -c statement_timeout=2000 -c lock_timeout=500");
            let mut database = config.connect(postgres::NoTls)?;
            let mut cut = database
                .build_transaction()
                .isolation_level(postgres::IsolationLevel::RepeatableRead)
                .read_only(true)
                .start()?;
            let mode_kind = arkret_wire::EventKind::AgentInteractionSet.as_str();
            let row = cut.query_one(
                "WITH prefix AS (
                    SELECT commit_id,stream_position,governance_generation,event_pk
                    FROM stream_commits
                    WHERE realm_id=$1 AND stream_ref=jsonb_build_object('kind','realm','realm_id',$1)
                )
                SELECT txid_current_snapshot()::text,
                    COUNT(*)::bigint,COUNT(DISTINCT stream_position)::bigint,
                    MIN(stream_position),MAX(stream_position),
                    (SELECT commit_id FROM prefix ORDER BY stream_position DESC LIMIT 1),
                    (SELECT governance_generation FROM prefix ORDER BY stream_position DESC LIMIT 1),
                    (SELECT COUNT(*)::bigint FROM canonical_events e WHERE e.realm_id=$1
                        AND e.kind=$3 AND e.state='committed'
                        AND e.envelope->'payload'->'agent_account_id'=$2),
                    (SELECT COUNT(*)::bigint FROM canonical_events e JOIN prefix c ON c.event_pk=e.pk
                        WHERE e.realm_id=$1 AND e.kind=$3 AND e.state='committed'
                        AND e.envelope->'payload'->'agent_account_id'=$2),
                    (SELECT COUNT(*)::bigint FROM agent_interaction_current_states
                        WHERE realm_id=$1 AND agent_account_id=$2)
                FROM prefix",
                &[&realm, &agent, &mode_kind],
            )?;
            let snapshot: String = row.try_get(0)?;
            let head: Option<String> = row.try_get(5)?;
            let captured = json!({
                "sql_capture_ok":true,
                "same_sql_readonly_cut":true,
                "sql_snapshot_sha256":arkret_canonical::sha256_hex(snapshot.as_bytes()),
                "sql_head_position":row.try_get::<_,Option<i64>>(4)?,
                "sql_head_sha256":head.map(|id| arkret_canonical::sha256_hex(id.as_bytes())),
                "sql_head_generation":row.try_get::<_,Option<i64>>(6)?,
                "sql_prefix_rows":row.try_get::<_,i64>(1)?,
                "sql_prefix_distinct_positions":row.try_get::<_,i64>(2)?,
                "sql_prefix_min":row.try_get::<_,Option<i64>>(3)?,
                "sql_prefix_max":row.try_get::<_,Option<i64>>(4)?,
                "sql_canonical_mode_originals":row.try_get::<_,i64>(7)?,
                "sql_accepted_mode_originals":row.try_get::<_,i64>(8)?,
                "sql_mode_projection_rows":row.try_get::<_,i64>(9)?
            });
            cut.commit()?;
            Ok(captured)
        })
        .await;
        if let Ok(Ok(captured)) = captured {
            for (key, value) in captured.as_object().into_iter().flatten() {
                diagnostic[key.as_str()] = value.clone();
            }
        }
    }
    // This later HTTP observation is not the failed admission cut or the SQL cut.
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        ExactCurrentStateSelector,
    };
    let request = ExactCurrentStateReadRequestBody {
        stream_ref:arkret_wire::StreamRef::Realm{realm_id:realm.clone()},
        selector: ExactCurrentStateSelector::AgentInteraction(
            arkret_models_collaboration::agent_interaction::AgentInteractionExactCurrentSelector::new(
                agent.clone(),
            ),
        ),
    };
    let sdk = client.sdk();
    if let Ok(Ok(outcome)) = tokio::time::timeout(
        Duration::from_secs(3),
        sdk.exact_current_state(&request, accepted_generation),
    )
    .await
    {
        let (kind, head) = match outcome {
            ExactCurrentStateReadResponseBody::MemberCleanupBasis { .. }
            | ExactCurrentStateReadResponseBody::AppletPublicBotSurface { .. } => return,
            ExactCurrentStateReadResponseBody::Present {
                effective_stream_head,
                ..
            } => ("present", effective_stream_head),
            ExactCurrentStateReadResponseBody::NeverWritten {
                effective_stream_head,
                ..
            } => ("never_written", effective_stream_head),
        };
        diagnostic["exact_current_kind"] = json!(kind);
        diagnostic["exact_current_head_position"] = json!(head.stream_position);
        diagnostic["exact_current_head_sha256"] = json!(arkret_canonical::sha256_hex(
            head.commit_id.as_str().as_bytes()
        ));
    }
    use std::io::Write as _;
    let _ = writeln!(
        std::io::stderr().lock(),
        "[sidecar-mode-diagnostic] {diagnostic}"
    );
}

async fn other_controller_content(
    deployment: &crate::harness::deployment::ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    read: &TestActorClient,
    realm: &RealmId,
    strand: &arkret_wire::StrandId,
    own_message: &Event,
) -> Result<()> {
    let client = crate::harness::deployment::additional_controller(
        deployment,
        "bob",
        "ak:device:01904100-0000-7000-8000-000000002302",
    )
    .await?;
    let principal = client
        .principal
        .as_ref()
        .context("actual second controller")?;
    let account = AccountId::new(
        principal.core_id.clone(),
        deployment.station.service_id().clone(),
    );
    let join = MembershipPayload::join(
        realm.clone(),
        ActorId::account(account.clone()),
        "Independent Sidecar controller",
    );
    let joined: AuthoritySubmitResponseBody = serde_json::from_value(
        client
            .submit_event(realm.as_str(), "ak.member.state", join.to_value()?)
            .await?,
    )?;
    ensure!(matches!(
        joined,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            ..
        }
    ));
    deployment
        .controller
        .grant_realm_actions_to_client(
            realm.as_str(),
            &client,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    let controller = Member {
        client: client.clone(),
        account: account.clone(),
        actor: ActorId::account(account.clone()),
        device: principal.device_id.clone(),
        method: DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?,
        key: principal.device_signing_key.clone(),
        authorize_event_id: principal.founding_authorize_event_id.clone(),
    };
    let (unit, sidecar, _, mut group) =
        ensure_private_group(&client, &account, &realm, &strand).await?;
    let source_realm = realm;
    let realm = &source_realm;
    let view = client.sdk().sidecar_get(&sidecar).await?;
    ensure!(
        view.sidecar.controller_account_id == account
            && &view.sidecar.source_realm_id == *realm
            && view.sidecar.source_realm_id == *source_realm
            && view
                .current_permissions
                .as_deref()
                .is_none_or(<[_]>::is_empty)
    );
    let scope = ScopeRef::Realm {
        realm_id: sidecar.clone(),
    };
    ensure!(scope != own_message.scope_ref);
    let genesis = unit
        .body
        .mls_genesis_submission
        .as_ref()
        .context("private Genesis")?
        .event
        .clone();
    let state =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&client, &genesis.event_id)
            .await?;
    let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: genesis.scope_ref.clone(),
        target_commit_event_ref: genesis.event_id.clone(),
        target_epoch: 0,
        caller_actor_id: controller.actor.clone(),
        cursor: None,
    };
    let page = client.sdk().self_mls_roster_authority(&request).await?;
    ensure!(page.roster.records.len() == 1 && page.roster.next_cursor.is_none());
    let peer =
        arkret::verify_mls_member_roster_authority_pages(std::slice::from_ref(&page), &request)?;
    let material = client
        .sdk()
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &peer,
            &page.roster.manifest,
        ))
        .await?;
    arkret::install_verified_mls_self_roster_bindings(&mut group, &[page], &request, &material)
        .map_err(anyhow::Error::msg)?;
    let (target, _) =
        controller_message(&controller, &mut group, &state, &view.main_strand_id).await?;
    let (grant, _) = deployment
        .controller
        .grant_realm_actions_to(realm.as_str(), agent.agent_did.as_str(), &["ak.event.read"])
        .await?;
    let grant = arkret_wire::GrantId::new(grant)?;
    let original = deployment
        .controller
        .sdk()
        .committed_event_get(&EventId::from_token_bytes(grant.token_bytes())?)
        .await?;
    let payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
        serde_json::from_value(serde_json::to_value(
            &original
                .reducer_input()
                .context("parent literal read grant")?
                .payload,
        )?)?;
    ensure!(payload.grant.actions == vec!["ak.event.read"]);
    ensure!(matches!(payload.grant.subject,
        arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(ref actor)
        if actor==&ActorId::account(agent.agent_account.clone())));
    ensure!(
        read.sdk()
            .committed_event_get(&own_message.event_id)
            .await?
            .reducer_input()
            == Some(own_message)
    );
    crate::harness::expect_api_error(
        read.get(&format!(
            "/_arkret/self/committed-events/{}",
            target.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        client
            .sdk()
            .committed_event_get(&target.event_id)
            .await?
            .reducer_input()
            == Some(&target)
    );
    let leave = MembershipPayload::transition(
        arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Leave,
        controller.actor.clone(),
        "Recheck ordinary controller qualification after departure",
    );
    let left: AuthoritySubmitResponseBody = serde_json::from_value(
        client
            .submit_event(source_realm.as_str(), "ak.member.state", leave.to_value()?)
            .await?,
    )?;
    ensure!(matches!(
        left,
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            ..
        }
    ));
    let fresh = client
        .sidecar_unit(&source_realm, &format!("departed-{}", unique_uuid7()))
        .await?;
    // A second creation for this exact owner and project is a losing
    // proposal, even after departure. It cannot replace the existing group.
    let losing_id = fresh.target()?;
    ensure!(losing_id != sidecar);
    let existing = client
        .sdk()
        .sidecar_ensure(&client.verify_publication(fresh.clone())?)
        .await?;
    existing.validate_for_request(&fresh)?;
    let SidecarEnsureResponseBody::Existing {
        sidecar_view,
        claimed_agent_keypackages,
    } = existing
    else {
        bail!("departed controller replaced an existing Sidecar")
    };
    ensure!(
        sidecar_view.sidecar.id == sidecar
            && sidecar_view.sidecar.controller_account_id == account
            && sidecar_view.mls_context.genesis_event_ref == genesis.event_id
            && claimed_agent_keypackages.is_empty()
    );
    crate::harness::expect_api_error(
        client.get(&format!(
            "/_arkret/self/committed-events/{}",
            losing_id.event_id()
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    // Probe first creation separately. There must be no existing S for this
    // owner in the second project when the real membership is withdrawn.
    let second = deployment
        .controller
        .create_realm_with(json!({
            "title":"Departure before private creation", "public":false, "join_rule":"public",
            "plaintext_visible_services":[deployment.station.service_id()]
        }))
        .await?;
    let project = RealmId::new(second["realm_id"].as_str().context("second project")?)?;
    ensure!(&project != source_realm);
    let enrollment = MembershipPayload::join(
        project.clone(),
        controller.actor.clone(),
        "Check private creation on departure",
    );
    for payload in [enrollment.to_value()?, leave.to_value()?] {
        let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
            client
                .submit_event(project.as_str(), "ak.member.state", payload)
                .await?,
        )?;
        ensure!(matches!(
            outcome,
            AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                ..
            }
        ));
    }
    let fresh = client
        .sidecar_unit(&project, &format!("departed-{}", unique_uuid7()))
        .await?;
    let request = client.verify_publication(fresh.clone())?;
    let refused = client.sdk().sidecar_ensure(&request).await;
    let Err(arkret_http_client::Error::Api {
        status: 409, error, ..
    }) = refused
    else {
        bail!("departed controller did not receive a first-creation refusal")
    };
    error.validate()?;
    ensure!(
        error.code() == arkret_wire::ErrorCode::FAILED_PRECONDITION
            && error.diagnostic_code() == arkret_wire::ReasonCode::SIDECAR_CREATE_DENIED
    );
    crate::harness::expect_api_error(
        client.get(&format!(
            "/_arkret/self/committed-events/{}",
            fresh.target()?.event_id()
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        read.sdk()
            .committed_event_get(&own_message.event_id)
            .await?
            .reducer_input()
            == Some(own_message)
    );
    println!(
        "[agent-other-sidecar] actual_second_controller_onboarded=1 accepted_same_realm_join=1 independent_sidecar_genesis=1 actual_other_private_message=1 parent_literal_read_grant_retained=1 own_sidecar_payload_full=1 other_sidecar_payload_not_delivered=1 actual_owner_original_full=1 departed_controller_fresh_ensure_denied=1 other_owner_departure_preserves_own_read=1"
    );
    Ok(())
}

async fn advance_epoch_material(
    controller: &Member,
    agent: &AgentRuntimeSession,
    read: &TestActorClient,
    group: &mut arkret::ArkretMlsGroup,
    agent_group: &mut arkret::ArkretMlsGroup,
    scope: &ScopeRef,
) -> Result<arkret_wire::CommittedEventFullView> {
    let ScopeRef::Realm {
        realm_id: sidecar_id,
    } = scope
    else {
        bail!("native Sidecar scope required")
    };
    let snapshot = controller
        .client
        .sdk()
        .realm_state_snapshot_head(&arkret_wire::StreamRef::Realm {
            realm_id: sidecar_id.clone(),
        })
        .await?;
    let base: arkret_wire::MlsGroupValue = snapshot
        .current_state_entries
        .iter()
        .find_map(|row| {
            let arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MlsGroup { scope_ref },
                value,
                ..
            } = row
            else {
                return None;
            };
            (scope_ref == scope).then(|| serde_json::from_value(value.clone()))
        })
        .context("current Sidecar epoch")??;
    ensure!(base.epoch == 1 && group.epoch() == 1 && agent_group.epoch() == 1);
    let view = controller.client.sdk().sidecar_get(sidecar_id).await?;
    ensure!(
        view.current_permissions
            .as_deref()
            .into_iter()
            .flatten()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>()
            == vec![&agent.agent_account]
            && view
                .effective_endpoints
                .iter()
                .map(|entry| &entry.agent_account_id)
                .collect::<Vec<_>>()
                == vec![&agent.agent_account]
    );
    let binding = arkret::MlsGovernanceBindingPayload::realm(
        sidecar_id.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let update = group.self_update_commit_with_governance_binding(&binding)?;
    let (payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            group,
            base.current_mls_commit_event_ref.clone(),
            base.current_key_access_revision,
            &update,
            binding,
        )?;
    let mut event = controller
        .client
        .author_event(
            view.sidecar.source_realm_id.as_str(),
            "ak.mls.commit",
            serde_json::to_value(payload)?,
        )
        .await?;
    event.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut event,
        controller.key.to_bytes(),
    )?;
    let journal = tempfile::tempdir()?;
    let path = journal.path().join("pending-controller.json");
    let mut file = std::fs::File::create(&path)?;
    use std::io::Write as _;
    file.write_all(&serde_json::to_vec(&group.export_state_record()?)?)?;
    file.sync_all()?;
    let pending: arkret::MlsGroupStateRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
    *group = arkret::ArkretMlsGroup::restore_from_state_record(&pending)?;
    let submission =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
            arkret_wire::MlsCommitSubmission {
                mls_group_state_material: Some(material.clone()),
                approval_signatures: None,

                recovery_source: None,

                commit_event: event.clone(),
                welcomes: vec![],
                idempotency_key: arkret_wire::UuidV7::new(
                    crate::scenarios::mls_lifecycle_live::fresh_uuid_v7().parse()?,
                )?,
            },
        );
    let (status, result) =
        crate::scenarios::mls_lifecycle_live::post_self_submission(&controller.client, &submission)
            .await?;
    ensure!(
        status == StatusCode::OK,
        "Sidecar real future Update refused: {status} {result}"
    );
    let accepted = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        &controller.client,
        &event.event_id,
    )
    .await?;
    ensure!(group.install_accepted_commit(&accepted, &base)? == 2);
    let received = read.sdk().committed_event_get(&event.event_id).await?;
    let arkret_wire::CommittedEventView::Full(received) = received else {
        bail!("current effective Agent did not receive actual future epoch material")
    };
    ensure!(received == accepted && agent_group.install_accepted_commit(&received, &base)? == 2);
    for (http, participant, actor) in [
        (
            controller.client.sdk(),
            &mut *group,
            controller.actor.clone(),
        ),
        (
            read.sdk(),
            &mut *agent_group,
            ActorId::account(agent.agent_account.clone()),
        ),
    ] {
        let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: scope.clone(),
            target_commit_event_ref: event.event_id.clone(),
            target_epoch: 2,
            caller_actor_id: actor,
            cursor: None,
        };
        let page = http.self_mls_roster_authority(&request).await?;
        ensure!(page.roster.records.len() == 2 && page.roster.next_cursor.is_none());
        let peer = arkret::verify_mls_member_roster_authority_pages(
            std::slice::from_ref(&page),
            &request,
        )?;
        let material = http
            .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
                &peer,
                &page.roster.manifest,
            ))
            .await?;
        arkret::install_verified_mls_self_roster_bindings(
            participant,
            &[page],
            &request,
            &material,
        )
        .map_err(anyhow::Error::msg)?;
    }
    let path = journal.path().join("updated-agent.json");
    let mut file = std::fs::File::create(&path)?;
    file.write_all(&serde_json::to_vec(&agent_group.export_state_record()?)?)?;
    file.sync_all()?;
    let state: arkret::MlsGroupStateRecord = serde_json::from_slice(&std::fs::read(&path)?)?;
    *agent_group = arkret::ArkretMlsGroup::restore_from_state_record(&state)?;
    ensure!(agent_group.epoch() == 2);
    Ok(accepted)
}

pub(super) async fn controller_message(
    controller: &Member,
    group: &mut arkret::ArkretMlsGroup,
    state: &arkret_wire::CommittedEventFullView,
    strand: &arkret_wire::StrandId,
) -> Result<(Event, Vec<u8>)> {
    let scope = state.event.scope_ref.clone();
    let content = arkret::ContentBlock::text("Endpoint-specific actual Sidecar content");
    let plaintext = arkret_canonical::canonical_json_bytes(&content)?;
    // Both ordinary Realms and private Sidecars use the enrolled leaf's
    // exact accepted scope. A source project is not the message target.
    let mut event = crate::harness::event_envelope_with_signing_identity(
        &controller.client.actor,
        scope.require_realm_id().context("message Realm")?.as_str(),
        "ak.message.create",
        json!({"strand_id":strand,"track_name":"discussion","content":content}),
        controller.key.to_bytes(),
        &controller.method,
        Some(&controller.account.station_id),
    );
    event.scope_ref = scope;
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut event,
        controller.key.to_bytes(),
    )?;
    let (event, _) = crate::harness::content::seal_device_message(
        &controller.client,
        group,
        &state.event.event_id,
        event,
    )
    .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &controller.client,
        &controller.account,
        controller.device.as_str(),
        &event,
    )
    .await?;
    ensure!(
        controller
            .client
            .sdk()
            .committed_event_get(&event.event_id)
            .await?
            .reducer_input()
            == Some(&event)
    );
    Ok((event, plaintext))
}

async fn agent_message(
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    state: &arkret_wire::CommittedEventFullView,
    strand: &arkret_wire::StrandId,
    original: &Event,
    basis: arkret_models_crypto::ContentRootContext,
) -> Result<(Event, Vec<u8>)> {
    use arkret_models_crypto::EventContentMaterial;
    let envelope: arkret::EncryptedEnvelope =
        serde_json::from_value(original.payload["encrypted_content"].clone())?;
    ensure!(
        original.scope_ref == state.event.scope_ref
            && basis.group_state_ref == state.event.event_id
    );
    let mut material = EventContentMaterial::from_original(
        original,
        &envelope,
        basis,
        group.original_content_endpoint(original)?,
    )?;
    let root = group.export_content_root(&material.content_context.root_context)?;
    ensure!(
        arkret_crypto::content_history::content_root_ref(
            &root,
            &material.content_context.root_context
        )? == material.content_context.root_ref
    );
    let old_key =
        arkret_crypto::content_history::derive_content_key(&root, &material.content_context)?;
    ensure!(
        arkret_crypto::content_history::content_key_commitment(
            &material.content_context,
            &old_key
        )? == material.key_commitment
    );
    let content = arkret::ContentBlock::text("Explicitly authorized private Sidecar reply");
    let plaintext = arkret_canonical::canonical_json_bytes(&content)?;
    let mut event = agent.author_scoped_event(
        arkret_wire::EventKind::MessageCreate,
        state.event.scope_ref.clone(),
        json!({"strand_id":strand,"track_name":"discussion","content":content}),
        vec![],
    )?;
    material.content_context.producer = group.local_content_endpoint()?;
    material.content_context.content_key_salt =
        arkret_crypto::content_history::fresh_content_key_salt()?;
    let new_key =
        arkret_crypto::content_history::derive_content_key(&root, &material.content_context)?;
    material.key_commitment = arkret_crypto::content_history::content_key_commitment(
        &material.content_context,
        &new_key,
    )?;
    material.outer_event = EventContentMaterial::outer_event_for(&event)?;
    crate::harness::content::seal_message(
        group,
        &mut event,
        &state.event.event_id,
        &plaintext,
        material,
    )?;
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut event,
        agent.runtime_key.to_bytes(),
    )?;
    Ok((event, plaintext))
}

pub(super) async fn open_message(
    client: &TestActorClient,
    group: &mut arkret::ArkretMlsGroup,
    event: &Event,
) -> Result<Vec<u8>> {
    let envelope: arkret::EncryptedEnvelope =
        serde_json::from_value(event.payload["encrypted_content"].clone())?;
    let material =
        crate::harness::content::original_material(client, group, event, &envelope).await?;
    open_with_material(group, event, &envelope, material)
}

fn open_with_material(
    group: &mut arkret::ArkretMlsGroup,
    event: &Event,
    envelope: &arkret::EncryptedEnvelope,
    material: arkret_models_crypto::EventContentMaterial,
) -> Result<Vec<u8>> {
    let domain = arkret::mls_basic_credential_identity(event.actual_signer())?;
    let header = envelope.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        event.scope_ref.clone(),
        event.kind.as_str(),
        std::str::from_utf8(&domain)?,
        None,
        material,
    )?;
    let payload =
        arkret::mls::encrypted_envelope_to_payload_with_verified_header(envelope, header)?;
    Ok(group.decrypt_payload(&payload)?)
}

// The Agent must retain the authenticated position-zero anchor across consume.
// The next Epoch requires a new roster, never a new grant to read position zero.
#[derive(serde::Serialize, serde::Deserialize)]
struct PendingHandshake {
    creation: arkret_wire::CommittedEventFullView,
    add: arkret_wire::CommittedEventFullView,
    welcome: arkret_wire::MlsWelcomeDelivery,
    root: arkret_models_crypto::ContentRootContext,
}

struct PendingOriginal {
    handshake: PendingHandshake,
    message: arkret_wire::CommittedEventView,
    plaintext: Vec<u8>,
}

async fn private_epoch_context(
    reader: &TestActorClient,
    group: &arkret::ArkretMlsGroup,
    accepted: &arkret_wire::CommittedEventFullView,
    creation: &Event,
) -> Result<arkret_models_crypto::ContentRootContext> {
    group.verify_installed_historical_base(accepted, &accepted.event.event_id)?;
    let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: accepted.event.scope_ref.clone(),
        target_commit_event_ref: accepted.event.event_id.clone(),
        target_epoch: group.epoch(),
        caller_actor_id: group.local_content_endpoint()?.actor_id,
        cursor: None,
    };
    let page = reader.sdk().self_mls_roster_authority(&request).await?;
    ensure!(page.roster.next_cursor.is_none() && page.roster.records.len() == 2);
    Ok(arkret::verified_sidecar_root_context(
        &[page],
        &request,
        group.group_ciphersuite_canonical_id()?,
        creation,
    )?)
}

fn open_private_message(
    group: &mut arkret::ArkretMlsGroup,
    event: &Event,
    context: &arkret_models_crypto::ContentRootContext,
) -> Result<Vec<u8>> {
    let envelope: arkret::EncryptedEnvelope =
        serde_json::from_value(event.payload["encrypted_content"].clone())?;
    let material = arkret_models_crypto::EventContentMaterial::from_original(
        event,
        &envelope,
        context.clone(),
        group.original_content_endpoint(event)?,
    )?;
    open_with_material(group, event, &envelope, material)
}

fn private_write_only<'a>(actions: &[&'a str]) -> Vec<&'a str> {
    actions
        .iter()
        .copied()
        .filter(|action| !matches!(*action, "ak.event.read" | "ak.object.read"))
        .collect()
}

struct PendingPayload<'a> {
    service: &'a TestActorClient,
    enrollment: &'a Event,
    creation: &'a Event,
    read: &'a TestActorClient,
    strand: &'a arkret_wire::StrandId,
    deployment: &'a crate::harness::deployment::ActualAgentDeployment,
    actions: &'a [&'a str],
    genesis: &'a Event,
    read_positive_only: bool,
    pending_message: std::cell::OnceCell<PendingOriginal>,
}

impl PendingPayload<'_> {
    async fn verify_pending(
        &self,
        agent: &AgentRuntimeSession,
        group: &arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        welcome: &arkret_wire::MlsWelcomeDelivery,
    ) -> Result<PendingHandshake> {
        let own = self
            .read
            .sdk()
            .own_station_result_client()?
            .context("Agent own Station")?;
        let original = own.committed_event_get(&welcome.commit_event_ref).await?;
        let arkret_wire::CommittedEventView::Full(add) =
            garth::own_station_results::consume_welcome_original(&own, welcome, original)
                .await?
                .into_value()?
        else {
            bail!("pending Agent lost the winning Add")
        };
        ensure!(&add == accepted);
        let source = self.enrollment.require_realm_id()?;
        let origin = garth::own_station_results::read_sidecar_welcome_genesis(
            &own,
            welcome,
            &agent.controller_account,
            &source,
        )
        .await?;
        let creation = origin.full()?.clone();
        ensure!(&creation.event == self.creation);
        let root = private_epoch_context(self.read, group, &add, &creation.event).await?;
        ensure!(root.genesis_event_ref == self.genesis.event_id && root.epoch == 1);
        own.check_session()?;
        Ok(PendingHandshake {
            creation,
            add,
            welcome: welcome.clone(),
            root,
        })
    }
}

#[async_trait::async_trait(?Send)]
impl JoinObserver for PendingPayload<'_> {
    async fn before_submission(
        &self,
        controller: &Member,
        agent: &AgentRuntimeSession,
        submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        claim_request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> Result<()> {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;

        use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;
        let SelfAuthoritySubmitRequestBody::MlsCommit(original) = submission else {
            bail!("actual Add/Welcome submission required")
        };
        ensure!(original.welcomes.len() == 1);
        for kind in ["wrong_endpoint", "missing_add_lineage"] {
            let mut invalid = original.clone();
            invalid.idempotency_key = arkret_wire::UuidV7::new(
                crate::scenarios::mls_lifecycle_live::fresh_uuid_v7().parse()?,
            )?;
            let welcome = &mut invalid.welcomes[0];
            if kind == "wrong_endpoint" {
                welcome.recipient_endpoint = arkret_wire::EndpointId::AgentRuntime {
                    verification_method: DidUrl::new(format!(
                        "{}#not-the-current-endpoint",
                        agent.agent_did
                    ))
                    .map_err(anyhow::Error::msg)?,
                };
            } else {
                let identity = arkret::ArkretMlsIdentity::new_agent(
                    ActorId::account(agent.agent_account.clone()),
                    agent.verification_method.clone(),
                    agent.key_authorization.clone(),
                    ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
                )?
                .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
                let package = identity.key_package_record()?;
                let upload = identity.signed_key_packages_upload_request(
                    std::slice::from_ref(&package),
                    agent.verification_method.as_str(),
                )?;
                ensure!(
                    agent
                        .runtime
                        .sdk()
                        .keypackages_upload(&upload)
                        .await?
                        .accepted_count
                        == 1
                );
                let mut candidate = serde_json::to_value(claim_request)?;
                let mut entropy = [0u8; 16];
                getrandom::fill(&mut entropy)
                    .map_err(|error| anyhow::anyhow!("claim entropy: {error}"))?;
                candidate["claim_request_token"] = json!(URL_SAFE_NO_PAD.encode(entropy));
                candidate["target_keypackage_ref"] = json!(package.keypackage_ref);
                let mut claim: arkret_models_crypto::KeyPackagesClaimRequestBody =
                    serde_json::from_value(candidate)?;
                let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
                    &claim.unsigned_request(),
                    &claim.service_binding,
                    &claim.requester_authorization,
                )?;
                let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device {
                    signature,
                    ..
                } = &mut claim.requester_authorization
                else {
                    bail!("normal controller device claim required")
                };
                signature.signature = arkret_wire::Base64UrlString::new(
                    URL_SAFE_NO_PAD.encode(controller.key.sign(&bytes).to_bytes()),
                )
                .map_err(anyhow::Error::msg)?;
                let claimed = controller.client.sdk().keypackages_claim(&claim).await?;
                ensure!(
                    claimed.claims.len() == 1
                        && claimed.claims[0].keypackage_ref == package.keypackage_ref.as_str()
                );
                let second: arkret_wire::KeypackageClaimId =
                    serde_json::from_value(json!(claimed.claims[0].claim_id))?;
                ensure!(
                    second != welcome.keypackage_claim_ref,
                    "second claim must differ from actual Add"
                );
                welcome.keypackage_claim_ref = second;
            }
            let mut unsigned = serde_json::to_value(&*welcome)?;
            unsigned
                .as_object_mut()
                .context("Welcome object")?
                .remove("producer_proof");
            welcome.producer_proof = arkret_signatures::detached_object::sign_detached_object(
                &unsigned,
                arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
                controller.method.clone(),
                arkret_canonical::Timestamp::now(),
                &controller.key,
            )?;
            let before = acceptance_rows_with_agent_stores(
                self.deployment
                    .station
                    .owned_database_url()
                    .context("owned Station database")?,
                true,
            )
            .await?;
            let (status, code) = (
                StatusCode::CONFLICT,
                arkret_wire::ErrorCode::FAILED_PRECONDITION,
            );
            crate::harness::expect_api_error(
                crate::scenarios::mls_lifecycle_live::self_submission_request(
                    &controller.client,
                    &SelfAuthoritySubmitRequestBody::MlsCommit(invalid),
                )?,
                status,
                code,
            )
            .await?;
            ensure!(
                acceptance_rows_with_agent_stores(
                    self.deployment
                        .station
                        .owned_database_url()
                        .context("owned Station database")?,
                    true
                )
                .await?
                    == before,
                "{kind} altered accepted, current, Agent or delivery business state"
            );
            let (queued, _) =
                crate::scenarios::mls_lifecycle_live::recipient_welcomes(self.read).await?;
            ensure!(queued.is_empty(), "rejected {kind} supplied a Welcome");
            println!(
                "[sidecar-lineage] rejected={kind} real_controller_signature=1 real_add_and_claim=1 full_business_footprint_unchanged=1 no_welcome_delivered=1"
            );
        }
        Ok(())
    }

    async fn before_consume(
        &self,
        controller: &Member,
        agent: &AgentRuntimeSession,
        group: &mut arkret::ArkretMlsGroup,
        agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        durable_state_path: &std::path::Path,
    ) -> Result<()> {
        let ScopeRef::Realm {
            realm_id: sidecar_id,
        } = &accepted.event.scope_ref
        else {
            bail!("Sidecar required")
        };
        let view = controller.client.sdk().sidecar_get(sidecar_id).await?;
        let project = self.enrollment.require_realm_id()?;
        ensure!(
            durable_state_path.is_file()
                && controller.account == agent.controller_account
                && view.sidecar.controller_account_id == controller.account
                && &view.sidecar.id == sidecar_id
                && view.sidecar.source_realm_id == project
                && sidecar_id != &project
                && &view.main_strand_id == self.strand
                && view.mls_context.epoch == 1
                && view.mls_context.genesis_event_ref == self.genesis.event_id
                && view.mls_context.current_controller_device_ready
        );
        let [permission] = view
            .current_permissions
            .as_deref()
            .context("owner permissions")?
        else {
            bail!("expected one selected Agent before consume")
        };
        ensure!(
            permission.agent_account_id == agent.agent_account
                && permission.agent_join_event_id == self.enrollment.event_id
                && permission.permission_commit_id.is_some()
                && permission.reply_allowed
        );
        // Sidecar §6.1: this is the owner's send target, not proof that
        // the recipient has consumed the Welcome or may read the payload.
        let [recipient] = view.effective_endpoints.as_slice() else {
            bail!("expected exactly one queued Agent recipient")
        };
        ensure!(
            recipient.agent_account_id == agent.agent_account
                && recipient.admission_generation == permission.admission_generation
                && recipient.authorization_event_ref == agent.key_authorization
                && recipient.endpoint
                    == (arkret_wire::EndpointId::AgentRuntime {
                        verification_method: agent.verification_method.clone(),
                    })
                && recipient.history_floor == accepted.commit.stream_position
        );
        let (event, plaintext) =
            controller_message(controller, group, accepted, self.strand).await?;
        let message = controller
            .client
            .sdk()
            .committed_event_get(&event.event_id)
            .await?;
        ensure!(
            message.reducer_input() == Some(&event)
                && event.payload.contains_key("encrypted_content")
                && !event.payload.contains_key("content")
                && message.commit().stream_ref == accepted.commit.stream_ref
                && message.commit().stream_position == accepted.commit.stream_position + 1
                && message.commit().previous_commit_ref.as_ref()
                    == Some(&accepted.commit.commit_id)
        );
        crate::harness::expect_api_error(
            self.read
                .get(&format!(
                    "/_arkret/self/committed-events/{}",
                    event.event_id
                ))
                .query(&[
                    ("include_payload", true),
                    ("include_authority_signatures", true),
                ]),
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::NOT_FOUND,
        )
        .await?;
        for direction in [
            arkret_wire::StreamScanDirection::After(None),
            arkret_wire::StreamScanDirection::Before(None),
        ] {
            let scan = arkret_wire::StreamScanRequestBody {
                stream_ref: accepted.commit.stream_ref.clone(),
                direction,
                limit: 1,
            };
            crate::harness::expect_api_error(
                self.read
                    .post("/_arkret/self/streams/scan")
                    .canonical_json(&scan)?,
                StatusCode::NOT_FOUND,
                arkret_wire::ErrorCode::NOT_FOUND,
            )
            .await?;
        }
        // A write-only request has no remaining content authority before
        // consume. The issuer must refuse it without allocating a grant.
        let write_only = private_write_only(self.actions);
        content_direct_evidence::refuse(self.deployment, agent, &write_only, &project).await?;
        let (pending, combined) =
            content_direct_evidence::issue(self.deployment, agent, self.actions, &project).await?;
        offline_home::check_scope(&combined, agent, &project, false)?;
        let material = arkret_models_kernel::mls_group_state_material::MlsMemberGroupStateMaterialReadRequestBody {
             effective_scope:accepted.event.scope_ref.clone(),
             epoch:Default::default(),
            group_state_event_id:self.genesis.event_id.clone(), caller_actor_id:ActorId::account(agent.agent_account.clone()),
            target_commit_event_ref:accepted.event.event_id.clone(),target_epoch:1,
            group_info_ref:arkret_wire::BlobRef::new(self.genesis.payload["group_info_ref"].as_str().context("accepted Genesis info")?)?,
            ratchet_tree_ref:arkret_wire::BlobRef::new(self.genesis.payload["ratchet_tree_ref"].as_str().context("accepted Genesis tree")?)?,max_response_bytes:None,
        };
        let mut before_add = material.clone();
        before_add.target_commit_event_ref = self.genesis.event_id.clone();
        before_add.target_epoch = 0;
        crate::harness::expect_api_error(
            self.read
                .post("/_arkret/self/mls/group-state-material/resolve")
                .canonical_json(&before_add)?,
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::NOT_FOUND,
        )
        .await?;
        self.read
            .sdk()
            .self_mls_group_state_material(&material)
            .await
            .context("pending endpoint Genesis material for its exact accepted Add target")?
            .validate_for_request(&material.as_peer_request())?;
        let (available, _) = crate::scenarios::mls_lifecycle_live::recipient_welcomes(self.read)
            .await
            .context("read-only actual Welcome control")?;
        ensure!(
            available.len() == 1
                && available[0].effective_scope == accepted.event.scope_ref
                && available[0].commit_event_ref == accepted.event.event_id
        );
        crate::harness::expect_api_error(
            self.service.get("/_arkret/self/device-messages"),
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::CAPABILITY_DENIED,
        )
        .await?;
        let (retained, _) = crate::scenarios::mls_lifecycle_live::recipient_welcomes(self.read)
            .await
            .context("read-only actual Welcome control")?;
        ensure!(
            retained == available,
            "denied Welcome read acknowledged or removed the queued original"
        );
        let handshake = crate::harness::heap_future(|| {
            self.verify_pending(agent, agent_group, accepted, &available[0])
        })
        .await?;
        if !self.read_positive_only {
            let basis = handshake.root.clone();
            let (pending_write, _) =
                agent_message(agent, agent_group, accepted, self.strand, &event, basis).await?;
            ensure!(
                pending_write.payload.contains_key("encrypted_content")
                    && !pending_write.payload.contains_key("content")
            );
            {
                use std::io::Write as _;
                let mut file = std::fs::File::create(durable_state_path)?;
                file.write_all(&serde_json::to_vec(&agent_group.export_state_record()?)?)?;
                file.sync_all()?;
            }
            let durable: arkret::MlsGroupStateRecord =
                serde_json::from_slice(&std::fs::read(durable_state_path)?)?;
            *agent_group = arkret::ArkretMlsGroup::restore_from_state_record(&durable)?;
            let refusal = crate::harness::expect_api_error(
                pending.post("/_arkret/self/events").canonical_json(
                    &arkret_wire::EventAdmissionSubmission::new(pending_write.clone()),
                )?,
                StatusCode::FORBIDDEN,
                arkret_wire::ErrorCode::CAPABILITY_DENIED,
            )
            .await?;
            refusal.validate()?;
            crate::harness::expect_api_error(
                controller.client.get(&format!(
                    "/_arkret/self/committed-events/{}",
                    pending_write.event_id
                )),
                StatusCode::NOT_FOUND,
                arkret_wire::ErrorCode::NOT_FOUND,
            )
            .await?;
        }
        let still_pending = controller.client.sdk().sidecar_get(sidecar_id).await?;
        ensure!(
            still_pending.current_permissions == view.current_permissions
                && still_pending.effective_endpoints == view.effective_endpoints
                && still_pending.mls_context == view.mls_context
        );
        // Commit the exact verified creation, Add, Welcome, policy and restored
        // private group as one record before the caller submits consume.
        let mut journal = tempfile::NamedTempFile::new_in(
            durable_state_path
                .parent()
                .context("Agent journal directory")?,
        )?;
        serde_json::to_writer(
            &mut journal,
            &(agent_group.export_state_record()?, &handshake),
        )?;
        journal.as_file().sync_all()?;
        let path = durable_state_path.with_file_name("verified-handshake.json");
        journal.persist(&path)?;
        let (saved, verified): (arkret::MlsGroupStateRecord, PendingHandshake) =
            serde_json::from_reader(std::fs::File::open(&path)?)?;
        ensure!(
            verified.add == handshake.add
                && verified.creation == handshake.creation
                && verified.welcome == handshake.welcome
                && verified.root == handshake.root
        );
        *agent_group = arkret::ArkretMlsGroup::restore_from_state_record(&saved)?;
        agent_group
            .verify_installed_historical_base(&verified.add, &verified.root.group_state_ref)?;
        ensure!(
            self.pending_message
                .set(PendingOriginal {
                    handshake: verified,
                    message,
                    plaintext,
                })
                .is_ok(),
            "repeated pending Welcome"
        );
        println!(
            "[sidecar-pending] actual_accepted_add=1 owner_send_target=1 verified_add_and_creation=1 durable_local_state=1 consume_not_yet_sent=1 payload_refused=1 write_only_issue_refused=1 mixed_read_only=1 service_only_welcome_refused=1"
        );
        if !self.read_positive_only {
            println!(
                "[sidecar-pending-grant] valid_agent_ciphertext_durable_before_attempt=1 pending_write_capability_denied_403=1 no_committed_original=1"
            );
        }
        Ok(())
    }
}

pub async fn run_agent_content_sidecar_production()
-> Result<crate::conformance::SuiteExecutionResult> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::Content)).await?;
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: REVIEWED_SIDECAR_CONTENT_CASES
            .iter()
            .map(|name| crate::conformance::CaseExecutionResult {
                case_id: (*name).to_owned(),
                assertions: 1,
            })
            .collect(),
    })
}

pub async fn run_personal_readmission() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::Readmission)).await
}

pub async fn run_personal_sidecar_history_window() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::HistoryWindow)).await
}

pub async fn run_agent_content_sidecar_read_production() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::LocalRead)).await
}

pub(crate) async fn join_controller_agent(
    client: &TestActorClient,
    controller: &AccountId,
    realm: &RealmId,
    generation: EventId,
    agent_account: &AccountId,
) -> Result<arkret_wire::StreamCommit> {
    let mut membership = MembershipPayload::join(
        realm.clone(),
        ActorId::account(agent_account.clone()),
        "Private Sidecar membership",
    );
    membership.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: controller.clone(),
        controller_membership_generation_ref: generation,
        controller_terminal_event_ref: None,
    });
    let joined = client
        .author_event(realm.as_str(), "ak.member.state", membership.to_value()?)
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        controller,
        &client.device_id,
        &joined,
    )
    .await
}

pub async fn run_agent_membership_discovery() -> Result<()> {
    use arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeParameters;
    use arkret_models_collaboration::sync_frames::demand_sync::RealmListMembership;
    let deployment =
        crate::harness::deployment::actual_agent_deployment("agent-membership-discovery").await?;
    let client = &deployment.controller;
    let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_COMMITTED_EVENT_STREAM_SUBSCRIBE_V1,
        ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
    ])?;
    let operations = operations.iter().map(String::as_str).collect::<Vec<_>>();
    let agent = AgentRuntimeSession::establish_observed(
        &deployment.station,
        AgentSessionIssuer::Coauth {
            base: deployment.coauth.base_url(),
            database_url: &deployment.coauth.pg.connect_url,
        },
        client,
        &deployment.account,
        "membership-only-agent",
        requested_scope(&operations)?,
        None,
    )
    .await?;
    let runtime = agent.runtime.sdk();
    let request = AccountSubscribeParameters::default();
    let before = runtime.account_subscribe_batch(&request).await?;
    // The service grant predates the new Realm and has no content selector.
    // Only the controller sends requests while the Agent is disconnected.
    let created = client.create_realm_with(json!({"title":"Offline membership discovery",
        "public":false,"join_rule":"invite","plaintext_visible_services":[deployment.station.service_id()]})).await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("new parent Realm")?)?;
    let generation = EventId::new(
        created["event_response"]["commits"]
            .as_array()
            .and_then(|v| v.last())
            .and_then(|v| v["event_id"].as_str())
            .context("controller membership generation")?,
    )?;
    join_controller_agent(
        client,
        &deployment.account,
        &realm,
        generation,
        &agent.agent_account,
    )
    .await?;
    let cold = runtime.account_subscribe_batch(&request).await?;
    let resume = |cursor: String| AccountSubscribeParameters {
        after: Some(cursor),
        ..Default::default()
    };
    let delta = runtime
        .account_subscribe_batch(&resume(before.cursor.clone()))
        .await?;
    for batch in [&cold, &delta] {
        ensure!(batch.frames.iter().all(|f| f.realms_page.is_none()
            && f.account_data.is_none()
            && f.device_lists.is_none()
            && f.to_device.is_none()
            && f.notifications.is_none()));
        ensure!(
            batch
                .frames
                .iter()
                .flat_map(|f| f
                    .realm_list
                    .iter()
                    .flat_map(|p| &p.items)
                    .chain(f.realm_list_changes.iter().flat_map(|c| &c.upserts)))
                .any(|item| item.realm_id == realm
                    && item.membership == RealmListMembership::Join
                    && item.title.is_none()
                    && item.default_strand_id.is_none()),
            "fresh and resumed Agent-only sessions must discover the accepted join"
        );
    }
    let leave = client
        .author_event(
            realm.as_str(),
            "ak.member.state",
            json!({
        "realm_id":realm,"member_actor_id":ActorId::account(agent.agent_account.clone()),"membership":"leave"}),
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        &deployment.account,
        &client.device_id,
        &leave,
    )
    .await?;
    let removed = runtime
        .account_subscribe_batch(&resume(delta.cursor))
        .await?;
    ensure!(
        removed
            .frames
            .iter()
            .flat_map(|f| &f.realm_list_changes)
            .flat_map(|c| &c.removals)
            .any(|r| r.realm_id == realm)
    );
    let missed = runtime
        .account_subscribe_batch(&resume(before.cursor))
        .await?;
    ensure!(missed.frames.iter().all(|f| {
        f.realm_list_changes.as_ref().is_none_or(|c| {
            c.upserts.iter().all(|r| r.realm_id != realm)
                && c.removals.iter().all(|r| r.realm_id != realm)
        }) && f
            .realm_invalidations
            .as_ref()
            .is_none_or(|v| v.iter().all(|r| r.realm_id != realm))
    }));
    Ok(())
}

async fn await_history_dispatch(
    listener: &tokio::net::TcpListener,
) -> Result<tokio::net::TcpStream> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(45), async {
        let (mut stream, address) = listener.accept().await?;
        ensure!(
            address.ip().is_loopback() && stream.read_u8().await? == 1,
            "unexpected dispatch observation"
        );
        Ok(stream)
    })
    .await
    .context("H did not reach the history handoff")?
}

async fn verify_queued_history_loss(
    listener: &tokio::net::TcpListener,
    (home, governor): (&ActualAgentDeployment, &ActualAgentDeployment),
    reader: &TestActorClient,
    agent: &AccountId,
    realm: &RealmId,
    query: &arkret_wire::StreamScanRequestBody,
    generation: &EventId,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    use crate::scenarios::human_device_producer_live::{
        ensure_commit_signed_by, ensure_same_commit, submit_and_expect_commit, wait_for_committed,
    };
    let database = home
        .station
        .owned_database_url()
        .context("home storage")?
        .to_owned();
    let read_checkpoint = || {
        let database = database.clone();
        let realm = realm.to_string();
        let member = arkret_canonical::canonical::canonical_json_string(&json!(agent))
            .expect("serializable actor");
        let stream = json!(query.stream_ref);
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
            let row = db.query_one("SELECT
                (SELECT jsonb_build_object('manifest',snapshot_json,'pages',(SELECT jsonb_agg(p.entries ORDER BY p.page_index) FROM realm_state_snapshot_pages p WHERE p.snapshot_id=s.snapshot_id)) FROM realm_state_snapshots s JOIN realm_state_snapshot_issuances i USING(snapshot_id)
                 WHERE s.realm_id=$1 AND i.account_id=$2
                 ORDER BY i.issued_at DESC,s.snapshot_id LIMIT 1),
                jsonb_build_object('head',(SELECT commit_id FROM stream_commits WHERE realm_id=$1 AND stream_ref=$3 ORDER BY stream_position DESC LIMIT 1),
                'anchors',(SELECT coalesce(jsonb_agg(to_jsonb(a) ORDER BY a.stream_key),'[]'::jsonb)
                  FROM replica_stream_anchors a JOIN stream_commits c ON c.commit_id=a.join_commit_id
                  WHERE a.realm_id=$1 AND c.stream_ref=$3))",
                &[&realm,&member,&stream])?;
            Ok((
                arkret_wire::stored_snapshot::deserialize(row.try_get::<_, serde_json::Value>(0)?)?,
                row.try_get::<_, serde_json::Value>(1)?,
            ))
        })
    };
    let original = read_checkpoint().await??;
    ensure!(
        reader
            .sdk()
            .realm_state_snapshot_by_ref(
                &arkret_wire::StreamRef::Realm {
                    realm_id: realm.clone()
                },
                &original.0.snapshot_id
            )
            .await?
            == original.0,
        "the original narrow snapshot must be held and readable before departure"
    );
    let expected_membership = original
        .0
        .active_realm_member_revision(&ActorId::account(agent.clone()))
        .context("original signed membership")?
        .commit_id
        .clone();
    let request = reader
        .post("/_arkret/self/streams/scan")
        .canonical_json(query)?;
    let pending = async {
        let response = request.send().await;
        if let Ok(mut response) = response {
            ensure!(
                response.status().is_success(),
                "history had not been accepted for queued delivery"
            );
            ensure!(
                response.chunk().await.is_err(),
                "a queued read produced a body after withdrawal"
            );
        }
        Ok::<(), anyhow::Error>(())
    };
    let withdraw = async {
        let mut gate = await_history_dispatch(listener).await?;
        let event = governor
            .controller
            .author_event(
                realm.as_str(),
                "ak.member.state",
                json!({"realm_id":realm,"member_actor_id":ActorId::account(agent.clone()),"membership":"leave"}),
            )
            .await?;
        let accepted = submit_and_expect_commit(
            &governor.controller,
            &governor.account,
            &governor.controller.device_id,
            &event,
        )
        .await?;
        ensure_commit_signed_by(&accepted, &governor.station)?;
        ensure_same_commit(
            &accepted,
            &wait_for_committed(&home.controller, &event.event_id).await?,
        )?;
        // Withdrawal itself legitimately advances the shared Realm stream.
        // Record its accepted cut while the queued delivery is still paused.
        let after_withdrawal = read_checkpoint().await??;
        ensure!(after_withdrawal.0 == original.0);
        gate.write_u8(1).await?;
        Ok(after_withdrawal)
    };
    let ((), after_withdrawal) = tokio::try_join!(pending, withdraw)?;
    println!(
        "[project-history] G accepted withdrawal before H released the queued response; zero body bytes"
    );
    crate::harness::expect_json(reader.get("/_arkret/self/device-messages"), StatusCode::OK)
        .await?;
    crate::harness::expect_api_error(
        reader
            .post("/_arkret/self/streams/scan")
            .canonical_json(query)?,
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        read_checkpoint().await?? == after_withdrawal,
        "refused delivery advanced the home history checkpoint"
    );
    let joined = join_controller_agent(
        &home.controller,
        &home.account,
        realm,
        generation.clone(),
        agent,
    )
    .await?;
    ensure_commit_signed_by(&joined, &governor.station)?;
    ensure!(joined.commit_id != expected_membership);
    let after_rejoin = read_checkpoint().await??;
    ensure!(after_rejoin.0 == original.0);
    let unavailable = crate::harness::expect_api_error(
        reader
            .get(&format!(
                "/_arkret/self/realm-state-snapshots/{}",
                original.0.snapshot_id
            ))
            .query(&[("include_authority_signatures", "true")]),
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE,
    )
    .await?;
    ensure!(
        unavailable.code() == arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE
            && unavailable.diagnostic_code()
                == arkret_wire::ReasonCode::REALM_STATE_SNAPSHOT_UNAVAILABLE
            && unavailable.recovery_class == arkret_wire::RecoveryClass::RetryExactBackoff,
        "the archived project generation must preserve its snapshot-specific retry reason"
    );
    ensure!(
        read_checkpoint().await?? == after_rejoin,
        "old history changed accepted history or replication progress"
    );
    println!(
        "[project-history] rejoin received a different membership Commit; old signed snapshot refused and checkpoint preserved"
    );
    Ok(())
}

pub async fn run_cross_station_project_history() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::ProjectHistory)).await
}

async fn verify_private_federation_absent(
    database: String,
    sidecar: String,
    create: String,
    foreign: bool,
) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=db.query_one("SELECT
            EXISTS(SELECT 1 FROM canonical_events e WHERE e.envelope->>'event_id'=$2 OR e.envelope->'scope_ref'->>'realm_id'=$1),
            EXISTS(SELECT 1 FROM authority_forward_attempts f JOIN canonical_events e ON e.pk=f.event_pk
                 WHERE e.envelope->>'event_id'=$2 OR e.envelope->'scope_ref'->>'realm_id'=$1),
            EXISTS(SELECT 1 FROM event_federation_outbox f JOIN canonical_events e ON e.pk=f.event_pk
                 WHERE e.envelope->>'event_id'=$2 OR e.envelope->'scope_ref'->>'realm_id'=$1),
            EXISTS(SELECT 1 FROM federation_outbox f WHERE strpos(to_jsonb(f)::text,$1)>0 OR strpos(to_jsonb(f)::text,$2)>0)",
            &[&sidecar,&create])?;
        ensure!(row.get::<_,bool>(0)!=foreign && !(1..=3).any(|i|row.get::<_,bool>(i)),
            "private Sidecar originals, forwarding attempts or outbox rows crossed their home boundary");
        Ok(())
    }).await?
}

#[derive(Clone, Copy)]
enum DepositRead {
    ById,
    ByOriginal,
}

enum BackupOrigin<'a> {
    Device(&'a ed25519_dalek::VerifyingKey),
    AgentDeposit {
        packet: &'a arkret_models_crypto::KeyBackup,
        signer: &'a arkret_models_applet::DepositSignerKey,
        read: DepositRead,
    },
}

async fn recover_on_new_device(
    device: &TestActorClient,
    expected: &arkret_wire::CommittedEventView,
    recovery_mnemonic: &str,
    producer: arkret_models_crypto::ContentEndpoint,
    reply: Option<(
        &arkret_wire::CommittedEventView,
        arkret_models_crypto::ContentEndpoint,
    )>,
    origin: BackupOrigin<'_>,
) -> Result<Vec<Vec<u8>>> {
    use arkret_models_applet::KeysBackupsUnlockResponseBody;
    use arkret_models_crypto::*;
    use ed25519_dalek::Signer as _;
    let sdk = device.sdk();
    let commit = expected.commit();
    let held = sdk.committed_event_get(&commit.event_ref).await?;
    ensure!(&held == expected);
    let event = held
        .reducer_input()
        .context("recovery requires the full accepted original")?;
    use arkret_event_draft::EventContentEnvelopesExt as _;
    let slots = event.event_content_envelopes()?;
    let [slot] = slots.as_slice() else {
        bail!("expected one registered original encrypted slot")
    };
    let envelope = &slot.envelope;
    let EncryptedEnvelopeEncryptionContext::EpochContent { root_ref, .. } =
        &envelope.encryption_context;
    let mut query = KeyBackupsListQuery {
        limit: Some(64),
        ..Default::default()
    };
    let mut seen = std::collections::BTreeSet::new();
    let summary = loop {
        let page = sdk.list_key_backups(&query).await?;
        if let Some(row) = page.backups.iter().find(|row| {
            let selected = match &origin {
                BackupOrigin::Device(_) => row.backup_kind == BackupKind::ContentEpochRootDeposit,
                BackupOrigin::AgentDeposit { packet, .. } => row.backup_id == packet.backup_id,
            };
            selected
                && row.contents.iter().any(|item| {
                    item.root_ref
                        .as_ref()
                        .is_some_and(|r| r.as_str() == root_ref.as_str())
                        && item
                            .root_context
                            .as_ref()
                            .is_some_and(|context| context.effective_scope == event.scope_ref)
                })
        }) {
            if matches!(&origin, BackupOrigin::AgentDeposit { .. }) {
                ensure!(
                    row.backup_kind == BackupKind::SecretStorage
                        && row.device_id.is_none()
                        && row.replaced_by_backup_id.is_none()
                        && page.active_series.secret_storage.series_id() != Some(&row.series_id),
                    "expected the independent original Agent deposit"
                );
            }
            break row.clone();
        }
        ensure!(page.has_more, "owner vault has no matching epoch root");
        let cursor = page.next_cursor.context("missing inventory cursor")?;
        ensure!(seen.insert(cursor.to_string()));
        query.cursor = Some(cursor);
    };
    let principal = device.principal.as_ref().context("new authorized device")?;
    let owner = AccountId::new(principal.core_id.clone(), device.service_id().parse()?);
    ensure!(summary.actor_id.as_account_id() == Some(&owner));
    let backup_id = &summary.backup_id;
    // A private deposit supports direct pickup and exact history selection.
    // The same owner, original package and signer must survive either path.
    let direct = matches!(
        &origin,
        BackupOrigin::AgentDeposit {
            read: DepositRead::ById,
            ..
        }
    );
    let access = (!direct).then(|| ContentHistoryBackupAccess {
        source: arkret_wire::CommittedEventRef {
            event_id: commit.event_ref.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        },
        root_refs: vec![root_ref.clone()],
    });
    if matches!(
        &origin,
        BackupOrigin::AgentDeposit {
            read: DepositRead::ByOriginal,
            ..
        }
    ) {
        let mut stale = access.clone().context("missing history selector")?;
        stale.source.stream_position += 1;
        let wrong = KeysBackupsIssueUnlockChallengeRequestBody {
            request_id: arkret_wire::RequestId::new_v7_at(
                arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64,
            ),
            content_history: Some(stale),
        };
        ensure!(
            matches!(
                sdk.issue_key_backup_unlock_challenge(backup_id, &wrong).await,
                Err(arkret_http_client::Error::Api { status: 404, error, .. })
                    if error.error_code() == Some(arkret_wire::ErrorCode::NotFound)
            ),
            "a mismatched history position must not fall back to direct pickup"
        );
    }
    let request = KeysBackupsIssueUnlockChallengeRequestBody {
        request_id: arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64,
        ),
        content_history: access.clone(),
    };
    let challenge = sdk
        .issue_key_backup_unlock_challenge(backup_id, &request)
        .await
        .context("issue new device backup challenge")?;
    if matches!(&origin, BackupOrigin::AgentDeposit { .. }) {
        let replay = sdk
            .issue_key_backup_unlock_challenge(backup_id, &request)
            .await
            .context("replay the exact private challenge request")?;
        ensure!(
            arkret_canonical::canonical_json_string(&challenge)?
                == arkret_canonical::canonical_json_string(&replay)?,
            "replay changed the issued challenge"
        );
        if access.is_some() {
            let rebound = KeysBackupsIssueUnlockChallengeRequestBody {
                request_id: request.request_id.clone(),
                content_history: None,
            };
            ensure!(
                matches!(
                    sdk.issue_key_backup_unlock_challenge(backup_id, &rebound).await,
                    Err(arkret_http_client::Error::Api { status: 409, error, .. })
                        if error.error_code() == Some(arkret_wire::ErrorCode::DuplicateConflict)
                ),
                "an issued history request cannot be rebound to direct deposit pickup"
            );
        }
    }
    challenge.validate_at(arkret_canonical::Timestamp::now())?;
    ensure!(
        challenge.account_id == owner
            && challenge.requesting_device_id == principal.device_id
            && challenge.series_id == summary.series_id
            && challenge.ciphertext_digest == summary.ciphertext_digest
            && challenge.content_history == access
    );
    let proof = challenge.sign_unlock_proof_at(
        summary.backup_kind,
        DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?,
        arkret_canonical::Timestamp::now(),
        |bytes| Ok(principal.device_signing_key.sign(bytes).to_bytes().to_vec()),
    )?;
    proof.validate_for_challenge(&challenge)?;
    let response = sdk
        .unlock_key_backup_response(backup_id, &KeysBackupsUnlockRequestBody::account(proof))
        .await
        .context("unlock new device backup")?;
    let (backup, backup_verifier) = match (origin, &producer.endpoint, response) {
        (
            BackupOrigin::Device(key),
            arkret_wire::EndpointId::Device { .. },
            KeysBackupsUnlockResponseBody::Account(backup),
        ) => {
            ensure!(
                backup.signature_proof.device_authorize_event_id.as_ref()
                    == Some(&producer.authorization_event_ref)
            );
            (backup, *key)
        }
        (
            BackupOrigin::AgentDeposit { packet, signer, .. },
            arkret_wire::EndpointId::AgentRuntime {
                verification_method,
            },
            KeysBackupsUnlockResponseBody::Sidecar(receipt),
        ) => {
            arkret_http_client::verify_sidecar_deposit(&receipt)?;
            ensure!(
                &receipt.backup == packet
                    && &receipt.deposit_signer_key == signer
                    && producer.actor_id.as_account_id() == Some(&signer.agent_account_id)
                    && &signer.verification_method == verification_method
                    && signer.agent_authorization_event_ref == producer.authorization_event_ref,
                "Agent deposit or its original signing authority changed across restart"
            );
            let bytes = arkret_canonical::base64url_decode(
                receipt.deposit_signer_key.public_key_base64url.as_str(),
            )?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes.as_slice().try_into()?)?;
            (receipt.backup, key)
        }
        _ => bail!("wrong backup source for the original producer"),
    };
    ensure!(
        backup.actor_id == summary.actor_id
            && backup.device_id == summary.device_id
            && backup.backup_kind == summary.backup_kind
            && backup.series_sequence == summary.series_sequence
            && backup.contents == summary.contents,
        "unlocked backup differs from the listed packet"
    );
    let recovery = arkret::identity_root::derive_identity_recovery_key_material_from_bip39(
        recovery_mnemonic,
        "",
        0,
    )?;
    let bag = arkret_crypto::content_history::open_content_root_backup(
        &backup,
        &recovery.backup_hpke_serialized_private_key,
        |bytes, proof| {
            let raw = arkret_canonical::base64url_decode(proof.signature.as_str())
                .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?;
            let signature = ed25519_dalek::Signature::from_slice(&raw)
                .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?;
            backup_verifier
                .verify_strict(bytes, &signature)
                .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))
        },
    )?;
    let root = bag
        .items
        .into_iter()
        .find_map(|entry| match entry {
            SecretStorageEntry::ContentRoot(root) if &root.root_ref == root_ref => Some(root),
            _ => None,
        })
        .context("recovered backup omitted the original epoch root")?;
    let decrypt = |event: &Event,
                   envelope: &arkret_models_crypto::EncryptedEnvelope,
                   producer: arkret_models_crypto::ContentEndpoint|
     -> Result<Vec<u8>> {
        let EncryptedEnvelopeEncryptionContext::EpochContent {
            root_ref: held_root,
            ..
        } = &envelope.encryption_context;
        ensure!(held_root == &root.root_ref);
        let material = EventContentMaterial::from_original(
            event,
            envelope,
            root.root_context.clone(),
            producer,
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
        Ok(arkret_crypto::content_history::open_content(
            &root.root_base64url,
            &header,
            &envelope.ciphertext,
        )?)
    };
    let first = decrypt(event, envelope, producer)?;
    let Some((expected_reply, reply_producer)) = reply else {
        return Ok(vec![first]);
    };
    let restored_reply = sdk
        .committed_event_get(&expected_reply.commit().event_ref)
        .await?;
    ensure!(
        &restored_reply == expected_reply
            && restored_reply.commit().stream_ref == commit.stream_ref
    );
    let reply = restored_reply
        .reducer_input()
        .context("recovery requires the signed Agent reply")?;
    let reply_envelope = serde_json::from_value(reply.payload["encrypted_content"].clone())?;
    Ok(vec![
        first,
        decrypt(reply, &reply_envelope, reply_producer)?,
    ])
}

pub async fn run_home_sidecar_offline() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::OfflineHome)).await
}

pub async fn run_agent_first_sidecar_publication() -> Result<()> {
    crate::harness::heap_future(|| run_sidecar_production(SidecarCase::AgentFirst)).await
}

enum SidecarCase {
    AgentFirst,
    Content,
    LocalRead,
    HistoryWindow,
    Readmission,
    ProjectHistory,
    OfflineHome,
}

async fn run_sidecar_production(case: SidecarCase) -> Result<()> {
    let fixture = crate::conformance::load_fixture_value("agent-vectors-fixture.json")?;
    let contract = &fixture["session_content_authority_contract"];
    ensure!(
        arkret_canonical::sha256_hex(arkret_canonical::canonical_json_bytes(
            &contract["defaults"]
        )?) == "81740f063d43f55975172f774f0f49511ac901797aca49c8b534cfdc513038d9"
    );
    let path = json!([{"kind":"sidecar_read","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true}]);
    for (name, input, expected) in [
        (
            "sidecar_read_without_literal_grant",
            json!({"paths":path,"resource_profile":"sidecar"}),
            "allow",
        ),
        (
            "sidecar_read_does_not_grant_write",
            json!({"action":"ak.message.create","paths":[{"kind":"sidecar_read","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "bootstrap_desired_not_yet_effective",
            json!({"phase":"bootstrap","effective":false,"mls_ready":false,"paths":path,"resource_profile":"sidecar"}),
            "allow",
        ),
        (
            "bootstrap_wrong_endpoint",
            json!({"phase":"bootstrap","effective":false,"exact_endpoint":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "bootstrap_missing_add_welcome_claim_lineage",
            json!({"phase":"bootstrap","accepted_lineage":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "desired_cannot_read_payload",
            json!({"phase":"payload","effective":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "effective_sidecar_payload",
            json!({"phase":"payload","paths":path,"resource_profile":"sidecar"}),
            "allow",
        ),
        (
            "issue_pending_mls_is_only_ceiling",
            json!({"mls_ready":false,"effective":false,"paths":path,"resource_profile":"sidecar"}),
            "allow",
        ),
        (
            "project_grant_cannot_authorize_private_reply",
            json!({"resource_profile":"sidecar","action":"ak.message.create","paths":[{"kind":"capability_grant","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"phase":"payload"}),
            "deny",
        ),
        (
            "sidecar_explicit_write_grant",
            json!({"resource_profile":"sidecar","action":"ak.message.create","paths":[{"kind":"sidecar_private_reply","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"phase":"payload"}),
            "allow",
        ),
        (
            "sidecar_write_grant_after_desired_loss",
            json!({"resource_profile":"sidecar","action":"ak.message.create","paths":[{"kind":"sidecar_private_reply","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"phase":"payload","desired":false}),
            "deny",
        ),
        (
            "sidecar_write_grant_without_effective",
            json!({"resource_profile":"sidecar","action":"ak.message.create","paths":[{"kind":"sidecar_private_reply","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"phase":"payload","effective":false}),
            "deny",
        ),
        (
            "sidecar_material_not_a_write_grant_operation",
            json!({"resource_profile":"sidecar","action":"ak.message.create","paths":[{"kind":"sidecar_private_reply","actions":["ak.message.create"],"resources":["A"],"complete":true,"active":true}],"phase":"bootstrap"}),
            "deny",
        ),
        (
            "queued_welcome_after_desired_revoke",
            json!({"phase":"bootstrap","desired":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "future_epoch_material_after_desired_revoke",
            json!({"phase":"future_material","desired":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "valid_future_epoch_material",
            json!({"phase":"future_material","paths":path,"resource_profile":"sidecar"}),
            "allow",
        ),
        (
            "wrong_sidecar_binding",
            json!({"phase":"payload","same_account_scope":false,"paths":path,"resource_profile":"sidecar"}),
            "deny",
        ),
        (
            "realm_grant_cannot_replace_sidecar_authority",
            json!({"resource_profile":"sidecar","paths":[{"kind":"capability_grant","actions":["ak.event.read"],"resources":["A"],"complete":true,"active":true}]}),
            "deny",
        ),
    ] {
        let rows = contract["cases"]
            .as_array()
            .context("Sidecar contract")?
            .iter()
            .filter(|v| v["name"] == name)
            .collect::<Vec<_>>();
        ensure!(
            rows.len() == 1 && rows[0]["input"] == input && rows[0]["expected"] == expected,
            "review changed Sidecar case {name}"
        );
    }
    let mut observer = None;
    let (deployment, governor) = match case {
        SidecarCase::ProjectHistory => {
            let listener =
                tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
            let (home, governor) =
                super::cross_station_agent_join::independent_stations(Some(listener.local_addr()?))
                    .await?;
            observer = Some(listener);
            (home, Some(governor))
        }
        SidecarCase::OfflineHome => {
            let (h, g) = super::cross_station_agent_join::independent_stations(None).await?;
            (h, Some(g))
        }
        _ => (
            crate::harness::deployment::actual_agent_deployment("agent-content-sidecar").await?,
            None,
        ),
    };
    crate::harness::heap_future(move || exercise_sidecar(case, deployment, governor, observer))
        .await
}

pub(crate) async fn ensure_controller_sidecar(
    client: &TestActorClient,
    account: &AccountId,
    source_realm: &RealmId,
    strand: &arkret_wire::StrandId,
) -> Result<(SidecarEnsureJournalEntry, arkret_wire::RealmId, Event)> {
    let (unit, id, attach, _) = ensure_private_group(client, account, source_realm, strand).await?;
    Ok((unit, id, attach))
}

async fn ensure_private_group(
    client: &TestActorClient,
    account: &AccountId,
    source_realm: &RealmId,
    strand: &arkret_wire::StrandId,
) -> Result<(
    SidecarEnsureJournalEntry,
    RealmId,
    Event,
    arkret::ArkretMlsGroup,
)> {
    let (request, group) = client
        .sidecar_unit_with_group(source_realm, &format!("sidecar-{}", unique_uuid7()))
        .await?;
    ensure!(
        request
            .body
            .create_event
            .as_ref()
            .context("Sidecar founding slot absent")?
            .actor_id
            .as_account_id()
            == Some(account)
    );
    let verified = client.verify_publication(request.clone())?;
    // Simulate the controller's active project view. H refreshes project
    // freshness on its fixed schedule; private creation itself never asks G
    // to refresh. Keep the stream open and retry the identical journal unit
    // only for a temporary source-availability refusal.
    let active_view = Box::pin(keep_project_view_active(client, source_realm));
    let ensure = Box::pin(async {
        loop {
            match client.sdk().sidecar_ensure(&verified).await {
                Ok(outcome) => return Ok::<_, anyhow::Error>(outcome),
                Err(error)
                    if error.error_code()
                        == Some(arkret_wire::ErrorCode::TemporarilyUnavailable) =>
                {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    });
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(90), async {
        tokio::select! {
            result = active_view => {
                result?;
                anyhow::bail!("active project view closed before Sidecar acceptance")
            },
            result = ensure => result,
        }
    })
    .await
    .context("active project view did not obtain a current Sidecar source cut")??;
    outcome.validate_for_request(&request)?;
    ensure!(matches!(
        outcome,
        SidecarEnsureResponseBody::Committed { .. }
    ));
    let id = arkret_wire::RealmId::from_event_id(
        &request
            .body
            .create_event
            .as_ref()
            .context("Sidecar founding slot absent")?
            .event_id,
    );
    let attach = crate::harness::event_envelope_for_device(
        &client.actor,
        &client.device_id,
        &account.station_id,
        id.as_str(),
        arkret_wire::EventKind::SidecarContextAttach.as_str(),
        json!({"source_context_ref":{"kind":"strand","strand_id":strand},"revision":1}),
    );
    let committed = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        account,
        &client.device_id,
        &attach,
    )
    .await?;
    ensure!(
        committed.stream_ref
            == request
                .body
                .main_strand_event
                .as_ref()
                .context("Sidecar founding slot absent")?
                .stream_ref()?
            && committed.stream_position == 3
            && committed.event_ref == attach.event_id
    );
    Ok((request, id, attach, group))
}

async fn keep_project_view_active(client: &TestActorClient, source_realm: &RealmId) -> Result<()> {
    let filter: arkret_models_collaboration::sync_frames::account_subscribe::AccountFilter =
        serde_json::from_value(json!({
            "realm_ids": [source_realm],
            "stream_refs": [{"kind": "realm", "realm_id": source_realm}]
        }))?;
    let mut after = None;
    loop {
        let frames = match crate::scenarios::account_stream_api::frames(
            client,
            after.clone(),
            Some(filter.clone()),
            false,
        )
        .await
        {
            Ok(frames) => frames,
            Err(error)
                if error
                    .downcast_ref::<arkret_http_client::Error>()
                    .is_some_and(|error| {
                        error.error_code() == Some(arkret_wire::ErrorCode::TemporarilyUnavailable)
                    }) =>
            {
                // This view is used for freshness only, not a durable consumer
                // cursor. A cold cut can be requested again after coverage returns.
                after = None;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                continue;
            }
            Err(error) => return Err(error),
        };
        after = Some(
            frames
                .iter()
                .rev()
                .find_map(|frame| frame.cursor.clone())
                .context("active project view omitted cursor")?,
        );
    }
}

async fn exercise_sidecar(
    case: SidecarCase,
    deployment: crate::harness::deployment::ActualAgentDeployment,
    mut governor: Option<crate::harness::deployment::ActualAgentDeployment>,
    observer: Option<tokio::net::TcpListener>,
) -> Result<()> {
    let read_positive_only = matches!(case, SidecarCase::LocalRead);
    let local_payload = matches!(case, SidecarCase::LocalRead | SidecarCase::Content);
    let client = &deployment.controller;
    let principal = client.principal.as_ref().context("actual controller")?;
    let controller = Member {
        client: client.clone(),
        account: deployment.account.clone(),
        actor: ActorId::account(deployment.account.clone()),
        device: principal.device_id.clone(),
        method: DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?,
        key: principal.device_signing_key.clone(),
        authorize_event_id: principal.founding_authorize_event_id.clone(),
    };
    let realm_owner = governor.as_ref().unwrap_or(&deployment);
    let mut visible_stations = vec![deployment.station.service_id()];
    if let Some(remote) = &governor {
        visible_stations.push(remote.station.service_id());
    }
    let created = realm_owner
        .controller
        .create_realm_with(
            json!({"title":"Real issuer Sidecar", "public":false,"join_rule":"public",
            "plaintext_visible_services":visible_stations}),
        )
        .await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("Sidecar parent")?)?;
    let strand = arkret_wire::StrandId::new(
        created["default_strand_id"]
            .as_str()
            .context("Sidecar context")?,
    )?;
    let generation = if let Some(remote) = &governor {
        super::cross_station_agent_join::controller_join(&deployment, remote, &realm)
            .await?
            .event_ref
    } else {
        EventId::new(
            created["event_response"]["commits"]
                .as_array()
                .and_then(|v| v.last())
                .and_then(|v| v["event_id"].as_str())
                .context("controller current generation")?,
        )?
    };
    if !matches!(case, SidecarCase::OfflineHome) {
        realm_owner
            .controller
            .grant_realm_actions_to_client(
                realm.as_str(),
                client,
                &["ak.event.read", "ak.message.create"],
            )
            .await?;
    }
    let mut project_view = tokio::task::JoinSet::new();
    if matches!(case, SidecarCase::OfflineHome) {
        let known =
            crate::scenarios::human_device_producer_live::wait_for_member_snapshot(client, &realm)
                .await
                .context("owner opens the project Strand before G goes offline")?;
        ensure!(
            known.current_state_entries.iter().any(|row| matches!(row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Strand { strand_id }, ..
                } if strand_id == &strand
            )),
            "the owner's G snapshot must actually identify the ordinary project Strand"
        );
        // This is an ordinary project subscription. It stays active through
        // membership replication, private enrollment and both online sends.
        let project = realm.clone();
        let owner = client.clone();
        project_view.spawn(async move { keep_project_view_active(&owner, &project).await });
    }
    let mut requested = vec![
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        "ak.event.read",
        "ak.object.read",
        if local_payload || matches!(case, SidecarCase::AgentFirst | SidecarCase::OfflineHome) {
            arkret_wire::CapabilityActionId::SIDECAR_WRITE
        } else {
            "ak.message.create"
        },
    ];
    if local_payload || matches!(case, SidecarCase::OfflineHome) {
        requested.push(ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1);
    }
    if matches!(case, SidecarCase::HistoryWindow | SidecarCase::Readmission) {
        requested.extend([
            ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
            ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
        ]);
    }
    if matches!(case, SidecarCase::AgentFirst) {
        requested.extend([
            ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
            ServiceOperationId::SELF_KEYS_BACKUP_READ_LIST_V1,
            ServiceOperationId::SELF_KEYS_BACKUP_RESOURCE_REPLACE_V1,
        ]);
    }
    let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(requested)?;
    let actions = operations.iter().map(String::as_str).collect::<Vec<_>>();
    let mut provision_scope = requested_scope(&actions)?;
    provision_scope.resources.push(serde_json::from_value(
        json!({"kind":"realm","realm_id":realm}),
    )?);
    if !local_payload
        && !matches!(
            case,
            SidecarCase::ProjectHistory | SidecarCase::AgentFirst | SidecarCase::OfflineHome
        )
    {
        provision_scope.resources.push(serde_json::from_value(
            json!({"kind":"realm","realm_id":principal.pcr_realm_id}),
        )?);
    }
    let mut agent = AgentRuntimeSession::establish_observed(
        &deployment.station,
        AgentSessionIssuer::Coauth {
            base: deployment.coauth.base_url(),
            database_url: &deployment.coauth.pg.connect_url,
        },
        client,
        &deployment.account,
        "actual-sidecar-agent",
        provision_scope,
        None,
    )
    .await?;
    if matches!(case, SidecarCase::ProjectHistory) {
        let remote = governor.as_ref().context("G")?;
        let timing = observer.as_ref().context("H transport observer")?;
        let joined = join_controller_agent(
            client,
            &deployment.account,
            &realm,
            generation.clone(),
            &agent.agent_account,
        )
        .await?;
        let read_grant = client.author_event(realm.as_str(), "ak.capability.grant", json!({"grant":{
            "schema":"ak.schema.capability.v1","realm_id":realm,"issuer_actor_id":controller.actor,
            "subject":ActorId::account(agent.agent_account.clone()),"actions":["ak.event.read"],
            "resources":[{"kind":"realm","realm_id":realm}],
            "constraints":[{"constraint_kind":"authority_control","effect":"allow","max_authority_depth":0,"authority_regrant_allowed":false}],
            "issuer_authority_refs":[arkret::IssuerAuthorityRef::OwnedAgent{
                realm_id:realm.clone(), controller_account_id:deployment.account.clone(),
                controller_join_event_id:generation.clone(),agent_join_event_id:joined.event_ref.clone()}],
            "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }})).await?;
        use crate::scenarios::human_device_producer_live::{
            ensure_commit_signed_by, submit_and_expect_commit, wait_for_committed,
        };
        ensure_commit_signed_by(
            &submit_and_expect_commit(client, &deployment.account, &client.device_id, &read_grant)
                .await?,
            &remote.station,
        )?;
        let message=remote.controller.author_event(realm.as_str(),"ak.message.create", json!({"strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("G authorized project history")})).await?;
        let commit = submit_and_expect_commit(
            &remote.controller,
            &remote.account,
            &remote.controller.device_id,
            &message,
        )
        .await?;
        ensure_commit_signed_by(&commit, &remote.station)?;
        let expected = wait_for_committed(&remote.controller, &message.event_id).await?;
        // H must hold the signed G head before it can verify a complete page.
        // Replication is asynchronous even when both local services are healthy.
        crate::scenarios::human_device_producer_live::ensure_same_commit(
            &commit,
            &wait_for_committed(client, &message.event_id).await?,
        )?;
        // The current key selects the mandatory service operations.
        // Issue a read-only content ceiling on the project while retaining those operations.
        let read_actions = actions
            .iter()
            .copied()
            .filter(|action| *action != "ak.message.create")
            .collect::<Vec<_>>();
        let (reader, _) =
            content_direct_evidence::issue(&deployment, &agent, &read_actions, &realm)
                .await
                .context("issue the project Agent's read-only session")?;
        let query = arkret_wire::StreamScanRequestBody {
            stream_ref: commit.stream_ref.clone(),
            direction: arkret_wire::StreamScanDirection::After(None),
            limit: 100,
        };
        let sdk = reader.sdk();
        let (page, ()) = tokio::try_join!(
            async {
                sdk.scan_commit_stream(&query)
                    .await
                    .context("G original via H")
            },
            async {
                use tokio::io::AsyncWriteExt;
                await_history_dispatch(timing).await?.write_u8(1).await?;
                Ok(())
            }
        )?;
        page.validate_for_request(&query)?;
        ensure!(
            expected.reducer_input() == Some(&message) && page.committed_events.contains(&expected)
        );
        println!("[project-history] Agent read the exact G-signed project message through H");
        return verify_queued_history_loss(
            timing,
            (&deployment, remote),
            &reader,
            &agent.agent_account,
            &realm,
            &query,
            &generation,
        )
        .await;
    }
    let source_realm = realm.clone();
    let (request, sidecar, attachment, mut group) =
        ensure_private_group(client, &deployment.account, &source_realm, &strand).await?;
    let unit = &request;
    let create = unit
        .body
        .create_event
        .as_ref()
        .context("Sidecar founding slot absent")?
        .clone();
    let main = arkret_wire::StrandId::from_event_id(
        &unit
            .body
            .main_strand_event
            .as_ref()
            .context("Sidecar founding slot absent")?
            .event_id,
    );
    if governor.is_some() {
        let replay = client
            .sdk()
            .sidecar_ensure(&client.verify_publication(request.clone())?)
            .await?;
        replay.validate_for_request(&request)?;
        ensure!(matches!(
            replay,
            SidecarEnsureResponseBody::Duplicate { .. }
        ));
        let mut receipts = Vec::new();
        for original in [
            unit.body
                .create_event
                .as_ref()
                .context("Sidecar founding slot absent")?,
            unit.body
                .main_strand_event
                .as_ref()
                .context("Sidecar founding slot absent")?,
        ] {
            let held = crate::scenarios::human_device_producer_live::wait_for_committed(
                client,
                &original.event_id,
            )
            .await?;
            ensure!(
                held.reducer_input() == Some(original),
                "controller did not recover the signed original"
            );
            crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
                held.commit(),
                &deployment.station,
            )?;
            receipts.push(held.commit().clone());
        }
        ensure!(
            receipts[0].authority_ref == receipts[1].authority_ref
                && receipts[0].governance_generation == receipts[1].governance_generation
                && receipts[0].stream_ref == receipts[1].stream_ref
                && receipts[0].stream_position == 0
                && receipts[1].stream_position == 1
                && receipts[1].previous_commit_ref.as_ref() == Some(&receipts[0].commit_id)
        );
    }
    ensure!(sidecar == arkret_wire::RealmId::from_event_id(&create.event_id));
    let view = client.sdk().sidecar_get(&sidecar).await?;
    ensure!(
        view.sidecar.id == sidecar
            && view.main_strand_id == main
            && view.sidecar.source_realm_id == source_realm
            && view.sidecar.controller_account_id == deployment.account
    );
    ensure!(
        view.sidecar.source_realm_id == source_realm
            && view
                .current_permissions
                .as_deref()
                .is_none_or(<[_]>::is_empty)
    );
    let mut membership = MembershipPayload::join(
        source_realm.clone(),
        ActorId::account(agent.agent_account.clone()),
        "Project membership for Sidecar",
    );
    membership.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: deployment.account.clone(),
        controller_membership_generation_ref: generation.clone(),
        controller_terminal_event_ref: None,
    });
    let enroll = client
        .author_event(
            source_realm.as_str(),
            "ak.member.state",
            membership.to_value()?,
        )
        .await?;
    let enrolled = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        &deployment.account,
        &client.device_id,
        &enroll,
    )
    .await?;
    let view = if let Some(remote) = &governor {
        offline_home::replicated_enrollment(
            &controller,
            remote,
            &sidecar,
            &enrolled,
            &enroll,
            &generation,
        )
        .await?
    } else {
        crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
            &enrolled,
            &deployment.station,
        )?;
        client.sdk().sidecar_get(&sidecar).await?
    };
    ensure!(
        view.current_permissions
            .as_deref()
            .into_iter()
            .flatten()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>()
            == vec![&agent.agent_account]
            && view.effective_endpoints.is_empty()
            && view.mls_context.epoch == 0
    );
    let read_actions = actions
        .iter()
        .copied()
        .filter(|v| {
            !matches!(
                *v,
                "ak.message.create" | arkret_wire::CapabilityActionId::SIDECAR_WRITE
            )
        })
        .collect::<Vec<_>>();
    let (read, claims) =
        content_direct_evidence::issue(&deployment, &agent, &read_actions, &realm).await?;
    ensure!(
        claims
            .scope_details
            .as_ref()
            .context("Sidecar frozen ceiling")?
            .capability_grant_refs
            .is_empty()
    );
    ensure!(
        claims.scopes.iter().any(|v| v == "ak.event.read")
            && !claims.scopes.iter().any(|v| v == "ak.message.create")
    );
    if local_payload {
        offline_home::check_scope(&claims, &agent, &source_realm, false)?;
    }
    let service = std::mem::replace(&mut agent.runtime, read.clone());
    let genesis = request
        .body
        .mls_genesis_submission
        .as_ref()
        .context("private Genesis")?
        .event
        .clone();
    if matches!(case, SidecarCase::AgentFirst) {
        first_publication::check_session(&claims, &agent, &source_realm, false)?;
        return crate::harness::heap_future(move || {
            first_publication::join_and_publish(
                deployment,
                controller,
                agent,
                group,
                (genesis, enroll),
                main,
                actions,
            )
        })
        .await;
    }
    if let Some(remote) = &mut governor {
        offline_home::check_scope(&claims, &agent, &realm, false)?;
        let pending = offline_home::PendingRoot::default();
        let (state, mut receiver) = Box::pin(private_reply::join_agent_and_consume(
            &controller,
            &agent,
            &mut group,
            &genesis,
            Some(&pending),
            true,
            true,
        ))
        .await?;
        let basis = pending.into_context(&state)?;
        let (message, plaintext) =
            controller_message(&controller, &mut group, &state, &main).await?;
        let from_home = agent
            .runtime
            .sdk()
            .committed_event_get(&message.event_id)
            .await?;
        ensure!(from_home.reducer_input() == Some(&message));
        let question = from_home
            .reducer_input()
            .context("private question from H")?;
        let envelope: arkret::EncryptedEnvelope =
            serde_json::from_value(question.payload["encrypted_content"].clone())?;
        let material = arkret_models_crypto::EventContentMaterial::from_original(
            question,
            &envelope,
            basis.clone(),
            receiver.original_content_endpoint(question)?,
        )?;
        ensure!(open_with_material(&mut receiver, question, &envelope, material)? == plaintext);
        let (write, claims) =
            content_direct_evidence::issue(&deployment, &agent, &actions, &realm).await?;
        offline_home::check_scope(&claims, &agent, &realm, true)?;
        agent.runtime = write;
        let (response, response_bytes) =
            agent_message(&agent, &mut receiver, &state, &main, question, basis).await?;
        let accepted: AuthoritySubmitResponseBody = serde_json::from_value(
            expect_json(
                agent.runtime.post("/_arkret/self/events").canonical_json(
                    &arkret_wire::EventAdmissionSubmission::new(response.clone()),
                )?,
                StatusCode::OK,
            )
            .await?,
        )?;
        ensure!(
            matches!(accepted, AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Committed, commit}
            if commit.event_ref == response.event_id && commit.stream_ref == state.commit.stream_ref)
        );
        let original_reply = client.sdk().committed_event_get(&response.event_id).await?;
        ensure!(original_reply.reducer_input() == Some(&response));
        crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
            original_reply.commit(),
            &deployment.station,
        )?;
        ensure!(open_message(client, &mut group, &response).await? == response_bytes);
        let expected = client.sdk().committed_event_get(&message.event_id).await?;
        crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
            expected.commit(),
            &deployment.station,
        )?;
        let producer = group.original_content_endpoint(&message)?;
        let reply_producer = group.original_content_endpoint(&response)?;
        let verifier = principal.device_signing_key.verifying_key();
        drop(group);
        drop(receiver);
        println!(
            "[home-sidecar] G membership replicated at H; private creation, consume and encrypted round trip accepted at H"
        );
        project_view.abort_all();
        match project_view
            .join_next()
            .await
            .context("missing project subscription")?
        {
            Err(error) if error.is_cancelled() => {}
            Err(error) => return Err(error.into()),
            Ok(result) => {
                result?;
                bail!("project subscription closed before the reply")
            }
        }
        offline_home::expire_and_refuse_attach(remote, &deployment, &sidecar, &strand, &attachment)
            .await?;
        let fixture = crate::scenarios::_helpers::canonical_api::CanonicalApiFixture::from_owned(
            deployment.station,
            deployment.controller,
            deployment.http,
            deployment.endpoints,
            deployment.oidc_client_id,
        );
        let second = fixture.pair_sibling().await?;
        ensure!(second.device_id != fixture.client.device_id);
        ensure!(
            recover_on_new_device(
                &second,
                &expected,
                // The backup HPKE key and DID root are independent outputs
                // of the owner's registration recovery secret.
                &deployment.controller_recovery_words,
                producer,
                Some((&original_reply, reply_producer)),
                BackupOrigin::Device(&verifier)
            )
            .await?
                == vec![plaintext, response_bytes],
            "new device could not recover the original private request and reply"
        );
        let restored = second.sdk().sidecar_get(&sidecar).await?;
        ensure!(restored.sidecar == view.sidecar);
        ensure!(restored.main_strand_id == main);
        offline_home::assert_suspended_collaboration(&restored)?;
        let held_attach = second
            .sdk()
            .committed_event_get(&attachment.event_id)
            .await?;
        ensure!(held_attach.reducer_input() == Some(&attachment));
        ensure!(held_attach.reducer_input().is_some_and(
            |e| e.payload["source_context_ref"] == json!({"kind":"strand","strand_id":strand})
        ));
        let h = fixture
            .server
            .owned_database_url()
            .context("H durable store")?
            .to_owned();
        let g = remote
            .station
            .owned_database_url()
            .context("G durable store")?
            .to_owned();
        verify_private_federation_absent(
            h.clone(),
            sidecar.to_string(),
            create.event_id.to_string(),
            false,
        )
        .await?;
        remote.station.start_external_process().await?;
        remote.coauth.restart_same_config().await?;
        verify_private_federation_absent(
            h,
            sidecar.to_string(),
            create.event_id.to_string(),
            false,
        )
        .await?;
        verify_private_federation_absent(g, sidecar.to_string(), create.event_id.to_string(), true)
            .await?;
        println!(
            "[home-sidecar] new authorized device decrypted the question and reply before G restarted; no private originals or outbox rows at G"
        );
        return Ok(());
    }
    let observer = PendingPayload {
        service: &service,
        enrollment: &enroll,
        creation: &create,
        read: &read,
        strand: &main,
        deployment: &deployment,
        actions: &actions,
        genesis: &genesis,
        read_positive_only,
        pending_message: Default::default(),
    };
    if matches!(case, SidecarCase::Readmission) {
        let first = Box::pin(private_reply::join_history_generation(
            &controller,
            &agent,
            &mut group,
            &genesis,
            None,
        ))
        .await?;
        return crate::harness::heap_future(|| {
            history_window::verify(
                &deployment.station,
                &controller,
                &read,
                &agent.agent_account,
                &mut group,
                history_window::AcceptedHistory {
                    add: &first.state,
                    strand: &main,
                    enrollment: &enroll,
                },
                Some((&agent, &first)),
            )
        })
        .await;
    }
    let (state, mut agent_group) = Box::pin(private_reply::join_agent_with_observer(
        &controller,
        &agent,
        &mut group,
        &genesis,
        (!matches!(case, SidecarCase::HistoryWindow | SidecarCase::Readmission))
            .then_some(&observer as &dyn JoinObserver),
    ))
    .await?;
    let (_, narrowed) =
        content_direct_evidence::issue(&deployment, &agent, &read_actions, &realm).await?;
    ensure!(
        narrowed
            .scopes
            .iter()
            .any(|action| action == "ak.event.read")
            && !narrowed
                .scopes
                .iter()
                .any(|action| action == "ak.message.create"),
        "Sidecar read produced write authority: {:?}",
        narrowed.scopes
    );
    ensure!(
        narrowed
            .scope_details
            .as_ref()
            .context("narrowed ceiling")?
            .capability_grant_refs
            .is_empty()
    );
    let (fresh_read, fresh_claims) =
        content_direct_evidence::issue(&deployment, &agent, &read_actions, &realm).await?;
    ensure!(
        fresh_claims
            .scope_details
            .as_ref()
            .context("effective Sidecar ceiling")?
            .capability_grant_refs
            .is_empty()
    );
    if matches!(case, SidecarCase::HistoryWindow | SidecarCase::Readmission) {
        crate::harness::heap_future(|| {
            history_window::verify(
                &deployment.station,
                &controller,
                &fresh_read,
                &agent.agent_account,
                &mut group,
                history_window::AcceptedHistory {
                    add: &state,
                    strand: &main,
                    enrollment: &enroll,
                },
                None,
            )
        })
        .await?;
        return Ok(());
    }
    offline_home::check_scope(&narrowed, &agent, &source_realm, false)?;
    offline_home::check_scope(&fresh_claims, &agent, &source_realm, false)?;
    let PendingOriginal {
        handshake,
        message: expected,
        plaintext,
    } = observer
        .pending_message
        .into_inner()
        .context("pending controller business original was not retained")?;
    ensure!(handshake.add == state && handshake.creation.event == create);
    let query = arkret_wire::StreamScanRequestBody {
        stream_ref: state.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 100,
    };
    let page = fresh_read.sdk().scan_commit_stream(&query).await?;
    page.validate_for_request(&query)?;
    ensure!(
        !page.truncated
            && page.committed_events.first().is_some_and(|row| {
                row.commit() == &state.commit && row.reducer_input() == Some(&state.event)
            })
            && page.committed_events.get(1) == Some(&expected),
        "effective history must start at the winning Add and its exact encrypted successor"
    );
    let own = fresh_read
        .sdk()
        .own_station_result_client()?
        .context("effective Agent reader")?;
    let exact = crate::harness::heap_future(|| {
        garth::own_station_results::read_window_dependency_by_event_id(
            &own,
            &expected.commit().event_ref,
        )
    })
    .await?;
    let first = exact.full()?;
    ensure!(
        expected.reducer_input() == Some(&first.event) && expected.commit() == &first.commit,
        "effective Agent exact GET changed the scanned original"
    );
    ensure!(open_private_message(&mut agent_group, &first.event, &handshake.root)? == plaintext);
    own.check_session()?;
    // Only after consume can a write-only session exist. The same Welcome
    // must still be queued and inaccessible without event.read.
    let write_only = private_write_only(&actions);
    let (sender, ceiling) =
        content_direct_evidence::issue(&deployment, &agent, &write_only, &source_realm).await?;
    let selected = ceiling
        .scope_details
        .as_ref()
        .context("write-only binding")?;
    let granted = |name: &str| ceiling.scopes.iter().any(|action| action == name);
    ensure!(
        ceiling.account_id == agent.agent_account
            && selected.controller_principal_id == controller.account.principal_id
            && selected.agent_key_authorization_ref == agent.key_authorization
            && selected.realm_ids.as_slice() == std::slice::from_ref(&source_realm)
            && selected.resources.realm_ids.as_slice() == std::slice::from_ref(&source_realm)
            && selected.strand_ids.is_empty()
            && selected.resources.strand_ids.is_empty()
            && selected.constraints.allowed_strand_ids.is_none()
            && selected.capability_grant_refs.is_empty()
            && granted(arkret_wire::CapabilityActionId::SIDECAR_WRITE)
            && granted(ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1)
            && !granted("ak.message.create")
            && !granted("ak.event.read")
            && !granted("ak.object.read")
    );
    let (queued, _) = crate::scenarios::mls_lifecycle_live::recipient_welcomes(&fresh_read).await?;
    ensure!(queued.as_slice() == std::slice::from_ref(&handshake.welcome));
    crate::harness::expect_api_error(
        sender.get("/_arkret/self/device-messages"),
        StatusCode::FORBIDDEN,
        arkret_wire::ErrorCode::CAPABILITY_DENIED,
    )
    .await?;
    let http = fresh_read.sdk();
    let retained = http.receive_device_messages(None, None).await?;
    use arkret_models_kernel::device_messages::{
        DeviceMessagesAcknowledgementRequestBody, RecipientDelivery,
    };
    ensure!(
        !retained.has_more
            && retained.lost != Some(true)
            && matches!(retained.deliveries.as_slice(), [RecipientDelivery::MlsWelcome { mls_welcome }]
                if mls_welcome == &handshake.welcome),
        "write-only attempt removed the original Welcome"
    );
    if read_positive_only {
        let ack = DeviceMessagesAcknowledgementRequestBody {
            acknowledgement_token: retained
                .acknowledgement_token
                .context("missing queue ACK")?,
            acknowledged_indices: vec![0],
        };
        ensure!(http.ack_device_messages(&ack).await?.pruned_count == 1);
        ensure!(
            http.receive_device_messages(None, None)
                .await?
                .deliveries
                .is_empty()
        );
        println!(
            "[sidecar-effective-read] actual_coauth=1 original_signed_claim=1 actual_add_and_welcome=1 durable_mls_state=1 signed_consume=1 effective_endpoint=1 fresh_read_only_session=1 no_literal_read_or_write_grant=1 pending_controller_original_refused=1 same_historical_event_and_commit_received_by_scan=1 exact_get_matches_scan=1 business_write_not_executed=1 original_decrypted=1 ack_after_read=1 write_only_welcome_refused=1"
        );
        return Ok(());
    }
    let (message, plaintext) = controller_message(&controller, &mut group, &state, &main).await?;
    let received = fresh_read
        .sdk()
        .committed_event_get(&message.event_id)
        .await?;
    ensure!(received.reducer_input() == Some(&message));
    ensure!(open_private_message(&mut agent_group, &message, &handshake.root)? == plaintext);
    println!(
        "[sidecar-content] actual_coauth=1 no_literal_read_or_write_grant=1 issued_before_mls_ready=1 accepted_add_welcome_claim=1 durable_before_consume=1 pending_payload_refused=1 effective_payload_full_and_decrypted=1 mixed_request_read_only_ceiling=1 original_decrypted=1 write_only_welcome_refused=1"
    );
    let enrolled_original = client.sdk().committed_event_get(&enroll.event_id).await?;
    ensure!(enrolled_original.reducer_input() == Some(&enroll));
    let (write, write_claims) =
        content_direct_evidence::issue(&deployment, &agent, &actions, &realm).await?;
    offline_home::check_scope(&write_claims, &agent, &source_realm, true)?;
    let basis = handshake.root;
    let question = fresh_read
        .sdk()
        .committed_event_get(&message.event_id)
        .await?;
    let (reply, reply_plaintext) = agent_message(
        &agent,
        &mut agent_group,
        &state,
        &main,
        question
            .reducer_input()
            .context("effective Agent question")?,
        basis,
    )
    .await?;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            write
                .post("/_arkret/self/events")
                .canonical_json(&arkret_wire::EventAdmissionSubmission::new(reply.clone()))?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(&outcome, AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Committed,commit}
        if commit.event_ref == reply.event_id && commit.stream_ref == state.commit.stream_ref),
        "Sidecar granted write did not commit"
    );
    ensure!(
        client
            .sdk()
            .committed_event_get(&reply.event_id)
            .await?
            .reducer_input()
            == Some(&reply)
    );
    ensure!(open_message(client, &mut group, &reply).await? == reply_plaintext);
    let future_state = advance_epoch_material(
        &controller,
        &agent,
        &fresh_read,
        &mut group,
        &mut agent_group,
        &state.event.scope_ref,
    )
    .await?;
    let (future_message, future_plaintext) =
        controller_message(&controller, &mut group, &future_state, &main).await?;
    ensure!(
        fresh_read
            .sdk()
            .committed_event_get(&future_message.event_id)
            .await?
            .reducer_input()
            == Some(&future_message)
    );
    let future_basis = private_epoch_context(
        &fresh_read,
        &agent_group,
        &future_state,
        &handshake.creation.event,
    )
    .await?;
    ensure!(
        future_basis.epoch == 2
            && future_basis.genesis_event_ref == genesis.event_id
            && open_private_message(&mut agent_group, &future_message, &future_basis)?
                == future_plaintext
    );
    other_controller_content(
        &deployment,
        &agent,
        &fresh_read,
        &source_realm,
        &strand,
        &future_message,
    )
    .await?;
    let (queued_before_loss, _) =
        crate::scenarios::mls_lifecycle_live::recipient_welcomes(&fresh_read).await?;
    ensure!(
        queued_before_loss.len() == 1
            && queued_before_loss[0].commit_event_ref == state.event.event_id
            && queued_before_loss[0].effective_scope == state.event.scope_ref,
        "the accepted Welcome must still be queued without ACK after consume"
    );
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateSelector,
        agent_interaction_from_verified_exact_read,
    };
    use arkret_models_collaboration::agent_interaction::{
        AgentInteractionExactCurrentSelector, AgentInteractionMode,
    };
    let mode_generation = future_state.commit.governance_generation;
    let mode_request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: source_realm.clone(),
        },
        selector: ExactCurrentStateSelector::AgentInteraction(
            AgentInteractionExactCurrentSelector::new(agent.agent_account.clone()),
        ),
    };
    // This Realm was created here and has never changed governance tenure.
    // Snapshot omission does not prove the default mode or its CAS basis.
    let mode_before = client
        .sdk()
        .exact_current_state(&mode_request, mode_generation)
        .await?;
    let (prior_mode, expected_commit_id) = agent_interaction_from_verified_exact_read(
        &mode_before,
        &source_realm,
        &agent.agent_account,
        &deployment.account,
        mode_generation,
    )?;
    ensure!(prior_mode == AgentInteractionMode::Private && expected_commit_id.is_none());
    let set = arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
        agent_account_id: agent.agent_account.clone(),
        interaction_mode:
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
        expected_commit_id: expected_commit_id.map(|revision| revision.commit_id),
    };
    let change = client
        .author_event(
            source_realm.as_str(),
            "ak.agent.interaction.set",
            serde_json::to_value(set)?,
        )
        .await?;
    let mode_submission = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        &deployment.account,
        &client.device_id,
        &change,
    )
    .await;
    if mode_submission.is_err() {
        diagnose_first_mode_failure(
            &deployment.station,
            client,
            &source_realm,
            &agent.agent_account,
            future_state.commit.governance_generation,
        )
        .await;
    }
    let mode_commit = mode_submission?;
    let mode_after = client
        .sdk()
        .exact_current_state(&mode_request, mode_generation)
        .await?;
    let (current_mode, revision) = agent_interaction_from_verified_exact_read(
        &mode_after,
        &source_realm,
        &agent.agent_account,
        &deployment.account,
        mode_generation,
    )?;
    ensure!(
        current_mode == AgentInteractionMode::Public
            && revision
                == Some(arkret_wire::CurrentRevision {
                    commit_id: mode_commit.commit_id,
                    stream_position: mode_commit.stream_position,
                })
    );
    let retained = client.sdk().sidecar_get(&sidecar).await?;
    ensure!(
        retained
            .current_permissions
            .as_deref()
            .into_iter()
            .flatten()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>()
            == vec![&agent.agent_account]
            && retained
                .effective_endpoints
                .iter()
                .map(|entry| &entry.agent_account_id)
                .collect::<Vec<_>>()
                == vec![&agent.agent_account],
        "mode changed Sidecar roster: desired={:?} effective={:?}",
        retained.current_permissions,
        retained.effective_endpoints
    );
    let basis = future_basis;
    let question = fresh_read
        .sdk()
        .committed_event_get(&future_message.event_id)
        .await?;
    let (denied, _) = agent_message(
        &agent,
        &mut agent_group,
        &future_state,
        &main,
        question
            .reducer_input()
            .context("queued private question")?,
        basis,
    )
    .await?;
    // Freeze a valid owner ciphertext before removing the Agent. An old
    // tree retaining its leaf must not accept this message after withdrawal.
    let queued_owner = crate::harness::event_envelope_with_signing_identity(
        &controller.client.actor,
        sidecar.as_str(),
        "ak.message.create",
        json!({"strand_id": main, "track_name":"discussion",
               "content":arkret::ContentBlock::text("Pending owner ciphertext")}),
        controller.key.to_bytes(),
        &controller.method,
        Some(&controller.account.station_id),
    );
    let (queued_owner, _) = crate::harness::content::seal_device_message(
        client,
        &mut group,
        &future_state.event.event_id,
        queued_owner,
    )
    .await?;
    ensure!(
        queued_owner.scope_ref == future_state.event.scope_ref
            && queued_owner.payload.contains_key("encrypted_content")
            && !queued_owner.payload.contains_key("content")
    );
    let leave = client
        .author_event(
            source_realm.as_str(),
            "ak.member.state",
            json!({
                "realm_id":source_realm,"member_actor_id":ActorId::account(agent.agent_account.clone()),"membership":"leave"
            }),
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        client,
        &deployment.account,
        &client.device_id,
        &leave,
    )
    .await?;
    let revoked = client.sdk().sidecar_get(&sidecar).await?;
    ensure!(
        revoked
            .current_permissions
            .as_deref()
            .is_none_or(<[_]>::is_empty)
            && revoked.effective_endpoints.is_empty()
    );
    // The Agent fails the desired-membership check. Independently, the
    // controller cannot send into a tree retaining the now-ineligible leaf.
    for (sender, original) in [(&write, &denied), (client, &queued_owner)] {
        let rejected = crate::harness::expect_api_error(
            sender.post("/_arkret/self/events").canonical_json(
                &arkret_wire::EventAdmissionSubmission::new(original.clone()),
            )?,
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::CAPABILITY_DENIED,
        )
        .await?;
        rejected.validate()?;
        crate::harness::expect_api_error(
            client.get(&format!(
                "/_arkret/self/committed-events/{}",
                original.event_id
            )),
            StatusCode::NOT_FOUND,
            arkret_wire::ErrorCode::NOT_FOUND,
        )
        .await?;
    }
    ensure!(client.sdk().committed_event_get(&enroll.event_id).await? == enrolled_original);
    // The session can still poll its other queues. Revoking the membership
    // invalidates this exact unacknowledged Welcome before the next read.
    let database = deployment
        .station
        .owned_database_url()
        .context("owner queue database")?
        .to_owned();
    let welcome = queued_before_loss[0].clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT state = 'invalidated' AND delivered_at IS NULL
                    AND keypackage_claim_ref=$2 AND delivery_json=$3
             FROM mls_welcome_deliveries WHERE welcome_id=$1",
            &[
                &welcome.welcome_id.as_str(),
                &welcome.keypackage_claim_ref.as_str(),
                &serde_json::to_value(&welcome)?,
            ],
        )?;
        ensure!(
            row.get::<_, bool>(0),
            "leave must invalidate the unacknowledged original"
        );
        Ok(())
    })
    .await??;
    let after_leave = fresh_read.sdk().receive_device_messages(None, None).await?;
    ensure!(
        after_leave.deliveries.is_empty()
            && after_leave.acknowledgement_token.is_none()
            && !after_leave.has_more
            && after_leave.lost != Some(true),
        "withdrawn Welcome escaped the invalidation fence"
    );
    crate::harness::expect_api_error(
        fresh_read.get(&format!(
            "/_arkret/self/committed-events/{}",
            future_state.event.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        client
            .sdk()
            .committed_event_get(&future_state.event.event_id)
            .await?
            .reducer_input()
            == Some(&future_state.event)
    );
    println!(
        "[sidecar-future] actual_governed_update_epoch_two=1 accepted_lineage_read=1 current_effective_endpoint=1 update_installed_and_durable=1 new_epoch_message_decrypted=1 accepted_desired_loss=1 old_read_ceiling_retained=1 update_material_new_delivery_denied=1 controller_original_retained=1 prior_knowledge_not_retracted=1"
    );
    println!(
        "[sidecar-revoked-welcome] actual_unacked_welcome_present_after_consume=1 exact_scope_and_add=1 accepted_membership_loss=1 old_read_ceiling_retained=1 queued_welcome_new_delivery_denied=1 no_retroactive_knowledge_claim=1"
    );
    println!(
        "[sidecar-write] accepted_private_enrollment=1 fresh_real_coauth_write_ceiling=1 explicit_agent_message_committed=1 controller_decrypted=1 accepted_private_to_public=1 mode_preserves_roster=1 accepted_agent_leave=1 desired_and_effective_lost=1 old_write_credential_capability_denied_403=1 owner_old_tree_ciphertext_refused_403=1 rejected_event_not_stored=1 enrollment_original_retained=1"
    );
    Ok(())
}
