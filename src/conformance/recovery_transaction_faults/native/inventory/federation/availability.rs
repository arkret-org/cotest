//! Native three-Station exclusion, recovery and exact replay.
mod admission;
pub(crate) use admission::prepare_remote_claim;
mod approval;
mod concurrent;
mod consent;
mod intake;
mod newcomer;
mod offline_roster;
mod own_terminal;
mod personal;
mod reconnect;
mod retirement;

use arkret::{ArkretMlsGroup, MlsGovernanceBindingPayload};
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_wire::{
    AuthoritySubmitResponseBody, Event, EventId, MlsCommitSubmission, MlsGroupValue,
};

use super::*;
use crate::harness::ArkretServer;
use crate::harness::deployment::{ActualAgentDeployment, actual_agent_deployment};
use crate::scenarios::message_mls_cross_station_live::{install_bindings, submit_and_open};

pub(super) async fn current(owner: &Member, realm: &RealmId) -> Result<MlsGroupValue> {
    crate::scenarios::agent_runtime_live::current_group(
        &owner.client,
        &ScopeRef::realm(realm.clone()),
    )
    .await
}

/// Join an already active encrypted group using the target's original reservation.
#[allow(clippy::too_many_arguments)]
pub(super) async fn join_and_add(
    owner: &Member,
    governor: &ArkretServer,
    target: &Member,
    home: &ArkretServer,
    group: &mut ArkretMlsGroup,
    base: &MlsGroupValue,
    members: &[&Member],
) -> Result<(ArkretMlsGroup, CommittedEventFullView)> {
    let admission = admission::join(
        governor,
        owner,
        owner,
        target,
        base,
        base.effective_scope.require_realm_id()?,
        None,
    )
    .await?;
    add_with_join(
        owner,
        governor,
        target,
        home,
        group,
        base,
        members,
        AdmissionBasis::Join(&admission, None),
    )
    .await
    .map(|(joined, accepted, _)| (joined, accepted))
}

pub(super) enum AdmissionBasis<'a> {
    Preactivation(&'a arkret_wire::StreamCommit),
    Join(&'a admission::Admission, Option<&'a std::path::Path>),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn add_with_join(
    owner: &Member,
    governor: &ArkretServer,
    target: &Member,
    site: &ArkretServer,
    group: &mut ArkretMlsGroup,
    base: &MlsGroupValue,
    members: &[&Member],
    admission: AdmissionBasis<'_>,
) -> Result<(
    ArkretMlsGroup,
    CommittedEventFullView,
    arkret_models_crypto::KeyPackageClaimRecord,
)> {
    let before = group.retained_verified_leaf_bindings()?;
    let retained = match &admission {
        AdmissionBasis::Join(_, directory) => *directory,
        _ => None,
    };
    let fresh = welcome::publish_one_retaining(target, retained).await?;
    let (claim, _, intent) = match admission {
        AdmissionBasis::Join(a, ..) => admission::claim(owner, governor, target, site, a).await?,
        AdmissionBasis::Preactivation(join) => {
            welcome::claim_first_leaf(owner, governor, site, target, base, join).await?
        }
    };
    let [record] = claim.claims.as_slice() else {
        anyhow::bail!("ordinary admission did not issue exactly one KeyPackage")
    };
    let (event, welcome, material) = prepare_add(owner, target, group, base, record).await?;
    let winner =
        welcome::submit_mls_commit(&material, owner, &event, std::slice::from_ref(&welcome))
            .await?;
    let (_, token) = welcome::wait_for_welcome(target, &welcome).await?;
    let accepted = accepted_full_view(&target.client, &event.event_id).await?;
    ensure!(accepted.commit == winner);
    let proof = &record.claim_attestation;
    ensure!(
        proof.target_membership_commit_id.as_ref() == intent.target_membership_commit_id.as_ref()
    );
    eprintln!(
        "accepted Add {} claim {} H_claimed_at_ms={} G_committed_at_ms={} current_J={}",
        winner.commit_id,
        proof.claim_id,
        proof.claimed_at.as_millisecond(),
        winner.committed_at.as_millisecond(),
        proof
            .target_membership_commit_id
            .as_ref()
            .context("ordinary Add missing J")?,
    );
    group.install_accepted_commit(&accepted, base)?;
    let installed_key =
        retained.map(|dir| welcome::private_package_path(dir, &record.keypackage_ref));
    let identity = match &installed_key {
        Some(path) => arkret::ArkretMlsIdentity::restore_from_private_state(
            target.actor.clone(),
            fresh.endpoint.clone(),
            &std::fs::read(path)?,
        )?,
        None => fresh,
    };
    let mut joined =
        ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &accepted)?;
    crate::scenarios::message_mls_cross_station_live::install_bindings_with_prior(
        group, members, &before,
    )
    .await?;
    crate::scenarios::message_mls_cross_station_live::install_bindings_with_prior(
        &mut joined,
        members,
        &before,
    )
    .await?;
    let journal = tempfile::tempdir()?;
    crate::scenarios::agent_runtime_live::durable_group(
        &mut joined,
        &journal.path().join("joined.json"),
    )?;
    if let Some(path) = installed_key {
        std::fs::remove_file(path)?;
    }
    target
        .client
        .post("/_arkret/self/device-messages/ack")
        .canonical_json(&DeviceMessagesAcknowledgementRequestBody {
            acknowledged_indices: vec![0],
            acknowledgement_token: token,
        })?
        .send()
        .await?
        .error_for_status()?;
    crate::scenarios::direct_conversation_founding_live::consume_member_welcome(
        target,
        &intent.claim_request_token,
        &record,
        &welcome,
        &base.effective_scope,
        joined.epoch(),
    )
    .await?;
    Ok((joined, accepted, record.clone()))
}

async fn prepare_add(
    owner: &Member,
    target: &Member,
    group: &mut ArkretMlsGroup,
    base: &MlsGroupValue,
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
) -> Result<(
    Event,
    arkret_wire::MlsWelcomeDelivery,
    arkret_wire::MlsGroupStateMaterial,
)> {
    prepare_leaf_change(owner, target, group, base, claim, false).await
}

async fn prepare_leaf_change(
    owner: &Member,
    target: &Member,
    group: &mut ArkretMlsGroup,
    base: &MlsGroupValue,
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
    replace: bool,
) -> Result<(
    Event,
    arkret_wire::MlsWelcomeDelivery,
    arkret_wire::MlsGroupStateMaterial,
)> {
    let binding = MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let package = mls::claimed_keypackage_record(claim, target)?;
    let add = if replace {
        group.replace_member_endpoint(&package, &target.actor, Some(&binding))?
    } else {
        group.add_member_with_governance_binding(&package, &binding)?
    };
    let (payload, material) = mls::commit_payload_with_public_material(
        group,
        base.current_mls_commit_event_ref.clone(),
        base.current_key_access_revision,
        &add.commit,
        binding,
    )?;
    let event = owner
        .client
        .author_event(
            base.effective_scope.require_realm_id()?.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let welcome = mls::signed_welcome(owner, &event, target, &add.welcome)?;
    Ok((event, welcome, material))
}

async fn message(
    sender: &Member,
    group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    text: &str,
) -> Result<(Event, arkret::EncryptedPayload)> {
    let event = sender.client.author_event(
        realm.as_str(), EventKind::MessageCreate.as_str(),
        json!({"strand_id": strand, "track_name": "discussion", "content": arkret::ContentBlock::text(text)}),
    ).await?;
    crate::harness::content::seal_device_message(&sender.client, group, state, event).await
}
async fn response(sender: &Member, event: &Event) -> Result<(reqwest::StatusCode, Value)> {
    let reply = sender
        .client
        .post("/_arkret/self/events")
        .canonical_json(&arkret_wire::EventAdmissionSubmission::new(event.clone()))?
        .send()
        .await?;
    Ok((reply.status(), reply.json().await?))
}
pub(super) async fn occurrences(db: &str, event: &EventId) -> Result<(i64, i64)> {
    let id = event.to_string();
    query(db, move |db| {
        let row = db.query_one(
            "SELECT (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed'),
                    (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
                     WHERE e.envelope->>'event_id'=$1)",
            &[&id],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await
}
async fn no_governing_event(db: &str, event: &EventId) -> Result<()> {
    let id = event.to_string();
    let rows: i64 = query(db, move |db| {
        Ok(db
            .query_one(
                "SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1",
                &[&id],
            )?
            .get(0))
    })
    .await?;
    ensure!(
        rows == 0,
        "a refused MLS attempt left a governing Event row"
    );
    Ok(())
}

pub(super) async fn unique_winner(db: &str, item: &CommittedEventFullView) -> Result<()> {
    use arkret_event_draft::EventPayloadExt as _;
    ensure!(occurrences(db, &item.event.event_id).await? == (1, 1));
    let realm = item.event.require_realm_id()?.to_string();
    let base = item
        .event
        .as_mls_commit()?
        .base_group_state_ref()
        .to_string();
    let count: i64 = query(db, move |db| Ok(db.query_one(
        "SELECT count(*) FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk
         WHERE c.realm_id=$1 AND e.kind='ak.mls.commit' AND e.envelope->'payload'->'governance_binding'->>'base_group_state_event_id'=$2",
        &[&realm,&base],
    )?.get(0))).await?;
    ensure!(
        count == 1,
        "found {count} committed transitions from the same MLS base"
    );
    Ok(())
}

async fn backup_count(db: &str) -> Result<i64> {
    query(db, |db| {
        Ok(db
            .query_one("SELECT count(*) FROM key_backups", &[])?
            .get(0))
    })
    .await
}

pub(super) async fn remove_candidate(
    author: &Member,
    group: &mut ArkretMlsGroup,
    departed: &Member,
    base: &MlsGroupValue,
) -> Result<MlsCommitSubmission> {
    let head = &base.current_mls_commit_event_ref;
    let binding = MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(head.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let remove = group.remove_members_by_actor_with_governance_binding(
        std::slice::from_ref(&departed.actor),
        &binding,
    )?;
    let (payload, material) = mls::commit_payload_with_public_material(
        group,
        head.clone(),
        base.current_key_access_revision,
        &remove.commit,
        binding,
    )?;
    let event = author
        .client
        .author_event(
            base.effective_scope.require_realm_id()?.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    Ok(MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        approval_signatures: None,

        recovery_source: None,
        commit_event: event,
        welcomes: vec![],
        idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
    })
}
pub(super) async fn join(
    member: &ActualAgentDeployment,
    governor: &ActualAgentDeployment,
    realm: &RealmId,
) -> Result<arkret_wire::StreamCommit> {
    let accepted = cross_station_agent_join::controller_join(member, governor, realm).await?;
    governor
        .controller
        .grant_realm_actions_to_client(
            realm.as_str(),
            &member.controller,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    Ok(accepted)
}

pub(super) async fn create_visible(
    governor: &ActualAgentDeployment,
    members: &[&ActualAgentDeployment],
    title: &str,
) -> Result<(RealmId, String)> {
    let mut visible = vec![governor.station.service_id().to_string()];
    visible.extend(members.iter().map(|m| m.station.service_id().to_string()));
    let project = governor.controller.create_realm_with(json!({
        "title":title, "public":false, "join_rule":"public", "plaintext_visible_services":visible
    })).await?;
    let realm: RealmId = serde_json::from_value(project["realm_id"].clone())?;
    Ok((
        realm,
        project["default_strand_id"]
            .as_str()
            .context("discussion strand")?
            .to_owned(),
    ))
}

pub(in crate::conformance::recovery_transaction_faults::native) async fn run(
    case: &str,
) -> Result<()> {
    let governor = actual_agent_deployment("availability-governor").await?;
    let home = if case == "three_station_unkeyed_membership"
        && std::env::var("COTEST_MLS_REQUIRE_INVERTED_CLOCKS").as_deref() == Ok("1")
    {
        let environment = [
            (
                "COLAND_CONFORMANCE_UTC_OFFSET_MS".to_owned(),
                "15000".to_owned(),
            ),
            ("COLAND_ISSUER_RATE_ERROR_PPM".to_owned(), "100".to_owned()),
            ("COLAND_ISSUER_SAMPLE_ERROR_MS".to_owned(), "2".to_owned()),
        ];
        crate::harness::heap_future(|| {
            crate::harness::deployment::actual_agent_deployment_configured(
                "availability-departing",
                false,
                None,
                &environment,
            )
        })
        .await?
    } else {
        actual_agent_deployment("availability-departing").await?
    };
    let third = actual_agent_deployment("availability-retained").await?;
    crate::harness::heap_future(|| run_with_deployments(case, governor, home, third, None)).await
}

pub(crate) async fn run_with_deployments(
    case: &str,
    mut governor: ActualAgentDeployment,
    mut home: ActualAgentDeployment,
    mut third: ActualAgentDeployment,
    observed_processes: Option<&mut Vec<serde_json::Value>>,
) -> Result<()> {
    let urls = [
        governor.station.base_url().to_string(),
        home.station.base_url().to_string(),
        third.station.base_url().to_string(),
    ];
    for (i, site) in [&mut governor, &mut home, &mut third]
        .into_iter()
        .enumerate()
    {
        site.station
            .restart_with_federation_mesh(&[urls[(i + 1) % 3].clone(), urls[(i + 2) % 3].clone()])
            .await?;
    }
    // Mesh configuration starts new processes. Retain the identities serving
    // the signed peer exchanges, after that restart.
    if let Some(processes) = observed_processes {
        for site in [&governor, &home, &third] {
            processes.push(site.station.native_process_identity()?);
            processes.push(site.coauth.server.native_process_identity()?);
        }
    }
    if case == "three_station_concurrent_rekey" {
        return crate::harness::heap_future(|| concurrent::run(&mut governor, &home, &third)).await;
    }
    let roster_case = match case {
        "three_station_offline_roster_and_welcome" => Some(offline_roster::Case::ConsumeFirst),
        "three_station_offline_roster_ack_first" => Some(offline_roster::Case::AckFirst),
        "three_station_mls_approval_supplement" => Some(offline_roster::Case::Approval),
        "three_station_large_roster_add" => Some(offline_roster::Case::LargeAdd),
        _ => None,
    };
    if let Some(case) = roster_case {
        return crate::harness::heap_future(|| {
            offline_roster::run(&mut governor, &mut home, &mut third, case)
        })
        .await;
    }
    let pending_leaf = match case {
        "three_station_original_author_offline" => Some(admission::PendingLeafCase::AuthorOffline),
        "three_station_pending_leaf_handoff" => Some(admission::PendingLeafCase::Handoff),
        "three_station_pending_leaf_after_history_floor" => {
            Some(admission::PendingLeafCase::LateReader)
        }
        _ => None,
    };
    if let Some(case) = pending_leaf {
        return crate::harness::heap_future(|| {
            admission::author_offline(&governor, &mut home, &third, case)
        })
        .await;
    }
    if case == "three_station_own_terminal_custody" {
        return crate::harness::heap_future(|| own_terminal::run(&mut governor, &mut home, &third))
            .await;
    }
    if case == "three_station_encrypted_join_routes" {
        return crate::harness::heap_future(|| intake::run(&mut governor, &mut home, &third)).await;
    }
    if case == "three_station_unkeyed_membership" {
        let relay = home.station.install_scan_gap_relay().await?;
        return crate::harness::heap_future(|| {
            newcomer::run(&governor, &home, &third, relay.control())
        })
        .await;
    }
    let owner = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let old = Member::from_client(home.controller.clone(), home.account.clone())?;
    let peer = Member::from_client(third.controller.clone(), third.account.clone())?;
    let recovery_authority = if matches!(
        case,
        "three_station_personal_backup" | "three_station_recovery_scope_handoff"
    ) {
        Some(recovery::prepare_recovery_authority(&old.client).await?)
    } else {
        None
    };
    let kick_device = crate::scenarios::signal_live::native_device::pair(&governor)
        .await
        .context("pair distinct governor device for membership change")?;
    ensure!(kick_device.device != owner.device);
    let governor_db = governor
        .station
        .owned_database_url()
        .context("governor db")?
        .to_owned();
    let home_db = home
        .station
        .owned_database_url()
        .context("departing db")?
        .to_owned();
    let third_db = third
        .station
        .owned_database_url()
        .context("retained db")?
        .to_owned();
    ensure!(governor_db != home_db && governor_db != third_db && home_db != third_db);
    let (realm, strand) = create_visible(
        &governor,
        &[&home, &third],
        "Exclusion with independent member Stations",
    )
    .await?;
    let (control, control_strand) =
        create_visible(&governor, &[&third], "Independent encrypted control").await?;
    let old_join = join(&home, &governor, &realm).await?;
    let peer_join = join(&third, &governor, &realm).await?;
    let control_join = join(&third, &governor, &control).await?;
    kick_device.client.track_controlled_realm(&realm);
    let (mut control_sender, ..) = activate(&owner, &control).await?;
    let (mut control_reader, control_add, _) = add_with_join(
        &owner,
        &governor.station,
        &peer,
        &third.station,
        &mut control_sender,
        &current(&owner, &control).await?,
        &[&owner, &peer],
        AdmissionBasis::Preactivation(&control_join),
    )
    .await
    .context("add healthy control reader")?;
    let (mut governor_group, ..) = activate(&owner, &realm).await?;
    let (mut old_group, ..) = add_with_join(
        &owner,
        &governor.station,
        &old,
        &home.station,
        &mut governor_group,
        &current(&owner, &realm).await?,
        &[&owner, &old],
        AdmissionBasis::Preactivation(&old_join),
    )
    .await
    .context("add departing holder")?;
    let base = current(&owner, &realm).await?;
    let (mut peer_group, last, _) = add_with_join(
        &owner,
        &governor.station,
        &peer,
        &third.station,
        &mut governor_group,
        &base,
        &[&owner, &old, &peer],
        AdmissionBasis::Preactivation(&peer_join),
    )
    .await
    .context("add surviving holder")?;
    human::wait_for_committed(&old.client, &last.event.event_id).await?;
    old_group.install_accepted_commit(&last, &base)?;
    install_bindings(&mut old_group, &[&owner, &old, &peer]).await?;
    let head = &last.event.event_id;
    let prior_message = submit_and_open(
        &owner,
        &old,
        &mut governor_group,
        &mut old_group,
        &realm,
        &strand,
        head,
        "old holder decrypts before exclusion",
    )
    .await
    .context("pre-kick positive control")?;
    let (old_send, _) = message(
        &old,
        &mut old_group,
        &realm,
        &strand,
        head,
        "departed holder",
    )
    .await?;
    if let Some(authority) = recovery_authority {
        return crate::harness::heap_future(|| {
            personal::run(
                &mut governor,
                home,
                &mut third,
                case == "three_station_recovery_scope_handoff",
                &owner,
                &old,
                &peer,
                &mut governor_group,
                &mut old_group,
                &mut peer_group,
                &realm,
                &strand,
                &last,
                &old_send,
                &authority,
                &governor_db,
                &home_db,
                &third_db,
            )
        })
        .await;
    }
    let (paused, _) = message(
        &owner,
        &mut governor_group,
        &realm,
        &strand,
        head,
        "healthy writer while unsafe",
    )
    .await?;
    // Only the governor's existing MLS leaf has ordinary Commit authority.
    // Its other Device can change membership but holds no leaf in this group.
    let checkpoint = tempfile::NamedTempFile::new()?;
    serde_json::to_writer(checkpoint.as_file(), &governor_group.export_state_record()?)?;
    checkpoint.as_file().sync_all()?;
    drop(governor_group);
    let kick = kick_device
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                old.account.clone(),
                MembershipPayloadState::Ban,
                "remove old key holder",
            )?,
        )
        .await?;
    let kicked = human::submit_and_expect_commit(
        &kick_device.client,
        &kick_device.account,
        kick_device.device.as_str(),
        &kick,
    )
    .await
    .context("second device bans actual key holder")?;
    human::ensure_commit_signed_by(&kicked, &governor.station)?;
    let (status, reason) = response(&owner, &paused).await?;
    ensure!(
        status == reqwest::StatusCode::CONFLICT && reason["reason_code"] == "epoch_update_required",
        "scope must pause: {status} {reason}"
    );
    ensure!(occurrences(&governor_db, &paused.event_id).await? == (0, 0));
    ensure!(
        accepted_full_view(&owner.client, &prior_message.event_ref)
            .await?
            .commit
            == prior_message
    );
    eprintln!(
        "paused scope {realm} after {}; healthy writer {status} {reason}",
        kicked.commit_id
    );
    submit_and_open(
        &owner,
        &peer,
        &mut control_sender,
        &mut control_reader,
        &control,
        &control_strand,
        &control_add.event.event_id,
        "unrelated scope remains writable",
    )
    .await
    .context("unaffected control during exclusion")?;
    eprintln!("independent encrypted scope {control} delivered to retained station");
    let dirty = current(&owner, &realm).await?;
    ensure!(
        dirty.current_key_access_revision > dirty.covered_key_access_revision
            && dirty.epoch == old_group.epoch()
    );
    let before = backup_count(&home_db).await?;
    let mut governor_group =
        ArkretMlsGroup::restore_from_state_record(&serde_json::from_reader(checkpoint.reopen()?)?)?;
    let candidate = remove_candidate(&owner, &mut governor_group, &old, &dirty).await?;
    let event = candidate.commit_event.clone();
    let request = SelfAuthoritySubmitRequestBody::MlsCommit(candidate);
    let lost = crate::harness::withhold_station_receipt(mls::self_submission_request(
        &owner.client,
        &request,
    )?)
    .await?;
    let winner = accepted_full_view(&owner.client, &event.event_id)
        .await
        .context("governor accepted takeover Remove before retry")?;
    human::ensure_commit_signed_by(&winner.commit, &governor.station)?;
    let lost: AuthoritySubmitResponseBody = serde_json::from_slice(&lost)?;
    ensure!(
        matches!(lost, AuthoritySubmitResponseBody::Accepted { commit, .. } if commit == winner.commit)
    );
    governor_group.install_accepted_commit(&winner, &dirty)?;
    human::wait_for_committed(&peer.client, &event.event_id).await?;
    peer_group.install_accepted_commit(&winner, &dirty)?;
    for group in [&mut governor_group, &mut peer_group] {
        install_bindings(group, &[&owner, &peer]).await?;
        ensure!(group.active_author_leaves().len() == 2 && group.epoch() == dirty.epoch + 1);
    }
    expose_remove(&mut old_group, &winner, &dirty)?;
    let (status, body) = response(&old, &old_send).await?;
    ensure!(
        status == reqwest::StatusCode::CONFLICT
            && serde_json::from_value::<arkret_wire::Problem>(body.clone())?.code()
                == "failed_precondition"
            && body["detail"] == "held stream has no live hosted-member authority",
        "old device got {status} {body}"
    );
    ensure!(occurrences(&governor_db, &old_send.event_id).await? == (0, 0));
    eprintln!(
        "departed writer {} refused {status} {body}",
        old_send.event_id
    );
    ensure!(backup_count(&home_db).await? == before);
    home.station.stop_external_process().await?;
    home.coauth.server.kill_and_wait()?;
    for pass in 0..2 {
        if pass == 1 {
            governor.station.restart_external_process().await?;
        }
        let (status, result) = mls::post_self_submission(&owner.client, &request).await?;
        ensure!(
            status == reqwest::StatusCode::OK,
            "replay {status} {result}"
        );
        let replay: AuthoritySubmitResponseBody = serde_json::from_value(result)?;
        ensure!(
            matches!(replay, AuthoritySubmitResponseBody::Accepted{commit,..} if commit==winner.commit)
        );
        ensure!(accepted_full_view(&owner.client, &event.event_id).await? == winner);
        let commit = submit_and_open(
            &owner,
            &peer,
            &mut governor_group,
            &mut peer_group,
            &realm,
            &strand,
            &event.event_id,
            "post-exclusion G to C",
        )
        .await
        .context("G to C with H offline")?;
        let reply = submit_and_open(
            &peer,
            &owner,
            &mut peer_group,
            &mut governor_group,
            &realm,
            &strand,
            &event.event_id,
            "post-exclusion C to G",
        )
        .await
        .context("C to G with H offline")?;
        eprintln!(
            "pass={pass} remove={} g_to_c={} c_to_g={}",
            winner.commit.commit_id, commit.commit_id, reply.commit_id
        );
        require_unreadable(
            &peer,
            &peer_group,
            &owner,
            &mut old_group,
            &commit.event_ref,
        )
        .await?;
        for db in [&governor_db, &third_db] {
            unique_winner(db, &winner).await?;
        }
    }
    ensure!(backup_count(&home_db).await? == before);
    eprintln!(
        "three-station exclusion: realm={realm}, control={control}, Remove={}, epoch={} to {}, H backups={before}, unique committed rows on G/C",
        winner.commit.commit_id,
        dirty.epoch,
        governor_group.epoch()
    );
    Ok(())
}

async fn require_unreadable(
    reader: &Member,
    reader_group: &ArkretMlsGroup,
    writer: &Member,
    old_group: &mut ArkretMlsGroup,
    event: &EventId,
) -> Result<()> {
    let view = accepted_full_view(&reader.client, event).await?;
    let msg: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
        serde_json::from_value(serde_json::to_value(&view.event.payload)?)?;
    let envelope = msg
        .encrypted_content
        .context("committed encrypted content")?;
    let material = crate::harness::content::original_material(
        &reader.client,
        reader_group,
        &view.event,
        &envelope,
    )
    .await?;
    let domain = String::from_utf8(arkret_models_crypto::mls_basic_credential_identity(
        &writer.actor,
    )?)?;
    let header = envelope.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        view.event.scope_ref.clone(),
        EventKind::MessageCreate.as_str(),
        domain,
        None,
        material,
    )?;
    let payload = arkret::encrypted_envelope_to_payload_with_verified_header(&envelope, header)?;
    ensure!(
        arkret::MessageCrypto::decrypt(
            old_group,
            &arkret::EncryptedMessage {
                message_id: view.event.event_id.to_string(),
                payload
            }
        )
        .is_err(),
        "endpoint outside the authorized epoch decrypted its content"
    );
    Ok(())
}

fn expose_remove(
    old_group: &mut ArkretMlsGroup,
    winner: &CommittedEventFullView,
    base: &MlsGroupValue,
) -> Result<()> {
    ensure!(old_group.is_active() && old_group.epoch() == base.epoch);
    let installed = old_group.install_accepted_commit(winner, base);
    ensure!(
        installed.is_err() || !old_group.is_active(),
        "excluded endpoint installed an active next epoch"
    );
    eprintln!(
        "excluded endpoint processed public Remove: active={} epoch={} result={installed:?}",
        old_group.is_active(),
        old_group.epoch()
    );
    Ok(())
}
