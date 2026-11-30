//! Walk both authenticated roster transports after ordinary Adds follow a recovery.
use arkret_models_collaboration::governance::membership_invite::MembershipPayload;
use arkret_models_collaboration::governance::realm_join_intake::RealmJoinIntent;

use super::super::availability;
use super::*;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::{
    ActualAgentDeployment, additional_controller,
};

/// Grow H's real signed DID history before it issues Add evidence. Each pair of
/// production CLI migrations ends on the original service URL and method host.
pub(in super::super) async fn grow_attestor_history(station: &mut ArkretServer) -> Result<()> {
    let original = station.base_url();
    let alternate = station.reserve_public_base_target()?;
    let did = station.service_did().to_string();
    let database = station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    station.stop_external_process().await?;
    for _ in 0..128 {
        for target in [&alternate, &original] {
            let report = station
                .migrate_public_base_with_hosting(target, false, true)
                .await?;
            ensure!(report["status"] == "migrated" && report["did"].as_str() == Some(&did));
        }
        let subject = did.clone();
        let (versions, bytes): (i64, i64) = query(&database, move |db| {
            let row = db.query_one("SELECT count(*), sum(octet_length(operation::text)) FROM webvh_log_events WHERE did=$1", &[&subject])?;
            Ok((row.get(0), row.get(1)))
        }).await?;
        if bytes >= 440_000 {
            eprintln!("H signed DID history: versions={versions} stored_json_bytes={bytes}");
            return station.start_external_process().await;
        }
    }
    anyhow::bail!("H's accepted signed history did not reach the paging fixture size")
}

pub(in super::super) async fn members(home: &ActualAgentDeployment) -> Result<Vec<Member>> {
    futures_util::future::try_join_all((1..=6).map(|ordinal| async move {
        let client = additional_controller(
            home,
            &format!("roster-member-{ordinal}"),
            &format!("ak:device:{}", mls::fresh_uuid_v7()),
        )
        .await?;
        let principal = client
            .principal
            .as_ref()
            .context("missing accepted founding device")?;
        let account = arkret_wire::AccountId::new(
            principal.core_id.clone(),
            home.station.service_id().clone(),
        );
        Member::from_client(client, account)
    }))
    .await
}

async fn join(
    member: &Member,
    owner: &Member,
    governor: &ArkretServer,
    realm: &RealmId,
) -> Result<()> {
    human::prepare_join(
        &member.client,
        realm.as_str(),
        governor,
        &format!("ak:request:{}", mls::fresh_uuid_v7()),
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let event = member
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            MembershipPayload::join(
                realm.clone(),
                member.actor.clone(),
                "Join the recovery roster Realm",
            )
            .to_value()?,
        )
        .await?;
    let accepted = human::submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &event,
    )
    .await?;
    human::ensure_commit_signed_by(&accepted, governor)?;
    human::ensure_same_commit(
        &accepted,
        &human::wait_for_committed(&owner.client, &event.event_id).await?,
    )?;
    owner
        .client
        .grant_realm_actions_to_client(
            realm.as_str(),
            &member.client,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(in super::super) async fn run(
    newcomers: &[Member],
    size_limited: bool,
    governor: &ArkretServer,
    home: &ArkretServer,
    owner: &Member,
    replacement: &Member,
    owner_group: &mut ArkretMlsGroup,
    replacement_group: &mut ArkretMlsGroup,
    remove: &CommittedEventFullView,
    first: [&EventId; 3],
) -> Result<()> {
    let mut head = remove.clone();
    let mut expected: Vec<_> = first.into_iter().cloned().collect();
    let mut members = vec![owner, replacement];
    for (ordinal, member) in newcomers.iter().enumerate() {
        join(member, owner, governor, &head.event.realm_id).await?;
        members.push(member);
        let base = availability::current(owner, &head.event.realm_id).await?;
        ensure!(base.current_mls_commit_event_ref == head.event.event_id);
        let (_, accepted) = availability::add(
            owner,
            governor,
            member,
            home,
            owner_group,
            &base,
            &members,
            80 + 16 * ordinal as u8,
        )
        .await
        .with_context(|| format!("durable ordinary Add {}", ordinal + 1))?;
        ensure!(replacement_group.install_accepted_commit(&accepted, &base)? == base.epoch + 1);
        expected.push(accepted.event.event_id.clone());
        head = accepted;
    }
    let selector = request(replacement, &head)?;
    // Welcome consumption queues its signed Add proof at H. G must receive
    // every one before it can issue either roster transport.
    let database = governor.owned_database_url().context("G database")?;
    let add_refs: Vec<String> = expected
        .iter()
        .skip(1)
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, id)| id.to_string())
        .collect();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let ids = add_refs.clone();
        let installed: i64 = query(&database, move |db| {
            Ok(db.query_one(
            "SELECT count(*) FROM mls_add_authority_attestations WHERE commit_event_ref=ANY($1)",
            &[&ids])?.get(0))
        })
        .await?;
        if installed == add_refs.len() as i64 {
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "G installed {installed} signed Add proofs for {} accepted Adds",
            add_refs.len()
        );
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    }
    eprintln!(
        "governor retained all {} Add proofs through epoch {}",
        add_refs.len(),
        selector.target_epoch
    );
    let mut self_request = selector.clone();
    let mut peer_request = selector.with_accepted_genesis(expected[0].clone());
    let mut pages = Vec::new();
    let mut ordered = Vec::new();
    loop {
        let index = pages.len();
        ensure!(index < expected.len(), "roster continuation did not finish");
        let started = std::time::Instant::now();
        let (status, bytes) = governor
            .signed_peer_post(
                home,
                arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
                &arkret_canonical::canonical_json_bytes(&peer_request)?,
                governor.service_id(),
            )
            .await
            .with_context(|| format!("governor serves mixed roster page {index} directly"))?;
        ensure!(status.is_success(), "peer page {index}: {status}");
        eprintln!(
            "peer page {index}: {} bytes in {:?}",
            bytes.len(),
            started.elapsed()
        );
        let page = replacement
            .client
            .sdk()
            .self_mls_roster_authority(&self_request)
            .await
            .with_context(|| format!("home reads mixed roster page {index}"))?;
        let peer: arkret::MlsRosterAuthorityReadResponseBody = serde_json::from_slice(&bytes)?;
        let count = peer.records.len();
        let self_size = arkret_canonical::canonical_json_bytes(&page)?.len();
        ensure!(
            peer.page_index == index as u64
                && page.roster.page_index == peer.page_index
                && peer.manifest.records_digest == page.roster.manifest.records_digest
                && page.roster.records.len() == count
                && peer.manifest.total_record_count == 9
                && (1..=8).contains(&count)
                && peer.manifest.page_count == page.roster.manifest.page_count
                && bytes.len() <= 2_097_152
                && self_size <= 2_097_152
                && self_size == arkret::mls_self_roster_authority_page_encoded_size(&page.roster)?
                && arkret_canonical::canonical_json_bytes(&peer.records)?
                    == arkret_canonical::canonical_json_bytes(&page.roster.records)?
        );
        let recoveries = peer
            .records
            .iter()
            .filter(|r| matches!(r, MlsRosterRecord::Recovery { .. }))
            .count();
        let adds = peer
            .records
            .iter()
            .filter(|r| matches!(r, MlsRosterRecord::Add { .. }))
            .count();
        ensure!(
            page.recovery_signing_keys
                .as_deref()
                .unwrap_or_default()
                .len()
                == recoveries
                && page.add_signing_keys.len() == adds
        );
        for record in &peer.records {
            ordered.push(match record {
                MlsRosterRecord::Genesis {
                    genesis_event_ref, ..
                } => genesis_event_ref.clone(),
                MlsRosterRecord::Add {
                    commit_event_ref, ..
                } => commit_event_ref.clone(),
                MlsRosterRecord::Recovery { commit_event, .. } => commit_event.event_id.clone(),
            });
        }
        self_request.cursor = page.roster.next_cursor.clone();
        peer_request.cursor = peer.next_cursor;
        ensure!(self_request.cursor.is_some() == peer_request.cursor.is_some());
        eprintln!(
            "mixed roster page {index}: records={count} peer_bytes={} self_bytes={self_size}",
            bytes.len()
        );
        pages.push(page);
        if self_request.cursor.is_none() {
            break;
        }
    }
    ensure!(ordered == expected && replacement_group.verified_leaf_bindings().is_err());
    let counts: Vec<_> = pages.iter().map(|p| p.roster.records.len()).collect();
    ensure!(pages[0].roster.manifest.page_count == counts.len() as u64);
    if size_limited {
        let mut limited = false;
        for (index, pair) in pages.windows(2).enumerate() {
            if counts[index] == 8 {
                continue;
            }
            let mut extended = pair[0].roster.clone();
            extended.records.push(pair[1].roster.records[0].clone());
            // All offsets and page numbers here have a single decimal digit.
            // Only the terminal prefix saves the encoded continuation.
            if index + 2 == counts.len() && counts[index + 1] == 1 {
                extended.next_cursor = None;
            }
            let self_bytes = arkret::mls_self_roster_authority_page_encoded_size(&extended)?;
            let peer_bytes = arkret_canonical::canonical_json_bytes(&extended)?.len();
            ensure!(
                self_bytes > 2_097_152 || peer_bytes > 2_097_152,
                "one more entire record fits page {index} ({peer_bytes} peer, {self_bytes} self)"
            );
            limited = true;
        }
        ensure!(
            limited,
            "signed originals did not exercise the 2 MiB limit: {counts:?}"
        );
    } else {
        ensure!(counts == [8, 1]);
    }
    let peer = arkret::verify_mls_member_roster_authority_pages(&pages, &selector)?;
    let sdk = replacement.client.sdk();
    let genesis = sdk
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &peer,
            &pages[0].roster.manifest,
        ))
        .await?;
    let recovery = pages
        .iter()
        .flat_map(|p| &p.roster.records)
        .find(|r| matches!(r, MlsRosterRecord::Recovery { .. }))
        .context("missing recovery record")?;
    let material = sdk
        .self_mls_group_state_material(&arkret::mls_roster_recovery_material_request(
            recovery, &peer,
        )?)
        .await?;
    let base = BTreeMap::from([(expected[2].clone(), material)]);
    ensure!(
        arkret::install_verified_mls_self_roster_bindings_with_recovery(
            replacement_group,
            &pages[..1],
            &selector,
            &genesis,
            &base
        )
        .is_err()
            && replacement_group.verified_leaf_bindings().is_err()
    );
    arkret::install_verified_mls_self_roster_bindings_with_recovery(
        replacement_group,
        &pages,
        &selector,
        &genesis,
        &base,
    )
    .map_err(anyhow::Error::msg)?;
    let leaves = replacement_group.verified_leaf_bindings()?;
    ensure!(leaves == owner_group.verified_leaf_bindings()? && leaves.len() == members.len());
    eprintln!(
        "mixed roster complete: verified_leaves={} epoch={} records_digest={}",
        leaves.len(),
        selector.target_epoch,
        pages[0].roster.manifest.records_digest
    );
    Ok(())
}
