//! Walk both authenticated roster transports after ordinary Adds follow a recovery.

use super::super::availability;
use super::*;
use crate::harness::deployment::{ActualAgentDeployment, additional_controller};
use crate::harness::{CanonicalJsonBody as _, expect_api_error};

/// Grow H's real signed DID history before it issues Add evidence. Each pair of
/// production CLI migrations ends on the original service URL and method host.
pub(in super::super) async fn grow_issuer_history(
    station: &mut ArkretServer,
    minimum_bytes: usize,
) -> Result<()> {
    let original = station.base_url();
    let mut alternate = station.reserve_public_base_target()?;
    // Exercise an actual path-prefixed deployment. A longer, valid endpoint
    // grows the signed log with fewer process restarts and stays under 2 KiB.
    alternate.set_path(&"federated-station/".repeat(85));
    let did = station.service_did().to_string();
    let database = station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    station.stop_external_process().await?;
    let mut position = -1_i64;
    let mut log_bytes = 2_usize;
    let mut versions = 0_usize;
    while versions == 0 || log_bytes < minimum_bytes {
        for target in [&alternate, &original] {
            let report = station
                .migrate_public_base_with_hosting(target, false, true)
                .await?;
            ensure!(report["status"] == "migrated" && report["did"].as_str() == Some(&did));
        }
        let subject = did.clone();
        let entries = query(&database, move |db| {
            let rows = db.query("SELECT sequence,operation FROM webvh_log_events WHERE did=$1 AND sequence>$2 ORDER BY sequence", &[&subject, &position])?;
            Ok(rows.into_iter().map(|row| (row.get::<_, i64>(0), row.get::<_, serde_json::Value>(1))).collect::<Vec<_>>())
        }).await?;
        ensure!(
            entries.len() >= 2,
            "the two completed migrations must append signed history"
        );
        for (sequence, entry) in entries {
            log_bytes +=
                usize::from(versions > 0) + arkret_canonical::canonical_json_bytes(&entry)?.len();
            position = sequence;
            versions += 1;
        }
    }
    eprintln!("H signed DID history: versions={versions} canonical_log_bytes={log_bytes}");
    station.start_external_process().await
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

#[allow(clippy::too_many_arguments)]
pub(in super::super) async fn run(
    newcomers: &[Member],
    size_limited: bool,
    governor: &ArkretServer,
    home: &mut ArkretServer,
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
        if size_limited {
            // Each Add must pin a different signed resolution. Reusing one
            // issuer history now counts only once in the peer dictionary.
            grow_issuer_history(home, if ordinal == 0 { 730_000 } else { 0 }).await?;
        }
        members.push(member);
        let base = availability::current(owner, &head.event.require_realm_id()?).await?;
        ensure!(base.current_mls_commit_event_ref == head.event.event_id);
        let (_, accepted) =
            availability::join_and_add(owner, governor, member, home, owner_group, &base, &members)
                .await
                .with_context(|| format!("durable ordinary Add {}", ordinal + 1))?;
        ensure!(replacement_group.install_accepted_commit(&accepted, &base)? == base.epoch + 1);
        expected.push(accepted.event.event_id.clone());
        head = accepted;
    }
    let selector = request(replacement, &head)?;
    // Every accepted Add already has its signed proof in G’s admission transaction.
    let database = governor.owned_database_url().context("G database")?;
    let add_refs: Vec<String> = expected
        .iter()
        .skip(1)
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, id)| id.to_string())
        .collect();
    let expected_adds = add_refs.len() as i64;
    let installed: i64 = query(database, move |db| {
        Ok(db.query_one("SELECT count(DISTINCT commit_event_ref) FROM mls_roster_add_claims WHERE commit_event_ref=ANY($1)", &[&add_refs])?.get(0))
    }).await?;
    ensure!(
        installed == expected_adds,
        "G froze {installed} original Add proofs for {expected_adds} accepted Adds"
    );
    eprintln!(
        "governor retained all {} Add proofs through epoch {}",
        expected_adds, selector.target_epoch
    );
    let mut peer_pages = Vec::new();
    let mut self_request = selector.clone();
    let mut peer_request = selector.with_accepted_genesis(expected[0].clone());
    let mut pages = Vec::new();
    let mut ordered = Vec::new();
    let mut peer_bytes_total = 0_usize;
    let mut self_bytes_total = 0_usize;
    let fetch_started = std::time::Instant::now();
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
                && (1..=256).contains(&count)
                && peer.manifest.page_count == page.roster.manifest.page_count
                && bytes.len() <= arkret::MLS_ROSTER_PEER_BYTES
                && self_size <= 2_097_152
                && self_size == arkret::mls_self_roster_authority_page_encoded_size(&page.roster)?
                && arkret_canonical::canonical_json_bytes(&peer.records)?
                    == arkret_canonical::canonical_json_bytes(&page.roster.records)?
        );
        peer_bytes_total += bytes.len();
        self_bytes_total += self_size;
        if index == 0 && peer.next_cursor.is_some() {
            let peer_cursor = peer
                .next_cursor
                .as_deref()
                .context("governor continuation")?;
            let member_cursor = page
                .roster
                .next_cursor
                .as_deref()
                .context("Account continuation")?;
            for token in [peer_cursor, member_cursor] {
                let cursor = arkret_server::cursor::Cursor::decode(token)?;
                ensure!(cursor.purpose == arkret_server::cursor::CursorPurpose::Stream);
            }
            ensure!(
                peer_cursor != member_cursor,
                "Account Station exposed the governor's cursor"
            );
            let mut wrong_member = self_request.clone();
            wrong_member.cursor = Some(peer_cursor.to_owned());
            expect_api_error(
                replacement
                    .client
                    .post(arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY)
                    .canonical_json(&wrong_member)?,
                reqwest::StatusCode::BAD_REQUEST,
                arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID,
            )
            .await?;
            let mut wrong_peer = peer_request.clone();
            wrong_peer.cursor = Some(member_cursor.to_owned());
            let (status, body) = governor
                .signed_peer_post(
                    home,
                    arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
                    &arkret_canonical::canonical_json_bytes(&wrong_peer)?,
                    governor.service_id(),
                )
                .await?;
            let problem: arkret_wire::Problem = serde_json::from_slice(&body)?;
            ensure!(
                status == reqwest::StatusCode::BAD_REQUEST
                    && problem.status == 400
                    && problem.diagnostic_code()
                        == arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID,
                "governor accepted or misclassified an Account Station cursor: {status} {problem:?}"
            );
        }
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
        peer_request.cursor = peer.next_cursor.clone();
        peer.resolution_index()?;
        peer_pages.push(peer);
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
            if counts[index] == 256 {
                continue;
            }
            let mut extended = pair[0].roster.clone();
            extended.records.push(pair[1].roster.records[0].clone());
            let mut originals = peer_pages[index].service_resolutions.clone();
            if let Some(digest) = pair[1].roster.records[0].resolution_digest() {
                if !peer_pages[index]
                    .resolution_index()?
                    .contains_key(digest.as_str())
                {
                    originals
                        .push(peer_pages[index + 1].resolution_index()?[digest.as_str()].clone());
                }
            }
            let id = match &pair[1].roster.records[0] {
                MlsRosterRecord::Add {
                    claim_attestation, ..
                } => claim_attestation.endpoint_bundle_ref.as_ref(),
                MlsRosterRecord::Recovery {
                    producer_signer_fact,
                    ..
                } => producer_signer_fact
                    .as_account_device()
                    .map(|f| &f.endpoint_bundle_ref),
                _ => None,
            };
            if let Some(id) = id
                && !extended
                    .endpoint_auth_bundles
                    .iter()
                    .any(|e| &e.endpoint_bundle_ref == id)
            {
                extended.endpoint_auth_bundles.push(
                    pair[1]
                        .roster
                        .endpoint_auth_bundles
                        .iter()
                        .find(|e| &e.endpoint_bundle_ref == id)
                        .context("missing next roster bundle")?
                        .clone(),
                );
            }
            let (peer_bytes, self_bytes) = arkret::roster_page_bounds(
                &extended.records,
                &extended.endpoint_auth_bundles,
                &originals,
            )?;
            ensure!(
                self_bytes > arkret::MLS_ROSTER_SELF_BYTES
                    || peer_bytes > arkret::MLS_ROSTER_PEER_BYTES,
                "one more entire record fits page {index} ({peer_bytes} peer, {self_bytes} self)"
            );
            limited = true;
        }
        ensure!(
            limited,
            "signed originals did not exercise either roster page limit: {counts:?}"
        );
    } else {
        ensure!(counts == [9]);
    }
    let fetch_elapsed = fetch_started.elapsed();
    let verify_started = std::time::Instant::now();
    let peer = arkret::verify_mls_member_roster_authority_pages(&pages, &selector)?;
    let verify_elapsed = verify_started.elapsed();
    eprintln!(
        "roster cold fetch: records={} pages={} peer_bytes={peer_bytes_total} self_bytes={self_bytes_total} fetch={fetch_elapsed:?} verification={verify_elapsed:?}",
        ordered.len(),
        pages.len()
    );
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
            &pages[..pages.len() - 1],
            &selector,
            &genesis,
            &base
        )
        .is_err()
            && replacement_group.verified_leaf_bindings().is_err()
    );
    crate::scenarios::mls_roster_installation::verify_full_installation(
        replacement,
        replacement_group,
        &selector,
        false,
    )
    .await?;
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
    // The large all-current case verifies the byte cap. The mixed case also
    // demonstrates a real historical population with departed leaves. The
    // same immutable target is measured as a full read and an installation.
    if !size_limited {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
        let realm = head.event.require_realm_id()?.clone();
        for departed in newcomers.iter().rev().take(3) {
            let ban = owner
                .client
                .author_event(
                    realm.as_str(),
                    EventKind::MemberState.as_str(),
                    human::membership_payload(
                        realm.as_str(),
                        departed.account.clone(),
                        MembershipPayloadState::Ban,
                        "retire a historical roster endpoint",
                    )?,
                )
                .await?;
            let cut = human::submit_and_expect_commit(
                &owner.client,
                &owner.account,
                owner.device.as_str(),
                &ban,
            )
            .await?;
            human::ensure_commit_signed_by(&cut, governor)?;
            let current = availability::current(owner, &realm).await?;
            let remaining = owner_group
                .verified_leaf_bindings()?
                .into_iter()
                .filter(|leaf| leaf.actor_id != departed.actor)
                .collect::<Vec<_>>();
            let removal =
                availability::remove_candidate(owner, owner_group, departed, &current).await?;
            let id = removal.commit_event.event_id.clone();
            let response = crate::scenarios::mls_lifecycle_live::self_submission_request(
                &owner.client,
                &SelfAuthoritySubmitRequestBody::MlsCommit(removal),
            )?
            .send()
            .await?
            .error_for_status()?;
            let accepted = accepted_full_view(&owner.client, &id).await?;
            let outcome: arkret_wire::AuthoritySubmitResponseBody = response.json().await?;
            ensure!(
                matches!(outcome, arkret_wire::AuthoritySubmitResponseBody::Accepted {commit,..} if commit==accepted.commit)
            );
            let replica = human::wait_for_committed(&replacement.client, &id).await?;
            human::ensure_same_commit(&accepted.commit, &replica)?;
            owner_group.install_accepted_commit(&accepted, &current)?;
            replacement_group.install_accepted_commit(&accepted, &current)?;
            owner_group.install_verified_leaf_bindings(remaining.clone())?;
            replacement_group.install_verified_leaf_bindings(remaining)?;
            head = accepted;
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            if let Ok(value) = availability::current(replacement, &realm).await
                && value.current_mls_commit_event_ref == head.event.event_id
                && value.epoch == replacement_group.epoch()
            {
                break;
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "replacement Station did not retain the departed roster's accepted cut"
            );
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        let past_cut = request(replacement, &head)?;
        crate::scenarios::mls_roster_installation::verify_full_installation(
            replacement,
            replacement_group,
            &past_cut,
            true,
        )
        .await?;
        ensure!(replacement_group.verified_leaf_bindings()?.len() == members.len() - 3);
    }
    Ok(())
}
