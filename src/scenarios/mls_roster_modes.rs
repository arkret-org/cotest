//! Signed full and installation roster reads through the real Account Station.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use arkret::ArkretMlsGroup;
use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;

use super::mls_lifecycle_live::Member;

/// Capture the first full read and independent verification separately from
/// the installation excerpt and frozen-history read. The same scenario runs
/// with the baseline and optimized governance binaries.
pub(crate) async fn measure_full_roster(
    member: &Member,
    selector: &arkret::MlsMemberRosterAuthorityReadRequestBody,
) -> Result<()> {
    let started = std::time::Instant::now();
    let (pages, bytes) = read_selected_pages(member, selector).await?;
    let fetched = started.elapsed();
    let verify_started = std::time::Instant::now();
    let verified = arkret::VerifiedMlsMemberRoster::verify(&pages, selector)?;
    let verification = verify_started.elapsed();
    ensure!(verified.peer_request().target_commit_event_ref == selector.target_commit_event_ref);
    eprintln!(
        "live roster cold fetch: records={} pages={} self_bytes={bytes} fetch={fetched:?} verification={verification:?}",
        pages[0].roster.manifest.total_record_count,
        pages.len()
    );
    Ok(())
}

/// Exercise both registered modes against H and G. The installed group is
/// verified from the complete signed excerpt before the frozen full history
/// is fetched. The latter retains the same manifest across continuation.
pub(crate) async fn verify_two_phase_installation(
    member: &Member,
    group: &mut ArkretMlsGroup,
    selector: &arkret::MlsMemberRosterAuthorityReadRequestBody,
    expect_reduction: bool,
) -> Result<()> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)
        .map_err(|error| anyhow::anyhow!("roster installation nonce: {error}"))?;
    let mut installation = selector.clone();
    installation.installation_nonce = Some(arkret_canonical::base64url_encode(nonce));
    let fetch = std::time::Instant::now();
    let (excerpt, excerpt_bytes) = read_selected_pages(member, &installation).await?;
    let verified = arkret::VerifiedMlsMemberRoster::verify(&excerpt, &installation)?;
    let peer = verified.peer_request();
    let plan = excerpt[0]
        .roster
        .installation
        .as_ref()
        .context("missing signed installation plan")?;
    let manifest_digest = plan.manifest.full_manifest_digest.clone();
    let sdk = member.client.sdk();
    let genesis = sdk
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            peer,
            &excerpt[0].roster.manifest,
        ))
        .await?;
    let mut recovery = BTreeMap::new();
    for record in excerpt.iter().flat_map(|page| &page.roster.records) {
        if let MlsRosterRecord::Recovery { commit_event, .. } = record {
            let material = sdk
                .self_mls_group_state_material(&arkret::mls_roster_recovery_material_request(
                    record, peer,
                )?)
                .await?;
            ensure!(
                recovery
                    .insert(commit_event.event_id.clone(), material)
                    .is_none()
            );
        }
    }
    arkret::install_verified_member_roster_bindings(group, verified, &genesis, &recovery)
        .map_err(anyhow::Error::msg)?;
    ensure!(group.verified_leaf_bindings().is_ok());
    let front_elapsed = fetch.elapsed();
    let mut history = selector.clone();
    history.full_manifest_digest = Some(manifest_digest.clone());
    let started = std::time::Instant::now();
    let (full, full_bytes) = read_selected_pages(member, &history).await?;
    let verified_history = arkret::VerifiedMlsMemberRoster::verify(&full, &history)?;
    if expect_reduction {
        let excerpt_records = excerpt
            .iter()
            .map(|page| page.roster.records.len())
            .sum::<usize>();
        let full_records = full
            .iter()
            .map(|page| page.roster.records.len())
            .sum::<usize>();
        ensure!(
            excerpt_records < full_records && excerpt_bytes < full_bytes,
            "departed historical leaves did not reduce foreground evidence: {excerpt_records}/{full_records} records, {excerpt_bytes}/{full_bytes} bytes"
        );
        eprintln!(
            "departed-leaf roster reduction: {excerpt_records}/{full_records} records, {excerpt_bytes}/{full_bytes} bytes"
        );
    }
    // The original foreground bytes must remain independently verifiable after
    // a restart. Compare every frozen source and signer with the full history.
    let foreground = arkret::VerifiedMlsMemberRoster::verify(&excerpt, &installation)?;
    foreground.verify_frozen_history(&verified_history)?;
    // Independently replay the native accepted originals when the member's
    // authorized history includes Genesis and the allocation preimage is not
    // required. The same SDK path is consumed by Inkson's background task.
    let records = full
        .iter()
        .flat_map(|page| &page.roster.records)
        .collect::<Vec<_>>();
    if !records.iter().any(|record| matches!(record, MlsRosterRecord::Add { claim_attestation, .. } if claim_attestation.leaf_allocation_digest.is_some())) {
        use arkret_event_draft::EventPayloadExt as _;
        let own = sdk.own_station_result_client()?.context("native roster reader needs its bound own Station")?;
        let peer = verified_history.peer_request();
        if garth::own_station_results::read_window_dependency_by_event_id(&own, &peer.genesis_event_ref).await.is_ok() {
            let mut reference = selector.target_commit_event_ref.clone();
            let mut commits = Vec::new();
            for _ in 0..selector.target_epoch {
                let original = garth::own_station_results::read_window_dependency_by_event_id(&own, &reference).await?.full()?.clone();
                let payload = original.event.as_mls_commit()?;
                reference = payload.base_group_state_ref().clone();
                commits.push(original);
            }
            ensure!(reference == peer.genesis_event_ref);
            commits.reverse();
            let target_request = arkret::mls_roster_head_material_request(peer, commits.last().context("target Commit")?).map_err(anyhow::Error::msg)?;
            let target = sdk.self_mls_group_state_material(&target_request).await?;
            let replay = arkret::replay_mls_roster_installation(peer, &full[0].roster.manifest, &records, &commits, &genesis, &target, &BTreeMap::new()).map_err(anyhow::Error::msg)?.context("independent device selection unavailable")?;
            let sources = excerpt.iter().flat_map(|page| page.roster.installation.iter().flat_map(|view| &view.sources)).cloned().collect::<Vec<_>>();
            ensure!(sources == replay.sources && plan.manifest.target_ratchet_tree_ref == replay.target_ratchet_tree_ref && plan.manifest.governance_generation == replay.governance_generation);
            eprintln!("independent device replay: {} original RFC commits and {} exact sources", commits.len(), sources.len());
        }
    }
    eprintln!(
        "two-stage roster: excerpt_pages={} excerpt_bytes={excerpt_bytes} foreground={front_elapsed:?} full_pages={} full_bytes={full_bytes} background={:?}",
        excerpt.len(),
        full.len(),
        started.elapsed()
    );
    Ok(())
}

async fn read_selected_pages(
    member: &Member,
    selector: &arkret::MlsMemberRosterAuthorityReadRequestBody,
) -> Result<(Vec<arkret::MlsSelfRosterAuthorityReadResponseBody>, usize)> {
    let sdk = member.client.sdk();
    let mut next = selector.clone();
    let mut pages = Vec::new();
    let mut bytes = 0_usize;
    loop {
        let page = sdk.self_mls_roster_authority(&next).await?;
        ensure!(page.roster.page_index == pages.len() as u64);
        let encoded = arkret_canonical::canonical_json_bytes(&page)?;
        ensure!(encoded.len() <= 2_097_152);
        bytes += encoded.len();
        if next.cursor.is_some() {
            // Repeating the exact continuation must preserve its frozen page.
            let retry = sdk.self_mls_roster_authority(&next).await?;
            ensure!(retry.roster.manifest.signature == page.roster.manifest.signature);
            ensure!(
                arkret_canonical::canonical_json_bytes(&retry.roster.records)?
                    == arkret_canonical::canonical_json_bytes(&page.roster.records)?
            );
        }
        next.cursor = page.roster.next_cursor.clone();
        pages.push(page);
        if next.cursor.is_none() {
            break;
        }
    }
    Ok((pages, bytes))
}
