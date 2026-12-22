//! Complete signed roster and atomic leaf installation through the real Account Station.
use std::collections::BTreeMap;

use anyhow::{Context, Result, ensure};
use arkret::ArkretMlsGroup;
use arkret_models_kernel::mls_roster_authority::MlsRosterRecord;

use super::mls_lifecycle_live::Member;

pub(crate) async fn verify_full_installation(
    member: &Member,
    group: &mut ArkretMlsGroup,
    selector: &arkret::MlsMemberRosterAuthorityReadRequestBody,
) -> Result<()> {
    let started = std::time::Instant::now();
    let (pages, bytes) = read_selected_pages(member, selector).await?;
    let fetched = started.elapsed();
    ensure!(!pages.is_empty());
    let verified = arkret::VerifiedMlsMemberRoster::verify(&pages, selector)?;
    ensure!(verified.peer_request().target_commit_event_ref == selector.target_commit_event_ref);
    ensure!(arkret::VerifiedMlsMemberRoster::verify(&pages[..pages.len() - 1], selector).is_err());
    let mut corrupt = pages.clone();
    corrupt
        .last_mut()
        .context("missing roster page")?
        .roster
        .records
        .clear();
    ensure!(arkret::VerifiedMlsMemberRoster::verify(&corrupt, selector).is_err());
    let peer = verified.peer_request();
    let sdk = member.client.sdk();
    let genesis = sdk
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            peer,
            &pages[0].roster.manifest,
        ))
        .await?;
    let mut recovery = BTreeMap::new();
    for record in pages.iter().flat_map(|page| &page.roster.records) {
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
    eprintln!(
        "live full roster: records={} pages={} self_bytes={bytes} fetch={fetched:?} installed={:?}",
        pages[0].roster.manifest.total_record_count,
        pages.len(),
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
