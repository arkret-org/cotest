//! Reconcile a governor's winning Remove across two unfinished recovery episodes.
use arkret_event_draft::EventPayloadExt as _;
use arkret_wire::{CommittedEventRef, MlsGroupValue};

use super::*;
use crate::harness::ArkretServer;

pub(super) async fn remove_old_leaf(
    member: &Member,
    home: &mut ArkretServer,
    governor: &ArkretServer,
    group: &mut arkret::ArkretMlsGroup,
    genesis: &CommittedEventFullView,
    add: &CommittedEventFullView,
    old_leaf: u32,
) -> Result<CommittedEventFullView> {
    let scope = &genesis.event.scope_ref;
    let first = genesis.event.as_mls_genesis()?;
    let initial = MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: genesis.event.event_id.clone(),
        cipher_suite: first.cipher_suite,
        current_mls_commit_event_ref: genesis.event.event_id.clone(),
        epoch: 0,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: first.ratchet_tree_ref,
    };
    ensure!(group.install_accepted_commit(add, &initial)? == 1);
    crate::scenarios::agent_runtime_live::install_roster(
        &member.client,
        member.actor.clone(),
        group,
        add,
        2,
    )
    .await
    .context("verify accepted Add roster and original Genesis material")?;
    let base = super::super::rekey::successor(&initial, add)?;
    let binding = arkret::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(add.event.event_id.clone()),
        1,
        2,
        base.current_key_access_revision,
    )?;
    let remove =
        group.remove_members_by_leaf_indices_with_governance_binding(&[old_leaf], &binding)?;
    let payload = mls::commit_payload_with_public_material(
        &member.client,
        group,
        add.event.event_id.clone(),
        base.current_key_access_revision,
        &remove.commit,
        binding,
    )
    .await?;
    let event = member
        .client
        .author_event(
            genesis.event.realm_id.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    home.stop_external_process().await?;
    let winner = welcome::submit_mls_commit(member, &event, &[]).await?;
    let accepted = accepted_full_view(&member.client, &event.event_id).await?;
    human::ensure_commit_signed_by(&winner, governor)?;
    verify_original(&accepted, member)?;
    ensure!(accepted.event == event && accepted.commit == winner);
    ensure!(group.install_accepted_commit(&accepted, &base)? == 2);
    let (info, tree) = group.public_group_state_bytes()?;
    ensure!(
        accepted.event.as_mls_commit()?.ratchet_tree_ref().as_str()
            == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&tree)),
        "installed RFC tree differs from the governor's winning Remove"
    );
    let leaves = arkret::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        scope.canonical_mls_group_id()?.as_str(),
        2,
    )?
    .leaves()?;
    let [remaining] = leaves.as_slice() else {
        anyhow::bail!("Remove did not leave the governor's sole leaf")
    };
    ensure!(remaining.actor_id == member.actor && remaining.leaf_index != old_leaf);
    Ok(accepted)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn verify(
    home: &mut ArkretServer,
    governor: &mut ArkretServer,
    database: &str,
    client: &TestActorClient,
    cut: &CommittedEventRef,
    first: &(ContentRecoveryPreparation, Vec<u8>),
    ancestor: &ContentRecoveryPreparation,
    add: &CommittedEventFullView,
    remove: &CommittedEventFullView,
) -> Result<()> {
    let previous = &first.0;
    ensure!(
        cut.event_id != previous.pcr_cut.event_id
            && cut.stream_ref == previous.pcr_cut.stream_ref
            && cut.stream_position > previous.pcr_cut.stream_position
    );
    pending(client, cut, database)
        .await
        .context("successor with governor offline")?;
    let previous_id = previous.pcr_cut.event_id.to_string();
    let next_id = cut.event_id.to_string();
    let remove_id = remove.event.event_id.to_string();
    let (link, missing, unfinished): (Value, bool, bool) = query(database, move |db| {
        let row = db.query_one(
            "SELECT s.source, NOT EXISTS (SELECT 1 FROM canonical_events WHERE envelope->>'event_id'=$3 AND state='committed'),
                    p.security_completed_at IS NULL AND NOT EXISTS
                      (SELECT 1 FROM content_recovery_group_commits c WHERE c.authorization_event_ref=p.authorization_event_ref)
             FROM content_recovery_census_sources s JOIN content_recovery_episodes p ON p.authorization_event_ref=$1
             WHERE s.authorization_event_ref=$2 AND s.source_kind='predecessor' AND s.source->>'authorization_event_ref'=$1",
            &[&previous_id,&next_id,&remove_id])?;
        Ok((row.get(0), row.get(1), row.get(2)))
    }).await?;
    ensure!(
        missing
            && unfinished
            && link["replacement"] == json!(previous.replacement)
            && link["pcr_cut"] == json!(previous.pcr_cut)
    );
    // Withhold only the retained predecessor document. The remote original can
    // converge normally while this test-owned transaction holds the row.
    let (locked, acquired) = tokio::sync::oneshot::channel();
    let (release, held) = std::sync::mpsc::channel();
    let url = database.to_owned();
    let predecessor = previous.pcr_cut.event_id.to_string();
    let barrier = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let mut tx = db.transaction()?;
        tx.query_one("SELECT blob_ref FROM content_recovery_inventory_blobs WHERE authorization_event_ref=$1 FOR UPDATE", &[&predecessor])?;
        locked
            .send(())
            .map_err(|_| anyhow::anyhow!("predecessor lock observer left"))?;
        held.recv_timeout(Duration::from_secs(100))?;
        tx.rollback()?;
        Ok(())
    });
    acquired.await?;
    governor.start_external_process().await?;
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let event = remove.event.event_id.to_string();
            let present: bool = query(database, move |db| {
                Ok(db.query_one("SELECT EXISTS (SELECT 1 FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed')",&[&event])?.get(0))
            }).await?;
            if present {
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await
    .context("home did not replicate the winning Remove")??;
    pending(client, cut, database)
        .await
        .context("predecessor original still unavailable after replication")?;
    release.send(())?;
    barrier.await??;
    wait_prepared(client, cut).await?;
    let current = read_document(client, cut).await?;
    let original: ContentRecoveryInventory = serde_json::from_slice(&first.1)?;
    let next: ContentRecoveryInventory = serde_json::from_slice(&current.1)?;
    ensure!(
        next.pcr_cut == *cut
            && next.replacement == current.0.replacement
            && next.replacement.endpoint != original.replacement.endpoint
            && next.actor_id == original.actor_id
            && next.entries.len() == original.entries.len()
            && next.entries.len() == 3
            && arkret_canonical::canonical_json_bytes(&next)? == current.1
    );
    for prior in &original.entries {
        let entry = next
            .entries
            .iter()
            .find(|item| {
                item.effective_scope == prior.effective_scope
                    && item.genesis_event_ref == prior.genesis_event_ref
            })
            .context("unfinished predecessor group omitted")?;
        if entry.effective_scope == remove.event.scope_ref {
            ensure!(
                prior.base_group_state_ref == add.event.event_id
                    && prior.old_leaves.len() == 1
                    && entry.base_group_state_ref == remove.event.event_id
                    && entry.epoch == 2
                    && entry.old_leaves.is_empty(),
                "departed old leaf or wrong winning base"
            );
        } else {
            ensure!(entry == prior, "unprocessed predecessor entry changed");
        }
    }
    let scope = json!(remove.event.scope_ref);
    let subject = json!(next.actor_id);
    let id = remove.event.event_id.to_string();
    let (admission, event, commit): (CommittedEventRef, Value, Value) = query(database, move |db| {
        let row = db.query_one("SELECT h.first_source,e.envelope,c.commit_json FROM content_endpoint_admission_history h
            CROSS JOIN canonical_events e JOIN realm_commits c ON c.event_pk=e.pk WHERE h.effective_scope=$1
            AND h.binding->'actor_id'=$2 AND e.envelope->>'event_id'=$3 AND e.state='committed'", &[&scope,&subject,&id])?;
        Ok((serde_json::from_value(row.get(0))?,row.get(1),row.get(2)))
    }).await?;
    ensure!(
        admission.event_id == add.event.event_id
            && admission.commit_id == add.commit.commit_id
            && admission.stream_ref == add.commit.stream_ref
            && admission.stream_position == add.commit.stream_position
            && event == json!(remove.event)
            && commit == json!(remove.commit)
    );
    ensure!(read_document(client, cut).await? == current);
    let pending_id = ancestor.pcr_cut.event_id.to_string();
    let prepared_id = previous.pcr_cut.event_id.to_string();
    let successor_id = cut.event_id.to_string();
    let ancestor_link = json!({"authorization_event_ref":ancestor.pcr_cut.event_id,
        "replacement":ancestor.replacement,"pcr_cut":ancestor.pcr_cut});
    let (linked, unpublished, new_admissions): (i64, bool, i64) = query(database,move |db| {
        let row=db.query_one("SELECT
            (SELECT count(*) FROM content_recovery_census_sources WHERE source_kind='predecessor'
             AND authorization_event_ref IN ($2,$3) AND source=$4),
            EXISTS (SELECT 1 FROM content_recovery_episodes p WHERE p.authorization_event_ref=$1
             AND p.state='pending' AND p.security_completed_at IS NULL AND p.inventory_blob_ref IS NULL
             AND NOT EXISTS (SELECT 1 FROM content_recovery_inventory_blobs i WHERE i.authorization_event_ref=$1)),
            (SELECT count(*) FROM content_endpoint_admission_history WHERE binding->>'authorization_event_ref' IN ($1,$2,$3))",
            &[&pending_id,&prepared_id,&successor_id,&ancestor_link])?;
        Ok((row.get(0),row.get(1),row.get(2)))
    }).await?;
    ensure!(
        linked == 2 && unpublished && new_admissions == 0,
        "superseded pending episode or its frozen obligations changed"
    );
    home.restart_external_process().await?;
    governor.restart_external_process().await?;
    ensure!(read_document(client, cut).await? == current);
    for (state, bytes) in [first, &current] {
        let id = state.pcr_cut.event_id.to_string();
        let (history, stored, open): (Vec<String>,Vec<u8>,bool) = query(database, move |db| {
            let row = db.query_one("SELECT i.canonical_bytes, e.security_completed_at IS NULL FROM content_recovery_inventory_blobs i
                JOIN content_recovery_episodes e USING(authorization_event_ref) WHERE i.authorization_event_ref=$1 AND e.state='prepared'
                AND i.blob_ref=e.inventory_blob_ref", &[&id])?;
            let history = db.query("SELECT state FROM cotest_inventory_transitions WHERE authorization_ref=$1 ORDER BY seq",&[&id])?
                .into_iter().map(|r| r.get(0)).collect();
            Ok((history,row.get(0),row.get(1)))
        }).await?;
        ensure!(
            history == ["pending", "prepared"] && &stored == bytes && open,
            "episode document, publication count, or unfinished state changed"
        );
    }
    if let Some(dir) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        let evidence = json!({
            "pending_ancestor": ancestor, "predecessor": previous, "successor": current.0,
            "replacement_group_admissions": new_admissions,
            "frozen_predecessor":link, "original_add":admission,"winning_remove":remove.commit,
            "first_entries":original.entries, "successor_entries":next.entries,
            "first_sha256":arkret_canonical::sha256_hex(&first.1), "successor_sha256":arkret_canonical::sha256_hex(&current.1),
            "documents_per_episode":[1,1], "offline_documents":0, "documents_while_predecessor_locked":0,
            "home":process_evidence(home.native_process_identity()?)?, "governor":process_evidence(governor.native_process_identity()?)?
        });
        std::fs::write(
            std::path::PathBuf::from(dir).join("unfinished-predecessor.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    }
    Ok(())
}
