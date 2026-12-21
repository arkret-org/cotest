//! Complete the private rekey after the native Station returns.
use super::super::super::rekey::{open_root, prepare_root, read_active_package};
use super::super::replacement::Replacement;
use super::*;
use crate::scenarios::_helpers::coauth_bootstrap::SpawnedCoauth;

async fn stored_result(
    db: &str,
    auth: &EventId,
    scope: &ScopeRef,
    packet: &KeyBackup,
) -> Result<(Value, [String; 3])> {
    let id = packet.backup_id.to_string();
    let expected = json!(packet);
    let scope = arkret_canonical::canonical_json_string(scope)?;
    let auth = auth.to_string();
    query(db, move |db| {
        let row = db.query_one(
            "SELECT scope_cleanup,xmin::text FROM content_recovery_scope_results
            WHERE authorization_event_ref=$1 AND scope_key=$2",
            &[&auth, &scope],
        )?;
        let bodies = db.query(
            "SELECT payload,xmin::text FROM key_backups WHERE payload->>'backup_id'=$1",
            &[&id],
        )?;
        ensure!(bodies.len() == 1 && bodies[0].get::<_, Value>(0) == expected);
        let identity = db.query_one(
            "SELECT xmin::text FROM key_backup_identities WHERE 'ak:backup:'||id::text=$1",
            &[&id],
        )?;
        Ok((row.get(0), [row.get(1), bodies[0].get(1), identity.get(0)]))
    })
    .await
}

async fn unlock(
    member: &Member,
    packet: &KeyBackup,
    root: &ContentRootBackupEntry,
    private: &[u8; 32],
) -> Result<()> {
    let served = read_active_package(member, &packet.backup_id).await?;
    ensure!(&served == packet);
    open_root(member, &served, root, private)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    home: &mut ArkretServer,
    issuer: &mut SpawnedCoauth,
    member: &Member,
    replaced: &Replacement,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
    generation: u64,
    authority: &recovery::RecoveryAuthority,
    owner: &Member,
    peer: &Member,
    owner_group: &mut ArkretMlsGroup,
    peer_group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    home_db: &str,
    governor_db: &str,
    third_db: &str,
    before: i64,
) -> Result<()> {
    let winner = &replaced.removed;
    ensure!(accepted_full_view(&member.client, &winner.event.event_id).await? == *winner);
    let (policy, recipient, keys) = super::super::root_confirmation::recipient(authority)?;
    let (root, packet, selection) = prepare_root(
        member,
        &replaced.group,
        &entry.genesis_event_ref,
        &inventory.pcr_cut,
        winner,
        generation,
        &recipient,
        &policy,
        &keys.backup_hpke_public_key,
        false,
    )
    .await?;
    ensure!(selection.is_none());
    ensure!(
        root.root_context.epoch == replaced.final_state.epoch
            && root.root_base64url == owner_group.export_content_root(&root.root_context)?
    );
    let path = format!("/_arkret/self/keys/backups/{}", packet.backup_id);
    let idempotency = packet
        .backup_id
        .as_str()
        .strip_prefix("ak:backup:")
        .context("backup UUID")?
        .to_owned();
    let frozen =
        arkret_canonical::canonical_json_bytes(&packet.upload_for_path(&packet.backup_id)?)?;
    let request = || {
        member
            .client
            .put(&path)
            .header("Idempotency-Key", &idempotency)
            .header("Content-Type", "application/json")
            .body(frozen.clone())
    };
    let barrier = Instrumentation::before_root_backup(home_db)?;
    let upload = crate::harness::withhold_station_receipt(request());
    let conversation = async {
        wait_for_waiters(home_db, barrier.backend_pid, 1).await?;
        let head = &winner.event.event_id;
        let forward = submit_and_open(
            owner,
            peer,
            owner_group,
            peer_group,
            realm,
            strand,
            head,
            "G to C during the home backup PUT",
        )
        .await?;
        let reply = submit_and_open(
            peer,
            owner,
            peer_group,
            owner_group,
            realm,
            strand,
            head,
            "C to G during the home backup PUT",
        )
        .await?;
        ensure!(backup_count(home_db).await? == before);
        eprintln!(
            "home backup PUT waiting; G to C={} C to G={}",
            forward.commit_id, reply.commit_id
        );
        barrier.release()?;
        anyhow::Ok(())
    };
    let (lost, ()) = tokio::try_join!(upload, conversation)?;
    barrier.cleanup()?;
    let original: KeysBackupsReplaceResponseBody = serde_json::from_slice(&lost)?;
    ensure!(
        matches!(original.status, KeyBackupPutStatus::Accepted)
            && original.backup_id == packet.backup_id
            && original.ciphertext_digest == packet.ciphertext_digest
    );
    let expected = ContentScopeCleanup::Rekeyed {
        state: arkret_models_crypto::content_history::RekeyedState::Rekeyed,
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        winning_commit: arkret_wire::CommittedEventRef {
            event_id: winner.event.event_id.clone(),
            commit_id: winner.commit.commit_id.clone(),
            stream_ref: winner.commit.stream_ref.clone(),
            stream_position: winner.commit.stream_position,
        },
        remaining_old_leaf_count: 0,
        root_refs: vec![root.root_ref.clone()],
        backup_refs: vec![packet.backup_id.clone()],
    };
    let mut saved = stored_result(
        home_db,
        &inventory.authorization_event_ref,
        &entry.effective_scope,
        &packet,
    )
    .await?;
    ensure!(saved.0 == json!(expected));
    for restart in [false, true] {
        if restart {
            home.stop_external_process().await?;
            issuer.server.kill_and_wait()?;
            home.start_external_process().await?;
            issuer.restart_same_config().await?;
            // A live database is insufficient for grant introspection after a cold restart.
            issuer
                .wait_for_owning_station(std::time::Duration::from_secs(60))
                .await?;
            // Check the durable result before a retry can modify it.
            ensure!(
                stored_result(
                    home_db,
                    &inventory.authorization_event_ref,
                    &entry.effective_scope,
                    &packet
                )
                .await?
                    == saved
            );
        }
        let replay = request()
            .send()
            .await?
            .error_for_status()?
            .json::<KeysBackupsReplaceResponseBody>()
            .await?;
        ensure!(
            replay.backup_id == original.backup_id
                && replay.ciphertext_digest == original.ciphertext_digest
        );
        ensure!(
            stored_result(
                home_db,
                &inventory.authorization_event_ref,
                &entry.effective_scope,
                &packet
            )
            .await?
                == saved
        );
        unlock(
            member,
            &packet,
            &root,
            &keys.backup_hpke_serialized_private_key,
        )
        .await?;
        let after_read = stored_result(
            home_db,
            &inventory.authorization_event_ref,
            &entry.effective_scope,
            &packet,
        )
        .await?;
        // The authorized download updates last_accessed_at on the package only.
        ensure!(
            after_read.0 == saved.0
                && after_read.1[0] == saved.1[0]
                && after_read.1[2] == saved.1[2]
                && backup_count(home_db).await? == before + 1
        );
        saved = after_read;
        ensure!(accepted_full_view(&member.client, &winner.event.event_id).await? == *winner);
        eprintln!(
            "H restarted={restart} backup={} decrypted root={} epoch={} winning Remove={} result/package/identity xmin={:?}",
            packet.backup_id,
            root.root_ref,
            root.root_context.epoch,
            winner.commit.commit_id,
            saved.1
        );
    }
    for db in [home_db, governor_db, third_db] {
        unique_winner(db, winner).await?;
    }
    for db in [governor_db, third_db] {
        let backup_id = packet.backup_id.to_string();
        let auth = inventory.authorization_event_ref.to_string();
        let private_rows = query(db, move |db| Ok(db.query_one(
            "SELECT (SELECT count(*) FROM content_recovery_scope_results WHERE authorization_event_ref=$1)
             + (SELECT count(*) FROM key_backups WHERE payload->>'backup_id'=$2)",
            &[&auth, &backup_id],
        )?.get::<_, i64>(0))).await?;
        ensure!(private_rows == 0);
    }
    Ok(())
}
