//! A current replacement has the new secret while its private backup is outstanding.
use arkret_event_draft::EventPayloadExt as _;

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    governor: &mut ActualAgentDeployment,
    mut home: ActualAgentDeployment,
    third: &mut ActualAgentDeployment,
    retirement: bool,
    owner: &Member,
    old: &Member,
    peer: &Member,
    owner_group: &mut ArkretMlsGroup,
    old_group: &mut ArkretMlsGroup,
    peer_group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    head: &CommittedEventFullView,
    old_message: &Event,
    authority: &recovery::RecoveryAuthority,
    governor_db: &str,
    home_db: &str,
    third_db: &str,
) -> Result<()> {
    let base = current(owner, realm).await?;
    let before = backup_count(home_db).await?;
    let http = home.http.clone();
    let fixture = CanonicalApiFixture::from_owned(
        home.station,
        home.controller,
        home.http,
        home.endpoints,
        home.oidc_client_id,
    );
    let candidate = recovery::prepare_native(&fixture, &authority.method, authority.seed).await?;
    let completed = candidate.submit_native().await?;
    let grant = issue(&http, home.coauth.base_url(), &completed).await?;
    let client = accepted_client(&fixture, &completed, &grant)?;
    let cut = &completed
        .completion
        .completion_attestation
        .device_authorization_event_ref;
    wait_prepared(&client, cut).await?;
    let (ready, bytes) = read_document(&client, cut).await?;
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    ensure!(ready.replacement == inventory.replacement && inventory.pcr_cut == *cut);
    let entry = inventory
        .entries
        .iter()
        .find(|e| e.effective_scope == base.effective_scope)
        .context("recovery scope missing from prepared document")?;
    ensure!(
        entry.base_group_state_ref == head.event.event_id
            && entry.epoch == base.epoch
            && entry
                .old_leaves
                .iter()
                .any(|leaf| leaf.endpoint.authorization_event_ref == old.authorize_event_id)
    );
    if retirement {
        return crate::harness::heap_future(|| {
            super::retirement::run(
                governor,
                third,
                &client,
                owner,
                old,
                owner_group,
                &inventory,
                entry,
            )
        })
        .await;
    }
    let replacement = Member::from_client(client, old.account.clone())?;
    let old_bindings = owner_group.verified_leaf_bindings()?;
    let replaced = super::super::replacement::replace(
        &replacement,
        &governor.station,
        governor_db,
        &inventory,
        entry,
        head,
        &base,
        &old_bindings,
    )
    .await?;
    let bindings = replaced.group.retained_verified_leaf_bindings()?;
    ensure!(
        bindings.len() == 3
            && bindings.iter().all(
                |leaf| leaf.device_authorize_event_id.as_ref() != Some(&old.authorize_event_id)
            )
    );
    for reader in [owner, peer] {
        human::wait_for_committed(&reader.client, &replaced.removed.event.event_id).await?;
        ensure!(
            accepted_full_view(&reader.client, &replaced.removed.event.event_id).await?
                == replaced.removed
        );
    }
    for group in [&mut *owner_group, &mut *peer_group] {
        group.install_accepted_commit(&replaced.joined, &base)?;
        group.install_accepted_commit(&replaced.removed, &replaced.middle)?;
        group.install_verified_leaf_bindings(bindings.clone())?;
    }
    old_group.install_accepted_commit(&replaced.joined, &base)?;
    expose_remove(old_group, &replaced.removed, &replaced.middle)?;
    let declaration = accepted_full_view(&replacement.client, &realm.event_id()).await?;
    let context = ContentRootContext {
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        epoch: replaced.final_state.epoch,
        group_state_ref: replaced.removed.event.event_id.clone(),
        cipher_suite: ACTIVE_SUITE.to_owned(),
        encryption_backup_strategy: declaration
            .event
            .as_realm_create()?
            .object
            .initial_encryption_backup_strategy,
        backup_strategy_ref: declaration.event.event_id,
    };
    let root = replaced.group.export_content_root(&context)?;
    ensure!(
        root == owner_group.export_content_root(&context)?
            && old_group.export_content_root(&context).is_err()
    );
    let root_ref = arkret_crypto::content_history::content_root_ref(&root, &context)?.to_string();
    let root_backups = |root_ref: String| {
        query(home_db, move |db| {
            Ok(db.query_one(
        "SELECT count(*) FROM key_backups k WHERE EXISTS
         (SELECT 1 FROM jsonb_array_elements(k.payload->'contents') item WHERE item->>'root_ref'=$1)",
        &[&root_ref],
    )?.get::<_, i64>(0))
        })
    };
    ensure!(root_backups(root_ref.clone()).await? == 0);
    let (status, body) = response(old, old_message).await?;
    let problem: arkret_wire::Problem = serde_json::from_value(body)?;
    ensure!(matches!(
        (status.as_u16(), problem.code()),
        (403, "device_unauthorized") | (409, "device_revoked")
    ));
    ensure!(occurrences(governor_db, &old_message.event_id).await? == (0, 0));
    let auth = inventory.authorization_event_ref.to_string();
    let pending: bool = query(home_db, move |db| Ok(db.query_one(
        "SELECT security_completed_at IS NULL FROM content_recovery_episodes WHERE authorization_event_ref=$1",
        &[&auth],
    )?.get(0))).await?;
    ensure!(pending && backup_count(home_db).await? == before);
    let mut home_station = fixture.server;
    home_station.stop_external_process().await?;
    home.coauth.server.kill_and_wait()?;
    eprintln!(
        "home offline before replacement root backup; external={} remove={} epoch={} -> {} old={} backups={before}",
        replaced.joined.commit.commit_id,
        replaced.removed.commit.commit_id,
        base.epoch,
        replaced.final_state.epoch,
        problem.code()
    );
    for pass in 0..2 {
        if pass == 1 {
            governor.station.restart_external_process().await?;
        }
        let head = &replaced.removed.event.event_id;
        ensure!(accepted_full_view(&owner.client, head).await? == replaced.removed);
        let forward = submit_and_open(
            owner,
            peer,
            owner_group,
            peer_group,
            realm,
            strand,
            head,
            "G to C while replacement backup pending",
        )
        .await
        .context("G to C while H recovery is pending and H is offline")?;
        let reply = submit_and_open(
            peer,
            owner,
            peer_group,
            owner_group,
            realm,
            strand,
            head,
            "C to G while replacement backup pending",
        )
        .await
        .context("C to G while H recovery is pending and H is offline")?;
        require_unreadable(peer, peer_group, owner, old_group, &forward.event_ref).await?;
        for db in [governor_db, third_db, home_db] {
            for winner in [&replaced.joined, &replaced.removed] {
                unique_winner(db, winner).await?;
            }
        }
        eprintln!(
            "personal pending pass={pass} remove={} g_to_c={} c_to_g={} third={}",
            replaced.removed.commit.commit_id,
            forward.commit_id,
            reply.commit_id,
            third.station.service_id()
        );
    }
    ensure!(backup_count(home_db).await? == before && root_backups(root_ref).await? == 0);
    let auth = inventory.authorization_event_ref.to_string();
    let scope = arkret_canonical::canonical_json_string(&entry.effective_scope)?;
    let (count, isolated, private_results): (i64, Option<String>, i64) =
        query(governor_db, move |db| {
            let row = db.query_one(
                "SELECT count(*),max(isolation_commit_id),(SELECT count(*) FROM content_recovery_scope_results WHERE authorization_event_ref=$1 AND scope_key=$2)
            FROM content_recovery_group_commits WHERE authorization_event_ref=$1 AND scope_key=$2",
                &[&auth, &scope],
            )?;
            Ok((row.get(0), row.get(1), row.get(2)))
        })
        .await?;
    ensure!(
        count == 2
            && isolated.as_deref() == Some(replaced.removed.commit.commit_id.as_str())
            && private_results == 0
    );
    eprintln!(
        "new-root backup rows=0; governor recovery steps={count}, private results={private_results}, isolation={isolated:?}"
    );
    home_station.start_external_process().await?;
    home.coauth.restart_same_config().await?;
    super::reconnect::run(
        &mut home_station,
        &mut home.coauth,
        &replacement,
        &replaced,
        &inventory,
        entry,
        completed.request.terminal_receipt.new_model_generation_ref,
        authority,
        owner,
        peer,
        owner_group,
        peer_group,
        realm,
        strand,
        home_db,
        governor_db,
        third_db,
        before,
    )
    .await
}
