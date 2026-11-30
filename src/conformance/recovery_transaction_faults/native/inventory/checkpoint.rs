//! Sign pending and ready on the replacement's own original PCR.
use arkret_models_crypto::{
    ContentCleanupInventory, ContentRecoveryCheckpoint, ContentRecoveryState,
};
use arkret_wire::{CommittedEventFullView, Event, RealmCommit};

use super::*;
use crate::scenarios::human_device_producer_live as human;

pub(in super::super) struct Progress {
    checkpoint: ContentRecoveryCheckpoint,
    inventory: ContentRecoveryInventory,
    pending: CommittedEventFullView,
    verified: u64,
}

async fn submit(member: &Member, event: &Event) -> Result<RealmCommit> {
    human::submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        event,
    )
    .await
}

pub(in super::super) async fn start(
    client: &TestActorClient,
    material: &Material,
    observed: &Value,
) -> Result<Progress> {
    let member = Member::from_client(client.clone(), material.owner.account.clone())?;
    let prepared: ContentRecoveryPreparation =
        serde_json::from_value(observed["preparation"].clone())?;
    let reference = prepared
        .inventory_blob_ref
        .context("prepared inventory ref")?;
    let sdk = client.sdk();
    let raw = sdk.blob_download(&reference, None).await?;
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&raw)?;
    let source = sdk
        .own_station_result_client()?
        .context("replacement lacks issued session")?;
    let principal = source
        .current_principal(&arkret_models_identity::CurrentPrincipalRequestBody {
            account_id: member.account.clone(),
            request_id: arkret_wire::RequestId::new_v7_at(
                chrono::Utc::now().timestamp_millis().try_into()?,
            ),
        })
        .await?;
    let pcr =
        garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal).await?;
    let coverage = pcr
        .replacement_coverage(&member.device, &inventory.authorization_event_ref)
        .await?
        .context("missing verified coverage")?;
    let head = coverage
        .pages
        .last()
        .context("empty PCR coverage")?
        .page_digest
        .clone();
    let checkpoint = ContentRecoveryCheckpoint {
        state: ContentRecoveryState::Pending,
        pcr_cut: inventory.pcr_cut.clone(),
        coverage_head_digest: head,
        restored_event_count: 0,
        cleanup_inventory_digest: None,
        cleanup_completed: false,
        inventory_blob_ref: reference,
        cleanup_blob_ref: None,
        replacement: inventory.replacement.clone(),
    };
    let event = private_event(
        &member,
        &material.profile.realm_id,
        EventKind::MlsHistoryRecovery,
        serde_json::to_value(&checkpoint)?,
    );
    let commit = submit(&member, &event).await?;
    let pending = CommittedEventFullView { event, commit };
    verify_original(&pending, &member)?;
    let mut verified = 0u64;
    let avatar = arkret_wire::BlobRef::new(format!(
        "ak:blob:sha256:{}",
        arkret_canonical::sha256_hex(super::PROFILE_AVATAR)
    ))?;
    for entry in coverage.pages.iter().flat_map(|p| &p.entries) {
        if entry.source.event_id == material.profile.event_id {
            ensure!(
                entry.blob_refs.contains(&avatar),
                "mixed profile lost its signed public avatar"
            );
        }
        for reference in &entry.blob_refs {
            let blob = sdk.blob_download(reference, None).await?;
            if reference == &avatar {
                ensure!(blob.as_slice() == super::PROFILE_AVATAR);
            }
            ensure!(
                reference.as_str()
                    == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(blob))
            );
        }
        if !entry.root_refs.is_empty() {
            ensure!(
                entry.source.event_id == material.profile.event_id
                    && entry.root_refs == [material.root.root_ref.clone()]
            );
        }
        verified += 1;
    }
    super::coverage::verify_history_download(client, &pcr, &coverage, material).await?;
    ensure!(verified == inventory.pcr_cut.stream_position + 1);
    Ok(Progress {
        checkpoint,
        inventory,
        pending,
        verified,
    })
}

pub(in super::super) async fn finish(
    client: &TestActorClient,
    material: &Material,
    progress: Progress,
    rekeyed: &Value,
    db: &str,
) -> Result<(Value, CommittedEventFullView)> {
    let member = Member::from_client(client.clone(), material.owner.account.clone())?;
    ensure!(
        accepted_full_view(client, &progress.pending.event.event_id).await? == progress.pending
    );
    ensure!(submit(&member, &progress.pending.event).await? == progress.pending.commit);
    let mut checkpoint = progress.checkpoint;
    let auth = checkpoint.replacement.authorization_event_ref.clone();
    let groups = rekeyed["groups"]
        .as_array()
        .context("missing verified group results")?;
    let cleanup = ContentCleanupInventory {
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(
            &progress.inventory,
        )?,
        scope_cleanups: groups
            .iter()
            .map(|g| serde_json::from_value(g["result"].clone()))
            .collect::<serde_json::Result<_>>()?,
    };
    let digest =
        arkret_crypto::content_history::recovery_cleanup_digest(&progress.inventory, &cleanup)?;
    let bytes = arkret_canonical::canonical_json_bytes(&cleanup)?;
    let reference = arkret_wire::BlobRef::new(format!(
        "ak:blob:sha256:{}",
        arkret_canonical::sha256_hex(&bytes)
    ))?;
    ensure!(client.sdk().blob_download(&reference, None).await? == bytes);
    checkpoint.state = ContentRecoveryState::Ready;
    checkpoint.restored_event_count = progress.verified;
    checkpoint.cleanup_completed = true;
    checkpoint.cleanup_inventory_digest = Some(digest);
    checkpoint.cleanup_blob_ref = Some(reference);
    let event = private_event(
        &member,
        &material.profile.realm_id,
        EventKind::MlsHistoryRecovery,
        serde_json::to_value(&checkpoint)?,
    );
    let commit = submit(&member, &event).await?;
    let ready = accepted_full_view(client, &event.event_id).await?;
    ensure!(
        ready.event == event && ready.commit == commit && submit(&member, &event).await? == commit
    );
    verify_original(&ready, &member)?;
    let ids = [
        progress.pending.event.event_id.to_string(),
        ready.event.event_id.to_string(),
    ];
    let counts:(i64,i64,bool)=query(db,move|conn|{
        let row=conn.query_one("SELECT (SELECT count(*) FROM realm_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=ANY($1)),(SELECT count(*) FROM content_recovery_cleanup_blobs WHERE authorization_event_ref=$2), (SELECT security_completed_at IS NOT NULL FROM content_recovery_episodes WHERE authorization_event_ref=$2)",&[&ids.as_slice(),&auth.as_str()])?;
        Ok((row.get(0),row.get(1),row.get(2)))
    }).await?;
    ensure!(counts == (2, 1, true));
    Ok((
        json!({"pending":progress.pending.commit.commit_id,"ready":ready.commit.commit_id,"verified_originals":progress.verified,"groups":groups.len(),"cleanup_blobs":counts.1}),
        ready,
    ))
}
