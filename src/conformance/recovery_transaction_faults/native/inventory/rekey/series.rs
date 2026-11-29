//! Select the native Account series and append to its actual tail.
use arkret_models_collaboration::events_payloads::{
    ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
};
use arkret_wire::{BackupId, BackupSeriesId, CommittedEventRef, Hash};

use super::*;
use crate::scenarios::human_device_producer_live as human;

pub(super) async fn select(member: &Member, event: &Event) -> Result<()> {
    let commit = human::submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        event,
    )
    .await?;
    let accepted = accepted_full_view(&member.client, &event.event_id).await?;
    ensure!(accepted.event == *event && accepted.commit == commit);
    Ok(())
}

pub(super) async fn next_root(
    member: &Member,
    cut: &CommittedEventRef,
    generation: u64,
    stage_first: bool,
) -> Result<(BackupSeriesId, u64, Option<(BackupId, Hash)>, Option<Event>)> {
    let http = member.client.sdk();
    let mut query = KeyBackupsListQuery {
        agent_id: None,
        series_id: None,
        backup_kind: Some(BackupKind::SecretStorage),
        cursor: None,
        limit: Some(100),
    };
    let first = http.list_key_backups(&query).await?.active_series;
    ensure!(
        first.account_id == member.account && &first.control_realm_id == cut.stream_ref.realm_id()
    );
    let selected = match first.secret_storage {
        BackupActiveSeriesPointer::Active {
            active_series_id, ..
        } => active_series_id,
        BackupActiveSeriesPointer::Absent {} => {
            let id: BackupSeriesId =
                arkret_identifiers::new_prefixed_uuid7("ak:backup_series:").parse()?;
            let record = UnsignedKeyBackupActiveSeries::new(
                member.actor.clone(),
                BackupKind::SecretStorage,
                id.clone(),
                1,
                vec![],
                first.authority_commit_id,
                arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now()),
                member.method.clone(),
                ControllerBackupTrustAnchor {
                    authorize_event_id: member.authorize_event_id.clone(),
                    generation_ref: generation,
                },
            )?;
            let sig = member.key.sign(&record.signing_payload_bytes()?);
            let record = record.attach_signature(
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    sig.to_bytes(),
                ))
                .map_err(anyhow::Error::msg)?,
            )?;
            let event = private_event(
                member,
                &first.control_realm_id,
                EventKind::KeyBackupActiveSeries,
                serde_json::to_value(record)?,
            );
            if stage_first {
                return Ok((id, 0, None, Some(event)));
            }
            select(member, &event).await?;
            id
        }
    };
    query.series_id = Some(selected.clone());
    let mut next = 0;
    let mut tail = None;
    loop {
        let page = http.list_key_backups(&query).await?;
        ensure!(
            page.active_series.account_id == member.account
                && page.active_series.control_realm_id == first.control_realm_id
                && page.active_series.secret_storage.series_id() == Some(&selected)
        );
        for item in page.backups {
            ensure!(
                item.actor_id == member.actor
                    && item.series_id == selected
                    && item.series_sequence == next
            );
            next = next.checked_add(1).context("series sequence exhausted")?;
            tail = Some(item);
        }
        if !page.has_more {
            break;
        }
        query.cursor = Some(
            page.next_cursor
                .context("series page lacks its continuation")?,
        );
    }
    let predecessor = if let Some(item) = tail {
        let package = read_active_package(member, &item.backup_id).await?;
        ensure!(
            package.actor_id == member.actor
                && package.series_id == selected
                && package.series_sequence == item.series_sequence
                && package.ciphertext_digest == item.ciphertext_digest
        );
        let digest = arkret_canonical::sha256_digest(package.signing_payload_bytes()?).parse()?;
        Some((package.backup_id, digest))
    } else {
        None
    };
    Ok((selected, next, predecessor, None))
}

pub(in crate::conformance::recovery_transaction_faults::native::inventory) async fn read_active_package(
    member: &Member,
    id: &BackupId,
) -> Result<KeyBackup> {
    let http = member.client.sdk();
    let challenge = http
        .issue_key_backup_unlock_challenge(
            id,
            &KeysBackupsIssueUnlockChallengeRequestBody {
                request_id: arkret_wire::Base64UrlString::new(
                    arkret_crypto::content_history::fresh_content_key_salt()?,
                )
                .map_err(anyhow::Error::msg)?,
                content_history: None,
                subject_actor_id: None,
                custody_authorization_ref: None,
            },
        )
        .await
        .context("current replacement requests its own sealed backup")?;
    let proof =
        challenge.sign_unlock_proof_at(member.method.clone(), chrono::Utc::now(), |bytes| {
            Ok(member.key.sign(bytes).to_bytes().to_vec())
        })?;
    let packet = http
        .unlock_key_backup(id, &KeysBackupsUnlockRequestBody { proof })
        .await?;
    ensure!(&packet.backup_id == id && packet.actor_id == member.actor);
    Ok(packet)
}
