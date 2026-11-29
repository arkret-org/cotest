//! Verify the home backup against the governor's accepted recovery result.
use super::*;
use crate::harness::ArkretServer;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    member: &Member,
    other: &Member,
    governor: &ArkretServer,
    established: &mut arkret::ArkretMlsGroup,
    group: &mut arkret::ArkretMlsGroup,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
    removed: &CommittedEventFullView,
    old_message: &arkret_wire::Event,
    home_db: &str,
    governor_db: &str,
    authority: &recovery::RecoveryAuthority,
    generation: u64,
) -> Result<()> {
    let text = arkret::ContentBlock::text("other member during replacement root confirmation");
    let original = other
        .client
        .author_event(
            removed.event.realm_id.as_str(),
            EventKind::MessageCreate.as_str(),
            json!({"strand_id": old_message.payload.get("strand_id").context("old message strand")?,
                   "track_name":"discussion", "content":text}),
        )
        .await?;
    let (before, encrypted) = crate::harness::content::seal_device_message(
        &other.client,
        established,
        &removed.event.event_id,
        original,
    )
    .await
    .context("other member sealing an epoch-3 message")?;
    let response = other
        .client
        .post("/_arkret/self/events")
        .canonical_json(&arkret_wire::EventAdmissionSubmission::new(before.clone()))?
        .send()
        .await?;
    let status = response.status();
    let body: Value = response.json().await?;
    let reason = if status.is_success() {
        body["reason_code"].as_str().map(str::to_owned)
    } else {
        Some(
            serde_json::from_value::<arkret_wire::Problem>(body.clone())?
                .code()
                .to_owned(),
        )
    };
    ensure!(
        reason.as_deref() == Some("epoch_update_required"),
        "other member expected recovery fence, got {status} {body}"
    );
    let denied_id = before.event_id.to_string();
    let accepted_count: i64 = query(governor_db, move |db| {
        Ok(db.query_one("SELECT count(*) FROM realm_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1", &[&denied_id])?.try_get(0)?)
    }).await?;
    ensure!(accepted_count == 0);
    let policy: RecoveryPolicy =
        serde_json::from_value(authority.policy_event.payload["value"].clone())?;
    let keys =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&authority.seed, 0)?;
    let recipient = policy
        .methods
        .iter()
        .filter_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .find(|key| key.backup_hpke.public_key_multibase == keys.backup_hpke_public_key_multikey)
        .context("accepted policy lacks replacement backup recipient")?;
    let (root, backup) = super::super::rekey::put_and_open_root(
        member,
        group,
        &entry.genesis_event_ref,
        &inventory.pcr_cut,
        removed,
        generation,
        home_db,
        recipient.backup_hpke.key_agreement_ref.as_str(),
        &RecoveryPolicyRef {
            policy_id: policy.policy_id.clone(),
            policy_version: policy.version,
        },
        &keys.backup_hpke_public_key,
        &keys.backup_hpke_serialized_private_key,
    )
    .await?;
    ensure!(
        encrypted.epoch == root.root_context.epoch
            && root.root_context.group_state_ref == removed.event.event_id
            && root.root_context.effective_scope == entry.effective_scope
            && root.root_ref
                == encrypted
                    .pre_encryption_header
                    .material
                    .content_context
                    .root_ref,
        "independent MLS members derived different roots or group coordinates"
    );
    let winner = removed.event.event_id.to_string();
    let terminal: Option<Value> = query(governor_db, move |db| {
            Ok(db.query_one("SELECT scope_cleanup FROM content_recovery_group_commits WHERE step='remove' AND event_ref=$1", &[&winner])?.try_get(0)?)
        }).await?;
    eprintln!(
        "member refusal={reason:?}, home backup={}, root={}, governed Remove={}, terminal={terminal:?}",
        backup.backup_id, root.root_ref, removed.commit.commit_id
    );
    let terminal = terminal.context("home accepted and reopened the new epoch root but the governor has no confirmation for its winning Remove")?;
    let cleanup: ContentScopeCleanup = serde_json::from_value(terminal)?;
    let ContentScopeCleanup::Rekeyed {
        effective_scope,
        genesis_event_ref,
        winning_commit,
        remaining_old_leaf_count,
        root_refs,
        backup_refs,
    } = cleanup
    else {
        anyhow::bail!("governor did not confirm a rekey")
    };
    ensure!(
        effective_scope == entry.effective_scope
            && genesis_event_ref == entry.genesis_event_ref
            && winning_commit.commit_id == removed.commit.commit_id
            && winning_commit.event_id == removed.event.event_id
            && winning_commit.stream_ref == removed.commit.stream_ref
            && winning_commit.stream_position == removed.commit.stream_position
            && remaining_old_leaf_count == 0
            && root_refs == [root.root_ref]
            && backup_refs == [backup.backup_id]
    );

    let plaintext =
        arkret::ContentBlock::text("the remaining member can send after root confirmation");
    let original = other
        .client
        .author_event(
            removed.event.realm_id.as_str(),
            EventKind::MessageCreate.as_str(),
            json!({"strand_id":old_message.payload.get("strand_id").context("old message strand")?,
               "track_name":"discussion","content":plaintext}),
        )
        .await?;
    let (message, _) = crate::harness::content::seal_device_message(
        &other.client,
        established,
        &removed.event.event_id,
        original,
    )
    .await?;
    let commit = human::submit_and_expect_commit(
        &other.client,
        &other.account,
        other.device.as_str(),
        &message,
    )
    .await?;
    human::ensure_commit_signed_by(&commit, governor)?;
    let received = accepted_full_view(&member.client, &message.event_id).await?;
    ensure!(received.commit == commit && received.event == message);
    verify_original(&received, other)?;
    let envelope: arkret::EncryptedEnvelope =
        serde_json::from_value(received.event.payload["encrypted_content"].clone())?;
    let material = crate::harness::content::original_material(
        &member.client,
        group,
        &received.event,
        &envelope,
    )
    .await?;
    let domain = arkret::mls_basic_credential_identity(received.event.actual_signer())?;
    let header = envelope.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        received.event.scope_ref.clone(),
        received.event.kind.as_str(),
        std::str::from_utf8(&domain)?,
        None,
        material,
    )?;
    let ciphertext = arkret::encrypted_envelope_to_payload_with_verified_header(&envelope, header)?;
    ensure!(
        group.decrypt_payload(&ciphertext)? == arkret_canonical::canonical_json_bytes(&plaintext)?
    );
    Ok(())
}
