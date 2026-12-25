//! Resume reads across 65 independent epoch deposits after a device restart.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use garth::mls::content_roots::ContentRootVault;
use garth::own_station_results::PcrHistoryBackupReader;

use super::*;

pub(in super::super) struct Epoch {
    pub(in super::super) packet: KeyBackup,
    message_id: arkret_wire::EventId,
    root: ContentRootBackupEntry,
}

pub(in super::super) async fn publish(material: &Material) -> Result<Vec<Epoch>> {
    use crate::scenarios::mls_lifecycle_live as lifecycle;
    let owner = &material.owner;
    let first = &material.packet;
    let mut packets = vec![Epoch {
        packet: first.clone(),
        message_id: material.message.event_id.clone(),
        root: material.root.clone(),
    }];
    let sdk = owner.client.sdk();
    let mut group = arkret::ArkretMlsGroup::restore_from_state_record(&serde_json::from_slice(
        &material.old_group_state,
    )?)?;
    let scope = group.scope().clone();
    let realm = scope.require_realm_id()?;
    let strand = material.message.payload["strand_id"]
        .as_str()
        .context("original strand")?;
    for sequence in 1..65 {
        let current =
            crate::scenarios::agent_runtime_live::current_group(&owner.client, &scope).await?;
        let binding = arkret::MlsGovernanceBindingPayload::new(
            scope.clone(),
            Some(current.current_mls_commit_event_ref.clone()),
            current.epoch,
            current.epoch + 1,
            current.current_key_access_revision,
        )?;
        let prior_bindings = group.verified_leaf_bindings()?;
        let transition = group.self_update_commit_with_governance_binding(&binding)?;
        let (payload, public_material) = lifecycle::commit_payload_with_public_material(
            &group,
            current.current_mls_commit_event_ref.clone(),
            current.current_key_access_revision,
            &transition,
            binding,
        )?;
        let next = owner
            .client
            .author_event(
                realm.as_str(),
                EventKind::MlsCommit.as_str(),
                serde_json::to_value(payload)?,
            )
            .await?;
        let submission =
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
                arkret_wire::MlsCommitSubmission {
                    mls_group_state_material: Some(public_material.clone()),
                    approval_signatures: None,

                    recovery_source: None,
                    commit_event: next.clone(),
                    welcomes: Vec::new(),
                    idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
                },
            );
        expect_json(
            crate::scenarios::mls_lifecycle_live::self_submission_request(
                &owner.client,
                &submission,
            )?,
            reqwest::StatusCode::OK,
        )
        .await?;
        let next = lifecycle::accepted_full_view(&owner.client, &next.event_id).await?;
        group.install_accepted_commit(&next, &current)?;
        crate::scenarios::message_mls_cross_station_live::install_bindings_with_prior(
            &mut group,
            &[owner],
            &prior_bindings,
        )
        .await?;

        let context =
            crate::harness::content::root_context(&owner.client, &group, &next.event.event_id)
                .await?;
        let secret = group.export_content_root(&context)?;
        let root = ContentRootBackupEntry {
            item_kind: ContentRootItemKind::ContentEpochRoot,
            secret_key: format!("resume_{sequence}"),
            root_ref: arkret_crypto::content_history::content_root_ref(&secret, &context)?,
            root_context: context,
            root_base64url: secret,
        };
        let backup_id = garth::mls::backup_series::fresh_backup_id()?;
        let series_id = arkret_wire::BackupSeriesId::new(backup_id.as_str().replacen(
            "ak:backup:",
            "ak:backup_series:",
            1,
        ))?;
        let packet = ContentRootBackupDraft {
            backup_id,
            actor_id: owner.actor.clone(),
            created_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: None,
            author: ContentRootBackupAuthor::Device {
                binding: arkret_crypto::backup::KeyBackupAuthorizationBinding {
                    device_id: owner.device.clone(),
                    verification_method: owner.method.clone(),
                    signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                    device_authorize_event_id: owner.authorize_event_id.clone(),
                },
                source: first
                    .source_commit_ref
                    .clone()
                    .context("original root authority cut")?,
            },
            recipient_key_ref: first
                .encryption
                .recipient_key_ref
                .clone()
                .context("recipient")?,
            recovery_policy_ref: first.recovery_policy_ref.clone().context("root policy")?,
            domain_separation: first.domain_separation.clone(),
            series_id,
            series_sequence: 0,
            supersedes: None,
        }
        .seal(vec![root.clone()], &material.recipient_public, |bytes| {
            Ok(owner.key.sign(bytes).to_bytes().to_vec())
        })?;
        let outcome = sdk
            .put_key_backup(
                &packet.backup_id,
                &packet,
                packet
                    .backup_id
                    .as_str()
                    .strip_prefix("ak:backup:")
                    .context("backup UUID")?,
            )
            .await
            .with_context(|| format!("native root block PUT {sequence}"))?;
        ensure!(
            outcome.backup_id == packet.backup_id
                && outcome.ciphertext_digest == packet.ciphertext_digest
        );
        let (message, _) = publish_message(
            owner,
            (strand, &material.message_grant),
            group.local_content_endpoint()?,
            &root,
            &packet,
            ORIGINAL_MESSAGE,
            group.local_content_sender_domain()?,
        )
        .await?;
        packets.push(Epoch {
            packet,
            message_id: message.event_id,
            root,
        });
    }
    ensure!(
        packets
            .iter()
            .map(|p| &p.root.root_ref)
            .collect::<BTreeSet<_>>()
            .len()
            == 65
    );
    Ok(packets)
}

pub(in super::super) async fn restore(
    client: &TestActorClient,
    cut: &arkret_wire::EventId,
    material: &Material,
    packets: &[Epoch],
    range: std::ops::Range<usize>,
    directory: &Path,
    master: [u8; 32],
) -> Result<()> {
    let sdk = client.sdk();
    let source = sdk
        .own_station_result_client()?
        .context("issued replacement session")?;
    let principal = source
        .current_principal(&material.owner.account.clone())
        .await?;
    let pcr =
        garth::own_station_results::read_own_station_human_pcr_genesis(&source, principal).await?;
    let device = client.principal.as_ref().context("replacement device")?;
    let coverage = pcr
        .replacement_coverage(&device.device_id, cut)
        .await?
        .context("prepared inventory")?;
    let policy = pcr
        .read_root_policy(
            &coverage,
            material
                .packet
                .recovery_policy_ref
                .as_ref()
                .context("root policy")?,
        )
        .await?;
    let mut query = arkret_models_crypto::KeyBackupsListQuery {
        backup_kind: Some(BackupKind::ContentEpochRootDeposit),
        limit: Some(16),
        ..Default::default()
    };
    let mut rows = BTreeMap::new();
    let mut seen = BTreeSet::new();
    loop {
        let page = sdk.list_key_backups(&query).await?;
        ensure!(
            page.active_series.account_id == material.owner.account
                && page.active_series.control_realm_id
                    == material.profile.require_realm_id().expect("Realm event")
        );
        for row in page.backups {
            ensure!(
                row.actor_id == material.owner.actor
                    && row.backup_kind == BackupKind::ContentEpochRootDeposit
                    && rows.insert(row.backup_id.clone(), row).is_none()
            );
        }
        if !page.has_more {
            ensure!(page.next_cursor.is_none());
            break;
        }
        let cursor = page.next_cursor.context("missing catalog continuation")?;
        ensure!(seen.insert(cursor.to_string()));
        query.cursor = Some(cursor);
    }
    ensure!(rows.len() == 65 && seen.len() == 4);
    let store = garth::SdkKeyStoreSecureAdapter::new(arkret_keystore::EncryptedFileKeyStore::new(
        directory.join("replacement"),
        "root-resume",
        master,
    )?);
    let signed = |bytes: &[u8]| Ok(device.device_signing_key.sign(bytes).to_bytes().to_vec());
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: device
            .device_signing_key
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let audience = sdk.base_url().origin().ascii_serialization();
    let reader = PcrHistoryBackupReader {
        device: &device.device_id,
        audience: &audience,
        store: &store,
        signing_key: &public,
        sign_raw: &signed,
        now: &arkret_canonical::Timestamp::now,
    };
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: device.device_id.clone(),
    };
    let vault = ContentRootVault::new(&store, &material.owner.actor, &endpoint);
    ensure!(vault.root(&material.root.root_ref).await?.is_some() == (range.start != 0));
    for i in range {
        let expected = &packets[i].packet;
        let roots = std::slice::from_ref(&packets[i].root.root_ref);
        let origin = pcr
            .read_content_history_original(&packets[i].message_id)
            .await?;
        let packet = origin
            .download_content_root_backup(&rows[&expected.backup_id], roots, &reader)
            .await
            .with_context(|| format!("read original-bound root block {i}"))?;
        ensure!(packet == *expected);
        ensure!(
            origin
                .import_content_root_backup(
                    &packet,
                    &policy,
                    &material.recovery_keys()?.backup_hpke_serialized_private_key,
                    &device.device_id,
                    roots,
                    &store
                )
                .await?
                == roots
        );
    }
    ensure!(vault.root(&material.root.root_ref).await?.as_ref() == Some(&material.root));
    Ok(())
}
