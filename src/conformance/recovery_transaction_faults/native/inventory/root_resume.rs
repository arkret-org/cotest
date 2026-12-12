//! One signed source, sixty-five independently admitted root objects, one recovered holder.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use garth::mls::content_roots::ContentRootVault;
use garth::own_station_results::PcrHistoryBackupReader;

use super::*;

pub(in super::super) async fn publish(material: &Material) -> Result<Vec<KeyBackup>> {
    let owner = &material.owner;
    let first = &material.packet;
    let mut packets = vec![first.clone()];
    let sdk = owner.client.sdk();
    // Only the first package is named by the original. Every further package
    // must be a signed substitute in the Account's active series.
    let basis = sdk
        .list_key_backups(&Default::default())
        .await?
        .active_series;
    ensure!(basis.control_realm_id == material.profile.require_realm_id()?);
    let generation = first
        .source_commit_ref
        .as_ref()
        .context("original root authority cut")?
        .device_generation_ref;
    super::recipient_rotation::select_series(owner, generation, &first.series_id, basis).await?;
    for sequence in 1..65 {
        let prior = packets.last().context("predecessor")?;
        let packet = ContentRootBackupDraft {
            backup_id: arkret_identifiers::new_prefixed_uuid7("ak:backup:").parse()?,
            actor_id: owner.actor.clone(),
            created_at: arkret_canonical::normalize_timestamp_canonical(chrono::Utc::now()),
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
            series_id: first.series_id.clone(),
            series_sequence: sequence,
            supersedes: Some((
                prior.backup_id.clone(),
                arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                    prior.signing_payload_bytes()?,
                ))?,
            )),
            custody: None,
        }
        .seal(
            vec![material.root.clone()],
            &material.recipient_public,
            |bytes| Ok(owner.key.sign(bytes).to_bytes().to_vec()),
        )?;
        let outcome = sdk
            .put_key_backup(
                &packet.backup_id,
                &packet,
                &format!("arkret-key-backup-{}", packet.backup_id),
            )
            .await
            .with_context(|| format!("native root block PUT {sequence}"))?;
        ensure!(
            outcome.backup_id == packet.backup_id
                && outcome.ciphertext_digest == packet.ciphertext_digest
        );
        packets.push(packet);
    }
    ensure!(
        packets
            .iter()
            .map(|p| &p.ciphertext_digest)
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
    packets: &[KeyBackup],
    range: std::ops::Range<usize>,
    directory: &Path,
    master: [u8; 32],
) -> Result<()> {
    let sdk = client.sdk();
    let source = sdk
        .own_station_result_client()?
        .context("issued replacement session")?;
    let principal = source
        .current_principal(&arkret_models_identity::CurrentPrincipalRequestBody {
            request_id: arkret_wire::RequestId::new_v7_at(
                chrono::Utc::now().timestamp_millis().try_into()?,
            ),
            account_id: material.owner.account.clone(),
        })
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
    let origin = pcr
        .read_content_history_original(&material.message.event_id)
        .await?;
    let mut query = arkret_models_crypto::KeyBackupsListQuery {
        series_id: Some(material.packet.series_id.clone()),
        limit: Some(16),
        ..Default::default()
    };
    let mut rows = BTreeMap::new();
    let mut seen = BTreeSet::new();
    loop {
        let page = sdk.list_key_backups(&query).await?;
        ensure!(
            page.active_series.account_id == material.owner.account
                && page.active_series.secret_storage.series_id()
                    == Some(&material.packet.series_id)
                && page.active_series.control_realm_id
                    == material.profile.require_realm_id().expect("Realm event")
        );
        for row in page.backups {
            ensure!(
                row.actor_id == material.owner.actor
                    && row.series_id == material.packet.series_id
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
        now: &chrono::Utc::now,
    };
    let roots = std::slice::from_ref(&material.root.root_ref);
    let endpoint = arkret_wire::EndpointId::Device {
        device_id: device.device_id.clone(),
    };
    let vault = ContentRootVault::new(&store, &material.owner.actor, &endpoint);
    ensure!(vault.root(&material.root.root_ref).await?.is_some() == (range.start != 0));
    for i in range {
        let expected = &packets[i];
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
