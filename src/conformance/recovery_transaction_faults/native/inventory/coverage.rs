//! PCR coverage from first-party scans, compared with the original admission rows.
use arkret_event_draft::{EventPayloadExt as _, PcrContentCoverage};
use arkret_models_collaboration::events_payloads::ActorProfileUpdatePayload;
use arkret_wire::{CommittedEventView, StreamScanDirection, StreamScanRequestBody};

use super::*;

pub(in super::super) async fn extend(material: &Material) -> Result<()> {
    let create = &material.profile;
    let mut profile = create.as_profile_create()?.materialize(create)?;
    for ordinal in 0..256 {
        let mut patch = arkret_wire::Patch::new();
        patch.insert("display_name", format!("Recovery coverage {ordinal}"))?;
        let update = ActorProfileUpdatePayload {
            expected_commit_id: None,
            actor_profile_id: arkret_wire::ActorProfileId::from_event_id(&create.event_id),
            expected_state_digest: Some(ActorProfileUpdatePayload::state_digest(&profile)?),
            patch,
        };
        let event = private_event(
            &material.owner,
            &create.realm_id,
            EventKind::ProfileUpdate,
            serde_json::to_value(&update)?,
        );
        let response = expect_json(material.owner.client.post("/_arkret/self/account/profile")
            .canonical_json(&json!({"profile_event": arkret_wire::EventAdmissionSubmission::new(event.clone())}))?,
            reqwest::StatusCode::OK).await.with_context(|| format!("accepted profile update {ordinal}"))?;
        let commit: arkret_wire::RealmCommit = serde_json::from_value(response["commit"].clone())?;
        commit.validate_content_address()?;
        ensure!(commit.event_ref == event.event_id);
        profile = update.apply(&event, &profile)?;
    }
    Ok(())
}

pub(in super::super) async fn verify(
    client: &TestActorClient,
    completion: &RecoveryTransactionCompletion,
    material: &Material,
    database: &str,
) -> Result<Value> {
    let cut = &completion
        .completion_attestation
        .device_authorization_event_ref;
    let realm = &material.profile.realm_id;
    let mut inventory = PcrContentCoverage::new(realm.event_id(), cut.clone())?;
    let sdk = client.sdk();
    let mut after = None;
    let mut updates = 0;
    while after != Some(cut.stream_position) {
        let next = after.map_or(0, |p| p + 1);
        let req = StreamScanRequestBody {
            realm_id: realm.clone(),
            stream_ref: cut.stream_ref.clone(),
            direction: StreamScanDirection::After(after),
            limit: (cut.stream_position - next + 1).min(64) as u16,
        };
        let page = sdk.scan_commit_stream(&req).await?;
        page.validate_for_request(&req)?;
        ensure!(
            !page.committed_events.is_empty(),
            "scan ended before signed replacement cut"
        );
        for row in &page.committed_events {
            let CommittedEventView::Full(original) = row else {
                anyhow::bail!("private original withheld")
            };
            if original.event.kind == EventKind::ProfileUpdate {
                verify_original(original, &material.owner)?;
                updates += 1;
            }
            inventory.append(original)?;
            after = Some(original.commit.stream_position);
        }
    }
    let pages = inventory.finish()?;
    let source = sdk
        .own_station_result_client()?
        .context("replacement lacks a bound issuer session")?;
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
    let device = &client
        .principal
        .as_ref()
        .context("accepted replacement device")?
        .device_id;
    let coverage = pcr
        .replacement_coverage(device, &cut.event_id)
        .await?
        .context("prepared replacement coverage")?;
    ensure!(
        coverage.pages == pages,
        "client historical signatures and independently accepted cut differ from the native originals"
    );
    verify_root_packet(
        client,
        &pcr,
        &coverage,
        material,
        &material.packet,
        &material.recovery_words,
        Some(database),
    )
    .await?;
    ensure!(
        updates == 256
            && pages.len() == 2
            && pages[0].entries.len() == 256
            && pages[1].previous_page_digest.as_ref() == Some(&pages[0].page_digest)
    );
    let db_realm = realm.to_string();
    let position = i64::try_from(cut.stream_position)?;
    let stored: Vec<ContentCoverageEntry> = query(database, move |db| {
        let rows = db.query("SELECT o.coverage FROM content_originals o WHERE o.retain_full_history AND o.coverage->'source'->'stream_ref'->>'realm_id'=$1 AND (o.coverage->'source'->>'stream_position')::bigint <= $2 ORDER BY (o.coverage->'source'->>'stream_position')::bigint",
            &[&db_realm,&position])?;
        Ok(rows.into_iter().map(|r| serde_json::from_value(r.get::<_, Value>(0))).collect::<serde_json::Result<Vec<_>>>()?)
    }).await?;
    ensure!(
        pages
            .iter()
            .flat_map(|page| &page.entries)
            .eq(stored.iter()),
        "stored acceptance coverage differs from the original authenticated prefix ({} stored, {} scanned)",
        stored.len(),
        position + 1
    );
    ensure!(
        pages[0].backup_refs == vec![material.packet.backup_id.clone()]
            && pages[1].backup_refs.is_empty()
    );
    eprintln!(
        "PCR coverage: checked_updates={updates} entries={} page_sizes=256,{} head={}",
        stored.len(),
        pages[1].entries.len(),
        pages[1].page_digest
    );
    Ok(
        json!({"pages":pages.len(),"entries":stored.len(),"head":pages[1].page_digest,"cut":cut,"original_updates":updates}),
    )
}

pub(super) async fn verify_history_download(
    client: &TestActorClient,
    pcr: &garth::own_station_results::OwnStationHumanPcrGenesis,
    coverage: &garth::own_station_results::HumanPcrCoverage,
    material: &Material,
) -> Result<()> {
    verify_root_packet(
        client,
        pcr,
        coverage,
        material,
        &material.packet,
        &material.recovery_words,
        None,
    )
    .await
}

pub(super) async fn verify_root_packet(
    client: &TestActorClient,
    pcr: &garth::own_station_results::OwnStationHumanPcrGenesis,
    coverage: &garth::own_station_results::HumanPcrCoverage,
    material: &Material,
    packet: &KeyBackup,
    words: &str,
    fault_database: Option<&str>,
) -> Result<()> {
    use garth::mls::content_roots::ContentRootVault;
    use garth::own_station_results::PcrHistoryBackupReader;
    let device = client
        .principal
        .as_ref()
        .context("missing recovered holder")?;
    let sdk = client.sdk();
    let listed = sdk.list_key_backups(&Default::default()).await?;
    let summary = listed
        .backups
        .iter()
        .find(|m| m.backup_id == packet.backup_id)
        .context("registered root metadata")?;
    let policy_ref = packet
        .recovery_policy_ref
        .as_ref()
        .context("registered recovery policy")?;
    let policy = pcr.read_root_policy(coverage, policy_ref).await?;
    let original = pcr.read_original(&material.profile.event_id).await?;
    let signed = |bytes: &[u8]| Ok(device.device_signing_key.sign(bytes).to_bytes().to_vec());
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: device
            .device_signing_key
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let dir = tempfile::tempdir()?;
    let mut master = [0u8; 32];
    getrandom::fill(&mut master).map_err(|e| anyhow::anyhow!("client keystore entropy: {e}"))?;
    let open = || -> Result<_> {
        Ok(garth::SdkKeyStoreSecureAdapter::new(
            arkret_keystore::EncryptedFileKeyStore::new(
                dir.path().join("recovered"),
                "pcr-history",
                master,
            )?,
        ))
    };
    let audience = sdk.base_url().origin().ascii_serialization();
    let roots = std::slice::from_ref(&material.root.root_ref);
    for resumed in [false, true] {
        let store = open()?;
        let context = PcrHistoryBackupReader {
            device: &device.device_id,
            audience: &audience,
            store: &store,
            signing_key: &public,
            sign_raw: &signed,
            now: &chrono::Utc::now,
        };
        let actor = &material.owner.actor;
        let endpoint = arkret_wire::MlsWelcomeRecipientEndpoint::Device {
            device_id: device.device_id.clone(),
        };
        let vault = ContentRootVault::new(&store, actor, &endpoint);
        ensure!(vault.root(&material.root.root_ref).await?.is_some() == resumed);
        let keys = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
            words, "", 0,
        )?;
        if !resumed && let Some(database) = fault_database {
            // In this run-owned Station lose exactly one stored ciphertext,
            // preserving its accepted address, source, signatures and metadata.
            let valid = packet.ciphertext.as_str();
            let mut bytes = arkret_canonical::base64url_decode(valid)?;
            let first_byte = bytes.first_mut().context("empty root ciphertext")?;
            *first_byte ^= 1;
            let corrupt = arkret_canonical::base64url_encode(bytes);
            swap_test_ciphertext(database, packet.backup_id.as_str(), valid, &corrupt).await?;
            let rejected = match original
                .download_content_root_backup(summary, roots, &context)
                .await
            {
                Err(_) => true,
                Ok(block) => original
                    .import_content_root_backup(
                        &block,
                        &policy,
                        &keys.backup_hpke_serialized_private_key,
                        &device.device_id,
                        roots,
                        &store,
                    )
                    .await
                    .is_err(),
            };
            swap_test_ciphertext(database, packet.backup_id.as_str(), &corrupt, valid).await?;
            ensure!(rejected, "recovery accepted a corrupt root block");
            ensure!(
                vault.root(&material.root.root_ref).await?.is_none(),
                "corrupt block advanced local recovery"
            );
        }
        let block = original
            .download_content_root_backup(summary, roots, &context)
            .await?;
        ensure!(block == *packet);
        if !resumed {
            let refused = original
                .import_content_root_backup(
                    &block,
                    &policy,
                    &material.owner.key.to_bytes(),
                    &device.device_id,
                    roots,
                    &store,
                )
                .await;
            ensure!(
                refused.is_err(),
                "the old daily Device key opened a recovery packet"
            );
            ensure!(
                vault.root(&material.root.root_ref).await?.is_none(),
                "a failed open marked the historical root as recovered"
            );
        }
        ensure!(
            original
                .import_content_root_backup(
                    &block,
                    &policy,
                    &keys.backup_hpke_serialized_private_key,
                    &device.device_id,
                    roots,
                    &store
                )
                .await?
                == roots
        );
        ensure!(vault.root(&material.root.root_ref).await?.as_ref() == Some(&material.root));
        for other in packet
            .contents
            .iter()
            .filter_map(|item| item.root_ref.as_ref())
            .filter(|r| *r != &material.root.root_ref)
        {
            ensure!(
                vault.root(other).await?.is_none(),
                "unselected root became locally available"
            );
        }
    }
    Ok(())
}

/// Only the ciphertext changes. Compare-and-swap prevents restoring over a
/// different write and the integration database belongs to this scenario.
async fn swap_test_ciphertext(database: &str, id: &str, before: &str, after: &str) -> Result<()> {
    let (database, id, before, after) = (
        database.to_owned(),
        id.to_owned(),
        before.to_owned(),
        after.to_owned(),
    );
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let changed = db.execute(
            "UPDATE key_backups
             SET payload = jsonb_set(payload, '{ciphertext}', to_jsonb($3::text), false)
             WHERE payload->>'backup_id' = $1 AND payload->>'ciphertext' = $2",
            &[&id, &before, &after],
        )?;
        ensure!(
            changed == 1,
            "root fault did not match exactly one stored packet"
        );
        Ok(())
    })
    .await?
}
