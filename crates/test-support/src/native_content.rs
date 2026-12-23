//! Live fixture content preparation. Only authenticated native sources and
//! required Root backup PUTs qualify the material returned here.

use anyhow::{Context as _, Result, ensure};
use arkret::{ArkretMlsGroup, Event, EventId, EventPayloadExt as _};
use arkret_models_crypto::*;
use ed25519_dalek::Signer as _;

mod recovery_policy;
pub use recovery_policy::{
    RecoveryRecipientRefs, approved_recovery_policy_submission, controller_recovery_recipient,
    recovery_recipient_refs,
};
mod device;
pub use device::{registered_device_client, seal_device_message};

pub async fn root_context(
    http: &arkret_http_client::Client,
    group: &ArkretMlsGroup,
    reference: &EventId,
) -> Result<ContentRootContext> {
    let source = http
        .own_station_result_client()?
        .context("native content source required")?;
    source.check_session()?;
    let response = source.committed_event_get(reference).await?;
    let arkret::CommittedEventView::Full(current) = response.value()? else {
        anyhow::bail!("content group original withheld");
    };
    group.verify_installed_historical_base(current, reference)?;
    if let arkret::ScopeRef::Realm { realm_id } = group.scope()
        && let Ok(creation) = source.committed_event_get(&realm_id.event_id()).await
    {
        let arkret::CommittedEventView::Full(create) = creation.value()? else {
            anyhow::bail!("Sidecar creation original withheld");
        };
        create.validate_shape()?;
        if create.event.is_sidecar_genesis() {
            ensure!(
                create.event.event_id == realm_id.event_id()
                    && create.commit.stream_ref.scope_ref() == *group.scope()
                    && create.commit.stream_position == 0,
                "wrong Sidecar creation"
            );
            let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
                effective_scope: group.scope().clone(),
                target_commit_event_ref: reference.clone(),
                target_epoch: group.epoch(),
                caller_actor_id: group.local_content_endpoint()?.actor_id,
                cursor: None,
            };
            let mut page_request = request.clone();
            let mut pages = Vec::new();
            loop {
                let page = http.self_mls_roster_authority(&page_request).await?;
                let next = page.roster.next_cursor.clone();
                pages.push(page);
                if next.is_none() {
                    break;
                }
                ensure!(
                    pages.len() < pages[0].roster.manifest.page_count as usize,
                    "roster pagination exceeded its signed count"
                );
                page_request.cursor = next;
            }
            let context = arkret::verified_sidecar_root_context(
                &pages,
                &request,
                group.group_ciphersuite_canonical_id()?,
                &create.event,
            )?;
            source.check_session()?;
            return Ok(context);
        }
    }
    let mut original = current.event.clone();
    let mut seen = std::collections::BTreeSet::new();
    let genesis = loop {
        ensure!(
            seen.insert(original.event_id.clone()) && original.scope_ref == *group.scope(),
            "content lineage cycles or changes scope"
        );
        if original.kind == arkret::EventKind::MlsGenesis {
            break original.event_id;
        }
        ensure!(
            original.kind == arkret::EventKind::MlsCommit,
            "content lineage is not MLS"
        );
        let payload: MlsCommitPayload =
            serde_json::from_value(serde_json::to_value(&original.payload)?)?;
        let previous = match source
            .committed_event_get(payload.base_group_state_ref())
            .await
        {
            Ok(read) => read,
            Err(arkret_http_client::Error::Api { status: 404, .. }) => {
                return shared_root_context(&source, group, reference).await;
            }
            Err(error) => return Err(error.into()),
        };
        let arkret::CommittedEventView::Full(previous) = previous.value()? else {
            return shared_root_context(&source, group, reference).await;
        };
        original = previous.event.clone();
    };
    let realm = group.scope().require_realm_id()?;
    let create_ref = EventId::from_digest(
        realm.digest_suite_code().digest_suite(),
        realm.digest_bytes(),
    );
    let create = match source.committed_event_get(&create_ref).await {
        Ok(read) => read,
        Err(arkret_http_client::Error::Api { status: 404, .. }) => {
            return shared_root_context(&source, group, reference).await;
        }
        Err(error) => return Err(error.into()),
    };
    let arkret::CommittedEventView::Full(create) = create.value()? else {
        return shared_root_context(&source, group, reference).await;
    };
    let strategy = create.event.as_realm_create()?;
    let context = ContentRootContext {
        effective_scope: group.scope().clone(),
        genesis_event_ref: genesis,
        epoch: group.epoch(),
        group_state_ref: reference.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id()?.to_owned(),
        encryption_backup_strategy: strategy.object.initial_encryption_backup_strategy,
        backup_strategy_ref: create.event.event_id.clone(),
    };
    context.validate()?;
    source.check_session()?;
    Ok(context)
}

/// Resolve public coordinates for a member whose business read floor is
/// later than the MLS Genesis or Realm creation. The caller has verified the
/// exact installed epoch against its accepted original before entering here.
async fn shared_root_context(
    source: &arkret_http_client::own_station_results::OwnStationStateClient,
    group: &ArkretMlsGroup,
    reference: &EventId,
) -> Result<ContentRootContext> {
    let scope = group.scope();
    let realm = scope.require_realm_id()?;
    let snapshot = source
        .snapshot_head(&arkret_wire::StreamRef::from_scope(scope, None)?)
        .await
        .context("read the member's accepted Realm state")?;
    let current: arkret_wire::MlsGroupValue = snapshot
        .value()?
        .current_state_entries
        .iter()
        .find_map(|entry| match entry {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::MlsGroup { scope_ref },
                value,
                ..
            } if scope_ref == scope => Some(serde_json::from_value(value.clone())),
            _ => None,
        })
        .context("accepted MLS group for a member without the prejoin prefix")??;
    ensure!(
        current.effective_scope == *scope
            && current.epoch >= group.epoch()
            && (current.epoch != group.epoch()
                || current.current_mls_commit_event_ref == *reference),
        "accepted MLS current differs from the installed scope or epoch"
    );
    let http = source.http_client()?;
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(anyhow::Error::msg)?;
    let request = arkret_wire::RealmAuthorityBundleRequestBody {
        realm_id: realm.clone(),
        nonce: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(nonce))
            .map_err(anyhow::Error::msg)?,
    };
    let bundle = garth::AuthorityClient::new(http.clone())
        .resolve_authority(&request)
        .await
        .context("read the public Realm creation proof")?;
    let keys = garth::fetch_historical_station_key_directory(&http, &bundle, None, None).await?;
    let freshness = arkret_identity::RealmAuthorityFreshness::new(
        arkret_canonical::Timestamp::now(),
        request.nonce,
    );
    let authority = arkret_identity::verify_realm_authority_bundle(&bundle, &freshness, &keys)?;
    ensure!(
        authority.realm_id() == realm
            && matches!(
                arkret::GenesisGovernance::from_genesis(&bundle.genesis_event)?,
                arkret::GenesisGovernance::Collaboration
                    | arkret::GenesisGovernance::DirectConversation(_)
            ),
        "content strategy proof is for another Realm or purpose"
    );
    let context = ContentRootContext {
        effective_scope: scope.clone(),
        genesis_event_ref: current.genesis_event_ref,
        epoch: group.epoch(),
        group_state_ref: reference.clone(),
        cipher_suite: group.group_ciphersuite_canonical_id()?.to_owned(),
        encryption_backup_strategy: bundle
            .genesis_event
            .as_realm_create()?
            .object
            .initial_encryption_backup_strategy,
        backup_strategy_ref: bundle.genesis_event.event_id.clone(),
    };
    context.validate()?;
    source.check_session()?;
    Ok(context)
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FrozenContent {
    intent_digest: String,
    material: EventContentMaterial,
    backup: Option<KeyBackup>,
}

#[allow(clippy::too_many_arguments)]
pub async fn prepare(
    http: &arkret_http_client::Client,
    directory: &std::path::Path,
    group: &ArkretMlsGroup,
    event: &Event,
    reference: &EventId,
    path: &str,
    content_type: &str,
    plaintext: &[u8],
    author: arkret::crypto::content_history::ContentRootBackupAuthor,
    policy: RecoveryPolicyRef,
    recipient: String,
    public: &[u8],
    signer: &ed25519_dalek::SigningKey,
) -> Result<EventContentMaterial> {
    use std::io::Write as _;
    let source = http
        .own_station_result_client()?
        .context("native content source required")?;
    source.check_session()?;
    ensure!(
        path.starts_with('/') && event.actual_signer() == group.local_actor_id(),
        "content intent differs from actual endpoint"
    );
    ensure!(
        event.actual_signer().as_account_id() == Some(source.session()?.account_id()),
        "content author differs from the authenticated native Account"
    );
    let context = root_context(http, group, reference).await?;
    let root = group.export_content_root(&context)?;
    let root_ref = arkret::crypto::content_history::content_root_ref(&root, &context)?;
    let producer = group.local_content_endpoint()?;
    let outer = EventContentMaterial::outer_event_for(event)?;
    // Ordinary Agent messages have no cold backup. Only the separate
    // Sidecar publication path can deposit into the controller's series.
    let agent = match (&author, &producer.endpoint) {
        (
            arkret::crypto::content_history::ContentRootBackupAuthor::Agent {
                verification_method,
                authorization_event_ref,
            },
            arkret::EndpointId::AgentRuntime {
                verification_method: installed,
            },
        ) => {
            ensure!(
                verification_method == installed
                    && authorization_event_ref == &producer.authorization_event_ref
                    && producer.actor_id == event.actor_id
                    && event.executed_by.is_none(),
                "ordinary Agent producer changed"
            );
            ensure!(
                shared_root_context(&source, group, reference).await? == context,
                "ordinary Agent needs a verified Collaboration or Direct root"
            );
            true
        }
        (
            arkret::crypto::content_history::ContentRootBackupAuthor::Device { .. },
            arkret::EndpointId::Device { .. },
        ) => false,
        _ => anyhow::bail!("backup author differs from the installed endpoint"),
    };
    let operation = arkret_canonical::canonical_sha256(&(
        &outer,
        arkret_canonical::canonical_sha256(&event.payload)?,
        path,
        content_type,
        &root_ref,
        &producer,
        arkret_canonical::sha256_digest(plaintext),
        (!agent).then_some((&policy, &recipient, public)),
    ))?;
    std::fs::create_dir_all(directory)?;
    let file_path = directory.join(format!("{operation}.json"));
    let mut frozen: FrozenContent = if file_path.exists() {
        let metadata = std::fs::symlink_metadata(&file_path)?;
        ensure!(
            metadata.is_file() && !metadata.file_type().is_symlink(),
            "frozen native content must be a regular fixture file"
        );
        serde_json::from_slice(&std::fs::read(&file_path)?)?
    } else {
        let backup = if agent {
            None
        } else {
            let entry = ContentRootBackupEntry {
                item_kind: ContentRootItemKind::ContentEpochRoot,
                secret_id: format!("root_{}", root_ref.as_str().trim_start_matches("sha256:")),
                root_context: context.clone(),
                root_ref: root_ref.clone(),
                root_base64url: root.clone(),
            };
            let backup_id = garth::mls::backup_series::fresh_backup_id()?;
            let series_id = arkret::BackupSeriesId::new(backup_id.as_str().replacen(
                "ak:backup:",
                "ak:backup_series:",
                1,
            ))?;
            Some(
                arkret::crypto::content_history::ContentRootBackupDraft {
                    backup_id,
                    actor_id: event.actor_id.clone(),
                    created_at: arkret::canonical::normalize_timestamp_canonical(
                        arkret_canonical::Timestamp::now(),
                    ),
                    expires_at: None,
                    author,
                    recipient_key_ref: recipient,
                    recovery_policy_ref: policy,
                    domain_separation: KeyBackupDomainSeparation::default(),
                    series_id,
                    series_sequence: 0,
                    supersedes: None,
                }
                .seal(vec![entry], public, |bytes| {
                    Ok(signer.sign(bytes).to_bytes().to_vec())
                })?,
            )
        };
        let content_context = arkret_models_crypto::ContentKdfContext {
            root_ref: root_ref.clone(),
            purpose: ContentPurpose::EventBody,
            encryption_scheme: arkret::EncryptedPayloadScheme::EpochContentAead,
            encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
            producer: producer.clone(),
            content_key_salt: arkret::crypto::content_history::fresh_content_key_salt()?,
        }
        .resolve(context.clone())?;
        let key = arkret::crypto::content_history::derive_content_key(&root, &content_context)?;
        let material = EventContentMaterial {
            key_commitment: arkret::crypto::content_history::content_key_commitment(
                &content_context,
                &key,
            )?,
            content_context,
            outer_event: outer.clone(),
            protection: ContentProtection {
                root_refs: vec![root_ref.clone()],
                blob_refs: vec![],
                backup_refs: backup
                    .iter()
                    .map(|packet| packet.backup_id.clone())
                    .collect(),
            },
        };
        let frozen = FrozenContent {
            intent_digest: operation.clone(),
            material,
            backup,
        };
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&file_path)?;
        file.write_all(&arkret_canonical::canonical_json_bytes(&frozen)?)?;
        file.sync_all()?;
        #[cfg(unix)]
        std::fs::File::open(directory)?.sync_all()?;
        frozen
    };
    ensure!(
        frozen.intent_digest == operation
            && frozen.material.outer_event == outer
            && frozen.material.content_context.root_context == context
            && frozen.material.content_context.producer == producer
            && frozen.material.content_context.root_ref == root_ref,
        "frozen native content intent changed"
    );
    ensure!(
        frozen.material.protection.root_refs == [root_ref.clone()]
            && frozen.material.protection.blob_refs.is_empty(),
        "unexpected content protection references"
    );
    match (&frozen.backup, agent) {
        (None, true) => ensure!(
            frozen.material.protection.backup_refs.is_empty(),
            "ordinary Agent cannot publish backup references"
        ),
        (Some(backup), false) => ensure!(
            backup.actor_id == event.actor_id
                && frozen.material.protection.backup_refs == [backup.backup_id.clone()]
                && backup.contents.len() == 1
                && backup.contents[0].item_kind == SecretStorageItemKind::ContentEpochRoot
                && backup.contents[0].root_context.as_ref() == Some(&context)
                && backup.contents[0]
                    .root_ref
                    .as_ref()
                    .map(|reference| reference.as_str())
                    == Some(root_ref.as_str()),
            "frozen native Root backup differs from its complete protection references"
        ),
        _ => anyhow::bail!("frozen backup does not match the producer class"),
    }
    let key = arkret::crypto::content_history::derive_content_key(
        &root,
        &frozen.material.content_context,
    )?;
    ensure!(
        arkret::crypto::content_history::content_key_commitment(
            &frozen.material.content_context,
            &key
        )? == frozen.material.key_commitment,
        "frozen content key commitment changed"
    );
    source.check_session()?;
    if let Some(backup) = &frozen.backup {
        let result = http
            .put_key_backup(&backup.backup_id, backup, &operation)
            .await?;
        if result.backup_id == backup.backup_id {
            ensure!(
                result.ciphertext_digest == backup.ciphertext_digest,
                "native root PUT digest mismatch"
            );
        } else {
            ensure!(
                backup.backup_kind == arkret_models_crypto::BackupKind::ContentEpochRootDeposit
                    && matches!(
                        result.status,
                        arkret_models_crypto::KeyBackupPutStatus::Duplicate
                    ),
                "unexpected native root PUT identity"
            );
            frozen.material.protection.backup_refs = vec![result.backup_id];
        }
    }
    source.check_session()?;
    Ok(frozen.material)
}
