//! A real registered Human, accepted business Realm MLS Genesis and sealed root.
use arkret_crypto::content_history::{ContentRootBackupAuthor, ContentRootBackupDraft};
use arkret_models_crypto::*;
use arkret_wire::{ActorId, EventKind, ScopeRef};

pub(super) mod checkpoint;
pub(super) mod coverage;
pub(super) mod federation;
pub(super) mod recipient_rotation;
mod rekey;
pub(super) mod root_resume;
pub(super) use rekey::run as rekey;

use super::*;
use crate::scenarios::mls_lifecycle_live::{ACTIVE_SUITE, Member, accepted_full_view};

pub(super) struct Material {
    event: arkret_wire::Event,
    profile: arkret_wire::Event,
    message: arkret_wire::Event,
    message_grant: String,
    header: EventContentPreEncryptionHeader,
    empty_group: arkret_wire::Event,
    leaf: arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority,
    root: ContentRootBackupEntry,
    packet: KeyBackup,
    owner: Member,
    recovery_words: zeroize::Zeroizing<String>,
    recipient_public: [u8; 32],
    old_group_state: zeroize::Zeroizing<Vec<u8>>,
}

impl Material {
    fn recovery_keys(&self) -> Result<arkret_crypto::identity_root::IdentityRecoveryKeyMaterial> {
        let keys = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
            &self.recovery_words,
            "",
            0,
        )?;
        ensure!(
            keys.backup_hpke_public_key == self.recipient_public,
            "recovery words do not match the published recipient"
        );
        Ok(keys)
    }
}

async fn upload(client: &TestActorClient, bytes: &[u8]) -> Result<Value> {
    let form = crate::scenarios::delivery_media::blob_upload_form(bytes, "image/png")?;
    Ok(expect_json(
        client
            .post("/_arkret/self/blobs/upload")
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .multipart(form),
        reqwest::StatusCode::OK,
    )
    .await?["blob_ref"]
        .clone())
}

fn private_event(
    owner: &Member,
    realm: &arkret_wire::RealmId,
    kind: EventKind,
    payload: Value,
) -> arkret_wire::Event {
    // Sign with the actual Device retained by the original or replacement Member.
    crate::harness::event_envelope_with_signing_identity(
        &owner.client.actor,
        realm.as_str(),
        kind.as_str(),
        payload,
        owner.key.to_bytes(),
        &owner.method,
        Some(&owner.account.station_id),
    )
}

pub(crate) async fn activate(
    owner: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<(
    arkret::ArkretMlsGroup,
    arkret_wire::Event,
    arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority,
    arkret_wire::CommittedEventFullView,
)> {
    let client = &owner.client;
    let account = &owner.account;
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let binding = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut group = owner
        .mls_identity()
        .await?
        .create_group_with_governance_binding(&scope, &binding)?;
    let leaf = crate::scenarios::cross_station_mls_welcome::genesis_creator_leaf_authority(
        &mut group, owner,
    )?;
    let (info, tree) = group.public_group_state_bytes()?;
    let public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let payload = json!({
        "cipher_suite":ACTIVE_SUITE, "group_info_ref":arkret_wire::BlobRef::from_bytes(&info),
        "ratchet_tree_ref":arkret_wire::BlobRef::from_bytes(&tree), "governance_binding":binding,
        "creator_leaf_authority":leaf,
    });
    let event = client
        .author_event(realm.as_str(), EventKind::MlsGenesis.as_str(), payload)
        .await?;
    crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
        client,
        account,
        owner.device.as_str(),
        &event,
        &public,
    )
    .await?;
    let accepted = accepted_full_view(client, &event.event_id).await?;
    ensure!(accepted.event == event);
    Ok((group, event, leaf, accepted))
}

const ORIGINAL_MESSAGE: &str = "Recovery inventory";
// One actual, unencrypted 1x1 PNG; the native avatar gate checks public image metadata.
const PROFILE_AVATAR: &[u8] = &[
    137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 4, 0,
    0, 0, 181, 28, 12, 2, 0, 0, 0, 11, 73, 68, 65, 84, 120, 218, 99, 252, 255, 31, 0, 3, 3, 2, 0,
    239, 164, 14, 74, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
];

async fn publish_profile(
    owner: &Member,
    realm: &arkret_wire::RealmId,
    include_avatar: bool,
) -> Result<(arkret_wire::Event, arkret_wire::StreamCommit)> {
    let mut object = json!({"principal_id":owner.account.principal_id,"actor_kind":"user","display_name":"Inventory recovery"});
    if include_avatar {
        object["avatar_blob_ref"] = upload(&owner.client, PROFILE_AVATAR).await?;
    }
    let event = private_event(
        owner,
        realm,
        EventKind::ActorProfileCreate,
        json!({"object":object}),
    );
    let commit = submit_original(owner, &event).await?;
    Ok((event, commit))
}

async fn submit_original(
    owner: &Member,
    event: &arkret_wire::Event,
) -> Result<arkret_wire::StreamCommit> {
    let submission = arkret_wire::EventAdmissionSubmission::new(event.clone());
    let accepted = expect_json(
        owner
            .client
            .post("/_arkret/self/events")
            .canonical_json(&submission)?,
        reqwest::StatusCode::OK,
    )
    .await?;
    let commit: arkret_wire::StreamCommit = serde_json::from_value(accepted["commit"].clone())?;
    commit.validate_content_address()?;
    ensure!(
        commit.event_ref == event.event_id,
        "admitted a different original"
    );
    Ok(commit)
}

async fn publish_message(
    member: &Member,
    (strand, grant): (&str, &str),
    producer: ContentEndpoint,
    root: &ContentRootBackupEntry,
    packet: &KeyBackup,
    text: &str,
    sender: String,
) -> Result<(arkret_wire::Event, EventContentPreEncryptionHeader)> {
    let realm = root.root_context.effective_scope.require_realm_id()?;
    let content = arkret::ContentBlock::text(text);
    let clear = arkret_canonical::canonical_json_bytes(&content)?;
    let mut event = private_event(
        member,
        realm,
        EventKind::MessageCreate,
        json!({"strand_id":strand, "track_name":"discussion","content":content}),
    );
    event.semantic_refs = vec![arkret_wire::SemanticRef::new(
        grant.to_owned(),
        arkret_wire::SEMANTIC_REF_ROLE_AUTHORIZED_BY,
    )];
    let header = crate::scenarios::_helpers::encrypted_message::seal(
        &mut event, producer, root, packet, &clear, sender,
    )?;
    crate::harness::refresh_typed_event_proof_with_signing_seed(&mut event, member.key.to_bytes())?;
    let commit = submit_original(member, &event).await?;
    let original = accepted_full_view(&member.client, &event.event_id).await?;
    ensure!(original.event == event && original.commit == commit);
    verify_original(&original, member)?;
    Ok((event, header))
}

pub(super) async fn provision(
    fixture: &CanonicalApiFixture,
    authority: &recovery::RecoveryAuthority,
    include_avatar: bool,
) -> Result<Material> {
    let client = &fixture.client;
    let principal = client.principal.as_ref().context("founding identity")?;
    let account = authority
        .policy_event
        .actor_id
        .as_account_id()
        .context("Human recovery policy")?;
    let owner = Member::from_client(client.clone(), account.clone())?;
    let (profile, profile_commit) = crate::harness::heap_future(|| {
        publish_profile(&owner, &principal.pcr_realm_id, include_avatar)
    })
    .await?;
    let realm = crate::scenarios::human_device_producer_live::create_realm_with_join_rule(
        client,
        "Recovery inventory message Realm",
        "public",
        &[&fixture.server],
    )
    .await?;
    let realm = arkret_wire::RealmId::new(realm)?;
    let (message_grant, _) = client
        .grant_realm_actions_to(
            realm.as_str(),
            &client.actor,
            &[arkret_wire::CapabilityActionId::MESSAGE_CREATE],
        )
        .await?;
    let (group, event, leaf, _) = crate::harness::heap_future(|| activate(&owner, &realm)).await?;
    let empty_realm = crate::scenarios::human_device_producer_live::create_realm_with_join_rule(
        client,
        "Recovery inventory empty MLS Realm",
        "public",
        &[&fixture.server],
    )
    .await?;
    let empty_realm = arkret_wire::RealmId::new(empty_realm)?;
    let (_, empty_group, ..) =
        crate::harness::heap_future(|| activate(&owner, &empty_realm)).await?;
    let context = crate::harness::content::root_context(client, &group, &event.event_id).await?;
    let secret = group.export_content_root(&context)?;
    let root = ContentRootBackupEntry {
        item_kind: ContentRootItemKind::ContentEpochRoot,
        secret_id: "recovery_inventory_message".into(),
        root_ref: arkret_crypto::content_history::content_root_ref(&secret, &context)?,
        root_context: context,
        root_base64url: secret,
    };
    let policy: RecoveryPolicy =
        serde_json::from_value(authority.policy_event.payload["value"].clone())?;
    let material = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &authority.words,
        "",
        0,
    )?;
    let agreement = policy
        .methods
        .iter()
        .filter_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .map(|key| &key.backup_hpke)
        .find(|entry| entry.public_key_multibase == material.backup_hpke_public_key_multikey)
        .context("the signed policy must contain the derived backup recipient")?;
    let backup_id = garth::mls::backup_series::fresh_backup_id()?;
    let series_id = arkret_wire::BackupSeriesId::new(backup_id.as_str().replacen(
        "ak:backup:",
        "ak:backup_series:",
        1,
    ))?;
    let packet = ContentRootBackupDraft {
        backup_id,
        actor_id: ActorId::account(account.clone()),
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
            source: KeyBackupSourceCommitRef {
                stream_commit_id: profile_commit.commit_id,
                device_generation_ref: 1,
            },
        },
        recipient_key_ref: agreement.key_agreement_ref.to_string(),
        recovery_policy_ref: RecoveryPolicyRef {
            policy_id: policy.policy_id,
            policy_revision: policy.policy_revision,
        },
        domain_separation: KeyBackupDomainSeparation::default(),
        series_id,
        series_sequence: 0,
        supersedes: None,
    }
    .seal(
        vec![root.clone()],
        &material.backup_hpke_public_key,
        |bytes| Ok(owner.key.sign(bytes).to_bytes().to_vec()),
    )?;
    let stored = client
        .sdk()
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
        .context("upload actual business Realm root")?;
    ensure!(stored.ciphertext_digest == packet.ciphertext_digest);
    let producer = group.local_content_endpoint()?;
    let strand = client.default_strand_id(realm.as_str())?;
    let sender = group.local_content_sender_domain()?;
    let (message, header) = crate::harness::heap_future(|| {
        publish_message(
            &owner,
            (&strand, &message_grant),
            producer,
            &root,
            &packet,
            ORIGINAL_MESSAGE,
            sender,
        )
    })
    .await?;
    Ok(Material {
        old_group_state: zeroize::Zeroizing::new(serde_json::to_vec(
            &group.export_state_record()?,
        )?),
        profile,
        message,
        message_grant,
        header,
        empty_group,
        event,
        leaf,
        root,
        packet,
        owner,
        recovery_words: authority.words.clone(),
        recipient_public: material.backup_hpke_public_key,
    })
}

fn verify_original(view: &arkret_wire::CommittedEventFullView, owner: &Member) -> Result<()> {
    view.validate_shape()?;
    view.commit.validate_content_address()?;
    let event = &view.event;
    event.verify_event_id_matches_content_with_digest_suite(
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    let proof = event
        .producer_proof
        .as_ref()
        .context("original producer proof")?;
    ensure!(proof.verification_method == owner.method && event.actual_signer() == &owner.actor);
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(event)?,
        &owner.actor,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: owner.key.verifying_key().to_bytes().to_vec(),
        },
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok(())
}

/// Observe native writes even if the worker wins before the first HTTP poll.
pub(super) async fn observe_transitions(database: &str) -> Result<()> {
    query(database, |db| {
        db.batch_execute(
            "CREATE TABLE cotest_inventory_transitions (
                seq bigserial PRIMARY KEY, authorization_ref text NOT NULL, state text NOT NULL, blob text
             );
             CREATE FUNCTION cotest_observe_inventory() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
                INSERT INTO cotest_inventory_transitions(authorization_ref,state,blob)
                VALUES (NEW.authorization_event_ref,NEW.state,NEW.inventory_blob_ref);
                RETURN NEW;
             END $$;
             CREATE TRIGGER cotest_inventory_transition AFTER INSERT OR UPDATE OF state
             ON content_recovery_episodes FOR EACH ROW EXECUTE FUNCTION cotest_observe_inventory();",
        )?;
        Ok(())
    }).await
}

pub(super) async fn verify(
    client: &TestActorClient,
    completion: &RecoveryTransactionCompletion,
    material: &Material,
    database: &str,
    station: &crate::harness::ArkretServer,
) -> Result<Value> {
    let cut = &completion
        .completion_attestation
        .device_authorization_event_ref;
    let path = format!("/_arkret/self/mls/content-recoveries/{}", cut.event_id);
    let preparation = tokio::time::timeout(std::time::Duration::from_secs(75), async {
        loop {
            let value: ContentRecoveryPreparation = serde_json::from_value(
                expect_json(client.get(&path), reqwest::StatusCode::OK).await?,
            )?;
            value.validate_for_authorization(&cut.event_id)?;
            ensure!(&value.pcr_cut == cut);
            if value.state == ContentRecoveryPreparationState::Prepared {
                return Ok::<_, anyhow::Error>(value);
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
    })
    .await
    .context("native inventory worker did not publish prepared")??;
    let reference = preparation
        .inventory_blob_ref
        .as_ref()
        .context("prepared inventory address")?;
    let authorization = cut.event_id.to_string();
    let transitions = query(database, move |db| {
        db.query("SELECT state,blob FROM cotest_inventory_transitions WHERE authorization_ref=$1 ORDER BY seq", &[&authorization])?
            .into_iter().map(|row| Ok((row.try_get::<_,String>(0)?, row.try_get::<_,Option<String>>(1)?))).collect::<Result<Vec<_>>>()
    }).await?;
    ensure!(
        transitions
            == [
                ("pending".to_owned(), None),
                ("prepared".to_owned(), Some(reference.to_string()))
            ],
        "native transaction did not publish exactly one inventory after its pending cut"
    );
    let blob_path = format!("/_arkret/self/blobs/{}", reference.as_str());
    let body = client
        .get(&blob_path)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    ensure!(
        reference.as_str() == format!("ak:blob:sha256:{}", arkret_canonical::sha256_hex(&body))
    );
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&body)?;
    let digest = arkret_crypto::content_history::recovery_inventory_digest(&inventory)?;
    ensure!(
        body.as_ref() == arkret_canonical::canonical_json_bytes(&inventory)?
            && inventory.replacement == preparation.replacement
            && &inventory.pcr_cut == cut
    );
    let ranged = client
        .get(&blob_path)
        .header("Range", "bytes=0-15")
        .send()
        .await?;
    ensure!(
        ranged.status() == reqwest::StatusCode::PARTIAL_CONTENT
            && ranged.bytes().await?.as_ref() == &body[..16]
    );
    let upload = crate::scenarios::delivery_media::blob_upload_form(&body, "application/json")?;
    let collision = client
        .post("/_arkret/self/blobs/upload")
        .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
        .multipart(upload)
        .send()
        .await?;
    ensure!(
        collision.status() == reqwest::StatusCode::CONFLICT,
        "ordinary upload reclassified inventory"
    );
    let denied = material.owner.client.get(&blob_path).send().await?;
    ensure!(denied.status().is_client_error());
    ensure!(
        inventory.entries.len() == 2,
        "expected exactly an empty Realm and the backed-up business Realm"
    );
    let empty = inventory
        .entries
        .iter()
        .find(|entry| entry.genesis_event_ref == material.empty_group.event_id)
        .context("group without content or backup omitted")?;
    ensure!(
        empty.effective_scope == material.empty_group.scope_ref
            && empty.genesis_event_ref == material.empty_group.event_id
    );
    let head = client
        .authorize(station.http().head(station.url(&blob_path)))
        .send()
        .await?;
    ensure!(
        head.status() == reqwest::StatusCode::OK
            && head
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok())
                == Some(body.len()),
        "inventory HEAD returned {} with Content-Length {:?}, expected {}",
        head.status(),
        head.headers().get(reqwest::header::CONTENT_LENGTH),
        body.len()
    );
    let expected_digest = format!("sha-256={}", arkret_canonical::sha256_hex(&body));
    ensure!(
        head.headers().get("digest").and_then(|h| h.to_str().ok())
            == Some(expected_digest.as_str()),
        "inventory HEAD digest differs from the complete private Blob"
    );
    let anonymous = station.http().get(station.url(&blob_path)).send().await?;
    ensure!(anonymous.status().is_client_error());
    let entry = inventory
        .entries
        .iter()
        .find(|entry| entry.genesis_event_ref == material.event.event_id)
        .context("missing original business Realm")?;
    ensure!(
        entry.effective_scope == material.event.scope_ref
            && entry.genesis_event_ref == material.event.event_id
    );
    let original = accepted_full_view(client, &material.event.event_id).await?;
    ensure!(original.event == material.event);
    verify_original(&original, &material.owner)?;
    let profile = accepted_full_view(client, &material.profile.event_id).await?;
    ensure!(profile.event == material.profile);
    verify_original(&profile, &material.owner)?;
    let message = accepted_full_view(client, &material.message.event_id).await?;
    ensure!(message.event == material.message && message.event.scope_ref == entry.effective_scope);
    verify_original(&message, &material.owner)?;
    let replacement = client
        .principal
        .as_ref()
        .context("replacement Device custody")?;
    let challenge = client
        .sdk()
        .issue_key_backup_unlock_challenge(
            &material.packet.backup_id,
            &KeysBackupsIssueUnlockChallengeRequestBody {
                request_id: arkret_wire::RequestId::new_v7_at(
                    arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64,
                ),
                content_history: Some(ContentHistoryBackupAccess {
                    source: arkret_wire::CommittedEventRef {
                        event_id: message.event.event_id.clone(),
                        commit_id: message.commit.commit_id.clone(),
                        stream_ref: message.commit.stream_ref.clone(),
                        stream_position: message.commit.stream_position,
                    },
                    root_refs: vec![material.root.root_ref.clone()],
                }),
            },
        )
        .await
        .context("replacement requests the root of the accepted original")?;
    let method = arkret_wire::DidUrl::new(format!("{}#{}", replacement.did, replacement.device_id))
        .map_err(anyhow::Error::msg)?;
    let proof = challenge.sign_unlock_proof_at(
        BackupKind::ContentEpochRootDeposit,
        method,
        arkret_canonical::Timestamp::now(),
        |bytes| {
            Ok(replacement
                .device_signing_key
                .sign(bytes)
                .to_bytes()
                .to_vec())
        },
    )?;
    let packet = client
        .sdk()
        .unlock_key_backup(
            &material.packet.backup_id,
            &KeysBackupsUnlockRequestBody::account(proof),
        )
        .await
        .context("replacement unlocks the original root package")?;
    let id = material.packet.backup_id.to_string();
    let persisted: Value = query(database, move |db| {
        Ok(db
            .query_one(
                "SELECT payload FROM key_backups WHERE payload->>'backup_id'=$1",
                &[&id],
            )?
            .get(0))
    })
    .await?;
    let persisted: KeyBackup = serde_json::from_value(persisted)?;
    ensure!(
        persisted == packet,
        "Station HTTP returned a different envelope from PostgreSQL"
    );
    ensure!(
        packet == material.packet
            && packet.contents.iter().any(|item| item
                .root_ref
                .as_ref()
                .map(|reference| reference.as_str())
                == Some(material.root.root_ref.as_str())
                && item.root_context.as_ref() == Some(&material.root.root_context))
    );
    let bag = arkret_crypto::content_history::open_content_root_backup(
        &packet,
        &material.recovery_keys()?.backup_hpke_serialized_private_key,
        |bytes, proof| {
            let sig = ed25519_dalek::Signature::from_slice(
                &arkret_canonical::base64url_decode(proof.signature.as_str())
                    .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?,
            )
            .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?;
            material
                .owner
                .key
                .verifying_key()
                .verify_strict(bytes, &sig)
                .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?;
            Ok(())
        },
    )?;
    ensure!(
        matches!(bag.items.as_slice(),[SecretStorageEntry::ContentRoot(root)] if root==&material.root)
    );
    let envelope: EncryptedEnvelope =
        serde_json::from_value(message.event.payload["encrypted_content"].clone())?;
    let SecretStorageEntry::ContentRoot(restored) = &bag.items[0] else {
        anyhow::bail!("missing recovered root")
    };
    ensure!(
        arkret_crypto::content_history::open_content(
            &restored.root_base64url,
            &material.header,
            &envelope.ciphertext
        )? == arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(
            ORIGINAL_MESSAGE
        ))?
    );
    let message_id = message.event.event_id.to_string();
    let authorization = cut.event_id.to_string();
    let (covered,stored_digest,stored_bytes,stored_ref):(Value,String,Vec<u8>,String)=query(database,move|db|{
        let row=db.query_one("SELECT o.coverage,i.inventory_digest,i.canonical_bytes,e.inventory_blob_ref FROM content_originals o JOIN content_recovery_episodes e ON e.authorization_event_ref=$2 JOIN content_recovery_inventory_blobs i USING(authorization_event_ref) WHERE o.event_id=$1 AND NOT o.retain_full_history AND e.state='prepared' AND i.blob_ref=e.inventory_blob_ref",&[&message_id,&authorization])?;
        Ok((row.get(0),row.get(1),row.get(2),row.get(3)))
    }).await?;
    #[derive(serde::Serialize, serde::Deserialize)]
    struct StoredContentCoverage {
        source: arkret_wire::CommittedEventRef,
        root_refs: Vec<arkret_wire::Hash>,
        blob_refs: Vec<arkret_wire::BlobRef>,
    }
    let coverage: StoredContentCoverage = serde_json::from_value(covered)?;
    let expected_blobs: Vec<arkret_wire::BlobRef> = profile.event.payload["object"]
        .get("avatar_blob_ref")
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()?
        .into_iter()
        .collect();
    let public_blobs = arkret_event_draft::pcr_public_blob_dependencies(&profile.event)?;
    ensure!(public_blobs.into_iter().collect::<Vec<_>>() == expected_blobs);
    for avatar in expected_blobs {
        let bytes = client.sdk().blob_download(&avatar, None).await?;
        ensure!(bytes.as_slice() == PROFILE_AVATAR);
    }
    ensure!(
        coverage.source.event_id == message.event.event_id
            && coverage.source.commit_id == message.commit.commit_id
            && coverage.source.stream_ref == message.commit.stream_ref
            && coverage.source.stream_position == message.commit.stream_position
            && coverage.root_refs.as_slice() == std::slice::from_ref(&restored.root_ref)
            && coverage.blob_refs.is_empty()
    );
    ensure!(
        stored_bytes == body.as_ref()
            && stored_digest == digest.as_str()
            && stored_ref == reference.as_str()
    );
    Ok(
        json!({"transitions":transitions,"preparation":preparation,"inventory_digest":digest,"entry":entry,"empty_realm_entry":empty,"genesis_commit":original.commit.commit_id,"profile_event":profile.event.event_id,"profile_commit":profile.commit.commit_id,"message_event":message.event.event_id,"message_commit":message.commit.commit_id,"coverage":coverage,"backup_id":packet.backup_id,"root_ref":material.root.root_ref,"range":206,"old_device_status":denied.status().as_u16()}),
    )
}

pub(super) async fn freeze_old_message(
    material: &Material,
    station: &crate::harness::ArkretServer,
) -> Result<arkret_wire::Event> {
    let owner = &material.owner;
    let realm = &material
        .empty_group
        .require_realm_id()
        .expect("Realm event");
    crate::scenarios::human_device_producer_live::grant_message_create(
        &owner.client,
        station,
        realm.as_str(),
        &owner.account,
    )
    .await?;
    let strand = owner.client.default_strand_id(realm.as_str())?;
    owner.client.author_event(realm.as_str(),EventKind::MessageCreate.as_str(),json!({"strand_id":strand,"track_name":"discussion","content":arkret::ContentBlock::text("queued on the old device")})).await
}
