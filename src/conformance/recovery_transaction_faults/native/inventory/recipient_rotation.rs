//! Rotate a real replacement's recovery recipient over all retained roots.
use arkret_models_kernel::events_payloads::key_backup::{
    ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
};
use arkret_wire::{BackupSeriesId, CommittedEventRef, Event, Hash};

use super::*;

async fn policy_event(
    member: &Member,
    prior: &RecoveryPolicy,
    keys: Vec<RecoveryKeyEntry>,
    realm: &arkret_wire::RealmId,
    authority: &recovery::RecoveryAuthority,
) -> Result<(RecoveryPolicy, Event)> {
    use arkret_signatures::endpoint_auth::{
        recovery_policy_certificate_input, sign_endpoint_input,
    };
    use arkret_wire::{
        EndpointAuthorityMethod, EndpointAuthorityProof, EndpointRecoveryPolicyCore,
        RecoveryPolicyCert,
    };

    let bundle = member
        .client
        .verified_mls_device(&member.account, &member.device, &member.authorize_event_id)
        .await?;
    let generation = bundle
        .bundle
        .generation_entries
        .last()
        .context("current endpoint generation")?;
    let previous = generation
        .policy_updates
        .last()
        .map(|update| &update.policy)
        .unwrap_or(&generation.certificate.initial_recovery_policy);
    ensure!(
        previous.policy_revision == prior.policy_revision
            && previous.policy_digest == Hash::new(arkret_canonical::canonical_sha256(prior)?)?,
        "recipient policy must extend the verified endpoint policy"
    );
    let mut policy = prior.clone();
    policy.supersedes_id = Some(prior.policy_id.clone());
    policy.policy_id = arkret_identifiers::new_prefixed_uuid7("ak:policy:").parse()?;
    policy.policy_revision += 1;
    policy.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    policy.not_before = Some(policy.issued_at);
    policy.methods = vec![RecoveryMethod::RecoveryUnlock { keys }];
    policy.signature_proof.verification_method = member.method.clone();
    policy.signature_proof.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            member
                .key
                .sign(&recovery_policy_signature_transcript_bytes(&policy)?)
                .to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?;
    let mut cert = RecoveryPolicyCert {
        account_id: member.account.clone(),
        device_generation: generation.certificate.device_generation,
        previous_policy_digest: Hash::new(arkret_canonical::canonical_sha256(previous)?)?,
        policy: EndpointRecoveryPolicyCore {
            policy_revision: policy.policy_revision,
            policy_digest: Hash::new(arkret_canonical::canonical_sha256(&policy)?)?,
            custody_mode: previous.custody_mode,
            methods: policy.methods.clone(),
            cooldown_ms: policy.cooldown_ms.unwrap_or_default(),
            not_before: policy.not_before.unwrap_or(policy.issued_at),
            expires_at: policy.expires_at,
        },
        authority_proof: EndpointAuthorityProof {
            method: EndpointAuthorityMethod::RecoveryUnlock,
            signer_kids: vec![authority.method.clone()],
            device_witnesses: vec![],
            recovery_service_audience: None,
            signatures: vec![],
        },
        republication_device_approval: None,
    };
    cert.authority_proof.signatures = vec![sign_endpoint_input(
        &recovery_policy_certificate_input(&cert)?,
        &authority.seed,
    )?];
    let event = private_event(
        member,
        realm,
        EventKind::PolicySet,
        json!({"policy_id":policy.policy_id,"value":policy,"recovery_policy_certificate":cert}),
    );
    Ok((policy, event))
}

async fn accepted_policy(member: &Member, event: &Event) -> Result<()> {
    let response =
        crate::scenarios::security_rotation_live::publish_recovery_policy(&member.client, event)
            .await?;
    let status = response.status();
    ensure!(
        status.is_success(),
        "recipient policy admission {status}: {}",
        response.text().await?
    );
    let original = accepted_full_view(&member.client, &event.event_id).await?;
    ensure!(original.event == *event);
    verify_original(&original, member)
}

async fn verify_new_originals(
    member: &Member,
    material: &Material,
    epoch: &rekey::RecoveredEpoch,
    packet: &KeyBackup,
) -> Result<arkret_wire::EventId> {
    use arkret_event_draft::EventContentEnvelopesExt as _;
    use arkret_models_kernel::events_payloads::actor_profile::{
        ActorProfileCreatePayload, ActorProfileUpdatePayload,
    };
    let creation: ActorProfileCreatePayload =
        serde_json::from_value(serde_json::to_value(&material.profile.payload)?)?;
    let prior = creation.materialize(&material.profile)?;
    let mut patch = arkret_wire::Patch::new();
    patch.insert("display_name", "Recovered profile")?;
    let update = ActorProfileUpdatePayload {
        actor_profile_id: arkret_wire::ActorProfileId::from_event_id(&material.profile.event_id),
        expected_commit_id: None,
        expected_state_digest: Some(ActorProfileUpdatePayload::state_digest(&prior)?),
        patch,
    };
    let event = private_event(
        member,
        &material.profile.require_realm_id().expect("Realm event"),
        EventKind::ActorProfileUpdate,
        serde_json::to_value(update)?,
    );
    let commit = submit_original(member, &event)
        .await
        .context("admit the replacement device's public Profile update")?;
    let original = accepted_full_view(&member.client, &event.event_id).await?;
    ensure!(original.event == event && original.commit == commit);
    verify_original(&original, member)?;
    let root = &epoch.root;
    let text = "Created after recipient rotation";
    let clear = arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(text))?;
    let strand = material.message.payload["strand_id"]
        .as_str()
        .context("original discussion Strand")?;
    let (message, header) = publish_message(
        member,
        (strand, &material.message_grant),
        epoch.producer.clone(),
        root,
        packet,
        text,
        epoch.sender.clone(),
    )
    .await?;
    let slots = message.event_content_envelopes()?;
    let [slot] = slots.as_slice() else {
        anyhow::bail!("missing original encrypted Message");
    };
    let open = |secret: &ContentRootSecret| {
        arkret_crypto::content_history::open_content(secret, &header, &slot.envelope.ciphertext)
    };
    ensure!(open(&root.root_base64url)? == clear);
    let old = arkret::ArkretMlsGroup::restore_from_state_record(&serde_json::from_slice(
        &material.old_group_state,
    )?)?;
    let old_root = old.export_content_root(&material.root.root_context)?;
    ensure!(old_root == material.root.root_base64url);
    ensure!(open(&old_root).is_err());
    ensure!(old.export_content_root(&root.root_context).is_err());
    ensure!(open(&ContentRootSecret::new(material.owner.key.to_bytes())).is_err());
    Ok(message.event_id)
}

pub(super) async fn select_series(
    member: &Member,
    generation: u64,
    series: &BackupSeriesId,
    basis: BackupActiveSeriesState,
) -> Result<()> {
    ensure!(basis.account_id == member.account);
    let (revision, previous) = match basis.secret_storage {
        BackupActiveSeriesPointer::Absent {} => (1, vec![]),
        BackupActiveSeriesPointer::Active {
            active_series_id,
            series_pointer_revision,
            ..
        } => (series_pointer_revision + 1, vec![active_series_id]),
    };
    let pointer = UnsignedKeyBackupActiveSeries::new(
        member.actor.clone(),
        BackupKind::SecretStorage,
        series.clone(),
        revision,
        previous,
        basis.authority_commit_id,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        member.method.clone(),
        ControllerBackupTrustAnchor {
            authorize_event_id: member.authorize_event_id.clone(),
            generation_ref: generation,
        },
    )?;
    let sig = member.key.sign(&pointer.signing_payload_bytes()?);
    let pointer = pointer.attach_signature(
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(sig.to_bytes()))
            .map_err(anyhow::Error::msg)?,
    )?;
    let event = private_event(
        member,
        &basis.control_realm_id,
        EventKind::KeyBackupActiveSeries,
        serde_json::to_value(pointer)?,
    );
    let commit = crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &event,
    )
    .await
    .context("select the signed content root series")?;
    let original = accepted_full_view(&member.client, &event.event_id).await?;
    ensure!(original.commit == commit && original.event == event);
    verify_original(&original, member)
}

pub(in super::super) async fn run(
    member: &Member,
    material: &Material,
    cut: &CommittedEventRef,
    generation: u64,
    authority: &recovery::RecoveryAuthority,
    exported: &[rekey::RecoveredEpoch],
    station: &mut crate::harness::ArkretServer,
) -> Result<Value> {
    let sdk = member.client.sdk();
    let prior: RecoveryPolicy =
        serde_json::from_value(authority.policy_event.payload["value"].clone())?;
    let [RecoveryMethod::RecoveryUnlock { keys }] = prior.methods.as_slice() else {
        anyhow::bail!("original policy shape");
    };
    let [old_key] = keys.as_slice() else {
        anyhow::bail!("original recipient");
    };
    let words = zeroize::Zeroizing::new(
        arkret_crypto::identity_root::generate_bip39_identity_recovery_mnemonic()?,
    );
    let keys = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &words, "", 0,
    )?;
    let mut new_key = old_key.clone();
    let did = &member
        .client
        .principal
        .as_ref()
        .context("replacement identity")?
        .did;
    new_key.verification_method =
        arkret_wire::DidUrl::new(format!("{did}#successor")).map_err(anyhow::Error::msg)?;
    new_key.public_key_multibase = keys.recovery_proof_public_key_multikey.clone();
    new_key.backup_hpke.public_key_multibase = keys.backup_hpke_public_key_multikey.clone();
    new_key.backup_hpke.key_agreement_ref =
        arkret_wire::DidUrl::new(format!("{did}#successor-backup")).map_err(anyhow::Error::msg)?;
    let recipient = new_key.backup_hpke.key_agreement_ref.to_string();
    let realm = &material.profile.require_realm_id().expect("Realm event");
    let (overlap, event) = policy_event(
        member,
        &prior,
        vec![old_key.clone(), new_key.clone()],
        realm,
        authority,
    )
    .await?;
    accepted_policy(member, &event)
        .await
        .context("publish both recovery recipients")?;
    let backed = exported
        .iter()
        .find(|e| e.root.root_context.genesis_event_ref == material.event.event_id)
        .context("missing recovered message group")?;
    let empty = exported
        .iter()
        .find(|e| e.root.root_context.genesis_event_ref == material.empty_group.event_id)
        .context("missing recovered empty group")?;
    let epochs = [material.root.clone(), backed.root.clone()];
    ensure!(
        exported.len() == 2
            && epochs[0].root_context.effective_scope == epochs[1].root_context.effective_scope
            && epochs[0].root_context.epoch < epochs[1].root_context.epoch
            && empty.root.root_context.effective_scope == material.empty_group.scope_ref
    );
    let series: BackupSeriesId =
        arkret_identifiers::new_prefixed_uuid7("ak:backup_series:").parse()?;
    let mut packets: Vec<KeyBackup> = Vec::new();
    for entries in [epochs.as_slice(), std::slice::from_ref(&empty.root)] {
        let supersedes = match packets.last() {
            Some(previous) => Some((
                previous.backup_id.clone(),
                Hash::new(arkret_canonical::sha256_digest(
                    previous.signing_payload_bytes()?,
                ))?,
            )),
            None => None,
        };
        let packet = ContentRootBackupDraft {
            backup_id: arkret_identifiers::new_prefixed_uuid7("ak:backup:").parse()?,
            actor_id: member.actor.clone(),
            created_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: None,
            author: ContentRootBackupAuthor::Device {
                binding: arkret_crypto::backup::KeyBackupAuthorizationBinding {
                    device_id: member.device.clone(),
                    verification_method: member.method.clone(),
                    signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                    device_authorize_event_id: member.authorize_event_id.clone(),
                },
                source: KeyBackupSourceCommitRef {
                    stream_commit_id: cut.commit_id.clone(),
                    device_generation_ref: generation,
                },
            },
            recipient_key_ref: recipient.clone(),
            recovery_policy_ref: RecoveryPolicyRef {
                policy_id: overlap.policy_id.clone(),
                policy_revision: overlap.policy_revision,
            },
            domain_separation: material.packet.domain_separation.clone(),
            series_id: series.clone(),
            series_sequence: packets.len() as u64,
            supersedes,
        }
        .seal(entries.to_vec(), &keys.backup_hpke_public_key, |bytes| {
            Ok(member.key.sign(bytes).to_bytes().to_vec())
        })?;
        let receipt = sdk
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
            .context("admit replacement root block")?;
        ensure!(receipt.ciphertext_digest == packet.ciphertext_digest);
        let open = |key: &[u8; 32]| {
            arkret_crypto::content_history::open_content_root_backup(
                &packet,
                key,
                |bytes, proof| {
                    let sig = ed25519_dalek::Signature::from_slice(
                        &arkret_canonical::base64url_decode(proof.signature.as_str())
                            .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?,
                    )
                    .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))?;
                    member
                        .key
                        .verifying_key()
                        .verify_strict(bytes, &sig)
                        .map_err(|e| arkret_crypto::Error::Protocol(e.to_string()))
                },
            )
        };
        let clear = open(&keys.backup_hpke_serialized_private_key)?;
        ensure!(
            clear.items.len() == entries.len()
                && entries
                    .iter()
                    .all(|wanted| clear.items.iter().any(
                        |e| matches!(e, SecretStorageEntry::ContentRoot(root) if root == wanted)
                    ))
        );
        ensure!(open(&material.recovery_keys()?.backup_hpke_serialized_private_key).is_err());
        ensure!(open(&material.owner.key.to_bytes()).is_err());
        ensure!(open(material.root.root_base64url.expose()).is_err());
        ensure!(packet.encryption.aead.enc != material.packet.encryption.aead.enc);
        packets.push(packet);
    }
    ensure!(packets[0].encryption.aead.enc != packets[1].encryption.aead.enc);
    let basis = sdk
        .list_key_backups(&Default::default())
        .await?
        .active_series;
    ensure!(
        basis.control_realm_id == *realm && basis.secret_storage.series_id().is_some(),
        "rekey did not select a current series"
    );
    select_series(member, generation, &series, basis).await?;
    let (_, final_event) = policy_event(member, &overlap, vec![new_key], realm, authority).await?;
    accepted_policy(member, &final_event)
        .await
        .context("retire the old recipient after complete coverage")?;
    for cold in [false, true] {
        if cold {
            station.restart_external_process().await?;
        }
        let source = sdk
            .own_station_result_client()?
            .context("bound current device")?;
        let identity = source.current_principal(&member.account.clone()).await?;
        let pcr = garth::own_station_results::read_own_station_human_pcr_genesis(&source, identity)
            .await?;
        let coverage = pcr
            .replacement_coverage(&member.device, &cut.event_id)
            .await?
            .context("missing fixed coverage")?;
        super::coverage::verify_root_packet(
            &member.client,
            &pcr,
            &coverage,
            material,
            &packets[0],
            &words,
        )
        .await
        .context("resolve historical root to current series")?;
        let list = sdk.list_key_backups(&Default::default()).await?;
        ensure!(list.active_series.secret_storage.series_id() == Some(&series));
    }
    let protected = verify_new_originals(member, material, backed, &packets[0]).await?;
    Ok(
        json!({"original_cut":cut,"rotated_series":series,"original_roots":3,"compacted_business_roots":2,"final_policy":final_event.event_id,"cold_reads":2,"protected_message":protected,"old_snapshot_excluded":true}),
    )
}
