//! Two authenticated devices race account-data writes against recovery keybag mutations.
use arkret_crypto::account_data_crypto::{open_account_data_value, seal_account_data_value};
use arkret_crypto::identity_root::{
    IdentityRecoveryKeyMaterial, derive_identity_recovery_key_material_from_bip39,
    generate_bip39_identity_recovery_mnemonic,
};
use arkret_models_crypto::{
    AccountDataEncryptedValue, KeyBackupPlaintext, SecretStorageEntry, SecretStorageSecret,
};
use serde_json::{Value, json};

use super::*;

const KEY: &str = arkret_wire::AccountDataKey::ACCOUNT_BLOCKLIST;
const OLD: [u8; 32] = [41; 32];
const NEW: [u8; 32] = [42; 32];
const THIRD: [u8; 32] = [43; 32];

fn hpke_info(backup: &KeyBackup) -> Result<Vec<u8>> {
    Ok(arkret_canonical::canonical_json_bytes(&json!({
        "backup_id": backup.backup_id,
        "series_id": backup.series_id,
        "series_sequence": backup.series_sequence,
        "actor_id": backup.actor_id,
        "backup_kind": backup.backup_kind,
        "backup_version": backup.backup_version,
        "created_at": backup.created_at,
    }))?)
}

pub(crate) fn core_packet(
    author: &DeviceAuthor,
    predecessor: &KeyBackup,
    policy: &arkret_models_crypto::RecoveryPolicy,
    recipient: &str,
    material: &IdentityRecoveryKeyMaterial,
    secrets: &[(u64, [u8; 32])],
) -> Result<KeyBackup> {
    let id = format!("ak:backup:{}", uuid::Uuid::now_v7());
    let mut packet = author.successor(&id, predecessor, b"placeholder", author.seed)?;
    packet.encryption.recipient_method = KeyBackupRecipientMethod::RecoveryPublicKey;
    packet.encryption.recipient_key_ref = Some(recipient.to_owned());
    packet.encryption.hpke_suite =
        Some(arkret_wire::HPKE_SUITE_X25519_CHACHA20POLY1305_V1.to_owned());
    packet.encryption.aead = KeyBackupAead {
        name: KeyBackupAeadName::Chacha20Poly1305,
        aead_profile: Some("ak.aead.chacha20_poly1305.v1".to_owned()),
        nonce_salt: None,
        nonce: None,
        enc: None,
        extra: Default::default(),
    };
    packet.recovery_policy_ref = Some(arkret_models_crypto::RecoveryPolicyRef {
        policy_id: policy.policy_id.clone(),
        policy_revision: policy.policy_revision,
    });
    let items: Vec<SecretStorageEntry> = secrets
        .iter()
        .map(|(generation, key)| {
            Ok(SecretStorageSecret {
                item_kind: SecretStorageItemKind::MlsAccountSecret,
                secret_key: format!("account-core.{generation}"),
                secret_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(key))
                    .map_err(anyhow::Error::msg)?,
                secret_generation: Some(*generation),
                extra: Default::default(),
            }
            .into())
        })
        .collect::<Result<_>>()?;
    packet.contents = items
        .iter()
        .map(SecretStorageEntry::content_index)
        .collect::<arkret_wire::Result<_>>()?;
    let plaintext = KeyBackupPlaintext {
        schema: arkret_wire::SchemaId::KeyBackupPlaintextV1,
        backup_id: packet.backup_id.clone(),
        series_id: packet.series_id.clone(),
        series_sequence: packet.series_sequence,
        backup_kind: packet.backup_kind,
        items,
        extra: Default::default(),
    };
    plaintext.validate_against(&packet.contents)?;
    let aad = arkret_crypto::backup::key_backup_aead_aad(&packet)?;
    let sealed = arkret_crypto::hpke::seal_x25519_chacha20poly1305(
        &material.backup_hpke_public_key,
        &arkret_canonical::canonical_json_bytes(&plaintext)?,
        &hpke_info(&packet)?,
        &aad,
    )?;
    let framed = arkret_canonical::base64url_decode(sealed.as_bytes())?;
    let (enc, ciphertext) = framed.split_at(32);
    packet.encryption.aead.enc = Some(
        Base64UrlString::new(arkret_canonical::base64url_encode(enc))
            .map_err(anyhow::Error::msg)?,
    );
    packet.ciphertext = Base64UrlString::new(arkret_canonical::base64url_encode(ciphertext))
        .map_err(anyhow::Error::msg)?;
    packet.ciphertext_digest = Hash::new(arkret_canonical::sha256_digest(ciphertext))?;
    packet.signature_proof.signature = Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&author.seed)
            .sign(&packet.signing_payload_bytes()?)
            .to_bytes(),
    ))
    .map_err(anyhow::Error::msg)?;
    packet.validate()?;
    Ok(packet)
}

fn open_packet(
    packet: &KeyBackup,
    material: &IdentityRecoveryKeyMaterial,
) -> Result<KeyBackupPlaintext> {
    let mut frame = arkret_canonical::base64url_decode(
        packet
            .encryption
            .aead
            .enc
            .as_ref()
            .context("HPKE enc")?
            .as_str(),
    )?;
    frame.extend(arkret_canonical::base64url_decode(
        packet.ciphertext.as_str(),
    )?);
    let bytes = arkret_crypto::hpke::open_x25519_chacha20poly1305(
        &material.backup_hpke_serialized_private_key,
        &arkret_canonical::base64url_encode(frame),
        &hpke_info(packet)?,
        &arkret_crypto::backup::key_backup_aead_aad(packet)?,
    )?;
    let plaintext: KeyBackupPlaintext = serde_json::from_slice(&bytes)?;
    plaintext.validate_against(&packet.contents)?;
    ensure!(
        plaintext.backup_id == packet.backup_id
            && plaintext.series_id == packet.series_id
            && plaintext.series_sequence == packet.series_sequence
    );
    Ok(plaintext)
}

async fn put(client: &TestActorClient, packet: &KeyBackup) -> Result<reqwest::Response> {
    Ok(client
        .put(&format!("/_arkret/self/keys/backups/{}", packet.backup_id))
        .header("Idempotency-Key", packet.backup_id.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &packet.upload_for_path(&packet.backup_id)?,
        )?)
        .send()
        .await?)
}

async fn write(
    client: &TestActorClient,
    account: &AccountId,
    revision: u64,
    secret: &[u8; 32],
) -> Result<reqwest::Response> {
    Ok(prepare_write(client, account, revision, secret)
        .await?
        .send()
        .await?)
}

async fn prepare_write(
    client: &TestActorClient,
    account: &AccountId,
    revision: u64,
    secret: &[u8; 32],
) -> Result<reqwest::RequestBuilder> {
    let encrypted = seal_account_data_value(
        secret,
        &ActorId::account(account.clone()),
        KEY,
        &json!({"blocked_accounts": []}),
    )?;
    let pcr = &client
        .principal
        .as_ref()
        .context("device identity")?
        .pcr_realm_id;
    let event = client
        .author_event(
            pcr.as_str(),
            "ak.account_data.set",
            json!({
                "key": KEY, "expected_server_revision": (revision).to_string(), "encrypted_payload": encrypted,
            }),
        )
        .await?;
    canonical_post(
        client,
        "/_arkret/self/actor-private-events",
        &arkret_wire::ActorPrivateEventSubmitRequestBody::new(event),
    )
}

async fn accept(response: reqwest::Response, context: &str) -> Result<Value> {
    let status = response.status();
    let body: Value = response.json().await?;
    ensure!(status == StatusCode::OK, "{context}: {status} {body}");
    Ok(body)
}

async fn reject(response: reqwest::Response, reason: &str) -> Result<()> {
    let status = response.status();
    let body: Value = response.json().await?;
    ensure!(
        status == StatusCode::CONFLICT
            && body["type"] == "https://arkret.org/problems/failed_precondition"
            && body["reason_code"] == reason,
        "expected {reason}: {status} {body}"
    );
    Ok(())
}

async fn publish_core_recovery_policy(live: &LiveDevices, event: Event) -> Result<()> {
    use arkret_wire::recovery_policy_approval::{
        RecoveryPolicyApproval, RecoveryPolicyApprovalRequestBody,
    };

    let client = &live.events_a;
    let description = client
        .sdk()
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    let declared = description
        .authentication_metadata
        .account_authority
        .context("Station account authority")?;
    let authority = reqwest::Url::parse(&live._coauth.origin())?;
    ensure!(reqwest::Url::parse(declared.origin.as_str())? == authority);
    // The fixture owns this separate loopback listener. Keep the Station's
    // discovery scope exact and sign this request for the declared authority.
    let target = RecoveryPolicyApprovalRequestBody::for_event(&event)?;
    let endpoint = authority.join("/_arkret/gate/account/recovery-policy-approvals")?;
    let transport = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let approval: RecoveryPolicyApproval = serde_json::from_value(
        accept(
            client
                .authorize(transport.post(endpoint))
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(arkret_canonical::canonical_json_bytes(&target)?)
                .send()
                .await?,
            "Account Authority recovery policy approval",
        )
        .await?,
    )?;
    ensure!(approval.core.target == target);
    let mut submission = arkret_wire::EventAdmissionSubmission::new(event);
    submission.recovery_policy_approval = Some(Box::new(approval));
    accept(
        submit_approved_recovery_policy(client, &submission).await?,
        "publish recovery policy",
    )
    .await?;
    Ok(())
}

pub async fn account_core_recovery_two_devices_concurrent() -> Result<()> {
    run_core_recovery_case(false).await?;
    // Also exercise the opposite serializable order even on runtimes that
    // consistently let the backup mutation reach PostgreSQL first.
    run_core_recovery_case(true).await
}

async fn run_core_recovery_case(migration_first: bool) -> Result<()> {
    let mnemonic = generate_bip39_identity_recovery_mnemonic()?;
    let material = derive_identity_recovery_key_material_from_bip39(&mnemonic, "", 0)?;
    let (live, policy) = live_devices_with_initial_policy(
        "account-core-recovery-race",
        &[],
        Some(InitialPolicy::Core(&material)),
    )
    .await?;
    let policy =
        policy.context("initial recovery policy committed by the generation certificate")?;
    let a = &live.events_a;
    let b = &live.client_b;
    let author = &live.signer;
    let other = DeviceAuthor::from_client(b)?;
    let event = event_envelope_for_device(
        &author.actor,
        author.principal.device_id.as_str(),
        &author.station,
        author.principal.pcr_realm_id.as_str(),
        arkret_wire::EventKind::PolicySet.as_str(),
        json!({"policy_id": policy.policy_id, "value": policy}),
    );
    publish_core_recovery_policy(&live, event).await?;
    let arkret_models_crypto::RecoveryMethod::RecoveryUnlock { keys } = &policy.methods[0] else {
        anyhow::bail!("expected recovery unlock policy");
    };
    let recovery = &keys[0];
    let recipient = recovery.backup_hpke.key_agreement_ref.as_str();

    reject(
        write(a, &author.account, 0, &OLD).await?,
        "account_data_key_not_backed_up",
    )
    .await?;
    let first = core_packet(
        author,
        &live.old,
        &policy,
        recipient,
        &material,
        &[(1, OLD)],
    )?;
    accept(put(a, &first).await?, "initial core packet").await?;
    accept(
        write(a, &author.account, 0, &OLD).await?,
        "old-key account data",
    )
    .await?;
    let dual = core_packet(
        &other,
        &first,
        &policy,
        recipient,
        &material,
        &[(1, OLD), (2, NEW)],
    )?;
    accept(put(b, &dual).await?, "dual-key packet").await?;
    let prune = core_packet(author, &dual, &policy, recipient, &material, &[(2, NEW)])?;
    reject(put(a, &prune).await?, "backup_omits_in_use_secret").await?;

    // Both transactions target the same account, with independent authenticated devices.
    let migration = prepare_write(b, &author.account, 1, &NEW).await?;
    let (migration, pruning) = if migration_first {
        let migration = migration.send().await;
        (migration, put(a, &prune).await)
    } else {
        tokio::join!(migration.send(), put(a, &prune))
    };
    accept(migration?, "concurrent CAS migration").await?;
    let pruning = pruning?;
    if migration_first {
        ensure!(
            pruning.status() == StatusCode::OK,
            "ordered CAS must permit pruning"
        );
    }
    if pruning.status() == StatusCode::CONFLICT {
        reject(pruning, "backup_omits_in_use_secret").await?;
        accept(put(a, &prune).await?, "prune after migration").await?;
        println!("Gate B: prune refused until the concurrent CAS was accepted");
    } else {
        accept(pruning, "prune after concurrent migration").await?;
        println!("Gate B: concurrent CAS preceded successful pruning");
    }

    let recovery_grant = mock_recovery_session_grant(
        other.principal.core_id.as_str(),
        other.principal.device_id.as_str(),
        author.station.as_str(),
    );
    live._coauth.bind_recovery_session_grant(
        &recovery_grant,
        other.principal.core_id.as_str(),
        other.principal.device_id.as_str(),
        &other.principal.pcr_realm_id,
        &other.principal.device_signing_key.verifying_key(),
    )?;
    let recovery_client = live
        .server
        .client_with_founding_device_grant(&other.principal, recovery_grant)?;
    let restored_material = derive_identity_recovery_key_material_from_bip39(&mnemonic, "", 0)?;
    let session = create_verified_recovery_unlock_session(
        &recovery_client,
        &other,
        &recovery.verification_method,
        restored_material.recovery_proof_seed,
        other.seed,
    )
    .await?;
    let replacement_key = session.requesting_device_public_key_did.as_str();
    let replacement_fragment = replacement_key
        .strip_prefix("did:key:")
        .context("recovery replacement did:key")?;
    let replacement_method = DidUrl::new(format!("{replacement_key}#{replacement_fragment}"))
        .map_err(anyhow::Error::msg)?;
    let released: KeyBackup = serde_json::from_value(
        accept(
            recovery_session_unlock(
                &recovery_client,
                &prune,
                &session,
                &replacement_method,
                other.seed,
            )
            .await?,
            "release recovery packet",
        )
        .await?,
    )?;
    ensure!(
        released.backup_id == prune.backup_id
            && released.signing_payload_bytes()? == prune.signing_payload_bytes()?
    );
    let original_signature = ed25519_dalek::Signature::from_slice(
        &arkret_canonical::base64url_decode(released.signature_proof.signature.as_str())?,
    )?;
    SigningKey::from_bytes(&author.seed)
        .verifying_key()
        .verify_strict(&released.signing_payload_bytes()?, &original_signature)?;
    let restored = open_packet(&released, &restored_material)?;
    let SecretStorageEntry::Secret(item) = &restored.items[0] else {
        anyhow::bail!("recovery packet did not return the core secret");
    };
    let raw: [u8; 32] = arkret_canonical::base64url_decode(item.secret_base64url.as_str())?
        .try_into()
        .map_err(|_| anyhow::anyhow!("core key length"))?;
    ensure!(raw == NEW && item.secret_generation == Some(2));
    let read = accept(
        b.get(&format!("/_arkret/self/account-data/{KEY}"))
            .send()
            .await?,
        "read recovered account data",
    )
    .await?;
    let encrypted: AccountDataEncryptedValue = serde_json::from_value(read["content"].clone())?;
    ensure!(
        read["revision"] == "2"
            && open_account_data_value(
                &raw,
                &ActorId::account(author.account.clone()),
                KEY,
                &encrypted
            )? == json!({"blocked_accounts": []})
    );

    // The head and its predecessor differ in coverage of the third key.
    let next = core_packet(
        &other,
        &prune,
        &policy,
        recipient,
        &material,
        &[(2, NEW), (3, THIRD)],
    )?;
    accept(put(b, &next).await?, "third-generation dual packet").await?;
    let deletion = prepare_recovery_unlock_delete(
        b,
        next.backup_id.as_str(),
        "ak:request:01964137-0000-7000-8000-000000000045",
        &recovery.verification_method,
        restored_material.recovery_proof_seed,
    )
    .await?;
    let migration = prepare_write(a, &author.account, 2, &THIRD).await?;
    let (migration, deletion) = if migration_first {
        let migration = migration.send().await;
        (
            migration,
            send_prepared_recovery_unlock_delete(b, next.backup_id.as_str(), &deletion).await,
        )
    } else {
        tokio::join!(
            migration.send(),
            send_prepared_recovery_unlock_delete(b, next.backup_id.as_str(), &deletion)
        )
    };
    let migration = migration?;
    let (deletion, challenge_token) = deletion?;
    if migration_first {
        ensure!(
            migration.status() == StatusCode::OK,
            "ordered migration must use the covered key"
        );
    }
    let (revision, expected_key) = if migration.status() == StatusCode::OK {
        accept(migration, "third generation CAS").await?;
        reject(deletion, "backup_delete_breaks_live_key_coverage").await?;
        ensure!(lists(&listing(a).await?, next.backup_id.as_str()));
        println!("Gate C: concurrent CAS preceded refusal to delete its only covering packet");
        (3, THIRD)
    } else {
        reject(migration, "account_data_key_not_backed_up").await?;
        ensure!(
            deletion.status() == StatusCode::NO_CONTENT,
            "tail delete before migration: {} {}",
            deletion.status(),
            deletion.text().await?
        );
        ensure!(!lists(&listing(a).await?, next.backup_id.as_str()));
        println!("Gate C: tail deletion preceded refusal of the uncovered CAS");
        (2, NEW)
    };
    assert_recovery_delete_rows(
        &live.database.connect_url,
        next.backup_id.as_str(),
        &challenge_token,
        revision == 3,
        revision == 2,
    )
    .await?;
    let read = accept(
        b.get(&format!("/_arkret/self/account-data/{KEY}"))
            .send()
            .await?,
        "read after concurrent tail deletion",
    )
    .await?;
    let encrypted: AccountDataEncryptedValue = serde_json::from_value(read["content"].clone())?;
    ensure!(read["revision"] == revision.to_string());
    ensure!(
        open_account_data_value(
            &expected_key,
            &ActorId::account(author.account.clone()),
            KEY,
            &encrypted
        )? == json!({"blocked_accounts": []})
    );
    Ok(())
}
