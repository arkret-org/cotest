//! Executable conformance for content history encryption, HPKE grants, recovery inventory, and root
//! backup KATs.

use anyhow::{Result, anyhow, ensure};
use arkret_canonical::{base64url_decode, base64url_encode, canonical_json_bytes};
use arkret_crypto::content_history::{
    content_root_backup_info, derive_content_key, history_grant_header, open_content,
    open_content_from_granted_key, open_content_root_backup, open_history_key,
    recovery_cleanup_digest, recovery_inventory_digest, root_from_exporter_secret, seal_content,
    seal_history_key,
};
use arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39;
use arkret_models_crypto::{
    ContentCleanupInventory, ContentContext, ContentRecoveryCheckpoint, ContentRecoveryInventory,
    ContentRecoveryInventoryEntry, ContentRootContext, ContentRootSecret, EncryptedEnvelope,
    EventContentMaterial, EventContentPreEncryptionHeader, EventContentRoutingContext,
    HistoryGrant, KeyBackup, KeyBackupSignatureProof,
};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use super::load_fixture_value;

pub const CONTENT_HISTORY_ENTRYPOINT: &str = "ak.suite.crypto.content_history.v1";
const FIXTURE_FILE: &str = "content-history-fixture.json";

pub fn run_content_history_fixture_suite() -> Result<()> {
    let f = load_fixture_value(FIXTURE_FILE)?;
    ensure!(
        f.pointer("/runner/kind").and_then(Value::as_str) == Some("named_suite")
            && f.pointer("/runner/entrypoint").and_then(Value::as_str)
                == Some(CONTENT_HISTORY_ENTRYPOINT),
        "{FIXTURE_FILE} runner drifted"
    );

    verify_recovery_inventory_and_cleanup(&f)?;
    verify_kat_exporter_body_and_metadata(&f)?;
    verify_hpke_grants(&f)?;
    verify_hpke_surfaces(&f)?;
    verify_closed_models(&f)?;
    verify_root_backup_keybag(&f)?;
    Ok(())
}

fn fixture_root(f: &Value) -> Result<ContentRootSecret> {
    let hex_str = f["kat"]["root_hex"]
        .as_str()
        .ok_or_else(|| anyhow!("{FIXTURE_FILE} missing kat.root_hex"))?;
    let bytes: [u8; 32] = hex::decode(hex_str)?
        .try_into()
        .map_err(|_| anyhow!("kat.root_hex must be 32 bytes"))?;
    Ok(ContentRootSecret::new(bytes))
}

fn build_header(kat: &Value) -> Result<EventContentPreEncryptionHeader> {
    let envelope: EncryptedEnvelope = serde_json::from_value(kat["envelope"].clone())?;
    let context: ContentContext = serde_json::from_value(kat["content_context"].clone())?;
    let actor_json = String::from_utf8(canonical_json_bytes(&context.producer.actor_id)?)?;
    Ok(EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        envelope.content_type.clone(),
        envelope.encryption_scheme,
        context.root_context.effective_scope.clone(),
        kat["outer_event"]["kind"]
            .as_str()
            .ok_or_else(|| anyhow!("kat.outer_event missing kind"))?,
        context.root_context.epoch,
        context.root_context.group_state_ref.clone(),
        actor_json,
        EventContentRoutingContext::None,
        EventContentMaterial {
            content_context: context,
            outer_event: kat["outer_event"].clone(),
            protection: serde_json::from_value(
                kat["envelope"]["encryption_context"]["protection"].clone(),
            )?,
            key_commitment: serde_json::from_value(
                kat["envelope"]["encryption_context"]["key_commitment"].clone(),
            )?,
        },
    )?)
}

fn verify_recovery_inventory_and_cleanup(f: &Value) -> Result<()> {
    let wire = &f["recovery_preparation_encoding"];
    let mut inventory: ContentRecoveryInventory =
        serde_json::from_value(wire["empty_inventory"].clone())?;
    let bytes = canonical_json_bytes(&inventory)?;
    ensure!(
        hex::encode(&bytes) == wire["inventory_jcs_hex"],
        "empty inventory JCS mismatch"
    );
    let digest = recovery_inventory_digest(&inventory)?;
    let mut expected = Sha256::new();
    expected.update(b"ak.content.recovery_inventory.v1\n");
    expected.update(&bytes);
    ensure!(
        digest.as_str() == format!("sha256:{}", hex::encode(expected.finalize())),
        "recovery inventory domain-separated digest mismatch"
    );

    let cleanup = ContentCleanupInventory {
        inventory_digest: digest.clone(),
        scope_cleanups: vec![],
    };
    cleanup.validate_for_inventory(&inventory, &digest)?;
    let cleanup_digest = recovery_cleanup_digest(&inventory, &cleanup)?;
    let mut expected_cleanup = Sha256::new();
    expected_cleanup.update(b"ak.content.cleanup_inventory.v1\n");
    expected_cleanup.update(canonical_json_bytes(&cleanup)?);
    ensure!(
        cleanup_digest.as_str() == format!("sha256:{}", hex::encode(expected_cleanup.finalize())),
        "cleanup inventory domain-separated digest mismatch"
    );
    ensure!(
        digest != cleanup_digest,
        "inventory and cleanup digests must separate"
    );

    let context: ContentRootContext = serde_json::from_value(f["kat"]["root_context"].clone())?;
    inventory.entries.push(ContentRecoveryInventoryEntry {
        effective_scope: context.effective_scope,
        genesis_event_ref: context.group_state_ref,
    });
    let activated_digest = recovery_inventory_digest(&inventory)?;
    ensure!(activated_digest != digest);
    let mut empty_cleanup = cleanup.clone();
    empty_cleanup.inventory_digest = activated_digest.clone();
    ensure!(
        empty_cleanup
            .validate_for_inventory(&inventory, &activated_digest)
            .is_err()
    );
    ensure!(recovery_cleanup_digest(&inventory, &empty_cleanup).is_err());

    let mut wrong_digest = cleanup;
    wrong_digest.inventory_digest = cleanup_digest;
    inventory.entries.clear();
    ensure!(recovery_cleanup_digest(&inventory, &wrong_digest).is_err());
    Ok(())
}

fn verify_kat_exporter_body_and_metadata(f: &Value) -> Result<()> {
    let context: ContentRootContext = serde_json::from_value(f["kat"]["root_context"].clone())?;
    let exporter = hex::decode(
        f["kat"]["exporter_secret_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing kat.exporter_secret_hex"))?,
    )?;
    let root = root_from_exporter_secret(&exporter, &context)?;
    ensure!(hex::encode(root.expose()) == f["kat"]["root_hex"]);

    let h = build_header(&f["kat"])?;
    let key = derive_content_key(&root, &h.material.content_context)?;
    ensure!(hex::encode(key.as_ref()) == f["kat"]["key_hex"]);
    ensure!(hex::encode(h.canonical_bytes()?) == f["kat"]["aad_hex"]);
    let plain = hex::decode(
        f["kat"]["plaintext_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing kat.plaintext_hex"))?,
    )?;
    let sealed = seal_content(&root, &h, &plain)?;
    ensure!(sealed == f["kat"]["envelope"]["ciphertext"]);
    ensure!(open_content(&root, &h, &sealed)? == plain);
    ensure!(!format!("{root:?}").contains(f["kat"]["root_hex"].as_str().unwrap()));

    // Missing backup refs must fail closed for seal and historical open.
    let mut missing_backup = h.clone();
    missing_backup.material.protection.backup_refs.clear();
    ensure!(seal_content(&root, &missing_backup, b"content without backup").is_err());
    ensure!(open_content(&root, &missing_backup, &sealed).is_err());

    // Tampered outer event, endpoint key, auth event ref, root, or ciphertext must fail closed.
    let mut tampered = h.clone();
    tampered.material.outer_event["x_vendor"] = json!(true);
    ensure!(open_content(&root, &tampered, &sealed).is_err());
    let mut wrong_sig_key = h.clone();
    wrong_sig_key
        .material
        .content_context
        .producer
        .signature_key_base64url = base64url_encode([3; 32]);
    ensure!(open_content(&root, &wrong_sig_key, &sealed).is_err());
    let mut wrong_auth_ref = h.clone();
    wrong_auth_ref
        .material
        .content_context
        .producer
        .authorization_event_ref =
        serde_json::from_value(f["hpke_grant"]["grant"]["recipient_key_event_id"].clone())?;
    ensure!(open_content(&root, &wrong_auth_ref, &sealed).is_err());
    ensure!(open_content(&ContentRootSecret::new([5; 32]), &h, &sealed).is_err());
    ensure!(open_content(&root, &h, &(sealed.clone() + "=")).is_err());

    // Individually granted content DEK must open only its exact bound context.
    ensure!(open_content_from_granted_key(&key, &h, &sealed)? == plain);
    ensure!(open_content_from_granted_key(&[0; 16], &h, &sealed).is_err());
    let mut different_salt = h.clone();
    different_salt.material.content_context.content_key_salt = base64url_encode([13; 32]);
    ensure!(open_content_from_granted_key(&key, &different_salt, &sealed).is_err());

    // Metadata slot KAT with independent salt & same outer event.
    let mut meta_kat = f["kat"].clone();
    for field in [
        "content_context",
        "key_hex",
        "aad_hex",
        "plaintext_hex",
        "envelope",
    ] {
        meta_kat[field] = f["metadata_kat"][field].clone();
    }
    let meta_h = build_header(&meta_kat)?;
    let meta_key = derive_content_key(&root, &meta_h.material.content_context)?;
    ensure!(hex::encode(meta_key.as_ref()) == f["metadata_kat"]["key_hex"]);
    ensure!(hex::encode(meta_key.as_ref()) != f["kat"]["key_hex"]);
    ensure!(hex::encode(meta_h.canonical_bytes()?) == f["metadata_kat"]["aad_hex"]);
    let meta_plain = hex::decode(
        f["metadata_kat"]["plaintext_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing metadata_kat.plaintext_hex"))?,
    )?;
    let meta_sealed = seal_content(&root, &meta_h, &meta_plain)?;
    ensure!(meta_sealed == f["metadata_kat"]["envelope"]["ciphertext"]);
    ensure!(open_content(&root, &meta_h, &meta_sealed)? == meta_plain);
    ensure!(open_content(&root, &h, &meta_sealed).is_err());
    let mut changed_outer = meta_h;
    changed_outer.material.outer_event["created_at"] = json!("2026-11-08T00:00:00.001Z");
    ensure!(open_content(&root, &changed_outer, &meta_sealed).is_err());

    // Distinct endpoints under same actor and salt must derive distinct DEKs.
    let first = fixture_root(f)?;
    let first_ctx = h.material.content_context;
    let mut second_ctx = first_ctx.clone();
    second_ctx.producer.endpoint = arkret_wire::EndpointId::Device {
        device_id: arkret_wire::DeviceId::new("ak:device:019a0000-0000-7000-8000-000000000099")?,
    };
    ensure!(
        derive_content_key(&first, &first_ctx)?.as_ref()
            != derive_content_key(&first, &second_ctx)?.as_ref()
    );
    Ok(())
}

fn verify_hpke_grants(f: &Value) -> Result<()> {
    let grant: HistoryGrant = serde_json::from_value(f["hpke_grant"]["grant"].clone())?;
    let private = hex::decode(
        f["hpke_grant"]["recipient_private_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing hpke_grant.recipient_private_hex"))?,
    )?;
    let kat_entries = f["hpke_grant"]["entries"]
        .as_array()
        .ok_or_else(|| anyhow!("missing hpke_grant.entries"))?;
    ensure!(grant.entries.len() == kat_entries.len());

    for (entry, kat) in grant.entries.iter().zip(kat_entries) {
        ensure!(hex::encode(history_grant_header(&grant, &entry.selector)?) == kat["info_hex"]);
        let key = open_history_key(
            &grant,
            &entry.selector,
            &private,
            &entry.sealed_key_base64url,
        )?;
        ensure!(hex::encode(key.as_slice()) == kat["plaintext_hex"]);

        let sealed = seal_history_key(&grant, &entry.selector, &key)?;
        ensure!(
            open_history_key(&grant, &entry.selector, &private, &sealed)?.as_slice()
                == key.as_slice()
        );

        let mut wrong = grant.clone();
        wrong.expires_at += jiff::SignedDuration::from_secs(1);
        ensure!(open_history_key(&wrong, &entry.selector, &private, &sealed).is_err());
        ensure!(open_history_key(&grant, &entry.selector, &[7; 32], &sealed).is_err());
        ensure!(
            open_history_key(
                &grant,
                &entry.selector,
                &private,
                &base64url_encode(&base64url_decode(&sealed)?[..40])
            )
            .is_err()
        );
    }
    Ok(())
}

fn verify_closed_models(f: &Value) -> Result<()> {
    let mut envelope = f["kat"]["envelope"].clone();
    envelope
        .as_object_mut()
        .ok_or_else(|| anyhow!("kat.envelope must be object"))?
        .remove("encryption_profile");
    ensure!(serde_json::from_value::<EncryptedEnvelope>(envelope).is_err());

    let mut coordinate = f["kat"]["root_context"].clone();
    coordinate["encryption_backup_policy"] = json!("ak.encryption_backup.unknown.v1");
    ensure!(serde_json::from_value::<ContentRootContext>(coordinate).is_err());

    let mut checkpoint: ContentRecoveryCheckpoint =
        serde_json::from_value(f["recovery_checkpoint"].clone())?;
    checkpoint.validate()?;
    checkpoint.cleanup_blob_ref = None;
    ensure!(checkpoint.validate().is_err());
    Ok(())
}

fn verify_root_backup_keybag(f: &Value) -> Result<()> {
    let mnemonic = f["hpke_grant"]["mnemonic"]
        .as_str()
        .ok_or_else(|| anyhow!("missing hpke_grant.mnemonic"))?;
    let material = derive_identity_recovery_key_material_from_bip39(mnemonic, "", 1)?;
    let envelope: KeyBackup = serde_json::from_value(f["root_backup"]["envelope"].clone())?;
    let signing_seed: [u8; 32] = hex::decode(
        f["kat"]["signing_seed_hex"]
            .as_str()
            .ok_or_else(|| anyhow!("missing kat.signing_seed_hex"))?,
    )?
    .try_into()
    .map_err(|_| anyhow!("kat.signing_seed_hex must be 32 bytes"))?;
    let signing = SigningKeyBytes::new(signing_seed);

    let verify = |bytes: &[u8],
                  proof: &KeyBackupSignatureProof|
     -> std::result::Result<(), arkret_crypto::Error> {
        let sig_bytes = base64url_decode(proof.signature.as_str())
            .map_err(|err| arkret_crypto::Error::Crypto(err.to_string()))?;
        let signature = Signature::from_slice(&sig_bytes)
            .map_err(|err| arkret_crypto::Error::Crypto(err.to_string()))?;
        signing
            .verifying_key()
            .verify(bytes, &signature)
            .map_err(|_| {
                arkret_crypto::Error::Crypto("original backup signature failed".to_owned())
            })
    };

    ensure!(hex::encode(content_root_backup_info(&envelope)?) == f["root_backup"]["info_hex"]);
    let bag =
        open_content_root_backup(&envelope, &material.backup_hpke_derived_private_key, verify)?;
    ensure!(serde_json::to_value(bag)? == f["root_backup"]["plaintext"]);
    ensure!(open_content_root_backup(&envelope, &[9; 32], verify).is_err());
    Ok(())
}

struct SigningKeyBytes(ed25519_dalek::SigningKey);

impl SigningKeyBytes {
    fn new(seed: [u8; 32]) -> Self {
        Self(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from(&self.0)
    }
}

/// Bind every registered surface to a published ciphertext, independent of
/// the production encoder. Equal-input substitution must fail on split inputs.
fn verify_hpke_surfaces(personal: &Value) -> Result<()> {
    use arkret_crypto::hpke::open_x25519_chacha20poly1305 as open;
    use arkret_wire::{HPKE_SURFACES, HpkeSuiteId, HpkeSurfaceId as Surface};
    let native = load_fixture_value("realm-actor-content-backup-fixture.json")?;
    let files = load_fixture_value("hpke-suite-fixture.json")?;
    let field = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("missing HPKE input"))
    };
    let bytes = |v: &Value| -> Result<Vec<u8>> { Ok(hex::decode(field(v)?)?) };
    let pack = |enc: &Value, cipher: &Value| -> Result<String> {
        let mut combined = base64url_decode(&field(enc)?)?;
        combined.extend(base64url_decode(&field(cipher)?)?);
        Ok(base64url_encode(combined))
    };
    ensure!(HPKE_SURFACES.len() == Surface::ALL.len());
    for id in Surface::ALL {
        let profile = HPKE_SURFACES
            .iter()
            .find(|row| row.id == *id)
            .ok_or_else(|| anyhow!("unregistered HPKE surface"))?;
        let default = HpkeSuiteId::X25519AeadChacha20poly1305V1;
        ensure!(profile.default_hpke_suite == default);
        if *id == Surface::KeyBackupRecoveryPublicKey {
            ensure!(profile.allowed_hpke_suites == [default, HpkeSuiteId::X25519AeadAes256gcmV1]);
        } else {
            ensure!(profile.allowed_hpke_suites == [default]);
        }
        let (secret, sealed, info, aad) = match id {
            Surface::FileTransferKeyEnvelope => {
                let case = &files["surface_cases"]["file_transfer_key_envelope"];
                let header = canonical_json_bytes(&case["header"])?;
                (
                    bytes(&files["vectors"][0]["skRm_hex"])?,
                    base64url_encode(bytes(&case["sealed_hex"])?),
                    header.clone(),
                    header,
                )
            }
            Surface::MlsHistoryGrant => {
                let grant = &personal["hpke_grant"];
                let header = bytes(&grant["entries"][0]["info_hex"])?;
                (
                    bytes(&grant["recipient_private_hex"])?,
                    field(&grant["grant"]["entries"][0]["sealed_key_base64url"])?,
                    header.clone(),
                    header,
                )
            }
            Surface::KeyBackupRealmActorRecovery | Surface::KeyBackupRecoveryPublicKey => {
                let (private, kat, packet) = if *id == Surface::KeyBackupRealmActorRecovery {
                    (
                        &native["test_material"]["archive_private_hex"],
                        &native["kat"],
                        &native["native_packet"],
                    )
                } else {
                    (
                        &personal["hpke_grant"]["recipient_private_hex"],
                        &personal["root_backup"],
                        &personal["root_backup"]["envelope"],
                    )
                };
                (
                    bytes(private)?,
                    pack(&packet["encryption"]["aead"]["enc"], &packet["ciphertext"])?,
                    bytes(&kat["info_hex"])?,
                    bytes(&kat["aad_hex"])?,
                )
            }
            Surface::RealmActorContentBackupSealedHandover => {
                let kat = &native["private_handover"];
                let packet = &kat["sealed"];
                (
                    bytes(&native["test_material"]["next_archive_private_hex"])?,
                    pack(&packet["enc"], &packet["ciphertext_base64url"])?,
                    bytes(&kat["info_hex"])?,
                    bytes(&kat["aad_hex"])?,
                )
            }
        };
        ensure!(profile.info_equals_aad == (info == aad));
        ensure!(!open(&secret, &sealed, &info, &aad)?.is_empty());
        if !profile.info_equals_aad {
            for duplicate in [&info, &aad] {
                ensure!(open(&secret, &sealed, duplicate, duplicate).is_err());
            }
        }
        let mut altered = aad.clone();
        altered.push(0);
        ensure!(open(&secret, &sealed, &info, &altered).is_err());
        ensure!(open(&secret, &sealed, &altered, &aad).is_err());
    }
    Ok(())
}

#[test]
fn every_registered_hpke_surface_opens_its_vector_only_with_the_bound_inputs() -> Result<()> {
    verify_hpke_surfaces(&load_fixture_value(FIXTURE_FILE)?)
}
