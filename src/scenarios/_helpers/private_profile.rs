//! Seal the registered private Profile slot against its original signed outer fields.
use anyhow::{Context as _, Result};
use arkret_crypto::content_history as crypto;
use arkret_models_crypto::*;
use arkret_wire::Event;

pub(crate) fn seal(
    event: &mut Event,
    producer: ContentEndpoint,
    root: &ContentRootBackupEntry,
    packet: &KeyBackup,
    plain: &[u8],
) -> Result<EventContentPreEncryptionHeader> {
    let basis = &root.root_context;
    let context = ContentContext {
        root_context: basis.clone(),
        root_ref: root.root_ref.clone(),
        purpose: ContentPurpose::EventBody,
        encryption_scheme: arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
        producer,
        content_key_salt: crypto::fresh_content_key_salt()?,
    };
    let key = crypto::derive_content_key(&root.root_base64url, &context)?;
    let commitment = crypto::content_key_commitment(&context, &key)?;
    let protection = ContentProtection {
        root_refs: vec![root.root_ref.clone()],
        backup_refs: vec![packet.backup_id.clone()],
        blob_refs: vec![],
    };
    let header = EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/json",
        context.encryption_scheme.clone(),
        basis.effective_scope.clone(),
        event.kind.as_str(),
        basis.epoch,
        basis.group_state_ref.clone(),
        arkret_canonical::canonical_json_string(event.actual_signer())?,
        EventContentRoutingContext::None,
        EventContentMaterial {
            content_context: context.clone(),
            outer_event: EventContentMaterial::outer_event_for(event)?,
            protection: protection.clone(),
            key_commitment: commitment.clone(),
        },
    )?;
    let encrypted = serde_json::to_value(EncryptedEnvelope {
        version: "1.0".into(),
        content_type: "application/json".into(),
        encryption_scheme: context.encryption_scheme,
        encryption_context: EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch: basis.epoch,
            group_state_ref: basis.group_state_ref.clone(),
            content_key_salt: context.content_key_salt,
            root_ref: root.root_ref.clone(),
            key_commitment: commitment,
            protection,
            routing_context: None,
        },
        ciphertext: crypto::seal_content(&root.root_base64url, &header, plain)?,
    })?;
    match event.kind {
        arkret_wire::EventKind::ProfileCreate => {
            event
                .payload
                .get_mut("object")
                .context("profile definition")?["encrypted_private_fields"] = encrypted;
        }
        arkret_wire::EventKind::ProfileUpdate => {
            let mut patch: arkret_wire::Patch = serde_json::from_value(
                event.payload.get("patch").context("profile patch")?.clone(),
            )?;
            patch.insert("encrypted_private_fields", encrypted)?;
            event
                .payload
                .insert("patch".into(), serde_json::to_value(patch)?);
        }
        _ => anyhow::bail!("private Profile encryption requires create or update"),
    }
    Ok(header)
}
