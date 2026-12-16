//! Seal business history against the accepted group state and the enrolled leaf.
use anyhow::Result;
use arkret_crypto::content_history as crypto;
use arkret_models_crypto::*;
use arkret_wire::Event;

pub(crate) fn seal(
    event: &mut Event,
    producer: ContentEndpoint,
    root: &ContentRootBackupEntry,
    packet: &KeyBackup,
    plain: &[u8],
    sender: String,
) -> Result<EventContentPreEncryptionHeader> {
    let basis = &root.root_context;
    anyhow::ensure!(
        event.kind == arkret_wire::EventKind::MessageCreate
            && event.scope_ref == basis.effective_scope
    );
    let context = arkret_models_crypto::ContentKdfContext {
        root_ref: root.root_ref.clone(),
        purpose: ContentPurpose::EventBody,
        encryption_scheme: arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        encryption_algorithm: ContentEncryptionAlgorithm::Aes128Gcm,
        producer,
        content_key_salt: crypto::fresh_content_key_salt()?,
    }
    .resolve(basis.clone())?;
    let key = crypto::derive_content_key(&root.root_base64url, &context)?;
    let commitment = crypto::content_key_commitment(&context, &key)?;
    let protection = ContentProtection {
        root_refs: vec![root.root_ref.clone()],
        backup_refs: vec![packet.backup_id.clone()],
        blob_refs: vec![],
    };
    let header = EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        "application/vnd.arkret.message+json",
        context.encryption_scheme.clone(),
        basis.effective_scope.clone(),
        event.kind.as_str(),
        basis.epoch,
        basis.group_state_ref.clone(),
        sender,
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
        content_type: "application/vnd.arkret.message+json".into(),
        encryption_scheme: context.encryption_scheme.clone(),
        encryption_context: EncryptedEnvelopeEncryptionContext::EpochContent {
            epoch: basis.epoch,
            group_state_ref: basis.group_state_ref.clone(),
            content_key_salt: context.content_key_salt.clone(),
            root_ref: root.root_ref.clone(),
            key_commitment: commitment,
            protection,
            routing_context: None,
        },
        ciphertext: crypto::seal_content(&root.root_base64url, &header, plain)?,
    })?;
    event.payload.remove("content");
    event.payload.insert("encrypted_content".into(), encrypted);
    Ok(header)
}
