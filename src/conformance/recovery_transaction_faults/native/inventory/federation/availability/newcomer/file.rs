//! Publish a real encrypted Blob inside the separately encrypted Message body.
use arkret_crypto::blob_aead::{ResolvedAttachmentGroupState, StreamEncryptParams};
use arkret_models_crypto::{
    AttachmentContentKeyContext, AttachmentContentKeySalt, EncryptedAttachmentGroupStateRef,
    EncryptedAttachmentKeyAlgorithm, EncryptedAttachmentKeyRef,
};

use super::*;

pub(super) const PLAINTEXT: &[u8] = b"attachment sent after joining but before the winning Add";

#[allow(clippy::too_many_arguments)]
pub(super) async fn publish(
    issuer: &Member,
    peer: &Member,
    group: &mut ArkretMlsGroup,
    peer_group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    reference: &EventId,
) -> Result<EventId> {
    let root_context =
        crate::harness::content::root_context(&issuer.client, group, reference).await?;
    let root = group.export_content_root(&root_context)?;
    let mut salt = [0u8; 32];
    getrandom::fill(&mut salt).map_err(anyhow::Error::msg)?;
    let context = AttachmentContentKeyContext {
        effective_scope: root_context.effective_scope.clone(),
        genesis_event_ref: root_context.genesis_event_ref.clone(),
        epoch: root_context.epoch,
        producer: group.local_content_endpoint()?,
        scheme: arkret_crypto::blob_aead::SCHEME_STREAM.into(),
        encryption_algorithm: arkret_crypto::blob_aead::ALG_STREAM_XCHACHA.into(),
        content_key_salt: AttachmentContentKeySalt::from_bytes(salt),
    };
    let key = arkret_crypto::content_history::derive_attachment_content_key(&root, &context)?;
    let params = StreamEncryptParams {
        key_ref: EncryptedAttachmentKeyRef {
            algorithm: EncryptedAttachmentKeyAlgorithm::Mls,
            group_state_ref: EncryptedAttachmentGroupStateRef::Event(reference.clone()),
        },
        content_context: context,
        digest_suite: realm.digest_suite_code().digest_suite(),
        media_type: "application/octet-stream".into(),
        segment_bytes: 262144,
    };
    let (ciphertext, descriptor) = arkret_crypto::blob_aead::encrypt_stream(
        PLAINTEXT,
        &key,
        &params,
        &|candidate: &EncryptedAttachmentGroupStateRef| {
            (candidate.event_id().ok().as_ref() == Some(reference)).then(|| {
                ResolvedAttachmentGroupState {
                    effective_scope: root_context.effective_scope.clone(),
                    genesis_event_ref: root_context.genesis_event_ref.clone(),
                    epoch: root_context.epoch,
                }
            })
        },
    )?;
    let uploaded = mls::upload_public_blob(&issuer.client, realm, &ciphertext).await?;
    ensure!(uploaded == descriptor.blob_ref().as_str());
    let file = arkret::ContentBlock::new(arkret::ContentBlockKind::File, "original.bin")
        .with_field("blob_ref", serde_json::to_value(descriptor.blob_ref())?)
        .with_field("filename", serde_json::json!("original.bin"))
        .with_field("mime_type", serde_json::json!("application/octet-stream"))
        .with_field("size_bytes", serde_json::json!(PLAINTEXT.len()))
        .with_field("attachments", serde_json::to_value([descriptor])?);
    let commit = crate::scenarios::message_mls_cross_station_live::submit_and_open_content(
        issuer,
        peer,
        group,
        peer_group,
        realm,
        strand,
        reference,
        file,
        root_context.effective_scope,
    )
    .await?;
    Ok(commit.event_ref)
}
