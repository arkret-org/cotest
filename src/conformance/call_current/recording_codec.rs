//! Reference-epoch recording vectors through the SDK exporter and stream decoder.
//! The fixture supplies the qualified source. Native admission uses the live suite.
use anyhow::{Context, Result, bail, ensure};
use arkret_crypto::call_recording::{recording_segment_aad, recording_segment_nonce};
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingArtifact, recording_stream_geometry, validate_recording_nonce_prefix,
};
use serde_json::{Value, json};

fn bytes(value: &Value) -> Result<Vec<u8>> {
    Ok(arkret_canonical::base64url_decode(
        value.as_str().context("encoded fixture bytes")?,
    )?)
}

fn open(
    artifact: Value,
    start: &Value,
    source: &Value,
    ciphertext: &[u8],
    expected: Option<&Value>,
) -> Result<Vec<u8>> {
    let key_ref = &artifact["encryption"]["key_ref"];
    ensure!(key_ref == &start["payload"]["capture_metadata"]["key_ref"]);
    ensure!(key_ref["group_state_ref"] == source["group_state_event_ref"]);
    ensure!(
        source["effective_scope"]
            == json!({"kind":"call","parent_scope":start["scope_ref"],"call_id":artifact["call_id"]})
    );
    ensure!(
        artifact["scope_ref"] == start["scope_ref"]
            && artifact["recording_start_event_id"] == start["event_id"]
    );
    ensure!(
        artifact["call_id"] == start["payload"]["call_id"]
            && artifact["recording_id"] == start["payload"]["recording_id"]
    );
    ensure!(artifact["produced_by"] == start["payload"]["capture_producer"]);
    let artifact: CallRecordingArtifact = serde_json::from_value(artifact)?;
    let key = arkret::mls::mls_exporter_from_secret(
        &bytes(&source["exporter_secret"])?,
        arkret_wire::ExporterLabelId::RTC_RECORDING_KEY_V1,
        &arkret_canonical::canonical_json_bytes(&artifact.encryption.context)?,
        32,
    )?;
    if let Some(expected) = expected {
        ensure!(
            key.as_slice() == bytes(&expected["key"])?,
            "recording exporter key differs"
        );
        let encryption = &artifact.encryption;
        let (_, count) = recording_stream_geometry(artifact.size_bytes, encryption.segment_bytes)?;
        let prefix = validate_recording_nonce_prefix(&encryption.nonce_prefix)?;
        let aad = expected["segment_aad"]
            .as_array()
            .context("segment AAD vector")?;
        let nonces = expected["segment_nonces"]
            .as_array()
            .context("segment nonce vector")?;
        ensure!(aad.len() == count as usize && nonces.len() == aad.len());
        for index in 0..count {
            let last = index + 1 == count;
            ensure!(
                recording_segment_aad(encryption, &artifact.media_type, index, last)?
                    == bytes(&aad[index as usize])?,
                "recording AAD differs at segment {index}"
            );
            ensure!(
                recording_segment_nonce(&prefix, index, last)?.as_slice()
                    == bytes(&nonces[index as usize])?,
                "recording nonce differs at segment {index}"
            );
        }
    }
    let key = key
        .as_slice()
        .try_into()
        .context("recording exporter width")?;
    Ok(arkret_crypto::call_recording::decrypt_recording(key, &artifact, ciphertext)?.to_vec())
}

pub(super) fn evaluate(kat: &Value, name: &str) -> Result<&'static str> {
    let vectors = kat["vectors"]
        .as_array()
        .context("recording reference vectors")?;
    let positive = vectors.iter().find(|v| v["name"] == name);
    let vector = positive
        .or(vectors.first())
        .context("empty recording vectors")?;
    let mut artifact = vector["artifact"].clone();
    let mut start = kat["start_event"].clone();
    let mut source = kat["qualified_source"].clone();
    let mut ciphertext = bytes(&vector["expected"]["ciphertext"])?;
    if positive.is_none() {
        let width = usize::try_from(
            artifact["encryption"]["segment_bytes"]
                .as_u64()
                .context("segment size")?,
        )? + 16;
        let encryption = &mut artifact["encryption"];
        match name {
            "tag_changed_digest_updated" => *ciphertext.last_mut().context("ciphertext tag")? ^= 1,
            "truncate_updated_length_and_digest" => ciphertext.truncate(width),
            "append_updated_length_and_digest" => ciphertext.extend_from_within(..16),
            "segment_reordered" => ciphertext.rotate_left(width),
            "wrong_aad_media_type" => artifact["media_type"] = json!("video/mp4"),
            "wrong_epoch_secret" => {
                source["exporter_secret"] = json!(arkret_canonical::base64url_encode([0u8; 32]))
            }
            "prefix_padding" | "prefix_noncanonical_tail" => {
                let mut prefix = encryption["nonce_prefix"]
                    .as_str()
                    .context("nonce prefix")?
                    .to_owned();
                if name == "prefix_padding" {
                    prefix.push_str("==");
                } else {
                    prefix.pop();
                    prefix.push('h');
                }
                encryption["nonce_prefix"] = json!(prefix);
            }
            "prefix_short" => {
                encryption["nonce_prefix"] = json!(arkret_canonical::base64url_encode([0u8; 18]))
            }
            "legacy_whole_algorithm" => {
                encryption["encryption_algorithm"] = json!("mls_exporter_aead_xchacha20poly1305")
            }
            "legacy_aes_stream_algorithm" => {
                encryption["encryption_algorithm"] = json!("mls_exporter_aead_aes_256_gcm_stream")
            }
            "scheme_mirror" => encryption["scheme"] = json!("ak.blob.stream_aead.v1"),
            "plaintext_size_mirror" => encryption["plaintext_size"] = json!(1041),
            "missing_start_key_ref" => {
                start["payload"]["capture_metadata"]
                    .as_object_mut()
                    .context("capture metadata")?
                    .remove("key_ref");
            }
            "changed_key_ref_encoding" => {
                let encoded = encryption["key_ref"]["group_state_ref"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("ak:event:"))
                    .context("state Event")?;
                let digest = arkret_canonical::base64url_decode(encoded)?;
                encryption["key_ref"]["group_state_ref"] =
                    json!(format!("sha256:{}", hex::encode(&digest[1..])));
            }
            "wrong_source_scope" => {
                source["effective_scope"] = json!({"kind":"realm","realm_id":"ak:realm:wrong"})
            }
            "wrong_source_event" => {
                source["group_state_event_ref"] = source["genesis_event_ref"].clone()
            }
            "wrong_context_start" => {
                encryption["context"]["recording_start_event_id"] =
                    source["genesis_event_ref"].clone()
            }
            "wrong_segment_bytes" => encryption["segment_bytes"] = json!(2048),
            "invalid_ciphertext_length_gap" => artifact["size_bytes"] = json!(width + 1),
            _ => bail!("unknown recording codec case {name}"),
        }
        if matches!(
            name,
            "tag_changed_digest_updated"
                | "truncate_updated_length_and_digest"
                | "append_updated_length_and_digest"
                | "segment_reordered"
        ) {
            artifact["size_bytes"] = json!(ciphertext.len());
            artifact["blob_ref"] = json!(format!(
                "ak:blob:{}",
                arkret_canonical::sha256_digest(&ciphertext)
            ));
        }
    }
    let plaintext = bytes(&vector["plaintext"])?;
    Ok(
        match open(
            artifact,
            &start,
            &source,
            &ciphertext,
            positive.map(|v| &v["expected"]),
        ) {
            Ok(actual) if actual == plaintext => "accept",
            Ok(_) => bail!("recording codec produced different plaintext"),
            Err(e) if positive.is_some() => return Err(e),
            Err(_) => "reject",
        },
    )
}
