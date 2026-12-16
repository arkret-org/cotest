//! Mutate RFC 9420 fixture bytes while preserving every unrelated signed field.
use std::ops::Range;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signer, SigningKey};

fn vector(bytes: &[u8], cursor: &mut usize) -> Result<Range<usize>> {
    let first = *bytes.get(*cursor).context("TLS vector prefix")?;
    let width = 1usize << (first >> 6);
    ensure!(width <= 4, "reserved TLS vector length");
    let mut size = usize::from(first & 0x3f);
    for offset in 1..width {
        size =
            (size << 8) | usize::from(*bytes.get(*cursor + offset).context("TLS vector length")?);
    }
    *cursor += width;
    let range = *cursor..cursor.checked_add(size).context("TLS vector overflow")?;
    ensure!(range.end <= bytes.len(), "truncated TLS vector");
    *cursor = range.end;
    Ok(range)
}

fn encoded_vector(bytes: &[u8]) -> Result<Vec<u8>> {
    let size = bytes.len();
    let mut encoded = if size < 64 {
        vec![size as u8]
    } else if size < 16384 {
        ((size as u16) | 0x4000).to_be_bytes().to_vec()
    } else {
        ensure!(size < (1 << 30));
        ((size as u32) | 0x80000000).to_be_bytes().to_vec()
    };
    encoded.extend(bytes);
    Ok(encoded)
}

pub(super) fn mutate(info: &[u8], fault: &str, key: &SigningKey) -> Result<Vec<u8>> {
    ensure!(
        info.get(..4) == Some([0, 1, 0, 4].as_slice()),
        "expected RFC MLSMessage(GroupInfo)"
    );
    // GroupContext: version, suite, group_id, epoch, tree_hash,
    // confirmed_transcript_hash, extensions. GroupInfo then adds its own
    // extensions, confirmation_tag, signer and signature (RFC 9420 section 12.4).
    let mut cursor = 8;
    vector(info, &mut cursor)?;
    cursor += 8;
    vector(info, &mut cursor)?;
    let transcript = vector(info, &mut cursor)?;
    vector(info, &mut cursor)?;
    let extension_start = cursor;
    let extensions = vector(info, &mut cursor)?;
    let extension_end = cursor;
    vector(info, &mut cursor)?;
    cursor += 4;
    let tbs_end = cursor;
    let signature = vector(info, &mut cursor)?;
    ensure!(cursor == info.len() && signature.len() == 64);
    let mut tbs = info[4..tbs_end].to_vec();
    match fault {
        "wrong_post_transcript" => {
            ensure!(!transcript.is_empty(), "post-Commit transcript required");
            let byte = tbs
                .get_mut(transcript.start - 4)
                .context("confirmed transcript hash")?;
            *byte ^= 1;
        }
        "no_external_pub" => {
            let mut position = extensions.start;
            let mut kept = Vec::new();
            let mut removed = 0;
            while position < extensions.end {
                let start = position;
                let kind = u16::from_be_bytes(
                    info.get(position..position + 2)
                        .context("extension type")?
                        .try_into()?,
                );
                position += 2;
                vector(info, &mut position)?;
                if kind == 4 {
                    removed += 1;
                } else {
                    kept.extend(&info[start..position]);
                }
            }
            ensure!(
                position == extensions.end && removed == 1,
                "one external_pub extension required"
            );
            tbs.splice(
                extension_start - 4..extension_end - 4,
                encoded_vector(&kept)?,
            );
        }
        _ => anyhow::bail!("unknown GroupInfo mutation {fault}"),
    }
    let mut signed = encoded_vector(b"MLS 1.0 GroupInfoTBS")?;
    signed.extend(encoded_vector(&tbs)?);
    let signature = key.sign(&signed);
    key.verifying_key().verify_strict(&signed, &signature)?;
    let mut result = info[..4].to_vec();
    result.extend(tbs);
    result.extend(encoded_vector(&signature.to_bytes())?);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_preflight_public_material_faults_preserve_signature_and_target_the_rfc_gate()
    -> Result<()> {
        use arkret_wire::{AccountId, ActorId, DeviceId, DidCoreId, RealmId, ScopeRef};
        let key = SigningKey::from_bytes(&[17; 32]);
        let account = AccountId::new(
            DidCoreId::new("ak:did_core:web:material-fixture.example")?,
            DidCoreId::new("ak:did_core:web:material-station.example")?,
        );
        let identity = arkret::ArkretMlsIdentity::new_human_device(
            ActorId::account(account.clone()),
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000071")?,
            arkret::ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
        )?
        .with_endpoint_auth_bundle(arkret_crypto::test_support::codec_only_anchor(
            account,
            DeviceId::new("ak:device:01904100-0000-7000-8000-000000000071")?,
            key.to_bytes(),
        )?)?;
        let scope = ScopeRef::realm(RealmId::new(
            "ak:realm:AQdmOQIzsGDs6LjeW5Icy92GXh1n9_6SGgVCJJ_2a3FV",
        )?);
        let binding = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
        let mut group = identity.create_group_with_governance_binding(&scope, &binding)?;
        let base = arkret_wire::EventId::from_event_digest(&arkret_wire::Hash::new(
            arkret_canonical::sha256_digest(b"material-fault-unit-base"),
        )?)?;
        let next = arkret::MlsGovernanceBindingPayload::new(scope.clone(), Some(base), 0, 1, 0)?;
        let commit = group.self_update_commit_with_governance_binding(&next)?;
        let (info, tree) = group.pending_public_group_state_bytes(&commit, &next)?;
        let altered = mutate(&info, "wrong_post_transcript", &key)?;
        ensure!(altered != info);
        arkret::MlsPublicGroupTracker::from_external(
            &altered,
            &tree,
            scope.canonical_mls_group_id()?.as_str(),
            1,
        )
        .context("resigned post-Commit transcript remains RFC-valid")?;
        let missing = mutate(&info, "no_external_pub", &key)?;
        let tracker = arkret::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            scope.canonical_mls_group_id()?.as_str(),
            1,
        )?;
        tracker.verify_publication(&info, &tree)?;
        ensure!(tracker.verify_publication(&altered, &tree).is_err());
        arkret::MlsPublicGroupTracker::from_external(
            &missing,
            &tree,
            scope.canonical_mls_group_id()?.as_str(),
            1,
        )
        .context("external_pub omission preserves the other RFC checks")?;
        ensure!(tracker.verify_publication(&missing, &tree).is_err());
        println!(
            "[mls-material-fault-preflight] resigned_transcript_rfc_valid=1 missing_external_pub_rejected=1 runtime_station_credit=0"
        );
        Ok(())
    }
}
