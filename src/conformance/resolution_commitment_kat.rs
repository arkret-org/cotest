//! Resolution-commitment Known-Answer Tests (`resolution-commitment-fixture.json`).
//!
//! Executes `arkret/spec/v1/artifacts/fixtures/resolution-commitment-fixture.json`
//! (`ak.suite.identity.resolution_commitment.v1`) against SDK DID WebVH skeleton
//! derivation, log/chain verification, canonical SHA-256 history heads, `did:key`
//! synthetic version commitments, and core-ID projection.

use anyhow::{Context, Result, bail, ensure};
use arkret_canonical::{canonical_sha256, sha256_hex, sha256_multihash_base58btc};
use arkret_identity::verify_did_webvh_v1_chain;
use arkret_signatures::webvh::skeleton::{
    derive_webvh_scid, finalize_webvh_scid_substitution, webvh_entry_hash_preimage,
};
use arkret_wire::{Did, project_did_to_core_id};
use serde_json::{Value, json};

use super::load_artifact_json;

const FIXTURE_PATH: &str = "fixtures/resolution-commitment-fixture.json";
pub const RESOLUTION_COMMITMENT_KAT_ENTRYPOINT: &str = "ak.suite.identity.resolution_commitment.v1";

pub fn run_resolution_commitment_kat_suite() -> Result<()> {
    let fixture = load_artifact_json(FIXTURE_PATH)?;
    ensure!(
        fixture["runner"]["kind"] == "known_answer_tests"
            && fixture["runner"]["entrypoint"] == RESOLUTION_COMMITMENT_KAT_ENTRYPOINT,
        "resolution-commitment KAT runner metadata drifted"
    );

    let vectors = fixture["vectors"]
        .as_array()
        .context("resolution-commitment vectors[] missing")?;
    let mut expected = std::collections::BTreeSet::from([
        "human_pcr",
        "agent_inception",
        "calendar_service",
        "schema_service",
        "websocket_service",
    ]);

    for vector in vectors {
        let evidence_id = vector["evidence_id"]
            .as_str()
            .context("vector.evidence_id missing")?;
        ensure!(
            expected.remove(evidence_id),
            "duplicate or unregistered resolution evidence {evidence_id}"
        );
        let adapter_version = vector["adapter_version"]
            .as_str()
            .context("vector.adapter_version missing")?;
        let commitment = &vector["commitment"];
        let did_str = commitment["did"]
            .as_str()
            .with_context(|| format!("{evidence_id}: commitment.did missing"))?;
        let did = Did::new(did_str.to_owned())
            .map_err(|err| anyhow::anyhow!("{evidence_id}: invalid DID {did_str}: {err}"))?;
        let projected = project_did_to_core_id(&did)
            .map_err(|err| anyhow::anyhow!("{evidence_id}: project DID failed: {err}"))?;
        let expected_core_id = vector["projected_core_id"]
            .as_str()
            .with_context(|| format!("{evidence_id}: projected_core_id missing"))?;
        ensure!(
            projected.as_str() == expected_core_id,
            "{evidence_id}: projected_core_id mismatch: expected {expected_core_id}, got {}",
            projected.as_str()
        );

        match adapter_version {
            "did:key:1" => verify_did_key_vector(evidence_id, &did, commitment)?,
            "did:webvh:1.0" => verify_webvh_vector(evidence_id, vector, &did, commitment)?,
            other => bail!("{evidence_id}: unsupported adapter_version {other}"),
        }
    }

    ensure!(
        expected.is_empty(),
        "missing resolution evidence: {expected:?}"
    );
    Ok(())
}

fn verify_did_key_vector(evidence_id: &str, did: &Did, commitment: &Value) -> Result<()> {
    ensure!(
        did.method() == "key",
        "{evidence_id}: expected did:key method"
    );
    let digest = sha256_hex(did.as_str().as_bytes());
    let expected_head = format!("sha256:{digest}");
    let expected_version = format!("synthetic-did-sha256:{digest}");
    ensure!(
        commitment["method_history_head"].as_str() == Some(expected_head.as_str()),
        "{evidence_id}: did:key method_history_head mismatch"
    );
    ensure!(
        commitment["version_id"].as_str() == Some(expected_version.as_str()),
        "{evidence_id}: did:key version_id mismatch"
    );
    Ok(())
}

fn verify_webvh_vector(
    evidence_id: &str,
    vector: &Value,
    did: &Did,
    commitment: &Value,
) -> Result<()> {
    ensure!(
        did.method() == "webvh",
        "{evidence_id}: expected did:webvh method"
    );
    let verified_entry = &vector["verified_entry"];
    ensure!(
        verified_entry["state"]["id"].as_str() == Some(did.as_str()),
        "{evidence_id}: verified_entry state.id differs from commitment.did"
    );
    let version_id = verified_entry["versionId"]
        .as_str()
        .with_context(|| format!("{evidence_id}: verified_entry.versionId missing"))?;
    ensure!(
        commitment["version_id"].as_str() == Some(version_id),
        "{evidence_id}: commitment.version_id differs from verified_entry.versionId"
    );

    let computed_head = canonical_sha256(verified_entry)?;
    ensure!(
        commitment["method_history_head"].as_str() == Some(computed_head.as_str()),
        "{evidence_id}: commitment.method_history_head mismatch: computed {computed_head}"
    );

    // Negative sensitivity: changing verified_entry breaks method_history_head.
    let mut mutated_entry = verified_entry.clone();
    mutated_entry["versionTime"] = json!("2099-01-01T00:00:00Z");
    ensure!(
        canonical_sha256(&mutated_entry)? != computed_head,
        "{evidence_id}: canonical head hash ignored entry mutation"
    );

    let scid = verified_entry["parameters"]["scid"].as_str();
    if let Some(preliminary) = vector.get("preliminary_entry") {
        let derived_scid = derive_webvh_scid(preliminary)
            .map_err(|err| anyhow::anyhow!("{evidence_id}: derive_webvh_scid failed: {err}"))?;
        ensure!(
            scid == Some(derived_scid.as_str()),
            "{evidence_id}: derived SCID {derived_scid} != verified_entry.parameters.scid {scid:?}"
        );
        let substituted = finalize_webvh_scid_substitution(preliminary, &derived_scid)
            .map_err(|err| anyhow::anyhow!("{evidence_id}: SCID substitution failed: {err}"))?;
        ensure!(
            substituted["state"] == verified_entry["state"]
                && substituted["parameters"] == verified_entry["parameters"],
            "{evidence_id}: finalized preliminary skeleton differs from verified_entry"
        );
        verify_did_webvh_v1_chain(did, std::slice::from_ref(verified_entry))
            .map_err(|err| anyhow::anyhow!("{evidence_id}: verify_did_webvh_v1_chain: {err}"))?;

        let mut tampered_chain = verified_entry.clone();
        tampered_chain["versionId"] = json!("1-Qmaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        ensure!(
            verify_did_webvh_v1_chain(did, std::slice::from_ref(&tampered_chain)).is_err(),
            "{evidence_id}: tampered versionId was unexpectedly accepted"
        );
    }

    if let Some(native_ref) = vector.get("native_history_ref").and_then(Value::as_str) {
        let (file, pointer) = native_ref
            .split_once('#')
            .with_context(|| format!("{evidence_id}: malformed native_history_ref {native_ref}"))?;
        let target = load_artifact_json(&format!("fixtures/{file}"))?;
        let history = target
            .pointer(pointer)
            .with_context(|| format!("{evidence_id}: pointer {pointer} missing in {file}"))?;
        let entries = history["log_entries"]
            .as_array()
            .with_context(|| format!("{evidence_id}: log_entries missing"))?;
        let idx = vector["native_entry_index"]
            .as_u64()
            .with_context(|| format!("{evidence_id}: native_entry_index missing"))?
            as usize;
        ensure!(
            idx < entries.len(),
            "{evidence_id}: native_entry_index {idx} out of bounds"
        );
        ensure!(
            entries[idx] == *verified_entry,
            "{evidence_id}: verified_entry diverges from {native_ref}[{idx}]"
        );
        let prev_anchor = if idx == 0 {
            verified_entry["parameters"]["scid"]
                .as_str()
                .context("genesis entry missing scid")?
        } else {
            entries[idx - 1]["versionId"]
                .as_str()
                .context("predecessor entry missing versionId")?
        };
        let preimage = webvh_entry_hash_preimage(verified_entry, prev_anchor);
        let expected_hash =
            sha256_multihash_base58btc(&arkret_canonical::canonical_json_bytes(&preimage)?);
        let expected_vid = format!("{}-{expected_hash}", idx + 1);
        ensure!(
            version_id == expected_vid,
            "{evidence_id}: entry versionId mismatch: expected {expected_vid}, got {version_id}"
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_commitment_kat_vectors_match_sdk() {
        run_resolution_commitment_kat_suite().expect("resolution commitment KAT suite");
    }
}
