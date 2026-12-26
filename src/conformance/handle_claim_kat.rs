//! Handle-claim closed-transcript Known-Answer Tests (`handle-claim-kat.json`).
//!
//! Executes `arkret/spec/v1/artifacts/fixtures/handle-claim-kat.json`
//! (`ak.suite.handle_claim.closed_transcripts.v1`) against the real SDK types
//! and digest/signing-transcript helpers in
//! `arkret_models_identity::handle_claim`.

use anyhow::{Context, Result, bail, ensure};
use arkret_models_identity::handle_claim::{
    HandleClaim, HandleClaimCore, HandleClaimRevocation, handle_claim_proof_signing_bytes,
};
use serde_json::{Value, json};

use super::load_artifact_json;

const FIXTURE_PATH: &str = "fixtures/handle-claim-kat.json";
pub const HANDLE_CLAIM_KAT_ENTRYPOINT: &str = "ak.suite.handle_claim.closed_transcripts.v1";

pub fn run_handle_claim_kat_suite() -> Result<()> {
    let fixture = load_artifact_json(FIXTURE_PATH)?;
    ensure!(
        fixture["runner"]["kind"] == "known_answer_tests"
            && fixture["runner"]["entrypoint"] == HANDLE_CLAIM_KAT_ENTRYPOINT,
        "handle-claim KAT runner metadata drifted"
    );
    ensure!(
        fixture["canonicalization"] == "RFC8785_JCS",
        "unexpected canonicalization algorithm in {FIXTURE_PATH}"
    );

    let core_value = &fixture["core"]["preimage"];
    let core: HandleClaimCore =
        serde_json::from_value(core_value.clone()).context("parse handle-claim core preimage")?;
    core.validate().context("validate handle-claim core KAT")?;
    let actual_core_digest = core.claim_digest()?;
    let expected_core_digest = fixture["core"]["expected_digest"]
        .as_str()
        .context("core.expected_digest missing")?;
    ensure!(
        actual_core_digest.as_str() == expected_core_digest,
        "handle-claim core digest mismatch: expected {expected_core_digest}, got {}",
        actual_core_digest.as_str()
    );

    let revocation_value = &fixture["revocation"]["preimage"];
    let revocation: HandleClaimRevocation = serde_json::from_value(revocation_value.clone())
        .context("parse handle-claim revocation preimage")?;
    let actual_revocation_digest = revocation.digest()?;
    let expected_revocation_digest = fixture["revocation"]["expected_digest"]
        .as_str()
        .context("revocation.expected_digest missing")?;
    ensure!(
        actual_revocation_digest.as_str() == expected_revocation_digest,
        "handle-claim revocation digest mismatch: expected {expected_revocation_digest}, got {}",
        actual_revocation_digest.as_str()
    );

    let status_value = &fixture["status"]["preimage"];
    let status: HandleClaim = serde_json::from_value(status_value.clone())
        .context("parse handle-claim status preimage")?;
    status
        .validate()
        .context("validate handle-claim status KAT")?;
    ensure!(
        status.claim_digest()?.as_str() == expected_core_digest,
        "status claim_digest diverged from core.expected_digest"
    );
    let actual_status_digest = status.status_digest()?;
    let expected_status_digest = fixture["status"]["expected_digest"]
        .as_str()
        .context("status.expected_digest missing")?;
    ensure!(
        actual_status_digest.as_str() == expected_status_digest,
        "handle-claim status digest mismatch: expected {expected_status_digest}, got {}",
        actual_status_digest.as_str()
    );
    status
        .validate_remote_resolution(
            None,
            Some(&status.claim.subject_account_id),
            std::slice::from_ref(&status.verifier_id),
            status.evaluated_at,
        )
        .context("remote handle-claim resolution failed on positive KAT")?;

    // Validation fixes the issuer attestation at slot 0. Build the transcript
    // from that wire proof independently of the expected signing object.
    let signing_bytes = handle_claim_proof_signing_bytes(&core.proofs[0])?;
    let mut expected_signing_bytes = b"ak.handle_claim_proof.v1\n".to_vec();
    expected_signing_bytes.extend(arkret_canonical::canonical_json_bytes(
        &fixture["proof_signing_input"],
    )?);
    ensure!(
        signing_bytes == expected_signing_bytes,
        "handle-claim proof signing transcript drifted from fixture KAT"
    );

    let negative_cases = fixture["negative_cases"]
        .as_array()
        .context("negative_cases missing")?;
    ensure!(
        !negative_cases.is_empty(),
        "handle-claim KAT negative_cases must not be empty"
    );
    let mut seen = std::collections::BTreeSet::new();
    for case in negative_cases {
        let id = case["case_id"].as_str().context("negative case_id")?;
        ensure!(seen.insert(id), "duplicate negative case {id}");
        let (base, mutation, expected) = match id {
            "bare_core_hash" => ("core", "omit_domain", "digest_mismatch"),
            "omitted_nullable_audience" => ("core", "remove_audience", "decode_error"),
            "swapped_proof_role" => ("core", "first_proof_as_holder_acceptance", "invalid"),
            "stale_status" => ("status", "resolve_at_cache_expires_at", "invalid"),
            "expired_core" => ("status", "resolve_at_claim_expires_at", "invalid"),
            "revoker_account_station_mismatch" => (
                "revocation",
                "substitute_revoker_station_and_rebind_digests",
                "invalid",
            ),
            "revocation_digest_mismatch" => (
                "revocation",
                "zero_proof_digest_and_rebind_status",
                "invalid",
            ),
            "unknown_extension" => ("status", "add_unknown_extension", "decode_error"),
            _ => bail!("unregistered handle claim case {id}"),
        };
        ensure!(
            case["input"] == json!({"base":base, "mutation":mutation}),
            "{id}: incorrect mutation"
        );
        run_negative_case(id, core_value, revocation_value, status_value)?;
        ensure!(case["expected"] == expected, "{id}: wrong rejection stage");
    }
    ensure!(
        seen.len() == 8,
        "incomplete negative handle claim inventory"
    );

    Ok(())
}

fn run_negative_case(
    name: &str,
    core_value: &Value,
    revocation_value: &Value,
    status_value: &Value,
) -> Result<()> {
    match name {
        "bare_core_hash" => {
            // Core claim digest uses the `ak.handle_claim_proof.v1\n` domain prefix,
            // never a bare canonical JSON SHA-256 hash.
            let mut stripped = core_value.clone();
            if let Some(obj) = stripped.as_object_mut() {
                obj.remove("proofs");
            }
            let bare_hash = arkret_canonical::canonical_sha256(&stripped)?;
            let core: HandleClaimCore = serde_json::from_value(core_value.clone())?;
            ensure!(
                core.claim_digest()?.as_str() != bare_hash,
                "bare_core_hash collided with domain-separated claim_digest"
            );
        }
        "omitted_nullable_audience" => {
            let mut missing_audience = core_value.clone();
            missing_audience
                .as_object_mut()
                .context("core object")?
                .remove("audience");
            ensure!(
                serde_json::from_value::<HandleClaimCore>(missing_audience).is_err(),
                "omitted_nullable_audience must fail strict deserialization"
            );
        }
        "swapped_proof_role" => {
            let mut swapped = core_value.clone();
            swapped["proofs"][0]["proof_purpose"] = json!("holder_acceptance");
            let core: HandleClaimCore = serde_json::from_value(swapped)?;
            ensure!(
                core.validate().is_err(),
                "swapped_proof_role must fail core validation"
            );
        }
        "stale_status" => {
            let status: HandleClaim = serde_json::from_value(status_value.clone())?;
            ensure!(
                status
                    .validate_remote_resolution(
                        None,
                        Some(&status.claim.subject_account_id),
                        std::slice::from_ref(&status.verifier_id),
                        status.cache_expires_at,
                    )
                    .is_err(),
                "stale_status must fail at cache_expires_at"
            );
        }
        "expired_core" => {
            let status: HandleClaim = serde_json::from_value(status_value.clone())?;
            let past_expiry = status.claim.expires_at.context("core expires_at")?;
            ensure!(
                status
                    .validate_remote_resolution(
                        None,
                        Some(&status.claim.subject_account_id),
                        std::slice::from_ref(&status.verifier_id),
                        past_expiry,
                    )
                    .is_err(),
                "expired_core must fail at claim expiry"
            );
        }
        "revoker_account_station_mismatch" => {
            let mut status = status_value.clone();
            status["status"] = json!("revoked");
            status["verified_at"] = Value::Null;
            let mut revocation = revocation_value.clone();
            revocation["revoker"]["subject_account_id"]["station_id"] =
                json!("ak:did_core:webvh:z6mkotherstation");
            let parsed_rev: HandleClaimRevocation = serde_json::from_value(revocation.clone())?;
            revocation["proof"]["payload_digest"] = json!(parsed_rev.digest()?.as_str());
            status["revocation"] = revocation;
            let mut parsed: HandleClaim = serde_json::from_value(status)?;
            parsed.status_proof.payload_digest = Some(parsed.status_digest()?);
            ensure!(
                parsed.validate().is_err(),
                "revoker_account_station_mismatch must fail validation"
            );
        }
        "revocation_digest_mismatch" => {
            let mut status = status_value.clone();
            status["status"] = json!("revoked");
            status["verified_at"] = Value::Null;
            let mut revocation = revocation_value.clone();
            revocation["proof"]["payload_digest"] = json!(format!("sha256:{}", "00".repeat(32)));
            status["revocation"] = revocation;
            let mut parsed: HandleClaim = serde_json::from_value(status)?;
            parsed.status_proof.payload_digest = Some(parsed.status_digest()?);
            ensure!(
                parsed.validate().is_err(),
                "revocation_digest_mismatch must fail validation"
            );
        }
        "unknown_extension" => {
            let mut extended = status_value.clone();
            extended["unknown_extension"] = json!("forbidden");
            ensure!(
                serde_json::from_value::<HandleClaim>(extended).is_err(),
                "unknown_extension must fail deny_unknown_fields deserialization"
            );
        }
        other => bail!("unhandled handle-claim negative KAT case: {other}"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_claim_kat_vectors_match_sdk() {
        run_handle_claim_kat_suite().expect("handle claim KAT suite");
    }
}
