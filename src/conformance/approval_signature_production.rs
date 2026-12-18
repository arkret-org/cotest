//! Actual SDK byte/signature consumers; authority state obligations stay open.
use anyhow::{Context, Result, ensure};
use arkret_canonical::base64url::{base64url_decode, base64url_encode};
use arkret_identity::jws::resolve_ed25519_pubkey_from_document;
use arkret_signatures::PublicKeyMaterial;
use arkret_signatures::approval_signature::approval_signature_signing_bytes;
use arkret_signatures::proof::verify_ed25519_raw_transcript_signature;
use arkret_wire::ApprovalSignature;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

use super::{CaseExecutionResult, SuiteExecutionResult};

pub const APPROVAL_SIGNATURE_ENTRYPOINT: &str = "ak.suite.authz.approval_signature.v1";
pub const FIXTURE: &str = "approval-signature-kat-fixture.json";
pub(super) const REVIEWED_CASES: [&str; 32] = [
    "ak.vector.authz.approval_signature_bytes.v1",
    "ak.vector.authz.approval_signature_governance_context.v1",
    "ak.vector.authz.approval_signature_operation_target.v1",
    "reject_substituted_request_canonical_digest",
    "reject_substituted_event_id",
    "reject_substituted_realm_id",
    "reject_substituted_action",
    "reject_substituted_operation",
    "reject_substituted_initiating_actor_station",
    "reject_substituted_grant_id",
    "reject_substituted_approval_context_branch",
    "reject_substituted_nonce",
    "reject_substituted_approved_at",
    "reject_substituted_approver_did",
    "reject_operation_target_digest_substituted",
    "reject_signature_over_input_without_domain_prefix",
    "reject_signature_over_a_digest_of_the_input",
    "reject_producer_proof_jws_presented_as_approval_proof",
    "reject_flipped_signature_bit",
    "reject_non_empty_jws_payload_segment",
    "reject_substituted_verification_method",
    "reject_missing_input_member",
    "reject_null_filled_absent_member",
    "reject_extra_input_member",
    "reject_proof_inside_input",
    "reject_governance_context_carrying_grant_id",
    "reject_governance_context_carrying_governance_configuration_reference",
    "reject_event_target_without_event_id",
    "reject_operation_target_carrying_event_id",
    "reject_unregistered_operation_token",
    "reject_short_nonce",
    "reject_present_and_empty_approval_signatures",
];

fn string<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row[key]
        .as_str()
        .with_context(|| format!("approval KAT lacks {key}"))
}

fn public_key(jwk: &Value) -> Result<PublicKeyMaterial> {
    ensure!(jwk["kty"] == "OKP" && jwk["crv"] == "Ed25519");
    let bytes = base64url_decode(string(jwk, "x")?)?;
    ensure!(bytes.len() == 32);
    Ok(PublicKeyMaterial::Ed25519Raw { bytes })
}

fn document(vector: &Value) -> Result<arkret_identity::W3cDidDocument> {
    let method = &vector["did_document_fragment"];
    Ok(serde_json::from_value(json!({
        "id": method["controller"],
        "verificationMethod": [method],
        "assertionMethod": [method["id"]]
    }))?)
}

pub fn run_approval_signature_production_suite() -> Result<SuiteExecutionResult> {
    let fixture = super::load_fixture_value(FIXTURE)?;
    ensure!(fixture["runner"]["entrypoint"] == APPROVAL_SIGNATURE_ENTRYPOINT);
    let vectors = fixture["vectors"].as_array().context("approval vectors")?;
    ensure!(vectors.len() == 3);

    let mut results = Vec::new();
    for (vector, reviewed) in vectors.iter().zip(&REVIEWED_CASES[..3]) {
        ensure!(vector["name"] == *reviewed);
        let signature: ApprovalSignature =
            serde_json::from_value(vector["approval_signature"].clone())?;
        signature.validate()?;
        let canonical = arkret_canonical::canonical::canonical_json_bytes(&signature.input)?;
        ensure!(canonical == string(vector, "canonical_input_utf8")?.as_bytes());
        let bytes = approval_signature_signing_bytes(&signature)?;
        ensure!(bytes == hex::decode(string(vector, "signing_bytes_hex")?)?);
        ensure!(super::sha256_prefixed(&bytes) == string(vector, "signing_bytes_sha256")?);
        ensure!(
            bytes
                == [
                    string(vector, "signing_domain")?.as_bytes(),
                    b"\n",
                    &canonical
                ]
                .concat()
        );
        ensure!(base64url_encode(&bytes) == string(vector, "detached_payload_b64u")?);
        let seed: [u8; 32] = base64url_decode(string(&vector["test_private_key_jwk"], "d")?)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("approval seed length"))?;
        let signer = SigningKey::from_bytes(&seed);
        let resolved = resolve_ed25519_pubkey_from_document(
            &document(vector)?,
            signature.proof.verification_method.as_str(),
        )?;
        ensure!(resolved == signer.verifying_key());
        let key = public_key(&vector["did_document_fragment"]["publicKeyJwk"])?;
        ensure!(base64url_encode(signer.sign(&bytes).to_bytes()) == signature.proof.signature);
        verify_ed25519_raw_transcript_signature(&bytes, &signature.proof.signature, &key)?;
        results.push(CaseExecutionResult {
            case_id: (*reviewed).into(),
            assertions: 9,
        });
        println!(
            "[approval-production-case] case={reviewed} consumer=sdk_signing_bytes_and_raw_signature authority_credit=0"
        );
    }
    let negatives = fixture["negative_cases"]
        .as_array()
        .context("approval negatives")?;
    for reviewed in &REVIEWED_CASES[3..21] {
        let matching = negatives
            .iter()
            .filter(|case| case["name"] == *reviewed)
            .collect::<Vec<_>>();
        ensure!(
            matching.len() == 1,
            "approval case missing or duplicated: {reviewed}"
        );
        let case = matching[0];
        ensure!(
            case["expected"]["decision"] == "reject"
                && case["expected"]["error_code"] == "signature_invalid"
        );
        let base = vectors
            .iter()
            .find(|vector| vector["name"] == case["base_vector"])
            .context("approval base vector")?;
        let mut signature: ApprovalSignature =
            serde_json::from_value(base["approval_signature"].clone())?;
        let original = signature.clone();
        if let Some(input) = case.get("mutated_input") {
            signature.input = serde_json::from_value(input.clone())?;
            let canonical = arkret_canonical::canonical::canonical_json_bytes(&signature.input)?;
            ensure!(canonical == string(case, "mutated_canonical_input_utf8")?.as_bytes());
            ensure!(signature.input != original.input);
        }
        signature.proof.signature = case
            .get("signature")
            .or_else(|| case.get("proof_jws"))
            .and_then(Value::as_str)
            .context("negative signature")?
            .into();
        if case.get("proof_jws").is_some() {
            ensure!(signature.validate().is_err());
        }
        let bytes = approval_signature_signing_bytes(&signature)?;
        let key = public_key(&case["public_key_jwk"])?;
        if let Some(method) = case.get("substituted_verification_method") {
            let method = method.as_str().context("substituted method")?;
            let pinned = document(base)?;
            verify_ed25519_raw_transcript_signature(&bytes, &signature.proof.signature, &key)?;
            ensure!(method != original.proof.verification_method.as_str());
            // This pinned document contains only the original method. The
            // production lookup must refuse substitution before signature use.
            ensure!(resolve_ed25519_pubkey_from_document(&pinned, method).is_err());
        } else {
            if let Some(expected) = case.get("mutated_signing_bytes_hex") {
                ensure!(bytes == hex::decode(expected.as_str().context("mutated signing bytes")?)?);
                ensure!(signature.proof.signature == original.proof.signature);
            }
            if let Some(wrong) = case.get("wrong_signing_bytes_hex") {
                let wrong = hex::decode(wrong.as_str().context("wrong signing bytes")?)?;
                ensure!(bytes != wrong);
                verify_ed25519_raw_transcript_signature(&wrong, &signature.proof.signature, &key)?;
            }
            ensure!(
                verify_ed25519_raw_transcript_signature(&bytes, &signature.proof.signature, &key)
                    .is_err(),
                "SDK accepted {reviewed}"
            );
        }
        results.push(CaseExecutionResult {
            case_id: (*reviewed).into(),
            assertions: 4,
        });
        println!(
            "[approval-production-case] case={reviewed} consumer=sdk_raw_signature_or_pinned_method_lookup authority_credit=0"
        );
    }
    for reviewed in &REVIEWED_CASES[21..] {
        let matching = negatives
            .iter()
            .filter(|case| case["name"] == *reviewed)
            .collect::<Vec<_>>();
        ensure!(
            matching.len() == 1,
            "approval shape case missing or duplicated: {reviewed}"
        );
        let case = matching[0];
        ensure!(case["expected"]["error_code"] == "schema_violation");
        let base = vectors
            .iter()
            .find(|vector| vector["name"] == case["base_vector"])
            .context("shape base vector")?;
        let control: ApprovalSignature =
            serde_json::from_value(base["approval_signature"].clone())?;
        control.validate()?;
        if let Some(submission) = case.get("mutated_submission") {
            let mut control = submission.clone();
            control
                .as_object_mut()
                .context("submission object")?
                .remove("approval_signatures");
            serde_json::from_value::<arkret_wire::EventAdmissionSubmission>(control)?.validate()?;
            let rejected =
                serde_json::from_value::<arkret_wire::EventAdmissionSubmission>(submission.clone())
                    .and_then(|value| value.validate().map_err(serde::de::Error::custom));
            ensure!(
                rejected.is_err(),
                "production submission validator accepted {reviewed}"
            );
        } else {
            let mut raw = base["approval_signature"].clone();
            raw["input"] = case.get("mutated_input").context("shape mutation")?.clone();
            let rejected = serde_json::from_value::<ApprovalSignature>(raw)
                .and_then(|value| value.validate().map_err(serde::de::Error::custom));
            ensure!(
                rejected.is_err(),
                "production approval validator accepted {reviewed}"
            );
            if *reviewed == "reject_unregistered_operation_token" {
                ensure!(
                    arkret_wire::ServiceOperationId::from_wire(string(
                        &case["mutated_input"],
                        "operation"
                    )?)
                    .is_none()
                );
            }
        }
        results.push(CaseExecutionResult {
            case_id: (*reviewed).into(),
            assertions: 3,
        });
        println!(
            "[approval-production-case] case={reviewed} consumer=sdk_closed_wire_and_validate signature_verification_attempted=false authority_credit=0"
        );
    }
    let result = SuiteExecutionResult {
        entrypoint: APPROVAL_SIGNATURE_ENTRYPOINT,
        fixture: FIXTURE,
        cases: results,
    };
    let declared = vectors.iter().chain(negatives).cloned().collect::<Vec<_>>();
    let missing = result.missing_against_cases(&declared)?;
    ensure!(
        !missing.is_empty(),
        "authority obligations need their own production execution"
    );
    println!(
        "[approval-production-partial] executed={} missing={missing:?} complete_suite_claim=false sdk_claim_issued=false",
        result.cases.len()
    );
    Ok(result)
}
