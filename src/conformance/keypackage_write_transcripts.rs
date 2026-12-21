//! Byte-exact KeyPackage write transcript known-answer tests.

use anyhow::{Result, anyhow, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::{
    CaseExecutionResult, SuiteExecutionResult, canonical_json, fixture_runner_entrypoint,
    load_fixture_value, required_field, required_str, value_array,
};

const FIXTURE: &str = "keypackage-write-transcript-fixture.json";
pub const KEYPACKAGE_WRITE_TRANSCRIPTS_ENTRYPOINT: &str =
    "ak.suite.crypto.keypackage_write_transcripts.v1";

pub fn run_keypackage_write_transcripts_suite() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(
        fixture_runner_entrypoint(&fixture)? == KEYPACKAGE_WRITE_TRANSCRIPTS_ENTRYPOINT,
        "KeyPackage write-transcript entrypoint drifted"
    );

    let parse_verifying_key = |field_name: &str| -> Result<VerifyingKey> {
        let key_obj = required_field(&fixture, field_name)?;
        if let Some(alg) = key_obj.get("algorithm").and_then(serde_json::Value::as_str) {
            ensure!(
                alg == "Ed25519",
                "KeyPackage transcript KAT {field_name} must remain Ed25519"
            );
        }
        let public_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(required_str(key_obj, "public_key")?)?
            .try_into()
            .map_err(|bytes: Vec<u8>| {
                anyhow!(
                    "{field_name} public key has {} bytes, expected 32",
                    bytes.len()
                )
            })?;
        Ok(VerifyingKey::from_bytes(&public_key)?)
    };
    let human_key = parse_verifying_key("test_key")?;
    let agent_key = parse_verifying_key("agent_upload_test_key")?;
    let station_key = parse_verifying_key("station_test_key")?;
    ensure!(
        human_key != agent_key && human_key != station_key && agent_key != station_key,
        "KeyPackage test roles must have independent keys"
    );

    let mut results = Vec::new();
    for case in value_array(required_field(&fixture, "cases")?, "cases")? {
        let name = required_str(case, "case_id")?;
        if matches!(
            name,
            "upload_batch_required_fields" | "upload_batch_agent_runtime" | "revoke_with_reason"
        ) {
            let request = required_field(case, "unsigned_request")?.clone();
            let mut stale = request.clone();
            stale["endpoint_signature"] = serde_json::json!({"verification_method":"did:web:station.example#station","signature":"AQID"});
            let (role, roundtrip, refused) = if name == "revoke_with_reason" {
                use arkret_models_crypto::KeyPackagesRevokeRequestBody as Body;
                (
                    "endpoint",
                    serde_json::to_value(serde_json::from_value::<Body>(request.clone())?)?,
                    serde_json::from_value::<Body>(stale).is_err(),
                )
            } else {
                use arkret_models_crypto::KeyPackagesUploadRequestBody as Body;
                let role = if request.get("agent_verification_method").is_some() {
                    "agent_runtime"
                } else {
                    "human_device"
                };
                (
                    role,
                    serde_json::to_value(serde_json::from_value::<Body>(request.clone())?)?,
                    serde_json::from_value::<Body>(stale).is_err(),
                )
            };
            ensure!(
                required_str(case, "signer_role")? == role
                    && roundtrip == request
                    && refused
                    && case.get("signature").is_none(),
                "invalid closed request or retired batch proof"
            );
            results.push(CaseExecutionResult {
                case_id: name.to_owned(),
                assertions: 4,
            });
            continue;
        }
        let domain = required_str(case, "domain")?;
        ensure!(domain.ends_with('\n'), "{name}: domain must end in one LF");
        ensure!(
            domain
                .as_bytes()
                .iter()
                .filter(|byte| **byte == b'\n')
                .count()
                == 1,
            "{name}: domain must contain exactly one LF"
        );

        let transcript = if let Some(request) = case.get("unsigned_request") {
            request.clone()
        } else {
            let mut receipt = required_field(case, "signed_receipt")?.clone();
            receipt
                .as_object_mut()
                .ok_or_else(|| anyhow!("{name}: signed_receipt must be an object"))?
                .remove("signature")
                .ok_or_else(|| anyhow!("{name}: signed_receipt has no signature"))?;
            receipt
        };
        let canonical = canonical_json(&transcript)?;
        ensure!(
            canonical == required_str(case, "canonical_jcs")?,
            "{name}: SDK JCS bytes differ from the fixture"
        );
        let mut signing_input = domain.as_bytes().to_vec();
        signing_input.extend_from_slice(canonical.as_bytes());
        let declared_input =
            URL_SAFE_NO_PAD.decode(required_str(case, "signing_input_base64url")?)?;
        ensure!(
            signing_input == declared_input,
            "{name}: domain-prefixed signing input drifted"
        );

        // Ruling 1430: strictly select the single verifying key declared by
        // `signer_role`; never fall back to loop-trying keys.
        let role = match domain.trim_end() {
            "ak.self.keys.keypackages.command.upload.v1"
                if transcript.get("device_id").is_some() =>
            {
                "human_device"
            }
            "ak.self.keys.keypackages.command.upload.v1"
                if transcript.get("agent_verification_method").is_some() =>
            {
                "agent_runtime"
            }
            "ak.keypackage.consume_receipt.v1" => "station",
            "ak.mls.recipient_durable_receipt.v1"
            | "ak.self.keys.keypackages.command.revoke.v1" => "endpoint",
            _ => anyhow::bail!("{name}: unsupported signature domain or selector"),
        };
        ensure!(
            required_str(case, "signer_role")? == role,
            "{name}: role differs from operation"
        );
        let verifying_key = match role {
            "human_device" | "endpoint" => &human_key,
            "agent_runtime" => &agent_key,
            "station" => &station_key,
            other => anyhow::bail!("{name}: unknown signer_role `{other}`"),
        };

        let signature_bytes = URL_SAFE_NO_PAD.decode(required_str(case, "signature")?)?;
        let signature = Signature::from_slice(&signature_bytes)?;
        verifying_key.verify(&signing_input, &signature)?;
        for other in [&human_key, &agent_key, &station_key] {
            if other != verifying_key {
                ensure!(
                    other.verify(&signing_input, &signature).is_err(),
                    "{name}: cross-role signature accepted"
                );
            }
        }

        let mut tampered = signing_input.clone();
        let last = tampered
            .last_mut()
            .ok_or_else(|| anyhow!("{name}: empty signing input"))?;
        *last ^= 1;
        ensure!(
            verifying_key.verify(&tampered, &signature).is_err(),
            "{name}: transcript tamper did not invalidate the signature"
        );

        results.push(CaseExecutionResult {
            case_id: name.to_owned(),
            assertions: 8,
        });
    }

    let execution = SuiteExecutionResult {
        entrypoint: KEYPACKAGE_WRITE_TRANSCRIPTS_ENTRYPOINT,
        fixture: FIXTURE,
        cases: results,
    };
    execution.assert_complete_against(&fixture)?;
    Ok(execution)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keypackage_write_transcripts_suite_runs_clean() {
        let execution = run_keypackage_write_transcripts_suite().unwrap();
        assert!(execution.cases.len() >= 4);
    }
}
