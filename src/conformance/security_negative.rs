use anyhow::{Result, anyhow, bail};
use arkret_canonical as canonical;
use arkret_signatures::proof::{PublicKeyMaterial, verify_ed25519_event_proof};
use arkret_wire::ProducerEventProof;
use serde_json::{Value, json};
use url::Url;

use super::{
    load_local_fixture_value, required_field, required_str, sha256_prefixed, validate_profile,
};
use crate::transcripts::record_vector_event;

const FIXTURE: &str = "security-negative-profile-fixture.json";

pub fn run_security_negative_profile_suite() -> Result<()> {
    let fixture = load_local_fixture_value(FIXTURE)?;
    validate_profile(
        &fixture,
        crate::conformance::helpers::PRIVACY_SECURITY_VECTOR_GROUP_PROFILE,
    )?;

    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("{FIXTURE} missing cases[]"))?;
    let mut covered = SecurityCoverage::default();

    for case in cases {
        let name = required_str(case, "case_id")?;
        let category = required_str(case, "category")?;
        let expected = required_field(case, "expected")?;
        if expected.get("hard_fail").and_then(Value::as_bool) != Some(true) {
            bail!("security negative {name} must declare hard_fail=true");
        }

        let decision = match category {
            "bad_signature" => {
                covered.bad_signature = true;
                validate_bad_signature(case)?
            }
            "bad_canonical_bytes" => {
                covered.bad_canonical_bytes = true;
                validate_bad_canonical_bytes(case)?
            }
            "bad_schema_payload" => {
                covered.bad_schema_payload = true;
                validate_bad_schema_payload(case)?
            }
            "query_auth_leakage" => {
                covered.query_auth_leakage = true;
                validate_query_auth_leakage(case)?
            }
            other => bail!("unknown security negative category {other} in {name}"),
        };
        assert_decision(name, &decision, expected)?;
        record_vector_event(
            &format!("security_negative.{category}"),
            required_field(case, "input")?,
            expected,
            &json!({
                "decision": decision.decision,
                "error_code": decision.error_code,
            }),
        );
    }

    covered.ensure_complete()?;
    Ok(())
}

fn validate_bad_signature(case: &Value) -> Result<SecurityDecision> {
    let input = required_field(case, "input")?;
    let event = required_field(input, "event")?;
    // The signing actor's Ed25519 verifying key (resolved out-of-band from the
    // proof's `verification_method`). Carried on the fixture case so the
    // validator can perform a *real* signature check rather than only a digest
    // comparison.
    let public_key = parse_public_key(required_str(input, "signing_public_key_hex")?)?;

    let Some(proof) = event.get("producer_proof") else {
        return Ok(SecurityDecision::reject("signature_invalid"));
    };
    let proof: ProducerEventProof = match serde_json::from_value(proof.clone()) {
        Ok(proof) => proof,
        Err(_) => return Ok(SecurityDecision::reject("schema_violation")),
    };
    if let Err(error_code) = verify_event_proof_signature(event, &proof, &public_key) {
        return Ok(SecurityDecision::reject(error_code));
    }
    Ok(SecurityDecision::accept())
}

/// Real SDK event-proof verification of one Event proof.
///
/// The SDK recomputes the canonical Event digest and checks the raw Ed25519
/// signature over the canonical binding object.
fn verify_event_proof_signature(
    event: &Value,
    proof: &ProducerEventProof,
    public_key: &PublicKeyMaterial,
) -> std::result::Result<(), &'static str> {
    let actor_id: arkret_wire::ActorId =
        serde_json::from_value(event.get("actor_id").cloned().ok_or("signature_invalid")?)
            .map_err(|_| "signature_invalid")?;
    let canonical_bytes = canonical_event_payload_bytes(event).map_err(|_| "signature_invalid")?;
    verify_ed25519_event_proof(proof, &canonical_bytes, &actor_id, public_key)
        .map_err(|_| "signature_invalid")
}

fn parse_public_key(hex: &str) -> Result<PublicKeyMaterial> {
    let raw = decode_hex_32(hex)
        .ok_or_else(|| anyhow!("signing_public_key_hex must be 32-byte hex, got {hex:?}"))?;
    Ok(PublicKeyMaterial::Ed25519Raw {
        bytes: raw.to_vec(),
    })
}

fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

fn canonical_event_payload_bytes(event: &Value) -> Result<Vec<u8>> {
    Ok(canonical::canonical_json_bytes(
        &arkret_wire::event_envelope::event_digest_preimage(event)?,
    )?)
}

fn validate_bad_canonical_bytes(case: &Value) -> Result<SecurityDecision> {
    let input = required_field(case, "input")?;
    let stored = required_field(input, "stored_event")?;
    let incoming = required_field(input, "incoming_event")?;
    if required_str(stored, "event_id")? != required_str(incoming, "event_id")? {
        return Ok(SecurityDecision::accept());
    }
    let stored_hash = canonical_event_digest(stored)?;
    let incoming_hash = canonical_event_digest(incoming)?;
    if stored_hash != incoming_hash {
        return Ok(SecurityDecision::quarantine("duplicate_conflict"));
    }
    Ok(SecurityDecision::accept())
}

fn validate_bad_schema_payload(case: &Value) -> Result<SecurityDecision> {
    let event = required_field(required_field(case, "input")?, "event")?;
    let registry = arkret_schema_conformance::schema_registry_from_default_spec_artifacts()?
        .ok_or_else(|| anyhow!("security negative suite requires the canonical spec schemas"))?;
    if registry
        .validate_value(arkret_wire::SchemaId::EVENT_V1, event)
        .is_err()
    {
        return Ok(SecurityDecision::reject("schema_violation"));
    }
    Ok(SecurityDecision::accept())
}

fn validate_query_auth_leakage(case: &Value) -> Result<SecurityDecision> {
    let request = required_field(required_field(case, "input")?, "request")?;
    let url = required_str(request, "url")?;
    let parsed =
        Url::parse(url).or_else(|_| Url::parse(&format!("https://cotest.invalid{url}")))?;
    let leaked = parsed.query_pairs().any(|(key, value)| {
        let key = key.to_ascii_lowercase();
        matches!(
            key.as_str(),
            "access_token"
                | "api_key"
                | "auth"
                | "authorization"
                | "bearer"
                | "sig"
                | "signature"
                | "token"
        ) && !value.is_empty()
    });
    if leaked {
        return Ok(SecurityDecision::reject("query_auth_leakage"));
    }
    Ok(SecurityDecision::accept())
}

fn canonical_event_digest(event: &Value) -> Result<String> {
    Ok(sha256_prefixed(&canonical_event_payload_bytes(event)?))
}

fn assert_decision(name: &str, actual: &SecurityDecision, expected: &Value) -> Result<()> {
    let expected_decision = required_str(expected, "decision")?;
    if actual.decision != expected_decision {
        bail!(
            "security negative {name} decision drift: expected {expected_decision}, got {}",
            actual.decision
        );
    }
    let expected_error = expected.get("error_code").and_then(Value::as_str);
    if actual.error_code != expected_error {
        bail!(
            "security negative {name} error drift: expected {:?}, got {:?}",
            expected_error,
            actual.error_code
        );
    }
    if actual.decision == "accept" {
        bail!("security negative {name} accepted a hard-fail vector");
    }
    Ok(())
}

#[derive(Debug)]
struct SecurityDecision {
    decision: &'static str,
    error_code: Option<&'static str>,
}

impl SecurityDecision {
    fn accept() -> Self {
        Self {
            decision: "accept",
            error_code: None,
        }
    }

    fn reject(error_code: &'static str) -> Self {
        Self {
            decision: "reject",
            error_code: Some(error_code),
        }
    }

    fn quarantine(error_code: &'static str) -> Self {
        Self {
            decision: "quarantine",
            error_code: Some(error_code),
        }
    }
}

#[derive(Default)]
struct SecurityCoverage {
    bad_signature: bool,
    bad_canonical_bytes: bool,
    bad_schema_payload: bool,
    query_auth_leakage: bool,
}

impl SecurityCoverage {
    fn ensure_complete(&self) -> Result<()> {
        let missing = [
            ("bad_signature", self.bad_signature),
            ("bad_canonical_bytes", self.bad_canonical_bytes),
            ("bad_schema_payload", self.bad_schema_payload),
            ("query_auth_leakage", self.query_auth_leakage),
        ]
        .into_iter()
        .filter_map(|(name, covered)| (!covered).then_some(name))
        .collect::<Vec<_>>();
        if !missing.is_empty() {
            bail!("security negative fixture missing categories: {missing:?}");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use arkret_canonical::base64url::base64url_encode;
    use arkret_identifiers::Hash;
    use arkret_signatures::proof::sign_ed25519_detached_jws;
    use ed25519_dalek::{Signer as _, SigningKey};

    use super::*;

    fn sample_event() -> Value {
        json!({
            "event_id": "ak:event:AaIU5-FloksbTF8lIRYIpxdzmtMlKw6ZQ46eU2SAH2-4",
            "kind": "ak.message.create",
            "realm_id": arkret_wire::RealmId::from_event_id(&crate::fixture_event_id("security-negative")),
            "scope_ref": {"kind":"realm","realm_id":arkret_wire::RealmId::from_event_id(&crate::fixture_event_id("security-negative"))},
            "actor_id": {
                "kind": "account",
                "account_id": {
                    "principal_id": "ak:did_core:web:alice.example",
                    "station_id": "ak:did_core:web:station.example"
                }
            },
            "created_at": "2026-05-02T00:00:00.000Z",
            "payload": {
                "strand_id": "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9",
                "track_name": "discussion",
                "content": {"kind": "ak.content.text", "body": "signed body", "format":"plain"}
            }
        })
    }

    /// Build a valid Ed25519 signature over the SDK canonical Event-proof binding
    /// object.
    fn signed_proof(event: &Value, signing_key: &SigningKey) -> ProducerEventProof {
        let canonical = canonical_event_payload_bytes(event).unwrap();
        let actor_id: arkret_wire::ActorId =
            serde_json::from_value(event["actor_id"].clone()).unwrap();
        let event_digest = Hash::new(sha256_prefixed(&canonical)).unwrap();
        let mut proof = ProducerEventProof {
            verification_method: crate::fixture_did_url("did:web:alice.example#device"),
            created_at: arkret_canonical::Timestamp::from_utc_calendar(2026, 5, 2, 0, 0, 0)
                .unwrap(),
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: None,
        };
        let binding_bytes = proof
            .canonical_binding_bytes(&event_digest, &actor_id)
            .unwrap();
        proof.signature = Some(base64url_encode(
            signing_key.sign(&binding_bytes).to_bytes(),
        ));
        proof
    }

    fn public_key(signing_key: &SigningKey) -> PublicKeyMaterial {
        PublicKeyMaterial::Ed25519Raw {
            bytes: signing_key.verifying_key().to_bytes().to_vec(),
        }
    }

    #[test]
    fn verifier_accepts_valid_signature() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let event = sample_event();
        let proof = signed_proof(&event, &signing_key);
        verify_event_proof_signature(&event, &proof, &public_key(&signing_key))
            .expect("valid signature must verify");
    }

    #[test]
    fn verifier_rejects_correct_digest_but_tampered_signature() {
        // The exact regression a bare digest comparison misses: event_digest is
        // correct, but the signature bytes are garbage.
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let event = sample_event();
        let mut proof = signed_proof(&event, &signing_key);
        let mut signature =
            arkret_canonical::base64url_decode(proof.ed25519_signature().unwrap()).unwrap();
        signature[0] ^= 1;
        proof.signature = Some(base64url_encode(signature));
        assert_eq!(
            verify_event_proof_signature(&event, &proof, &public_key(&signing_key)),
            Err("signature_invalid"),
        );
    }

    #[test]
    fn verifier_rejects_wrong_signing_key() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let other_key = SigningKey::from_bytes(&[9u8; 32]);
        let event = sample_event();
        let proof = signed_proof(&event, &signing_key);
        assert_eq!(
            verify_event_proof_signature(&event, &proof, &public_key(&other_key)),
            Err("signature_invalid"),
        );
    }

    #[test]
    fn verifier_rejects_mismatched_event_digest() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let mut event = sample_event();
        let proof = signed_proof(&event, &signing_key);
        event["payload"]["body"] = serde_json::json!("tampered");
        assert_eq!(
            verify_event_proof_signature(&event, &proof, &public_key(&signing_key)),
            Err("signature_invalid"),
        );
    }

    #[test]
    fn verifier_rejects_signature_over_raw_event_bytes_even_with_correct_digest() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let event = sample_event();
        let canonical = canonical_event_payload_bytes(&event).unwrap();
        let mut proof = signed_proof(&event, &signing_key);
        proof.signature = Some(base64url_encode(signing_key.sign(&canonical).to_bytes()));
        assert_eq!(
            verify_event_proof_signature(&event, &proof, &public_key(&signing_key)),
            Err("signature_invalid"),
        );
        // A valid detached JWS over the correct binding is also the wrong carrier.
        let digest = Hash::new(sha256_prefixed(&canonical)).unwrap();
        let actor = serde_json::from_value(event["actor_id"].clone()).unwrap();
        let binding = proof.canonical_binding_bytes(&digest, &actor).unwrap();
        proof.signature = None;
        proof.jws = Some(sign_ed25519_detached_jws(&signing_key, &binding).unwrap());
        assert_eq!(
            verify_event_proof_signature(&event, &proof, &public_key(&signing_key)),
            Err("signature_invalid"),
        );
    }
}
