use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::Value;

use super::{load_fixture_value, value_field_str};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodingArtifactFixture {
    runner: Value,
    profile: String,

    description: String,
    generator_semantics: String,
    covers_vectors: Vec<String>,
    security_evidence: Vec<super::SecurityEvidenceRow>,
    /// Always empty here: every vector is carried in `vectors[]` and listed in
    /// `covers_vectors`.
    applies_to_vectors: Vec<String>,
    vectors: Vec<Value>,
    rank_order: Vec<Value>,
    expected_order: Vec<String>,
}

pub fn run_encoding_fixture_suite() -> Result<()> {
    let value = load_fixture_value("encoding-fixture.json")?;
    let fixture: EncodingArtifactFixture = serde_json::from_value(value.clone())?;
    super::verify_security_evidence(
        "encoding-fixture.json",
        &value,
        &fixture.security_evidence,
        &fixture.covers_vectors,
    )?;
    run_encoding_artifact_suite(&fixture)
}

fn run_encoding_artifact_suite(fixture: &EncodingArtifactFixture) -> Result<()> {
    if fixture.profile != "ak.vector_group.encoding.v1"
        || fixture.description.trim().is_empty()
        || fixture.generator_semantics.trim().is_empty()
        || fixture.runner.is_null()
    {
        bail!("encoding artifact metadata drifted");
    }
    let carried = fixture
        .vectors
        .iter()
        .map(|vector| {
            vector
                .get("vector_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("encoding vector without vector_id"))
        })
        .collect::<Result<std::collections::BTreeSet<_>>>()?;
    let covered = fixture
        .covers_vectors
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    if carried != covered || !fixture.applies_to_vectors.is_empty() {
        bail!("encoding fixture covers_vectors drifted from its carried vectors");
    }
    let mut sorted = fixture.rank_order.clone();
    sorted.sort_by(|left, right| {
        left.get("rank")
            .and_then(Value::as_str)
            .cmp(&right.get("rank").and_then(Value::as_str))
    });
    let actual = sorted
        .iter()
        .map(rank_order_entry_id)
        .collect::<Result<Vec<_>>>()?;
    if actual != fixture.expected_order {
        bail!("encoding rank_order did not match expected_order");
    }
    run_encrypted_envelope_digest_vector(fixture)?;
    Ok(())
}

fn run_encrypted_envelope_digest_vector(fixture: &EncodingArtifactFixture) -> Result<()> {
    const VECTOR_ID: &str = "ak.vector.encoding.encrypted_envelope_digest.v1";
    let vector = fixture
        .vectors
        .iter()
        .find(|vector| vector.get("vector_id").and_then(Value::as_str) == Some(VECTOR_ID))
        .ok_or_else(|| anyhow!("encoding fixture missing {VECTOR_ID}"))?;
    let metadata = vector
        .get("payload_metadata")
        .cloned()
        .ok_or_else(|| anyhow!("{VECTOR_ID} missing payload_metadata"))?;
    let canonical = arkret_canonical::canonical_json_string(&metadata)?;
    if canonical != value_field_str(vector, "expected_metadata_canonical_bytes_utf8")? {
        bail!("{VECTOR_ID} minimal envelope metadata canonical bytes drifted");
    }
    let ciphertext = value_field_str(vector, "ciphertext_base64url")?;
    let mut envelope = metadata;
    envelope
        .as_object_mut()
        .ok_or_else(|| anyhow!("{VECTOR_ID} payload_metadata must be an object"))?
        .insert(
            "ciphertext".to_owned(),
            Value::String(ciphertext.to_owned()),
        );
    let envelope = serde_json::from_value::<arkret_models_crypto::EncryptedEnvelope>(envelope)?;
    envelope.validate()?;
    if envelope.payload_digest()?.as_str() != value_field_str(vector, "expected_digest")? {
        bail!("{VECTOR_ID} minimal envelope digest known-answer mismatch");
    }
    Ok(())
}

fn rank_order_entry_id(entry: &Value) -> Result<String> {
    if let Some(value) = entry.get("strand_id").and_then(Value::as_str) {
        return Ok(value.to_owned());
    }
    bail!("encoding rank_order entry missing strand_id");
}
