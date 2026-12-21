use anyhow::{Result, anyhow, bail};
use serde::Deserialize;
use serde_json::Value;

use super::{load_fixture_value, value_field_str};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EncodingArtifactFixture {
    runner: Value,

    description: String,
    generator_semantics: String,
    covers_vectors: Vec<String>,
    security_evidence: Vec<super::SecurityEvidenceRow>,
    /// Always empty here: every vector is carried in `vectors[]` and listed in
    /// `covers_vectors`.
    applies_to_vectors: Vec<String>,
    vectors: Vec<Value>,
    rank_between_cases: Vec<RankInterval>,
    hlc_node_id_cases: Vec<HlcNodeIdCase>,
    unicode_cases: Vec<UnicodeCase>,
    flat_chat_order: Value,
    relation_rank_update: Value,
    rank_order: Vec<Value>,
    expected_order: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnicodeCase {
    case_id: String,
    input_hex: String,
    expected: String,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RankInterval {
    case_id: String,
    left: String,
    right: String,
    has_interior: bool,
    expected: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HlcNodeIdCase {
    case_id: String,
    scope: String,
    id: String,
    secret_hex: String,
    expected: String,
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
    if fixture.runner["kind"] != "named_suite"
        || fixture.runner["entrypoint"] != "ak.suite.encoding.core.v1"
        || fixture.description.trim().is_empty()
        || fixture.generator_semantics.trim().is_empty()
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
    let mut ids = std::collections::BTreeSet::new();
    anyhow::ensure!(fixture.unicode_cases.len() == 4);
    for case in &fixture.unicode_cases {
        anyhow::ensure!(ids.insert(&case.case_id));
        let decoded =
            arkret_canonical::parse_json_rejecting_duplicate_keys(&hex::decode(&case.input_hex)?);
        if case.expected == "reject" {
            anyhow::ensure!(decoded.is_err(), "{} accepted invalid input", case.case_id);
        } else {
            anyhow::ensure!(arkret_canonical::canonical_json_string(&decoded?)? == case.expected);
        }
    }
    for case in &fixture.hlc_node_id_cases {
        anyhow::ensure!(ids.insert(&case.case_id));
        let realm;
        let service;
        let scope = match case.scope.as_str() {
            "realm" => arkret_wire::hlc_generator::HlcScope::Realm({
                realm = arkret_wire::RealmId::new(case.id.clone())?;
                &realm
            }),
            "deployment" => arkret_wire::hlc_generator::HlcScope::Deployment({
                service = arkret_wire::DidCoreId::new(case.id.clone())?;
                &service
            }),
            _ => bail!("unknown HLC scope"),
        };
        let clock =
            arkret_wire::hlc_generator::HlcGenerator::new(scope, &hex::decode(&case.secret_hex)?)?;
        if !clock
            .current()
            .as_str()
            .ends_with(&format!("-{}", case.expected))
        {
            bail!("HLC node derivation does not match fixture");
        }
    }
    for case in &fixture.rank_between_cases {
        anyhow::ensure!(ids.insert(&case.case_id));
        let left = Some(case.left.as_str()).filter(|s| !s.is_empty());
        let right = Some(case.right.as_str()).filter(|s| !s.is_empty());
        if case.has_interior {
            let rank = arkret_event_draft::rank_between(left, right)?;
            if rank.is_empty()
                || rank.len() > 128
                || !rank.bytes().all(|b| b.is_ascii_alphanumeric())
                || rank <= case.left
                || right.is_some_and(|bound| rank.as_str() >= bound)
            {
                bail!("allocated rank is outside its declared interval");
            }
            if case
                .expected
                .as_ref()
                .is_some_and(|expected| expected != &rank)
            {
                bail!("allocated rank differs from deterministic vector");
            }
        } else if !arkret_event_draft::rank_exhausted(left, right)? {
            bail!("allocated a rank in an exhausted interval");
        }
    }
    let mut sorted = fixture.rank_order.clone();
    sorted.sort_by(|left, right| {
        left.get("rank")
            .and_then(Value::as_str)
            .cmp(&right.get("rank").and_then(Value::as_str))
            .then_with(|| left["strand_id"].as_str().cmp(&right["strand_id"].as_str()))
    });
    let actual = sorted
        .iter()
        .map(rank_order_entry_id)
        .collect::<Result<Vec<_>>>()?;
    if actual != fixture.expected_order {
        bail!("encoding rank_order did not match expected_order");
    }
    check_container_rank_order(fixture)?;
    run_encrypted_envelope_digest_vector(fixture)?;
    Ok(())
}

fn check_container_rank_order(fixture: &EncodingArtifactFixture) -> Result<()> {
    let chat_case = &fixture.flat_chat_order;
    let mut chats = Vec::new();
    for chat in chat_case["chats"]
        .as_array()
        .ok_or_else(|| anyhow!("missing chats"))?
    {
        let id = value_field_str(chat, "strand_id")?;
        let key = match chat.get("chat_rank") {
            Some(_) => value_field_str(chat, "chat_rank")?.to_owned(),
            None => id
                .strip_prefix("ak:strand:")
                .ok_or_else(|| anyhow!("invalid Strand ID"))?
                .bytes()
                .map(|b| format!("{b:02X}"))
                .collect(),
        };
        if key != value_field_str(chat_case, "expected_shared_key")? {
            bail!("explicit and derived chat ranks must collide in this case");
        }
        chats.push((key, id));
    }
    chats.sort_unstable();
    if serde_json::to_value(chats.iter().map(|(_, id)| id).collect::<Vec<_>>())?
        != chat_case["expected_order"]
    {
        bail!("flat chats with equal keys must follow their Strand IDs");
    }

    let relation_case = &fixture.relation_rank_update;
    let update = &relation_case["update"];
    let target = value_field_str(update, "relation_id")?;
    let mut relations = Vec::new();
    for row in relation_case["before"]
        .as_array()
        .ok_or_else(|| anyhow!("missing relations"))?
    {
        let id = value_field_str(row, "relation_id")?;
        let rank = value_field_str(if id == target { update } else { row }, "rank")?;
        relations.push((rank, id));
    }
    relations.sort_unstable();
    if relations.len() != 2
        || relations[0].0 != relations[1].0
        || serde_json::to_value(relations.iter().map(|(_, id)| id).collect::<Vec<_>>())?
            != relation_case["expected_order"]
    {
        bail!("updated relations with equal ranks must follow their original Relation IDs");
    }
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
