use std::collections::{BTreeSet, HashMap};

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use super::{
    canonical_json, load_artifact_json, load_fixture_value, required_field, required_str,
    value_array, value_field_str,
};

pub fn run_event_envelope_fixture_suite() -> Result<()> {
    let event_kind_registry = load_artifact_json("registry/event-kind-registry.json")?;
    let event_kinds = event_kind_metadata(&event_kind_registry)?;

    let crypto_fixture = load_fixture_value("crypto-signature-fixture.json")?;
    super::validate_fixture_runner(
        &crypto_fixture,
        "named_suite",
        Some("ak.suite.crypto.signature.v1"),
    )?;
    super::crypto_signature::run_crypto_signature_fixture(&crypto_fixture)?;
    validate_synthetic_event_envelope_negatives(&event_kinds)?;

    Ok(())
}

// ── Internal validation functions ───────────────────────────────────────────

fn validate_synthetic_event_envelope_negatives(
    event_kinds: &HashMap<String, EventKindInfo>,
) -> Result<()> {
    let base = sample_envelope_event(
        "ak.message.create",
        "2026-05-02T00:00:00.000Z",
        json!({
            "strand_id": "ak:strand:AXYlSrZyrvLo7DtDjCwS6u7unEkJVXS12FTvdJM5AlGa",
            "content": {
                "kind": "ak.content.text",
                "body": "hello"
            },
            "noncritical_future_field": {"preserve": true}
        }),
    );
    let context = EventEnvelopeContext::default_for_durable_history();
    let accepted = validate_event_envelope(&base, event_kinds, &context)?;
    assert_event_decision(
        &accepted,
        "accept",
        None,
        "unknown_noncritical_preservation",
    )?;
    let canonical = canonical_event_payload(&base)?;
    if !canonical.contains("noncritical_future_field") {
        bail!("event envelope suite dropped unknown non-critical content from canonical bytes");
    }

    let duplicate_a = sample_envelope_event(
        "ak.message.create",
        "2026-05-02T00:00:01.000Z",
        json!({
            "strand_id": "ak:strand:AXYlSrZyrvLo7DtDjCwS6u7unEkJVXS12FTvdJM5AlGa",
            "content": {
                "kind": "ak.content.text",
                "body": "a"
            }
        }),
    );
    let mut duplicate_b = sample_envelope_event(
        "ak.message.create",
        "2026-05-02T00:00:01.000Z",
        json!({
            "strand_id": "ak:strand:AXYlSrZyrvLo7DtDjCwS6u7unEkJVXS12FTvdJM5AlGa",
            "content": {
                "kind": "ak.content.text",
                "body": "b"
            }
        }),
    );
    // Force only the identity collision. Independently authored bytes have distinct IDs.
    duplicate_b["event_id"] = duplicate_a["event_id"].clone();
    if value_field_str(&duplicate_a, "event_id")? != value_field_str(&duplicate_b, "event_id")? {
        bail!("synthetic duplicate fixture did not use the same event_id");
    }
    if canonical_event_digest(&duplicate_a)? == canonical_event_digest(&duplicate_b)? {
        bail!("same event_id different canonical bytes did not produce distinct digests");
    }

    // Unknown top-level field MUST be rejected (envelope root is
    // `additionalProperties:false`). Inject an unregistered field
    // (`space_id`) onto an otherwise-valid event and assert hard rejection.
    let mut unknown_field_event = sample_envelope_event(
        "ak.message.create",
        "2026-05-02T00:00:03.000Z",
        json!({
            "strand_id": "ak:strand:AXYlSrZyrvLo7DtDjCwS6u7unEkJVXS12FTvdJM5AlGa",
            "content": {
                "kind": "ak.content.text",
                "body": "unregistered field"
            }
        }),
    );
    unknown_field_event["space_id"] =
        json!("ak:space:AafktYXx8-v8PgfMovcpfbkFAJzUiT8l2GHJJ9UmF3fP");
    let unknown_field_decision =
        validate_event_envelope(&unknown_field_event, event_kinds, &context)?;
    assert_event_decision(
        &unknown_field_decision,
        "reject",
        Some("schema_violation"),
        "unknown_top_level_field_rejected",
    )?;

    Ok(())
}

/// The closed top-level field set of an Event envelope, read from the schema
/// that declares it.
fn registered_event_envelope_fields() -> Result<&'static BTreeSet<String>> {
    static FIELDS: std::sync::OnceLock<BTreeSet<String>> = std::sync::OnceLock::new();
    if let Some(fields) = FIELDS.get() {
        return Ok(fields);
    }
    let schema = load_artifact_json("schemas/event-envelope.schema.json")?;
    if schema.get("additionalProperties") != Some(&Value::Bool(false)) {
        bail!("the Event envelope schema root stopped being a closed object");
    }
    let fields = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("event-envelope.schema.json declares no root properties"))?
        .keys()
        .cloned()
        .collect::<BTreeSet<_>>();
    Ok(FIELDS.get_or_init(|| fields))
}

fn registered_event_envelope_required() -> Result<&'static Vec<String>> {
    static REQUIRED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    if let Some(required) = REQUIRED.get() {
        return Ok(required);
    }
    let schema = load_artifact_json("schemas/event-envelope.schema.json")?;
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("event-envelope.schema.json declares no required set"))?
        .iter()
        .map(|field| {
            field
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("required Event field must be a string"))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(REQUIRED.get_or_init(|| required))
}

fn validate_event_envelope(
    event: &Value,
    event_kinds: &HashMap<String, EventKindInfo>,
    context: &EventEnvelopeContext,
) -> Result<EventEnvelopeDecision> {
    let Some(event_object) = event.as_object() else {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "event envelope must be an object",
        ));
    };
    let canonical_len = canonical_json(event)?.len();
    if canonical_len > context.max_canonical_bytes {
        return Ok(EventEnvelopeDecision::reject(
            "payload_too_large",
            "canonical Event envelope exceeds byte cap",
        ));
    }

    // `event-envelope.schema.json` roots `additionalProperties: false`, so the
    // registered property set *is* the allow-list. It is read from the artifact
    // rather than restated here: a hand-copied list is a second spelling of a
    // published set, and this one went stale the moment `data_basis` was
    // registered -- rejecting a field the schema allows, on every Event that
    // carries it.
    let allowed = registered_event_envelope_fields()?;
    if let Some(unknown) = event_object
        .keys()
        .find(|key| !allowed.contains(key.as_str()))
    {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            format!("unknown top-level Event field: {unknown}"),
        ));
    }

    let kind = match event.get("kind").and_then(Value::as_str) {
        Some(kind) if kind.starts_with("ak.") => kind,
        Some(_) | None => {
            return Ok(EventEnvelopeDecision::reject(
                "schema_violation",
                "Event.kind MUST use registered ak.* spelling",
            ));
        }
    };

    let Some(kind_info) = event_kinds.get(kind) else {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "Event.kind is not registered",
        ));
    };
    if kind_info.status != "active" {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "Event.kind is not an active registry entry",
        ));
    }
    if context.durable_history && kind_info.wire_scope != "durable_event" {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "non-durable event kind submitted to durable Event history",
        ));
    }

    // The required set is read from event-envelope.schema.json, like the
    // closed property set above.
    for field in registered_event_envelope_required()? {
        if event.get(field.as_str()).is_none() {
            return Ok(EventEnvelopeDecision::reject(
                "schema_violation",
                format!("missing required Event field {field}"),
            ));
        }
    }
    if !value_field_str(event, "event_id")?.starts_with("ak:event:") {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "invalid event_id",
        ));
    }
    if event
        .get("realm_id")
        .and_then(Value::as_str)
        .is_some_and(|realm| !realm.starts_with("ak:realm:"))
    {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "invalid realm_id",
        ));
    }
    let actor_id = match super::value_field_actor(event, "actor_id") {
        Ok(actor) => actor,
        Err(_) => {
            return Ok(EventEnvelopeDecision::reject(
                "schema_violation",
                "invalid actor_id",
            ));
        }
    };
    let extra_refs: &[Value] = if let Some(refs) = event.get("semantic_refs") {
        let refs = value_array(refs, "event.semantic_refs")?;
        if refs.is_empty() {
            return Ok(EventEnvelopeDecision::reject(
                "schema_violation",
                "event.semantic_refs must be omitted when empty",
            ));
        }
        refs
    } else {
        &[]
    };
    if event.get("causal_refs").is_some() {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "producer Event cannot carry retired causal_refs",
        ));
    }
    let content = event
        .get("payload")
        .ok_or_else(|| anyhow!("event.payload missing after required-field check"))?;
    if !content.is_object() {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "Event.content must be an object",
        ));
    }
    if !required_field(event, "producer_proof")?.is_object() {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "event.producer_proof must be an object",
        ));
    }

    // `semantic_refs[]` entries MUST be typed-ref objects
    // `{id: "ak:<kind>:<ulid>", role, critical, ...}`. v1 is unreleased,
    // so no dual-pattern accommodation: bare string entries fail loudly.
    let valid_ref = |s: &str| s.starts_with("ak:");
    let extra_refs_invalid = extra_refs.iter().any(|value| {
        value
            .get("id")
            .and_then(Value::as_str)
            .is_none_or(|id| !valid_ref(id))
    });
    if extra_refs_invalid {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "semantic_refs must contain typed ak: refs",
        ));
    }
    if extra_refs.iter().any(|reference| {
        reference.get("role").and_then(Value::as_str) == Some("authorized_by")
            && reference
                .get("id")
                .and_then(Value::as_str)
                .is_none_or(|id| !id.starts_with("ak:grant:"))
    }) {
        return Ok(EventEnvelopeDecision::reject(
            "schema_violation",
            "semantic_refs[role=authorized_by] must contain immutable ak:grant: ids",
        ));
    }

    if let Some(error) = validate_event_payload(kind, content) {
        return Ok(EventEnvelopeDecision::reject("schema_violation", error));
    }

    // key-management.md 4.1: a non-bootstrap `ak.device.authorize` lives in the
    // owning principal's Principal Control Realm. A service actor has no
    // principal device directory, so it can never be authoring inside one --
    // the envelope alone settles that direction of the rule.
    if kind == "ak.device.authorize"
        && content.get("authorized_by").is_some()
        && !matches!(actor_id, arkret_wire::ActorId::Account { .. })
    {
        return Ok(EventEnvelopeDecision::reject(
            "failed_precondition",
            "ak.device.authorize was authored outside a Principal Control Realm",
        ));
    }

    // The Event ID carries the digest. Only the raw Ed25519 signature and
    // binding metadata belong in this synthetic device proof.
    let digest = arkret_wire::Hash::new(canonical_event_payload_digest(event)?)?;
    let expected = arkret_wire::EventId::from_event_digest(&digest)?;
    if value_field_str(event, "event_id")? != expected.as_str() {
        return Ok(EventEnvelopeDecision::reject(
            "signature_invalid",
            "event_id does not match canonical Event bytes",
        ));
    }
    let proof =
        serde_json::from_value::<arkret_wire::ProducerEventProof>(event["producer_proof"].clone());
    if !proof.is_ok_and(|proof| proof.validate().is_ok() && proof.ed25519_signature().is_ok()) {
        return Ok(EventEnvelopeDecision::reject(
            "signature_invalid",
            "invalid device producer proof",
        ));
    }

    Ok(EventEnvelopeDecision::accept())
}

fn validate_event_payload(kind: &str, content: &Value) -> Option<String> {
    match kind {
        "ak.message.create" => {
            if content.get("strand_id").and_then(Value::as_str).is_none() {
                return Some("message create content missing strand_id".to_owned());
            }
            // Check for v1 message body/encryption fields at the payload level.
            let has_body = ["content", "encrypted_content", "blob_refs"]
                .iter()
                .any(|field| content.get(*field).is_some());
            let has_nested_body = content
                .get("content")
                .map(|c| {
                    ["kind", "body", "parts"]
                        .iter()
                        .any(|field| c.get(*field).is_some())
                })
                .unwrap_or(false);
            if !has_body && !has_nested_body {
                return Some(
                    "message create content missing content/encrypted_content/blob_refs".to_owned(),
                );
            }
            None
        }
        "ak.strand.move" => {
            missing_payload_fields(content, &["board_id", "strand_id", "to_list_id", "rank"])
        }
        "ak.strand.reorder" => {
            missing_payload_fields(content, &["board_id", "strand_id", "list_id", "rank"])
        }
        "ak.member.state" => {
            if let Some(err) = missing_payload_fields(content, &["member_actor_id", "membership"]) {
                return Some(err);
            }
            // A joining member is an exact ActorId. Its AccountId or hosted
            // Station component is the route truth; no delivery sidecar exists.
            if content.get("membership").and_then(Value::as_str) == Some("join")
                && let Some(err) = missing_payload_fields(content, &["realm_id"])
            {
                return Some(err);
            }
            None
        }
        _ => None,
    }
}

fn missing_payload_fields(content: &Value, fields: &[&str]) -> Option<String> {
    fields
        .iter()
        .find(|field| content.get(**field).is_none())
        .map(|field| format!("payload content missing {field}"))
}

// ── Internal types ──────────────────────────────────────────────────────────

#[derive(Clone)]
pub(crate) struct EventKindInfo {
    pub(crate) status: String,
    pub(crate) wire_scope: String,
}

pub(crate) fn event_kind_metadata(registry: &Value) -> Result<HashMap<String, EventKindInfo>> {
    let mut event_kinds = HashMap::new();
    for entry in registry
        .get("event_kinds")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("event-kind registry missing event_kinds"))?
    {
        let event_kind = required_str(entry, "event_kind")?;
        event_kinds.insert(
            event_kind.to_owned(),
            EventKindInfo {
                status: required_str(entry, "status")?.to_owned(),
                wire_scope: required_str(entry, "wire_scope")?.to_owned(),
            },
        );
    }
    Ok(event_kinds)
}

pub(crate) fn event_without_producer_proof(event: &Value) -> Result<Value> {
    arkret_wire::event_digest_preimage(event).map_err(Into::into)
}

pub(crate) fn canonical_event_payload(event: &Value) -> Result<String> {
    super::canonical_json(&event_without_producer_proof(event)?)
}

pub(crate) fn canonical_event_payload_digest(event: &Value) -> Result<String> {
    Ok(super::sha256_prefixed(
        canonical_event_payload(event)?.as_bytes(),
    ))
}

pub(crate) fn canonical_event_digest(event: &Value) -> Result<String> {
    Ok(super::sha256_prefixed(
        super::canonical_json(event)?.as_bytes(),
    ))
}

struct EventEnvelopeContext {
    durable_history: bool,
    max_canonical_bytes: usize,
}

impl EventEnvelopeContext {
    fn default_for_durable_history() -> Self {
        Self {
            durable_history: true,
            max_canonical_bytes: 1_048_576,
        }
    }
}

struct EventEnvelopeDecision {
    decision: &'static str,
    error_code: Option<&'static str>,
    reason: String,
}

impl EventEnvelopeDecision {
    fn accept() -> Self {
        Self {
            decision: "accept",
            error_code: None,
            reason: String::new(),
        }
    }

    fn reject(error_code: &'static str, reason: impl Into<String>) -> Self {
        Self {
            decision: "reject",
            error_code: Some(error_code),
            reason: reason.into(),
        }
    }
}

fn sample_envelope_event(kind: &str, created_at: &str, content: Value) -> Value {
    // Synthetic events emit the active spec shape directly (top-level fields
    // restricted to the canonical envelope property set — no `schema`).
    let mut event = json!({
        "event_id": "ak:event:AbmZo_Q7CHRfJYVqari3NAaEZm6tfSbZppTL7IsJJ7Gl",
        "kind": kind,
        "scope_ref": {"kind": "realm", "realm_id": "ak:realm:AXvhSdy6b-PYcJNuFcYsp-gKHjg-PECuUtuV08YJYwhK"},
        "actor_id": {"kind":"account", "account_id":{"principal_id":"ak:did_core:web:alice.example", "station_id":"ak:did_core:web:principal.example"}},
        "created_at": created_at,
        "semantic_refs": [{
            "id": "ak:event:AVkkQ3SRXwZhSvXw0hnu-AeFeMX_3g54oqAZWM4qri4H",
            "role": "reply_to",
            "critical": false
        }],
        "payload": content,
        "producer_proof": {
            "verification_method": "did:web:alice.example#k1",
            "created_at": created_at,
            "domain": "arkret-event-v1"
        }
    });
    let digest = arkret_wire::Hash::new(
        canonical_event_payload_digest(&event).expect("synthetic event is canonicalizable"),
    )
    .unwrap();
    event["event_id"] = json!(arkret_wire::EventId::from_event_digest(&digest).unwrap());
    let proof: arkret_wire::ProducerEventProof =
        serde_json::from_value(event["producer_proof"].clone()).unwrap();
    let actor = serde_json::from_value(event["actor_id"].clone()).unwrap();
    let binding = proof.canonical_binding_bytes(&digest, &actor).unwrap();
    use ed25519_dalek::Signer as _;
    let signature = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).sign(&binding);
    event["producer_proof"]["signature"] =
        json!(arkret_canonical::base64url_encode(signature.to_bytes()));
    event
}

fn assert_event_decision(
    actual: &EventEnvelopeDecision,
    expected_decision: &str,
    expected_error_code: Option<&str>,
    context: &str,
) -> Result<()> {
    if actual.decision != expected_decision {
        bail!(
            "event envelope {context} expected decision {expected_decision}, got {} ({:?}): {}",
            actual.decision,
            actual.error_code,
            actual.reason
        );
    }
    if let Some(expected_error_code) = expected_error_code
        && actual.error_code != Some(expected_error_code)
    {
        bail!(
            "event envelope {context} expected error {expected_error_code}, got {:?} ({})",
            actual.error_code,
            actual.reason
        );
    }
    Ok(())
}
