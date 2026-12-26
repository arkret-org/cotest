use std::collections::HashMap;

use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

use super::schema_validation_fixture::SchemaEnv;
use super::{
    CaseExecutionResult, RedactionFixture, SuiteExecutionResult, load_artifact_json, load_fixture,
};
use crate::transcripts::record_vector_event;

const DIGEST64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

pub fn run_redaction_fixture_suite() -> Result<()> {
    run_redaction_suite().map(|_| ())
}

pub fn run_redaction_suite() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture::<RedactionFixture>("redaction-fixture.json")?;
    let mut executed = Vec::with_capacity(fixture.cases.len());

    assert_closed_projection_matrix()?;
    verify_maximum_stub_round_trip()?;
    verify_scan_handoff()?;
    let target = sample_event();
    let empty = redact_event(&target, "fixture", &[])?;
    for path in [
        "actor_id",
        "created_at",
        "payload",
        "producer_proof",
        "content",
    ] {
        if empty.get(path).is_some() {
            bail!("redaction exposed an unpreserved field: {path}");
        }
    }
    for forbidden in [
        "event_id",
        "kind",
        "content",
        "producer_proof",
        "payload",
        "unknown",
    ] {
        if redact_event(&target, "fixture", &[forbidden.into()]).is_ok() {
            bail!("redaction allowed forbidden path {forbidden}");
        }
    }
    let env = SchemaEnv::load()?;
    let stub = env.compile("schemas/current-state.schema.json#/$defs/redacted_event_stub_view")?;
    if !stub.is_valid(&empty) {
        bail!("closed redacted Event stub failed schema validation: {empty}");
    }
    for key in [
        "payload",
        "producer_proof",
        "redacted_because",
        "redaction_target",
    ] {
        let mut forbidden = empty.clone();
        forbidden[key] = json!({});
        if stub.is_valid(&forbidden) {
            bail!("redacted Event stub admitted {key}");
        }
    }
    for path in ["event_id", "kind", "scope_ref"] {
        if empty[path] != target[path] || empty.get(path).is_none() {
            bail!("redaction dropped its mandatory skeleton: {path}");
        }
    }

    for case in fixture.cases {
        let case_id = case.name.clone();
        match case.name.as_str() {
            "preserved_fields" => {
                let redacted = redact_event(
                    &target,
                    "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                    case.preserve.as_deref().unwrap_or_default(),
                )?;
                let preserve = case.preserve.clone().unwrap_or_default();
                for field in &preserve {
                    if redacted.get(field).is_none() {
                        bail!("redaction fixture {} did not preserve {}", case.name, field);
                    }
                }
                if redacted.get("content").is_some() {
                    bail!("redaction fixture {} leaked content", case.name);
                }
                record_vector_event(
                    "redaction.preserved_fields",
                    &json!({"target": target.clone()}),
                    &json!({"preserve": preserve, "content_present": false}),
                    &json!({"redacted": redacted, "content_present": redacted.get("content").is_some()}),
                );
            }
            "dangling_redaction" => {
                let mut tracker = RedactionTracker::default();
                let state = tracker.push_redaction(
                    "ak:event:AWczqrLO-ACCcf4Qm89_zjDMtCDLF9U0yvLh7ubvYcM_",
                    "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                );
                if state != RedactionState::Pending {
                    bail!("redaction fixture {} expected pending state", case.name);
                }
                record_vector_event(
                    "redaction.dangling_redaction",
                    &json!({
                        "target_event_id": "ak:event:AWczqrLO-ACCcf4Qm89_zjDMtCDLF9U0yvLh7ubvYcM_",
                        "redaction_event_id": "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                    }),
                    &json!({"state": "Pending"}),
                    &json!({"state": format!("{state:?}")}),
                );
            }
            "late_target_event" => {
                let mut tracker = RedactionTracker::default();
                tracker.push_redaction(
                    "ak:event:ASBAmAp_QXah5xLOjP7jPyhUl9mH1PoRG4gDzpWyx9oN",
                    "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                );
                let materialized = tracker.materialize_target(&sample_event_with_id(
                    "ak:event:ASBAmAp_QXah5xLOjP7jPyhUl9mH1PoRG4gDzpWyx9oN",
                ))?;
                if materialized.get("content").is_some() {
                    bail!(
                        "redaction fixture {} failed to materialize as redacted",
                        case.name
                    );
                }
                if !stub.is_valid(&materialized)
                    || materialized["redaction_revision"] != fixture_revision()
                {
                    bail!("redaction fixture {} lost redaction reference", case.name);
                }
                record_vector_event(
                    "redaction.late_target_event",
                    &json!({
                        "target_event_id": "ak:event:ASBAmAp_QXah5xLOjP7jPyhUl9mH1PoRG4gDzpWyx9oN",
                        "redaction_event_id": "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                    }),
                    &json!({
                        "content_present": false,
                        "redaction_revision": fixture_revision(),
                    }),
                    &json!({
                        "materialized": materialized.clone(),
                        "redaction_revision": materialized["redaction_revision"].clone(),
                    }),
                );
            }
            "audit_visibility" => {
                let redacted = redact_event(
                    &target,
                    "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                    case.preserve.as_deref().unwrap_or_default(),
                )?;
                let audit = audit_tombstone(&redacted)?;
                if audit.get("content").is_some() {
                    bail!(
                        "redaction fixture {} leaked content to audit view",
                        case.name
                    );
                }
                if audit["event_id"] != target["event_id"] {
                    bail!("redaction fixture {} lost target reference", case.name);
                }
                record_vector_event(
                    "redaction.audit_visibility",
                    &json!({"target": target.clone()}),
                    &json!({
                        "audit_content_present": false,
                        "redaction_target": target["event_id"].clone(),
                    }),
                    &json!({
                        "audit": audit.clone(),
                        "redaction_target": audit["event_id"].clone(),
                    }),
                );
            }
            "snapshot_pruning_stub" => {
                let redacted = redact_event(
                    &target,
                    "ak:event:AVT646YSuJEmqd74GGTJeNPstd7RiLkX4UvuFWM_F23V",
                    case.preserve.as_deref().unwrap_or_default(),
                )?;
                // After redaction, snapshot should retain verification stub
                if redacted.get("content").is_some() {
                    bail!(
                        "redaction fixture {} leaked content after redaction",
                        case.name
                    );
                }
                if redacted.get("proofs").is_some() {
                    bail!(
                        "redaction fixture {} retained proofs after redaction",
                        case.name
                    );
                }
                if redacted["event_id"] != target["event_id"] {
                    bail!("redaction fixture {} lost redaction reference", case.name);
                }
                record_vector_event(
                    "redaction.snapshot_pruning_stub",
                    &json!({"target": target.clone()}),
                    &json!({
                        "content_present": false,
                        "proofs_present": false,
                        "redaction_target": target["event_id"].clone(),
                    }),
                    &json!({
                        "redacted": redacted.clone(),
                        "content_present": redacted.get("content").is_some(),
                        "proofs_present": redacted.get("proofs").is_some(),
                        "redaction_target": redacted["event_id"].clone(),
                    }),
                );
            }
            "space_target_ref_schema" => {
                assert_space_target_ref_schema()?;
                record_vector_event(
                    "redaction.space_target_ref_schema",
                    &json!({
                        "target_ref": "ak:space:AdouNWm0_Osk7GwYrppoMcCJUjPlKufC8wapFR7Bj4eN",
                        "reason": "privacy_cleanup",
                    }),
                    &json!({
                        "schema_accepts_ak_space_target_ref": true,
                        "rejects_malformed_space_target_ref": true,
                    }),
                    &json!({
                        "schema_accepts_ak_space_target_ref": true,
                        "rejects_malformed_space_target_ref": true,
                    }),
                );
            }
            "message_target_exclusive_kind" => {
                assert_message_target_exclusive_kind()?;
                record_vector_event(
                    "redaction.message_target_exclusive_kind",
                    &json!({
                        "cross_object_message_target_ref": "ak:message:AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw",
                        "cross_object_message_id_member": "ak:message:AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw",
                    }),
                    &json!({
                        "cross_object_rejects_message_target_ref": true,
                        "cross_object_rejects_message_id_member": true,
                        "message_redact_accepts_message_id": true,
                    }),
                    &json!({
                        "cross_object_rejects_message_target_ref": true,
                        "cross_object_rejects_message_id_member": true,
                        "message_redact_accepts_message_id": true,
                    }),
                );
            }
            "event_target_does_not_drive_object_state" => {
                assert_event_target_does_not_drive_object_state()?;
                record_vector_event(
                    "redaction.event_target_does_not_drive_object_state",
                    &json!({
                        "event_spelling_target_ref": "ak:event:AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw",
                        "object_spelling_target_ref": "ak:strand:AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw",
                    }),
                    &json!({
                        "both_spellings_schema_valid": true,
                        "object_state_after_event_targeted_redaction": "active",
                        "object_state_after_object_targeted_redaction": "redacted",
                    }),
                    &json!({
                        "both_spellings_schema_valid": true,
                        "object_state_after_event_targeted_redaction": "active",
                        "object_state_after_object_targeted_redaction": "redacted",
                    }),
                );
            }
            "policy_scope" => {
                let outcome = assert_policy_scope_projection()?;
                record_vector_event(
                    "redaction.policy_scope",
                    &outcome.input,
                    &outcome.expected,
                    &outcome.actual,
                );
            }
            "hard_erasure_receipt" => {
                assert_hard_erasure_receipt()?;
                record_vector_event(
                    "redaction.hard_erasure_receipt",
                    &json!({"input": "hard_erasure_with_verification_linkage"}),
                    &json!({
                        "receipt_conforms_schema": true,
                        "stub_conforms_schema": true,
                        "rejects_standalone_content_fingerprint": true,
                        "rejects_stub_digest_mismatch": true,
                        "rejects_empty_proofs": true,
                        "legal_hold_requires_evidence": true,
                    }),
                    &json!({
                        "receipt_conforms_schema": true,
                        "stub_conforms_schema": true,
                        "rejects_standalone_content_fingerprint": true,
                        "rejects_stub_digest_mismatch": true,
                        "rejects_empty_proofs": true,
                        "legal_hold_requires_evidence": true,
                    }),
                );
            }
            _ => bail!("unknown redaction fixture case {}", case.name),
        }
        executed.push(CaseExecutionResult {
            case_id,
            assertions: 1,
        });
    }

    Ok(SuiteExecutionResult {
        entrypoint: "ak.suite.events.redaction.v1",
        fixture: "redaction-fixture.json",
        cases: executed,
    })
}

/// Vector `ak.vector.redaction.space_target_ref_schema.v1` (conformance §3.2.1).
///
/// The cross-object redaction payload class MUST accept a `ak:space:*`
/// `target_ref` and MUST reject a malformed space ref, so a Space cleanup is
/// never downgraded to an implementation-private extension by a schema gap.
fn assert_space_target_ref_schema() -> Result<()> {
    let env = SchemaEnv::load()?;
    let schema_ref = "schemas/event-payload.schema.json#/$defs/cross_object_redaction_payload";
    let validator = env.compile(schema_ref)?;

    let accepted = json!({
        "target_ref": "ak:space:AdouNWm0_Osk7GwYrppoMcCJUjPlKufC8wapFR7Bj4eN",
        "reason": "privacy_cleanup",
    });
    if !validator.is_valid(&accepted) {
        let detail = validator
            .iter_errors(&accepted)
            .next()
            .map(|error| format!("{error}"))
            .unwrap_or_else(|| "<no error reported>".to_string());
        bail!(
            "space_target_ref_schema: cross_object_redaction_payload rejected a ak:space target_ref: {detail}"
        );
    }

    let malformed = json!({
        "target_ref": "ak:space:not-a-uuid",
        "reason": "privacy_cleanup",
    });
    if validator.is_valid(&malformed) {
        bail!(
            "space_target_ref_schema: cross_object_redaction_payload accepted a malformed ak:space target_ref"
        );
    }

    Ok(())
}

/// Vector `ak.vector.redaction.message_target_exclusive_kind.v1`.
///
/// A Message reaches `state=redacted` only through the object-scoped
/// `ak.message.redact`, so the cross-object `ak.redaction` payload class MUST
/// reject both Message spellings before any cell write
/// (`common-fields.md` §5.1 Message exemption).
fn assert_message_target_exclusive_kind() -> Result<()> {
    let env = SchemaEnv::load()?;
    let cross =
        env.compile("schemas/event-payload.schema.json#/$defs/cross_object_redaction_payload")?;
    let message_redact =
        env.compile("schemas/event-payload.schema.json#/$defs/message_redact_payload")?;

    let message_id = "ak:message:AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw";
    for rejected in [
        json!({"target_ref": message_id}),
        json!({"message_id": message_id}),
    ] {
        if cross.is_valid(&rejected) {
            bail!(
                "message_target_exclusive_kind: cross_object_redaction_payload accepted a Message target {rejected}"
            );
        }
    }

    let accepted = json!({"message_id": message_id});
    if !message_redact.is_valid(&accepted) {
        let detail = message_redact
            .iter_errors(&accepted)
            .next()
            .map(|error| format!("{error}"))
            .unwrap_or_else(|| "<no error reported>".to_string());
        bail!(
            "message_target_exclusive_kind: message_redact_payload rejected its own Message target: {detail}"
        );
    }

    Ok(())
}

/// Vector `ak.vector.redaction.event_target_does_not_drive_object_state.v1`
/// (conformance §3.2.4, ruling in `common-fields.md` §5.2).
///
/// An `ak:event:`-spelled `target_ref` only trims that Event's fields per
/// `preserve[]`; it MUST NOT drive the event-derived object into
/// `state=redacted`, even though both spellings share one 33-octet token
/// (`common-fields.md` §6.0). Only the object typed-id spelling drives object
/// state. The two spellings remain distinct `object_redaction` current-state
/// subjects because the registered selector uses the verbatim `target_ref`.
fn assert_event_target_does_not_drive_object_state() -> Result<()> {
    let env = SchemaEnv::load()?;
    let cross =
        env.compile("schemas/event-payload.schema.json#/$defs/cross_object_redaction_payload")?;
    let token = "AVEbR6LJe9T0RIh43YEQxR-vov-d4AbPcHIDId501TNw";
    for accepted in [
        json!({
            "target_ref": format!("ak:event:{token}"),
            "preserve": ["actor_id", "created_at"],
            "reason": "privacy_cleanup",
        }),
        json!({
            "target_ref": format!("ak:strand:{token}"),
            "reason": "privacy_cleanup",
        }),
    ] {
        if !cross.is_valid(&accepted) {
            let detail = cross
                .iter_errors(&accepted)
                .next()
                .map(|error| format!("{error}"))
                .unwrap_or_else(|| "<no error reported>".to_string());
            bail!(
                "event_target_does_not_drive_object_state: cross_object_redaction_payload rejected a legal spelling {accepted}: {detail}"
            );
        }
    }

    // The v1 current-state projector keys by the verbatim target_ref. It
    // must not retype an Event target into its event-derived object identity.
    let event_id =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x41; 32]);
    let strand_id = arkret_wire::StrandId::from_event_id(&event_id);
    if event_id.as_str() == strand_id.as_str() {
        bail!("Event and Strand redaction subjects collapsed");
    }
    let registry = super::load_artifact_json("registry/event-kind-registry.json")?;
    let redaction = registry["event_kinds"]
        .as_array()
        .and_then(|kinds| kinds.iter().find(|row| row["event_kind"] == "ak.redaction"))
        .ok_or_else(|| anyhow!("ak.redaction registry row is missing"))?;
    let writes = redaction["state_writes"]
        .as_array()
        .ok_or_else(|| anyhow!("ak.redaction result writes are missing"))?;
    let target_write = writes
        .iter()
        .find(|write| write["state_family"] == "object_redaction")
        .ok_or_else(|| anyhow!("object_redaction result writer is missing"))?;
    if target_write["state_selector"]
        != json!({"kind": "composite", "components": ["payload.target_ref"]})
        || target_write["state_projection"]["kind"] != "keyed_set_add"
    {
        bail!("redaction no longer keys the current result by verbatim target_ref");
    }

    Ok(())
}

struct PolicyScopeOutcome {
    input: Value,
    expected: Value,
    actual: Value,
}

/// Vector `ak.vector.redaction.policy_scope.v1` (conformance §3.3).
///
/// After message -> moderation quarantine -> redaction, the projection MUST
/// strip the redacted content while retaining audit evidence, MUST keep the
/// timeline position (no physical delete), and MUST retain the quarantine
/// decision and its target mapping (quarantine is a display constraint, not a
/// delete). Moderation and redaction each address the Message through the one
/// target carrier their payload class registers.
fn assert_policy_scope_projection() -> Result<PolicyScopeOutcome> {
    let message_event_id = "ak:event:AbTJRA159xoBFUoYTOIMDQve32eQFpWkEb-dThX1wCmA";
    let message_id = "ak:message:AbTJRA159xoBFUoYTOIMDQve32eQFpWkEb-dThX1wCmA";
    let policy_id = "ak:event:AT7Zffi_RUZ2cAwFmu6haQQ20EMcxBP6Cy4u6j-Rka4M";
    let redaction_id = "ak:event:AShdBYxb70La6cHO6cmyp4Dek52Otp3Tshr8pw5HapWi";

    let timeline = json!([
        {
            "event_id": message_event_id,
            "scope_ref":sample_event()["scope_ref"],
            "kind": "ak.message.create",
            "content": {"kind": "ak.content.text", "body": "bad link: spam.example/phish"},
        },
        {
            "event_id": policy_id,
            "kind": "ak.moderation.decision",
            "actor_id": "ak:did_core:web:policy-bot.example.com",
            "payload": {
                "target_ref": message_id,
                "decision": "quarantine",
                "issuer_id": "ak:did_core:web:policy-bot.example.com",
                "request_canonical_digest": "sha256:5f8b3c2ad4e1907664bb2f0c9d1e3a57c48d6b02fe971a35c8d40b7e9a2f6c1d",
                "action": "quarantine_message",
            },
        },
        {
            "event_id": redaction_id,
            "kind": "ak.message.redact",
            "actor_id": "ak:did_core:web:policy-admin.example",
            "payload": {"message_id": message_id, "reason": "policy_recall"},
        },
    ]);

    let projected = project_policy_scope_timeline(&timeline)?;
    let entries = projected
        .as_array()
        .ok_or_else(|| anyhow!("policy_scope projection must be an array"))?;

    if entries.len() != 3 {
        bail!(
            "policy_scope: timeline entry removed after redaction (len={})",
            entries.len()
        );
    }
    let message = &entries[0];
    if message["event_id"] != json!(message_event_id) {
        bail!("policy_scope: redacted event lost its timeline position");
    }
    if message.get("content").is_some() {
        bail!("policy_scope: redacted content is still visible in the projection");
    }
    if message["redaction_revision"] != fixture_revision() || message.get("payload").is_some() {
        bail!("policy_scope: stripped audit evidence (redaction target) missing");
    }

    let policy = &entries[1];
    if policy["payload"]["decision"] != json!("quarantine") {
        bail!("policy_scope: quarantine decision was lost or downgraded to delete");
    }
    if policy["payload"]["target_ref"] != json!(message_id) {
        bail!("policy_scope: quarantine target mapping was lost");
    }

    Ok(PolicyScopeOutcome {
        input: timeline,
        expected: json!({
            "timeline_len": 3,
            "redacted_content_present": false,
            "redaction_target": message_id,
            "quarantine_decision": "quarantine",
            "quarantine_target_ref": message_id,
        }),
        actual: json!({
            "timeline_len": entries.len(),
            "redacted_content_present": message.get("content").is_some(),
            "redaction_target": policy["payload"]["target_ref"].clone(),
            "quarantine_decision": policy["payload"]["decision"].clone(),
            "quarantine_target_ref": policy["payload"]["target_ref"].clone(),
        }),
    })
}

fn project_policy_scope_timeline(timeline: &Value) -> Result<Value> {
    let entries = timeline
        .as_array()
        .ok_or_else(|| anyhow!("policy_scope timeline must be an array"))?;

    // `ak.message.redact` addresses the Message through payload.message_id; the
    // timeline is keyed by the create Event id, which carries the same
    // 33-octet token (common-fields.md 6.0).
    let mut redactions: HashMap<String, (String, String)> = HashMap::new();
    for entry in entries {
        if entry["kind"] == json!("ak.message.redact") {
            let target = entry["payload"]["message_id"]
                .as_str()
                .ok_or_else(|| anyhow!("redaction event missing payload.message_id"))?;
            let target_event_id = match target.strip_prefix("ak:message:") {
                Some(token) => format!("ak:event:{token}"),
                None => target.to_owned(),
            };
            let redaction_event_id = entry["event_id"]
                .as_str()
                .ok_or_else(|| anyhow!("redaction event missing event_id"))?;
            redactions.insert(
                target_event_id,
                (target.to_owned(), redaction_event_id.to_owned()),
            );
        }
    }

    let mut projected = Vec::with_capacity(entries.len());
    for entry in entries {
        let event_id = entry["event_id"]
            .as_str()
            .ok_or_else(|| anyhow!("timeline event missing event_id"))?;
        match redactions.get(event_id) {
            Some((_, redaction_event_id)) if entry["kind"] != json!("ak.message.redact") => {
                // UI-only summary. The committed stream carries a withheld view.
                projected.push(redact_event(entry, redaction_event_id, &[])?);
            }
            _ => projected.push(entry.clone()),
        }
    }

    Ok(Value::Array(projected))
}

/// Vector `ak.vector.redaction.hard_erasure_receipt.v1` (conformance §3.4).
///
/// Hard erasure retains a verification stub and a signed receipt that MUST
/// conform to `ak.schema.erasure_receipt.v1`; the stub MUST NOT retain a
/// standalone content hash of the erased plaintext (additionalProperties:false
/// enforces this), and a `blocked_by_legal_hold` outcome MUST carry the legal
/// hold evidence rather than being silently downgraded to a completed erasure.
fn assert_hard_erasure_receipt() -> Result<()> {
    let env = SchemaEnv::load()?;
    let receipt_validator = env.compile("schemas/erasure-receipt.schema.json")?;
    let fixture = load_artifact_json("fixtures/redaction-fixture.json")?;
    let case = fixture["cases"]
        .as_array()
        .and_then(|cases| {
            cases
                .iter()
                .find(|case| case["case_id"] == "hard_erasure_receipt")
        })
        .ok_or_else(|| anyhow!("canonical hard erasure case missing"))?;
    let original_event_id = case["event"]["event_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing target event id"))?;
    let mut receipt = case["redaction_receipt"].clone();
    let projection = &case["expected_projection"];
    anyhow::ensure!(
        receipt_validator.is_valid(&receipt)
            && receipt["subject"] == json!({"kind":"event","subject_ref":original_event_id})
            && receipt["scope"]["target_refs"] == json!([original_event_id])
            && receipt["scope"]["realm_id"] == case["event"]["scope_ref"]["realm_id"]
            && receipt["applicable_storage_boundaries"] == json!(["canonical_log_minimization"])
            && receipt["scope"]["storage_boundary"] == "canonical_log_minimization"
            && receipt["receipt_id"] == projection["redacted_because"]["receipt_id"]
            && receipt["outcome"] == "completed"
            && projection["original_preimage_verified"] == false
            && projection["plaintext_fingerprint_present"] == false,
        "hard erasure receipt differs from its retained Event projection"
    );
    // The fixture supplies a symbolic signature. Exercise the detached
    // signature with a local test key and the complete original payload.
    let key = ed25519_dalek::SigningKey::from_bytes(&[47; 32]);
    let unsigned_value = arkret_canonical::canonical::unsigned_value(&receipt, &["proofs"])?;
    let mut unsigned = b"ak.erasure_receipt.payload.v1\n".to_vec();
    unsigned.extend(arkret_canonical::canonical_json_bytes(&unsigned_value)?);
    let signature = arkret_signatures::sign_native_ed25519(&key, &unsigned);
    receipt["proofs"][0]["signature"] = json!(signature);
    if !receipt_validator.is_valid(&receipt) {
        let detail = receipt_validator
            .iter_errors(&receipt)
            .next()
            .map(|error| format!("{error}"))
            .unwrap_or_else(|| "<no error reported>".to_string());
        bail!("hard_erasure_receipt: completed receipt rejected by schema: {detail}");
    }
    use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;
    let carrier: ErasureReceiptPackage = serde_json::from_value(receipt.clone())?;
    carrier.validate_bindings()?;
    anyhow::ensure!(
        serde_json::to_value(&carrier)? == receipt,
        "wire receipt changed on typed roundtrip"
    );
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    };

    let input = carrier.receipt.canonical_proof_input()?;
    anyhow::ensure!(input == unsigned, "signed projection mismatch");
    arkret_signatures::verify_ed25519_raw_transcript_signature(&input, &signature, &public)?;
    assert_erasure_receipt_operations_registered()?;
    let checks = case["verification_cases"]
        .as_array()
        .ok_or_else(|| anyhow!("missing hard erasure binding cases"))?;
    anyhow::ensure!(checks.len() == 4, "hard erasure case inventory changed");
    for check in checks {
        let mut candidate = receipt.clone();
        candidate["subject"] = check["subject"].clone();
        let result = if check["subject"]["kind"] != "event" {
            anyhow::ensure!(
                !receipt_validator.is_valid(&candidate),
                "wrong subject namespace passed schema validation"
            );
            "schema_violation"
        } else {
            let reference = check["subject"]["subject_ref"]
                .as_str()
                .ok_or_else(|| anyhow!("missing hard erasure subject"))?;
            match arkret_wire::EventId::new(reference.to_owned()) {
                Err(error) if error.to_string().contains("unsupported_digest_algorithm") => {
                    "unsupported_digest_algorithm"
                }
                Err(error) => bail!("unexpected erasure EventId error: {error}"),
                Ok(id) => {
                    let digest = id
                        .digest_bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    if check["event_digest"] != format!("sha256:{digest}") {
                        "event_id_digest_mismatch"
                    } else {
                        anyhow::ensure!(
                            reference == original_event_id
                                && check["original_preimage_verified"] == false,
                            "a retained ID cannot establish the erased preimage"
                        );
                        "accepted"
                    }
                }
            }
        };
        anyhow::ensure!(
            check["expected"] == result,
            "hard erasure binding result differs: {check}"
        );
    }
    let invalid_package = |candidate: Value| {
        serde_json::from_value::<ErasureReceiptPackage>(candidate)
            .map_or(true, |package| package.validate_bindings().is_err())
    };
    let mut missing = receipt.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("applicable_storage_boundaries");
    anyhow::ensure!(
        !receipt_validator.is_valid(&missing) && invalid_package(missing),
        "accepted an unsigned boundary inventory"
    );
    for invalid in [
        json!([]),
        json!(["projection_store"]),
        json!(["canonical_log_minimization", "canonical_log_minimization"]),
        json!(["projection_store", "canonical_log_minimization"]),
    ] {
        let mut candidate = receipt.clone();
        candidate["applicable_storage_boundaries"] = invalid;
        anyhow::ensure!(
            invalid_package(candidate),
            "invalid boundary inventory accepted"
        );
    }
    let mut altered = receipt.clone();
    altered["applicable_storage_boundaries"] =
        json!(["canonical_log_minimization", "projection_store"]);
    let altered: ErasureReceiptPackage = serde_json::from_value(altered)?;
    altered.validate_bindings()?;
    anyhow::ensure!(
        arkret_signatures::verify_ed25519_raw_transcript_signature(
            &altered.receipt.canonical_proof_input()?,
            &signature,
            &public,
        )
        .is_err(),
        "the signature did not cover the boundary inventory"
    );
    let mut tampered = receipt.clone();
    tampered["verification_linkage"]["redaction_authorization_ref"] = json!(original_event_id);
    let forged: ErasureReceiptPackage = serde_json::from_value(tampered)?;
    anyhow::ensure!(
        arkret_signatures::verify_ed25519_raw_transcript_signature(
            &forged.receipt.canonical_proof_input()?,
            &signature,
            &public
        )
        .is_err(),
        "accepted substituted redaction authorization"
    );
    for field in ["content_hash", "event_digest"] {
        let mut leaky = receipt.clone();
        leaky["verification_linkage"][field] = json!(format!("sha256:{DIGEST64}"));
        anyhow::ensure!(
            !receipt_validator.is_valid(&leaky)
                && serde_json::from_value::<ErasureReceiptPackage>(leaky).is_err(),
            "accepted plaintext fingerprint {field}"
        );
    }
    let mut old = receipt.clone();
    old["retained_stub_digest"] = json!(format!("sha256:{DIGEST64}"));
    for stale in [old, json!({"receipt":receipt,"retained_stub":{}})] {
        anyhow::ensure!(
            !receipt_validator.is_valid(&stale)
                && serde_json::from_value::<ErasureReceiptPackage>(stale).is_err(),
            "accepted retired receipt carrier"
        );
    }
    let mut without_proofs = receipt.clone();
    without_proofs["proofs"] = json!([]);
    anyhow::ensure!(
        !receipt_validator.is_valid(&without_proofs) && invalid_package(without_proofs),
        "accepted receipt without proofs"
    );

    let hold = &case["hold_expectation"];
    anyhow::ensure!(
        hold.as_object().is_some_and(|fields| fields.len() == 3)
            && hold["outcome"] == "blocked_by_legal_hold"
            && hold["erased_classes"] == json!([])
            && hold["legal_hold_ref"].is_string(),
        "hard erasure fixture must preserve protected bytes and identify the legal hold"
    );
    let mut blocked = receipt.clone();
    blocked["outcome"] = hold["outcome"].clone();
    blocked["erased_classes"] = hold["erased_classes"].clone();
    if receipt_validator.is_valid(&blocked) || !invalid_package(blocked.clone()) {
        bail!(
            "hard_erasure_receipt: blocked_by_legal_hold receipt without legal_hold_ref was accepted (legal hold must be evidenced)"
        );
    }
    blocked["legal_hold_ref"] = hold["legal_hold_ref"].clone();
    let held: ErasureReceiptPackage = serde_json::from_value(blocked.clone())?;
    let held_input = held.receipt.canonical_proof_input()?;
    anyhow::ensure!(
        arkret_signatures::verify_ed25519_raw_transcript_signature(
            &held_input,
            &signature,
            &public
        )
        .is_err(),
        "completed proof must not authenticate the legal hold"
    );
    let held_signature = arkret_signatures::sign_native_ed25519(&key, &held_input);
    blocked["proofs"][0]["signature"] = json!(held_signature);
    if !receipt_validator.is_valid(&blocked) {
        let detail = receipt_validator
            .iter_errors(&blocked)
            .next()
            .map(|error| format!("{error}"))
            .unwrap_or_else(|| "<no error reported>".to_string());
        bail!(
            "hard_erasure_receipt: blocked_by_legal_hold receipt with legal_hold_ref rejected: {detail}"
        );
    }

    let blocked_package: ErasureReceiptPackage = serde_json::from_value(blocked.clone())?;
    blocked_package.validate_bindings()?;
    arkret_signatures::verify_ed25519_raw_transcript_signature(
        &blocked_package.receipt.canonical_proof_input()?,
        &held_signature,
        &public,
    )?;
    blocked["supersedes_receipt_id"] = json!("ak:receipt:01970e58-0004-7000-8000-000000000010");
    anyhow::ensure!(
        !receipt_validator.is_valid(&blocked) && invalid_package(blocked),
        "a blocked receipt cannot supersede another receipt"
    );
    let mut empty = receipt.clone();
    empty["applicable_storage_boundaries"] = json!([]);
    empty["outcome"] = json!("no_applicable_boundaries");
    for field in ["scope", "erased_classes", "verification_linkage"] {
        empty.as_object_mut().unwrap().remove(field);
    }
    let empty_package: ErasureReceiptPackage = serde_json::from_value(empty.clone())?;
    empty_package.validate_bindings()?;
    anyhow::ensure!(
        receipt_validator.is_valid(&empty) && serde_json::to_value(empty_package)? == empty,
        "empty signed inventory is not a distinct closed branch"
    );
    for field in [
        "scope",
        "erased_classes",
        "supersedes_receipt_id",
        "legal_hold_ref",
        "verification_linkage",
    ] {
        let mut leaky = empty.clone();
        leaky[field] = Value::Null;
        anyhow::ensure!(
            invalid_package(leaky),
            "empty receipt admitted null {field}"
        );
    }
    Ok(())
}

fn assert_erasure_receipt_operations_registered() -> Result<()> {
    let registry = load_artifact_json("registry/operation-registry.json")?;
    let operations = registry
        .get("operations")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("operation registry missing operations[]"))?;
    for (operation_id, http, response_ref) in [
        (
            "ak.peer.erasure_receipt.command.submit.v1",
            "POST /_arkret/peer/erasure-receipts",
            "schemas/erasure-receipt-operations.schema.json#/$defs/erasure_receipt_submit_response_body",
        ),
        (
            "ak.peer.erasure_receipt.resource.get.v1",
            "GET /_arkret/peer/erasure-receipts/{receipt_id}",
            "schemas/erasure-receipt.schema.json",
        ),
    ] {
        let operation = operations
            .iter()
            .find(|row| row.get("operation").and_then(Value::as_str) == Some(operation_id))
            .ok_or_else(|| anyhow!("operation registry missing {operation_id}"))?;
        if operation.get("http").and_then(Value::as_str) != Some(http)
            || operation.get("response_schema_ref").and_then(Value::as_str) != Some(response_ref)
        {
            bail!("standard erasure receipt operation binding drifted for {operation_id}");
        }
    }
    Ok(())
}

fn sample_event() -> Value {
    sample_event_with_id("ak:event:AagGd6PB1SqZp__DzubMh3BTpUU-oWosY3NoR_k38pxq")
}

fn assert_closed_projection_matrix() -> Result<()> {
    let env = SchemaEnv::load()?;
    let fixtures = load_artifact_json("fixtures/redaction-fixture.json")?;
    let sample = &fixtures["schema_validation_cases"][0]["instance"];
    let realm = sample["realm_id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing realm"))?;
    let strand = sample["id"]
        .as_str()
        .ok_or_else(|| anyhow!("missing strand"))?;
    let calendar = arkret_wire::SchemaId::CALENDAR_EVENT_V1;
    let custom = "ak.schema.test_custom.v1";
    let document = json!({"$schema":"https://json-schema.org/draft/2020-12/schema","$id":custom,
        "x_arkret_extension_container":"strand_metadata_fields",
        "properties":{"calendar":{"preservable_on_redaction":true},"label":{"preservable_on_redaction":true}}});
    let mut shadow = document.clone();
    shadow["$id"] = json!(calendar);
    if arkret_schema::validate_schema_definition_payload(&json!({"value":shadow})).is_ok() {
        bail!("ak.schema.define shadowed the calendar profile");
    }
    let mut outcomes = Vec::new();
    for refs in [json!([calendar, custom]), json!([custom, calendar])] {
        let bindings = arkret_schema::redaction_schema_bindings(strand, Some(&refs))?;
        let paths = bindings.allowed_paths(std::slice::from_ref(&document))?;
        if paths.iter().any(|path| path == "metadata.fields.calendar")
            || !paths.iter().any(|path| path == "metadata.fields.label")
        {
            bail!("calendar erasure veto failed");
        }
        outcomes.push(paths);
    }
    if outcomes[0] != outcomes[1] {
        bail!("schema_refs order changed redaction eligibility");
    }
    let exact = load_artifact_json("fixtures/exact-current-state-read-fixture.json")?;
    let mut row = exact["valid_outcomes"]
        .as_array()
        .and_then(|rows| {
            rows.iter()
                .find(|case| case["case_id"] == "authorized_relation_present_snapshot_carrier")
        })
        .ok_or_else(|| anyhow!("missing exact Relation fixture"))?["value"]["current_state"]
        .clone();
    let validator = env.compile("schemas/current-state.schema.json#/$defs/current_relation")?;
    if !validator.is_valid(&row)
        || serde_json::from_value::<arkret_wire::CurrentState>(row.clone()).is_err()
    {
        bail!("invalid exact Relation current row");
    }
    row["value"].as_object_mut().unwrap().remove("id");
    if validator.is_valid(&row) || serde_json::from_value::<arkret_wire::CurrentState>(row).is_ok()
    {
        bail!("missing Relation id escaped current row validation");
    }
    let event = strand.replace(":strand:", ":event:");
    let scope = json!({"kind":"realm","realm_id":realm});
    for (family, mut original) in [
        (
            "event",
            json!({"event_id":event,"scope_ref":scope,"kind":"ak.strand.create"}),
        ),
        (
            "message",
            json!({"effective_scope":scope,"strand_id":strand}),
        ),
        (
            "strand",
            json!({"realm_id":realm,"tracks":sample["tracks"]}),
        ),
        ("space", json!({"realm_id":realm,"kind":"space"})),
        (
            "relation",
            json!({"realm_id":realm,"relation_kind":"references","from_ref":strand,"to_ref":realm.replace(":realm:",":strand:")}),
        ),
        ("actor_profile", json!({"actor_kind":"bot"})),
    ] {
        let target = strand.replace(":strand:", &format!(":{family}:"));
        let schema = if family == "event" {
            "schemas/current-state.schema.json#/$defs/redacted_event_stub_view".to_owned()
        } else {
            original["id"] = json!(target);
            original["schema"] = json!(format!("ak.schema.{family}.v1"));
            format!("schemas/{}.schema.json", family.replace('_', "-"))
        };
        let validator = env.compile(&schema)?;
        for key in [
            "content",
            "display_name",
            "updated_at",
            "updated_by",
            "producer_proof",
            "payload",
            "encrypted_content",
        ] {
            original[key] = json!("private");
        }
        original["created_at"] = sample["created_at"].clone();
        let project = |mut row: Value, paths: Option<Vec<String>>| -> Result<Value> {
            let keep = paths.unwrap_or_default();
            arkret_models_collaboration::events_payloads::redaction::project_redacted_object(
                &mut row,
                &target,
                &keep,
                "2026-04-26T00:05:00.000Z",
                &event,
            );
            if family == "event" {
                row["redaction_revision"] = fixture_revision();
            }
            if !validator.is_valid(&row)
                || row.get("created_at").is_some() != !keep.is_empty()
                || row.to_string().contains("private")
            {
                bail!("invalid {family} erasure projection {row}");
            }
            Ok(row)
        };
        let default = project(original.clone(), None)?;
        let empty = project(original.clone(), Some(vec![]))?;
        let partial = project(original, Some(vec!["created_at".to_owned()]))?;
        let tightened = project(partial, Some(vec![]))?;
        if default != empty || tightened != empty {
            bail!("divergent {family} erasure projections");
        }
    }
    Ok(())
}

fn sample_event_with_id(event_id: &str) -> Value {
    json!({
        "event_id": event_id,
        "scope_ref":{"kind":"realm","realm_id":"ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb"},
        "created_at": "2026-04-29T00:00:00.000Z",
        "actor_id": {"kind":"account","account_id":{"principal_id":"ak:did_core:web:alice.example","station_id":"ak:did_core:web:station.example"}},
        "kind": "ak.message.create",
        "content": {"kind": "ak.content.text", "body": "secret"},
        "producer_proof": {"fixture_marker": "not_covered"}
    })
}

fn redact_event(target: &Value, redaction_event_id: &str, preserve: &[String]) -> Result<Value> {
    let target = target
        .as_object()
        .ok_or_else(|| anyhow!("target event must be an object"))?;
    let event_id = target
        .get("event_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("target event missing event_id"))?;
    let allowed =
        arkret_models_collaboration::events_payloads::redaction::caller_preservable_paths(event_id);
    if preserve.windows(2).any(|pair| pair[0] >= pair[1])
        || preserve
            .iter()
            .any(|path| !allowed.contains(&path.as_str()))
    {
        bail!("redaction_preserve_invalid_path");
    }
    let mut view = Value::Object(target.clone());
    arkret_models_collaboration::events_payloads::redaction::project_redacted_object(
        &mut view,
        event_id,
        preserve,
        "2026-04-29T00:00:00.000Z",
        redaction_event_id,
    );
    view["redaction_revision"] = fixture_revision();
    Ok(view)
}

fn fixture_revision() -> Value {
    json!({"commit_id":arkret_wire::StreamCommitId::from_digest([91;32]),"stream_position":2})
}

fn audit_tombstone(redacted: &Value) -> Result<Value> {
    let env = SchemaEnv::load()?;
    let stub = env.compile("schemas/current-state.schema.json#/$defs/redacted_event_stub_view")?;
    if !stub.is_valid(redacted) {
        bail!("invalid audit stub");
    }
    Ok(redacted.clone())
}

#[derive(Default)]
struct RedactionTracker {
    pending: HashMap<String, String>,
}

#[derive(Debug, Eq, PartialEq)]
enum RedactionState {
    Pending,
}

impl RedactionTracker {
    fn push_redaction(
        &mut self,
        target_event_id: &str,
        redaction_event_id: &str,
    ) -> RedactionState {
        self.pending
            .insert(target_event_id.to_owned(), redaction_event_id.to_owned());
        RedactionState::Pending
    }

    fn materialize_target(&mut self, target: &Value) -> Result<Value> {
        let target_id = target["event_id"]
            .as_str()
            .ok_or_else(|| anyhow!("target event missing event_id"))?;
        if let Some(redaction_event_id) = self.pending.remove(target_id) {
            redact_event(target, &redaction_event_id, &[])
        } else {
            Ok(target.clone())
        }
    }
}

fn verify_maximum_stub_round_trip() -> Result<()> {
    use arkret_models_applet::exact_current_state::ExactCurrentState;
    let fixtures = load_artifact_json("fixtures/exact-current-state-read-fixture.json")?;
    let cases = fixtures["schema_validation_cases"]
        .as_array()
        .ok_or_else(|| anyhow!("missing exact cases"))?;
    let core = |s: &str| format!("{s}{}", "x".repeat(512 - s.len()));
    let actor = json!({"kind":"account","account_id":{"principal_id":core("ak:did_core:web:alice.example:"),"station_id":core("ak:did_core:web:station.example:")}});
    for (family, key, size) in [
        ("message", "redacted_message", 2776),
        ("event", "redacted_event_stub", 1581),
    ] {
        let name = format!("redaction_{family}_present");
        let mut row = cases
            .iter()
            .find(|c| c["case_id"] == name)
            .ok_or_else(|| anyhow!("missing {name}"))?["instance"]["current_state"]
            .clone();
        row["revision"]["stream_position"] = json!(9007199254740991u64);
        let revision = row["revision"].clone();
        let value = &mut row["value"];
        let original = value["assertions"][0].clone();
        value["assertions"] = json!([value["assertions"][1]]);
        if family == "message" {
            value["assertions"][0]["value"]["preserve"] =
                json!(["created_at", "created_by", "updated_at", "updated_by"]);
            value[key]["created_by"] = actor.clone();
            value[key]["updated_by"] = actor.clone();
            value[key]["updated_at"] = value[key]["created_at"].clone();
        } else {
            let parent = value[key]["scope_ref"].clone();
            value[key]["scope_ref"] = json!({"kind":"call","parent_scope":parent,
                "call_id":parent["realm_id"].as_str().unwrap().replace(":realm:",":call:")});
            value[key]["redaction_revision"] = revision;
            value[key]["actor_id"] = actor.clone();
            value[key]["kind"] = json!("ak.realm.governance_station.change");
        }
        anyhow::ensure!(arkret_canonical::canonical_json_bytes(&value[key])?.len() == size);
        for tightened in [false, true] {
            if tightened {
                let ExactCurrentState::ObjectRedaction(mut entry) =
                    serde_json::from_value(row.clone())?
                else {
                    bail!("missing projection")
                };
                entry
                    .value
                    .tighten(serde_json::from_value(original.clone())?)?;
                row["value"] = serde_json::to_value(entry.value)?;
                for k in ["created_by", "updated_by", "updated_at", "actor_id"] {
                    anyhow::ensure!(row["value"][key].get(k).is_none());
                }
            }
            let exact: ExactCurrentState = serde_json::from_value(row.clone())?;
            let ExactCurrentState::ObjectRedaction(entry) = &exact else {
                bail!("wrong exact family")
            };
            entry.value.validate_at_revision(
                row["selector"]["target_ref"].as_str().unwrap(),
                &entry.revision,
            )?;
            let snapshot: arkret_wire::CurrentState = serde_json::from_value(row.clone())?;
            let stored = arkret_canonical::canonical_json_bytes(&row)?;
            anyhow::ensure!(
                arkret_canonical::canonical_json_bytes(&serde_json::to_value(&snapshot)?)?
                    == stored
            );
            anyhow::ensure!(
                arkret_canonical::canonical_json_bytes(&serde_json::to_value(&exact)?)? == stored
            );
        }
    }
    Ok(())
}

// The exact gate consumes a commit already verified by the history layer.
// Reuse a wire envelope here and vary only the replay inputs to that gate.
fn verify_scan_handoff() -> Result<()> {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
    };
    let vectors = load_artifact_json("fixtures/redaction-fixture.json")?;
    let vectors = vectors["scan_handoff_vectors"]
        .as_array()
        .ok_or_else(|| anyhow!("missing scan handoff cases"))?;
    anyhow::ensure!(vectors.len() == 4);
    let exact = load_artifact_json("fixtures/exact-current-state-read-fixture.json")?;
    let mut answer = exact["schema_validation_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["case_id"] == "redaction_message_present")
        .ok_or_else(|| anyhow!("missing tightened message"))?["instance"]
        .clone();
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: serde_json::from_value(answer["effective_stream_head"]["stream_ref"].clone())?,
        selector: serde_json::from_value(answer["current_state"]["selector"].clone())?,
    };
    let envelope = load_artifact_json("fixtures/applet-management-source-fixture.json")?;
    let envelope = &envelope["governance_delivery_kats"]["source_rows"][0];
    let mut event = envelope["event"].clone();
    let initial = &answer["current_state"]["value"]["assertions"][1];
    event["kind"] = json!("ak.message.redact");
    event["payload"] = initial["value"].clone();
    event["event_id"] = json!(
        initial["tag_id"]
            .as_str()
            .unwrap()
            .strip_suffix(":0")
            .unwrap()
    );
    event["scope_ref"] = json!(request.stream_ref);
    let event: arkret_wire::Event = serde_json::from_value(event)?;
    let mut commit: arkret_wire::StreamCommit = serde_json::from_value(envelope["commit"].clone())?;
    commit.event_ref = event.event_id.clone();
    commit.stream_ref = request.stream_ref.clone();
    commit.stream_position = 10;
    let matrix = load_artifact_json("fixtures/redaction-fixture.json")?;
    let cases = matrix["exact_response_provenance_vectors"]
        .as_array()
        .ok_or_else(|| anyhow!("missing peer exact response provenance cases"))?;
    anyhow::ensure!(cases.len() == 10);
    commit.governance_generation = 0;
    for case in cases {
        let governor = serde_json::from_value(case["governor"].clone())?;
        let endpoint = serde_json::from_value(case["authenticated_endpoint"].clone())?;
        let mut fields: Vec<String> =
            serde_json::from_value(case["response_source_fields"].clone())?;
        if case["combine_with_comma"] == true {
            fields = vec![fields.join(", ")];
        }
        let stage = if arkret_models_applet::exact_current_state::validate_peer_exact_source(
            &governor,
            &endpoint,
            fields.iter().map(|field| field.as_bytes()),
        )
        .is_err()
        {
            "channel"
        } else {
            answer["governance_generation"] =
                json!(case["response_generation"].as_u64().unwrap().to_string());
            let response: ExactCurrentStateReadResponseBody =
                serde_json::from_value(answer.clone())?;
            if response
                .validate_scan_redaction(
                    &request,
                    case["authority_generation"].as_u64().unwrap(),
                    &commit,
                    &event,
                )
                .is_ok()
            {
                "accept"
            } else {
                "body"
            }
        };
        anyhow::ensure!(
            case["expected_stage"] == stage,
            "peer exact validation failed for {}",
            case["case_id"]
        );
    }
    for case in vectors {
        let generation = case["authority_generation"].as_u64().unwrap();
        commit.governance_generation = case["commit_generation"].as_u64().unwrap();
        answer["governance_generation"] =
            json!(case["response_generation"].as_u64().unwrap().to_string());
        let response: ExactCurrentStateReadResponseBody = serde_json::from_value(answer.clone())?;
        let accepted = response
            .validate_scan_redaction(&request, generation, &commit, &event)
            .is_ok();
        anyhow::ensure!(accepted == (case["expected"] != "revision_unavailable"));
        let result = if !accepted || case["source"] != format!("G{generation}") {
            "revision_unavailable"
        } else if case["observed_generation"]
            .as_u64()
            .is_some_and(|current| current != generation)
        {
            "relocate"
        } else {
            anyhow::ensure!(
                answer["current_state"]["value"]["redacted_message"]
                    .get("created_by")
                    .is_none()
            );
            "install_tightened_stub"
        };
        anyhow::ensure!(case["expected"] == result);
        if result != "install_tightened_stub" {
            anyhow::ensure!(case["writes"] == 0);
        }
        let mut wrong = commit.clone();
        wrong.stream_position = 12;
        anyhow::ensure!(
            response
                .validate_scan_redaction(&request, generation, &wrong, &event)
                .is_err()
        );
    }
    Ok(())
}
