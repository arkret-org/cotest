//! Independent security-transaction resilience reference runner.
//!
//! This module intentionally does not import Arkret wire, state, Garth, or
//! Coland code. It interprets only the fixture vocabulary and emits the five
//! canonical comparison fields.

use std::collections::BTreeSet;
use std::fmt::Write;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod recovery;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecurityTransactionResilienceFixture {
    runner: FixtureRunner,
    covers_vectors: Vec<String>,
    /// Free-form instances validated by their referenced JSON Schemas.
    schema_validation_cases: Vec<Value>,
    fault_matrix: Value,
    assertions: Vec<String>,
    single_submit_recovery_kat: Value,
    recovery_submit_cases: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureRunner {
    kind: String,
    entrypoint: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceProjection {
    pub scenario: String,
    #[serde(flatten)]
    result: ReferenceOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ReferenceOutcome {
    Recovery {
        transaction_id: Value,
        receipt_digest: String,
        native_commits: Vec<Value>,
        completion_attestation: Option<Value>,
        outcome: String,
    },
}

fn canonical_write(value: &Value, output: &mut String) -> Result<(), String> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => output.push_str(&value.to_string()),
        Value::String(value) => output.push_str(
            &serde_json::to_string(value)
                .map_err(|error| format!("canonical string encode failed: {error}"))?,
        ),
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                canonical_write(value, output)?;
            }
            output.push(']');
        }
        Value::Object(values) => {
            output.push('{');
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            for (index, (key, value)) in entries.into_iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                output.push_str(
                    &serde_json::to_string(key)
                        .map_err(|error| format!("canonical key encode failed: {error}"))?,
                );
                output.push(':');
                canonical_write(value, output)?;
            }
            output.push('}');
        }
    }
    Ok(())
}

fn digest(value: &Value) -> Result<String, String> {
    let mut canonical = String::new();
    canonical_write(value, &mut canonical)?;
    let digest = Sha256::digest(canonical.as_bytes());
    let mut encoded = String::with_capacity(71);
    encoded.push_str("sha256:");
    for byte in digest {
        write!(&mut encoded, "{byte:02x}")
            .map_err(|error| format!("digest encode failed: {error}"))?;
    }
    Ok(encoded)
}

fn strings_at<'a>(fixture: &'a Value, pointer: &str) -> Result<Vec<&'a str>, String> {
    fixture
        .pointer(pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{pointer} must be an array"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| format!("{pointer} must contain strings"))
        })
        .collect()
}

fn validate_fixture(fixture: &SecurityTransactionResilienceFixture) -> Result<(), String> {
    if fixture.runner.kind != "named_suite"
        || fixture.runner.entrypoint != "ak.suite.security_transaction.resilience.v1"
        || fixture.covers_vectors.is_empty()
        || fixture.fault_matrix.is_null()
        || fixture.assertions.is_empty()
    {
        return Err("resilience fixture metadata changed".to_owned());
    }
    // Pinned by name rather than by count: a count alone reports "incomplete"
    // for an added assertion as loudly as for a deleted one, and says nothing
    // about which.
    const EXPECTED_ASSERTIONS: &[&str] = &[
        "Recovery is one exact signed receipt containing two EventAdmissionSubmission slots; it has no prepare plan or outer terminal signature.",
        "Recovery success atomically creates distinct consecutive Commits, device/generation/session terminal and native content-recovery fence.",
        "The existing completion operation obtains the original success closure server-side and verifies a fresh accepted-device PoP for the new holder.",
    ];
    let assertions = fixture
        .assertions
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let expected = EXPECTED_ASSERTIONS.iter().copied().collect::<BTreeSet<_>>();
    if assertions.len() != fixture.assertions.len() {
        return Err("duplicate resilience assertion".to_owned());
    }
    if assertions != expected {
        let missing = expected
            .difference(&assertions)
            .copied()
            .collect::<Vec<_>>();
        let extra = assertions
            .difference(&expected)
            .copied()
            .collect::<Vec<_>>();
        return Err(format!(
            "resilience assertion set drifted: missing {missing:?}, unregistered {extra:?}"
        ));
    }
    let cases = &fixture.schema_validation_cases;
    let expected = [
        ("single_submit_recovery_receipt", true),
        ("single_submit_inapplicable_generic_approval_0", false),
        ("single_submit_inapplicable_generic_approval_1", false),
        ("single_submit_recovery_result", true),
        ("single_submit_recovery_completion_request", true),
        ("single_submit_recovery_issuance_outcome", true),
        ("single_submit_recovery_native_commit_0", true),
        ("single_submit_recovery_native_commit_1", true),
    ];
    if cases.len() != expected.len()
        || expected.into_iter().any(|(name, valid)| {
            !cases.iter().any(|case| {
                case["case_id"] == name
                    && case["expect_valid"] == valid
                    && case["instance"].is_object()
            })
        })
    {
        return Err("Recovery schema validation cases changed".to_owned());
    }
    Ok(())
}

pub fn run(
    fixture: &SecurityTransactionResilienceFixture,
) -> Result<Vec<ReferenceProjection>, String> {
    validate_fixture(fixture)?;
    recovery::check_freeze_and_atomic_effects(&fixture.single_submit_recovery_kat)?;
    let kinds = strings_at(&fixture.fault_matrix, "/transaction_kinds")?;
    let positions = strings_at(&fixture.fault_matrix, "/fault_positions")?;
    let faults = strings_at(&fixture.fault_matrix, "/faults")?;
    if kinds != ["recovery"] || positions.len() != 3 || faults.len() != 7 {
        return Err("resilience fault matrix cardinality changed".to_owned());
    }

    let mut projections = Vec::with_capacity(
        kinds.len() * positions.len() * faults.len() + fixture.recovery_submit_cases.len(),
    );
    for kind in kinds {
        for position in &positions {
            if !matches!(
                *position,
                "before_remote_side_effect"
                    | "after_remote_side_effect_before_local_commit"
                    | "after_local_commit_before_response"
            ) {
                return Err(format!("unknown fault position {position}"));
            }
            for fault in &faults {
                if !matches!(
                    *fault,
                    "crash"
                        | "response_lost"
                        | "coordinator_restart"
                        | "exact_request_replay"
                        | "conflicting_request_replay"
                        | "staged_secret_lost"
                        | "terminal_replay"
                ) {
                    return Err(format!("unknown resilience fault {fault}"));
                }
                if kind == "recovery" {
                    projections.push(recovery::fault(
                        &fixture.single_submit_recovery_kat,
                        format!("{kind}/{position}/{fault}"),
                        position,
                        fault,
                    )?);
                    continue;
                }
            }
        }
    }
    projections.extend(recovery::cases(
        &fixture.single_submit_recovery_kat,
        &fixture.recovery_submit_cases,
    )?);
    Ok(projections)
}

#[cfg(test)]
mod tests {
    use serde_json::Map;

    use super::*;

    #[test]
    fn canonical_writer_sorts_object_keys() {
        let mut object = Map::new();
        object.insert("z".to_owned(), json!(1));
        object.insert("a".to_owned(), json!(2));
        let mut encoded = String::new();
        canonical_write(&Value::Object(object), &mut encoded).unwrap();
        assert_eq!(encoded, r#"{"a":2,"z":1}"#);
    }
}
