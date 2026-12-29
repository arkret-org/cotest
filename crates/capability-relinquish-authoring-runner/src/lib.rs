//! Executable capability relinquishment authoring conformance runner.
//!
//! The runner consumes the production `EffectiveGrantSnapshot` active-row carrier and
//! extracts its exact Commit ID from the read-side `CurrentRevision` for the
//! production relinquish payload; the read revision keeps its stream position.
//! A separate CAS model covers stale and concurrent writes without turning a
//! list digest or historical evaluation into an authoring basis.

use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use arkret_models_kernel::events_payloads::capability::CapabilityRelinquishPayload;
use arkret_models_kernel::governance::authorization::EffectiveGrantSnapshot;
use arkret_wire::{
    CurrentRevision, ReasonCode, StreamCommitId, event_kind_str, problem_projection,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub const CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT: &str =
    "ak.suite.capability.relinquish_authoring.v1";
pub const FIXTURE: &str = "capability-relinquish-authoring-fixture.json";

const VECTOR_ID: &str = "ak.vector.capability.relinquish_authoring_basis.v1";
const COMMIT: &str = "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4";
const NEXT_COMMIT: &str = "ak:stream_commit:AQPhm6Di_JMyu-JM932ww_EvyQU0dIIEO2ykFmYb9nD5";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureRoot {
    runner: Runner,
    covers_vectors: Vec<String>,
    security_evidence: Vec<Value>,
    cases: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runner {
    kind: String,
    entrypoint: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Confirmation {
    revision: CurrentRevision,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CapabilityCell {
    revision: CurrentRevision,
    projection_writes: usize,
}

impl CapabilityCell {
    fn compare_and_swap(&mut self, expected: &StreamCommitId) -> bool {
        if &self.revision.commit_id != expected {
            return false;
        }
        self.revision = next_revision();
        self.projection_writes += 1;
        true
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseExecutionResult {
    pub case_id: String,
    pub assertions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityRelinquishAuthoringExecution {
    pub entrypoint: &'static str,
    pub fixture: &'static str,
    pub cases: Vec<CaseExecutionResult>,
    pub typed_payloads: usize,
    pub blocked_authoring_cases: usize,
    pub revision_mismatches: usize,
}

fn active_grant() -> Value {
    json!({
        "id": "ak:grant:AR9qVnHK4a0914zPmH5CRZLTjSSV_8ghJKuGGivDaExf",
        "schema": "ak.schema.capability.v1",
        "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
        "issuer_actor_id": {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mkissuer",
                "station_id": "ak:did_core:webvh:z6mkstation"
            }
        },
        "subject": {
            "kind": "account",
            "account_id": {
                "principal_id": "ak:did_core:webvh:z6mksubject",
                "station_id": "ak:did_core:webvh:z6mkstation"
            }
        },
        "actions": ["ak.message.create"],
        "resources": [{
            "kind": "realm",
            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5"
        }],
        "issuer_authority_refs": [{
            "kind": "grant",
            "grant_id": "ak:grant:AU1_A5a8MMz_OdxEleQlWPFn-ljdJteaJv3ZZ9APkcrZ"
        }],
        "authority_depth": 2,
        "authority_root_ref": {
            "kind": "realm_root",
            "realm_id": "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5",
            "authority_event_id": "ak:event:AR9qVnHK4a0914zPmH5CRZLTjSSV_8ghJKuGGivDaExf",
            "authority_generation": "0"
        },
        "issued_at": "2026-09-21T00:00:00.000Z",
        "status": "active"
    })
}

fn grant_list_wire(revision: Value, state_digest: &str) -> Value {
    json!({
        "grants": [{"grant": active_grant(), "revision": revision}],
        "state_digest": state_digest,
        "evaluated_at": "2026-09-21T00:00:01.000Z",
        "has_more": false
    })
}

fn revision(position: u64) -> CurrentRevision {
    serde_json::from_value(json!({"commit_id": COMMIT, "stream_position": position}))
        .expect("fixed revision is valid")
}

fn next_revision() -> CurrentRevision {
    serde_json::from_value(json!({"commit_id": NEXT_COMMIT, "stream_position": 42}))
        .expect("fixed successor revision is valid")
}

fn spec_artifacts_root() -> PathBuf {
    if let Some(root) = std::env::var_os("COTEST_SPEC_ARTIFACTS_ROOT") {
        return PathBuf::from(root);
    }
    if let Some(root) = std::env::var_os("COTEST_SPEC_ROOT") {
        let root = PathBuf::from(root);
        for candidate in [root.clone(), root.join("spec").join("v1").join("artifacts")] {
            if candidate.join("fixtures").is_dir() {
                return candidate;
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("arkret")
        .join("spec")
        .join("v1")
        .join("artifacts")
}

fn load_fixture() -> Result<FixtureRoot> {
    let path = spec_artifacts_root().join("fixtures").join(FIXTURE);
    serde_json::from_slice(&std::fs::read(&path)?)
        .with_context(|| format!("parse fixture {}", path.display()))
}

fn case_name(case: &Value) -> Result<&str> {
    case.get("case_id")
        .and_then(Value::as_str)
        .context("fixture case has no name")
}

fn at<'a>(case: &'a Value, pointer: &str) -> Result<&'a Value> {
    case.pointer(pointer)
        .with_context(|| format!("{} omits {pointer}", case_name(case).unwrap_or("unnamed")))
}

fn bool_at(case: &Value, pointer: &str) -> Result<bool> {
    at(case, pointer)?
        .as_bool()
        .with_context(|| format!("{pointer} is not boolean"))
}

fn u64_at(case: &Value, pointer: &str) -> Result<u64> {
    at(case, pointer)?
        .as_u64()
        .with_context(|| format!("{pointer} is not an unsigned integer"))
}

fn str_at<'a>(case: &'a Value, pointer: &str) -> Result<&'a str> {
    at(case, pointer)?
        .as_str()
        .with_context(|| format!("{pointer} is not a string"))
}

fn check_revision_mismatch(problem: &Value) -> Result<()> {
    let reason = ReasonCode::COMMIT_REVISION_MISMATCH;
    let (error, status, recovery) =
        problem_projection(reason).context("unregistered commit revision mismatch")?;
    ensure!(str_at(problem, "/reason_code")? == reason);
    ensure!(str_at(problem, "/error_code")? == error.as_str());
    ensure!(u64_at(problem, "/http_status")? == u64::from(status));
    ensure!(at(problem, "/recovery_class")? == &json!(recovery));
    Ok(())
}

fn run_case(case: &Value) -> Result<(CaseExecutionResult, usize, usize, usize)> {
    let name = case_name(case)?;
    let (assertions, typed_payloads, blocked_authoring_cases, revision_mismatches) = match name {
        "active_row_supplies_exact_atomic_revision" => {
            ensure!(bool_at(
                case,
                "/list_result/grant_and_revision_same_current_state"
            )?);
            ensure!(bool_at(case, "/authoring/copied_row_revision_verbatim")?);
            ensure!(bool_at(case, "/authoring/user_confirmed")?);
            let list_wire = grant_list_wire(
                at(case, "/list_result/revision")?.clone(),
                str_at(case, "/list_result/state_digest")?,
            );
            let list: EffectiveGrantSnapshot = serde_json::from_value(list_wire)?;
            ensure!(list.grants.len() == 1);
            ensure!(!list.has_more && list.next_cursor.is_none());
            let row = &list.grants[0];
            let payload = CapabilityRelinquishPayload {
                grant_id: row.grant.id.clone(),
                expected_commit_id: row.revision.commit_id.clone(),
                reason: None,
            };
            let payload_wire = serde_json::to_value(payload)?;
            ensure!(
                payload_wire["expected_commit_id"]
                    == at(case, "/list_result/revision/commit_id")?.clone()
                    && payload_wire.get("expected_revision").is_none()
            );
            ensure!(str_at(case, "/expected/decision")? == "allow_authoring");
            ensure!(bool_at(case, "/expected/basis_is_row_revision")?);
            (8, 1, 0, 0)
        }
        "historical_evaluation_must_refresh_before_authoring" => {
            ensure!(bool_at(case, "/list_result/query_has_at")?);
            ensure!(bool_at(case, "/list_result/row_revision_present")?);
            ensure!(str_at(case, "/expected/decision")? == "block_authoring");
            ensure!(bool_at(
                case,
                "/expected/requires_current_query_without_at"
            )?);
            ensure!(bool_at(case, "/expected/requires_user_reconfirmation")?);
            ensure!(u64_at(case, "/expected/submissions")? == 0);
            (6, 0, 1, 0)
        }
        "list_digest_is_not_revision" => {
            ensure!(!bool_at(case, "/list_result/row_revision_present")?);
            ensure!(str_at(case, "/authoring/attempted_basis")? == "state_digest");
            let wire = grant_list_wire(
                Value::String(str_at(case, "/list_result/state_digest")?.to_owned()),
                str_at(case, "/list_result/state_digest")?,
            );
            ensure!(serde_json::from_value::<EffectiveGrantSnapshot>(wire).is_err());
            ensure!(
                serde_json::from_value::<CurrentRevision>(
                    at(case, "/list_result/state_digest")?.clone()
                )
                .is_err()
            );
            ensure!(str_at(case, "/expected/decision")? == "block_authoring");
            ensure!(u64_at(case, "/expected/submissions")? == 0);
            ensure!(u64_at(case, "/expected/signatures")? == 0);
            (7, 0, 1, 0)
        }
        "stale_revision_conflicts_without_write" => {
            ensure!(!bool_at(case, "/authoring/row_revision_is_current")?);
            ensure!(bool_at(case, "/authoring/user_confirmed")?);
            let stale = revision(41);
            let mut cell = CapabilityCell {
                revision: next_revision(),
                projection_writes: 0,
            };
            ensure!(!cell.compare_and_swap(&stale.commit_id));
            ensure!(str_at(case, "/expected/decision")? == "reject");
            check_revision_mismatch(at(case, "/expected")?)?;
            ensure!(
                cell.projection_writes == u64_at(case, "/expected/projection_writes")? as usize
            );
            ensure!(bool_at(
                case,
                "/expected/requires_refresh_and_user_reconfirmation"
            )?);
            ensure!(!bool_at(case, "/expected/automatic_resign")?);
            (11, 0, 1, 1)
        }
        "concurrent_revoke_and_relinquish_have_one_winner" => {
            let operations = at(case, "/operations")?
                .as_array()
                .context("operations is not an array")?;
            ensure!(
                operations
                    == &[
                        json!(event_kind_str::CAPABILITY_REVOKE),
                        json!(event_kind_str::CAPABILITY_RELINQUISH)
                    ]
            );
            ensure!(bool_at(case, "/same_expected_revision")?);
            let expected = revision(41);
            let mut cell = CapabilityCell {
                revision: expected.clone(),
                projection_writes: 0,
            };
            let first = cell.compare_and_swap(&expected.commit_id);
            let second = cell.compare_and_swap(&expected.commit_id);
            ensure!(
                usize::from(first) + usize::from(second)
                    == u64_at(case, "/expected/successful_operations")? as usize
            );
            ensure!(
                usize::from(!first) + usize::from(!second)
                    == u64_at(case, "/expected/revision_mismatches")? as usize
            );
            ensure!(
                cell.projection_writes == u64_at(case, "/expected/projection_writes")? as usize
            );
            check_revision_mismatch(at(case, "/expected/loser_problem")?)?;
            (10, 0, 0, 1)
        }
        "refresh_requires_explicit_reconfirmation" => {
            ensure!(bool_at(case, "/authoring/initial_user_confirmation")?);
            ensure!(bool_at(case, "/authoring/revision_changed_after_refresh")?);
            ensure!(!bool_at(case, "/authoring/second_user_confirmation")?);
            let confirmation = Confirmation {
                revision: revision(41),
            };
            ensure!(confirmation.revision != next_revision());
            ensure!(str_at(case, "/expected/decision")? == "block_authoring");
            ensure!(!bool_at(case, "/expected/automatic_resign")?);
            ensure!(u64_at(case, "/expected/submissions")? == 0);
            (7, 0, 1, 0)
        }
        "unreadable_missing_and_terminal_are_non_enumerating" => {
            let requested = at(case, "/requested_states")?
                .as_array()
                .context("requested_states is not an array")?;
            ensure!(requested.iter().filter_map(Value::as_str).eq([
                "unauthorized",
                "missing",
                "revoked",
                "relinquished"
            ]));
            for terminal in ["revoked", "relinquished"] {
                let mut wire = grant_list_wire(
                    serde_json::to_value(revision(41))?,
                    "sha256:7777777777777777777777777777777777777777777777777777777777777777",
                );
                wire["grants"][0]["grant"]["status"] = Value::String(terminal.to_owned());
                ensure!(serde_json::from_value::<EffectiveGrantSnapshot>(wire).is_err());
            }
            ensure!(u64_at(case, "/expected/rows_returned")? == 0);
            ensure!(u64_at(case, "/expected/distinguishable_outcomes")? == 1);
            ensure!(!bool_at(case, "/expected/authoring_allowed")?);
            (7, 0, 1, 0)
        }
        other => bail!("unknown capability relinquish authoring case {other}"),
    };
    Ok((
        CaseExecutionResult {
            case_id: name.to_owned(),
            assertions,
        },
        typed_payloads,
        blocked_authoring_cases,
        revision_mismatches,
    ))
}

pub fn run_capability_relinquish_authoring_suite() -> Result<CapabilityRelinquishAuthoringExecution>
{
    let fixture = load_fixture()?;
    ensure!(fixture.runner.kind == "named_suite", "runner kind drifted");
    ensure!(
        fixture.runner.entrypoint == CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT,
        "runner entrypoint drifted"
    );
    ensure!(
        fixture
            .covers_vectors
            .iter()
            .map(String::as_str)
            .eq([VECTOR_ID]),
        "fixture vector closure drifted"
    );
    ensure!(
        fixture.security_evidence.len() == 1,
        "security evidence closure drifted"
    );

    let mut cases = Vec::with_capacity(fixture.cases.len());
    let mut typed_payloads = 0;
    let mut blocked_authoring_cases = 0;
    let mut revision_mismatches = 0;
    for case in &fixture.cases {
        let (result, typed, blocked, conflicts) = run_case(case)?;
        cases.push(result);
        typed_payloads += typed;
        blocked_authoring_cases += blocked;
        revision_mismatches += conflicts;
    }
    ensure!(
        cases.len() == 7,
        "expected all seven relinquish-authoring cases"
    );
    Ok(CapabilityRelinquishAuthoringExecution {
        entrypoint: CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT,
        fixture: FIXTURE,
        cases,
        typed_payloads,
        blocked_authoring_cases,
        revision_mismatches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_atomic_row_authoring_and_all_blocking_cases() {
        let execution = run_capability_relinquish_authoring_suite().unwrap();
        assert_eq!(
            execution.entrypoint,
            CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT
        );
        assert_eq!(execution.cases.len(), 7);
        assert_eq!(execution.typed_payloads, 1);
        assert_eq!(execution.blocked_authoring_cases, 5);
        assert_eq!(execution.revision_mismatches, 2);
        assert!(execution.cases.iter().all(|case| case.assertions > 0));
    }

    #[test]
    fn relinquish_uses_scalar_commit_id_and_rejects_legacy_guard_shapes() {
        let revision = revision(41);
        let payload = CapabilityRelinquishPayload {
            grant_id: serde_json::from_value(active_grant()["id"].clone()).unwrap(),
            expected_commit_id: revision.commit_id.clone(),
            reason: None,
        };
        let wire = serde_json::to_value(&payload).unwrap();
        assert_eq!(
            wire["expected_commit_id"],
            serde_json::to_value(&revision.commit_id).unwrap()
        );
        assert!(wire["expected_commit_id"].is_string());
        assert!(wire.get("expected_revision").is_none());
        let decoded: CapabilityRelinquishPayload = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(decoded.expected_commit_id, revision.commit_id);
        let read_revision = serde_json::to_value(&revision).unwrap();
        assert_eq!(read_revision["stream_position"], json!(41));

        for invalid in [Value::Null, read_revision.clone()] {
            let mut changed = wire.clone();
            changed["expected_commit_id"] = invalid;
            assert!(serde_json::from_value::<CapabilityRelinquishPayload>(changed).is_err());
        }
        let mut legacy = wire.clone();
        legacy.as_object_mut().unwrap().remove("expected_commit_id");
        legacy["expected_revision"] = read_revision.clone();
        assert!(serde_json::from_value::<CapabilityRelinquishPayload>(legacy).is_err());
        let mut mixed = wire;
        mixed["expected_revision"] = read_revision;
        assert!(serde_json::from_value::<CapabilityRelinquishPayload>(mixed).is_err());
    }

    #[test]
    fn effective_list_rejects_a_terminal_grant() {
        let mut wire = grant_list_wire(
            serde_json::to_value(revision(41)).unwrap(),
            "sha256:7777777777777777777777777777777777777777777777777777777777777777",
        );
        wire["grants"][0]["grant"]["status"] = json!("relinquished");
        assert!(serde_json::from_value::<EffectiveGrantSnapshot>(wire).is_err());
    }

    #[test]
    fn stale_compare_and_swap_has_no_projection_effect() {
        let mut cell = CapabilityCell {
            revision: next_revision(),
            projection_writes: 0,
        };
        assert!(!cell.compare_and_swap(&revision(41).commit_id));
        assert_eq!(cell.projection_writes, 0);
    }
}
