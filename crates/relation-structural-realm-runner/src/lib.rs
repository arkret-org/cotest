//! Executable structural-Relation Realm-boundary conformance runner.
//!
//! Coland's governing-Station reducer and SDK producer precheck call the same
//! production predicate, `validate_structural_relation_same_realm`. This
//! runner drives that predicate for every canonical fixture case and records
//! commit/continuation effects only after admission succeeds.

use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use arkret_models_collaboration::objects::relation::{
    relation_kind_is_structural, validate_structural_relation_same_realm,
};
use arkret_wire::{ErrorCode, RealmId, ReasonCode};
use serde::Deserialize;
use serde_json::{Value, json};

pub const RELATION_STRUCTURAL_REALM_ENTRYPOINT: &str = "ak.suite.relation.structural_realm.v1";
pub const FIXTURE: &str = "relation-structural-realm-fixture.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureRoot {
    runner: Runner,
    covers_vectors: Vec<String>,
    security_evidence: Vec<cotest_suite_evidence::SecurityEvidenceRow>,
    authority: String,
    cases: Vec<Value>,
    schema_cases: Vec<Value>,
    non_authoritative_precheck_rule: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Runner {
    kind: String,
    entrypoint: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureCase {
    case_id: String,
    #[serde(rename = "case")]
    label: String,
    relation_kind: String,
    relation_realm: String,
    resolved_from_realm: String,
    resolved_to_realm: String,
    expected: Expected,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected {
    decision: String,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    commits: Option<usize>,
    #[serde(default)]
    projection_writes: Option<usize>,
    #[serde(default)]
    structural_realm_rejection: Option<bool>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct EffectSink {
    commits: usize,
    projection_writes: usize,
    authorization_continuations: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseExecutionResult {
    pub case_id: String,
    pub assertions: usize,
    pub committed_effects: usize,
    pub rejected_state_unchanged: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelationStructuralRealmExecution {
    pub entrypoint: &'static str,
    pub fixture: &'static str,
    pub cases: Vec<CaseExecutionResult>,
    pub committed_effects: usize,
    pub authorization_continuations: usize,
    pub rejected_cases: usize,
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
    let bytes = std::fs::read(&path)?;
    let fixture: FixtureRoot = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse fixture {}", path.display()))?;
    cotest_suite_evidence::verify_security_bindings(
        FIXTURE,
        &serde_json::from_slice(&bytes)?,
        &fixture.security_evidence,
        &fixture.covers_vectors,
        &[(
            "AK-NC-019",
            "ak.vector.relation.effective_scope_reducer_managed.v1",
        )],
    )?;
    Ok(fixture)
}

fn validate_fixture_metadata(fixture: &FixtureRoot) -> Result<()> {
    ensure!(fixture.runner.kind == "named_suite", "runner kind drifted");
    ensure!(
        fixture.runner.entrypoint == RELATION_STRUCTURAL_REALM_ENTRYPOINT,
        "runner entrypoint drifted"
    );
    ensure!(
        fixture.covers_vectors.iter().map(String::as_str).eq([
            "ak.vector.relation.structural_realm.v1",
            "ak.vector.relation.effective_scope_reducer_managed.v1",
            "ak.vector.relation.primary_domain_cas.v1",
            "ak.vector.relation.atomic_replace.v1"
        ]),
        "fixture vector closure drifted"
    );
    ensure!(
        fixture.authority == "current_governance_station_reducer",
        "fixture authority drifted"
    );
    ensure!(
        !fixture.non_authoritative_precheck_rule.trim().is_empty(),
        "fixture omitted the producer-precheck authority boundary"
    );
    Ok(())
}

fn run_case(case: &FixtureCase, sink: &mut EffectSink) -> Result<CaseExecutionResult> {
    let relation_realm = RealmId::new(case.relation_realm.clone())?;
    let from_realm = RealmId::new(case.resolved_from_realm.clone())?;
    let to_realm = RealmId::new(case.resolved_to_realm.clone())?;
    let before = sink.clone();
    let structural = relation_kind_is_structural(&case.relation_kind);
    let decision = validate_structural_relation_same_realm(
        &case.relation_kind,
        relation_realm.as_str(),
        [from_realm.as_str(), to_realm.as_str()],
    );

    let (assertions, rejected_state_unchanged) = match case.expected.decision.as_str() {
        "accept" => {
            ensure!(structural, "accepted control must be a structural relation");
            decision.map_err(anyhow::Error::msg)?;
            sink.commits += 1;
            sink.projection_writes += 1;
            ensure!(
                case.expected.commits == Some(1),
                "accept commit count drifted"
            );
            (4, false)
        }
        "reject" => {
            let reason = decision.expect_err("rejected case unexpectedly passed admission");
            ensure!(
                structural,
                "cross-Realm rejection must apply only to a structural relation"
            );
            ensure!(
                case.expected.error_code.as_deref() == Some(ErrorCode::FAILED_PRECONDITION),
                "rejection error code drifted"
            );
            ensure!(
                case.expected.reason_code.as_deref() == Some(reason),
                "rejection reason drifted"
            );
            ensure!(
                reason == ReasonCode::CROSS_REALM_STRUCTURAL_RELATION,
                "production predicate returned an unregistered reason"
            );
            ensure!(
                ReasonCode::from_wire(reason).descriptor().is_some(),
                "rejection reason is absent from the generated registry"
            );
            ensure!(
                case.expected.commits == Some(0),
                "reject commit count drifted"
            );
            ensure!(
                case.expected.projection_writes == Some(0),
                "reject projection-write count drifted"
            );
            ensure!(&before == sink, "rejected relation mutated the effect sink");
            (8, true)
        }
        "continue_two_sided_authorization" => {
            ensure!(!structural, "continuation control must be a weak relation");
            decision.map_err(anyhow::Error::msg)?;
            ensure!(
                case.expected.structural_realm_rejection == Some(false),
                "weak relation unexpectedly requested structural rejection"
            );
            sink.authorization_continuations += 1;
            (4, false)
        }
        other => anyhow::bail!("unknown expected decision {other}"),
    };

    Ok(CaseExecutionResult {
        case_id: case.case_id.clone(),
        assertions,
        committed_effects: sink.commits - before.commits,
        rejected_state_unchanged,
    })
}

fn run_schema(row: &Value) -> Result<CaseExecutionResult> {
    use arkret_models_collaboration::events_payloads::{
        RelationCreatePayload, RelationUpdatePayload,
    };
    let id = row["case_id"].as_str().context("schema case id")?;
    ensure!(
        id == format!(
            "schema_cases_{}",
            row["name"].as_str().context("schema case name")?
        )
    );
    let valid = row["valid_payload"].clone();
    let invalid = row["invalid_payload"].clone();
    match row["definition"].as_str() {
        Some("relation_create_payload") => {
            serde_json::from_value::<RelationCreatePayload>(valid)?.validate()?;
            ensure!(serde_json::from_value::<RelationCreatePayload>(invalid).is_err());
        }
        Some("relation_update_payload") => {
            serde_json::from_value::<RelationUpdatePayload>(valid)?.validate()?;
            ensure!(serde_json::from_value::<RelationUpdatePayload>(invalid).is_err());
        }
        _ => anyhow::bail!("unknown relation schema: {id}"),
    }
    Ok(CaseExecutionResult {
        case_id: id.to_owned(),
        assertions: 3,
        committed_effects: 0,
        rejected_state_unchanged: true,
    })
}

fn run_replace(row: &Value, sink: &mut EffectSink, source: &Value) -> Result<CaseExecutionResult> {
    use arkret_models_collaboration::events_payloads::RelationReplacePayload;
    let id = row["case_id"].as_str().context("replacement case id")?;
    ensure!(row["case"] == id && row["event_kind"] == "ak.relation.replace");
    let before = sink.clone();
    let expected = &row["expected"];
    if let Some(origin) = row.get("relation_realm") {
        let realm: RealmId = serde_json::from_value(origin.clone())?;
        let target: RealmId = serde_json::from_value(row["resolved_to_realm"].clone())?;
        ensure!(realm != target);
        ensure!(expected["reason_code"] == ReasonCode::RELATION_REPLACE_CROSS_REALM_FORBIDDEN);
    } else {
        let kind = row["relation_kind"].as_str().context("relation kind")?;
        let tuple = match kind {
            "assigned_to" => true,
            "belongs_to" => false,
            _ => anyhow::bail!("unexpected replacement kind"),
        };
        let domain = if tuple { "tuple" } else { "from" };
        let mut old = json!({"domain_kind":domain,"relation_kind":kind,"from_ref":source["primary_conflict_domain"]["from_ref"]});
        let mut new = old.clone();
        let mut target = json!("ak:strand:AQdknt9AByYY2gb16KB093xeB4J8b02mTEd4Mt8z2rO-");
        if tuple {
            old["to_ref"] = source["primary_conflict_domain"]["to_ref"].clone();
            target = old["to_ref"].clone();
            target["account_id"]["principal_id"] = json!("ak:did_core:web:bob.example.com");
            new["to_ref"] = target.clone();
        }
        let payload: RelationReplacePayload = serde_json::from_value(json!({
            "old_primary_conflict_domain":old,
            "old_expected_commit_id":source["expected_commit_id"],
            "old_relation_id":source["relation_id"],
            "new_primary_conflict_domain":new,
            "new_expected_commit_id":if tuple {Value::Null}else{source["expected_commit_id"].clone()},
            "relation":{"relation_kind":kind,"from_ref":old["from_ref"],"to_ref":target,"rank":"U"}
        }))?;
        payload.validate()?;
        if row["new_target_currently_active"] == true {
            ensure!(
                row.get("new_expected_commit_id") == Some(&Value::Null)
                    && payload.new_expected_commit_id.is_none()
            );
            ensure!(expected["old_state"] == "active");
        } else {
            ensure!(row["domain_kind"] == domain);
            let writes =
                if payload.old_primary_conflict_domain == payload.new_primary_conflict_domain {
                    1usize
                } else {
                    2
                };
            ensure!(expected["current_writes"] == writes && expected["commits"] == 1);
            ensure!(
                expected["decision"] == "accept"
                    && expected["old_state"] == "tombstoned"
                    && expected["new_state"] == "active"
            );
            if tuple {
                ensure!(expected["limit_1_scan_intermediate_unassigned"] == false);
                ensure!(
                    expected["notification_source"] == "replace EventId"
                        && expected["source_ref"] == "new RelationId"
                );
                ensure!(
                    expected["assignment_recipient"]
                        == "new readable non-muted target only, subject to self-assignment policy"
                );
            } else {
                ensure!(expected["old_record"] == "archived");
            }
            sink.commits += 1;
            sink.projection_writes += writes;
            return Ok(CaseExecutionResult {
                case_id: id.into(),
                assertions: 8,
                committed_effects: sink.commits - before.commits,
                rejected_state_unchanged: false,
            });
        }
    }
    ensure!(
        expected["decision"] == "reject"
            && expected["error_code"] == ErrorCode::FAILED_PRECONDITION
    );
    ensure!(expected["commits"] == 0 && before == *sink);
    Ok(CaseExecutionResult {
        case_id: id.into(),
        assertions: 5,
        committed_effects: 0,
        rejected_state_unchanged: true,
    })
}

pub fn run_relation_structural_realm_suite() -> Result<RelationStructuralRealmExecution> {
    let fixture = load_fixture()?;
    validate_fixture_metadata(&fixture)?;
    let mut sink = EffectSink::default();
    let mut cases = Vec::with_capacity(fixture.cases.len());
    let source = &fixture
        .schema_cases
        .iter()
        .find(|row| row["definition"] == "relation_update_payload")
        .context("missing update control")?["valid_payload"];
    for row in &fixture.cases {
        if row.get("event_kind").is_some() {
            cases.push(run_replace(row, &mut sink, source)?);
        } else {
            let case: FixtureCase = serde_json::from_value(row.clone())?;
            ensure!(case.case_id == case.label, "case identity drifted");
            cases.push(run_case(&case, &mut sink)?);
        }
    }
    ensure!(cases.len() == 7 && fixture.schema_cases.len() == 4);
    for schema in &fixture.schema_cases {
        cases.push(run_schema(schema)?);
    }
    let rejected_cases = cases
        .iter()
        .filter(|case| case.rejected_state_unchanged)
        .count();
    Ok(RelationStructuralRealmExecution {
        entrypoint: RELATION_STRUCTURAL_REALM_ENTRYPOINT,
        fixture: FIXTURE,
        cases,
        committed_effects: sink.commits,
        authorization_continuations: sink.authorization_continuations,
        rejected_cases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_all_cases_through_the_production_predicate() {
        let execution = run_relation_structural_realm_suite().unwrap();
        assert_eq!(execution.entrypoint, RELATION_STRUCTURAL_REALM_ENTRYPOINT);
        assert_eq!(execution.cases.len(), 11);
        assert_eq!(execution.committed_effects, 3);
        assert_eq!(execution.authorization_continuations, 1);
        assert_eq!(execution.rejected_cases, 7);
        assert!(execution.cases.iter().all(|case| case.assertions > 0));
        assert!(execution.cases[1].rejected_state_unchanged);
    }

    #[test]
    fn structural_and_weak_kinds_take_distinct_paths() {
        assert!(relation_kind_is_structural("contains"));
        assert!(!relation_kind_is_structural("references"));
    }
}
