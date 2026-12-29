//! Closed decision-point evidence derived from canonical fixtures and actual executions.

pub mod ledger;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

/// Object steps use JSON Pointer escaping. Array steps must identify exactly one row.
pub fn resolve_evidence<'a>(fixture: &'a Value, path: &str) -> Option<&'a Value> {
    let mut node = fixture;
    let mut parent = String::new();
    for raw in path.strip_prefix('/')?.split('/') {
        let token = raw.replace("~1", "/").replace("~0", "~");
        node = if let Some(rows) = node.as_array() {
            let (field, value) = token.strip_prefix('@')?.split_once('=')?;
            if (parent == "cases" && field != "case_id")
                || (parent == "variants" && field != "variant_id")
                || value.is_empty()
                || !matches!(
                    field,
                    "case_id" | "variant_id" | "name" | "vector" | "vector_id" | "action" | "case"
                )
            {
                return None;
            }
            let mut matching = rows
                .iter()
                .filter(|row| row.get(field).and_then(Value::as_str) == Some(value));
            let found = matching.next()?;
            if matching.next().is_some() {
                return None;
            }
            found
        } else {
            parent.clone_from(&token);
            node.as_object()?.get(&token)?
        };
    }
    Some(node)
}

/// One `security_evidence[]` row of a formal fixture: a normative clause and
/// vector mapped to the decision points the fixture's own cases evidence.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvidenceRow {
    #[serde(rename = "vector")]
    pub vector_id: String,
    pub clause_id: String,
    pub decision_points: Vec<SecurityDecisionPoint>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityDecisionPoint {
    pub id: String,
    pub requirement: String,
    pub evidence: Vec<String>,
}

/// Every evidence row names a vector the fixture covers and a clause, every
/// decision point is unique and non-empty, and every evidence pointer resolves
/// inside the same fixture document.
pub fn verify_security_evidence(
    file_name: &str,
    fixture: &Value,
    rows: &[SecurityEvidenceRow],
    covers_vectors: &[String],
) -> Result<()> {
    if rows.is_empty() {
        bail!("{file_name} security_evidence must not be empty");
    }
    for row in rows {
        if !covers_vectors.iter().any(|vector| vector == &row.vector_id) {
            bail!(
                "{file_name} security_evidence vector {} is not in covers_vectors",
                row.vector_id
            );
        }
        if !row.clause_id.starts_with("AK-") {
            bail!(
                "{file_name} security_evidence {} has malformed clause_id {}",
                row.vector_id,
                row.clause_id
            );
        }
        if row.decision_points.is_empty() {
            bail!(
                "{file_name} security_evidence {} has no decision points",
                row.vector_id
            );
        }
        let mut seen = BTreeSet::new();
        for point in &row.decision_points {
            ensure!(
                !point.id.trim().is_empty(),
                "{file_name} has an empty security decision id"
            );
            if !seen.insert(point.id.as_str()) {
                bail!(
                    "{file_name} security_evidence {} repeats decision point {}",
                    row.vector_id,
                    point.id
                );
            }
            if point.requirement.trim().is_empty() || point.evidence.is_empty() {
                bail!(
                    "{file_name} decision point {} lacks a requirement or evidence",
                    point.id
                );
            }
            let mut paths = BTreeSet::new();
            for pointer in &point.evidence {
                ensure!(
                    paths.insert(pointer),
                    "{file_name} repeats evidence pointer {pointer}"
                );
                if resolve_evidence(fixture, pointer).is_none() {
                    bail!(
                        "{file_name} decision point {} evidence pointer {pointer} does not resolve",
                        point.id
                    );
                }
            }
        }
    }
    Ok(())
}

/// Check the exact set of clause/vector bindings in addition to resolving
/// their evidence. A covered vector alone does not establish clause coverage.
pub fn verify_security_bindings(
    file_name: &str,
    fixture: &Value,
    rows: &[SecurityEvidenceRow],
    covers_vectors: &[String],
    required: &[(&str, &str)],
) -> Result<()> {
    verify_security_evidence(file_name, fixture, rows, covers_vectors)?;
    let mut missing = required.iter().copied().collect::<BTreeSet<_>>();
    for row in rows {
        ensure!(
            missing.remove(&(row.clause_id.as_str(), row.vector_id.as_str())),
            "{file_name} unexpected or duplicate security binding {}/{}",
            row.clause_id,
            row.vector_id
        );
    }
    ensure!(
        missing.is_empty(),
        "{file_name} missing security bindings {missing:?}"
    );
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct CaseRef {
    pub fixture_ref: String,
    pub case_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionPointGap {
    pub decision_point: String,
    pub missing_cases: Vec<CaseRef>,
}

/// An execution is supplied only after its runner and fixture bijection pass.
/// Partial/harness evidence must be withheld by the caller, even when it ran.
/// Required refs are conjunctive; other points require one executed carrier.
pub fn audit_decision_points(
    profiles: &Value,
    fixtures: &BTreeMap<String, Value>,
    executed: &BTreeSet<CaseRef>,
) -> Result<Vec<DecisionPointGap>> {
    let mut carriers: BTreeMap<String, Vec<(CaseRef, BTreeSet<String>)>> = BTreeMap::new();
    for (fixture_ref, fixture) in fixtures {
        let vectors = match fixture.get("covers_vectors") {
            Some(value) => value
                .as_array()
                .context("fixture covers_vectors is not an array")?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .context("fixture vector is not a string")
                })
                .collect::<Result<BTreeSet<_>>>()?,
            None => BTreeSet::new(),
        };
        collect_cases(
            fixture,
            fixture_ref,
            &vectors,
            &mut carriers,
            &mut BTreeSet::new(),
        )?;
    }
    let clauses = profiles
        .pointer("/sdk_conformance_contract/clauses")
        .and_then(Value::as_array)
        .context("canonical SDK contract has no clauses[]")?;
    let mut gaps = Vec::new();
    let mut declared_points = BTreeSet::new();
    for clause in clauses {
        let clause_id = clause["clause_id"].as_str().context("clause has no id")?;
        let Some(points) = clause
            .pointer("/vector_evidence/decision_points")
            .and_then(Value::as_array)
        else {
            continue;
        };
        for point in points {
            let id = format!(
                "{clause_id}/{}",
                point["id"].as_str().context("decision point has no id")?
            );
            ensure!(
                declared_points.insert(id.clone()),
                "duplicate decision point {id}"
            );
            let vectors = point["vectors"]
                .as_array()
                .context("decision point has no vectors[]")?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .context("vector is not a string")
                })
                .collect::<Result<BTreeSet<_>>>()?;
            ensure!(!vectors.is_empty(), "{id} has no active vector");
            let candidates = carriers
                .get(&id)
                .context(format!("{id} has no canonical case carrier"))?;
            let eligible = candidates
                .iter()
                .filter(|(_, carried)| !vectors.is_disjoint(carried))
                .map(|(case, _)| case.clone())
                .collect::<BTreeSet<_>>();
            ensure!(
                !eligible.is_empty(),
                "{id} has no case carrying its active vector"
            );
            let missing = if let Some(refs) = point.get("required_case_refs") {
                let refs = refs
                    .as_array()
                    .context("required_case_refs is not an array")?;
                ensure!(!refs.is_empty(), "{id}: empty required_case_refs");
                let mut required = BTreeSet::new();
                for value in refs {
                    let case = CaseRef {
                        fixture_ref: value["fixture_ref"]
                            .as_str()
                            .context("case ref has no fixture_ref")?
                            .to_owned(),
                        case_id: value["case_id"]
                            .as_str()
                            .context("case ref has no case_id")?
                            .to_owned(),
                    };
                    ensure!(
                        eligible.contains(&case),
                        "{id}: required case {case:?} is not an eligible carrier"
                    );
                    ensure!(required.insert(case), "{id}: duplicate required case ref");
                }
                required.difference(executed).cloned().collect::<Vec<_>>()
            } else if eligible.is_disjoint(executed) {
                eligible.into_iter().collect()
            } else {
                Vec::new()
            };
            if !missing.is_empty() {
                gaps.push(DecisionPointGap {
                    decision_point: id,
                    missing_cases: missing,
                });
            }
        }
    }
    ensure!(
        carriers.keys().all(|id| declared_points.contains(id)),
        "fixture names a retired or unknown decision point"
    );
    let mut security = BTreeMap::<String, BTreeSet<CaseRef>>::new();
    for (fixture_ref, fixture) in fixtures {
        let Some(entries) = fixture.get("security_evidence") else {
            continue;
        };
        let entries = entries
            .as_array()
            .context("security_evidence must be an array")?;
        ensure!(
            !entries.is_empty(),
            "{fixture_ref}: empty security evidence"
        );
        for entry in entries {
            let clause = entry["clause_id"]
                .as_str()
                .context("missing security clause")?;
            let vector = entry["vector"]
                .as_str()
                .context("missing security vector")?;
            ensure!(
                clause.starts_with("AK-NC-")
                    && fixture["covers_vectors"]
                        .as_array()
                        .is_some_and(|rows| rows.iter().any(|row| row == vector)),
                "{fixture_ref}: invalid security binding {clause}/{vector}"
            );
            let points = entry["decision_points"]
                .as_array()
                .context("missing security decision points")?;
            ensure!(!points.is_empty(), "{fixture_ref}: no security points");
            let mut seen = BTreeSet::new();
            for point in points {
                let id = point["id"].as_str().context("missing security point id")?;
                ensure!(
                    seen.insert(id),
                    "{fixture_ref}: repeated security decision {clause}/{id}"
                );
                let required = security.entry(format!("{clause}/{id}")).or_default();
                let refs = point["evidence"]
                    .as_array()
                    .context("missing security evidence paths")?;
                ensure!(!refs.is_empty(), "{fixture_ref}: empty evidence for {id}");
                let mut paths = BTreeSet::new();
                for item in refs {
                    let path = item.as_str().context("invalid security evidence path")?;
                    ensure!(
                        paths.insert(path) && resolve_evidence(fixture, path).is_some(),
                        "{fixture_ref}: duplicate or unresolved evidence {path} for {id}"
                    );
                    // An executed parent cannot discharge a specific variant by itself.
                    let mut address = None;
                    for part in path.split('/') {
                        if let Some(id) = part.strip_prefix("@case_id=") {
                            address = Some(id.to_owned());
                        } else if let Some(variant) = part.strip_prefix("@variant_id=") {
                            let case = address.as_mut().context("variant lacks parent case_id")?;
                            case.push_str("::");
                            case.push_str(variant);
                        }
                    }
                    required.insert(CaseRef {
                        fixture_ref: fixture_ref.clone(),
                        case_id: address.unwrap_or_else(|| path.to_owned()),
                    });
                }
            }
        }
    }
    for (decision_point, required) in security {
        let missing_cases: Vec<_> = required.difference(executed).cloned().collect();
        if !missing_cases.is_empty() {
            gaps.push(DecisionPointGap {
                decision_point,
                missing_cases,
            });
        }
    }
    gaps.sort_by(|a, b| a.decision_point.cmp(&b.decision_point));
    Ok(gaps)
}

fn collect_cases(
    node: &Value,
    fixture_ref: &str,
    vectors: &BTreeSet<String>,
    carriers: &mut BTreeMap<String, Vec<(CaseRef, BTreeSet<String>)>>,
    seen_ids: &mut BTreeSet<String>,
) -> Result<()> {
    match node {
        Value::Object(object) => {
            if let Some(points) = object.get("covers_decision_points") {
                let name = node["case_id"]
                    .as_str()
                    .filter(|name| !name.trim().is_empty())
                    .context("decision-point case has no case_id")?;
                ensure!(
                    seen_ids.insert(name.to_owned()),
                    "{fixture_ref}: ambiguous case_id {name}"
                );
                let expected = node
                    .get("expected")
                    .context("decision-point case has no expected result")?;
                ensure!(
                    match expected {
                        Value::Object(object) => !object.is_empty(),
                        Value::Array(values) => !values.is_empty(),
                        Value::String(text) => !text.trim().is_empty(),
                        Value::Bool(_) | Value::Number(_) => true,
                        Value::Null => false,
                    },
                    "{name}: empty expected result"
                );
                let points = points
                    .as_array()
                    .context("covers_decision_points is not an array")?;
                ensure!(!points.is_empty(), "{name}: empty covers_decision_points");
                let mut unique = BTreeSet::new();
                for point in points {
                    let id = point
                        .as_str()
                        .context("decision point ref is not a string")?;
                    ensure!(unique.insert(id), "{name}: duplicate decision point {id}");
                    let case = CaseRef {
                        fixture_ref: fixture_ref.to_owned(),
                        case_id: name.to_owned(),
                    };
                    let rows = carriers.entry(id.to_owned()).or_default();
                    ensure!(
                        !rows.iter().any(|(prior, _)| prior == &case),
                        "duplicate case {case:?}"
                    );
                    rows.push((case, vectors.clone()));
                }
            }
            for child in object.values() {
                collect_cases(child, fixture_ref, vectors, carriers, seen_ids)?;
            }
        }
        Value::Array(values) => {
            for child in values {
                collect_cases(child, fixture_ref, vectors, carriers, seen_ids)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn inputs() -> (Value, BTreeMap<String, Value>, CaseRef, CaseRef) {
        let first = CaseRef {
            fixture_ref: "fixtures/test.json".into(),
            case_id: "first".into(),
        };
        let second = CaseRef {
            fixture_ref: first.fixture_ref.clone(),
            case_id: "second".into(),
        };
        let profiles = json!({"sdk_conformance_contract":{"clauses":[{"clause_id":"AK-SDK-001","vector_evidence":{"decision_points":[{
            "id":"point", "vectors":["vector"], "required_case_refs":[
                {"fixture_ref":first.fixture_ref,"case_id":first.case_id},
                {"fixture_ref":second.fixture_ref,"case_id":second.case_id}
            ]
        }]}}]}});
        let fixture = json!({"covers_vectors":["vector"],"cases":[
            {"case_id":"first","expected":{"decision":"reject"},"covers_decision_points":["AK-SDK-001/point"]},
            {"case_id":"second","expected":{"decision":"accept"},"covers_decision_points":["AK-SDK-001/point"]}
        ]});
        (
            profiles,
            BTreeMap::from([(first.fixture_ref.clone(), fixture)]),
            first,
            second,
        )
    }

    #[test]
    fn required_cases_are_conjunctive_and_drift_is_rejected() -> Result<()> {
        let (mut profiles, fixtures, first, second) = inputs();
        let executed = BTreeSet::from([first]);
        let gaps = audit_decision_points(&profiles, &fixtures, &executed)?;
        assert_eq!(gaps[0].missing_cases, vec![second.clone()]);
        assert!(
            audit_decision_points(
                &profiles,
                &fixtures,
                &executed.union(&BTreeSet::from([second])).cloned().collect()
            )?
            .is_empty()
        );
        profiles["sdk_conformance_contract"]["clauses"][0]["vector_evidence"]["decision_points"]
            [0]["required_case_refs"][1]["case_id"] = json!("renamed");
        assert!(audit_decision_points(&profiles, &fixtures, &executed).is_err());
        Ok(())
    }

    #[test]
    fn wrong_vector_and_duplicate_refs_do_not_count() {
        let (mut profiles, mut fixtures, first, _) = inputs();
        fixtures.get_mut(&first.fixture_ref).unwrap()["covers_vectors"] = json!(["unrelated"]);
        assert!(audit_decision_points(&profiles, &fixtures, &BTreeSet::new()).is_err());
        let (_, fixtures, ..) = inputs();
        let refs = &mut profiles["sdk_conformance_contract"]["clauses"][0]["vector_evidence"]["decision_points"]
            [0]["required_case_refs"];
        refs[1] = refs[0].clone();
        assert!(audit_decision_points(&profiles, &fixtures, &BTreeSet::new()).is_err());
    }

    #[test]
    fn ambiguous_case_names_and_malformed_vector_declarations_are_rejected() {
        let (mut profiles, mut fixtures, first, _) = inputs();
        let points = profiles["sdk_conformance_contract"]["clauses"][0]["vector_evidence"]["decision_points"].as_array_mut().unwrap();
        points[0]["required_case_refs"]
            .as_array_mut()
            .unwrap()
            .truncate(1);
        points.push(json!({"id":"other", "vectors":["vector"]}));
        let second = &mut fixtures.get_mut(&first.fixture_ref).unwrap()["cases"][1];
        second["case_id"] = json!("first");
        second["covers_decision_points"] = json!(["AK-SDK-001/other"]);
        assert!(audit_decision_points(&profiles, &fixtures, &BTreeSet::new()).is_err());
        let (profiles, mut fixtures, first, _) = inputs();
        fixtures.get_mut(&first.fixture_ref).unwrap()["covers_vectors"] = json!(["vector", 7]);
        assert!(audit_decision_points(&profiles, &fixtures, &BTreeSet::new()).is_err());
    }

    #[test]
    fn security_selectors_reject_ambiguity_and_numeric_offsets() {
        let mut fixture =
            json!({"cases":[{"case_id":"x","expected":true},{"case_id":"y","expected":false}]});
        let path = "/cases/@case_id=x/expected";
        assert_eq!(resolve_evidence(&fixture, path), Some(&Value::Bool(true)));
        fixture["cases"].as_array_mut().unwrap().reverse();
        assert_eq!(resolve_evidence(&fixture, path), Some(&Value::Bool(true)));
        assert!(resolve_evidence(&fixture, "/cases/0").is_none());
        fixture["cases"][0]["case_id"] = json!("x");
        assert!(resolve_evidence(&fixture, path).is_none());
    }

    #[test]
    fn canonical_contract_produces_explicit_gaps_without_executions() -> Result<()> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../arkret/spec/v1/artifacts");
        let profiles = serde_json::from_slice(&std::fs::read(
            root.join("profiles/conformance-profiles.json"),
        )?)?;
        let mut fixtures = BTreeMap::new();
        for entry in std::fs::read_dir(root.join("fixtures"))? {
            let path = entry?.path();
            if path.extension().and_then(|x| x.to_str()) == Some("json") {
                fixtures.insert(
                    format!("fixtures/{}", path.file_name().unwrap().to_string_lossy()),
                    serde_json::from_slice(&std::fs::read(path)?)?,
                );
            }
        }
        let gaps = audit_decision_points(&profiles, &fixtures, &BTreeSet::new())?;
        assert!(
            gaps.iter()
                .any(|gap| gap.decision_point.starts_with("AK-NC-"))
        );
        assert!(
            gaps.iter()
                .any(|gap| gap.decision_point.starts_with("AK-SDK-"))
        );
        for fixture in fixtures.values_mut() {
            if let Some(cases) = fixture.get_mut("cases").and_then(Value::as_array_mut) {
                cases.reverse();
            }
        }
        assert_eq!(
            gaps,
            audit_decision_points(&profiles, &fixtures, &BTreeSet::new())?
        );
        assert!(gaps.iter().all(|gap| !gap.missing_cases.is_empty()));
        Ok(())
    }
}
