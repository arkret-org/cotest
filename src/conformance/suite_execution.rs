//! Shared result shape for executable named conformance suites.
//!
//! A successful `Result<()>` only says that a suite did not return an error. It
//! does not prove that every fixture case ran. Named suites which opt in to
//! this result shape must return exactly one result for every declared case;
//! the integration gate checks the bijection by case id.

use anyhow::{Result, bail};
use serde_json::Value;

#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseExecutionResult {
    pub case_id: String,
    pub assertions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SuiteExecutionResult {
    pub entrypoint: &'static str,
    pub fixture: &'static str,
    pub cases: Vec<CaseExecutionResult>,
}

impl SuiteExecutionResult {
    /// Validate partial production evidence without promoting absent cases to
    /// executed ones. The returned ids remain obligations of the full suite.
    pub fn missing_against_cases(&self, declared: &[Value]) -> Result<Vec<String>> {
        let mut ids = std::collections::BTreeSet::new();
        let mut ordered = Vec::new();
        for case in declared {
            let id = case
                .get("case_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("{} has a row without case_id", self.fixture))?;
            if !ids.insert(id) {
                bail!("{} declares duplicate case id {id}", self.fixture);
            }
            ordered.push(id);
        }
        let mut executed = std::collections::BTreeSet::new();
        for case in &self.cases {
            if !ids.contains(case.case_id.as_str()) || !executed.insert(case.case_id.as_str()) {
                bail!(
                    "{} has an unknown or duplicate execution {}",
                    self.entrypoint,
                    case.case_id
                );
            }
            if case.assertions == 0 {
                bail!(
                    "{} case {} returned no executed assertions",
                    self.entrypoint,
                    case.case_id
                );
            }
        }
        Ok(ordered
            .into_iter()
            .filter(|id| !executed.contains(id))
            .map(str::to_owned)
            .collect())
    }

    pub fn assert_complete_against(&self, fixture: &Value) -> Result<()> {
        let declared = fixture
            .get("cases")
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("{} has no cases[]", self.fixture))?;
        if let Some(windows) = fixture.get("window_cases") {
            let windows = windows
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("{} has invalid window_cases", self.fixture))?;
            return self.assert_complete_against_cases(
                &[declared.as_slice(), windows.as_slice()].concat(),
            );
        }
        self.assert_complete_against_cases(declared)
    }

    pub fn assert_complete_against_cases(&self, declared: &[Value]) -> Result<()> {
        if declared.len() != self.cases.len() {
            bail!(
                "{} declared {} cases but runner returned {} case results",
                self.entrypoint,
                declared.len(),
                self.cases.len()
            );
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut executed = std::collections::BTreeSet::new();
        for result in &self.cases {
            if !executed.insert(result.case_id.as_str()) {
                bail!("{} repeats execution {}", self.fixture, result.case_id);
            }
            if result.assertions == 0 {
                bail!(
                    "{} case {} returned no executed assertions",
                    self.fixture,
                    result.case_id
                );
            }
        }
        for (index, case) in declared.iter().enumerate() {
            let declared_id = case
                .get("case_id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("{} cases[{index}] has no case_id", self.fixture))?;
            if !ids.insert(declared_id) {
                bail!("{} declares duplicate case id {declared_id}", self.fixture);
            }
            if !executed.contains(declared_id) {
                bail!("{} has no execution for {declared_id}", self.fixture);
            }
        }
        Ok(())
    }
}

/// Resolve by identity, preserving the runner's stateful script order even
/// when the published arrays are permuted.
pub(crate) fn scripted_cases<'a>(
    fixture: &'a Value,
    script: &[(&str, &[&str])],
) -> Result<Vec<(&'a str, Vec<&'a Value>)>> {
    fn index<'a>(
        rows: &'a Value,
        field: &str,
    ) -> Result<std::collections::BTreeMap<&'a str, &'a Value>> {
        let mut result = std::collections::BTreeMap::new();
        for row in rows
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("missing array for {field}"))?
        {
            let id = row[field]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("missing {field}"))?;
            if result.insert(id, row).is_some() {
                bail!("duplicate {field} {id}");
            }
        }
        Ok(result)
    }
    let mut cases = index(&fixture["cases"], "case_id")?;
    let mut result = Vec::new();
    for &(id, script_variants) in script {
        let (name, case) = cases
            .remove_entry(id)
            .ok_or_else(|| anyhow::anyhow!("missing case {id}"))?;
        let mut variants = index(&case["variants"], "variant_id")?;
        let mut ordered = Vec::new();
        for &variant in script_variants {
            ordered.push(
                variants
                    .remove(variant)
                    .ok_or_else(|| anyhow::anyhow!("missing {id}::{variant}"))?,
            );
        }
        if !variants.is_empty() || ordered.is_empty() {
            bail!(
                "{id}: empty script or unexecuted variants {:?}",
                variants.keys()
            );
        }
        result.push((name, ordered));
    }
    if !cases.is_empty() {
        bail!("unexecuted cases {:?}", cases.keys());
    }
    Ok(result)
}

/// The fixture's decision points are exactly `expected_ids`, each with a
/// requirement and at least one accepting (`accept` or `replay`) and one
/// refusing (`reject`) decision named by JSON pointer: a variant, or one
/// decision object inside a variant's expectation.
pub(crate) fn verify_decision_point_evidence(fixture: &Value, expected_ids: &[&str]) -> Result<()> {
    let points = fixture
        .get("decision_points")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("fixture has no decision_points[]"))?;
    let mut ids = Vec::with_capacity(points.len());
    for point in points {
        let id = point
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("a decision point has no id"))?;
        if point
            .get("requirement")
            .and_then(Value::as_str)
            .is_none_or(|text| text.trim().is_empty())
        {
            bail!("{id}: empty requirement");
        }
        for (side, allowed) in [
            ("accept", &["accept", "replay"][..]),
            ("reject", &["reject"]),
        ] {
            let pointers = point
                .get(side)
                .and_then(Value::as_array)
                .filter(|pointers| !pointers.is_empty())
                .ok_or_else(|| anyhow::anyhow!("{id}: no {side} evidence"))?;
            for pointer in pointers {
                let pointer = pointer
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("{id}: {side} pointer is not a string"))?;
                // A pointer names a variant, whose `expected.decision` is its
                // evidence, or one decision inside a variant's expectation.
                let decision = cotest_suite_evidence::resolve_evidence(fixture, pointer)
                    .and_then(|node| node.get("expected").or(Some(node)))
                    .and_then(|expected| expected.get("decision"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        anyhow::anyhow!("{id}: unresolved evidence pointer {pointer}")
                    })?;
                if !allowed.contains(&decision) {
                    bail!("{id}: {pointer} is {decision}, not {side} evidence");
                }
            }
        }
        ids.push(id);
    }
    if ids != expected_ids {
        bail!("decision points drifted: {ids:?}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn named_preflight_script_order_is_independent_of_array_order() -> Result<()> {
        let mut fixture = json!({"cases": [
            {"case_id":"finish","variants":[{"variant_id":"done"}]},
            {"case_id":"start","variants":[{"variant_id":"retry"},{"variant_id":"fresh"}]}
        ]});
        let script: &[(&str, &[&str])] = &[("start", &["fresh", "retry"]), ("finish", &["done"])];
        let ordered = scripted_cases(&fixture, script)?;
        assert_eq!(ordered[0].0, "start");
        assert_eq!(ordered[0].1[0]["variant_id"], "fresh");
        fixture["cases"][1]["variants"][1]["variant_id"] = json!("retry");
        assert!(scripted_cases(&fixture, script).is_err());
        Ok(())
    }

    #[test]
    fn duplicate_case_ids_cannot_claim_complete_execution() {
        let fixture = json!({"cases": [{"case_id": "first"}, {"case_id": "first"}]});
        let result = SuiteExecutionResult {
            entrypoint: "ak.suite.test.v1",
            fixture: "test.json",
            cases: vec![
                CaseExecutionResult {
                    case_id: "first".into(),
                    assertions: 1
                };
                2
            ],
        };
        assert!(result.assert_complete_against(&fixture).is_err());
    }

    #[test]
    fn missing_or_assertion_free_case_result_is_rejected() {
        let fixture = json!({"cases": [{"case_id": "first"}, {"case_id": "second"}]});
        let missing = SuiteExecutionResult {
            entrypoint: "ak.suite.test.v1",
            fixture: "test.json",
            cases: vec![CaseExecutionResult {
                case_id: "first".to_owned(),
                assertions: 1,
            }],
        };
        assert!(missing.assert_complete_against(&fixture).is_err());

        let assertion_free = SuiteExecutionResult {
            entrypoint: "ak.suite.test.v1",
            fixture: "test.json",
            cases: vec![
                CaseExecutionResult {
                    case_id: "first".to_owned(),
                    assertions: 1,
                },
                CaseExecutionResult {
                    case_id: "second".to_owned(),
                    assertions: 0,
                },
            ],
        };
        assert!(assertion_free.assert_complete_against(&fixture).is_err());
    }
}
