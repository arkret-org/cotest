//! Verify that loading the public artifacts alone never earns execution credit.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use cotest_suite_evidence::audit_decision_points;
use serde_json::Value;

#[test]
fn loaded_artifacts_leave_every_sdk_decision_unproved() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret/spec/v1/artifacts");
    let profiles: Value =
        serde_json::from_slice(&fs::read(root.join("profiles/conformance-profiles.json"))?)?;
    let mut fixtures = BTreeMap::new();
    for file in fs::read_dir(root.join("fixtures"))? {
        let path = file?.path();
        if path.extension().is_some_and(|ext| ext == "json") {
            let name = path
                .file_name()
                .context("fixture filename")?
                .to_string_lossy();
            fixtures.insert(
                format!("fixtures/{name}"),
                serde_json::from_slice::<Value>(&fs::read(&path)?)?,
            );
        }
    }
    let gaps = audit_decision_points(&profiles, &fixtures, &BTreeSet::new())?;
    let clauses = profiles["sdk_conformance_contract"]["clauses"]
        .as_array()
        .context("clauses")?;
    let mut expected = BTreeSet::new();
    let mut collect = |clause: &Value, evidence: &Value| -> Result<()> {
        let id = clause["clause_id"].as_str().context("clause id")?;
        if let Some(points) = evidence["decision_points"].as_array() {
            for point in points {
                let point = point["id"].as_str().context("point id")?;
                expected.insert(format!("{id}/{point}"));
            }
        }
        Ok(())
    };
    for clause in clauses {
        collect(clause, &clause["vector_evidence"])?;
    }
    for fixture in fixtures.values() {
        if let Some(entries) = fixture["security_evidence"].as_array() {
            for entry in entries {
                collect(entry, entry)?;
            }
        }
    }
    ensure!(expected.iter().any(|id| id.starts_with("AK-SDK-")));
    ensure!(expected.iter().any(|id| id.starts_with("AK-NC-")));
    assert_eq!(gaps.len(), expected.len());
    assert_eq!(
        gaps.iter()
            .map(|gap| gap.decision_point.clone())
            .collect::<BTreeSet<_>>(),
        expected
    );
    for gap in &gaps {
        ensure!(
            !gap.missing_cases.is_empty(),
            "no carrier for {}",
            gap.decision_point
        );
    }
    println!(
        "{} canonical fixtures, {} SDK and security decisions, zero execution credit",
        fixtures.len(),
        expected.len()
    );
    Ok(())
}
