//! Run the published reference contracts without a Station or an SDK runtime.
use std::path::Path;
use std::process::Command;
use std::{env, fs};

use anyhow::{Context, Result, ensure};
use cotest_suite_evidence::CaseRef;
use cotest_suite_evidence::ledger::{ExecutionLedger, Layer, Obligation, Status};
use serde_json::{Value, json};

#[test]
fn named_reference_results_match_declared_obligations() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret");
    let catalog: Value = serde_json::from_slice(&fs::read(
        root.join("tools/data/named-case-contracts.json"),
    )?)?;
    let python = env::var_os("COTEST_PYTHON_BIN").unwrap_or_else(|| "python".into());
    let mut ledger = ExecutionLedger::default();
    for (file, contract) in catalog.as_object().context("expected contract catalog")? {
        let key = |id: &str| Obligation {
            case: CaseRef {
                fixture_ref: format!("fixtures/{file}"),
                case_id: id.to_owned(),
            },
            implementation: "tools.checks.check_fixture_cases".into(),
            layer: Layer::InTreeContract,
        };
        let sections = contract["sections"].as_object().context("sections")?;
        ensure!(!sections.is_empty(), "{file}: no sections");
        for ids in sections.values() {
            let ids = ids.as_array().context("expected case IDs")?;
            ensure!(!ids.is_empty(), "{file}: empty section");
            for id in ids {
                ledger.declare(key(id.as_str().context("case ID")?), true)?;
            }
        }
        let output = Command::new(&python)
            .current_dir(&root)
            .args([
                "-B",
                "-m",
                "tools.checks.check_fixture_cases",
                "--case-results",
                file,
            ])
            .output()?;
        ensure!(
            output.status.success(),
            "{file}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let results: Value = serde_json::from_slice(&output.stdout)?;
        for result in results.as_array().context("case results")? {
            let id = result["case_id"].as_str().context("case ID")?;
            let assertions = result["assertions"].as_u64().context("assertions")?;
            ledger.record(&key(id), assertions.try_into()?, true)?;
        }
    }
    let count = |status| ledger.rows().values().filter(|s| **s == status).count();
    println!(
        "{}",
        json!({
            "layer": "in_tree_contract",
            "passed": count(Status::Passed),
            "unmapped": count(Status::Unmapped),
            "unexecuted": count(Status::Unexecuted),
            "zero_assertions": count(Status::ZeroAssertions),
            "failed": count(Status::Failed),
        })
    );
    ledger.assert_complete()
}
