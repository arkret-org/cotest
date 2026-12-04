use anyhow::{Result, ensure};

#[test]
#[ignore = "requires current independent Coauth/Coland processes and native Inkson consumer"]
fn agent_draft_pending_intent_named_suite_executes_every_variant() -> Result<()> {
    let mut executions = cotest::conformance::run_registered_production_suite(
        cotest::conformance::AGENT_DRAFT_PENDING_INTENT_ENTRYPOINT,
    )?;
    ensure!(executions.len() == 1);
    let result = executions.remove(0);
    ensure!(result.cases.len() == 18);
    ensure!(
        result
            .cases
            .iter()
            .take(5)
            .map(|case| case.assertions)
            .collect::<Vec<_>>()
            == [10, 6, 20, 17, 4]
    );
    println!(
        "[named-draft-production] {}",
        serde_json::json!({
            "entrypoint": result.entrypoint,
            "fixture": result.fixture,
            "cases": result.cases.iter().map(|case| serde_json::json!({
                "case_id": case.case_id,
                "assertions": case.assertions,
            })).collect::<Vec<_>>(),
        })
    );
    Ok(())
}
