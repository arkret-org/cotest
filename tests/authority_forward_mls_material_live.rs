use anyhow::{Result, ensure};

#[test]
#[ignore = "requires independent native Coauth/Coland instances and live PostgreSQL"]
fn registered_forwarded_mls_material_executes_all_canonical_variants() -> Result<()> {
    let mut results = cotest::conformance::run_registered_production_suite(
        "ak.suite.federation.authority_forward_mls_material.v1",
    )?;
    ensure!(results.len() == 1);
    let result = results.remove(0);
    ensure!(
        result
            .cases
            .iter()
            .map(|case| case.assertions)
            .collect::<Vec<_>>()
            == [3, 5, 3, 3, 5, 2, 10]
    );
    let fixture = cotest::conformance::load_fixture_value(result.fixture)?;
    let missing = result.missing_against_cases(fixture["cases"].as_array().unwrap())?;
    ensure!(missing.is_empty());
    result.assert_complete_against(&fixture)?;
    println!(
        "[native-mls-complete] {}",
        serde_json::json!({
            "entrypoint":result.entrypoint,"fixture":result.fixture,
            "cases":result.cases.iter().map(|case| serde_json::json!({"case_id":case.case_id,"assertions":case.assertions})).collect::<Vec<_>>(),
            "missing_cases":missing,"complete_suite_claim":true,"sdk_claim_issued":false,
        })
    );
    Ok(())
}
