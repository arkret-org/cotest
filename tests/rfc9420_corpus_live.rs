use anyhow::{Result, ensure};

#[test]
#[ignore = "requires the checksum-pinned corpus and a prepared native OpenMLS component"]
fn registered_rfc9420_corpus_executes_every_selected_native_row() -> Result<()> {
    let results = cotest::conformance::run_registered_production_corpus(
        cotest::conformance::RFC9420_KAT_ENTRYPOINT,
    )?;
    ensure!(results.len() == 1);
    let result = &results[0];
    ensure!(result.files.len() == 5 && result.executed_case_count() == 114);
    let fixture = cotest::conformance::load_fixture_value(&result.fixture)?;
    result.assert_complete_against(&fixture)?;
    println!(
        "[native-rfc9420-registered] {}",
        serde_json::json!({
            "entrypoint": result.entrypoint, "fixture": result.fixture,
            "corpus_files": result.files.len(), "matching_cases": result.executed_case_count(),
            "native_passed": result.native_passed, "native_failed": result.native_failed,
            "native_ignored": result.native_ignored, "evidence": result.evidence_manifest,
            "complete_corpus_claim": true, "sdk_claim_issued": false,
        })
    );
    Ok(())
}
