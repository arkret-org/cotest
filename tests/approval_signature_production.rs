//! The cryptographic subset cannot satisfy missing authoritative obligations.
use anyhow::{Context, Result, ensure};
use cotest::conformance::{APPROVAL_SIGNATURE_ENTRYPOINT, inspect_registered_production_suite};

#[test]
fn registered_approval_signature_consumers_keep_authority_cases_missing() -> Result<()> {
    let executions = inspect_registered_production_suite(APPROVAL_SIGNATURE_ENTRYPOINT)?;
    ensure!(executions.len() == 1);
    let execution = &executions[0];
    let fixture = cotest::conformance::load_fixture_value("approval-signature-kat-fixture.json")?;
    let cases = fixture["vectors"]
        .as_array()
        .context("vectors")?
        .iter()
        .chain(
            fixture["negative_cases"]
                .as_array()
                .context("negative cases")?,
        )
        .cloned()
        .collect::<Vec<_>>();
    let missing = execution.missing_against_cases(&cases)?;
    ensure!(execution.cases.len() == 32 && missing.len() == 7);
    ensure!(
        missing
            .iter()
            .any(|case| case == "reject_nonce_reused_on_another_target")
    );
    ensure!(execution.assert_complete_against_cases(&cases).is_err());
    println!(
        "[approval-registered] executed=32 missing=7 complete_suite_claim=false sdk_claim_issued=false"
    );
    Ok(())
}
