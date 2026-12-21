use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::{required_str, security_transaction_resilience_reference};

pub fn run_security_transaction_resilience_joint_gate() -> Result<()> {
    let reference_source = concat!(
        include_str!("security_transaction_resilience_reference.rs"),
        include_str!("security_transaction_resilience_reference/recovery.rs")
    );
    for forbidden in [
        "use arkret_",
        "use garth",
        "use inkson",
        "use coland",
        "arkret_wire::",
        "arkret_test_kit::commit_log::",
    ] {
        ensure!(
            !reference_source.contains(forbidden),
            "independent resilience runner crossed dependency fence via {forbidden}"
        );
    }
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .context("load embedded security transaction resilience fixture")?;
    let reference_fixture: security_transaction_resilience_reference::SecurityTransactionResilienceFixture =
        serde_json::from_value(fixture.clone())
            .context("parse security transaction resilience fixture root")?;
    let reference = security_transaction_resilience_reference::run(&reference_fixture)
        .map_err(anyhow::Error::msg)
        .context("independent resilience runner failed")?;
    verify_continue_cases(&reference_fixture.continue_cases)
        .context("security transaction continue cases")?;

    // Rotation alone has worker/continue steps. Recovery is independently
    // interpreted from its full signed R and native closure, then compared with
    // the SDK's structural and cryptographic interpretation of the same originals.
    let rotation_steps = serde_json::to_value(arkret_models_crypto::SECURITY_ROTATION_STEP_ORDER)?;
    ensure!(
        rotation_steps
            == serde_json::json!([
                "revoke",
                "upload_new_material",
                "switch_authoritative_pointer",
                "erase_old_material"
            ]),
        "SDK security rotation step order drifted"
    );
    let kat = &fixture["single_submit_recovery_kat"];
    let completed: arkret_models_crypto::RecoveryTransactionCompletion =
        serde_json::from_value(kat["expected_outcome"].clone())?;
    completed.validate_structural()?;
    super::run_recovery_completion_grant_suite()?;
    for projection in &reference {
        let value = serde_json::to_value(projection)?;
        if value["kind"] != "recovery" {
            continue;
        }
        ensure!(
            value["transaction_id"] == serde_json::to_value(&completed.transaction_id)?
                && value["receipt_digest"]
                    == serde_json::to_value(completed.recovery_receipt.receipt_digest()?)?,
            "independent Recovery identity differs from SDK's full signed R"
        );
        if !value["native_commits"]
            .as_array()
            .context("native projection")?
            .is_empty()
        {
            ensure!(
                value["native_commits"] == kat["native_commits"]
                    && value["completion_attestation"]
                        == serde_json::to_value(&completed.completion_attestation)?,
                "independent Recovery native closure differs from SDK original"
            );
        } else {
            ensure!(
                value["completion_attestation"].is_null(),
                "refused Recovery exposed C"
            );
        }
    }
    // 2 kinds x 3 named positions x 7 fault labels, 10 rotation cases and 11
    // Recovery cases. These are Spec projections, not 63 independent live cuts.
    ensure!(
        reference.len() == 63,
        "reference runner did not emit all 63 named security-transaction projections"
    );
    ensure!(
        reference
            .iter()
            .map(|projection| projection.scenario.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            == reference.len(),
        "independent runner emitted duplicate scenarios"
    );
    Ok(())
}

/// Recovery has no continue route. Only an expired, irreversible rotation
/// prefix can receive one fresh execution window with matching authority.
fn verify_continue_cases(cases: &[Value]) -> Result<()> {
    let mut ids = BTreeSet::new();
    let mut branches = BTreeSet::new();
    for case in cases {
        let id = required_str(case, "case_id")?;
        ensure!(ids.insert(id));
        let rotation = required_str(case, "transaction_kind")? == "security_rotation";
        let count = case["accepted_step_count"].as_u64();
        let (branch, expected) = if !rotation {
            ensure!(case["transaction_kind"] == "recovery");
            ("recovery", "reject_without_side_effect")
        } else if count == Some(4) {
            ("completed", "reject_without_side_effect")
        } else if case["window_expired"] == false {
            ensure!(
                count == Some(1)
                    && case["derived_next_step"] == "upload_new_material"
                    && case["driver"] == "durable_transaction_worker"
            );
            ("worker", "worker_resumes_same_step")
        } else {
            ensure!(case["window_expired"] == true && matches!(count, Some(1..=3)));
            if case["approval_purpose"] == "security_rotation_continue_irreversible_prefix"
                && case["continuation_basis_matches"] == true
            {
                ensure!(count == Some(3));
                ("resume", "accept_reapproval_and_resume_erase")
            } else {
                ensure!(case["approval_purpose"] == "security_rotation_create");
                ("wrong_purpose", "reject_without_side_effect")
            }
        };
        ensure!(
            case["expected"] == expected,
            "continue outcome drifted for {id}"
        );
        if expected == "reject_without_side_effect" {
            ensure!(case["reason_code"] == "failed_precondition");
        }
        ensure!(branches.insert(branch));
    }
    ensure!(branches.len() == 5);
    Ok(())
}
