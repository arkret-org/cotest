use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::security_transaction_resilience_reference;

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
    ensure!(
        reference.len() == 32,
        "reference runner did not emit all 32 named security-transaction projections"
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
