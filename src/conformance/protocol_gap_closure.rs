use std::collections::BTreeSet;

use anyhow::{Result, anyhow, bail};
use serde_json::Value;

use super::load_fixture_value;

const FIXTURE: &str = "security-transaction-resilience-fixture.json";

pub fn run_protocol_gap_closure_fixture_suite() -> Result<()> {
    let fixture = load_fixture_value(FIXTURE)?;
    if fixture["runner"]["entrypoint"].as_str()
        != Some("ak.suite.security_transaction.resilience.v1")
    {
        bail!("security-transaction fixture has the wrong runner entrypoint");
    }
    for vector in [
        "ak.vector.security_transaction.resilience.v1",
        "ak.vector.security_transaction.recovery_terminal_commit.v1",
    ] {
        if !fixture["covers_vectors"]
            .as_array()
            .is_some_and(|vectors| vectors.iter().any(|value| value == vector))
        {
            bail!("security-transaction fixture does not cover {vector}");
        }
    }

    let matrix = &fixture["fault_matrix"];
    let kinds = strings(&matrix["transaction_kinds"])?;
    let positions = strings(&matrix["fault_positions"])?;
    let faults = strings(&matrix["faults"])?;
    if kinds != BTreeSet::from(["recovery"]) {
        bail!("security-transaction fixture must carry exactly recovery");
    }
    for required in [
        "before_remote_side_effect",
        "after_remote_side_effect_before_local_commit",
        "after_local_commit_before_response",
    ] {
        require(&positions, required, "fault position")?;
    }
    for required in [
        "crash",
        "response_lost",
        "coordinator_restart",
        "exact_request_replay",
        "conflicting_request_replay",
        "staged_secret_lost",
        "terminal_replay",
    ] {
        require(&faults, required, "fault")?;
    }

    let assertions = strings(&fixture["assertions"])?;
    for required in [
        "Recovery is one exact signed receipt containing two EventAdmissionSubmission slots; it has no prepare plan or outer terminal signature.",
        "Recovery success atomically creates distinct consecutive Commits, device/generation/session terminal and native content-recovery fence.",
    ] {
        require(&assertions, required, "assertion")?;
    }
    super::run_security_transaction_resilience_joint_gate()
}

fn strings(value: &Value) -> Result<BTreeSet<&str>> {
    value
        .as_array()
        .ok_or_else(|| anyhow!("expected string array"))?
        .iter()
        .map(|item| item.as_str().ok_or_else(|| anyhow!("expected string item")))
        .collect()
}

fn require(values: &BTreeSet<&str>, required: &str, kind: &str) -> Result<()> {
    if !values.contains(required) {
        bail!("security-transaction fixture is missing {kind} {required}");
    }
    Ok(())
}
