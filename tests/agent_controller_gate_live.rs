use anyhow::Result;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_actual_issuance_and_cross_station_forward() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_actual_issuance_and_cross_station_forward,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_wrong_internal_secret_refuses_with_zero_writes() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_wrong_internal_secret_refuses_with_zero_writes,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_substituted_controller_rejected_at_origin_and_governance() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_substituted_controller_rejected_at_origin_and_governance,
    )
    .await
}
