use anyhow::Result;
#[tokio::test]
#[serial_test::serial]
async fn registry_drift_runs_against_station() -> Result<()> {
    cotest::scenarios::registry_drift::registry_drift_runs_against_station().await
}

#[tokio::test]
/// Gating: requires the real Coauth/Coland deployment; mandatory in the joint API migration gate.
/// Tier: live
#[ignore = "requires the real Coauth/Coland deployment; mandatory in the joint API migration gate"]
async fn canonical_registry_drift_api_migration() -> Result<()> {
    cotest::scenarios::registry_drift::canonical_registry_drift_api_migration().await
}
