//! A consumed second admission obtains a fresh private history checkpoint on the same endpoint.
use anyhow::Result;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn effective_second_enrollment_requires_new_private_history_checkpoint() -> Result<()> {
    cotest::scenarios::agent_runtime_live::run_personal_readmission().await
}
