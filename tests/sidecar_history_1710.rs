//! Recipient-bound private history issued by the controller's home Station.
use anyhow::Result;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn home_issues_and_revalidates_personal_sidecar_history() -> Result<()> {
    cotest::scenarios::agent_runtime_live::run_personal_history().await
}
