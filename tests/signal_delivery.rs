use anyhow::Result;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn native_agent_signal_survives_restart_and_rejects_old_runtime() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_signal_native().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn joined_member_receives_new_epoch_signal_after_other_member_leaves() -> Result<()> {
    cotest::scenarios::signal_live::run_remaining_member_leave().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn joined_member_receives_new_epoch_signal_after_other_member_is_banned() -> Result<()> {
    cotest::scenarios::signal_live::run_remaining_member_ban().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn same_account_devices_use_independent_signal_domains_on_real_stations() -> Result<()> {
    cotest::scenarios::signal_live::run_same_actor().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn queued_and_delayed_signal_after_last_member_ban() -> Result<()> {
    cotest::scenarios::signal_live::run_ban().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn queued_and_delayed_signal_after_tombstone_on_websocket() -> Result<()> {
    cotest::scenarios::signal_live::run_terminal().await
}
