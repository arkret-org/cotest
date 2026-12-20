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

#[test]
fn signal_entry_future_keeps_large_child_state_on_the_heap() {
    fn check<F: std::future::Future>(_: impl FnOnce() -> F) {
        assert!(
            std::mem::size_of::<F>() < 64 * 1024,
            "Signal entry future must not inline its large fixture state"
        );
    }
    check(cotest::scenarios::signal_live::run);
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn accepted_signal_self_peer_recipient_and_read_only_denials() -> Result<()> {
    cotest::scenarios::signal_live::run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn peer_carrier_union_consumes_original_commits_and_rejects_invalid_branches_with_zero_business_writes()
-> Result<()> {
    cotest::scenarios::peer_semantic_union_live::run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn mimi_provider_signature_and_observer_have_no_bearer_shortcut_or_effects() -> Result<()> {
    cotest::scenarios::mimi_facade_live::run().await
}
