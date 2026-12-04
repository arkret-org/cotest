use anyhow::Result;

#[tokio::test(flavor = "multi_thread")]
async fn registered_watch_controller_reads_its_agents_accepted_key_authorization() -> Result<()> {
    cotest::scenarios::agent_runtime_live::run_registered_watch_authorization_source().await
}
