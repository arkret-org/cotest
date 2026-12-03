#[tokio::test(flavor = "multi_thread")]
async fn authorized_agent_sends_encrypted_message_to_ordinary_realm() -> anyhow::Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_ordinary_agent_group_send,
    )
    .await
}
