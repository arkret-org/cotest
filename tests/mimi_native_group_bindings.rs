use anyhow::Result;

#[tokio::test(flavor = "multi_thread")]
async fn two_rooms_read_their_own_accepted_mls_genesis_and_mimi_binding() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::mimi_facade_live::verify_native_group_bindings)
        .await
}
