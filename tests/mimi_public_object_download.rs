use anyhow::Result;

#[tokio::test(flavor = "multi_thread")]
async fn registered_anonymous_reader_downloads_the_issued_public_object() -> Result<()> {
    cotest::scenarios::native_operation_contracts::mimi_public_object_download().await
}
