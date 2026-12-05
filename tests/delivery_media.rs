use anyhow::Result;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn blob_storage_classification_survives_restart() -> Result<()> {
    cotest::scenarios::delivery_media::blob_storage_classification_survives_restart().await
}

#[tokio::test]
#[serial]
async fn device_directory_requires_authentication() -> Result<()> {
    cotest::scenarios::delivery_media::device_directory_requires_authentication().await
}

#[tokio::test]
#[serial]
async fn to_device_messages_are_idempotent_opaque_and_drained_once() -> Result<()> {
    cotest::scenarios::delivery_media::to_device_messages_are_idempotent_opaque_and_drained_once()
        .await
}

#[tokio::test]
#[serial]
async fn blob_integrity_head_range_and_missing_edges_work() -> Result<()> {
    cotest::scenarios::delivery_media::blob_integrity_head_range_and_missing_edges_work().await
}

#[tokio::test]
#[serial]
async fn push_edges_are_enforced() -> Result<()> {
    cotest::scenarios::delivery_media::push_edges_are_enforced().await
}
