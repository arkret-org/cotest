//! Real in-flight registration with a late clearance or legal hold result.
#[tokio::test(flavor = "multi_thread")]
async fn undelivered_preview_requires_one_late_empty_peer_proof() -> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::inflight_peer_status().await
}

#[tokio::test(flavor = "multi_thread")]
async fn late_peer_hold_is_verified_without_reporting_physical_completion() -> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::retained_peer_status().await
}

#[tokio::test(flavor = "multi_thread")]
async fn retained_peer_blob_does_not_block_search_manifest_erasure() -> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::mixed_peer_status().await
}
