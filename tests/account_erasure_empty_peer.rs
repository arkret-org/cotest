//! A real in-flight registration and a late, signed zero-obligation proof.
#[tokio::test(flavor = "multi_thread")]
async fn undelivered_preview_requires_one_late_empty_peer_proof() -> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::inflight_peer_status().await
}
