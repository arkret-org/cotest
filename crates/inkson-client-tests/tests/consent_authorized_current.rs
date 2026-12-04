#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn registered_holder_reads_accepted_voice_consent() -> anyhow::Result<()> {
    tokio::task::LocalSet::new()
        .run_until(cotest::harness::heap_future(
            cotest_inkson_client_tests::conformance::consent_cache::authorized::registered_holder_reads_accepted_voice_consent,
        ))
        .await
}
