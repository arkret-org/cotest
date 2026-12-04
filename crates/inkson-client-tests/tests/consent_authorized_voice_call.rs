#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn authorized_voice_invitation_reaches_holder_and_issues_audio_token() -> anyhow::Result<()> {
    tokio::task::LocalSet::new()
        .run_until(cotest::harness::heap_future(
            cotest_inkson_client_tests::conformance::consent_cache::authorized::authorized_voice_invitation_reaches_holder_and_issues_audio_token,
        ))
        .await
}
