#[test]
fn three_devices_exchange_private_json_before_membership_publication() -> anyhow::Result<()> {
    const STACK_SIZE: usize = 32 * 1024 * 1024;
    std::thread::Builder::new()
        .stack_size(STACK_SIZE)
        .spawn(|| -> anyhow::Result<()> {
            let artifacts = std::env::var_os("COTEST_ARTIFACT_DIR").map(std::path::PathBuf::from);
            let _transcript = cotest::transcripts::init_transcript_writer(
                "private-join-client",
                artifacts.as_deref(),
            )?;
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(STACK_SIZE)
                .enable_all()
                .build()?
                .block_on(
                    cotest::scenarios::mls_lifecycle_live::run_private_join_client(
                        &cotest_inkson_client_tests::conformance::private_join::PrivateAdmission,
                    ),
                )
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("private membership worker panicked"))?
}
