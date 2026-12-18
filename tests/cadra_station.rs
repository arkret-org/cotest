#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs run-cadra-upload.py with three separately built processes and scoped trust"]
async fn independent_cadra_station() -> anyhow::Result<()> {
    cotest::scenarios::call_recording_live::cadra::run().await
}
