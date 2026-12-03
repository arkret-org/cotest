#[tokio::test]
async fn two_onboarded_humans_bind_direct_on_registered_station() -> anyhow::Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::direct_conversation_founding_live::station_channel_humans_bind_direct,
    )
    .await
}
