//! Joint Coland transport and Savfox consumer regressions.
//! Run through `joint/realm-bot-consumer/Cargo.toml`.
use coland_storage_postgres::test_fixtures::ordinary_realm;

mod applet_admission;
mod applet_authoring;
mod applet_completion_delivery;
mod call_capture_result;
mod call_removal_handoff;
#[cfg(feature = "savfox")]
mod consumer;
mod realm_actor_control;

#[cfg(feature = "savfox")]
async fn run_case(rotate_during_reply: bool) {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let consumer = consumer::SavfoxBotConsumer::default();
    Box::pin(applet_authoring::realm_bot_consumer(
        database.pool(),
        rotate_during_reply,
        &consumer,
    ))
    .await;
    consumer.assert_completed();
}

#[cfg(feature = "savfox")]
#[tokio::test]
async fn realm_bot_consumes_native_mentions_and_publishes_own_reply() {
    run_case(false).await;
}

#[cfg(feature = "savfox")]
#[tokio::test]
async fn realm_bot_retains_output_across_mls_update_and_worker_restart() {
    run_case(true).await;
}
