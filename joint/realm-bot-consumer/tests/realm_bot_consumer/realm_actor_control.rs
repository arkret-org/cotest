//! Real HTTP lifecycle backed by accepted identity, installation and private control.
use super::applet_authoring;
#[tokio::test]
async fn public_read_contracts_preserve_native_authority_closures() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::native_read_evidence::run(database.pool())).await;
}
#[tokio::test]
async fn bridge_bot_actor_resolution_binds_the_accepted_native_creation() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::native_read_evidence::verify_bot_actor_read(database.pool())).await;
}

#[tokio::test]
async fn bridge_ghost_external_tuple_is_unique_and_exact_creation_replays() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::ghost_external_uniqueness(database.pool())).await;
}

#[tokio::test]
async fn realm_device_rejects_mixed_installations_and_charges_shared_parent_once() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_installed_quota(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn realm_device_claims_remote_ordinary_device_and_commits_mls_add() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_mls(database.pool())).await;
}
#[tokio::test]
async fn realm_actor_control_lifecycle_and_account_audit_preserve_identity() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    eprintln!(
        "private delivery sizes: input={}, material={}",
        std::mem::size_of::<coland_storage::AccountContentDeliveryInput>(),
        std::mem::size_of::<arkret_models_applet::RealmActorMaterialResponseBody>()
    );
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_creation(database.pool())).await;
}

#[tokio::test]
async fn bridge_runtime_authors_realm_identity_and_device_over_real_https() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_runtime(database.pool())).await;
}

#[tokio::test]
async fn bridge_runtime_realm_only_device_preserves_blob_scope_over_real_https() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_restricted_reader_runtime(
        database.pool(),
    ))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn applet_configuration_preserves_original_intent_and_candidate_over_real_https() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_applet_configuration(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn bridge_keeps_original_claim_across_real_governance_handoff_and_cold_welcome() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .try_init();
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_runtime_mls_handoff(database.pool())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bridge_completion_receiver_preserves_original_over_signed_retries_cold_recovery_and_expiry()
 {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_completion_receiver(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn registered_non_event_grants_require_exact_current_installation_sources() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_non_event_grant_sources(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn private_project_heads_expire_and_recover() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::project_head_recovery(database.pool())).await;
}

#[tokio::test]
async fn retired_bot_preview_rejects_every_service_without_writes() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::retired_bot_preview(database.pool())).await;
}
