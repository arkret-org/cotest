use anyhow::Result;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn account_summary_follows_bootstrap_default_strand_and_restart() -> Result<()> {
    cotest::scenarios::protocol_payloads::account_summary_follows_bootstrap_default_strand_and_restart()
        .await
}

#[tokio::test]
#[serial]
async fn ordinary_bootstrap_retry_preserves_the_exact_commits_and_conflict_writes_nothing()
-> Result<()> {
    cotest::scenarios::protocol_payloads::ordinary_bootstrap_retry_preserves_the_exact_commits_and_conflict_writes_nothing().await
}

#[tokio::test]
#[serial]
async fn ordinary_bootstrap_admits_a_restricted_join_policy_and_refuses_unprovable_gates()
-> Result<()> {
    cotest::scenarios::protocol_payloads::ordinary_bootstrap_admits_a_restricted_join_policy_and_refuses_unprovable_gates().await
}

#[tokio::test]
#[serial]
async fn live_authority_bundle_and_scan_verify_through_garth() -> Result<()> {
    cotest::scenarios::protocol_payloads::live_authority_bundle_and_scan_verify_through_garth()
        .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn organization_consent_and_account_actor_authorization_survive_real_storage_and_reopen()
-> Result<()> {
    cotest::scenarios::realm_organization_account_live::run().await
}

// Live Human PCR current-principal restart and index-eviction coverage.

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn current_principal_survives_index_eviction_and_restart() {
    cotest::scenarios::current_principal_restart::current_principal_survives_index_eviction_and_restart()
        .await
        .unwrap();
}

// Live restart coverage for current-v1 compiled owner authority.

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn owner_invite_remove_grant_revoke_survive_restart() {
    cotest::scenarios::owner_authority_restart::owner_invite_remove_grant_revoke_survive_restart()
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn recipient_station_resolves_current_admitted_sender_key_through_two_real_stations()
-> Result<()> {
    cotest::scenarios::fanout_route_miss_live::run_signer_keys_query_live().await
}

#[tokio::test]
async fn relocation_survives_three_hosts_offline_recovery_and_restart() -> anyhow::Result<()> {
    cotest::scenarios::identity_directory::relocation::relocation_survives_three_hosts_offline_recovery_and_restart().await
}

#[tokio::test]
async fn account_business_survives_did_host_outage_and_signed_resolution_updates()
-> anyhow::Result<()> {
    cotest::scenarios::identity_directory::relocation_business::account_business_survives_did_host_outage_and_signed_resolution_updates().await
}

#[tokio::test]
async fn service_migration_preserves_business_and_refreshes_peer_route() -> anyhow::Result<()> {
    cotest::scenarios::identity_directory::relocation_service::service_migration_preserves_business_and_refreshes_peer_route().await
}
