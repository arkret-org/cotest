use anyhow::Result;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn station_self_hosts_verified_method_history() -> Result<()> {
    cotest::scenarios::identity_directory::station_self_hosts_verified_method_history().await
}

#[tokio::test]
#[serial]
async fn contacts_invites_listing_export_and_audit_work() -> Result<()> {
    cotest::scenarios::identity_directory::contacts_invites_listing_export_and_audit_work().await
}
