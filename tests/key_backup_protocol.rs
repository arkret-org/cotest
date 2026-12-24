use anyhow::Result;

#[tokio::test]
async fn revoke_requires_matching_approval() -> Result<()> {
    cotest::scenarios::device_revoke_live::revoke_requires_matching_approval().await
}

#[tokio::test]
async fn key_backup_replace_with_authorized_device_works() -> Result<()> {
    cotest::scenarios::protocol_payloads::key_backup_replace_with_authorized_device_works().await
}

#[tokio::test]
async fn key_backup_list_absent_at_confirmed_pcr_genesis() -> Result<()> {
    cotest::scenarios::protocol_payloads::key_backup_list_absent_at_confirmed_pcr_genesis().await
}

#[tokio::test]
async fn key_backup_list_serves_stored_backup_as_closed_metadata() -> Result<()> {
    cotest::scenarios::protocol_payloads::key_backup_list_serves_stored_backup_as_closed_metadata()
        .await
}

#[tokio::test]
async fn key_backup_active_pointer_is_committed_and_listed_at_its_pcr_cut() -> Result<()> {
    cotest::scenarios::protocol_payloads::key_backup_active_pointer_is_committed_and_listed_at_its_pcr_cut().await
}

#[tokio::test]
async fn revoke_immediately_fences_and_replays() -> Result<()> {
    cotest::scenarios::device_revoke_live::revoke_immediately_fences_and_replays().await
}

#[tokio::test]
async fn erase_requires_successful_series_switch() -> Result<()> {
    cotest::scenarios::device_revoke_live::erase_requires_successful_series_switch().await
}

#[tokio::test]
async fn key_backup_device_quorum_delete_removes_an_envelope() -> Result<()> {
    cotest::scenarios::device_revoke_live::key_backup_device_quorum_delete_removes_an_envelope()
        .await
}

#[tokio::test]
async fn key_backup_recovery_unlock_delete_binds_online_proof_without_session_dependency()
-> Result<()> {
    cotest::scenarios::device_revoke_live::key_backup_recovery_unlock_delete_binds_online_proof_without_session_dependency().await
}

#[tokio::test]
async fn key_backup_unlock_rejects_published_test_signing_material_live() -> Result<()> {
    cotest::scenarios::device_revoke_live::key_backup_unlock_rejects_published_test_signing_material_live().await
}

#[tokio::test]
async fn account_core_recovery_two_devices_concurrent() -> Result<()> {
    cotest::scenarios::device_revoke_live::account_core_recovery_two_devices_concurrent().await
}
