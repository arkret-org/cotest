use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_watch_current_preserves_clear_revision_and_enforces_whole_value_cas() -> Result<()> {
    cotest::scenarios::strand_watch_live::run_strand_watch_current_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_agent_own_watch_current_obeys_controller_lifecycle() -> Result<()> {
    cotest::scenarios::agent_runtime_live::run_registered_agent_watch_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_three_stations_handoff_complete_private_watch_namespace() -> Result<()> {
    cotest::scenarios::strand_watch_live::run_strand_watch_handoff_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_owner_transfer_two_stations_verify_remote_successor_consent() -> Result<()> {
    cotest::scenarios::strand_watch_live::run_owner_transfer_peer_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_owner_transfer_three_stations_after_native_governor_handoff() -> Result<()> {
    cotest::scenarios::strand_watch_live::run_owner_transfer_handoff_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_device_replacement_refuses_late_watch_and_preserves_account_value() -> Result<()> {
    cotest::scenarios::human_device_producer_live::run_watch_device_replacement_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_strand_stage_cas_archive_and_restore_preserve_independent_axes() -> Result<()> {
    cotest::scenarios::strand_lifecycle_live::run_strand_lifecycle_live().await
}

// S5 — live Message edit and retraction on the Event/StreamCommit carrier.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn message_is_edited_and_retracted_by_its_author() -> Result<()> {
    let _guard = init_transcript_writer("message_edit_and_retract", None)?;
    cotest::scenarios::message_edit_and_retract::message_edit_and_retract_run().await
}

// The v1 encrypted-poll boundary against a real Station and PostgreSQL.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn encrypted_message_with_poll_response_heads_is_rejected_without_a_commit_or_vote()
-> Result<()> {
    cotest::scenarios::encrypted_poll_closed_live::run().await
}

// Real signed Sidecar atomic ensure, private native scans and snapshots.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_ensure_replay_and_private_native_disclosure_are_real() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn pending_sidecar_http_reads_disclose_handshakes_without_private_content() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::run_pending_agent_disclosure().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn distinct_stations_controller_agent_join_uses_home_source_and_governor_membership()
-> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_cross_station_agent_join,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn home_rejects_an_expired_runtime_before_cross_station_admission() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_cross_station_expired_session,
    )
    .await
}

#[tokio::test]
#[serial]
async fn contact_round_founds_direct_conversation() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::direct_conversation_founding_live::contact_round_founds_direct_conversation).await
}

#[tokio::test]
#[serial]
async fn cross_station_contact_round_founds_direct_conversation() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::direct_conversation_founding_live::cross_station_contact_round_founds_direct_conversation).await
}

#[tokio::test]
#[serial]
async fn cross_station_priority_founds_direct_conversation() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::direct_conversation_founding_live::cross_station_priority_founds_direct_conversation).await
}

#[tokio::test]
#[serial]
async fn cross_station_missing_contact_dependency_is_atomic() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::direct_conversation_founding_live::cross_station_missing_contact_dependency_is_atomic).await
}

#[tokio::test]
#[serial]
async fn cross_station_two_authorized_devices_race_founding() -> Result<()> {
    cotest::harness::heap_future(cotest::scenarios::direct_conversation_founding_live::cross_station_two_authorized_devices_race_founding).await
}

#[tokio::test]
#[serial]
async fn cross_station_agent_forwards_direct_founding() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::cross_station_agent_forwards_direct_founding,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_device_claim_is_private_to_self() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::device_claims::run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_controller_add_replays_the_winning_commit_after_response_loss() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::device_claims::run_add_replay().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_controller_add_refuses_a_changed_reader_set() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::device_claims::run_reader_change().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_controller_add_refuses_a_fenced_device_generation() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::device_claims::run_generation_change().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn sidecar_controller_add_refuses_a_target_revoked_after_claim() -> Result<()> {
    cotest::scenarios::sidecar_authority_live::device_claims::run_target_revocation().await
}
