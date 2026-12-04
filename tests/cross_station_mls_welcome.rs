//! Cross-Station MLS Welcomes: the governance Station writes a remote
//! recipient's Welcome into the Commit's committed-replication intent, and the
//! member Station queues it after re-verifying the claim against its ledger.

use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn cross_station_mls_welcome() -> Result<()> {
    let _guard = init_transcript_writer("cross_station_mls_welcome", None)?;
    cotest::scenarios::cross_station_mls_welcome::cross_station_mls_welcome_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn remote_claim_expired_commands_recover_at_source_and_destination_after_restart()
-> Result<()> {
    cotest::scenarios::cross_station_mls_welcome::cross_station_expired_claim_recovery_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn forwarded_welcomes_are_read_and_joined_by_two_members() -> Result<()> {
    let _guard = init_transcript_writer(
        "forwarded_welcomes_are_read_and_joined_by_two_members",
        None,
    )?;
    cotest::scenarios::cross_station_mls_welcome::two_member_welcomes().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn reserved_remote_claim_originals_survive_expiry_and_both_restarts() -> Result<()> {
    let _guard = init_transcript_writer(
        "reserved_remote_claim_originals_survive_expiry_and_both_restarts",
        None,
    )?;
    cotest::scenarios::cross_station_mls_welcome::reserved_claim_cold_reads().await
}
