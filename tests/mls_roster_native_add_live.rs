//! Historical H signature and roster provenance through real member and peer reads.

use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn native_add_roster_signed_history_and_accepted_cut() -> Result<()> {
    let _guard = init_transcript_writer("native_add_roster_signed_history_and_accepted_cut", None)?;
    cotest::scenarios::cross_station_mls_welcome::cross_station_native_add_roster_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn native_add_roster_signed_member_and_peer_reads() -> Result<()> {
    let _guard = init_transcript_writer("native_add_roster_signed_member_and_peer_reads", None)?;
    cotest::scenarios::cross_station_mls_welcome::native_add_roster_signed_member_and_peer_reads()
        .await
}
