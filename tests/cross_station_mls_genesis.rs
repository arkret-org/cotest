//! A Station Y member activates MLS in a Station X Realm through a forwarded
//! `ak.mls.genesis` that carries its two public Blobs.

use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn cross_station_mls_genesis() -> Result<()> {
    let _guard = init_transcript_writer("cross_station_mls_genesis", None)?;
    cotest::scenarios::cross_station_mls_genesis::cross_station_mls_genesis_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn cross_station_member_group_state_material() -> Result<()> {
    let _guard = init_transcript_writer("cross_station_member_group_state_material", None)?;
    cotest::scenarios::cross_station_mls_genesis::cross_station_member_group_state_material_run()
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn authority_forward_member_commit_publishes_exact_post_state() -> Result<()> {
    let _guard = init_transcript_writer(
        "authority_forward_member_commit_publishes_exact_post_state",
        None,
    )?;
    cotest::conformance::recovery_transaction_faults::forwarded_member_post_state().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn authority_forward_recovery_commit_publishes_exact_post_state() -> Result<()> {
    let _guard = init_transcript_writer(
        "authority_forward_recovery_commit_publishes_exact_post_state",
        None,
    )?;
    cotest::conformance::recovery_transaction_faults::forwarded_recovery_post_state().await
}
