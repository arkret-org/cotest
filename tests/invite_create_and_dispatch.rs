//! S2 — live directed invite create and private dispatch to a same-Station
//! invitee.

use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn invite_create_is_committed_and_dispatched_once() -> Result<()> {
    let _guard = init_transcript_writer("invite_create_and_dispatch", None)?;
    cotest::scenarios::invite_create_and_dispatch::invite_create_and_dispatch_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn accepted_invite_dispatch_uses_retired_devices_original_fact() -> Result<()> {
    let _guard = init_transcript_writer("invite_rotation_provenance", None)?;
    cotest::scenarios::invite_create_and_dispatch::invite_original_dispatch_after_device_rotation()
        .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn queued_invite_recovers_after_transient_receiver_outage() -> Result<()> {
    let _guard = init_transcript_writer("invite_queued_recovery", None)?;
    cotest::scenarios::invite_create_and_dispatch::queued_invite_recovers_after_transient_receiver_outage()
        .await
}
