use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn concurrent_management_policies_share_permanent_slots_per_family() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::approval_admission_live::management_capacity::run,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn historical_wip_approval_and_private_audit() -> Result<()> {
    let _guard = init_transcript_writer("approval_admission", None)?;
    cotest::scenarios::approval_admission_live::approval_admission_run().await
}

// Mandatory actual PostgreSQL and owned SUT evidence for Consent invite cuts.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial]
async fn full_peer_replacements_and_exact_requesters_use_the_real_invite_writer() -> Result<()> {
    Box::pin(cotest::scenarios::invite_service_fanout_live::run_current_invite_matrix()).await
}

#[test]
fn realm_invite_link_proofs_and_private_codec_match_independent_kats() -> anyhow::Result<()> {
    cotest::conformance::run_realm_invite_link_proof_suite()?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_invite_links_retain_real_acceptance_and_atomic_usage() -> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::realm_invite_links().await
}

// S4 — a Station Y Account joins a Station X Realm by accepting its directed
// Invite through its own Station, and then writes into it.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn cross_station_invite_join() -> Result<()> {
    let _guard = init_transcript_writer("cross_station_invite_join", None)?;
    cotest::scenarios::cross_station_invite_join::cross_station_invite_join_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn since_join_current_reaction_keeps_old_add_below_the_history_floor() -> Result<()> {
    let _guard = init_transcript_writer("since_join_reaction_current", None)?;
    cotest::harness::heap_future(|| {
        cotest::scenarios::cross_station_invite_join::since_join_current_reaction_survives_a_new_message_revision()
    })
    .await
}

// S3 — a same-Station account joins by accepting its directed Invite, posts
// once granted, and leaves.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn local_invite_accept_join() -> Result<()> {
    let _guard = init_transcript_writer("local_invite_accept_join", None)?;
    cotest::scenarios::local_invite_accept_join::local_invite_accept_join_run().await
}

// S2 — live directed invite create and private dispatch to a same-Station
// invitee.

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

// Live acceptance for the holder quarantine per-holder new-source quota.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn new_source_quota_admits_within_ceiling_and_drops_over_it() -> Result<()> {
    let _guard = init_transcript_writer("invite_new_source_quota_admission", None)?;
    cotest::scenarios::invite_new_source_quota_live::new_source_quota_holder_admission_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn require_explicit_consent_profile_has_no_quarantine_face() -> Result<()> {
    let _guard = init_transcript_writer("invite_new_source_quota_require_explicit_consent", None)?;
    cotest::scenarios::invite_new_source_quota_live::new_source_quota_require_explicit_consent_run()
        .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn new_source_quota_holder_override_only_narrows() -> Result<()> {
    let _guard = init_transcript_writer("invite_new_source_quota_bounds", None)?;
    cotest::scenarios::invite_new_source_quota_live::new_source_quota_effective_bounds_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn consent_request_writes_its_own_quarantine_branch() -> Result<()> {
    let _guard = init_transcript_writer("holder_quarantine_consent_request_branch", None)?;
    cotest::scenarios::invite_new_source_quota_live::consent_request_quarantine_branch_run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn contact_first_contact_bills_the_quota_without_a_quarantine_entry() -> Result<()> {
    let _guard = init_transcript_writer("holder_quarantine_contact_shares_the_chokepoint", None)?;
    cotest::scenarios::invite_new_source_quota_live::contact_first_contact_bills_the_shared_quota_run(
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn parent_membership_reads_current_same_governor_under_durable_lock_with_zero_refusal_effects()
-> Result<()> {
    cotest::scenarios::realm_parent_membership_live::run().await
}
