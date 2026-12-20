use anyhow::Result;
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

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
