use anyhow::{Context, Result, ensure};
use cotest::transcripts::init_transcript_writer;
use serial_test::serial;

#[test]
fn genesis_timestamp_cases_run_http_pg_zero_effects_and_restart() -> Result<()> {
    let fixture =
        cotest::conformance::load_fixture_value("mls-creator-bootstrap-recovery-fixture.json")?;
    let cases = fixture["timestamp_gate_cases"]
        .as_array()
        .context("timestamp cases")?
        .clone();
    cotest::scenarios::mls_genesis_timestamp::run_live(cases)?;
    Ok(())
}

// Historical H signature and roster provenance through real member and peer reads.

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn native_add_roster_signed_history_and_accepted_cut() -> Result<()> {
    let _guard = init_transcript_writer("native_add_roster_signed_history_and_accepted_cut", None)?;
    cotest::scenarios::cross_station_mls_welcome::cross_station_native_add_roster_run().await
}

// A Station Y member activates MLS in a Station X Realm through a forwarded
// `ak.mls.genesis` that carries its two public Blobs.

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

// Cross-Station MLS Welcomes: the governance Station writes a remote
// recipient's Welcome into the Commit's committed-replication intent, and the
// member Station queues it after re-verifying the claim against its ledger.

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
async fn governing_member_adds_remote_recipient_and_messages_survive_exact_replay() -> Result<()> {
    let _guard = init_transcript_writer("message_mls_cross_station_live", None)?;
    cotest::scenarios::message_mls_cross_station_live::run().await
}

#[test]
#[ignore = "requires independent native Coauth/Coland instances and live PostgreSQL"]
fn registered_forwarded_mls_material_executes_all_canonical_variants() -> Result<()> {
    let mut results = cotest::conformance::run_registered_production_suite(
        "ak.suite.federation.authority_forward_mls_material.v1",
    )?;
    ensure!(results.len() == 1);
    let result = results.remove(0);
    ensure!(
        result
            .cases
            .iter()
            .map(|case| case.assertions)
            .collect::<Vec<_>>()
            == [3, 5, 3, 3, 5, 2, 10]
    );
    let fixture = cotest::conformance::load_fixture_value(result.fixture)?;
    let missing = result.missing_against_cases(fixture["cases"].as_array().unwrap())?;
    ensure!(missing.is_empty());
    result.assert_complete_against(&fixture)?;
    println!(
        "[native-mls-complete] {}",
        serde_json::json!({
            "entrypoint":result.entrypoint,"fixture":result.fixture,
            "cases":result.cases.iter().map(|case| serde_json::json!({"case_id":case.case_id,"assertions":case.assertions})).collect::<Vec<_>>(),
            "missing_cases":missing,"complete_suite_claim":true,"sdk_claim_issued":false,
        })
    );
    Ok(())
}
