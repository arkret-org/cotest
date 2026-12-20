use anyhow::{Context, Result};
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
