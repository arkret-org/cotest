use anyhow::Result;
use cotest::conformance::{
    run_authority_event_submit_carrier_conformance, run_did_binding_digest_kat_suite,
    run_event_payload_value_closure_fixture, run_key_backup_delete_authority_vector,
    run_keypackage_self_claim_authorization_idempotency_vector,
    run_schema_definition_validator_kat, run_schema_validation_fixture_suite,
    run_signal_device_authorization_domain_vector,
};
use serial_test::serial;

#[test]
fn spec_business_flows_cover_operation_registry_surfaces() -> Result<()> {
    cotest::conformance::run_spec_business_flow_coverage_suite()
}

#[test]
fn downstream_impact_contracts_follow_current_sdk_and_reducer() -> Result<()> {
    cotest::conformance::run_downstream_impact_contract_suite()
}

// `ak.vector.sync.client_account_stream.v1` entrypoint.
//
// Replaces the three retired per-vector entrypoints (`station_cas_account_data`,
// `timeline_window_completion`, `realm_detail_baseline_singletons`) whose
// vectors and `sync-fixture.json` were withdrawn from the spec registry with
// the authority-commit protocol. The Station-CAS account-data capability keeps
// its runner in `conformance::account_data_cas_convergence`
// (`account-data-cas-convergence-fixture.json`); baseline-versus-incremental
// ordering is now a section of the client-sync fixture executed here.
#[test]
fn client_account_stream_vector_runs_clean() {
    cotest::conformance::run_sync_fixture_suite().expect("client account stream vector must pass");
}

#[test]
fn endpoint_specific_authority_event_submit_carriers_match_spec_and_sdk() -> Result<()> {
    let coverage = run_authority_event_submit_carrier_conformance()?;
    assert_eq!(coverage.static_cases.len(), 8);
    assert_eq!(coverage.assertions, 41);
    assert_eq!(
        coverage.canonical_named_suite,
        "ak.suite.peer.event_submit.semantic_union.v1"
    );
    assert_eq!(coverage.service_e2e_status, "unwired");
    Ok(())
}

#[tokio::test]
#[serial]
async fn key_backup_put_get_negative_paths_fail_closed() -> Result<()> {
    cotest::scenarios::key_backup_negative::key_backup_put_get_negative_run().await
}

// A2 — schema-validation-fixture driver.
//
// Loads `arkret/spec/v1/artifacts/fixtures/schema-validation-fixture.json`
// and runs every positive/negative case against its `schema_ref`.
// Positive cases (`expect_valid: true`) MUST pass; negative cases
// (`expect_valid: false`) MUST fail. Drift is a hard failure.

#[test]
fn schema_validation_fixture_positive_and_negative_cases() {
    run_schema_validation_fixture_suite()
        .expect("schema-validation-fixture cases must all match expectations");
}

#[test]
fn event_payload_value_closure_cases_match_reference_semantics() {
    run_event_payload_value_closure_fixture()
        .expect("event payload value closure cases must all match expectations");
}

#[test]
fn schema_definition_validator_kat_matches_sdk_profile() {
    run_schema_definition_validator_kat()
        .expect("schema-definition KAT must match the SDK validator profile");
}

#[test]
fn spec_open_batch_exact_vector_runners_close_their_ids() -> Result<()> {
    run_key_backup_delete_authority_vector()?;
    run_signal_device_authorization_domain_vector()?;
    run_keypackage_self_claim_authorization_idempotency_vector()?;
    run_did_binding_digest_kat_suite()?;
    Ok(())
}
