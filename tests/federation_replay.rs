use anyhow::Result;
use cotest::scenarios::fanout_route_miss_live::{
    erasure_receipt_live, frozen_authority_live, terminal_gap_live, terminal_restart_live,
};
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn held_commit_replay_requires_current_origin_after_peer_auth() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::run_federation_current_origin_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn revoked_service_key_replay_fails_current_peer_auth_without_new_commit() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::run_federation_revoked_service_key_replay_live()
        .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn signed_scope_and_plaintext_policy_revoke_frozen_delivery_before_send() -> Result<()> {
    frozen_authority_live::scope_and_policy_withdrawal().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn terminal_frozen_intent_cancels_after_canonical_byte_withdrawal() -> Result<()> {
    frozen_authority_live::terminal_disclosure(true).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn terminal_frozen_intent_delivers_while_complete_disclosure_remains() -> Result<()> {
    frozen_authority_live::terminal_disclosure(false).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn remaining_original_witness_delivers_but_rejoin_never_revives_old_intent() -> Result<()> {
    frozen_authority_live::remaining_witness_and_rejoin().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn pending_route_terminal_survives_actual_station_restart() -> Result<()> {
    terminal_restart_live::pending_terminal_survives_restart(true).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn pending_delivery_terminal_survives_actual_station_restart() -> Result<()> {
    terminal_restart_live::pending_terminal_survives_restart(false).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn last_member_leave_stays_closed_after_actual_station_restart() -> Result<()> {
    terminal_restart_live::departure_survives_restart(false).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn last_member_ban_stays_closed_after_actual_station_restart() -> Result<()> {
    terminal_restart_live::departure_survives_restart(true).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn terminal_missing_predecessor_repairs_full_and_withheld_chain() -> Result<()> {
    terminal_gap_live::recover(None).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn last_member_leave_with_gap_repairs_only_through_termination() -> Result<()> {
    terminal_gap_live::recover(Some(false)).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn last_member_ban_with_gap_repairs_only_through_termination() -> Result<()> {
    terminal_gap_live::recover(Some(true)).await
}

#[tokio::test(flavor = "multi_thread")]
async fn terminal_closes_all_live_child_consumers_after_signed_admission_and_restart() -> Result<()>
{
    cotest::scenarios::fanout_route_miss_live::terminal_consumers_live::run().await
}

#[tokio::test(flavor = "multi_thread")]
/// Gating: requires real TLS Stations and PostgreSQL.
/// Tier: live
#[ignore = "requires real TLS Stations and PostgreSQL"]
async fn last_member_terminal_journey_on_default_stack() -> Result<()> {
    cotest::conformance::run_terminal_replication_authority_case("last_member_leave_then_terminal")
        .await?;
    Ok(())
}

#[test]
fn canonical_terminal_suite_executes_all_eight_production_cases() -> Result<()> {
    let execution = cotest::conformance::run_terminal_replication_authority_suite()?;
    assert_eq!(execution.cases.len(), 8);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    println!("{execution:#?}");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn independent_receipt_survives_leave_holder_process_restart() -> Result<()> {
    erasure_receipt_live::run(false).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn independent_receipt_survives_ban_holder_process_restart() -> Result<()> {
    erasure_receipt_live::run(true).await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn unchanged_peer_basis_replays_the_original_stored_outcome() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_first_stored_outcome_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn changed_basis_reauthorizes_under_current_transport() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_changed_basis_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn revoked_key_rejects_before_accessing_a_locked_real_cache() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_revoked_key_before_cache_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn ordered_items_keep_original_outcomes_after_their_final_policy_cut() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_ordered_items_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn canonical_full_body_replays_without_an_optional_http_key() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_no_header_first_stored_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn concurrent_identical_requests_share_one_durable_first_stored_receipt() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_concurrent_first_stored_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn failed_receipt_insert_rolls_back_the_entire_accepted_replica() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::idempotency_live::run_federation_receipt_rollback_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn removed_origin_binding_refuses_exact_replay_under_the_unchanged_active_key() -> Result<()>
{
    cotest::scenarios::fanout_route_miss_live::origin_binding_live::run_removed_origin_binding_replay_live().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn member_bootstrap_retains_revoked_genesis_and_rolls_back_failed_install() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::genesis_install::run().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn signed_redaction_snapshot_and_peer_scan_converge_without_originals() -> Result<()> {
    cotest::scenarios::fanout_route_miss_live::redaction_projection::run().await
}
