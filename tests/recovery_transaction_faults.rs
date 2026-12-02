use anyhow::Result;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires independent native Station and issuer with PostgreSQL"]
async fn recovery_native_recipient_rotation() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "recipient_rotation",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two native Stations and genuine signed Station DID successors"]
async fn recovery_native_roster_byte_limit() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_roster_byte_limit",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two native Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_mixed_roster_pages() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_mixed_roster_pages",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two native Stations, independent Coauth issuers and PostgreSQL"]
async fn recovery_native_federated_roster() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_recovery_roster",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two native Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_successor_rekey() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_successor_rekey",
    )
    .await
}

/// Tier: live. Two authorized leaves race distinct Removes against one dirty MLS head.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_concurrent_rekey() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_concurrent_rekey",
    )
    .await
}

/// Tier: live. A member without an accepted leaf cannot interrupt existing writers.
/// With H's wall clock advanced, set `COTEST_MLS_REQUIRE_INVERTED_CLOCKS=1`
/// to require a signed claim later than G's Commit on both first join and rejoin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_unkeyed_membership() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_unkeyed_membership",
    )
    .await
}

/// Author, target and committer retain their distinct roles across encrypted join routes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_own_terminal_custody() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_own_terminal_custody",
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_encrypted_join_routes() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_encrypted_join_routes",
    )
    .await
}

/// An external device completes the single authorized action after the original author goes
/// offline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_original_author_offline() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_original_author_offline",
    )
    .await
}

/// Concurrently present the original delayed Add and genuine terminal compensation for one J.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Stations and real claim expiry and closure"]
async fn three_station_add_compensation_race() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_add_compensation_race",
    )
    .await
}

/// A distinct successor governor accepts the external executor against the transferred activation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_compensation_handoff() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_compensation_handoff",
    )
    .await
}

/// The independent member verifies a later reduction without access to the original join or
/// opening.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_compensation_after_history_floor() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_compensation_after_history_floor",
    )
    .await
}

/// Verify the governor's frozen roster while the recipient is stopped, then cold-install the timely
/// Add.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_offline_roster_and_welcome() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_offline_roster_and_welcome",
    )
    .await
}

/// A short and a supplemented approval attempt keep separate immutable results.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_mls_approval_supplement() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_mls_approval_supplement",
    )
    .await
}

/// One honest signed Add record above the canonical page budget must leave no winner.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Stations and a large signed WebVH history"]
async fn three_station_oversized_roster_add() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_oversized_roster_add",
    )
    .await
}

/// ACK of an installed late Welcome preserves its exact pending consume.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_offline_roster_ack_first() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_offline_roster_ack_first",
    )
    .await
}

/// Tier: live. Three native issuers, Stations and independent durable stores.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_exclusion() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_exclusion",
    )
    .await
}

/// Tier: live. Former member H retrieves G's original signed Remove from successor S.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_recovery_scope_handoff() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_recovery_scope_handoff",
    )
    .await
}

/// Tier: live. The recovering member's home is offline before its epoch root backup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires three native Coland and Coauth deployments with PostgreSQL"]
async fn three_station_personal_backup() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "three_station_personal_backup",
    )
    .await
}

/// Gating: 2133 requires owned native services and isolated PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owned native Coauth/Station executables and independent PostgreSQL"]
async fn recovery_native_two_transactions_same_session_generation_race() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "same_session_race",
    )
    .await
}

/// Gating: 2133 requires owned native services and isolated PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "kills and restarts an owned native Station over independent PostgreSQL"]
async fn recovery_native_kill_before_acceptance_has_zero_effects_then_exact_retry() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "pre_accept_kill",
    )
    .await
}

/// Gating: 2133 requires owned native services and isolated PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "withholds real TCP response, kills and restarts the owned native Station"]
async fn recovery_native_kill_after_commit_before_observation_restores_exact_c_and_two_commits()
-> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "post_accept_response_loss_restart",
    )
    .await
}

/// Gating: 2133 requires owned native services and isolated PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires actual Coland completion followed by real Coauth PostgreSQL rollback"]
async fn recovery_native_issuer_rollback_preserves_pcr_and_retries_aa_only() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "issuer_rollback_after_native_completion",
    )
    .await
}

/// Gating: 2133 requires owned native services and isolated PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires native accepted-Device issue after losing the old holder private key"]
async fn recovery_native_lost_holder_uses_ordinary_issue_without_rewriting_outcome() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "lost_holder_ordinary_issue",
    )
    .await
}

/// Gating: independently issued native replacement, Station and issuer PostgreSQL.
///
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owned Coland and Coauth executables with independent PostgreSQL"]
async fn recovery_native_prepared_inventory_original_and_root() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "prepared_inventory",
    )
    .await
}

/// Tier: live. A new holder resumes object-bound root downloads beyond 64 packets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires native Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_root_object_resume() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "root_object_resume",
    )
    .await
}

/// Tier: live. A replacement scans over 256 original PCR Events to its signed cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owned Coland and Coauth executables with independent PostgreSQL"]
async fn recovery_native_full_pcr_coverage() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "full_pcr_coverage",
    )
    .await
}

/// Tier: live. Restore original history and settle two groups before signing ready.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owned Coland and Coauth executables with independent PostgreSQL"]
async fn recovery_native_signed_history_checkpoints() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "history_checkpoint",
    )
    .await
}

/// Gating: real replacement Device, prepared PCR and empty Realm.
/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires owned Coland and Coauth executables with independent PostgreSQL"]
async fn recovery_native_local_rekey_prepared_groups() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case("local_rekey")
        .await
}

/// Tier: live
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two owned Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_federated_prepared_inventory() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_inventory",
    )
    .await
}

/// Tier: live. Both episodes use real replacement grants and independent Stations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires native Coland, Coauth and independent PostgreSQL"]
async fn recovery_native_federated_departed_leaf_and_unfinished_predecessor() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_successor_inventory",
    )
    .await
}

/// Tier: live. H authenticates a replacement for an ordinary member of G's Realm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two owned Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_federated_member_rekey() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_rekey",
    )
    .await
}

/// Tier: live. Separate native Stations, replacement backup and governing send fence.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires two owned Coland and Coauth deployments with PostgreSQL"]
async fn recovery_native_federated_root_confirmation() -> Result<()> {
    cotest::conformance::recovery_transaction_faults::run_native_recovery_fault_case(
        "federated_root_confirmation",
    )
    .await
}
