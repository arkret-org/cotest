#[tokio::test(flavor = "multi_thread")]
async fn attributed_agent_requires_a_real_narrow_scope_and_selected_confirmation()
-> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_act_on_behalf_production().await?;
    println!("[agent-payload-approval-cases] {result:#?}");
    anyhow::ensure!(
        result.cases.len() == 2
            && result.cases[0].case_id == "agent_act_on_behalf"
            && result.cases[0].assertions == 4
            && result.cases[1].case_id == "approval_missing"
            && result.cases[1].assertions == 1
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_session_proofs_replay_and_lifecycle_use_real_coauth_and_station()
-> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_session_grant_replay_production().await?;
    assert_eq!(result.cases[0].case_id, "agent_session_grant_replay");
    assert_eq!(result.cases[0].assertions, 4);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_policy_successor_republication_requires_real_authority_and_device()
-> anyhow::Result<()> {
    cotest::scenarios::native_operation_contracts::recovery_policy_successor_republication().await
}

#[tokio::test(flavor = "multi_thread")]
async fn canonical_longevity_requires_the_entire_live_key_accountability_grant_and_issuer_conjunction()
-> anyhow::Result<()> {
    let result = cotest::scenarios::agent_runtime_live::run_agent_longevity_production().await?;
    anyhow::ensure!(
        result.cases.len() == 1
            && result.cases[0].case_id == "agent_longevity_no_expiry"
            && result.cases[0].assertions == 8
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn real_issuer_accepts_long_lived_and_same_key_sessions_then_enforces_lifecycle()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_longevity_session_boundary().await
}

#[tokio::test(flavor = "multi_thread")]
async fn canonical_claim_failure_reasons_cross_the_real_gate_without_business_writes()
-> anyhow::Result<()> {
    let result = cotest::scenarios::agent_runtime_live::run_agent_claim_expiry_production().await?;
    assert_eq!(result.cases[0].case_id, "agent_claim_expiry");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_supersedes_and_replacement_handles_cross_real_station_admission()
-> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_key_replacement_production().await?;
    assert_eq!(result.cases[0].case_id, "agent_key_replacement_supersede");
    assert_eq!(result.cases[0].assertions, 8);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn same_key_controller_renewal_replaces_the_exact_dot_and_refuses_stale_basis()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_same_key_renewal_boundary().await
}

#[tokio::test(flavor = "multi_thread")]
async fn terminal_agent_cannot_supply_current_keys_packages_or_new_events() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_keypackage_terminal_live().await
}

// Live Agent provision → PCR genesis → runtime pairing → Agent session.

#[tokio::test(flavor = "multi_thread")]
async fn agent_and_service_indefinite_grants_are_admitted_at_every_risk_tier() -> anyhow::Result<()>
{
    cotest::scenarios::agent_runtime_live::run_agent_capability_longevity_live().await
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_is_provisioned_founded_paired_and_reads_its_queue_with_its_session()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_runtime_session_live().await
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_runtime_authors_actor_private_requests_and_drafts_for_its_controller()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_actor_private_events_live().await
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_publishes_persisted_keypackage_with_its_runtime_key() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_keypackage_upload_live().await
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_discovers_offline_membership_using_its_own_service_session() -> anyhow::Result<()> {
    cotest::harness::heap_future(|| {
        cotest::scenarios::agent_runtime_live::run_agent_membership_discovery()
    })
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn controller_signed_agent_profile_uses_its_own_pcr() -> anyhow::Result<()> {
    let execution =
        cotest::scenarios::agent_runtime_live::run_agent_pcr_profile_admission().await?;
    assert_eq!(execution.cases.len(), 1);
    assert_eq!(execution.cases[0].case_id, "agent_pcr_separation");
    assert_eq!(execution.cases[0].assertions, 9);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn controller_reads_its_agent_authorization_and_revocation_originals() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_pcr_originals().await
}
#[tokio::test(flavor = "multi_thread")]
async fn paired_replacement_reads_its_original_agent_preparation() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_recovery_preparation().await
}

#[tokio::test(flavor = "multi_thread")]
async fn replacement_runtime_recovers_its_remote_realm_roster() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_recovery_roster().await
}

#[tokio::test(flavor = "multi_thread")]
async fn current_agent_endpoints_complete_remote_recovery_roster() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_current_endpoint_recovery_roster().await
}

#[tokio::test(flavor = "multi_thread")]
async fn expired_agent_authorization_blocks_a_live_claim_and_whole_signal_batch()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_station_expiry().await
}

#[tokio::test(flavor = "multi_thread")]
async fn agent_authorization_expiry_precedes_replay_and_predecessor_expiry() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_authorization_expiry().await
}

#[tokio::test(flavor = "multi_thread")]
async fn same_key_renewal_fences_original_session_and_unconsumed_claim() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_same_key_claim_isolation().await
}

#[tokio::test(flavor = "multi_thread")]
async fn unavailable_agent_authority_preserves_issue_challenges_and_refresh_chains()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_authority_outage().await
}
