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
async fn canonical_pairing_failure_reasons_cross_the_real_gate_without_business_writes()
-> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_pairing_expiry_production().await?;
    assert_eq!(result.cases[0].case_id, "agent_pairing_expiry");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn exact_supersedes_and_replacement_handles_cross_real_station_admission()
-> anyhow::Result<()> {
    let result = cotest::scenarios::agent_runtime_live::run_agent_repairing_production().await?;
    assert_eq!(result.cases[0].case_id, "agent_repairing_supersede");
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
