use anyhow::Result;
use serial_test::serial;

// Real service signatures, proof refusal and pre-runtime completion cuts.

#[tokio::test(flavor = "multi_thread")]
async fn original_controller_proof_and_completion_cut_hold_in_both_modes() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_provision_authority_boundary().await
}

#[tokio::test(flavor = "multi_thread")]
async fn structured_agent_grants_use_the_current_key_ceiling() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_key_grant_ceiling_boundary().await
}

// Key narrowing and immutable ceiling refusals use real admission.

#[tokio::test(flavor = "multi_thread")]
async fn narrower_key_preserves_action_resource_and_mandatory_constraint_ceiling()
-> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_provision_key_scope_boundary().await
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_precedes_agent_inception_and_provision_reservation() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_provision_prerequisites_boundary().await
}

// Real HTTP and PostgreSQL observations; no canonical coverage promotion.

#[test]
fn agent_provision_prepare_rollback_and_replay_cross_production_admission() -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime
        .block_on(cotest::scenarios::agent_runtime_live::run_agent_genesis_production_cases())?;
    println!("{result:#?}");
    assert_eq!(result.cases.len(), 4);
    assert!(result.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_actual_issuance_and_cross_station_forward() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_actual_issuance_and_cross_station_forward,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_wrong_internal_secret_refuses_with_zero_writes() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_wrong_internal_secret_refuses_with_zero_writes,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn controller_gate_substituted_controller_rejected_at_origin_and_governance() -> Result<()> {
    cotest::harness::heap_future(
        cotest::scenarios::agent_runtime_live::run_controller_gate_substituted_controller_rejected_at_origin_and_governance,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn actual_controller_transitions_keep_the_terminal_barrier() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_controller_lifecycle_production().await?;
    assert_eq!(result.cases.len(), 1);
    assert_eq!(result.cases[0].case_id, "agent_controller_lifecycle");
    assert_eq!(result.cases[0].assertions, 8);
    Ok(())
}

#[tokio::test]
async fn real_issuer_requires_accepted_controller_grants_without_runtime_challenges()
-> anyhow::Result<()> {
    let execution =
        cotest::scenarios::agent_runtime_live::run_agent_human_approval_production().await?;
    assert_eq!(execution.cases.len(), 1);
    assert_eq!(execution.cases[0].assertions, 5);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn private_scope_disclosure_and_public_history_cross_real_station() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_requested_scope_privacy_production()
            .await?;
    assert_eq!(result.cases[0].case_id, "agent_requested_scope_privacy");
    assert_eq!(result.cases[0].assertions, 4);
    Ok(())
}
