#[tokio::test(flavor = "multi_thread")]
async fn actual_content_ceilings_and_holder_replacement() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_ceiling_production().await?;
    println!("[agent-ceiling-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|row| row.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_CEILING_CONTENT_CASES
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn actual_handoff_does_not_supply_unregistered_cross_authority_content() -> anyhow::Result<()>
{
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_cross_authority_production()
            .await?;
    println!("[agent-cross-authority-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_CROSS_AUTHORITY_CONTENT_CASES
    );
    assert!(result.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn actual_agent_reads_verified_contact_interval_without_origin() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_direct_interval_production()
            .await?;
    println!("[agent-direct-interval-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_DIRECT_INTERVAL_CONTENT_CASES
    );
    assert!(result.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_content_authority_crosses_real_issuer_mls_and_consumption() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_direct_production().await?;
    println!("[agent-direct-content-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|row| row.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_DIRECT_CONTENT_CASES
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn real_grant_paths_preserve_resource_correlation_and_current_source() -> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_grant_production().await?;
    println!("[agent-grant-cases] {result:#?}");
    assert_eq!(result.cases.len(), 8);
    assert_eq!(
        result
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_GRANT_CONTENT_CASES,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn current_join_history_floor_does_not_exempt_the_original_agent_author() -> anyhow::Result<()>
{
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_history_production().await?;
    println!("[agent-history-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|row| row.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_HISTORY_CONTENT_CASES
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn actual_agent_payload_waits_for_its_target_private_epoch() -> anyhow::Result<()> {
    let result = cotest::scenarios::agent_runtime_live::run_agent_content_mls_production().await?;
    println!("[agent-payload-mls-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_MLS_CONTENT_CASES
    );
    assert!(result.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn current_policy_and_resource_correlation_cross_real_issuer_and_station()
-> anyhow::Result<()> {
    let result =
        cotest::scenarios::agent_runtime_live::run_agent_content_policy_production().await?;
    println!("[agent-policy-cases] {result:#?}");
    assert_eq!(
        result
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_POLICY_CONTENT_CASES
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn membership_content_session_uses_fresh_issue_and_current_refresh() -> anyhow::Result<()> {
    let execution =
        cotest::scenarios::agent_runtime_live::run_agent_session_content_production().await?;
    println!("[agent-nested-content] {execution:#?}");
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    assert_eq!(
        execution
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        cotest::scenarios::agent_runtime_live::REVIEWED_CONTENT_CASES,
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn direct_participant_content_session_is_fresh_bounded_and_current() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_direct_content_session_boundary().await
}
