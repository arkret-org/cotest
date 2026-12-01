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
async fn issued_agent_can_upload_only_its_own_pcr_roots_until_key_revocation() -> anyhow::Result<()>
{
    cotest::scenarios::agent_runtime_live::run_agent_pcr_backup().await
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
async fn paired_runtime_joins_the_controller_created_agent_pcr() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_paired_agent_pcr_join().await
}

#[tokio::test(flavor = "multi_thread")]
async fn approved_replacement_opens_its_original_agent_pcr_and_signs_ready() -> anyhow::Result<()> {
    cotest::scenarios::agent_runtime_live::run_agent_custody_history_ready().await
}
