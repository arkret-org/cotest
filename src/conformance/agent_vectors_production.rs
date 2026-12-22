//! Reviewed Agent cases execute the normal Station HTTP and durable stores.

use anyhow::{Result, anyhow};

use super::SuiteExecutionResult;

mod schema;
pub(super) use schema::REVIEWED_SCHEMA_CASES;

pub(super) const REVIEWED_PRODUCTION_CASES: [&str; 13] = [
    "agent_provision",
    "agent_pcr_genesis_forward_declaration",
    "agent_pcr_genesis_without_declaration_rejected",
    "two_provisions_declaring_one_realm_id_rejected",
    "agent_pcr_genesis_same_batch_rejected",
    "agent_session_grant_replay",
    "agent_requested_scope_privacy",
    "agent_pcr_separation",
    "agent_runtime_key_authorization",
    "agent_controller_lifecycle",
    "agent_longevity_no_expiry",
    "agent_act_on_behalf",
    "agent_human_approval_required",
];

pub(super) const REVIEWED_CASE_GROUPS: &[&[&str]] = &[
    &REVIEWED_SCHEMA_CASES,
    &REVIEWED_PRODUCTION_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_GRANT_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_POLICY_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_DIRECT_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_HISTORY_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_SIDECAR_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_CEILING_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_APPROVAL_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_MLS_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_DIRECT_INTERVAL_CONTENT_CASES,
    &crate::scenarios::agent_runtime_live::REVIEWED_CROSS_AUTHORITY_CONTENT_CASES,
];

pub fn reviewed_agent_production_case_ids() -> Vec<&'static str> {
    REVIEWED_CASE_GROUPS
        .iter()
        .flat_map(|cases| cases.iter().copied())
        .collect()
}

pub fn run_agent_vectors_production_suite() -> Result<SuiteExecutionResult> {
    std::thread::Builder::new()
        .name("agent-vectors-production".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            let schema_cases = schema::run_schema_cases()?;
            let mut execution = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_stack_size(32 * 1024 * 1024)
                .enable_all()
                .build()?
                .block_on(async {
                    let mut execution =
                        crate::scenarios::agent_runtime_live::run_agent_provision_production()
                            .await?;
                    let genesis = crate::scenarios::agent_runtime_live::run_agent_genesis_production_cases().await?;
                    execution.cases.extend(genesis.cases);
                    let claim =
                        crate::scenarios::agent_runtime_live::run_agent_claim_expiry_production()
                            .await?;
                    let session = crate::scenarios::agent_runtime_live::run_agent_session_grant_replay_production().await?;
                    execution.cases.extend(session.cases);
                    let key_replacement = crate::scenarios::agent_runtime_live::run_agent_key_replacement_production().await?;
                    let privacy = crate::scenarios::agent_runtime_live::run_agent_requested_scope_privacy_production().await?;
                    execution.cases.extend(privacy.cases);
                    let pcr = crate::scenarios::agent_runtime_live::run_agent_pcr_profile_admission().await?;
                    execution.cases.extend(pcr.cases);
                    let binding = crate::scenarios::agent_runtime_live::run_agent_runtime_binding_admission().await?;
                    let key_auth_assertions: usize = claim
                        .cases
                        .iter()
                        .chain(&key_replacement.cases)
                        .chain(&binding.cases)
                        .map(|case| case.assertions)
                        .sum();
                    execution.cases.push(super::CaseExecutionResult {
                        case_id: "agent_runtime_key_authorization".to_owned(),
                        assertions: key_auth_assertions,
                    });
                    let lifecycle = crate::scenarios::agent_runtime_live::run_agent_controller_lifecycle_production().await?;
                    execution.cases.extend(lifecycle.cases);
                    let longevity = crate::scenarios::agent_runtime_live::run_agent_longevity_production().await?;
                    execution.cases.extend(longevity.cases);
                    let attribution = crate::scenarios::agent_runtime_live::run_agent_act_on_behalf_production().await?;
                    execution.cases.extend(attribution.cases);
                    let approval = crate::scenarios::agent_runtime_live::run_agent_human_approval_production().await?;
                    execution.cases.extend(approval.cases);
                    let content = crate::scenarios::agent_runtime_live::run_agent_session_content_production().await?;
                    execution.cases.extend(content.cases);
                    let grants = crate::scenarios::agent_runtime_live::run_agent_content_grant_production().await?;
                    execution.cases.extend(grants.cases);
                    let policies = crate::scenarios::agent_runtime_live::run_agent_content_policy_production().await?;
                    execution.cases.extend(policies.cases);
                    let direct = crate::scenarios::agent_runtime_live::run_agent_content_direct_production().await?;
                    execution.cases.extend(direct.cases);
                    let history = crate::scenarios::agent_runtime_live::run_agent_content_history_production().await?;
                    execution.cases.extend(history.cases);
                    let sidecar = crate::scenarios::agent_runtime_live::run_agent_content_sidecar_production().await?;
                    execution.cases.extend(sidecar.cases);
                    let mls = crate::scenarios::agent_runtime_live::run_agent_content_mls_production().await?;
                    execution.cases.extend(mls.cases);
                    let interval = crate::scenarios::agent_runtime_live::run_agent_content_direct_interval_production().await?;
                    execution.cases.extend(interval.cases);
                    let cross = crate::scenarios::agent_runtime_live::run_agent_content_cross_authority_production().await?;
                    execution.cases.extend(cross.cases);
                    let ceilings = crate::scenarios::agent_runtime_live::run_agent_content_ceiling_production().await?;
                    execution.cases.extend(ceilings.cases);
                    Ok::<SuiteExecutionResult, anyhow::Error>(execution)
                })?;
            execution.cases.splice(0..0, schema_cases);
            Ok(execution)
        })?
        .join()
        .map_err(|_| anyhow!("Agent production runner panicked"))?
}
