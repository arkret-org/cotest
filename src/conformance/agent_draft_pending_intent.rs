//! Closed native draft evidence, including the actual host projection consumer.

use anyhow::{Result, ensure};
use arkret_models_collaboration::sync_frames::account_subscribe::{
    AgentDraftPendingIntent, AgentDraftPendingIntentChange, AgentDraftPendingIntentContainer,
    AgentDraftPendingIntentTerminalRedacted,
};
use arkret_models_collaboration::sync_frames::demand_sync::AccountBaselineSegment;

pub use crate::scenarios::agent_runtime_live::{
    AGENT_DRAFT_PENDING_INTENT_ENTRYPOINT, REVIEWED_DRAFT_PENDING_INTENT_CASES,
};

pub const REVIEWED_SCHEMA_CASES: [&str; 13] = [
    "agent_draft_pending_intent_live_available_valid",
    "agent_draft_pending_intent_live_missing_handoff_rejected",
    "agent_draft_pending_intent_available_redacted_branch_rejected",
    "agent_draft_pending_intent_consumed_redacted_valid",
    "agent_draft_pending_intent_terminal_ciphertext_rejected",
    "agent_draft_pending_intent_terminal_missing_source_rejected",
    "agent_draft_pending_intent_consumed_missing_metadata_rejected",
    "agent_draft_pending_intent_expired_redacted_valid",
    "agent_draft_pending_intent_expired_missing_metadata_rejected",
    "agent_draft_pending_intent_baseline_segment_valid",
    "agent_draft_pending_intent_delta_container_valid",
    "agent_draft_pending_intent_baseline_container_valid",
    "agent_draft_pending_intent_baseline_missing_page_offset_rejected",
];

fn run_schema_consumers() -> Result<Vec<super::CaseExecutionResult>> {
    let mut fixture = super::load_fixture_value("agent-draft-pending-intent-fixture.json")?;
    super::validate_profile(&fixture, "ak.vector.agent.draft_pending_intent.v1")?;
    super::schema_validation_fixture::resolve_derived_case_instances(&mut fixture)?;
    let fixture: super::schema_validation_fixture::SchemaValidationFixture =
        serde_json::from_value(fixture)?;
    ensure!(fixture.schema_validation_cases.len() == REVIEWED_SCHEMA_CASES.len());
    let mut results = Vec::new();
    for (case, reviewed) in fixture
        .schema_validation_cases
        .iter()
        .zip(REVIEWED_SCHEMA_CASES)
    {
        ensure!(
            case.name == reviewed,
            "unreviewed draft schema case {}",
            case.name
        );
        super::schema_validation_fixture::run_cases(std::slice::from_ref(case))?;
        let consumed: Result<()> = (|| {
            let value = case.instance.clone();
            if case.schema_ref.ends_with("/agent_draft_pending_intent") {
                let value: AgentDraftPendingIntent = serde_json::from_value(value)?;
                AgentDraftPendingIntentContainer::Delta {
                    projection_position: 1,
                    items: vec![AgentDraftPendingIntentChange::Upsert(value)],
                }
                .validate()?;
            } else if case
                .schema_ref
                .ends_with("/agent_draft_pending_intent_terminal_redacted")
            {
                let value: AgentDraftPendingIntentTerminalRedacted = serde_json::from_value(value)?;
                AgentDraftPendingIntentContainer::Delta {
                    projection_position: 1,
                    items: vec![AgentDraftPendingIntentChange::Upsert(
                        AgentDraftPendingIntent::TerminalRedacted(value),
                    )],
                }
                .validate()?;
            } else if case.schema_ref.ends_with("/account_baseline_segment") {
                serde_json::from_value::<AccountBaselineSegment>(value)?.validate()?;
            } else if case
                .schema_ref
                .ends_with("/agent_draft_pending_intent_container")
            {
                serde_json::from_value::<AgentDraftPendingIntentContainer>(value)?.validate()?;
            } else {
                anyhow::bail!("unreviewed draft schema consumer {}", case.schema_ref);
            }
            Ok(())
        })();
        ensure!(
            consumed.is_ok() == case.expect_valid,
            "SDK consumer disagrees for {}: {consumed:?}",
            case.name
        );
        results.push(super::CaseExecutionResult {
            case_id: case.name.clone(),
            assertions: 2,
        });
    }
    Ok(results)
}

pub fn run_agent_draft_pending_intent_suite() -> Result<super::SuiteExecutionResult> {
    let schema_cases = run_schema_consumers()?;
    let mut result = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?
        .block_on(crate::harness::heap_future(
            crate::scenarios::agent_runtime_live::run_agent_draft_pending_intent_production,
        ))?;
    result.cases.extend(schema_cases);
    Ok(result)
}
