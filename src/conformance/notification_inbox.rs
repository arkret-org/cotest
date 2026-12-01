//! Root-harness adapter for notification inbox conformance.

use anyhow::Result;
pub use cotest_notification_inbox_runner::NOTIFICATION_INBOX_ENTRYPOINT;

use super::{CaseExecutionResult, SuiteExecutionResult};

pub fn run_notification_inbox_suite() -> Result<SuiteExecutionResult> {
    let execution = cotest_notification_inbox_runner::run_notification_inbox_suite()?;
    Ok(SuiteExecutionResult {
        entrypoint: execution.entrypoint,
        fixture: execution.fixture,
        cases: execution
            .cases
            .into_iter()
            .map(|case| CaseExecutionResult {
                case_id: case.case_id,
                assertions: case.assertions,
            })
            .collect(),
    })
}
