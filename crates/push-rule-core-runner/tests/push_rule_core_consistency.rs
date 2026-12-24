use std::collections::HashSet;

use anyhow::Result;

#[test]
fn push_rule_core_consistency_vectors_match_all_implementations() -> Result<()> {
    let execution = cotest_push_rule_core_runner::run_push_rule_core_suite()?;
    let mut ids = HashSet::new();
    for case in &execution.cases {
        assert!(!case.case_id.is_empty() && ids.insert(&case.case_id));
    }
    assert_eq!(
        execution
            .cases
            .iter()
            .map(|case| case.delivery_effects)
            .sum::<usize>(),
        execution.visible_notifications + execution.blind_wakeups
    );
    Ok(())
}
