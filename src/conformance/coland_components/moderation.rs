use anyhow::Result;
use arkret_event_draft::ProjectedEventOperation as Operation;
use arkret_event_draft::test_support::raw_projected_operation;
use arkret_wire::{OperationId, RealmId};
use coland_domain::hlc::ServerHlc;
use coland_domain::reducer::{ProjectionEffect, ProjectionState};
use serde_json::{Value, json};

pub fn run_moderation_dismiss_and_concurrent_fold_vector() -> Result<()> {
    let realm = RealmId::new("ak:realm:Aehk8ouR0nK85TCbP4F3AufePk0nSVb_1zu_q_iVuLjB")?;
    let hlc = ServerHlc::new(
        &"ak:did_core:web:cotest.coland".parse().unwrap(),
        &[0x43; 32],
    )?;
    let mut state = ProjectionState::new();

    let dismiss = operation(
        1,
        &realm,
        json!({
            "issuer_id": "ak:did_core:web:moderator.example",
            "target_ref": "ak:event:AeT7kJ7nzcZNqlGtEPM_6ii47B_Y8P7N087AORix-7uC",
            "decision": "dismiss",
            "request_canonical_digest": format!("sha256:{}", "1".repeat(64))
        }),
    )?;
    assert!(matches!(
        state.apply(&dismiss, &hlc),
        ProjectionEffect::ModerationDecisionProjected { .. }
    ));
    assert_eq!(
        state.effective_moderation_verdict("ak:event:AeT7kJ7nzcZNqlGtEPM_6ii47B_Y8P7N087AORix-7uC"),
        "none"
    );

    let target = "ak:message:AezGbwu72cSXxrMK4QxMKyWVgI6i_yoX0AnYt4iKz49P";
    for (index, decision) in [(2, "quarantine"), (3, "hard_deny")] {
        let event = operation(
            index,
            &realm,
            json!({
                "issuer_id": format!("ak:did_core:web:moderator-{index}.example"),
                "target_ref": target,
                "decision": decision,
                "request_canonical_digest": format!("sha256:{index:064x}")
            }),
        )?;
        assert!(matches!(
            state.apply(&event, &hlc),
            ProjectionEffect::ModerationDecisionProjected { ref decision_id, .. }
                if decision_id == event.context.event_id.as_str()
        ));
    }
    assert_eq!(state.effective_moderation_verdict(target), "hard_deny");
    Ok(())
}

fn operation(index: u32, realm: &RealmId, payload: Value) -> Result<Operation> {
    Ok(raw_projected_operation(
        OperationId::new(format!("ak:operation:01904100-0000-7000-8000-{index:012x}"))?,
        realm.clone(),
        arkret_wire::event_kind_str::MODERATION_DECISION,
        payload,
    ))
}
