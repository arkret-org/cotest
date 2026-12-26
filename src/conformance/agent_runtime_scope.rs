use arkret_schema::agent_runtime_scope::{
    AgentRuntimeScopeLayer, assess_agent_runtime_key_scope, assess_agent_runtime_provision_scope,
    assess_agent_runtime_scopes,
};

const INTERACTIVE: &[&str] = &[
    "ak.self.events.command.submit.v1",
    "ak.self.committed_event.read.scan.v1",
    "ak.self.committed_event.stream.subscribe.v1",
];
const KEYPACKAGE_UPLOAD: &str = "ak.self.keys.keypackages.command.upload.v1";
const KEYPACKAGE_CONSUME: &str = "ak.self.keys.keypackages.command.consume.v1";

const E2EE: [&str; 5] = [
    KEYPACKAGE_UPLOAD,
    "ak.self.keys.keypackages.command.revoke.v1",
    KEYPACKAGE_CONSUME,
    "ak.self.keys.keypackage_claim.read.resolve.v1",
    "ak.self.keys.keypackage_disposal.read.resolve.v1",
];

fn complete_runtime_scope() -> Vec<String> {
    INTERACTIVE
        .iter()
        .copied()
        .chain(E2EE)
        .map(str::to_owned)
        .collect()
}

#[test]
fn initial_floor_and_each_new_key_are_independent() {
    let restricted = [arkret_wire::ServiceOperationId::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1];
    assert!(
        assess_agent_runtime_provision_scope(restricted)
            .unwrap()
            .is_none()
    );
    let complete = complete_runtime_scope();
    assert!(assess_agent_runtime_key_scope(&complete).unwrap().is_none());
    assert!(
        assess_agent_runtime_scopes(&complete, &complete)
            .unwrap()
            .is_none()
    );
    let initial = assess_agent_runtime_provision_scope([INTERACTIVE[0]])
        .unwrap()
        .unwrap();
    assert_eq!(initial.layer, AgentRuntimeScopeLayer::Provision);
    assert_eq!(
        initial.reason,
        arkret_wire::ReasonCode::AgentKeyScopeReauthorizationRequired
    );
}

#[test]
fn accepted_key_floor_precedes_session_floor() {
    let complete = complete_runtime_scope();
    let incomplete = complete
        .iter()
        .filter(|op| op.as_str() != INTERACTIVE[0])
        .cloned()
        .collect::<Vec<_>>();
    let key = assess_agent_runtime_scopes(&incomplete, &incomplete)
        .unwrap()
        .unwrap();
    assert_eq!(key.layer, AgentRuntimeScopeLayer::KeyAuthorization);
    assert_eq!(
        key.reason,
        arkret_wire::ReasonCode::AgentKeyScopeReauthorizationRequired
    );
    let session = assess_agent_runtime_scopes(&complete, &incomplete)
        .unwrap()
        .unwrap();
    assert_eq!(session.layer, AgentRuntimeScopeLayer::Session);
    assert_eq!(
        session.reason,
        arkret_wire::ReasonCode::AgentSessionScopeRefreshRequired
    );
}

#[test]
fn initial_e2ee_selection_requires_each_operation() {
    for omitted in E2EE {
        let operations = E2EE
            .into_iter()
            .filter(|op| *op != omitted)
            .collect::<Vec<_>>();
        let initial = assess_agent_runtime_provision_scope(&operations)
            .unwrap()
            .unwrap();
        assert_eq!(initial.layer, AgentRuntimeScopeLayer::Provision);
        assert_eq!(initial.missing_operations, [omitted]);
        let key = assess_agent_runtime_key_scope(&operations)
            .unwrap()
            .unwrap();
        assert_eq!(key.layer, AgentRuntimeScopeLayer::KeyAuthorization);
        assert_eq!(key.missing_operations, [omitted]);
    }
}

#[test]
fn assessment_never_mutates_or_widens_accepted_key_or_session() {
    let key = complete_runtime_scope();
    let session = complete_runtime_scope();
    let before = serde_json::to_vec(&(&key, &session)).unwrap();
    assert!(
        assess_agent_runtime_scopes(&key, &session)
            .unwrap()
            .is_none()
    );
    assert_eq!(serde_json::to_vec(&(&key, &session)).unwrap(), before);
}

#[test]
fn a_restricted_key_does_not_select_interactive_or_e2ee_floors() {
    assert!(
        assess_agent_runtime_scopes(
            [arkret_wire::ServiceOperationId::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1],
            [arkret_wire::ServiceOperationId::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1]
        )
        .unwrap()
        .is_none()
    );
}
