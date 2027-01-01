//! SDK conformance against the formal v1 Agent mode payload vectors.
use arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload;

#[test]
fn agent_interaction_payload_vectors_match_the_closed_sdk_type() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../arkret/spec/v1/artifacts/fixtures/event-payload-validation-fixture.json"
    ))
    .unwrap();
    let mut checked = 0;
    for case in vectors["schema_validation_cases"].as_array().unwrap() {
        if case["schema_ref"]
            != "schemas/event-payload.schema.json#/$defs/agent_interaction_set_payload"
        {
            continue;
        }
        checked += 1;
        let actual =
            serde_json::from_value::<AgentInteractionSetPayload>(case["instance"].clone()).is_ok();
        assert_eq!(
            actual,
            case["expect_valid"].as_bool().unwrap(),
            "{}",
            case["case_id"]
        );
    }
    assert!(checked >= 7, "formal Agent mode cases must not disappear");
}

#[test]
fn agent_interaction_exact_vectors_and_identity_fences_match_sdk() {
    use arkret_models_applet::exact_current_state::{
        ExactCurrentStateReadRequestBody, ExactCurrentStateReadResponseBody,
        PeerExactCurrentStateReadRequestBody, agent_interaction_from_verified_exact_read,
    };
    use arkret_models_collaboration::agent_interaction::AgentInteractionMode;
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../arkret/spec/v1/artifacts/fixtures/exact-current-state-read-fixture.json"
    ))
    .unwrap();
    let cases = fixture["schema_validation_cases"].as_array().unwrap();
    let request: ExactCurrentStateReadRequestBody = serde_json::from_value(
        cases
            .iter()
            .find(|c| c["name"] == "agent_mode_exact_request")
            .unwrap()["instance"]
            .clone(),
    )
    .unwrap();
    let agent = match &request.selector {
        arkret_models_applet::exact_current_state::ExactCurrentStateSelector::AgentInteraction(
            selector,
        ) => selector.agent_account_id.clone(),
        _ => panic!("Agent vector changed family"),
    };
    let present_json = cases
        .iter()
        .find(|c| c["name"] == "agent_mode_present")
        .unwrap()["instance"]
        .clone();
    let controller: arkret_wire::AccountId = serde_json::from_value(
        present_json["current_state"]["value"]["controller_account_id"].clone(),
    )
    .unwrap();
    let mut checked = 0;
    for case in cases {
        let schema = case["schema_ref"].as_str().unwrap();
        let definition = schema
            .strip_prefix("schemas/exact-current-state-read.schema.json#/$defs/")
            .expect("unexpected exact read schema");
        let instance = case["instance"].clone();
        let valid = match definition {
            "exact_current_state_read_request_body" => {
                serde_json::from_value::<ExactCurrentStateReadRequestBody>(instance).is_ok()
            }
            "peer_exact_current_state_read_request_body" => {
                serde_json::from_value::<PeerExactCurrentStateReadRequestBody>(instance).is_ok()
            }
            "exact_current_state_read_response_body" => {
                // Redaction views depend on the target family. Deserialization
                // alone cannot enforce the SDK's selector and revision checks.
                let selector = instance
                    .pointer("/current_state/selector")
                    .unwrap_or(&instance["selector"]);
                let stream = &instance["effective_stream_head"]["stream_ref"];
                serde_json::from_value::<ExactCurrentStateReadResponseBody>(instance.clone())
                    .is_ok_and(|outcome| {
                        let original = cases
                            .iter()
                            .find(|candidate| {
                                candidate["schema_ref"]
                                    .as_str()
                                    .unwrap()
                                    .ends_with("/exact_current_state_read_request_body")
                                    && candidate["instance"]["selector"] == *selector
                                    && candidate["instance"]["stream_ref"] == *stream
                            })
                            .expect("decoded response needs a registered request");
                        let original: ExactCurrentStateReadRequestBody =
                            serde_json::from_value(original["instance"].clone()).unwrap();
                        outcome.validate_for_request(&original, 4).is_ok()
                    })
            }
            other => panic!("unmapped exact read definition {other}"),
        };
        assert_eq!(
            valid,
            case["expect_valid"].as_bool().unwrap(),
            "{}",
            case["case_id"]
        );
        checked += 1;
    }
    assert!(checked >= 7);
    let realm_id = request.stream_ref.realm_id().unwrap();
    for (name, expected) in [
        ("agent_mode_present", AgentInteractionMode::Public),
        ("agent_mode_never_written", AgentInteractionMode::Private),
    ] {
        let outcome: ExactCurrentStateReadResponseBody = serde_json::from_value(
            cases.iter().find(|c| c["name"] == name).unwrap()["instance"].clone(),
        )
        .unwrap();
        assert_eq!(
            agent_interaction_from_verified_exact_read(&outcome, realm_id, &agent, &controller, 4)
                .unwrap()
                .0,
            expected
        );
        assert!(
            agent_interaction_from_verified_exact_read(&outcome, realm_id, &agent, &controller, 5)
                .is_err()
        );
        let other_agent = arkret_wire::AccountId::new(
            agent.principal_id.clone(),
            arkret_wire::DidCoreId::new("ak:did_core:web:other.example").unwrap(),
        );
        assert!(
            agent_interaction_from_verified_exact_read(
                &outcome,
                realm_id,
                &other_agent,
                &controller,
                4
            )
            .is_err()
        );
    }
    let present: ExactCurrentStateReadResponseBody = serde_json::from_value(present_json).unwrap();
    assert!(
        agent_interaction_from_verified_exact_read(&present, realm_id, &agent, &agent, 4).is_err()
    );
}
