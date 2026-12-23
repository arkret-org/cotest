//! Integration entrypoints for the conformance vectors and scenario
//! scaffolds. SDK-pure vector suites run unconditionally; integration-target
//! scenarios are `#[ignore]`-gated on reducer / signing wiring.
//!
//! Spec-sync revision is tracked in `CHANGELOG.md`, not pinned in source.

#[path = "conformance_vectors/offline.rs"]
mod offline;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail};
use arkret_event_draft::EventPayloadExt;
use cotest::conformance::{
    ALL_AGENT_VECTOR_IDS, ALL_CALL_SIGNAL_VECTOR_IDS, ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS,
    ALL_CURSOR_VECTOR_IDS, ALL_HANDLE_CLAIM_REJECTION_VECTOR_IDS, ALL_MEDIA_BINDING_VECTOR_IDS,
    ALL_MEMBER_IDENTITY_VECTOR_IDS, ALL_MEMBER_ROSTER_VECTOR_IDS, ALL_MENTION_RENDERING_VECTOR_IDS,
    ALL_OBJECT_ADDRESSING_VECTOR_IDS, ALL_PRESENCE_SIGNAL_VECTOR_IDS,
    ALL_PRIMARY_HANDLE_VECTOR_IDS, ALL_SIDECAR_VECTOR_IDS, load_local_fixture_value,
    run_account_data_cas_convergence_suite, run_aead_nonce_replay_suite, run_agent_vector_suite,
    run_blob_stream_aead_suite, run_call_media_lifecycle_suite, run_call_signal_vector_suite,
    run_call_state_core_suite, run_call_state_media_lifecycle_vector_suite,
    run_capability_relinquish_authoring_suite, run_crypto_hpke_suite, run_cursor_negative_suite,
    run_cursor_vector_suite, run_detached_object_signature_suite,
    run_digest_construction_known_answers, run_encoding_fixture_suite,
    run_handle_claim_rejection_vector_suite, run_key_backup_hardening_suite,
    run_keypackage_lifecycle_suite, run_keypackage_write_transcripts_suite,
    run_media_binding_suite, run_member_identity_vector_suite, run_member_roster_vector_suite,
    run_mention_rendering_vector_suite, run_mls_governance_binding_suite,
    run_notification_inbox_suite, run_object_addressing_vector_suite,
    run_object_identity_collision_suite, run_poll_reducer_fixture_suite,
    run_presence_signal_vector_suite, run_primary_handle_vector_suite, run_producer_identity_suite,
    run_protocol_time_tolerance_suite, run_protocol_version_suite, run_push_rule_core_suite,
    run_realm_join_candidate_suite, run_relation_structural_realm_suite,
    run_sdk_precheck_suite_diagnostic, run_sidecar_vector_suite, run_strand_watch_current_suite,
    run_string_profile_suite, run_test_material_rejection_suite_with_coverage,
};
use serde_json::{Value, json};

#[test]
fn applet_authority_executes_the_registered_realm_actor_successor() -> Result<()> {
    cotest::conformance::run_applet_managed_actor_authority_suite()
}

#[test]
fn release_blocking_event_vectors_run_the_spec_reference_executor() -> Result<()> {
    cotest::conformance::run_release_blocking_event_behavior_suite()
}

#[test]
fn applet_install_authoring_uses_current_realm_actor_approval_contracts() -> Result<()> {
    cotest::conformance::run_applet_install_authoring_suite()
}

#[test]
fn protocol_simplification_shape_cases_execute_without_semantic_credit() -> Result<()> {
    let execution = cotest::conformance::run_protocol_simplification_shape_suite()?;
    let fixture = cotest::conformance::load_fixture_value("protocol-simplification-fixture.json")?;
    execution
        .assert_complete_against_cases(fixture["schema_validation_cases"].as_array().unwrap())?;
    assert_eq!(execution.cases.len(), 27);
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 35);
    Ok(())
}

#[test]
fn consent_event_submission_and_event_kind_are_registered() {
    assert!(
        serde_json::from_value::<arkret_wire::ServiceOperationId>(json!(
            "ak.self.events.command.submit.v1"
        ))
        .is_ok()
    );
    assert!(arkret_wire::EventKind::try_new("ak.consent.replace").is_some());
}

#[test]
fn keypackage_write_transcript_named_suite_returns_one_result_per_case() -> Result<()> {
    let execution = run_keypackage_write_transcripts_suite()?;
    assert_eq!(
        execution
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        [
            "upload_batch_required_fields",
            "upload_batch_agent_runtime",
            "consume_single_claim",
            "consume_receipt_single_source_coordinates",
            "revoke_with_reason",
        ]
    );
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn keypackage_lifecycle_named_suite_executes_all_fifteen_cases() -> Result<()> {
    let execution = run_keypackage_lifecycle_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.crypto.keypackage_lifecycle.v1"
    );
    assert_eq!(execution.cases.len(), 15);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn key_backup_hardening_named_suite_executes_all_cases() -> Result<()> {
    let execution = run_key_backup_hardening_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.crypto.key_backup_hardening.v1"
    );
    assert_eq!(execution.cases.len(), 4);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn account_data_cas_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_account_data_cas_convergence_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.account_data.cas_convergence.v1"
    );
    assert_eq!(execution.cases.len(), 8);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn notification_inbox_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_notification_inbox_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.account_data.notification_inbox_binding.v1"
    );
    assert_eq!(execution.cases.len(), 5);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn producer_identity_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_producer_identity_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.identity.producer_allocated_collision.v1"
    );
    assert_eq!(execution.cases.len(), 5);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn object_identity_collision_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_object_identity_collision_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.object_identity.producer_allocated_collision.v1"
    );
    assert_eq!(execution.cases.len(), 6);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn protocol_time_tolerance_layered_boundaries() -> Result<()> {
    use arkret_canonical::Timestamp;
    use arkret_identifiers::ProtocolTimeToleranceScenario as Rule;
    let at = |ms| Timestamp::from_millisecond(ms).unwrap();
    let cut = at(100_999);
    let fast = at(155_999);
    assert!(!Rule::HttpSignature.accepts_at(fast, cut));
    assert!(!Rule::Dpop.accepts_at(fast, cut));
    assert!(Rule::ChallengeProof.accepts_at(fast, cut));
    assert!(Rule::HttpSignature.accepts_at(at(130_999), cut));
    assert!(!Rule::HttpSignature.accepts_at(at(131_000), cut));

    // Issuer is slow by 9 seconds. A one-second transfer reaches E exactly.
    for (offset, delay, ok) in [(-9000, 999, true), (-9000, 1000, false), (-10001, 0, false)] {
        assert_eq!(
            Rule::ConsentAdmissionCut.accepts_window(at(offset), at(offset + 10_000), at(delay)),
            ok
        );
    }
    for rule in [Rule::CaptureStart, Rule::CaptureDek] {
        for (offset, delay, ok) in [
            (0, 35_000, false),
            (20_000, 35_000, true),
            (-25_000, 6_000, false),
            (-25_000, 5_000, false),
        ] {
            let deadline = at(offset + 30_000);
            assert_eq!(rule.accepts_window(at(offset), deadline, at(delay)), ok);
            assert!(!rule.accepts_window(at(offset), deadline, deadline));
        }
    }
    // A new receiving replica uses the same anchor, never its own receipt as t0.
    use arkret_models_kernel::session_grants::IssuerTimeInterval;
    let first = IssuerTimeInterval::synchronized(at(1000), 0).unwrap();
    let second = IssuerTimeInterval::synchronized(at(2000), 0).unwrap();
    assert_eq!(first.within(at(0), at(2000)), Some(true));
    assert_eq!(second.within(at(0), at(2000)), Some(false));
    assert!(IssuerTimeInterval::resolve(Some(first), Some(second)).is_none());
    assert!(IssuerTimeInterval::resolve(None, None).is_none());
    Ok(())
}

#[test]
fn protocol_time_tolerance_named_suite_returns_one_result_per_case() -> Result<()> {
    let execution = run_protocol_time_tolerance_suite()?;
    let fixture = cotest::conformance::load_fixture_value(execution.fixture)?;
    execution.assert_complete_against(&fixture)?;
    assert!(!fixture["window_cases"].as_array().unwrap().is_empty());
    Ok(())
}

#[test]
fn test_material_rejection_named_suite_executes_sdk_coauth_and_coland_consumers() -> Result<()> {
    let coverage = run_test_material_rejection_suite_with_coverage()?;
    coverage
        .execution
        .assert_complete_against(&cotest::conformance::load_fixture_value(
            coverage.execution.fixture,
        )?)?;
    assert_eq!(coverage.service_e2e_status, "complete");
    assert!(coverage.service_e2e_gaps.is_empty());
    println!(
        "[test-material-results] {}",
        serde_json::json!({
            "entrypoint": coverage.execution.entrypoint,
            "fixture": coverage.execution.fixture,
            "cases": coverage.execution.cases.iter().map(|case| serde_json::json!({
                "case_id": case.case_id,
                "assertions": case.assertions,
            })).collect::<Vec<_>>(),
            "service_e2e_status": coverage.service_e2e_status,
            "service_e2e_gaps": coverage.service_e2e_gaps,
        })
    );
    Ok(())
}

#[test]
fn sdk_precheck_diagnostic_executes_cases_and_refuses_production_claim() -> Result<()> {
    let execution = run_sdk_precheck_suite_diagnostic()?;
    execution
        .assert_complete_against(&cotest::conformance::load_fixture_value(execution.fixture)?)?;
    assert!(cotest_sdk_precheck_runner::run_sdk_precheck_suite().is_err());
    Ok(())
}

#[test]
fn cursor_negative_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_cursor_negative_suite()?;
    assert_eq!(execution.cases.len(), 15);
    Ok(())
}

#[test]
fn string_profile_named_suite_executes_all_current_vectors() -> Result<()> {
    let execution = run_string_profile_suite()?;
    assert_eq!(execution.cases.len(), 8);
    Ok(())
}

#[test]
fn protocol_version_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_protocol_version_suite()?;
    assert_eq!(execution.cases.len(), 12);
    Ok(())
}

#[test]
fn detached_object_signature_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_detached_object_signature_suite()?;
    assert_eq!(execution.cases.len(), 7);
    Ok(())
}

#[test]
fn crypto_hpke_named_suite_executes_all_positive_and_negative_cases() -> Result<()> {
    let execution = run_crypto_hpke_suite()?;
    assert_eq!(execution.cases.len(), 7);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn aead_nonce_replay_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_aead_nonce_replay_suite()?;
    assert_eq!(execution.entrypoint, "ak.suite.crypto.aead_nonce_replay.v1");
    assert_eq!(execution.cases.len(), 3);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn blob_stream_aead_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_blob_stream_aead_suite()?;
    assert_eq!(execution.cases.len(), 5);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn push_rule_core_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_push_rule_core_suite()?;
    assert_eq!(execution.cases.len(), 13);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn relation_structural_realm_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_relation_structural_realm_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.relation.structural_realm.v1"
    );
    assert_eq!(execution.cases.len(), 11);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn realm_join_candidate_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_realm_join_candidate_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.realm_join_candidate.untrusted_locator.v1"
    );
    assert_eq!(
        execution
            .cases
            .iter()
            .map(|case| case.case_id.as_str())
            .collect::<Vec<_>>(),
        [
            "realm_id",
            "observed_at",
            "expires_at",
            "proof",
            "proofs",
            "signature",
            "verification_method",
            "source_event_ids",
            "role",
            "operations",
            "join_methods",
            "encryption_profile",
            "digest_profile",
            "priority",
            "authority",
            "authority_generation",
            "governance_station_id",
            "current_authority",
            "authority_bundle",
            "exact_duplicate",
            "same_service_different_source",
            "same_service_different_endpoint",
            "same_service_missing_endpoint",
            "reverse_service_id_order",
            "empty_array",
            "authority_assertion_cases_directory_stale_false_only",
            "authority_assertion_cases_invite_unexpired_only",
            "authority_assertion_cases_endpoint_reachable_only",
            "authority_assertion_cases_current_assertion_missing",
            "authority_assertion_cases_current_assertion_expired",
            "authority_assertion_cases_current_assertion_nonce_mismatch",
            "authority_assertion_cases_verified_chain_and_valid_nonce_bound_current_assertion",
            "authority_chain_cases_two_locators_converge_on_one_verified_chain",
            "authority_chain_cases_locators_return_mutually_exclusive_valid_chains",
            "authority_chain_cases_candidate_self_asserts_current_authority",
        ]
    );
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn mls_governance_binding_named_suite_executes_all_top_cases() -> Result<()> {
    let execution = run_mls_governance_binding_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.mls.governance_binding_closure.v1"
    );
    assert_eq!(execution.cases.len(), 5);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn strand_watch_current_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_strand_watch_current_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.state.strand_watch_current_read.v1"
    );
    assert_eq!(execution.cases.len(), 65);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn call_state_core_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_call_state_core_suite()?;
    assert_eq!(execution.entrypoint, "ak.suite.call.state_core.v1");
    assert_eq!(execution.cases.len(), 7);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn call_media_lifecycle_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_call_media_lifecycle_suite()?;
    assert_eq!(execution.entrypoint, "ak.suite.call.media_lifecycle.v1");
    assert_eq!(execution.cases.len(), 5);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn capability_relinquish_authoring_named_suite_executes_all_current_cases() -> Result<()> {
    let execution = run_capability_relinquish_authoring_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.capability.relinquish_authoring.v1"
    );
    assert_eq!(execution.cases.len(), 7);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    Ok(())
}

#[test]
fn registered_canonical_json_digest_constructions_match_known_answers() -> Result<()> {
    run_digest_construction_known_answers()
}

#[test]
fn expected_state_digest_known_answers_recompute_every_fold() -> Result<()> {
    assert_eq!(
        cotest::conformance::VECTOR_ID_EXPECTED_STATE_DIGEST,
        "ak.vector.current_state.expected_state_digest.v1"
    );
    assert_eq!(
        cotest::conformance::run_expected_state_digest_known_answers()?,
        5
    );
    Ok(())
}

#[test]
fn actor_private_events_submit_named_suite_executes_every_variant() -> Result<()> {
    assert_eq!(
        cotest::conformance::VECTOR_ID_ACTOR_PRIVATE_EVENTS_SUBMIT,
        "ak.vector.actor_private_events.submit.v1"
    );
    let execution = cotest::conformance::run_actor_private_events_submit_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.actor_private_events.submit.v1"
    );
    let executed = execution
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case.assertions))
        .collect::<Vec<_>>();
    assert_eq!(
        executed,
        [
            ("push_route_inline_registration_gate_and_exact_retry", 7),
            ("agent_action_request_and_rejection", 10),
            ("agent_action_request", 3),
            ("owner_account_station_binding", 5),
            ("shared_submit_refuses_actor_private_kinds", 7),
            ("closed_request_and_payload_shapes", 5),
            ("account_data_cas_and_exact_retry", 4),
            ("read_cursor_noop_and_exact_retry", 5),
        ]
    );
    Ok(())
}

fn executed_cases(execution: &cotest::conformance::SuiteExecutionResult) -> Vec<(&str, usize)> {
    execution
        .cases
        .iter()
        .map(|case| (case.case_id.as_str(), case.assertions))
        .collect()
}

#[test]
fn mls_cross_station_welcome_replication_named_suite_executes_every_variant() -> Result<()> {
    assert_eq!(
        cotest::conformance::VECTOR_ID_MLS_CROSS_STATION_WELCOME_REPLICATION,
        "ak.vector.mls.cross_station_welcome_replication.v1"
    );
    let execution = cotest::conformance::run_mls_cross_station_welcome_replication_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.mls.cross_station_welcome_replication.v1"
    );
    assert_eq!(
        executed_cases(&execution),
        [
            ("immutable_genesis_ref_on_later_add_replication", 3),
            ("governance_routes_remote_welcomes_into_their_intents", 2),
            ("recipient_station_outside_the_target_set", 2),
            ("welcomes_ride_only_an_mls_commit_item", 3),
            (
                "destination_reverifies_each_claim_in_the_replica_transaction",
                8
            ),
            ("replay_after_scan_queues_the_missing_welcomes", 3),
            (
                "replicated_welcomes_count_toward_but_are_not_refused_by_capacity",
                3
            ),
        ]
    );
    Ok(())
}

#[test]
fn keypackage_recipient_claim_read_named_suite_executes_every_variant() -> Result<()> {
    assert_eq!(
        cotest::conformance::VECTOR_ID_KEYPACKAGE_RECIPIENT_CLAIM_READ,
        "ak.vector.keypackage.recipient_claim_read.v1"
    );
    let execution = cotest::conformance::run_keypackage_recipient_claim_read_suite()?;
    assert_eq!(
        execution.entrypoint,
        "ak.suite.keypackage.recipient_claim_read.v1"
    );
    assert_eq!(
        executed_cases(&execution),
        [
            ("the_claimed_endpoint_reads_the_original_outcome", 3),
            ("every_other_reader_is_keypackage_unknown", 6),
            ("the_recipient_binds_the_claim_before_decrypting", 7),
        ]
    );
    Ok(())
}

#[test]
fn encoding_artifact_vectors_reject_drift() -> Result<()> {
    run_encoding_fixture_suite()
}

#[test]
fn domain_wire_constraint_vectors_reject_drift() {
    let consent = json!({
        "peer": {"kind":"actor","actor_id":{"kind":"account","account_id":{
            "principal_id":"ak:did_core:webvh:z6mkfixture","station_id":"ak:did_core:webvh:z6mkfixturestationexample"
        }}},
        "expected_commit_id":null,
        "permissions":[{"consent_scope":"voice_call"}]
    });
    serde_json::from_value::<arkret::ConsentReplacePayload>(consent.clone())
        .expect("closed peer replacement must pass")
        .validate()
        .expect("native Consent payload must validate");
    let mut unknown_scope = consent.clone();
    unknown_scope["permissions"][0]["consent_scope"] = json!("any");
    assert!(
        serde_json::from_value::<arkret::ConsentReplacePayload>(unknown_scope).is_err(),
        "non-concrete permission scope must fail"
    );
    let mut obsolete_id = consent;
    obsolete_id["consent_id"] = json!("ak:consent:01904100-0000-7000-8000-000000000001");
    assert!(
        serde_json::from_value::<arkret::ConsentReplacePayload>(obsolete_id).is_err(),
        "opaque correlation identifier must not enter native replacement"
    );
}

#[test]
fn account_stream_and_device_message_replay_vectors_converge() {
    let describe_roles = ["station", "authorization_server"];
    let select_role = |requested: Option<&str>| -> Result<String, &'static str> {
        match requested {
            Some(role) if describe_roles.contains(&role) => Ok(role.to_owned()),
            Some(_) => Err("param_invalid"),
            None if describe_roles.len() == 1 => Ok(describe_roles[0].to_owned()),
            None => Err("param_invalid"),
        }
    };
    assert_eq!(select_role(Some("station")), Ok("station".to_owned()));
    assert_eq!(select_role(None), Err("param_invalid"));
    assert_eq!(select_role(Some("unknown")), Err("param_invalid"));

    let frame_kinds = ["delta", "catchup_complete", "heartbeat", "delta"];
    let mut catchup_seen = false;
    let mut live_deltas = 0;
    for kind in frame_kinds {
        match kind {
            "catchup_complete" => catchup_seen = true,
            "delta" if catchup_seen => live_deltas += 1,
            _ => {}
        }
    }
    assert_eq!(live_deltas, 1, "stream must remain live after catchup");

    let key = (
        "did:webvh:z6mkfixture:alice.example",
        "ak:device:01904100-0000-7000-8000-000000000001",
        "ak:device_message:01904100-0000-7000-8000-000000000001",
    );
    let first = json!({"kind": "ak.device.message", "ciphertext": "first"});
    let conflicting = json!({"kind": "ak.device.message", "ciphertext": "changed"});
    let mut durable_inbox = BTreeMap::new();
    let mut side_effects = 0;
    let mut stream_cursor = None;
    let mut device_ack = None;

    {
        let mut ingest = |envelope: &Value, cursor: &'static str| -> Result<bool, &'static str> {
            match durable_inbox.get(&key) {
                None => {
                    durable_inbox.insert(key, envelope.clone());
                    side_effects += 1;
                    stream_cursor = Some(cursor);
                    Ok(true)
                }
                Some(existing) if existing == envelope => {
                    stream_cursor = Some(cursor);
                    Ok(false)
                }
                Some(_) => Err("device_message_conflict"),
            }
        };

        assert_eq!(ingest(&first, "ak:cursor:Zmlyc3Q"), Ok(true));
        assert_eq!(ingest(&first, "ak:cursor:ZHVwbGljYXRl"), Ok(false));
        assert_eq!(
            ingest(&conflicting, "ak:cursor:conflict"),
            Err("device_message_conflict")
        );
    }
    assert_eq!(
        side_effects, 1,
        "duplicate delivery must not repeat effects"
    );
    assert_eq!(stream_cursor, Some("ak:cursor:ZHVwbGljYXRl"));
    assert_eq!(
        device_ack, None,
        "account cursor must not implicitly ack inbox messages"
    );
    device_ack = Some("ak:device_message:01904100-0000-7000-8000-000000000001");
    assert_eq!(stream_cursor, Some("ak:cursor:ZHVwbGljYXRl"));
    assert!(device_ack.is_some(), "device ack advances independently");
}

#[test]
fn poll_reducer_fixture_suite_runs_clean() {
    run_poll_reducer_fixture_suite().expect("Poll reducer vector must remain executable");
}

// ─── P0 / VECT-MB-1..10 — media binding vectors ─────────────────────────────

#[test]
fn media_binding_vector_suite_runs_clean() -> Result<()> {
    let execution = run_media_binding_suite()?;
    assert_eq!(execution.entrypoint, "ak.suite.media.binding.v1");
    assert_eq!(execution.cases.len(), 10);
    assert!(execution.cases.iter().all(|case| case.assertions > 0));
    assert_eq!(ALL_MEDIA_BINDING_VECTOR_IDS.len(), 10);
    println!(
        "[media-binding-results] {}",
        serde_json::json!({
            "entrypoint": execution.entrypoint,
            "fixture": execution.fixture,
            "cases": execution.cases.iter().map(|case| serde_json::json!({
                "case_id": case.case_id,
                "assertions": case.assertions,
            })).collect::<Vec<_>>(),
        })
    );
    Ok(())
}

// ─── webrtc-signaling.md §5 — ak.call.signal receiver vectors ──────────────
//
// signal_kind enum on the decrypted plaintext (rejects retired
// offer/ice/device_change) + per-(realm, call, actor, device) sequence monotonicity
// + a REAL ed25519 round-trip under the `ak.signal_proof.v1` transcript +
// outer-header metadata minimisation, the class TTL ceiling, and SDK-backed
// closed plaintext schema rejection.

#[test]
fn call_signal_receiver_vector_suite_runs_clean() {
    run_call_signal_vector_suite().expect("call-signal receiver vectors must pass");
    assert_eq!(ALL_CALL_SIGNAL_VECTOR_IDS.len(), 5);
}

// ─── profiles-presence.md §3 — presence receiver vectors ───────────────────
//
// Presence is Signal state whose plaintext the Sync Service may not read, so
// the closed `state` set, the `last_active_at` bucket rules, the
// `status_message` bounds and the deterministic multi-device aggregation are
// all receiver obligations.

/// 2026-08-01 — the Signal plaintext family closed on `kind` +
/// `payload_sequence`, and `ak.receipt.read` became a plaintext profile rather
/// than a durable object. A round trip is the only place the seal side and the
/// open side meet, so it lives here rather than in either repo's unit tests.
#[test]
fn read_receipt_signal_vector_suite_runs_clean() {
    cotest::conformance::run_read_receipt_signal_vector_suite()
        .expect("read receipt Signal plaintext vectors must pass");
}

/// 2026-08-17 — account lifecycle is an Account Authority issuer ledger, not a
/// Principal Control Realm finality domain. Genesis/CAS, exact replay, same-sequence
/// fork, bounded gap recovery, binding rollback, service-key rotation, the
/// offline/hostile-holder deny invariant and the closed erasure trigger are
/// cross-object rules no JSON Schema can express.
#[test]
fn account_status_issuer_ledger_vector_runs_clean() {
    assert_eq!(
        cotest::conformance::VECTOR_ID_ACCOUNT_STATUS_ISSUER_LEDGER,
        "ak.vector.account_status.issuer_ledger.v1"
    );
    cotest::conformance::run_account_status_issuer_ledger_vector()
        .expect("account-status issuer ledger vector must pass");
}

/// 2026-08-17 — the over-broad `ak.directory_operation_proof.v1` /
/// `ak.mimi_operation_proof.v1` contexts were replaced by eleven per-object-
/// family contexts. Domain separation is what stops a proof minted for one
/// operation from being replayed onto a sibling, and no JSON Schema can
/// express it.
#[test]
fn proof_context_domain_separation_vector_runs_clean() {
    cotest::conformance::run_proof_context_domain_separation_vector()
        .expect("per-family proof context domain separation must hold");
}

#[test]
fn presence_signal_receiver_vector_suite_runs_clean() {
    run_presence_signal_vector_suite().expect("presence receiver vectors must pass");
    assert_eq!(ALL_PRESENCE_SIGNAL_VECTOR_IDS.len(), 4);
    for id in ALL_PRESENCE_SIGNAL_VECTOR_IDS {
        assert!(
            id.starts_with("ak.vector.presence."),
            "presence vector id drifted: {id}"
        );
    }
}

// ─── §12.16-§12.19 — call-state media lifecycle vectors ────────────────────
//
// recording_retention_lock / recording_result_artifact_shape /
// transcribe_lifecycle / moderator_kick_ban / p2p_to_sfu_upgrade — the spec
// additions for recording retention + audit lock, ready recording artifact
// binding, the transcribe pipeline + dedicated exporter label, moderator
// kick/ban + moderation OR-Set token-reissue gating, and the P2P→SFU
// upgrade.

#[test]
fn call_state_media_lifecycle_vector_suite_runs_clean() {
    run_call_state_media_lifecycle_vector_suite()
        .expect("call-state media-lifecycle vectors must pass");
    assert_eq!(ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS.len(), 5);
    // All 5 ids are registered in vector-registry.json (canonical namespace).
    for id in ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS {
        assert!(
            id.starts_with("ak.vector.call_state."),
            "registered call_state vector id drifted: {id}"
        );
    }
}

// ─── P0 / VECT-AG-1..5 — agent vectors ─────────────────────────────────────

#[test]
fn agent_vector_suite_runs_clean() {
    run_agent_vector_suite().expect("agent vectors must pass");
    // VECT-AG-1..5 plus longevity, controller lifecycle, act-on-behalf,
    // session-grant replay, human approval, and content-authority coverage.
    assert_eq!(ALL_AGENT_VECTOR_IDS.len(), 11);
}

// ─── Sidecar pre-activation checks (all 17 rows reserved) ─────────────────

#[test]
fn sidecar_vector_suite_runs_clean() {
    run_sidecar_vector_suite().expect("sidecar pre-activation checks must pass");
    assert_eq!(ALL_SIDECAR_VECTOR_IDS.len(), 17);
}

// ─── P0 / VECT-CUR-1 — cursor vectors ──────────────────────────────────────

#[test]
fn cursor_vector_suite_runs_clean() {
    run_cursor_vector_suite().expect("cursor vectors must pass");
    // `ALL_CURSOR_VECTOR_IDS` is the authoritative set for the encoding
    // cursor_opaque family: the round-trip vector plus the 2026-08-21
    // handle_reject negative vector (short / padded / non-alphabet / oversized
    // handles). The high-assurance cursor revoke vector lives under the
    // service-closure suite, so this set has length 2.
    assert_eq!(ALL_CURSOR_VECTOR_IDS.len(), 2);
}

// ─── R3.1 / VECT-MID-1..7 — MemberIdentity vectors ─────────────────────────

#[test]
fn member_identity_vector_suite_runs_clean() {
    run_member_identity_vector_suite().expect("member-identity vectors must pass");
    // R3.2: VECT-MID-1..7 + VECT-COT-8 (handle_field_forbidden).
    assert_eq!(ALL_MEMBER_IDENTITY_VECTOR_IDS.len(), 8);
}

// ─── R3.1 / VECT-ROST-1..3 — sync member roster vectors ───────────────────

#[test]
fn member_roster_vector_suite_runs_clean() {
    run_member_roster_vector_suite().expect("member-roster vectors must pass");
    // R3.2: VECT-ROST-1..3 + VECT-COT-4 roster v2 (4 cases).
    assert_eq!(ALL_MEMBER_ROSTER_VECTOR_IDS.len(), 7);
}

// ─── R3.2 / VECT-COT-1 — §3.2.1 primary handle selection ──────────────────

#[test]
fn primary_handle_vector_suite_runs_clean() {
    run_primary_handle_vector_suite().expect("primary-handle vectors must pass");
    assert!(
        ALL_PRIMARY_HANDLE_VECTOR_IDS.len() >= 10,
        "VECT-COT-1 requires >= 10 §3.2.1 cases, got {}",
        ALL_PRIMARY_HANDLE_VECTOR_IDS.len()
    );
}

// ─── R3.2 / VECT-COT-2 — §3.8 mention rendering ───────────────────────────

#[test]
fn mention_rendering_vector_suite_runs_clean() {
    run_mention_rendering_vector_suite().expect("mention-rendering vectors must pass");
    assert!(
        ALL_MENTION_RENDERING_VECTOR_IDS.len() >= 6,
        "VECT-COT-2 requires >= 6 §3.8 cases, got {}",
        ALL_MENTION_RENDERING_VECTOR_IDS.len()
    );
}

// ─── R3.2 / VECT-COT-6/7 — handle-claim rejection vectors ─────────────────

#[test]
fn handle_claim_rejection_vector_suite_runs_clean() {
    run_handle_claim_rejection_vector_suite().expect("handle-claim rejection vectors must pass");
    assert_eq!(ALL_HANDLE_CLAIM_REJECTION_VECTOR_IDS.len(), 2);
}

#[test]
fn vect_cot_vector_registry_is_mechanically_complete() {
    let groups = [
        (
            "VECT-COT-1 primary handle",
            ALL_PRIMARY_HANDLE_VECTOR_IDS,
            10usize,
        ),
        (
            "VECT-COT-2 mention rendering",
            ALL_MENTION_RENDERING_VECTOR_IDS,
            6usize,
        ),
        ("VECT-COT-4 roster v2", ALL_MEMBER_ROSTER_VECTOR_IDS, 7usize),
        (
            "VECT-COT-6/7 handle claim rejection",
            ALL_HANDLE_CLAIM_REJECTION_VECTOR_IDS,
            2usize,
        ),
        (
            "VECT-COT-8 member identity",
            ALL_MEMBER_IDENTITY_VECTOR_IDS,
            8usize,
        ),
    ];

    let mut seen = BTreeSet::new();
    for (label, ids, min_count) in groups {
        assert!(
            ids.len() >= min_count,
            "{label} expected at least {min_count} vector ids, got {}",
            ids.len()
        );
        for id in ids {
            assert!(
                id.starts_with("ak.cotest_vector."),
                "{label} id must use cotest-local vector namespace unless it is registered in vector-registry.json: {id}"
            );
            assert!(seen.insert(*id), "duplicate conformance vector id: {id}");
        }
    }
    assert!(
        ALL_MEMBER_IDENTITY_VECTOR_IDS
            .iter()
            .any(|id| id.contains("handle_field_forbidden")),
        "VECT-COT-8 handle_field_forbidden id must remain present"
    );
}

// ─── object addressing ─────────────────────
//
// SDK-pure vectors over the `arkret_wire` object-addressing surface:
//   * OA-COT-1 (4 cases) — grammar: scheme⇄fragment equivalence, hierarchy forms, fail-closed
//     keyword/order/missing-via, realm-id vs alias.
//   * OA-COT-2 (3 cases) — target_digest: ignores via/action/tok/lt, tracks strand/message
//     identity, omitted-key (not null) canonical shape.
//   * OA-COT-3 (2 cases) — scope confusion: cross-object replay rejected, token address_link_kind
//     wins over URL `lt` hint.
#[test]
fn object_addressing_vector_suite_runs_clean() {
    run_object_addressing_vector_suite().expect("object-addressing vectors must pass");
    assert_eq!(ALL_OBJECT_ADDRESSING_VECTOR_IDS.len(), 9);
}

// ─── P0 / FIX-1 — fixture presence + shape ────────────────────────────────

#[test]
fn agent_payloads_fixture_loads_and_has_canonical_shape() {
    let value = load_local_fixture_value("agent_payloads.json").expect("agent_payloads.json");
    let cases = value
        .get("cases")
        .and_then(Value::as_array)
        .expect("cases array");
    assert!(
        cases.len() >= 7,
        "agent_payloads.json must cover all new kinds"
    );
    let kinds: Vec<&str> = cases
        .iter()
        .filter_map(|c| c.get("event_kind").and_then(Value::as_str))
        .collect();
    for required in [
        "ak.agent.pause",
        "ak.agent.resume",
        "ak.agent.deactivate",
        "ak.agent.action_request",
        "ak.agent.action_approve",
        "ak.agent.action_reject",
    ] {
        assert!(
            kinds.contains(&required),
            "agent_payloads.json missing event_kind {required}"
        );
    }
}

#[test]
fn agent_approval_requires_exact_approved_event_id() {
    let fixture = load_local_fixture_value("agent_payloads.json").unwrap();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "agent_action_approve_missing_approved_event_id")
        .unwrap();
    assert_eq!(case["expect"], "fail");
    assert_eq!(case["reducer_input"], true);
    let approval = |payload: Value| {
        arkret_wire::test_support::raw_event_for_actor_at(
            "ak.agent.action_approve",
            arkret_wire::ScopeRef::Realm {
                realm_id: serde_json::from_value(case["payload"]["target"]["realm_id"].clone())
                    .unwrap(),
            },
            arkret_wire::ActorId::service(
                arkret_wire::DidCoreId::new("ak:did_core:web:controller.example").unwrap(),
            ),
            payload,
            "2026-01-01T00:00:00Z"
                .parse::<arkret_canonical::Timestamp>()
                .unwrap(),
        )
        .unwrap()
        .typed_payload::<arkret_wire::event_spec::AgentActionApprove>()
    };
    assert!(approval(case["payload"].clone()).is_err());

    // The same payload with the exact approved Event is the minimal valid
    // confirmation, so the rejection above is the missing binding alone.
    let mut bound = case["payload"].clone();
    bound["approved_event_id"] =
        serde_json::json!("ak:event:AfAnsJqSlM9bHVI7P1QBMOEW3p5P1PNQu7BBMpiSnD_e");
    assert!(approval(bound.clone()).is_ok());

    // `approved_at` is removed; the window is `expires_at`
    // judged against the covering StreamCommit only.
    let mut retired = bound;
    retired["approved_at"] = serde_json::json!("2026-05-27T07:02:00.000Z");
    assert!(approval(retired).is_err());
}

// ─── P0 / TEST-4 — Cursor opaque round-trip + stateless-under-core reject ──

#[test]
fn test_4_cursor_opaque_round_trip_stateful_only() -> Result<()> {
    // Stateful core body is the default — round-trip via the SDK
    // primitives is exercised by `run_cursor_opaque_core_vector`. Here
    // we additionally assert that a stateless body is rejected by the
    // SDK's closed stateful cursor shape. Servers without
    // `ak.profile.stateless_cursor.v1` have no compat path.
    use arkret_server::cursor::{Cursor, CursorPurpose};

    let stateless = serde_json::json!({
        "v": "1",
        "purpose": CursorPurpose::Stream,
        "t": "2026-05-27T00:00:00.000Z",
        "s": {},
        "x": 1_900_000_000_000_i64,
        "issuer_kid": "did:web:server.example#cursor-1",
        "mac": "AAAAAAAAAAAAAAAAAAAAAA"
    });
    if stateless.get("h").is_some() {
        bail!("stateless cursor wire body must not carry stateful handle");
    }
    if stateless.get("issuer_kid").is_none() {
        bail!("stateless cursor wire body must carry issuer_kid");
    }
    if serde_json::from_value::<Cursor>(stateless).is_ok() {
        bail!("stateless cursor wire body unexpectedly parsed as core Cursor");
    }
    Ok(())
}

// ─── P0 / TEST-5 — Recovery policy state machine ───────────────────────────

#[test]
fn test_5_recovery_policy_fixture_state_machine_shape() -> Result<()> {
    cotest::conformance::run_identity_recovery_kdf_fixture_suite()?;
    cotest::conformance::run_identity_model_generation_fence_suite()?;
    Ok(())
}

// ─── P0 / TEST-6 — Internationalized identifier profiles ───────────────────

#[test]
fn test_6_internationalized_identifier_profiles_and_collision_scope() -> Result<()> {
    cotest::conformance::run_privacy_security_fixture_suite()
}

// ─── R3.1 / TEST-7 — `ak.member.identity.update` end-to-end ───────────────

#[test]
fn test_7_cx_member_identity_update_replacement_shape() -> Result<()> {
    // SDK-level positive control: the canonical-bytes helper +
    // effective-set filter that coland's MID reducer MUST mirror. An
    // initial event followed by a replacement event with a matching
    // payload_digest collapses to a single effective entry — the second.
    use arkret_identifiers::{DidCoreId, EventId, Hash, RealmId};
    use arkret_models_identity::{
        DisplayProfile, IdentityPayloadCarrier, MemberIdentity, MemberIdentityProof,
        MemberIdentityReplacementRef, MemberIdentitySegment, MemberIdentityUpdatePayload,
        effective_identity_events,
    };
    use arkret_wire::{AccountId, ActorId};

    let realm = RealmId::new("ak:realm:AQfJRAZvIVyNOdrjtAPw9Q2gKR0o_3Ud-xQZQB8gx_r9")
        .map_err(|e| anyhow!("realm: {e}"))?;
    let station = DidCoreId::new("ak:did_core:web:station.acme.example")?;
    let alice = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.acme.example")?,
        station.clone(),
    ));
    let subject = ActorId::account(AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.principal.example")?,
        station,
    ));

    // R3.2: MemberIdentity discloses subject_id + display_profile only;
    // handle lifecycle (the retired `primary_handle` / `handles[]`) has
    // moved to `ak.schema.handle_claim.v1`.
    let make_identity = |name: &str| -> Result<MemberIdentity> {
        Ok(MemberIdentity {
            schema: "ak.schema.member_identity.v1".to_owned(),
            realm_id: realm.clone(),
            actor_id: alice.clone(),
            subject_actor_id: subject.clone(),
            display_profile: DisplayProfile {
                display_name: name.to_owned(),
                avatar_blob_ref: None,
            },
            // Fixed RFC3339 constant — conformance vectors must be
            // deterministic and reproducible across runs (not wall-clock).
            asserted_at: "2026-05-27T00:00:00.000Z"
                .parse::<arkret_canonical::Timestamp>()
                .expect("static rfc3339"),
            expires_at: None,
            proof: MemberIdentityProof {
                verification_method: cotest::fixture_did_url("did:web:alice.acme.example#key-1"),
                signature: "AAAA".to_owned(),
            },
        })
    };

    let v1 = make_identity("Alice v1")?;
    let v2 = make_identity("Alice v2 (display_name changed)")?;
    let event_a = EventId::new("ak:event:AXNgOIZZl4gk3plitPd__yCjPWoadg6iy_MvsFlDEJoX")?;
    let event_b = EventId::new("ak:event:ARDf-SZvtxzRy4KgOrojq92s84Z4PJb0V-wUAApfmvnO")?;
    let carrier_a = IdentityPayloadCarrier::MemberIdentity {
        member_identity: v1,
    };
    let carrier_b = IdentityPayloadCarrier::MemberIdentity {
        member_identity: v2,
    };
    let digest_a = Hash::new(
        carrier_a
            .carrier_sha256()
            .map_err(|e| anyhow!("carrier_sha256: {e}"))?,
    )?;

    let payload_a = MemberIdentityUpdatePayload {
        member_id: alice.clone(),
        segment: MemberIdentitySegment::MemberIdentity,
        replaces: Default::default(),
        identity_payload: carrier_a,
        expected_state_digest: None,
    };
    let payload_b = MemberIdentityUpdatePayload {
        member_id: alice,
        segment: MemberIdentitySegment::MemberIdentity,
        replaces: vec![MemberIdentityReplacementRef {
            event_id: event_a.clone(),
            payload_digest: digest_a,
        }]
        .into(),
        identity_payload: carrier_b,
        expected_state_digest: None,
    };

    let effective = effective_identity_events([(&event_a, &payload_a), (&event_b, &payload_b)])
        .map_err(|e| anyhow!("effective: {e}"))?;
    if effective.len() != 1 || effective[0].0.as_str() != event_b.as_str() {
        bail!(
            "TEST-7: client MUST see only the replacing event in the effective \
             set (replaces[] semantics); got {} entries: {:?}",
            effective.len(),
            effective
                .iter()
                .map(|(id, _)| id.as_str())
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}

// ─── R3.1 / TEST-8 — Handle rename round-trip ──────────────────────────────

#[test]
fn test_8_handle_rename_round_trip_sdk_shape() -> Result<()> {
    // SDK-level positive control: a canonical handle resolves one exact
    // Station account and round-trips without a parallel delivery identity.
    use arkret_identifiers::DidCoreId;
    use arkret_models_identity::{Handle, HandleClaim};
    use arkret_wire::AccountId;

    let invite_handle = Handle::parse("alice:acme.example").map_err(|e| anyhow!("handle: {e}"))?;
    if invite_handle.canonical() != "alice:acme.example" {
        bail!(
            "TEST-8: canonical handle wire form must be `<localpart>:<domain>`; got `{}`",
            invite_handle.canonical()
        );
    }

    let subject = DidCoreId::new("ak:did_core:web:alice.acme.example")?;
    let station = DidCoreId::new("ak:did_core:web:station.acme.example")?;
    let account_id = AccountId::new(subject, station);
    let claim = cotest::fixture_verified_handle_claim(
        invite_handle.canonical(),
        account_id.clone(),
        DidCoreId::new("ak:did_core:web:directory.acme.example")?,
        Some("ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-".to_owned()),
        "2026-05-27T00:00:00.000Z".parse::<arkret_canonical::Timestamp>()?,
        Some("2026-05-27T00:05:00.000Z".parse::<arkret_canonical::Timestamp>()?),
    )?;

    let wire = serde_json::to_value(&claim).map_err(|e| anyhow!("serialise: {e}"))?;
    if wire.pointer("/claim/handle").is_none() {
        bail!(
            "TEST-8: serialised candidate MUST carry `handle` field (R3.1 wire \
             rename); shape: {wire:#}"
        );
    }
    if wire.pointer("/claim/handle_uri").is_some() {
        bail!(
            "TEST-8: serialised candidate MUST NOT carry the retired \
             `handle_uri` field"
        );
    }
    if wire.pointer("/claim/subject_account_id") != Some(&serde_json::to_value(&account_id)?) {
        bail!("TEST-8: handle claim must carry the complete Station account");
    }
    let decoded: HandleClaim =
        serde_json::from_value(wire).map_err(|e| anyhow!("deserialise: {e}"))?;
    if decoded.claim.handle.canonical() != "alice:acme.example" {
        bail!(
            "TEST-8: handle wire round-trip drifted; got `{}`",
            decoded.claim.handle.canonical()
        );
    }
    if decoded.claim.subject_account_id != account_id {
        bail!("TEST-8: exact account wire round-trip drifted");
    }
    Ok(())
}
