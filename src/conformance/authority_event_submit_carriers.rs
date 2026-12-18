//! Static and public-SDK conformance for endpoint-specific Event submit carriers.
//!
//! This suite intentionally does not claim live Station persistence, atomicity,
//! signature verification, or federation delivery. Those semantics remain in
//! the canonical named-suite gap ledger until a real service runner exists.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, ensure};
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitRequestBody, PeerAuthoritySubmitResponseBody,
};
use arkret_models_kernel::authority_commit::{
    DirectConversationFoundingDependencyMissingProblem, SelfAuthoritySubmitHttpBody,
    SelfAuthoritySubmitRequestBody,
};
use arkret_wire::EventAdmissionSubmission;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::load_artifact_json;
use crate::conformance::schema_validation_fixture::{schema_invalid, schema_valid};

const LOCAL_FIXTURE: &str = "authority-event-submit-carriers.json";
const CANONICAL_FIXTURE: &str = "peer-event-submit-semantic-union-fixture.json";
const CANONICAL_ENTRYPOINT: &str = "ak.suite.peer.event_submit.semantic_union.v1";

const SELF_REQUEST: &str =
    "schemas/authority-commit-operations.schema.json#/$defs/self_submit_request_body";
const PEER_REQUEST: &str =
    "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body";
const PEER_OUTCOME: &str =
    "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_response_body";
const DEPENDENCY_PROBLEM: &str = "schemas/authority-commit-operations.schema.json#/$defs/direct_conversation_founding_dependency_missing_problem";

const EVENT_ID: &str = "ak:event:ASo6zC5lXw3GKOieKXlXJYfKoQKng4sYXtvdUAaE9WRB";
const REALM_ID: &str = "ak:realm:ATh7OWLLpUdTVYsKdp6rkClScUpjYJlF1Y3byjeyHS8J";
const COMMIT_ID: &str = "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorityEventSubmitCarrierCoverage {
    pub assertions: usize,
    pub static_cases: Vec<String>,
    pub canonical_named_suite: String,
    pub service_e2e_status: String,
}

pub fn run_authority_event_submit_carrier_conformance()
-> Result<AuthorityEventSubmitCarrierCoverage> {
    let local = load_local_fixture()?;
    ensure!(local["canonical_named_suite"] == CANONICAL_ENTRYPOINT);
    ensure!(local["execution_scope"] == "schema_and_public_sdk_roundtrip");
    ensure!(local["service_e2e_status"] == "unwired");

    let cases = local["required_static_cases"]
        .as_array()
        .ok_or_else(|| anyhow!("required_static_cases must be an array"))?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("required_static_cases contains a non-string"))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(cases.len() == 8, "static case ledger must remain closed");

    let canonical = load_artifact_json(&format!("fixtures/{CANONICAL_FIXTURE}"))?;
    assert_canonical_semantic_ledger(&canonical)?;

    let approved = approved_event_submission()?;
    let mut assertions = assert_endpoint_unions_and_approval(&approved)?;
    assertions += assert_replication_carrier(&approved)?;
    assertions += assert_direct_conversation_carriers(&approved)?;
    assertions += assert_membership_compensation_carriers(&approved)?;
    assertions += assert_dependency_problem()?;

    Ok(AuthorityEventSubmitCarrierCoverage {
        assertions,
        static_cases: cases,
        canonical_named_suite: CANONICAL_ENTRYPOINT.to_owned(),
        service_e2e_status: "unwired".to_owned(),
    })
}

fn load_local_fixture() -> Result<Value> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(LOCAL_FIXTURE);
    serde_json::from_slice(&fs::read(&path).with_context(|| format!("read {}", path.display()))?)
        .with_context(|| format!("parse {}", path.display()))
}

fn assert_canonical_semantic_ledger(fixture: &Value) -> Result<()> {
    ensure!(fixture.pointer("/runner/kind").and_then(Value::as_str) == Some("named_suite"));
    ensure!(
        fixture
            .pointer("/runner/entrypoint")
            .and_then(Value::as_str)
            == Some(CANONICAL_ENTRYPOINT)
    );
    let cases = fixture["cases"]
        .as_array()
        .ok_or_else(|| anyhow!("canonical semantic fixture has no cases"))?;
    let names = cases
        .iter()
        .filter_map(|case| case["name"].as_str())
        .collect::<Vec<_>>();
    ensure!(
        names
            == [
                "authority_forward",
                "committed_replication",
                "direct_conversation_founding",
                "founding_authoring_material_non_echo",
                "membership_compensation",
                "authority_forward_producer_device_evidence",
                "non_governance_receiver_trusts_governance_commit",
            ],
        "canonical semantic case registry drifted"
    );
    let direct = cases
        .iter()
        .find(|case| case["name"] == "direct_conversation_founding")
        .context("missing Direct founding variants")?;
    let variants = direct["variants"]
        .as_array()
        .context("missing Direct variant list")?;
    let forwards = [
        (
            "direct_forward_device_four_ordered_proofs",
            "four_consecutive_commits_without_second_finality",
        ),
        (
            "direct_forward_agent_same_method_four_originals",
            "four_consecutive_commits_without_second_finality",
        ),
        (
            "direct_forward_exact_retry",
            "same_four_commits_and_fourth_timestamp",
        ),
        (
            "direct_forward_key_reuse_changed_body",
            "duplicate_conflict_zero_writes",
        ),
        (
            "direct_forward_device_missing_dictionary",
            "schema_rejected_zero_writes",
        ),
        (
            "direct_forward_device_resolution_index_mismatch",
            "rejected_zero_writes",
        ),
        (
            "direct_forward_device_third_proof_tampered",
            "rejected_zero_writes",
        ),
        (
            "direct_forward_device_first_replayed_for_third",
            "rejected_zero_writes",
        ),
        (
            "direct_forward_device_proofs_swapped",
            "rejected_zero_writes",
        ),
        (
            "direct_forward_device_missing_fourth",
            "schema_rejected_zero_writes",
        ),
        ("direct_forward_agent_mixed_methods", "rejected_zero_writes"),
        ("direct_forward_single_commit_success", "response_rejected"),
        (
            "direct_forward_agent_resolution_dictionary",
            "schema_rejected_zero_writes",
        ),
        (
            "direct_forward_device_foreign_bundle",
            "rejected_zero_writes",
        ),
    ];
    ensure!(
        variants
            .iter()
            .filter(|v| v
                .as_str()
                .is_some_and(|name| name.starts_with("direct_forward_")))
            .count()
            == forwards.len()
    );
    for (name, expected) in forwards {
        ensure!(
            variants.iter().any(|v| v == name) && direct["expected"][name] == expected,
            "Direct forwarding rule changed: {name}"
        );
    }
    for required_variant in [
        "bounded_source_event_and_commit_stored",
        "one_item_rejected_other_item_stored",
        "self_four_ordered_events_atomic_commit",
        "peer_four_source_commits_atomic_materialization",
        "dependency_missing_closed_details",
        "self_terminal_failure_compensation",
        "peer_source_committed_compensation",
        "cross_station_forward_with_fresh_evidence_accepted",
        "human_producer_without_evidence",
        "foreign_human_producer_replica_stored",
        "local_account_producer_verified_against_local_pcr",
    ] {
        ensure!(contains_string(fixture, required_variant));
    }
    Ok(())
}

fn assert_endpoint_unions_and_approval(approved: &Value) -> Result<usize> {
    schema_valid(SELF_REQUEST, approved)?;
    assert_roundtrip::<EventAdmissionSubmission>(approved)?;
    assert_roundtrip::<SelfAuthoritySubmitRequestBody>(approved)?;
    ensure!(
        approved["approval_signatures"]
            .as_array()
            .is_some_and(|v| !v.is_empty())
    );

    let mut without_approval = approved.clone();
    without_approval
        .as_object_mut()
        .expect("submission object")
        .remove("approval_signatures");
    ensure!(without_approval["event"] == approved["event"]);
    schema_valid(SELF_REQUEST, &without_approval)?;

    let peer = json!({"submission_kind": "authority_forward", "event_submission": approved});
    schema_valid(PEER_REQUEST, &peer)?;
    assert_roundtrip::<PeerAuthoritySubmitRequestBody>(&peer)?;
    // This KAT has an Account principal method rather than a human device.
    // Carrier roundtrip is valid, but formal forwarding independently requires
    // the Agent evidence sibling; the approval signature cannot replace it.
    let missing_agent = serde_json::from_value::<PeerAuthoritySubmitRequestBody>(peer.clone())?
        .validate()
        .err()
        .ok_or_else(|| anyhow!("Account principal forward must require Agent evidence"))?;
    ensure!(missing_agent.error_code() == Some(arkret_wire::ErrorCode::SchemaViolation));
    ensure!(
        missing_agent
            .to_string()
            .contains("producer_agent_evidence")
    );

    let mut mixed = peer;
    mixed["mls_submission"] = json!({});
    schema_invalid(PEER_REQUEST, &mixed)?;
    schema_invalid(
        PEER_REQUEST,
        &json!({"submission_kind": "future_branch", "event_submission": approved}),
    )?;
    Ok(10)
}

/// A schema-valid one-item `committed_replication` request.
pub(super) fn committed_replication_request_baseline() -> Result<Value> {
    Ok(replication_request(vec![replication_item(
        approved_event_submission()?,
    )]))
}

/// A schema-valid `registered_atomic_unit` membership compensation request.
pub(super) fn registered_atomic_unit_request_baseline() -> Result<Value> {
    let fixture = load_artifact_json("fixtures/mls-roster-authority-fixture.json")?;
    let unit = fixture
        .pointer("/compensation_replica/replica")
        .context("MLS roster fixture missing compensation replica")?;
    Ok(json!({"submission_kind": "registered_atomic_unit", "unit": unit}))
}

fn assert_replication_carrier(approved: &Value) -> Result<usize> {
    let item = replication_item(approved.clone());
    let request = replication_request(vec![item.clone()]);
    schema_valid(PEER_REQUEST, &request)?;
    assert_roundtrip::<PeerAuthoritySubmitRequestBody>(&request)?;

    let hundred = replication_request((0..100).map(|_| item.clone()).collect());
    schema_valid(PEER_REQUEST, &hundred)?;
    let zero = replication_request(Vec::new());
    schema_invalid(PEER_REQUEST, &zero)?;
    let hundred_one = replication_request((0..101).map(|_| item.clone()).collect());
    schema_invalid(PEER_REQUEST, &hundred_one)?;

    let mut missing_commit = request.clone();
    missing_commit["replications"][0]
        .as_object_mut()
        .expect("replication item object")
        .remove("source_commit");
    schema_invalid(PEER_REQUEST, &missing_commit)?;

    // Outcomes are same-order rows with no index or committed_ref echo.
    let outcome = json!({
        "submission_kind": "committed_replication",
        "replication_outcomes": [{"status": "stored"}]
    });
    schema_valid(PEER_OUTCOME, &outcome)?;
    assert_roundtrip::<PeerAuthoritySubmitResponseBody>(&outcome)?;
    let parsed_request: PeerAuthoritySubmitRequestBody = serde_json::from_value(request)?;
    serde_json::from_value::<PeerAuthoritySubmitResponseBody>(outcome)?
        .validate_for_request(&parsed_request)?;
    Ok(9)
}

fn assert_direct_conversation_carriers(approved: &Value) -> Result<usize> {
    let events = direct_conversation_events(approved);
    let self_request = json!({
        "unit_kind": "direct_conversation_founding",
        "events": events
    });
    schema_valid(SELF_REQUEST, &self_request)?;
    assert_roundtrip::<SelfAuthoritySubmitHttpBody>(&self_request)?;
    let body: SelfAuthoritySubmitHttpBody = serde_json::from_value(self_request.clone())?;
    ensure!(
        body.clone().into_submission(None).is_err(),
        "Direct founding accepted a missing Idempotency-Key"
    );
    let key = arkret_wire::UuidV7::new("0199fabc-1234-7abc-8abc-1234567890ab".parse()?)?;
    let journal = body.into_submission(Some(key))?;
    ensure!(
        journal.http_idempotency_key() == Some(key)
            && serde_json::to_value(journal.http_body())? == self_request
    );
    let mut mirror = self_request.clone();
    mirror["idempotency_key"] = json!(key);
    schema_invalid(SELF_REQUEST, &mirror)?;
    ensure!(serde_json::from_value::<SelfAuthoritySubmitHttpBody>(mirror).is_err());

    let mut wrong_order = self_request.clone();
    wrong_order["events"].as_array_mut().unwrap().swap(2, 3);
    schema_invalid(SELF_REQUEST, &wrong_order)?;

    let mut echoed_evidence = self_request;
    echoed_evidence["founding_authority_evidence"] = founding_evidence();
    schema_invalid(SELF_REQUEST, &echoed_evidence)?;

    let committed_events = direct_conversation_events(approved)
        .into_iter()
        .enumerate()
        .map(|(index, submission)| {
            json!({
                "event_submission": submission,
                "source_commit": stream_commit(index as u64)
            })
        })
        .collect::<Vec<_>>();
    let peer_request = json!({
        "submission_kind": "registered_atomic_unit",
        "unit": {
            "unit_kind": "direct_conversation_founding",
            "committed_events": committed_events,
            "founding_authority_evidence": founding_evidence()
        }
    });
    schema_valid(PEER_REQUEST, &peer_request)?;
    assert_roundtrip::<PeerAuthoritySubmitRequestBody>(&peer_request)?;

    let mut missing_evidence = peer_request;
    missing_evidence["unit"]
        .as_object_mut()
        .unwrap()
        .remove("founding_authority_evidence");
    schema_invalid(PEER_REQUEST, &missing_evidence)?;
    Ok(11)
}

fn assert_membership_compensation_carriers(approved: &Value) -> Result<usize> {
    let evidence = compensation_evidence();
    let self_request = json!({
        "unit_kind": "membership_compensation",
        "event_submission": approved,
        "membership_compensation_evidence": evidence
    });
    schema_valid(SELF_REQUEST, &self_request)?;
    assert_roundtrip::<SelfAuthoritySubmitRequestBody>(&self_request)?;

    let peer_request = registered_atomic_unit_request_baseline()?;
    schema_valid(PEER_REQUEST, &peer_request)?;
    assert_roundtrip::<PeerAuthoritySubmitRequestBody>(&peer_request)?;

    for path in ["terminal_certificate", "single_use_binding"] {
        let mut missing = self_request.clone();
        missing["membership_compensation_evidence"]
            .as_object_mut()
            .unwrap()
            .remove(path);
        schema_invalid(SELF_REQUEST, &missing)?;
    }
    Ok(6)
}

fn assert_dependency_problem() -> Result<usize> {
    let problem = json!({
        "type": "https://arkret.org/problems/dependency_missing",
        "title": "Dependency missing",
        "status": 409,
        "detail": "exact founding dependency is not locally available",
        "details": {"missing_dependencies": [
            {"kind": "committed_event", "event_id": EVENT_ID},
            {"kind": "service_verification_method", "verification_method": "did:web:station.example#authority"}
        ]}
    });
    schema_valid(DEPENDENCY_PROBLEM, &problem)?;
    assert_roundtrip::<DirectConversationFoundingDependencyMissingProblem>(&problem)?;

    let mut wrong_status = problem.clone();
    wrong_status["status"] = json!(400);
    schema_invalid(DEPENDENCY_PROBLEM, &wrong_status)?;
    let mut unknown_kind = problem.clone();
    unknown_kind["details"]["missing_dependencies"][0]["kind"] = json!("opaque");
    schema_invalid(DEPENDENCY_PROBLEM, &unknown_kind)?;
    let mut too_many = problem;
    too_many["details"]["missing_dependencies"] = Value::Array(
        (0..17)
            .map(|_| json!({"kind": "committed_event", "event_id": EVENT_ID}))
            .collect(),
    );
    schema_invalid(DEPENDENCY_PROBLEM, &too_many)?;
    Ok(5)
}

fn approved_event_submission() -> Result<Value> {
    let fixture = load_artifact_json("fixtures/approval-signature-kat-fixture.json")?;
    fixture
        .pointer("/event_id_invariance/submission_with_evidence")
        .cloned()
        .ok_or_else(|| anyhow!("approval fixture lost submission_with_evidence"))
}

fn replication_request(replications: Vec<Value>) -> Value {
    json!({
        "submission_kind": "committed_replication",
        "replications": replications
    })
}

fn replication_item(submission: Value) -> Value {
    let mut submission = submission;
    submission
        .as_object_mut()
        .expect("submission object")
        .remove("approval_signatures");
    json!({
        "event_submission": submission,
        "source_commit": stream_commit(0)
    })
}

fn direct_conversation_events(approved: &Value) -> Vec<Value> {
    [
        "ak.realm.create",
        "ak.member.state",
        "ak.member.state",
        "ak.strand.create",
    ]
    .into_iter()
    .map(|kind| {
        let mut submission = approved.clone();
        submission["event"]["kind"] = json!(kind);
        // The Event envelope dispatches payload by kind, so a relabelled
        // strand.create payload would not be a valid realm create or join.
        match kind {
            "ak.realm.create" => {
                // realm-and-space.md §2.5.0: the genesis Event omits
                // realm_id and uses the realm_genesis scope.
                let event = submission["event"].as_object_mut().expect("event object");
                event.remove("realm_id");
                event.insert("scope_ref".to_owned(), json!({"kind": "realm_genesis"}));
                submission["event"]["payload"] = json!({"object": {
                    "schema": "ak.schema.realm_genesis.v1",
                    "purpose": "direct_conversation",
                    "genesis_salt": "A".repeat(43),
                    "trust_domain": "ak:trust_domain:station.example",
                    "security_class": "standard",
                    "governance_station_id": "ak:did_core:webvh:z6mkfixturestationexample",
                    "initial_join_rule": "invite",
                    "initial_history_access": "since_join",
                    "initial_discoverability": "secret",
                    "initial_encryption_backup_policy": arkret_wire::EncryptionBackupStrategy::EpochContentRoots
                }});
                // A direct_conversation genesis names exactly one critical
                // founding authority source (here the Contact round).
                submission["event"]["semantic_refs"] = json!([{
                    "id": "ak:event:AdP2S6y0Ms7yp9-GNvXZ3sVfvTEo8mtnV3G_RfApIOn0",
                    "role": "direct_conversation_contact_round",
                    "critical": true
                }]);
            }
            "ak.member.state" => {
                submission["event"]["payload"] = json!({
                    "realm_id": REALM_ID,
                    "member_actor_id": actor_id(),
                    "membership": "join"
                });
            }
            _ => {}
        }
        submission
            .as_object_mut()
            .unwrap()
            .remove("approval_signatures");
        submission
    })
    .collect()
}

fn stream_commit(position: u64) -> Value {
    json!({
        "commit_id": COMMIT_ID,
        "stream_ref": {"kind": "realm", "realm_id": REALM_ID},
        "stream_position": position,
        "previous_commit_id": if position == 0 { Value::Null } else { json!(COMMIT_ID) },
        "event_id": EVENT_ID,
        "governance_generation": "0",
        "authority_ref": EVENT_ID,
        "committed_at": "2026-09-20T00:00:00.000Z",
        "signature": {
            "verification_method": "did:web:station.example#authority",
            "created_at": "2026-09-20T00:00:00.000Z",
            // Shape only: a raw 64-byte Ed25519 signature is 86 base64url chars.
            "signature": "A".repeat(86)
        }
    })
}

fn founding_evidence() -> Value {
    json!({
        "kind": "controller_agent",
        "agent_provision_event_id": EVENT_ID,
        "controller_binding_digest": format!("sha256:{}", "3".repeat(64))
    })
}

fn compensation_evidence() -> Value {
    let admission = "0199fabc-1234-7abc-8abc-1234567890ab";
    let delegation = format!(
        "ak:membership_compensation_delegation:sha256:{}",
        "5".repeat(64)
    );
    json!({
        "delegation": {
            "delegation_id": delegation,
            "core": {
                "admission_id": admission,
                "join_event_id": EVENT_ID,
                "join_commit_id": COMMIT_ID,
                "subject_id": actor_id(),
                "executor_actor_id": actor_id(),
                "executor_service_id": "ak:did_core:web:station.example",
                "verification_method": "did:web:station.example#authority",
                "resource_realm_id": REALM_ID,
                "expires_at": "2026-09-20T00:10:00.000Z",
                "action": "ak.member.compensate.leave"
            },
            "proof": operation_signature()
        },
        "terminal_certificate": {
            "admission_id": admission,
            "delegation_id": delegation,
            "status": "join_terminal_failed",
            "certified_at": "2026-09-20T00:00:00.000Z",
            "issuer_id": "ak:did_core:web:station.example",
            "proof": operation_signature()
        },
        "single_use_binding": {
            "admission_id": admission,
            "delegation_id": delegation
        }
    })
}

fn operation_signature() -> Value {
    json!({
        "verification_method": "did:web:station.example#authority",
        "created_at": "2026-09-20T00:00:00.000Z",
        "jws": "eyJhbGciOiJFZDI1NTE5In0..c2ln"
    })
}

fn actor_id() -> Value {
    json!({
        "kind": "account",
        "account_id": {
            "principal_id": "ak:did_core:webvh:z6mkfixture",
            "station_id": "ak:did_core:webvh:z6mkfixturestationexample"
        }
    })
}

fn assert_roundtrip<T>(value: &Value) -> Result<()>
where
    T: DeserializeOwned + serde::Serialize,
{
    let parsed: T = serde_json::from_value(value.clone())?;
    ensure!(
        serde_json::to_value(parsed)? == *value,
        "SDK roundtrip drifted"
    );
    Ok(())
}

fn contains_string(value: &Value, needle: &str) -> bool {
    match value {
        Value::String(value) => value == needle,
        Value::Array(values) => values.iter().any(|value| contains_string(value, needle)),
        Value::Object(values) => values.values().any(|value| contains_string(value, needle)),
        _ => false,
    }
}
