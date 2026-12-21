//! Explicit audit of `runner.kind = named_suite` fixtures.
//!
//! Loading a fixture is not execution. Only entrypoints in `RUNNERS` count as
//! wired here, and case-oriented runners must return one assertion-bearing
//! result per fixture case. The report intentionally retains every unwired
//! entrypoint so migration work cannot be hidden by a green fixture parser.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use anyhow::{Result, anyhow, ensure};
use cotest_suite_evidence::{CaseRef, DecisionPointGap, audit_decision_points};
use serde_json::Value;

use super::release_blocking_event_behavior::RELEASE_BLOCKING_EVENT_BEHAVIOR_ENTRYPOINT;
use super::test_material_rejection::run_test_material_rejection_suite;
use super::{
    ACCOUNT_DATA_CAS_CONVERGENCE_ENTRYPOINT, ACTOR_PRIVATE_EVENTS_SUBMIT_ENTRYPOINT,
    AEAD_NONCE_REPLAY_ENTRYPOINT, AGENT_MLS_KEYPACKAGE_AUTHORIZATION_ENTRYPOINT,
    BLOB_STREAM_AEAD_ENTRYPOINT, CALL_CURRENT_ENTRYPOINT, CALL_MEDIA_LIFECYCLE_ENTRYPOINT,
    CALL_STATE_CORE_ENTRYPOINT, CAPABILITY_LINEAGE_LIFETIME_ENTRYPOINT,
    CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT, CONTENT_BACKUP_SOURCE_ENTRYPOINT,
    CONTENT_HISTORY_ENTRYPOINT, CRYPTO_HPKE_ENTRYPOINT, CURSOR_NEGATIVE_ENTRYPOINT,
    CorpusExecutionResult, DETACHED_OBJECT_SIGNATURE_ENTRYPOINT,
    FINAL_CONFORMANCE_CLOSURE_ENTRYPOINT, KEY_BACKUP_HARDENING_ENTRYPOINT,
    KEYPACKAGE_LIFECYCLE_ENTRYPOINT, KEYPACKAGE_RECIPIENT_CLAIM_READ_ENTRYPOINT,
    KEYPACKAGE_WRITE_TRANSCRIPTS_ENTRYPOINT, MEDIA_BINDING_ENTRYPOINT,
    MLS_CROSS_STATION_WELCOME_REPLICATION_ENTRYPOINT, MLS_GOVERNANCE_BINDING_ENTRYPOINT,
    NOTIFICATION_INBOX_ENTRYPOINT, OBJECT_IDENTITY_COLLISION_ENTRYPOINT, PCR_GENESIS_ENTRYPOINT,
    PRODUCER_IDENTITY_ENTRYPOINT, PROTOCOL_TIME_TOLERANCE_ENTRYPOINT, PROTOCOL_VERSION_ENTRYPOINT,
    PUSH_RULE_CORE_ENTRYPOINT, REALM_JOIN_CANDIDATE_ENTRYPOINT,
    RELATION_STRUCTURAL_REALM_ENTRYPOINT, SDK_PRECHECK_ENTRYPOINT, STRAND_WATCH_CURRENT_ENTRYPOINT,
    STRING_PROFILE_ENTRYPOINT, SuiteExecutionResult, TEST_MATERIAL_REJECTION_ENTRYPOINT,
    run_account_data_cas_convergence_suite, run_account_status_issuer_ledger_vector,
    run_actor_private_events_submit_suite, run_aead_nonce_replay_suite,
    run_agent_membership_cascade_suite, run_agent_mls_keypackage_authorization_suite,
    run_agent_participation_suite, run_applet_registration_epoch_kat_suite,
    run_auth_session_proof_suite, run_authority_commit_suite, run_blob_stream_aead_suite,
    run_call_current_suite, run_call_media_lifecycle_suite, run_call_state_core_suite,
    run_capability_lineage_lifetime_suite, run_capability_relinquish_authoring_suite,
    run_content_backup_source_suite, run_content_history_fixture_suite, run_crypto_hpke_suite,
    run_cursor_negative_suite, run_detached_object_signature_suite, run_encoding_fixture_suite,
    run_event_envelope_fixture_suite, run_fanout_route_miss_suite,
    run_file_transfer_stream_aead_fixture_suite, run_final_conformance_closure_suite,
    run_invite_new_source_quota_suite, run_key_backup_hardening_suite,
    run_keypackage_lifecycle_suite, run_keypackage_recipient_claim_read_suite,
    run_keypackage_write_transcripts_suite, run_media_binding_suite,
    run_mimi_admission_guards_suite, run_mimi_room_binding_migration_suite,
    run_mls_creator_bootstrap_recovery_suite, run_mls_cross_station_welcome_replication_suite,
    run_mls_governance_binding_suite, run_notification_inbox_suite,
    run_object_identity_collision_suite, run_pcr_genesis_fixture_suite, run_privacy_security_suite,
    run_producer_identity_suite, run_protocol_time_tolerance_suite, run_protocol_version_suite,
    run_push_rule_core_suite, run_realm_join_candidate_suite, run_redaction_suite,
    run_relation_structural_realm_suite, run_sdk_precheck_suite,
    run_security_transaction_resilience_joint_gate, run_session_grant_issuer_ledger_suite,
    run_signal_sequence_high_water_suite, run_strand_watch_current_suite, run_string_profile_suite,
    run_visibility_policy_suite, run_websocket_binding_suite, spec_artifacts_root,
};

const ACCOUNT_STATUS_ENTRYPOINT: &str = "ak.suite.account_status.issuer_ledger.v1";
pub const SYNC_CLIENT_ENTRYPOINT: &str = "ak.suite.sync.client_account_stream.v1";

/// Sync's canonical cases live in four semantic sections rather than cases[].
/// Partial native execution is visible evidence, never a complete-suite claim.
pub fn missing_sync_production_cases(
    execution: &SuiteExecutionResult,
    fixture: &Value,
) -> Result<Vec<String>> {
    ensure!(
        execution.entrypoint == SYNC_CLIENT_ENTRYPOINT
            && execution.fixture == "client-sync-fixture.json"
            && fixture
                .pointer("/runner/entrypoint")
                .and_then(Value::as_str)
                == Some(SYNC_CLIENT_ENTRYPOINT),
        "Sync execution does not name its canonical suite and fixture"
    );
    let mut cases = Vec::new();
    for section in [
        "stream_tails",
        "checkpoint_ordering",
        "reconnect",
        "delivery_cancellation",
    ] {
        cases.extend_from_slice(
            fixture
                .get(section)
                .and_then(Value::as_array)
                .filter(|cases| !cases.is_empty())
                .ok_or_else(|| anyhow!("Sync fixture has no {section} cases"))?,
        );
    }
    execution.missing_against_cases(&cases)
}

/// Exact acknowledged gap ledger. This is deliberately closed: adding or
/// renaming a canonical named suite cannot remain invisible merely because the
/// total number of unwired suites happened to stay constant.
// Content-key KATs run in arkret-mls; complete authorized-checkpoint
// remains owned by 0805. Terminal live scenarios execute below.
const KNOWN_UNWIRED_ENTRYPOINTS: [&str; 0] = [];

#[derive(Clone, Copy)]
enum Runner {
    Contract(&'static [(&'static str, &'static [&'static str])]),
    Cases(fn() -> Result<SuiteExecutionResult>),
    ProductionCorpus(fn() -> Result<CorpusExecutionResult>),
    // Each returned case has completed production-consumer review. A partial
    // result credits only those cases and retains every absent obligation.
    ProductionCases {
        run: fn() -> Result<SuiteExecutionResult>,
        reviewed_cases: &'static [&'static [&'static str]],
        pointers: &'static [&'static str],
    },
    CasesAt {
        run: fn() -> Result<SuiteExecutionResult>,
        pointer: &'static str,
    },
    CasesAcross {
        run: fn() -> Result<SuiteExecutionResult>,
        pointers: &'static [&'static str],
    },
    EvidenceMapped(fn() -> Result<()>),
}

#[derive(Debug)]
enum RunnerExecution {
    Cases(SuiteExecutionResult),
    Corpus(CorpusExecutionResult),
    Diagnostic,
}

// These cases exercise the production SDK decoder and exact pair matcher.
// They do not prove managed Device HTTP/PG operation admission.
const REVIEWED_APPLET_DEVICE_SCOPE_CASES: [&str; 15] = [
    "a_read",
    "b_write",
    "no_cross_pair",
    "all_actions_required",
    "grant_does_not_cover_third_realm",
    "empty",
    "ordinary_strings",
    "duplicate_scope",
    "unsorted_scopes",
    "unknown_action",
    "wildcard_action",
    "empty_actions",
    "duplicate_actions",
    "unsorted_actions",
    "sidecar",
];

const AGENT_EVIDENCE: &str = "ak.suite.agent.authority_evidence.v1";
const AGENT_SECTIONS: &[&str] = &["/birth_anchor_cases", "/cases", "/negative_cases"];

fn agent_evidence_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(AGENT_EVIDENCE, "agent-authority-evidence-fixture.json")
}

const EVENT_ACCEPTANCE: &str = "ak.suite.event.atomic_acceptance.v1";
const EVENT_SECTIONS: &[&str] = &[
    "/event_cases",
    "/discussion_writes/cases",
    "/read_cursor_merge",
];

fn event_acceptance_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(EVENT_ACCEPTANCE, "event-acceptance-fixture.json")
}

const MANAGED_ACTOR_AUTHORITY: &str = "ak.suite.applet.managed_actor_authority.v1";

fn managed_actor_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(MANAGED_ACTOR_AUTHORITY, "applet-managed-actor-fixture.json")
}

const REVOKE_SAGA: &str = "ak.suite.applet.revoke_saga.v1";

fn revoke_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(REVOKE_SAGA, "applet-revoke-saga-fixture.json")
}

const LIGHTWEIGHT_GHOST: &str = "ak.suite.bridge.lightweight_ghost.v1";

fn lightweight_ghost_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(LIGHTWEIGHT_GHOST, "bridge-lightweight-ghost-fixture.json")
}

const BLOB_QUOTA: &str = "ak.suite.media.blob_ttl_and_quota.v1";

fn blob_quota_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(BLOB_QUOTA, "blob-ttl-quota-fixture.json")
}

const DIRECT_STRUCTURE: &str = "ak.suite.direct_conversation.chat_topic_structure.v1";

fn direct_structure_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(
        DIRECT_STRUCTURE,
        "direct-conversation-structure-fixture.json",
    )
}

const DIRECT_SIGNAL: &str = "ak.suite.direct_conversation.signal_admission.v1";

fn direct_signal_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(
        DIRECT_SIGNAL,
        "direct-conversation-signal-admission-fixture.json",
    )
}

const ATOMIC_UNITS: &str = "ak.suite.state.registered_atomic_units.v1";
const APPLET_MANAGEMENT: &str = "ak.suite.applet.management_source.v1";

// The reference model supplies contract observations only. Registering this as
// Runner::Cases keeps it out of production and live decision-point credit.
fn applet_management_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(APPLET_MANAGEMENT, "applet-management-source-fixture.json")
}

fn atomic_units_contract() -> Result<SuiteExecutionResult> {
    run_reference_contract(ATOMIC_UNITS, "registered-atomic-units-fixture.json")
}

fn run_reference_contract(
    entrypoint: &'static str,
    file: &'static str,
) -> Result<SuiteExecutionResult> {
    run_contract_at(entrypoint, file, None)
}

fn run_contract_at(
    entrypoint: &'static str,
    file: &'static str,
    sections: Option<&[&str]>,
) -> Result<SuiteExecutionResult> {
    let artifacts = spec_artifacts_root();
    let spec = artifacts
        .ancestors()
        .nth(3)
        .ok_or_else(|| anyhow!("missing spec checkout"))?;
    let python = std::env::var_os("COTEST_PYTHON_BIN").unwrap_or_else(|| "python".into());
    let manifest: Value = serde_json::from_slice(&fs::read(
        spec.join("tools/data/release-tool-manifest.json"),
    )?)?;
    let checker = manifest["fixture_checkers"][file]
        .as_str()
        .ok_or_else(|| anyhow!("{file}: missing reference checker"))?;
    let path = checker
        .strip_suffix(".py")
        .filter(|path| {
            path.starts_with("tools/")
                && path.split('/').all(|part| {
                    !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
        })
        .ok_or_else(|| anyhow!("{file}: invalid checker module"))?;
    let module = if sections.is_some() {
        "tools.checks.check_fixture_cases".to_owned()
    } else {
        path.replace('/', ".")
    };
    let output = std::process::Command::new(python)
        .args(["-B", "-m", &module, "--case-results"])
        .args(sections.map(|_| file))
        .current_dir(spec)
        .output()?;
    ensure!(
        output.status.success(),
        "{file} contract: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let cases: Vec<super::CaseExecutionResult> = serde_json::from_slice(&output.stdout)?;
    use cotest_suite_evidence::ledger::{ExecutionLedger, Layer, Obligation};
    let mut ledger = ExecutionLedger::default();
    let fixture = super::load_fixture_value(file)?;
    ensure!(
        fixture["runner"]["entrypoint"] == entrypoint,
        "{file}: wrong entrypoint"
    );
    let identity = |id: &str| Obligation {
        case: CaseRef {
            fixture_ref: format!("fixtures/{file}"),
            case_id: id.to_owned(),
        },
        layer: Layer::InTreeContract,
        implementation: "arkret".to_owned(),
    };
    let sections: &[&str] = sections.unwrap_or(match entrypoint {
        AGENT_EVIDENCE => AGENT_SECTIONS,
        EVENT_ACCEPTANCE => EVENT_SECTIONS,
        _ => &["/cases"],
    });
    for row in case_sections(&fixture, sections)? {
        let id = row["case_id"]
            .as_str()
            .ok_or_else(|| anyhow!("{file}: missing case_id"))?;
        ledger.declare(identity(id), true)?;
    }
    for result in &cases {
        ledger.record(&identity(&result.case_id), result.assertions, true)?;
    }
    ledger.assert_complete()?;
    Ok(SuiteExecutionResult {
        entrypoint,
        fixture: file,
        cases,
    })
}

const RUNNERS: &[(&str, Runner)] = &[
    ("ak.suite.account.private_state.v1", Runner::Contract(&[("private-client-state-fixture.json", &["/cases"])])),
    ("ak.suite.authority_commit_projection.result_consumption_roles.v1", Runner::Contract(&[("governance-result-consumption-roles-fixture.json", &["/cases", "/own_membership_cases", "/snapshot_cases", "/terminal_custody_cases"])])),
    ("ak.suite.blob.content_key.v1", Runner::Contract(&[("blob-content-key-fixture.json", &["/cases", "/descriptor_cases", "/kats", "/salt_cases"])])),
    ("ak.suite.call.force_mute_v1_boundary.v1", Runner::Contract(&[("call-force-mute-v1-boundary-fixture.json", &["/cases"])])),
    ("ak.suite.current.cas_failure_read_boundary.v1", Runner::Contract(&[("current-cas-failure-read-boundary-fixture.json", &["/cases"])])),
    ("ak.suite.direct_conversation.admission_producers.v1", Runner::Contract(&[("direct-conversation-admission-fixture.json", &["/rules"]), ("direct-conversation-runtime-endpoint-repair-fixture.json", &["/owned_agent_runtime_repair/cases"])])),
    ("ak.suite.encoding.content_bound_event_id.v1", Runner::Contract(&[("content-bound-event-id-fixture.json", &["/cases"])])),
    ("ak.suite.identity.independent_admission.v1", Runner::Contract(&[("independent-admission-fixture.json", &["/control_finality_cases", "/semantic_cases"])])),
    ("ak.suite.media.backend_execution.v1", Runner::Contract(&[("media-backend-execution-fixture.json", &["/cases"])])),
    ("ak.suite.message.forwarded_content_block.v1", Runner::Contract(&[("message-forwarded-content-fixture.json", &["/cases"])])),
    ("ak.suite.message.poll_reducer.v1", Runner::Contract(&[("message-poll-reducer-fixture.json", &["/cases"])])),
    ("ak.suite.mls.roster_authority.v1", Runner::Contract(&[("mls-roster-authority-fixture.json", &["/cases", "/invite_transaction_cases", "/schema_validation_cases"])])),
    ("ak.suite.mls.roster_client_roles.v1", Runner::Contract(&[("mls-roster-client-roles-fixture.json", &["/cases", "/historical_cut_vectors", "/schema_validation_cases"])])),
    ("ak.suite.mls.welcome_recipient_delivery_queue.v1", Runner::Contract(&[("mls-welcome-recipient-delivery-queue-fixture.json", &["/cases"])])),
    ("ak.suite.peer.event_submit.semantic_union.v1", Runner::Contract(&[("peer-event-submit-semantic-union-fixture.json", &["/cases"])])),
    ("ak.suite.protocol.edge_cases.v1", Runner::Contract(&[("protocol-edge-cases-fixture.json", &["/cases"])])),
    ("ak.suite.reaction.authority_order.v1", Runner::Contract(&[("reaction-authority-order-fixture.json", &["/cases"])])),
    ("ak.suite.realm_actor.content_backup.v1", Runner::Contract(&[("realm-actor-content-backup-fixture.json", &["/decision_cases", "/schema_validation_cases"])])),
    ("ak.suite.realm_actor.contract.v1", Runner::Contract(&[("realm-actor-signature-kat-fixture.json", &["/cases"])])),
    ("ak.suite.signer_key.historical_commit_coordinate.v1", Runner::Contract(&[("signer-key-historical-coordinate-fixture.json", &["/execution_cases"])])),
    ("ak.suite.space.rank_rebalance.v1", Runner::Contract(&[("space-rank-rebalance-fixture.json", &["/cases"])])),
    (AGENT_EVIDENCE, Runner::CasesAcross { run: agent_evidence_contract, pointers: AGENT_SECTIONS }),
    (EVENT_ACCEPTANCE, Runner::CasesAcross { run: event_acceptance_contract, pointers: EVENT_SECTIONS }),
    (APPLET_MANAGEMENT, Runner::Cases(applet_management_contract)),
    (MANAGED_ACTOR_AUTHORITY, Runner::Cases(managed_actor_contract)),
    (REVOKE_SAGA, Runner::Cases(revoke_contract)),
    (LIGHTWEIGHT_GHOST, Runner::Cases(lightweight_ghost_contract)),
    (BLOB_QUOTA, Runner::Cases(blob_quota_contract)),
    (DIRECT_STRUCTURE, Runner::Cases(direct_structure_contract)),
    (DIRECT_SIGNAL, Runner::Cases(direct_signal_contract)),
    (ATOMIC_UNITS, Runner::Cases(atomic_units_contract)),
    (
        super::APPROVAL_SIGNATURE_ENTRYPOINT,
        Runner::ProductionCases {
            run: super::run_approval_signature_production_suite,
            reviewed_cases: &[&super::approval_signature_production::REVIEWED_CASES],
            pointers: &["/vectors", "/negative_cases"],
        },
    ),
    (
        super::RFC9420_KAT_ENTRYPOINT,
        Runner::ProductionCorpus(super::run_rfc9420_kat_suite),
    ),
    (
        "ak.suite.realm_invite_link.proofs.v1",
        Runner::Cases(super::run_realm_invite_link_proof_suite),
    ),
    (
        super::PROTOCOL_SIMPLIFICATION_ENTRYPOINT,
        Runner::CasesAt {
            run: super::run_protocol_simplification_shape_suite,
            pointer: "/schema_validation_cases",
        },
    ),
    (
        super::SDK_EVENT_TYPE_AXES_ENTRYPOINT,
        Runner::Cases(super::run_sdk_event_type_axes_suite),
    ),
    (
        super::APPLET_DEVICE_SCOPES_ENTRYPOINT,
        Runner::ProductionCases {
            run: super::run_applet_device_scopes_suite,
            reviewed_cases: &[&REVIEWED_APPLET_DEVICE_SCOPE_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        super::TERMINAL_REPLICATION_AUTHORITY_ENTRYPOINT,
        Runner::ProductionCases {
            run: super::run_terminal_replication_authority_suite,
            reviewed_cases: &[&super::TERMINAL_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        super::federation_idempotency_production::ENTRYPOINT,
        Runner::ProductionCases {
            run: super::federation_idempotency_production::run_federation_idempotency_production_suite,
            reviewed_cases: &[&super::federation_idempotency_production::REVIEWED_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        "ak.suite.agent.vectors.v1",
        Runner::ProductionCases {
            run: super::run_agent_vectors_production_suite,
            reviewed_cases: super::agent_vectors_production::REVIEWED_CASE_GROUPS,
            pointers: &[
                "/schema_validation_cases",
                "/cases",
                "/session_content_authority_contract/cases",
            ],
        },
    ),
    (
        super::MANAGED_GOVERNANCE_ENTRYPOINT,
        Runner::EvidenceMapped(super::run_managed_governance_suite),
    ),
    (
        "ak.suite.pin.admission_and_scope.v1",
        Runner::Cases(super::coland_components::pin_admission::run_pin_admission_suite),
    ),
    (
        "ak.suite.mimi.admission_guards.v1",
        Runner::Cases(run_mimi_admission_guards_suite),
    ),
    (
        "ak.suite.mimi.room_binding_migration.v1",
        Runner::Cases(run_mimi_room_binding_migration_suite),
    ),
    (
        super::authority_forward_mls_material::ENTRYPOINT,
        Runner::ProductionCases {
            run: super::run_authority_forward_mls_material_suite,
            reviewed_cases: &[&super::authority_forward_mls_material::REVIEWED_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        KEYPACKAGE_RECIPIENT_CLAIM_READ_ENTRYPOINT,
        Runner::Cases(run_keypackage_recipient_claim_read_suite),
    ),
    (
        MLS_CROSS_STATION_WELCOME_REPLICATION_ENTRYPOINT,
        Runner::Cases(run_mls_cross_station_welcome_replication_suite),
    ),
    (
        ACCOUNT_DATA_CAS_CONVERGENCE_ENTRYPOINT,
        Runner::Cases(run_account_data_cas_convergence_suite),
    ),
    (
        ACTOR_PRIVATE_EVENTS_SUBMIT_ENTRYPOINT,
        Runner::Cases(run_actor_private_events_submit_suite),
    ),
    (
        "ak.suite.agent.membership_cascade.v1",
        Runner::EvidenceMapped(run_agent_membership_cascade_suite),
    ),
    (
        AGENT_MLS_KEYPACKAGE_AUTHORIZATION_ENTRYPOINT,
        Runner::Cases(run_agent_mls_keypackage_authorization_suite),
    ),
    (
        "ak.suite.applet.registration_epoch.v1",
        Runner::EvidenceMapped(run_applet_registration_epoch_kat_suite),
    ),
    (
        "ak.suite.auth.session_grant_issuer_record.v1",
        Runner::EvidenceMapped(run_session_grant_issuer_ledger_suite),
    ),
    (
        "ak.suite.authority_commit.v1",
        Runner::EvidenceMapped(run_authority_commit_suite),
    ),
    (
        "ak.suite.binding.websocket.v1",
        Runner::EvidenceMapped(run_websocket_binding_suite),
    ),
    (
        BLOB_STREAM_AEAD_ENTRYPOINT,
        Runner::Cases(run_blob_stream_aead_suite),
    ),
    (
        CONTENT_BACKUP_SOURCE_ENTRYPOINT,
        Runner::Cases(run_content_backup_source_suite),
    ),
    (
        CALL_CURRENT_ENTRYPOINT,
        Runner::Cases(run_call_current_suite),
    ),
    (
        CALL_STATE_CORE_ENTRYPOINT,
        Runner::Cases(run_call_state_core_suite),
    ),
    (
        CALL_MEDIA_LIFECYCLE_ENTRYPOINT,
        Runner::Cases(run_call_media_lifecycle_suite),
    ),
    (
        CAPABILITY_RELINQUISH_AUTHORING_ENTRYPOINT,
        Runner::Cases(run_capability_relinquish_authoring_suite),
    ),
    (
        AEAD_NONCE_REPLAY_ENTRYPOINT,
        Runner::Cases(run_aead_nonce_replay_suite),
    ),
    (
        "ak.suite.crypto.signature.v1",
        Runner::EvidenceMapped(run_event_envelope_fixture_suite),
    ),
    (
        CRYPTO_HPKE_ENTRYPOINT,
        Runner::CasesAcross {
            run: run_crypto_hpke_suite,
            pointers: &["/vectors", "/negative_cases"],
        },
    ),
    (
        "ak.suite.encoding.core.v1",
        Runner::EvidenceMapped(run_encoding_fixture_suite),
    ),
    (
        "ak.suite.fanout.route_miss.v1",
        Runner::EvidenceMapped(run_fanout_route_miss_suite),
    ),
    (
        "ak.suite.file_transfer.stream_aead.v1",
        Runner::EvidenceMapped(run_file_transfer_stream_aead_fixture_suite),
    ),
    (
        "ak.suite.read_receipt.scope_policy.v1",
        Runner::EvidenceMapped(super::run_read_receipt_policy_fixture_suite),
    ),
    (
        "ak.suite.invite.new_source_quota.v1",
        Runner::EvidenceMapped(run_invite_new_source_quota_suite),
    ),
    (
        "ak.suite.mls.creator_bootstrap_recovery.v1",
        Runner::EvidenceMapped(run_mls_creator_bootstrap_recovery_suite),
    ),
    (
        MLS_GOVERNANCE_BINDING_ENTRYPOINT,
        Runner::Cases(run_mls_governance_binding_suite),
    ),
    (
        "ak.suite.security_transaction.resilience.v1",
        Runner::EvidenceMapped(run_security_transaction_resilience_joint_gate),
    ),
    (
        "ak.suite.signal.sequence_high_water.v1",
        Runner::EvidenceMapped(run_signal_sequence_high_water_suite),
    ),
    (
        ACCOUNT_STATUS_ENTRYPOINT,
        Runner::EvidenceMapped(run_account_status_issuer_ledger_vector),
    ),
    (
        RELEASE_BLOCKING_EVENT_BEHAVIOR_ENTRYPOINT,
        Runner::EvidenceMapped(super::run_release_blocking_event_behavior_suite),
    ),
    (
        CURSOR_NEGATIVE_ENTRYPOINT,
        Runner::CasesAt {
            run: run_cursor_negative_suite,
            pointer: "/vectors/@case_id=vectors_ak_vector_encoding_reject_invalid_cursor_core_v1/cases",
        },
    ),
    (
        DETACHED_OBJECT_SIGNATURE_ENTRYPOINT,
        Runner::Cases(run_detached_object_signature_suite),
    ),
    (
        KEYPACKAGE_LIFECYCLE_ENTRYPOINT,
        Runner::Cases(run_keypackage_lifecycle_suite),
    ),
    (
        KEYPACKAGE_WRITE_TRANSCRIPTS_ENTRYPOINT,
        Runner::Cases(run_keypackage_write_transcripts_suite),
    ),
    (
        KEY_BACKUP_HARDENING_ENTRYPOINT,
        Runner::Cases(run_key_backup_hardening_suite),
    ),
    (
        MEDIA_BINDING_ENTRYPOINT,
        Runner::Cases(run_media_binding_suite),
    ),
    (
        PROTOCOL_TIME_TOLERANCE_ENTRYPOINT,
        Runner::Cases(run_protocol_time_tolerance_suite),
    ),
    (
        NOTIFICATION_INBOX_ENTRYPOINT,
        Runner::Cases(run_notification_inbox_suite),
    ),
    (
        OBJECT_IDENTITY_COLLISION_ENTRYPOINT,
        Runner::Cases(run_object_identity_collision_suite),
    ),
    (
        PRODUCER_IDENTITY_ENTRYPOINT,
        Runner::Cases(run_producer_identity_suite),
    ),
    (
        PROTOCOL_VERSION_ENTRYPOINT,
        Runner::Cases(run_protocol_version_suite),
    ),
    (
        PUSH_RULE_CORE_ENTRYPOINT,
        Runner::Cases(run_push_rule_core_suite),
    ),
    (
        RELATION_STRUCTURAL_REALM_ENTRYPOINT,
        Runner::Cases(run_relation_structural_realm_suite),
    ),
    (
        REALM_JOIN_CANDIDATE_ENTRYPOINT,
        Runner::CasesAcross {
            run: run_realm_join_candidate_suite,
            pointers: &[
                "/rejected_additional_members",
                "/rejected_locator_arrays",
                "/authority_assertion_cases",
                "/authority_chain_cases",
            ],
        },
    ),
    (
        SDK_PRECHECK_ENTRYPOINT,
        Runner::ProductionCases {
            run: run_sdk_precheck_suite,
            reviewed_cases: &[super::sdk_precheck::REVIEWED_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        "ak.suite.sidecar.access.v1",
        Runner::CasesAcross {run:super::sidecar_vectors::run_access,pointers:&["/cases"]},
    ),
    (
        STRAND_WATCH_CURRENT_ENTRYPOINT,
        Runner::CasesAcross {
            run: run_strand_watch_current_suite,
            pointers: &[
                "/cases",
                "/schema_validation_cases",
                "/cross_station_cases",
                "/submit_cas_cases",
            ],
        },
    ),
    (
        STRING_PROFILE_ENTRYPOINT,
        Runner::CasesAt {
            run: run_string_profile_suite,
            pointer: "/vectors",
        },
    ),
    (
        TEST_MATERIAL_REJECTION_ENTRYPOINT,
        Runner::ProductionCases {
            run: run_test_material_rejection_suite,
            reviewed_cases: &[cotest_test_material_runner::EXECUTED_CASES],
            pointers: &["/cases"],
        },
    ),
    (
        "ak.suite.agent.participation.v1",
        Runner::Cases(run_agent_participation_suite),
    ),
    (
        "ak.suite.auth.session_proof.v1",
        Runner::Cases(run_auth_session_proof_suite),
    ),
    (
        CAPABILITY_LINEAGE_LIFETIME_ENTRYPOINT,
        Runner::Cases(run_capability_lineage_lifetime_suite),
    ),
    (
        FINAL_CONFORMANCE_CLOSURE_ENTRYPOINT,
        Runner::Cases(run_final_conformance_closure_suite),
    ),
    (
        CONTENT_HISTORY_ENTRYPOINT,
        Runner::EvidenceMapped(run_content_history_fixture_suite),
    ),
    (
        "ak.suite.events.redaction.v1",
        Runner::Cases(run_redaction_suite),
    ),
    (
        PCR_GENESIS_ENTRYPOINT,
        Runner::EvidenceMapped(run_pcr_genesis_fixture_suite),
    ),
    (
        "ak.suite.privacy.security.v1",
        Runner::Cases(run_privacy_security_suite),
    ),
    (
        "ak.suite.visibility.policy.v1",
        Runner::Cases(run_visibility_policy_suite),
    ),
];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NamedSuiteAuditReport {
    pub fixture_count: usize,
    pub executed_entrypoints: Vec<String>,
    pub production_executions: Vec<SuiteExecutionResult>,
    pub production_corpus_executions: Vec<CorpusExecutionResult>,
    pub unwired_entrypoints: Vec<String>,
    pub orphaned_entrypoints: Vec<String>,
    pub deferred_client_entrypoints: Vec<String>,
    pub unproved_entrypoints: Vec<String>,
    pub failed_executions: Vec<(String, String, String)>,
    pub decision_point_gaps: Vec<DecisionPointGap>,
    pub missing_production_cases: Vec<CaseRef>,
}

impl NamedSuiteAuditReport {
    /// A diagnostic audit may finish while evidence is missing. A full claim may not.
    pub fn assert_complete(&self) -> Result<()> {
        ensure!(
            self.orphaned_entrypoints.is_empty(),
            "registered named suites have no canonical fixture: {:?}",
            self.orphaned_entrypoints
        );
        ensure!(
            self.missing_production_cases.is_empty(),
            "production cases were not executed: {:?}",
            self.missing_production_cases
        );
        ensure!(
            self.failed_executions.is_empty(),
            "named-suite executions failed: {:?}",
            self.failed_executions
        );
        ensure!(
            self.unwired_entrypoints.is_empty(),
            "unwired named suites: {:?}",
            self.unwired_entrypoints
        );
        ensure!(
            self.deferred_client_entrypoints.is_empty(),
            "client evidence is deferred: {:?}",
            self.deferred_client_entrypoints
        );
        ensure!(
            self.unproved_entrypoints.is_empty(),
            "production consumption is unproved: {:?}",
            self.unproved_entrypoints
        );
        ensure!(
            self.decision_point_gaps.is_empty(),
            "SDK decision-point execution gaps: {:?}",
            self.decision_point_gaps
        );
        Ok(())
    }
}

/// Execute the SDK/server registry. Native callers supply explicit client runners.
pub fn run_named_suite_audit() -> Result<NamedSuiteAuditReport> {
    run_named_suite_audit_with_clients(&[])
}

pub type ClientNamedSuiteRunner = (&'static str, fn() -> Result<SuiteExecutionResult>);

/// Execute one reviewed producer through the same registration used by the
/// aggregate audit. Scoped execution never certifies the remaining inventory.
pub fn run_registered_production_suite(entrypoint: &str) -> Result<Vec<SuiteExecutionResult>> {
    execute_registered_production_suite(entrypoint, true)
}

/// Collect reviewed partial evidence without certifying a complete suite.
/// The strict caller and aggregate audit retain all absent canonical cases.
pub fn inspect_registered_production_suite(entrypoint: &str) -> Result<Vec<SuiteExecutionResult>> {
    execute_registered_production_suite(entrypoint, false)
}

fn execute_registered_production_suite(
    entrypoint: &str,
    require_complete: bool,
) -> Result<Vec<SuiteExecutionResult>> {
    let runner = RUNNERS
        .iter()
        .find(|(name, _)| *name == entrypoint)
        .map(|(_, runner)| *runner)
        .ok_or_else(|| anyhow!("unregistered production suite {entrypoint}"))?;
    let Runner::ProductionCases { pointers, .. } = runner else {
        return Err(anyhow!("{entrypoint} has no reviewed production executor"));
    };
    let (_, inventory) = load_named_fixture_inventory()?;
    let fixtures = inventory
        .get(entrypoint)
        .ok_or_else(|| anyhow!("{entrypoint} has no canonical fixture"))?;
    fixtures
        .iter()
        .map(|(file_name, fixture)| {
            let RunnerExecution::Cases(execution) = execute_runner(entrypoint, runner, fixture)?
            else {
                return Err(anyhow!("{entrypoint} produced no case results"));
            };
            ensure!(
                execution.fixture == file_name.as_str(),
                "registered execution names another canonical fixture"
            );
            if require_complete {
                execution.assert_complete_against_cases(&case_sections(fixture, pointers)?)?;
            }
            Ok(execution)
        })
        .collect()
}

/// Execute a reviewed checksum-pinned corpus through the aggregate registry.
/// Its file/index obligations remain distinct from named fixture case IDs.
pub fn run_registered_production_corpus(entrypoint: &str) -> Result<Vec<CorpusExecutionResult>> {
    let runner = RUNNERS
        .iter()
        .find(|(name, _)| *name == entrypoint)
        .map(|(_, runner)| *runner)
        .ok_or_else(|| anyhow!("unregistered corpus suite {entrypoint}"))?;
    ensure!(
        matches!(runner, Runner::ProductionCorpus(_)),
        "{entrypoint} has no reviewed corpus executor"
    );
    let (_, inventory) = load_named_fixture_inventory()?;
    inventory
        .get(entrypoint)
        .ok_or_else(|| anyhow!("{entrypoint} has no canonical fixture"))?
        .iter()
        .map(|(file_name, fixture)| {
            let RunnerExecution::Corpus(execution) = execute_runner(entrypoint, runner, fixture)?
            else {
                return Err(anyhow!("{entrypoint} produced no corpus result"));
            };
            ensure!(
                execution.fixture == *file_name,
                "corpus executor names another fixture"
            );
            Ok(execution)
        })
        .collect()
}

pub fn run_named_suite_audit_with_clients(
    client_runners: &[ClientNamedSuiteRunner],
) -> Result<NamedSuiteAuditReport> {
    let report = inspect_named_suite_execution_with_clients(client_runners)?;
    report.assert_complete()?;
    Ok(report)
}

const CLIENT_ENTRYPOINTS: [&str; 4] = [
    "ak.suite.account.blocklist_projection.v1",
    "ak.suite.webrtc.media_plaintext_downgrade.v1",
    "ak.suite.consent.cache_invalidation.v1",
    SYNC_CLIENT_ENTRYPOINT,
];

type NamedFixtureInventory = BTreeMap<String, Vec<(String, Value)>>;

fn load_named_fixture_inventory() -> Result<(BTreeMap<String, Value>, NamedFixtureInventory)> {
    let fixture_dir = spec_artifacts_root().join("fixtures");
    let mut all_fixtures = BTreeMap::new();
    let mut fixtures: BTreeMap<String, Vec<(String, Value)>> = BTreeMap::new();
    for entry in fs::read_dir(&fixture_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let value: Value = serde_json::from_slice(&fs::read(&path)?)?;
        all_fixtures.insert(
            format!("fixtures/{}", path.file_name().unwrap().to_string_lossy()),
            value.clone(),
        );
        if value.pointer("/runner/kind").and_then(Value::as_str) != Some("named_suite") {
            continue;
        }
        let entrypoint = value
            .pointer("/runner/entrypoint")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("{} has no runner entrypoint", path.display()))?
            .to_owned();
        fixtures.entry(entrypoint).or_default().push((
            path.file_name().unwrap().to_string_lossy().into_owned(),
            value,
        ));
    }
    for (entrypoint, originals) in &fixtures {
        if originals.len() > 1 {
            let mut ids = BTreeSet::new();
            for (name, doc) in originals {
                if let Some(cases) = doc["cases"].as_array() {
                    for row in cases {
                        let id = row["case_id"]
                            .as_str()
                            .ok_or_else(|| anyhow!("{name}: missing case_id"))?;
                        ensure!(
                            ids.insert(id),
                            "{name}: duplicate case_id {id} across {entrypoint}"
                        );
                    }
                }
            }
            let names = originals
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<BTreeSet<_>>();
            ensure!(
                entrypoint == "ak.suite.direct_conversation.admission_producers.v1"
                    && names
                        == [
                            "direct-conversation-admission-fixture.json",
                            "direct-conversation-runtime-endpoint-repair-fixture.json"
                        ]
                        .into_iter()
                        .collect(),
                "unregistered duplicate named-suite fixture family {entrypoint}"
            );
        }
    }
    Ok((all_fixtures, fixtures))
}

fn assert_named_gap_inventory(
    fixtures: &NamedFixtureInventory,
    registered: &BTreeSet<&str>,
) -> Result<Vec<String>> {
    // Validate the closed inventory before executing any case. A failing
    // earlier runner must not hide drift in newly declared semantic suites.
    let unwired: Vec<_> = fixtures
        .keys()
        .filter(|entrypoint| {
            !registered.contains(entrypoint.as_str())
                && !CLIENT_ENTRYPOINTS.contains(&entrypoint.as_str())
        })
        .cloned()
        .collect();
    let expected_unwired = KNOWN_UNWIRED_ENTRYPOINTS
        .iter()
        .map(|entrypoint| (*entrypoint).to_owned())
        .collect::<Vec<_>>();
    ensure!(
        unwired == expected_unwired,
        "named-suite gap ledger drifted: expected {expected_unwired:?}, got {unwired:?}"
    );
    Ok(unwired)
}

fn orphaned_entrypoints(
    fixtures: &NamedFixtureInventory,
    registered: &BTreeSet<&str>,
) -> Vec<String> {
    registered
        .iter()
        .filter(|entrypoint| !fixtures.contains_key(**entrypoint))
        .map(|entrypoint| (*entrypoint).to_owned())
        .collect()
}

fn write_named_suite_progress(entrypoint: &str, fixture: &str, completed: Option<(u128, bool)>) {
    use std::io::Write;

    let (stage, elapsed_ms, invocation_ok) = match completed {
        Some((elapsed_ms, invocation_ok)) => ("end", Some(elapsed_ms), Some(invocation_ok)),
        None => ("start", None, None),
    };
    let progress = serde_json::json!({
        "stage": stage,
        "entrypoint": entrypoint,
        "fixture": fixture,
        "elapsed_ms": elapsed_ms,
        "invocation_ok": invocation_ok,
    });
    // Bypass libtest's buffered capture so a timed-out invocation retains
    // its last public progress boundary. Logging failures cannot change it.
    let stderr = std::io::stderr();
    let mut stderr = stderr.lock();
    let _ = writeln!(stderr, "[named-suite-progress] {progress}");
    let _ = stderr.flush();
}

/// Diagnostic execution retains gaps; unlike the claim gate, its success is
/// not a conformance claim. Consumers must report every gap in the result.
pub fn inspect_named_suite_execution_with_clients(
    client_runners: &[ClientNamedSuiteRunner],
) -> Result<NamedSuiteAuditReport> {
    let declared_clients = client_runners
        .iter()
        .map(|(name, _)| *name)
        .collect::<BTreeSet<_>>();
    ensure!(
        client_runners.is_empty()
            || ((2..=CLIENT_ENTRYPOINTS.len()).contains(&client_runners.len())
                && declared_clients.len() == client_runners.len()
                && declared_clients.contains(CLIENT_ENTRYPOINTS[0])
                && declared_clients.contains(CLIENT_ENTRYPOINTS[1])
                && declared_clients
                    .iter()
                    .all(|name| CLIENT_ENTRYPOINTS.contains(name))),
        "audit requires the exact client runners, with optional Sync and Consent production evidence"
    );
    let (all_fixtures, fixtures) = load_named_fixture_inventory()?;
    let registered = RUNNERS
        .iter()
        .map(|(entrypoint, _)| *entrypoint)
        .chain(client_runners.iter().map(|(name, _)| *name))
        .collect::<BTreeSet<_>>();
    ensure!(
        registered.len() == RUNNERS.len() + client_runners.len(),
        "explicit named-suite registry contains a duplicate"
    );
    let unwired = assert_named_gap_inventory(&fixtures, &registered)?;
    let orphaned = orphaned_entrypoints(&fixtures, &registered);
    let mut executed = Vec::new();
    let mut executed_cases = BTreeSet::new();
    let mut production_executions = Vec::new();
    let mut production_corpus_executions = Vec::new();
    let mut unproved = Vec::new();
    let mut failed_executions = Vec::new();
    let mut missing_production_cases = Vec::new();
    for (entrypoint, runner) in RUNNERS.iter().copied().chain(
        client_runners
            .iter()
            .map(|(name, run)| (*name, Runner::Cases(*run))),
    ) {
        let Some(originals) = fixtures.get(entrypoint) else {
            // Retired registrations must not prevent later canonical suites
            // from executing or disappear from the complete-claim gate.
            continue;
        };
        // Diagnostic model results are not production evidence. Reviewed root
        // runners and native consumers credit only successfully executed cases;
        // incomplete production suites remain unproved with their exact gaps.
        let production_proved = client_runners.iter().any(|(name, _)| *name == entrypoint)
            || matches!(
                runner,
                Runner::ProductionCases { .. } | Runner::ProductionCorpus(_)
            );
        if !production_proved {
            unproved.push(entrypoint.to_owned());
        }
        let mut runner_passed = true;
        for (file_name, fixture) in originals {
            let invocation_started = std::time::Instant::now();
            write_named_suite_progress(entrypoint, file_name, None);
            let result = (if entrypoint == SYNC_CLIENT_ENTRYPOINT {
                match runner {
                    Runner::Cases(run) => run().and_then(|execution| {
                        let missing = missing_sync_production_cases(&execution, fixture)?;
                        if !missing.is_empty() {
                            unproved.push(entrypoint.to_owned());
                            missing_production_cases.extend(missing.into_iter().map(|case_id| {
                                CaseRef {
                                    fixture_ref: format!("fixtures/{file_name}"),
                                    case_id,
                                }
                            }));
                        }
                        Ok(RunnerExecution::Cases(execution))
                    }),
                    _ => Err(anyhow!("Sync requires a production case runner")),
                }
            } else {
                execute_runner(entrypoint, runner, fixture)
            })
            .and_then(|result| {
                if let RunnerExecution::Corpus(execution) = &result {
                    ensure!(
                        execution.fixture == *file_name,
                        "corpus executor names another fixture"
                    );
                }
                if let RunnerExecution::Cases(result) = &result {
                    ensure!(
                        result.fixture == file_name.as_str(),
                        "{entrypoint}: runner fixture {} differs from canonical {file_name}",
                        result.fixture
                    );
                    if let Runner::ProductionCases { pointers, .. } = runner {
                        let missing =
                            result.missing_against_cases(&case_sections(fixture, pointers)?)?;
                        if !missing.is_empty() {
                            unproved.push(entrypoint.to_owned());
                            missing_production_cases.extend(missing.into_iter().map(|case_id| {
                                CaseRef {
                                    fixture_ref: format!("fixtures/{file_name}"),
                                    case_id,
                                }
                            }));
                        }
                    }
                }
                Ok(result)
            });
            write_named_suite_progress(
                entrypoint,
                file_name,
                Some((invocation_started.elapsed().as_millis(), result.is_ok())),
            );
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    runner_passed = false;
                    failed_executions.push((
                        entrypoint.to_owned(),
                        file_name.clone(),
                        format!("{error:#}"),
                    ));
                    continue;
                }
            };
            match result {
                RunnerExecution::Cases(result) if production_proved => {
                    production_executions.push(result.clone());
                    executed_cases.extend(result.cases.into_iter().map(|case| CaseRef {
                        fixture_ref: format!("fixtures/{file_name}"),
                        case_id: case.case_id,
                    }));
                }
                RunnerExecution::Corpus(result) => {
                    production_corpus_executions.push(result);
                }
                _ => {}
            }
        }
        if runner_passed {
            executed.push(entrypoint.to_owned());
        }
    }
    executed.sort();
    unproved.sort();
    unproved.dedup();
    let profiles: Value = serde_json::from_slice(&fs::read(
        spec_artifacts_root().join("profiles/conformance-profiles.json"),
    )?)?;
    let decision_point_gaps = audit_decision_points(&profiles, &all_fixtures, &executed_cases)?;
    Ok(NamedSuiteAuditReport {
        fixture_count: fixtures.values().map(Vec::len).sum(),
        executed_entrypoints: executed,
        production_executions,
        production_corpus_executions,
        unproved_entrypoints: unproved,
        failed_executions,
        decision_point_gaps,
        missing_production_cases,
        unwired_entrypoints: unwired,
        orphaned_entrypoints: orphaned,
        deferred_client_entrypoints: CLIENT_ENTRYPOINTS
            .iter()
            .filter(|name| !declared_clients.contains(**name))
            .map(|name| (*name).to_owned())
            .collect(),
    })
}

// Compare the complete published input before accepting an on-disk result.
// Only the declared case collections are unordered. Steps and timelines
// remain byte-for-byte significant after JSON parsing.
fn contract_input(mut doc: Value, pointers: &[&str]) -> Result<Value> {
    for pointer in pointers {
        let rows = doc
            .pointer_mut(pointer)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| anyhow!("missing case collection {pointer}"))?;
        for row in rows.iter_mut() {
            for field in ["variants", "probes", "scenarios"] {
                if let Some(items) = row.get_mut(field).and_then(Value::as_array_mut)
                    && items.iter().all(|v| v["variant_id"].is_string())
                {
                    items.sort_by_cached_key(|v| v["variant_id"].as_str().unwrap().to_owned());
                }
            }
        }
        rows.sort_by_cached_key(|row| {
            let case = if *pointer == "/rules" {
                &row["positive"]
            } else {
                row
            };
            case["case_id"].as_str().map(str::to_owned)
        });
    }
    Ok(doc)
}

fn execute_runner(entrypoint: &str, runner: Runner, fixture: &Value) -> Result<RunnerExecution> {
    match runner {
        Runner::Contract(files) => {
            let &(id, _) = RUNNERS
                .iter()
                .find(|(id, _)| *id == entrypoint)
                .ok_or_else(|| anyhow!("unknown reference contract {entrypoint}"))?;
            for &(file, pointers) in files {
                // Shared entrypoints can carry disjoint sections in different files.
                if !pointers.iter().all(|path| fixture.pointer(path).is_some()) {
                    continue;
                }
                if contract_input(super::load_fixture_value(file)?, pointers)?
                    == contract_input(fixture.clone(), pointers)?
                {
                    let result = run_contract_at(id, file, Some(pointers))?;
                    result.assert_complete_against_cases(&case_sections(fixture, pointers)?)?;
                    return Ok(RunnerExecution::Cases(result));
                }
            }
            Err(anyhow!("{entrypoint}: no matching registered fixture"))
        }
        Runner::ProductionCases {
            run,
            reviewed_cases,
            pointers,
        } => {
            let result = run()?;
            ensure!(
                result.entrypoint == entrypoint,
                "runner returned the wrong entrypoint"
            );
            validate_reviewed_production_cases(
                &result,
                reviewed_cases,
                &case_sections(fixture, pointers)?,
            )?;
            Ok(RunnerExecution::Cases(result))
        }
        Runner::ProductionCorpus(run) => {
            let result = run()?;
            ensure!(
                result.entrypoint == entrypoint,
                "corpus executor returned another entrypoint"
            );
            result.assert_complete_against(fixture)?;
            Ok(RunnerExecution::Corpus(result))
        }
        Runner::Cases(run) => {
            let result = run()?;
            ensure!(
                result.entrypoint == entrypoint,
                "runner returned the wrong entrypoint"
            );
            result.assert_complete_against(fixture)?;
            Ok(RunnerExecution::Cases(result))
        }
        Runner::CasesAt { run, pointer } => {
            let result = run()?;
            ensure!(
                result.entrypoint == entrypoint,
                "runner returned the wrong entrypoint"
            );
            let cases = cotest_suite_evidence::resolve_evidence(fixture, pointer)
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("{} has no cases at {pointer}", result.fixture))?;
            result.assert_complete_against_cases(cases)?;
            Ok(RunnerExecution::Cases(result))
        }
        Runner::CasesAcross { run, pointers } => {
            let result = run()?;
            ensure!(
                result.entrypoint == entrypoint,
                "runner returned the wrong entrypoint"
            );
            let mut cases = Vec::new();
            for pointer in pointers {
                cases.extend_from_slice(
                    fixture
                        .pointer(pointer)
                        .and_then(Value::as_array)
                        .ok_or_else(|| anyhow!("{} has no cases at {pointer}", result.fixture))?,
                );
            }
            result.assert_complete_against_cases(&cases)?;
            Ok(RunnerExecution::Cases(result))
        }
        Runner::EvidenceMapped(run) => {
            ensure!(
                fixture
                    .get("cases")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty),
                "{entrypoint} declares cases[] but its registered runner returns no per-case execution results"
            );
            run()?;
            Ok(RunnerExecution::Diagnostic)
        }
    }
}

fn validate_reviewed_production_cases(
    result: &SuiteExecutionResult,
    reviewed_cases: &[&[&str]],
    declared_cases: &[Value],
) -> Result<()> {
    let reviewed = reviewed_cases
        .iter()
        .flat_map(|section| section.iter().copied())
        .collect::<BTreeSet<_>>();
    ensure!(
        reviewed.len()
            == reviewed_cases
                .iter()
                .map(|section| section.len())
                .sum::<usize>(),
        "{}: reviewed production case IDs contain duplicates",
        result.entrypoint
    );
    let actual = result
        .cases
        .iter()
        .map(|case| case.case_id.as_str())
        .collect::<BTreeSet<_>>();
    ensure!(
        result.cases.len() == reviewed.len() && actual == reviewed,
        "{}: execution differs from the reviewed production case set",
        result.entrypoint
    );
    result.missing_against_cases(declared_cases)?;
    Ok(())
}

fn case_sections(fixture: &Value, pointers: &[&str]) -> Result<Vec<Value>> {
    ensure!(
        !pointers.is_empty(),
        "production runner has no declared case sections"
    );
    let mut cases = Vec::new();
    for pointer in pointers {
        if *pointer == "/rules" {
            for rule in fixture["rules"]
                .as_array()
                .ok_or_else(|| anyhow!("missing admission rules"))?
            {
                cases.push(rule["positive"].clone());
                cases.extend_from_slice(
                    rule["negative"]
                        .as_array()
                        .ok_or_else(|| anyhow!("missing rejection cases"))?,
                );
            }
            continue;
        }
        cases.extend_from_slice(
            fixture
                .pointer(pointer)
                .and_then(Value::as_array)
                .filter(|cases| !cases.is_empty())
                .ok_or_else(|| anyhow!("production fixture has no cases at {pointer}"))?,
        );
    }
    Ok(cases)
}

#[cfg(test)]
mod tests {
    use anyhow::Context;
    use serde_json::json;

    use super::*;

    #[test]
    fn named_preflight_welcome_scripts_execute_named_variants() -> Result<()> {
        for result in [
            run_keypackage_recipient_claim_read_suite()?,
            run_mls_cross_station_welcome_replication_suite()?,
        ] {
            let mut fixture = super::super::load_fixture_value(result.fixture)?;
            result.assert_complete_against(&fixture)?;
            fixture["cases"].as_array_mut().context("cases")?.reverse();
            result.assert_complete_against(&fixture)?;
        }
        Ok(())
    }

    #[test]
    fn named_preflight_agent_evidence() -> Result<()> {
        let result = agent_evidence_contract()?;
        let fixture = super::super::load_fixture_value(result.fixture)?;
        let mut declared = case_sections(&fixture, AGENT_SECTIONS)?;
        declared.reverse();
        result.assert_complete_against_cases(&declared)?;
        ensure!(result.cases.len() == 25);
        Ok(())
    }

    #[test]
    fn named_preflight_event_acceptance_transitions() -> Result<()> {
        let result = event_acceptance_contract()?;
        let fixture = super::super::load_fixture_value(result.fixture)?;
        let mut declared = case_sections(&fixture, EVENT_SECTIONS)?;
        declared.reverse();
        result.assert_complete_against_cases(&declared)?;
        ensure!(result.cases.len() == 137);
        Ok(())
    }

    #[test]
    fn named_preflight_catalog_contracts() -> Result<()> {
        let (_, fixtures) = load_named_fixture_inventory()?;
        for &(id, runner) in RUNNERS {
            let Runner::Contract(files) = runner else {
                continue;
            };
            let originals = fixtures.get(id).context("missing reference fixture")?;
            ensure!(files.len() == originals.len(), "{id}: file set changed");
            for (name, doc) in originals {
                let RunnerExecution::Cases(result) = execute_runner(id, runner, doc)? else {
                    anyhow::bail!("{id}: missing results");
                };
                ensure!(result.fixture == name.as_str() && !result.cases.is_empty());
                let (_, pointers) = files
                    .iter()
                    .find(|(file, _)| *file == name.as_str())
                    .context("missing case pointers")?;
                let mut reordered = doc.clone();
                for pointer in *pointers {
                    reordered
                        .pointer_mut(pointer)
                        .and_then(Value::as_array_mut)
                        .context("missing case section")?
                        .reverse();
                }
                ensure!(
                    contract_input(doc.clone(), pointers)?
                        == contract_input(reordered.clone(), pointers)?
                );
                result.assert_complete_against_cases(&case_sections(&reordered, pointers)?)?;
                println!("{id} {name} in_tree_contract {}", result.cases.len());
            }
        }
        Ok(())
    }

    #[test]
    fn named_preflight_reference_contracts_are_order_independent() -> Result<()> {
        for run in [
            managed_actor_contract,
            revoke_contract,
            lightweight_ghost_contract,
            blob_quota_contract,
            direct_structure_contract,
            direct_signal_contract,
            atomic_units_contract,
            applet_management_contract,
        ] {
            let result = run()?;
            let mut fixture = super::super::load_fixture_value(result.fixture)?;
            result.assert_complete_against(&fixture)?;
            let cases = fixture["cases"].as_array_mut().context("cases")?;
            cases.reverse();
            result.assert_complete_against(&fixture)?;
            let first = fixture["cases"][0].clone();
            fixture["cases"]
                .as_array_mut()
                .context("cases")?
                .push(first);
            ensure!(result.assert_complete_against(&fixture).is_err());
            let assertions: usize = result.cases.iter().map(|case| case.assertions).sum();
            println!(
                "{}",
                serde_json::json!({
                    "entrypoint":result.entrypoint, "layer":"in_tree_contract",
                    "cases":result.cases.len(), "assertions":assertions,
                    "zero_assertions":result.cases.iter().filter(|case| case.assertions == 0).count()
                })
            );
        }
        Ok(())
    }

    #[test]
    fn named_preflight_all_fixture_kinds_match_registry() -> Result<()> {
        let (all, _) = load_named_fixture_inventory()?;
        let registry: Value = serde_json::from_slice(&fs::read(
            spec_artifacts_root().join("registry/vector-registry.json"),
        )?)?;
        let kinds = registry["runner_kinds"]
            .as_array()
            .context("missing runner kinds")?;
        let mut counts = BTreeMap::new();
        for row in kinds {
            let kind = row["kind"].as_str().context("missing kind")?;
            ensure!(
                counts.insert(kind, 0usize).is_none(),
                "duplicate kind {kind}"
            );
        }
        for (name, fixture) in &all {
            let kind = fixture["runner"]["kind"]
                .as_str()
                .context("missing fixture kind")?;
            let count = counts
                .get_mut(kind)
                .ok_or_else(|| anyhow!("{name}: unknown kind {kind}"))?;
            *count += 1;
        }
        let digests: Value = serde_json::from_slice(&fs::read(
            spec_artifacts_root().join("reports/fixture-digests.json"),
        )?)?;
        let mut declared = BTreeSet::new();
        for record in digests["files"]
            .as_array()
            .context("missing fixture digests")?
        {
            let path = record["path"]
                .as_str()
                .and_then(|path| path.strip_prefix("spec/v1/artifacts/"))
                .context("invalid fixture digest path")?;
            ensure!(declared.insert(path), "duplicate fixture digest {path}");
        }
        ensure!(declared == all.keys().map(String::as_str).collect());
        ensure!(counts.len() == 9 && counts.values().all(|n| *n > 0));
        ensure!(counts.get("named_suite") == Some(&108));
        println!(
            "{}",
            serde_json::json!({"inventory":counts,"execution_credit":false})
        );
        Ok(())
    }

    #[test]
    fn named_preflight_rfc9420_uses_a_reviewed_corpus_executor() -> Result<()> {
        let fixture = super::super::load_fixture_value("mls-rfc9420-kat-fixture.json")?;
        let runner = RUNNERS
            .iter()
            .find(|(name, _)| *name == super::super::RFC9420_KAT_ENTRYPOINT)
            .ok_or_else(|| anyhow!("RFC corpus registration missing"))?;
        ensure!(matches!(runner.1, Runner::ProductionCorpus(_)));
        ensure!(run_registered_production_suite(super::super::RFC9420_KAT_ENTRYPOINT).is_err());
        ensure!(
            run_registered_production_corpus(
                super::super::authority_forward_mls_material::ENTRYPOINT
            )
            .is_err()
        );
        ensure!(!KNOWN_UNWIRED_ENTRYPOINTS.contains(&super::super::RFC9420_KAT_ENTRYPOINT));
        ensure!(
            fixture.get("cases").is_none()
                && fixture["corpus"]["files"].as_array().unwrap().len() == 5
        );
        println!(
            "[named-rfc9420-preflight] reviewed_corpus_files=5 invented_named_cases=0 runtime_credit=0"
        );
        Ok(())
    }

    #[test]
    fn named_preflight_mls_material_complete_registration_rejects_partial_evidence() -> Result<()> {
        let fixture = super::super::load_fixture_value(
            "federation-authority-forward-mls-material-fixture.json",
        )?;
        let declared = case_sections(&fixture, &["/cases"])?;
        let reviewed = &super::super::authority_forward_mls_material::REVIEWED_CASES;
        let result = SuiteExecutionResult {
            entrypoint: super::super::authority_forward_mls_material::ENTRYPOINT,
            fixture: "federation-authority-forward-mls-material-fixture.json",
            cases: reviewed
                .iter()
                .map(|name| super::super::CaseExecutionResult {
                    case_id: (*name).to_owned(),
                    assertions: 1,
                })
                .collect(),
        };
        validate_reviewed_production_cases(&result, &[reviewed], &declared)?;
        ensure!(result.missing_against_cases(&declared)?.is_empty());
        result.assert_complete_against_cases(&declared)?;
        let mut partial = result.clone();
        partial.cases.retain(|case| {
            ![
                "member_length_bounds_the_carrier",
                "every_commit_publishes_exact_post_state",
            ]
            .contains(&case.case_id.as_str())
        });
        ensure!(validate_reviewed_production_cases(&partial, &[reviewed], &declared).is_err());
        ensure!(partial.assert_complete_against_cases(&declared).is_err());
        ensure!(
            !RUNNERS
                .iter()
                .any(|(name, _)| *name
                    == "ak.suite.federation.authority_forward_genesis_material.v1")
        );
        println!(
            "[named-mls-complete-preflight] reviewed_cases=7 partial_rejected=1 retired_registered=0 runtime_credit=0"
        );
        Ok(())
    }

    #[test]
    fn named_preflight_orphaned_registration_cannot_produce_complete_claim() {
        let fixtures = BTreeMap::from([("ak.suite.current.v1".to_owned(), Vec::new())]);
        let registered = BTreeSet::from(["ak.suite.current.v1", "ak.suite.retired.v1"]);
        let orphaned = orphaned_entrypoints(&fixtures, &registered);
        assert_eq!(orphaned, ["ak.suite.retired.v1"]);
        let report = NamedSuiteAuditReport {
            fixture_count: 1,
            executed_entrypoints: vec!["ak.suite.current.v1".to_owned()],
            production_executions: Vec::new(),
            production_corpus_executions: Vec::new(),
            unwired_entrypoints: Vec::new(),
            orphaned_entrypoints: orphaned,
            deferred_client_entrypoints: Vec::new(),
            unproved_entrypoints: Vec::new(),
            failed_executions: Vec::new(),
            decision_point_gaps: Vec::new(),
            missing_production_cases: Vec::new(),
        };
        assert!(
            report
                .assert_complete()
                .unwrap_err()
                .to_string()
                .contains("retired")
        );
        let registered = BTreeSet::from(["ak.suite.current.v1"]);
        assert!(orphaned_entrypoints(&fixtures, &registered).is_empty());
    }

    #[test]
    fn reviewed_case_bijection_preserves_producer_order_and_rejects_invalid_evidence() {
        let declared = vec![json!({"case_id":"first"}), json!({"case_id":"second"})];
        let reviewed: &[&[&str]] = &[&["first", "second"]];
        let execution = SuiteExecutionResult {
            entrypoint: "test",
            fixture: "test.json",
            cases: vec![
                super::super::CaseExecutionResult {
                    case_id: "second".into(),
                    assertions: 1,
                },
                super::super::CaseExecutionResult {
                    case_id: "first".into(),
                    assertions: 2,
                },
            ],
        };
        assert!(validate_reviewed_production_cases(&execution, reviewed, &declared).is_ok());
        assert_eq!(execution.cases[0].case_id, "second");
        let mut invalid = execution.clone();
        invalid.cases.pop();
        assert!(validate_reviewed_production_cases(&invalid, reviewed, &declared).is_err());
        invalid = execution.clone();
        invalid.cases[0].case_id = "first".into();
        assert!(validate_reviewed_production_cases(&invalid, reviewed, &declared).is_err());
        invalid = execution.clone();
        invalid.cases[0].case_id = "unknown".into();
        assert!(validate_reviewed_production_cases(&invalid, reviewed, &declared).is_err());
        invalid = execution.clone();
        invalid.cases[0].assertions = 0;
        assert!(validate_reviewed_production_cases(&invalid, reviewed, &declared).is_err());
        assert!(
            validate_reviewed_production_cases(&execution, &[&["first", "first"]], &declared)
                .is_err()
        );
    }

    #[test]
    fn named_agent_reviewed_nested_groups_match_canonical_producer_order() -> Result<()> {
        let fixture = super::super::load_fixture_value("agent-vectors-fixture.json")?;
        let cases = fixture["session_content_authority_contract"]["cases"]
            .as_array()
            .context("canonical nested Agent cases")?;
        for reviewed in [
            &crate::scenarios::agent_runtime_live::REVIEWED_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_GRANT_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_POLICY_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_DIRECT_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_HISTORY_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_SIDECAR_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_CEILING_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_APPROVAL_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_MLS_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_DIRECT_INTERVAL_CONTENT_CASES[..],
            &crate::scenarios::agent_runtime_live::REVIEWED_CROSS_AUTHORITY_CONTENT_CASES[..],
        ] {
            let canonical = cases
                .iter()
                .filter_map(|case| case["case_id"].as_str())
                .filter(|name| reviewed.contains(name))
                .collect::<Vec<_>>();
            ensure!(
                canonical.len() == reviewed.len()
                    && canonical.iter().copied().collect::<BTreeSet<_>>()
                        == reviewed.iter().copied().collect::<BTreeSet<_>>(),
                "registered Agent IDs must match the declared case set"
            );
        }
        println!(
            "[named-agent-order] reviewed_nested_groups_match_canonical=1 removed=0 runtime_credit=0"
        );
        Ok(())
    }

    #[test]
    fn named_preflight_inventory_rejects_unacknowledged_additions_and_removals() -> Result<()> {
        let (_, fixtures) = load_named_fixture_inventory()?;
        let registered = RUNNERS
            .iter()
            .map(|(name, _)| *name)
            .chain(CLIENT_ENTRYPOINTS)
            .collect::<BTreeSet<_>>();
        ensure!(registered.len() == RUNNERS.len() + CLIENT_ENTRYPOINTS.len());
        let unwired = assert_named_gap_inventory(&fixtures, &registered)?;
        let orphaned = orphaned_entrypoints(&fixtures, &registered);
        ensure!(unwired.len() == KNOWN_UNWIRED_ENTRYPOINTS.len());
        let mut added = fixtures.clone();
        added.insert("unregistered_test_entrypoint".to_owned(), Vec::new());
        ensure!(assert_named_gap_inventory(&added, &registered).is_err());
        let mut removed = fixtures.clone();
        ensure!(removed.remove("ak.suite.protocol.edge_cases.v1").is_some());
        ensure!(orphaned.is_empty());
        ensure!(orphaned_entrypoints(&removed, &registered) == ["ak.suite.protocol.edge_cases.v1"]);
        println!(
            "[named-preflight] canonical_fixtures={} canonical_entrypoints={} root_registered={} client_registered={} acknowledged_unwired={} orphaned_registered={orphaned:?} added_rejected=1 removed_rejected=1 runtime_credit=0",
            fixtures.values().map(Vec::len).sum::<usize>(),
            fixtures.len(),
            RUNNERS.len(),
            CLIENT_ENTRYPOINTS.len(),
            unwired.len(),
        );
        Ok(())
    }

    #[test]
    fn named_preflight_sdk_device_pairs_cross_registered_production_matcher() -> Result<()> {
        let entrypoint = super::super::APPLET_DEVICE_SCOPES_ENTRYPOINT;
        let runner = RUNNERS
            .iter()
            .find(|(name, _)| *name == entrypoint)
            .map(|(_, runner)| *runner)
            .context("registered SDK Device pair runner")?;
        ensure!(matches!(runner, Runner::ProductionCases { .. }));
        let fixture = super::super::load_fixture_value("applet-device-scope-fixture.json")?;
        let RunnerExecution::Cases(result) = execute_runner(entrypoint, runner, &fixture)? else {
            return Err(anyhow!("registered SDK matcher omitted evidence"));
        };
        result.assert_complete_against(&fixture)?;
        ensure!(result.cases.len() == REVIEWED_APPLET_DEVICE_SCOPE_CASES.len());
        println!("[named-sdk-device-pairs] {result:#?}");
        Ok(())
    }

    #[test]
    /// Gating: requires current Station, Coauth, browser bundle and native Savfox worker.
    /// Tier: live
    #[ignore = "requires current Station, Coauth, browser bundle and native Savfox worker"]
    fn reviewed_agent_cases_cross_the_registered_executor() -> Result<()> {
        let entrypoint = "ak.suite.agent.vectors.v1";
        let runner = RUNNERS
            .iter()
            .find(|(name, _)| *name == entrypoint)
            .map(|(_, runner)| *runner)
            .ok_or_else(|| anyhow!("Agent production runner is not registered"))?;
        let fixture = super::super::load_fixture_value("agent-vectors-fixture.json")?;
        let RunnerExecution::Cases(execution) = execute_runner(entrypoint, runner, &fixture)?
        else {
            return Err(anyhow!("Agent runner omitted production results"));
        };
        let declared = case_sections(
            &fixture,
            &[
                "/schema_validation_cases",
                "/cases",
                "/session_content_authority_contract/cases",
            ],
        )?;
        let missing = execution.missing_against_cases(&declared)?;
        ensure!(
            execution.cases.len() == declared.len() && missing.is_empty(),
            "reviewed Agent result did not complete its exact canonical coverage"
        );
        ensure!(
            !missing.iter().any(|name| name == "agent_provision"),
            "registered executor did not consume full Agent provision"
        );
        ensure!(
            execution
                .cases
                .iter()
                .any(|case| case.case_id == "agent_controller_lifecycle" && case.assertions == 8),
            "registered executor did not consume the live lifecycle conjunction"
        );
        println!("[named-agent] {execution:#?}\nmissing={missing:?}");
        Ok(())
    }

    #[test]
    fn agent_nested_content_contract_cannot_disappear_behind_primary_coverage() -> Result<()> {
        let entrypoint = "ak.suite.agent.vectors.v1";
        let pointers = RUNNERS
            .iter()
            .find_map(|(name, runner)| match runner {
                Runner::ProductionCases { pointers, .. } if *name == entrypoint => Some(*pointers),
                _ => None,
            })
            .context("registered Agent production sections")?;
        let fixture = super::super::load_fixture_value("agent-vectors-fixture.json")?;
        let primary = case_sections(&fixture, &["/schema_validation_cases", "/cases"])?;
        // These placeholders test accounting only and earn no runtime evidence.
        let partial = SuiteExecutionResult {
            entrypoint,
            fixture: "agent-vectors-fixture.json",
            cases: primary
                .iter()
                .map(|case| {
                    Ok(super::super::CaseExecutionResult {
                        case_id: case["case_id"].as_str().context("primary name")?.into(),
                        assertions: 1,
                    })
                })
                .collect::<Result<_>>()?,
        };
        let declared = case_sections(&fixture, pointers)?;
        let missing = partial.missing_against_cases(&declared)?;
        let required = fixture["session_content_authority_contract"]["required_case_names"]
            .as_array()
            .context("required nested Agent cases")?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .context("nested case name")
                    .map(str::to_owned)
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            partial.cases.len() == primary.len()
                && declared.len() == primary.len() + required.len()
        );
        ensure!(
            missing.len() == required.len()
                && missing.iter().cloned().collect::<BTreeSet<_>>() == required
        );
        ensure!(partial.assert_complete_against_cases(&declared).is_err());
        println!(
            "[named-agent-inventory] primary_placeholders={} nested_required_missing={} total_required={} runtime_evidence_credit=0",
            primary.len(),
            required.len(),
            declared.len()
        );
        Ok(())
    }

    #[test]
    fn sync_partial_production_results_keep_every_other_case_open() -> Result<()> {
        let fixture = super::super::load_fixture_value("client-sync-fixture.json")?;
        let id = "sidecar_history_current_projection_same_cut_before_checkpoint";
        let mut execution = SuiteExecutionResult {
            entrypoint: SYNC_CLIENT_ENTRYPOINT,
            fixture: "client-sync-fixture.json",
            cases: vec![super::super::CaseExecutionResult {
                case_id: id.into(),
                assertions: 1,
            }],
        };
        let missing = missing_sync_production_cases(&execution, &fixture)?;
        let declared = [
            "stream_tails",
            "checkpoint_ordering",
            "reconnect",
            "delivery_cancellation",
        ]
        .into_iter()
        .map(|section| fixture[section].as_array().unwrap().len())
        .sum::<usize>();
        assert_eq!(missing.len(), declared - 1);
        assert!(!missing.iter().any(|name| name == id));
        execution.cases.push(execution.cases[0].clone());
        assert!(missing_sync_production_cases(&execution, &fixture).is_err());
        execution.cases.pop();
        execution.cases[0].assertions = 0;
        assert!(missing_sync_production_cases(&execution, &fixture).is_err());
        execution.cases[0].assertions = 1;
        execution.cases[0].case_id = "not_in_the_canonical_fixture".into();
        assert!(missing_sync_production_cases(&execution, &fixture).is_err());
        execution.fixture = "unrelated.json";
        assert!(missing_sync_production_cases(&execution, &fixture).is_err());
        Ok(())
    }

    fn passing_evidence_runner() -> Result<()> {
        Ok(())
    }

    #[test]
    fn strand_watch_registered_executor_consumes_every_canonical_section() -> Result<()> {
        let fixture = super::super::load_fixture_value("strand-watch-current-read-fixture.json")?;
        let runner = RUNNERS
            .iter()
            .find(|(entrypoint, _)| *entrypoint == STRAND_WATCH_CURRENT_ENTRYPOINT)
            .context("Strand Watch has no registered executor")?;
        let RunnerExecution::Cases(execution) =
            execute_runner(STRAND_WATCH_CURRENT_ENTRYPOINT, runner.1, &fixture)?
        else {
            return Err(anyhow!("Strand Watch returned no per-case results"));
        };
        ensure!(execution.cases.len() == 62);
        println!("[named-watch] {execution:#?}");
        Ok(())
    }

    #[test]
    fn evidence_only_runner_cannot_claim_a_fixture_with_cases() {
        let fixture = json!({"cases": [{"case_id": "must_execute"}]});
        let error = execute_runner(
            "ak.suite.test.v1",
            Runner::EvidenceMapped(passing_evidence_runner),
            &fixture,
        )
        .unwrap_err();
        assert!(error.to_string().contains("no per-case execution results"));
    }
}
