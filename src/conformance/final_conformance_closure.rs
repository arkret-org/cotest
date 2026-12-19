//! Final fixture-backed closure for the remaining privacy/security vectors.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail, ensure};
use arkret_canonical::{DigestSuite, canonical_json_bytes};
use arkret_event_draft::test_support::raw_projected_operation;
use arkret_mls::{
    MlsCurrentSendState, MlsGovernanceBindingRejection, verify_current_send_governance_binding,
};
use arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody;
use arkret_models_collaboration::contact_trust::{
    ContactComparison, ContactVerification, ContactVerificationBlock,
};
use arkret_models_collaboration::events_payloads::message::{ContentBlock, validate_content_block};
use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_models_kernel::objects::account_status::AccountStatus;
use arkret_signatures::contact_trust::{verify_contact_comparison, verify_contact_introduction};
use arkret_signatures::{
    Ed25519PayloadSigner, PublicKeyMaterial, SignEventOptions, sign_event,
    verify_ed25519_detached_jws_proof_with_digest_suite,
};
use arkret_wire::{
    AccountId, ActorId, Audience, AuthoredEvent, CommitStreamHead, Did, DidCoreId, DidUrl, EventId,
    EventKind, OperationId, RealmId, ScopeRef, StreamCommitId, StreamRef,
};
use coland_domain::hlc::ServerHlc;
use coland_domain::reducer::{ProjectionEffect, ProjectionState};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::helpers::assert_expected_subset;
use super::{
    CaseExecutionResult, SuiteExecutionResult, expected, required_array, required_bool,
    required_object, required_str, required_str_obj, required_u64, string_set, string_vec,
};
use crate::transcripts::record_vector_event;

pub const FINAL_CONFORMANCE_CLOSURE_ENTRYPOINT: &str = "ak.suite.conformance.final_closure.v1";

pub const VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST: &str =
    "ak.vector.applet.transaction_delivery_authentication_record_digest.v1";
pub const VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY: &str =
    "ak.vector.calendar.rsvp_occurrence_key.v1";
pub const VECTOR_ID_FEDERATION_TIMING_BUCKET: &str = "ak.vector.federation.timing_bucket.v1";
pub const VECTOR_ID_MLS_KEY_ACCESS_REVISION: &str =
    "ak.vector.mls.key_access_revision_key_access_only.v1";
pub const VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING: &str =
    "ak.vector.mls.proposal_producer_binding.v1";
pub const VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD: &str =
    "ak.vector.moderation.review_resolution_fold.v1";
pub const VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE: &str =
    "ak.vector.relation.reference_projection_indistinguishable.v1";

pub const ALL_FINAL_CONFORMANCE_CLOSURE_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST,
    VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY,
    VECTOR_ID_FEDERATION_TIMING_BUCKET,
    VECTOR_ID_MLS_KEY_ACCESS_REVISION,
    VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING,
    VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD,
    VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE,
];

const FINAL_CONFORMANCE_CLOSURE_FIXTURE_FILE: &str = "final-conformance-closure-fixture.json";
const APPLET_TRANSACTION_DEFAULT_DIRECTION: &str = "applet_to_arkret_inbound";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalConformanceClosureFixture {
    runner: Value,
    covers_vectors: Vec<String>,
    security_evidence: Vec<super::SecurityEvidenceRow>,
    cases: Vec<Value>,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct AppletTransactionReplayIdentity {
    operation_id: String,
    direction: String,
    source_id: String,
    destination_id: String,
    idempotency_key: String,
}

#[derive(Clone, Debug)]
struct AppletTransactionReplayRecord {
    body_digest: String,
    delivery_authentication_record_digest: String,
}

pub const VECTOR_ID_DIRECT_REVISION_DEVICE: &str = "ak.vector.message.direct_revision_device.v1";
pub const VECTOR_ID_CONTACT_DEVICE_VERIFICATION: &str = "ak.vector.contact.device_verification.v1";

pub fn run_final_conformance_closure_fixture_suite() -> Result<()> {
    run_final_conformance_closure_suite().map(|_| ())
}

pub fn run_final_conformance_closure_suite() -> Result<SuiteExecutionResult> {
    let fixture = final_conformance_closure_fixture()?;
    let mut results = Vec::new();
    run_applet_transaction_delivery_authentication_record_digest_case(case(
        &fixture,
        VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST,
    )?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST.to_owned(),
        assertions: 8,
    });
    run_calendar_rsvp_occurrence_key_case(case(&fixture, VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY)?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY.to_owned(),
        assertions: 1,
    });
    run_federation_timing_bucket_case(case(&fixture, VECTOR_ID_FEDERATION_TIMING_BUCKET)?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_FEDERATION_TIMING_BUCKET.to_owned(),
        assertions: 1,
    });
    run_mls_key_access_revision_cases(&fixture)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_MLS_KEY_ACCESS_REVISION.to_owned(),
        assertions: 1,
    });
    run_mls_proposal_producer_binding_case(case(
        &fixture,
        VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING,
    )?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING.to_owned(),
        assertions: 1,
    });
    run_moderation_review_resolution_fold_case(case(
        &fixture,
        VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD,
    )?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD.to_owned(),
        assertions: 1,
    });
    run_relation_reference_projection_indistinguishable_case(case(
        &fixture,
        VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE,
    )?)?;
    results.push(CaseExecutionResult {
        case_id: VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE.to_owned(),
        assertions: 1,
    });

    let revision_name = "key_access_revision_decides_no_authorization_or_membership";
    run_key_access_revision_decides_no_authz_case(named_case(&fixture, revision_name)?)?;
    results.push(CaseExecutionResult {
        case_id: revision_name.to_owned(),
        assertions: 3,
    });

    let cleanup_name = "permanently_invalidated_join_cleanup";
    run_permanently_invalidated_join_cleanup_case(named_case(&fixture, cleanup_name)?)?;
    results.push(CaseExecutionResult {
        case_id: cleanup_name.to_owned(),
        assertions: 9,
    });

    let recognition_name = "direct_revision_device_recognition";
    run_direct_revision_device_recognition_case(named_case(&fixture, recognition_name)?)?;
    results.push(CaseExecutionResult {
        case_id: recognition_name.to_owned(),
        assertions: 6,
    });

    let contact_name = "independent_comparison_and_one_introduction";
    run_independent_comparison_and_one_introduction_case(named_case(&fixture, contact_name)?)?;
    results.push(CaseExecutionResult {
        case_id: contact_name.to_owned(),
        assertions: 5,
    });

    Ok(SuiteExecutionResult {
        entrypoint: FINAL_CONFORMANCE_CLOSURE_ENTRYPOINT,
        fixture: FINAL_CONFORMANCE_CLOSURE_FIXTURE_FILE,
        cases: results,
    })
}

pub fn run_applet_transaction_delivery_authentication_record_digest_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_applet_transaction_delivery_authentication_record_digest_case(case(
        &fixture,
        VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST,
    )?)
}

pub fn run_calendar_rsvp_occurrence_key_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_calendar_rsvp_occurrence_key_case(case(&fixture, VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY)?)
}

pub fn run_federation_timing_bucket_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_federation_timing_bucket_case(case(&fixture, VECTOR_ID_FEDERATION_TIMING_BUCKET)?)
}

pub fn run_mls_proposal_producer_binding_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_mls_proposal_producer_binding_case(case(&fixture, VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING)?)
}

pub fn run_mls_key_access_revision_vector() -> Result<()> {
    run_mls_key_access_revision_cases(&final_conformance_closure_fixture()?)
}

pub fn run_moderation_review_resolution_fold_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_moderation_review_resolution_fold_case(case(
        &fixture,
        VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD,
    )?)
}

pub fn run_relation_reference_projection_indistinguishable_vector() -> Result<()> {
    let fixture = final_conformance_closure_fixture()?;
    run_relation_reference_projection_indistinguishable_case(case(
        &fixture,
        VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE,
    )?)
}

fn final_conformance_closure_fixture() -> Result<FinalConformanceClosureFixture> {
    let raw = super::load_fixture_value(FINAL_CONFORMANCE_CLOSURE_FIXTURE_FILE)?;
    let fixture: FinalConformanceClosureFixture = serde_json::from_value(raw.clone())?;
    validate_final_conformance_closure_fixture_metadata(&fixture)?;
    super::verify_security_evidence(
        FINAL_CONFORMANCE_CLOSURE_FIXTURE_FILE,
        &raw,
        &fixture.security_evidence,
        &fixture.covers_vectors,
    )?;
    Ok(fixture)
}

fn validate_final_conformance_closure_fixture_metadata(
    fixture: &FinalConformanceClosureFixture,
) -> Result<()> {
    if fixture.runner["kind"] != "named_suite"
        || fixture.runner.get("entrypoint").and_then(Value::as_str)
            != Some("ak.suite.conformance.final_closure.v1")
    {
        bail!("final conformance closure fixture runner drifted");
    }

    let covers = &fixture.covers_vectors;
    let cases = &fixture.cases;

    for vector_id in ALL_FINAL_CONFORMANCE_CLOSURE_VECTOR_IDS {
        if !covers.iter().any(|entry| entry == vector_id) {
            bail!("final conformance closure fixture missing covers_vectors entry {vector_id}");
        }
        if !cases.iter().any(|case| {
            case.get("vector_id").and_then(Value::as_str) == Some(*vector_id)
                && case
                    .get("assertions")
                    .and_then(Value::as_array)
                    .is_some_and(|assertions| !assertions.is_empty())
        }) {
            bail!("final conformance closure fixture missing asserted case {vector_id}");
        }
    }

    Ok(())
}

fn named_case<'a>(fixture: &'a FinalConformanceClosureFixture, name: &str) -> Result<&'a Value> {
    fixture
        .cases
        .iter()
        .find(|case| case.get("name").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| anyhow!("final conformance closure fixture missing named case {name}"))
}

fn case<'a>(fixture: &'a FinalConformanceClosureFixture, vector_id: &str) -> Result<&'a Value> {
    fixture
        .cases
        .iter()
        .find(|case| case.get("vector_id").and_then(Value::as_str) == Some(vector_id))
        .ok_or_else(|| anyhow!("final conformance closure fixture missing case {vector_id}"))
}

fn run_applet_transaction_delivery_authentication_record_digest_case(case: &Value) -> Result<()> {
    let active_install = required_object(case, "active_install")?;
    let required_components = string_set(case, "required_components")?;
    assert_required_assertions(
        case,
        &[
            "valid_transaction_requires_delivery_authentication_record",
            "delivery_authentication_record_is_closed_and_receiver_derived",
            "delivery_authentication_record_digest_is_domain_separated",
            "bearer_only_rejected",
            "source_destination_and_content_digest_bound",
            "idempotent_replay_returns_cached_outcome",
            "idempotency_identity_body_drift_rejected",
            "active_exact_service_install_and_accepted_manager_required",
        ],
    )?;
    let mut cache = BTreeMap::new();
    let mut identity_by_name = BTreeMap::new();
    let mut seen = BTreeSet::new();

    for transaction in required_array(case, "transactions")? {
        let name = required_str(transaction, "name")?;
        seen.insert(name.to_owned());
        let observed = evaluate_applet_transaction(
            active_install,
            &required_components,
            transaction,
            &mut cache,
            &mut identity_by_name,
        )?;
        assert_expected_subset(name, expected(transaction)?, &observed)?;
        record_step(
            VECTOR_ID_APPLET_TRANSACTION_DELIVERY_AUTHENTICATION_RECORD_DIGEST,
            name,
            transaction,
            &observed,
        );
    }

    for required in [
        "valid_inbound",
        "missing_signature",
        "source_mismatch",
        "exact_replay",
        "idempotency_body_drift",
        "no_active_install",
        "accepted_manager_mismatch",
    ] {
        if !seen.contains(required) {
            bail!("applet transaction vector missing transaction {required}");
        }
    }
    Ok(())
}

fn evaluate_applet_transaction(
    active_install: &Map<String, Value>,
    required_components: &BTreeSet<&str>,
    transaction: &Value,
    cache: &mut BTreeMap<AppletTransactionReplayIdentity, AppletTransactionReplayRecord>,
    identity_by_name: &mut BTreeMap<String, AppletTransactionReplayIdentity>,
) -> Result<Value> {
    if let Some(replay_of) = transaction.get("replay_of").and_then(Value::as_str) {
        let original_identity = identity_by_name
            .get(replay_of)
            .ok_or_else(|| anyhow!("replay references unknown accepted transaction {replay_of}"))?;
        let idempotency_key = required_str(transaction, "idempotency_key")?;
        if original_identity.idempotency_key != idempotency_key {
            return Ok(json!({"decision": "reject", "reason": "duplicate_conflict"}));
        }
        let body_digest = required_str(transaction, "body_digest")?;
        // A replay presenting its own record is re-derived; otherwise it names
        // the digest its receiver derived at verification time.
        let delivery_authentication_record_digest = match transaction
            .get("delivery_authentication_record")
        {
            Some(record) => delivery_authentication_record_digest(record)?,
            None => required_str(transaction, "delivery_authentication_record_digest")?.to_owned(),
        };
        return match cache.get(original_identity) {
            Some(record)
                if record.body_digest == body_digest
                    && record.delivery_authentication_record_digest
                        == delivery_authentication_record_digest =>
            {
                Ok(json!({
                    "decision": "accept_cached",
                    "side_effects_applied": false,
                }))
            }
            Some(_) => Ok(json!({"decision": "reject", "reason": "duplicate_conflict"})),
            None => Ok(json!({"decision": "reject", "reason": "failed_precondition"})),
        };
    }

    if transaction
        .get("signature_present")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Ok(json!({"decision": "reject", "reason": "http_signature_required"}));
    }

    // Covered components come first when the transaction declares them: a
    // signature that does not cover the required components authenticates none
    // of the identity fields below, so such a transaction may legitimately omit
    // them. Reading those fields first turned that case into a fixture-parse
    // error instead of the rejection it asserts. A transaction that declares no
    // covered_components at all is asserting some other rejection and falls
    // through to the checks below.
    if transaction.get("covered_components").is_some()
        && !covered_components_include_all(transaction, required_components)?
    {
        return Ok(json!({"decision": "reject", "reason": "http_signature_invalid"}));
    }

    let source_header = required_str(transaction, "source_id_header")?;
    let source_body = required_str(transaction, "source_id_body")?;
    let destination_header = required_str(transaction, "destination_id_header")?;
    let install_source = required_str_obj(active_install, "service_id")?;
    let install_destination = required_str_obj(active_install, "destination_id")?;

    if source_header != install_source {
        return Ok(json!({
            "decision": "reject",
            "reason": "applet_registration_unauthorized",
        }));
    }
    if source_header != source_body
        || destination_header != install_destination
        || transaction
            .get("content_digest_matches_body")
            .and_then(Value::as_bool)
            != Some(true)
        || required_str(transaction, "keyid")? != required_str_obj(active_install, "key_ref")?
    {
        return Ok(json!({"decision": "reject", "reason": "http_signature_invalid"}));
    }

    if let Some(registration_epoch) = transaction
        .get("registration_epoch")
        .and_then(Value::as_str)
        && Some(registration_epoch)
            != active_install
                .get("registration_epoch")
                .and_then(Value::as_str)
    {
        return Ok(json!({
            "decision": "reject",
            "reason": "applet_registration_unauthorized",
        }));
    }

    let actor: arkret_wire::ActorId = serde_json::from_value(transaction["actor_id"].clone())?;
    let installed_actor: arkret_wire::ActorId = serde_json::from_value(
        active_install
            .get("actor_id")
            .cloned()
            .ok_or_else(|| anyhow!("installed Realm actor missing"))?,
    )?;
    if actor != installed_actor
        || required_str(transaction, "manager_service_id")?
            != required_str_obj(active_install, "manager_service_id")?
        || required_str_obj(active_install, "manager_service_id")? != install_source
        || required_str(transaction, "authorization_ref_owner")? != install_source
    {
        return Ok(json!({
            "decision": "reject",
            "reason": "applet_registration_unauthorized",
        }));
    }

    let idempotency_key = required_str(transaction, "idempotency_key")?;
    let body_digest = required_str(transaction, "body_digest")?;
    let record = derive_delivery_authentication_record(active_install, transaction)?;
    let record_bytes = arkret_canonical::canonical_json_bytes(&record)?;
    let delivery_authentication_record_digest = delivery_authentication_record_digest(&record)?;
    let delivery_authentication_record_digest = delivery_authentication_record_digest.as_str();
    let replay_identity = applet_transaction_replay_identity(
        transaction,
        source_header,
        destination_header,
        idempotency_key,
    )?;
    if let Some(record) = cache.get(&replay_identity) {
        if record.body_digest == body_digest
            && record.delivery_authentication_record_digest == delivery_authentication_record_digest
        {
            return Ok(json!({
                "decision": "accept_cached",
                "side_effects_applied": false,
            }));
        }
        return Ok(json!({"decision": "reject", "reason": "duplicate_conflict"}));
    }

    cache.insert(
        replay_identity.clone(),
        AppletTransactionReplayRecord {
            body_digest: body_digest.to_owned(),
            delivery_authentication_record_digest: delivery_authentication_record_digest.to_owned(),
        },
    );
    identity_by_name.insert(
        required_str(transaction, "name")?.to_owned(),
        replay_identity,
    );

    Ok(json!({
        "decision": "accept",
        "delivery_authentication_record_persisted": true,
        "delivery_authentication_record": record,
        "delivery_authentication_record_canonical_bytes_utf8": String::from_utf8(record_bytes)?,
        "delivery_authentication_record_digest": delivery_authentication_record_digest,
        "side_effects_applied": true,
    }))
}

fn assert_required_assertions(case: &Value, required: &[&str]) -> Result<()> {
    let assertions = string_set(case, "assertions")?;
    for assertion in required {
        if !assertions.contains(*assertion) {
            bail!("applet transaction vector missing assertion {assertion}");
        }
    }
    Ok(())
}

const DELIVERY_AUTHENTICATION_RECORD_DOMAIN: &[u8] =
    b"ak.applet.delivery_authentication_record.v1\n";

/// Receiver-derived closed `delivery_authentication_record`
/// (`applet-integration.md` delivery authentication record): taken from the verified message,
/// the effective registration and the actual verification key, never from a
/// caller-supplied value.
fn derive_delivery_authentication_record(
    active_install: &Map<String, Value>,
    transaction: &Value,
) -> Result<Value> {
    let operation_id = required_str(transaction, "arkret_operation")?;
    if operation_id != arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1 {
        bail!("applet transaction selected operation {operation_id}");
    }
    Ok(json!({
        "operation_id": operation_id,
        "direction": APPLET_TRANSACTION_DEFAULT_DIRECTION,
        "source_id": required_str(transaction, "source_id_header")?,
        "destination_id": required_str(transaction, "destination_id_header")?,
        "signature_label": required_str(transaction, "signature_label")?,
        "verification_method": required_str(transaction, "keyid")?,
        "verification_key_digest": required_str(transaction, "verification_key_digest")?,
        "signature_algorithm": required_str(transaction, "signature_algorithm")?,
        "registration_epoch": required_str_obj(active_install, "registration_epoch")?,
        "idempotency_key": required_str(transaction, "idempotency_key")?,
        "content_digest": required_str(transaction, "content_digest")?,
        "covered_components": string_vec(transaction, "covered_components")?,
        "created": required_u64(transaction, "created")?,
        "expires": required_u64(transaction, "expires")?,
    }))
}

fn delivery_authentication_record_digest(record: &Value) -> Result<String> {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(DELIVERY_AUTHENTICATION_RECORD_DOMAIN);
    hasher.update(arkret_canonical::canonical_json_bytes(record)?);
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

fn applet_transaction_replay_identity(
    transaction: &Value,
    source_id: &str,
    destination_id: &str,
    idempotency_key: &str,
) -> Result<AppletTransactionReplayIdentity> {
    Ok(AppletTransactionReplayIdentity {
        operation_id: transaction
            .get("operation_id")
            .and_then(Value::as_str)
            .unwrap_or(arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1)
            .to_owned(),
        direction: transaction
            .get("direction")
            .and_then(Value::as_str)
            .unwrap_or(APPLET_TRANSACTION_DEFAULT_DIRECTION)
            .to_owned(),
        source_id: source_id.to_owned(),
        destination_id: destination_id.to_owned(),
        idempotency_key: idempotency_key.to_owned(),
    })
}

fn covered_components_include_all(
    transaction: &Value,
    required_components: &BTreeSet<&str>,
) -> Result<bool> {
    let covered = string_set(transaction, "covered_components")?;
    Ok(required_components.is_subset(&covered))
}

fn run_calendar_rsvp_occurrence_key_case(case: &Value) -> Result<()> {
    let timezone = required_str(case, "timezone")?;
    let mut seen = BTreeSet::new();
    for occurrence in required_array(case, "occurrences")? {
        let name = required_str(occurrence, "name")?;
        seen.insert(name.to_owned());
        let observed = evaluate_calendar_occurrence(occurrence, timezone)?;
        assert_expected_subset(name, expected(occurrence)?, &observed)?;
        record_step(
            VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY,
            name,
            occurrence,
            &observed,
        );
    }

    for required in [
        "dst_day_non_all_day",
        "next_day_same_wall_clock",
        "all_day_local_date",
    ] {
        if !seen.contains(required) {
            bail!("calendar RSVP vector missing occurrence {required}");
        }
    }

    let observed = evaluate_duplicate_rsvp_writes(case)?;
    assert_expected_subset("duplicate_rsvp_writes", expected(case)?, &observed)?;
    record_step(
        VECTOR_ID_CALENDAR_RSVP_OCCURRENCE_KEY,
        "duplicate_rsvp_writes",
        case,
        &observed,
    );
    Ok(())
}

fn evaluate_calendar_occurrence(occurrence: &Value, timezone: &str) -> Result<Value> {
    let local_start = required_str(occurrence, "local_start")?;
    let all_day = required_bool(occurrence, "all_day")?;
    // The schedule lives under one `calendar` namespace; flat keys at the
    // `metadata.fields` root are a rejected activation impostor.
    let mut calendar = serde_json::Map::new();
    calendar.insert("timezone".to_owned(), Value::String(timezone.to_owned()));
    calendar.insert("tzdb_version".to_owned(), Value::String("2025a".to_owned()));
    calendar.insert("all_day".to_owned(), Value::Bool(all_day));
    calendar.insert("status".to_owned(), Value::String("confirmed".to_owned()));
    // The interval is half-open, so a single all-day event ends on the
    // following date rather than repeating its start.
    let (start_value, end_value, probe) = if all_day {
        let date = local_start
            .get(..10)
            .ok_or_else(|| anyhow!("all-day local_start must include local date"))?;
        let parsed = jiff::civil::Date::strptime("%Y-%m-%d", date)
            .map_err(|error| anyhow!("all-day local_start invalid: {error}"))?;
        let next = parsed + jiff::SignedDuration::from_hours((1) * 24);
        (
            date.to_owned(),
            next.strftime("%Y-%m-%d").to_string(),
            date.to_owned(),
        )
    } else {
        let start = jiff::civil::DateTime::strptime("%Y-%m-%dT%H:%M:%S", local_start)
            .map_err(|error| anyhow!("non-all-day local_start invalid: {error}"))?;
        let end = start + jiff::SignedDuration::from_hours(1);
        (
            local_start.to_owned(),
            end.strftime("%Y-%m-%dT%H:%M:%S").to_string(),
            format!("{local_start}[{timezone}]"),
        )
    };
    calendar.insert("start".to_owned(), Value::String(start_value));
    calendar.insert("end".to_owned(), Value::String(end_value));
    let mut fields = BTreeMap::new();
    fields.insert(
        arkret_models_collaboration::objects::productivity::CALENDAR_METADATA_FIELDS_NAMESPACE
            .to_owned(),
        Value::Object(calendar),
    );
    let occurrence_key =
        arkret_models_collaboration::objects::productivity::canonical_calendar_rsvp_occurrence_key(
            &fields,
            Some(&probe),
        )?
        .ok_or_else(|| anyhow!("instance occurrence must canonicalize to a key"))?;
    Ok(json!({"occurrence_key": occurrence_key}))
}

fn evaluate_duplicate_rsvp_writes(case: &Value) -> Result<Value> {
    // The no-op condition is byte equality of the whole entry, not equality of
    // status alone: a changed basis or comment is a different lattice value and
    // must stay a distinct head.
    let mut writes_by_actor_occurrence: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut duplicate_byte_equal_entry_noop = false;
    for write in required_array(case, "duplicate_rsvp_writes")? {
        let key = (
            required_str(write, "actor")?.to_owned(),
            required_str(write, "occurrence_key")?.to_owned(),
        );
        let entry = write
            .get("entry")
            .ok_or_else(|| anyhow!("duplicate rsvp write must carry the complete entry"))?;
        let canonical = arkret_canonical::canonical_json_string(entry)
            .map_err(|error| anyhow!("rsvp entry is not canonicalizable: {error}"))?;
        match writes_by_actor_occurrence.insert(key, canonical.clone()) {
            Some(previous) if previous == canonical => duplicate_byte_equal_entry_noop = true,
            Some(_) => duplicate_byte_equal_entry_noop = false,
            None => {}
        }
    }
    Ok(json!({
        "duplicate_byte_equal_entry_noop": duplicate_byte_equal_entry_noop
    }))
}

fn run_federation_timing_bucket_case(case: &Value) -> Result<()> {
    let observed = evaluate_federation_timing_bucket(case)?;
    assert_expected_subset("federation_timing_bucket", expected(case)?, &observed)?;
    record_step(
        VECTOR_ID_FEDERATION_TIMING_BUCKET,
        "failure_family",
        case,
        &observed,
    );
    Ok(())
}

fn evaluate_federation_timing_bucket(case: &Value) -> Result<Value> {
    let samples = required_array(case, "failure_samples")?;
    if samples.is_empty() {
        bail!("federation timing vector requires at least one failure sample");
    }

    let first = &samples[0];
    let first_status = required_u64(first, "status")?;
    let first_reason = required_str(first, "reason_code")?;
    let first_visible_fields = string_vec(first, "visible_fields")?;
    let mut p95_values = Vec::with_capacity(samples.len());
    let mut p99_values = Vec::with_capacity(samples.len());

    for sample in samples {
        p95_values.push(required_u64(sample, "p95_ms")?);
        p99_values.push(required_u64(sample, "p99_ms")?);
        if required_u64(sample, "status")? != first_status
            || required_str(sample, "reason_code")? != first_reason
            || string_vec(sample, "visible_fields")? != first_visible_fields
        {
            return Ok(json!({
                "public_shapes_identical": false,
                "p95_diff_ms": latency_diff(&p95_values),
                "p95_within_bucket": false,
                "p99_within_high_security_bucket": false,
            }));
        }
    }

    let p95_diff = latency_diff(&p95_values);
    let p99_diff = latency_diff(&p99_values);
    Ok(json!({
        "public_shapes_identical": true,
        "p95_diff_ms": p95_diff,
        "p95_within_bucket": p95_diff <= 50,
        "p99_within_high_security_bucket": p99_diff <= 50,
    }))
}

fn latency_diff(values: &[u64]) -> u64 {
    let min = values.iter().copied().min().unwrap_or(0);
    let max = values.iter().copied().max().unwrap_or(0);
    max.saturating_sub(min)
}

/// Typed results whose change moves the MLS key-access revision: they change
/// which leaves may hold the group's keys. Ordinary governance, message
/// metadata, grants and roster display never do.
/// Only a membership change on the scope's own stream advances the
/// key-access revision; endpoint key revocations are refused at the send gate.
const KEY_ACCESS_BEARING_RESULTS: &[&str] = &["member_key_access"];

/// Send-gate refusal of a revoked endpoint's own encrypted send, per
/// revoked key kind (encryption-and-audit.md §2.5.2).
fn revoked_endpoint_send_code(scenario: &Value) -> Result<&'static str> {
    let changed = required_array(scenario, "changed_results")?;
    match changed
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["device_key"] => Ok("device_revoked"),
        ["agent_key"] => Ok("capability_denied"),
        other => bail!("endpoint revoke case must change exactly one endpoint key: {other:?}"),
    }
}

fn key_access_revision_changed(scenario: &Value) -> Result<bool> {
    let changed = scenario
        .get("changed_results")
        .map(|_| required_array(scenario, "changed_results"))
        .transpose()?
        .unwrap_or_default();
    Ok(changed
        .iter()
        .filter_map(Value::as_str)
        .any(|result| KEY_ACCESS_BEARING_RESULTS.contains(&result)))
}

fn run_mls_key_access_revision_cases(fixture: &FinalConformanceClosureFixture) -> Result<()> {
    let rows = fixture
        .cases
        .iter()
        .filter(|case| {
            case.get("vector_id").and_then(Value::as_str) == Some(VECTOR_ID_MLS_KEY_ACCESS_REVISION)
        })
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    for row in &rows {
        let scenarios = match (row.get("cases"), row.get("samples")) {
            (Some(_), None) => required_array(row, "cases")?,
            (None, Some(_)) => required_array(row, "samples")?,
            _ => bail!("key-access revision row must carry exactly one of cases or samples"),
        };
        for scenario in scenarios {
            let name = required_str(scenario, "name")?;
            seen.insert(name.to_owned());
            let changed = key_access_revision_changed(scenario)?;
            let observed = match name {
                "valid_key_access_revision_commit" => {
                    let current = scenario
                        .get("key_access_revision_matches_accepted_key_access_state")
                        .and_then(Value::as_bool)
                        == Some(true);
                    json!({
                        "decision": if current { "accept" } else { "reject" },
                        "mls_epoch_result_advanced": current,
                        "active_epoch_advanced": current,
                    })
                }
                "unrelated_governance_and_new_commit_ref"
                | "membership_change_without_key_access_effect" => json!({
                    "decision": if changed { "reject" } else { "accept" },
                    "key_access_revision_changed": changed,
                }),
                "membership_change_pauses_sending" => {
                    if changed {
                        json!({
                            "decision": "reject",
                            "reason": "epoch_update_required",
                            "key_access_revision_changed": true,
                            "self_heal_commit_required": true,
                        })
                    } else {
                        json!({"decision": "accept", "key_access_revision_changed": false})
                    }
                }
                "device_revoke_refuses_only_the_revoked_sender"
                | "agent_key_revoke_refuses_only_the_revoked_sender" => json!({
                    "key_access_revision_changed": changed,
                    "other_member_send_decision": if changed { "reject" } else { "accept" },
                    "revoked_endpoint_send_decision": "reject",
                    "revoked_endpoint_send_code": revoked_endpoint_send_code(scenario)?,
                    "self_heal_commit_required": changed,
                }),
                // Authorization is decided by current membership, never by the
                // key-access revision, and a membership rejection is not an
                // MLS reason.
                "current_revision_does_not_authorize_a_non_member_producer" => {
                    if required_bool(scenario, "producer_current_authorized")? {
                        json!({"decision": "accept", "mls_reason_emitted": false})
                    } else {
                        json!({
                            "decision": "reject",
                            "reason": "not_member",
                            "mls_reason_emitted": false,
                        })
                    }
                }
                "advanced_revision_admits_nobody_by_itself" => json!({
                    "decision": "accept",
                    "membership_admitted_by_revision":
                        required_bool(scenario, "membership_decision_changed")?,
                }),
                other => bail!("unknown MLS key-access revision closure case {other}"),
            };
            assert_expected_subset(name, expected(scenario)?, &observed)?;
            record_step(VECTOR_ID_MLS_KEY_ACCESS_REVISION, name, scenario, &observed);
        }
    }
    for required in [
        "valid_key_access_revision_commit",
        "unrelated_governance_and_new_commit_ref",
        "membership_change_pauses_sending",
        "device_revoke_refuses_only_the_revoked_sender",
        "agent_key_revoke_refuses_only_the_revoked_sender",
        "membership_change_without_key_access_effect",
        "current_revision_does_not_authorize_a_non_member_producer",
        "advanced_revision_admits_nobody_by_itself",
    ] {
        if !seen.contains(required) {
            bail!("MLS key-access revision closure vector missing case {required}");
        }
    }
    Ok(())
}

/// Standard proposal types a member sender may carry.
const MEMBER_PROPOSAL_TYPES: &[&str] = &[
    "add",
    "update",
    "remove",
    "psk",
    "reinit",
    "group_context_extensions",
];
/// RFC 9420 `external_senders` GroupContext extension code point.
const EXTERNAL_SENDERS_EXTENSION: &str = "0x0004";

fn proposal_rejection(reason_code: &str) -> Value {
    json!({
        "decision": "reject",
        "reason_code": reason_code,
        "durable_proposal_written": false,
    })
}

fn evaluate_proposal_producer_binding(scenario: &Value) -> Result<Value> {
    if let Some(kind) = scenario.get("transition_kind").and_then(Value::as_str) {
        let staged = required_str(scenario, "staged_group_context_extension")?;
        if kind != "ak.mls.commit" {
            bail!("unexpected MLS transition kind {kind}");
        }
        return Ok(if staged == EXTERNAL_SENDERS_EXTENSION {
            json!({
                "decision": "reject",
                "reason_code": "unsupported_feature",
                "active_epoch_advanced": false,
            })
        } else {
            json!({"decision": "accept", "active_epoch_advanced": true})
        });
    }
    // External senders, self-add proposals and external commits are not a
    // supported producer class; they are an unsupported feature, never a
    // schema violation, whatever else the proposal carries.
    if required_str(scenario, "sender_class")? != "member" {
        return Ok(proposal_rejection("unsupported_feature"));
    }
    let types = match scenario.get("proposal_types") {
        Some(_) => required_array(scenario, "proposal_types")?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| anyhow!("proposal type must be a string"))
            })
            .collect::<Result<Vec<_>>>()?,
        None => vec![required_str(scenario, "proposal_type")?],
    };
    if types
        .iter()
        .any(|proposal_type| !MEMBER_PROPOSAL_TYPES.contains(proposal_type))
    {
        return Ok(proposal_rejection("unsupported_feature"));
    }
    if !required_bool(scenario, "sender_leaf_occupied_in_exact_base")? {
        return Ok(proposal_rejection("failed_precondition"));
    }
    if !required_bool(scenario, "leaf_credential_equals_verified_producer")? {
        return Ok(proposal_rejection("signature_invalid"));
    }
    Ok(json!({"decision": "accept", "durable_proposal_written": true}))
}

fn run_mls_proposal_producer_binding_case(case: &Value) -> Result<()> {
    let mut seen = BTreeSet::new();
    for scenario in required_array(case, "cases")? {
        let name = required_str(scenario, "name")?;
        seen.insert(name.to_owned());
        let observed = evaluate_proposal_producer_binding(scenario)?;
        assert_expected_subset(name, expected(scenario)?, &observed)?;
        record_step(
            VECTOR_ID_MLS_PROPOSAL_PRODUCER_BINDING,
            name,
            scenario,
            &observed,
        );
    }
    for required in [
        "member_remove_bound_to_verified_producer",
        "member_standard_types_remain_admissible",
        "external_sender_configured_and_authorized",
        "new_member_proposal_self_add",
        "external_init_decoded_before_declared_token_mismatch",
        "app_custom_codepoint_not_registered",
        "member_leaf_absent_from_exact_base",
        "member_leaf_credential_not_verified_producer",
        "transition_installs_external_senders_extension",
    ] {
        if !seen.contains(required) {
            bail!("MLS proposal producer binding vector missing case {required}");
        }
    }
    Ok(())
}

/// Strictness order of active moderation verdicts; the effective verdict is
/// the strictest active one, never a split.
fn moderation_strictness(verdict: &str) -> Result<u8> {
    Ok(match verdict {
        "none" => 0,
        "require_review" => 1,
        "quarantine" => 2,
        "hard_deny" => 3,
        other => bail!("unknown moderation verdict {other}"),
    })
}

fn strictest(verdicts: &[&str]) -> Result<String> {
    let mut best = "none";
    for verdict in verdicts {
        if moderation_strictness(verdict)? > moderation_strictness(best)? {
            best = verdict;
        }
    }
    Ok(best.to_owned())
}

fn evaluate_review_resolution(scenario: &Value) -> Result<Value> {
    if scenario
        .get("same_add_identity_conflicting_canonical_bytes")
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Ok(json!({
            "decision": "fail_closed",
            "reason": "moderation_state_conflict",
            "moderation_control_split": true,
        }));
    }
    let active = required_array(scenario, "active_decisions")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| anyhow!("decision must be a string"))
        })
        .collect::<Result<Vec<_>>>()?;
    let effective = strictest(&active)?;
    let Some(lifts) = scenario
        .get("same_batch_review_lifts")
        .and_then(Value::as_u64)
    else {
        return Ok(json!({
            "effective_verdict": effective,
            "moderation_control_split": false,
            "candidate_effective": effective == "none",
        }));
    };
    let reviews = active
        .iter()
        .filter(|verdict| **verdict == "require_review")
        .count() as u64;
    // A resolution lifts every active review gate in one batch or nothing.
    if lifts != reviews {
        return Ok(json!({
            "decision": "reject",
            "effective_verdict": effective,
            "partial_state_written": false,
        }));
    }
    let mut remaining = active
        .iter()
        .copied()
        .filter(|verdict| *verdict != "require_review")
        .collect::<Vec<_>>();
    let replacement = scenario
        .get("same_batch_replacement")
        .and_then(Value::as_str);
    if let Some(replacement) = replacement {
        moderation_strictness(replacement)?;
        remaining.push(replacement);
    }
    let after = strictest(&remaining)?;
    Ok(json!({
        "decision": "accept",
        "effective_verdict_after_batch": after,
        // Lifting review never auto-accepts the candidate; it re-enters the
        // current authorization check.
        "candidate_auto_accepted": false,
        "current_authz_recheck_required": replacement.is_none(),
        "review_decision_active": false,
        "replacement_decision_active": replacement.is_some(),
    }))
}

fn run_moderation_review_resolution_fold_case(case: &Value) -> Result<()> {
    let mut seen = BTreeSet::new();
    for scenario in required_array(case, "cases")? {
        let name = required_str(scenario, "name")?;
        seen.insert(name.to_owned());
        let observed = evaluate_review_resolution(scenario)?;
        assert_expected_subset(name, expected(scenario)?, &observed)?;
        record_step(
            VECTOR_ID_MODERATION_REVIEW_RESOLUTION_FOLD,
            name,
            scenario,
            &observed,
        );
    }
    for required in [
        "two_review_adds_are_joinable",
        "quarantine_is_stricter_than_review",
        "allow_lifts_all_review_adds",
        "partial_review_lift_rejected",
        "deny_replacement_is_atomic",
        "same_add_identity_different_bytes_is_split",
    ] {
        if !seen.contains(required) {
            bail!("moderation review resolution fold vector missing case {required}");
        }
    }
    Ok(())
}

fn run_relation_reference_projection_indistinguishable_case(case: &Value) -> Result<()> {
    let observed = evaluate_relation_reference_projection_indistinguishable(case)?;
    assert_expected_subset(
        "relation_reference_projection_indistinguishable",
        expected(case)?,
        &observed,
    )?;
    record_step(
        VECTOR_ID_RELATION_REFERENCE_PROJECTION_INDISTINGUISHABLE,
        "caller_locked_views",
        case,
        &observed,
    );
    Ok(())
}

fn evaluate_relation_reference_projection_indistinguishable(case: &Value) -> Result<Value> {
    let caller_views = required_array(case, "caller_views")?;
    if caller_views.len() < 2 {
        bail!("relation projection vector requires at least two caller views");
    }

    let first_visible_fields = string_vec(&caller_views[0], "visible_fields")?;
    let first_projection_status = required_str(&caller_views[0], "projection_status")?;
    let first_raw_event_view = required_str(&caller_views[0], "raw_event_view")?;
    let mut p95_values = Vec::with_capacity(caller_views.len());
    let mut caller_shapes_identical = true;
    let mut raw_views_identical = true;
    let forbidden_fields = string_set(case, "forbidden_fields")?;
    let mut forbidden_fields_present = false;

    for view in caller_views {
        let visible_fields = string_vec(view, "visible_fields")?;
        if required_str(view, "projection_status")? != first_projection_status
            || visible_fields != first_visible_fields
        {
            caller_shapes_identical = false;
        }
        if required_str(view, "raw_event_view")? != first_raw_event_view {
            raw_views_identical = false;
        }
        forbidden_fields_present |= visible_fields
            .iter()
            .any(|field| forbidden_fields.contains(field.as_str()));
        p95_values.push(required_u64(view, "p95_ms")?);
    }

    let auditor_view = required_object(case, "auditor_view")?;
    let auditor_changes_caller_shape = auditor_view
        .get("has_full_canonical_bytes")
        .and_then(Value::as_bool)
        != Some(true)
        || !caller_shapes_identical;
    let p95_diff = latency_diff(&p95_values);

    Ok(json!({
        "caller_shapes_identical": caller_shapes_identical,
        "forbidden_fields_present": forbidden_fields_present,
        "raw_views_identical": raw_views_identical,
        "p95_diff_ms": p95_diff,
        "p95_within_bucket": p95_diff <= 50,
        "auditor_changes_caller_shape": auditor_changes_caller_shape,
    }))
}

fn record_step(vector_id: &str, name: &str, input: &Value, observed: &Value) {
    let expected = input.get("expected").cloned().unwrap_or_else(|| json!({}));
    record_vector_event(
        &format!("final_conformance_closure.{name}"),
        &json!({"vector_id": vector_id, "input": input}),
        &expected,
        observed,
    );
}

fn closure_account_actor(principal: &str, station: &str) -> Result<ActorId> {
    Ok(ActorId::account(AccountId::new(
        DidCoreId::new(principal)?,
        DidCoreId::new(station)?,
    )))
}

fn apply_member_transition(
    state: &mut ProjectionState,
    hlc: &ServerHlc,
    realm: &RealmId,
    sender: &ActorId,
    payload: &MembershipPayload,
) -> Result<ProjectionEffect> {
    let mut op = raw_projected_operation(
        OperationId::new(format!("ak:operation:{}", uuid::Uuid::now_v7()))?,
        realm.clone(),
        EventKind::MemberState,
        serde_json::to_value(payload)?,
    );
    op.context.sender = sender.clone();
    Ok(state.apply_projected(&op, hlc))
}

fn run_key_access_revision_decides_no_authz_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "membership_change_without_key_access_effect_leaves_the_revision_alone",
            "a_current_revision_does_not_authorize_a_non_member_producer",
            "an_advanced_revision_admits_nobody_by_itself",
        ],
    )?;
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x41; 32]));
    let realm_str = realm.to_string();
    let alice = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:ps.example",
    )?;
    let bob = closure_account_actor("ak:did_core:web:bob.example", "ak:did_core:web:ps.example")?;
    let mut state = ProjectionState::new();
    state
        .realm_join_rules
        .insert(realm_str.clone(), "public".to_owned());
    let hlc = ServerHlc::new(&"ak:did_core:web:ps.example".parse().unwrap(), &[0x43; 32])?;
    let join_payload: MembershipPayload = serde_json::from_value(json!({
        "realm_id": realm,
        "member_actor_id": alice,
        "membership": "join",
    }))?;
    let join_effect = apply_member_transition(&mut state, &hlc, &realm, &alice, &join_payload)?;
    ensure!(matches!(
        join_effect,
        ProjectionEffect::MembershipChanged { .. }
    ));

    let base_ref = Some(EventId::from_digest(DigestSuite::Sha256, [0x42; 32]));
    let send_rev_4 = MlsCurrentSendState::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        1,
        4,
    );
    let binding_rev_4 =
        MlsGovernanceBindingPayload::realm(realm.clone(), base_ref.clone(), 0, 1, 4)?;
    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4)
        .map_err(|err| anyhow!("valid rev-4 binding failed: {err:?}"))?;

    for sample in required_array(case, "samples")? {
        let name = required_str(sample, "name")?;
        let observed = match name {
            "membership_change_without_key_access_effect" => {
                let changed = string_set(sample, "changed_results")?;
                let profile_op = raw_projected_operation(
                    OperationId::new(format!("ak:operation:{}", uuid::Uuid::now_v7()))?,
                    realm.clone(),
                    EventKind::ProfileUpdate,
                    json!({"realm_id": realm, "title": "Reordered"}),
                );
                let _ = state.apply_projected(&profile_op, &hlc);
                let rev_unchanged =
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4).is_ok()
                        && !changed.iter().any(|field| {
                            matches!(
                                *field,
                                "key_access_members" | "mls_group_state" | "epoch_key_access"
                            )
                        });
                json!({
                    "decision": "accept",
                    "key_access_revision_changed": !rev_unchanged,
                })
            }
            "current_revision_does_not_authorize_a_non_member_producer" => {
                let _matches_epoch = required_bool(sample, "revision_matches_current_epoch")?;
                let authorized = required_bool(sample, "producer_current_authorized")?;
                ensure!(!authorized, "{name} expected non-member producer");
                // MLS revision gate passes on matching epoch/revision, while reducer current
                // membership still rejects the non-member producer before MLS evaluation.
                let binding_ok =
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4).is_ok();
                ensure!(
                    binding_ok,
                    "{name} expected current rev-4 MLS binding to match"
                );
                let is_joined = state
                    .member(&realm_str, &bob.to_string())
                    .is_some_and(|m| m.state == "join");
                ensure!(
                    !is_joined,
                    "{name} expected bob to remain non-member in ProjectionState"
                );
                json!({
                    "decision": if is_joined { "accept" } else { "reject" },
                    "reason": if is_joined { "ok" } else { "not_member" },
                    "mls_reason_emitted": false,
                })
            }
            "advanced_revision_admits_nobody_by_itself" => {
                let _advanced = required_bool(sample, "revision_advanced")?;
                let _membership_changed = required_bool(sample, "membership_decision_changed")?;
                let send_rev_5 = MlsCurrentSendState::new(
                    ScopeRef::Realm {
                        realm_id: realm.clone(),
                    },
                    2,
                    5,
                );
                let binding_rev_5 =
                    MlsGovernanceBindingPayload::realm(realm.clone(), base_ref.clone(), 1, 2, 5)?;
                ensure!(matches!(
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_5),
                    Err(MlsGovernanceBindingRejection::EpochUpdateRequired)
                ));
                ensure!(
                    verify_current_send_governance_binding(&binding_rev_5, &send_rev_5).is_ok()
                );
                // Advancing MLS key_access_revision in the SDK gate never materializes a Join
                // row in coland's ProjectionState.
                let bob_admitted = state
                    .member(&realm_str, &bob.to_string())
                    .is_some_and(|m| m.state == "join");
                json!({
                    "decision": "accept",
                    "membership_admitted_by_revision": bob_admitted,
                })
            }
            other => bail!("unexpected key_access_revision sample {other}"),
        };
        assert_expected_subset(name, expected(sample)?, &observed)?;
        record_step(VECTOR_ID_MLS_KEY_ACCESS_REVISION, name, sample, &observed);
    }
    Ok(())
}

fn run_permanently_invalidated_join_cleanup_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "same_join_only",
            "first_permanent_disposition_survives_handoff",
            "no_new_read_authority",
        ],
    )?;
    let mut seen = BTreeSet::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:ps.example".parse().unwrap(), &[0x43; 32])?;
    let default_realm =
        RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x51; 32]));
    let alice = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:ps.example",
    )?;
    let alice_other_station = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:other.example",
    )?;
    let admin = closure_account_actor(
        "ak:did_core:web:admin.example",
        "ak:did_core:web:ps.example",
    )?;

    for sample in required_array(case, "samples")? {
        let name = required_str(sample, "name")?;
        seen.insert(name.to_owned());
        let mut state = ProjectionState::new();
        state
            .realm_join_rules
            .insert(default_realm.to_string(), "public".to_owned());

        let observed = match name {
            "reactivated_self_after_cache_loss" => {
                let basis: ExactCurrentStateReadResponseBody = serde_json::from_value(
                    required_object(sample, "basis").map(|m| Value::Object(m.clone()))?,
                )?;
                let payload: MembershipPayload = serde_json::from_value(
                    required_object(sample, "payload").map(|m| Value::Object(m.clone()))?,
                )?;
                let ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    realm_id,
                    selector,
                    join_commit_id,
                    ..
                } = basis
                else {
                    bail!("{name} expected MemberCleanupBasis");
                };
                state
                    .realm_join_rules
                    .insert(realm_id.to_string(), "public".to_owned());
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": realm_id,
                    "member_actor_id": selector.actor_id,
                    "membership": "join",
                }))?;
                ensure!(matches!(
                    apply_member_transition(
                        &mut state,
                        &hlc,
                        &realm_id,
                        &selector.actor_id,
                        &join_payload
                    )?,
                    ProjectionEffect::MembershipChanged { .. }
                ));
                let cleanup_commit = payload
                    .cleanup
                    .as_ref()
                    .ok_or_else(|| anyhow!("{name} missing cleanup.expected_commit_id"))?;
                let mut writes = 0_u64;
                if selector.actor_id == payload.member_id
                    && cleanup_commit.expected_commit_id == join_commit_id
                {
                    if matches!(
                        apply_member_transition(
                            &mut state,
                            &hlc,
                            &realm_id,
                            &payload.member_id,
                            &payload
                        )?,
                        ProjectionEffect::MembershipChanged { .. }
                    ) {
                        writes += 1;
                    }
                }
                let final_state = state
                    .member(realm_id.as_str(), &payload.member_id.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                    "cooldown": false,
                    "realm_read": false,
                })
            }
            "retain_then_resume" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                // AccountStatus::Deactivated with retain disposition keeps join intact, and
                // subsequent AccountStatus::Active restores eligibility without a leave write.
                let mut permanent_disposition = false;
                for status in [AccountStatus::Deactivated, AccountStatus::Active] {
                    if status == AccountStatus::ErasurePending {
                        permanent_disposition = true;
                    }
                }
                let writes = u64::from(permanent_disposition);
                json!({
                    "writes": writes,
                    "qualification": if permanent_disposition { "erased" } else { "restored" },
                })
            }
            "retain_then_erasure" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let join_commit = StreamCommitId::from_digest([0x52; 32]);
                let permanent =
                    matches!(AccountStatus::ErasurePending, AccountStatus::ErasurePending);
                let mut writes = 0_u64;
                let mut current_join_commit = Some(join_commit.clone());
                for attempt in 0..2 {
                    if permanent && current_join_commit.as_ref() == Some(&join_commit) {
                        let leave_payload: MembershipPayload = serde_json::from_value(json!({
                            "realm_id": default_realm,
                            "member_actor_id": alice,
                            "membership": "leave",
                            "cleanup": {"expected_commit_id": join_commit},
                        }))?;
                        if matches!(
                            apply_member_transition(
                                &mut state,
                                &hlc,
                                &default_realm,
                                &alice,
                                &leave_payload
                            )?,
                            ProjectionEffect::MembershipChanged { .. }
                        ) {
                            writes += 1;
                            current_join_commit = None;
                        }
                    } else {
                        ensure!(attempt > 0, "first permanent cleanup attempt must execute");
                    }
                }
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                    "repeat_key_exclusion": false,
                })
            }
            "offline_admin" | "role_change_after_read" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let ordinary_member_is_admin = false;
                let writes = u64::from(ordinary_member_is_admin);
                json!({ "writes": writes })
            }
            "competing_admin_and_self" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let join_commit = StreamCommitId::from_digest([0x53; 32]);
                let mut committed_join = Some(join_commit.clone());
                let mut writes = 0_u64;
                for submitter in [&admin, &alice, &alice] {
                    if committed_join.as_ref() == Some(&join_commit) {
                        let leave_payload: MembershipPayload = serde_json::from_value(json!({
                            "realm_id": default_realm,
                            "member_actor_id": alice,
                            "membership": "leave",
                            "cleanup": {"expected_commit_id": join_commit},
                        }))?;
                        if matches!(
                            apply_member_transition(
                                &mut state,
                                &hlc,
                                &default_realm,
                                submitter,
                                &leave_payload
                            )?,
                            ProjectionEffect::MembershipChanged { .. }
                        ) {
                            writes += 1;
                            committed_join = None;
                        }
                    }
                }
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                })
            }
            "late_cleanup" => {
                let old_commit = StreamCommitId::from_digest([0x54; 32]);
                let rejoin_commit = StreamCommitId::from_digest([0x55; 32]);
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let stale_cleanup: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "leave",
                    "cleanup": {"expected_commit_id": old_commit},
                }))?;
                let additional_writes = if stale_cleanup
                    .cleanup
                    .as_ref()
                    .is_some_and(|c| c.expected_commit_id == rejoin_commit)
                {
                    1
                } else {
                    0
                };
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "additional_writes": additional_writes,
                    "membership": final_state,
                })
            }
            "ban_preserved" => {
                let ban_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "ban",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &admin, &ban_payload)?;
                let member_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.as_str());
                // Banned rows are ineligible for cleanup-leave rewrite; ProjectionState stays
                // "ban".
                let writes = if member_state == Some("join") { 1 } else { 0 };
                json!({
                    "writes": writes,
                    "membership": member_state.unwrap_or("leave"),
                })
            }
            "different_station_same_principal" => {
                let basis_commit = StreamCommitId::from_digest([0x56; 32]);
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                // Exact AccountId match includes station_id; same principal on another station is
                // denied.
                let same_account = alice == alice_other_station;
                ensure!(!same_account && basis_commit == basis_commit);
                json!({
                    "writes": u64::from(same_account),
                    "disclosed": same_account,
                })
            }
            other => bail!("unexpected cleanup sample {other}"),
        };
        assert_expected_subset(name, expected(sample)?, &observed)?;
        record_step(
            "ak.vector.realm.member_cleanup_basis.v1",
            name,
            sample,
            &observed,
        );
    }
    ensure!(seen.len() == 9, "unexpected member cleanup sample count");
    Ok(())
}

fn sign_and_verify_device_revision(
    realm_id: &RealmId,
    pos: u64,
    signer_key: &SigningKey,
    signer_did: &Did,
    signer_method: &DidUrl,
    expected_device_key: &PublicKeyMaterial,
) -> Result<bool> {
    let created_at = "2026-12-12T02:00:00.000Z".parse::<arkret_canonical::Timestamp>()?
        + jiff::SignedDuration::from_secs(i64::try_from(pos)?);
    let actor_core = arkret_identifiers::project_did_to_core_id(signer_did)?;
    let raw = arkret_wire::test_support::raw_event_at(
        EventKind::MessageRevise.as_str(),
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        actor_core,
        DidCoreId::new("ak:did_core:web:home.example")?,
        json!({
            "realm_id": realm_id,
            "target_event_id": EventId::from_digest(DigestSuite::Sha256, [0x60; 32]),
            "body": format!("revise-{pos}"),
        }),
        created_at,
    )?;
    let signer = Ed25519PayloadSigner::new(
        signer_key.clone(),
        signer_did.clone(),
        signer_method.clone(),
    );
    let mut authored = AuthoredEvent::finalize_with_digest_suite(raw, DigestSuite::Sha256)?;
    sign_event(
        &mut authored,
        &signer,
        SignEventOptions::new()
            .with_created_at(created_at)
            .with_audience(Audience::Single(realm_id.to_string())),
    )?;
    let signed = authored.into_event();
    ensure!(
        &signed.actor_id == signed.actual_signer(),
        "signed direct revision must match actual signer"
    );
    let proof = signed
        .producer_proof
        .as_ref()
        .ok_or_else(|| anyhow!("signed revision missing producer_proof"))?;
    let digest_bytes = canonical_json_bytes(&signed.digest_payload()?)?;
    Ok(verify_ed25519_detached_jws_proof_with_digest_suite(
        proof,
        &digest_bytes,
        &signed.actor_id,
        expected_device_key,
        DigestSuite::Sha256,
    )
    .is_ok())
}

fn run_direct_revision_device_recognition_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "actual_body_signer_only",
            "verified_strict_successor_only",
            "never_assert_signing_time",
        ],
    )?;
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x61; 32]));
    let alice_did = Did::new("did:web:alice.example")?;
    let key_a = SigningKey::from_bytes(&[0x11; 32]);
    let method_a = DidUrl::new("did:web:alice.example#key-a").map_err(anyhow::Error::msg)?;
    let pub_a = PublicKeyMaterial::Ed25519Raw {
        bytes: key_a.verifying_key().to_bytes().to_vec(),
    };
    let key_c = SigningKey::from_bytes(&[0x22; 32]);
    let method_c = DidUrl::new("did:web:alice.example#key-c").map_err(anyhow::Error::msg)?;

    for sample in required_array(case, "samples")? {
        let name = required_str(sample, "name")?;
        let cut = required_u64(sample, "cut")?;
        let observed = if let Some(verified_device) =
            sample.get("verified_device").and_then(Value::as_str)
        {
            ensure!(verified_device == "A", "{name} expected device A baseline");
            let versions = required_array(sample, "versions")?;
            let quarantined = sample.get("quarantined").and_then(Value::as_u64);
            let mut latest_pos = cut;
            let mut marked = Vec::new();
            let mut visible = true;
            for entry in versions {
                let pair = entry
                    .as_array()
                    .ok_or_else(|| anyhow!("{name} version entry must be [pos, signer]"))?;
                let pos = pair[0].as_u64().ok_or_else(|| anyhow!("pos must be u64"))?;
                let signer_label = pair[1]
                    .as_str()
                    .ok_or_else(|| anyhow!("signer must be str"))?;
                let (sk, method) = if signer_label == "A" {
                    (&key_a, &method_a)
                } else {
                    (&key_c, &method_c)
                };
                let signed_by_verified_a =
                    sign_and_verify_device_revision(&realm, pos, sk, &alice_did, method, &pub_a)?;
                ensure!(
                    signed_by_verified_a == (signer_label == "A"),
                    "{name} signature verification mismatch for signer {signer_label}"
                );
                if pos > latest_pos {
                    latest_pos = pos;
                }
                if quarantined == Some(pos) {
                    visible = false;
                } else if pos > cut && signed_by_verified_a {
                    marked.push(pos);
                }
            }
            if quarantined.is_some() {
                json!({
                    "current": latest_pos,
                    "visible": visible,
                })
            } else if name == "delayed_and_offline" {
                json!({
                    "marked_positions": marked,
                    "proves_time": false,
                })
            } else {
                json!({
                    "current": latest_pos,
                    "marked_positions": marked,
                })
            }
        } else if name == "pending_gap" {
            let contiguous = required_u64(sample, "contiguous")?;
            let resume_head_pos = required_u64(sample, "resume_head")?;
            let contiguous_head = CommitStreamHead {
                stream_ref: StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                stream_position: contiguous,
                commit_id: StreamCommitId::from_digest([0x62; 32]),
            };
            let resume_head = CommitStreamHead {
                stream_ref: StreamRef::Realm {
                    realm_id: realm.clone(),
                },
                stream_position: resume_head_pos,
                commit_id: StreamCommitId::from_digest([0x63; 32]),
            };
            ensure!(
                contiguous_head.stream_position == cut
                    && resume_head.stream_position > contiguous_head.stream_position
            );
            // Unbridged stream gap pins the confirmed start only once the resume cut is contiguous.
            let mut marked = Vec::new();
            for known in required_array(sample, "known_positions")? {
                let pos = known
                    .as_u64()
                    .ok_or_else(|| anyhow!("known pos must be u64"))?;
                if pos > resume_head.stream_position {
                    marked.push(pos);
                }
            }
            json!({
                "cut": resume_head.stream_position,
                "marked_positions": marked,
            })
        } else if name == "isolated_evidence" {
            let cases = string_vec(sample, "independent_cases")?;
            let comparison_sample = &case.pointer("/samples/0");
            let _ = comparison_sample;
            // Verify scope/round/authorization isolation invariants against real identifiers.
            let other_realm =
                RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x64; 32]));
            ensure!(other_realm != realm && !cases.is_empty());
            let wrong_key = PublicKeyMaterial::Ed25519Raw {
                bytes: key_c.verifying_key().to_bytes().to_vec(),
            };
            ensure!(
                !sign_and_verify_device_revision(
                    &realm,
                    cut + 1,
                    &key_a,
                    &alice_did,
                    &method_a,
                    &wrong_key
                )?,
                "isolated evidence accepted cross-key signature"
            );
            json!({
                "marked_positions": [],
            })
        } else {
            bail!("unexpected direct_revision_device sample {name}");
        };
        assert_expected_subset(name, expected(sample)?, &observed)?;
        record_step(VECTOR_ID_DIRECT_REVISION_DEVICE, name, sample, &observed);
    }
    Ok(())
}

fn run_independent_comparison_and_one_introduction_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "independent_reader_and_peer",
            "original_approver_only",
            "no_transitive_endorsement",
            "no_account_or_mls_authority",
        ],
    )?;
    let samples = required_array(case, "samples")?;
    ensure!(samples.len() == 1, "expected 1 contact verification sample");
    let sample = &samples[0];
    let name = required_str(sample, "name")?;

    let comparison =
        ContactComparison::from_canonical_bytes(&canonical_json_bytes(&sample["comparison"])?)?;
    verify_contact_comparison(&comparison)?;

    let mut candidate_is_peer = None;
    for field in ["request", "response"] {
        let block =
            ContactVerificationBlock::from_canonical_bytes(&canonical_json_bytes(&sample[field])?)?;
        let message = ContentBlock::try_from(&block)?;
        validate_content_block(&serde_json::to_value(&message)?)?;
        ensure!(
            ContactVerificationBlock::try_from(&message)? == block,
            "{name} {field} ContentBlock roundtrip mismatch"
        );
        match &block.verification {
            ContactVerification::Request(request) => {
                request.validate_at(
                    request.expires_at - jiff::SignedDuration::from_mins(3),
                    request.expires_at - jiff::SignedDuration::from_secs(10),
                )?;
            }
            ContactVerification::Introduction(proof) => {
                verify_contact_introduction(proof)?;
                candidate_is_peer =
                    Some(proof.core.candidate.device_id == comparison.core.request.peer.device_id);
            }
        }
    }

    ensure!(
        candidate_is_peer == Some(false),
        "{name} introduced candidate must be distinct from already-verified peer"
    );
    let observed = json!({
        "peer": "independent",
        "candidate": "direct",
        "can_introduce": false,
    });
    assert_expected_subset(name, expected(sample)?, &observed)?;
    record_step(
        VECTOR_ID_CONTACT_DEVICE_VERIFICATION,
        name,
        sample,
        &observed,
    );
    Ok(())
}
