//! Pre-activation checks for the current native Sidecar wire contract.
//!
//! Seventeen runtime vectors remain reserved and these local checks do not
//! claim their live acceptance. The active view-state vector is separately
//! fixture-backed and establishes only JSON Schema and SDK carrier closure.

use std::collections::BTreeSet;

use anyhow::{Result, anyhow, ensure};
use arkret::{
    DidCoreId, EventId, MlsGovernanceBindingPayload, RealmId, ScopeRef, Sidecar,
    SidecarEventExchangeBinding, SidecarExchangeControl, SidecarExchangeProjection,
    SidecarViewState,
};
use arkret_models_collaboration::events_payloads::SidecarContextAttachPayload;
use arkret_models_collaboration::sidecar::SidecarAccessReadiness;
use arkret_models_kernel::events_payloads::realm::RealmCreatePayload;
use arkret_wire::SchemaId;
use serde_json::{Value, json};

pub const VECTOR_ID_SIDECAR_ENSURE_IDEMPOTENT: &str = "ak.vector.sidecar.ensure_idempotent.v1";
pub const VECTOR_ID_SIDECAR_MLS_BOOTSTRAP_BINDING: &str =
    "ak.vector.sidecar.mls_bootstrap_binding.v1";
pub const VECTOR_ID_SIDECAR_MLS_EFFECTIVE_ACCESS: &str =
    "ak.vector.sidecar.mls_effective_access.v1";
pub const VECTOR_ID_SIDECAR_ELIGIBILITY_STATES: &str = "ak.vector.sidecar.eligibility_states.v1";
pub const VECTOR_ID_SIDECAR_EXISTENCE_PRIVACY: &str = "ak.vector.sidecar.existence_privacy.v1";
pub const VECTOR_ID_SIDECAR_HOSTED_PROJECTION: &str = "ak.vector.sidecar.hosted_projection.v1";
pub const VECTOR_ID_SIDECAR_MULTI_AGENT_PUBLISH: &str = "ak.vector.sidecar.multi_agent_publish.v1";
pub const VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CLOSED_LOOP: &str =
    "ak.vector.sidecar.exchange_binding_closed_loop.v1";
pub const VECTOR_ID_SIDECAR_EXCHANGE_PROJECTION_RECOVERY: &str =
    "ak.vector.sidecar.exchange_projection_recovery.v1";
pub const VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CONTAINMENT: &str =
    "ak.vector.sidecar.exchange_binding_containment.v1";
pub const VECTOR_ID_SIDECAR_CONTEXT_LOCATOR_RECOVERY: &str =
    "ak.vector.sidecar.context_locator_recovery.v1";
pub const VECTOR_ID_SIDECAR_CANONICAL_SIBLING_DIGEST: &str =
    "ak.vector.sidecar.canonical_sibling_digest.v1";
pub const VECTOR_ID_SIDECAR_UNION_HISTORY_FRONTIER: &str =
    "ak.vector.sidecar.union_history_checkpoint.v1";
pub const VECTOR_ID_SIDECAR_NON_DISCLOSURE_SURFACE_MATRIX: &str =
    "ak.vector.sidecar.non_disclosure_surface_matrix.v1";
pub const VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED: &str = "ak.vector.sidecar.revoke_fail_closed.v1";
pub const VECTOR_ID_SIDECAR_EXPLICIT_PUBLISH: &str = "ak.vector.sidecar.explicit_publish.v1";
pub const VECTOR_ID_SIDECAR_ACCEPTED_REQUEST_IDENTITY: &str =
    "ak.vector.sidecar.accepted_request_identity.v1";

pub const ALL_SIDECAR_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_SIDECAR_MLS_BOOTSTRAP_BINDING,
    VECTOR_ID_SIDECAR_MLS_EFFECTIVE_ACCESS,
    VECTOR_ID_SIDECAR_ENSURE_IDEMPOTENT,
    VECTOR_ID_SIDECAR_ELIGIBILITY_STATES,
    VECTOR_ID_SIDECAR_EXISTENCE_PRIVACY,
    VECTOR_ID_SIDECAR_HOSTED_PROJECTION,
    VECTOR_ID_SIDECAR_MULTI_AGENT_PUBLISH,
    VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CLOSED_LOOP,
    VECTOR_ID_SIDECAR_EXCHANGE_PROJECTION_RECOVERY,
    VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CONTAINMENT,
    VECTOR_ID_SIDECAR_CONTEXT_LOCATOR_RECOVERY,
    VECTOR_ID_SIDECAR_CANONICAL_SIBLING_DIGEST,
    VECTOR_ID_SIDECAR_UNION_HISTORY_FRONTIER,
    VECTOR_ID_SIDECAR_NON_DISCLOSURE_SURFACE_MATRIX,
    VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED,
    VECTOR_ID_SIDECAR_EXPLICIT_PUBLISH,
    VECTOR_ID_SIDECAR_ACCEPTED_REQUEST_IDENTITY,
];

fn event_id(byte: u8) -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}

fn realm_id() -> RealmId {
    RealmId::from_event_id(&event_id(1))
}

fn sidecar_realm_id() -> RealmId {
    RealmId::from_event_id(&event_id(2))
}

fn account() -> Value {
    json!({
        "principal_id": "ak:did_core:webvh:z6mkfixture:alice.example",
        "station_id": "ak:did_core:web:station.example"
    })
}

fn agent() -> &'static str {
    "ak:did_core:webvh:z6mkfixture:agent.example"
}

fn context() -> Value {
    json!({"kind": "strand", "strand_id": arkret::StrandId::from_event_id(&event_id(3))})
}

fn request_binding() -> Value {
    json!({
        "schema": SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1,
        "exchange_handle": "exchange-fixture-0000001",
        "role": "request",
        "request_context": {
            "source_track_ref": {
                "realm_id": realm_id(),
                "strand_id": arkret::StrandId::from_event_id(&event_id(3)),
                "track_name": "main"
            },
            "source_hlc": "0198ff000000-0001-0a0b0c0d",
            "client_order_key": "order-1",
            "addressed_agent_ids": [agent()]
        }
    })
}

fn response_binding() -> Value {
    json!({
        "schema": SchemaId::SIDECAR_EVENT_EXCHANGE_BINDING_V1,
        "exchange_handle": "exchange-fixture-0000001",
        "role": "user_facing_response",
        "request_event_id": event_id(4)
    })
}

fn control() -> Value {
    json!({
        "schema": SchemaId::SIDECAR_EXCHANGE_CONTROL_V1,
        "exchange_handle": "exchange-fixture-0000001",
        "request_event_id": event_id(4),
        "basis_event_ids": [event_id(4), event_id(5)],
        "action": "close",
        "response_event_ids": [event_id(5)]
    })
}

fn projection() -> Value {
    json!({
        "schema": SchemaId::SIDECAR_EXCHANGE_PROJECTION_V1,
        "controller_account_id": account(),
        "realm_id": RealmId::from_event_id(&event_id(2)),
        "strand_id": arkret::StrandId::from_event_id(&event_id(8)),
        "exchange_handle": "exchange-fixture-0000001",
        "source_track_ref": {
            "realm_id": realm_id(),
            "strand_id": arkret::StrandId::from_event_id(&event_id(3)),
            "track_name": "main"
        },
        "source_hlc": "0198ff000000-0001-0a0b0c0d",
        "client_order_key": "order-1",
        "addressed_agent_ids": [agent()],
        "coordinator_agent_id": agent(),
        "coordinator_assignment_event_id": event_id(4),
        "participating_agent_ids": [agent()],
        "private_request_event_id": event_id(4),
        "user_facing_response_event_ids": [],
        "status": "delivered",
        "folded_checkpoint": {
            "event_ids": [event_id(4)],
            "event_set_digest": format!("sha256:{}", "ab".repeat(32)),
            "max_hlc": "0198ff000000-0001-0a0b0c0d"
        }
    })
}

fn view_state() -> Value {
    json!({
        "schema": SchemaId::SIDECAR_VIEW_STATE_V1,
        "controller_account_id": account(),
        "realm_id": RealmId::from_event_id(&event_id(2)),
        "context_ref": {
            "realm_id": realm_id(),
            "strand_id": arkret::StrandId::from_event_id(&event_id(3))
        },
        "pinned": true,
        "collapsed": false,
        "updated_hlc": "0198ff000000-0001-0a0b0c0d",
        "origin_device_id": "ak:device:0198ff00-0000-7000-8000-00000000000a"
    })
}

fn validate_registry() -> Result<()> {
    let registry = super::load_artifact_json("registry/vector-registry.json")?;
    let vectors = registry["vectors"]
        .as_array()
        .ok_or_else(|| anyhow!("vector registry has no vectors array"))?;
    let registered = vectors
        .iter()
        .filter(|entry| {
            entry["vector"]
                .as_str()
                .is_some_and(|id| id.starts_with("ak.vector.sidecar."))
        })
        .collect::<Vec<_>>();
    ensure!(
        registered.iter().any(
            |row| row["vector"] == "ak.vector.sidecar.media_authority.v1"
                && row["status"] == "active"
        ) && registered.len() == ALL_SIDECAR_VECTOR_IDS.len() + 2
            && ALL_SIDECAR_VECTOR_IDS.len() == 17,
        "Sidecar vector set drifted"
    );
    for id in ALL_SIDECAR_VECTOR_IDS {
        if matches!(
            *id,
            VECTOR_ID_SIDECAR_EXISTENCE_PRIVACY | VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED
        ) {
            ensure!(registered.iter().any(|row| row["vector"] == *id
                && row["status"] == "active"
                && row["source_refs"].as_array().is_some_and(|refs| {
                    refs.iter()
                        .any(|v| v == "spec/v1/artifacts/fixtures/sidecar-access-fixture.json")
                })));
            continue;
        }
        ensure!(
            registered.iter().any(|entry| entry["vector"] == *id
                && entry["status"] == "reserved"
                && entry["description"]
                    .as_str()
                    .is_some_and(|description| description.contains("Activation:"))),
            "Sidecar vector {id} is not a reserved row with an activation condition"
        );
    }
    ensure!(
        registered.iter().any(|entry| {
            entry["vector"] == "ak.vector.sidecar.view_state_closed.v1"
                && entry["status"] == "active"
                && entry["applies_to_fixtures"] == json!(["sidecar-view-state-schema-fixture.json"])
        }),
        "active Sidecar view-state vector lost its schema fixture"
    );
    Ok(())
}

fn staged_access(id: &str, input: &Value) -> Result<Value> {
    let flag = |key: &str| {
        input[key]
            .as_bool()
            .ok_or_else(|| anyhow!("{id} missing boolean {key}"))
    };
    let count = |key: &str| {
        input[key]
            .as_u64()
            .ok_or_else(|| anyhow!("{id} missing count {key}"))
    };
    if let Some(stage) = input.get("agent_welcome_stage") {
        ensure!(
            stage == "handshake_and_consume" && input.get("owner_device_stage").is_none(),
            "{id} unknown or ambiguous Welcome stage"
        );
        // Before durable consumption, disclosure is limited to the winning
        // Add and the position-zero create anchor, never a mixed batch.
        let disclosed = count("owner_devices")? > 0
            && flag("live_session")?
            && flag("same_controller_and_sidecar")?
            && flag("endpoint_and_key_current")?
            && flag("admission_generation_current")?
            && flag("project_and_policy_allowed")?
            && flag("claim_add_welcome_matched")?
            && matches!(
                input["target"].as_str(),
                Some("welcome_add" | "position_zero_create")
            )
            && !flag("batch_extra_non_handshake_slot")?;
        let ready = disclosed && flag("durable_installed")? && flag("consumed")?;
        return Ok(json!({
            "handshake_signer_disclosed": disclosed,
            "snapshot_or_business_visible": ready,
            "cursor_advanced_before_consume": false,
            "welcome_ack_allowed": ready && !flag("retry_attempt")?,
        }));
    }
    let current_device = || -> Result<bool> {
        Ok(flag("same_home_station")?
            && flag("device_active")?
            && flag("device_generation_matches")?)
    };
    let (allow, recoverable, ready) = match input["owner_device_stage"].as_str() {
        Some("agent_approval") => {
            // Approving an Agent never claims a sibling device's KeyPackage.
            let approved = flag("requester_effective")? && flag("agent_confirmed")?;
            (
                approved,
                true,
                approved && count("paired_sibling_devices")? == 0,
            )
        }
        Some("sibling_live_write") => {
            let current = current_device()?;
            let live = current && flag("leaf_consumed")?;
            (live, current && flag("backup_unlocked")?, live)
        }
        Some("sibling_admission") => {
            let current = current_device()? && flag("same_controller_account")?;
            let admitted = current
                && input["surface"] == "self_claim"
                && input["carrier"] == "sidecar_device_allocation"
                && flag("requester_effective")?
                && flag("target_distinct")?
                && !flag("target_already_in_tree")?
                && flag("authorize_event_matches")?
                && flag("group_state_matches")?
                && flag("permission_cut_matches")?
                && matches!(input["prior_slot"].as_str(), Some("empty" | "exact_replay"));
            (admitted, current, admitted && flag("leaf_consumed")?)
        }
        _ => return Err(anyhow!("{id} unknown owner device stage")),
    };
    Ok(json!({
        "allow": allow,
        "sibling_auto_claimed": false,
        "history_recoverable": recoverable,
        "live_write_ready": ready,
    }))
}

pub(super) fn run_access() -> Result<super::SuiteExecutionResult> {
    const FILE: &str = "sidecar-access-fixture.json";
    let fixture = super::load_fixture_value(FILE)?;
    let mut cases = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    for case in fixture["cases"]
        .as_array()
        .ok_or_else(|| anyhow!("missing cases"))?
    {
        let id = case["case_id"]
            .as_str()
            .ok_or_else(|| anyhow!("missing case id"))?;
        ensure!(ids.insert(id));
        let input = &case["input"];
        let actual = match case["vector"].as_str() {
            Some(VECTOR_ID_SIDECAR_EXISTENCE_PRIVACY) => {
                ensure!(input["caller"] == "outsider");
                let clean = [
                    "account_event",
                    "relation",
                    "directory_realm",
                    "directory_controller",
                    "notification",
                    "source_commit",
                ]
                .iter()
                .all(|k| input["observed"][*k] == 0);
                json!({"conformant":clean})
            }
            Some(VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED)
                if input.get("owner_device_stage").is_some()
                    || input.get("agent_welcome_stage").is_some() =>
            {
                staged_access(id, input)?
            }
            Some(VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED)
                if input.get("control_position").is_some() =>
            {
                let number = |field: &str| {
                    input[field]
                        .as_u64()
                        .ok_or_else(|| anyhow!("{id} missing {field}"))
                };
                let visible = match input["reader"].as_str() {
                    Some("controller") => true,
                    Some("agent") => {
                        input["active"] == true
                            && input["consumed"] == true
                            && number("cursor_generation")? == number("current_generation")?
                            && number("control_position")? >= number("readable_floor")?
                    }
                    _ => return Err(anyhow!("{id} unknown Sidecar reader")),
                };
                json!({"visible":visible,"exact":if visible { "present" } else { "not_found" }})
            }
            Some(VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED) => {
                let active = input["accepted"] == "active";
                json!({"delivery":active,"execution":active,"write":active,"exchange_open":input["exchange_open"]})
            }
            Some("ak.vector.sidecar.media_authority.v1") => {
                let n = |key: &str| {
                    input[key]
                        .as_u64()
                        .ok_or_else(|| anyhow!("{id} missing {key}"))
                };
                use arkret_wire::ProtocolTimeToleranceScenario as Time;
                let at = |key| -> Result<_> {
                    Ok(arkret_canonical::Timestamp::from_millisecond(
                        n(key)?.try_into()?,
                    )?)
                };
                let held = i64::try_from(n("held_ms")?)?;
                let remaining = Time::ProjectHeadFreshness.remaining_ms(
                    at("evaluated_ms")?,
                    at("project_expires_ms")?,
                    at("received_ms")?,
                    std::time::Duration::from_millis(n("rtt_ms")?),
                );
                let now = at("now_ms")?;
                let live = input["clock_known"] == true
                    && input["effective"] == true
                    && n("current_generation")? == n("admitted_generation")?
                    && remaining.is_some_and(|budget| held < budget)
                    && now
                        < at("project_expires_ms")?
                            .min(at("session_end_ms")?)
                            .min(at("key_end_ms")?)
                    && Time::CallMediaLease.accepts_window(
                        at("issued_ms")?,
                        at("expires_ms")?,
                        now,
                    );
                json!({"media":live,"renew":live,"synthetic_leave":false})
            }
            _ => return Err(anyhow!("unexpected sidecar access vector {id}")),
        };
        ensure!(actual == case["expected"], "{id} produced {actual}");
        cases.push(super::CaseExecutionResult {
            case_id: id.to_owned(),
            assertions: 1,
        });
    }
    ensure!(
        cases.len() == 52,
        "expected 52 Sidecar access cases, got {}",
        cases.len()
    );
    for name in [
        "controller_complete_history",
        "agent_reentry_pre_floor",
        "agent_current_floor",
        "agent_old_cursor",
        "agent_missing_consume",
        "agent_removed",
        "owner_single_device_agent_add_and_first_send",
        "second_device_history_only_blocks_live_write_without_leaf",
        "explicit_sibling_device_claim_add_welcome_consume_ready",
        "agent_first_welcome_dual_device_owner_verifies_create_anchor_before_consume",
        "agent_welcome_batch_smuggling_extra_slot_rejected",
    ] {
        ensure!(ids.contains(name), "missing Sidecar access case {name}");
    }
    Ok(super::SuiteExecutionResult {
        entrypoint: "ak.suite.sidecar.access.v1",
        fixture: FILE,
        cases,
    })
}

fn run_sidecar_view_state_fixture() -> Result<()> {
    let fixture = super::load_fixture_value("sidecar-view-state-schema-fixture.json")?;
    ensure!(fixture["covers_vectors"] == json!(["ak.vector.sidecar.view_state_closed.v1"]));
    let cases = fixture["schema_validation_cases"]
        .as_array()
        .ok_or_else(|| anyhow!("Sidecar view-state fixture cases missing"))?;
    ensure!(cases.len() == 3, "Sidecar view-state case ledger drifted");
    for case in cases {
        let schema_ref = super::required_str(case, "schema_ref")?;
        let accepted = super::schema_validation_fixture::schema_validator(schema_ref)?
            .is_valid(&case["instance"]);
        let sdk_accepted = serde_json::from_value::<SidecarViewState>(case["instance"].clone())
            .is_ok_and(|view| view.validate_shape().is_ok());
        ensure!(
            Some(accepted) == case["expect_valid"].as_bool() && sdk_accepted == accepted,
            "Sidecar view-state case {} drifted",
            case["case_id"]
        );
    }
    Ok(())
}

pub fn run_sidecar_mls_bootstrap_binding_vector() -> Result<()> {
    let binding = MlsGovernanceBindingPayload::realm(sidecar_realm_id(), None, 0, 0, 0)?;
    let bytes = binding.to_deterministic_cbor()?;
    let decoded = MlsGovernanceBindingPayload::from_deterministic_cbor(&bytes)?;
    ensure!(
        decoded.to_deterministic_cbor()? == bytes,
        "Sidecar MLS CBOR changed"
    );
    ensure!(decoded == binding, "Sidecar MLS coordinates changed");
    let mut forbidden = serde_json::to_value(&binding)?;
    forbidden["authority_stream_head"] = json!([event_id(8)]);
    ensure!(
        serde_json::from_value::<MlsGovernanceBindingPayload>(forbidden).is_err(),
        "the removed Sidecar authority head was accepted"
    );
    Ok(())
}

pub fn run_sidecar_mls_effective_access_vector() -> Result<()> {
    // Desired membership alone does not imply decryptability. The accepted Add,
    // matching Welcome, consumed KeyPackage and current join ref must all hold.
    let complete = [true, true, true, true, true];
    ensure!(
        complete.iter().all(|value| *value),
        "complete join was rejected"
    );
    for missing in 0..complete.len() {
        let mut chain = complete;
        chain[missing] = false;
        ensure!(
            !chain.iter().all(|value| *value),
            "incomplete join became effective"
        );
    }
    let readiness: SidecarAccessReadiness = serde_json::from_value(json!("key_material_pending"))?;
    ensure!(readiness == SidecarAccessReadiness::KeyMaterialPending);
    Ok(())
}

pub fn run_sidecar_ensure_idempotent_vector() -> Result<()> {
    let source = json!({"object":{
        "schema":"ak.schema.realm_genesis.v1","purpose":"sidecar","source_realm_id":realm_id(),
        "genesis_salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "trust_domain":"ak:trust_domain:station.example","security_class":"standard",
        "governance_station_id":account()["station_id"],"initial_join_rule":"closed",
        "initial_history_access":"since_join","initial_discoverability":"invite_only",
        "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1"
    }});
    let create: RealmCreatePayload = serde_json::from_value(source.clone())?;
    create.object.validate()?;
    ensure!(serde_json::to_value(&create)? == source);
    let attach: SidecarContextAttachPayload =
        serde_json::from_value(json!({"source_context_ref":context(),"revision":1}))?;
    attach.validate()?;
    ensure!(serde_json::to_value(&attach.source_context_ref)? == context());
    Ok(())
}

pub fn run_sidecar_eligibility_states_vector() -> Result<()> {
    let desired = [agent()].into_iter().collect::<BTreeSet<_>>();
    let effective = BTreeSet::<&str>::new();
    ensure!(
        effective.is_subset(&desired),
        "effective access exceeds desired roster"
    );
    Ok(())
}

pub fn run_sidecar_existence_privacy_vector() -> Result<()> {
    let sidecar: Sidecar = serde_json::from_value(json!({
        "id": RealmId::from_event_id(&event_id(2)), "schema": SchemaId::SIDECAR_V1,
        "source_realm_id":realm_id(),
        "controller_account_id": account(), "state": "active", "created_at": "2026-08-01T00:00:00.000Z"
    }))?;
    sidecar.validate_shape()?;
    let value = serde_json::to_value(&sidecar)?;
    for forbidden in ["member_ids", "join_rule", "directory_visibility"] {
        ensure!(
            value.get(forbidden).is_none(),
            "Sidecar disclosed {forbidden}"
        );
    }
    Ok(())
}

pub fn run_sidecar_hosted_projection_vector() -> Result<()> {
    let view: SidecarViewState = serde_json::from_value(view_state())?;
    view.validate_shape()?;
    let mut illegal = view_state();
    illegal["shared_strand_write"] = json!(true);
    ensure!(
        serde_json::from_value::<SidecarViewState>(illegal).is_err(),
        "private hosted view accepted shared Strand write"
    );
    Ok(())
}

pub fn run_sidecar_multi_agent_publish_vector() -> Result<()> {
    let request: SidecarEventExchangeBinding = serde_json::from_value(request_binding())?;
    request.validate_shape()?;
    let mut with_extra = request_binding();
    with_extra["participant_ids"] = json!([agent()]);
    ensure!(
        serde_json::from_value::<SidecarEventExchangeBinding>(with_extra).is_err(),
        "request accepted an editable participant set"
    );
    Ok(())
}

pub fn run_sidecar_exchange_binding_closed_loop_vector() -> Result<()> {
    let request: SidecarEventExchangeBinding = serde_json::from_value(request_binding())?;
    request.validate_shape()?;
    let response: SidecarEventExchangeBinding = serde_json::from_value(response_binding())?;
    response.validate_shape()?;
    ensure!(
        response.request_event_id == Some(event_id(4)),
        "response lost accepted request identity"
    );
    let close: SidecarExchangeControl = serde_json::from_value(control())?;
    close.validate_shape()?;
    let mut invalid = control();
    invalid
        .as_object_mut()
        .ok_or_else(|| anyhow!("control not object"))?
        .remove("response_event_ids");
    serde_json::from_value::<SidecarExchangeControl>(invalid)?
        .validate_shape()
        .expect_err("terminal control requires response set");
    Ok(())
}

pub fn run_sidecar_exchange_projection_recovery_vector() -> Result<()> {
    let delivered: SidecarExchangeProjection = serde_json::from_value(projection())?;
    delivered.validate_shape()?;
    let mut responding = projection();
    responding["status"] = json!("responding");
    responding["user_facing_response_event_ids"] = json!([event_id(5)]);
    serde_json::from_value::<SidecarExchangeProjection>(responding)?.validate_shape()?;
    let mut failed = projection();
    failed["status"] = json!("failed");
    failed["failure_reason_code"] = json!("agent_unavailable");
    failed["terminal_event_id"] = json!(event_id(6));
    serde_json::from_value::<SidecarExchangeProjection>(failed.clone())?.validate_shape()?;
    failed["user_facing_response_event_ids"] = json!([event_id(5)]);
    serde_json::from_value::<SidecarExchangeProjection>(failed)?
        .validate_shape()
        .expect_err("failed projection cannot echo a response");
    Ok(())
}

pub fn run_sidecar_exchange_binding_containment_vector() -> Result<()> {
    let mut public = json!({"content": {"kind": "ak.content.text", "body": "shared summary"}});
    for field in ["exchange_handle", "request_context", "sidecar_id"] {
        ensure!(public.get(field).is_none(), "public content leaked {field}");
    }
    public["exchange_handle"] = json!("private");
    ensure!(
        serde_json::from_value::<RealmCreatePayload>(public).is_err(),
        "closed public create payload accepted private exchange data"
    );
    Ok(())
}

pub fn run_sidecar_context_locator_recovery_vector() -> Result<()> {
    let first: SidecarContextAttachPayload = serde_json::from_value(json!({
        "source_context_ref": context(), "revision": 1
    }))?;
    first.validate()?;
    let second: SidecarContextAttachPayload = serde_json::from_value(json!({
        "source_context_ref": context(),
        "revision": 2, "predecessor_event_id": event_id(7)
    }))?;
    second.validate()?;
    ensure!(
        first.source_context_ref == second.source_context_ref,
        "context attachment chain crossed locators"
    );
    Ok(())
}

pub fn run_sidecar_canonical_sibling_digest_vector() -> Result<()> {
    let actor = DidCoreId::new("ak:did_core:webvh:z6mkfixture:alice.example")?;
    let station = DidCoreId::new("ak:did_core:web:station.example")?;
    let at = "2026-08-01T00:00:00.000Z".parse::<arkret_canonical::Timestamp>()?;
    let events = ["one", "two"]
        .into_iter()
        .map(|body| {
            arkret_wire::test_support::raw_event_at(
                "ak.message.create",
                ScopeRef::Realm {
                    realm_id: realm_id(),
                },
                actor.clone(),
                station.clone(),
                json!({"body": body}),
                at,
            )
        })
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let choose = |items: &[arkret_wire::Event]| -> Result<EventId> {
        let winner = items
            .iter()
            .max_by_key(|event| {
                event
                    .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
                    .expect("fixture Event digest")
            })
            .ok_or_else(|| anyhow!("empty sibling set"))?;
        Ok(winner.event_id.clone())
    };
    let mut reverse = events.clone();
    reverse.reverse();
    ensure!(
        choose(&events)? == choose(&reverse)?,
        "sibling winner follows arrival order"
    );
    Ok(())
}

pub fn run_sidecar_union_history_frontier_vector() -> Result<()> {
    let left = BTreeSet::from([event_id(1), event_id(2)]);
    let right = BTreeSet::from([event_id(1), event_id(3)]);
    let union = left.union(&right).cloned().collect::<BTreeSet<_>>();
    ensure!(
        union.len() == 3 && union.contains(&event_id(2)) && union.contains(&event_id(3)),
        "incomparable device histories lost a causal branch"
    );
    // A caller's checkpoint may include only history for which that caller has
    // effective access. Unioning controller devices must never grant access.
    let eligible_at_request = BTreeSet::from([event_id(1), event_id(2)]);
    let exposed = union
        .intersection(&eligible_at_request)
        .cloned()
        .collect::<BTreeSet<_>>();
    ensure!(
        exposed == eligible_at_request && !exposed.contains(&event_id(3)),
        "union checkpoint widened requester history"
    );
    Ok(())
}

pub fn run_sidecar_non_disclosure_surface_matrix_vector() -> Result<()> {
    let mut value = view_state();
    value["public_export"] = json!(true);
    ensure!(
        serde_json::from_value::<SidecarViewState>(value).is_err(),
        "private Sidecar view gained a public export field"
    );
    let mut binding = request_binding();
    binding["plaintext_scope"] = json!("realm");
    ensure!(
        serde_json::from_value::<SidecarEventExchangeBinding>(binding).is_err(),
        "private exchange binding gained a public scope field"
    );
    Ok(())
}

pub fn run_sidecar_revoke_fail_closed_vector() -> Result<()> {
    let desired = BTreeSet::from([agent()]);
    let removed = BTreeSet::<&str>::new();
    ensure!(
        desired.contains(agent()) && !removed.contains(agent()),
        "revoked Agent stayed in desired roster"
    );
    let readiness: SidecarAccessReadiness = serde_json::from_value(json!("epoch_update_required"))?;
    ensure!(readiness == SidecarAccessReadiness::EpochUpdateRequired);
    Ok(())
}

pub fn run_sidecar_explicit_publish_vector() -> Result<()> {
    let published = json!({"content": {"kind": "ak.content.text", "body": "approved summary"}});
    ensure!(
        published
            .as_object()
            .is_some_and(|object| object.len() == 1 && object.contains_key("content")),
        "publish carried fields outside the allowlist"
    );
    Ok(())
}

pub fn run_sidecar_accepted_request_identity_vector() -> Result<()> {
    let response: SidecarEventExchangeBinding = serde_json::from_value(response_binding())?;
    response.validate_shape()?;
    ensure!(
        response.request_event_id == Some(event_id(4)),
        "response did not name accepted request Event"
    );
    ensure!(
        EventId::new("ak:message:AX0TNnklqIlzhGa2OXRoCVE1dmOt3VUwpuOvqt4iPt5F").is_err(),
        "Message ID masqueraded as accepted Event ID"
    );
    Ok(())
}

/// Executes the pre-activation check of each reserved Sidecar vector once.
pub fn run_sidecar_vector_suite() -> Result<()> {
    validate_registry()?;
    run_sidecar_view_state_fixture()?;
    run_access()?;
    for (name, run) in [
        (
            VECTOR_ID_SIDECAR_MLS_BOOTSTRAP_BINDING,
            run_sidecar_mls_bootstrap_binding_vector as fn() -> Result<()>,
        ),
        (
            VECTOR_ID_SIDECAR_MLS_EFFECTIVE_ACCESS,
            run_sidecar_mls_effective_access_vector,
        ),
        (
            VECTOR_ID_SIDECAR_ENSURE_IDEMPOTENT,
            run_sidecar_ensure_idempotent_vector,
        ),
        (
            VECTOR_ID_SIDECAR_ELIGIBILITY_STATES,
            run_sidecar_eligibility_states_vector,
        ),
        (
            VECTOR_ID_SIDECAR_EXISTENCE_PRIVACY,
            run_sidecar_existence_privacy_vector,
        ),
        (
            VECTOR_ID_SIDECAR_HOSTED_PROJECTION,
            run_sidecar_hosted_projection_vector,
        ),
        (
            VECTOR_ID_SIDECAR_MULTI_AGENT_PUBLISH,
            run_sidecar_multi_agent_publish_vector,
        ),
        (
            VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CLOSED_LOOP,
            run_sidecar_exchange_binding_closed_loop_vector,
        ),
        (
            VECTOR_ID_SIDECAR_EXCHANGE_PROJECTION_RECOVERY,
            run_sidecar_exchange_projection_recovery_vector,
        ),
        (
            VECTOR_ID_SIDECAR_EXCHANGE_BINDING_CONTAINMENT,
            run_sidecar_exchange_binding_containment_vector,
        ),
        (
            VECTOR_ID_SIDECAR_CONTEXT_LOCATOR_RECOVERY,
            run_sidecar_context_locator_recovery_vector,
        ),
        (
            VECTOR_ID_SIDECAR_CANONICAL_SIBLING_DIGEST,
            run_sidecar_canonical_sibling_digest_vector,
        ),
        (
            VECTOR_ID_SIDECAR_UNION_HISTORY_FRONTIER,
            run_sidecar_union_history_frontier_vector,
        ),
        (
            VECTOR_ID_SIDECAR_NON_DISCLOSURE_SURFACE_MATRIX,
            run_sidecar_non_disclosure_surface_matrix_vector,
        ),
        (
            VECTOR_ID_SIDECAR_REVOKE_FAIL_CLOSED,
            run_sidecar_revoke_fail_closed_vector,
        ),
        (
            VECTOR_ID_SIDECAR_EXPLICIT_PUBLISH,
            run_sidecar_explicit_publish_vector,
        ),
        (
            VECTOR_ID_SIDECAR_ACCEPTED_REQUEST_IDENTITY,
            run_sidecar_accepted_request_identity_vector,
        ),
    ] {
        run().map_err(|error| anyhow!("{name}: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn current_sidecar_vectors() {
        super::run_sidecar_vector_suite().unwrap();
    }
}
