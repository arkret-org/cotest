//! Agent surface conformance vectors.
//!
//! 11 vectors:
//!   - `ak.vector.agent.provision.v1`
//!   - `ak.vector.agent.pcr_genesis_declaration.v1`
//!   - `ak.vector.agent.runtime_key_authorization.v1`
//!   - `ak.vector.agent.pcr_separation.v1`
//!   - `ak.vector.agent.requested_scope_privacy.v1`
//!   - `ak.vector.agent.longevity_no_expiry.v1`
//!   - `ak.vector.agent.controller_lifecycle.v1`
//!   - `ak.vector.agent.acting_on_behalf_allowed.v1`
//!   - `ak.vector.agent.session_grant.replay.v1`
//!   - `ak.vector.agent_auth.human_approval_required.v1`
//!   - `ak.vector.agent.session_content_authority.v1`
//!
//! These are SDK-pure wire-shape pins. Live reducer paths (sequenced-state
//! reject, deactivate-terminal, session-grant agent-branch acceptance
//! matrix, replay-cache) land in coland P2-impl; this suite hard-fails
//! on any registry-side drift today.

use std::collections::BTreeSet;

use anyhow::{Context as _, Result, anyhow, bail};
use arkret_identifiers::DidCoreId;
use arkret_models_collaboration::agent_scope::agent_requested_scope_digest;
use arkret_models_collaboration::events_payloads::agent::AgentKeyScope;
use arkret_wire::{AgentHumanApprovalProblemExtensions, CapabilityActionId, Problem};
use serde_json::Value;

pub const VECTOR_ID_AGENT_PROVISION: &str = "ak.vector.agent.provision.v1";
pub const VECTOR_ID_AGENT_PCR_GENESIS_DECLARATION: &str =
    "ak.vector.agent.pcr_genesis_declaration.v1";
pub const VECTOR_ID_AGENT_RUNTIME_KEY_AUTHORIZATION: &str =
    "ak.vector.agent.runtime_key_authorization.v1";
pub const VECTOR_ID_AGENT_PCR_SEPARATION: &str = "ak.vector.agent.pcr_separation.v1";
pub const VECTOR_ID_AGENT_REQUESTED_SCOPE_PRIVACY: &str =
    "ak.vector.agent.requested_scope_privacy.v1";
pub const VECTOR_ID_AGENT_LONGEVITY_NO_EXPIRY: &str = "ak.vector.agent.longevity_no_expiry.v1";
pub const VECTOR_ID_AGENT_CONTROLLER_LIFECYCLE: &str = "ak.vector.agent.controller_lifecycle.v1";
pub const VECTOR_ID_AGENT_ACT_ON_BEHALF: &str = "ak.vector.agent.acting_on_behalf_allowed.v1";
pub const VECTOR_ID_AGENT_SESSION_GRANT_REPLAY: &str = "ak.vector.agent.session_grant.replay.v1";
pub const VECTOR_ID_AGENT_HUMAN_APPROVAL_REQUIRED: &str =
    "ak.vector.agent_auth.human_approval_required.v1";

pub const VECTOR_ID_AGENT_SESSION_CONTENT_AUTHORITY: &str =
    "ak.vector.agent.session_content_authority.v1";

pub const ALL_AGENT_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_AGENT_PROVISION,
    VECTOR_ID_AGENT_PCR_GENESIS_DECLARATION,
    VECTOR_ID_AGENT_RUNTIME_KEY_AUTHORIZATION,
    VECTOR_ID_AGENT_PCR_SEPARATION,
    VECTOR_ID_AGENT_REQUESTED_SCOPE_PRIVACY,
    VECTOR_ID_AGENT_LONGEVITY_NO_EXPIRY,
    VECTOR_ID_AGENT_CONTROLLER_LIFECYCLE,
    VECTOR_ID_AGENT_ACT_ON_BEHALF,
    VECTOR_ID_AGENT_SESSION_GRANT_REPLAY,
    VECTOR_ID_AGENT_HUMAN_APPROVAL_REQUIRED,
    VECTOR_ID_AGENT_SESSION_CONTENT_AUTHORITY,
];

const AGENT_VECTORS_FIXTURE_FILE: &str = "agent-vectors-fixture.json";

fn validate_agent_vectors_fixture_metadata() -> Result<()> {
    let fixture = super::load_fixture_value(AGENT_VECTORS_FIXTURE_FILE)?;
    super::validate_fixture_runner(&fixture, "named_suite", Some("ak.suite.agent.vectors.v1"))?;
    let covers = fixture
        .get("covers_vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("agent vectors fixture missing covers_vectors[]"))?;
    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("agent vectors fixture missing cases[]"))?;

    for vector_id in ALL_AGENT_VECTOR_IDS {
        if !covers
            .iter()
            .any(|entry| entry.as_str() == Some(*vector_id))
        {
            bail!("agent vectors fixture missing covers_vectors entry {vector_id}");
        }
        if *vector_id == VECTOR_ID_AGENT_SESSION_CONTENT_AUTHORITY {
            if fixture["session_content_authority_contract"]["vector"] != *vector_id {
                bail!("agent session content authority contract is absent");
            }
            continue;
        }
        if !cases.iter().any(|case| {
            case.get("vector").and_then(Value::as_str) == Some(*vector_id)
                && case
                    .get("assertions")
                    .and_then(Value::as_array)
                    .is_some_and(|assertions| !assertions.is_empty())
        }) {
            bail!("agent vectors fixture missing asserted case {vector_id}");
        }
    }

    Ok(())
}

// ─── VECT-AG-1 — provision ─────────────────────────────────────────────────

pub fn run_agent_provision_vector() -> Result<()> {
    let fixture = super::load_fixture_value(AGENT_VECTORS_FIXTURE_FILE)?;
    let vector = fixture["cases"]
        .as_array()
        .and_then(|cases| {
            cases.iter().find(|case| {
                case.get("vector").and_then(Value::as_str) == Some(VECTOR_ID_AGENT_PROVISION)
            })
        })
        .ok_or_else(|| anyhow!("agent provision vector case is missing"))?;
    for row in fixture["schema_validation_cases"]
        .as_array()
        .context("missing provision examples")?
        .iter()
        .filter(|row| {
            row["expect_valid"] == true
                && row["schema_ref"]
                    == "schemas/agent-operations.schema.json#/$defs/agent_provision_response_body"
        })
    {
        let item = &row["instance"];
        let did: arkret_wire::Did =
            serde_json::from_value(item["initial_resolution"]["did"].clone())?;
        let agent = arkret_wire::project_did_to_core_id(&did)?;
        anyhow::ensure!(
            item.get("did").is_none() && item["agent_id"] == agent.as_str(),
            "Agent birth identity differs from its resolution"
        );
        anyhow::ensure!(item.get("status").is_none());
        {
            let account: arkret_wire::AccountId =
                serde_json::from_value(item["agent_account_id"].clone())?;
            anyhow::ensure!(
                account.principal_id == agent,
                "Agent birth account differs from its DID"
            );
        }
    }
    let commitment = vector
        .get("requested_scope_commitment")
        .ok_or_else(|| anyhow!("agent provision vector commitment is missing"))?;
    let agent_id = DidCoreId::new(
        commitment
            .get("agent_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("commitment agent_id is missing"))?
            .to_owned(),
    )?;
    let controller_principal_id = DidCoreId::new(
        commitment
            .get("controller_principal_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("commitment controller_principal_id is missing"))?
            .to_owned(),
    )?;
    let requested_scope: AgentKeyScope = serde_json::from_value(
        commitment
            .get("requested_scope")
            .cloned()
            .ok_or_else(|| anyhow!("commitment requested_scope is missing"))?,
    )?;
    let digest =
        agent_requested_scope_digest(&agent_id, &controller_principal_id, &requested_scope)?;
    if commitment.get("expected_digest").and_then(Value::as_str) != Some(digest.as_str()) {
        bail!("Agent requested_scope birth commitment digest drifted");
    }
    if arkret_wire::ServiceOperationId::SELF_AGENT_COMMAND_PROVISION_V1
        != "ak.self.agent.command.provision.v1"
    {
        bail!(
            "arkret_wire::ServiceOperationId::SELF_AGENT_COMMAND_PROVISION_V1 spelling drifted: arkret_wire::ServiceOperationId::SELF_AGENT_COMMAND_PROVISION_V1"
        );
    }
    if CapabilityActionId::AGENT_PROVISION_IDENTITY != "ak.agent.provision_identity" {
        bail!("agent provision capability action spelling drifted");
    }
    // The provisioning error matrix MUST include `failed_precondition`
    // (modeled by absence of the controller-self capability binding)
    // and `accountability_grant_missing` (the controller's grant has
    // not yet been verified).
    if arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING != "accountability_grant_missing" {
        bail!(
            "arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING spelling drifted: accountability_grant_missing"
        );
    }
    // The grant ceiling is a signed key scope independent of the birth commitment.
    use arkret_models_collaboration::agent_scope::{
        agent_grant_scope_within_key, agent_session_scope_within_key,
    };
    use arkret_models_kernel::governance::grant_constraint::{
        GrantConstraint, GrantConstraintEffect, GrantConstraintKind, GrantConstraintSubkind,
    };
    let realm = arkret_wire::RealmId::new("ak:realm:AXvhSdy6b-PYcJNuFcYsp-gKHjg-PECuUtuV08YJYwhK")?;
    let other_realm =
        arkret_wire::RealmId::new("ak:realm:AScWxkEKMlia4qgqbO9IP9PLeuxVXhsLVwCznKY40mPz")?;
    let strand =
        arkret_wire::StrandId::new("ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv")?;
    let mut mandatory = GrantConstraint::new(
        GrantConstraintKind::ClaimBased,
        GrantConstraintEffect::Allow,
    );
    mandatory.constraint_subkind = Some(GrantConstraintSubkind::Approval);
    mandatory.approval_required = Some(true);
    let key = AgentKeyScope {
        actions: vec!["ak.event.read".into(), "ak.message.create".into()],
        resources: vec![serde_json::from_value(
            serde_json::json!({"kind":"realm","realm_id":realm}),
        )?],
        constraints: vec![mandatory.clone()].into(),
    };
    let mut session = key.clone();
    session.actions.truncate(1);
    session.resources = vec![serde_json::from_value(
        serde_json::json!({"kind":"strand","realm_id":realm,"resource_ref":strand}),
    )?];
    anyhow::ensure!(agent_session_scope_within_key(&key, &session));
    session.constraints = Default::default();
    anyhow::ensure!(!agent_session_scope_within_key(&key, &session));
    let grant = |resource, action: &str, constraints: &[GrantConstraint]| {
        agent_grant_scope_within_key(&key, &[action.to_owned()], &[resource], constraints)
    };
    let resource = arkret_wire::WireResourceSelector::strand(realm, strand.clone());
    let required = std::slice::from_ref(&mandatory);
    anyhow::ensure!(grant(resource.clone(), "ak.event.read", required)?);
    anyhow::ensure!(!grant(resource.clone(), "ak.event.read", &[])?);
    anyhow::ensure!(!grant(resource, "ak.strand.update", required)?);
    anyhow::ensure!(!grant(
        arkret_wire::WireResourceSelector::strand(other_realm, strand),
        "ak.event.read",
        required
    )?);
    Ok(())
}

fn agent_case(vector_id: &str) -> Result<Value> {
    let fixture = super::load_fixture_value(AGENT_VECTORS_FIXTURE_FILE)?;
    fixture["cases"]
        .as_array()
        .context("missing Agent cases")?
        .iter()
        .find(|entry| entry["vector"] == vector_id && entry["runner"].is_string())
        .cloned()
        .with_context(|| format!("missing Agent vector {vector_id}"))
}

pub fn run_agent_pcr_genesis_declaration_vector() -> Result<()> {
    let case = agent_case(VECTOR_ID_AGENT_PCR_GENESIS_DECLARATION)?;
    let kat = super::load_fixture_value("content-bound-event-id-fixture.json")?;
    let original = |field: &str| -> Result<&Value> {
        let name = case[field]["kat_case_ref"]
            .as_str()
            .and_then(|reference| reference.strip_prefix("content-bound-event-id-fixture.json#"))
            .context("invalid Agent genesis original reference")?;
        let row = kat["cases"]
            .as_array()
            .context("missing Event cases")?
            .iter()
            .find(|row| row["name"] == name)
            .context("missing Agent genesis original")?;
        anyhow::ensure!(
            case[field]["derived_event_id"] == row["derived_event_id"],
            "Agent original identity differs"
        );
        Ok(row)
    };
    let genesis = original("frozen_genesis")?;
    let declaration = original("declared_in_provision")?;
    let event: arkret_wire::EventId = serde_json::from_value(genesis["derived_event_id"].clone())?;
    let realm = arkret_wire::RealmId::from_event_id(&event);
    let preimage: Value = serde_json::from_str(
        declaration["digest_preimage_canonical_bytes_utf8"]
            .as_str()
            .context("missing declaration preimage")?,
    )?;
    for id in [
        &genesis["derived_realm_id"],
        &case["frozen_genesis"]["derived_realm_id"],
        &case["declared_in_provision"]["principal_control_realm_id"],
        &declaration["declared_principal_control_realm_id"],
        &preimage["payload"]["principal_control_realm_id"],
    ] {
        anyhow::ensure!(
            id.as_str() == Some(realm.as_str()),
            "Agent declaration differs from frozen PCR"
        );
    }
    Ok(())
}

pub fn run_agent_requested_scope_privacy_vector() -> Result<()> {
    use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
    use arkret_signatures::agent::verify_requested_scope_disclosure_proof;

    let case = agent_case(VECTOR_ID_AGENT_REQUESTED_SCOPE_PRIVACY)?;
    let disclosure: AgentRequestedScopeDisclosure =
        serde_json::from_value(case["disclosure"].clone())?;
    disclosure.validate()?;
    let provision = agent_case(VECTOR_ID_AGENT_PROVISION)?;
    let commitment = &provision["requested_scope_commitment"];
    let digest = agent_requested_scope_digest(
        &disclosure.agent_id,
        &disclosure.controller_principal_id,
        &disclosure.requested_scope,
    )?;
    anyhow::ensure!(
        commitment["agent_id"] == disclosure.agent_id.as_str()
            && commitment["controller_principal_id"] == disclosure.controller_principal_id.as_str()
            && commitment["expected_digest"] == digest.as_str(),
        "private disclosure does not reproduce the provision vector commitment"
    );
    // Pin the known-answer controller independently of the presented object.
    // The live verifier resolves current controller authority at admission.
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")?,
    };
    let [proof] = &disclosure.proofs;
    disclosure.validate_at(proof.created_at)?;
    verify_requested_scope_disclosure_proof(&disclosure, &key)?;
    anyhow::ensure!(
        disclosure.validate_at(disclosure.expires_at).is_err(),
        "expired disclosure accepted at the exclusive time boundary"
    );
    let mut changed = disclosure.clone();
    changed.challenge =
        arkret_wire::NonEmptyString::new("another-challenge").map_err(anyhow::Error::msg)?;
    changed.validate()?;
    anyhow::ensure!(
        verify_requested_scope_disclosure_proof(&changed, &key).is_err(),
        "controller signature survived challenge substitution"
    );
    let original = &case["disclosure"];
    let mut duplicate = original.clone();
    duplicate["proofs"] = serde_json::json!([proof, proof]);
    anyhow::ensure!(
        serde_json::from_value::<AgentRequestedScopeDisclosure>(duplicate).is_err(),
        "duplicate disclosure proof was accepted"
    );
    for (field, mirror) in [
        (
            "payload_digest",
            serde_json::to_value(disclosure.payload_digest()?)?,
        ),
        ("audience", original["audience"].clone()),
    ] {
        let mut legacy = original.clone();
        legacy["proofs"][0][field] = mirror;
        anyhow::ensure!(
            serde_json::from_value::<AgentRequestedScopeDisclosure>(legacy).is_err(),
            "compact proof accepted a redundant {field} mirror"
        );
    }
    Ok(())
}

pub fn run_agent_runtime_key_authorization_vector() -> Result<()> {
    let case = agent_case(VECTOR_ID_AGENT_RUNTIME_KEY_AUTHORIZATION)?;
    let claim: arkret_wire::AgentRuntimeKeyClaim = serde_json::from_value(case["claim"].clone())?;
    let (_, key) = arkret_signatures::agent::verify_agent_runtime_key_claim(
        &claim,
        claim.proof_of_possession.created_at,
    )?;
    let transcript = arkret_signatures::agent::agent_runtime_key_claim_proof_transcript(
        &claim.agent_account_id,
        &claim.controller_account_id,
        &claim.principal_control_realm_id,
        claim.runtime_installation_id.as_ref(),
        &key,
        claim.proof_of_possession.created_at,
        claim.proof_of_possession.expires_at,
    )?;
    let canonical = case["canonical_transcript_json"]
        .as_str()
        .ok_or_else(|| anyhow!("missing canonical Agent claim transcript"))?;
    let context = arkret_wire::ProofContextId::AGENT_RUNTIME_KEY_CLAIM_PROOF_V1;
    anyhow::ensure!(
        transcript == format!("{context}\n{canonical}").as_bytes(),
        "Agent claim target transcript differs"
    );
    Ok(())
}

pub fn run_agent_pcr_separation_vector() -> Result<()> {
    let agent = "ak:did_core:web:agent.example";
    let controller = "ak:did_core:web:controller.example";
    let agent_pcr = "ak:realm:AQc8B431O3SQubQ_5nFtF3-v2Z0sQi6h0P2tfGx0TPKE";
    let controller_pcr = "ak:realm:AR0PtbTxYB1FcA3wCiXkmkluv8VEeXQN_TrYLsL2RNVE";
    if agent_pcr == controller_pcr {
        bail!("Agent reused the controller PCR");
    }
    if agent == controller {
        bail!("Agent PCR controller reused the Agent identity");
    }
    let authored = serde_json::json!({
        "actor_id": agent,
        "executed_by": controller,
        "authorization_ref": "ak:event:AaFkuSVtHcmpSTwun3O77ySLPpa7WleqRUq8Stzi_0WZ"
    });
    if authored["actor_id"] != agent
        || authored["executed_by"] != controller
        || authored["authorization_ref"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        bail!("managed-controller authoring boundary drifted");
    }
    let registry = super::load_artifact_json("registry/event-kind-registry.json")?;
    let create = registry["event_kinds"]
        .as_array()
        .and_then(|kinds| {
            kinds
                .iter()
                .find(|row| row["event_kind"] == "ak.realm.create")
        })
        .ok_or_else(|| anyhow!("ak.realm.create registry row is missing"))?;
    let status_write = create["state_writes"]
        .as_array()
        .and_then(|writes| {
            writes
                .iter()
                .find(|write| write["state_family"] == "agent_status")
        })
        .ok_or_else(|| anyhow!("Agent genesis status result write is missing"))?;
    if status_write["condition"]
        != serde_json::json!({
            "kind": "field_equals",
            "field": "payload.object.purpose",
            "const": "agent_control"
        })
        || status_write["state_projection"]
            != serde_json::json!({
                "kind": "transition",
                "from": {"const": "uninitialized"},
                "to": {"const": "active"}
            })
    {
        bail!("Agent genesis initial lifecycle transition drifted");
    }
    Ok(())
}

// ─── VECT-AG-2c — longevity_no_expiry ──────────────────────────────────────

pub fn run_agent_longevity_no_expiry_vector() -> Result<()> {
    // This synchronous half verifies the key/accountability wire contracts.
    // Capability admission at every risk tier is exercised against a real
    // provisioned Agent by agent_runtime_live::run_agent_capability_longevity_live.
    if arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED != "agent_key_authorization_expired"
    {
        bail!(
            "arkret_wire::ReasonCode::AGENT_KEY_AUTHORIZATION_EXPIRED spelling drifted: agent_key_authorization_expired"
        );
    }
    // `agent_key_authorize_payload.expires_at` is optional on wire: absent
    // means non-expiring, revocation-governed (key-management.md §3.6.1).
    let payload = serde_json::json!({
        "agent_id": "ak:did_core:web:agent.example",
        "key_id": "runtime-key-1",
        "public_key": {
            "kty": "OKP", "algorithm": "Ed25519",
            "verification_method": "did:web:agent.example#runtime-key-1",
            "key": arkret_canonical::base64url_encode([1u8; 32])
        },
        "accountable_principal_id": "ak:did_core:web:alice.example",
        "agent_key_scope": {
            "actions": ["ak.event.read"],
            "resources": [{"kind": "realm", "realm_id": "ak:realm:Abeq9pC3fxOERl1X0ivHa5cJCBy41KfYu5LKvGfPFq5K"}]
        },
        "audience": ["did:web:coland.example"],
        "issued_at": "2026-07-12T00:00:00.000Z",
        "expected_control_commit_id": arkret_wire::StreamCommitId::from_digest([42; 32])
    });
    let decoded: arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload =
        serde_json::from_value(payload)
            .map_err(|error| anyhow!("non-expiring authorize payload must decode: {error}"))?;
    if decoded.expires_at.is_some() {
        bail!("absent expires_at must decode as None");
    }
    let encoded = serde_json::to_value(&decoded)
        .map_err(|error| anyhow!("authorize payload must re-encode: {error}"))?;
    if encoded.get("expires_at").is_some() {
        bail!("None expires_at must stay absent on wire (no null / sentinel)");
    }
    // `accountability_grant.expires_at` is optional the same way.
    let grant = serde_json::json!({
        "schema": "ak.schema.accountability_grant.v1",
        "issuer_id": "ak:did_core:web:alice.example",
        "subject_id": "ak:did_core:web:agent.example",
        "accountability_scope": "agent_operator",
        "not_before": "2026-07-12T00:00:00.000Z",
        "grant_status": "active",
        "proof": {
            "verification_method": "did:web:alice.example#key-1",
            "payload_digest": format!("sha256:{}", "0".repeat(64)),
            "created_at": "2026-07-12T00:00:00.000Z",
            "proof_purpose": "issuer_attestation",
            "signature": "A".repeat(86)
        }
    });
    let decoded: arkret_models_kernel::governance::accountability::AccountabilityGrantPayload =
        serde_json::from_value(grant)
            .map_err(|error| anyhow!("non-expiring accountability grant must decode: {error}"))?;
    if decoded.expires_at.is_some() {
        bail!("absent accountability expires_at must decode as None");
    }
    Ok(())
}

// ─── VECT-AG-3 — controller_lifecycle transition rules ─────────────────────

/// Minimal ordered transition table mirroring the
/// `ak.agent.{pause,resume,deactivate}` sequenced-state reducer contract;
/// deactivate is terminal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgentState {
    Active,
    Paused,
    Deactivated,
}

fn agent_transition(state: AgentState, op: &str) -> std::result::Result<AgentState, &'static str> {
    use AgentState::*;
    match (state, op) {
        (Active, "pause") => Ok(Paused),
        (Paused, "resume") => Ok(Active),
        (Active | Paused, "deactivate") => Ok(Deactivated),
        (Deactivated, _) => Err(arkret_wire::ReasonCode::AGENT_DEACTIVATED),
        (Active, "resume") => Err("reject"),
        (Paused, "pause") => Err(arkret_wire::ReasonCode::AGENT_PAUSED),
        _ => Err("reject"),
    }
}

pub fn run_agent_controller_lifecycle_vector() -> Result<()> {
    // Verify lifecycle op-id spelling first.
    for op in [
        arkret_wire::ServiceOperationId::SELF_AGENT_READ_LIST_V1,
        arkret_wire::ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
        arkret_wire::ServiceOperationId::SELF_SIDECAR_COMMAND_ENSURE_V1,
    ] {
        if !op.starts_with("ak.agent.")
            && !op.starts_with("ak.gate.account.")
            && !op.starts_with("ak.self.agent.")
            && op != arkret_wire::ServiceOperationId::SELF_SIDECAR_COMMAND_ENSURE_V1
        {
            bail!("agent op id `{op}` lost canonical namespace");
        }
    }

    // Happy path: active → paused → active → deactivated terminal.
    let s = agent_transition(AgentState::Active, "pause").map_err(|e| anyhow!("pause: {e}"))?;
    if s != AgentState::Paused {
        bail!("pause did not yield Paused");
    }
    let s = agent_transition(s, "resume").map_err(|e| anyhow!("resume: {e}"))?;
    if s != AgentState::Active {
        bail!("resume did not yield Active");
    }
    let s = agent_transition(s, "deactivate").map_err(|e| anyhow!("deactivate: {e}"))?;
    if s != AgentState::Deactivated {
        bail!("deactivate did not yield Deactivated");
    }

    // Terminal: resume from deactivated MUST be rejected with
    // `agent_deactivated`.
    let err = agent_transition(AgentState::Deactivated, "resume")
        .err()
        .ok_or_else(|| anyhow!("resume-from-deactivated must be rejected"))?;
    if err != arkret_wire::ReasonCode::AGENT_DEACTIVATED {
        bail!("resume-from-deactivated returned `{err}`, expected agent_deactivated");
    }

    // Pause-while-paused MUST surface `agent_paused`.
    let err = agent_transition(AgentState::Paused, "pause")
        .err()
        .ok_or_else(|| anyhow!("pause-while-paused must be rejected"))?;
    if err != arkret_wire::ReasonCode::AGENT_PAUSED {
        bail!("pause-while-paused returned `{err}`, expected agent_paused");
    }
    Ok(())
}

// ─── VECT-AG-4 — acting_on_behalf_allowed ─────────────────────────────────────────────

#[derive(Clone, Copy, Debug)]
struct MiniActOnBehalfRequest<'a> {
    executed_by: Option<&'a str>,
    authorization_ref: Option<&'a str>,
    participation_allows: bool,
    grant_covers_action: bool,
    approval: Option<(&'a str, &'a str)>,
}

struct MiniActOnBehalfGate {
    consumed_approvals: BTreeSet<String>,
}

impl MiniActOnBehalfGate {
    fn new() -> Self {
        Self {
            consumed_approvals: BTreeSet::new(),
        }
    }

    fn admit(
        &mut self,
        request: MiniActOnBehalfRequest<'_>,
    ) -> std::result::Result<(), &'static str> {
        if request.executed_by.is_none() {
            return Err("agent_act_on_behalf_executed_by_missing");
        }
        if request.authorization_ref.is_none() {
            return Err("agent_act_on_behalf_authorization_ref_missing");
        }
        if !request.participation_allows {
            return Err("agent_act_on_behalf_not_permitted");
        }
        if !request.grant_covers_action {
            return Err("agent_act_on_behalf_authorization_ref_scope");
        }
        let Some((request_id, nonce)) = request.approval else {
            return Err("agent_act_on_behalf_approval_request_missing");
        };
        let key = format!("{request_id}:{nonce}");
        if !self.consumed_approvals.insert(key) {
            return Err(arkret_wire::ReasonCode::APPROVAL_NONCE_REUSED);
        }
        Ok(())
    }
}

fn expect_aob_denial(
    gate: &mut MiniActOnBehalfGate,
    request: MiniActOnBehalfRequest<'_>,
    expected: &'static str,
) -> Result<()> {
    match gate.admit(request) {
        Ok(()) => bail!("act-on-behalf request unexpectedly admitted"),
        Err(reason) if reason == expected => Ok(()),
        Err(reason) => bail!("expected act-on-behalf denial {expected}, got {reason}"),
    }
}

fn valid_act_on_behalf_request() -> MiniActOnBehalfRequest<'static> {
    MiniActOnBehalfRequest {
        executed_by: Some("ak:did_core:web:agent.example"),
        authorization_ref: Some("ak:grant:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH"),
        participation_allows: true,
        grant_covers_action: true,
        approval: Some(("ak:agent-action-request:01904100", "nonce-01904100")),
    }
}

pub fn run_agent_act_on_behalf_vector() -> Result<()> {
    // The four new actor-private agent event kinds are pinned by the
    // SDK constants list in agent_provisioning; here we
    // assert the side-effect that approvals are write-once.
    if arkret_wire::ReasonCode::APPROVAL_ALREADY_CONSUMED != "approval_already_consumed" {
        bail!(
            "arkret_wire::ReasonCode::APPROVAL_ALREADY_CONSUMED spelling drifted: approval_already_consumed"
        );
    }
    // Sidecar-create denial is part of the act-on-behalf pipeline
    // (controller's grant has not authorised the agent to write to
    // the personal Sidecar).
    if arkret_wire::ReasonCode::SIDECAR_CREATE_DENIED != "sidecar_create_denied" {
        bail!(
            "arkret_wire::ReasonCode::SIDECAR_CREATE_DENIED spelling drifted: sidecar_create_denied"
        );
    }
    if arkret_wire::ReasonCode::APPROVAL_NONCE_REUSED != "approval_nonce_reused" {
        bail!(
            "arkret_wire::ReasonCode::APPROVAL_NONCE_REUSED spelling drifted: approval_nonce_reused"
        );
    }

    let mut gate = MiniActOnBehalfGate::new();
    expect_aob_denial(
        &mut gate,
        MiniActOnBehalfRequest {
            authorization_ref: None,
            ..valid_act_on_behalf_request()
        },
        "agent_act_on_behalf_authorization_ref_missing",
    )?;
    expect_aob_denial(
        &mut gate,
        MiniActOnBehalfRequest {
            participation_allows: false,
            ..valid_act_on_behalf_request()
        },
        "agent_act_on_behalf_not_permitted",
    )?;
    expect_aob_denial(
        &mut gate,
        MiniActOnBehalfRequest {
            grant_covers_action: false,
            ..valid_act_on_behalf_request()
        },
        "agent_act_on_behalf_authorization_ref_scope",
    )?;
    expect_aob_denial(
        &mut gate,
        MiniActOnBehalfRequest {
            approval: None,
            ..valid_act_on_behalf_request()
        },
        "agent_act_on_behalf_approval_request_missing",
    )?;
    gate.admit(valid_act_on_behalf_request())
        .map_err(|reason| anyhow!("valid act-on-behalf request was denied: {reason}"))?;
    expect_aob_denial(
        &mut gate,
        valid_act_on_behalf_request(),
        arkret_wire::ReasonCode::APPROVAL_NONCE_REUSED,
    )?;
    Ok(())
}

// ─── VECT-AG-5 — session_grant.replay ──────────────────────────────────────

#[derive(Clone, Copy, Debug)]
struct MiniAgentKeyProof<'a> {
    challenge: &'a str,
    audience: &'a str,
    signature: &'a str,
}

struct MiniAgentKeyProofVerifier {
    expected_audience: &'static str,
    expected_signature: &'static str,
    consumed_challenges: BTreeSet<String>,
}

impl MiniAgentKeyProofVerifier {
    fn new(expected_audience: &'static str, expected_signature: &'static str) -> Self {
        Self {
            expected_audience,
            expected_signature,
            consumed_challenges: BTreeSet::new(),
        }
    }

    fn verify(&mut self, proof: MiniAgentKeyProof<'_>) -> std::result::Result<(), &'static str> {
        if self.consumed_challenges.contains(proof.challenge) {
            return Err("agent_key_proof_replay");
        }
        if proof.audience != self.expected_audience {
            return Err("agent_key_proof_audience_mismatch");
        }
        if proof.signature != self.expected_signature {
            self.consumed_challenges.insert(proof.challenge.to_owned());
            return Err(arkret_wire::ReasonCode::PROOF_INVALID);
        }
        self.consumed_challenges.insert(proof.challenge.to_owned());
        Ok(())
    }
}

fn expect_proof_denial(
    verifier: &mut MiniAgentKeyProofVerifier,
    proof: MiniAgentKeyProof<'_>,
    expected: &'static str,
) -> Result<()> {
    match verifier.verify(proof) {
        Ok(()) => bail!("agent_key_proof unexpectedly verified"),
        Err(reason) if reason == expected => Ok(()),
        Err(reason) => bail!("expected agent_key_proof denial {expected}, got {reason}"),
    }
}

pub fn run_agent_session_grant_replay_vector() -> Result<()> {
    if arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1
        != "ak.gate.account.session_grant.command.issue.v1"
    {
        bail!(
            "arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1 spelling drifted: arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1"
        );
    }
    // Agent branch reject codes per §0.8:
    //   proof_invalid / verification_method_principal_mismatch /
    //   agent_paused / agent_deactivated / accountability_grant_missing
    // We pin all five.
    let required = [
        arkret_wire::ReasonCode::PROOF_INVALID,
        arkret_wire::ReasonCode::VERIFICATION_METHOD_PRINCIPAL_MISMATCH,
        arkret_wire::ReasonCode::AGENT_PAUSED,
        arkret_wire::ReasonCode::AGENT_DEACTIVATED,
    ];
    let mut sorted = required.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    if sorted.len() != required.len() {
        bail!("session-grant agent-branch reject set has duplicates");
    }
    if arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING != "accountability_grant_missing" {
        bail!(
            "arkret_wire::ReasonCode::ACCOUNTABILITY_GRANT_MISSING spelling drifted: accountability_grant_missing"
        );
    }

    let mut verifier = MiniAgentKeyProofVerifier::new("coland.local", "signature-ok");
    verifier
        .verify(MiniAgentKeyProof {
            challenge: "challenge-1",
            audience: "coland.local",
            signature: "signature-ok",
        })
        .map_err(|reason| anyhow!("valid agent_key_proof rejected: {reason}"))?;
    expect_proof_denial(
        &mut verifier,
        MiniAgentKeyProof {
            challenge: "challenge-1",
            audience: "coland.local",
            signature: "signature-ok",
        },
        "agent_key_proof_replay",
    )?;
    expect_proof_denial(
        &mut verifier,
        MiniAgentKeyProof {
            challenge: "challenge-2",
            audience: "other-service.local",
            signature: "signature-ok",
        },
        "agent_key_proof_audience_mismatch",
    )?;
    expect_proof_denial(
        &mut verifier,
        MiniAgentKeyProof {
            challenge: "challenge-3",
            audience: "coland.local",
            signature: "signature-tampered",
        },
        arkret_wire::ReasonCode::PROOF_INVALID,
    )?;
    expect_proof_denial(
        &mut verifier,
        MiniAgentKeyProof {
            challenge: "challenge-3",
            audience: "coland.local",
            signature: "signature-ok",
        },
        "agent_key_proof_replay",
    )?;
    Ok(())
}

// ─── VECT-AG-6 — human approval required ──────────────────────────────────

const HUMAN_APPROVAL_RUNNER: &str =
    "cotest::conformance::agent_vectors::run_agent_human_approval_required_vector";

fn validate_human_approval_details_schema(details: &Value) -> Result<()> {
    let document = super::load_artifact_json("schemas/agent-operations.schema.json")?;
    let opaque_local_id = document
        .pointer("/$defs/opaque_local_id")
        .cloned()
        .ok_or_else(|| anyhow!("agent operations schema missing opaque_local_id"))?;
    let mut schema = document
        .pointer("/$defs/agent_human_approval_problem_extensions")
        .cloned()
        .ok_or_else(|| anyhow!("agent operations schema missing human-approval details"))?;
    schema
        .as_object_mut()
        .ok_or_else(|| anyhow!("human-approval details schema must be an object"))?
        .insert(
            "$defs".to_owned(),
            serde_json::json!({"opaque_local_id": opaque_local_id}),
        );
    let validator = jsonschema::options()
        .build(&schema)
        .map_err(|error| anyhow!("compile human-approval details schema: {error}"))?;
    if !validator.is_valid(details) {
        let errors = validator
            .iter_errors(details)
            .map(|error| error.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        bail!("human-approval details violate the closed schema: {errors}");
    }
    Ok(())
}

fn ensure_exact_keys(value: &Value, expected: &[&str], context: &str) -> Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow!("{context} must be an object"))?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = expected.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected {
        bail!("{context} fields must be exactly {expected:?}, got {actual:?}");
    }
    Ok(())
}

fn contains_interactive_challenge(value: &Value) -> bool {
    const FORBIDDEN: &[&str] = &[
        "browser_redirect",
        "browser_login",
        "captcha",
        "challenge_url",
        "login_url",
        "otp",
        "password",
        "password_prompt",
        "redirect",
        "redirect_uri",
    ];

    match value {
        Value::Object(object) => object.iter().any(|(key, child)| {
            let key = key.to_ascii_lowercase();
            FORBIDDEN.iter().any(|forbidden| key.contains(forbidden))
                || contains_interactive_challenge(child)
        }),
        Value::Array(items) => items.iter().any(contains_interactive_challenge),
        Value::String(text) => {
            let text = text.to_ascii_lowercase();
            FORBIDDEN.iter().any(|forbidden| text.contains(forbidden))
        }
        _ => false,
    }
}

/// Validate the live HTTP contract for the human-approval branch.
///
/// The response is intentionally strict: it accepts only the current v1
/// RFC 9457 shape and rejects unknown extensions, embedded JSON, authentication
/// challenges, and any interactive controller material.
pub fn validate_agent_human_approval_http_response(status: u16, body: &Value) -> Result<String> {
    if status != 403 {
        bail!("human approval must use HTTP 403, got {status}");
    }
    let object = body
        .as_object()
        .ok_or_else(|| anyhow!("human-approval problem must be an object"))?;
    for required in [
        "type",
        "title",
        "status",
        "detail",
        "recovery_class",
        "reason_code",
        "approval_request_handle",
    ] {
        if !object.contains_key(required) {
            bail!("human-approval problem missing {required}");
        }
    }
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "type"
                | "title"
                | "status"
                | "detail"
                | "instance"
                | "recovery_class"
                | "reason_code"
                | "approval_request_handle"
        )
    }) {
        bail!("human-approval problem contains an unknown extension");
    }
    serde_json::from_value::<Problem>(body.clone())
        .context("validate human-approval problem and registered recovery class")?;
    if body.get("type").and_then(Value::as_str)
        != Some("https://arkret.org/problems/claim_required")
    {
        bail!("human approval must use the claim_required problem type");
    }
    if body.get("status").and_then(Value::as_u64) != Some(403) {
        bail!("human approval problem status must be 403");
    }
    let message = body
        .get("detail")
        .and_then(Value::as_str)
        .filter(|message| !message.trim().is_empty())
        .ok_or_else(|| anyhow!("human-approval problem detail must be non-empty text"))?;
    if serde_json::from_str::<Value>(message).is_ok() {
        bail!("human-approval error message must not contain serialized JSON");
    }

    if contains_interactive_challenge(body) {
        bail!("human-approval response contains interactive challenge material");
    }
    let details = serde_json::json!({
        "reason_code": body.get("reason_code").cloned().unwrap_or(Value::Null),
        "approval_request_handle": body.get("approval_request_handle").cloned().unwrap_or(Value::Null),
    });
    validate_human_approval_details_schema(&details)?;
    let typed: AgentHumanApprovalProblemExtensions = serde_json::from_value(details)
        .map_err(|error| anyhow!("decode typed human-approval details: {error}"))?;
    Ok(typed.approval_request_handle().to_owned())
}

/// Schema-only fixture checks. Real approval and issuer behavior are reported
/// exclusively by agent_runtime_live::run_agent_human_approval_production.
pub fn run_agent_human_approval_required_vector() -> Result<()> {
    let fixture = super::load_fixture_value(AGENT_VECTORS_FIXTURE_FILE)?;
    let case = fixture
        .get("cases")
        .and_then(Value::as_array)
        .and_then(|cases| {
            cases.iter().find(|case| {
                case.get("vector").and_then(Value::as_str)
                    == Some(VECTOR_ID_AGENT_HUMAN_APPROVAL_REQUIRED)
            })
        })
        .ok_or_else(|| anyhow!("human-approval vector case missing"))?;
    if case.get("runner").and_then(Value::as_str) != Some(HUMAN_APPROVAL_RUNNER) {
        bail!("human-approval fixture runner is not resolvable");
    }
    let request = case
        .get("request")
        .ok_or_else(|| anyhow!("human-approval vector request missing"))?;
    ensure_exact_keys(
        request,
        &[
            "operation",
            "proof_kind",
            "requested_content_action",
            "authority_state",
            "retry_evidence_member",
            "retry_evidence_event_kind",
        ],
        "human-approval request",
    )?;
    if request.get("operation").and_then(Value::as_str)
        != Some(arkret_wire::ServiceOperationId::GATE_ACCOUNT_SESSION_GRANT_COMMAND_ISSUE_V1)
        || request.get("proof_kind").and_then(Value::as_str) != Some("agent_key_proof")
        || request
            .get("requested_content_action")
            .and_then(Value::as_str)
            != Some("ak.message.create")
        || request.get("authority_state").and_then(Value::as_str)
            != Some(
                "only_missing_explicit_owned_agent_grant_with_all_other_current_gates_satisfied",
            )
        || request.get("retry_evidence_member").and_then(Value::as_str)
            != Some("approval_evidence_event_ids")
        || request
            .get("retry_evidence_event_kind")
            .and_then(Value::as_str)
            != Some("ak.capability.grant")
    {
        bail!("human-approval fixture request semantics drifted");
    }

    let details = case
        .get("expected_error")
        .cloned()
        .ok_or_else(|| anyhow!("human-approval fixture expected details missing"))?;
    let approval_request_handle = details
        .get("approval_request_handle")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("human-approval fixture approval_request_handle missing"))?
        .to_owned();
    let response = serde_json::to_value(
        Problem::claim_required_human_approval(
            "controller approval required",
            AgentHumanApprovalProblemExtensions::new(approval_request_handle.clone())?,
        )
        .with_instance("cotest-human-approval"),
    )?;
    if validate_agent_human_approval_http_response(403, &response)? != approval_request_handle {
        bail!("human-approval response changed the opaque correlation handle");
    }
    for (key, expected) in details
        .as_object()
        .ok_or_else(|| anyhow!("human-approval expected error must be an object"))?
    {
        if response.get(key) != Some(expected) {
            bail!("human-approval response differs from fixture at {key}");
        }
    }
    if response["recovery_class"] != "await_external_gate" {
        bail!("human approval must wait for an external gate");
    }

    let forbidden = case
        .get("forbidden_runtime_challenges")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("human-approval forbidden challenge list missing"))?;
    for required in ["captcha", "otp", "browser_redirect", "password_prompt"] {
        if !forbidden
            .iter()
            .any(|entry| entry.as_str() == Some(required))
        {
            bail!("human-approval fixture missing forbidden challenge {required}");
        }
    }

    let mut missing_class = response.clone();
    missing_class
        .as_object_mut()
        .ok_or_else(|| anyhow!("human-approval response must be an object"))?
        .remove("recovery_class");
    if validate_agent_human_approval_http_response(403, &missing_class).is_ok() {
        bail!("human approval without a recovery class was accepted");
    }
    let mut wrong_class = response.clone();
    wrong_class["recovery_class"] = Value::String("fail_terminal_no_retry".to_owned());
    if validate_agent_human_approval_http_response(403, &wrong_class).is_ok() {
        bail!("human approval with a different recovery class was accepted");
    }
    let mut flat = response.clone();
    flat["unexpected_extension"] = Value::String("human_approval_required".to_owned());
    if validate_agent_human_approval_http_response(403, &flat).is_ok() {
        bail!("unregistered flat human-approval fields were accepted");
    }
    let mut json_message = response.clone();
    json_message["detail"] = Value::String(details.to_string());
    if validate_agent_human_approval_http_response(403, &json_message).is_ok() {
        bail!("JSON-in-message human-approval response was accepted");
    }
    if validate_agent_human_approval_http_response(401, &response).is_ok() {
        bail!("human approval was accepted as HTTP 401");
    }
    let mut challenge = response;
    challenge["captcha"] = Value::String("challenge-token".to_owned());
    if validate_agent_human_approval_http_response(403, &challenge).is_ok() {
        bail!("interactive challenge material was accepted");
    }

    Ok(())
}

/// Reference predicates from the normative vector, not production evidence.
/// Source verification and physical delivery are exercised by the live suites.
fn session_content_decision(case: &Value, read_actions: &[Value]) -> &'static str {
    let yes = |key: &str| case[key] == true;
    let all = |keys: &[&str]| keys.iter().all(|key| yes(key));
    let phase = case["phase"].as_str().unwrap_or("");
    if ![
        "issue",
        "refresh",
        "bootstrap",
        "payload",
        "future_material",
    ]
    .contains(&phase)
        || !all(&["proof_valid", "holder_current", "same_account_scope"])
    {
        return "deny";
    }
    if ["issue", "refresh"].contains(&phase) && case["replay_state"] != "none" {
        return if case["replay_state"] == "active_exact" {
            "reuse_original"
        } else {
            "deny"
        };
    }
    if !all(&["key_allows", "request_allows", "runtime_floor_complete"])
        || (phase != "issue" && !yes("session_allows"))
        || (phase == "refresh"
            && (!yes("refresh_ceiling_unchanged") || case["scope_request_field_present"] != false))
    {
        return "deny";
    }
    if case["action"] == "service_operation" {
        return if ["issue", "refresh"].contains(&phase) {
            "allow"
        } else {
            "deny"
        };
    }
    if !all(&[
        "content_selector_present",
        "source_current",
        "source_supply_verified",
        "management_allows",
        "flat_encoding_safe",
    ]) || case["global_deny"] != false
        || !["absent_proven", "allow"].contains(&case["policy_state"].as_str().unwrap_or(""))
        || (case["resource_profile"] != "direct" && !yes("controller_allows"))
    {
        return "deny";
    }
    let read = read_actions.contains(&case["action"]);
    let path = case["paths"].as_array().is_some_and(|paths| {
        paths.iter().any(|path| {
            path["complete"] == true
                && path["active"] == true
                && path["actions"]
                    .as_array()
                    .is_some_and(|values| values.contains(&case["action"]))
                && path["resources"]
                    .as_array()
                    .is_some_and(|values| values.contains(&case["resource"]))
                && match case["resource_profile"].as_str() {
                    Some("direct") => path["kind"] == "direct_participant",
                    Some("sidecar") => {
                        yes("desired")
                            && if read {
                                path["kind"] == "sidecar_read"
                            } else {
                                path["kind"] == "sidecar_private_reply"
                                    && case["action"] == "ak.message.create"
                            }
                    }
                    Some("realm") => {
                        path["kind"] == "capability_grant"
                            || (read && path["kind"] == "membership_read")
                    }
                    _ => false,
                }
        })
    });
    if !path
        || (case["resource_profile"] == "sidecar" && !yes("exact_endpoint"))
        || (["bootstrap", "future_material"].contains(&phase)
            && (case["resource_profile"] != "sidecar"
                || !yes("accepted_lineage")
                || case["action"] != "ak.event.read"))
        || (!["issue", "refresh"].contains(&phase)
            && !all(&[
                "history_visible",
                "participation_allows",
                "conditions_allow",
                "quota_available",
                "approval_allows",
            ]))
        || (phase == "payload"
            && ((!yes("mls_ready")
                && !(case["resource_profile"] == "sidecar" && yes("plaintext")))
                || (case["resource_profile"] == "sidecar" && !yes("effective"))))
    {
        "deny"
    } else {
        "allow"
    }
}

/// Consume every formal content-authority case, preserving exact case names.
pub fn run_agent_session_content_authority_vector() -> Result<usize> {
    let fixture = super::load_fixture_value(AGENT_VECTORS_FIXTURE_FILE)?;
    let contract = &fixture["session_content_authority_contract"];
    let registry = super::load_artifact_json("registry/owned-agent-authority-registry.json")?;
    let registry = &registry["session_content_authority_contract"];
    if contract["vector"] != VECTOR_ID_AGENT_SESSION_CONTENT_AUTHORITY
        || registry["vector"] != VECTOR_ID_AGENT_SESSION_CONTENT_AUTHORITY
        || contract["registry_ref"]
            != "registry/owned-agent-authority-registry.json#/session_content_authority_contract"
    {
        bail!("session content authority registry/fixture binding changed");
    }
    let read_actions = registry["read_actions"]
        .as_array()
        .ok_or_else(|| anyhow!("read actions absent"))?;
    let defaults = contract["defaults"]
        .as_object()
        .ok_or_else(|| anyhow!("content defaults absent"))?;
    let cases = contract["cases"]
        .as_array()
        .ok_or_else(|| anyhow!("content cases absent"))?;
    let required = contract["required_case_names"]
        .as_array()
        .ok_or_else(|| anyhow!("required content cases absent"))?;
    let mut seen = BTreeSet::new();
    for case in cases {
        let name = case["case_id"]
            .as_str()
            .ok_or_else(|| anyhow!("content case has no name"))?;
        if !seen.insert(name) {
            bail!("duplicate content case {name}");
        }
        let mut input = defaults.clone();
        input.extend(
            case["input"]
                .as_object()
                .ok_or_else(|| anyhow!("{name} input absent"))?
                .clone(),
        );
        if case["expected"] != session_content_decision(&Value::Object(input), read_actions) {
            bail!("session content authority case {name} disagrees with the reference evaluator");
        }
    }
    let expected = required
        .iter()
        .map(|name| {
            name.as_str()
                .ok_or_else(|| anyhow!("required case name is not a string"))
        })
        .collect::<Result<BTreeSet<_>>>()?;
    if seen.is_empty() || seen != expected || expected.len() != required.len() {
        bail!("session content authority case coverage is incomplete or duplicated");
    }
    Ok(seen.len())
}

/// Suite entry point — runs all 11 agent vectors.
pub fn run_agent_vector_suite() -> Result<()> {
    validate_agent_vectors_fixture_metadata()?;
    if ALL_AGENT_VECTOR_IDS.len() != 11 {
        bail!(
            "expected 11 agent vector ids, got {}",
            ALL_AGENT_VECTOR_IDS.len()
        );
    }
    run_agent_provision_vector().context("agent provision vector")?;
    run_agent_pcr_genesis_declaration_vector().context("agent pcr genesis declaration vector")?;
    run_agent_runtime_key_authorization_vector()
        .context("agent runtime key authorization vector")?;
    run_agent_pcr_separation_vector().context("Agent PCR separation vector")?;
    run_agent_requested_scope_privacy_vector().context("agent requested scope privacy vector")?;
    run_agent_longevity_no_expiry_vector().context("agent longevity vector")?;
    run_agent_controller_lifecycle_vector().context("agent controller lifecycle vector")?;
    run_agent_act_on_behalf_vector().context("agent act-on-behalf vector")?;
    run_agent_session_grant_replay_vector().context("agent session grant replay vector")?;
    run_agent_human_approval_required_vector().context("agent human approval vector")?;
    run_agent_session_content_authority_vector()
        .context("agent session content authority vector")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_agent_vectors_run_clean() {
        run_agent_vector_suite().unwrap();
    }

    #[test]
    fn session_content_authority_vector_runs_all_formal_cases() {
        assert!(run_agent_session_content_authority_vector().unwrap() > 0);
    }

    #[test]
    fn human_approval_vector_runs_clean() {
        run_agent_human_approval_required_vector().unwrap();
    }
}
