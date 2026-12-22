//! `ak.vector.federation.authority_forward_producer_device_evidence.v1` — the
//! shared Account Device producer rule and the `authority_forward`
//! `producer_device_evidence` carrier (`device-lifecycle.md` §8.2.2).
//!
//! These variants use Human Account Devices and resolve their actual signer the
//! same way, whatever its kind. The same Station reads its own PCR device
//! authorization and generation at the acceptance cut and carries no evidence;
//! a governance Station admitting a forwarded Event accepts only the fresh
//! `producer_device_evidence` the account Station signed for that attempt.
//!
//! The protocol decisions are the SDK's: `Event::account_device_producer`, the
//! validating `PeerAuthorityForward*Request` constructors, the untagged
//! `PeerAuthoritySubmitHttpBody` wire parser and
//! `arkret_identity::verify_forwarded_account_device_producer`. This module adds an
//! independent model of the two Stations around them — the account Station's
//! live gate, fresh signing and persist-before-send ledger, and the governance
//! Station's duplicate check, zero-write rejection and acceptance transaction —
//! replays every registered variant against real Ed25519 keys and WebVH Service
//! histories, and compares the full rendered outcome with the fixture's
//! `expected` object.

use std::collections::BTreeSet;
use std::fmt;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use arkret_canonical::{DigestSuite, Timestamp};
use arkret_identity::account_device_signer_evidence::verify_forwarded_account_device_producer;
use arkret_identity::build_authenticated_webvh_service_resolution;
use arkret_models_collaboration::authority_commit::{
    PeerAuthoritySubmitHttpBody, PeerAuthoritySubmitRequestBody,
};
use arkret_models_crypto::{DeviceAuthorizationWindow, DeviceStatus};
use arkret_models_identity::service_identity::{CanonicalServiceUrl, ServiceRegistrationKey};
use arkret_models_identity::{
    AccountDeviceEventAuthorization, AuthenticatedServiceResolution,
    ForwardAccountDeviceSignerEvidence,
};
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody,
    PeerAuthorityForwardMlsRequestBody,
};
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_signatures::device_projection::sign_endpoint_liveness_attestation;
use arkret_signatures::webvh::{
    ServiceRegistrationInceptionInput, prepare_service_registration_inception,
};
use arkret_signatures::{
    Ed25519DetachedJwsSigner, EventProofBuilder, PublicKeyMaterial, SignEventOptions, sign_event,
};
use arkret_wire::{
    AccountDeviceProducer, AccountDeviceRevocationAdmissionDecision, AccountId, ActorId,
    AuthoredEvent, DeviceId, Did, DidCoreId, DidKey, DidUrl, ErrorCode, Event,
    EventAdmissionSubmission, EventId, EventKind, NonEmptyString, RealmId, ScopeRef, ServiceKind,
    SignerEvidenceRef,
};
use ed25519_dalek::SigningKey;
use jiff::SignedDuration;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng as _;
use serde_json::{Value, json};

use super::authority_event_submit_carriers::{
    committed_replication_request_baseline, registered_atomic_unit_request_baseline,
};
use super::schema_validation_fixture::{schema_invalid, schema_valid};
use super::{load_artifact_json, load_fixture_value, required_str};
use crate::transcripts::record_vector_event;

pub const VECTOR_ID_AUTHORITY_FORWARD_PRODUCER_DEVICE_EVIDENCE: &str =
    "ak.vector.federation.authority_forward_producer_device_evidence.v1";

const FIXTURE: &str = "peer-event-submit-semantic-union-fixture.json";
const CASE_NAME: &str = "authority_forward_producer_device_evidence";
const EVIDENCE_MEMBER: &str = "producer_device_evidence";
const EVIDENCE_SCHEMA_REF: &str = "schemas/account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence";
const PEER_REQUEST: &str =
    "schemas/authority-commit-operations.schema.json#/$defs/peer_submit_request_body";
const LOCAL_PCR_RESOLUTION: &str =
    "local_pcr_device_authorization_and_device_generation_at_acceptance_cut";

const AGENT_DID: &str = "did:webvh:z6mkagent:agent.example";
const AGENT_FRAGMENT: &str = "agent-runtime-1";
const DEVICE: &str = "ak:device:019a8500-0000-7000-8000-000000000001";
const OTHER_DEVICE: &str = "ak:device:019a8500-0000-7000-8000-000000000002";
const DEVICE_SEED: [u8; 32] = [0x51; 32];
const FOREIGN_DEVICE_SEED: [u8; 32] = [0x52; 32];
const ROGUE_STATION_SEED: [u8; 32] = [0x53; 32];
const AGENT_SEED: [u8; 32] = [0x54; 32];
const MLS_IDEMPOTENCY_KEY: &str = "019a8500-0000-7000-8000-0000000000a1";
/// The Stations register well before the fixture clock so that every honest
/// attestation lies inside their Service history.
const STATION_REGISTERED_AT: &str = "2026-09-25T09:00:00.000Z";

const REGISTERED_VARIANTS: [&str; 26] = [
    "same_station_control_event_accepted",
    "same_station_data_event_uses_same_rule",
    "cross_station_forward_with_fresh_evidence_accepted",
    "cross_station_mls_commit_forward_uses_commit_event_producer",
    "exact_replay_after_evidence_expiry_returns_original_outcome",
    "new_attempt_with_fresh_evidence_for_committed_event_returns_original_outcome",
    "same_station_device_revoked",
    "same_station_device_revocation_pending",
    "same_station_generation_fenced",
    "forwarder_device_revoked_not_forwarded",
    "forwarder_device_revocation_pending_not_forwarded",
    "forwarder_generation_fenced_not_forwarded",
    "forwarder_cannot_obtain_material",
    "authorization_window_not_yet_valid",
    "authorization_window_expired_before_now",
    "evidence_expired",
    "proof_fragment_differs_from_attested_device",
    "attested_key_does_not_verify_producer_proof",
    "source_station_differs_from_attested_account_station",
    "attestation_signed_by_non_account_station_key",
    "service_history_lacks_method_at_attested_at",
    "agent_producer_carries_evidence",
    "service_producer_carries_evidence",
    "human_producer_without_evidence",
    "evidence_on_committed_replication_branch",
    "evidence_on_registered_atomic_unit_branch",
];

pub fn run_authority_forward_producer_device_evidence_vector() -> Result<()> {
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(
        fixture["covers_vectors"].as_array().is_some_and(|ids| ids
            .iter()
            .any(|id| id == VECTOR_ID_AUTHORITY_FORWARD_PRODUCER_DEVICE_EVIDENCE)),
        "{FIXTURE} does not cover {VECTOR_ID_AUTHORITY_FORWARD_PRODUCER_DEVICE_EVIDENCE}"
    );
    ensure!(
        fixture["required_schema_refs"]
            .as_array()
            .is_some_and(|refs| refs.iter().any(|value| value == EVIDENCE_SCHEMA_REF)),
        "{FIXTURE} does not require the evidence schema"
    );
    let case = fixture["cases"]
        .as_array()
        .context("peer event submit fixture cases")?
        .iter()
        .find(|case| case["case_id"] == CASE_NAME)
        .cloned()
        .with_context(|| format!("{FIXTURE} publishes no {CASE_NAME} case"))?;
    ensure!(case["vector_id"] == VECTOR_ID_AUTHORITY_FORWARD_PRODUCER_DEVICE_EVIDENCE);
    ensure!(
        case["producer_resolution"] == "single_rule_for_every_event_kind",
        "producer resolution is no longer a single rule"
    );
    ensure!(
        case["evidence_member"] == EVIDENCE_MEMBER
            && case["evidence_schema_ref"] == EVIDENCE_SCHEMA_REF,
        "the forwarded evidence member or its type drifted"
    );
    assert_evidence_member_is_the_signer_evidence_root()?;

    let world = World::new(&case["setup"])?;
    world.assert_single_signer_selector()?;

    let variants = case["variants"]
        .as_array()
        .context("authority_forward evidence variants")?;
    let names = variants
        .iter()
        .map(|variant| variant["name"].as_str().map(str::to_owned))
        .collect::<Option<BTreeSet<_>>>()
        .context("authority_forward evidence variant name")?;
    ensure!(
        names.len() == variants.len()
            && names
                == REGISTERED_VARIANTS
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect(),
        "authority_forward evidence variants drifted from the executed set: {names:?}"
    );

    for variant in variants {
        let name = required_str(variant, "name")?;
        let actual = execute_variant(&world, variant)
            .with_context(|| format!("execute authority_forward evidence variant {name}"))?;
        ensure!(
            actual == variant["expected"],
            "authority_forward evidence variant {name} produced {actual}, fixture expects {}",
            variant["expected"]
        );
        record_vector_event(
            "federation.authority_forward_producer_device_evidence",
            &json!({
                "vector_id": VECTOR_ID_AUTHORITY_FORWARD_PRODUCER_DEVICE_EVIDENCE,
                "variant": name,
            }),
            &variant["expected"],
            &actual,
        );
    }
    ensure!(
        case["assertions"]
            .as_array()
            .is_some_and(|assertions| !assertions.is_empty()),
        "authority_forward evidence case publishes no assertions"
    );
    Ok(())
}

/// The carried member is the complete, closed forwarding sibling root, and the schema confines it
/// to the `authority_forward` branch.
fn assert_evidence_member_is_the_signer_evidence_root() -> Result<()> {
    let schema_document = load_artifact_json("schemas/account-device-signer-evidence.schema.json")?;
    let schema = schema_document
        .pointer("/$defs/forward_account_device_signer_evidence")
        .context("the closed Forward signer evidence definition is missing")?;
    let required = schema["required"]
        .as_array()
        .context("forward_account_device_signer_evidence required must be an array")?
        .iter()
        .filter_map(Value::as_str)
        .collect::<BTreeSet<_>>();
    ensure!(
        schema["additionalProperties"] == false
            && required
                == BTreeSet::from([
                    "endpoint_liveness_attestation",
                    "service_resolution_index",
                    "event_authorization",
                ]),
        "account-device signer evidence is no longer the closed three-member root"
    );
    let operations = load_artifact_json("schemas/authority-commit-operations.schema.json")?;
    let request = &operations["$defs"]["peer_submit_request_body"];
    ensure!(
        request
            .pointer("/properties/producer_device_evidence/$ref")
            .and_then(Value::as_str)
            == Some(
                "./account-device-signer-evidence.schema.json#/$defs/forward_account_device_signer_evidence"
            ),
        "producer_device_evidence is not the account-device signer evidence type"
    );
    let required_somewhere = |schema: &Value| {
        schema["required"]
            .as_array()
            .is_some_and(|required| required.iter().any(|name| name == EVIDENCE_MEMBER))
    };
    ensure!(
        !required_somewhere(request),
        "the schema must not decide presence; the Event does"
    );
    ensure!(
        request["properties"]
            .get("atomic_producer_evidence")
            .is_none(),
        "retired atomic producer evidence must not reappear"
    );
    let mut direct = false;
    let mut forwards = std::collections::BTreeSet::new();
    for branch in request["oneOf"]
        .as_array()
        .context("peer_submit_request_body must use oneOf")?
    {
        let forbidden = branch
            .pointer("/not/anyOf")
            .and_then(Value::as_array)
            .context("missing branch exclusions")?;
        let forbids = |name: &str| {
            forbidden
                .iter()
                .any(|item| item == &json!({"required":[name]}))
        };
        let required = branch["required"]
            .as_array()
            .context("branch requires a payload")?;
        if branch.pointer("/properties/submission_kind/const") != Some(&json!("authority_forward"))
        {
            ensure!(
                forbids(EVIDENCE_MEMBER),
                "non-forward request permits producer Device evidence"
            );
            continue;
        }
        if required
            .iter()
            .any(|name| name == "direct_conversation_founding_forward")
        {
            let properties =
                &operations["$defs"]["direct_conversation_founding_forward"]["properties"];
            let device = &operations["$defs"]["founding_unit_device_evidence"];
            let ids = &operations["$defs"]["founding_unit_device_authorization"]["properties"]["event_ids"];
            ensure!(
                !direct
                    && forbids(EVIDENCE_MEMBER)
                    && !forbids("service_resolutions")
                    && !forbids("endpoint_auth_bundles")
                    && properties.get("producer_device_evidences").is_none()
                    && properties[EVIDENCE_MEMBER]["$ref"]
                        == "#/$defs/founding_unit_device_evidence"
                    && device["properties"]["service_resolution_index"]["const"] == 0
                    && device["properties"]["founding_unit_device_authorization"]["$ref"]
                        == "#/$defs/founding_unit_device_authorization"
                    && ids["type"] == "array"
                    && ids["minItems"] == 4
                    && ids["maxItems"] == 4
                    && ids["uniqueItems"] == true,
                "Direct forwarding requires one Device proof, the sole origin resolution and four ordered Event IDs"
            );
            direct = true;
            continue;
        }
        let kinds = ["event_submission", "mls_submission"]
            .into_iter()
            .filter(|kind| required.iter().any(|name| name == kind))
            .collect::<Vec<_>>();
        ensure!(
            kinds.len() == 1
                && forwards.insert(kinds[0])
                && !forbids(EVIDENCE_MEMBER)
                && !forbids("service_resolutions")
                && !forbids("endpoint_auth_bundles"),
            "each forward payload needs its own branch admitting Producer Device evidence and dictionaries"
        );
    }
    ensure!(
        direct
            && forwards == std::collections::BTreeSet::from(["event_submission", "mls_submission"])
            && request["properties"].get("atomic_submission").is_none(),
        "missing Device-evidence forward branch"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Rejections
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RejectedBy {
    Schema,
    AccountStation,
    GovernanceStation,
}

impl RejectedBy {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Schema => "schema",
            Self::AccountStation => "account_station",
            Self::GovernanceStation => "governance_station",
        }
    }
}

/// A protocol rejection, as opposed to a broken model. Only this error type is
/// rendered into an outcome; anything else fails the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rejected {
    by: RejectedBy,
    code: ErrorCode,
}

impl fmt::Display for Rejected {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} rejected with {}",
            self.by.as_str(),
            self.code.as_str()
        )
    }
}

impl std::error::Error for Rejected {}

fn rejected(by: RejectedBy, code: ErrorCode) -> anyhow::Error {
    anyhow::Error::new(Rejected { by, code })
}

/// Split a model step into its protocol decision and genuine model failures.
fn decide<T>(step: Result<T>) -> Result<std::result::Result<T, Rejected>> {
    match step {
        Ok(value) => Ok(Ok(value)),
        Err(error) => match error.downcast::<Rejected>() {
            Ok(rejection) => Ok(Err(rejection)),
            Err(error) => Err(error),
        },
    }
}

fn expect_rejection<T>(step: Result<T>) -> Result<Rejected> {
    match decide(step)? {
        Ok(_) => bail!("the model admitted what the variant rejects"),
        Err(rejection) => Ok(rejection),
    }
}

fn render_rejection(rejection: Rejected, durable_writes: usize, forwarded: Option<bool>) -> Value {
    let mut rendered = json!({
        "decision": "reject",
        "error_code": rejection.code.as_str(),
        "rejected_by": rejection.by.as_str(),
        "durable_writes": durable_writes,
    });
    if let Some(forwarded) = forwarded {
        rendered["forwarded"] = json!(forwarded);
    }
    rendered
}

// ---------------------------------------------------------------------------
// The two Stations
// ---------------------------------------------------------------------------

/// One registered Station: its WebVH inception and the key its assertion
/// method publishes.
struct StationKeys {
    service_id: DidCoreId,
    method: DidUrl,
    signing_key: SigningKey,
    signing_seed: [u8; 32],
    log_entry: Value,
    registered_at: Timestamp,
}

impl StationKeys {
    fn register(seed: u8, host: &str, registered_at: Timestamp) -> Result<Self> {
        let mut rng = ChaCha20Rng::from_seed([seed; 32]);
        let registration = ServiceRegistrationKey::new(
            ServiceKind::Station,
            CanonicalServiceUrl::new(format!("https://{host}/"))?,
        )?;
        let inception = prepare_service_registration_inception(
            &mut rng,
            &ServiceRegistrationInceptionInput {
                provider_endpoint: &"https://identity.example/".parse()?,
                registration_key: &registration,
                also_known_as: &[],
                version_created_at: registered_at,
                did_key_fragment: None,
            },
        )
        .map_err(|error| anyhow!("Station inception: {error}"))?;
        let did = Did::new(inception.did.clone())?;
        Ok(Self {
            service_id: arkret_wire::project_did_to_core_id(&did)?,
            method: DidUrl::new(inception.did_key_id.clone())
                .map_err(|error| anyhow!("{error}"))?,
            signing_key: SigningKey::from_bytes(&inception.did_key_seed),
            signing_seed: inception.did_key_seed,
            log_entry: inception.log_entry.clone(),
            registered_at,
        })
    }

    /// The Station's own authenticated Service resolution, carried unchanged
    /// in every evidence object it signs.
    fn resolution(&self) -> Result<AuthenticatedServiceResolution> {
        build_authenticated_webvh_service_resolution(
            self.service_id.clone(),
            "station".into(),
            serde_json::from_value(self.log_entry["state"].clone())?,
            vec![self.log_entry.clone()],
            Vec::new(),
            self.registered_at + SignedDuration::from_secs(10),
        )
        .map_err(|error| anyhow!("Station resolution: {error}"))
    }
}

/// Local device state read at one durable cut of a Station's live gate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LiveDeviceState {
    Active,
    Revoked,
    RevocationPending,
    GenerationFenced,
    /// The account Station cannot read its own gate right now.
    MaterialUnavailable,
}

impl LiveDeviceState {
    fn parse(value: &Value) -> Result<Self> {
        Ok(match value.as_str() {
            None => Self::Active,
            Some("revoked") => Self::Revoked,
            Some("revocation_pending") => Self::RevocationPending,
            Some("generation_fenced") => Self::GenerationFenced,
            Some(other) => bail!("unknown device_state {other}"),
        })
    }

    /// The current-device admission decision this state yields at one durable
    /// cut, or `None` when the Station cannot read its gate at all.
    const fn admission_decision(self) -> Option<AccountDeviceRevocationAdmissionDecision> {
        match self {
            Self::Active => Some(AccountDeviceRevocationAdmissionDecision::Allow),
            Self::Revoked => Some(AccountDeviceRevocationAdmissionDecision::Revoked),
            Self::RevocationPending => {
                Some(AccountDeviceRevocationAdmissionDecision::RevocationPending)
            }
            Self::GenerationFenced => {
                Some(AccountDeviceRevocationAdmissionDecision::GenerationMismatch)
            }
            Self::MaterialUnavailable => None,
        }
    }
}

/// Gate one exact human-device producer against a Station's own device
/// record at every instant the admission must cover.
///
/// The decision is the model's; the protocol code it surfaces is the SDK's
/// single mapping (`AccountDeviceRevocationAdmissionDecision::error_code`). A missing
/// or foreign record and an instant outside the authorization window are the
/// "no complete current accepted authorization" decision. A Station that cannot
/// read its own gate is `temporarily_unavailable`.
fn device_gate(
    record: Option<&DeviceRecord>,
    producer: &AccountDeviceProducer,
    instants: &[Timestamp],
) -> std::result::Result<(), ErrorCode> {
    let decision = match record.filter(|record| record.is(producer)) {
        None => AccountDeviceRevocationAdmissionDecision::AuthorityMismatch,
        Some(record) => match record.state.admission_decision() {
            None => return Err(ErrorCode::TemporarilyUnavailable),
            Some(AccountDeviceRevocationAdmissionDecision::Allow)
                if !instants.iter().all(|at| record.covers(*at)) =>
            {
                AccountDeviceRevocationAdmissionDecision::AuthorityMismatch
            }
            Some(decision) => decision,
        },
    };
    decision.error_code().map_or(Ok(()), Err)
}

/// The typed current device authorization of one exact device.
#[derive(Clone)]
struct DeviceRecord {
    endpoint: arkret_wire::EndpointAuthBundleEntry,
    account_id: AccountId,
    device_id: DeviceId,
    signing_key_did: DidKey,
    #[allow(dead_code)]
    hpke_key: NonEmptyString,
    authorize_event_id: EventId,
    original: arkret_wire::CommittedEventFullView,
    generation: u64,
    window: DeviceAuthorizationWindow,
    state: LiveDeviceState,
}

impl DeviceRecord {
    fn covers(&self, at: Timestamp) -> bool {
        at >= self.window.not_before && self.window.expires_at.is_none_or(|end| at < end)
    }

    fn is(&self, producer: &AccountDeviceProducer) -> bool {
        self.account_id == producer.account_id && self.device_id == producer.device_id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ForwardStep {
    Persisted(SignerEvidenceRef),
    Sent(Option<SignerEvidenceRef>),
}

/// Station A: the producer's account Station, forwarding to the governance
/// Station.
struct AccountStation<'a> {
    keys: &'a StationKeys,
    destination: DidCoreId,
    device: DeviceRecord,
    attestation_ttl: SignedDuration,
    persisted: Vec<(
        SignerEvidenceRef,
        coland_storage::ForwardEvidenceArchive,
        arkret_wire::EndpointAuthBundleEntry,
    )>,
    steps: Vec<ForwardStep>,
}

impl<'a> AccountStation<'a> {
    fn new(world: &'a World, device: DeviceRecord) -> Self {
        Self {
            keys: &world.station_a,
            destination: world.station_b.service_id.clone(),
            device,
            attestation_ttl: world.setup.attestation_ttl,
            persisted: Vec::new(),
            steps: Vec::new(),
        }
    }

    fn durable_writes(&self) -> usize {
        self.persisted.len()
    }

    fn forwarded(&self) -> bool {
        self.steps
            .iter()
            .any(|step| matches!(step, ForwardStep::Sent(_)))
    }

    /// Sign fresh evidence for this attempt from the live gate, and persist
    /// the complete object with its ref before anything is sent.
    fn fresh_evidence(
        &mut self,
        event: &Event,
        attempt_at: Timestamp,
        body: &Value,
    ) -> Result<Option<ForwardAccountDeviceSignerEvidence>> {
        let producer = event.account_device_producer().map_err(|error| {
            rejected(
                RejectedBy::AccountStation,
                error.error_code().unwrap_or(ErrorCode::SchemaViolation),
            )
        })?;
        let Some(producer) = producer else {
            return Ok(None);
        };
        device_gate(Some(&self.device), &producer, &[attempt_at])
            .map_err(|code| rejected(RejectedBy::AccountStation, code))?;
        let min_chain_cap = self
            .device
            .endpoint
            .bundle
            .capability_certificates
            .iter()
            .map(|cert| cert.expires_at)
            .min();
        let expires_at = match self.device.window.expires_at.or(min_chain_cap) {
            Some(end) => (attempt_at + self.attestation_ttl).min(end),
            None => attempt_at + self.attestation_ttl,
        };
        let attestation = sign_endpoint_liveness_attestation(
            self.device.endpoint.endpoint_bundle_id.clone(),
            self.device.authorize_event_id.clone(),
            attempt_at,
            expires_at,
            min_chain_cap,
            None,
            self.keys.method.clone(),
            &self.keys.signing_key,
        )?;
        let event_authorization =
            original_authorization(&self.device, event, &self.destination, body)?;
        let evidence = ForwardAccountDeviceSignerEvidence {
            endpoint_liveness_attestation: attestation,
            service_resolution_index: 0,
            event_authorization,
        };
        let resolutions = vec![self.keys.resolution()?];
        let reference = evidence_digest(&evidence, &resolutions)?;
        verify_user_anchor(
            &evidence,
            std::slice::from_ref(&self.device.endpoint),
            attempt_at,
        )?;
        self.persisted.push((
            reference.clone(),
            coland_storage::ForwardEvidenceArchive {
                evidence: evidence.clone(),
                service_resolutions: resolutions,
            },
            self.device.endpoint.clone(),
        ));
        self.steps.push(ForwardStep::Persisted(reference));
        Ok(Some(evidence))
    }

    fn send(&mut self, request: PeerAuthoritySubmitRequestBody) -> Result<Value> {
        let reference = match &request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) => request
                .producer_device_evidence
                .as_ref()
                .map(|e| evidence_digest(e, &request.service_resolutions)),
            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request) => request
                .producer_device_evidence
                .as_ref()
                .map(|e| evidence_digest(e, &request.service_resolutions)),
            _ => bail!("the account Station only sends authority_forward"),
        }
        .transpose()?;
        self.steps.push(ForwardStep::Sent(reference));
        Ok(serde_json::to_value(request.http_body())?)
    }

    fn forward_event(&mut self, event: Event, attempt_at: Timestamp) -> Result<Value> {
        let unsigned = event_forward_body(&event, None, &self.device.endpoint)?;
        let evidence = self.fresh_evidence(&event, attempt_at, &unsigned)?;
        let mut request = PeerAuthorityForwardEventRequestBody::new(
            EventAdmissionSubmission::new(event),
            None,
            None,
            evidence,
            vec![self.keys.resolution()?],
        )?;
        request
            .endpoint_auth_bundles
            .push(self.device.endpoint.clone());
        self.send(PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
            request,
        ))
    }

    fn forward_mls(
        &mut self,
        submission: arkret_models_kernel::content_history::PeerMlsCommitSubmission,
        material: arkret_models_kernel::authority_commit::MlsGroupStateMaterial,
        attempt_at: Timestamp,
    ) -> Result<Value> {
        let unsigned = json!({"endpoint_auth_bundles": [&self.device.endpoint],"submission_kind":"authority_forward", "mls_submission": &submission,
            "mls_group_state_material": &material});
        let evidence = self.fresh_evidence(&submission.commit_event, attempt_at, &unsigned)?;
        let mut request = PeerAuthorityForwardMlsRequestBody::new(
            submission,
            material,
            None,
            evidence,
            vec![self.keys.resolution()?],
        )?;
        request
            .endpoint_auth_bundles
            .push(self.device.endpoint.clone());
        self.send(PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolutionSource {
    LocalPcr,
    ForwardedEvidence,
}

impl ResolutionSource {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LocalPcr => LOCAL_PCR_RESOLUTION,
            Self::ForwardedEvidence => "authority_forward_producer_device_evidence",
        }
    }
}

/// Everything one acceptance writes, in one transaction.
struct AcceptanceTransaction {
    event_id: EventId,
    resolution: ResolutionSource,
    retained_evidence: Option<(
        SignerEvidenceRef,
        coland_storage::ForwardEvidenceArchive,
        arkret_wire::EndpointAuthBundleEntry,
    )>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admission {
    Committed(usize),
    Original(usize),
}

/// Station B: the Realm's governance Station.
struct GovernanceStation {
    station_id: DidCoreId,
    local_pcr: Vec<DeviceRecord>,
    transactions: Vec<AcceptanceTransaction>,
}

impl GovernanceStation {
    fn new(station_id: DidCoreId, local_pcr: Vec<DeviceRecord>) -> Self {
        Self {
            station_id,
            local_pcr,
            transactions: Vec::new(),
        }
    }

    fn stream_commits(&self) -> usize {
        self.transactions.len()
    }

    fn durable_writes(&self) -> usize {
        self.transactions.len()
            + self
                .transactions
                .iter()
                .filter(|transaction| transaction.retained_evidence.is_some())
                .count()
    }

    fn original(&self, event_id: &EventId) -> Option<usize> {
        self.transactions
            .iter()
            .position(|transaction| &transaction.event_id == event_id)
    }

    /// Same-Station admission: the producer's own PCR at the acceptance cut
    /// is the only source, and the submission carries no device evidence.
    fn admit_local(
        &mut self,
        submission: &EventAdmissionSubmission,
        now: Timestamp,
    ) -> Result<Admission> {
        submission.validate()?;
        let event = &submission.event;
        let producer = event
            .account_device_producer()?
            .context("the same-Station model admits human-device producers only")?;
        ensure!(
            producer.account_id.station_id == self.station_id,
            "a same-Station admission needs a producer of this Station"
        );
        if let Some(index) = self.original(&event.event_id) {
            return Ok(Admission::Original(index));
        }
        let record = self.local_pcr.iter().find(|record| record.is(&producer));
        device_gate(record, &producer, &[event.created_at, now])
            .map_err(|code| rejected(RejectedBy::GovernanceStation, code))?;
        let record = record.context("an admitted producer has a local PCR record")?;
        verify_producer_proof(event, &record.signing_key_did)
            .map_err(|_| rejected(RejectedBy::GovernanceStation, ErrorCode::SignatureInvalid))?;
        self.transactions.push(AcceptanceTransaction {
            event_id: event.event_id.clone(),
            resolution: ResolutionSource::LocalPcr,
            retained_evidence: None,
        });
        Ok(Admission::Committed(self.transactions.len() - 1))
    }

    /// Cross-Station admission of the exact bytes an account Station sent.
    fn admit_forward(
        &mut self,
        body: &Value,
        source: &DidCoreId,
        now: Timestamp,
    ) -> Result<Admission> {
        let request: PeerAuthoritySubmitHttpBody = serde_json::from_value(body.clone())
            .map_err(|_| rejected(RejectedBy::Schema, ErrorCode::SchemaViolation))?;
        let key = body
            .get("mls_submission")
            .map(|_| -> Result<_> { Ok(arkret_wire::UuidV7::new(MLS_IDEMPOTENCY_KEY.parse()?)?) })
            .transpose()?;
        let request = request.into_submission(key).map_err(|e| {
            rejected(
                RejectedBy::GovernanceStation,
                e.error_code().unwrap_or(ErrorCode::SchemaViolation),
            )
        })?;
        let (event, evidence, resolutions, bundles) = match &request {
            PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(request) => (
                &request.event_submission.event,
                request.producer_device_evidence.as_ref(),
                &request.service_resolutions,
                &request.endpoint_auth_bundles,
            ),
            PeerAuthoritySubmitRequestBody::AuthorityForwardMls(request) => (
                &request.mls_submission.commit_event,
                request.producer_device_evidence.as_ref(),
                &request.service_resolutions,
                &request.endpoint_auth_bundles,
            ),
            _ => bail!("the governance model admits authority_forward only"),
        };
        // An exact duplicate returns its original outcome before evidence
        // freshness is looked at.
        if let Some(index) = self.original(&event.event_id) {
            return Ok(Admission::Original(index));
        }
        let evidence =
            evidence.context("the governance model admits human-device producers only")?;
        let body_digest =
            arkret_models_kernel::authority_commit::authority_forward_body_digest(body)?;
        match verify_forwarded_account_device_producer(
            (evidence, resolutions, bundles),
            event,
            source,
            &self.station_id,
            &body_digest,
            DigestSuite::Sha256,
            now,
        ) {
            Ok((producer, _recovered)) => ensure!(
                producer == event.account_device_producer()?.context("human producer")?,
                "verified producer differs from the Event's actual signer"
            ),
            Err(error) => {
                let code = error
                    .error_code()
                    .ok_or_else(|| anyhow!("uncoded producer verification failure: {error}"))?;
                return Err(rejected(RejectedBy::GovernanceStation, code));
            }
        }
        verify_user_anchor(evidence, bundles, now)
            .map_err(|_| rejected(RejectedBy::GovernanceStation, ErrorCode::SignatureInvalid))?;
        let reference = evidence_digest(evidence, resolutions)?;
        let [entry] = bundles.as_slice() else {
            bail!("missing user endpoint archive")
        };
        self.transactions.push(AcceptanceTransaction {
            event_id: event.event_id.clone(),
            resolution: ResolutionSource::ForwardedEvidence,
            retained_evidence: Some((
                reference,
                coland_storage::ForwardEvidenceArchive {
                    evidence: evidence.clone(),
                    service_resolutions: resolutions.clone(),
                },
                entry.clone(),
            )),
        });
        Ok(Admission::Committed(self.transactions.len() - 1))
    }
}

pub(super) fn verify_producer_proof(event: &Event, key: &DidKey) -> Result<()> {
    let proof = event
        .producer_proof
        .as_ref()
        .context("Event lost its producer proof")?;
    let multibase = key
        .as_str()
        .strip_prefix("did:key:")
        .context("device key is not did:key")?;
    let envelope = EventProofBuilder::new().envelope_bytes(event)?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &envelope,
        &event.actor_id,
        &PublicKeyMaterial::Ed25519Multibase {
            value: multibase.to_owned(),
        },
        DigestSuite::Sha256,
    )
    .map_err(|error| anyhow!("producer proof does not verify: {error}"))
}

// ---------------------------------------------------------------------------
// Fixture world
// ---------------------------------------------------------------------------

struct Setup {
    now: Timestamp,
    event_created_at: Timestamp,
    attested_at: Timestamp,
    attestation_ttl: SignedDuration,
    window: DeviceAuthorizationWindow,
}

struct World {
    principal_did: String,
    endpoint: arkret_wire::EndpointAuthBundleEntry,
    genesis: arkret_wire::PcrGenesisUnit,
    setup: Setup,
    station_a: StationKeys,
    station_b: StationKeys,
    station_c: StationKeys,
    account: AccountId,
    realm_id: RealmId,
}

impl World {
    fn new(setup: &Value) -> Result<Self> {
        let window = &setup["authorization_window"];
        let attested_at = timestamp(&setup["attested_at"])?;
        let setup = Setup {
            now: timestamp(&setup["now"])?,
            event_created_at: timestamp(&setup["event_created_at"])?,
            attested_at,
            attestation_ttl: timestamp(&setup["attestation_expires_at"])? - attested_at,
            window: DeviceAuthorizationWindow {
                not_before: timestamp(&window["not_before"])?,
                expires_at: match &window["expires_at"] {
                    Value::Null => None,
                    value => Some(timestamp(value)?),
                },
            },
        };
        ensure!(
            setup.event_created_at < setup.attested_at
                && setup.attested_at < setup.now
                && setup.now < setup.attested_at + setup.attestation_ttl,
            "the fixture clock no longer orders created_at < attested_at < now < expires_at"
        );
        let registered_at = timestamp(&json!(STATION_REGISTERED_AT))?;
        ensure!(registered_at < setup.event_created_at);
        let station_a = StationKeys::register(0xa1, "station-a.example", registered_at)?;
        let station_b = StationKeys::register(0xb2, "station-b.example", registered_at)?;
        let station_c = StationKeys::register(0xc3, "station-c.example", registered_at)?;
        let fixture = arkret_test_kit::pcr_genesis::HumanPcrOriginalsFixture::webvh(
            arkret_test_kit::pcr_genesis::HumanPcrFixtureInput {
                station_id: &station_a.service_id,
                endpoint: &"https://alice.example/".parse()?,
                root_seed: [0x53; 32],
                next_root_seed: [0x54; 32],
                device_seed: DEVICE_SEED,
                device_hpke_private_key: [0x55; 32],
                device_id: DeviceId::new(DEVICE)?,
                genesis_salt: arkret_wire::GenesisSalt::new(
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                )?,
                created_at: setup.window.not_before,
            },
        )?;
        let principal_did = fixture
            .device_verification_method
            .as_str()
            .split_once('#')
            .context("missing device fragment")?
            .0
            .to_owned();
        let account = fixture.account;
        let realm_id =
            RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x41; 32]));
        Ok(Self {
            principal_did,
            endpoint: fixture.endpoint_auth_bundle,
            genesis: fixture.unit,
            setup,
            station_a,
            station_b,
            station_c,
            account,
            realm_id,
        })
    }

    /// An independently signed original PCR authorization for this transport
    /// model. It is not a PG registration/admission or live PCR permission test.
    fn original_device_authorization(
        &self,
        public: &[u8; 32],
    ) -> Result<arkret_wire::CommittedEventFullView> {
        let genesis_ref = self.genesis.events[0].event_id.clone();
        let pcr = RealmId::from_event_id(&genesis_ref);
        ensure!(pcr != self.realm_id);
        let event = self.genesis.founding_authorize().clone();
        let at = event.created_at;
        verify_producer_proof(
            &event,
            &DidKey::new(format!(
                "did:key:{}",
                arkret_canonical::ed25519_pubkey_to_did_key_multibase(public)
            ))
            .map_err(|error| anyhow!("{error}"))?,
        )?;
        let signed_commit = |event_id: &EventId,
                             position: u64,
                             previous: Option<&arkret_wire::StreamCommitId>|
         -> Result<arkret_wire::StreamCommit> {
            let body = json!({
                "stream_ref": arkret_wire::StreamRef::Realm { realm_id: pcr.clone() },
                "stream_position": position, "previous_commit_id": previous,
                "event_id": event_id, "governance_generation": "0",
                "authority_ref": genesis_ref, "committed_at": arkret_canonical::format_timestamp_canonical(at + SignedDuration::from_secs(1)),
            });
            let commit_id = arkret_wire::StreamCommitId::from_digest(
                arkret_canonical::sha256_bytes(&arkret_canonical::canonical_json_bytes(&body)?),
            );
            let mut body = body;
            body["commit_id"] = json!(commit_id);
            let signature = arkret_signatures::detached_object::sign_detached_object(
                &body,
                arkret_wire::DetachedSignatureContext::StreamCommit,
                self.station_a.method.clone(),
                at + SignedDuration::from_secs(1),
                &self.station_a.signing_key,
            )?;
            arkret_signatures::detached_object::verify_detached_object_signature(
                &signature,
                &body,
                arkret_wire::DetachedSignatureContext::StreamCommit,
                &PublicKeyMaterial::Ed25519Raw {
                    bytes: self
                        .station_a
                        .signing_key
                        .verifying_key()
                        .to_bytes()
                        .to_vec(),
                },
            )?;
            let mut value = body;
            value["signature"] = serde_json::to_value(signature)?;
            let commit: arkret_wire::StreamCommit = serde_json::from_value(value)?;
            commit.validate_content_address()?;
            Ok(commit)
        };
        let genesis = signed_commit(&genesis_ref, 0, None)?;
        let commit = signed_commit(&event.event_id, 1, Some(&genesis.commit_id))?;
        commit.validate_successor_of(&genesis)?;
        Ok(arkret_wire::CommittedEventFullView { event, commit })
    }

    fn device_record(&self, state: LiveDeviceState) -> Result<DeviceRecord> {
        let public = SigningKey::from_bytes(&DEVICE_SEED)
            .verifying_key()
            .to_bytes();
        let original = self.original_device_authorization(&public)?;
        Ok(DeviceRecord {
            endpoint: self.endpoint.clone(),
            account_id: self.account.clone(),
            device_id: DeviceId::new(DEVICE)?,
            signing_key_did: DidKey::new(format!(
                "did:key:{}",
                arkret_canonical::ed25519_pubkey_to_did_key_multibase(&public)
            ))
            .map_err(|error| anyhow!("{error}"))?,
            hpke_key: NonEmptyString::new(arkret_crypto::identity_root::x25519_public_multikey(
                &arkret_crypto::hpke::x25519_public_key(&[0x55; 32])?,
            ))
            .map_err(anyhow::Error::msg)?,
            authorize_event_id: original.event.event_id.clone(),
            original,
            generation: 1,
            window: self.setup.window.clone(),
            state,
        })
    }

    fn account_station(&self, state: LiveDeviceState) -> Result<AccountStation<'_>> {
        Ok(AccountStation::new(self, self.device_record(state)?))
    }

    /// Station B governs the Realm and has no copy of A's PCR.
    fn remote_governance(&self) -> GovernanceStation {
        GovernanceStation::new(self.station_b.service_id.clone(), Vec::new())
    }

    /// Station A governs the Realm itself and reads its own PCR.
    fn local_governance(&self, state: LiveDeviceState) -> Result<GovernanceStation> {
        Ok(GovernanceStation::new(
            self.station_a.service_id.clone(),
            vec![self.device_record(state)?],
        ))
    }

    fn payload(&self, kind: &str) -> Result<Value> {
        let strand_id = format!("ak:strand:{}", "A".repeat(44));
        Ok(match kind {
            "ak.member.state" => MembershipPayload::join(
                self.realm_id.clone(),
                ActorId::account(AccountId::new(
                    DidCoreId::new("ak:did_core:webvh:z6mkcarol")?,
                    self.station_a.service_id.clone(),
                )),
                "authority_forward fixture join",
            )
            .to_value()?,
            "ak.message.create" => json!({
                "strand_id": strand_id,
                "track_name": "discussion",
                "content": {"kind": "ak.content.text", "body": "forwarded"},
            }),
            "ak.capability.grant" => json!({
                "grant": {
                    "schema": "ak.schema.capability.v1",
                    "issuer_actor_id": ActorId::account(self.account.clone()),
                    "subject": ActorId::account(AccountId::new(
                        DidCoreId::new("ak:did_core:webvh:z6mkcarol")?,
                        self.station_a.service_id.clone(),
                    )),
                    "actions": ["ak.message.create"],
                    "resources": [{"kind": "realm", "realm_id": self.realm_id}],
                    "issued_at": "2026-09-25T09:59:00.000Z",
                    "issuer_authority_refs": [],
                },
            }),
            "ak.mls.commit" => json!({
                "base_group_state_event_id": EventId::from_digest(DigestSuite::Sha256, [0x42; 32]),
                "previous_epoch": "1",
                "next_epoch": "2",
                "covered_key_access_revision": "1",
                "commit_base64url": "Y29tbWl0",
            }),
            other => bail!("no fixture payload for {other}"),
        })
    }

    fn signed_event(
        &self,
        kind: &str,
        actor: ActorId,
        verification_method: &str,
        seed: [u8; 32],
        created_at: Timestamp,
    ) -> Result<Event> {
        let event = arkret_wire::test_support::raw_event_for_actor_at(
            kind,
            ScopeRef::Realm {
                realm_id: self.realm_id.clone(),
            },
            actor,
            self.payload(kind)?,
            created_at,
        )?;
        sign(event, verification_method, seed, created_at)
    }

    fn human_event(&self, kind: &str, created_at: Timestamp) -> Result<Event> {
        self.signed_event(
            kind,
            ActorId::account(self.account.clone()),
            &format!("{}#{DEVICE}", self.principal_did),
            DEVICE_SEED,
            created_at,
        )
    }

    fn agent_event(&self) -> Result<Event> {
        let agent = AccountId::new(
            arkret_wire::project_did_to_core_id(&Did::new(AGENT_DID)?)?,
            self.station_a.service_id.clone(),
        );
        self.signed_event(
            "ak.message.create",
            ActorId::account(agent),
            &format!("{AGENT_DID}#{AGENT_FRAGMENT}"),
            AGENT_SEED,
            self.setup.event_created_at,
        )
    }

    fn service_event(&self) -> Result<Event> {
        self.signed_event(
            "ak.message.create",
            ActorId::service(self.station_a.service_id.clone()),
            self.station_a.method.as_str(),
            self.station_a.signing_seed,
            self.setup.event_created_at,
        )
    }

    fn expected_producer(&self) -> Result<AccountDeviceProducer> {
        Ok(AccountDeviceProducer {
            account_id: self.account.clone(),
            device_id: DeviceId::new(DEVICE)?,
        })
    }

    /// `executed_by` when present, else `actor_id`, names the signer; an
    /// Agent or Service key never makes a human-device producer.
    fn assert_single_signer_selector(&self) -> Result<()> {
        let created_at = self.setup.event_created_at;
        for kind in [
            "ak.member.state",
            "ak.message.create",
            "ak.capability.grant",
        ] {
            ensure!(
                self.human_event(kind, created_at)?
                    .account_device_producer()?
                    == Some(self.expected_producer()?),
                "{kind} resolved its human-device producer differently"
            );
        }
        // A Service-authored Event executed by the human device resolves to
        // the executor; resolution reads the envelope, not the signature.
        let mut delegated = self.human_event("ak.message.create", created_at)?;
        delegated.executed_by = Some(delegated.actor_id.clone());
        delegated.actor_id = ActorId::service(self.station_a.service_id.clone());
        ensure!(
            delegated.account_device_producer()? == Some(self.expected_producer()?),
            "an Account executor did not make the Event a human-device producer"
        );
        ensure!(
            self.agent_event()?.account_device_producer()?.is_none()
                && self.service_event()?.account_device_producer()?.is_none(),
            "an Agent or Service signer resolved as a human device"
        );
        Ok(())
    }
}

pub(super) fn sign(
    event: Event,
    verification_method: &str,
    seed: [u8; 32],
    created_at: Timestamp,
) -> Result<Event> {
    let mut authored = AuthoredEvent::finalize_with_digest_suite(event, DigestSuite::Sha256)?;
    sign_event(
        &mut authored,
        &Ed25519DetachedJwsSigner::from_seed(seed, verification_method),
        SignEventOptions::new().with_created_at(created_at),
    )?;
    Ok(authored.into_event())
}

fn timestamp(value: &Value) -> Result<Timestamp> {
    let text = value.as_str().context("timestamp must be a string")?;
    Ok(text
        .parse::<arkret_canonical::Timestamp>()
        .with_context(|| format!("parse timestamp {text}"))?)
}

fn event_forward_body(
    event: &Event,
    material: Option<arkret_models_kernel::authority_commit::MlsGroupStateMaterial>,
    endpoint: &arkret_wire::EndpointAuthBundleEntry,
) -> Result<Value> {
    Ok(serde_json::to_value(
        PeerAuthorityForwardEventRequestBody {
            session_anchor_at: None,
            endpoint_auth_bundles: vec![endpoint.clone()],
            service_resolutions: vec![],
            content_backup_sources: None,

            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission: EventAdmissionSubmission::new(event.clone()),
            mls_group_state_material: material,
            producer_device_evidence: None,
            producer_agent_evidence: None,

            successor_device_evidence: None,
        },
    )?)
}

fn evidence_digest(
    evidence: &ForwardAccountDeviceSignerEvidence,
    resolutions: &[AuthenticatedServiceResolution],
) -> Result<SignerEvidenceRef> {
    let archive = coland_storage::ForwardEvidenceArchive {
        evidence: evidence.clone(),
        service_resolutions: resolutions.to_vec(),
    };
    let original = arkret_canonical::canonical_json_bytes(&archive)?;
    let reference = SignerEvidenceRef::new(format!(
        "ak:signer_evidence:sha256:{}",
        arkret_canonical::sha256_hex(original)
    ))?;
    ensure!(
        coland_storage::forwarded_producer_device_evidence_ref(evidence, resolutions)? == reference
    );
    Ok(reference)
}

fn original_authorization(
    device: &DeviceRecord,
    event: &Event,
    destination: &DidCoreId,
    body: &Value,
) -> Result<AccountDeviceEventAuthorization> {
    let original = &device.original;
    ensure!(original.event.event_id == device.authorize_event_id);
    ensure!(original.event.actual_signer() == &ActorId::account(device.account_id.clone()));
    ensure!(
        original.commit.stream_ref != arkret_wire::StreamRef::from_scope(&event.scope_ref, None)?
    );
    Ok(AccountDeviceEventAuthorization {
        event_id: event.event_id.clone(),
        verification_method: event
            .producer_proof
            .as_ref()
            .context("human proof")?
            .verification_method
            .clone(),
        destination_service_id: destination.clone(),
        forward_body_digest: arkret_models_kernel::authority_commit::authority_forward_body_digest(
            body,
        )?,
        authorization_ref: arkret_wire::CommittedEventRef {
            event_id: original.event.event_id.clone(),
            commit_id: original.commit.commit_id.clone(),
            stream_ref: original.commit.stream_ref.clone(),
            stream_position: original.commit.stream_position,
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: original.commit.commit_id.clone(),
            stream_position: original.commit.stream_position,
        },
        governance_generation: original.commit.governance_generation,
        accepted_at: original.commit.committed_at,
    })
}

fn body_evidence(body: &Value) -> Result<ForwardAccountDeviceSignerEvidence> {
    Ok(serde_json::from_value(
        body.get(EVIDENCE_MEMBER)
            .cloned()
            .context("forward body carries no producer_device_evidence")?,
    )?)
}

fn event_kind(variant: &Value, default: &str) -> String {
    variant["event_kind"].as_str().unwrap_or(default).to_owned()
}

// ---------------------------------------------------------------------------
// Variants
// ---------------------------------------------------------------------------

fn execute_variant(world: &World, variant: &Value) -> Result<Value> {
    let name = required_str(variant, "name")?;
    match name {
        "same_station_control_event_accepted" | "same_station_data_event_uses_same_rule" => {
            same_station_accepted(world, variant)
        }
        "same_station_device_revoked"
        | "same_station_device_revocation_pending"
        | "same_station_generation_fenced" => same_station_rejected(world, variant),
        "cross_station_forward_with_fresh_evidence_accepted" => {
            cross_station_accepted(world, variant)
        }
        "cross_station_mls_commit_forward_uses_commit_event_producer" => mls_forward(world),
        "exact_replay_after_evidence_expiry_returns_original_outcome" => {
            exact_replay_after_expiry(world, variant)
        }
        "new_attempt_with_fresh_evidence_for_committed_event_returns_original_outcome" => {
            new_attempt_for_committed_event(world)
        }
        "forwarder_device_revoked_not_forwarded"
        | "forwarder_device_revocation_pending_not_forwarded"
        | "forwarder_generation_fenced_not_forwarded" => {
            forwarder_rejects(world, LiveDeviceState::parse(&variant["device_state"])?)
        }
        "forwarder_cannot_obtain_material" => {
            forwarder_rejects(world, LiveDeviceState::MaterialUnavailable)
        }
        "authorization_window_not_yet_valid" => window_not_yet_valid(world),
        "authorization_window_expired_before_now" => window_expired_before_now(world),
        "evidence_expired" => evidence_expired(world),
        "proof_fragment_differs_from_attested_device" => {
            substituted_event(world, OTHER_DEVICE, DEVICE_SEED)
        }
        "attested_key_does_not_verify_producer_proof" => {
            substituted_event(world, DEVICE, FOREIGN_DEVICE_SEED)
        }
        "source_station_differs_from_attested_account_station" => source_station_differs(world),
        "attestation_signed_by_non_account_station_key" => foreign_attestation_signer(world),
        "service_history_lacks_method_at_attested_at" => history_lacks_method(world),
        "agent_producer_carries_evidence" => {
            non_human_carries_evidence(world, world.agent_event()?)
        }
        "service_producer_carries_evidence" => {
            non_human_carries_evidence(world, world.service_event()?)
        }
        "human_producer_without_evidence" => human_without_evidence(world),
        "evidence_on_committed_replication_branch" => {
            evidence_on_other_branch(world, committed_replication_request_baseline()?)
        }
        "evidence_on_registered_atomic_unit_branch" => {
            evidence_on_other_branch(world, registered_atomic_unit_request_baseline()?)
        }
        other => bail!("no executor for authority_forward evidence variant {other}"),
    }
}

fn same_station_accepted(world: &World, variant: &Value) -> Result<Value> {
    ensure!(variant["topology"] == "same_station");
    ensure!(variant["carries_producer_device_evidence"] == false);
    let kind = event_kind(variant, EventKind::MemberState.as_str());
    let event = world.human_event(&kind, world.setup.event_created_at)?;
    ensure!(event.account_device_producer()? == Some(world.expected_producer()?));
    let submission = EventAdmissionSubmission::new(event);
    ensure!(
        serde_json::to_value(&submission)?
            .get(EVIDENCE_MEMBER)
            .is_none(),
        "a same-Station submission carries device evidence"
    );
    let mut station = world.local_governance(LiveDeviceState::Active)?;
    let Admission::Committed(index) = station.admit_local(&submission, world.setup.now)? else {
        bail!("a fresh same-Station Event was treated as a duplicate");
    };
    ensure!(station.transactions[index].retained_evidence.is_none());
    Ok(json!({
        "decision": "accept",
        "resolution_source": station.transactions[index].resolution.as_str(),
        "stream_commits": station.stream_commits(),
    }))
}

fn same_station_rejected(world: &World, variant: &Value) -> Result<Value> {
    ensure!(variant["topology"] == "same_station");
    let state = LiveDeviceState::parse(&variant["device_state"])?;
    let kind = event_kind(variant, EventKind::MemberState.as_str());
    let submission =
        EventAdmissionSubmission::new(world.human_event(&kind, world.setup.event_created_at)?);
    // Positive control: the identical submission is admitted while active.
    let mut control = world.local_governance(LiveDeviceState::Active)?;
    ensure!(matches!(
        control.admit_local(&submission, world.setup.now)?,
        Admission::Committed(_)
    ));
    let mut station = world.local_governance(state)?;
    let rejection = expect_rejection(station.admit_local(&submission, world.setup.now))?;
    Ok(render_rejection(rejection, station.durable_writes(), None))
}

fn cross_station_accepted(world: &World, variant: &Value) -> Result<Value> {
    ensure!(variant["topology"] == "cross_station");
    ensure!(variant["carries_producer_device_evidence"] == true);
    let kind = event_kind(variant, EventKind::MemberState.as_str());
    let event = world.human_event(&kind, world.setup.event_created_at)?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let body = account.forward_event(event.clone(), world.setup.attested_at)?;
    let mut governance = world.remote_governance();
    let Admission::Committed(index) =
        governance.admit_forward(&body, &world.station_a.service_id, world.setup.now)?
    else {
        bail!("a fresh forward was treated as a duplicate");
    };

    let evidence = body_evidence(&body)?;
    assert_forged_user_anchor_refused(world, &body, &evidence)?;
    let resolutions = vec![world.station_a.resolution()?];
    let reference = evidence_digest(&evidence, &resolutions)?;
    let fresh = evidence.endpoint_liveness_attestation.attested_at == world.setup.attested_at
        && account.persisted.len() == 1
        && account.persisted[0].0 == reference;
    let persisted_before_send = account.steps
        == [
            ForwardStep::Persisted(reference.clone()),
            ForwardStep::Sent(Some(reference.clone())),
        ]
        && account.persisted[0].1.evidence == evidence
        && account.persisted[0].1.service_resolutions == resolutions
        && account.persisted[0].2 == world.endpoint;
    let transaction = &governance.transactions[index];
    let retained_in_acceptance = transaction.event_id == event.event_id
        && transaction.resolution == ResolutionSource::ForwardedEvidence
        && transaction.retained_evidence.as_ref().is_some_and(
            |(retained_ref, retained, endpoint)| {
                retained_ref == &reference
                    && retained.evidence == evidence
                    && retained.service_resolutions == resolutions
                    && endpoint == &world.endpoint
            },
        );
    Ok(json!({
        "decision": "accept",
        "evidence_signed_fresh_for_this_attempt": fresh,
        "evidence_and_ref_persisted_by_a_before_send": persisted_before_send,
        "evidence_and_ref_persisted_by_b_in_acceptance_transaction": retained_in_acceptance,
        "stream_commits": governance.stream_commits(),
    }))
}

fn mls_forward(world: &World) -> Result<Value> {
    let scope = ScopeRef::Realm {
        realm_id: world.realm_id.clone(),
    };
    let actor = ActorId::account(world.account.clone());
    let identity = arkret::ArkretMlsIdentity::new_human_device(
        actor.clone(),
        DeviceId::new(DEVICE)?,
        arkret::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&DEVICE_SEED)),
    )?
    .with_endpoint_auth_bundle(world.endpoint.clone())?;
    let mut group = identity.create_group(&scope)?;
    let base = EventId::from_digest(DigestSuite::Sha256, [0x42; 32]);
    let binding =
        arkret::MlsGovernanceBindingPayload::new(scope.clone(), Some(base.clone()), 0, 1, 0)?;
    let update = group.self_update_commit_with_governance_binding(&binding)?;
    let (info, tree) = group.pending_public_group_state_bytes(&update, &binding)?;
    let material =
        arkret_models_kernel::authority_commit::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let blob = |bytes: &[u8]| {
        arkret::BlobRef::new(format!(
            "ak:blob:{}",
            arkret_canonical::sha256_digest(bytes)
        ))
    };
    let payload =
        arkret::MlsCommitPayload::new(base, 0, &update, binding, blob(&info)?, blob(&tree)?)?;
    let event = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::MlsCommit.as_str(),
        scope,
        actor,
        serde_json::to_value(payload)?,
        world.setup.event_created_at,
    )?;
    let commit_event = sign(
        event,
        &format!("{}#{DEVICE}", world.principal_did),
        DEVICE_SEED,
        world.setup.event_created_at,
    )?;
    let submission = arkret_models_kernel::content_history::PeerMlsCommitSubmission {
        mls_group_state_material: None,
        commit_event,
        welcomes: vec![],
        approval_signatures: None,
        recovery_source: None,
        idempotency_key: arkret_wire::UuidV7::new(MLS_IDEMPOTENCY_KEY.parse()?)?,
    };
    // The Commit Event's producer decides presence for the MLS branch too.
    let missing = PeerAuthorityForwardMlsRequestBody::new(
        submission.clone(),
        material.clone(),
        None,
        None,
        vec![],
    )
    .err()
    .context("an MLS forward of a human Commit Event validated without evidence")?;
    ensure!(missing.error_code() == Some(ErrorCode::SchemaViolation));

    let mut account = world.account_station(LiveDeviceState::Active)?;
    let body = account.forward_mls(submission, material, world.setup.attested_at)?;
    ensure!(body.get("mls_submission").is_some() && body.get(EVIDENCE_MEMBER).is_some());
    let mut governance = world.remote_governance();
    ensure!(matches!(
        governance.admit_forward(&body, &world.station_a.service_id, world.setup.now)?,
        Admission::Committed(_)
    ));
    Ok(json!({
        "decision": "accept",
        "stream_commits": governance.stream_commits(),
    }))
}

fn exact_replay_after_expiry(world: &World, variant: &Value) -> Result<Value> {
    ensure!(variant["replay"] == "byte_identical_full_body");
    let retry_clock = timestamp(&variant["station_clock_at_retry"])?;
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let body = account.forward_event(event, world.setup.attested_at)?;
    let evidence = body_evidence(&body)?;
    ensure!(
        retry_clock >= evidence.endpoint_liveness_attestation.expires_at,
        "the retry clock must lie past the evidence expiry for the vector to mean anything"
    );

    let mut governance = world.remote_governance();
    let Admission::Committed(original) =
        governance.admit_forward(&body, &world.station_a.service_id, world.setup.now)?
    else {
        bail!("the first attempt was not committed");
    };
    let commits_before = governance.stream_commits();
    let replay = body.clone();
    ensure!(
        arkret_canonical::canonical_json_bytes(&replay)?
            == arkret_canonical::canonical_json_bytes(&body)?
    );
    let admission = governance.admit_forward(&replay, &world.station_a.service_id, retry_clock)?;
    ensure!(
        admission == Admission::Original(original),
        "an exact replay did not return the original outcome"
    );

    // The same bytes at the same clock on a Station that never committed the
    // Event are judged on freshness: expiry only failed to matter above
    // because the duplicate check ran first.
    let mut unseen = world.remote_governance();
    let fresh_judgement =
        expect_rejection(unseen.admit_forward(&replay, &world.station_a.service_id, retry_clock))?;
    let freshness_after_duplicate = fresh_judgement
        == Rejected {
            by: RejectedBy::GovernanceStation,
            code: ErrorCode::DeviceUnauthorized,
        }
        && unseen.durable_writes() == 0;
    Ok(json!({
        "decision": "original_outcome",
        "evidence_freshness_checked_after_duplicate_detection": freshness_after_duplicate,
        "additional_stream_commits": governance.stream_commits() - commits_before,
    }))
}

fn new_attempt_for_committed_event(world: &World) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let first = account.forward_event(event.clone(), world.setup.attested_at)?;
    let mut governance = world.remote_governance();
    let Admission::Committed(original) =
        governance.admit_forward(&first, &world.station_a.service_id, world.setup.now)?
    else {
        bail!("the first attempt was not committed");
    };
    let commits_before = governance.stream_commits();

    let second_attempt_at = world.setup.now + SignedDuration::from_secs(30);
    let second = account.forward_event(event, second_attempt_at)?;
    let first_evidence = body_evidence(&first)?;
    let second_evidence = body_evidence(&second)?;
    ensure!(
        second_evidence.endpoint_liveness_attestation.attested_at == second_attempt_at
            && evidence_digest(&second_evidence, &[world.station_a.resolution()?])?
                != evidence_digest(&first_evidence, &[world.station_a.resolution()?])?
            && account.persisted.len() == 2,
        "a new forwarding attempt reused cached evidence"
    );
    let admission = governance.admit_forward(
        &second,
        &world.station_a.service_id,
        second_attempt_at + SignedDuration::from_secs(1),
    )?;
    ensure!(
        admission == Admission::Original(original),
        "a new attempt for a committed Event did not return the original outcome"
    );
    Ok(json!({
        "decision": "original_outcome",
        "additional_stream_commits": governance.stream_commits() - commits_before,
    }))
}

fn forwarder_rejects(world: &World, state: LiveDeviceState) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(state)?;
    let rejection = expect_rejection(account.forward_event(event, world.setup.attested_at))?;
    let governance = world.remote_governance();
    Ok(render_rejection(
        rejection,
        account.durable_writes() + governance.durable_writes(),
        Some(account.forwarded()),
    ))
}

/// Forward `event` honestly from an account Station holding `device`, then
/// let the governance Station judge it at `now`.
fn judge_honest_forward(
    world: &World,
    device: DeviceRecord,
    event: Event,
    now: Timestamp,
) -> Result<Value> {
    let mut account = AccountStation::new(world, device);
    let body = account.forward_event(event, world.setup.attested_at)?;
    judge(world, &body, &world.station_a.service_id, now)
}

fn judge(world: &World, body: &Value, source: &DidCoreId, now: Timestamp) -> Result<Value> {
    let mut governance = world.remote_governance();
    let rejection = expect_rejection(governance.admit_forward(body, source, now))?;
    Ok(render_rejection(
        rejection,
        governance.durable_writes(),
        None,
    ))
}

fn device_with_capability_window(
    world: &World,
    not_before: Timestamp,
    expires_at: Option<Timestamp>,
) -> Result<DeviceRecord> {
    let mut device = world.device_record(LiveDeviceState::Active)?;
    let anchor_seed = [0x56_u8; 32];
    let anchor_pub = SigningKey::from_bytes(&anchor_seed)
        .verifying_key()
        .to_bytes();
    let anchor_key =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(anchor_pub))
            .map_err(anyhow::Error::msg)?;
    {
        let cert = &mut device.endpoint.bundle.generation_entries[0].certificate;
        cert.anchor_device_id = DeviceId::new(OTHER_DEVICE)?;
        cert.anchor_signing_key = anchor_key.clone();
        cert.anchor_device_pop_signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
            &arkret_signatures::endpoint_auth::generation_anchor_pop_input(cert)?,
            &anchor_seed,
        )?;
        cert.authority_proof.signatures =
            vec![arkret_signatures::endpoint_auth::sign_endpoint_input(
                &arkret_signatures::endpoint_auth::generation_certificate_input(cert)?,
                &[0x53; 32],
            )?];
    }
    let cap_expires = expires_at.unwrap_or(not_before + SignedDuration::from_hours(30 * 24));
    let anchor = &device.endpoint.bundle.generation_entries[0].certificate;
    let device_pub = SigningKey::from_bytes(&DEVICE_SEED)
        .verifying_key()
        .to_bytes();
    let proposal = arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal {
        account_id: device.account_id.clone(),
        device_generation: device.generation,
        delegation_depth: 1,
        issuer_device_id: anchor.anchor_device_id.clone(),
        endpoint_subject: arkret_wire::EndpointSubject::HumanDevice {
            device_id: device.device_id.clone(),
            signing_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                device_pub,
            ))
            .map_err(anyhow::Error::msg)?,
            hpke_key: anchor.anchor_hpke_key.clone(),
            algorithms: anchor.anchor_algorithms.clone(),
        },
        candidate_issued_at: not_before,
        not_before,
        expires_at: cap_expires,
    };
    let pop = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &proposal.signing_input()?,
        &DEVICE_SEED,
    )?;
    let proof = proposal.clone().with_candidate_pop(pop)?;
    let issuer_sig = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &proof.issuer_signing_input(&proposal, not_before)?,
        &anchor_seed,
    )?;
    let cert = proof.finish(&proposal, not_before, &anchor_key, issuer_sig)?;
    device.endpoint.bundle.capability_certificates = vec![cert];
    device.endpoint.endpoint_bundle_id = device.endpoint.bundle.content_id()?;
    device.window = DeviceAuthorizationWindow {
        not_before,
        expires_at: Some(cap_expires),
    };
    Ok(device)
}

fn window_not_yet_valid(world: &World) -> Result<Value> {
    let not_before = world.setup.event_created_at + SignedDuration::from_secs(1);
    ensure!(not_before <= world.setup.attested_at);
    let device = device_with_capability_window(world, not_before, None)?;
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    judge_honest_forward(world, device, event, world.setup.now)
}

fn window_expired_before_now(world: &World) -> Result<Value> {
    let expires_at = world.setup.now - SignedDuration::from_millis(1);
    ensure!(world.setup.attested_at < expires_at);
    let device =
        device_with_capability_window(world, world.setup.window.not_before, Some(expires_at))?;
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    judge_honest_forward(world, device, event, world.setup.now)
}

fn evidence_expired(world: &World) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let expires_at = world.setup.attested_at + world.setup.attestation_ttl;
    // Positive control one millisecond earlier.
    let mut control = world.account_station(LiveDeviceState::Active)?;
    let body = control.forward_event(event.clone(), world.setup.attested_at)?;
    let mut governance = world.remote_governance();
    ensure!(matches!(
        governance.admit_forward(
            &body,
            &world.station_a.service_id,
            expires_at - SignedDuration::from_millis(1)
        )?,
        Admission::Committed(_)
    ));
    judge_honest_forward(
        world,
        world.device_record(LiveDeviceState::Active)?,
        event,
        expires_at,
    )
}

/// An honest forward of the attested device's Event, whose Event is then
/// replaced in transit by one signed as `fragment` with `seed`.
fn substituted_event(world: &World, fragment: &str, seed: [u8; 32]) -> Result<Value> {
    let honest = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let mut body = account.forward_event(honest, world.setup.attested_at)?;
    let substituted = world.signed_event(
        EventKind::MemberState.as_str(),
        ActorId::account(world.account.clone()),
        &format!("{}#{fragment}", world.principal_did),
        seed,
        world.setup.event_created_at,
    )?;
    ensure!(substituted.account_device_producer()?.is_some());
    body["event_submission"] = serde_json::to_value(EventAdmissionSubmission::new(substituted))?;
    judge(world, &body, &world.station_a.service_id, world.setup.now)
}

fn source_station_differs(world: &World) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let body = account.forward_event(event, world.setup.attested_at)?;
    judge(world, &body, &world.station_c.service_id, world.setup.now)
}

fn foreign_attestation_signer(world: &World) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let body = account.forward_event(event, world.setup.attested_at)?;
    let evidence = body_evidence(&body)?;
    let attestation = &evidence.endpoint_liveness_attestation;

    // A key A never published, under A's own method.
    let mut rogue_key = body.clone();
    rogue_key[EVIDENCE_MEMBER]["endpoint_liveness_attestation"] =
        serde_json::to_value(sign_endpoint_liveness_attestation(
            attestation.endpoint_bundle_id.clone(),
            attestation.device_authorize_event_id.clone(),
            attestation.attested_at,
            attestation.expires_at,
            None,
            None,
            world.station_a.method.clone(),
            &SigningKey::from_bytes(&ROGUE_STATION_SEED),
        )?)?;
    // Another Station's genuinely registered key and method.
    let mut other_station = body;
    other_station[EVIDENCE_MEMBER]["endpoint_liveness_attestation"] =
        serde_json::to_value(sign_endpoint_liveness_attestation(
            attestation.endpoint_bundle_id.clone(),
            attestation.device_authorize_event_id.clone(),
            attestation.attested_at,
            attestation.expires_at,
            None,
            None,
            world.station_c.method.clone(),
            &world.station_c.signing_key,
        )?)?;
    let rendered = judge(
        world,
        &rogue_key,
        &world.station_a.service_id,
        world.setup.now,
    )?;
    ensure!(
        judge(
            world,
            &other_station,
            &world.station_a.service_id,
            world.setup.now
        )? == rendered,
        "an attestation signed by another Station's key was judged differently"
    );
    Ok(rendered)
}

/// Evidence attested one second before A's Service history contains the
/// asserting method. Every other check is satisfied: the clock sits inside
/// the attestation lifetime and the window covers the Event.
fn history_lacks_method(world: &World) -> Result<Value> {
    let judge_attested_at = |attested_at: Timestamp| -> Result<Value> {
        let created_at = attested_at - SignedDuration::from_secs(30);
        let now = attested_at + SignedDuration::from_secs(10);
        let event = world.human_event(EventKind::MemberState.as_str(), created_at)?;
        let device = world.device_record(LiveDeviceState::Active)?;
        ensure!(device.covers(created_at) && device.covers(now));
        let attestation = sign_endpoint_liveness_attestation(
            device.endpoint.endpoint_bundle_id.clone(),
            device.authorize_event_id.clone(),
            attested_at,
            attested_at + world.setup.attestation_ttl,
            None,
            None,
            world.station_a.method.clone(),
            &world.station_a.signing_key,
        )?;
        let event_authorization = original_authorization(
            &device,
            &event,
            &world.station_b.service_id,
            &event_forward_body(&event, None, &device.endpoint)?,
        )?;
        let mut request = PeerAuthorityForwardEventRequestBody::new(
            EventAdmissionSubmission::new(event),
            None,
            None,
            Some(ForwardAccountDeviceSignerEvidence {
                endpoint_liveness_attestation: attestation,
                service_resolution_index: 0,
                event_authorization,
            }),
            vec![world.station_a.resolution()?],
        )?;
        request.endpoint_auth_bundles.push(device.endpoint.clone());
        let body = serde_json::to_value(PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
            request,
        ))?;
        let mut governance = world.remote_governance();
        Ok(
            match decide(governance.admit_forward(&body, &world.station_a.service_id, now))? {
                Ok(_) => json!({"decision": "accept"}),
                Err(rejection) => render_rejection(rejection, governance.durable_writes(), None),
            },
        )
    };
    // Positive control: the same construction just after registration.
    ensure!(
        judge_attested_at(world.station_a.registered_at + SignedDuration::from_secs(20))?
            == json!({"decision": "accept"}),
        "evidence attested inside the Service history was not admitted"
    );
    judge_attested_at(world.station_a.registered_at - SignedDuration::from_secs(1))
}

/// A non-human producer's Event forwarded with a human device's evidence.
fn non_human_carries_evidence(world: &World, event: Event) -> Result<Value> {
    ensure!(event.account_device_producer()?.is_none());
    // A Service has no Human evidence. An Agent additionally requires its
    // independent Agent carrier, so absence is not a valid Agent forward.
    let without_human = PeerAuthorityForwardEventRequestBody::new(
        EventAdmissionSubmission::new(event.clone()),
        None,
        None,
        None,
        vec![],
    );
    if event.actual_signer().as_account_id().is_some() {
        let missing_agent = without_human
            .err()
            .context("an Agent forward validated without its required Agent carrier")?;
        ensure!(missing_agent.error_code() == Some(ErrorCode::SchemaViolation));
    } else {
        without_human?;
    }
    ensure!(
        arkret_models_kernel::authority_commit::validate_producer_device_evidence_presence(
            &event, None,
        )?
        .is_none()
    );
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let honest = account.forward_event(
        world.human_event(
            EventKind::MemberState.as_str(),
            world.setup.event_created_at,
        )?,
        world.setup.attested_at,
    )?;
    // Check the Human sibling's forbidden presence directly, independently of
    // the separate missing-Agent-carrier gate, before the actual zero-write refusal.
    let evidence = body_evidence(&honest)?;
    let wrong_human =
        arkret_models_kernel::authority_commit::validate_producer_device_evidence_presence(
            &event,
            Some(&evidence),
        )
        .err()
        .context("a non-Human producer accepted the Human sibling")?;
    ensure!(wrong_human.error_code() == Some(ErrorCode::SchemaViolation));
    let body = json!({
           "submission_kind": "authority_forward",
           "event_submission": EventAdmissionSubmission::new(event),
           EVIDENCE_MEMBER: honest[EVIDENCE_MEMBER].clone(),
    "service_resolutions":honest["service_resolutions"].clone(),
    "endpoint_auth_bundles":honest["endpoint_auth_bundles"].clone(),
       });
    judge(world, &body, &world.station_a.service_id, world.setup.now)
}

fn human_without_evidence(world: &World) -> Result<Value> {
    let event = world.human_event(
        EventKind::MemberState.as_str(),
        world.setup.event_created_at,
    )?;
    let body = serde_json::to_value(PeerAuthorityForwardEventRequestBody {
        session_anchor_at: None,
        endpoint_auth_bundles: vec![],
        service_resolutions: vec![],
        content_backup_sources: None,

        branch: AuthorityForwardBranch::AuthorityForward,
        event_submission: EventAdmissionSubmission::new(event),
        mls_group_state_material: None,
        producer_device_evidence: None,
        producer_agent_evidence: None,

        successor_device_evidence: None,
    })?;
    ensure!(body.get(EVIDENCE_MEMBER).is_none());
    judge(world, &body, &world.station_a.service_id, world.setup.now)
}

fn evidence_on_other_branch(world: &World, baseline: Value) -> Result<Value> {
    schema_valid(PEER_REQUEST, &baseline)?;
    // Positive control: without the member the baseline parses as the SDK
    // request; only the carried evidence makes it unrepresentable.
    serde_json::from_value::<PeerAuthoritySubmitHttpBody>(baseline.clone())?;
    let mut account = world.account_station(LiveDeviceState::Active)?;
    let honest = account.forward_event(
        world.human_event(
            EventKind::MemberState.as_str(),
            world.setup.event_created_at,
        )?,
        world.setup.attested_at,
    )?;
    let mut carried = baseline;
    carried[EVIDENCE_MEMBER] = honest[EVIDENCE_MEMBER].clone();
    schema_invalid(PEER_REQUEST, &carried)?;
    let mut governance = world.remote_governance();
    let rejection = expect_rejection(governance.admit_forward(
        &carried,
        &world.station_a.service_id,
        world.setup.now,
    ))?;
    Ok(render_rejection(
        rejection,
        governance.durable_writes(),
        None,
    ))
}

fn verify_user_anchor(
    evidence: &ForwardAccountDeviceSignerEvidence,
    bundles: &[arkret_wire::EndpointAuthBundleEntry],
    at: Timestamp,
) -> Result<()> {
    let attestation = &evidence.endpoint_liveness_attestation;
    let [entry] = bundles else {
        bail!("expected one original user anchor")
    };
    ensure!(attestation.endpoint_bundle_id == entry.endpoint_bundle_id);
    let recovered = attestation.recover_device_projection(entry)?;
    ensure!(recovered.projection.device_status == DeviceStatus::Active);
    let subject = if let Some(leaf) = entry.bundle.capability_certificates.last() {
        leaf.endpoint_subject.clone()
    } else {
        let cert = &entry
            .bundle
            .generation_entries
            .last()
            .context("missing account generation")?
            .certificate;
        arkret_wire::EndpointSubject::HumanDevice {
            device_id: recovered.device_id.clone(),
            signing_key: cert.anchor_signing_key.clone(),
            hpke_key: cert.anchor_hpke_key.clone(),
            algorithms: cert.anchor_algorithms.clone(),
        }
    };
    let pins = arkret_wire::EndpointAuthPins::default();
    let verifier =
        arkret_identity::WebvhEndpointVerifier::new(entry, &recovered.account_id, at, &pins)?;
    arkret_signatures::endpoint_auth::verify_endpoint_auth_bundle(
        entry,
        &recovered.account_id,
        &subject,
        at,
        &verifier,
    )?;
    Ok(())
}

/// A genuine Station signature over a recomputed dictionary and digest cannot
/// substitute for the holder's possession proof, even on a first contact.
fn assert_forged_user_anchor_refused(
    world: &World,
    body: &Value,
    evidence: &ForwardAccountDeviceSignerEvidence,
) -> Result<()> {
    let mut forged = world.endpoint.clone();
    forged.bundle.generation_entries[0]
        .certificate
        .anchor_device_pop_signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .map_err(anyhow::Error::msg)?;
    forged.endpoint_bundle_id = forged.bundle.content_id()?;
    let mut changed = body.clone();
    changed["endpoint_auth_bundles"] = json!([&forged]);
    let attestation = &evidence.endpoint_liveness_attestation;
    changed[EVIDENCE_MEMBER]["event_authorization"]["forward_body_digest"] = serde_json::to_value(
        arkret_models_kernel::authority_commit::authority_forward_body_digest(&changed)?,
    )?;
    let signature = sign_endpoint_liveness_attestation(
        forged.endpoint_bundle_id,
        attestation.device_authorize_event_id.clone(),
        attestation.attested_at,
        attestation.expires_at,
        None,
        None,
        world.station_a.method.clone(),
        &world.station_a.signing_key,
    )?;
    changed[EVIDENCE_MEMBER]["endpoint_liveness_attestation"] = serde_json::to_value(signature)?;
    let mut governor = world.remote_governance();
    let decision = expect_rejection(governor.admit_forward(
        &changed,
        &world.station_a.service_id,
        world.setup.now,
    ))?;
    ensure!(
        decision.by == RejectedBy::GovernanceStation
            && decision.code == ErrorCode::SignatureInvalid
            && governor.durable_writes() == 0
    );
    Ok(())
}
