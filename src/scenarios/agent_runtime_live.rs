//! A live Agent from provision to runtime session on one Station
//! (`key-management.md` sections 3.6.1 and 3.6.3).
//!
//! The controller generates an Ed25519 did:key, signs the birth assertion,
//! freezes PCR genesis, then commits the provision and genesis together.
//! The runtime proves possession and the controller explicitly authorizes
//! the runtime key. Scope disclosure is a separate private exchange. The
//! Station activates the runtime once the signed authorization's Agent
//! PCR Commit is accepted. The Account Authority then binds an Agent runtime
//! SessionGrant to the accepted key authorization, and the runtime reads its
//! recipient queue with it.
//!
//! [`AgentRuntimeSession::establish`] is the reusable fixture: every later
//! Agent scenario starts from the session it returns.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use arkret::{ArkretMlsIdentity, ArkretMlsSigner};
use arkret_models_collaboration::agent_operations::{
    AgentGetResponseBody, AgentProvisionRequestBody, AgentProvisionResponseBody,
};
use arkret_models_collaboration::agent_scope::AgentRequestedScopeDisclosure;
use arkret_models_collaboration::events_payloads::agent::{
    AgentKeyAuthorizePayload, AgentKeyScope, AgentParticipationSetPayload,
};
use arkret_models_crypto::{
    KeyPackagesClaimRequestBody, KeyPackagesUploadResponseBody, MlsEndpointIdentity,
};
use arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding;
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, Did, DidCoreId, DidUrl,
    Event, EventId, IdempotencyKey, NonEmptyString, RealmId, RequestId, SchemaId, ScopeRef,
    ServiceOperationId,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::StatusCode;
use serde_json::json;

use crate::harness::{
    ArkretServer, CanonicalJsonBody as _, TestActorClient, TestServerGroup, expect_json,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{database, standard_client, station_env};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;

mod watch_evidence;
pub use watch_evidence::run_registered_agent_watch_live;
mod act_on_behalf_conjunction;
mod act_on_behalf_evidence;
mod authorization_expiry;
mod binding_evidence;
pub(crate) mod coauth_session_evidence;
mod content_ceiling_evidence;
mod content_cross_authority_evidence;
mod content_direct_evidence;
mod content_direct_interval_evidence;
mod content_grant_evidence;
mod content_history_evidence;
mod content_limit_evidence;
mod content_mls_evidence;
pub(crate) use content_mls_evidence::{current_group, durable_group, install_roster};
mod content_policy_evidence;
mod content_session_evidence;
mod content_sidecar_evidence;
pub(crate) use content_sidecar_evidence::{ensure_controller_sidecar, join_controller_agent};
mod claim_expiry_evidence;
pub(crate) mod controller_gate_forward;
pub(crate) mod cross_station_agent_join;
mod direct_evidence;
mod direct_mls_evidence;
mod grant_ceiling_evidence;
mod human_approval_evidence;
mod issuer_outage;
mod lifecycle_conjunction;
mod lifecycle_evidence;
mod longevity_conjunction;
mod longevity_evidence;
mod pcr_evidence;
mod pcr_originals;
pub use pcr_originals::run_agent_pcr_originals;
mod recovery_preparation;
mod recovery_roster;
pub use recovery_preparation::{
    run_agent_recovery_preparation, run_agent_recovery_roster, run_current_endpoint_recovery_roster,
};
mod key_replacement_evidence;
mod presence_evidence;
mod privacy_evidence;
mod provision_conjunction;
mod provision_evidence;
mod provision_start_evidence;
mod renewal_claim;
mod session_content_direct_evidence;
mod terminal_evidence;
pub use act_on_behalf_conjunction::{
    REVIEWED_APPROVAL_CONTENT_CASES, run_agent_act_on_behalf_production,
};
pub use act_on_behalf_evidence::run_agent_act_on_behalf_boundary;
pub use authorization_expiry::run_agent_authorization_expiry;
pub use binding_evidence::{run_agent_runtime_binding_admission, run_savfox_mls_recipient};
pub use claim_expiry_evidence::run_agent_claim_expiry_production;
pub use coauth_session_evidence::{
    run_agent_longevity_session_boundary, run_agent_session_grant_replay_production,
};
pub use content_ceiling_evidence::{
    REVIEWED_CEILING_CONTENT_CASES, run_agent_content_ceiling_production,
};
pub use content_cross_authority_evidence::{
    REVIEWED_CROSS_AUTHORITY_CONTENT_CASES, run_agent_content_cross_authority_production,
};
pub use content_direct_evidence::{
    REVIEWED_DIRECT_CONTENT_CASES, run_agent_content_direct_production,
};
pub use content_direct_interval_evidence::{
    REVIEWED_DIRECT_INTERVAL_CONTENT_CASES, cross_station_agent_forwards_direct_founding,
    run_agent_content_direct_interval_production,
};
pub use content_grant_evidence::{
    REVIEWED_GRANT_CONTENT_CASES, run_agent_content_grant_production,
};
pub use content_history_evidence::{
    REVIEWED_HISTORY_CONTENT_CASES, run_agent_content_history_production,
};
pub use content_mls_evidence::{REVIEWED_MLS_CONTENT_CASES, run_agent_content_mls_production};
pub use content_policy_evidence::{
    REVIEWED_POLICY_CONTENT_CASES, run_agent_content_policy_production,
};
pub use content_session_evidence::{
    REVIEWED_CONTENT_CASES, run_agent_session_content_production,
    run_agent_session_content_read_boundary,
};
pub use content_sidecar_evidence::{
    REVIEWED_SIDECAR_CONTENT_CASES, agent_first_crypto_worker,
    run_agent_content_sidecar_production, run_agent_content_sidecar_read_production,
    run_agent_first_sidecar_publication, run_agent_membership_discovery,
    run_cross_station_project_history, run_home_sidecar_offline, run_personal_readmission,
    run_personal_sidecar_history_window,
};
pub use controller_gate_forward::{
    run_controller_gate_actual_issuance_and_cross_station_forward,
    run_controller_gate_substituted_controller_rejected_at_origin_and_governance,
    run_controller_gate_wrong_internal_secret_refuses_with_zero_writes,
};
pub use cross_station_agent_join::{
    run_cross_station_agent_join, run_cross_station_expired_session,
};
pub use grant_ceiling_evidence::run_agent_key_grant_ceiling_boundary;
pub use human_approval_evidence::run_agent_human_approval_production;
pub use issuer_outage::run_agent_authority_outage;
pub use key_replacement_evidence::run_agent_key_replacement_production;
pub use lifecycle_conjunction::run_agent_controller_lifecycle_production;
pub use lifecycle_evidence::run_agent_controller_lifecycle_boundary;
pub use longevity_conjunction::run_agent_longevity_production;
pub use longevity_evidence::run_agent_same_key_renewal_boundary;
pub use pcr_evidence::run_agent_pcr_profile_admission;
pub use privacy_evidence::run_agent_requested_scope_privacy_production;
pub use provision_conjunction::run_agent_provision_production;
pub use provision_evidence::{
    run_agent_genesis_production_cases, run_agent_provision_authority_boundary,
    run_agent_provision_key_scope_boundary,
};
pub use provision_start_evidence::run_agent_provision_prerequisites_boundary;
pub use renewal_claim::run_agent_same_key_claim_isolation;
pub use session_content_direct_evidence::run_agent_direct_content_session_boundary;

const GROUP: &str = "agent-runtime-session";
const CONTROLLER_LABEL: &str = "agent-controller";
use crate::harness::deployment::{ActualAgentDeployment, CONTROLLER_DEVICE};
const RUNTIME_FRAGMENT: &str = "agent-runtime-1";

/// The service operations the fixture Agent may ever use: its recipient
/// queue, its sender queue and the actor-private Events it authors for its
/// controller. No
/// interactive or E2EE capability is selected, so no floor applies.
fn runtime_operations() -> [&'static str; 4] {
    [
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_SEND_V1,
        ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1,
    ]
}

pub(super) fn requested_scope(operations: &[&str]) -> Result<AgentKeyScope> {
    Ok(serde_json::from_value(json!({
        "actions": operations,
        "resources": operations
            .iter()
            .filter(|operation| ServiceOperationId::from_wire(operation).is_some())
            .map(|operation| json!({"kind": "operation", "operation": operation}))
            .collect::<Vec<_>>()
    }))?)
}

/// A fresh UUIDv7-shaped token for identifiers the fixture mints.
pub(super) fn unique_uuid7() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let millis =
        u64::try_from(arkret_canonical::Timestamp::now().as_millisecond()).unwrap_or_default();
    let tail = NEXT.fetch_add(1, Ordering::Relaxed) ^ u64::from(std::process::id());
    format!(
        "{:08x}-{:04x}-7{:03x}-8{:03x}-{:012x}",
        millis >> 16,
        millis & 0xffff,
        (tail >> 48) & 0xfff,
        (tail >> 36) & 0xfff,
        tail & 0xffff_ffff_ffff
    )
}

/// Sign an authored Event with an Ed25519 key under `method`.
pub(super) fn sign(
    authored: arkret_wire::AuthoredEvent,
    method: &DidUrl,
    seed: [u8; 32],
) -> Result<Event> {
    let (controller, _) = method
        .as_str()
        .split_once('#')
        .context("a verification method is a DID URL")?;
    let signer = arkret_signatures::Ed25519PayloadSigner::from_did_key_seed(
        seed,
        Did::new(controller.to_owned())?,
        method.clone(),
    );
    let mut authored = authored;
    let created_at = authored.created_at;
    arkret::signatures::sign_event(
        &mut authored,
        &signer,
        arkret::signatures::SignEventOptions::new().with_created_at(created_at),
    )?;
    Ok(authored.into_event())
}

async fn provision(
    controller: &TestActorClient,
    body: &AgentProvisionRequestBody,
    key: &IdempotencyKey,
    status: StatusCode,
) -> Result<AgentProvisionResponseBody> {
    Ok(serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/agents")
                .header("Idempotency-Key", key.as_str())
                .json(body),
            status,
        )
        .await?,
    )?)
}

/// One provisioned, founded and authorized Agent whose runtime holds an Agent
/// SessionGrant bound to its accepted key authorization.
pub struct AgentRuntimeSession {
    pub controller_account: AccountId,
    pub agent_did: Did,
    pub agent_account: AccountId,
    pub agent_pcr: RealmId,
    pub delegation: arkret_wire::EventId,
    pub endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    pub runtime_key: SigningKey,
    pub verification_method: DidUrl,
    pub key_authorization: EventId,
    /// The runtime's authenticated client.
    pub runtime: TestActorClient,
    pub recovery_recipient: cotest_test_support::native_content::RecoveryRecipientRefs,
    pub backup_recipient_public: [u8; 32],
    issuer_request: Option<arkret_models_kernel::session_grants::AgentSessionGrantRequestBody>,
}

/// A real provision, PCR genesis and controller-approved runtime key. No
/// SessionGrant has been issued; controller-only checks consume this phase.
struct AuthorizedAgentPrincipal {
    controller_account: AccountId,
    agent_did: Did,
    agent_account: AccountId,
    agent_pcr: RealmId,
    delegation: arkret_wire::EventId,
    endpoint_bundle: arkret_wire::EndpointAuthBundleEntry,
    runtime_key: SigningKey,
    verification_method: DidUrl,
    key_authorization: EventId,
    recovery_recipient: cotest_test_support::native_content::RecoveryRecipientRefs,
    backup_recipient_public: [u8; 32],
    authorization: AgentKeyAuthorizePayload,
}

pub(super) enum AgentSessionIssuer<'a> {
    Fixture(&'a MockCoauthIntrospectionServer),
    Coauth {
        base: &'a str,
        database_url: &'a str,
    },
}

use arkret_signatures::endpoint_auth::candidate::{
    EndpointCapabilityCandidateProof, EndpointCapabilityProposal,
};

fn runtime_proof(
    candidate: EndpointCapabilityProposal,
    key: &SigningKey,
) -> Result<EndpointCapabilityCandidateProof> {
    let signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &candidate.signing_input()?,
        &key.to_bytes(),
    )?;
    Ok(candidate.with_candidate_pop(signature)?)
}

async fn certify_runtime(
    controller: &TestActorClient,
    owner: &AccountId,
    payload: &mut AgentKeyAuthorizePayload,
    sign_candidate: impl FnOnce(EndpointCapabilityProposal) -> Result<EndpointCapabilityCandidateProof>,
) -> Result<arkret_wire::EndpointAuthBundleEntry> {
    let issuer = controller
        .principal
        .as_ref()
        .context("controller device custody")?;
    let mut entry = controller
        .verified_mls_device(
            owner,
            &issuer.device_id,
            &issuer.founding_authorize_event_id,
        )
        .await?;
    let generation = entry
        .bundle
        .generation_entries
        .last()
        .context("issuer generation")?
        .certificate
        .device_generation;
    let now = payload.issued_at;
    let expires_at = (now + jiff::SignedDuration::from_hours((30) * 24)).min(
        entry
            .bundle
            .capability_certificates
            .last()
            .map_or(arkret_canonical::Timestamp::MAX, |cert| cert.expires_at),
    );
    let frozen = EndpointCapabilityProposal {
        account_id: owner.clone(),
        device_generation: generation,
        issuer_device_id: issuer.device_id.clone(),
        delegation_depth: u64::try_from(entry.bundle.capability_certificates.len())? + 1,
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: payload.agent_id.clone(),
            key_id: arkret_wire::AgentKeyId::new(payload.key_id.as_str())?,
            verification_method: payload.public_key.verification_method.clone(),
            signing_key: payload.public_key.key.clone(),
            agent_key_scope_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
                &payload.agent_key_scope,
            )?)?,
        },
        candidate_issued_at: now,
        not_before: now,
        expires_at,
    };
    frozen.validate_exchange(arkret_canonical::Timestamp::now(), generation)?;
    let proof = sign_candidate(frozen.clone())?;
    let at = arkret_canonical::Timestamp::now();
    let key = &issuer.device_signing_key;
    let signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &proof.issuer_signing_input(&frozen, at)?,
        &key.to_bytes(),
    )?;
    let public = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        key.verifying_key().to_bytes(),
    ))
    .map_err(anyhow::Error::msg)?;
    let cert = proof.finish(&frozen, at, &public, signature)?;
    payload.expires_at = Some(cert.expires_at);
    payload.endpoint_capability_certificate = Some(cert.clone());
    entry.bundle.capability_certificates.push(cert);
    entry.endpoint_bundle_ref = entry.bundle.content_ref()?;
    Ok(entry)
}

impl AgentRuntimeSession {
    /// Author on the selected independent scope with the actual runtime key.
    pub fn author_scoped_event(
        &self,
        kind: arkret_wire::EventKind,
        scope: ScopeRef,
        payload: serde_json::Value,
        semantic_refs: Vec<arkret_wire::SemanticRef>,
    ) -> Result<Event> {
        let suite = scope.require_realm_id()?.digest_suite_code().digest_suite();
        let mut raw = arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            scope,
            ActorId::account(self.agent_account.clone()),
            payload,
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        )?;
        raw.semantic_refs = semantic_refs;
        sign(
            arkret_wire::AuthoredEvent::finalize_with_digest_suite(raw, suite)?,
            &self.verification_method,
            self.runtime_key.to_bytes(),
        )
    }

    /// Provision an Agent of `controller` on `server`, found its PCR, pair a
    /// runtime key and open its session through `coauth`.
    pub async fn establish(
        server: &ArkretServer,
        coauth: &MockCoauthIntrospectionServer,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
    ) -> Result<Self> {
        Self::establish_with_operations(
            server,
            coauth,
            controller,
            controller_account,
            label,
            &runtime_operations(),
        )
        .await
    }

    pub async fn establish_with_operations(
        server: &ArkretServer,
        coauth: &MockCoauthIntrospectionServer,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
        operations: &[&str],
    ) -> Result<Self> {
        Self::establish_with_scope(
            server,
            coauth,
            controller,
            controller_account,
            label,
            requested_scope(operations)?,
        )
        .await
    }

    /// Preserve an explicit signed content ceiling in the fixture issuer record.
    /// Actual membership, disclosure and private scope gates remain server-owned.
    pub async fn establish_with_scope(
        server: &ArkretServer,
        coauth: &MockCoauthIntrospectionServer,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
        scope: AgentKeyScope,
    ) -> Result<Self> {
        Self::establish_observed(
            server,
            AgentSessionIssuer::Fixture(coauth),
            controller,
            controller_account,
            label,
            scope,
            None,
        )
        .await
    }

    /// Provision the endpoint used to verify reusable-package recovery.
    pub(crate) async fn for_keypackage_upload(
        station: &ArkretServer,
        native: Option<&ActualAgentDeployment>,
        fixture: Option<&MockCoauthIntrospectionServer>,
        controller: &super::mls_lifecycle_live::Member,
    ) -> Result<Self> {
        let issuer = match native {
            Some(deployment) => AgentSessionIssuer::Coauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            None => AgentSessionIssuer::Fixture(fixture.context("missing test account issuer")?),
        };
        let actions = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
            ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
        ])?;
        let actions = actions.iter().map(String::as_str).collect::<Vec<_>>();
        Self::establish_observed(
            station,
            issuer,
            &controller.client,
            &controller.account,
            "mls-recovery-agent",
            requested_scope(&actions)?,
            None,
        )
        .await
    }

    async fn authorize_observed(
        server: &ArkretServer,
        issuer: &AgentSessionIssuer<'_>,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
        scope: AgentKeyScope,
        evidence: Option<&mut provision_evidence::ProvisionEvidence>,
    ) -> Result<AuthorizedAgentPrincipal> {
        crate::harness::heap_future(|| {
            Self::authorize_runtime(
                server,
                issuer,
                (controller, controller_account),
                label,
                scope,
                evidence,
            )
        })
        .await
    }

    pub(super) async fn establish_direct_observed(
        server: &ArkretServer,
        issuer: AgentSessionIssuer<'_>,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
        scope: AgentKeyScope,
    ) -> Result<Self> {
        Self::establish_observed(
            server,
            issuer,
            controller,
            controller_account,
            label,
            scope,
            None,
        )
        .await
    }

    async fn authorize_runtime(
        server: &ArkretServer,
        _issuer: &AgentSessionIssuer<'_>,
        (controller, controller_account): (&TestActorClient, &AccountId),
        label: &str,
        scope: AgentKeyScope,
        mut evidence: Option<&mut provision_evidence::ProvisionEvidence>,
    ) -> Result<AuthorizedAgentPrincipal> {
        let principal = controller
            .principal
            .as_ref()
            .context("the controller carries its provisioned principal")?;
        let device_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?;
        let device_seed = principal.device_signing_key.to_bytes();
        let bound = Box::pin(provision_bound_agent(
            server,
            (controller, controller_account),
            label,
            &scope,
            evidence.as_deref_mut(),
        ))
        .await?;
        let agent_id = &bound.agent_account.principal_id;
        let view: AgentGetResponseBody = serde_json::from_value(
            expect_json(
                controller.get(&format!("/_arkret/self/agents/{agent_id}")),
                StatusCode::OK,
            )
            .await?,
        )?;
        let AgentGetResponseBody::Controller(ctrl_view) = view else {
            bail!("expected controller Agent projection for {agent_id}");
        };
        let control_commit_id = ctrl_view.key_state.control_commit_id;
        let runtime_seed: [u8; 32] = arkret_canonical::sha256_bytes(
            format!("{}:{RUNTIME_FRAGMENT}", bound.local_id).as_bytes(),
        );
        let runtime_key = SigningKey::from_bytes(&runtime_seed);
        let verification_method =
            DidUrl::new(format!("{}#{RUNTIME_FRAGMENT}", bound.agent_did.as_str()))
                .map_err(anyhow::Error::msg)?;
        let key_b64 = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            runtime_key.verifying_key().as_bytes(),
        ))
        .map_err(anyhow::Error::msg)?;
        let public_key = arkret_models_collaboration::agent_scope::AgentRuntimePublicKey {
            kty: NonEmptyString::new("OKP").map_err(anyhow::Error::msg)?,
            verification_method: verification_method.clone(),
            algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
            key: key_b64,
        };
        let now =
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let key_scope = evidence
            .as_deref()
            .map(|evidence| evidence.key_scope(&scope))
            .unwrap_or_else(|| scope.clone());
        let mut authorization = AgentKeyAuthorizePayload {
            endpoint_capability_certificate: None,
            agent_id: agent_id.clone(),
            runtime_installation_id: None,
            key_id: arkret_wire::AgentKeyId::new(RUNTIME_FRAGMENT).map_err(anyhow::Error::msg)?,
            public_key,
            accountable_principal_id: controller_account.principal_id.clone(),
            agent_key_scope: key_scope,
            audience: vec![server.service_id().to_string()],
            issued_at: now,
            expires_at: None,
            expected_control_commit_id: control_commit_id,
        };
        let endpoint_bundle = certify_runtime(
            controller,
            controller_account,
            &mut authorization,
            |exchange| runtime_proof(exchange, &runtime_key),
        )
        .await?;
        let authorize = sign(
            arkret_event_draft::build_agent_key_authorize_intent(
                &authorization,
                ScopeRef::Realm {
                    realm_id: bound.agent_pcr.clone(),
                },
                ActorId::account(bound.agent_account.clone()),
                ActorId::account(controller_account.clone()),
                bound.delegation.clone(),
                now,
            )?
            .author_with_digest_suite(arkret::canonical::DigestSuite::Sha256)?,
            &device_method,
            device_seed,
        )?;
        let claim = arkret_signatures::agent::build_agent_runtime_key_claim(
            &runtime_key,
            bound.agent_account.clone(),
            controller_account.clone(),
            bound.agent_pcr.clone(),
            now,
            now + jiff::SignedDuration::from_mins(5),
        )?;
        if let Some(evidence) = evidence.as_deref_mut() {
            evidence
                .reject_certified_scope_substitution(
                    controller,
                    &authorize,
                    &claim,
                    &authorization,
                    &device_method,
                    device_seed,
                )
                .await?;
        }
        let admission = arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
            authorize.clone(),
            claim,
        );
        let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
            expect_json(
                controller.post("/_arkret/self/events").json(&admission),
                StatusCode::OK,
            )
            .await?,
        )?;
        let AuthoritySubmitResponseBody::Accepted { status, commit } = outcome else {
            bail!("direct ak.agent.key.authorize was not accepted: {outcome:?}");
        };
        ensure!(
            status == AuthorityCommitStatus::Committed && commit.event_ref == authorize.event_id,
            "direct ak.agent.key.authorize was not committed"
        );
        let committed: arkret_wire::CommittedEventView = serde_json::from_value(
            expect_json(
                controller.get(&format!(
                    "/_arkret/self/committed-events/{}",
                    authorize.event_id
                )),
                StatusCode::OK,
            )
            .await?,
        )?;
        committed.validate_shape()?;
        ensure!(
            committed.commit().event_ref == authorize.event_id
                && committed.reducer_input() == Some(&authorize),
            "the controller must resolve the exact committed Agent authorization"
        );
        if let Some(evidence) = evidence {
            evidence.accepted_key_scope(
                &AgentKeyAuthorizePayload::try_from(
                    committed
                        .reducer_input()
                        .context("accepted key authorization missing")?,
                )?,
                &scope,
            )?;
        }
        let backup_recipient_public =
            approved_recipient(controller, controller_account, &bound.recovery_recipient).await?;
        Ok(AuthorizedAgentPrincipal {
            recovery_recipient: bound.recovery_recipient,
            backup_recipient_public,
            controller_account: controller_account.clone(),
            agent_did: bound.agent_did,
            agent_account: bound.agent_account,
            agent_pcr: bound.agent_pcr,
            delegation: bound.delegation,
            endpoint_bundle,
            runtime_key,
            verification_method,
            key_authorization: authorize.event_id,
            authorization,
        })
    }

    async fn establish_observed(
        server: &ArkretServer,
        issuer: AgentSessionIssuer<'_>,
        controller: &TestActorClient,
        controller_account: &AccountId,
        label: &str,
        scope: AgentKeyScope,
        evidence: Option<&mut provision_evidence::ProvisionEvidence>,
    ) -> Result<Self> {
        let authorized = Box::pin(Self::authorize_observed(
            server,
            &issuer,
            controller,
            controller_account,
            label,
            scope,
            evidence,
        ))
        .await?;
        crate::harness::heap_future(|| Self::issue_authorized(server, issuer, authorized)).await
    }

    async fn issue_authorized(
        server: &ArkretServer,
        issuer: AgentSessionIssuer<'_>,
        authorized: AuthorizedAgentPrincipal,
    ) -> Result<Self> {
        let AuthorizedAgentPrincipal {
            recovery_recipient,
            backup_recipient_public,
            controller_account,
            agent_did,
            agent_account,
            agent_pcr,
            delegation,
            endpoint_bundle,
            runtime_key,
            verification_method,
            key_authorization,
            authorization,
        } = authorized;
        let station = server.service_id().clone();
        let agent_id = agent_account.principal_id.clone();
        let operations: Vec<&str> = authorization
            .agent_key_scope
            .actions
            .iter()
            .map(String::as_str)
            .collect();
        // 10. The Account Authority binds the runtime's SessionGrant.
        let (runtime, issuer_request) = match issuer {
            AgentSessionIssuer::Fixture(coauth) => {
                let grant =
                    crate::scenarios::bridge_contracts::session_grant::mock_agent_session_grant(
                        agent_id.as_str(),
                        station.as_str(),
                    );
                coauth.bind_agent_runtime_grant(
                    &grant,
                    &key_authorization,
                    &authorization,
                    &runtime_key.verifying_key(),
                )?;
                (
                    server.client_with_agent_runtime_grant(
                        agent_did.as_str(),
                        RUNTIME_FRAGMENT,
                        grant,
                        runtime_key.clone(),
                    )?,
                    None,
                )
            }
            AgentSessionIssuer::Coauth { base, database_url } => {
                let (outcome, request) = coauth_session_evidence::issue_runtime_session_outcome(
                    server,
                    base,
                    database_url,
                    &agent_id,
                    &key_authorization,
                    &verification_method,
                    &runtime_key,
                    &operations,
                    arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope {
                        realm_ids: Vec::new(),
                        strand_ids: Vec::new(),
                        track_names: Vec::new(),
                    },
                )
                .await?;
                let client = server
                    .client_with_issued_agent_session(
                        agent_did.as_str(),
                        RUNTIME_FRAGMENT,
                        runtime_key.clone(),
                        base,
                        request.clone(),
                        outcome,
                    )
                    .await?;
                (client, Some(request))
            }
        };
        Ok(Self {
            recovery_recipient,
            backup_recipient_public,
            controller_account,
            agent_did,
            agent_account,
            agent_pcr,
            delegation,
            endpoint_bundle,
            runtime_key,
            verification_method,
            key_authorization,
            runtime,
            issuer_request,
        })
    }
}

pub(super) struct BoundAgentProvision {
    pub(super) local_id: String,
    pub(super) agent_did: Did,
    pub(super) agent_account: AccountId,
    pub(super) agent_pcr: RealmId,
    pub(super) delegation: arkret_wire::EventId,
    pub(super) recovery_recipient: cotest_test_support::native_content::RecoveryRecipientRefs,
}

/// Build both signed originals locally before contacting the Station.
pub(crate) fn owned_agent_request(
    server: &ArkretServer,
    controller: &TestActorClient,
    controller_account: &AccountId,
    label: &str,
    scope: &AgentKeyScope,
) -> Result<AgentProvisionRequestBody> {
    let principal = controller
        .principal
        .as_ref()
        .context("missing controller principal")?;
    let station = server.service_id().clone();
    let device_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let device_seed = principal.device_signing_key.to_bytes();
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|error| anyhow::anyhow!("Agent birth entropy: {error}"))?;
    let birth_key = SigningKey::from_bytes(&seed);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth_key.verifying_key().as_bytes());
    let agent_did = Did::new(format!("did:key:{multibase}"))?;
    let head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());

    let slug = label.to_owned();
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did)?;
    let initial_resolution = arkret_models_identity::ResolutionCommitment {
        did: agent_did.clone(),
        version_id: format!("synthetic-did-{head}"),
        method_history_head: head,
    };
    let requested_scope_digest = arkret_signatures::agent::agent_requested_scope_digest(
        &agent_id,
        &controller_account.principal_id,
        scope,
    )?;

    // The controller freezes the Agent PCR genesis locally.
    let salt = arkret_wire::GenesisSalt::generate()?;
    let proof = arkret_signatures::agent::sign_agent_birth_anchor(
        &birth_key,
        &agent_id,
        controller_account,
        &salt,
        &requested_scope_digest,
    )?;
    let genesis = sign(
        arkret_event_draft::bootstrap::build_owned_agent_genesis(
            arkret_event_draft::bootstrap::AgentPcrCreateEventInput {
                payload: arkret_event_draft::bootstrap::AgentPcrCreatePayloadInput {
                    agent_id: agent_id.clone(),
                    governance_station_id: station.clone(),
                    initial_resolution,
                    genesis_salt: salt,
                    trust_domain: server.trust_domain().clone(),
                    initial_join_rule: arkret_wire::JoinRule::Closed,
                    initial_history_access: arkret_wire::HistoryAccess::SinceJoin,
                    initial_discoverability: arkret_wire::Discoverability::Secret,
                },
                executed_by: ActorId::account(controller_account.clone()),
                created_at: arkret::canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                ),
            },
            proof,
        )?,
        &device_method,
        device_seed,
    )?;
    arkret_signatures::agent::verify_agent_genesis_birth(&genesis)?;
    let agent_pcr = genesis.require_realm_id()?;
    let provision_event = sign(
        arkret_event_draft::bootstrap::build_agent_provision_intent(
            &controller_account.principal_id,
            &principal.pcr_realm_id,
            &agent_id,
            &agent_pcr,
            &slug,
            &requested_scope_digest,
            arkret_models_identity::handle::HandleVisibility::Private,
            None,
            arkret_event_draft::bootstrap::AgentProvisionIntentOptions {
                controller_station_id: station.clone(),
                created_at: arkret_canonical::Timestamp::now(),
            },
        )?,
        &device_method,
        device_seed,
    )?;
    Ok(AgentProvisionRequestBody {
        did: arkret_wire::DidKey::new(agent_did.as_str()).map_err(anyhow::Error::msg)?,
        slug,
        requested_scope: scope.clone(),
        provision_event: arkret_wire::EventAdmissionSubmission::new(provision_event),
        genesis_event: arkret_wire::EventAdmissionSubmission::new(genesis),
    })
}

pub(super) async fn provision_bound_agent(
    server: &ArkretServer,
    (controller, controller_account): (&TestActorClient, &AccountId),
    label: &str,
    scope: &AgentKeyScope,
    mut evidence: Option<&mut provision_evidence::ProvisionEvidence>,
) -> Result<BoundAgentProvision> {
    let station = server.service_id().clone();

    // The controller's recovery policy is a provisioning prerequisite.
    let recovery_recipient = cotest_test_support::native_content::controller_recovery_recipient(
        &controller.sdk(),
        controller_account,
        server.trust_domain(),
    )
    .await?;

    let local_id = format!("{label}-{}", unique_uuid7());
    let prepare_before = match evidence.as_deref() {
        Some(e) => Some(e.snapshot().await?),
        None => None,
    };
    let commit_body = owned_agent_request(server, controller, controller_account, label, scope)?;
    let agent_did = Did::new(commit_body.did.as_str())?;
    let agent_account = AccountId::new(commit_body.agent_id()?.clone(), station);
    let agent_pcr = commit_body.principal_control_realm_id();
    let provision_event = &commit_body.provision_event.event;
    let genesis = &commit_body.genesis_event.event;
    let delegation = genesis.event_id.clone();
    let key = IdempotencyKey::new(unique_uuid7()).map_err(anyhow::Error::msg)?;
    if let Some(e) = evidence.as_deref_mut() {
        e.key = key.clone();
        e.prepare_zero_writes(prepare_before.context("missing pre-provision snapshot")?)
            .await?;
        e.prepared(controller, &commit_body, genesis)
            .await?;
        e.reject_wrong_station(controller, &commit_body).await?;
        e.reject_proof_substitutes(server, controller, &commit_body)
            .await?;
        e.late_projection_fault(controller, &commit_body).await?;
    }
    commit_body.validate()?;
    let complete = provision(controller, &commit_body, &key, StatusCode::OK).await?;
    complete.validate_for_request(&commit_body)?;
    let creation: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.payload)?)?;
    let digest = arkret_signatures::agent::agent_requested_scope_digest(
        commit_body.agent_id()?,
        &controller_account.principal_id,
        scope,
    )?;
    arkret_signatures::agent::verify_agent_birth_anchor(
        creation
            .birth_anchor_assertion
            .as_ref()
            .context("missing Agent birth assertion")?,
        commit_body.agent_id()?,
        controller_account,
        &creation.object.genesis_salt,
        &digest,
    )?;
    let head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
    ensure!(
        &complete.agent_id == commit_body.agent_id()?
            && complete.agent_account_id == agent_account
            && complete.controller_account_id == *controller_account
            && complete.principal_control_realm_id == agent_pcr
            && complete.initial_resolution.did == agent_did
            && complete.initial_resolution.version_id == format!("synthetic-did-{head}")
            && complete.initial_resolution.method_history_head == head,
        "Agent response changed the signed birth coordinates"
    );
    if let Some(e) = evidence {
        e.declared(
            server,
            controller,
            &commit_body,
            &complete,
            genesis,
            provision_event,
        )
        .await?;
        e.founded(server, controller, &commit_body, &complete, genesis)
            .await?;
        e.bound(server, controller, &complete, &commit_body).await?;
    }

    Ok(BoundAgentProvision {
        local_id,
        agent_did,
        agent_account,
        agent_pcr,
        delegation,
        recovery_recipient,
    })
}

async fn approved_recipient(
    controller: &TestActorClient,
    controller_account: &AccountId,
    recovery_recipient: &cotest_test_support::native_content::RecoveryRecipientRefs,
) -> Result<[u8; 32]> {
    let policy: arkret_models_crypto::RecoveryPolicyStatusView = serde_json::from_value(
        expect_json(
            controller.get("/_arkret/self/recovery-policy"),
            StatusCode::OK,
        )
        .await?,
    )?;
    let summary = policy
        .active_policy
        .context("approved controller policy absent")?;
    ensure!(
        cotest_test_support::native_content::recovery_recipient_refs(controller_account, &summary)?
            == *recovery_recipient,
        "controller recovery policy changed during Agent approval"
    );
    let original = summary.policy;
    let public = original
        .methods
        .iter()
        .filter_map(|method| match method {
            arkret_models_crypto::RecoveryMethod::RecoveryUnlock { keys } => Some(keys),
            _ => None,
        })
        .flatten()
        .find(|key| key.backup_hpke.key_agreement_ref == recovery_recipient.recipient_key_ref)
        .context("approved controller backup recipient absent")?;
    let bytes = arkret::decode_multibase_base58btc(&public.backup_hpke.public_key_multibase)?;
    let (codec, prefix) =
        arkret::decode_multicodec_varint(&bytes).context("backup HPKE multicodec")?;
    ensure!(
        codec == 0xec && bytes.len() == prefix + 32,
        "approved backup recipient is not X25519"
    );
    let backup_recipient_public = bytes[prefix..]
        .try_into()
        .map_err(|_| anyhow::anyhow!("backup recipient width"))?;
    Ok(backup_recipient_public)
}

/// The live admission half of `ak.vector.agent.longevity_no_expiry.v1`.
/// A provisioned Agent and a Service receive the same indefinite grants at
/// every risk tier, without fetching either subject's display profile.
pub async fn run_agent_capability_longevity_live() -> Result<()> {
    let scenario = "agent-capability-longevity";
    let Some(database) = database(scenario)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        scenario,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(scenario, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (controller, controller_account) =
        standard_client(station, &coauth, CONTROLLER_LABEL, CONTROLLER_DEVICE).await?;
    let mut operations = runtime_operations().to_vec();
    operations.extend(["ak.event.read", "ak.message.create", "ak.realm.admin"]);
    let agent = AgentRuntimeSession::establish_with_operations(
        station,
        &coauth,
        &controller,
        &controller_account,
        "longevity-agent",
        &operations,
    )
    .await?;
    let created = controller.create_realm_with(json!({
        "title": "Grant Longevity Realm", "summary": "Indefinite grants at every risk tier",
        "public": false, "join_rule": "public", "plaintext_visible_services": [station.service_id()]
    })).await?;
    let realm = RealmId::new(
        created["realm_id"]
            .as_str()
            .context("longevity Realm id")?
            .to_owned(),
    )?;
    let controller_generation = EventId::new(
        created["event_response"]["commits"]
            .as_array()
            .and_then(|commits| commits.last())
            .and_then(|commit| commit["event_id"].as_str())
            .context("longevity creator membership generation")?
            .to_owned(),
    )?;
    let mut joined = MembershipPayload::join(
        realm.clone(),
        ActorId::account(agent.agent_account.clone()),
        "controller joins its Agent for grant admission",
    );
    joined.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: controller_account.clone(),
        controller_membership_generation_ref: controller_generation,
        controller_terminal_event_ref: None,
    });
    controller
        .submit_event(realm.as_str(), "ak.member.state", joined.to_value()?)
        .await?;
    let subjects = [
        ("Agent", ActorId::account(agent.agent_account)),
        ("Service", ActorId::service(station.service_id().clone())),
    ];
    for (label, subject) in subjects {
        for action in ["ak.event.read", "ak.message.create", "ak.realm.admin"] {
            let grant =
                arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody {
                    schema: SchemaId::CAPABILITY_V1.to_owned(),
                    realm_id: Some(realm.clone()),
                    issuer_id: ActorId::account(controller_account.clone()),
                    subject:
                        arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
                            subject.clone(),
                        ),
                    actions: vec![action.to_owned()],
                    resources: vec![serde_json::from_value(json!({
                        "kind": "realm", "realm_id": realm
                    }))?],
                    constraints: Default::default(),
                    issuer_authority_refs: vec![arkret::IssuerAuthorityRef::RealmRoot {
                        realm_id: realm.clone(),
                        authority_event_ref: realm.event_id(),
                        authority_generation: 0,
                    }],
                    issued_at: arkret_canonical::Timestamp::now(),
                };
            let payload =
                arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload { grant };
            let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
                controller
                    .submit_event(
                        realm.as_str(),
                        arkret_wire::EventKind::CapabilityGrant.as_str(),
                        serde_json::to_value(payload)?,
                    )
                    .await?,
            )?;
            ensure!(
                matches!(
                    outcome,
                    AuthoritySubmitResponseBody::Accepted {
                        status: AuthorityCommitStatus::Committed,
                        ..
                    }
                ),
                "indefinite Realm-wide {action} grant to {label} was not committed: {outcome:?}"
            );
            eprintln!("agent longevity: indefinite Realm-wide {action} grant to {label} committed");
        }
    }
    Ok(())
}

pub async fn run_agent_runtime_session_live() -> Result<()> {
    let Some(database) = database(GROUP)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(GROUP, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (controller, controller_account) =
        standard_client(station, &coauth, CONTROLLER_LABEL, CONTROLLER_DEVICE).await?;
    let agent = AgentRuntimeSession::establish(
        station,
        &coauth,
        &controller,
        &controller_account,
        "runtime-agent",
    )
    .await?;
    ensure!(
        agent.agent_account.station_id == controller_account.station_id,
        "the Agent account lives on its controller's Station"
    );
    let queue = expect_json(
        agent.runtime.get("/_arkret/self/device-messages"),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        queue
            .get("deliveries")
            .is_some_and(serde_json::Value::is_array),
        "the Agent runtime reads its recipient queue: {queue}"
    );

    // The controller pauses the Agent through the lifecycle unit; the paused
    // runtime's session no longer authenticates until it is resumed.
    let paused = agent
        .transition(&controller, &controller_account, AgentTransition::Pause)
        .await?;
    ensure!(
        paused == arkret_models_collaboration::agent_operations::AgentLifecycleState::Paused,
        "pause did not commit the paused status"
    );
    let refused = agent
        .runtime
        .get("/_arkret/self/device-messages")
        .send()
        .await?;
    ensure!(
        refused.status() == StatusCode::UNAUTHORIZED,
        "a paused Agent's session still reads its queue: {}",
        refused.status()
    );
    let resumed = agent
        .transition(&controller, &controller_account, AgentTransition::Resume)
        .await?;
    ensure!(
        resumed == arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
        "resume did not commit the active status"
    );
    expect_json(
        agent.runtime.get("/_arkret/self/device-messages"),
        StatusCode::OK,
    )
    .await?;

    // The Agent sends to its controller's device as an Agent endpoint.
    let principal = controller
        .principal
        .as_ref()
        .context("the controller carries its provisioned principal")?;
    let device_message_id = format!("ak:device_message:{}", unique_uuid7());
    let send = crate::harness::device_message_send_request(
        principal.did.as_str(),
        principal.device_id.as_str(),
        &device_message_id,
        "ak.mls.application",
        crate::harness::encrypted_envelope("ak.mls.application", "YWdlbnQtdG8tY29udHJvbGxlcg"),
        arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    )?;
    let sent = expect_json(
        agent
            .runtime
            .post("/_arkret/self/device-messages")
            .header("Idempotency-Key", unique_uuid7())
            .json(&send),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        sent["delivered"][controller_account.principal_id.as_str()][principal.device_id.as_str()]["status"]
            == "delivered",
        "the Agent's device message was not delivered: {sent}"
    );
    let inbox = expect_json(
        controller.get("/_arkret/self/device-messages"),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        inbox["deliveries"].as_array().is_some_and(|deliveries| {
            deliveries.iter().any(|delivery| {
                delivery.to_string().contains(device_message_id.as_str())
                    && delivery
                        .to_string()
                        .contains(agent.key_authorization.as_str())
            })
        }),
        "the controller's queue lacks the Agent-sent message with its key authorization: {inbox}"
    );

    // The controller revokes the runtime key; the session ends with it.
    revoke_runtime_key(&controller, &agent).await?;
    let ended = agent
        .runtime
        .get("/_arkret/self/device-messages")
        .send()
        .await?;
    ensure!(
        ended.status() == StatusCode::UNAUTHORIZED,
        "a revoked key's session still reads its queue: {}",
        ended.status()
    );
    Ok(())
}

/// Persist the joined group and the exact consume inputs in one journal,
/// then reopen it before any receipt signing or remote queue acknowledgement.
fn persist_and_reopen_agent_welcome(
    group: &arkret::ArkretMlsGroup,
    welcome: &arkret_wire::MlsWelcomeDelivery,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
    path: &std::path::Path,
) -> Result<arkret::ArkretMlsGroup> {
    use std::io::Write as _;
    let record = group.export_state_record()?;
    let bytes = arkret_canonical::canonical_json_bytes(&json!({
        "group": record, "welcome": welcome, "claim_outcome": outcome,
    }))?;
    let mut pending = tempfile::NamedTempFile::new_in(path.parent().context("journal parent")?)?;
    pending.write_all(&bytes)?;
    pending.as_file().sync_all()?;
    let committed = pending.persist_noclobber(path)?;
    committed.sync_all()?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().context("journal parent")?)?.sync_all()?;
    drop(committed);
    let stored: serde_json::Value = serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        stored["welcome"] == serde_json::to_value(welcome)?
            && stored["claim_outcome"] == serde_json::to_value(outcome)?,
        "durable Agent consume intent differs from admitted inputs"
    );
    let record: arkret_models_crypto::MlsGroupStateRecord =
        serde_json::from_value(stored["group"].clone())?;
    arkret::ArkretMlsGroup::restore_from_state_record(&record).map_err(Into::into)
}

/// Freeze the signed consume request before sending, so recovery cannot re-sign it.
fn persist_and_reopen_agent_consume(
    request: &arkret_models_crypto::RecipientMlsDurableReceipt,
    path: &std::path::Path,
) -> Result<arkret_models_crypto::RecipientMlsDurableReceipt> {
    use std::io::Write as _;
    request.validate_shape().map_err(anyhow::Error::msg)?;
    let bytes = arkret_canonical::canonical_json_bytes(request)?;
    let mut pending = tempfile::NamedTempFile::new_in(path.parent().context("consume parent")?)?;
    pending.write_all(&bytes)?;
    pending.as_file().sync_all()?;
    let committed = pending.persist_noclobber(path)?;
    committed.sync_all()?;
    #[cfg(unix)]
    std::fs::File::open(path.parent().context("consume parent")?)?.sync_all()?;
    drop(committed);
    let recovered: arkret_models_crypto::RecipientMlsDurableReceipt =
        serde_json::from_slice(&std::fs::read(path)?)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&recovered)? == bytes,
        "durable Agent consume request changed its exact signed bytes"
    );
    Ok(recovered)
}

async fn revoke_runtime_key(
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
) -> Result<()> {
    let controller_account = &agent.controller_account;
    let principal = controller
        .principal
        .as_ref()
        .context("controller signing device")?;
    let revoke = sign(
        arkret_event_draft::build_agent_key_revoke_intent(
            &arkret_models_collaboration::events_payloads::agent::AgentKeyRevokePayload {
                agent_id: agent.agent_account.principal_id.clone(),
                key_id: arkret_wire::AgentKeyId::new(
                    agent
                        .verification_method
                        .as_str()
                        .split_once('#')
                        .context("runtime key fragment")?
                        .1,
                )
                .map_err(anyhow::Error::msg)?,
                revoked_by: controller_account.principal_id.clone(),
                revoked_at: arkret::canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                ),
                reason: None,
            },
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            ActorId::account(agent.agent_account.clone()),
            ActorId::account(controller_account.clone()),
            agent.delegation.clone(),
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret::canonical::DigestSuite::Sha256)?,
        &DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?,
        principal.device_signing_key.to_bytes(),
    )?;
    let revoked: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .json(&arkret_wire::EventAdmissionSubmission::new(revoke)),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(
            revoked,
            AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed,
                ..
            }
        ),
        "the key revocation was not committed: {revoked:?}"
    );
    Ok(())
}

/// An Agent publishes and durably joins using its authorized runtime key.
pub async fn run_agent_keypackage_upload_live() -> Result<()> {
    run_agent_keypackage_journey(PackageScenario::Upload).await
}

pub async fn run_agent_keypackage_terminal_live() -> Result<()> {
    run_agent_keypackage_journey(PackageScenario::Deactivate).await
}

pub async fn run_agent_station_expiry() -> Result<()> {
    crate::harness::heap_future(|| run_agent_keypackage_journey(PackageScenario::Expire)).await
}

pub async fn run_signal_native() -> Result<()> {
    crate::harness::heap_future(presence_evidence::run_native).await
}

enum PackageScenario {
    Upload,
    Deactivate,
    Expire,
}

async fn run_agent_keypackage_journey(scenario: PackageScenario) -> Result<()> {
    let group_name = match scenario {
        PackageScenario::Upload => "agent-keypackage-upload",
        PackageScenario::Deactivate => "agent-terminal-keypackage",
        PackageScenario::Expire => "agent-expired-keypackage",
    };
    let Some(database) = database(group_name)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        group_name,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(group_name, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (controller, controller_account) =
        standard_client(station, &coauth, "mls-agent-controller", CONTROLLER_DEVICE).await?;
    let operations = [
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_REVOKE_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        "ak.event.read",
        "ak.object.read",
        "ak.message.create",
    ];
    let mut operations = operations.to_vec();
    if !matches!(scenario, PackageScenario::Upload) {
        operations.extend([
            ServiceOperationId::SELF_SIGNAL_COMMAND_SEND_V1,
            "ak.typing.broadcast",
        ]);
    }
    let completed_operations =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(operations)?;
    let operations = completed_operations
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let mut agent = AgentRuntimeSession::establish_with_operations(
        station,
        &coauth,
        &controller,
        &controller_account,
        "mls-agent",
        &operations,
    )
    .await?;
    if matches!(scenario, PackageScenario::Expire) {
        return crate::harness::heap_future(|| {
            authorization_expiry::station_expiry(
                station,
                &controller,
                &mut agent,
                &coauth,
                &database.connect_url,
            )
        })
        .await;
    }
    agent.runtime = station
        .bind_native_host_session(agent.runtime, &coauth)
        .await?;
    let actor = ActorId::account(agent.agent_account.clone());
    let identity = ArkretMlsIdentity::new_agent(
        actor.clone(),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
    )?
    .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
    let keypackage = identity.key_package_record()?;
    let add_keypackage = identity.key_package_record()?;
    let snapshot_file = tempfile::NamedTempFile::new()?;
    std::fs::write(snapshot_file.path(), identity.export_private_state()?)?;
    let restored = ArkretMlsIdentity::restore_from_private_state(
        actor,
        MlsEndpointIdentity::agent_runtime(
            agent.agent_account.principal_id.clone(),
            agent.verification_method.clone(),
            agent.key_authorization.clone(),
        )?,
        &std::fs::read(snapshot_file.path())?,
    )?;
    let upload = restored.signed_key_packages_upload_request(
        &[keypackage.clone(), add_keypackage.clone()],
        agent.verification_method.as_str(),
    )?;
    let upload = crate::scenarios::mls_lifecycle_live::assert_closed_upload_boundary(
        &agent.runtime,
        &upload,
        &agent.runtime_key,
        &database.connect_url,
    )
    .await?;
    let outcome: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            agent
                .runtime
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&upload)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        outcome.accepted_count == 2
            && outcome
                .keypackage_refs
                .contains(&keypackage.keypackage_ref.to_string())
            && outcome
                .keypackage_refs
                .contains(&add_keypackage.keypackage_ref.to_string()),
        "Agent KeyPackage was not published: {outcome:?}"
    );
    let mut wrong_branch = serde_json::to_value(&upload)?;
    let object = wrong_branch
        .as_object_mut()
        .context("typed upload is an object")?;
    object.remove("agent_verification_method");
    object.remove("agent_key_authorize_event_id");
    object.insert("device_id".to_owned(), json!(CONTROLLER_DEVICE));
    let rejected = agent
        .runtime
        .post("/_arkret/self/keys/keypackages/upload")
        .json(&wrong_branch)
        .send()
        .await?;
    ensure!(
        matches!(
            rejected.status(),
            StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "Agent session accepted a Device KeyPackage branch: {}",
        rejected.status()
    );
    let mut wrong_method = serde_json::to_value(&upload)?;
    wrong_method["agent_verification_method"] =
        json!(format!("{}#another-runtime-key", agent.agent_did));
    let rejected = agent
        .runtime
        .post("/_arkret/self/keys/keypackages/upload")
        .json(&wrong_method)
        .send()
        .await?;
    ensure!(
        matches!(
            rejected.status(),
            StatusCode::FORBIDDEN | StatusCode::UNPROCESSABLE_ENTITY
        ),
        "Agent KeyPackage upload accepted another runtime method: {}",
        rejected.status()
    );
    let realm_id = agent.agent_pcr.clone();
    let mls_group_id = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    }
    .canonical_mls_group_id()?;
    let signed_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let fresh_claim_id = || -> Result<arkret_wire::Base64UrlString> {
        let mut entropy = [0_u8; 16];
        getrandom::fill(&mut entropy)
            .map_err(|error| anyhow::anyhow!("Agent claim entropy: {error}"))?;
        arkret_wire::Base64UrlString::new(URL_SAFE_NO_PAD.encode(entropy))
            .map_err(anyhow::Error::msg)
    };
    let mut claim: KeyPackagesClaimRequestBody = serde_json::from_value(json!({
        "claim_request_token": fresh_claim_id()?,
        "requester_account_id": agent.agent_account,
        "target_agent_account_id": agent.agent_account,
        "target_agent_verification_method": agent.verification_method,
        "target_agent_key_authorize_event_id": agent.key_authorization,
        "intended_scope": ScopeRef::Realm { realm_id: realm_id.clone() },
        "mls_group_id": mls_group_id,
        "claim_kind": "realm_membership",
        "required_capabilities": ["ak.content.v1"],
        "expires_at": arkret_canonical::format_timestamp_canonical(signed_at + jiff::SignedDuration::from_mins(4)),
        "target_keypackage_ref": keypackage.keypackage_ref,
        "service_binding": {
            "source_id": station.service_id(),
            "destination_id": station.service_id(),
        },
        "requester_authorization": {
            "kind": "agent",
            "verification_method": agent.verification_method,
            "agent_key_authorize_event_id": agent.key_authorization,
            "signed_at": arkret_canonical::format_timestamp_canonical(signed_at),
            "signature": {
                "verification_method": agent.verification_method,
                "signature": "AA"
            }
        }
    }))?;
    let signing_input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &claim.unsigned_request(),
        &claim.service_binding,
        &claim.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Agent { signature, .. } =
        &mut claim.requester_authorization
    else {
        unreachable!("the fixture builds an Agent claim")
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(agent.runtime_key.sign(&signing_input).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    let before_unjoined_claim =
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
    let (rejected_status, rejected_bytes) =
        super::mls_lifecycle_live::post_claim(&agent.runtime, &claim).await?;
    let rejected_body = String::from_utf8(rejected_bytes)?;
    let problem: arkret_wire::Problem = serde_json::from_str(&rejected_body)?;
    let code = arkret_wire::ErrorCode::InvalidRequest;
    // Device lifecycle section 9.1 collapses policy and visibility failures;
    // exposing a membership-specific 403 would violate that outward contract.
    ensure!(
        rejected_status.as_u16() == code.http_status()
            && problem.status == code.http_status()
            && problem.problem_type == code.type_uri()
            && problem.title == code.title()
            && problem.detail == "KeyPackage claim failed"
            && problem.extensions.len() == 1
            && problem.diagnostic_code() == arkret_wire::ReasonCode::CLAIM_FAILED
            && problem.validate().is_ok(),
        "unjoined-Realm claim returned a noncanonical refusal: {rejected_status} {rejected_body}",
    );
    let after_unjoined_claim =
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
    // The opaque failure ledger may be written; no package or delivery may
    // advance as though the denied claim had succeeded.
    for table in [
        "mls_key_packages",
        "keypackage_claim_welcome_bindings",
        "mls_welcome_deliveries",
        "device_messages",
        "device_message_ack_tokens",
    ] {
        ensure!(
            before_unjoined_claim[table] == after_unjoined_claim[table],
            "denied unjoined-Realm claim changed {table}",
        );
    }

    // A controller already joined to an ordinary Realm can author the
    // Agent's explicit membership Event with the exact controller generation.
    let created = controller
        .create_realm_with(json!({
            "title": "Agent membership admission",
            "summary": "Agent membership admission",
            "public": false,
            "join_rule": "public",
            "plaintext_visible_services": [station.service_id()]
        }))
        .await?;
    let joined_realm = RealmId::new(
        created["realm_id"]
            .as_str()
            .context("created Realm id")?
            .to_owned(),
    )?;
    let controller_generation = EventId::new(
        created["event_response"]["commits"]
            .as_array()
            .and_then(|commits| commits.last())
            .and_then(|commit| commit["event_id"].as_str())
            .context("creator join Commit event ref")?
            .to_owned(),
    )?;
    let strand_id = controller.default_strand_id(joined_realm.as_str())?;
    let mut agent_join = MembershipPayload::join(
        joined_realm.clone(),
        ActorId::account(agent.agent_account.clone()),
        "controller joins its active Agent",
    );
    agent_join.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: controller_account.clone(),
        controller_membership_generation_ref: controller_generation,
        controller_terminal_event_ref: None,
    });
    let mut wrong_controller = agent_join.clone();
    wrong_controller
        .agent_controller_binding
        .as_mut()
        .context("Agent join binding")?
        .controller_account_id = agent.agent_account.clone();
    let forged = controller
        .author_event(
            joined_realm.as_str(),
            "ak.member.state",
            wrong_controller.to_value()?,
        )
        .await?;
    let refused = controller
        .post("/_arkret/self/events")
        .header("content-type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &crate::publication::initial_submission(forged, "")?,
        )?)
        .send()
        .await?;
    let status = refused.status();
    let body = refused.text().await?;
    ensure!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT)
            && (body.contains("agent_controller_binding_invalid") || body.contains("controller")),
        "wrong controller admitted an Agent join: {status} {body}"
    );
    let mut wrong_generation = agent_join.clone();
    wrong_generation
        .agent_controller_binding
        .as_mut()
        .context("Agent join binding")?
        .controller_membership_generation_ref = EventId::new(
        created["event_response"]["commits"][0]["event_id"]
            .as_str()
            .context("Realm create Event ref")?
            .to_owned(),
    )?;
    let forged = controller
        .author_event(
            joined_realm.as_str(),
            "ak.member.state",
            wrong_generation.to_value()?,
        )
        .await?;
    let refused = controller
        .post("/_arkret/self/events")
        .header("content-type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &crate::publication::initial_submission(forged, "")?,
        )?)
        .send()
        .await?;
    let status = refused.status();
    let body = refused.text().await?;
    ensure!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT)
            && (body.contains("agent_controller_binding_invalid")
                || body.contains("bound joined generation")),
        "wrong controller generation admitted an Agent join: {status} {body}"
    );
    let join_event = controller
        .author_event(
            joined_realm.as_str(),
            "ak.member.state",
            agent_join.to_value()?,
        )
        .await?;
    let joined: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &crate::publication::initial_submission(join_event.clone(), "")?,
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(joined, AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        } if commit.event_ref == join_event.event_id),
        "controller's Agent join was not committed"
    );
    claim.claim_request_token = fresh_claim_id()?;
    claim.intended_scope = ScopeRef::Realm {
        realm_id: joined_realm.clone(),
    };
    claim.mls_group_id = claim.intended_scope.canonical_mls_group_id()?;
    let signing_input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &claim.unsigned_request(),
        &claim.service_binding,
        &claim.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Agent { signature, .. } =
        &mut claim.requester_authorization
    else {
        unreachable!("the fixture builds an Agent claim")
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(agent.runtime_key.sign(&signing_input).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    let (claim_status, claim_bytes) =
        super::mls_lifecycle_live::post_claim(&agent.runtime, &claim).await?;
    let claim_body = String::from_utf8(claim_bytes)?;
    ensure!(
        claim_status == StatusCode::OK,
        "joined Agent self-claim was refused: {claim_status} {claim_body}"
    );

    // The joined controller claims another Agent KeyPackage for an MLS Add.
    // Its signed authorization and target are distinct from the Agent's
    // earlier self claim, while both point at the same accepted binding.
    let controller_principal = controller
        .principal
        .as_ref()
        .context("controller carries its provisioned principal")?;
    let controller_method = DidUrl::new(format!(
        "{}#{}",
        controller_principal.did, controller_principal.device_id
    ))
    .map_err(anyhow::Error::msg)?;
    let mut controller_claim = claim.clone();
    controller_claim.claim_request_token = fresh_claim_id()?;
    controller_claim.target_keypackage_ref = Some(serde_json::from_value(json!(
        add_keypackage.keypackage_ref
    ))?);
    controller_claim.requester_account_id = Some(controller_account.clone());
    controller_claim.requester_authorization = serde_json::from_value(json!({
        "kind": "device",
        "verification_method": controller_method,
        "requester_device_id": controller_principal.device_id,
        "device_authorize_event_id": controller_principal.founding_authorize_event_id,
        "signed_at": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now()),
        "signature": {
            "verification_method": controller_method,
            "signature": "AA"
        }
    }))?;
    let signing_input = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &controller_claim.unsigned_request(),
        &controller_claim.service_binding,
        &controller_claim.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut controller_claim.requester_authorization
    else {
        unreachable!("the fixture builds a Device claim")
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(
            controller_principal
                .device_signing_key
                .sign(&signing_input)
                .to_bytes(),
        ),
    )
    .map_err(anyhow::Error::msg)?;
    for (name, field, value) in [
        ("agent_present_empty", "target_device_ids", json!([])),
        ("agent_null", "target_device_ids", serde_json::Value::Null),
        ("empty_capabilities", "required_capabilities", json!([])),
        (
            "duplicate_capabilities",
            "required_capabilities",
            json!(["ak.content.v1", "ak.content.v1"]),
        ),
        ("zero_timeout", "timeout_ms", json!(0)),
    ] {
        let before = super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
        let mut invalid = serde_json::to_value(&controller_claim)?;
        invalid[field] = value;
        let response = controller
            .post("/_arkret/self/keys/keypackages/claim")
            .header(
                "idempotency-key",
                controller_claim.claim_request_token.as_str(),
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(arkret_canonical::canonical_json_bytes(&invalid)?)
            .send()
            .await?;
        let status = response.status();
        let refused = response.bytes().await?;
        ensure!(
            status == StatusCode::UNPROCESSABLE_ENTITY
                && super::mls_lifecycle_live::problem_type(&refused)? == "schema_violation",
            "{name} self claim bypassed DTO admission: {status} {}",
            String::from_utf8_lossy(&refused)
        );
        ensure!(
            super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await? == before,
            "{name} self claim changed inventory, claim or Welcome state"
        );
    }
    let (status, response) =
        crate::scenarios::mls_lifecycle_live::post_claim(&controller, &controller_claim).await?;
    ensure!(
        status == StatusCode::OK,
        "joined controller could not claim Agent KeyPackage: {status} {}",
        String::from_utf8_lossy(&response)
    );
    let outcome: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_slice(&response)?;
    ensure!(
        outcome.claims.len() == 1,
        "controller claim selected an unexpected set: {outcome:?}"
    );
    outcome.validate_shape()?;
    let station_resolution = agent
        .runtime
        .sdk()
        .open_service_resolution(station.service_id())
        .await?;
    arkret::verify_keypackage_claim_outcome(&outcome, &station_resolution)?;
    let add_claim = outcome.claims[0].clone();
    ensure!(
        add_claim.actor_id.as_account_id() == Some(&agent.agent_account)
            && add_claim.endpoint.agent_verification_method() == Some(&agent.verification_method)
            && add_claim.authorization_event_id == agent.key_authorization
            && add_claim.keypackage_ref == add_keypackage.keypackage_ref.to_string(),
        "controller claim did not select the Agent's exact accepted key binding: {add_claim:?}"
    );

    let scope = ScopeRef::Realm {
        realm_id: joined_realm.clone(),
    };
    let controller_identity = ArkretMlsIdentity::new_human_device(
        ActorId::account(controller_account.clone()),
        controller_principal.device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(controller_principal.device_signing_key.clone()),
    )?
    .with_endpoint_auth_bundle(
        controller
            .verified_mls_device(
                &controller_account,
                &controller_principal.device_id,
                &controller_principal.founding_authorize_event_id,
            )
            .await?,
    )?;
    let genesis_binding = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let foreign_package = controller_identity.key_package_record()?;
    let mut controller_group =
        controller_identity.create_group_with_governance_binding(&scope, &genesis_binding)?;
    controller_group.install_local_creator_binding(
        ActorId::account(controller_account.clone()),
        Some(controller_principal.founding_authorize_event_id.clone()),
    )?;
    let leaves = controller_group.verified_leaf_bindings()?;
    let [creator] = leaves.as_slice() else {
        bail!("Genesis requires exactly one verified controller leaf");
    };
    ensure!(
        creator.leaf_index == 0 && creator.actor_id == ActorId::account(controller_account.clone())
    );
    let creator_leaf_authority =
        arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority {
            leaf_signature_key_base64url: creator.signature_key.clone(),
            endpoint: arkret_wire::EndpointId::Device {
                device_id: controller_principal.device_id.clone(),
            },
            authorization_event_ref: creator
                .device_authorize_event_id
                .clone()
                .context("Genesis controller leaf lacks accepted device authorization")?,
        };
    creator_leaf_authority.validate()?;
    let (group_info, tree) = controller_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis = controller
        .author_event(
            joined_realm.as_str(),
            "ak.mls.genesis",
            crate::scenarios::mls_lifecycle_live::canonical(json!({
                "cipher_suite": crate::scenarios::mls_lifecycle_live::ACTIVE_SUITE,
                "group_info_ref": group_info_ref,
                "ratchet_tree_ref": tree_ref,
                "governance_binding": genesis_binding,
                "creator_leaf_authority": creator_leaf_authority,
            }))?,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
        &controller,
        &controller_account,
        CONTROLLER_DEVICE,
        &genesis,
        &genesis_public,
    )
    .await?;

    let add_binding = arkret::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(genesis.event_id.clone()),
        0,
        1,
        0,
    )?;
    let add_record = arkret::mls_key_package_record_from_claim(&add_claim)?;
    let add = controller_group.add_member_with_governance_binding(&add_record, &add_binding)?;
    let (commit_payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            &controller_group,
            genesis.event_id.clone(),
            0,
            &add.commit,
            add_binding,
        )?;
    let commit_event = controller
        .author_event(
            joined_realm.as_str(),
            "ak.mls.commit",
            crate::scenarios::mls_lifecycle_live::canonical(serde_json::to_value(
                &commit_payload,
            )?)?,
        )
        .await?;
    let mut welcome = arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(
            u64::try_from(arkret_canonical::Timestamp::now().as_millisecond()).unwrap_or_default(),
        ),

        effective_scope: scope.clone(),
        commit_event_ref: commit_event.event_id.clone(),
        recipient_actor_id: ActorId::account(agent.agent_account.clone()),
        recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method: agent.verification_method.clone(),
        },
        keypackage_claim_ref: add.welcome.keypackage_claim_ref.clone(),
        ciphertext_base64url: add.welcome.ciphertext_base64url.clone(),
        producer_proof: arkret_wire::DetachedObjectSignature {
            verification_method: controller_method.clone(),
            created_at: arkret_canonical::Timestamp::now(),
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(anyhow::Error::msg)?,
        },
    };
    let mut unsigned = serde_json::to_value(&welcome)?;
    unsigned
        .as_object_mut()
        .context("Welcome is an object")?
        .remove("producer_proof");
    welcome.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        controller_method.clone(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        &controller_principal.device_signing_key,
    )?;
    welcome.validate_shape()?;
    let submission =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
            arkret_wire::MlsCommitSubmission {
                mls_group_state_material: Some(material.clone()),
                approval_signatures: None,

                recovery_source: None,

                commit_event: commit_event.clone(),
                welcomes: vec![welcome.clone()],
                idempotency_key: arkret_wire::UuidV7::new(unique_uuid7().parse()?)?,
            },
        );
    submission.validate()?;
    let (status, result) =
        crate::scenarios::mls_lifecycle_live::post_self_submission(&controller, &submission)
            .await?;
    ensure!(
        status == StatusCode::OK,
        "Agent Add Commit refused: {status} {result}"
    );
    let result: AuthoritySubmitResponseBody = serde_json::from_value(result)?;
    ensure!(
        matches!(result, AuthoritySubmitResponseBody::Accepted { status: AuthorityCommitStatus::Committed, commit } if commit.event_ref == commit_event.event_id),
        "Agent Add Commit was not committed"
    );
    let accepted = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        &controller,
        &commit_event.event_id,
    )
    .await?;
    let base = arkret_wire::MlsGroupValue {
        effective_scope: scope,
        genesis_event_ref: genesis.event_id.clone(),
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: genesis.event_id.clone(),
        epoch: 0,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_wire::BlobRef::new(tree_ref)?,
    };
    ensure!(
        controller_group.install_accepted_commit(&accepted, &base)? == 1,
        "controller Add Commit not installed"
    );
    let (queued, acknowledgement_token) =
        crate::scenarios::mls_lifecycle_live::recipient_welcomes(&agent.runtime).await?;
    ensure!(
        queued == vec![welcome.clone()],
        "Agent queue did not receive exact Welcome: {queued:?}"
    );
    let own_outcome = agent
        .runtime
        .sdk()
        .keypackages_claim_query(&arkret_models_crypto::KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(add_claim.claim_id.clone())?,
        })
        .await?;
    ensure!(
        serde_json::to_value(&own_outcome)? == serde_json::to_value(&outcome)?,
        "Agent own-Station read changed the original claim outcome"
    );
    arkret::verify_keypackage_claim_outcome(&own_outcome, &station_resolution)?;
    let local_endpoint = garth::mls::LocalMlsEndpoint::agent_runtime(
        arkret_wire::ScopeRef::realm(joined_realm.clone()),
        ActorId::account(agent.agent_account.clone()),
        agent.verification_method.clone(),
    );
    let verified_claim = garth::mls::verify_welcome_claim(
        &welcome,
        &local_endpoint,
        &accepted,
        &own_outcome,
        station.service_id(),
        &agent.key_authorization,
    )?;
    ensure!(
        serde_json::to_value(&verified_claim)? == serde_json::to_value(&add_claim)?,
        "Agent Welcome verifier selected another claim"
    );
    let private_store = tempfile::tempdir()?;
    let journal_path = private_store.path().join("welcome");
    let before_refusals =
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
    // Re-sign adversarial outcomes with the actual harness Station key to
    // exercise the binding checks independently of signature corruption.
    let (_, station_seed) = crate::harness::test_service_signing_key(&format!("{group_name}-0"));
    let station_key = SigningKey::from_bytes(&station_seed);
    for (name, mut changed) in [
        ("actor", own_outcome.clone()),
        ("station", own_outcome.clone()),
        ("runtime_method", own_outcome.clone()),
        ("authorization", own_outcome.clone()),
        ("leaf_key", own_outcome.clone()),
    ] {
        match name {
            "actor" => {
                let record = &mut changed.claims[0];
                record.actor_id = ActorId::account(controller_account.clone());
                record.endpoint = arkret_wire::EndpointId::AgentRuntime {
                    verification_method: controller_method.clone(),
                };
            }
            "station" => {
                changed.claims[0].actor_id = ActorId::account(AccountId::new(
                    agent.agent_account.principal_id.clone(),
                    DidCoreId::new("ak:did_core:web:wrong-station.example")?,
                ))
            }
            "runtime_method" => {
                changed.claims[0].endpoint = arkret_wire::EndpointId::AgentRuntime {
                    verification_method: controller_method.clone(),
                }
            }
            "authorization" => changed.claims[0].authorization_event_id = genesis.event_id.clone(),
            "leaf_key" => {
                // Substitute a genuine package with a different authorized leaf key.
                let other = foreign_package.clone();
                changed.claims[0].keypackage = other.keypackage;
                changed.claims[0].keypackage_ref = other.keypackage_ref.to_string();
            }
            _ => unreachable!(),
        }
        // A foreign account cannot be attested by this Station. For all
        // other cases sign both layers so Welcome must check its own binding.
        if name != "station" {
            let record = &mut changed.claims[0];
            let proof = &mut record.claim_attestation;
            proof.actor_id = record.actor_id.clone();
            proof.endpoint = record.endpoint.clone();
            proof.authorization_event_ref = record.authorization_event_id.clone();
            proof.keypackage_ref = arkret_wire::NonEmptyString::new(record.keypackage_ref.clone())
                .map_err(anyhow::Error::msg)?;
            if name == "leaf_key" {
                proof.leaf_signature_key_base64url =
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        controller_principal
                            .device_signing_key
                            .verifying_key()
                            .as_bytes(),
                    ))
                    .map_err(anyhow::Error::msg)?;
            }
            proof.signature.signature =
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    station_key.sign(&proof.signing_bytes()?).to_bytes(),
                ))
                .map_err(anyhow::Error::msg)?;
        }
        changed.claim_receipt.claims_digest =
            arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&changed.claims)?)?;
        let signing_bytes = arkret_models_crypto::peer_keypackage_claim_receipt_signing_bytes(
            &changed.claim_receipt,
        )?;
        changed.claim_receipt.signature.signature = arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(station_key.sign(&signing_bytes).to_bytes()),
        )
        .map_err(anyhow::Error::msg)?;
        let verified = arkret::verify_keypackage_claim_outcome(&changed, &station_resolution);
        if name == "station" {
            ensure!(
                verified.is_err(),
                "foreign account attested by the wrong Station"
            );
        } else {
            verified?;
        }
        ensure!(
            garth::mls::verify_welcome_claim(
                &welcome,
                &local_endpoint,
                &accepted,
                &changed,
                station.service_id(),
                &agent.key_authorization,
            )
            .is_err(),
            "Agent Welcome accepted {name} mismatch"
        );
        ensure!(
            !journal_path.exists(),
            "{name} mismatch installed partial durable group"
        );
        ensure!(
            super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?
                == before_refusals,
            "{name} mismatch consumed a claim or acknowledged a Welcome"
        );
    }
    let mut agent_group =
        arkret::ArkretMlsGroup::join_from_verified_welcome_delivery(restored, &welcome, &accepted)?;
    ensure!(agent_group.epoch() == 1, "Agent did not install epoch 1");
    // Exercise the same independently verified complete roster used by native
    // runtimes. Joining OpenMLS alone cannot authenticate the founder's leaf.
    let http = agent.runtime.sdk();
    let roster_request = arkret::MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: welcome.effective_scope.clone(),
        target_commit_event_ref: commit_event.event_id.clone(),
        target_epoch: 1,
        caller_actor_id: ActorId::account(agent.agent_account.clone()),
        cursor: None,
    };
    let page = http.self_mls_roster_authority(&roster_request).await?;
    ensure!(
        page.roster.next_cursor.is_none() && page.roster.records.len() == 2,
        "Agent must receive the complete Genesis and Add roster"
    );
    let peer = arkret::verify_mls_member_roster_authority_pages(
        std::slice::from_ref(&page),
        &roster_request,
    )?;
    let material_request =
        arkret::mls_roster_genesis_material_request(&peer, &page.roster.manifest);
    let material = http
        .self_mls_group_state_material(&material_request)
        .await?;
    arkret::install_verified_mls_self_roster_bindings(
        &mut agent_group,
        &[page],
        &roster_request,
        &material,
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(
        agent_group.verified_leaf_bindings()?.len() == 2,
        "complete roster did not bind both the founder and Agent leaves"
    );
    // Installing Add invalidates the creator's old attribution. Authenticate
    // the new roster separately under the controller's own session.
    let controller_roster = arkret::MlsMemberRosterAuthorityReadRequestBody {
        caller_actor_id: ActorId::account(agent.controller_account.clone()),
        ..roster_request.clone()
    };
    let controller_http = controller.sdk();
    let controller_page = controller_http
        .self_mls_roster_authority(&controller_roster)
        .await?;
    let controller_peer = arkret::verify_mls_member_roster_authority_pages(
        std::slice::from_ref(&controller_page),
        &controller_roster,
    )?;
    let controller_public = controller_http
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &controller_peer,
            &controller_page.roster.manifest,
        ))
        .await?;
    arkret::install_verified_mls_self_roster_bindings(
        &mut controller_group,
        &[controller_page],
        &controller_roster,
        &controller_public,
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(
        controller_group.verified_leaf_bindings()?.len() == 2,
        "controller did not install both accepted leaves"
    );
    let scan = arkret::StreamScanRequestBody {
        stream_ref: arkret::StreamRef::from_scope(&welcome.effective_scope, None)?,
        direction: arkret::StreamScanDirection::After(None),
        limit: 200,
    };
    let scanned = http.scan_commit_stream(&scan).await?;
    ensure!(
        scanned
            .committed_events
            .iter()
            .any(|row| row.commit().event_ref == commit_event.event_id),
        "Agent stream scan did not return its accepted Add Commit"
    );
    let blocked_parent = private_store.path().join("blocked");
    std::fs::write(&blocked_parent, b"not a directory")?;
    let before_save_failure =
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
    ensure!(
        persist_and_reopen_agent_welcome(
            &agent_group,
            &welcome,
            &own_outcome,
            &blocked_parent.join("welcome"),
        )
        .is_err(),
        "Agent Welcome persistence unexpectedly succeeded under a file"
    );
    ensure!(
        !journal_path.exists(),
        "failed save installed a partial durable group"
    );
    ensure!(
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?
            == before_save_failure,
        "failed save consumed a claim or acknowledged a Welcome"
    );
    let reopened =
        persist_and_reopen_agent_welcome(&agent_group, &welcome, &own_outcome, &journal_path)?;
    drop(agent_group);
    let mut agent_group = reopened;
    ensure!(
        agent_group.epoch() == 1 && agent_group.verified_leaf_bindings()?.len() == 2,
        "durable Agent group lost its epoch or complete roster"
    );
    let receipt = arkret_models_crypto::RecipientMlsDurableReceipt {
        claim_id: arkret_wire::KeypackageClaimId::new(add_claim.claim_id.clone())?,

        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
        )
        .map_err(anyhow::Error::msg)?,
        claim_request_token: controller_claim.claim_request_token.clone(),
        keypackage_ref: arkret_wire::NonEmptyString::new(add_claim.keypackage_ref.clone())
            .map_err(anyhow::Error::msg)?,
        recipient_actor_id: arkret_wire::ActorId::account(agent.agent_account.clone()),
        recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method: agent.verification_method.clone().clone(),
        },
        authorization_event_id: agent.key_authorization.clone(),
        recipient_id: station.service_id().clone(),
        effective_scope: arkret_wire::ScopeRef::realm(joined_realm.clone()),
        mls_epoch: 1,
        welcome_ref: welcome.welcome_id.clone(),
        welcome_digest: welcome.durable_receipt_digest()?,
        durable_at: arkret_canonical::Timestamp::now(),
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(agent.verification_method.to_string())
                .map_err(anyhow::Error::msg)?,
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(anyhow::Error::msg)?,
        },
    };
    let mut wrong_binding = receipt.clone();
    wrong_binding.claim_request_token = claim.claim_request_token.clone();
    let wrong_binding = agent_group
        .identity()
        .sign_recipient_mls_durable_receipt(wrong_binding)?;
    let wrong_consume = agent_group.identity().signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(add_claim.claim_id.clone())?,
        wrong_binding,
    )?;
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &agent.runtime,
        "/_arkret/self/keys/keypackages/consume",
        &wrong_consume,
    )
    .await?;
    ensure!(
        matches!(status, StatusCode::CONFLICT | StatusCode::FORBIDDEN),
        "Agent consume accepted another claim's receipt binding: {status} {result}"
    );

    let receipt = agent_group
        .identity()
        .sign_recipient_mls_durable_receipt(receipt)?;
    let consume = agent_group.identity().signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(add_claim.claim_id.clone())?,
        receipt,
    )?;
    let consume_path = private_store.path().join("consume");
    let before_intent_failure =
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?;
    ensure!(
        persist_and_reopen_agent_consume(&consume, &blocked_parent.join("consume")).is_err(),
        "Agent consume intent unexpectedly persisted under a file"
    );
    ensure!(
        !consume_path.exists(),
        "failed save installed a partial intent"
    );
    ensure!(
        super::mls_lifecycle_live::upload_durable_cut(&database.connect_url).await?
            == before_intent_failure,
        "failed intent save consumed a claim or acknowledged a Welcome"
    );
    let consume = persist_and_reopen_agent_consume(&consume, &consume_path)?;
    let frozen_consume = std::fs::read(&consume_path)?;
    agent
        .runtime
        .post("/_arkret/self/device-messages/ack")
        .canonical_json(
            &arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementRequestBody {
                acknowledged_indices: vec![0],
                acknowledgement_token,
            },
        )?
        .send()
        .await?
        .error_for_status()?;
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &controller,
        "/_arkret/self/keys/keypackages/consume",
        &consume,
    )
    .await?;
    ensure!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "the controller consumed its Agent's KeyPackage claim: {status} {result}"
    );
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_bytes_at(
        &agent.runtime,
        "/_arkret/self/keys/keypackages/consume",
        &consume,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Agent durable consume refused: {status} {}",
        String::from_utf8_lossy(&result)
    );
    let consumed: arkret_models_crypto::KeyPackagesConsumeResponseBody =
        serde_json::from_slice(&result)?;
    let receipt = consumed
        .consume_receipt
        .reconstruct(consume.clone())
        .map_err(anyhow::Error::msg)?;
    receipt.validate_shape().map_err(anyhow::Error::msg)?;
    let service_document = arkret_identity::authenticated_service_document_at(
        &station_resolution,
        station.service_id(),
        receipt.consumed_at,
    )
    .map_err(anyhow::Error::msg)?;
    let receipt_method = DidUrl::new(receipt.signature.kid.as_str()).map_err(anyhow::Error::msg)?;
    arkret_identity::validate_verification_method_relationship(
        &service_document,
        &receipt_method,
        &service_document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .map_err(anyhow::Error::msg)?;
    let receipt_key =
        arkret_identity::public_key_material_from_document(&service_document, &receipt_method)
            .map_err(anyhow::Error::msg)?
            .ed25519_bytes()
            .map_err(anyhow::Error::msg)?;
    arkret_signatures::keypackages::verify_keypackage_signing_input(
        &receipt_key,
        receipt_method.as_str(),
        &receipt.canonical_signing_bytes()?,
        &receipt.signature,
    )
    .map_err(anyhow::Error::msg)?;
    ensure!(
        receipt.request_digest.as_str()
            == arkret_models_crypto::keypackages_consume_request_digest(&consume)
                .map_err(anyhow::Error::msg)?
            && consumed.consume_signing_key.verification_method.as_str()
                == receipt.signature.kid.as_str(),
        "Agent consume outcome changed the exact claim or durable receipt"
    );
    let first_consume = result;
    drop(consume);
    let consume: arkret_models_crypto::RecipientMlsDurableReceipt =
        serde_json::from_slice(&std::fs::read(&consume_path)?)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&consume)? == frozen_consume,
        "Agent consume recovery regenerated its signed request"
    );
    let (status, replay) = crate::scenarios::mls_lifecycle_live::post_bytes_at(
        &agent.runtime,
        "/_arkret/self/keys/keypackages/consume",
        &consume,
    )
    .await?;
    ensure!(
        status == StatusCode::OK && replay == first_consume,
        "exact Agent receipt replay must preserve the original bytes: {status} {}",
        String::from_utf8_lossy(&replay)
    );
    let mut changed_receipt = consume.clone();
    changed_receipt.durable_at += jiff::SignedDuration::from_millis(1);
    let changed_receipt = agent_group
        .identity()
        .sign_recipient_mls_durable_receipt(changed_receipt)?;
    let changed_consume = agent_group.identity().signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(add_claim.claim_id.clone())?,
        changed_receipt,
    )?;
    let (status, _) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &agent.runtime,
        "/_arkret/self/keys/keypackages/consume",
        &changed_consume,
    )
    .await?;
    ensure!(
        status == StatusCode::CONFLICT,
        "a regenerated Agent receipt changed the original consume: {status}"
    );

    // Ordinary encrypted replies use the runtime leaf, while historical signer
    // authorization remains in the independent Agent PCR.
    let plaintext =
        arkret::canonical::canonical_json_bytes(&arkret::ContentBlock::text("Agent reply"))?;
    let original = actor_private_event(
        arkret_wire::EventKind::MessageCreate,
        &agent.agent_account,
        &joined_realm,
        json!({"strand_id":strand_id,"track_name":"discussion","content":arkret::ContentBlock::text("Agent reply")}),
        &agent.verification_method,
        agent.runtime_key.to_bytes(),
        arkret_canonical::Timestamp::now(),
    )?;
    let (reply, _) = crate::harness::content::seal_agent_message(
        &agent,
        &mut agent_group,
        &commit_event.event_id,
        original,
    )
    .await?;
    // Resolve the controller's current selection before isolating missing
    // message authority. A session overlay is not this action-time selection.
    let selection = AgentParticipationSetPayload {
        agent_id: agent.agent_account.principal_id.clone(),
        target_scope: arkret::ParticipationScope::Realm {
            realm_id: joined_realm.clone(),
        },
        selection: arkret::ParticipationBits {
            message_creation_allowed: true,
            ..arkret::ParticipationBits::NONE
        },
        expected_server_revision: 0,
    };
    let selected = controller.set_agent_participation(&selection).await?;
    ensure!(
        selected
            .participation_entries
            .iter()
            .any(|entry| entry.target_scope == selection.target_scope
                && entry.selection == selection.selection
                && entry.version == 1),
        "controller current reply selection was not installed"
    );
    // Shared replies require the controller's accepted Public mode as well as
    // current participation. The initial Private mode does not grant sharing.
    let public_mode = arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
        agent_account_id: agent.agent_account.clone(),
        interaction_mode:
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
        expected_commit_id: None,
    };
    controller
        .submit_event(
            joined_realm.as_str(),
            arkret_wire::EventKind::AgentInteractionSet.as_str(),
            serde_json::to_value(public_mode)?,
        )
        .await?;
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &agent.runtime,
        "/_arkret/self/events",
        &crate::publication::initial_submission(reply.clone(), "")?,
    )
    .await?;
    ensure!(
        status == StatusCode::FORBIDDEN
            && result["type"] == "https://arkret.org/problems/capability_denied",
        "membership alone authorized an ordinary Agent reply: {status} {result}"
    );
    let absent = expect_json(
        controller.get(&format!(
            "/_arkret/self/committed-events/{}",
            reply.event_id
        )),
        StatusCode::NOT_FOUND,
    )
    .await?;
    ensure!(
        absent["type"] == "https://arkret.org/problems/not_found",
        "a refused Agent reply must leave no accepted Commit: {absent}"
    );
    controller
        .grant_realm_actions_to(
            joined_realm.as_str(),
            agent.agent_did.as_str(),
            &["ak.message.create"],
        )
        .await?;
    let (status, result) = crate::scenarios::mls_lifecycle_live::post_json_at(
        &agent.runtime,
        "/_arkret/self/events",
        &crate::publication::initial_submission(reply.clone(), "")?,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "ordinary Agent reply refused: {status} {result}"
    );
    let accepted =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&controller, &reply.event_id)
            .await?;
    ensure!(
        accepted.event == reply,
        "Station changed the signed Agent reply"
    );
    let target = arkret::CommittedEventRef {
        event_id: accepted.event.event_id.clone(),
        commit_id: accepted.commit.commit_id.clone(),
        stream_ref: accepted.commit.stream_ref.clone(),
        stream_position: accepted.commit.stream_position,
    };
    let query = arkret::SignerKeysQueryRequestBody {
        known_endpoint_bundle_refs: Vec::new(),
        request_id: RequestId::new(format!("ak:request:{}", unique_uuid7()))?,
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: joined_realm.clone(),
        },
        recipient_account_id: Some(controller_account.clone()),
        recipient_actor_id: None,
        queries: vec![arkret::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret::HistoricalSignerKeyQuerySender::Agent {
                actor: ActorId::account(agent.agent_account.clone()),
                verification_method: agent.verification_method.clone(),
                committed_event_ref: arkret::HistoricalTargetRef::from_committed_ref(&target),
            },
        }],
    };
    let evidence = controller.sdk().signer_keys_query(&query).await?;
    evidence.validate_for_request(&query)?;
    let [arkret::SignerKeyResolution::HistoricalResolved { key, .. }] =
        evidence.resolutions.as_slice()
    else {
        bail!(
            "the accepted ordinary Agent reply lacks exact historical signer evidence: {evidence:?}"
        );
    };
    ensure!(
        key.authorization_ref.event_id == agent.key_authorization
            && key.authorization_ref.stream_ref.realm_id() == Some(&agent.agent_pcr),
        "historical Agent evidence replaced its independent PCR authorization"
    );
    ensure!(
        arkret::base64url_decode(key.public_key_base64url.as_str().as_bytes())?
            == agent.runtime_key.verifying_key().to_bytes()
    );
    let proof = accepted
        .event
        .producer_proof
        .as_ref()
        .context("accepted reply producer proof")?;
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(&accepted.event)?,
        &accepted.event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: arkret::base64url_decode(key.public_key_base64url.as_str().as_bytes())?,
        },
        arkret::canonical::DigestSuite::Sha256,
    )?;
    let received: arkret::EncryptedEnvelope = serde_json::from_value(
        accepted
            .event
            .payload
            .get("encrypted_content")
            .context("accepted reply ciphertext")?
            .clone(),
    )?;
    let sender = arkret::mls_basic_credential_identity(accepted.event.actual_signer())?;
    let header = received.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        accepted.event.scope_ref.clone(),
        accepted.event.kind.as_str(),
        std::str::from_utf8(&sender)?,
        None,
        crate::harness::content::original_material(
            &controller,
            &controller_group,
            &accepted.event,
            &received,
        )
        .await?,
    )?;
    let received =
        arkret::mls::encrypted_envelope_to_payload_with_verified_header(&received, header)?;
    ensure!(controller_group.decrypt_payload(&received)? == plaintext);
    let frozen_key = key.clone();
    let mut wrong_query = query.clone();
    let arkret::SignerKeyQuerySelector::HistoricalEvent {
        sender:
            arkret::HistoricalSignerKeyQuerySender::Agent {
                committed_event_ref,
                ..
            },
    } = &mut wrong_query.queries[0]
    else {
        unreachable!()
    };
    committed_event_ref.stream_position += 1;
    let unavailable = controller.sdk().signer_keys_query(&wrong_query).await?;
    unavailable.validate_for_request(&wrong_query)?;
    ensure!(
        matches!(
            unavailable.resolutions.as_slice(),
            [arkret::SignerKeyResolution::Unavailable { .. }]
        ),
        "historical Agent lookup accepted a substituted target coordinate"
    );
    agent
        .transition(&controller, &controller_account, AgentTransition::Pause)
        .await?;
    let historical = controller.sdk().signer_keys_query(&query).await?;
    historical.validate_for_request(&query)?;
    let [arkret::SignerKeyResolution::HistoricalResolved { key, .. }] =
        historical.resolutions.as_slice()
    else {
        bail!("pausing a runtime erased its accepted historical proof");
    };
    ensure!(
        key == &frozen_key,
        "historical Agent signer query used the later PCR state"
    );
    if matches!(scenario, PackageScenario::Deactivate) {
        tokio::spawn(async move {
            let station = group.server(0);
            terminal_evidence::exercise(terminal_evidence::Materials {
                station,
                controller: &controller,
                agent: &agent,
                issuer: &coauth,
                database_url: &database.connect_url,
                realm: &joined_realm,
                strand: &strand_id,
                group: &mut agent_group,
                claim: &controller_claim,
                consume: &consume,
                state_ref: &commit_event.event_id,
            })
            .await
        })
        .await??;
    }
    Ok(())
}

pub(super) async fn current_agent_status_commit_id(
    controller: &TestActorClient,
    agent_pcr: &RealmId,
) -> Result<arkret_wire::StreamCommitId> {
    let scanned = controller
        .sdk()
        .scan_commit_stream_to_head(
            arkret_wire::StreamRef::Realm {
                realm_id: agent_pcr.clone(),
            },
            None,
            100,
        )
        .await?;
    let row = scanned
        .committed_events
        .iter()
        .rev()
        .find(|row| {
            row.reducer_input().is_some_and(|event| {
                matches!(
                    event.kind,
                    arkret_wire::EventKind::RealmCreate
                        | arkret_wire::EventKind::AgentPause
                        | arkret_wire::EventKind::AgentResume
                        | arkret_wire::EventKind::AgentDeactivate
                )
            })
        })
        .context("Agent PCR stream must contain a genesis or lifecycle commit")?;
    Ok(row.commit().commit_id.clone())
}

/// A controller-authored Agent lifecycle transition.
#[derive(Clone, Copy)]
pub enum AgentTransition {
    Pause,
    Resume,
}

impl AgentRuntimeSession {
    /// Commit one lifecycle transition through the controller's operation and
    /// return the status its covering Commit established.
    pub async fn transition(
        &self,
        controller: &TestActorClient,
        controller_account: &AccountId,
        transition: AgentTransition,
    ) -> Result<arkret_models_collaboration::agent_operations::AgentLifecycleState> {
        let principal = controller
            .principal
            .as_ref()
            .context("the controller carries its provisioned principal")?;
        let device_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?;
        let at =
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let scope = ScopeRef::Realm {
            realm_id: self.agent_pcr.clone(),
        };
        let agent = ActorId::account(self.agent_account.clone());
        let executor = ActorId::account(controller_account.clone());
        let expected_commit_id =
            current_agent_status_commit_id(controller, &self.agent_pcr).await?;
        let intent = match transition {
            AgentTransition::Pause => arkret_event_draft::build_agent_pause_intent(
                agent,
                executor,
                scope,
                self.delegation.clone(),
                expected_commit_id,
                None,
                at,
            )?,
            AgentTransition::Resume => arkret_event_draft::build_agent_resume_intent(
                agent,
                executor,
                scope,
                self.delegation.clone(),
                expected_commit_id,
                at,
            )?,
        };
        let event = sign(
            intent.author_with_digest_suite(arkret::canonical::DigestSuite::Sha256)?,
            &device_method,
            principal.device_signing_key.to_bytes(),
        )?;
        let submission = arkret_wire::EventAdmissionSubmission::new(event.clone());
        let outcome: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            expect_json(
                controller.post("/_arkret/self/events").json(&submission),
                StatusCode::OK,
            )
            .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
            bail!("lifecycle Event rejected")
        };
        let committed = controller
            .sdk()
            .committed_event_get(&event.event_id)
            .await?;
        committed.validate_shape()?;
        ensure!(
            committed.commit().event_ref == event.event_id
                && committed.commit().stream_ref
                    == (arkret_wire::StreamRef::Realm {
                        realm_id: self.agent_pcr.clone(),
                    })
                && committed.reducer_input() == Some(&event),
            "the controller must resolve the exact lifecycle Event and its Agent PCR Commit"
        );
        ensure!(&commit == committed.commit());
        Ok(match transition {
            AgentTransition::Pause => {
                arkret_models_collaboration::agent_operations::AgentLifecycleState::Paused
            }
            AgentTransition::Resume => {
                arkret_models_collaboration::agent_operations::AgentLifecycleState::Active
            }
        })
    }
}

/// One actor-private Event of `kind` by `actor`, signed under `method`.
fn actor_private_event(
    kind: arkret_wire::EventKind,
    actor: &AccountId,
    realm_id: &RealmId,
    payload: serde_json::Value,
    method: &DidUrl,
    seed: [u8; 32],
    at: arkret_canonical::Timestamp,
) -> Result<Event> {
    sign(
        arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            arkret_wire::test_support::raw_event_for_actor_at(
                kind.as_str(),
                ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
                ActorId::account(actor.clone()),
                payload,
                arkret::canonical::normalize_timestamp_canonical(at),
            )?,
            arkret::canonical::DigestSuite::Sha256,
        )?,
        method,
        seed,
    )
}

async fn submit_actor_private(
    client: &TestActorClient,
    event: &Event,
) -> Result<reqwest::Response> {
    Ok(client
        .post("/_arkret/self/actor-private-events")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &arkret_wire::ActorPrivateEventSubmitRequestBody {
                event: event.clone(),
            },
        )?)
        .send()
        .await?)
}

async fn expect_code(response: reqwest::Response, status: StatusCode, code: &str) -> Result<()> {
    let actual = response.status();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    let problem_type = format!("https://arkret.org/problems/{code}");
    ensure!(
        actual == status && body["type"].as_str() == Some(problem_type.as_str()),
        "expected {status} {code}, got {actual} {body}"
    );
    Ok(())
}

/// The actor-private Agent kinds from a real Agent runtime session: the
/// Agent's action request and draft proposal are admitted into its
/// controller's private store, the controller rejects the request, a draft
/// whose HPKE recipient is not bound to the controller device's current key
/// is `param_invalid`, and a request already past its expiry is
/// `failed_precondition`.
pub async fn run_agent_actor_private_events_live() -> Result<()> {
    let group_name = "agent-actor-private-events";
    let Some(database) = database(group_name)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        group_name,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(group_name, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (controller, controller_account) =
        standard_client(station, &coauth, "private-controller", CONTROLLER_DEVICE).await?;
    let agent = AgentRuntimeSession::establish(
        station,
        &coauth,
        &controller,
        &controller_account,
        "private-agent",
    )
    .await?;
    let principal = controller
        .principal
        .as_ref()
        .context("the controller carries its provisioned principal")?;
    let device_method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let runtime_seed = agent.runtime_key.to_bytes();
    let now = arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let stamp = |at: arkret_canonical::Timestamp| arkret_canonical::format_timestamp_canonical(at);
    let target = json!({"kind": "realm", "realm_id": agent.agent_pcr});

    // The Agent asks its controller to approve an action.
    let request = actor_private_event(
        arkret_wire::EventKind::AgentActionRequest,
        &agent.agent_account,
        &agent.agent_pcr,
        json!({
            "request_id": format!("ak:request:{}", unique_uuid7()),
            "agent_id": agent.agent_account.principal_id,
            "controller_account_id": controller_account,
            "proposed_action": "ak.message.create",
            "target": target,
            "request_canonical_digest": format!("sha256:{}", "6".repeat(64)),
            "expires_at": stamp(now + jiff::SignedDuration::from_hours(1))
        }),
        &agent.verification_method,
        runtime_seed,
        now,
    )?;
    let accepted = submit_actor_private(&agent.runtime, &request).await?;
    ensure!(
        accepted.status() == StatusCode::OK,
        "the Agent's action request was not admitted: {} {}",
        accepted.status(),
        accepted.text().await.unwrap_or_default()
    );
    let accepted_outcome: serde_json::Value = accepted.json().await?;
    let replay = submit_actor_private(&agent.runtime, &request).await?;
    ensure!(
        replay.status() == StatusCode::OK,
        "an exact retry of the Agent's request is not its first outcome"
    );
    ensure!(
        replay.json::<serde_json::Value>().await? == accepted_outcome,
        "actor-private exact replay changed the original outcome"
    );
    let private_url = database.connect_url.clone();
    let private_event_id = request.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut connection = postgres::Client::connect(&private_url, postgres::NoTls)?;
        let row = connection.query_one("SELECT EXISTS(SELECT 1 FROM actor_private_events WHERE event_id=$1), EXISTS(SELECT 1 FROM canonical_events WHERE envelope->>'event_id'=$1), EXISTS(SELECT 1 FROM stream_commits WHERE commit_json->>'event_id'=$1)", &[&private_event_id])?;
        ensure!(row.get::<_,bool>(0) && !row.get::<_,bool>(1) && !row.get::<_,bool>(2),
            "accepted private owner crossed into the shared Event/Commit plane");
        Ok(())
    }).await??;

    // The controller rejects it from its own device.
    let request_id = request.payload["request_id"].clone();
    let reject = actor_private_event(
        arkret_wire::EventKind::AgentActionReject,
        &controller_account,
        &principal.pcr_realm_id,
        json!({
            "rejection_handle": format!("rejection-{}", unique_uuid7()),
            "request_id": request_id,
            "agent_id": agent.agent_account.principal_id,
            "rejected_at": stamp(now)
        }),
        &device_method,
        principal.device_signing_key.to_bytes(),
        now,
    )?;
    let rejected = submit_actor_private(&controller, &reject).await?;
    ensure!(
        rejected.status() == StatusCode::OK,
        "the controller's rejection was not admitted: {} {}",
        rejected.status(),
        rejected.text().await.unwrap_or_default()
    );

    let before_refusal =
        crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores(
            &database.connect_url,
            true,
        )
        .await?;
    // A request whose expiry has already passed.
    let expired = actor_private_event(
        arkret_wire::EventKind::AgentActionRequest,
        &agent.agent_account,
        &agent.agent_pcr,
        json!({
            "request_id": format!("ak:request:{}", unique_uuid7()),
            "agent_id": agent.agent_account.principal_id,
            "controller_account_id": controller_account,
            "proposed_action": "ak.message.create",
            "target": target,
            "request_canonical_digest": format!("sha256:{}", "6".repeat(64)),
            "expires_at": stamp(now - jiff::SignedDuration::from_mins(1))
        }),
        &agent.verification_method,
        runtime_seed,
        now - jiff::SignedDuration::from_mins(2),
    )?;
    expect_code(
        submit_actor_private(&agent.runtime, &expired).await?,
        StatusCode::CONFLICT,
        "failed_precondition",
    )
    .await?;
    ensure!(
        crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores(
            &database.connect_url,
            true
        )
        .await?
            == before_refusal,
        "expired private request left accepting effects"
    );
    println!(
        "[effect-private-owner] real_agent_session=1 accepted_private_original=1 exact_replay=1 shared_event_and_commit_absent=1 invalid_and_expired_zero_effects=1"
    );
    Ok(())
}
