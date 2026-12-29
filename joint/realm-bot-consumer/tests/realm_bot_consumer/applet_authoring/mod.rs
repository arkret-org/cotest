//! Real authoring inputs for the shared Applet transaction contract.
//! Mirrors the registered HTTP fixture's signed prerequisites; commits always
//! pass the production closed aggregate, never a synthetic verified flag.

mod applet_widget_inventory_fixture;
pub mod call_capture_fixture;
use coland_storage_postgres::test_fixtures::management_archive_fixture;
pub mod native_read_evidence;
mod realm_actor_mls_fixture;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use arkret_identifiers::{AppletId, Did, EventId, Hash, RealmId};
use arkret_models_applet::applet::*;
use arkret_models_applet::*;
use arkret_models_kernel::events_payloads::capability::{
    CapabilityGrantCreateBody, CapabilityGrantPayload,
};
use arkret_models_kernel::governance::grant_constraint::{
    CapabilitySubject, GrantConstraint, IssuerAuthorityRef,
};
use arkret_signatures::Ed25519PayloadSigner;
use arkret_signatures::http_signature::{
    HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
};
use arkret_wire::{ActorId, Event, EventKind, ScopeRef};
use base64::Engine as _;
use coland_http::config::AppConfig;
use coland_http::service;
use coland_http::state::AppState;
use coland_storage::authority_ports::*;
use coland_storage::contract_tests::{
    AppletFormalCommitFactory, AppletFormalCommitUnit, AppletFormalFinalizer,
};
use coland_storage::{AppletStore as _, PersistenceError, PersistenceResult};
use coland_storage_postgres::{PgAppletStore, PgAuthorityCommitStore, PgPool};
use coland_test_support::AppStateTestExt as _;
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use ed25519_dalek::SigningKey;
use salvo::http::StatusCode;
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use url::Url;

use super::ordinary_realm;
mod delivery_observation;

/// A product consumer supplies its own reply and restart assertions.
#[async_trait::async_trait(?Send)]
pub trait RealmBotConsumer {
    async fn verify(&self, scenario: RealmBotScenario<'_>);
}

/// Native admission and transport material shared with joint consumer suites.
pub struct RealmBotScenario<'a> {
    pub edge: Arc<arkret_bridge_runtime::ArkretEdge>,
    pub devices: &'a arkret_bridge_runtime::managed_device::ManagedDeviceRuntime,
    pub device: &'a arkret_bridge_runtime::managed_device::ManagedDevice,
    pub actor: &'a ActorId,
    pub scope: &'a ScopeRef,
    pub rotate_during_reply: bool,
    fixture: &'a Fixture,
    human_group: &'a mut arkret_mls::ArkretMlsGroup,
}

impl RealmBotScenario<'_> {
    pub fn pool(&self) -> &PgPool {
        &self.fixture.pool
    }

    pub async fn update_human_epoch(&mut self) {
        realm_actor_mls_fixture::human_updates_group(self.fixture, self.scope, self.human_group)
            .await;
    }

    pub async fn verify_reply(
        &mut self,
        event_id: &str,
        expected: &arkret_models_collaboration::events_payloads::message::ContentBlock,
    ) {
        realm_actor_mls_fixture::verify_runtime_message(
            self.fixture,
            self.human_group,
            event_id,
            self.actor,
            expected,
        )
        .await;
    }
}

struct Fixture {
    state: AppState,
    pool: PgPool,
    pcr: PcrGenesisFixture,
    realm: RealmId,
    authority_event_ref: Option<EventId>,
    token: String,
    holder_key: SigningKey,
    introspection_slot: Arc<Mutex<Value>>,
}

impl Fixture {
    fn issue_session(
        state: &AppState,
        pcr: &PcrGenesisFixture,
        device: &arkret_wire::DeviceId,
        authorization: &EventId,
        slot: &Mutex<Value>,
        holder_seed: [u8; 32],
    ) -> (SigningKey, String) {
        let holder_key = SigningKey::from_bytes(&holder_seed);
        let token = arkret_identifiers::SessionGrantSecret::from_bytes(
            Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
        )
        .into_string();
        let jwk =
            arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&holder_key.verifying_key());
        let jkt = arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk).unwrap();
        let session_public_key =
            arkret_models_identity::session_credential::CanonicalSessionPublicJwk::new(
                serde_json::to_string(&json!({
                    "crv":"Ed25519", "kty":"OKP",
                    "x": arkret_canonical::base64url_encode(holder_key.verifying_key().to_bytes()),
                }))
                .unwrap(),
            )
            .expect("canonical public holder JWK");
        assert_eq!(session_public_key.thumbprint_sha256().unwrap(), jkt);
        let grant = arkret_models_kernel::session_grants::SessionGrantValidationMetadata {
            metadata: arkret_models_identity::SessionGrantMetadata {
            principal_control_realm_id: None,
            id: arkret_identifiers::SessionGrantId::new(format!("ak:session_grant:{}",uuid::Uuid::now_v7())).unwrap(),
            issuer_id: state.service_core_id(),
            account_id: pcr.history.account.clone(),
            device_id: Some(device.clone()),
            audience_id: state.service_core_id(),
            scopes: vec![
                arkret_wire::ServiceOperationId::SELF_APPLET_INSTALL_READ_PREVIEW_V1,
                arkret_wire::ServiceOperationId::SELF_AUTHZ_EFFECTIVE_GRANT_READ_RESOLVE_V1,
                arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_INSTALL_V1,
                arkret_wire::ServiceOperationId::SELF_APPLET_REVOKE_READ_PREVIEW_V1,
                arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_REVOKE_V1,
                arkret_wire::ServiceOperationId::SELF_SIGNER_KEYS_READ_RESOLVE_V1,
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                arkret_wire::ServiceOperationId::SELF_SIDECAR_COMMAND_ENSURE_V1,
                arkret_wire::ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
                arkret_wire::ServiceOperationId::SELF_ACTOR_PROFILE_READ_RESOLVE_V1,
                arkret_wire::ServiceOperationId::SELF_IDENTITY_RESOLUTION_AUDIT_READ_LIST_V1,
                arkret_wire::ServiceOperationId::SELF_CONSENT_READ_LIST_V1,
                arkret_wire::ServiceOperationId::SELF_MEDIA_SERVICE_BINDING_READ_RESOLVE_V1,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect::<std::collections::BTreeSet<_>>().into_iter().collect(),
            session_anchor_at: arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1),
            not_before: arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1),
            session_chain_handle: uuid::Uuid::now_v7().to_string(), proof_kind: None,
            expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(30),
            session_public_key,
            cnf_jkt: jkt,
            credential_class:
                arkret_models_identity::session_credential::SessionGrantCredentialClass::Standard,
            holder_binding:
                arkret_models_identity::session_credential::SessionGrantHolderBinding::HumanDevice {
                    device_binding: device.to_string(),
                },
            device_binding: Some(
                arkret_models_identity::session_credential::SessionGrantDeviceBinding {
                    device_id: device.clone(),
                    authorization_event_id: authorization.clone(),
                    device_generation: 1,
                },
            ),
            scope_details: None,
        },
            revoked_at: None, revocation_ref: format!("session-revocation-{}",uuid::Uuid::now_v7()),
        };
        grant
            .validate()
            .expect("actual accepted device StandardGrant metadata");
        let introspection = arkret_models_kernel::session_grants::SessionGrantValidationResponseBody {
            active: true,
            evaluated_at: Some(arkret_canonical::Timestamp::now()),
            status: arkret_models_identity::admin_grant::SessionGrantAdminIntrospectionStatus::Active,
            proof_required: false,
            one_time_use_consumed: false,
            grant: Some(grant),
        };
        let wire = serde_json::to_value(&introspection).unwrap();
        serde_json::from_value::<
            arkret_models_kernel::session_grants::SessionGrantValidationResponseBody,
        >(wire.clone())
        .expect("typed introspection response round-trip")
        .validate()
        .expect("valid serialized introspection metadata");
        *slot.lock().unwrap() = wire;
        (holder_key, token)
    }

    async fn new(pool: PgPool) -> Self {
        Box::pin(Self::new_at(pool, None, None)).await
    }

    async fn new_at(
        pool: PgPool,
        public_base: Option<String>,
        founding_device_seed: Option<[u8; 32]>,
    ) -> Self {
        coland_test_support::native_tls::require_trust_store();
        let slot = Arc::new(Mutex::new(Value::Null));
        let management_authority = Arc::new(Mutex::new(None));
        let origin = spawn_introspection_mock(slot.clone(), management_authority.clone()).await;
        let mut config = AppConfig {
            development_mode: true,
            mls_last_resort_enabled: true,
            rate_limiter: coland_http::ratelimit::RateLimiterConfig::resolve(
                true,
                Default::default(),
            ),
            session_grant_introspection_url: Some(format!(
                "{origin}/_coauth/internal/session-grants/introspect"
            )),
            account_authority_url: Some(origin),
            // The fixture Applet Service is a did:webvh; registration epoch
            // evidence admits no did:web Service.
            did_resolver_allow_methods: vec![
                "webvh".to_owned(),
                "web".to_owned(),
                "key".to_owned(),
                "uuid".to_owned(),
            ],
            ..coland_test_support::app_config()
        };
        if let Some(base) = public_base {
            config.public_base_url = base;
        }
        coland_test_support::introspection::pin_issuer(&mut config);
        config.register_test_internal_authority_channel("applet-http-standard-grant".to_owned());
        let persistence = Arc::new(coland_storage_postgres::PgPersistenceStore::new(
            pool.clone(),
        ));
        let state = coland_test_support::app_state_with_persistence(config, persistence).await;
        let created_at = arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(5),
        );
        let pcr = match founding_device_seed {
            None => PcrGenesisFixture::new(state.service_did()),
            Some(seed) => PcrGenesisFixture::new_with(
                state.service_did(),
                coland_test_support::device_authorization_history::DeviceHistoryFixtureOptions {
                    local_id: format!("applet-independent-{}", uuid::Uuid::now_v7().simple()),
                    founding_device_signing_seed: seed,
                    created_at,
                    founding_not_before: created_at,
                    ..Default::default()
                },
            ),
        };
        Box::pin(
            pcr.admit_into(coland_test_support::AppStateTestExt::test_persistence(&state).as_ref()),
        )
        .await
        .unwrap();
        // PCR admission persists the inception log. Approval also requires a
        // fresh verified document bound to that exact locally admitted head.
        let storage = state.test_persistence();
        let history = storage
            .webvh()
            .list_log_events(pcr.history.did.as_str())
            .await
            .unwrap();
        let entries: Vec<_> = history.iter().map(|row| row.operation.clone()).collect();
        let head = history.last().unwrap();
        let observed = arkret_canonical::Timestamp::now();
        let point = arkret_signatures::webvh::validate_webvh_history_at(
            &pcr.history.did,
            &entries,
            observed,
        )
        .unwrap();
        assert_eq!(head.operation["versionId"], point.version_id);
        assert_eq!(
            head.event_digest,
            arkret_canonical::canonical_sha256(&head.operation).unwrap()
        );
        storage
            .webvh()
            .put_document(coland_storage::WebvhDocumentRecord {
                did: point.did.to_string(),
                did_document: point.document,
                key_log_head: Some(head.event_digest.clone()),
                sequence: head.sequence,
                method_evidence: json!({"version_id":point.version_id}),
                fetched_at: observed,
                expires_at: observed + jiff::SignedDuration::from_mins(5),
                updated_at: observed,
            })
            .await
            .unwrap();
        let record = arkret_signatures::account_status::sign_account_status_record(
            arkret_models_kernel::account_status::UnsignedAccountStatusRecord {
                schema: arkret_wire::SchemaId::ACCOUNT_STATUS_RECORD_V1.into(),
                account_authority_id: state.service_core_id(),
                account_id: pcr.history.account.clone(),
                principal_control_realm_id: pcr.unit.transactions[0]
                    .event
                    .require_realm_id()
                    .expect("Realm fixture"),
                binding_revision: 1,
                status_sequence: 1,
                previous_account_status_record_id: None,
                status: arkret_models_kernel::objects::account_status::AccountStatus::Active,
                reason_code: None,
                reason: None,
                issued_at: arkret_canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                ),
                expires_at: None,
            },
            state
                .service_verification_method("station-signing")
                .unwrap(),
            state.station_signing_key().as_ref(),
        )
        .unwrap();
        *management_authority.lock().unwrap() = Some(ManagementAuthorityFixture {
            record,
            public_key: *state.station_verifying_key().as_bytes(),
        });
        state
            .test_persistence()
            .accounts()
            .put(&coland_storage::AccountRecord {
                pk: coland_storage::AccountPk(0),
                principal_id: pcr.history.account.principal_id.clone(),
                station_id: pcr.history.account.station_id.clone(),
                localpart: String::new(),
                display_name: Some("Applet admin".to_owned()),
                biography: None,
                avatar_blob_ref: None,
                created_at: arkret_canonical::Timestamp::now(),
            })
            .await
            .expect("production account directory prerequisite after accepted PCR");
        let (holder_key, token) = Self::issue_session(
            &state,
            &pcr,
            &pcr.history.founding_device_id,
            &pcr.history.events[1].event_id,
            &slot,
            [88; 32],
        );
        let realm = pcr.unit.transactions[0]
            .event
            .require_realm_id()
            .expect("Realm fixture");
        let mut fixture = Box::new(Self {
            state,
            pool,
            pcr,
            realm,
            authority_event_ref: None,
            token,
            holder_key,
            introspection_slot: slot,
        });
        let profile = fixture.admin_event(EventKind::ActorProfileCreate,ScopeRef::Realm {realm_id:fixture.pcr.unit.transactions[0].event.require_realm_id().expect("Realm fixture")},
            json!({"object":{"principal_id":fixture.pcr.history.account.principal_id,"actor_kind":"user","display_name":"Applet admin"}}));
        let (status, body) = fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!({"event":profile}),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "Human Profile: {body}");
        let realm = fixture.create_realm().await;
        fixture.authority_event_ref = Some(realm.event_id());
        fixture.realm = realm;
        *fixture
    }

    async fn create_realm(&self) -> RealmId {
        let mut unit = Box::new(ordinary_realm::bootstrap_unit_for_account(
            &uuid::Uuid::now_v7().to_string(),
            &self.pcr.history.account,
            &self.state.service_did(),
        ));
        let source = PgAuthorityCommitStore {
            pool: self.pool.clone(),
        };
        let mut previous_commit = None;
        for tx in &mut unit.transactions {
            tx.event = self.sign_admin(tx.event.clone());
            tx.commit.event_ref = tx.event.event_id.clone();
            tx.producer_signer_fact = source
                .prepare_account_device_signer_fact(&tx.event, tx.commit.committed_at)
                .await
                .unwrap()
                .map(Into::into);
            assert!(tx.producer_signer_fact.is_some());
            tx.commit.producer_signer_fact_digest = tx
                .producer_signer_fact
                .as_ref()
                .map(|fact| fact.digest().unwrap());
            tx.commit.previous_commit_ref = previous_commit;
            ordinary_realm::seal_final_commit(&mut tx.commit);
            tx.commit.signature = arkret_signatures::detached_object::sign_detached_object(
                &arkret_canonical::unsigned_value(&tx.commit, &["signature"]).unwrap(),
                arkret_wire::DetachedSignatureContext::StreamCommit,
                self.state
                    .service_verification_method("station-signing")
                    .unwrap(),
                tx.commit.committed_at,
                self.state.station_signing_key().as_ref(),
            )
            .unwrap();
            previous_commit = Some(tx.commit.commit_id.clone());
        }
        for (submission, tx) in unit.submission.events.iter_mut().zip(&unit.transactions) {
            submission.event = tx.event.clone();
        }
        unit.exact_request_body=arkret_canonical::canonical_json_bytes(&arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(unit.submission.clone()).http_body()).unwrap();
        PgAuthorityCommitStore {
            pool: self.pool.clone(),
        }
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
        self.state.hydrate().await.unwrap();
        unit.transactions[0]
            .event
            .require_realm_id()
            .expect("Realm fixture")
    }

    fn sign_admin(&self, mut event: Event) -> Event {
        // Replace the bootstrap fixture's structural proof only after finalizing
        // the complete Event content with the real device signer.
        event.producer_proof = None;
        coland_test_support::signed_event::sign_fixture_event(
            event,
            self.pcr.history.did.as_str(),
            self.pcr.history.founding_device_id.as_str(),
            self.pcr.history.founding_device_signing_seed,
        )
    }

    fn admin_event(&self, kind: EventKind, scope: ScopeRef, payload: Value) -> Event {
        let event = arkret_wire::test_support::raw_event_at(
            kind.as_str(),
            scope,
            self.pcr.history.account.principal_id.clone(),
            self.state.service_core_id(),
            payload,
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
        self.sign_admin(event)
    }

    async fn bridge_admin_grant(
        &self,
        realm: &RealmId,
        actions: &[&str],
        package: &AppletPackage,
        delegate: bool,
    ) -> EventId {
        // All child grants must descend from one exact, current parent. The
        // registered Bridge actions require an explicit administrator grant.
        let mut parent_actions = std::collections::BTreeSet::new();
        for action in actions {
            let issuer_action = arkret_wire::PROFILE_REQUIREMENTS
                .values()
                .flat_map(|profile| {
                    profile
                        .non_event_grant_authority_rules
                        .iter()
                        .chain(profile.event_grant_authority_rules)
                })
                .find(|rule| rule.grantable_action == *action)
                .map_or(*action, |rule| rule.issuer_action);
            parent_actions.insert(issuer_action.to_owned());
        }
        let issuer = ActorId::account(self.pcr.history.account.clone());
        let mut control = GrantConstraint::authority_control(if delegate { 2 } else { 1 }, true);
        if delegate {
            control.allowed_managed_actor_roles =
                vec![arkret_models_kernel::governance::grant_constraint::ManagedActorRole::Bot];
        }
        let mut constraints = vec![control];
        if parent_actions.contains("ak.applet.bridge_error") {
            constraints.push(GrantConstraint::applet_authority(
                package.applet_id.clone(),
                issuer.clone(),
                package.registration_epoch.clone(),
            ));
        }
        let grant = CapabilityGrantCreateBody {
            schema: arkret_wire::SchemaId::CAPABILITY_V1.to_owned(),
            realm_id: Some(realm.clone()),
            issuer_id: issuer.clone(),
            subject: CapabilitySubject::Actor(issuer),
            actions: parent_actions.into_iter().collect(),
            resources: vec![arkret_wire::WireResourceSelector::realm(realm.clone())],
            constraints: constraints.into(),
            issuer_authority_refs: vec![IssuerAuthorityRef::RealmRoot {
                realm_id: realm.clone(),
                authority_event_ref: realm.event_id(),
                authority_generation: 0,
            }],
            issued_at: arkret_canonical::Timestamp::now(),
        };
        let event = self.admin_event(
            EventKind::CapabilityGrant,
            ScopeRef::realm(realm.clone()),
            json!(CapabilityGrantPayload { grant }),
        );
        let id = event.event_id.clone();
        let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event),
        );
        let (status, value) = self
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(request),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "explicit Bridge admin: {value}");
        id
    }

    async fn preview_install(
        &self,
        package: &AppletPackage,
        intent: AppletInstallIntent,
        source: IssuerAuthorityRef,
        registration: Value,
    ) -> (AppletInstallAuthoringRequestBasis, AppletInstallPlan) {
        let (scopes, grants) = intent.project_grants(package, source).unwrap();
        let mut planned = vec![intent.planned_registration(package).unwrap()];
        planned.extend(grants);
        let preview_body = json!(AppletInstallPrepareRequestBody {
            applet_package: package.clone(),
            install_intent: intent.clone(),
        });
        let (status, preview) = self
            .admin_post(
                "/_arkret/self/applets/install/preview",
                arkret_wire::ServiceOperationId::SELF_APPLET_INSTALL_READ_PREVIEW_V1,
                &preview_body,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "install preview: {preview}");
        assert!(preview.get("authoring_request").is_none());
        let plan: AppletInstallPlan = serde_json::from_value(preview["plan"].clone()).unwrap();
        assert_eq!(
            plan.compute_plan_digest().unwrap().as_str(),
            arkret_wire::canonical::canonical_sha256(&plan).unwrap()
        );
        assert_eq!(json!(plan.approved_scopes), json!(scopes));
        assert_eq!(json!(plan.planned_events), json!(planned));
        assert_eq!(plan.package_digest, intent.package_digest);
        assert_eq!(plan.effective_scope, intent.effective_scope);
        // Sign only locally reconstructed originals after matching the preview.
        let registration_event = self.admin_event(
            EventKind::AppletRegistration,
            intent.effective_scope.clone(),
            registration,
        );
        let capability_grant_events = planned
            .into_iter()
            .skip(1)
            .map(|grant| {
                self.admin_event(
                    EventKind::CapabilityGrant,
                    intent.effective_scope.clone(),
                    json!(grant.payload),
                )
            })
            .collect();
        let basis = AppletInstallAuthoringRequestBasis {
            schema: AppletInstallAuthoringRequestBasis::SCHEMA.into(),
            target_station_id: intent.target_station_id,
            install_actor_id: intent.install_actor_id,
            applet_id: intent.applet_id,
            service_id: intent.service_id,
            package_digest: intent.package_digest,
            effective_scope: intent.effective_scope,
            approval_request: intent.approval_request,
            actor_policy: intent.actor_policy,
            e2ee_policy: intent.e2ee_policy,
            widget_policy: intent.widget_policy,
            registration_event,
            capability_grant_events,
        };
        basis.install_intent().unwrap();
        (basis, plan)
    }

    fn admin_post<'a>(
        &'a self,
        path: &'a str,
        operation: &'a str,
        body: &'a Value,
        idempotency: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = (StatusCode, Value)> + Send + 'a>> {
        Box::pin(async move {
            assert!(
                arkret_wire::ServiceOperationId::from_wire(operation)
                    .expect("registered operation")
                    .matches_http_request(
                        "POST",
                        path.split_once('?').map_or(path, |(path, _)| path)
                    )
            );
            let htu = format!(
                "{}{}",
                self.state.config().public_base_url.trim_end_matches('/'),
                path
            );
            let dpop = arkret_signatures::dpop::build_dpop_proof(
                &arkret_signatures::dpop::DpopProofRequest::new("POST", htu)
                    .access_token(self.token.clone()),
                &self.holder_key,
            )
            .unwrap();
            let (bytes, idempotency) = submission_http_parts(operation, body, idempotency);
            let mut request = TestClient::post(format!("http://server{path}"))
                .add_header("authorization", format!("DPoP {}", self.token), true)
                .add_header("dpop", dpop.header_value, true)
                .add_header("content-type", "application/json", true)
                .body(bytes);
            if let Some(key) = idempotency {
                request = request.add_header("Idempotency-Key", key, true);
            }
            let router = service(self.state.clone());
            // Poll the real HTTP admission as its own owned request, as the
            // native server does. JoinSet also cancels it if the caller drops;
            // no fixture/scenario poll frame or borrowed transaction escapes.
            let mut requests = tokio::task::JoinSet::new();
            requests.spawn(async move {
                realm_native_fixture::boxed_step(|| request.send(&router)).await
            });
            let mut response = requests.join_next().await.unwrap().unwrap();
            let status = response.status_code.unwrap();
            (status, response.take_json().await.unwrap())
        })
    }

    async fn admin_post_network(
        &self,
        path: &str,
        operation: &str,
        body: &Value,
        idempotency: &str,
    ) -> (StatusCode, Value) {
        assert!(
            arkret_wire::ServiceOperationId::from_wire(operation)
                .expect("registered operation")
                .matches_http_request("POST", path.split_once('?').map_or(path, |(path, _)| path))
        );
        // Keep the client scenario off the server's authorization call stack.
        let url = format!(
            "{}{}",
            self.state.config().public_base_url.trim_end_matches('/'),
            path
        );
        let dpop = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new("POST", &url)
                .access_token(self.token.clone()),
            &self.holder_key,
        )
        .unwrap();
        let client = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only(
                reqwest::Certificate::from_pem_bundle(
                    &realm_native_fixture::native_tls_material().ca,
                )
                .unwrap(),
            )
            .build()
            .unwrap();
        let (bytes, key) = submission_http_parts(operation, body, Some(idempotency));
        let mut request = client
            .post(url)
            .header("authorization", format!("DPoP {}", self.token))
            .header("dpop", dpop.header_value)
            .header("content-type", "application/json");
        if let Some(key) = key {
            request = request.header("Idempotency-Key", key);
        }
        let response = request.body(bytes).send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap())
    }

    async fn service_post(
        &self,
        package: &AppletPackage,
        path: &str,
        operation: &str,
        body: &Value,
        key: &str,
    ) -> (StatusCode, Value) {
        self.service_post_at(
            package,
            path,
            operation,
            body,
            key,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .await
    }

    async fn service_post_at(
        &self,
        package: &AppletPackage,
        path: &str,
        operation: &str,
        body: &Value,
        key: &str,
        created: i64,
    ) -> (StatusCode, Value) {
        let (bytes, key) = submission_http_parts(operation, body, Some(key));
        self.service_post_bytes(package, path, operation, bytes, key, created)
            .await
    }

    async fn service_post_bytes(
        &self,
        package: &AppletPackage,
        path: &str,
        operation: &str,
        bytes: Vec<u8>,
        key: Option<String>,
        created: i64,
    ) -> (StatusCode, Value) {
        let digest = content_digest_header(&bytes);
        let peer_forward =
            operation == arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1;
        // A Station forwards the original Service-signed slots. Transport and
        // producer have independently authenticated keys and obligations.
        let source_service_id = if peer_forward {
            self.state.service_core_id().to_string()
        } else {
            package.service_id.to_string()
        };
        let transport_method = if peer_forward {
            self.state
                .service_verification_method("station-signing")
                .unwrap()
                .to_string()
        } else {
            package.webhook_signature_policy.key_ref.to_string()
        };
        let transport_key = if peer_forward {
            self.state.station_signing_key().as_ref().clone()
        } else {
            applet_service_signing_key(&package.webhook_signature_policy.key_ref)
        };

        let destination_service_id = self.state.service_id().to_owned();
        let request_url = format!(
            "{}{path}",
            self.state.config().public_base_url.trim_end_matches('/')
        );
        let target = url::Url::parse(&request_url).unwrap();
        let authority = &target[url::Position::BeforeHost..url::Position::AfterPort];
        let mut signed_request = SignedRequestParts {
            method: "POST".to_owned(),
            target_uri: request_url.clone(),
            authority: authority.to_owned(),
            path: path.to_owned(),
            headers: vec![
                ("content-type".to_owned(), "application/json".to_owned()),
                ("content-digest".to_owned(), digest.clone()),
                ("source-service-id".to_owned(), source_service_id.clone()),
                (
                    "destination-service-id".to_owned(),
                    destination_service_id.clone(),
                ),
            ],
            body_digest: Some(digest.clone()),
        };
        let mut covered = vec!["content-digest"];
        if let Some(id) = &key {
            signed_request
                .headers
                .push(("idempotency-key".into(), id.clone()));
            covered.push("idempotency-key");
        }
        let signature = sign_http_message_for_scenario(
            &signed_request,
            HttpSignatureScenario::ServiceToServiceV1,
            &covered,
            "sig1",
            &transport_method,
            created,
            &transport_key,
        )
        .unwrap();
        let mut request = TestClient::post(&request_url)
            .add_header("content-type", "application/json", true)
            .add_header("Content-Digest", digest, true)
            .add_header("Source-Service-ID", source_service_id, true)
            .add_header("Destination-Service-ID", destination_service_id, true)
            .add_header("Signature-Input", signature.signature_input_header, true)
            .add_header("Signature", signature.signature_header, true)
            .body(bytes);
        if let Some(id) = key {
            request = request.add_header("Idempotency-Key", id, true);
        }
        let router = service(self.state.clone());
        let mut requests = tokio::task::JoinSet::new();
        requests
            .spawn(async move { realm_native_fixture::boxed_step(|| request.send(&router)).await });
        let mut response = requests.join_next().await.unwrap().unwrap();
        (
            response.status_code.unwrap(),
            response.take_json().await.unwrap(),
        )
    }
}

// Project a semantic request before computing the content digest and RFC 9421
// signature. A single Event is identified by its EventId, never by a second
// transport key. Preserve deliberately malformed Event fixtures byte-for-byte.
fn submission_http_parts(
    operation: &str,
    body: &Value,
    ordinary_key: Option<&str>,
) -> (Vec<u8>, Option<String>) {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    use arkret_wire::ServiceOperationId;
    match operation {
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
            if body.get("idempotency_key").is_some() =>
        {
            let submission: SelfAuthoritySubmitRequestBody =
                serde_json::from_value(body.clone()).unwrap();
            (
                arkret_canonical::canonical_json_bytes(&submission.http_body()).unwrap(),
                submission
                    .http_idempotency_key()
                    .map(|key| key.as_uuid().to_string()),
            )
        }
        ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1
            if body.get("mls_submission").is_some()
                || body.get("direct_conversation_founding_forward").is_some() =>
        {
            let submission: PeerAuthoritySubmitRequestBody =
                serde_json::from_value(body.clone()).unwrap();
            (
                arkret_canonical::canonical_json_bytes(&submission.http_body()).unwrap(),
                submission
                    .http_idempotency_key()
                    .map(|key| key.as_uuid().to_string()),
            )
        }
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1
        | ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1 => {
            (arkret_canonical::canonical_json_bytes(body).unwrap(), None)
        }
        _ => (
            arkret_canonical::canonical_json_bytes(body).unwrap(),
            ordinary_key.map(str::to_owned),
        ),
    }
}

fn content_digest_header(bytes: &[u8]) -> String {
    let raw = Sha256::digest(bytes);
    format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

fn applet_service_signing_key(verification_method: &str) -> SigningKey {
    if verification_method.ends_with("#applet-native-key")
        || verification_method.ends_with("#applet-service-key")
    {
        return SigningKey::from_bytes(&[42; 32]);
    }
    if verification_method.ends_with("#applet-native-key-new") {
        return SigningKey::from_bytes(&[44; 32]);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"coland:applet-service-key:");
    hasher.update(verification_method.as_bytes());
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

fn signed_applet_package(
    applet_id: &str,
    namespace: &str,
    _target_station_id: &arkret_identifiers::DidCoreId,
    endpoint: Option<&str>,
) -> AppletPackage {
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&[13; 32]).verifying_key().as_bytes(),
    );
    let controller_did = Did::new(format!("did:key:{multibase}")).unwrap();
    let controller_principal_id = arkret_wire::project_did_to_core_id(&controller_did).unwrap();
    // Registration epoch evidence admits only did:webvh / did:key; the Service
    // keeps its own SCID, distinct from every managed actor it provisions.
    let authority = format!("{}.applet.example", safe_did_token(namespace));
    let native = fixture_applet_service_inception(&authority);
    let service_did = Did::new(native.did.clone()).unwrap();
    let service_id = arkret_wire::project_did_to_core_id(&service_did).unwrap();
    let mut package = AppletPackage::new(
        format!("package:{applet_id}"),
        AppletId::new(applet_id.to_owned()).unwrap(),
        service_id.clone(),
        service_did.clone(),
        controller_principal_id.clone(),
        endpoint
            .map(str::to_owned)
            .unwrap_or_else(|| format!("https://{}.applet.example", safe_did_token(namespace))),
        vec!["arkret.portal".to_owned()],
        AppletWireNamespaces {
            handles: vec![AppletNamespaceEntry::exclusive(namespace.to_owned())],
            ..Default::default()
        },
    );
    package.webhook_signature_policy = WebhookSignaturePolicy::http_message_signature(
        arkret_wire::DidUrl::new(format!("{service_did}#applet-service-key")).unwrap(),
        vec![HttpMessageSignatureAlgorithm::Ed25519],
    );
    let service_document = applet_service_id_document(&package);
    let registration_epoch_evidence =
        arkret_models_applet::applet::AppletRegistrationEpochEvidence::from_did_document(
            &service_document,
            service_method_version_evidence(&package),
        )
        .unwrap();
    package.requested_scopes = vec![
        "ak.message.create".to_owned(),
        "ak.applet.join".to_owned(),
        "ak.applet.bot.provision".to_owned(),
        "ak.realm.ghost.create".to_owned(),
    ];

    if namespace.starts_with("call-capture-") {
        package
            .requested_scopes
            .extend(["ak.call.record".to_owned()]);
    }
    package.claimed_profiles = vec![
        "ak.profile.applet_bridge.v1".to_owned(),
        "ak.profile.applet_service.v1".to_owned(),
    ];
    package.endpoint_policy = AppletEndpointPolicy {
        endpoints: [
            "/_arkret/edge/applets/transactions",
            "/_arkret/edge/applets/actors/resolve",
            "/_arkret/edge/applets/realms/{realm_id_or_alias}",
        ]
        .into_iter()
        .map(|path| AppletEndpointEntry {
            method: AppletEndpointMethod::Post,
            path: path.to_owned(),
            authentication_kind: Some(AppletEndpointAuth::WebhookSignature),
            description: None,
            extra: Default::default(),
        })
        .collect(),
        extra: Default::default(),
    };
    package.ghost_policy = AppletGhostPolicy {
        enabled: true,
        accountability_template: Some("bot_actor_and_applet_registry".to_owned()),
        ..Default::default()
    };
    package.receive_events = true;
    package.receive_signals = true;
    package
        .stamp_registration_epoch(&registration_epoch_evidence)
        .unwrap();
    package.stamp_package_digest().unwrap();
    let verification_method = arkret_wire::DidUrl::new(format!("{controller_did}#{multibase}"))
        .expect("fixture verification method is a DID URL");
    let signer = Ed25519PayloadSigner::from_did_key_seed(
        [13u8; 32],
        controller_did,
        verification_method.clone(),
    );
    package.sign(&signer, &verification_method).unwrap();
    package
}

fn applet_service_did(package: &AppletPackage) -> Did {
    let did = Did::new(
        package
            .webhook_signature_policy
            .key_ref
            .as_str()
            .split_once('#')
            .expect("fixture signing method has a fragment")
            .0,
    )
    .expect("fixture signing method names a Service DID");
    assert_eq!(
        arkret_wire::project_did_to_core_id(&did).unwrap(),
        package.service_id
    );
    did
}

fn fixture_applet_service_inception(
    authority: &str,
) -> arkret_signatures::webvh::PreparedInception {
    use rand_chacha::rand_core::SeedableRng as _;
    let endpoint: Url = format!("https://{authority}/").parse().unwrap();
    let mut rng =
        rand_chacha::ChaCha20Rng::from_seed(arkret_canonical::sha256_bytes(authority.as_bytes()));
    arkret_signatures::webvh::prepare_service_inception_with_did_key_seed(
        &mut rng,
        &arkret_signatures::webvh::ServiceInceptionInput {
            principal_endpoint: &endpoint,
            local_id: "service",
            also_known_as: &[],
            version_created_at: "2026-01-01T00:00:00Z".parse().unwrap(),
            did_key_fragment: Some("applet-service-key"),
        },
        &[42; 32],
    )
    .unwrap()
}

fn fixture_applet_service_history(
    package: &AppletPackage,
) -> arkret_models_identity::AuthenticatedServiceResolution {
    let did = applet_service_did(package);
    let authority = did
        .as_str()
        .strip_prefix("did:webvh:")
        .unwrap()
        .split(':')
        .nth(1)
        .unwrap()
        .replace("%3A", ":")
        .replace("%3a", ":");
    let native = fixture_applet_service_inception(&authority);
    assert_eq!(native.did, did.as_str());
    arkret_identity::build_authenticated_webvh_service_resolution(
        package.service_id.clone(),
        "applet_service".to_owned(),
        serde_json::from_value(native.log_entry["state"].clone()).unwrap(),
        vec![native.log_entry.clone()],
        Vec::new(),
        arkret_canonical::Timestamp::now(),
    )
    .unwrap()
}

fn applet_service_id_document(package: &AppletPackage) -> arkret_identity::W3cDidDocument {
    fixture_applet_service_history(package)
        .normalized_did_document
        .to_w3c()
        .unwrap()
}

async fn ingest_applet_service_id_document(state: &AppState, package: &AppletPackage) {
    let now = arkret_canonical::Timestamp::now();
    let source = fixture_applet_service_history(package);
    let document = source.normalized_did_document.to_w3c().unwrap();
    let record = coland_storage::WebvhDocumentRecord {
        did: document.id.to_string(),
        did_document: serde_json::to_value(document).unwrap(),
        key_log_head: Some(
            source
                .method_history_evidence
                .boundary()
                .to_method_history_head
                .clone(),
        ),
        sequence: 1,
        method_evidence: serde_json::to_value(&source.method_history_evidence).unwrap(),
        fetched_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(15),
        updated_at: now,
    };
    state
        .test_persistence()
        .webvh()
        .put_document(record.clone())
        .await
        .unwrap();
    state
        .test_cache_resolved_webvh_record(coland_services::identity::DidDocumentState {
            did: record.did,
            did_document: record.did_document,
            key_log_head: record.key_log_head,
            sequence: record.sequence,
            method_evidence: record.method_evidence,
            fetched_at: record.fetched_at,
            expires_at: record.expires_at,
            updated_at: record.updated_at,
        })
        .unwrap();
}

fn service_method_version_evidence(package: &AppletPackage) -> AppletDidMethodVersionEvidence {
    AppletDidMethodVersionEvidence::versioned(
        "did:webvh",
        Some(
            fixture_applet_service_history(package)
                .method_history_evidence
                .boundary()
                .to_version_id
                .clone(),
        ),
        None,
    )
    .unwrap()
}

fn applet_registration_epoch_evidence(
    package: &AppletPackage,
) -> arkret_models_applet::AppletRegistrationEpochEvidence {
    arkret_models_applet::AppletRegistrationEpochEvidence::from_did_document(
        &applet_service_id_document(package),
        service_method_version_evidence(package),
    )
    .unwrap()
}

fn safe_did_token(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '.' {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

#[derive(Clone)]
struct ManagementAuthorityFixture {
    record: arkret_models_kernel::account_status::AccountStatusRecord,
    public_key: [u8; 32],
}

async fn spawn_introspection_mock(
    slot: Arc<Mutex<Value>>,
    authority: Arc<Mutex<Option<ManagementAuthorityFixture>>>,
) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("introspection mock binds");
    let address = listener.local_addr().expect("introspection mock address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let slot = slot.clone();
            let authority = authority.clone();
            tokio::spawn(async move {
                let request = read_http_request(&mut stream).await;
                let end = request
                    .windows(4)
                    .position(|bytes| bytes == b"\r\n\r\n")
                    .unwrap()
                    + 4;
                let headers = String::from_utf8_lossy(&request[..end]);
                let body = if headers.lines().next()
                    == Some("POST /_arkret/peer/account-status/resolve HTTP/1.1")
                {
                    use arkret_models_kernel::account_lifecycle::{
                        AccountStatusResolveRequestBody, AccountStatusResolveResponseBody,
                    };
                    let query: AccountStatusResolveRequestBody =
                        serde_json::from_slice(&request[end..]).unwrap();
                    query.validate().unwrap();
                    let source = authority
                        .lock()
                        .unwrap()
                        .clone()
                        .expect("explicit signed AA fixture prerequisite");
                    assert_eq!(query.account_id, source.record.account_id);
                    assert_eq!(
                        query.account_authority_id,
                        source.record.account_authority_id
                    );
                    let pairs = headers
                        .lines()
                        .skip(1)
                        .filter_map(|line| line.split_once(':'))
                        .map(|(name, value)| (name.to_ascii_lowercase(), value.trim().to_owned()))
                        .collect::<Vec<_>>();
                    let policy=arkret_signatures::http_signature::SignatureVerificationPolicy::for_scenario(HttpSignatureScenario::ServiceToServiceV1,&["content-digest"]).unwrap();
                    arkret_signatures::http_signature::verify_signed_canonical_json_message(
                        "POST",
                        &format!("http://{address}/_arkret/peer/account-status/resolve"),
                        &address.to_string(),
                        "/_arkret/peer/account-status/resolve",
                        pairs
                            .iter()
                            .map(|(name, value)| (name.as_str(), value.as_str())),
                        false,
                        &request[end..],
                        &ed25519_dalek::VerifyingKey::from_bytes(&source.public_key).unwrap(),
                        &policy,
                        arkret_canonical::Timestamp::now().as_second(),
                    )
                    .unwrap();
                    let answer = AccountStatusResolveResponseBody {
                        account_authority_id: query.account_authority_id.clone(),
                        account_id: query.account_id.clone(),
                        records: if query.from_status_sequence <= source.record.status_sequence {
                            vec![source.record]
                        } else {
                            vec![]
                        },
                        next_status_sequence: None,
                        has_more: false,
                    };
                    answer.validate_for_request(&query).unwrap();
                    arkret_canonical::canonical_json_bytes(&answer).unwrap()
                } else {
                    serde_json::to_vec(&*slot.lock().unwrap()).expect("serialize outcome")
                };
                let headers = if headers
                    .starts_with("POST /_coauth/internal/session-grants/introspect ")
                {
                    coland_test_support::introspection::signed_response_headers(&request, &body)
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    )
                };
                stream.write_all(headers.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            });
        }
    });
    format!("http://{address}")
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut expected = None;
    loop {
        let mut chunk = [0_u8; 2048];
        let read = stream.read(&mut chunk).await.expect("read request");
        assert!(read > 0, "introspection request ended early");
        request.extend_from_slice(&chunk[..read]);
        if expected.is_none()
            && let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n")
        {
            let headers = String::from_utf8_lossy(&request[..index]);
            let length = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|value| value.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            expected = Some(index + 4 + length);
        }
        if expected.is_some_and(|total| request.len() >= total) {
            return request;
        }
    }
}

async fn admin_domain_request(
    fixture: &Fixture,
    event: Event,
) -> coland_storage::EventCommitRequest {
    let producer = event
        .account_device_producer()
        .unwrap()
        .expect("admin Event has a Human Device producer");
    let original = coland_http::test_current_device_evidence(
        &fixture.state,
        &producer.account_id,
        &producer.device_id,
    )
    .await
    .unwrap()
    .expect("current authorization for admin write");
    let store = PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    let stream = event.stream_ref().unwrap();
    let scope_head = store.stream_head(&stream).await.unwrap();
    let template_head = match &scope_head {
        Some(head) => head.clone(),
        // A never-written independent stream has no predecessor. The accepted
        // Realm head supplies only the builder's real current-authority input;
        // it is never represented as this scope's head or historical source.
        None => store
            .stream_head(&arkret_wire::StreamRef::Realm {
                realm_id: event.require_realm_id().expect("Realm fixture"),
            })
            .await
            .unwrap()
            .unwrap(),
    };
    let accepted = store
        .committed_event_by_commit_id(&template_head.commit_id)
        .await
        .unwrap()
        .unwrap();
    let previous = coland_storage::AuthorityCommitTransaction {
        expected_authority: store
            .current_authority(&event.require_realm_id().expect("Realm fixture"))
            .await
            .unwrap()
            .unwrap(),
        event: accepted.event,
        commit: accepted.commit,
        producer_signer_fact: None,
        mls_state: None,
        welcomes: vec![],
        recipient_queue_capacity: 0,
    };
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
        .max(previous.commit.committed_at);
    let mut request = ordinary_realm::request_for_event(&previous, event.clone(), at);
    request.authority_commit.commit.stream_ref = stream;
    request.authority_commit.commit.stream_position = scope_head
        .as_ref()
        .map_or(0, |head| head.stream_position.checked_add(1).unwrap());
    request.authority_commit.commit.previous_commit_ref =
        scope_head.as_ref().map(|head| head.commit_id.clone());
    let mut request = ordinary_realm::source_request(&fixture.pool, request).await;
    request.authority_commit.commit.signature =
        arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::unsigned_value(&request.authority_commit.commit, &["signature"])
                .unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            fixture
                .state
                .service_verification_method("station-signing")
                .unwrap(),
            request.authority_commit.commit.committed_at,
            fixture.state.station_signing_key().as_ref(),
        )
        .unwrap();
    if let Some(fact) = request
        .authority_commit
        .producer_signer_fact
        .as_ref()
        .and_then(|fact| fact.as_account_device())
    {
        let selector = coland_storage::DeviceRevocationGateSelector {
            principal_id: producer.account_id.principal_id,
            station_id: producer.account_id.station_id,
            device_id: producer.device_id.to_string(),
            authorization_ref: fact.key.authorization_ref.clone(),
        };
        assert_eq!(
            original
                .endpoint_liveness_attestation
                .device_authorize_event_id,
            selector.authorization_ref.event_id
        );
        request.self_producer_guard = Some(
            coland_storage::SelfProducerCommitGuard::HumanDeviceEvidence {
                selector,
                evidence: Box::new(original),
            },
        );
    }
    request
}

async fn realm_settings_payload(fixture: &Fixture) -> Value {
    let snapshot = fixture
        .state
        .test_persistence()
        .authority_commits()
        .realm_state_snapshot_material(&fixture.realm)
        .await
        .unwrap()
        .unwrap();
    snapshot
        .current_state_entries
        .into_iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmSettings,
                revision,
                value,
            } => Some(json!({"expected_commit_id":revision.commit_id,"settings":value})),
            _ => None,
        })
        .expect("confirmed Realm settings")
}

async fn accepted_admin_domain_event(fixture: &Fixture, event: Event) {
    use coland_storage::EventCommitUnitOfWork as _;
    let request = admin_domain_request(fixture, event.clone()).await;
    coland_storage_postgres::PgEventCommitUnitOfWork::new(fixture.pool.clone())
        .commit_event(request)
        .await
        .unwrap();
    assert_accepted_event(fixture, &event).await;
}

async fn assert_accepted_event(fixture: &Fixture, event: &Event) {
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .expect("accepted canonical Event and covering Commit");
    assert_eq!(accepted.event.event_id, event.event_id);
    assert_eq!(
        serde_json::to_value(accepted.event).unwrap(),
        serde_json::to_value(event).unwrap()
    );
    assert_eq!(accepted.commit.event_ref, event.event_id);
}

pub struct AppletAuthoringFactory {
    fixture: Fixture,
    packages: tokio::sync::Mutex<BTreeMap<String, AppletPackage>>,
    scopes: tokio::sync::Mutex<BTreeMap<String, ScopeRef>>,
}

impl AppletAuthoringFactory {
    pub async fn new(pool: PgPool) -> Self {
        Self {
            fixture: Box::pin(Fixture::new(pool)).await,
            packages: tokio::sync::Mutex::new(BTreeMap::new()),
            scopes: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) async fn service_document(&self, id: &AppletId) -> arkret_identity::W3cDidDocument {
        let packages = self.packages.lock().await;
        applet_service_id_document(&packages[id.as_str()])
    }

    async fn scope(&self, label: &str) -> ScopeRef {
        let mut scopes = self.scopes.lock().await;
        if let Some(scope) = scopes.get(label) {
            return scope.clone();
        }
        // Independent installations can share an Applet identity across Realms.
        let scope = if label.ends_with(":scope-right") || label.ends_with(":scope-conflict") {
            ScopeRef::realm(realm_native_fixture::boxed_step(|| self.fixture.create_realm()).await)
        } else {
            ScopeRef::Realm {
                realm_id: self.fixture.realm.clone(),
            }
        };
        scopes.insert(label.to_owned(), scope.clone());
        scope
    }

    fn controller_document(package: &AppletPackage) -> arkret_identity::W3cDidDocument {
        let did = Did::new(
            package
                .proof
                .as_ref()
                .unwrap()
                .verification_method
                .as_str()
                .split('#')
                .next()
                .unwrap(),
        )
        .unwrap();
        arkret_identity::DidResolver::resolve_did(&arkret_identity::DidKeyResolver::new(), &did)
            .unwrap()
            .document
    }

    fn callbacks(
        &self,
        guards: &[coland_storage::SelfProducerCommitGuard],
    ) -> (
        coland_storage::AppletCommitAuthor,
        coland_storage::AppletResolutionAttester,
    ) {
        let resolution = guards.first().map(|guard| {
            let coland_storage::SelfProducerCommitGuard::HumanDeviceEvidence { evidence, .. } =
                guard
            else {
                panic!("accepted admin Device evidence required")
            };
            evidence.service_resolution.clone()
        });
        let key = self.fixture.state.station_signing_key();
        let method = self
            .fixture
            .state
            .service_verification_method("station-signing")
            .unwrap();
        let application = coland_services::authority_commit::AuthorityCommitApplication::new(
            coland_services::persistence::PersistenceHandle::from_shared(
                self.fixture.state.test_persistence(),
            ),
            0,
        );
        let signing_key = key.clone();
        let signing_method = method.clone();
        let author: coland_storage::AppletCommitAuthor = Arc::new(
            move |event, authority, head, at, fact, core| {
                let commit = application
                    .sign_event_commit_at_authority_cut(
                        event,
                        authority,
                        head,
                        signing_method.clone(),
                        signing_key.as_ref(),
                        at,
                        fact,
                    )
                    .map_err(|error| PersistenceError::Conflict(error.to_string()))?;
                let evidence = core.map(|core| {
                Ok::<_, PersistenceError>(arkret_models_identity::AccountDeviceSignerEvidence {
                    endpoint_liveness_attestation: arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
                        core.endpoint_bundle_ref.clone(),
                        core.device_authorize_event_id.clone(),
                        core.attested_at,
                        core.expires_at,
                        core.min_chain_cert_expires_at,
                        core.owner_transfer_acceptance_intent_digest.clone(),
                        signing_method.clone(),
                        signing_key.as_ref(),
                    )
                        .map_err(|error| PersistenceError::Conflict(error.to_string()))?,
                    service_resolution: resolution.clone().ok_or_else(|| PersistenceError::Conflict("accepted admin service resolution missing".to_owned()))?,
                })
            }).transpose()?;
                Ok((commit, evidence))
            },
        );
        let attester: coland_storage::AppletResolutionAttester = Arc::new(move |core| {
            arkret_signatures::service_resolution::sign_principal_resolution_projection_attestation(
                core,
                method.clone(),
                key.as_ref(),
            )
            .map_err(|error| PersistenceError::Conflict(error.to_string()))
        });
        (author, attester)
    }

    /// A genuine independently-issued generic parent. Its two exact resources
    /// intentionally cannot identify one finite terminal installation instance.
    pub async fn registration_only_parent(
        &self,
        template: &AppletFormalCommitUnit,
        extra_scope: &ScopeRef,
    ) -> arkret_wire::GrantId {
        use coland_storage::EventCommitUnitOfWork as _;
        let coland_storage::AppletAdmissionRequest::Install(body) = &template.input.request;
        let original = body
            .authoring_request_basis
            .capability_grant_events
            .iter()
            .find(|event| {
                event
                    .payload
                    .get("grant")
                    .and_then(|g| g.get("actions"))
                    .and_then(Value::as_array)
                    .is_some_and(|actions| {
                        actions
                            .iter()
                            .any(|a| a.as_str() == Some("ak.message.create"))
                    })
            })
            .unwrap();
        let mut payload: CapabilityGrantPayload =
            serde_json::from_value(serde_json::to_value(&original.payload).unwrap()).unwrap();
        let realm = original.require_realm_id().expect("Realm event").clone();
        assert_ne!(extra_scope.require_realm_id().unwrap(), &realm);
        let strand = self.fixture.admin_event(EventKind::StrandCreate, ScopeRef::realm(realm.clone()), json!({"object":{
            "schema":"ak.schema.strand.v1","realm_id":realm,"tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Generic grant resource"},"state":"active","created_by":original.actor_id,
            "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }}));
        let mut strand = strand;
        strand.payload.get_mut("object").unwrap()["created_at"] = json!(
            arkret_canonical::format_timestamp_canonical(strand.created_at)
        );
        let strand = self.fixture.sign_admin(strand);
        let strand_id = arkret_wire::StrandId::from_event_id(&strand.event_id);
        realm_native_fixture::boxed_step(|| accepted_admin_domain_event(&self.fixture, strand))
            .await;
        payload.grant.resources = vec![
            arkret_wire::WireResourceSelector::realm(realm.clone()),
            arkret_wire::WireResourceSelector::strand(realm.clone(), strand_id),
        ];
        payload.grant.issued_at = arkret_canonical::Timestamp::now();
        let event = self.fixture.admin_event(
            EventKind::CapabilityGrant,
            ScopeRef::realm(realm),
            serde_json::to_value(payload).unwrap(),
        );
        let id = arkret_wire::GrantId::from_event_id(&event.event_id);
        let request =
            realm_native_fixture::boxed_step(|| admin_domain_request(&self.fixture, event)).await;
        let writer =
            coland_storage_postgres::PgEventCommitUnitOfWork::new(self.fixture.pool.clone());
        let result = realm_native_fixture::boxed_step(|| writer.commit_event(request))
            .await
            .unwrap();
        assert!(result.event_inserted);
        id
    }

    fn input(
        &self,
        request: coland_storage::AppletAdmissionRequest,
        package: &AppletPackage,
        guards: Vec<coland_storage::SelfProducerCommitGuard>,
        identity: Option<Value>,
        installation: Option<Value>,
        plan: Option<AppletInstallPlan>,
    ) -> coland_storage::AppletAuthoringUnitWrite {
        let (actor, request_digest, operation, preview) = match &request {
            coland_storage::AppletAdmissionRequest::Install(body) => (
                body.authoring_request_basis.install_actor_id.clone(),
                Hash::new(arkret_canonical::canonical_sha256(body.as_ref()).unwrap()).unwrap(),
                arkret_wire::ServiceOperationId::SelfAppletCommandInstallV1.endpoint_id(),
                String::new(),
            ),
        };
        let digest = Hash::new(arkret_canonical::canonical_sha256(&request).unwrap()).unwrap();
        let creation_service_resolution = None;
        coland_storage::AppletAuthoringUnitWrite {
            candidate: coland_storage::AppletAuthoringCandidate {
                request,
                package: package.clone(),
                recomputed_install_plan: plan,
                service_did_document: applet_service_id_document(package),
                controller_did_document: Self::controller_document(package),
                station_verification_method: self
                    .fixture
                    .state
                    .service_verification_method("station-signing")
                    .unwrap(),
                station_public_key: *self
                    .fixture
                    .state
                    .station_signing_key()
                    .verifying_key()
                    .as_bytes(),
                admin_actor_id: actor,
                admin_producer_guards: guards,
                request_digest,
                canonical_request_hash: digest,
                prior_managed_refs: vec![],
                prior_service_signer_evidence: None,
                accepted_at: arkret_canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                ),
            },
            creation_service_resolution,
            expected_identity: identity,
            expected_installation: installation,
            preview_subject_key: preview,
            operation: operation.to_owned(),
            idempotency_key: format!("contract-{}", uuid::Uuid::now_v7()),
            operation_approvals: None,
        }
    }
}

fn finalized(
    input: &coland_storage::AppletAuthoringUnitWrite,
    identity: Value,
    expected_identity: Option<Value>,
    record: Value,
    expected_record: Option<Value>,
    response_body: Value,
) -> coland_storage::AppletUnitFinalization {
    let station = arkret_wire::project_did_to_core_id(
        &Did::new(
            input
                .station_verification_method
                .as_str()
                .split('#')
                .next()
                .unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    coland_storage::AppletUnitFinalization {
        applet_record: coland_storage::AppletRecordCommit {
            applet_id: input.package.applet_id.clone(),
            identity: coland_storage::AppletIdentityCommit {
                target_station_id: station,
                expected_record: expected_identity,
                record: identity,
            },
            expected_record,
            record,
        },
        idempotency_record: coland_storage::IdempotencyRecord {
            authenticated_actor: input.admin_actor_id.clone(),
            operation: input.operation.clone(),
            idempotency_key: input.idempotency_key.clone(),
            request_hash: input.canonical_request_hash.to_string(),
            response_status: 200,
            response_body: response_body.clone(),
            created_at: input.accepted_at,
            expires_at: input.accepted_at + jiff::SignedDuration::from_hours((1) * 24),
        },
        response_body,
    }
}

fn accepted_ref(
    refs: &[arkret_wire::CommittedEventRef],
    event: &Event,
) -> PersistenceResult<arkret_wire::CommittedEventRef> {
    let matches = refs
        .iter()
        .filter(|reference| reference.event_id == event.event_id)
        .collect::<Vec<_>>();
    if matches.len() != 1 {
        return Err(PersistenceError::Conflict(
            "actual accepted Event ref missing or repeated".to_owned(),
        ));
    }
    Ok(matches[0].clone())
}

#[async_trait::async_trait]
impl AppletFormalCommitFactory for AppletAuthoringFactory {
    async fn prepare_install(
        &self,
        applet_id: &AppletId,
        scope_label: &str,
    ) -> AppletFormalCommitUnit {
        let scope = self.scope(scope_label).await;
        let realm = scope.require_realm_id().expect("Realm fixture");
        let mut packages = self.packages.lock().await;
        let package = packages
            .entry(applet_id.to_string())
            .or_insert_with(|| {
                let namespace = format!(
                    "{}contract.{}",
                    if scope_label.contains("registered-audit") {
                        "registered-audit-"
                    } else if scope_label.contains("call-capture") {
                        "call-capture-"
                    } else {
                        ""
                    },
                    uuid::Uuid::now_v7().simple()
                );
                signed_applet_package(
                    applet_id.as_str(),
                    &namespace,
                    &self.fixture.state.service_core_id(),
                    None,
                )
            })
            .clone();
        drop(packages);
        ingest_applet_service_id_document(&self.fixture.state, &package).await;
        let evidence = applet_registration_epoch_evidence(&package);
        let (status, current) = self.fixture.admin_post(
            "/_arkret/self/current-state/exact",
            arkret_wire::ServiceOperationId::SELF_CURRENT_STATE_READ_EXACT_V1,
            &json!({"stream_ref":arkret_wire::StreamRef::Realm{realm_id:realm.clone()},"selector":{"kind":"applet_registration","applet_id":package.applet_id,"service_id":package.service_id}}),
            None,
        ).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "registration exact current: {current}"
        );
        let current: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody =
            serde_json::from_value(current).unwrap();
        let expected_commit_id = match current {
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody::Present {
                current_state: arkret_models_applet::exact_current_state::ExactCurrentState::AppletRegistration(row), ..
            } => Some(row.revision.commit_id),
            arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody::NeverWritten { .. } => None,
            _ => panic!("wrong registration current family"),
        };
        let registration = json!(
            package
                .to_registration(&evidence, expected_commit_id.clone())
                .unwrap()
        );
        let mut actions = vec![
            "ak.message.create",
            "ak.applet.join",
            "ak.applet.bot.provision",
            "ak.realm.ghost.create",
        ];
        if package.e2ee_policy.enabled {
            actions.extend(["ak.event.read", "ak.mls.commit", "ak.mls.genesis"]);
        }

        if package
            .requested_scopes
            .iter()
            .any(|action| action == "ak.realm.ghost.resolve")
        {
            actions.push("ak.realm.ghost.resolve");
        }
        if scope_label.contains("call-capture") {
            actions.push("ak.call.record");
        }
        if package
            .requested_scopes
            .iter()
            .any(|action| action == "ak.applet.bridge_error")
        {
            actions.push("ak.applet.bridge_error");
        }
        // Durable capabilities are the canonical set projection of the
        // accepted grants, as in the production install finalizer.
        actions.sort_unstable();
        let business = realm_actor_mls_fixture::business_actions(&package);
        let delegate = business
            .iter()
            .all(|action| package.requested_scopes.iter().any(|s| s == action));
        if delegate {
            actions.extend(business.iter().copied());
            actions.sort_unstable();
            actions.dedup();
        }
        let authority_ref = self
            .fixture
            .bridge_admin_grant(realm, &actions, &package, delegate)
            .await;
        let source = IssuerAuthorityRef::Grant {
            grant_id: arkret_wire::GrantId::from_event_id(&authority_ref),
        };
        let mut grants = actions
            .iter()
            .filter(|action| !delegate || !business.contains(action))
            .map(|action| {
                let mut binding = GrantConstraint::applet_authority(
                    package.applet_id.clone(),
                    ActorId::service(package.service_id.clone()),
                    package.registration_epoch.clone(),
                );
                let namespace =
                    arkret_models_kernel::events_payloads::realm::GhostExternalNamespace {
                        protocol: "fixture".into(),
                        external_instance_id: "bridge-native".into(),
                    };
                match *action {
                    arkret_wire::CapabilityActionId::REALM_GHOST_CREATE => {
                        binding.ghost_external_namespace = Some(namespace)
                    }
                    arkret_wire::CapabilityActionId::REALM_GHOST_RESOLVE => {
                        binding.ghost_lookup_namespaces = Some(vec![namespace])
                    }
                    _ => {}
                }
                InstallCapabilityGrantIntent {
                    actions: vec![(*action).to_owned()],
                    constraints: vec![GrantConstraint::authority_control(0, false), binding].into(),
                }
            })
            .collect::<Vec<_>>();
        if delegate {
            let mut control = GrantConstraint::authority_control(1, true);
            control.allowed_managed_actor_roles =
                vec![arkret_models_kernel::governance::grant_constraint::ManagedActorRole::Bot];
            let mut limits = vec![
                control,
                GrantConstraint::applet_authority(
                    package.applet_id.clone(),
                    ActorId::service(package.service_id.clone()),
                    package.registration_epoch.clone(),
                ),
            ];
            if scope_label == "realm-native-installed-quota" {
                limits.push(serde_json::from_value(json!({"constraint_kind":"quota","constraint_subkind":"rate","effect":"allow","max_operation_count":2,"period_ms":86400000,"constraint_scope":"per_actor"})).unwrap());
            }
            grants.push(InstallCapabilityGrantIntent {
                actions: business.into_iter().map(str::to_owned).collect(),
                constraints: limits.into(),
            });
            grants.sort_by(|a, b| a.actions.cmp(&b.actions));
        }
        let intent: AppletInstallIntent = serde_json::from_value(json!({
            "schema": arkret_wire::SchemaId::APPLET_INSTALL_INTENT_V1,
            "target_station_id": self.fixture.state.service_core_id(),
            "install_actor_id": ActorId::account(self.fixture.pcr.history.account.clone()),
            "applet_id":package.applet_id,"service_id":package.service_id,"package_digest":package.package_digest,
            "expected_commit_id": expected_commit_id, "expected_registration_epoch": package.registration_epoch,
            "issued_at": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now()),
            "authority_ref":authority_ref,"capability_grants":grants,
            "effective_scope":scope,"approval_request":{"approve_actions":actions,
                "ghost_actor_mode":"policy_declared","delegated_native_actors_allowed":false,"e2ee_join_allowed":package.e2ee_policy.enabled,"widget_allowed":false},
            "actor_policy":{"ghost_actor_mode":"policy_declared"},"e2ee_policy":{"mls_join_allowed":package.e2ee_policy.enabled},"widget_policy":{"widget_allowed":false}
        })).unwrap();
        let (basis, plan) = self
            .fixture
            .preview_install(&package, intent, source, registration)
            .await;
        let body = AppletInstallRequestBody {
            applet_package: package.clone(),
            authoring_request_basis: basis,
            plan_digest: plan.compute_plan_digest().unwrap(),
        };
        let mut guards = vec![];
        for event in std::iter::once(&body.authoring_request_basis.registration_event)
            .chain(&body.authoring_request_basis.capability_grant_events)
        {
            guards.push(
                admin_domain_request(&self.fixture, event.clone())
                    .await
                    .self_producer_guard
                    .expect("accepted admin Device evidence"),
            );
        }
        let store = PgAppletStore {
            pool: self.fixture.pool.clone(),
        };
        let identity = store
            .get_identity(applet_id.as_str(), self.fixture.state.service_id())
            .await
            .unwrap();
        let prior = store
            .get(
                applet_id.as_str(),
                package.service_id.as_str(),
                &coland_storage::applet_effective_scope_key(&scope).unwrap(),
            )
            .await
            .unwrap();
        let (author, attester) = self.callbacks(&guards);
        let input = self.input(
            coland_storage::AppletAdmissionRequest::Install(Box::new(body.clone())),
            &package,
            guards,
            identity,
            prior,
            Some(plan),
        );
        let event_ids = std::iter::once(&body.authoring_request_basis.registration_event)
            .chain(&body.authoring_request_basis.capability_grant_events)
            .map(|event| event.event_id.to_string())
            .collect();
        let frozen = input.clone();
        let finalize: AppletFormalFinalizer = Arc::new(
            move |refs, install_handle, expected_identity, expected_record| {
                let registration = &body.authoring_request_basis.registration_event;
                let grants = &body.authoring_request_basis.capability_grant_events;
                for event in std::iter::once(registration).chain(grants) {
                    accepted_ref(refs, event)?;
                }
                let grant_refs = grants
                    .iter()
                    .map(|event| arkret_wire::GrantId::from_event_id(&event.event_id))
                    .collect::<Vec<_>>();
                let outcome = AppletInstallResponseBody {
                    install_handle: install_handle.to_owned(),
                    applet_id: package.applet_id.clone(),
                    service_id: package.service_id.clone(),
                    registration_event_ref: accepted_ref(refs, registration)?.event_id,
                    registration_epoch: package.registration_epoch.clone(),
                    capability_grant_refs: grant_refs.clone(),
                    effective_status: AppletInstallEffectiveStatus::Installed,
                };
                let identity = expected_identity.clone().unwrap_or_else(|| json!({
                "applet_id":package.applet_id,"registry_id":package.controller_principal_id,"target_station_id":body.authoring_request_basis.target_station_id,
                "initial_package":package,"initial_owner_actor_id":registration.actor_id,"initial_effective_scope":body.authoring_request_basis.effective_scope,
                "initial_registration_event":registration,"initial_capability_grant_refs":grant_refs,"globally_fenced_at":null,
            }));
                let produced = std::iter::once(registration)
                    .chain(grants)
                    .collect::<Vec<_>>();
                let steps = produced.iter().enumerate().map(|(index,event)| {
                let mut step=json!({"step_index":index,"target_event_kind":event.kind.as_str(),"canonical_event_body_hash":arkret_canonical::canonical_sha256(event).unwrap(),
                    "status":"accepted","planned_event_ref":event.event_id,"event_ref":event.event_id});
                if event.kind == EventKind::CapabilityGrant {step["grant_binding"]=json!({"applet_id":package.applet_id,
                    "grant_id":arkret_wire::GrantId::from_event_id(&event.event_id),"executed_by":ActorId::service(package.service_id.clone()),"registration_epoch":package.registration_epoch});}
                step
            }).collect::<Vec<_>>();
                let record = json!({
                    "applet_id":package.applet_id,"target_station_id":body.authoring_request_basis.target_station_id,"owner_actor_id":registration.actor_id,
                    "portal_realm_id":body.authoring_request_basis.effective_scope.realm_id(),"effective_scope":body.authoring_request_basis.effective_scope,
                    "capabilities":actions,"package":package,"ghost_actors_allowed":true,"status":"installed","registered_at":arkret_canonical::format_timestamp_canonical(frozen.accepted_at),"revoked_at":null,
                    "idempotency_key":frozen.idempotency_key,"install_body_digest":frozen.canonical_request_hash,"install_handle":outcome.install_handle,"install_response":outcome,
                    "registration_event":registration,"capability_grant_events":grants,
                    "install_execution":{"idempotency_key":frozen.idempotency_key,"body_hash":frozen.canonical_request_hash,"submitted_plan_digest":body.plan_digest,
                        "produced_event_refs":produced.iter().map(|event|&event.event_id).collect::<Vec<_>>(),"steps":steps},
                    "widget_fenced":false,
                });
                Ok(finalized(
                    &frozen,
                    identity,
                    expected_identity,
                    record,
                    expected_record,
                    serde_json::to_value(outcome).unwrap(),
                ))
            },
        );
        AppletFormalCommitUnit {
            input,
            author,
            attester,
            finalize,
            event_ids,
            effective_scope: scope,
        }
    }
}

fn bind_fixture_domains(
    parts: &mut arkret_signatures::http_signature::SignedRequestParts,
    covered: &mut Vec<&'static str>,
    source: &str,
    destination: &str,
) {
    if source != destination {
        for (name, value) in [
            ("source-trust-domain", source),
            ("destination-trust-domain", destination),
        ] {
            parts.headers.push((name.to_owned(), value.to_owned()));
            covered.push(name);
        }
    }
}

/// Exercise Service first admission through the actual signed peer endpoint,
/// with an accepted installation and independently signed business/audit slots.
mod realm_native_fixture {
    include!("applet_configuration_fixture.rs");

    fn fixture_runtime_manager(
        _: &NativeService,
        edge: Arc<arkret_bridge_runtime::ArkretEdge>,
    ) -> Arc<arkret_bridge_runtime::managed_actor_authoring::ManagedActorManagerService> {
        Arc::new(
            arkret_bridge_runtime::managed_actor_authoring::ManagedActorManagerService::new(edge)
                .unwrap(),
        )
    }

    /// Only the creation payload crosses the wire. A test also retains its
    /// signed creation time and the local identifier derived from the Event.
    #[derive(Clone, Debug, serde::Serialize)]
    #[serde(transparent)]
    pub(super) struct BoundBot {
        payload: RealmActorCreatePayload,
        #[serde(skip)]
        pub(super) actor_id: ActorId,
        #[serde(skip)]
        pub(super) issued_at: arkret_canonical::Timestamp,
    }
    impl std::ops::Deref for BoundBot {
        type Target = RealmActorCreatePayload;
        fn deref(&self) -> &Self::Target {
            &self.payload
        }
    }
    impl BoundBot {
        pub(super) fn from_event(event: &Event) -> Self {
            let payload: RealmActorCreatePayload =
                serde_json::from_value(json!(event.payload)).unwrap();
            let actor_id = ActorId::realm(arkret_wire::RealmActorId::from_creation(
                payload.creation_scope.realm_id().unwrap().clone(),
                &event.event_id,
            ));
            Self {
                payload,
                actor_id,
                issued_at: event.created_at,
            }
        }
    }
    fn bind_endpoint(
        mut payload: RealmActorCreatePayload,
        at: arkret_canonical::Timestamp,
        signer: &Ed25519PayloadSigner,
        seed: u8,
    ) -> BoundBot {
        use ed25519_dalek::Signer as _;
        // Recipients are part of the same endorsed Bot. Every proof binds the full endpoint set.
        let seeds: &[u8] = if seed == 79 {
            &[79, 90, 94]
        } else {
            std::slice::from_ref(&seed)
        };
        payload.active_endpoint_keys.clear();
        for seed in seeds {
            let key = SigningKey::from_bytes(&[*seed; 32]);
            let hpke = arkret_crypto::hpke::generate_x25519_keypair().unwrap();
            let mut public = vec![0xec, 0x01];
            public.extend_from_slice(hpke.public_key());
            let device_id =
                arkret_wire::DeviceId::new_v7_at(at.as_millisecond().try_into().unwrap());
            payload
                .active_endpoint_keys
                .push(arkret_models_applet::RealmActorEndpointKey {
                    device_id: device_id.clone(),
                    device_public_key_did: arkret_wire::DidKey::new(format!(
                        "did:key:{}",
                        arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                            key.verifying_key().as_bytes()
                        )
                    ))
                    .unwrap(),
                    hpke_key: arkret_canonical::encode_multibase_base58btc(public),
                    possession_signature: String::new(),
                });
        }
        let scope = ScopeRef::RealmControl {
            realm_id: payload.creation_scope.realm_id().unwrap().clone(),
        };
        let body = payload.clone();
        for (endpoint, seed) in payload.active_endpoint_keys.iter_mut().zip(seeds) {
            let key = SigningKey::from_bytes(&[*seed; 32]);
            let input = arkret_identity::realm_actor_endpoint_possession_input(
                &scope,
                arkret_identity::RealmActorEndpointOperation::Create(&body),
                &endpoint.device_id,
            )
            .unwrap();
            endpoint.possession_signature =
                arkret_canonical::base64url_encode(key.sign(&input).to_bytes());
        }
        let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
            payload,
            arkret_canonical::DigestSuite::Sha256,
            at,
            signer,
        )
        .unwrap();
        BoundBot::from_event(&event)
    }
    fn realm_candidate(
        package: &AppletPackage,
        realm: &RealmId,
        registration: &EventId,
        grant: &arkret_wire::GrantId,
    ) -> (BoundBot, Ed25519PayloadSigner) {
        let signer = Ed25519PayloadSigner::new(
            applet_service_signing_key(&package.webhook_signature_policy.key_ref),
            applet_service_did(package),
            package.webhook_signature_policy.key_ref.clone(),
        );
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let payload = RealmActorCreatePayload {
            schema: RealmActorCreatePayload::SCHEMA.into(),
            applet_id: package.applet_id.clone(),
            service_id: package.service_id.clone(),
            actor_role: arkret_models_applet::RealmActorCreatePayloadActorRole::Bot,
            request_id: arkret_wire::new_prefixed_uuid7("ak:request:")
                .parse()
                .unwrap(),
            creation_scope: ScopeRef::Realm {
                realm_id: realm.clone(),
            },
            registration_ref: registration.clone(),
            creation_authorization_ref: grant.clone(),
            expires_at: at + jiff::SignedDuration::from_mins(5),
            expected_commit_id: None,
            profile: arkret_models_applet::RealmActorProfile {
                display_name: "Bot".into(),
                avatar_blob_ref: None,
                applet_interaction: None,
            },
            active_endpoint_keys: vec![],
        };
        (bind_endpoint(payload, at, &signer, 79), signer)
    }

    include!("realm_actor_transport_fixture.rs");
    include!("project_freshness.rs");
    include!("realm_actor_queue_boundary_fixture.rs");
    include!("realm_actor_runtime_recovery_fixture.rs");
    include!("realm_actor_read_boundary_fixture.rs");
    include!("realm_actor_completion_fixture.rs");
    include!("realm_actor_install_admission_fixture.rs");
    include!("non_event_grant_source_fixture.rs");
    include!("realm_actor_authority_admission_fixture.rs");
    include!("realm_actor_source_tuple_fixture.rs");
    include!("realm_actor_epoch_revoke_fixture.rs");
    include!("managed_signal.rs");
    include!("realm_actor_bridge_epoch_recovery_fixture.rs");
    include!("realm_actor_revoke_boundary_fixture.rs");
    include!("realm_actor_review_fixture.rs");
    include!("native_applet_read_fixture.rs");
    use arkret_canonical::canonical_sha256;
    use arkret_models_identity::*;
    use arkret_signatures::detached_object::sign_detached_object;
    use arkret_wire::{
        CommittedEventRef, DetachedSignatureContext, DidUrl, StreamRef, project_did_to_core_id,
    };

    use super::*;

    /// The native test runner issues one loopback certificate chain and one
    /// client trust store for this process. Every real fixture listener and
    /// explicit client must use that same authority as production DID egress.
    pub(super) struct NativeTlsMaterial {
        chain: Vec<u8>,
        key: Vec<u8>,
        pub(super) ca: Vec<u8>,
    }

    pub(super) fn native_tls_material() -> NativeTlsMaterial {
        let read = |name: &str| {
            let path = std::env::var_os(name).unwrap_or_else(|| {
                panic!("{name} is required; run via cotest/scripts/run-native-rust-tests.py")
            });
            std::fs::read(&path).unwrap_or_else(|error| {
                panic!("unable to read native fixture {name} at {path:?}: {error}")
            })
        };
        let ca = read("COTEST_RUN_SCOPED_CA_PEM");
        assert_eq!(
            read("SSL_CERT_FILE"),
            ca,
            "native fixture and production DID egress must trust the same run-scoped CA"
        );
        NativeTlsMaterial {
            chain: read("COLAND_TLS_CERT_PATH"),
            key: read("COLAND_TLS_KEY_PATH"),
            ca,
        }
    }

    pub(super) fn native_roots() -> Vec<arkret_http_client::TlsCertificate> {
        arkret_http_client::tls_certificates_from_pem(&native_tls_material().ca).unwrap()
    }

    pub(super) fn native_http_client(timeout: std::time::Duration) -> reqwest::Client {
        reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only(
                reqwest::Certificate::from_pem_bundle(&native_tls_material().ca).unwrap(),
            )
            .timeout(timeout)
            .build()
            .unwrap()
    }

    struct ConfigurationResponseFault {
        completed: tokio::sync::oneshot::Sender<Value>,
        release: Option<std::sync::mpsc::Receiver<()>>,
    }

    pub(super) struct NativeService {
        pub(super) package: AppletPackage,
        service_resolution: Arc<Mutex<arkret_models_identity::AuthenticatedServiceResolution>>,
        managed_router: Arc<Mutex<Option<Arc<salvo::Service>>>>,
        configuration_response_fault: Arc<Mutex<Option<ConfigurationResponseFault>>>,
        completion_handler: Arc<Mutex<Option<CompletionHandler>>>,
        transaction_observations: Arc<Mutex<Vec<Value>>>,
        stop: Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }
    type CompletionHandler = Arc<dyn Fn(Vec<u8>) -> (StatusCode, Value) + Send + Sync>;
    impl Drop for NativeService {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }
    impl NativeService {
        pub(super) fn new(applet: &AppletId, station: &arkret_wire::DidCoreId) -> Self {
            use std::io::{Read as _, Write as _};

            use rustls::pki_types::pem::PemObject as _;
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let authority = listener.local_addr().unwrap().to_string();
            let endpoint = format!("https://{authority}/");
            let native = fixture_applet_service_inception(&authority);
            let did = Did::new(native.did.clone()).unwrap();
            let namespace = format!("realm-native-{}", safe_did_token(applet.as_str()));
            let mut package =
                signed_applet_package(applet.as_str(), &namespace, station, Some(&endpoint));
            package.service_id = project_did_to_core_id(&did).unwrap();
            package.webhook_signature_policy.key_ref =
                DidUrl::new(native.did_key_id.clone()).unwrap();

            let method = package.proof.as_ref().unwrap().verification_method.clone();
            let evidence = applet_registration_epoch_evidence(&package);
            package.stamp_registration_epoch(&evidence).unwrap();
            package.stamp_package_digest().unwrap();
            let controller = arkret_identity::verification_method_did(method.as_str()).unwrap();
            let signer =
                Ed25519PayloadSigner::from_did_key_seed([13; 32], controller, method.clone());
            package.sign(&signer, &method).unwrap();
            let material = native_tls_material();
            let tls = Arc::new(
                rustls::ServerConfig::builder_with_provider(Arc::new(
                    rustls::crypto::ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    rustls::pki_types::CertificateDer::pem_slice_iter(&material.chain)
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .expect("native fixture certificate chain PEM"),
                    rustls::pki_types::PrivateKeyDer::from_pem_slice(&material.key)
                        .expect("native fixture private key PEM"),
                )
                .unwrap(),
            );
            let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stopping = stop.clone();
            let managed_router = Arc::new(Mutex::new(None::<Arc<salvo::Service>>));
            let served_router = managed_router.clone();
            let configuration_response_fault =
                Arc::new(Mutex::new(None::<ConfigurationResponseFault>));
            let response_fault = configuration_response_fault.clone();
            let completion_handler = Arc::new(Mutex::new(None::<CompletionHandler>));
            let served_completion = completion_handler.clone();
            let transaction_observations = Arc::new(Mutex::new(Vec::<Value>::new()));
            let received_transactions = transaction_observations.clone();
            let service_resolution = Arc::new(Mutex::new(fixture_applet_service_history(&package)));
            let served_service_resolution = service_resolution.clone();
            let resolution_path =
                arkret_models_identity::canonical_service_resolution_path(&package.service_id);
            let runtime = tokio::runtime::Handle::current();
            let thread = std::thread::spawn(move || {
                let mut connections = Vec::new();
                while !stopping.load(std::sync::atomic::Ordering::Relaxed) {
                    let stream = match listener.accept() {
                        Ok((stream, _)) => stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                            continue;
                        }
                        Err(error) => panic!("native service listener: {error}"),
                    };
                    let tls = tls.clone();
                    let entry = native.log_entry.clone();
                    let served_router = served_router.clone();
                    let response_fault = response_fault.clone();
                    let served_completion = served_completion.clone();
                    let received_transactions = received_transactions.clone();
                    let service_resolution = served_service_resolution.clone();
                    let resolution_path = resolution_path.clone();
                    let runtime = runtime.clone();
                    let endpoint = endpoint.clone();
                    connections.push(std::thread::spawn(move || {
                        stream.set_nonblocking(false).unwrap();
                        stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                        stream.set_write_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
                        let mut stream=rustls::StreamOwned::new(rustls::ServerConnection::new(tls).unwrap(),stream);
                        let mut bytes=Vec::new(); let mut buffer=[0;4096];
                        while !bytes.windows(4).any(|v|v==b"\r\n\r\n") {
                            let count=stream.read(&mut buffer).unwrap_or(0); if count==0{return;} bytes.extend_from_slice(&buffer[..count]);
                        }
                        let header_end=bytes.windows(4).position(|v|v==b"\r\n\r\n").unwrap()+4;
                        let request=String::from_utf8(bytes[..header_end].to_vec()).unwrap();
                        let mut first=request.lines().next().unwrap().split_whitespace();
                        let method=first.next().unwrap();
                        let path=first.next().unwrap();
                        let completion=served_completion.lock().unwrap().clone();
                        if method == "POST" && path == "/_arkret/edge/applets/transactions" && let Some(completion) = completion {
                            let length=request.lines().skip(1).filter_map(|line|line.split_once(':'))
                                .find(|(name,_)|name.eq_ignore_ascii_case("content-length"))
                                .map(|(_,value)|value.trim().parse::<usize>().unwrap()).unwrap();
                            assert!(length<=4_194_304);
                            while bytes.len()<header_end+length {
                                let count=stream.read(&mut buffer).unwrap();assert!(count>0);bytes.extend_from_slice(&buffer[..count]);
                            }
                            bytes.truncate(header_end+length);
                            let (status,body)=completion(bytes);
                            let body=arkret_canonical::canonical_json_bytes(&body).unwrap();
                            let header=format!("HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",status.as_u16(),status.canonical_reason().unwrap_or("Result"),body.len());
                            stream.write_all(header.as_bytes()).unwrap();stream.write_all(&body).unwrap();stream.flush().unwrap();
                            return;
                        }
                        if method == "GET" && path == resolution_path && served_router.lock().unwrap().is_none() {
                            let body = arkret_canonical::canonical_json_bytes(&*service_resolution.lock().unwrap()).unwrap();
                            let header = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&body);
                            let _ = stream.flush();
                            return;
                        }
let router=served_router.lock().unwrap().clone();
if let Some(router)=router.filter(|_|path.starts_with("/_arkret/")){
                            let headers=request.lines().skip(1).filter_map(|line|line.split_once(':'))
                                .map(|(name,value)|(name.to_owned(),value.trim().to_owned())).collect::<Vec<_>>();
                            let length=headers.iter().find(|(name,_)|name.eq_ignore_ascii_case("content-length"))
                                .map(|(_,value)|value.parse::<usize>().unwrap()).unwrap_or(0);
                            assert!(length<=262144);
                            while bytes.len()<header_end+length {
                                let count=stream.read(&mut buffer).unwrap();
                                assert!(count>0);bytes.extend_from_slice(&buffer[..count]);
                            }
                            let url=format!("{}{path}",endpoint.trim_end_matches('/'));
                            let mut forwarded=if method=="POST" {TestClient::post(url)} else {TestClient::get(url)};
                            for (name,value) in headers { forwarded=forwarded.add_header(salvo::http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),value,true); }
                            forwarded=forwarded.body(bytes[header_end..header_end+length].to_vec());
                            let (status,body,content_type)=runtime.block_on(async {
                                let mut response=forwarded.send(router.as_ref()).await;
                                let content_type=response.headers().get(salvo::http::header::CONTENT_TYPE)
                                    .map(|value|value.to_str().unwrap().to_owned()).unwrap_or_else(||"application/json".into());
                                (response.status_code.unwrap_or(StatusCode::OK), response.take_bytes(None).await.unwrap(),content_type)
                            });
                            if path == "/_arkret/edge/applets/transactions" {
                                received_transactions.lock().unwrap().push(super::delivery_observation::received(&bytes[..header_end+length], status.as_u16(), &endpoint));
                            }
                            if path == "/_arkret/edge/applets/configurations/execute" && status.is_success() {
                                let fault = response_fault.lock().unwrap().take();
                                if let Some(fault) = fault {
                                    let _ = fault.completed.send(serde_json::from_slice(&body).unwrap());
                                    match fault.release {
                                        Some(release) => {
                                            if release.recv_timeout(std::time::Duration::from_secs(30)).is_err() { return; }
                                        }
                                        None => return,
                                    }
                                }
                            }
                            let header=format!("HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",status.as_u16(),status.canonical_reason().unwrap_or("Result"),content_type,body.len());
                            let _=stream.write_all(header.as_bytes());let _=stream.write_all(&body);let _=stream.flush();
                            return;
                        }
let entries={
                            let resolution=service_resolution.lock().unwrap();
                            match &resolution.method_history_evidence {
                                ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } => log_entries.clone(),
                                _ => vec![entry],
                            }
                        };
                        let body=if path.ends_with("did.jsonl") {entries.iter().map(|entry|serde_json::to_string(entry).unwrap()+"\n").collect::<String>()}
                            else if path.ends_with("did.json") {entries.last().map(|entry|serde_json::to_string(&entry["state"]).unwrap()).unwrap_or_default()}
                            else {String::new()};
                        let status=if body.is_empty(){"404 Not Found"}else{"200 OK"};
                        let header=format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len());
                        let _=stream.write_all(header.as_bytes()); let _=stream.write_all(body.as_bytes()); let _=stream.flush();
                    }));
                }
                for connection in connections {
                    connection.join().unwrap();
                }
            });
            Self {
                package,
                service_resolution,
                managed_router,
                configuration_response_fault,
                completion_handler,
                transaction_observations,
                stop,
                thread: Some(thread),
            }
        }
    }

    pub(super) async fn managed_device_post(
        fixture: &Fixture,
        metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        method: &DidUrl,
        path: &str,
        operation: arkret_wire::ServiceOperationId,
        body: &Value,
        seed: &[u8; 32],
    ) -> (StatusCode, Value) {
        Box::pin(managed_device_post_with_fault(
            fixture, metadata, method, path, operation, body, seed, None,
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The fixture keeps independent signed originals, accepted references and source-time coordinates explicit."
    )]
    async fn managed_device_post_with_fault(
        fixture: &Fixture,
        metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
        method: &DidUrl,
        path: &str,
        operation: arkret_wire::ServiceOperationId,
        body: &Value,
        seed: &[u8; 32],
        fault: Option<&str>,
    ) -> (StatusCode, Value) {
        assert!(
            operation
                .matches_http_request("POST", path.split_once('?').map_or(path, |(path, _)| path))
        );
        let idempotency = body
            .get("claim_request_token")
            .or_else(|| body.get("idempotency_key"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
        let ordinary_key = (operation.descriptor().idempotency_mechanism
            == Some("idempotency_key"))
        .then_some(idempotency.as_str());
        let (mut bytes, key) = submission_http_parts(operation.as_str(), body, ordinary_key);
        let digest = content_digest_header(&bytes);
        let metadata = metadata.to_header_value().unwrap();
        let request_url = format!(
            "{}{path}",
            fixture.state.config().public_base_url.trim_end_matches('/')
        );
        let target = url::Url::parse(&request_url).unwrap();
        let mut parts = SignedRequestParts {
            method: "POST".into(),
            target_uri: request_url.clone(),
            authority: target[url::Position::BeforeHost..url::Position::AfterPort].into(),
            path: path.into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("content-digest".into(), digest.clone()),
                (
                    "destination-service-id".into(),
                    fixture.state.service_id().into(),
                ),
                ("arkret-managed-device".into(), metadata),
            ],
            body_digest: Some(digest),
        };
        let mut covered = vec!["content-digest"];
        if let Some(id) = key {
            parts.headers.push(("idempotency-key".into(), id));
            covered.push("idempotency-key");
        }
        let signature = sign_http_message_for_scenario(
            &parts,
            HttpSignatureScenario::AppletManagedDeviceV1,
            &covered,
            "sig1",
            method.as_str(),
            arkret_canonical::Timestamp::now().as_second()
                - if fault == Some("expired_signature") {
                    601
                } else {
                    0
                },
            &SigningKey::from_bytes(if fault == Some("wrong_signature") {
                &[81; 32]
            } else {
                seed
            }),
        )
        .unwrap();
        let client = reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only(
                reqwest::Certificate::from_pem_bundle(&native_tls_material().ca).unwrap(),
            )
            .build()
            .unwrap();
        let mut request = client.post(request_url);
        for (name, mut value) in parts.headers {
            if fault == Some("wrong_destination") && name == "destination-service-id" {
                value = "ak:did_core:web:another-station.example".to_owned();
            }
            request = request.header(name, value);
        }
        if fault == Some("changed_body") {
            let mut changed = body.clone();
            changed["unsigned_transport_field"] = json!(true);
            bytes = arkret_canonical::canonical_json_bytes(&changed).unwrap();
        }
        if fault == Some("mixed_credentials") {
            request = request.header("authorization", "Bearer unrelated-session");
        }
        let request = request
            .header("signature-input", signature.signature_input_header)
            .header("signature", signature.signature_header)
            .body(bytes);
        if fault == Some("replay_signature") {
            let first = request
                .try_clone()
                .expect("buffered signed request")
                .send()
                .await
                .unwrap();
            assert_eq!(
                first.status().as_u16(),
                200,
                "fresh Device signature must authenticate"
            );
        }
        let response = request.send().await.unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        (status, response.json().await.unwrap())
    }

    async fn peer_audit_post(
        source: &Fixture,
        destination: &Fixture,
        body: &arkret_models_applet::PeerRealmActorMaterialRequestBody,
        tamper: bool,
    ) -> (StatusCode, Value) {
        let bytes = arkret_canonical::canonical_json_bytes(body).unwrap();
        let digest = content_digest_header(&bytes);
        let path = "/_arkret/peer/realm-actors/material/resolve";
        let request_url = format!(
            "{}{path}",
            destination
                .state
                .config()
                .public_base_url
                .trim_end_matches('/')
        );
        let target = url::Url::parse(&request_url).unwrap();
        let mut parts = SignedRequestParts {
            method: "POST".into(),
            target_uri: request_url.clone(),
            authority: target[url::Position::BeforeHost..url::Position::AfterPort].into(),
            path: path.into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("content-digest".into(), digest.clone()),
                ("source-service-id".into(), source.state.service_id().into()),
                (
                    "destination-service-id".into(),
                    destination.state.service_id().into(),
                ),
            ],
            body_digest: Some(digest),
        };
        let mut covered = vec!["content-digest"];
        bind_fixture_domains(
            &mut parts,
            &mut covered,
            source.state.config().trust_domain.as_str(),
            destination.state.config().trust_domain.as_str(),
        );
        let signature = sign_http_message_for_scenario(
            &parts,
            HttpSignatureScenario::ServiceToServiceV1,
            &covered,
            "sig1",
            source
                .state
                .service_verification_method("station-signing")
                .unwrap()
                .as_str(),
            arkret_canonical::Timestamp::now().as_second(),
            source.state.station_signing_key().as_ref(),
        )
        .unwrap();
        let mut request = TestClient::post(request_url);
        for (name, value) in parts.headers {
            request = request.add_header(
                salvo::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value,
                true,
            );
        }
        let bytes = if tamper {
            let mut changed = body.clone();
            changed.requester_account_id = destination.pcr.history.account.clone();
            arkret_canonical::canonical_json_bytes(&changed).unwrap()
        } else {
            bytes
        };
        let mut response = request
            .add_header("signature-input", signature.signature_input_header, true)
            .add_header("signature", signature.signature_header, true)
            .body(bytes)
            .send(&service(destination.state.clone()))
            .await;
        (
            response.status_code.unwrap(),
            response.take_json().await.unwrap(),
        )
    }

    async fn peer_keys_post(
        source: &Fixture,
        destination: &Fixture,
        body: &arkret_models_crypto::PeerKeysQueryRequestBody,
    ) -> (StatusCode, Value) {
        let bytes = arkret_canonical::canonical_json_bytes(body).unwrap();
        let digest = content_digest_header(&bytes);
        let path = "/_arkret/peer/keys/lookup";
        let request_url = format!(
            "{}{path}",
            destination
                .state
                .config()
                .public_base_url
                .trim_end_matches('/')
        );
        let target = url::Url::parse(&request_url).unwrap();
        let mut parts = SignedRequestParts {
            method: "POST".into(),
            target_uri: request_url.clone(),
            authority: target[url::Position::BeforeHost..url::Position::AfterPort].into(),
            path: path.into(),
            headers: vec![
                ("content-type".into(), "application/json".into()),
                ("content-digest".into(), digest.clone()),
                ("source-service-id".into(), source.state.service_id().into()),
                (
                    "destination-service-id".into(),
                    destination.state.service_id().into(),
                ),
            ],
            body_digest: Some(digest),
        };
        let mut covered = vec!["content-digest"];
        bind_fixture_domains(
            &mut parts,
            &mut covered,
            source.state.config().trust_domain.as_str(),
            destination.state.config().trust_domain.as_str(),
        );
        let signature = sign_http_message_for_scenario(
            &parts,
            HttpSignatureScenario::ServiceToServiceV1,
            &covered,
            "sig1",
            source
                .state
                .service_verification_method("station-signing")
                .unwrap()
                .as_str(),
            arkret_canonical::Timestamp::now().as_second(),
            source.state.station_signing_key().as_ref(),
        )
        .unwrap();
        let mut request = TestClient::post(request_url);
        for (name, value) in parts.headers {
            request = request.add_header(
                salvo::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value,
                true,
            );
        }
        let mut response = request
            .add_header("signature-input", signature.signature_input_header, true)
            .add_header("signature", signature.signature_header, true)
            .body(bytes)
            .send(&service(destination.state.clone()))
            .await;
        (
            response.status_code.unwrap(),
            response.take_json().await.unwrap(),
        )
    }

    async fn private_material(
        fixture: &Fixture,
        candidate: &BoundBot,
        creation: &arkret_wire::StreamCommit,
    ) {
        let requester = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&creation.event_ref)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(requester.commit, *creation);
        assert_eq!(
            BoundBot::from_event(&requester.event).actor_id,
            candidate.actor_id
        );
        arkret_identity::verify_realm_actor_creation_identity(
            &candidate.payload,
            candidate.issued_at,
            creation.committed_at,
        )
        .unwrap();
        assert!(candidate.actor_id.signing_principal_id().is_none());
    }
    pub(super) async fn authorize_obligation_device(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        creation_commit: &arkret_wire::StreamCommit,
        key_seed: u8,
    ) -> arkret_wire::DeviceId {
        boxed_step(|| {
            authorize_device_with_actions(
                fixture,
                candidate,
                creation_commit,
                key_seed,
                &[
                    "ak.applet.join",
                    "ak.event.read",
                    "ak.message.create",
                    "ak.mls.commit",
                    "ak.mls.genesis",
                ],
            )
        })
        .await
    }

    async fn first_device(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        creation_commit: &arkret_wire::StreamCommit,
    ) -> arkret_wire::DeviceId {
        authorize_device(fixture, candidate, creation_commit, 79).await
    }

    async fn authorize_device(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        creation_commit: &arkret_wire::StreamCommit,
        key_seed: u8,
    ) -> arkret_wire::DeviceId {
        Box::pin(authorize_device_with_actions(
            fixture,
            candidate,
            creation_commit,
            key_seed,
            &["ak.applet.join", "ak.message.create"],
        ))
        .await
    }

    async fn authorize_device_with_actions(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        creation_commit: &arkret_wire::StreamCommit,
        key_seed: u8,
        actions: &[&str],
    ) -> arkret_wire::DeviceId {
        let scopes = serde_json::from_value(json!([{
            "effective_scope": candidate.creation_scope,
            "actions": actions,
        }]))
        .unwrap();
        boxed_step(|| {
            authorize_native_device_with_scopes(
                fixture,
                candidate,
                creation_commit,
                key_seed,
                &scopes,
            )
        })
        .await
    }

    pub(super) async fn authorize_native_device_with_scopes(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        creation_commit: &arkret_wire::StreamCommit,
        key_seed: u8,
        scopes: &arkret_models_kernel::events_payloads::device_identity::AppletManagedDeviceScopes,
    ) -> arkret_wire::DeviceId {
        let key = SigningKey::from_bytes(&[key_seed; 32]);
        let did = format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(key.verifying_key().as_bytes())
        );
        let endpoint = candidate
            .active_endpoint_keys
            .iter()
            .find(|endpoint| endpoint.device_public_key_did.as_str() == did)
            .expect("Service-endorsed endpoint");
        let authority = fixture
            .state
            .test_persistence()
            .device_revocations()
            .applet_managed_device_authority(
                &candidate.actor_id,
                &endpoint.device_id,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            authority.authorization_ref.event_id,
            creation_commit.event_ref
        );
        assert_eq!(authority.public_key, key.verifying_key().to_bytes());
        assert!(
            scopes
                .entries()
                .iter()
                .all(|s| s.effective_scope == candidate.creation_scope)
        );
        endpoint.device_id.clone()
    }

    async fn self_join(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
        device: &arkret_wire::DeviceId,
        installation: &Value,
    ) {
        use arkret_models_kernel::authority_commit::{
            SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
        };
        let authority = fixture
            .state
            .test_persistence()
            .device_revocations()
            .applet_managed_device_authority(
                &candidate.actor_id,
                device,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .unwrap()
            .unwrap();
        let grant: Event = serde_json::from_value(
            installation["capability_grant_events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| {
                    event["payload"]["grant"]["actions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|action| action == "ak.applet.join")
                })
                .unwrap()
                .clone(),
        )
        .unwrap();
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let payload =
            arkret_models_kernel::governance::membership_invite::MembershipPayload::join_realm(
                fixture.realm.clone(),
                candidate.actor_id.clone(),
            );
        let intent =
            arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::MemberState>::new(
                candidate.creation_scope.clone(),
                candidate.actor_id.clone(),
                payload,
            )
            .unwrap()
            .with_applet_id(candidate.applet_id.clone())
            .with_authorization_ref(arkret_wire::GrantId::from_event_id(&grant.event_id).into())
            .into_intent(at)
            .unwrap();
        let mut authored = intent
            .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        let signer = Ed25519PayloadSigner::new(
            SigningKey::from_bytes(&[79; 32]),
            authority.native_did.clone(),
            DidUrl::new(format!("{}#{}", authority.native_did, device)).unwrap(),
        );
        arkret_signatures::sign_event(
            &mut authored,
            &signer,
            arkret_signatures::SignEventOptions::new().with_created_at(at),
        )
        .unwrap();
        let event = authored.into_event();
        let request = SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event.clone()),
        );
        let metadata = arkret_models_applet::AppletManagedDeviceMetadata {
            actor_id: candidate.actor_id.clone(),
            device_id: device.clone(),
            authorization_event_id: authority.authorization_ref.event_id,
            applet_id: candidate.applet_id.clone(),
            effective_scope: candidate.creation_scope.clone(),
        };
        let fingerprint =
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
        let (status, response) = managed_device_post(
            fixture,
            &metadata,
            &DidUrl::new(format!("did:key:{fingerprint}#{fingerprint}")).unwrap(),
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
            &json!(request),
            &[79; 32],
        )
        .await;
        assert_eq!(status, StatusCode::OK, "Realm Device self join: {response}");
        let outcome: SelfAuthoritySubmitResponseBody = serde_json::from_value(response).unwrap();
        outcome.validate_for_request(&request).unwrap();
        let accepted = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.event, event);
        boxed_step(|| {
            realm_device_transport_refusals(fixture, candidate, &metadata, &request, &accepted)
        })
        .await;
    }

    async fn durable_completion(
        fixture: &Fixture,
        actor: &ActorId,
    ) -> coland_storage::AppletAuthoringCompletion {
        use diesel_async::RunQueryDsl as _;
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type = diesel::sql_types::Jsonb)]
            value: Value,
        }
        let mut conn = fixture.pool.get().await.unwrap();
        let rows = diesel::sql_query("SELECT to_jsonb(t) AS value FROM applet_authoring_completions t WHERE realm_id=$1 AND actor_id=$2")
            .bind::<diesel::sql_types::Text,_>(fixture.realm.as_str())
            .bind::<diesel::sql_types::Jsonb,_>(json!(actor))
            .load::<Row>(&mut conn).await.unwrap();
        assert_eq!(
            rows.len(),
            1,
            "accepted creation retains one durable completion"
        );
        serde_json::from_value(rows.into_iter().next().unwrap().value).unwrap()
    }

    async fn installation_business_revocation(
        fixture: &Fixture,
        native: &NativeService,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    ) {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        let completion_before = durable_completion(fixture, &candidate.actor_id).await;
        let persistence = fixture.state.test_persistence();
        let grant_source = persistence
            .authority_commits()
            .committed_event(
                &EventId::from_token_bytes(candidate.creation_authorization_ref.token_bytes())
                    .unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let revoke = fixture.admin_event(
            EventKind::CapabilityRevoke,
            candidate.creation_scope.clone(),
            json!({
                "grant_id":candidate.creation_authorization_ref,
                "expected_commit_id":grant_source.commit.commit_id
            }),
        );
        eprintln!("recovery: revoking business grant");
        let authority_path =
            arkret_wire::ServiceOperationId::EdgeAppletAuthorityMaterialReadResolveV1
                .descriptor()
                .http_path
                .replace("{applet_id}", &candidate.applet_id.to_string());
        let authority_request = json!({"effective_scope":candidate.creation_scope,"grant_ids":[candidate.creation_authorization_ref]});
        let (status, active_material) = fixture
            .service_post(
                &native.package,
                &authority_path,
                arkret_wire::ServiceOperationId::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1,
                &authority_request,
                "installation-before-revoke",
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "current installation material: {active_material}"
        );
        assert_eq!(active_material["current_binding"]["status"], "active");
        let revoke_request = SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(revoke),
        );
        let (status, response) = fixture
            .admin_post_network(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(revoke_request),
                "revoke-business-before-recovery",
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "real business grant revocation: {response}"
        );
        let (status, partial_material) = fixture
            .service_post(
                &native.package,
                &authority_path,
                arkret_wire::ServiceOperationId::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1,
                &authority_request,
                "installation-after-revoke",
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "historical material after one grant revoke: {partial_material}"
        );
        assert_eq!(
            partial_material["current_binding"]["status"], "active",
            "other installation grants remain active"
        );
        let scope_key =
            coland_storage::applet_effective_scope_key(&candidate.creation_scope).unwrap();
        let installation = persistence
            .applets()
            .get(
                candidate.applet_id.as_str(),
                candidate.service_id.as_str(),
                &scope_key,
            )
            .await
            .unwrap()
            .unwrap();
        use diesel::sql_types::{Jsonb, Text};
        use diesel_async::RunQueryDsl as _;
        #[derive(diesel::QueryableByName)]
        struct MissingRegistration {
            #[diesel(sql_type = Jsonb)]
            value: Value,
        }
        let mut conn = fixture.pool.get().await.unwrap();
        let missing = diesel::sql_query("DELETE FROM applet_registration_current_states WHERE realm_id=$1 AND applet_id=$2 RETURNING to_jsonb(applet_registration_current_states) AS value")
            .bind::<Text,_>(fixture.realm.as_str())
            .bind::<Text,_>(candidate.applet_id.as_str())
            .get_result::<MissingRegistration>(&mut conn).await.unwrap();
        let (status, unavailable_material) = fixture
            .service_post(
                &native.package,
                &authority_path,
                arkret_wire::ServiceOperationId::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1,
                &authority_request,
                "installation-missing-current-is-not-inactive",
            )
            .await;
        diesel::sql_query("INSERT INTO applet_registration_current_states SELECT * FROM jsonb_populate_record(NULL::applet_registration_current_states,$1)")
            .bind::<Jsonb,_>(missing.value).execute(&mut conn).await.unwrap();
        drop(conn);
        assert_ne!(
            status,
            StatusCode::OK,
            "missing current registration must fail the entire read: {unavailable_material}"
        );
        assert!(unavailable_material.get("current_binding").is_none());
        for original in installation["capability_grant_events"].as_array().unwrap() {
            let original: arkret_wire::Event = serde_json::from_value(original.clone()).unwrap();
            let grant_id = arkret_wire::GrantId::from_event_id(&original.event_id);
            if grant_id == candidate.creation_authorization_ref {
                continue;
            }
            let source = persistence
                .authority_commits()
                .committed_event(&original.event_id)
                .await
                .unwrap()
                .unwrap();
            let revoke = fixture.admin_event(
                EventKind::CapabilityRevoke,
                candidate.creation_scope.clone(),
                json!({
                    "grant_id":grant_id,
                    "expected_commit_id":source.commit.commit_id
                }),
            );
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(revoke),
            );
            let (status, result) = fixture
                .admin_post_network(
                    "/_arkret/self/events",
                    arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                    &json!(request),
                    &format!("revoke-installation-{grant_id}"),
                )
                .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "revoke remaining installation grant: {result}"
            );
        }
        let (status, inactive_material) = fixture
            .service_post(
                &native.package,
                &authority_path,
                arkret_wire::ServiceOperationId::EDGE_APPLET_AUTHORITY_MATERIAL_READ_RESOLVE_V1,
                &authority_request,
                "installation-after-all-grants-revoked",
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "historical source remains readable without business grants: {inactive_material}"
        );
        assert_eq!(
            inactive_material["registration"],
            active_material["registration"]
        );
        assert_eq!(
            inactive_material["grant_events"],
            active_material["grant_events"]
        );
        assert_eq!(
            inactive_material["current_binding"],
            json!({"status":"inactive"})
        );
        let completion = durable_completion(fixture, &candidate.actor_id).await;
        assert_eq!(
            completion.creation_ref, completion_before.creation_ref,
            "revocation preserves the immutable completion even while delivery progresses"
        );
        let historical_delivery = prepare_configuration_completion(fixture, &completion)
            .await
            .unwrap();
        let RealmActorMaterial::Event { event, commit, .. } = &historical_delivery
            .context
            .as_ref()
            .unwrap()
            .material
            .material
        else {
            panic!("expected original creation")
        };
        assert_eq!(event.event_id, completion.creation_ref.event_id);
        assert_eq!(commit.commit_id, completion.creation_ref.commit_id);
    }

    async fn snapshot(fixture: &Fixture, actor: &ActorId) -> Value {
        use diesel::sql_query;
        use diesel::sql_types::{Jsonb, Text};
        use diesel_async::RunQueryDsl as _;
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type=Jsonb)]
            value: Value,
        }
        let mut conn = fixture.pool.get().await.unwrap();
        sql_query("SELECT jsonb_object_agg(selector->>'kind',value) AS value FROM realm_actor_current_states WHERE realm_id=$1 AND actor_id=$2")
            .bind::<Text,_>(fixture.realm.as_str()).bind::<Jsonb,_>(json!(actor)).get_result::<Row>(&mut conn).await.unwrap().value
    }
    async fn current_commit_id(
        fixture: &Fixture,
        actor: &ActorId,
        kind: &str,
    ) -> arkret_wire::StreamCommitId {
        use diesel::sql_query;
        use diesel::sql_types::{Jsonb, Text};
        use diesel_async::RunQueryDsl as _;
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type=Text)]
            value: String,
        }
        let mut conn = fixture.pool.get().await.unwrap();
        let row = sql_query("SELECT current_commit_id AS value FROM realm_actor_current_states WHERE realm_id=$1 AND actor_id=$2 AND selector->>'kind'=$3")
            .bind::<Text,_>(fixture.realm.as_str()).bind::<Jsonb,_>(json!(actor)).bind::<Text,_>(kind).get_result::<Row>(&mut conn).await.unwrap();
        arkret_wire::StreamCommitId::new(row.value).unwrap()
    }

    async fn governance(
        fixture: &Fixture,
        native: &NativeService,
        candidate: &BoundBot,
        creation: &arkret_wire::StreamCommit,
    ) -> arkret_wire::GrantId {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        let admin = ActorId::account(fixture.pcr.history.account.clone());
        let permission = fixture.admin_event(EventKind::CapabilityGrant,
            ScopeRef::Realm { realm_id: fixture.realm.clone() }, json!({"grant":{
                "schema":"ak.schema.capability.v1","realm_id":fixture.realm,"issuer_actor_id":admin,"subject":admin,
                "actions":["ak.realm.actor.manage"],"resources":[{"kind":"realm_actor","actor_id":candidate.actor_id}],"constraints":[],
                "issuer_authority_refs":[{"kind":"realm_root","realm_id":fixture.realm,"authority_event_id":fixture.authority_event_ref,"authority_generation":"0"}],
                "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())}}));
        let grant = arkret_wire::GrantId::from_event_id(&permission.event_id);
        let command = |kind, payload| {
            let mut event = fixture.admin_event(
                kind,
                ScopeRef::RealmControl {
                    realm_id: fixture.realm.clone(),
                },
                payload,
            );
            event.applet_id = Some(candidate.applet_id.clone());
            event.authorization_ref = Some(grant.clone().into());
            fixture.sign_admin(event)
        };
        let pause = command(
            EventKind::RealmActorStatusSet,
            json!({
                "target_actor_id":candidate.actor_id,"gate":"governance","state":"paused",
                "expected_commit_id":creation.commit_id
            }),
        );
        let send = |event: Event| async move {
            fixture
                .admin_post_network(
                    "/_arkret/self/events",
                    arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                    &json!(SelfAuthoritySubmitRequestBody::Event(
                        arkret_wire::EventAdmissionSubmission::new(event)
                    )),
                    "governance-control",
                )
                .await
        };
        let before = snapshot(fixture, &candidate.actor_id).await;
        let (status, _) = send(pause.clone()).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "root label alone must not replace the explicit target grant"
        );
        assert_eq!(before, snapshot(fixture, &candidate.actor_id).await);
        accepted_admin_domain_event(fixture, permission).await;
        let audit_request = RealmActorMaterialRequestBody::Current {
            actor_id: candidate.actor_id.clone(),
            request_nonce: arkret_canonical::base64url_encode(rand::random::<[u8; 32]>()),
            selector: arkret_wire::CurrentSelector::RealmActorState {
                actor_id: candidate.actor_id.clone(),
            },
        };
        let (status, _) = fixture
            .admin_post_network(
                "/_arkret/self/realm-actors/material/resolve",
                arkret_wire::ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
                &json!(audit_request),
                "governance-audit",
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "manage does not imply audit");
        let audit_permission = fixture.admin_event(EventKind::CapabilityGrant,
            ScopeRef::Realm { realm_id: fixture.realm.clone() }, json!({"grant":{
                "schema":"ak.schema.capability.v1","realm_id":fixture.realm,"issuer_actor_id":admin,"subject":admin,
                "actions":["ak.realm.actor.audit"],"resources":[{"kind":"realm_actor","actor_id":candidate.actor_id}],"constraints":[],
                "issuer_authority_refs":[{"kind":"realm_root","realm_id":fixture.realm,"authority_event_id":fixture.authority_event_ref,"authority_generation":"0"}],
                "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())}}));
        accepted_admin_domain_event(fixture, audit_permission.clone()).await;
        let (status, response) = fixture
            .admin_post_network(
                "/_arkret/self/realm-actors/material/resolve",
                arkret_wire::ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
                &json!(audit_request),
                "governance-audit",
            )
            .await;
        assert_eq!(status, StatusCode::OK, "explicit Account audit: {response}");
        let material: RealmActorMaterialResponseBody =
            serde_json::from_value(response.clone()).unwrap();
        material
            .validate_for_request(&audit_request, &admin, arkret_canonical::Timestamp::now())
            .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &material.signature,
            &arkret_canonical::unsigned_value(&material, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::RealmActorMaterial,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: fixture.state.station_verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        let accepted_grant = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&audit_permission.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted_grant.event, audit_permission);
        super::native_read_evidence::capture(
            arkret_wire::ServiceOperationId::SelfRealmActorMaterialReadResolveV1,
            "POST",
            "/_arkret/self/realm-actors/material/resolve",
            Some(json!(audit_request)),
            response,
            json!({"audit_grant":{"event":accepted_grant.event,"commit":accepted_grant.commit},"requester_genesis":super::native_read_evidence::pcr_originals(&fixture.pcr)}),
        );
        let mut foreign = pause.clone();
        foreign.applet_id =
            Some(AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap());
        let foreign = fixture.sign_admin(foreign);
        let before = snapshot(fixture, &candidate.actor_id).await;
        let (status, _) = send(foreign).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "management grant is scoped to the target Applet"
        );
        assert_eq!(before, snapshot(fixture, &candidate.actor_id).await);
        let (status, response) = send(pause.clone()).await;
        assert_eq!(status, StatusCode::OK, "governance pause: {response}");
        let source = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&pause.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            snapshot(fixture, &candidate.actor_id).await["realm_actor_state"]["governance_status"],
            "paused"
        );
        assert!(
            fixture
                .state
                .test_persistence()
                .projection_events()
                .get(pause.event_id.as_str())
                .await
                .unwrap()
                .is_none(),
            "private control must never produce member projections"
        );
        let owner_attempt = command(
            EventKind::RealmActorStatusSet,
            json!({
                "target_actor_id":candidate.actor_id,"gate":"owner","state":"paused",
                "expected_commit_id":creation.commit_id
            }),
        );
        let (status, _) = send(owner_attempt.clone()).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "Account management must not impersonate the owning Service"
        );
        assert!(
            fixture
                .state
                .test_persistence()
                .authority_commits()
                .committed_event(&owner_attempt.event_id)
                .await
                .unwrap()
                .is_none()
        );
        let resume = command(
            EventKind::RealmActorStatusSet,
            json!({
                "target_actor_id":candidate.actor_id,"gate":"governance","state":"active",
                "expected_commit_id":source.commit.commit_id
            }),
        );
        let (status, response) = send(resume).await;
        assert_eq!(status, StatusCode::OK, "governance resume: {response}");
        {
            use diesel::sql_types::{Jsonb, Text};
            use diesel_async::RunQueryDsl;
            #[derive(diesel::QueryableByName)]
            struct Disclosure {
                #[diesel(sql_type = Jsonb)]
                value: Value,
            }
            let mut conn = fixture.pool.get().await.unwrap();
            let facts = diesel::sql_query("SELECT jsonb_build_object('private',EXISTS(SELECT 1 FROM realm_actor_private_signer_facts f JOIN canonical_events e ON e.envelope->>'event_id'=f.event_id WHERE f.realm_id=$1 AND e.envelope#>>'{actor_id,kind}'='account'),'ordinary',EXISTS(SELECT 1 FROM producer_signer_keys k JOIN stream_commits c ON c.commit_id=k.commit_id WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm_control')) AS value")
                .bind::<Text,_>(fixture.realm.as_str()).get_result::<Disclosure>(&mut *conn).await.unwrap();
            assert_eq!(
                facts.value,
                json!({"private":true,"ordinary":false}),
                "Account governance signer facts stay on the private control stream"
            );
        }
        grant
    }

    pub(super) struct NetworkStation(tokio::task::JoinHandle<()>);
    impl Drop for NetworkStation {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    pub(super) async fn network_fixture(pool: PgPool) -> (Fixture, NetworkStation) {
        boxed_step(|| network_fixture_with_optional_seed(pool, None)).await
    }

    pub(super) async fn network_fixture_with_device_seed(
        pool: PgPool,
        seed: [u8; 32],
    ) -> (Fixture, NetworkStation) {
        boxed_step(|| network_fixture_with_optional_seed(pool, Some(seed))).await
    }

    async fn network_fixture_with_optional_seed(
        pool: PgPool,
        seed: Option<[u8; 32]>,
    ) -> (Fixture, NetworkStation) {
        use salvo::conn::rustls::{Keycert, RustlsConfig};
        use salvo::conn::{Acceptor, Listener, TcpListener};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let material = native_tls_material();
        let acceptor = TcpListener::new("127.0.0.1:0")
            .rustls(RustlsConfig::new(
                Keycert::new().cert(material.chain).key(material.key),
            ))
            .bind()
            .await;
        let address = acceptor.holdings()[0]
            .local_addr
            .clone()
            .into_std()
            .unwrap();
        let fixture = Box::pin(Fixture::new_at(
            pool,
            Some(format!("https://{address}")),
            seed,
        ))
        .await;
        let document = fixture
            .state
            .test_persistence()
            .webvh()
            .get_embedded_webvh_document_by_local_id(
                "service",
                &format!(
                    "{}/webvh/service/did.jsonl",
                    fixture.state.config().public_base_url.trim_end_matches('/')
                ),
            )
            .await
            .unwrap();
        assert!(
            document.is_some(),
            "native serving document: {}",
            fixture.state.service_did()
        );
        let mut response = TestClient::get(format!(
            "{}/webvh/service/did.jsonl",
            fixture.state.config().public_base_url.trim_end_matches('/')
        ))
        .send(&service(fixture.state.clone()))
        .await;
        let status = response.status_code;
        assert_eq!(
            status,
            Some(StatusCode::OK),
            "native hosting {}: {:?}",
            fixture.state.service_did(),
            response.take_string().await
        );
        let state = fixture.state.clone();
        let task = tokio::spawn(async move {
            salvo::Server::new(acceptor).serve(service(state)).await;
        });
        let station = NetworkStation(task);
        let did_log = format!(
            "{}/webvh/service/did.jsonl",
            fixture.state.config().public_base_url.trim_end_matches('/')
        );
        let response = native_http_client(std::time::Duration::from_secs(10))
            .get(did_log)
            .send()
            .await
            .expect("native HTTPS Station must be reachable through its run-scoped certificate");
        assert!(
            response.status().is_success(),
            "native HTTPS Station DID log"
        );
        (fixture, station)
    }

    async fn realm_peer_device_lookup(
        governor: &Fixture,
        account_station: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    ) {
        use arkret_models_crypto::{
            PeerKeysQueryPurpose, PeerKeysQueryRequestBody, PeerKeysQueryResponseBody,
            PeerKeysRelationshipBasis, QueryAccountDeviceSelector,
        };
        let request = PeerKeysQueryRequestBody {
            request_id: arkret_wire::RequestId::new_v7_at(
                arkret_canonical::Timestamp::now().as_millisecond() as u64,
            ),
            requester_account_id: None,
            requester_actor_id: Some(candidate.actor_id.clone()),
            purpose: PeerKeysQueryPurpose::MlsGroupAdmission,
            relationship_basis: PeerKeysRelationshipBasis::RealmMembership {
                realm_id: governor.realm.clone(),
            },
            device_key_selectors: vec![QueryAccountDeviceSelector {
                account_id: account_station.pcr.history.account.clone(),
                device_ids: vec![account_station.pcr.history.founding_device_id.clone()],
            }],

            owner_transfer_acceptance: None,
        };
        let (status, value) = peer_keys_post(governor, account_station, &request).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "Realm requester peer device query: {value}"
        );
        let outcome: PeerKeysQueryResponseBody = serde_json::from_value(value).unwrap();
        outcome.validate_for_request(&request).unwrap();
        let row = outcome
            .device_keys
            .iter()
            .find(|entry| entry.account_id == account_station.pcr.history.account)
            .unwrap()
            .device_keys
            .get(&account_station.pcr.history.founding_device_id)
            .unwrap();
        row.validate_attestation_binding(
            &account_station.pcr.history.account,
            &account_station.pcr.history.founding_device_id,
        )
        .unwrap();
        let bundle = outcome
            .endpoint_auth_bundles
            .iter()
            .find(|entry| {
                entry.endpoint_bundle_ref == row.endpoint_liveness_attestation.endpoint_bundle_ref
            })
            .unwrap();
        arkret_signatures::device_projection::verify_and_recover_endpoint_liveness_projection(
            &row.endpoint_liveness_attestation,
            bundle,
            &account_station.pcr.history.account,
            &account_station.state.station_signing_key().verifying_key(),
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
        let mut changed = request.clone();
        changed.purpose = PeerKeysQueryPurpose::CallMedia;
        assert_ne!(
            peer_keys_post(governor, account_station, &changed).await.0,
            StatusCode::OK
        );
        changed = request.clone();
        changed.relationship_basis = PeerKeysRelationshipBasis::Contact {};
        assert_ne!(
            peer_keys_post(governor, account_station, &changed).await.0,
            StatusCode::OK
        );
        changed = request.clone();
        changed.requester_account_id = Some(governor.pcr.history.account.clone());
        assert_ne!(
            peer_keys_post(governor, account_station, &changed).await.0,
            StatusCode::OK
        );
        // A real authenticated Station that does not govern this Realm is refused.
        assert_ne!(
            peer_keys_post(account_station, account_station, &request)
                .await
                .0,
            StatusCode::OK
        );
        changed = request.clone();
        if let Some(ActorId::Realm { realm_actor_id }) = &mut changed.requester_actor_id {
            *realm_actor_id = arkret_wire::RealmActorId::from_creation(
                realm_actor_id.realm_id.clone(),
                &governor.pcr.history.events[0].event_id,
            );
        }
        let (status, value) = peer_keys_post(governor, account_station, &changed).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "nonmember indistinguishable directory outcome: {value}"
        );
        let unavailable: PeerKeysQueryResponseBody = serde_json::from_value(value).unwrap();
        assert!(unavailable.device_keys.is_empty());
        assert!(unavailable.device_generations.is_empty());
        let mut substituted = outcome;
        substituted.requester_actor_id = changed.requester_actor_id;
        assert!(substituted.validate_for_request(&request).is_err());
    }

    async fn join_foreign_project(
        fixture: &Fixture,
        account_station: &Fixture,
    ) -> coland_storage::CurrentRealmAuthority {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        for (reader, destination) in [(account_station, fixture), (fixture, account_station)] {
            let service_id = destination.state.service_core_id();
            let hosted = destination
                .state
                .test_persistence()
                .webvh()
                .get_embedded_webvh_document_by_local_id(
                    "service",
                    &format!(
                        "{}/webvh/service/did.jsonl",
                        destination
                            .state
                            .config()
                            .public_base_url
                            .trim_end_matches('/')
                    ),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                hosted.did,
                destination.state.service_did().as_str(),
                "cached foreign Service must not replace local hosting"
            );
            let carrier = arkret_models_identity::ServiceResolutionCarrier::ResolutionUrl {
                resolution_url: format!(
                    "{}{}",
                    destination
                        .state
                        .config()
                        .public_base_url
                        .trim_end_matches('/'),
                    arkret_models_identity::canonical_service_resolution_path(&service_id)
                ),
            };
            reader
                .state
                .service_route_resolver()
                .unwrap()
                .resolve_carrier(
                    &carrier,
                    &service_id,
                    "station",
                    arkret_canonical::Timestamp::now(),
                )
                .await
                .expect("real peer discovery verifies the supplied endpoint hint");
        }
        assert_ne!(
            account_station.state.service_core_id(),
            fixture.state.service_core_id()
        );
        let scope = ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        };
        let invite = fixture.admin_event(EventKind::InviteCreate, scope.clone(), json!({
            "invitee_account_id":account_station.pcr.history.account,
            "introduction_evidence_digest":format!("sha256:{}", "c".repeat(64)),
            "expires_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now()+jiff::SignedDuration::from_hours(1))
        }));
        accepted_admin_domain_event(fixture, invite.clone()).await;
        let authority = fixture
            .state
            .test_persistence()
            .authority_commits()
            .current_authority(&fixture.realm)
            .await
            .unwrap()
            .unwrap();
        account_station
            .state
            .test_persistence()
            .authority_commits()
            .record_remote_authority(&authority, &account_station.state.service_core_id())
            .await
            .unwrap();
        let accept = account_station.admin_event(EventKind::InviteAccept, scope.clone(), {
            use arkret_models_kernel::governance::membership_invite::{
                InviteAcceptPayload, InviteExpectedState,
            };
            InviteAcceptPayload::directed(
                arkret_wire::InviteId::from_event_id(&invite.event_id),
                InviteExpectedState::Pending,
            )
            .to_value()
            .unwrap()
        });
        let (status, response) = account_station
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(accept)
                )),
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "foreign Account joins through its real Station: {response}"
        );
        authority
    }

    async fn cross_station_audit(
        fixture: &Fixture,
        candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    ) {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let (account_station, _server) = network_fixture(database.pool()).await;
        let authority = join_foreign_project(fixture, &account_station).await;
        let requester = ActorId::account(account_station.pcr.history.account.clone());
        let scope = ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        };
        {
            use diesel::sql_types::{Jsonb, Text};
            use diesel_async::RunQueryDsl;
            #[derive(diesel::QueryableByName)]
            struct Disclosure {
                #[diesel(sql_type = Jsonb)]
                value: Value,
            }
            let mut conn = account_station.pool.get().await.unwrap();
            let disclosed = diesel::sql_query("SELECT jsonb_build_object('registration',EXISTS(SELECT 1 FROM replica_authorization_rows WHERE realm_id=$1 AND selector->>'kind'='applet_registration'),'private',EXISTS(SELECT 1 FROM replica_authorization_rows WHERE realm_id=$1 AND (source_stream_ref->>'kind'='realm_control' OR selector->>'kind' LIKE 'realm_actor_%'))) AS value")
                .bind::<Text,_>(fixture.realm.as_str()).get_result::<Disclosure>(&mut *conn).await.unwrap();
            assert_eq!(
                disclosed.value,
                json!({"registration":true,"private":false})
            );
        }
        boxed_step(|| realm_peer_device_lookup(fixture, &account_station, candidate)).await;
        let request = || -> RealmActorMaterialRequestBody {
            RealmActorMaterialRequestBody::Current {
                actor_id: candidate.actor_id.clone(),
                request_nonce: arkret_canonical::base64url_encode(rand::random::<[u8; 32]>()),
                selector: arkret_wire::CurrentSelector::RealmActorState {
                    actor_id: candidate.actor_id.clone(),
                },
            }
        };
        let (status, _) = account_station
            .admin_post(
                "/_arkret/self/realm-actors/material/resolve",
                arkret_wire::ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
                &json!(request()),
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "membership does not grant private audit"
        );
        let grant = fixture.admin_event(EventKind::CapabilityGrant, scope.clone(), json!({"grant":{
            "schema":"ak.schema.capability.v1","realm_id":fixture.realm,
            "issuer_actor_id":ActorId::account(fixture.pcr.history.account.clone()),"subject":requester,
            "actions":["ak.realm.actor.audit"],"resources":[{"kind":"realm_actor","actor_id":candidate.actor_id}],"constraints":[],
            "issuer_authority_refs":[{"kind":"realm_root","realm_id":fixture.realm,"authority_event_id":fixture.authority_event_ref,"authority_generation":"0"}],
            "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())}}));
        let grant_id = arkret_wire::GrantId::from_event_id(&grant.event_id);
        let (status, response) = fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(grant.clone())
                )),
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "audit grant through real fanout admission: {response}"
        );
        let peer = || arkret_models_applet::PeerRealmActorMaterialRequestBody {
            requester_account_id: account_station.pcr.history.account.clone(),
            request: request(),
        };
        let valid_peer = peer();
        let (status, response) =
            boxed_step(|| peer_audit_post(&account_station, fixture, &valid_peer, false)).await;
        assert_eq!(status, StatusCode::OK, "real signed peer audit: {response}");
        let peer_material: RealmActorMaterialResponseBody =
            serde_json::from_value(response.clone()).unwrap();
        peer_material
            .validate_for_request(
                &valid_peer.request,
                &requester,
                arkret_canonical::Timestamp::now(),
            )
            .unwrap();
        arkret_signatures::detached_object::verify_detached_object_signature(
            &peer_material.signature,
            &arkret_canonical::unsigned_value(&peer_material, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::RealmActorMaterial,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: fixture.state.station_verifying_key().to_bytes().to_vec(),
            },
        )
        .unwrap();
        let accepted_grant = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&grant.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted_grant.event, grant);
        super::native_read_evidence::capture(
            arkret_wire::ServiceOperationId::PeerRealmActorMaterialReadResolveV1,
            "POST",
            "/_arkret/peer/realm-actors/material/resolve",
            Some(json!(valid_peer)),
            response,
            json!({"audit_grant":{"event":accepted_grant.event,"commit":accepted_grant.commit},"requester_genesis":super::native_read_evidence::pcr_originals(&account_station.pcr)}),
        );
        let mut wrong_source = peer();
        wrong_source.requester_account_id.station_id = fixture.state.service_core_id();
        let (status, _) =
            boxed_step(|| peer_audit_post(&account_station, fixture, &wrong_source, false)).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a Station cannot assert another Station's Account"
        );
        let tampered_peer = peer();
        let (status, _) =
            boxed_step(|| peer_audit_post(&account_station, fixture, &tampered_peer, true)).await;
        assert_ne!(
            status,
            StatusCode::OK,
            "modified peer body must fail transport authentication"
        );
        let request = request();
        let (status, response) = account_station
            .admin_post(
                "/_arkret/self/realm-actors/material/resolve",
                arkret_wire::ServiceOperationId::SELF_REALM_ACTOR_MATERIAL_READ_RESOLVE_V1,
                &json!(request),
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "real two-Station private audit: {response}"
        );
        let material: RealmActorMaterialResponseBody = serde_json::from_value(response).unwrap();
        material
            .validate_for_request(&request, &requester, arkret_canonical::Timestamp::now())
            .unwrap();
        assert_eq!(material.governance_generation, authority.generation);
        assert_eq!(material.authority_ref, authority.authority_ref);
        let mut wrong_account = account_station.pcr.history.account.clone();
        wrong_account.station_id = fixture.state.service_core_id();
        let wrong = ActorId::account(wrong_account);
        assert!(
            material
                .validate_for_request(&request, &wrong, arkret_canonical::Timestamp::now())
                .is_err()
        );
        let source = PgAuthorityCommitStore {
            pool: account_station.pool.clone(),
        };
        let authorization = &account_station.pcr.history.commits[1];
        let authorization_ref = CommittedEventRef {
            event_id: authorization.event_ref.clone(),
            commit_id: authorization.commit_id.clone(),
            stream_ref: authorization.stream_ref.clone(),
            stream_position: authorization.stream_position,
        };
        let input = coland_storage::AccountContentDeliveryInput {
            realm_actor_material: Some(Box::new((
                arkret_models_applet::AccountRealmMaterialRequest::Actor(request.clone()),
                arkret_models_applet::AccountRealmMaterialResponseBody::Actor(material.clone()),
                authority.clone(),
            ))),
            watch_delivery_device: Some(coland_storage::DeviceRevocationGateSelector {
                principal_id: account_station.pcr.history.account.principal_id.clone(),
                station_id: account_station.pcr.history.account.station_id.clone(),
                device_id: account_station.pcr.history.founding_device_id.to_string(),
                authorization_ref,
            }),
            credential_expires_at: Some(
                arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(1),
            ),
            ..Default::default()
        };
        let local = account_station.state.service_core_id();
        let account = &account_station.pcr.history.account;
        let guard = source
            .acquire_committed_content_delivery(account, &local, &input)
            .await
            .unwrap()
            .unwrap();
        assert!(guard.permits_handoff());
        guard.finish().await.unwrap();
        for fault in ["nonce", "audience", "authority", "device", "expired"] {
            let mut rejected = input.clone();
            let (_, response, authority) = rejected.realm_actor_material.as_deref_mut().unwrap();
            let arkret_models_applet::AccountRealmMaterialResponseBody::Actor(response) = response
            else {
                unreachable!()
            };
            match fault {
                "nonce" => response.request_nonce = "Z".repeat(22),
                "audience" => response.requester_actor_id = wrong.clone(),
                "authority" => authority.generation += 1,
                "device" => {
                    rejected
                        .watch_delivery_device
                        .as_mut()
                        .unwrap()
                        .authorization_ref
                        .commit_id = arkret_wire::StreamCommitId::from_digest([91; 32])
                }
                "expired" => {
                    rejected.credential_expires_at = Some(
                        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1),
                    )
                }
                _ => unreachable!(),
            }
            assert!(
                source
                    .acquire_committed_content_delivery(account, &local, &rejected)
                    .await
                    .is_err(),
                "{fault}"
            );
        }
        let original = fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&grant.event_id)
            .await
            .unwrap()
            .unwrap();
        let revoke = fixture.admin_event(
            EventKind::CapabilityRevoke,
            scope,
            json!({
                "grant_id":grant_id,"expected_commit_id":original.commit.commit_id
            }),
        );
        let (status, response) = fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(SelfAuthoritySubmitRequestBody::Event(
                    arkret_wire::EventAdmissionSubmission::new(revoke)
                )),
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "real audit revocation: {response}");
        {
            use diesel::sql_types::{Jsonb, Text};
            use diesel_async::RunQueryDsl;
            #[derive(diesel::QueryableByName)]
            struct Current {
                #[diesel(sql_type=Jsonb)]
                value: Value,
            }
            let mut governor = fixture.pool.get().await.unwrap();
            let current = diesel::sql_query("SELECT jsonb_build_object('selector',jsonb_build_object('kind','capability_grant','grant_id',grant_id),'revision',jsonb_build_object('commit_id',current_commit_id,'stream_position',current_stream_position),'value',value) AS value FROM capability_grant_current_states WHERE realm_id=$1 AND grant_id=$2")
                .bind::<Text,_>(fixture.realm.as_str()).bind::<Text,_>(grant_id.as_str()).get_result::<Current>(&mut *governor).await.unwrap();
            let arkret_wire::CurrentState::Value {
                selector,
                revision,
                value,
            } = serde_json::from_value(current.value).unwrap();
            let source_stream_ref = arkret_wire::StreamRef::Realm {
                realm_id: fixture.realm.clone(),
            };
            assert_eq!(value["status"], "revoked");
            // Inject the actual accepted governor row at the verified replica
            // storage boundary; this assertion tests final delivery, not transport.
            let mut conn = account_station.pool.get().await.unwrap();
            diesel::sql_query("INSERT INTO replica_authorization_rows(realm_id,selector,source_stream_ref,current_commit_id,current_stream_position,value,updated_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp()) ON CONFLICT(realm_id,selector) DO UPDATE SET source_stream_ref=EXCLUDED.source_stream_ref,current_commit_id=EXCLUDED.current_commit_id,current_stream_position=EXCLUDED.current_stream_position,value=EXCLUDED.value,updated_at=EXCLUDED.updated_at")
                .bind::<Text,_>(fixture.realm.as_str()).bind::<Jsonb,_>(json!(selector)).bind::<Jsonb,_>(json!(source_stream_ref))
                .bind::<Text,_>(revision.commit_id.as_str()).bind::<diesel::sql_types::BigInt,_>(i64::try_from(revision.stream_position).unwrap()).bind::<Jsonb,_>(value)
                .execute(&mut *conn).await.unwrap();
        }
        let refused = source
            .acquire_committed_content_delivery(account, &local, &input)
            .await;
        assert!(
            matches!(refused, Err(error) if error.to_string().contains("withdrawal observed")),
            "replica withdrawal must fence the earlier response"
        );
        // Inject a subsequently verified tenure at the production storage port.
        // This checks final delivery fencing, not the handoff verifier itself.
        let mut next = authority.clone();
        let handoff = arkret_wire::RealmAuthorityHandoffId::from_digest([92; 32]);
        next.generation += 1;
        next.authority_ref = arkret_wire::StreamCommitAuthorityRef::Handoff(handoff.clone());
        next.last_handoff_ref = Some(handoff);
        source.record_remote_authority(&next, &local).await.unwrap();
        let refused = source
            .acquire_committed_content_delivery(account, &local, &input)
            .await;
        assert!(
            matches!(refused, Err(error) if error.to_string().contains("authority changed")),
            "an observed new tenure fences an otherwise unchanged signed response"
        );
    }

    async fn blob_upload_guard(
        fixture: &Fixture,
        package: &AppletPackage,
        device: &arkret_bridge_runtime::managed_device::ManagedDevice,
        expires_at: arkret_canonical::Timestamp,
    ) -> Box<dyn coland_storage::AccountContentDeliveryGuard> {
        let persistence = fixture.state.test_persistence();
        let authority = persistence
            .device_revocations()
            .applet_managed_device_authority(
                &device.actor_id,
                &device.device_id,
                arkret_canonical::Timestamp::now(),
            )
            .await
            .unwrap()
            .unwrap();
        let input = coland_storage::AccountContentDeliveryInput {
            realms: vec![fixture.realm.clone()],
            native_blob_upload: Some(fixture.realm.clone()),
            credential_expires_at: Some(expires_at),
            applet_endpoint: Some(coland_storage::AppletManagedDeviceScopeGuard {
                authority,
                effective_scope: device.effective_scope().clone(),
                service_did_document: applet_service_id_document(package),
            }),
            ..Default::default()
        };
        persistence
            .authority_commits()
            .acquire_realm_actor_content_delivery(
                &device.actor_id,
                &fixture.state.service_core_id(),
                &input,
            )
            .await
            .unwrap()
            .unwrap()
    }

    async fn commit_install_http(
        fixture: &Fixture,
        install: &AppletFormalCommitUnit,
    ) -> AppletInstallResponseBody {
        let body = serde_json::to_value(&install.input.request).unwrap();
        let (status, outcome) = boxed_step(|| {
            fixture.admin_post(
                "/_arkret/self/applets/install",
                arkret_wire::ServiceOperationId::SELF_APPLET_COMMAND_INSTALL_V1,
                &body,
                Some(&install.input.idempotency_key),
            )
        })
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "actual scope installation: {outcome}"
        );
        serde_json::from_value(outcome).unwrap()
    }
    async fn independent_management_archive(
        fixture: &Fixture,
        manifest: &arkret_models_kernel::authority_commit::PrivateHandoffManifest,
        bytes: &[u8],
        archive: &Value,
    ) {
        use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
        #[derive(diesel::QueryableByName)]
        struct Count {
            #[diesel(sql_type=diesel::sql_types::BigInt)]
            count: i64,
        }
        let target = coland_storage_postgres::test_database::TestDatabase::lease().await;
        let target_pool = target.pool();
        boxed_step(|| {
            management_archive_fixture::seed_ordinary(
                &fixture.pool,
                &target_pool,
                archive["tables"].as_object().unwrap(),
            )
        })
        .await;
        let target_store = PgAuthorityCommitStore {
            pool: target_pool.clone(),
        };
        let mut conn = target_pool.get().await.unwrap();
        conn.batch_execute("CREATE FUNCTION test_private_archive_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private archive write failure'; END $$; CREATE TRIGGER test_private_archive_failure BEFORE INSERT ON realm_actor_current_states FOR EACH ROW EXECUTE FUNCTION test_private_archive_failure();")
            .await.unwrap();
        assert!(
            target_store
                .import_management_private_state(manifest, bytes)
                .await
                .is_err()
        );
        let count=diesel::sql_query("SELECT (SELECT COUNT(*) FROM realm_actor_creations)+(SELECT COUNT(*) FROM canonical_events WHERE scope_ref->>'kind'='realm_control') AS count")
            .get_result::<Count>(&mut *conn).await.unwrap();
        assert_eq!(
            count.count, 0,
            "a mid-import writer failure rolls back original Events and creations"
        );
        conn.batch_execute("DROP TRIGGER test_private_archive_failure ON realm_actor_current_states; DROP FUNCTION test_private_archive_failure();").await.unwrap();
        if !archive["tables"]["realm_actor_blob_uploads"]
            .as_array()
            .unwrap()
            .is_empty()
        {
            for fault in ["device", "scope", "missing_binding"] {
                let mut changed = archive.clone();
                let uploads = changed["tables"]["realm_actor_blob_uploads"]
                    .as_array_mut()
                    .unwrap();
                match fault {
                    "device" => {
                        uploads[0]["device_id"] =
                            json!(format!("ak:device:{}", uuid::Uuid::now_v7()));
                    }
                    "scope" => {
                        uploads[0]["effective_scope"] = json!({
                            "kind":"realm","realm_id":arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,[17;32]))
                        });
                    }
                    "missing_binding" => {
                        uploads.clear();
                    }
                    _ => unreachable!(),
                }
                let altered = arkret_canonical::canonical_json_bytes(&changed).unwrap();
                let mut bad = manifest.clone();
                bad.state_digest =
                    arkret_wire::Hash::new(arkret_canonical::sha256_digest(&altered)).unwrap();
                assert!(
                    target_store
                        .import_management_private_state(&bad, &altered)
                        .await
                        .is_err(),
                    "a fresh target must reject {fault} without a prior binding"
                );
                let count =
                    diesel::sql_query("SELECT COUNT(*) AS count FROM realm_actor_blob_uploads")
                        .get_result::<Count>(&mut *conn)
                        .await
                        .unwrap();
                assert_eq!(count.count, 0, "invalid import must roll back all bindings");
            }
        }
        target_store
            .import_management_private_state(manifest, bytes)
            .await
            .unwrap();
        drop(conn);
        drop(target_store);
        target_pool.close();
        let reopened = coland_storage_postgres::Db::connect(
            target.url(),
            coland_storage_postgres::PoolTuning::default(),
        )
        .await
        .unwrap();
        let cold_store = PgAuthorityCommitStore {
            pool: reopened.pool,
        };
        let (cold_manifest, cold_bytes) = cold_store
            .export_management_private_state(&fixture.realm)
            .await
            .unwrap();
        assert_eq!(cold_manifest.state_digest, manifest.state_digest);
        assert_eq!(
            cold_bytes, bytes,
            "a fresh pool and store must re-export the actual imported first-PUT originals, fixed outcomes and private state byte-for-byte"
        );
        let target_store = cold_store;
        let mut conn = target_store.pool.get().await.unwrap();
        let (restored, actual) = target_store
            .export_management_private_state(&fixture.realm)
            .await
            .unwrap();
        assert_eq!(restored.state_digest, manifest.state_digest);
        assert_eq!(
            restored.final_stream_heads_digest,
            manifest.final_stream_heads_digest
        );
        assert_eq!(
            actual, bytes,
            "independent database re-export preserves every private original"
        );
        let event = archive["tables"]["canonical_events"][0]["envelope"]["event_id"]
            .as_str()
            .unwrap();
        let mut source = fixture.pool.get().await.unwrap();
        let source_pk = diesel::sql_query(
            "SELECT pk AS count FROM canonical_events WHERE envelope->>'event_id'=$1",
        )
        .bind::<diesel::sql_types::Text, _>(event)
        .get_result::<Count>(&mut *source)
        .await
        .unwrap()
        .count;
        let target_pk = diesel::sql_query(
            "SELECT pk AS count FROM canonical_events WHERE envelope->>'event_id'=$1",
        )
        .bind::<diesel::sql_types::Text, _>(event)
        .get_result::<Count>(&mut *conn)
        .await
        .unwrap()
        .count;
        assert_ne!(
            source_pk, target_pk,
            "portable originals must not depend on the source database surrogate"
        );
        target_store
            .import_management_private_state(manifest, bytes)
            .await
            .unwrap();
    }

    pub(super) fn run_bridge(
        pool: PgPool,
        check_restricted_device: bool,
        bot: bool,
        rotate_during_reply: bool,
    ) -> impl std::future::Future<Output = ()> {
        run_bridge_case(
            pool,
            check_restricted_device,
            bot,
            rotate_during_reply,
            false,
            0,
        )
    }

    async fn resume_runtime_after_handoff(
        fixture: &Fixture,
        device: &arkret_bridge_runtime::managed_device::ManagedDevice,
        actor: &ActorId,
        make_edge: &impl Fn(Option<u16>) -> Arc<arkret_bridge_runtime::ArkretEdge>,
    ) {
        use arkret_bridge_runtime::managed_device::ManagedDeviceRuntime;
        let database =
            boxed_step(coland_storage_postgres::test_database::TestDatabase::lease).await;
        let (next, _next_server) = boxed_step(|| network_fixture(database.pool())).await;
        let _group = boxed_step(|| {
            realm_actor_mls_fixture::human_admits_runtime_after_handoff(fixture, device, &next)
        })
        .await;
        // Explicitly allow the second owned HTTPS fixture port while preserving
        // the old governor's historical DID discovery scope. No Applet keys or
        // MLS secrets were imported into the successor runtime.
        let successor_url: url::Url = next.state.config().public_base_url.parse().unwrap();
        assert_eq!(successor_url.host_str(), Some("127.0.0.1"));
        let additional_port = successor_url.port().unwrap();
        let cold = ManagedDeviceRuntime::new(make_edge(Some(additional_port))).unwrap();
        let restored = boxed_step(|| cold.device_for_actor(actor)).await.unwrap();
        assert_eq!(restored.device_id, device.device_id);
        assert_eq!(restored.authorization_commit, device.authorization_commit);
        assert_eq!(restored.governance_generation, 1);
        assert_eq!(restored.governance_station, next.state.service_core_id());
        let current_reader = boxed_step(|| cold.open_reader(&restored)).await.unwrap();
        let progress = boxed_step(|| cold.poll_welcome_queue(&restored, &current_reader))
            .await
            .unwrap();
        assert_eq!(progress.durable_welcomes, 1);
        assert!(progress.acknowledged);
        assert_eq!(cold.installed_mls_epoch(&restored).await.unwrap(), Some(1));
        let reopened = ManagedDeviceRuntime::new(make_edge(Some(additional_port))).unwrap();
        let restored = boxed_step(|| reopened.device_for_actor(actor))
            .await
            .unwrap();
        let current_reader = boxed_step(|| reopened.open_reader(&restored))
            .await
            .unwrap();
        let replay = boxed_step(|| reopened.poll_welcome_queue(&restored, &current_reader))
            .await
            .unwrap();
        assert_eq!(replay.durable_welcomes, 0);
        assert_eq!(
            reopened.installed_mls_epoch(&restored).await.unwrap(),
            Some(1)
        );
    }

    pub(super) async fn run_bridge_recipient_mode(
        pool: PgPool,
        check_restricted_device: bool,
        mode: u8,
    ) {
        boxed_step(|| run_bridge_case(pool, check_restricted_device, false, false, false, mode))
            .await;
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "The fixture keeps independent signed originals, accepted references and source-time coordinates explicit."
    )]
    pub(super) fn run_bridge_case(
        pool: PgPool,
        check_restricted_device: bool,
        bot: bool,
        rotate_during_reply: bool,
        governance_handoff: bool,
        recipient_mode: u8,
    ) -> impl std::future::Future<Output = ()> {
        run_bridge_case_with_consumer(
            pool,
            check_restricted_device,
            bot,
            rotate_during_reply,
            governance_handoff,
            recipient_mode,
            None,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "Independent scenario coordinates and consumer assertions remain explicit."
    )]
    pub(super) async fn run_bridge_case_with_consumer(
        pool: PgPool,
        check_restricted_device: bool,
        bot: bool,
        rotate_during_reply: bool,
        governance_handoff: bool,
        recipient_mode: u8,
        consumer: Option<&dyn RealmBotConsumer>,
    ) {
        use arkret_bridge_runtime::managed_actor_authoring::ManagedActorAuthoringService;
        use arkret_bridge_runtime::managed_device::ManagedDeviceRuntime;
        use arkret_bridge_runtime::{
            ArkretEdge, AuthoringJournal, AuthoringStore, FileAuthoringStore, PreparedGhost,
        };
        use coland_storage::MlsGroupCurrentStore as _;
        struct LostDeviceReceipt {
            inner: FileAuthoringStore,
            recipient_fault: Arc<NativeRecipientStoreFault>,
            runtime_fault: Arc<NativeRuntimeRecoveryFault>,
        }
        impl AuthoringStore for LostDeviceReceipt {
            fn load(&self, key: &str) -> arkret_bridge_runtime::Result<Option<String>> {
                self.inner.load(key)
            }
            fn entries_with_prefix(
                &self,
                prefix: &str,
            ) -> arkret_bridge_runtime::Result<Vec<(String, String)>> {
                self.inner.entries_with_prefix(prefix)
            }
            fn compare_exchange_batch(
                &self,
                expected: &[(String, Option<String>)],
                writes: &[(String, Option<String>)],
            ) -> arkret_bridge_runtime::Result<bool> {
                self.recipient_fault
                    .before_compare_exchange(expected, writes, &self.inner)?;
                self.runtime_fault
                    .before_compare_exchange(expected, writes, &self.inner)?;
                self.inner.compare_exchange_batch(expected, writes)
            }
        }
        let (fixture, _governor_server) = boxed_step(|| network_fixture(pool.clone())).await;
        let factory = AppletAuthoringFactory {
            fixture,
            packages: Default::default(),
            scopes: Default::default(),
        };
        let id = AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap();
        let mut native = NativeService::new(&id, &factory.fixture.state.service_core_id());
        native
            .package
            .endpoint_policy
            .endpoints
            .push(AppletEndpointEntry {
                method: AppletEndpointMethod::Post,
                path: "/_arkret/edge/applets/configurations/execute".into(),
                authentication_kind: Some(AppletEndpointAuth::WebhookSignature),
                description: None,
                extra: Default::default(),
            });
        // Registration is the scope ceiling for this endpoint. Include the
        // actual blob operations before signing its registration epoch.
        native.package.requested_scopes.extend([
            "ak.realm.ghost.resolve".to_owned(),
            "ak.self.blob.resource.get.v1".to_owned(),
            "ak.self.blob.command.presign.v1".to_owned(),
            "ak.self.blob.command.upload.v1".to_owned(),
        ]);
        realm_actor_mls_fixture::enable(&mut native.package);
        factory
            .packages
            .lock()
            .await
            .insert(id.to_string(), native.package.clone());
        let install = boxed_step(|| factory.prepare_install(&id, "bridge-native-runtime")).await;
        let content_scope = install.effective_scope.clone();
        let accepted = install.commit(&PgAppletStore { pool }).await.unwrap();
        let installation: AppletInstallResponseBody =
            serde_json::from_value(accepted.response_body).unwrap();
        let coland_storage::AppletAdmissionRequest::Install(request) = &install.input.request;
        installation.validate_for_request(request).unwrap();
        let package = &native.package;
        let did = applet_service_did(package);
        let config: arkret_bridge_runtime::Config = serde_json::from_value(json!({
            "bridge":{"bridge_id":"native-runtime","tenant_id":"bridge-native"},
            "arkret": {
                "server_url":factory.fixture.state.config().public_base_url,
                "applet_base_url":package.base_url,
                "service_resolution":fixture_applet_service_history(package),
                "service_did":did, "trust_domain":factory.fixture.state.config().trust_domain,
                "applet_id":id,"signing_key_seed_hex":"2a".repeat(32),
                "verification_method_fragment":"#applet-service-key", "trusted_server_did":factory.fixture.state.service_did(),
                "trusted_verification_methods":[{
                    "verification_method": factory.fixture.state.service_verification_method("station-signing").unwrap(),
                    "public_key": arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                        bytes: factory.fixture.state.station_verifying_key().to_bytes().to_vec(),
                    }
                }],
                "applet_namespaces":package.namespaces,
                "managed_actor_authoring":{"key_encryption_key_hex":"53".repeat(32),
                    "device":{"actions":["ak.applet.join","ak.event.read","ak.message.create","ak.message.redact","ak.mls.commit","ak.object.read_content","ak.self.blob.resource.get.v1","ak.self.blob.command.presign.v1","ak.self.blob.command.upload.v1","ak.strand.create"],
                        "lifetime_seconds":3600,"mls":true,"key_package_inventory_target":2}}
            }
        })).unwrap();
        let path =
            std::env::temp_dir().join(format!("arkret-bridge-real-{}.redb", uuid::Uuid::now_v7()));
        let station_url: url::Url = factory
            .fixture
            .state
            .config()
            .public_base_url
            .parse()
            .unwrap();
        let client = arkret_http_client::ClientBuilder::new(station_url.clone())
            .loopback_service_discovery(
                station_url.host_str().unwrap(),
                station_url.port().unwrap(),
            )
            .unwrap()
            .tls_certs_only(native_roots())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .unwrap();
        let recipient_fault = Arc::new(NativeRecipientStoreFault::default());
        let runtime_fault = Arc::new(NativeRuntimeRecoveryFault::default());
        let make_edge_with_port = |additional_port: Option<u16>| {
            let client = match additional_port {
                Some(port) => client
                    .clone()
                    .with_additional_loopback_discovery_port(port)
                    .unwrap(),
                None => client.clone(),
            };
            Arc::new(
                ArkretEdge::new_outbound(
                    Arc::new(config.clone()),
                    client,
                    Ed25519PayloadSigner::new(
                        SigningKey::from_bytes(&[42; 32]),
                        did.clone(),
                        package.webhook_signature_policy.key_ref.clone(),
                    ),
                    AuthoringJournal::new(Arc::new(LostDeviceReceipt {
                        inner: FileAuthoringStore::new(path.clone()).unwrap(),
                        recipient_fault: recipient_fault.clone(),
                        runtime_fault: runtime_fault.clone(),
                    })),
                )
                .unwrap(),
            )
        };
        let make_edge = || make_edge_with_port(None);
        let edge = make_edge();
        let installer = ManagedDeviceRuntime::new(edge.clone()).unwrap();
        boxed_step(|| installer.remember_installation_outcome(&content_scope, &installation))
            .await
            .unwrap();
        drop(installer);
        let author = ManagedActorAuthoringService::new(edge.clone()).unwrap();
        let external = arkret_models_applet::applet::GhostExternalTuple {
            protocol: "fixture".into(),
            external_instance_id: "bridge-native".into(),
            external_id: "user-1".into(),
        };
        eprintln!("real Bridge runtime: signed governance preview and independent native creation");
        let manager = fixture_runtime_manager(&native, edge.clone());
        *native.managed_router.lock().unwrap() = Some(Arc::new(salvo::Service::new(
            arkret_bridge_runtime::web::managed_applet_host_router_with_manager(
                edge.clone(),
                manager.clone(),
            )
            .unwrap(),
        )));
        let creation_commit;
        let candidate = {
            if !bot {
                let prepared: PreparedGhost = boxed_step(|| {
                    manager.prepare_ghost_in_scope(&id, &content_scope, &external, None)
                })
                .await
                .unwrap();
                assert_eq!(prepared.realm_id, factory.fixture.realm);
                assert_eq!(
                    prepared.create_event.kind,
                    arkret_wire::EventKind::RealmGhostCreate,
                );
            }
            use arkret_models_applet::{
                AppletConfigurationAdmissionStatus, AppletConfigurationCommand,
                AppletConfigurationIntent, AppletConfigurationRequestBody,
                AppletConfigurationResponseBody, AppletConfigurationSelection,
            };
            let request = AppletConfigurationRequestBody {
                command: AppletConfigurationCommand::Configure,
                intent: AppletConfigurationIntent {
                    service_id: package.service_id.clone(),
                    request_id: format!("ak:request:{}", uuid::Uuid::now_v7())
                        .parse()
                        .unwrap(),
                    effective_scope: content_scope.clone(),
                    selection: AppletConfigurationSelection::NewBot {
                        display_name: Some("Native Bot".into()),
                    },
                },
                approval_signatures: None,
            };
            let endpoint = format!("/_arkret/self/applets/{id}/configurations");
            let body = json!(request);
            let (status, value) = boxed_step(|| {
                factory.fixture.admin_post(
                    &endpoint,
                    arkret_wire::ServiceOperationId::SELF_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1,
                    &body,
                    Some(request.intent.request_id.as_str()),
                )
            })
            .await;
            assert_eq!(status, StatusCode::OK, "Bot creation: {value}");
            let accepted: AppletConfigurationResponseBody = serde_json::from_value(value).unwrap();
            assert_eq!(
                accepted.admission_status,
                AppletConfigurationAdmissionStatus::Accepted
            );
            let original = accepted.source_response_body.unwrap().create_event.unwrap();
            let candidate = BoundBot::from_event(&original);
            assert_eq!(
                candidate.actor_role,
                arkret_models_applet::applet::RealmActorCreatePayloadActorRole::Bot
            );
            let completion = factory
                .fixture
                .state
                .test_persistence()
                .applets()
                .pending_authoring_completions(128)
                .await
                .unwrap()
                .into_iter()
                .find(|item| item.actor_id == candidate.actor_id)
                .unwrap();
            // The crash/replay case must make its first delivery through the
            // real receiver while the original completion is still pending.
            if recipient_mode != 3 {
                let delivery =
                    boxed_step(|| prepare_configuration_completion(&factory.fixture, &completion))
                        .await
                        .unwrap();
                boxed_step(|| {
                    deliver_configuration_completion(&factory.fixture, &completion, &delivery)
                })
                .await
                .unwrap();
            }
            creation_commit = Some(
                factory
                    .fixture
                    .state
                    .test_persistence()
                    .authority_commits()
                    .committed_event(&original.event_id)
                    .await
                    .unwrap()
                    .unwrap()
                    .commit,
            );
            candidate
        };
        let actor = candidate.actor_id.clone();
        if recipient_mode == 3 {
            let commit =
                creation_commit.expect("Gateway completion scenario retains its accepted Commit");
            drop(author);
            drop(manager);
            *native.managed_router.lock().unwrap() = None;
            drop(edge);
            boxed_step(|| {
                actual_completion_receiver(
                    &factory.fixture,
                    &native,
                    &actor,
                    &commit,
                    &path,
                    &make_edge,
                )
            })
            .await;
            let restored = make_edge();
            assert!(
                restored
                    .installed_managed_authoring(&candidate.creation_scope, &actor)
                    .unwrap()
                    .is_some()
            );
            boxed_step(|| native_applet_reads(&factory.fixture, &native, &candidate, &restored))
                .await;
            drop(restored);
            std::fs::remove_file(&path).unwrap();
            return;
        }
        boxed_step(|| native_applet_reads(&factory.fixture, &native, &candidate, &edge)).await;
        assert!(
            edge.installed_managed_authoring(&candidate.creation_scope, &actor)
                .unwrap()
                .is_some()
        );
        if bot && super::native_read_evidence::recording() {
            // The read fixture needs only the accepted creation and the current
            // manager binding. Device lifecycle is exercised by the full runs.
            return;
        }
        drop(author);
        drop(manager);
        *native.managed_router.lock().unwrap() = None;
        drop(edge);
        let edge = make_edge();
        let author = ManagedActorAuthoringService::new(edge.clone()).unwrap();
        let manager = fixture_runtime_manager(&native, edge.clone());
        *native.managed_router.lock().unwrap() = Some(Arc::new(salvo::Service::new(
            arkret_bridge_runtime::web::managed_applet_host_router_with_manager(
                edge.clone(),
                manager.clone(),
            )
            .unwrap(),
        )));
        if !bot {
            let prepared =
                boxed_step(|| manager.prepare_ghost_in_scope(&id, &content_scope, &external, None))
                    .await
                    .unwrap();
            assert_eq!(prepared.realm_id, factory.fixture.realm);
            assert_eq!(
                prepared.create_event.kind,
                arkret_wire::EventKind::RealmGhostCreate,
            );
        }
        if recipient_mode == 4 {
            drop(author);
            drop(edge);
            boxed_step(|| {
                run_native_runtime_recovery(
                    &factory.fixture,
                    package,
                    &actor,
                    &content_scope,
                    &make_edge,
                    &path,
                    &runtime_fault,
                )
            })
            .await;
            drop(manager);
            *native.managed_router.lock().unwrap() = None;
            std::fs::remove_file(&path).unwrap();
            return;
        }
        let edge = make_edge();
        let devices = ManagedDeviceRuntime::new(edge.clone()).unwrap();
        let device = boxed_step(|| devices.device_for_actor(&actor))
            .await
            .unwrap();
        assert_eq!(device.actor_id, actor);
        let original_authorization = factory
            .fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&device.authorization_event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            original_authorization.event.kind,
            EventKind::RealmActorCreate
        );
        assert!(
            candidate
                .active_endpoint_keys
                .iter()
                .any(|endpoint| endpoint.device_id == device.device_id)
        );
        assert_ne!(
            device.signer().verifying_key(),
            SigningKey::from_bytes(&[42; 32]).verifying_key()
        );
        boxed_step(|| {
            realm_actor_mls_fixture::business_parent(
                &factory.fixture,
                package,
                &actor,
                &content_scope,
            )
        })
        .await;
        let parent_device = if check_restricted_device {
            let parent_scope = ScopeRef::Realm {
                realm_id: factory.fixture.realm.clone(),
            };
            let plan = arkret_bridge_runtime::managed_device::InitialManagedDevicePlan {
                operation_id: "parent-membership-only".into(),
                actor_id: actor.clone(),
                scopes: serde_json::from_value(json!([{
                    "effective_scope": parent_scope, "actions": ["ak.applet.join"]
                }]))
                .unwrap(),
                not_before: arkret_canonical::Timestamp::now(),
                expires_at: arkret_canonical::Timestamp::now()
                    + jiff::SignedDuration::from_hours(1),
            };
            let parent = boxed_step(|| devices.authorize_initial_device(plan, &parent_scope))
                .await
                .unwrap();
            Some(parent)
        } else {
            None
        };
        boxed_step(|| devices.ensure_realm_membership(&device))
            .await
            .unwrap();
        boxed_step(|| devices.maintain_mls_key_packages(&device, 2))
            .await
            .unwrap();
        let reader = boxed_step(|| devices.open_reader(&device)).await.unwrap();
        let snapshot = boxed_step(|| async {
            reader
                .client()
                .snapshot_head(&arkret_wire::StreamRef::Realm {
                    realm_id: (factory.fixture.realm).clone(),
                })
                .await
        })
        .await
        .unwrap();
        snapshot.value().unwrap();
        if governance_handoff {
            boxed_step(|| {
                resume_runtime_after_handoff(
                    &factory.fixture,
                    &device,
                    &actor,
                    &make_edge_with_port,
                )
            })
            .await;
            return;
        }
        eprintln!("real Bridge runtime: ordinary member MLS admission and private Welcome receive");
        let mut human_group =
            boxed_step(|| realm_actor_mls_fixture::human_admits_runtime(&factory.fixture, &device))
                .await;
        if recipient_mode == 1 {
            drop(reader);
            drop(device);
            drop(devices);
            drop(author);
            drop(edge);
            boxed_step(|| {
                welcome_checkpoint_consume_and_ack_recovery(
                    &factory.fixture,
                    &actor,
                    &make_edge,
                    &path,
                    &recipient_fault,
                )
            })
            .await;
            drop(manager);
            *native.managed_router.lock().unwrap() = None;
            std::fs::remove_file(&path).unwrap();
            return;
        }
        let progress = boxed_step(|| devices.poll_welcome_queue(&device, &reader))
            .await
            .unwrap();
        assert_eq!(progress.durable_welcomes, 1);
        assert!(progress.acknowledged);
        assert_eq!(devices.installed_mls_epoch(&device).await.unwrap(), Some(1));
        let location = json!({
            "protocol":"fixture", "external_instance_id":"bridge-native", "external_location_id":"portal-1"
        });
        assert!(
            boxed_step(|| devices.find_portal_strand(
                &actor,
                &factory.fixture.realm,
                &location,
                None,
                arkret_bridge_runtime::managed_device::PortalAccess::Write,
            ))
            .await
            .unwrap()
            .is_none()
        );
        let strand_id = boxed_step(|| {
            devices.submit_portal_strand(&actor, &content_scope, "Native portal", &location)
        })
        .await
        .unwrap();
        assert_eq!(
            boxed_step(|| devices.submit_portal_strand(
                &actor,
                &content_scope,
                "Native portal",
                &location,
            ))
            .await
            .unwrap(),
            strand_id
        );
        assert!(
            boxed_step(|| devices.submit_portal_strand(
                &actor,
                &content_scope,
                "Changed portal",
                &location,
            ))
            .await
            .is_err()
        );
        assert_eq!(
            boxed_step(|| devices.find_portal_strand(
                &actor,
                &factory.fixture.realm,
                &location,
                Some(strand_id.as_str()),
                arkret_bridge_runtime::managed_device::PortalAccess::Write,
            ))
            .await
            .unwrap(),
            Some(strand_id.clone())
        );
        let portal_original = device
            .client()
            .committed_event_get(
                &arkret_wire::EventId::from_token_bytes(strand_id.token_bytes()).unwrap(),
            )
            .await
            .unwrap();
        let portal_event = portal_original.reducer_input().unwrap();
        assert_eq!(portal_event.actor_id, actor);
        assert!(portal_event.authorization_ref.is_some());
        assert!(portal_event.payload["object"].get("id").is_none());
        assert!(portal_event.payload["object"].get("metadata").is_none());
        assert!(
            portal_event.payload["object"]
                .get("encrypted_metadata")
                .is_some()
        );
        eprintln!("real Bridge runtime: encrypted attachments over native Device HTTP");
        let attachment_plaintext = realm_actor_mls_fixture::attachment_plaintext();
        let descriptor = boxed_step(|| {
            devices.upload_attachment(
                &actor,
                &content_scope,
                "attachment-1",
                &attachment_plaintext,
                "text/plain",
            )
        })
        .await
        .unwrap();
        let original_blob = factory
            .fixture
            .state
            .test_persistence()
            .blobs()
            .get(descriptor.blob_ref().as_str())
            .await
            .unwrap()
            .unwrap();
        let replay = boxed_step(|| {
            devices.upload_attachment(
                &actor,
                &content_scope,
                "attachment-1",
                &attachment_plaintext,
                "text/plain",
            )
        })
        .await
        .unwrap();
        assert_eq!(descriptor, replay);
        let replay_blob = factory
            .fixture
            .state
            .test_persistence()
            .blobs()
            .get(descriptor.blob_ref().as_str())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(original_blob.created_at, replay_blob.created_at);
        assert_eq!(original_blob.uploaded_by, actor.to_string());
        {
            use diesel_async::RunQueryDsl as _;
            #[derive(diesel::QueryableByName)]
            struct Binding {
                #[diesel(sql_type = diesel::sql_types::Jsonb)]
                value: Value,
            }
            let mut conn = factory.fixture.pool.get().await.unwrap();
            let binding = diesel::sql_query("SELECT jsonb_build_object('blob_ref',blob_ref,'effective_scope',effective_scope,'actor_id',actor_id,'device_id',device_id,'authorization_ref',authorization_ref,'accepted_at',accepted_at) AS value FROM realm_actor_blob_uploads WHERE blob_ref=$1")
                .bind::<diesel::sql_types::Text,_>(descriptor.blob_ref().as_str())
                .get_result::<Binding>(&mut *conn).await.unwrap().value;
            assert_eq!(binding["effective_scope"], json!(content_scope));
            assert_eq!(binding["actor_id"], json!(actor));
            assert_eq!(binding["device_id"], json!(device.device_id));
            assert!(binding["authorization_ref"]["event_id"].is_string());
            assert!(binding["accepted_at"].is_string());
            assert!(
                diesel::sql_query(
                    "UPDATE realm_actor_blob_uploads SET device_id=$2 WHERE blob_ref=$1"
                )
                .bind::<diesel::sql_types::Text, _>(descriptor.blob_ref().as_str())
                .bind::<diesel::sql_types::Text, _>(format!("ak:device:{}", uuid::Uuid::now_v7()))
                .execute(&mut *conn)
                .await
                .is_err(),
                "the database must reject immutable binding rewrites"
            );
        }
        // Exact replay consumes no new quota and retains the first metadata.
        let guard = blob_upload_guard(
            &factory.fixture,
            package,
            &device,
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30),
        )
        .await;
        let retained = guard
            .commit_native_blob_upload(descriptor.blob_ref(), &original_blob, 0, 0, None)
            .await
            .unwrap();
        assert_eq!(retained, original_blob);
        let mut rejected_blob = original_blob.clone();
        rejected_blob.sha256 = arkret_canonical::sha256_hex(b"unpublished quota test");
        let rejected_ref = arkret_identifiers::BlobRef::from_bytes(b"unpublished quota test");
        let guard = blob_upload_guard(
            &factory.fixture,
            package,
            &device,
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30),
        )
        .await;
        assert!(
            matches!(guard.commit_native_blob_upload(&rejected_ref, &rejected_blob, 0, 0, None).await,
            Err(PersistenceError::Conflict(reason)) if reason == "blob_quota_exceeded")
        );
        assert!(
            factory
                .fixture
                .state
                .test_persistence()
                .blobs()
                .get(rejected_ref.as_str())
                .await
                .unwrap()
                .is_none()
        );
        let guard = blob_upload_guard(
            &factory.fixture,
            package,
            &device,
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(3),
        )
        .await;
        {
            use diesel_async::RunQueryDsl as _;
            let mut blocker = factory.fixture.pool.get().await.unwrap();
            diesel::sql_query("BEGIN")
                .execute(&mut *blocker)
                .await
                .unwrap();
            diesel::sql_query("LOCK TABLE blobs IN SHARE ROW EXCLUSIVE MODE")
                .execute(&mut *blocker)
                .await
                .unwrap();
            let reference = rejected_ref.clone();
            let record = rejected_blob.clone();
            let pending = tokio::spawn(async move {
                guard
                    .commit_native_blob_upload(&reference, &record, u64::MAX, u64::MAX, None)
                    .await
            });
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            diesel::sql_query("COMMIT")
                .execute(&mut *blocker)
                .await
                .unwrap();
            assert!(pending.await.unwrap().is_err());
        }
        assert!(
            factory
                .fixture
                .state
                .test_persistence()
                .blobs()
                .get(rejected_ref.as_str())
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            device
                .client()
                .blob_download(descriptor.blob_ref(), None)
                .await
                .is_err(),
            "upload ownership does not bypass the original content binding"
        );
        assert!(
            boxed_step(|| devices.upload_attachment(
                &actor,
                &content_scope,
                "attachment-1",
                b"changed bytes",
                "text/plain"
            ))
            .await
            .is_err()
        );
        eprintln!(
            "real Bridge runtime: reject authenticated malformed content without blocking the stream"
        );
        let rejected = boxed_step(|| {
            realm_actor_mls_fixture::invalid_human_messages(
                &factory.fixture,
                &content_scope,
                &mut human_group,
                strand_id.clone(),
                &actor,
            )
        })
        .await;
        let progress = boxed_step(|| devices.poll_content_stream(&device, &reader))
            .await
            .unwrap();
        assert_eq!(progress.pending_events, 0);
        assert_eq!(
            devices
                .last_rejected_content(&device)
                .await
                .unwrap()
                .unwrap()
                .event,
            rejected
        );
        assert!(
            !boxed_step(|| devices.drain_content(
                &device,
                &reader,
                &realm_actor_mls_fixture::TextOnlySink
            ))
            .await
            .unwrap()
        );
        drop(reader);
        drop(device);
        drop(devices);
        let devices = ManagedDeviceRuntime::new(edge.clone()).unwrap();
        let device = boxed_step(|| devices.device_for_actor(&actor))
            .await
            .unwrap();
        let reader = boxed_step(|| devices.open_reader(&device)).await.unwrap();
        assert_eq!(
            devices
                .last_rejected_content(&device)
                .await
                .unwrap()
                .unwrap()
                .event,
            rejected
        );
        eprintln!("real Bridge runtime: encrypted content, delivery failure and cold recovery");
        let (incoming, plaintext) = boxed_step(|| {
            realm_actor_mls_fixture::human_message(
                &factory.fixture,
                &content_scope,
                &mut human_group,
                strand_id,
                descriptor.clone(),
                &actor,
            )
        })
        .await;
        let ciphertext = device
            .client()
            .blob_download(descriptor.blob_ref(), None)
            .await
            .unwrap();
        assert_ne!(ciphertext, attachment_plaintext);
        let presign_error = device
            .client()
            .blob_presign(
                &arkret_models_collaboration::objects::blob::BlobPresignRequestBody {
                    blob_ref: descriptor.blob_ref().clone(),
                    scope_ref: Some(arkret_wire::ScopeRef::realm(factory.fixture.realm.clone())),
                    max_age_ms: Some(30_000),
                    purpose: Some("media_inline".into()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(
            presign_error.error_code(),
            Some(arkret_wire::ErrorCode::CapabilityDenied),
            "native presign authenticates the Device but must refuse E2EE bearer delivery: {presign_error}"
        );
        let current = coland_storage_postgres::PgMlsGroupCurrentStore {
            pool: factory.fixture.pool.clone(),
        }
        .current(&content_scope)
        .await
        .unwrap()
        .unwrap()
        .value;
        let context = descriptor.content_key_context(
            content_scope.clone(),
            current.genesis_event_ref.clone(),
            human_group.epoch(),
        );
        let root_context = super::realm_actor_mls_fixture::retained_root_context(
            &factory.fixture,
            &human_group,
            &current.current_mls_commit_event_ref,
            human_group.epoch(),
        )
        .await;
        let secret =
            arkret_mls::derive_attachment_content_key(&human_group, &root_context, &context)
                .unwrap();
        let resolver = |reference: &arkret_models_crypto::encrypted_attachment::EncryptedAttachmentGroupStateRef| {
            reference
                .event_id()
                .ok()
                .filter(|id| id == &current.current_mls_commit_event_ref)
                .map(
                    |_| arkret_crypto::blob_aead::ResolvedAttachmentGroupState {
                        effective_scope: content_scope.clone(),
                        genesis_event_ref: current.genesis_event_ref.clone(),
                        epoch: human_group.epoch(),
                    },
                )
        };
        assert_eq!(
            arkret_crypto::blob_aead::decrypt_stream(&ciphertext, &descriptor, &secret, &resolver)
                .unwrap(),
            attachment_plaintext
        );
        if bot && let Some(consumer) = consumer {
            boxed_step(|| {
                consumer.verify(RealmBotScenario {
                    fixture: &factory.fixture,
                    edge: edge.clone(),
                    devices: &devices,
                    device: &device,
                    human_group: &mut human_group,
                    actor: &actor,
                    scope: &content_scope,
                    rotate_during_reply,
                })
            })
            .await;
            return;
        }
        let sink = realm_actor_mls_fixture::ContentSink {
            event: incoming,
            plaintext: plaintext.clone(),
            attempts: std::sync::atomic::AtomicUsize::new(0),
        };
        let progress = boxed_step(|| devices.poll_content_stream(&device, &reader))
            .await
            .unwrap();
        assert_eq!(progress.pending_events, 1);
        let text_only = boxed_step(|| {
            devices.drain_content(&device, &reader, &realm_actor_mls_fixture::TextOnlySink)
        })
        .await
        .unwrap_err();
        assert!(
            text_only
                .to_string()
                .contains("leave the text-only delivery pending")
        );
        assert!(
            boxed_step(|| devices.drain_content(&device, &reader, &sink))
                .await
                .is_err()
        );
        drop(reader);
        drop(device);
        drop(devices);
        drop(author);
        drop(manager);
        *native.managed_router.lock().unwrap() = None;
        drop(edge);
        let edge = make_edge();
        *native.managed_router.lock().unwrap() = Some(Arc::new(salvo::Service::new(
            arkret_bridge_runtime::web::managed_applet_host_router_with_manager(
                edge.clone(),
                fixture_runtime_manager(&native, edge.clone()),
            )
            .unwrap(),
        )));
        let devices = ManagedDeviceRuntime::new(edge.clone()).unwrap();
        let device = boxed_step(|| devices.device_for_actor(&actor))
            .await
            .unwrap();
        let reader = boxed_step(|| devices.open_reader(&device)).await.unwrap();
        let expected_epoch = 1;
        assert_eq!(human_group.epoch(), expected_epoch);
        assert_eq!(
            devices.installed_mls_epoch(&device).await.unwrap(),
            Some(expected_epoch)
        );
        assert!(
            boxed_step(|| devices.drain_content(&device, &reader, &sink))
                .await
                .unwrap()
        );
        assert!(
            !boxed_step(|| devices.drain_content(&device, &reader, &sink))
                .await
                .unwrap()
        );
        assert_eq!(sink.attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
        let signal_observation = boxed_step(|| {
            super::delivery_observation::send_human_signal(
                &factory.fixture,
                &mut human_group,
                &content_scope,
                &plaintext.strand_id,
            )
        })
        .await;
        boxed_step(|| {
            coland_http::state::deliver_pending_applet_completions(&factory.fixture.state)
        })
        .await
        .unwrap();
        let transaction_observations = native.transaction_observations.lock().unwrap().clone();
        assert!(
            transaction_observations
                .iter()
                .any(|row| row["authoring_context"] == true
                    && row["status"]
                        .as_u64()
                        .is_some_and(|status| (200..300).contains(&status))),
            "actual Bridge HTTP management receiver must accept a real authoring_context"
        );
        assert!(
            transaction_observations.iter().all(|row| row["events"] == 0
                && row["committed_events"] == 0
                && row["signals"] == 0),
            "group content must never reach the management destination"
        );
        assert!(
            boxed_step(|| device.client().signal_subscribe_frames())
                .await
                .is_err(),
            "unregistered managed Device Signal subscription must fail closed"
        );
        let accepted_content = factory
            .fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&sink.event.event_id)
            .await
            .unwrap()
            .unwrap();
        let observation = json!({
            "applet_id": id, "service_id": package.service_id, "effective_scope": content_scope,
            "actor_id": actor, "actor_role": candidate.actor_role, "device_id": device.device_id,
            "device_event_id": sink.event.event_id, "device_commit_id": accepted_content.commit.commit_id,
            "device_content_delivery_attempts": sink.attempts.load(std::sync::atomic::Ordering::SeqCst),
            "device_content_successes": 1, "device_station": factory.fixture.state.config().public_base_url,
            "management_exchanges": transaction_observations, "signal_observation": signal_observation,
            "management_event_count": 0, "management_commit_count": 0, "management_signal_count": 0,
            "unregistered_device_signal_subscription": "rejected"
        });
        super::delivery_observation::publish(&observation, if bot { "bot" } else { "ghost" });

        let mut outbound = plaintext;
        outbound.content.as_mut().unwrap().body = "Native Bot to human".into();
        let external = json!({"protocol":"fixture","external_instance_id":"bridge-native","external_location_id":"native","external_event_id":"reply-1"});
        let mut foreign_target = outbound.clone();
        foreign_target
            .content
            .as_mut()
            .unwrap()
            .extra
            .get_mut("mentions")
            .unwrap()[0]["subject_actor_id"]["realm_actor_id"]["realm_id"] =
            json!("ak:realm:AS8XThowW7JnZc80U10gJh-_lqkA-iSQ-LAvBXj6_9O5");
        assert!(
            boxed_step(|| devices.submit_message(
                &actor,
                &content_scope,
                foreign_target,
                external.clone(),
            ))
            .await
            .unwrap_err()
            .to_string()
            .contains("mention subject belongs to another Realm"),
        );
        let event_id = boxed_step(|| {
            devices.submit_message(&actor, &content_scope, outbound.clone(), external.clone())
        })
        .await
        .unwrap();
        boxed_step(|| {
            realm_actor_mls_fixture::verify_runtime_message(
                &factory.fixture,
                &mut human_group,
                &event_id,
                &actor,
                outbound.content.as_ref().unwrap(),
            )
        })
        .await;
        let replay = boxed_step(|| {
            devices.submit_message(&actor, &content_scope, outbound.clone(), external.clone())
        })
        .await
        .unwrap();
        assert_eq!(event_id, replay);
        outbound.content = Some(
            arkret_models_collaboration::events_payloads::message::ContentBlock::text(
                "Conflicting replacement",
            ),
        );
        assert!(
            boxed_step(|| devices.submit_message(&actor, &content_scope, outbound, external,))
                .await
                .is_err()
        );
        if let Some(parent) = parent_device.as_ref() {
            let original = EventId::new(&event_id).unwrap();
            boxed_step(|| {
                realm_native_read_boundaries(&factory.fixture, &devices, &device, parent, &original)
            })
            .await;
        }
        let redaction =
            arkret_models_collaboration::events_payloads::message::MessageRedactPayload {
                message_id: arkret_identifiers::MessageId::from_event_id(
                    &arkret_identifiers::EventId::new(&event_id).unwrap(),
                ),
                track_name: None,
                reason: Some("External author withdrew this message".into()),
                preserve: None,
            };
        let external_delete = json!({"protocol":"fixture","external_instance_id":"bridge-native","external_location_id":"native","external_event_id":"delete-reply-1"});
        let redaction_id = boxed_step(|| {
            devices.redact_bot_message(&device, redaction.clone(), external_delete.clone())
        })
        .await
        .unwrap();
        assert_eq!(
            boxed_step(|| devices.redact_bot_message(&device, redaction, external_delete,))
                .await
                .unwrap(),
            redaction_id
        );
        let progress = boxed_step(|| devices.poll_content_stream(&device, &reader))
            .await
            .unwrap();
        assert_eq!(
            progress.pending_events, 0,
            "own publication never decrypts or echoes itself"
        );
        drop(reader);
        boxed_step(|| devices.ensure_realm_membership(&device))
            .await
            .unwrap();
        let recovered = boxed_step(|| devices.device_for_actor(&actor))
            .await
            .unwrap();
        assert_eq!(recovered.device_id, device.device_id);
        assert_eq!(recovered.authorization_commit, device.authorization_commit);
        eprintln!("real Bridge runtime: restart, membership and native inventory verified");
        drop(recovered);
        *native.managed_router.lock().unwrap() = None;
        drop(devices);
        drop(edge);
    }

    #[inline(never)]
    pub(super) fn boxed_step<F, Fut>(make: F) -> std::pin::Pin<Box<Fut>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future,
    {
        if std::mem::size_of::<Fut>() > 262_144 {
            eprintln!(
                "large boxed fixture future: {} bytes ({})",
                std::mem::size_of::<Fut>(),
                std::any::type_name::<Fut>()
            );
        }
        Box::pin(make())
    }

    pub struct CompletionFixture {
        pub state: AppState,
        pub package: AppletPackage,
        native: NativeService,
        _governor: NetworkStation,
    }
    impl CompletionFixture {
        pub fn set_delivery_handler(&self, handler: CompletionHandler) {
            *self.native.completion_handler.lock().unwrap() = Some(handler);
        }
    }
    pub(super) async fn completion_fixture(pool: PgPool, count: usize) -> CompletionFixture {
        use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
        let (fixture, governor) = boxed_step(|| network_fixture(pool.clone())).await;
        let factory = AppletAuthoringFactory {
            fixture,
            packages: Default::default(),
            scopes: Default::default(),
        };
        let id = AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap();
        let native = NativeService::new(&id, &factory.fixture.state.service_core_id());
        let package = native.package.clone();
        factory
            .packages
            .lock()
            .await
            .insert(id.to_string(), package.clone());
        let install =
            boxed_step(|| factory.prepare_install(&id, "realm-creation-completion")).await;
        let store = PgAppletStore { pool: pool.clone() };
        boxed_step(|| install.commit(&store)).await.unwrap();
        let coland_storage::AppletAdmissionRequest::Install(body) = &install.input.request;
        let source = body
            .authoring_request_basis
            .capability_grant_events
            .iter()
            .find(|event| {
                event.payload.get("grant").unwrap()["actions"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|action| action == "ak.applet.bot.provision")
            })
            .unwrap();
        let grant = boxed_step(|| {
            realm_creation_quota_grant(&factory.fixture, source, count.try_into().unwrap())
        })
        .await;
        for index in 0..count {
            let (candidate, signer) = realm_candidate(
                &package,
                &factory.fixture.realm,
                &body.authoring_request_basis.registration_event.event_id,
                &grant,
            );
            retain_candidate_preview(&factory.fixture, &package, &candidate).await;
            let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
                candidate.payload.clone(),
                arkret_canonical::DigestSuite::Sha256,
                candidate.issued_at,
                &signer,
            )
            .unwrap();
            let request = SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone()),
            );
            let (status, outcome) = boxed_step(|| async {
                factory
                    .fixture
                    .service_post(
                        &package,
                        "/_arkret/self/events",
                        arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                        &json!(request),
                        &format!("actual-completion-creation-{index}"),
                    )
                    .await
            })
            .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "accepted original with atomic completion: {outcome}"
            );
            let original = factory
                .fixture
                .state
                .test_persistence()
                .authority_commits()
                .committed_event(&event.event_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(original.event, event);
        }
        CompletionFixture {
            state: factory.fixture.state.clone(),
            package,
            native,
            _governor: governor,
        }
    }

    pub(super) enum NativeSuite {
        Lifecycle,
        GhostIdentity,
        Mls,
        MlsAdmission,
        Signal,
        InstalledQuota,
        MlsBoundary(realm_actor_mls_fixture::BoundaryCase),
    }

    pub(super) async fn run(pool: PgPool, mls: bool) {
        let suite = if mls {
            NativeSuite::Mls
        } else {
            NativeSuite::Lifecycle
        };
        boxed_step(|| run_suite(pool, suite)).await;
    }

    pub(super) async fn run_suite(pool: PgPool, suite: NativeSuite) {
        use arkret_models_kernel::authority_commit::{
            SelfAuthoritySubmitRequestBody, SelfAuthoritySubmitResponseBody,
        };
        let mls = !matches!(
            suite,
            NativeSuite::Lifecycle | NativeSuite::GhostIdentity | NativeSuite::InstalledQuota
        );
        let (fixture, _governor_server) = Box::pin(network_fixture(pool.clone())).await;
        boxed_step(|| super::native_read_evidence::account_reads(&fixture)).await;
        let factory = AppletAuthoringFactory {
            fixture,
            packages: Default::default(),
            scopes: Default::default(),
        };
        // Establish held Realm streams before the installation and Device
        // originals they must replay for the later cross-Station claim.
        let recipients = if matches!(suite, NativeSuite::Mls) {
            Some(boxed_step(|| realm_actor_mls_fixture::join_recipients(&factory.fixture)).await)
        } else {
            None
        };
        let id = AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap();
        let mut native = NativeService::new(&id, &factory.fixture.state.service_core_id());
        let quota = matches!(suite, NativeSuite::InstalledQuota);
        if matches!(suite, NativeSuite::Signal) {
            native
                .package
                .requested_scopes
                .push("ak.typing.broadcast".into());
        }
        if mls || quota {
            realm_actor_mls_fixture::enable(&mut native.package);
        }
        factory
            .packages
            .lock()
            .await
            .insert(id.to_string(), native.package.clone());
        let label = if quota {
            "realm-native-installed-quota"
        } else {
            "realm-native-control"
        };
        let install = boxed_step(|| factory.prepare_install(&id, label)).await;
        let applets = PgAppletStore { pool: pool.clone() };
        if matches!(
            &suite,
            NativeSuite::MlsBoundary(
                realm_actor_mls_fixture::BoundaryCase::ClaimExpiry
                    | realm_actor_mls_fixture::BoundaryCase::QueryExpiry
                    | realm_actor_mls_fixture::BoundaryCase::MaterialExpiry
                    | realm_actor_mls_fixture::BoundaryCase::ExactCurrentFloor
                    | realm_actor_mls_fixture::BoundaryCase::SnapshotExpiry
                    | realm_actor_mls_fixture::BoundaryCase::EncryptedReadExpiry,
            )
        ) {
            let finite = boxed_step(|| {
                prepare_expiring_install(
                    &factory,
                    &id,
                    "realm-native-control",
                    arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(90),
                )
            })
            .await;
            let (status, value) = boxed_step(|| async {
                factory
                    .fixture
                    .admin_post(
                        "/_arkret/self/applets/install",
                        arkret_wire::ServiceOperationId::SelfAppletCommandInstallV1.as_str(),
                        &json!(finite),
                        Some("actual-finite-native-boundary-install"),
                    )
                    .await
            })
            .await;
            assert_eq!(
                status,
                StatusCode::OK,
                "finite original installation: {value}"
            );
        } else if matches!(suite, NativeSuite::Signal) {
            boxed_step(|| commit_install_http(&factory.fixture, &install)).await;
        } else {
            install.commit(&applets).await.unwrap();
        }
        let record = applets
            .get(
                id.as_str(),
                install.input.package.service_id.as_str(),
                &coland_storage::applet_effective_scope_key(&install.effective_scope).unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let package: AppletPackage = serde_json::from_value(record["package"].clone()).unwrap();
        let registration: Event =
            serde_json::from_value(record["registration_event"].clone()).unwrap();
        if matches!(suite, NativeSuite::GhostIdentity) {
            let grant = record["capability_grant_events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| {
                    event["payload"]["grant"]["actions"] == json!(["ak.realm.ghost.create"])
                })
                .unwrap();
            let grant: Event = serde_json::from_value(grant.clone()).unwrap();
            let grant_id = arkret_wire::GrantId::from_event_id(&grant.event_id);
            boxed_step(|| ghost_external_uniqueness(&factory.fixture, &package, &grant_id)).await;
            return;
        }
        let grant_event: Event = serde_json::from_value(
            record["capability_grant_events"]
                .as_array()
                .unwrap()
                .iter()
                .find(|event| {
                    event["payload"]["grant"]["actions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|action| action == "ak.applet.bot.provision")
                })
                .unwrap()
                .clone(),
        )
        .unwrap();
        let creation_grant =
            boxed_step(|| realm_creation_quota_grant(&factory.fixture, &grant_event, 1)).await;
        let (candidate, signer) = realm_candidate(
            &package,
            &factory.fixture.realm,
            &registration.event_id,
            &creation_grant,
        );
        retain_candidate_preview(&factory.fixture, &package, &candidate).await;
        let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
            candidate.payload.clone(),
            arkret_canonical::DigestSuite::Sha256,
            candidate.issued_at,
            &signer,
        )
        .unwrap();
        let request = SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event.clone()),
        );
        let body = serde_json::to_value(&request).unwrap();
        boxed_step(|| realm_creation_writer_failure_rolls_back(&factory.fixture, &package, &body))
            .await;
        let send = |key: &'static str| {
            factory.fixture.service_post(
                &package,
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &body,
                key,
            )
        };
        let (status, response) = send("realm-create").await;
        assert_eq!(status, StatusCode::OK, "creation: {response}");
        let parsed: SelfAuthoritySubmitResponseBody = serde_json::from_value(response).unwrap();
        parsed.validate_for_request(&request).unwrap();
        let committed = factory
            .fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(committed.event, event);
        assert!(matches!(
            committed.commit.stream_ref,
            arkret_wire::StreamRef::RealmControl { .. }
        ));
        let digest =
            arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&request).unwrap()).unwrap();
        let wrong_governor = factory
            .fixture
            .state
            .test_persistence()
            .authority_commits()
            .realm_actor_creation_replay(&event, &digest, &candidate.service_id)
            .await
            .unwrap_err();
        assert!(wrong_governor.to_string().contains("stale_realm_authority"));
        let before = committed.commit.clone();
        let (status, _) = send("realm-create-retry").await;
        assert_eq!(status, StatusCode::OK);
        let replay = factory
            .fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(replay.commit, before);
        boxed_step(|| {
            realm_creation_uniqueness_refuses_new_originals(
                &factory.fixture,
                &package,
                &registration.event_id,
                &grant_event,
                &candidate,
                &committed,
            )
        })
        .await;
        boxed_step(|| {
            realm_creation_quota_exhaustion(
                &factory.fixture,
                &package,
                &registration.event_id,
                &creation_grant,
            )
        })
        .await;
        eprintln!("native lifecycle: private material");
        Box::pin(private_material(&factory.fixture, &candidate, &before)).await;
        eprintln!("native lifecycle: first Device");
        let device = if mls {
            let mut actions = vec![
                "ak.applet.join",
                "ak.event.read",
                "ak.message.create",
                "ak.mls.commit",
                "ak.mls.genesis",
            ];
            if matches!(suite, NativeSuite::Signal) {
                actions.push("ak.typing.broadcast");
            }
            if matches!(
                suite,
                NativeSuite::MlsBoundary(
                    realm_actor_mls_fixture::BoundaryCase::EncryptedReadExpiry
                )
            ) {
                actions.push("ak.object.read_content");
            }
            boxed_step(|| {
                authorize_device_with_actions(&factory.fixture, &candidate, &before, 79, &actions)
            })
            .await
        } else {
            boxed_step(|| first_device(&factory.fixture, &candidate, &before)).await
        };
        let boundary_source = if matches!(suite, NativeSuite::MlsBoundary(_)) {
            Some(
                boxed_step(|| {
                    realm_actor_mls_fixture::prepare_boundary_current_source(&factory.fixture)
                })
                .await,
            )
        } else {
            None
        };
        eprintln!("native lifecycle: Device-authored self join");
        boxed_step(|| self_join(&factory.fixture, &candidate, &device, &record)).await;
        if matches!(suite, NativeSuite::InstalledQuota) {
            boxed_step(|| {
                realm_actor_mls_fixture::run_installed_quota(
                    &factory.fixture,
                    &package,
                    &candidate,
                    &device,
                    &record,
                )
            })
            .await;
            return;
        }
        if mls {
            match suite {
                NativeSuite::Mls => {
                    boxed_step(|| {
                        realm_actor_mls_fixture::run(
                            &factory.fixture,
                            &package,
                            &candidate,
                            &device,
                            recipients.unwrap(),
                        )
                    })
                    .await
                }
                NativeSuite::Signal => {
                    boxed_step(|| managed_signal(&factory.fixture, &package, &candidate, &device))
                        .await
                }
                NativeSuite::MlsAdmission => {
                    boxed_step(|| {
                        realm_actor_mls_fixture::run_admission(
                            &factory.fixture,
                            &package,
                            &candidate,
                            &device,
                        )
                    })
                    .await
                }
                NativeSuite::MlsBoundary(case) => {
                    boxed_step(|| {
                        realm_actor_mls_fixture::run_boundary(
                            &factory.fixture,
                            &native,
                            &package,
                            &candidate,
                            &device,
                            boundary_source.unwrap(),
                            case,
                        )
                    })
                    .await
                }
                NativeSuite::Lifecycle
                | NativeSuite::GhostIdentity
                | NativeSuite::InstalledQuota => unreachable!(),
            }
            return;
        }
        eprintln!("native lifecycle: Account governance and audit");
        boxed_step(|| governance(&factory.fixture, &native, &candidate, &before)).await;
        eprintln!("native lifecycle: cross-Station Account audit");
        boxed_step(|| cross_station_audit(&factory.fixture, &candidate)).await;
        let store = PgAuthorityCommitStore { pool };
        let originals = store
            .applet_realm_actor_creations(&factory.fixture.realm, &id, None)
            .await
            .unwrap();
        assert_eq!(originals.len(), 1);
        assert_eq!(originals[0].event, event);
        assert!(candidate.actor_id.signing_principal_id().is_none());
    }
}

pub async fn ghost_external_uniqueness(pool: PgPool) {
    realm_native_fixture::run_suite(pool, realm_native_fixture::NativeSuite::GhostIdentity).await;
}

pub async fn project_head_recovery(pool: PgPool) {
    realm_native_fixture::project_head_recovery(pool).await;
}
pub async fn realm_native_creation(pool: PgPool) {
    realm_native_fixture::run(pool, false).await;
}

pub async fn applet_signal(pool: PgPool) {
    realm_native_fixture::run_suite(pool, realm_native_fixture::NativeSuite::Signal).await;
}

pub async fn realm_native_mls(pool: PgPool) {
    realm_native_fixture::run(pool, true).await;
}

pub async fn realm_native_install_admission(pool: PgPool) {
    realm_native_fixture::run_install_admission(pool).await;
}

pub async fn realm_native_non_event_grant_sources(pool: PgPool) {
    realm_native_fixture::boxed_step(|| realm_native_fixture::run_non_event_grant_sources(pool))
        .await;
}

pub async fn realm_native_authority_admission(pool: PgPool) {
    realm_native_fixture::run_authority_admission(pool).await;
}

pub async fn realm_native_service_epoch_revoke(pool: PgPool) {
    realm_native_fixture::boxed_step(|| {
        realm_native_fixture::service_epoch_revoke_and_original_recovery(pool)
    })
    .await;
}

pub async fn realm_native_continuous_registration_sources(pool: PgPool) {
    realm_native_fixture::boxed_step(|| {
        realm_native_fixture::continuous_registration_sources(pool)
    })
    .await;
}

pub async fn realm_native_mls_admission(pool: PgPool) {
    realm_native_fixture::run_suite(pool, realm_native_fixture::NativeSuite::MlsAdmission).await;
}

pub async fn realm_native_review_admission(pool: PgPool) {
    realm_native_fixture::run_reviews(pool).await;
}

pub async fn realm_native_installed_quota(pool: PgPool) {
    realm_native_fixture::run_suite(pool, realm_native_fixture::NativeSuite::InstalledQuota).await;
}

macro_rules! native_boundary_entry {
    ($name:ident, $case:ident) => {
        pub async fn $name(pool: PgPool) {
            realm_native_fixture::run_suite(
                pool,
                realm_native_fixture::NativeSuite::MlsBoundary(
                    realm_actor_mls_fixture::BoundaryCase::$case,
                ),
            )
            .await;
        }
    };
}
native_boundary_entry!(
    realm_native_worker_publication_budget,
    WorkerPublicationBudget
);
native_boundary_entry!(realm_native_human_pcr_handoff, HumanPcrHandoff);
native_boundary_entry!(realm_native_material_expiry, MaterialExpiry);
native_boundary_entry!(realm_native_snapshot_expiry, SnapshotExpiry);
native_boundary_entry!(realm_native_claim_e2ee_expiry, ClaimExpiry);
native_boundary_entry!(realm_native_query_e2ee_expiry, QueryExpiry);
native_boundary_entry!(realm_native_encrypted_read_e2ee_expiry, EncryptedReadExpiry);
native_boundary_entry!(realm_native_exact_current_floor, ExactCurrentFloor);

pub async fn realm_bridge_runtime(pool: PgPool) {
    realm_native_fixture::run_bridge(pool, false, false, false).await;
}

pub async fn realm_bot_delivery_audit(pool: PgPool) {
    realm_native_fixture::run_bridge(pool, false, true, false).await;
}

pub async fn realm_bridge_restricted_reader_runtime(pool: PgPool) {
    realm_native_fixture::run_bridge(pool, true, false, false).await;
}

pub async fn realm_applet_configuration(pool: PgPool) {
    realm_native_fixture::run_configuration(pool).await;
}

pub async fn realm_bot_consumer(
    pool: PgPool,
    rotate_during_reply: bool,
    consumer: &dyn RealmBotConsumer,
) {
    realm_native_fixture::run_bridge_case_with_consumer(
        pool,
        false,
        true,
        rotate_during_reply,
        false,
        0,
        Some(consumer),
    )
    .await;
}

pub async fn realm_runtime_mls_handoff(pool: PgPool) {
    realm_native_fixture::run_bridge_case(pool, false, false, false, true, 0).await;
}

/// Compose the existing application against the fixture's registered store.
pub fn completion_application(
    state: &AppState,
) -> coland_services::authority_commit::AuthorityCommitApplication {
    coland_services::authority_commit::AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::from_shared(state.test_persistence()),
        state.config().to_device_queue_capacity,
    )
}

pub async fn realm_creation_completion_fixture(
    pool: PgPool,
) -> realm_native_fixture::CompletionFixture {
    Box::pin(realm_native_fixture::completion_fixture(pool, 1)).await
}

pub async fn realm_creation_completion_fixtures(
    pool: PgPool,
    count: usize,
) -> realm_native_fixture::CompletionFixture {
    Box::pin(realm_native_fixture::completion_fixture(pool, count)).await
}

pub async fn realm_bridge_completion_receiver(pool: PgPool) {
    realm_native_fixture::run_bridge_recipient_mode(pool, false, 3).await;
}

/// Real initial Device and KeyPackage accepted-outcome persistence recovery.
pub async fn realm_native_runtime_recovery(pool: PgPool) {
    realm_native_fixture::run_bridge_recipient_mode(pool, false, 4).await;
}

pub async fn widget_inventory_native_install_and_revoke() {
    applet_widget_inventory_fixture::run_widget_inventory().await;
}

pub async fn realm_bridge_welcome_recovery_boundaries(pool: PgPool) {
    realm_native_fixture::run_bridge_recipient_mode(pool, false, 1).await;
}

pub async fn realm_native_bridge_epoch_ack_recovery(pool: PgPool) {
    realm_native_fixture::boxed_step(|| {
        realm_native_fixture::bridge_epoch_ack_loss_recovers_original(pool)
    })
    .await;
}

pub async fn retired_bot_preview(pool: PgPool) {
    realm_native_fixture::run_retired_bot_preview(pool).await;
}
