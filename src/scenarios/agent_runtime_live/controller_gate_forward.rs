//! Live inter-process verification of Coauth Controller Gate issuance,
//! Origin same-cut persistence, and cross-station Governance enforcement.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context as _, Result, bail, ensure};
use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
use arkret_models_collaboration::events_payloads::{ContentBlock, MessageCreatePayload};
use arkret_models_identity::AgentProducerEvidence;
use arkret_models_identity::agent_signer_evidence::{
    ControllerAccountGateAttestation, ControllerAccountGateAttestationIssueResponseBody,
    ControllerAccountGateIssuanceInput,
};
use arkret_models_kernel::authority_commit::{
    AuthorityForwardBranch, PeerAuthorityForwardEventRequestBody,
};
use arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope;
use arkret_wire::{
    ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, DidCoreId, ErrorCode, Event,
    EventAdmissionSubmission, EventKind, Problem, RealmId, RequestId, ScopeRef, SemanticRef,
    ServiceOperationId, StrandId,
};
use reqwest::StatusCode;
use salvo::affix_state;
use salvo::prelude::{Depot, Request, Response, Router, StatusCode as SalvoStatusCode, handler};
use serde_json::json;

use super::coauth_session_evidence::issue_runtime_session_outcome;
use super::cross_station_agent_join::{agent_join_event, controller_join, independent_stations};
use super::{
    AgentRuntimeSession, AgentSessionIssuer, RUNTIME_FRAGMENT, requested_scope, runtime_operations,
};
use crate::harness::deployment::{ActualAgentDeployment, additional_controller};
use crate::harness::{CanonicalJsonBody, TestActorClient};
use crate::scenarios::_helpers::mock_http::{MockServer, spawn_mock};
use crate::scenarios::human_device_producer_live::{
    ensure_commit_signed_by, ensure_same_commit, submit_and_expect_commit, wait_for_committed,
};

const REAL_INTERNAL_SECRET: &str = "cotest-real-agent-session";

struct CrossStationAgentFixture {
    home: ActualAgentDeployment,
    governor: ActualAgentDeployment,
    realm: RealmId,
    strand: StrandId,
    agent: AgentRuntimeSession,
    grant_id: String,
    runtime: TestActorClient,
}

impl CrossStationAgentFixture {
    async fn setup() -> Result<Self> {
        let (home, governor) = independent_stations(None).await?;
        let created = governor
            .controller
            .create_realm_with(json!({
                "title": "Controller gate live Realm",
                "public": false,
                "join_rule": "public",
                "plaintext_visible_services": [home.station.service_id(), governor.station.service_id()]
            }))
            .await
            .context("G: create cross-station governed Realm")?;
        let realm = RealmId::new(created["realm_id"].as_str().context("G realm_id")?)?;
        let strand = StrandId::new(
            created["default_strand_id"]
                .as_str()
                .context("G default_strand_id")?,
        )?;
        let controller_membership = controller_join(&home, &governor, &realm)
            .await
            .context("H to G: controller join")?;
        let mut draft = runtime_operations().to_vec();
        draft.extend([
            ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            "ak.message.create",
        ]);
        let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope(draft)?;
        let actions: Vec<_> = operations.iter().map(String::as_str).collect();
        let mut scope = requested_scope(&actions)?;
        scope.resources.push(serde_json::from_value(json!({
            "kind": "realm",
            "realm_id": realm
        }))?);
        let agent = AgentRuntimeSession::establish_direct_observed(
            &home.station,
            AgentSessionIssuer::Coauth {
                base: home.coauth.base_url(),
                database_url: &home.coauth.pg.connect_url,
            },
            &home.controller,
            &home.account,
            "controller-gate-agent",
            scope,
        )
        .await
        .context("H: establish Agent runtime session")?;

        let join_event =
            agent_join_event(&home, &agent, &realm, &controller_membership.event_ref).await?;
        let agent_join_commit = submit_and_expect_commit(
            &home.controller,
            &home.account,
            &home.controller.device_id,
            &join_event,
        )
        .await
        .context("H to G: Agent join")?;
        ensure_commit_signed_by(&agent_join_commit, &governor.station)?;
        ensure_same_commit(
            &agent_join_commit,
            &wait_for_committed(&governor.controller, &join_event.event_id).await?,
        )?;
        ensure_same_commit(
            &agent_join_commit,
            &wait_for_committed(&home.controller, &join_event.event_id).await?,
        )?;

        let mode_event = home
            .controller
            .author_event(
                realm.as_str(),
                "ak.agent.interaction.set",
                serde_json::to_value(
                    arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
                        agent_account_id: agent.agent_account.clone(),
                        interaction_mode:
                            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
                        expected_commit_id: None,
                    },
                )?,
            )
            .await?;
        let public_commit = submit_and_expect_commit(
            &home.controller,
            &home.account,
            &home.controller.device_id,
            &mode_event,
        )
        .await
        .context("H to G: controller explicitly publishes Agent interaction mode")?;
        ensure_commit_signed_by(&public_commit, &governor.station)?;
        ensure_same_commit(
            &public_commit,
            &wait_for_committed(&governor.controller, &mode_event.event_id).await?,
        )?;
        ensure_same_commit(
            &public_commit,
            &wait_for_committed(&home.controller, &mode_event.event_id).await?,
        )?;

        governor
            .controller
            .grant_realm_actions_to_client(realm.as_str(), &home.controller, &["ak.message.create"])
            .await?;
        let issuer_authority = arkret::IssuerAuthorityRef::OwnedAgent {
            realm_id: realm.clone(),
            controller_account_id: home.account.clone(),
            controller_join_event_id: controller_membership.event_ref.clone(),
            agent_join_event_id: agent_join_commit.event_ref.clone(),
        };
        let grant_event = home
            .controller
            .author_event(
                realm.as_str(),
                EventKind::CapabilityGrant.as_str(),
                json!({
                    "grant": {
                        "schema": "ak.schema.capability.v1",
                        "realm_id": realm,
                        "issuer_actor_id": ActorId::account(home.account.clone()),
                        "subject": ActorId::account(agent.agent_account.clone()),
                        "actions": ["ak.message.create"],
                        "resources": [{"kind": "realm", "realm_id": realm}],
                        "constraints": [{
                            "constraint_kind": "authority_control",
                            "effect": "allow",
                            "max_authority_depth": 0,
                            "authority_regrant_allowed": false
                        }],
                        "issuer_authority_refs": [issuer_authority],
                        "issued_at": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
                    }
                }),
            )
            .await?;
        let grant_commit = submit_and_expect_commit(
            &home.controller,
            &home.account,
            &home.controller.device_id,
            &grant_event,
        )
        .await
        .context("H to G: terminal capability grant")?;
        ensure_commit_signed_by(&grant_commit, &governor.station)?;
        ensure_same_commit(
            &grant_commit,
            &wait_for_committed(&governor.controller, &grant_event.event_id).await?,
        )?;
        let grant_id =
            arkret_identifiers::GrantId::from_event_id(&grant_event.event_id).to_string();

        home.controller
            .set_agent_participation(&AgentParticipationSetPayload {
                agent_id: agent.agent_account.principal_id.clone(),
                target_scope: arkret_models_identity::ParticipationScope::Realm {
                    realm_id: realm.clone(),
                },
                selection: arkret_models_identity::ParticipationBits {
                    message_creation_allowed: true,
                    ..arkret_models_identity::ParticipationBits::NONE
                },
                expected_server_revision: 0,
            })
            .await?;

        let (outcome, request) = issue_runtime_session_outcome(
            &home.station,
            home.coauth.base_url(),
            &home.coauth.pg.connect_url,
            &agent.agent_account.principal_id,
            &agent.key_authorization,
            &agent.verification_method,
            &agent.runtime_key,
            &actions,
            RequestedAgentSessionGrantScope {
                realm_ids: vec![realm.clone()],
                strand_ids: vec![],
                track_names: vec![],
            },
        )
        .await
        .context("H: issue Agent runtime SessionGrant")?;
        ensure!(
            outcome
                .granted_scope
                .iter()
                .any(|action| action == "ak.message.create"),
            "issued SessionGrant omitted ak.message.create: {:?}",
            outcome.granted_scope
        );
        let runtime = home
            .station
            .client_with_issued_agent_session(
                agent.agent_did.as_str(),
                RUNTIME_FRAGMENT,
                agent.runtime_key.clone(),
                home.coauth.base_url(),
                request,
                outcome,
            )
            .await?;

        Ok(Self {
            home,
            governor,
            realm,
            strand,
            agent,
            grant_id,
            runtime,
        })
    }

    fn author_message(&self, body: &str) -> Result<Event> {
        let payload = MessageCreatePayload::with_content(
            self.strand.clone(),
            "discussion",
            ContentBlock::text(body),
        );
        self.agent.author_scoped_event(
            EventKind::MessageCreate,
            ScopeRef::Realm {
                realm_id: self.realm.clone(),
            },
            serde_json::to_value(payload)?,
            vec![SemanticRef::new(
                self.grant_id.clone(),
                arkret_wire::SEMANTIC_REF_ROLE_AUTHORIZED_BY,
            )],
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct CoauthGateIssuanceRow {
    request_id: String,
    principal_id: String,
    agent_authority_id: String,
    canonical_outcome: Option<Vec<u8>>,
    outcome_digest: Option<String>,
    is_committed: bool,
}

async fn coauth_gate_issuances(database: &str) -> Result<Vec<CoauthGateIssuanceRow>> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut client = postgres::Client::connect(&database, postgres::NoTls)?;
        let rows = client.query(
            "SELECT request_id::text, principal_id, agent_authority_id, \
             canonical_outcome, \
             outcome_digest, committed_at IS NOT NULL AS is_committed \
             FROM controller_gate_attestation_issuances \
             ORDER BY created_at ASC, request_id ASC",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| CoauthGateIssuanceRow {
                request_id: row.get(0),
                principal_id: row.get(1),
                agent_authority_id: row.get(2),
                canonical_outcome: row.get(3),
                outcome_digest: row.get(4),
                is_committed: row.get(5),
            })
            .collect())
    })
    .await?
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ColandTableCounts {
    agent_origin_forward_evidence: i64,
    canonical_events: i64,
    stream_commits: i64,
    authority_forward_attempts: i64,
}

async fn coland_counts(database: &str) -> Result<ColandTableCounts> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut client = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = client.query_one(
            "SELECT \
             (SELECT count(*) FROM agent_origin_forward_evidence), \
             (SELECT count(*) FROM canonical_events), \
             (SELECT count(*) FROM stream_commits), \
             (SELECT count(*) FROM authority_forward_attempts)",
            &[],
        )?;
        Ok(ColandTableCounts {
            agent_origin_forward_evidence: row.get(0),
            canonical_events: row.get(1),
            stream_commits: row.get(2),
            authority_forward_attempts: row.get(3),
        })
    })
    .await?
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EventFootprint {
    evidence_rows: i64,
    canonical_event_rows: i64,
    committed_event_rows: i64,
    stream_commit_rows: i64,
    forward_attempt_rows: i64,
}

async fn coland_event_footprint(database: &str, event: &Event) -> Result<EventFootprint> {
    let database = database.to_owned();
    let event_id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut client = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = client.query_one(
            "SELECT \
             (SELECT count(*) FROM agent_origin_forward_evidence WHERE event_id = $1), \
             (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id' = $1), \
             (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id' = $1 AND state = 'committed'), \
             (SELECT count(*) FROM stream_commits WHERE commit_json->>'event_id' = $1), \
             (SELECT count(*) FROM authority_forward_attempts a JOIN canonical_events e ON e.pk = a.event_pk WHERE e.envelope->>'event_id' = $1)",
            &[&event_id],
        )?;
        Ok(EventFootprint {
            evidence_rows: row.get(0),
            canonical_event_rows: row.get(1),
            committed_event_rows: row.get(2),
            stream_commit_rows: row.get(3),
            forward_attempt_rows: row.get(4),
        })
    })
    .await?
}

async fn origin_evidence_for_event(
    database: &str,
    event: &Event,
) -> Result<(AgentProducerEvidence, arkret_wire::EndpointAuthBundleEntry)> {
    let database = database.to_owned();
    let event_id = event.event_id.to_string();
    let value: serde_json::Value = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut client = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = client.query_one(
            "SELECT jsonb_build_array(e.evidence_json,b.original) FROM agent_origin_forward_evidence e JOIN endpoint_authority_bundles b ON b.bundle_id=e.evidence_json->>'endpoint_bundle_id' WHERE e.event_id = $1",
            &[&event_id],
        )?;
        Ok(row.get(0))
    })
    .await??;
    Ok(serde_json::from_value(value)?)
}

async fn request_gate_directly(
    coauth_base_url: &str,
    bearer: &str,
    principal_id: &DidCoreId,
    agent_authority_id: &DidCoreId,
) -> Result<(StatusCode, Vec<u8>)> {
    let input = ControllerAccountGateIssuanceInput {
        request_id: RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond().max(0) as u64,
        ),
        principal_id: principal_id.clone(),
        agent_authority_id: agent_authority_id.clone(),
    };
    let ca = std::env::var_os("COTEST_RUN_SCOPED_CA_PEM").context("native issuer CA")?;
    let client = reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?)
        .timeout(std::time::Duration::from_secs(10))
        .build()?;
    let response = client
        .post(format!(
            "{coauth_base_url}/_coauth/internal/controller-gate-attestations"
        ))
        .bearer_auth(bearer)
        .header("content-type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(&input)?)
        .send()
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?.to_vec();
    Ok((status, bytes))
}

#[derive(Clone)]
struct CoauthProxyState {
    upstream_base: String,
    client: reqwest::Client,
    override_gate_bearer: Option<String>,
    substitute_gate: Option<ControllerAccountGateAttestation>,
    gate_calls: Arc<AtomicUsize>,
}

#[handler]
async fn proxy_coauth_request(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = depot.get_typed::<CoauthProxyState>().unwrap().clone();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path().to_owned(), |pq| pq.as_str().to_owned());
    let is_gate_path = req.uri().path() == "/_coauth/internal/controller-gate-attestations";
    if is_gate_path {
        state.gate_calls.fetch_add(1, Ordering::SeqCst);
    }

    let method = reqwest::Method::from_bytes(req.method().as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);
    let body = match req.payload().await {
        Ok(bytes) => bytes.to_vec(),
        Err(error) => {
            res.status_code(SalvoStatusCode::BAD_REQUEST);
            res.render(format!("proxy payload read error: {error}"));
            return;
        }
    };

    let target = format!("{}{}", state.upstream_base, path_and_query);
    let mut outbound = state.client.request(method, target).body(body);
    for (name, value) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "host" || lower == "content-length" {
            continue;
        }
        if is_gate_path && lower == "authorization" && state.override_gate_bearer.is_some() {
            continue;
        }
        if let Ok(header_name) = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(header_val) = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
        {
            outbound = outbound.header(header_name, header_val);
        }
    }
    if is_gate_path && let Some(secret) = &state.override_gate_bearer {
        outbound = outbound.header("authorization", format!("Bearer {secret}"));
    }

    let upstream = match outbound.send().await {
        Ok(resp) => resp,
        Err(error) => {
            res.status_code(SalvoStatusCode::BAD_GATEWAY);
            res.render(format!("upstream error: {error}"));
            return;
        }
    };
    let status = upstream.status();
    let headers = upstream.headers().clone();
    let mut bytes = match upstream.bytes().await {
        Ok(bytes) => bytes.to_vec(),
        Err(error) => {
            res.status_code(SalvoStatusCode::BAD_GATEWAY);
            res.render(format!("upstream body error: {error}"));
            return;
        }
    };

    if is_gate_path
        && status.is_success()
        && let Some(substitute) = &state.substitute_gate
        && let Ok(mut outcome) =
            serde_json::from_slice::<ControllerAccountGateAttestationIssueResponseBody>(&bytes)
    {
        outcome.controller_account_gate_attestation = substitute.clone();
        if let Ok(rewritten) = arkret_canonical::canonical_json_bytes(&outcome) {
            bytes = rewritten;
        }
    }

    res.status_code(SalvoStatusCode::from_u16(status.as_u16()).unwrap_or(SalvoStatusCode::OK));
    for (name, value) in &headers {
        let lower = name.as_str().to_ascii_lowercase();
        if lower == "content-length" || lower == "transfer-encoding" {
            continue;
        }
        if let Ok(header_name) = salvo::http::HeaderName::from_bytes(name.as_str().as_bytes())
            && let Ok(header_val) = salvo::http::HeaderValue::from_bytes(value.as_bytes())
        {
            res.headers_mut().append(header_name, header_val);
        }
    }
    let _ = res.write_body(bytes);
}

async fn spawn_coauth_proxy(
    upstream_base: &str,
    override_gate_bearer: Option<String>,
    substitute_gate: Option<ControllerAccountGateAttestation>,
) -> Result<(MockServer, String, Arc<AtomicUsize>)> {
    let gate_calls = Arc::new(AtomicUsize::new(0));
    let state = CoauthProxyState {
        upstream_base: upstream_base.trim_end_matches('/').to_owned(),
        client: reqwest::Client::builder()
            .tls_backend_rustls()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(
                std::env::var_os("COTEST_RUN_SCOPED_CA_PEM").context("native issuer CA")?,
            )?)?)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()?,
        override_gate_bearer,
        substitute_gate,
        gate_calls: Arc::clone(&gate_calls),
    };
    let router = Router::new()
        .hoop(affix_state::inject(state))
        .push(Router::with_path("{**rest}").goal(proxy_coauth_request));
    let server = spawn_mock(router).await?;
    let base_url = format!("http://{}", server.addr());
    Ok((server, base_url, gate_calls))
}

pub async fn run_controller_gate_actual_issuance_and_cross_station_forward() -> Result<()> {
    let fixture = CrossStationAgentFixture::setup().await?;
    let home_db = fixture
        .home
        .station
        .owned_database_url()
        .context("H database")?;
    let governor_db = fixture
        .governor
        .station
        .owned_database_url()
        .context("G database")?;
    let coauth_h_before = coauth_gate_issuances(&fixture.home.coauth.pg.connect_url).await?;
    let event = fixture.author_message("Controller gate positive cross-station event")?;

    let response = fixture
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(event.clone()))?
        .send()
        .await?;
    if response.status() != StatusCode::OK {
        let status = response.status();
        let body = response.text().await.unwrap_or_default();
        bail!("governed cross-station Agent submission failed: {status} ({body})");
    }
    let body: AuthoritySubmitResponseBody = response.json().await?;
    let AuthoritySubmitResponseBody::Accepted { status, commit } = body else {
        bail!("expected accepted commit for Agent submission: {body:?}");
    };
    ensure!(
        status == AuthorityCommitStatus::Committed && commit.event_ref == event.event_id,
        "unexpected commit outcome: {status:?} / {:?}",
        commit.event_ref
    );
    ensure_commit_signed_by(&commit, &fixture.governor.station)?;
    ensure_same_commit(
        &commit,
        &wait_for_committed(&fixture.governor.controller, &event.event_id).await?,
    )?;
    ensure_same_commit(
        &commit,
        &wait_for_committed(&fixture.home.controller, &event.event_id).await?,
    )?;

    let coauth_h_after = coauth_gate_issuances(&fixture.home.coauth.pg.connect_url).await?;
    ensure!(
        coauth_h_after.len() == coauth_h_before.len() + 1,
        "expected exactly 1 new controller_gate_attestation_issuances row in coauth_h (before={}, after={})",
        coauth_h_before.len(),
        coauth_h_after.len()
    );
    let issued = coauth_h_after
        .last()
        .context("missing issued gate row in coauth_h")?;
    ensure!(
        issued.is_committed,
        "controller gate issuance row must be committed"
    );
    ensure!(
        issued.principal_id == fixture.home.account.principal_id.as_str()
            && issued.agent_authority_id == fixture.home.station.service_id().as_str(),
        "issued gate row coordinates mismatch: {issued:?}"
    );
    let outcome_bytes = issued
        .canonical_outcome
        .as_deref()
        .context("canonical_outcome missing")?;
    let outcome: ControllerAccountGateAttestationIssueResponseBody =
        serde_json::from_slice(outcome_bytes)?;
    ensure!(
        outcome.controller_account_gate_attestation.principal_id
            == fixture.home.account.principal_id,
        "committed gate attestation principal_id mismatch"
    );

    let home_footprint = coland_event_footprint(home_db, &event).await?;
    ensure!(
        home_footprint.evidence_rows == 1 && home_footprint.canonical_event_rows == 1,
        "coland_h must retain agent_origin_forward_evidence and canonical_events: {home_footprint:?}"
    );
    let governor_footprint = coland_event_footprint(governor_db, &event).await?;
    ensure!(
        governor_footprint.committed_event_rows == 1 && governor_footprint.stream_commit_rows == 1,
        "governor must accept and commit canonical_events and stream_commits: {governor_footprint:?}"
    );
    Ok(())
}

pub async fn run_controller_gate_wrong_internal_secret_refuses_with_zero_writes() -> Result<()> {
    let mut fixture = CrossStationAgentFixture::setup().await?;
    let home_db = fixture
        .home
        .station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    let coauth_db = fixture.home.coauth.pg.connect_url.clone();

    let (direct_status, _) = request_gate_directly(
        fixture.home.coauth.base_url(),
        "wrong-internal-gate-secret",
        &fixture.home.account.principal_id,
        fixture.home.station.service_id(),
    )
    .await?;
    ensure!(
        direct_status == StatusCode::NOT_FOUND,
        "coauth_h must refuse wrong bearer on controller gate route, got {direct_status}"
    );

    let coauth_before = coauth_gate_issuances(&coauth_db).await?;
    let coland_before = coland_counts(&home_db).await?;

    fixture
        .home
        .station
        .restart_with_internal_authority_shared_secret("wrong-internal-gate-secret")
        .await?;
    let mismatch_event = fixture.author_message("Wrong internal secret must fail closed")?;
    let response = fixture
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(mismatch_event.clone()))?
        .send()
        .await?;
    ensure!(
        !response.status().is_success(),
        "mismatched internal secret must refuse submission, got {}",
        response.status()
    );
    ensure!(
        coauth_gate_issuances(&coauth_db).await? == coauth_before,
        "coauth_h must have zero new controller gate writes on mismatched secret"
    );
    ensure!(
        coland_counts(&home_db).await? == coland_before,
        "coland_h must have zero new writes on mismatched secret"
    );
    let mismatch_footprint = coland_event_footprint(&home_db, &mismatch_event).await?;
    ensure!(
        mismatch_footprint.evidence_rows == 0
            && mismatch_footprint.canonical_event_rows == 0
            && mismatch_footprint.stream_commit_rows == 0
            && mismatch_footprint.forward_attempt_rows == 0,
        "coland_h wrote unexpected rows on mismatched secret: {mismatch_footprint:?}"
    );

    // Also prove the isolated controller-gate channel failure with valid session
    // introspection via a transparent proxy that alters only the gate bearer.
    let (_proxy, proxy_url, gate_calls) = spawn_coauth_proxy(
        fixture.home.coauth.base_url(),
        Some("wrong-gate-only-secret".to_owned()),
        None,
    )
    .await?;
    fixture
        .home
        .station
        .restart_with_internal_authority_shared_secret(REAL_INTERNAL_SECRET)
        .await?;
    fixture
        .home
        .station
        .restart_with_account_authority_url(&proxy_url)
        .await?;
    let gate_only_event = fixture.author_message("Wrong controller gate bearer only")?;
    let response = fixture
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(gate_only_event.clone()))?
        .send()
        .await?;
    ensure!(
        !response.status().is_success(),
        "wrong controller gate bearer must refuse submission, got {}",
        response.status()
    );
    ensure!(
        gate_calls.load(Ordering::SeqCst) >= 1,
        "submission must reach the controller gate endpoint"
    );
    ensure!(
        coauth_gate_issuances(&coauth_db).await? == coauth_before,
        "coauth_h must have zero new controller gate writes on gate bearer mismatch"
    );
    ensure!(
        coland_counts(&home_db).await? == coland_before,
        "coland_h must have zero new writes on gate bearer mismatch"
    );
    Ok(())
}

pub async fn run_controller_gate_substituted_controller_rejected_at_origin_and_governance()
-> Result<()> {
    let mut fixture = CrossStationAgentFixture::setup().await?;
    let home_db = fixture
        .home
        .station
        .owned_database_url()
        .context("H database")?
        .to_owned();
    let governor_db = fixture
        .governor
        .station
        .owned_database_url()
        .context("G database")?
        .to_owned();

    // Seed one valid forward first so we hold a genuinely signed AgentProducerEvidence
    // from home for the Governance negative test below.
    let seed_event = fixture.author_message("Valid seed event before substitution test")?;
    let seed_response = fixture
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(seed_event.clone()))?
        .send()
        .await?;
    if seed_response.status() != StatusCode::OK {
        let status = seed_response.status();
        let body = seed_response.text().await.unwrap_or_default();
        bail!("seed forward failed: {status} ({body})");
    }
    let (seed_evidence, seed_bundle) = origin_evidence_for_event(&home_db, &seed_event).await?;

    // Onboard a second real controller account on home and obtain a genuinely
    // Coauth-signed ControllerAccountGateAttestation for that account.
    let bob = additional_controller(
        &fixture.home,
        "bob",
        "ak:device:01904100-0000-7000-8000-000000002302",
    )
    .await?;
    let bob_principal = bob
        .principal
        .as_ref()
        .context("second controller principal")?
        .core_id
        .clone();
    let (bob_status, bob_bytes) = request_gate_directly(
        fixture.home.coauth.base_url(),
        REAL_INTERNAL_SECRET,
        &bob_principal,
        fixture.home.station.service_id(),
    )
    .await?;
    ensure!(
        bob_status == StatusCode::OK,
        "coauth_h failed to issue real gate for second controller: {bob_status}"
    );
    let bob_outcome: ControllerAccountGateAttestationIssueResponseBody =
        serde_json::from_slice(&bob_bytes)?;
    let bob_gate = bob_outcome.controller_account_gate_attestation;
    ensure!(bob_gate.principal_id == bob_principal);

    // Origin side: transparent proxy substitutes bob's validly signed gate into
    // alice's Agent request.
    let (_proxy, proxy_url, gate_calls) =
        spawn_coauth_proxy(fixture.home.coauth.base_url(), None, Some(bob_gate)).await?;
    fixture
        .home
        .station
        .restart_with_account_authority_url(&proxy_url)
        .await?;
    let home_before = coland_counts(&home_db).await?;
    let origin_neg_event = fixture.author_message("Origin substituted controller must fail")?;
    let origin_response = fixture
        .runtime
        .post("/_arkret/self/events")
        .canonical_json(&EventAdmissionSubmission::new(origin_neg_event.clone()))?
        .send()
        .await?;
    ensure!(
        !origin_response.status().is_success(),
        "Origin must reject substituted controller gate, got {}",
        origin_response.status()
    );
    ensure!(
        gate_calls.load(Ordering::SeqCst) >= 1,
        "Origin request must pass through the controller gate proxy"
    );
    ensure!(
        coland_counts(&home_db).await? == home_before,
        "coland_h must have zero writes when Origin rejects substituted gate"
    );
    let origin_footprint = coland_event_footprint(&home_db, &origin_neg_event).await?;
    ensure!(
        origin_footprint.evidence_rows == 0
            && origin_footprint.canonical_event_rows == 0
            && origin_footprint.stream_commit_rows == 0
            && origin_footprint.forward_attempt_rows == 0,
        "coland_h persisted rows for rejected substituted gate: {origin_footprint:?}"
    );

    // Governance side: deliver a tampered principal_id in producer_agent_evidence
    // directly to governor's peer authority-forward endpoint.
    let gov_neg_event = fixture.author_message("Governance tampered principal_id must fail")?;
    let mut tampered_evidence = seed_evidence;
    tampered_evidence
        .controller_account_gate_attestation
        .principal_id = bob_principal;
    let peer_body = PeerAuthoritySubmitRequestBody::AuthorityForwardEvent(
        PeerAuthorityForwardEventRequestBody {
            session_anchor_at: None,
            claim_issuer_resolution: None,
            endpoint_auth_bundles: vec![seed_bundle],
            service_resolutions: vec![],
            branch: AuthorityForwardBranch::AuthorityForward,
            event_submission: EventAdmissionSubmission::new(gov_neg_event.clone()),
            mls_group_state_material: None,
            content_backup_sources: None,
            producer_device_evidence: None,
            producer_agent_evidence: Some(tampered_evidence),
            successor_device_evidence: None,
        },
    );
    let governor_before = coland_counts(&governor_db).await?;
    let (gov_status, gov_raw) = fixture
        .governor
        .station
        .signed_peer_post(
            &fixture.home.station,
            "/_arkret/peer/events",
            &arkret_canonical::canonical_json_bytes(&peer_body)?,
            fixture.governor.station.service_id(),
        )
        .await?;
    ensure!(
        gov_status.is_client_error(),
        "governor must reject tampered principal_id with 4xx, got {gov_status}: {}",
        String::from_utf8_lossy(&gov_raw)
    );
    let problem: Problem = serde_json::from_slice(&gov_raw).with_context(|| {
        format!(
            "parse governor problem response: {}",
            String::from_utf8_lossy(&gov_raw)
        )
    })?;
    ensure!(
        problem.error_code() == Some(ErrorCode::SignatureInvalid),
        "governor rejection must occur before Realm authorization as SignatureInvalid, got {:?}",
        problem
    );
    ensure!(
        coland_counts(&governor_db).await? == governor_before,
        "governor must have zero writes when rejecting tampered principal_id"
    );
    let gov_footprint = coland_event_footprint(&governor_db, &gov_neg_event).await?;
    ensure!(
        gov_footprint.evidence_rows == 0
            && gov_footprint.canonical_event_rows == 0
            && gov_footprint.stream_commit_rows == 0
            && gov_footprint.forward_attempt_rows == 0,
        "governor persisted rows for rejected tampered forward: {gov_footprint:?}"
    );
    Ok(())
}
