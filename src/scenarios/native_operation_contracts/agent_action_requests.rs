//! Controller-private descriptors and their independently signed cross-Station settlement.
use arkret_wire::{AgentActionRequestDecision, AgentActionRequestPage, EventKind, ScopeRef};
use reqwest::StatusCode;

use super::*;
use crate::harness::deployment::actual_agent_deployment;
use crate::harness::{CanonicalJsonBody, expect_json};
use crate::scenarios::agent_runtime_live::{
    AgentRuntimeSession, AgentSessionIssuer, requested_scope, unique_uuid7,
};
use crate::scenarios::human_device_producer_live as human;

const SCOPE: [&str; 3] = [
    "ak.peer.agent.action_request.command.settle.v1",
    "ak.self.agent.action_request.command.settle.v1",
    "ak.self.agent.action_request.read.list.v1",
];
const LIST: &str = "/_arkret/self/agent-action-requests";
const SETTLE: &str = "/_arkret/self/agent-action-requests/settle";

async fn exercise() -> Result<Value> {
    let mut h = actual_agent_deployment("native-action-home").await?;
    let mut g = actual_agent_deployment("native-action-governor").await?;
    ensure!(h.station.service_id() != g.station.service_id() && h.account != g.account);
    h.station
        .restart_with_federation_mesh(&[g.station.url("")])
        .await?;
    g.station
        .restart_with_federation_mesh(&[h.station.url("")])
        .await?;
    let controller = super::mls_interop::member(h.controller.clone(), h.station.service_id())?;
    let created = g
        .controller
        .create_realm_with(json!({
            "title":"Native remote agent action",
            "public":false,
            "join_rule":"public",
            "plaintext_visible_services":[g.station.service_id(),h.station.service_id()]
        }))
        .await?;
    let realm: arkret_wire::RealmId = serde_json::from_value(created["realm_id"].clone())?;
    let strand: arkret_wire::StrandId =
        serde_json::from_value(created["default_strand_id"].clone())?;
    human::prepare_join(
        &h.controller,
        realm.as_str(),
        &g.station,
        &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
        arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = h
        .controller
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                h.account.clone(),
                arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,
                "native remote controller",
            )?,
        )
        .await?;
    human::submit_and_expect_commit(&h.controller, &h.account, controller.device.as_str(), &join)
        .await?;
    let actions = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        "ak.self.actor_private_events.command.submit.v1",
    ])?;
    let scope = requested_scope(&actions.iter().map(String::as_str).collect::<Vec<_>>())?;
    let agent = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_direct_observed(
            &h.station,
            AgentSessionIssuer::Coauth {
                base: h.coauth.base_url(),
                database_url: &h.coauth.pg.connect_url,
            },
            &h.controller,
            &h.account,
            "native-request-agent",
            scope,
        )
    })
    .await?;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let deadline = now + jiff::SignedDuration::from_secs(5);
    let target = json!({"kind":"strand", "realm_id":realm, "object_ref":strand});
    let proposal = json!({"action":"ak.message.create", "target":target, "text":"unapproved"});
    let request = serde_json::from_value(json!({
        "request_id":format!("ak:request:{}", unique_uuid7()),
        "agent_id":agent.agent_account.principal_id,
        "controller_account_id":h.account,
        "proposed_action":"ak.message.create",
        "target":target,
        "request_canonical_digest":arkret_canonical::canonical_sha256(&proposal)?,
        "expires_at":arkret_canonical::format_timestamp_canonical(deadline)
    }))?;
    let draft =
        arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::AgentActionRequest>::new(
            ScopeRef::Realm {
                realm_id: agent.agent_pcr.clone(),
            },
            arkret_wire::ActorId::account(agent.agent_account.clone()),
            request,
        )?;
    let event = crate::scenarios::agent_runtime_live::sign(
        draft.author_with_digest_suite(now, agent.agent_pcr.digest_suite_code().digest_suite())?,
        &agent.verification_method,
        agent.runtime_key.to_bytes(),
    )?;
    let submitted = crate::harness::send_recorded(
        agent
            .runtime
            .post("/_arkret/self/actor-private-events")
            .canonical_json(&arkret_wire::ActorPrivateEventSubmitRequestBody {
                event: event.clone(),
            })?,
    )
    .await?;
    ensure!(
        submitted.status.is_success(),
        "private action request: {}",
        submitted.context()
    );
    let page: AgentActionRequestPage =
        serde_json::from_value(expect_json(h.controller.get(LIST), StatusCode::OK).await?)?;
    let item = page
        .requests
        .into_iter()
        .find(|r| r.attestation.request_event_id == event.event_id && r.terminal_decision.is_none())
        .context("missing pending native descriptor")?;
    let descriptor = item.attestation;
    descriptor.verify_descriptor(&item.descriptor)?;
    ensure!(
        descriptor.controller_account_id == h.account
            && descriptor.agent_id == agent.agent_account.principal_id
            && descriptor.target_realm_id == realm
            && descriptor.request_expires_at == deadline
    );
    let body = arkret_wire::SelfAgentActionRequestSettleRequestBody {
        agent_id: descriptor.agent_id.clone(),
        request_id: item.descriptor.request_id.clone(),
    };
    let peer_body = arkret_wire::PeerAgentActionRequestSettleRequestBody {
        attestation: descriptor.clone(),
    };
    let refused =
        crate::harness::send_recorded(g.controller.post(SETTLE).canonical_json(&body)?).await?;
    ensure!(
        refused.status == StatusCode::NOT_FOUND,
        "wrong controller settled a private request: {}",
        refused.context()
    );
    let denial: arkret_wire::Problem = serde_json::from_value(refused.json()?)?;
    ensure!(denial.code() == arkret_wire::ErrorCode::NOT_FOUND);
    let delay = deadline.as_millisecond() - arkret_canonical::Timestamp::now().as_millisecond();
    if delay >= 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay as u64 + 10)).await;
    }
    let decision = expect_json(
        h.controller.post(SETTLE).canonical_json(&body)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(
        matches!(serde_json::from_value::<AgentActionRequestDecision>(decision.clone())?,AgentActionRequestDecision::ClosedExpired{request_event_id,committed_at,..} if request_event_id==event.event_id && committed_at>deadline)
    );
    let peer = super::peer_keypackage_claims::peer(
        &g.station,
        &h.station,
        "/_arkret/peer/agent-action-requests/settle",
        &peer_body,
        None,
    )
    .await?;
    let replay = expect_json(
        h.controller.post(SETTLE).canonical_json(&body)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(
        peer == decision && replay == decision,
        "settlement replay changed its terminal"
    );
    let settled: AgentActionRequestPage =
        serde_json::from_value(expect_json(h.controller.get(LIST), StatusCode::OK).await?)?;
    ensure!(
        settled.requests.len() == 1
            && settled.requests[0].attestation == descriptor
            && settled.requests[0].descriptor == item.descriptor
            && serde_json::to_value(&settled.requests[0].terminal_decision)? == decision,
        "home readback does not preserve the terminal decision"
    );
    let home = h
        .station
        .owned_database_url()
        .context("home database")?
        .to_owned();
    let governor = g
        .station
        .owned_database_url()
        .context("governor database")?
        .to_owned();
    let id = event.event_id.to_string();
    let originals = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut home = postgres::Client::connect(&home, postgres::NoTls)?;
        let mut governor = postgres::Client::connect(&governor, postgres::NoTls)?;
        let h = home.query_one(
            "SELECT request, attestation, terminal_decision FROM agent_action_requests
             WHERE accepted_event_id=$1 AND workflow_state='closed_expired'",
            &[&id],
        )?;
        let g = governor.query_one(
            "SELECT attestation, decision FROM agent_action_request_terminals
             WHERE request_event_id=$1 AND decision_kind='closed_expired' AND request_id IS NULL AND commit_id IS NULL AND stream_position IS NULL",
            &[&id],
        )?;
        Ok(json!({
            "request":h.get::<_, Value>(0),
            "home_attestation":h.get::<_, Value>(1),
            "home_terminal":h.get::<_, Value>(2),
            "governor_attestation":g.get::<_, Value>(0),
            "governor_terminal":g.get::<_, Value>(1)
        }))
    })
    .await??;
    ensure!(
        originals["home_terminal"] == decision
            && originals["governor_terminal"] == decision
            && originals["home_attestation"] == serde_json::to_value(&descriptor)?
            && originals["governor_attestation"] == originals["home_attestation"]
    );
    Ok(json!({
        "case":"agent_action_requests",
        "scope":SCOPE,
        "request_event":event,
        "denial":denial,
        "proposal":proposal,
        "originals":originals,
        "home":h.station.service_id(),
        "governor":g.station.service_id(),
        "home_domain":h.station.trust_domain(),
        "governor_domain":g.station.trust_domain(),
        "processes":[
            h.coauth.server.native_process_identity()?, h.station.native_process_identity()?,
            g.coauth.server.native_process_identity()?, g.station.native_process_identity()?
        ]
    }))
}

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(crate::harness::heap_future(exercise)).await;
    retain_attempt("agent-action-requests", &observations)?;
    let mut artifact = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    let mut proofs = std::collections::BTreeSet::new();
    let mut holders = std::collections::BTreeSet::new();
    for row in observations
        .exchanges
        .iter()
        .filter(|row| SCOPE[1..].contains(&row.operation_id.as_str()))
    {
        let headers = &row.explicit_request_headers;
        let token = headers
            .get("authorization")
            .and_then(|v| v.strip_prefix("DPoP "))
            .context("missing controller credential")?;
        let proof = arkret_signatures::dpop::verify_dpop_proof(
            &arkret_signatures::dpop::DpopVerificationRequest {
                proof_jwt: headers.get("dpop").context("controller proof")?,
                method: &row.method,
                htu: &row.url,
                access_token: Some(token),
                expected_nonce: None,
                now: row.observed_at.parse()?,
                max_age: jiff::SignedDuration::from_secs(60),
                max_future_skew: jiff::SignedDuration::from_secs(5),
            },
        )?;
        ensure!(proofs.insert(proof.claims.jti), "recycled controller proof");
        holders.insert(proof.jkt);
    }
    ensure!(
        proofs.len() == 4 && holders.len() == 1,
        "controller holder changed during settlement"
    );
    let descriptor: arkret_wire::HomeRequestAttestation =
        serde_json::from_value(artifact["originals"]["home_attestation"].clone())?;
    let exchange = original_exchange(&observations, SCOPE[0])?;
    let mut required = Vec::new();
    if artifact["home_domain"] != artifact["governor_domain"] {
        for name in ["source-trust-domain", "destination-trust-domain"] {
            required.push(arkret_signatures::http_signature::Component::Header(
                name.into(),
            ));
        }
    }
    verify_native_station_http_request(&observations, exchange, &required)?;
    let key = native_station_key(
        &observations,
        &descriptor.verification_method,
        exchange.observed_at.parse()?,
    )?;
    arkret_signatures::agent::verify_home_request_attestation(
        &descriptor,
        &descriptor.controller_account_id,
        &descriptor.target_realm_id,
        &descriptor.verification_method,
        &key,
    )?;
    artifact["observations"] = json!(observations);
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("agent-action-requests.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
