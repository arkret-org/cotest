//! Direct runtime key claim binding, platform persistence and controller approval.

use std::path::PathBuf;

use arkret_models_collaboration::agent_operations::AgentGetResponseBody;
use arkret_models_collaboration::events_payloads::agent::AgentKeySupersession;
use serde_json::Value;

use super::*;
use crate::harness::CanonicalJsonBody;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

#[path = "binding_mls_evidence.rs"]
mod mls;
pub use mls::run_savfox_mls_recipient;

struct NativeBinding {
    worker: PathBuf,
    home: tempfile::TempDir,
    bootstrap_file: PathBuf,
    service: String,
    candidate: std::sync::Mutex<
        Option<arkret_models_collaboration::agent_operations::AgentRuntimeCandidatePop>,
    >,
}

impl NativeBinding {
    fn runtime_actions(worker: &std::path::Path) -> Result<Vec<String>> {
        let profile = std::process::Command::new(worker)
            .arg("--print-runtime-scope")
            .output()?;
        ensure!(
            profile.status.success(),
            "native Savfox runtime scope unavailable"
        );
        let actions: Vec<String> = serde_json::from_slice(&profile.stdout)?;
        ensure!(!actions.is_empty(), "empty native Savfox runtime scope");
        Ok(actions)
    }

    fn with_executable(
        worker: PathBuf,
        station: &ArkretServer,
        auth_base_url: &str,
        agent_account: &AccountId,
        agent_pcr: &RealmId,
        controller: &AccountId,
        verification_method: &DidUrl,
    ) -> Result<Self> {
        ensure!(worker.is_file(), "native binding worker is absent");
        let actions = Self::runtime_actions(&worker)?;
        let scope = requested_scope(&actions.iter().map(String::as_str).collect::<Vec<_>>())?;
        let target = arkret_models_collaboration::agent_operations::AgentRuntimeTargetConfig {
            station_base_url: station.base_url().to_string(),
            auth_base_url: auth_base_url.to_owned(),
            agent_account_id: agent_account.clone(),
            controller_account_id: controller.clone(),
            principal_control_realm_id: agent_pcr.clone(),
            key_id: arkret_wire::AgentKeyId::new(
                verification_method
                    .as_str()
                    .split_once('#')
                    .context("runtime key fragment")?
                    .1,
            )?,
            controller_device_generation: 1,
            proposed_key_scope: scope,
        };
        let home = tempfile::tempdir()?;
        let bootstrap_file = home.path().join("owned-bootstrap.json");
        std::fs::write(
            &bootstrap_file,
            arkret_canonical::canonical_json_bytes(&json!({
                "target": target,
                "base_url": station.base_url(),
                "auth_base_url": auth_base_url,
                "service_id": station.service_id(),
                "agent_id": agent_account.principal_id,
                "controller": controller,
                "principal_control_realm_id": agent_pcr,
                "verification_method": verification_method,
            }))?,
        )?;
        Ok(Self {
            worker,
            home,
            bootstrap_file,
            candidate: Default::default(),
            service: format!("cotest-agent-binding-{}", unique_uuid7()),
        })
    }

    fn invoke(&self, operation: &str) -> Result<Value> {
        let result_file = self.home.path().join("owned-worker-result.json");
        let child = std::process::Command::new(&self.worker)
            .args([operation])
            .arg(self.home.path())
            .arg(&self.bootstrap_file)
            .arg(&result_file)
            .arg(&self.service)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let pid = child.id();
        let result = child.wait_with_output()?;
        ensure!(
            result.status.success(),
            "native {operation} failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        if operation != "mls-observe" {
            println!("[agent-binding] native_operation={operation} process_id={pid} exit_code=0");
        }
        Ok(serde_json::from_slice(&std::fs::read(result_file)?)?)
    }

    fn candidate_proof(
        &self,
        proposal: EndpointCapabilityProposal,
    ) -> Result<EndpointCapabilityCandidateProof> {
        let pop = self
            .candidate
            .lock()
            .unwrap()
            .clone()
            .context("runtime enrollment missing")?;
        ensure!(
            pop.candidate == proposal.pop_input(),
            "runtime candidate and controller target differ"
        );
        Ok(proposal.with_candidate_pop(pop.candidate_pop_signature)?)
    }

    fn claim(&self, operation: &str) -> Result<arkret_wire::AgentRuntimeKeyClaim> {
        let package: arkret_models_collaboration::agent_operations::AgentRuntimeEnrollmentPackage =
            serde_json::from_value(self.invoke(operation)?)?;
        *self.candidate.lock().unwrap() = Some(package.endpoint_capability_candidate_pop);
        Ok(package.agent_runtime_key_claim)
    }
}

impl Drop for NativeBinding {
    fn drop(&mut self) {
        let _ = std::process::Command::new(&self.worker)
            .arg("cleanup")
            .arg(self.home.path())
            .arg(&self.bootstrap_file)
            .arg(self.home.path().join("owned-cleanup.json"))
            .arg(&self.service)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn author(
    controller: &TestActorClient,
    account: &AccountId,
    agent_account: &AccountId,
    agent_pcr: &RealmId,
    delegation: &EventId,
    payload: &AgentKeyAuthorizePayload,
) -> Result<Event> {
    let principal = controller.principal.as_ref().context("controller device")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    sign(
        arkret_event_draft::build_agent_key_authorize_intent(
            payload,
            ScopeRef::Realm {
                realm_id: agent_pcr.clone(),
            },
            ActorId::account(agent_account.clone()),
            ActorId::account(account.clone()),
            delegation.clone(),
            arkret_canonical::Timestamp::now(),
        )?
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
        &method,
        principal.device_signing_key.to_bytes(),
    )
}

async fn build_claim_submission(
    native: &NativeBinding,
    station: &ArkretServer,
    controller: &TestActorClient,
    account: &AccountId,
    agent: &AgentRuntimeSession,
    verification_method: &DidUrl,
    claim: &arkret_wire::AgentRuntimeKeyClaim,
) -> Result<arkret_wire::EventAdmissionSubmission> {
    let view: AgentGetResponseBody = serde_json::from_value(
        expect_json(
            controller.get(&format!(
                "/_arkret/self/agents/{}",
                agent.agent_account.principal_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AgentGetResponseBody::Controller(ctrl_view) = view else {
        bail!("expected controller Agent projection");
    };
    let accepted = controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let mut payload = AgentKeyAuthorizePayload::try_from(
        accepted.reducer_input().context("original accepted key")?,
    )?;
    let supersedes: Vec<_> = ctrl_view
        .key_state
        .active_authorizations
        .iter()
        .map(|dot| AgentKeySupersession {
            key_id: dot.key_id.clone(),
            authorized_event_ref: dot.authorized_event_ref.clone(),
        })
        .collect();
    payload.supersedes = if supersedes.is_empty() {
        Default::default()
    } else {
        supersedes.into()
    };
    payload.key_id = NonEmptyString::new(
        verification_method
            .as_str()
            .split_once('#')
            .context("runtime key fragment")?
            .1,
    )
    .map_err(anyhow::Error::msg)?;
    payload.verification_method = verification_method.clone();
    payload.public_key = arkret_models_collaboration::agent_scope::AgentRuntimePublicKey {
        kty: NonEmptyString::new(claim.public_key.kty.as_str()).map_err(anyhow::Error::msg)?,
        verification_method: verification_method.clone(),
        algorithm: NonEmptyString::new(claim.public_key.algorithm.as_str())
            .map_err(anyhow::Error::msg)?,
        key: claim.public_key.key.clone(),
    };
    payload.audience = vec![station.service_id().to_string()];
    payload.issued_at = claim.proof_of_possession.created_at;
    payload.expected_control_commit_id = ctrl_view.key_state.control_commit_id;
    certify_runtime(controller, account, &mut payload, |exchange| {
        native.candidate_proof(exchange)
    })
    .await?;
    let event = author(
        controller,
        account,
        &agent.agent_account,
        &agent.agent_pcr,
        &agent.delegation,
        &payload,
    )?;
    Ok(arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(event, claim.clone()))
}

async fn refused_claim_submission(
    controller: &TestActorClient,
    database: &str,
    value: Value,
    label: &str,
    schema: bool,
) -> Result<()> {
    let before = acceptance_rows_with_agent_stores(database, true).await?;
    let response = controller
        .post("/_arkret/self/events")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(&value)?)
        .send()
        .await?;
    ensure!(
        response.status().is_client_error(),
        "{label} accepted a bad claim submission"
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        (problem.code() == arkret_wire::ErrorCode::SCHEMA_VIOLATION) == schema,
        "{label} stopped at the wrong gate: {problem:?}"
    );
    ensure!(
        acceptance_rows_with_agent_stores(database, true).await? == before,
        "{label} changed complete accepted/Agent state"
    );
    println!(
        "[agent-binding] refused={label} code={} status={} full_business_footprint_unchanged=1",
        problem.code(),
        problem.status
    );
    Ok(())
}

pub async fn run_agent_runtime_binding_admission()
-> Result<crate::conformance::SuiteExecutionResult> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("agent-runtime-binding-production")
            .await?;
    let station = &deployment.station;
    let controller = &deployment.controller;
    let account = &deployment.account;
    let database = station
        .owned_database_url()
        .context("owned Station database")?;
    let worker = PathBuf::from(
        std::env::var_os("COTEST_SAVFOX_BINDING_WORKER")
            .context("real Savfox native binding worker required")?,
    );
    let actions = NativeBinding::runtime_actions(&worker)?;
    let scope = requested_scope(&actions.iter().map(String::as_str).collect::<Vec<_>>())?;
    let mut agent = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::Coauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            controller,
            account,
            "binding-agent",
            scope,
            None,
        )
    })
    .await?;
    let method = DidUrl::new(format!(
        "{}#runtime-native-{}",
        agent.agent_did.as_str(),
        unique_uuid7()
    ))
    .map_err(anyhow::Error::msg)?;
    let native = NativeBinding::with_executable(
        worker.clone(),
        station,
        deployment.coauth.base_url(),
        &agent.agent_account,
        &agent.agent_pcr,
        account,
        &method,
    )?;
    let first = native.claim("create")?;
    let restart = native.claim("load")?;
    let recreated = native.claim("recreate")?;
    ensure!(
        first.public_key == restart.public_key && restart.public_key == recreated.public_key,
        "platform runtime key changed across process restart/channel recreation"
    );
    ensure!(
        first.proof_of_possession.created_at != recreated.proof_of_possession.created_at,
        "native retry did not refresh the claim possession proof"
    );
    ensure!(
        first.proof_of_possession.created_at.subsec_nanosecond() % 1_000_000 == 0
            && first.proof_of_possession.expires_at.subsec_nanosecond() % 1_000_000 == 0,
        "producer did not floor actual proof instants"
    );
    let frozen = build_claim_submission(
        &native, station, controller, account, &agent, &method, &recreated,
    )
    .await?;
    for (label, field, replacement) in [
        (
            "wrong_target_account",
            "/agent_runtime_key_claim/controller_account_id/principal_id",
            serde_json::to_value(&agent.agent_account.principal_id)?,
        ),
        (
            "wrong_raw_signature",
            "/agent_runtime_key_claim/proof_of_possession/signature",
            Value::String(URL_SAFE_NO_PAD.encode([0u8; 64])),
        ),
    ] {
        let mut bad = serde_json::to_value(&frozen)?;
        *bad.pointer_mut(field).context("SDK negative field")? = replacement;
        refused_claim_submission(controller, database, bad, label, false).await?;
    }
    let expiry =
        arkret_canonical::format_timestamp_canonical(recreated.proof_of_possession.expires_at);
    for (label, wire) in [
        ("microsecond_wire", expiry.replace('Z', "997Z")),
        ("offset_wire", expiry.replace('Z', "+00:00")),
    ] {
        let mut bad = serde_json::to_value(&frozen)?;
        bad["agent_runtime_key_claim"]["proof_of_possession"]["expires_at"] = Value::String(wire);
        refused_claim_submission(controller, database, bad, label, true).await?;
    }
    let mut extra = serde_json::to_value(&frozen)?;
    extra["agent_runtime_key_claim"]["proof_of_possession"]["extra_field"] = json!(true);
    refused_claim_submission(controller, database, extra, "closed_possession_shape", true).await?;
    ensure!(
        native.invoke("lose_key")?["bound_key_missing_stopped_request"] == true,
        "lost-key runtime continued"
    );
    drop(native);

    let replacement_method = DidUrl::new(format!(
        "{}#runtime-native-{}",
        agent.agent_did.as_str(),
        unique_uuid7()
    ))
    .map_err(anyhow::Error::msg)?;
    let new_native = NativeBinding::with_executable(
        worker,
        station,
        deployment.coauth.base_url(),
        &agent.agent_account,
        &agent.agent_pcr,
        account,
        &replacement_method,
    )?;
    let request = new_native.claim("create")?;
    let submission = build_claim_submission(
        &new_native,
        station,
        controller,
        account,
        &agent,
        &replacement_method,
        &request,
    )
    .await?;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&submission)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("native claim authorization was not accepted: {outcome:?}");
    };
    agent.key_authorization = commit.event_ref;
    println!(
        "[agent-binding] actual_native_persistence=1 direct_claim_admission=1 lost_key_stop_and_replace=1"
    );
    Ok(crate::conformance::SuiteExecutionResult {
        entrypoint: "ak.suite.agent.vectors.v1",
        fixture: "agent-vectors-fixture.json",
        cases: vec![crate::conformance::CaseExecutionResult {
            case_id: "agent_runtime_key_binding".to_owned(),
            assertions: 13,
        }],
    })
}
