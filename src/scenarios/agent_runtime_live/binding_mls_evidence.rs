//! The real Savfox gateway publishes and opens its own private Agent KeyPackage.
//! Cotest drives only the controller and inspects public identities after restart.

use std::process::{Command, Stdio};

use super::*;
use crate::harness::{ReservedPort, reserve_port};

struct Gateway {
    child: std::process::Child,
    _port: ReservedPort,
    log: PathBuf,
}

impl Gateway {
    fn start(native: &NativeBinding, station: &ArkretServer) -> Result<Self> {
        let mut port = reserve_port()?;
        let directory = std::env::var_os("COTEST_SERVICE_LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| native.home.path().to_owned());
        std::fs::create_dir_all(&directory)?;
        let log = directory.join(format!("savfox-mls-recipient-{}.log", port.port()));
        let file = std::fs::File::create(&log)?;
        // The owned Station and issuer listen on loopback. Desktop system
        // proxies may route IP literals even when localhost is exempt.
        let mut no_proxy = vec!["127.0.0.1,localhost,::1".to_owned()];
        for name in ["NO_PROXY", "no_proxy"] {
            if let Ok(value) = std::env::var(name) {
                no_proxy.push(value);
            }
        }
        let no_proxy = no_proxy.join(",");
        let mut command = Command::new(&native.worker);
        command
            .args(["gateway", "--host", "127.0.0.1", "--port"])
            .arg(port.port().to_string())
            .arg("--token")
            .arg(unique_uuid7())
            .env("SAVFOX_HOME", native.home.path())
            .env("NO_PROXY", &no_proxy)
            .env("no_proxy", no_proxy)
            .env_remove("SAVFOX_ARKRET_NATIVE_OWNER_HOME")
            .env(
                "RUST_LOG",
                "savfox_gateway_server=info,savfox_channels=info",
            )
            .stdin(Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(file);
        if let Some(ca) = station.tls_ca_path() {
            command
                .env("COTEST_SAVFOX_STATION_URL", station.base_url().as_str())
                .env("SSL_CERT_FILE", ca)
                .env("SAVFOX_CA_CERTIFICATE", ca);
        }
        port.release();
        let child = command.spawn().context("start the owned Savfox gateway")?;
        Ok(Self {
            child,
            _port: port,
            log,
        })
    }

    async fn wait_for<T>(
        &mut self,
        label: &str,
        mut read: impl FnMut() -> Result<Option<T>>,
    ) -> Result<T> {
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = self.child.try_wait()? {
                bail!(
                    "Savfox gateway exited during {label}: {status}; log {}",
                    self.log.display()
                );
            }
            if let Some(value) = read()? {
                return Ok(value);
            }
            ensure!(
                Instant::now() < deadline,
                "timed out awaiting Savfox {label}; log {}",
                self.log.display()
            );
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn consumed(observation: &Value, package: &str, claim: &str) -> bool {
    observation["packages"].as_array().is_some_and(|items| {
        items.iter().any(|item| {
            item["keypackage_ref"] == package
                && item["claim_id"] == claim
                && item["state"] == "consumed"
        })
    })
}

pub async fn run_savfox_mls_recipient() -> Result<()> {
    // All processes in this test open credentials created under the same
    // executable identity. The gateway branch runs the product's run_main.
    let host = PathBuf::from(
        std::env::var_os("COTEST_SAVFOX_MLS_GATEWAY_HOST")
            .context("prepared Savfox native gateway conformance host is required")?,
    );
    let actions = NativeBinding::runtime_actions(&host)?;
    ensure!(
        actions
            .iter()
            .any(|a| a == ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1)
            && !actions
                .iter()
                .any(|a| a == ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CLAIM_V1),
        "review Agent receipt-reader role"
    );
    let scope = requested_scope(&actions.iter().map(String::as_str).collect::<Vec<_>>())?;
    let deployment = actual_agent_deployment("savfox-mls-recipient").await?;
    let station = &deployment.station;
    let controller = &deployment.controller;
    let owner = &deployment.account;
    let bound = crate::harness::heap_future(|| {
        provision_bound_agent(
            station,
            (controller, owner),
            "savfox-receiving-agent",
            &scope,
            None,
        )
    })
    .await?;
    let verification_method =
        DidUrl::new(format!("{}#{RUNTIME_FRAGMENT}", bound.agent_did.as_str()))
            .map_err(anyhow::Error::msg)?;
    let native = NativeBinding::with_executable(
        host,
        station,
        deployment.coauth.base_url(),
        &bound.agent_account,
        &bound.agent_pcr,
        owner,
        &verification_method,
    )?;
    let claim = native.claim("create")?;
    let view: AgentGetResponseBody = serde_json::from_value(
        expect_json(
            controller.get(&format!(
                "/_arkret/self/agents/{}",
                bound.agent_account.principal_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AgentGetResponseBody::Controller(ctrl_view) = view else {
        bail!("expected controller Agent projection");
    };
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut authorization = AgentKeyAuthorizePayload {
        endpoint_capability_cert: None,
        agent_id: bound.agent_account.principal_id.clone(),
        key_id: NonEmptyString::new(RUNTIME_FRAGMENT).map_err(anyhow::Error::msg)?,
        verification_method: verification_method.clone(),
        public_key: arkret_models_collaboration::agent_scope::AgentRuntimePublicKey {
            kty: NonEmptyString::new(claim.public_key.kty.as_str()).map_err(anyhow::Error::msg)?,
            verification_method: verification_method.clone(),
            algorithm: NonEmptyString::new(claim.public_key.algorithm.as_str())
                .map_err(anyhow::Error::msg)?,
            key: claim.public_key.key.clone(),
        },
        accountable_principal_id: owner.principal_id.clone(),
        agent_key_scope: scope.clone(),
        audience: vec![station.service_id().to_string()],
        issued_at: now,
        expires_at: None,
        supersedes: Default::default(),
        revocation_check_ref: None,
        runtime_attestation: None,
        expected_control_commit_id: ctrl_view.key_state.control_commit_id,
    };
    certify_runtime(controller, owner, &mut authorization, |exchange| {
        native.candidate_proof(exchange)
    })
    .await?;
    let authorize = author(
        controller,
        owner,
        &bound.agent_account,
        &bound.agent_pcr,
        &bound.delegation,
        &authorization,
    )?;
    let submission = arkret_wire::EventAdmissionSubmission::with_agent_runtime_key_claim(
        authorize.clone(),
        claim.clone(),
    );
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
        bail!("Savfox runtime ak.agent.key.authorize was not accepted: {outcome:?}");
    };
    let authorize_event_ref = commit.event_ref;
    coauth_session_evidence::assert_native_authorization_not_mirrored(
        &deployment.coauth.pg.connect_url,
        &authorize_event_ref,
    )
    .await?;
    let active_view: AgentGetResponseBody = serde_json::from_value(
        expect_json(
            controller.get(&format!(
                "/_arkret/self/agents/{}",
                bound.agent_account.principal_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AgentGetResponseBody::Controller(active_ctrl) = active_view else {
        bail!("expected active controller Agent projection");
    };
    ensure!(
        active_ctrl
            .key_state
            .current_signer_evidence
            .as_ref()
            .map(|e| &e.authenticated_signer_evidence.verification_method)
            == Some(&verification_method)
    );

    let founded = crate::harness::heap_future(|| {
        direct_evidence::found_for_accounts(controller, owner, &bound.agent_account, station)
    })
    .await?;
    let realm_scope = ScopeRef::Realm {
        realm_id: founded.coordinates.realm_id.clone(),
    };

    // Onboarding saves the Station-issued authorization and evidence with the existing
    // local keyRef. Startup validates the signed evidence against that key.
    let channel_file = native
        .home
        .path()
        .join("channels/arkret-binding-worker.json");
    let mut channel: Value = serde_json::from_slice(&std::fs::read(&channel_file)?)?;
    ensure!(channel["config"]["requestedScope"] == json!(actions));
    let config = &mut channel["config"];
    config["authorizedEventRef"] = json!(authorize_event_ref);
    let current_signer_evidence = active_ctrl
        .key_state
        .current_signer_evidence
        .context("Station signer evidence")?;
    ensure!(
        current_signer_evidence
            .authenticated_signer_evidence
            .authority_commit_id
            == commit.commit_id,
        "signer evidence differs from the accepted authorization Commit"
    );
    config["authorityCommitId"] = json!(commit.commit_id);
    config["signerResolutionEvidenceRef"] = json!(
        current_signer_evidence
            .authenticated_signer_evidence
            .signer_evidence_ref()?
    );
    config["currentSignerEvidence"] = json!(current_signer_evidence);
    std::fs::write(channel_file, serde_json::to_vec(&channel)?)?;
    std::fs::write(
        &native.bootstrap_file,
        serde_json::to_vec(&json!({
            "base_url": station.base_url(),
            "auth_base_url": deployment.coauth.base_url(),
            "service_id": station.service_id(),
            "agent_id": bound.agent_account.principal_id,
            "controller": owner,
            "principal_control_realm_id": bound.agent_pcr,
            "verification_method": verification_method,
            "scope": realm_scope,
        }))?,
    )?;

    let mut gateway = Gateway::start(&native, station)?;
    let package = gateway
        .wait_for("published Agent KeyPackage", || {
            let observation = native.invoke("mls-observe")?;
            Ok(observation["packages"]
                .as_array()
                .and_then(|items| items.iter().find(|item| item["state"] == "published"))
                .and_then(|item| item["keypackage_ref"].as_str())
                .map(str::to_owned))
        })
        .await?;
    let added = Box::pin(direct_mls_evidence::send_controller_add(
        station,
        controller,
        direct_mls_evidence::Recipient {
            controller: owner,
            account: &bound.agent_account,
            method: &verification_method,
            authorization: &authorize_event_ref,
        },
        &founded,
        &package,
    ))
    .await?;
    let event = &added.accepted.event.event_id;
    let claim_id = &added.claim.claim_id;
    gateway
        .wait_for("durable Welcome consumption", || {
            let observation = native.invoke("mls-observe")?;
            Ok((observation["checkpoint"]["event"] == json!(event)
                && consumed(&observation, &package, claim_id))
            .then_some(()))
        })
        .await?;
    drop(gateway);

    let reopened = native.invoke("mls-observe")?;
    let checkpoint = &reopened["checkpoint"];
    ensure!(
        checkpoint["event"] == json!(event)
            && checkpoint["epoch"] == 1
            && consumed(&reopened, &package, claim_id),
        "reopened product store lost the exact accepted Add or consumed package"
    );
    let leaves: Vec<arkret::mls::MlsVerifiedLeafBinding> =
        serde_json::from_value(checkpoint["leaves"].clone())?;
    let principal = controller
        .principal
        .as_ref()
        .context("onboarded controller")?;
    ensure!(
        leaves.len() == 2
            && leaves.iter().any(|leaf| leaf.leaf_index == 0
                && leaf.actor_id == ActorId::account(owner.clone())
                && leaf.endpoint
                    == MlsEndpointIdentity::human_device(
                        owner.principal_id.clone(),
                        principal.device_id.clone()
                    )
                && leaf.device_authorize_event_id.as_ref()
                    == Some(&principal.founding_authorize_event_id)
                && leaf.signature_key.as_str()
                    == URL_SAFE_NO_PAD
                        .encode(principal.device_signing_key.verifying_key().to_bytes()))
    );
    let recipient_endpoint = MlsEndpointIdentity::agent_runtime(
        bound.agent_account.principal_id.clone(),
        verification_method,
        authorize_event_ref,
    )?;
    ensure!(leaves.iter().any(|leaf| leaf.leaf_index == 1
        && leaf.actor_id == ActorId::account(bound.agent_account.clone())
        && leaf.endpoint == recipient_endpoint
        && leaf.signature_key == claim.public_key.key));
    println!(
        "[savfox-mls-recipient] host=arkret_gateway_conformance gateway_entrypoint=savfox_gateway_server::run_main first_native_pairing=1 controller_claim={} savfox_consumed_package={} installed_commit={} reopened_epoch=1 verified_leaves=2",
        claim_id, package, event
    );
    Ok(())
}
