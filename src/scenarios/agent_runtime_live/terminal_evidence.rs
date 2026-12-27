//! Terminal gates consume the same actually joined and granted MLS endpoint.

use super::*;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows_with_agent_stores;

pub(super) struct Materials<'a> {
    pub station: &'a ArkretServer,
    pub controller: &'a TestActorClient,
    pub agent: &'a AgentRuntimeSession,
    pub issuer: &'a MockCoauthIntrospectionServer,
    pub database_url: &'a str,
    pub realm: &'a RealmId,
    pub strand: &'a str,
    pub group: &'a mut arkret::ArkretMlsGroup,
    pub claim: &'a KeyPackagesClaimRequestBody,
    pub consume: &'a arkret_models_crypto::RecipientMlsDurableReceipt,
    pub state_ref: &'a EventId,
}

fn claim_request(
    material: &Materials<'_>,
    target: &arkret_wire::Hash,
) -> Result<KeyPackagesClaimRequestBody> {
    let mut request = material.claim.clone();
    let mut claim_entropy = [0_u8; 16];
    getrandom::fill(&mut claim_entropy)
        .map_err(|error| anyhow::anyhow!("terminal claim entropy: {error}"))?;
    request.claim_request_token =
        arkret_wire::Base64UrlString::new(URL_SAFE_NO_PAD.encode(claim_entropy))
            .map_err(anyhow::Error::msg)?;
    request.target_keypackage_ref = Some(serde_json::from_value(serde_json::to_value(target)?)?);
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signed_at, .. } =
        &mut request.requester_authorization
    else {
        bail!("terminal claim requires the actual controller device");
    };
    *signed_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    request.expires_at = *signed_at + jiff::SignedDuration::from_mins(4);
    let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut request.requester_authorization
    else {
        unreachable!()
    };
    let key = &material
        .controller
        .principal
        .as_ref()
        .context("accepted controller")?
        .device_signing_key;
    signature.signature =
        arkret_wire::Base64UrlString::new(URL_SAFE_NO_PAD.encode(key.sign(&bytes).to_bytes()))
            .map_err(anyhow::Error::msg)?;
    Ok(request)
}

async fn current_key(material: &Materials<'_>) -> Result<arkret::SignerKeyQueryResponseBody> {
    let request = arkret::SignerKeysQueryRequestBody {
        known_endpoint_bundle_refs: Vec::new(),
        request_id: RequestId::new(format!("ak:request:{}", unique_uuid7()))?,
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: material.realm.clone(),
        },
        recipient_account_id: Some(material.agent.controller_account.clone()),
        recipient_actor_id: None,
        queries: vec![arkret::SignerKeyQuerySelector::CurrentAdmission {
            sender: arkret::CurrentSignerKeyQuerySender::Agent {
                actor: ActorId::account(material.agent.agent_account.clone()),
                verification_method: material.agent.verification_method.clone(),
            },
        }],
    };
    let outcome = material
        .controller
        .sdk()
        .signer_keys_query(&request)
        .await?;
    outcome.validate_for_request(&request)?;
    Ok(outcome)
}

async fn refusal<T: serde::Serialize>(
    runtime: &TestActorClient,
    path: &str,
    body: &T,
) -> Result<()> {
    let response = runtime
        .post(path)
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?)
        .send()
        .await?;
    let status = response.status();
    ensure!(
        status == StatusCode::FORBIDDEN,
        "{path}: expected deactivation, got {status}"
    );
    let problem: arkret_wire::Problem = response.json().await?;
    problem.validate()?;
    ensure!(
        problem.status == status.as_u16()
            && problem.code() == arkret_wire::ErrorCode::ACCOUNT_STATE_BLOCKED
            && problem.diagnostic_code() == arkret_wire::ReasonCode::AGENT_DEACTIVATED,
        "{path}: expected deactivation, got {}",
        problem.diagnostic_code()
    );
    Ok(())
}

pub(super) async fn relay_positions(database_url: &str) -> Result<serde_json::Value> {
    let url = database_url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut database = postgres::Client::connect(&url, postgres::NoTls)?;
        Ok(database.query_one("SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY r.realm_id), '[]'::jsonb) FROM signal_relay_position r", &[])?.get(0))
    }).await?
}

pub(super) async fn bind_runtime(
    station: &ArkretServer,
    controller: &TestActorClient,
    agent: &AgentRuntimeSession,
    issuer: &MockCoauthIntrospectionServer,
) -> Result<TestActorClient> {
    let authorization = controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let payload = AgentKeyAuthorizePayload::try_from(
        authorization
            .reducer_input()
            .context("original key authorization")?,
    )?;
    let grant = crate::scenarios::bridge_contracts::session_grant::mock_agent_session_grant(
        agent.agent_account.principal_id.as_str(),
        station.service_id().as_str(),
    );
    issuer.bind_agent_runtime_grant(
        &grant,
        &agent.key_authorization,
        &payload,
        &agent.runtime_key.verifying_key(),
    )?;
    let runtime = station.client_with_agent_runtime_grant(
        agent.agent_did.as_str(),
        "terminal-runtime",
        grant,
        agent.runtime_key.clone(),
    )?;
    let runtime = station.bind_native_host_session(runtime, issuer).await?;
    ensure!(
        runtime
            .get("/_arkret/self/device-messages")
            .send()
            .await?
            .status()
            == StatusCode::OK
    );
    Ok(runtime)
}

pub(super) async fn exercise(mut material: Materials<'_>) -> Result<()> {
    material
        .agent
        .transition(
            material.controller,
            &material.agent.controller_account,
            AgentTransition::Resume,
        )
        .await?;
    let runtime = bind_runtime(
        material.station,
        material.controller,
        material.agent,
        material.issuer,
    )
    .await?;
    let keys = current_key(&material).await?;
    ensure!(matches!(
        keys.resolutions.as_slice(),
        [arkret::SignerKeyResolution::CurrentResolved { .. }]
    ));
    let direct =
        direct_evidence::found(material.controller, material.agent, material.station).await?;
    let mut joined_direct = Box::pin(direct_mls_evidence::join(
        material.station,
        material.controller,
        material.agent,
        &runtime,
        direct,
    ))
    .await?;
    Box::pin(presence_evidence::positive_direct(
        &material,
        &runtime,
        &mut joined_direct,
    ))
    .await?;
    presence_evidence::unmapped_ordinary(&mut material, &runtime).await?;
    let first = material.group.identity().key_package_record()?;
    let second = material.group.identity().key_package_record()?;
    let private = tempfile::NamedTempFile::new()?;
    std::fs::write(
        private.path(),
        material.group.identity().export_private_state()?,
    )?;
    private.as_file().sync_all()?;
    let identity = ArkretMlsIdentity::restore_from_private_state(
        ActorId::account(material.agent.agent_account.clone()),
        MlsEndpointIdentity::agent_runtime(
            material.agent.agent_account.principal_id.clone(),
            material.agent.verification_method.clone(),
            material.agent.key_authorization.clone(),
        )?,
        &std::fs::read(private.path())?,
    )?;
    let upload = identity.signed_key_packages_upload_request(
        &[first.clone(), second.clone()],
        material.agent.verification_method.as_str(),
    )?;
    let uploaded: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            runtime
                .post("/_arkret/self/keys/keypackages/upload")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&upload)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        uploaded.accepted_count == 2
            && uploaded
                .keypackage_refs
                .contains(&second.keypackage_ref.to_string())
    );
    let control_claim = claim_request(&material, &first.keypackage_ref)?;
    let control: arkret_models_crypto::KeyPackagesClaimResponseBody = serde_json::from_value(
        expect_json(
            material
                .controller
                .post("/_arkret/self/keys/keypackages/claim")
                .header(
                    "idempotency-key",
                    control_claim.claim_request_token.as_str(),
                )
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&control_claim)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        control.claims.len() == 1
            && control.claims[0].actor_id == ActorId::account(material.agent.agent_account.clone())
    );
    let original = material.agent.author_scoped_event(
        arkret_wire::EventKind::MessageCreate,
        ScopeRef::Realm {
            realm_id: material.realm.clone(),
        },
        json!({"strand_id":material.strand,"track_name":"discussion",
            "content":arkret::ContentBlock::text("terminal must refuse this new reply")}),
        Vec::new(),
    )?;
    let (event, _) = crate::harness::content::seal_agent_message(
        material.agent,
        material.group,
        material.state_ref,
        original,
    )
    .await?;
    let terminal_claim = claim_request(&material, &second.keypackage_ref)?;
    let pending = claim_expiry_evidence::replacement_material_with_ttl(
        material.station,
        material.controller,
        &material.agent.controller_account,
        material.agent,
        120000,
    )
    .await?;
    ensure!(
        pending.claim.proof_of_possession.expires_at
            > arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(90)
    );
    let controls = presence_evidence::terminal_controls(&mut material, &mut joined_direct).await?;
    let durable = tempfile::NamedTempFile::new()?;
    std::fs::write(
        durable.path(),
        serde_json::to_vec(&material.group.export_state_record()?)?,
    )?;
    durable.as_file().sync_all()?;
    let terminal_started = Instant::now();
    key_replacement_evidence::lifecycle(material.controller, material.agent, "deactivate").await?;
    let deadline = terminal_started + Duration::from_secs(60);
    loop {
        let result = runtime.get("/_arkret/self/device-messages").send().await?;
        if matches!(
            result.status(),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            break;
        }
        ensure!(result.status() == StatusCode::OK && Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = acceptance_rows_with_agent_stores(material.database_url, true).await?;
    let relay_before = relay_positions(material.database_url).await?;
    for signal in controls {
        ensure!(
            arkret_canonical::Timestamp::now() < signal.expires_at,
            "terminal Signal control expired before the authorization gate was exercised"
        );
        let batch = arkret_models_collaboration::signal_operations::SignalBatchSubmitRequestBody {
            signals: vec![signal],
        };
        refusal(&runtime, "/_arkret/self/signals", &batch).await?;
    }
    ensure!(
        arkret_canonical::Timestamp::now() < pending.claim.proof_of_possession.expires_at,
        "the test waited for claim TTL expiry instead of exercising deactivation"
    );
    let response = material
        .controller
        .post("/_arkret/self/events")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(&pending.submission)?)
        .send()
        .await?;
    ensure!(response.status().is_client_error());
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem
            .extensions
            .get("reason_code")
            .and_then(serde_json::Value::as_str)
            == Some(arkret_wire::ReasonCode::AGENT_DEACTIVATED)
    );
    refusal(&runtime, "/_arkret/self/keys/keypackages/upload", &upload).await?;
    refusal(
        &runtime,
        "/_arkret/self/keys/keypackages/consume",
        material.consume,
    )
    .await?;
    refusal(
        &runtime,
        "/_arkret/self/events",
        &arkret_wire::EventAdmissionSubmission::new(event),
    )
    .await?;
    let keys = current_key(&material).await?;
    ensure!(
        matches!(
            keys.resolutions.as_slice(),
            [arkret::SignerKeyResolution::Unavailable { .. }]
        ),
        "terminal Agent still supplied a current signer"
    );
    let response = material
        .controller
        .post("/_arkret/self/keys/keypackages/claim")
        .header("Content-Type", "application/json")
        .header(
            "Idempotency-Key",
            terminal_claim.claim_request_token.as_str(),
        )
        .body(arkret_canonical::canonical_json_bytes(&terminal_claim)?)
        .send()
        .await?;
    ensure!(
        response.status().as_u16() == arkret_wire::ErrorCode::InvalidRequest.http_status(),
        "terminal claim did not use the opaque claim_failed status: {}",
        response.status()
    );
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        problem.diagnostic_code() == arkret_wire::ReasonCode::CLAIM_FAILED
            && problem.status == arkret_wire::ErrorCode::InvalidRequest.http_status()
            && problem.code() == arkret_wire::ErrorCode::INVALID_REQUEST
            && problem.extensions.len() == 1
            && problem.validate().is_ok(),
        "terminal claim disclosed its private target failure: {problem:?}"
    );
    ensure!(
        acceptance_rows_with_agent_stores(material.database_url, true).await? == before,
        "terminal endpoint refusals changed full accepted state"
    );
    ensure!(
        relay_positions(material.database_url).await? == relay_before,
        "terminal Signal advanced its accepting relay position"
    );
    ensure!(
        Instant::now() <= deadline,
        "terminal endpoint matrix exceeded sixty seconds from transition submission"
    );
    println!(
        "[agent-terminal] active_signer_control=1 active_upload_control=1 actual_controller_claim_control=1 durable_runtime_identity=1 live_pairing_handle_control=1 terminal_open_handle_before_ttl=1 terminal_renew=1 terminal_pending_pair=1 terminal_session=1 terminal_upload=1 terminal_consume=1 terminal_new_granted_event=1 terminal_signer_unavailable=1 terminal_controller_claim=1 full_footprint_unchanged=1 canonical_case_completion_claim=0"
    );
    Ok(())
}
