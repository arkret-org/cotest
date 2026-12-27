//! One actual issuer and Station. Close the old endpoint with its Welcome
//! installed durably but its signed receipt still pending.

use std::io::Write as _;

use arkret_models_collaboration::agent_operations::{
    AgentRuntimeConnectionConfig, AgentRuntimeSelfView, AgentRuntimeTargetConfig,
};
use arkret_models_crypto::RecipientMlsDurableReceipt;
use arkret_models_identity::{SessionGrantHolderBinding, SessionGrantMetadata};
use arkret_wire::{EndpointAuthPins, ErrorCode, ReasonCode};

use super::*;
use crate::harness::{CanonicalJsonBody, heap_future};
use crate::scenarios::mls_lifecycle_live::{post_json_at, upload_durable_cut};

const CONSUME: &str = "/_arkret/self/keys/keypackages/consume";

/// Each endpoint must prove its authority using the previously accepted
/// controller and Station, never values acquired from the runtime projection.
async fn activate(
    deployment: &ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    target: &AgentRuntimeTargetConfig,
    runtime: &TestActorClient,
    grant: &SessionGrantMetadata,
    directory: &std::path::Path,
    previous: Option<&EventId>,
) -> Result<()> {
    let station = &deployment.station;
    ensure!(
        grant.account_id == agent.agent_account
            && grant.audience_id == *station.service_id()
            && grant
                .scopes
                .iter()
                .any(|s| s == ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1)
            && grant
                .scopes
                .iter()
                .any(|s| s == ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1)
            && matches!(&grant.holder_binding, SessionGrantHolderBinding::AgentRuntime {
            agent_id, agent_key_authorization_ref, verification_method,
        } if agent_id == &agent.agent_account.principal_id
            && agent_key_authorization_ref == &agent.key_authorization
            && verification_method == &agent.verification_method),
        "issuer did not bind the requested Agent endpoint"
    );
    let sdk = runtime.sdk();
    let pem = std::fs::read(station.tls_ca_path().context("Station TLS root")?)?;
    let roots = arkret_http_client::tls_certificates_from_pem(&pem)?;
    // Match the owned harness discovery policy for the selected loopback
    // listener only. Require HTTPS and the process's explicit trust root.
    ensure!(sdk.base_url() == &station.base_url() && sdk.base_url().scheme() == "https");
    let description = arkret_http_client::station_connection::fetch_station_description_with_roots(
        sdk.base_url(),
        true,
        &roots,
    )
    .await?;
    let binding =
        arkret::StationConnectionBinding::from_description(sdk.base_url(), &description, false)?;
    ensure!(
        &binding.service_id == station.service_id()
            && &binding.trust_domain == station.trust_domain()
    );
    let source = deployment
        .controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    source.validate_shape()?;
    crate::scenarios::human_device_producer_live::ensure_commit_signed_by(
        source.commit(),
        station,
    )?;
    let connection = AgentRuntimeConnectionConfig {
        station_base_url: target.station_base_url.clone(),
        auth_base_url: target.auth_base_url.clone(),
        agent_account_id: agent.agent_account.clone(),
        controller_account_id: agent.controller_account.clone(),
        principal_control_realm_id: agent.agent_pcr.clone(),
        verification_method: agent.verification_method.clone(),
        authorized_event_ref: agent.key_authorization.clone(),
        authority_commit_id: source.commit().commit_id.clone(),
    };
    let checkpoint = directory.join("active");
    let mut pins = if let Some(previous) = previous {
        let (pins, prior): (EndpointAuthPins, AgentRuntimeSelfView) =
            serde_json::from_slice(&std::fs::read(&checkpoint)?)?;
        ensure!(
            &prior.authorized_event_ref == previous
                && prior.agent_account_id == agent.agent_account
                && prior.verification_method == agent.verification_method
                && prior.authorized_event_ref != agent.key_authorization
        );
        pins
    } else {
        ensure!(!checkpoint.exists());
        EndpointAuthPins::default()
    };
    let view = sdk
        .verified_agent_runtime_self(
            &binding,
            target,
            &connection,
            &agent.runtime_key.verifying_key().to_bytes(),
            &grant.scopes,
            &pins,
        )
        .await?;
    ensure!(
        view.current_key_authorization.commit() == source.commit()
            && view.current_key_authorization.reducer_input() == source.reducer_input()
            && view.endpoint_auth_bundles[0] == agent.endpoint_bundle
    );
    pins.advance(&view.endpoint_auth_bundles[0])?;
    let bytes = arkret_canonical::canonical_json_bytes(&(pins, view))?;
    let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
    tmp.write_all(&bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(&checkpoint)?.sync_all()?;
    #[cfg(unix)]
    std::fs::File::open(directory)?.sync_all()?;
    ensure!(std::fs::read(checkpoint)? == bytes);
    Ok(())
}

pub(super) async fn renew(
    station: &ArkretServer,
    controller: &TestActorClient,
    agent: &mut AgentRuntimeSession,
    lifetime: Option<jiff::SignedDuration>,
) -> Result<arkret_canonical::Timestamp> {
    let before = controller
        .sdk()
        .committed_event_get(&agent.key_authorization)
        .await?;
    let mut payload = AgentKeyAuthorizePayload::try_from(
        before
            .reducer_input()
            .context("accepted original runtime key")?,
    )?;
    payload.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    payload.expected_control_commit_id = controller
        .sdk()
        .agent_get(agent.agent_account.principal_id.as_str())
        .await?
        .key_state
        .context("current runtime control head")?
        .control_commit_id;
    let bundle = certify_runtime(
        controller,
        &agent.controller_account,
        &mut payload,
        |exchange| runtime_proof(exchange, &agent.runtime_key),
    )
    .await?;
    let certificate_deadline = payload.expires_at.context("certified key deadline")?;
    let deadline = lifetime.map_or(certificate_deadline, |ttl| {
        (payload.issued_at + ttl).min(certificate_deadline)
    });
    // Without an explicit authorization limit, the certificate still caps
    // the grant. Exercise both wire shapes against the same real issuer.
    payload.expires_at = lifetime.map(|_| deadline);
    let event = longevity_evidence::renewal(controller, agent, &payload)?;
    // Same raw key and same runtime installation. No new pairing Claim.
    let result: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .canonical_json(&arkret_wire::EventAdmissionSubmission::new(event.clone()))?,
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = result
    else {
        bail!("same-key authorization was not committed");
    };
    commit.validate_content_address()?;
    crate::scenarios::human_device_producer_live::ensure_commit_signed_by(&commit, station)?;
    ensure!(
        commit.event_ref == event.event_id
            && event.event_id != agent.key_authorization
            && commit.stream_ref == before.commit().stream_ref
            && commit.stream_position > before.commit().stream_position
    );
    agent.key_authorization = event.event_id;
    agent.endpoint_bundle = bundle;
    Ok(deadline)
}

async fn refuse(
    station: &ArkretServer,
    client: &TestActorClient,
    receipt: &RecipientMlsDurableReceipt,
    status: StatusCode,
    code: &str,
    reason: Option<&str>,
) -> Result<()> {
    let db = station
        .configured_database_url()
        .context("isolated Station database")?;
    let before = upload_durable_cut(db).await?;
    let (actual, body) = post_json_at(client, CONSUME, receipt).await?;
    ensure!(actual == status, "consume expected {status}, got {actual}");
    let problem: arkret_wire::Problem = serde_json::from_value(body)?;
    problem.validate()?;
    ensure!(
        problem.status == status.as_u16() && problem.code() == code,
        "consume refused under the wrong Problem: {}",
        problem.diagnostic_code()
    );
    if let Some(reason) = reason {
        ensure!(
            problem.diagnostic_code() == reason,
            "consume expected {reason}, got {}",
            problem.diagnostic_code()
        );
    }
    ensure!(
        upload_durable_cut(db).await? == before,
        "refusal mutated package, claim, Welcome, delivery or ACK state"
    );
    Ok(())
}

pub async fn run_agent_same_key_claim_isolation() -> Result<()> {
    heap_future(same_key_claim_isolation).await
}

async fn same_key_claim_isolation() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("agent-renewal-claim").await?;
    let station = &deployment.station;
    let controller = &deployment.controller;
    let operations = arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([
        ServiceOperationId::SELF_AGENT_RESOURCE_GET_V1,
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
    ])?;
    let actions = operations.iter().map(String::as_str).collect::<Vec<_>>();
    let scope = requested_scope(&actions)?;
    let mut agent = heap_future(|| {
        AgentRuntimeSession::establish_observed(
            station,
            AgentSessionIssuer::Coauth {
                base: deployment.coauth.base_url(),
                database_url: &deployment.coauth.pg.connect_url,
            },
            controller,
            &deployment.account,
            "renewal-recipient",
            scope.clone(),
            None,
        )
    })
    .await?;
    let target = AgentRuntimeTargetConfig {
        station_base_url: station.base_url().to_string(),
        auth_base_url: deployment.coauth.base_url().to_owned(),
        agent_account_id: agent.agent_account.clone(),
        controller_account_id: deployment.account.clone(),
        principal_control_realm_id: agent.agent_pcr.clone(),
        key_id: arkret_wire::AgentKeyId::new(RUNTIME_FRAGMENT)?,
        controller_device_generation: agent
            .endpoint_bundle
            .bundle
            .capability_certificates
            .last()
            .context("controller-issued runtime certificate")?
            .device_generation,
        proposed_key_scope: scope,
    };
    let state = tempfile::tempdir()?;
    let founded = heap_future(|| direct_evidence::found(controller, &agent, station)).await?;
    let read = actions
        .iter()
        .copied()
        .filter(|action| *action != "ak.message.create")
        .collect::<Vec<_>>();
    let (old_client, old_grant) = heap_future(|| {
        content_direct_evidence::issue(&deployment, &agent, &read, &founded.coordinates.realm_id)
    })
    .await?;
    heap_future(|| {
        activate(
            &deployment,
            &agent,
            &target,
            &old_client,
            &old_grant,
            state.path(),
            None,
        )
    })
    .await?;
    let pending = heap_future(|| {
        direct_mls_evidence::prepare_join(station, controller, &agent, &old_client, founded)
    })
    .await?;
    let old = &pending.consume;
    let previous = agent.key_authorization.clone();
    ensure!(old.authorization_event_id == previous);
    let database = station
        .configured_database_url()
        .context("Station claim ledger")?;
    // PostgreSQL renders bytea in to_jsonb with a hex prefix. Compare the
    // entire typed ID, including its digest-suite byte.
    let previous_bytes = coland_storage::ids::parse_event_id(previous.as_str())
        .context("original Agent authorization ID")?;
    let stored_authorization = format!(r"\x{}", hex::encode(previous_bytes));
    let before = upload_durable_cut(database).await?;
    ensure!(
        before["mls_key_packages"]
            .as_array()
            .context("key packages")?
            .iter()
            .any(
                |row| row["keypackage_ref"].as_str() == Some(old.keypackage_ref.as_str())
                    && row["agent_key_authorize_event_id"].as_str()
                        == Some(stored_authorization.as_str())
                    && row.get("claimed_at").is_some_and(|at| !at.is_null())
                    && row
                        .get("consumed_at")
                        .is_some_and(serde_json::Value::is_null)
            ),
        "the original Agent package was not a live unconsumed claim"
    );
    heap_future(|| renew(station, controller, &mut agent, None)).await?;

    // The predecessor is still in its validity window. Replacement, not its
    // own TTL, must reject the holder before any lookup of this old claim.
    ensure!(
        arkret_canonical::Timestamp::now() < old_grant.expires_at
            && arkret_canonical::Timestamp::now() < pending.claim_deadline
    );
    refuse(
        station,
        &old_client,
        old,
        StatusCode::FORBIDDEN,
        ErrorCode::ENDPOINT_REVOKED_OR_FENCED,
        Some(ReasonCode::DEVICE_UNAUTHORIZED),
    )
    .await?;
    let (new_client, new_grant) =
        heap_future(|| content_direct_evidence::issue(&deployment, &agent, &read, &pending.realm))
            .await?;
    ensure!(old_grant.id != new_grant.id);
    heap_future(|| {
        activate(
            &deployment,
            &agent,
            &target,
            &new_client,
            &new_grant,
            state.path(),
            Some(&previous),
        )
    })
    .await?;
    refuse(
        station,
        &new_client,
        old,
        StatusCode::FORBIDDEN,
        ErrorCode::CAPABILITY_DENIED,
        None,
    )
    .await?;

    // Use the same signing capability with the new authorization. This is
    // an intentional negative probe, never a fallback in a real recipient.
    let current = ArkretMlsIdentity::new_agent(
        ActorId::account(agent.agent_account.clone()),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
    )?
    .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
    let mut rebound = old.clone();
    rebound.authorization_event_id = agent.key_authorization.clone();
    let rebound = current.sign_recipient_mls_durable_receipt(rebound)?;
    let rebound = current.signed_key_packages_consume_request(old.claim_id.clone(), rebound)?;
    refuse(
        station,
        &new_client,
        &rebound,
        StatusCode::NOT_FOUND,
        ErrorCode::NOT_FOUND,
        Some(ReasonCode::KEYPACKAGE_UNKNOWN),
    )
    .await?;
    ensure!(
        arkret_canonical::Timestamp::now() < old_grant.expires_at
            && arkret_canonical::Timestamp::now() < pending.claim_deadline,
        "the original session or claim expired during the isolation checks"
    );

    // A real publication and independent controller claim distinguish a
    // usable replacement from a blanket denial of this Ed25519 key.
    let fresh = current.key_package_record()?;
    let private = tempfile::NamedTempFile::new_in(state.path())?;
    std::fs::write(private.path(), current.export_private_state()?)?;
    private.as_file().sync_all()?;
    let reopened = ArkretMlsIdentity::restore_from_private_state(
        ActorId::account(agent.agent_account.clone()),
        MlsEndpointIdentity::agent_runtime(
            agent.agent_account.principal_id.clone(),
            agent.verification_method.clone(),
            agent.key_authorization.clone(),
        )?,
        &std::fs::read(private.path())?,
    )?;
    let request = reopened.signed_key_packages_upload_request(
        std::slice::from_ref(&fresh),
        agent.verification_method.as_str(),
    )?;
    let uploaded = new_client.sdk().keypackages_upload(&request).await?;
    ensure!(
        uploaded.accepted_count == 1
            && (uploaded.keypackage_refs.is_empty()
                || uploaded.keypackage_refs == [fresh.keypackage_ref.to_string()])
    );
    let recipient = direct_mls_evidence::Recipient {
        controller: &agent.controller_account,
        account: &agent.agent_account,
        method: &agent.verification_method,
        authorization: &agent.key_authorization,
    };
    let (_, replacement) = heap_future(|| {
        direct_mls_evidence::claim_agent_package(
            station,
            controller,
            &recipient,
            &old.effective_scope,
            fresh.keypackage_ref.as_str(),
        )
    })
    .await?;
    ensure!(
        replacement.claim_id != old.claim_id.as_str()
            && replacement.keypackage_ref != old.keypackage_ref.as_str()
            && replacement.authorization_event_id == agent.key_authorization
    );
    let selected = new_client
        .sdk()
        .keypackages_claim_query(&arkret_models_crypto::KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(replacement.claim_id.clone())?,
        })
        .await?;
    let resolution = controller
        .sdk()
        .open_service_resolution(station.service_id())
        .await?;
    arkret::verify_keypackage_claim_outcome(&selected, &resolution)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&selected.claims)?
            == arkret_canonical::canonical_json_bytes(&[replacement])?,
        "fresh runtime did not recover the controller's exact new claim"
    );
    println!(
        "[agent-renewal-claim] actual_coauth=1 same_runtime_key=1 verified_runtime_self=2 old_session_fenced=1 old_receipt_denied=1 old_claim_unknown=1 refusal_durable_cuts_unchanged=3 fresh_publication_and_claim=1"
    );
    Ok(())
}
