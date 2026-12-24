//! Verify the controller's retained Agent control originals across key revocation.
use arkret_wire::{CommittedEventFullView, CommittedEventView, EventKind};

use super::*;
use crate::harness::CanonicalJsonBody as _;

pub(super) fn verify_control(
    full: &CommittedEventFullView,
    agent: &AgentRuntimeSession,
    controller_key: &ed25519_dalek::VerifyingKey,
) -> Result<()> {
    full.validate_shape()?;
    let event = &full.event;
    let controller = ActorId::account(agent.controller_account.clone());
    ensure!(
        event.actor_id == ActorId::account(agent.agent_account.clone())
            && event.executed_by.as_ref() == Some(&controller)
            && event.authorization_ref.as_deref() == Some(agent.delegation.as_str())
            && full.commit.realm_id() == Some(&agent.agent_pcr)
            && full.commit.event_ref == event.event_id
    );
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        event
            .producer_proof
            .as_ref()
            .context("Agent control proof")?,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(event)?,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: controller_key.to_bytes().to_vec(),
        },
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok(())
}

pub async fn run_agent_pcr_originals() -> Result<()> {
    let home = crate::harness::deployment::actual_agent_deployment("agent-pcr-originals").await?;
    let scope = requested_scope(&runtime_operations())?;
    let agent = crate::harness::heap_future(|| {
        AgentRuntimeSession::establish_direct_observed(
            &home.station,
            AgentSessionIssuer::Coauth {
                base: home.coauth.base_url(),
                database_url: &home.coauth.pg.connect_url,
            },
            &home.controller,
            &home.account,
            "pcr-control",
            scope,
        )
    })
    .await?;
    let sdk = home.controller.sdk();
    let controller_key = home
        .controller
        .principal
        .as_ref()
        .context("controller Device")?
        .device_signing_key
        .verifying_key();
    let authorization = sdk.committed_event_get(&agent.key_authorization).await?;
    let CommittedEventView::Full(original) = &authorization else {
        bail!("controller did not receive its Agent authorization")
    };
    verify_control(original, &agent, &controller_key)?;
    let payload = AgentKeyAuthorizePayload::try_from(&original.event)?;
    ensure!(
        original.event.event_id == agent.key_authorization
            && payload.agent_id == agent.agent_account.principal_id
            && payload.public_key.verification_method == agent.verification_method
            && payload.public_key.key.as_str()
                == arkret_canonical::base64url_encode(agent.runtime_key.verifying_key().as_bytes())
    );

    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: original.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 64,
    };
    let unknown = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [121; 32]);
    let missing = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: arkret_wire::RealmId::from_event_id(&unknown),
        },
        ..request.clone()
    };
    // Runtime authorization deliberately has no scan operation. A selector
    // cannot change the session-wide denial even for a nonexistent stream.
    for query in [&request, &missing] {
        crate::harness::expect_api_error(
            agent
                .runtime
                .post("/_arkret/self/streams/scan")
                .canonical_json(query)?,
            StatusCode::FORBIDDEN,
            arkret_wire::ErrorCode::CAPABILITY_DENIED,
        )
        .await?;
    }
    revoke_runtime_key(&home.controller, &agent).await?;
    let page = sdk.scan_commit_stream(&request).await?;
    page.validate_for_request(&request)?;
    ensure!(page.committed_events.contains(&authorization));
    let revoked = page
        .committed_events
        .iter()
        .find_map(|item| match item {
            CommittedEventView::Full(row)
                if row.event.kind == EventKind::AgentKeyRevoke
                    && row.event.payload["key_id"] == payload.key_id.as_str() =>
            {
                Some(row)
            }
            _ => None,
        })
        .context("revoked runtime control original")?;
    verify_control(revoked, &agent, &controller_key)?;
    ensure!(revoked.commit.stream_position > original.commit.stream_position);

    // A second independently registered Human Account cannot enumerate these
    // private originals or obtain the controller's accepted control scan.
    let outsider = crate::harness::deployment::additional_controller(
        &home,
        "bob",
        "ak:device:01964137-0000-7000-8000-0000000000f2",
    )
    .await?;
    let continuation = arkret_wire::StreamScanRequestBody {
        direction: arkret_wire::StreamScanDirection::After(Some(original.commit.stream_position)),
        ..request.clone()
    };
    let continued = sdk.scan_commit_stream(&continuation).await?;
    continued.validate_for_request(&continuation)?;
    ensure!(
        continued
            .committed_events
            .iter()
            .any(|view| view.commit().commit_id == revoked.commit.commit_id)
    );
    ensure!(
        sdk.scan_commit_stream(&continuation)
            .await?
            .committed_events
            == continued.committed_events
    );
    let mut refusals = Vec::new();
    for event_id in [&agent.key_authorization, &unknown] {
        let response = outsider
            .get(&format!("/_arkret/self/committed-events/{event_id}"))
            .send()
            .await?;
        ensure!(response.status() == StatusCode::NOT_FOUND);
        let problem: arkret_wire::Problem = response.json().await?;
        ensure!(problem.code() == arkret_wire::ErrorCode::NOT_FOUND);
        refusals.push((problem.problem_type, problem.title, problem.detail));
    }
    ensure!(
        refusals[0] == refusals[1],
        "known private and unknown originals are distinguishable"
    );
    async fn target_refusal(
        client: &TestActorClient,
        query: &arkret_wire::StreamScanRequestBody,
    ) -> Result<serde_json::Value> {
        let response = client
            .post("/_arkret/self/streams/scan")
            .canonical_json(query)?
            .send()
            .await?;
        ensure!(response.status() == StatusCode::NOT_FOUND);
        let mut problem: serde_json::Value = response.json().await?;
        ensure!(problem["type"] == "https://arkret.org/problems/not_found");
        ensure!(
            problem
                .as_object_mut()
                .context("Problem object")?
                .remove("instance")
                .is_some()
        );
        Ok(problem)
    }
    let hidden = target_refusal(&outsider, &request).await?;
    ensure!(target_refusal(&outsider, &missing).await? == hidden);
    ensure!(target_refusal(&outsider, &continuation).await? == hidden);
    coauth_session_evidence::set_accountability_with_source(
        &home.controller,
        &agent.agent_account.principal_id,
        &home.account,
        arkret_models_kernel::governance::accountability::AccountabilityGrantStatus::Revoked,
    )
    .await?;
    let revoked_reader = home
        .controller
        .get(&format!(
            "/_arkret/self/committed-events/{}",
            agent.key_authorization
        ))
        .send()
        .await?;
    ensure!(revoked_reader.status() == StatusCode::NOT_FOUND);
    ensure!(target_refusal(&home.controller, &request).await? == hidden);
    ensure!(target_refusal(&home.controller, &continuation).await? == hidden);
    ensure!(target_refusal(&home.controller, &missing).await? == hidden);
    Ok(())
}
