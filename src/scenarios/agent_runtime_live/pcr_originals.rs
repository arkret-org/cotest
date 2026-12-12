//! Verify the controller's retained Agent control originals across key revocation.
use arkret_wire::{CommittedEventFullView, CommittedEventView, EventKind};

use super::*;

fn verify_control(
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
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        event
            .producer_proof
            .as_ref()
            .context("Agent control proof")?,
        &arkret_signatures::EventProofBuilder::new().envelope_bytes(event)?,
        &controller,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: controller_key.to_bytes().to_vec(),
        },
        event.event_id.digest_suite_code().digest_suite(),
    )?;
    Ok(())
}

pub async fn run_agent_pcr_originals() -> Result<()> {
    let home = coauth_session_evidence::actual_agent_deployment("agent-pcr-originals").await?;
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
            && payload.verification_method == agent.verification_method
            && payload.public_key.key.as_str()
                == arkret_canonical::base64url_encode(agent.runtime_key.verifying_key().as_bytes())
    );

    revoke_runtime_key(&home.controller, &agent).await?;
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: original.commit.stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 64,
    };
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
    Ok(())
}
