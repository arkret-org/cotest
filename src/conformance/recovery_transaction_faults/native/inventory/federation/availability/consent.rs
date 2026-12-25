//! Drive the issuer's peer admission check with an actual signed invitation.
//! An unrelated event ID deliberately names no Call. Even a fresh cut must
//! only consume its nonce, never grant media access.
use arkret_canonical::{Timestamp, base64url_encode, canonical_json_bytes};
use arkret_models_collaboration::call_invitation::{
    CallInvitationEnvelope, CallInvitationJoinContext, CallInvitationJoinKind, CallInvitationMedia,
    CallInvitationProof, CallMediaJoinContext, call_invitation_envelope_digest,
};
use arkret_models_collaboration::call_signal::{
    CallInviteSignalData, CallMediaSelection, CallSignalData, CallSignalPlaintext,
};
use arkret_models_collaboration::objects::media::{
    CallMediaTokenExchangeRequestBody, ConsentAdmissionCut, MediaEndpointSigner,
    PeerCallMediaTokenRequestBody,
};
use jiff::SignedDuration;

use super::*;

pub(super) async fn verify_cut(
    governor: &ActualAgentDeployment,
    origin: &ArkretServer,
    inviter: &Member,
    holder: &Member,
    group: &mut ArkretMlsGroup,
    head: &CommittedEventFullView,
    strand: &str,
) -> Result<()> {
    let issuer = &governor.station;
    let scope = head.event.scope_ref.clone();
    let realm = scope.require_realm_id()?;
    let call_id = arkret_wire::CallId::from_event_id(&head.event.event_id);
    let payload = CallSignalPlaintext::new(
        1,
        call_id.clone(),
        1,
        CallSignalData::Invite(CallInviteSignalData {
            lifetime_ms: 30_000,
            media: CallMediaSelection {
                audio: true,
                video: false,
                screen: None,
            },
        }),
    )?
    .canonical_plaintext()?;
    let envelope = crate::scenarios::signal_live::scoped_envelope_with_payload(
        inviter,
        group,
        realm,
        strand,
        &head.event.event_id,
        &head.commit.commit_id,
        arkret_wire::SignalClass::Setup,
        1,
        scope.clone(),
        Some(payload),
    )?;
    let mut invitation = CallInvitationEnvelope {
        holder_admission_generation: None,
        inviter_admission_generation: None,
        inviter_actor_id: inviter.actor.clone(),
        holder_account_id: holder.account.clone(),
        scope_ref: scope.clone(),
        call_id: call_id.clone(),
        media: CallInvitationMedia {
            audio: true,
            video: false,
            screen: false,
        },
        envelope_digest: call_invitation_envelope_digest(&envelope)?,
        expires_at: envelope.expires_at,
        proof: CallInvitationProof {
            verification_method: inviter.method.clone(),
            signature: String::new(),
        },
    };
    arkret_signatures::call_invitation::sign_call_invitation(&mut invitation, &inviter.key)?;
    invitation.validate_for_envelope(&envelope)?;
    let request = CallMediaTokenExchangeRequestBody {
        scope_ref: scope,
        call_id,
        actor_id: holder.actor.clone(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: holder.device.clone(),
        },
        focus_handle: "consent-probe".into(),
        capability_refs: None,
        desired_media: None,
        join_context: CallMediaJoinContext::Invitation(CallInvitationJoinContext {
            kind: CallInvitationJoinKind::Invitation,
            invitation,
            envelope,
        }),
    };
    let path = "/_arkret/peer/calls/media-tokens/issue";
    let db = issuer.owned_database_url().context("issuer database")?;
    for (slow_ms, wait_ms, accepted) in [
        (0, 0, true),
        (9000, 0, true),
        (9000, 1000, false),
        (10001, 0, false),
    ] {
        let mut entropy = [0; 32];
        getrandom::fill(&mut entropy).map_err(anyhow::Error::msg)?;
        let nonce = base64url_encode(entropy);
        let start = std::time::Instant::now();
        let evaluated_at = Timestamp::now() - SignedDuration::from_millis(slow_ms);
        let expires_at = evaluated_at + SignedDuration::from_secs(10);
        let body = canonical_json_bytes(&PeerCallMediaTokenRequestBody {
            nonce: nonce.clone(),
            request: request.clone(),
            endpoint_signer: MediaEndpointSigner {
                verification_method: holder.method.clone(),
                public_key_base64url: base64url_encode(holder.key.verifying_key().to_bytes()),
            },
            consent_admission_cut: Some(ConsentAdmissionCut {
                evaluated_at,
                expires_at,
            }),
        })?;
        let signed = issuer.signed_peer_post_request_with_idempotency_key(
            origin,
            path,
            &body,
            issuer.service_id(),
            None,
        )?;
        if wait_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
        }
        let response = governor.http.execute(signed).await?;
        let status = response.status();
        let elapsed = start.elapsed();
        let problem: arkret_wire::Problem = response.json().await?;
        let database = db.to_owned();
        let consumed = tokio::task::spawn_blocking(move || -> Result<bool> {
            let mut client = postgres::Client::connect(&database, postgres::NoTls)?;
            let operation =
                arkret_wire::ServiceOperationId::PeerCallMediaTokenExchangeIssueV1.as_str();
            Ok(client
                .query_opt(
                    "SELECT 1 FROM idempotency_keys WHERE operation_id=$1 AND idempotency_key=$2",
                    &[&operation, &nonce],
                )?
                .is_some())
        })
        .await??;
        eprintln!(
            "Consent: slow={slow_ms}ms delay={wait_ms}ms elapsed={elapsed:?} {status} {} consumed={consumed}",
            problem.code()
        );
        ensure!(
            consumed == accepted && status.is_client_error(),
            "unexpected consent decision: {problem:?}"
        );
        if !accepted {
            ensure!(problem.code() == arkret_wire::ErrorCode::CapabilityDenied.as_str());
        } else {
            ensure!(elapsed < std::time::Duration::from_secs(1));
        }
    }
    Ok(())
}
