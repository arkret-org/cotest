//! A native media ticket is verified against actual admitted Call and issuer state.
use arkret_models_collaboration::call_invitation::{
    CallInvitationEnvelope, CallInvitationJoinContext, CallInvitationJoinKind, CallInvitationMedia,
    CallInvitationProof, CallMediaJoinContext, CallVoluntaryJoinContext, CallVoluntaryJoinKind,
    call_invitation_envelope_digest,
};
use arkret_models_collaboration::call_signal::*;
use arkret_models_collaboration::objects::media::{
    CallMediaDesiredMedia, CallMediaTokenExchangeRequestBody, CallMediaTokenExchangeResponseBody,
    MediaBackendToken,
};

use super::*;
use crate::harness::{ArkretServer, CanonicalJsonBody, expect_json};
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

pub(super) async fn exercise(
    station: &ArkretServer,
    alice: &Member,
    realm: &arkret_wire::RealmId,
    inviter: &Member,
    inviter_group: &mut arkret::ArkretMlsGroup,
    group_state: &arkret_wire::EventId,
) -> Result<Value> {
    let grant = crate::scenarios::human_device_producer_live::grant_realm_actions(
        &alice.client,
        station,
        realm.as_str(),
        &alice.account,
        &["ak.call.join"],
    )
    .await?;
    let grant = mls::accepted_full_view(&alice.client, &grant.event_ref).await?;
    let focus_handle = "native-media-contract";
    let descriptor = alice.client.author_realm_setting(realm.as_str(), "media_service", json!({
        "service_id":station.service_id(),
        "foci":[{"focus_handle":focus_handle,"focus_kind":"arkret_native",
            "token_endpoint":station.base_url().join("/_arkret/self/calls/media-tokens/issue")?,
            "connect_url":station.base_url()}]
    })).await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &alice.client,
        &alice.account,
        alice.device.as_str(),
        &descriptor,
    )
    .await?;
    let descriptor = mls::accepted_full_view(&alice.client, &descriptor.event_id).await?;
    let call = alice
        .client
        .author_event(
            realm.as_str(),
            arkret_wire::EventKind::CallCreate.as_str(),
            json!({"initial_state":"connecting"}),
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &alice.client,
        &alice.account,
        alice.device.as_str(),
        &call,
    )
    .await?;
    let call_id = arkret_wire::CallId::from_event_id(&call.event_id);
    let call = mls::accepted_full_view(&alice.client, &call.event_id).await?;
    let focus = alice
        .client
        .author_event(
            realm.as_str(),
            arkret_wire::EventKind::CallState.as_str(),
            json!({"call_id":call_id,"focus":{"call_topology_kind":"sfu","session_focus":focus_handle}}),
        )
        .await?;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).context("native media voluntary intent entropy")?;
    let nonce = arkret_canonical::base64url_encode(entropy);
    let request = CallMediaTokenExchangeRequestBody {
        scope_ref: arkret_wire::ScopeRef::realm(realm.clone()),
        call_id,
        actor_id: alice.actor.clone(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: alice.device.clone(),
        },
        focus_handle: focus_handle.into(),
        capability_refs: None,
        desired_media: None,
        join_context: CallMediaJoinContext::Voluntary(CallVoluntaryJoinContext {
            kind: CallVoluntaryJoinKind::Voluntary,
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(60),
            nonce: nonce.clone(),
            proof: None,
        }),
    };
    let mut unknown_call = request.clone();
    unknown_call.call_id = arkret_wire::CallId::from_event_id(&descriptor.event.event_id);
    let mut unregistered_focus = request.clone();
    unregistered_focus.focus_handle = "not-in-the-accepted-media-focus-set".into();
    let refusals = [
        expect_media_refusal(alice, unknown_call, arkret_wire::ErrorCode::NotFound).await?,
        expect_media_refusal(
            alice,
            unregistered_focus,
            arkret_wire::ErrorCode::CapabilityDenied,
        )
        .await?,
    ];
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &alice.client,
        &alice.account,
        alice.device.as_str(),
        &focus,
    )
    .await?;
    let focus = mls::accepted_full_view(&alice.client, &focus.event_id).await?;
    let invitation_plaintext = CallSignalPlaintext::new(
        1,
        request.call_id.clone(),
        1,
        CallSignalData::Invite(CallInviteSignalData {
            lifetime_ms: 30_000,

            media: CallMediaSelection {
                audio: true,
                video: true,
                screen: None,
            },
        }),
    )?
    .canonical_plaintext()?;
    let envelope = crate::scenarios::signal_live::scoped_envelope_with_payload(
        inviter,
        inviter_group,
        realm,
        &alice.client.default_strand_id(realm.as_str())?,
        group_state,
        &focus.commit.commit_id,
        arkret_wire::SignalClass::Setup,
        1,
        call.event.scope_ref.clone(),
        Some(invitation_plaintext),
    )?;
    let mut invitation = CallInvitationEnvelope {
        holder_admission_generation: None,
        inviter_admission_generation: None,
        inviter_actor_id: inviter.actor.clone(),
        holder_account_id: alice.account.clone(),
        scope_ref: envelope.scope_ref.clone(),
        call_id: request.call_id.clone(),
        media: CallInvitationMedia {
            audio: true,
            video: true,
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
    let mut screen = request.clone();
    screen.desired_media = Some(CallMediaDesiredMedia {
        audio: Some(true),
        video: Some(false),
        screen: Some(true),
    });
    screen.join_context = CallMediaJoinContext::Invitation(CallInvitationJoinContext {
        kind: CallInvitationJoinKind::Invitation,
        invitation: invitation.clone(),
        envelope: envelope.clone(),
    });
    let screen_refusal =
        expect_media_refusal(alice, screen, arkret_wire::ErrorCode::CapabilityDenied).await?;

    invitation.expires_at = envelope.sent_at + jiff::SignedDuration::from_millis(250);
    arkret_signatures::call_invitation::sign_call_invitation(&mut invitation, &inviter.key)?;
    let remaining =
        std::time::Duration::try_from(invitation.expires_at - arkret_canonical::Timestamp::now())
            .unwrap_or_default();
    tokio::time::sleep(remaining + std::time::Duration::from_millis(10)).await;
    let mut expired = request.clone();
    expired.join_context = CallMediaJoinContext::Invitation(CallInvitationJoinContext {
        kind: CallInvitationJoinKind::Invitation,
        invitation,
        envelope,
    });
    let expiry_refusal =
        expect_media_refusal(alice, expired, arkret_wire::ErrorCode::NotFound).await?;
    let response: CallMediaTokenExchangeResponseBody = serde_json::from_value(
        expect_json(
            alice
                .client
                .post("/_arkret/self/calls/media-tokens/issue")
                .canonical_json(&request)?,
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    // A distinct voluntary intent is required. Reusing the self nonce
    // would exercise the rejection path instead of native peer issuance.
    use arkret_models_collaboration::objects::media::{
        MediaEndpointSigner, PeerCallMediaTokenRequestBody,
    };
    let mut peer_request = request.clone();
    let CallMediaJoinContext::Voluntary(intent) = &mut peer_request.join_context else {
        anyhow::bail!("expected the authenticated home voluntary leg");
    };
    getrandom::fill(&mut entropy)?;
    intent.nonce = arkret_canonical::base64url_encode(entropy);
    intent.created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    intent.expires_at = intent.created_at + jiff::SignedDuration::from_secs(60);
    getrandom::fill(&mut entropy)?;
    let raw = alice.key.verifying_key().to_bytes();
    let multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&raw);
    let relay = PeerCallMediaTokenRequestBody {
        nonce: arkret_canonical::base64url_encode(entropy),
        request: peer_request,
        endpoint_signer: MediaEndpointSigner {
            verification_method: arkret_wire::DidUrl::new(format!(
                "did:key:{multibase}#{multibase}"
            ))
            .map_err(anyhow::Error::msg)?,
            public_key_base64url: arkret_canonical::base64url_encode(raw),
        },
        consent_admission_cut: None,
    };
    let peer_response = super::peer_membership_reads::peer(
        station,
        "/_arkret/peer/calls/media-tokens/issue",
        &relay,
    )
    .await?;
    let verified_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let database = station
        .owned_database_url()
        .context("native media nonce ledger")?
        .to_owned();
    let actor = json!(alice.actor);
    let endpoint = json!(request.endpoint);
    let original=tokio::task::spawn_blocking(move || ->Result<Value> {let mut db=postgres::Client::connect(&database,postgres::NoTls)?;let row=db.query_one("SELECT to_jsonb(n) FROM call_voluntary_join_nonces n WHERE subject_actor_id=$1 AND subject_endpoint=$2 AND nonce=$3",&[&actor,&endpoint,&nonce])?;Ok(row.get(0))}).await??;
    Ok(
        json!({"relay":relay,"peer_response":peer_response,"request":request,"response":response,"verified_at":arkret_canonical::format_timestamp_canonical(verified_at),"grant":grant,"descriptor":descriptor,"call":call,"focus":focus,"nonce_original":original,"refusals":refusals,"screen_refusal":screen_refusal,"expiry_refusal":expiry_refusal}),
    )
}

async fn expect_media_refusal(
    member: &Member,
    request: CallMediaTokenExchangeRequestBody,
    code: arkret_wire::ErrorCode,
) -> Result<Value> {
    let response = member
        .client
        .post("/_arkret/self/calls/media-tokens/issue")
        .canonical_json(&request)?
        .send()
        .await?;
    let status = response.status();
    let problem: arkret_wire::Problem = response.json().await?;
    ensure!(
        status.as_u16() == code.http_status() && problem.code() == code.as_str(),
        "media refusal expected {code}, got {status}: {problem:?}"
    );
    Ok(serde_json::to_value(problem)?)
}

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    use ed25519_dalek::Verifier as _;
    let request: CallMediaTokenExchangeRequestBody =
        serde_json::from_value(evidence["request"].clone())?;
    let response: CallMediaTokenExchangeResponseBody =
        serde_json::from_value(evidence["response"].clone())?;
    let views = ["grant", "descriptor", "call", "focus"]
        .into_iter()
        .map(|key| serde_json::from_value(evidence[key].clone()))
        .collect::<std::result::Result<Vec<arkret_wire::CommittedEventFullView>, _>>()?;
    verify_native_station_commits(observations, &views)?;
    let MediaBackendToken::ArkretNative(token) = &response.backend_token else {
        anyhow::bail!("native issuer returned no verifiable native token")
    };
    let method = &response.participant_binding.issuer_kid;
    let did = arkret_identity::verification_method_did(method.as_str())?;
    let service = arkret_identifiers::project_did_to_core_id(&did)?;
    ensure!(
        views[1]
            .event
            .payload
            .get("settings")
            .and_then(|v| v.get("media_service"))
            .and_then(|v| v.get("service_id"))
            == Some(&json!(service)),
        "media issuer was not selected by the actual accepted Realm descriptor"
    );
    let key = native_station_key(observations, method, token.payload.issued_at)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&key.ed25519_bytes()?)?;
    let anchors = arkret_signatures::media::MediaServiceAnchors::new([(service, did)])?
        .with_keys([(method.to_string(), key)])?;
    let now = arkret_canonical::parse_timestamp_canonical(
        evidence["verified_at"]
            .as_str()
            .context("actual verification instant")?,
    )?;
    arkret_signatures::media::verify_call_media_token_outcome(&request, &response, &anchors, now)?;
    let relay: arkret_models_collaboration::objects::media::PeerCallMediaTokenRequestBody =
        serde_json::from_value(evidence["relay"].clone())?;
    let issued = serde_json::from_value(evidence["peer_response"].clone())?;
    arkret_signatures::media::verify_call_media_token_outcome(
        &relay.request,
        &issued,
        &anchors,
        now,
    )?;
    ensure!(
        &token.kid == method
            && token.payload.participant_id == response.participant_id
            && token.payload.call_id == request.call_id
            && token.payload.focus_handle == request.focus_handle
            && token.payload.expires_at == response.expires_at,
        "backend token split its signed native participant tuple"
    );
    key.verify(
        &arkret_canonical::canonical_json_bytes(&token.payload)?,
        &ed25519_dalek::Signature::from_slice(&arkret_canonical::base64url_decode(
            &token.signature,
        )?)?,
    )?;
    Ok(())
}
