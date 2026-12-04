//! Ordinary holder consent and invitation consumption with the original product readers.

use arkret_models_collaboration::consent_operations::ConsentCurrentReadState;
use arkret_models_collaboration::events_payloads::consent::ConsentPeer;
use arkret_wire::ActorId;
use cotest::harness::TestActorClient;
use cotest::scenarios::consent_call_context::{read_peer_current, replace_peer_permissions};

use super::*;

async fn grant_and_read_voice(holder: &TestActorClient, caller: &ActorId) -> Result<()> {
    let peer = ConsentPeer::Actor {
        actor_id: caller.clone(),
    };
    let initial = read_peer_current(holder, &peer)
        .await
        .context("read initial holder Consent")?;
    ensure!(matches!(
        initial.current,
        ConsentCurrentReadState::NeverWritten
    ));
    let permission = super::super::consent_support::permission(ConsentScope::VoiceCall);
    let (view, _) =
        replace_peer_permissions(holder, peer.clone(), &initial, vec![permission.clone()])
            .await
            .context("accept holder voice consent")?;
    let signed = read_peer_current(holder, &peer)
        .await
        .context("read accepted holder Consent")?;
    let ConsentCurrentReadState::Present { current_state } = &signed.current else {
        anyhow::bail!("holder's accepted voice consent is absent");
    };
    ensure!(
        signed.realm_id == initial.realm_id
            && signed.governance_generation == initial.governance_generation
    );
    ensure!(current_state.selector.peer_id == *caller && current_state.revision == view.revision);
    ensure!(current_state.value.permissions == [permission]);
    Ok(())
}

pub async fn registered_holder_reads_accepted_voice_consent() -> Result<()> {
    use cotest::scenarios::agent_runtime_live::{actual_agent_deployment, additional_controller};
    let deployment = actual_agent_deployment("consent-authorized-current").await?;
    let holder = additional_controller(
        &deployment,
        "consent-reader",
        "ak:device:01904100-0000-7000-8000-000000002e01",
    )
    .await?;
    grant_and_read_voice(&holder, &ActorId::account(deployment.account.clone())).await
}

pub async fn authorized_voice_invitation_reaches_holder_and_issues_audio_token() -> Result<()> {
    let settings = [
        ("COLAND_LIVEKIT_API_KEY".into(), SFU_API_KEY.into()),
        ("COLAND_LIVEKIT_API_SECRET".into(), SFU_API_SECRET.into()),
    ];
    let mut context = cotest::harness::heap_future(|| {
        ConsentCallContext::create("consent-authorized-voice", &settings)
    })
    .await?;
    install_media(
        &context,
        "arkret_native",
        "https://media.consent.invalid/connect",
    )
    .await?;
    grant_and_read_voice(&context.holder.client, &context.caller.actor).await?;
    let directory = tempfile::tempdir()?;
    let native = super::super::account_blocklist_projection::native_call_endpoint(
        &context.holder,
        &context.realm,
        &context.accepted_group,
        &context.holder_group,
        &directory.path().join("holder.json"),
    )
    .await
    .context("open invited member's native call endpoint")?;
    let mut sequence = 1;
    let (request, received) = actual_product(&mut context, &native, &mut sequence)
        .await
        .context("send and receive the authorized audio invitation")?;
    ensure!(
        inkson::conformance::observe_native_call_projection(&native, received).await? == 1,
        "the authorized incoming call must ring once"
    );
    let token = invited_token(&context, &request, request.invitation.media.clone());
    let outcome = exchange(&context.holder, &token)
        .await
        .context("exchange invited holder's audio token")?;
    verify_token(&context, &token, &outcome).await
}
