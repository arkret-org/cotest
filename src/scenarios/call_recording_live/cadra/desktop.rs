use super::*;

// Cotest owns the test login and Device. Inkson receives the actual browser callback.
// A new cookie jar and a new DPoP holder prevent reuse of the onboarding session.
pub(super) fn write_frame(input: &mut impl Write, value: &impl serde::Serialize) -> Result<()> {
    let bytes = zeroize::Zeroizing::new(serde_json::to_vec(value)?);
    input.write_all(&u32::try_from(bytes.len())?.to_le_bytes())?;
    input.write_all(&bytes)?;
    input.flush()?;
    Ok(())
}

pub(super) async fn desktop_login(
    input: &mut std::process::ChildStdin,
    events: &mut BufReader<std::process::ChildStdout>,
    deployment: &crate::harness::deployment::ActualAgentDeployment,
) -> Result<crate::harness::TestActorClient> {
    use arkret_models_kernel::session_grants::SessionGrantResponseBody;
    use cotest_test_support::provisioning::{self, FoundingDeviceKey};
    let ca = std::fs::read(deployment.station.tls_ca_path().context("login CA")?)?;
    let http = reqwest::Client::builder()
        .no_proxy()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .tls_backend_rustls()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(&ca)?)
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let base = deployment.coauth.base_url();
    let principal = deployment
        .controller
        .principal
        .as_ref()
        .context("founding Device")?;
    provisioning::coauth_account::login(&http, base, "alice", "1amTester!")
        .await
        .map_err(|_| anyhow::anyhow!("local Coauth login failed"))?;
    let authorization = provisioning::gate::authorize_with_callback(
        &http,
        base,
        &deployment.oidc_client_id,
        |redirect, state| {
            write_frame(input, &(redirect, state))?;
            let mut line = String::new();
            loop {
                line.clear();
                ensure!(events.read_line(&mut line)? > 0, "browser closed");
                if line.trim() == "INKSON_CALLBACK_OK" {
                    break;
                }
            }
            eprintln!("Inkson system browser returned exact Coauth redirect");
            Ok(())
        },
    )
    .await?;
    let holder = FoundingDeviceKey::generate("inkson-replay")?;
    let handoff = provisioning::create_returning_account_handoff(
        &http,
        base,
        deployment.station.service_id().as_str(),
        &authorization,
        holder.clone(),
        &principal.core_id,
        &principal.did,
    )
    .await?;
    let jkt = arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
        holder.canonical_public_jwk()?.as_bytes(),
    ));
    let body = cotest_test_support::wire::human_session_grant_request(json!({
        "principal_did": principal.did, "account_id": deployment.account, "device_id": principal.device_id,
        "holder_jkt": jkt, "account_subject": handoff.account_subject, "account_handoff_grant": handoff.account_handoff_grant,
        "handoff_expires_at": handoff.expires_at, "device_signing_seed_b64url": arkret_canonical::base64url_encode(principal.device_signing_key.to_bytes())
    }))?;
    let url = format!(
        "{}/_arkret/gate/account/session-grants",
        base.trim_end_matches('/')
    );
    let key = holder.signing_key();
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("POST", &url)
            .access_token(&handoff.account_handoff_grant),
        &key,
    )?;
    let issued: SessionGrantResponseBody = http
        .post(url)
        .header(
            "Authorization",
            format!("DPoP {}", handoff.account_handoff_grant),
        )
        .header("DPoP", proof.proof_jwt)
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    ensure!(
        issued.account_id == deployment.account
            && issued.device_id.as_ref() == Some(&principal.device_id)
    );
    ensure!(issued.session_public_key.thumbprint_sha256()? == jkt);
    let state = garth::SessionGrantState {
        account_id: issued.account_id.clone(),
        device_id: issued.device_id.clone(),
        grant_ref: issued.grant_ref(),
        session_grant: issued.session_grant.clone(),
        expires_at: issued.expires_at,
        audience_id: issued.audience_id.clone(),
        granted_scope: issued.granted_scope.clone(),
        session_public_key: issued.session_public_key.as_str().to_owned(),
        dpop_jkt: jkt,
        pending_refresh: None,
    };
    let client = deployment.station.actor_client(
        principal.did.as_str(),
        principal.device_id.as_str(),
        crate::harness::ClientSession::Canonical {
            grant: issued.session_grant.into_string(),
            signing_key: std::sync::Arc::new(key),
        },
        Some(principal.clone()),
    )?;
    deployment
        .station
        .bind_issued_device_session(client, state, base)
        .await
}

pub(super) async fn playback(
    member: &Member,
    group: &ArkretMlsGroup,
    history: [&CommittedEventFullView; 3],
    context: &CallRecordingEncryptionContext,
    ciphertext: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use arkret_models_identity::signer_key_operations::{
        HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
        SignerKeysQueryRequestBody,
    };
    use arkret_models_kernel::authority_commit::{
        CallServiceHistoricalSignerFact, CallServiceHistoricalSignerFactKind,
    };
    use arkret_signatures::PublicKeyMaterial;
    let originals = &history;
    let mut entropy = [0; 32];
    getrandom::fill(&mut entropy)?;
    let request = arkret_wire::RealmAuthorityBundleRequestBody {
        realm_id: originals
            .first()
            .context("originals absent")?
            .commit
            .require_realm_id()?
            .clone(),
        nonce: Base64UrlString::new(arkret_canonical::base64url_encode(entropy))
            .map_err(anyhow::Error::msg)?,
    };
    let http = member.client.sdk();
    let bundle = http.realm_authority_bundle(&request).await?;
    let commits: Vec<_> = originals.iter().map(|full| &full.commit).collect();
    let keys = garth::fetch_historical_station_keys_for_commits(&http, &bundle, &commits)
        .await
        .context("resolve the original Station receipts at their signing coordinates")?;
    let authority = arkret_identity::verify_realm_authority_bundle(
        &bundle,
        &arkret_identity::RealmAuthorityFreshness::new(
            arkret_canonical::Timestamp::now(),
            request.nonce,
        ),
        &keys,
    )?;

    for original in history {
        VerifiedStreamCommit::verify(original.commit.clone(), &authority, &keys)?;
    }
    let ready = history[2];
    let event = &ready.event;
    let proof = event
        .producer_proof
        .as_ref()
        .context("missing Ready proof")?;
    let actor = event.actual_signer().clone();
    let reference = arkret_wire::CommittedEventRef {
        event_id: event.event_id.clone(),
        commit_id: ready.commit.commit_id.clone(),
        stream_ref: ready.commit.stream_ref.clone(),
        stream_position: ready.commit.stream_position,
    };
    let target =
        arkret_models_identity::HistoricalTargetRef::for_stream(&reference, &event.stream_ref()?)?;
    let request = SignerKeysQueryRequestBody {
        known_endpoint_bundle_refs: vec![],
        request_id: arkret_wire::RequestId::new(arkret_identifiers::new_prefixed_uuid7(
            "ak:request:",
        ))
        .map_err(anyhow::Error::msg)?,
        stream_ref: ready.commit.stream_ref.clone(),
        recipient_account_id: member.actor.as_account_id().cloned(),
        recipient_actor_id: None,
        queries: vec![SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::Service {
                actor: actor.clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: target,
            },
        }],
    };
    let own = http
        .own_station_result_client()?
        .context("recipient session")?;
    let outcome = own.signer_keys_query(&request).await?.into_value()?;
    outcome.validate_for_request(&request)?;
    let [
        SignerKeyResolution::HistoricalCallServiceResolved {
            key, accepted_at, ..
        },
    ] = outcome.resolutions.as_slice()
    else {
        anyhow::bail!("missing exact Service signer history");
    };
    let fact = CallServiceHistoricalSignerFact {
        kind: CallServiceHistoricalSignerFactKind::CallService,
        event_id: event.event_id.clone(),
        actor,
        verification_method: proof.verification_method.clone(),
        key: key.clone(),
        accepted_at: *accepted_at,
    };
    let service = arkret_canonical::base64url_decode(key.public_key_base64url.as_str())?;
    let key = arkret_mls::derive_rtc_recording_key(group, context)?;
    let segment = zeroize::Zeroizing::new(<[u8; 32]>::try_from(key.as_slice())?);
    own.check_session()?;
    Ok(garth::mls::content_roots::open_service_recording(
        history,
        |_| Ok(fact),
        ciphertext,
        arkret_canonical::Timestamp::now(),
        |row| {
            Ok(PublicKeyMaterial::Ed25519Raw {
                bytes: if row.commit.commit_id == ready.commit.commit_id {
                    service.clone()
                } else {
                    member.key.verifying_key().to_bytes().to_vec()
                },
            })
        },
        |_| Ok(segment),
    )?)
}
