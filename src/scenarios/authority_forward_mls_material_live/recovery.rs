//! Native Human recovery supplies the actual owning-Station authorization.
use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitRequestBody;
use arkret_models_crypto::{
    ContentRecoveryBinding, ContentRecoveryInventory, ContentRecoveryPreparation,
    ContentRecoveryPreparationState,
};
use arkret_models_identity::ForwardAccountDeviceSignerEvidence;
use arkret_models_kernel::authority_commit::authority_forward_body_digest;

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::_helpers::canonical_api::CanonicalApiFixture;
use crate::scenarios::human_pcr_station_binding::recovery;
use crate::scenarios::mls_lifecycle_live::{accepted_full_view, post_self_submission};

async fn inventory(
    client: &crate::harness::TestActorClient,
    cut: &arkret_wire::EventId,
) -> Result<ContentRecoveryInventory> {
    let preparation = tokio::time::timeout(std::time::Duration::from_secs(110), async {
        loop {
            let response = client
                .get(&format!("/_arkret/self/mls/content-recoveries/{cut}"))
                .send()
                .await?
                .error_for_status()?;
            let value: ContentRecoveryPreparation = response.json().await?;
            value.validate_for_authorization(cut)?;
            if value.state == ContentRecoveryPreparationState::Prepared {
                return Ok::<_, anyhow::Error>(value);
            }
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
    })
    .await??;
    let reference = preparation
        .inventory_blob_ref
        .context("native frozen inventory")?;
    let bytes = client
        .get(&format!("/_arkret/self/blobs/{}", reference.as_str()))
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    arkret_canonical::verify_digest(
        &bytes,
        reference
            .as_str()
            .strip_prefix("ak:blob:")
            .context("inventory address")?,
    )?;
    let inventory: ContentRecoveryInventory = serde_json::from_slice(&bytes)?;
    ensure!(
        inventory.authorization_event_ref == *cut
            && inventory.replacement == preparation.replacement
    );
    Ok(inventory)
}

async fn peer_original(origin: &ArkretServer, event: &Event) -> Result<Value> {
    let url = origin
        .owned_database_url()
        .context("origin journal DB")?
        .to_owned();
    let id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let body: Option<Value> = db.query_one("SELECT a.peer_request_json FROM authority_forward_attempts a JOIN canonical_events e ON e.pk=a.event_pk WHERE e.envelope->>'event_id'=$1", &[&id])?.get(0);
        body.context("native origin did not retain its exact MLS forward")
    }).await?
}

pub(super) async fn execute(name: &str) -> Result<()> {
    ensure!(name == "new_member_commit_none");
    let mut governor = actual_agent_deployment("mls-recovery-governor").await?;
    let mut home = actual_agent_deployment("mls-recovery-origin").await?;
    governor
        .station
        .restart_with_federation_mesh(&[home.station.base_url().to_string()])
        .await?;
    home.station
        .restart_with_federation_mesh(&[governor.station.base_url().to_string()])
        .await?;
    let old = Member::from_client(home.controller.clone(), home.account.clone())?;
    let scene = Scene {
        governor,
        forwarding: home,
        publisher: old,
    };
    let publication = crate::harness::heap_future(|| scene.publication()).await?;

    scene.submit(&publication).await?;
    let grant = grant_realm_actions(
        &scene.governor.controller,
        &scene.governor.station,
        publication.realm.as_str(),
        &scene.publisher.account,
        &[arkret_wire::CapabilityActionId::MLS_COMMIT],
    )
    .await?;
    wait_for_committed(&scene.publisher.client, &grant.event_ref).await?;
    let Scene {
        mut governor,
        forwarding: home,
        publisher: old,
    } = scene;
    let keys =
        recovery::registered_word_policy(&home.controller, home.controller_recovery_words.clone())
            .await?;
    let http = home.http.clone();
    let issuer = home.coauth.base_url().to_owned();
    let fixture = CanonicalApiFixture::from_owned(
        home.station,
        home.controller,
        home.http,
        home.endpoints,
        home.oidc_client_id,
    );
    let completed = recovery::complete_native(&fixture, &keys.method, keys.seed).await?;
    let client = crate::conformance::recovery_transaction_faults::replacement_client(
        &fixture, &http, &issuer, &completed,
    )
    .await?;
    let cut = &completed
        .completion
        .completion_attestation
        .device_authorization_event_ref
        .event_id;
    let inv = inventory(&client, cut).await?;
    let entry = inv
        .entries
        .iter()
        .find(|entry| entry.effective_scope == publication.event.scope_ref)
        .context("remote Realm missing from accepted replacement inventory")?;
    ensure!(
        entry.genesis_event_ref == publication.event.event_id
            && entry.effective_scope == publication.event.scope_ref
    );
    let member = Member::from_client(client, old.account.clone())?;
    ensure!(member.device != old.device && inv.replacement.actor_id == member.actor);
    crate::scenarios::_helpers::recovery_scope::reconcile_participating_scope(
        &member.client,
        &inv,
        entry,
    )
    .await?;
    let base = crate::scenarios::agent_runtime_live::current_group(
        &governor.controller,
        &publication.event.scope_ref,
    )
    .await?;
    let original = accepted_full_view(&member.client, &publication.event.event_id).await?;
    let public = member
        .client
        .sdk()
        .self_mls_group_state_material(&crate::scenarios::call_recording_live::material_request(
            &member, &base, &original,
        )?)
        .await?;
    let binding = ContentRecoveryBinding {
        replacement: inv.replacement.clone(),
        authorization_event_ref: inv.authorization_event_ref.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(&inv)?,
        base_group_state_ref: original.event.event_id.clone(),
        expected_epoch: base.epoch,
    };
    let governance = MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(original.event.event_id.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?;
    let candidate = arkret::PreparedMlsRecoveryExternalCommit::prepare(
        member.mls_identity().await?,
        &original,
        &public,
        &base,
        &binding,
        &governance,
    )?;
    let (info, tree) = candidate.public_group_state_bytes()?;
    let material = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let payload = MlsCommitPayload::new(
        original.event.event_id.clone(),
        base.current_key_access_revision,
        candidate.commit(),
        governance,
        arkret_wire::BlobRef::from_bytes(&info),
        arkret_wire::BlobRef::from_bytes(&tree),
    )?
    .with_recovery_binding(binding)?;
    let event = member
        .client
        .author_event(
            publication.realm.as_str(),
            EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
        arkret_wire::MlsCommitSubmission {
            mls_group_state_material: Some(material),
            commit_event: event.clone(),
            welcomes: vec![],
            idempotency_key: UuidV7::new(uuid::Uuid::now_v7())?,
            approval_signatures: None,
            recovery_source: None,
        },
    );
    request.validate()?;

    // Freeze a genuine native forward before first admission. Origin retries
    // remain blocked, while only the exact test body reaches the real governor.
    let relay = governor.station.install_service_route_relay().await?;
    let control = relay.control();
    control.reply("/_arkret/peer/events", 503, arkret_canonical::canonical_json_bytes(&json!({"type":"https://arkret.org/problems/temporarily_unavailable","title":"Temporarily unavailable","status":503,"detail":"native test network fault"}))?);
    let (status, _) = post_self_submission(&member.client, &request).await?;
    ensure!(
        (status.is_server_error() || status == StatusCode::ACCEPTED)
            && control.requests("/_arkret/peer/events") > 0,
        "recovery forward fault setup returned {status}"
    );
    let mut body = peer_original(&fixture.server, &event).await?;
    let typed: PeerAuthoritySubmitRequestBody = serde_json::from_value(body.clone())?;
    typed.validate()?;
    let PeerAuthoritySubmitRequestBody::AuthorityForwardMls(full) = typed else {
        anyhow::bail!("native external forward branch");
    };
    full.mls_submission
        .recovery_source
        .context("native recovery source")?
        .validate_submission_binding(&event)?;
    ensure!(full.mls_group_state_material.decode()? == (info.clone(), tree.clone()));
    body.as_object_mut()
        .unwrap()
        .remove("mls_group_state_material");
    let mut evidence: ForwardAccountDeviceSignerEvidence =
        serde_json::from_value(body["producer_device_evidence"].clone())?;
    let entry: arkret_wire::EndpointAuthBundleEntry =
        serde_json::from_value(body["endpoint_auth_bundles"][0].clone())?;
    let recovered = evidence
        .endpoint_liveness_attestation
        .recover_device_projection(&entry)?;
    evidence.event_authorization.forward_body_digest = authority_forward_body_digest(&body)?;
    let attested_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    // A shorter, valid lifetime distinguishes this exact body from automatic
    // origin retries, which keep the normal 30s issuance lifetime.
    let expires_at = match recovered.min_chain_cert_expires_at {
        Some(cap) => (attested_at + jiff::SignedDuration::from_secs(20)).min(cap),
        None => attested_at + jiff::SignedDuration::from_secs(20),
    };
    evidence.endpoint_liveness_attestation =
        arkret_signatures::device_projection::sign_endpoint_liveness_attestation(
            evidence
                .endpoint_liveness_attestation
                .endpoint_bundle_id
                .clone(),
            evidence
                .endpoint_liveness_attestation
                .device_authorize_event_id
                .clone(),
            attested_at,
            expires_at,
            recovered.min_chain_cert_expires_at,
            None,
            evidence
                .endpoint_liveness_attestation
                .verification_method
                .clone(),
            &fixture.server.federation_signing_key()?,
        )?;
    body["producer_device_evidence"] = serde_json::to_value(evidence)?;
    let raw = arkret_canonical::canonical_json_bytes(&body)?;
    control.allow_body_during_fault(
        "/_arkret/peer/events",
        arkret_canonical::sha256_digest(&raw),
    );
    let before = (
        publication_footprint(
            governor
                .station
                .owned_database_url()
                .context("governor DB")?,
        )
        .await?,
        publication_footprint(fixture.server.owned_database_url().context("origin DB")?).await?,
    );
    let forwards = relay.forwarded_requests(&governor.station, "/_arkret/peer/events")?;
    let (status, bytes) = governor
        .station
        .signed_peer_post(
            &fixture.server,
            "/_arkret/peer/events",
            &raw,
            governor.station.service_id(),
        )
        .await?;
    ensure!(relay.forwarded_requests(&governor.station, "/_arkret/peer/events")? == forwards + 1);
    {
        let problem: arkret_wire::Problem = serde_json::from_slice(&bytes)?;
        ensure!(
            status.as_u16() == ErrorCode::SchemaViolation.http_status()
                && problem.status == ErrorCode::SchemaViolation.http_status()
                && problem.code() == "schema_violation",
            "missing External material: {status} {problem:?}"
        );
        ensure!(
            before
                == (
                    publication_footprint(
                        governor
                            .station
                            .owned_database_url()
                            .context("governor DB")?
                    )
                    .await?,
                    publication_footprint(
                        fixture.server.owned_database_url().context("origin DB")?
                    )
                    .await?
                )
        );
        ensure!(
            crate::scenarios::agent_runtime_live::current_group(
                &governor.controller,
                &base.effective_scope
            )
            .await?
                == base
        );
        println!(
            "[native-mls-refusal] variant={name} http_status={} problem_status={} error_code={} acceptance_unchanged=1 blobs_unchanged=1",
            status.as_u16(),
            problem.status,
            problem.code()
        );
    }
    println!(
        "[native-mls-recovery] {name} accepted_inventory=1 native_origin_source=1 independent_issuers=1"
    );
    Ok(())
}
