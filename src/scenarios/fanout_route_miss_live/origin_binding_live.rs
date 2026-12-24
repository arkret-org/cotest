//! An unchanged active key cannot replay after a verified origin handoff.
use arkret_models_kernel::authority_commit::{
    AuthorityRealmAuthorityHandoffRequestBody, HistoricalProducerSignerFactEntry,
};
use arkret_wire::{
    Base64UrlString, DetachedSignatureContext, Hash, RealmAuthorityBundleRequestBody,
    RealmAuthorityHandoff, RealmAuthorityHandoffId, RealmAuthorityTransition,
};
use coland_storage::authority_ports::*;

use super::idempotency_live::{
    first_stored_request, manual_current_origin_fixture_with_successor, snapshot,
};
use super::*;
use crate::harness::whitebox;
use crate::harness::whitebox::PrivateArchive as _;

mod frozen_group;
pub mod snapshot_matrix;

pub async fn run_removed_origin_binding_replay_live() -> Result<()> {
    let successor = database("federation-origin-successor")?
        .context("origin handoff requires actual PostgreSQL")?;
    let mut fixture = manual_current_origin_fixture_with_successor(
        "federation-removed-origin-binding",
        Some(&successor),
    )
    .await?;
    let (request, event, commit) = first_stored_request(&fixture, "removed-origin-binding").await?;
    let signed_at = Instant::now();
    let active_key = current_federation_key(fixture.group.server(0)).await?;
    let frozen_body = request
        .body()
        .and_then(reqwest::Body::as_bytes)
        .context("exact original request bytes")?
        .to_vec();
    let frozen_headers = request.headers().clone();
    let (change, changed) = activate_successor(&mut fixture, &successor.connect_url).await?;
    // The original receiver stays a replica; only the governor moves X -> Z.
    // Observe that verified tenure through the normal new-origin ingress.
    let replicated = replicate(
        fixture.group.server(1),
        fixture.group.server(2),
        &replication_body(&fixture.alice, &change, &changed).await?,
    )
    .await?;
    ensure!(
        matches!(
            replicated.as_slice(),
            [CommittedEventReplicationOutcome::Stored {}]
        ),
        "verified handoff change was not replicated: {replicated:?}"
    );
    ensure_same_commit(
        &changed,
        &wait_held(&fixture.bob, &change.event_id, HELD_WINDOW).await?,
    )?;
    let store = whitebox::authority(&fixture._member_database.connect_url).await?;
    let current = store
        .current_authority(&fixture.realm.parse()?)
        .await?
        .context("receiver current authority")?;
    ensure!(
        current.service_id == *fixture.group.server(2).service_id() && current.generation == 1,
        "receiver did not install verified successor origin"
    );
    ensure!(
        current_federation_key(fixture.group.server(0)).await? == active_key,
        "origin binding case changed the active service key"
    );
    ensure!(
        signed_at.elapsed() < Duration::from_secs(240),
        "origin proof reached signature expiry"
    );
    let request_hash = arkret_canonical::sha256_digest(&frozen_body)
        .as_str()
        .to_owned();
    whitebox::require_stored_receipt(fixture._member_database.connect_url.clone(), request_hash)
        .await?;
    let before = snapshot(&fixture).await?;
    ensure!(
        request.headers() == &frozen_headers
            && request.body().and_then(reqwest::Body::as_bytes) == Some(frozen_body.as_slice())
    );
    let response = fixture.group.server(1).http().execute(request).await?;
    ensure!(
        response.status() == StatusCode::OK,
        "current unchanged key must pass transport authentication"
    );
    let denied: PeerAuthoritySubmitResponseBody = response.json().await?;
    ensure!(
        matches!(&denied, PeerAuthoritySubmitResponseBody::CommittedReplication(value)
        if matches!(value.replication_outcomes.as_slice(), [CommittedEventReplicationOutcome::Rejected {reason_code}] if reason_code == "capability_denied")),
        "removed origin reused cached success: {denied:?}"
    );
    ensure!(
        snapshot(&fixture).await? == before,
        "origin refusal changed accepted/business state"
    );
    ensure_same_commit(
        &commit,
        &wait_held(&fixture.bob, &event.event_id, HELD_WINDOW).await?,
    )?;
    println!(
        "FEDERATION_FIXTURE /cases/1: three_native_stations=1 accepted_governance_change=1 complete_private_import=1 signed_handoff_activation=1 verified_successor_origin=1 same_active_key=1 same_canonical_body_fresh_signed_nonce_without_http_key=1 matching_stored_receipt_retained=1 capability_denied=1 full_snapshot_unchanged=1 original_accepted_fact_preserved=1"
    );
    Ok(())
}

async fn activate_successor(
    fixture: &mut CurrentOriginFixture,
    new_url: &str,
) -> Result<(Event, StreamCommit)> {
    let (old, new) = fixture.group.server_pair_mut(0, 2);
    activate_realm_successor(
        old,
        new,
        &fixture.alice,
        &fixture.alice_account,
        &fixture.realm,
        &fixture._governance_database.connect_url,
        new_url,
    )
    .await
}

pub(crate) async fn activate_realm_successor(
    old: &ArkretServer,
    new: &mut ArkretServer,
    owner: &TestActorClient,
    owner_account: &AccountId,
    realm: &str,
    old_url: &str,
    new_url: &str,
) -> Result<(Event, StreamCommit)> {
    activate_successor_from_material(
        old,
        new,
        owner,
        owner_account,
        realm,
        old_url,
        new_url,
        false,
    )
    .await
}

/// Transfer to an existing member Station without replacing its independent database.
pub(crate) async fn activate_member_successor(
    old: &ArkretServer,
    new: &mut ArkretServer,
    owner: &TestActorClient,
    owner_account: &AccountId,
    realm: &str,
) -> Result<(Event, StreamCommit)> {
    let outgoing = old
        .owned_database_url()
        .context("outgoing governor database")?
        .to_owned();
    let incoming = new
        .owned_database_url()
        .context("incoming member database")?
        .to_owned();
    activate_successor_from_material(
        old,
        new,
        owner,
        owner_account,
        realm,
        &outgoing,
        &incoming,
        true,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn activate_successor_from_material(
    old: &ArkretServer,
    new: &mut ArkretServer,
    owner: &TestActorClient,
    owner_account: &AccountId,
    realm: &str,
    old_url: &str,
    new_url: &str,
    holds_member_replica: bool,
) -> Result<(Event, StreamCommit)> {
    let typed_realm: RealmId = realm.parse()?;
    let mut nonce_bytes = [0u8; 32];
    getrandom::fill(&mut nonce_bytes).map_err(anyhow::Error::msg)?;
    let request = RealmAuthorityBundleRequestBody {
        realm_id: typed_realm.clone(),
        nonce: Base64UrlString::new(arkret_canonical::base64url_encode(nonce_bytes))
            .map_err(anyhow::Error::msg)?,
    };
    let head = owner
        .sdk()
        .realm_authority_bundle(&request)
        .await?
        .current_assertion
        .realm_stream_head;
    let change = owner.author_event(realm, EventKind::RealmGovernanceStationChange.as_str(), json!({"expected_governance_generation":"0","expected_realm_stream_commit_id":head.commit_id,"new_governance_station_id":new.service_id()})).await?;
    let changed = submit_and_expect_commit(owner, owner_account, &owner.device_id, &change).await?;
    let store = whitebox::authority(old_url).await?;
    let mut material = store
        .realm_state_snapshot_material(&typed_realm)
        .await?
        .context("private snapshot material")?;
    material
        .visible_stream_heads
        .sort_by(|a, b| a.stream_ref.cmp(&b.stream_ref));
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let old_key = old.federation_signing_key()?;
    let new_key = new.federation_signing_key()?;
    let old_method = DidUrl::new(format!("{}#station-signing", old.service_did()))
        .map_err(anyhow::Error::msg)?;
    let new_method = DidUrl::new(format!("{}#station-signing", new.service_did()))
        .map_err(anyhow::Error::msg)?;
    let snapshot = coland_services::authority_commit::build_signed_realm_state_snapshot(
        &material,
        old_method.clone(),
        &old_key,
        at,
    )?;
    let (management, private_bytes) = store
        .export_management_private_state(&typed_realm)
        .await
        .context("export the outgoing frozen management archive")?;
    // MLS-enabled Realms carry the outgoing frozen floor in both signatures.
    let archive: serde_json::Value = serde_json::from_slice(&private_bytes)?;
    let clocks = archive["tables"]["mls_admission_clocks"]
        .as_array()
        .context("missing frozen MLS clock inventory")?;
    let mls_admission_floor_at = match clocks.as_slice() {
        [] => None,
        [clock] => {
            ensure!(
                clock["realm_id"].as_str() == Some(realm)
                    && clock["governance_generation"].as_u64() == Some(0),
                "outgoing MLS clock belongs to a different Realm or tenure"
            );
            // The private archive retains PostgreSQL timestamptz spelling.
            // Only the signed handoff uses the canonical millisecond profile.
            let floor = clock["floor_at"]
                .as_str()
                .context("missing MLS floor")?
                .parse::<jiff::Timestamp>()?;
            ensure!(
                floor.as_nanosecond() % 1_000_000 == 0,
                "non-millisecond MLS floor"
            );
            Some(arkret_canonical::Timestamp::from_jiff(floor))
        }
        _ => anyhow::bail!("multiple frozen MLS clocks for one Realm"),
    };
    store
        .import_management_private_state(&management, &private_bytes)
        .await
        .context("verify the outgoing frozen management archive")?;
    let originals = store.handoff_originals(&typed_realm).await?;
    let mut facts = Vec::new();
    for full in &originals {
        if let Some(fact) = store
            .producer_signer_fact(&full.event, &full.commit)
            .await?
        {
            facts.push(HistoricalProducerSignerFactEntry {
                target: arkret_wire::CommittedEventRef {
                    event_id: full.event.event_id.clone(),
                    commit_id: full.commit.commit_id.clone(),
                    stream_ref: full.commit.stream_ref.clone(),
                    stream_position: full.commit.stream_position,
                },
                producer_signer_fact: fact,
            });
        }
    }
    facts.sort_by_key(|entry| {
        (
            arkret_canonical::canonical_json_bytes(&entry.target.stream_ref).unwrap(),
            entry.target.stream_position,
            entry.target.event_id.to_string(),
            entry.target.commit_id.to_string(),
        )
    });
    let mut heads = material.visible_stream_heads;
    heads.sort_by(|a, b| a.stream_ref.cmp(&b.stream_ref));
    if holds_member_replica {
        new.stop_external_process().await?;
        frozen_group::install(old, new, &changed)
            .await
            .context("import the frozen shared Realm")?;
        let incoming = whitebox::authority(new_url).await?;
        incoming
            .import_management_private_state(&management, &private_bytes)
            .await
            .context("verify the incoming private inventory against its frozen source")?;
        let imported = incoming.handoff_originals(&typed_realm).await?;
        ensure!(
            imported == originals,
            "incoming authority does not hold every frozen original"
        );
        new.start_external_process().await?;
    }
    let sign = |value: &serde_json::Value,
                context,
                method: DidUrl,
                key: &ed25519_dalek::SigningKey| {
        arkret_signatures::detached_object::sign_detached_object(value, context, method, at, key)
    };
    let private_state = management.clone().into();
    let mut handoff = RealmAuthorityHandoff {
        private_state_digest: arkret_canonical::canonical_sha256(&private_state)?,
        mls_admission_floor_at,
        handoff_id: RealmAuthorityHandoffId::from_digest(arkret_canonical::sha256_bytes(
            change.event_id.as_str().as_bytes(),
        )),
        realm_id: typed_realm.clone(),
        from_generation: 0,
        to_generation: 1,
        from_service_id: old.service_id().clone(),
        to_service_id: new.service_id().clone(),
        change_event_ref: change.event_id.clone(),
        change_commit_id: changed.commit_id.clone(),
        final_stream_heads_digest: Hash::new(arkret_canonical::canonical_sha256(&heads)?)?,
        snapshot_ref: snapshot.snapshot_id.clone(),
        old_authority_signature: changed.signature.clone(),
        new_authority_acceptance_signature: changed.signature.clone(),
    };
    let core = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "handoff_id",
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )?;
    handoff.handoff_id = RealmAuthorityHandoffId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&core)?,
    ));
    let unsigned = arkret_canonical::unsigned_value(
        &handoff,
        &[
            "old_authority_signature",
            "new_authority_acceptance_signature",
        ],
    )?;
    handoff.old_authority_signature = sign(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityHandoffOld,
        old_method,
        &old_key,
    )?;
    handoff.new_authority_acceptance_signature = sign(
        &unsigned,
        DetachedSignatureContext::RealmAuthorityHandoffNewAcceptance,
        new_method.clone(),
        &new_key,
    )?;
    let mut bundle = owner.sdk().realm_authority_bundle(&request).await?;
    bundle.authority_transitions.push(RealmAuthorityTransition {
        change_event: change.clone(),
        change_commit: changed.clone(),
        handoff: handoff.clone(),
    });
    bundle.current_route_record = new.sdk()?.open_service_resolution(new.service_id()).await?;
    bundle.current_assertion.current_generation = 1;
    bundle.current_assertion.current_service_id = new.service_id().clone();
    bundle.current_assertion.last_handoff_ref = Some(handoff.handoff_id.clone());
    bundle.current_assertion.expires_at = at + jiff::SignedDuration::from_secs(60);
    bundle.current_assertion.signature = sign(
        &arkret_canonical::unsigned_value(&bundle.current_assertion, &["signature"])?,
        DetachedSignatureContext::RealmAuthorityCurrentAssertion,
        new_method,
        &new_key,
    )?;
    let activation = AuthorityRealmAuthorityHandoffRequestBody {
        handoff,
        final_stream_heads: heads,
        snapshot: snapshot.manifest()?,
        authority_bundle: bundle,
        private_state,
    };
    activation.validate_shape()?;
    activation.validate_imported_signer_facts(&facts, &originals)?;
    drop(store);
    drop(originals);
    // Preserve the incoming deployment identity while importing all private
    // Realm ledgers, rather than using the public member snapshot as an import.
    if !holds_member_replica {
        new.stop_external_process().await?;
        whitebox::import_private_database(old_url, new_url).await?;
        whitebox::authority(new_url)
            .await?
            .import_management_private_state(&management, &private_bytes)
            .await?;
        new.start_external_process().await?;
    }
    let (status, body) = new
        .signed_peer_post(
            old,
            "/_arkret/peer/realm-authority/handoff",
            &arkret_canonical::canonical_json_bytes(&activation)?,
            new.service_id(),
        )
        .await?;
    ensure!(
        status.is_success(),
        "incoming native handoff activation: {status} {}",
        String::from_utf8_lossy(&body)
    );
    let (status, body) = old
        .signed_peer_post(
            new,
            "/_arkret/peer/realm-authority/handoff",
            &arkret_canonical::canonical_json_bytes(&activation)?,
            old.service_id(),
        )
        .await?;
    ensure!(
        status.is_success(),
        "outgoing native handoff installation: {status} {}",
        String::from_utf8_lossy(&body)
    );
    Ok((change, changed))
}
