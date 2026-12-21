use anyhow::{Context, Result, ensure};
use reqwest::StatusCode;
use serde_json::json;

use crate::harness::{ArkretServer, TestActorClient, expect_json, expect_status};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::bridge_contracts::session_grant::mock_session_grant;
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, actor_did_for_service_did,
    spawn_with_harness_account_authority,
};

// These deliberately small cuts must fit page zero. Exercise the same
// manifest and digest checks as the SDK before inspecting compact rows.
fn checked_small_snapshot(value: serde_json::Value) -> Result<arkret_wire::RealmStateSnapshot> {
    let first: arkret_wire::SnapshotFirst = serde_json::from_value(value)?;
    let assembly = first.start()?;
    ensure!(
        assembly.continuation()?.is_none(),
        "small fixture unexpectedly requires a continuation"
    );
    Ok(assembly.finish()?)
}

fn ensure_paired_calendar_source(snapshot: &serde_json::Value) -> Result<()> {
    let entries = snapshot["page"]["entries"]
        .as_array()
        .context("snapshot current entries")?;
    let strands = entries
        .iter()
        .filter(|row| row["selector"]["kind"] == "strand")
        .collect::<Vec<_>>();
    let sources = entries
        .iter()
        .filter(|row| row["selector"]["kind"] == "calendar_schedule_source")
        .collect::<Vec<_>>();
    ensure!(
        strands.len() == 1 && sources.len() == 1,
        "the founder Strand must have exactly one paired calendar source"
    );
    let strand = strands[0];
    let source = sources[0];
    ensure!(
        source["selector"]["strand_id"] == strand["selector"]["strand_id"]
            && source["revision"] == strand["revision"]
            && source["value"]["strand_revision"] == strand["revision"]
            && source.get("source_stream_ref").is_none()
            && strand.get("source_stream_ref").is_none()
            && source["value"]["effective_scope"]
                == snapshot["manifest"]["visible_stream_heads"][0]["stream_ref"]
            && strand["value"].get("id").is_none()
            && strand["value"].get("realm_id").is_none()
            && strand["value"].get("schema").is_none()
            && source["value"]["source"].is_null()
            && source["value"]["metadata_context"].is_null(),
        "discussion Strand calendar source must preserve its exact revision and empty intent"
    );
    Ok(())
}

/// A Station behind the harness Coauth plus one founding-device author whose
/// standard DPoP session grant is bound at that Coauth.
pub struct SnapshotAuthor {
    pub _coauth: MockCoauthIntrospectionServer,
    pub server: ArkretServer,
    pub author: TestActorClient,
}

pub async fn snapshot_author(server_name: &str, actor: &str) -> Result<SnapshotAuthor> {
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let origin = coauth.origin();

    let server = spawn_with_harness_account_authority(
        server_name,
        &[
            ("COLAND_ACCOUNT_AUTHORITY_URL", origin.as_str()),
            ("COLAND_DID_RESOLVER_ALLOW_METHODS", "web,webvh,key,uuid"),
        ],
    )
    .await?;
    let actor_id = actor_did_for_service_did(server.service_did(), actor)?;
    let client = server
        .demo_client(&actor_id, "ak:device:01904100-0000-7000-8000-0000000000a1")
        .await?;
    let principal = client.principal.as_ref().context("founding principal")?;
    let grant = mock_session_grant(
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        server.service_id().as_str(),
    );
    coauth.bind_founding_device_grant(
        &grant,
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        principal.founding_authorize_event_id.as_str(),
        &principal.device_signing_key.verifying_key(),
    )?;
    let author = server.client_with_founding_device_grant(principal, grant)?;
    Ok(SnapshotAuthor {
        _coauth: coauth,
        server,
        author,
    })
}

pub async fn narrow_snapshot_head_discloses_only_complete_creator_cut() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("snapshot-head-disclosure").await?;
    let author = &deployment.controller;
    let server = &deployment.station;
    let bootstrap = author
        .create_realm_bootstrap_with(json!({
            "title": "Snapshot disclosure",
            "summary": "Snapshot disclosure",
            "public": false,
            "plaintext_visible_services": []
        }))
        .await?;
    let realm_id = bootstrap["realm_id"].as_str().context("realm_id")?;
    ensure!(
        bootstrap["event_response"]["commits"]
            .as_array()
            .is_some_and(|commits| commits.len() == 7),
        "baseline bootstrap must accept exactly seven Events: {bootstrap}"
    );
    let head_path = "/_arkret/self/realm-state-snapshots/head/resolve";
    let genesis_snapshot = expect_json(
        author
            .post(head_path)
            .json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id}})),
        StatusCode::OK,
    )
    .await?;
    let rows = genesis_snapshot["page"]["entries"]
        .as_array()
        .context("snapshot entries")?;
    for kind in ["realm_genesis", "realm_profile"] {
        let row = rows
            .iter()
            .find(|row| row["selector"]["kind"] == kind)
            .with_context(|| format!("missing {kind} current"))?;
        ensure!(
            row["value"].get("schema").is_none(),
            "HTTP snapshot repeats {kind} schema"
        );
    }
    let genesis_typed: arkret_wire::RealmStateSnapshot =
        checked_small_snapshot(genesis_snapshot.clone())
            .context("seven-Commit head must be a signed wire snapshot")?;
    ensure!(
        genesis_typed.visible_stream_heads.len() == 1
            && genesis_typed.visible_stream_heads[0].stream_position == 6
            && genesis_typed.current_state_entries.len() == 8,
        "seven-Commit creator cut is incomplete: {genesis_snapshot}"
    );
    verify_live_station_snapshot(author, &genesis_typed).await?;
    // The head was issued at its cut: the exact original object is now
    // readable by reference, byte-for-byte, and never re-signed.
    let genesis_by_ref = read_by_ref(&author, &genesis_typed.snapshot_id, realm_id).await?;
    ensure_same_object(&genesis_typed, &genesis_by_ref)?;
    author.create_default_strand(realm_id).await?;
    let snapshot = expect_json(
        author
            .post(head_path)
            .json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id}})),
        StatusCode::OK,
    )
    .await?;
    let typed: arkret_wire::RealmStateSnapshot = checked_small_snapshot(snapshot.clone())
        .context("head must be the complete signed wire snapshot")?;
    ensure!(
        typed.realm_id.as_str() == realm_id,
        "wrong Realm in snapshot: {snapshot}"
    );
    ensure!(
        typed.visible_stream_heads[0].stream_position == 8,
        "creator cut must include bootstrap, Strand create, and default-Strand Commit: {snapshot}"
    );
    ensure!(
        typed.current_state_entries.len() == 11,
        "creator cut must disclose all eleven typed current results: {snapshot}"
    );
    ensure_paired_calendar_source(&snapshot)?;
    ensure!(
        snapshot["manifest"]["visible_stream_heads"]
            .as_array()
            .is_some_and(|heads| heads.len() == 1),
        "single-stream creator cut omitted or added a stream head: {snapshot}"
    );
    ensure!(
        snapshot["manifest"]["retention_and_history_floor"]["stream_floors"]
            .as_array()
            .is_some_and(|floors| floors.len() == 1),
        "creator cut omitted its history floor: {snapshot}"
    );
    ensure!(
        snapshot["manifest"]["signature"].is_object(),
        "unsigned snapshot: {snapshot}"
    );
    verify_live_station_snapshot(author, &typed).await?;
    // A newer head does not replace the earlier exact reference: both stay
    // readable while the creator's join revision is unchanged.
    ensure!(
        typed.snapshot_id != genesis_typed.snapshot_id,
        "a later cut must be a distinct exact snapshot"
    );
    ensure_same_object(
        &genesis_typed,
        &read_by_ref(&author, &genesis_typed.snapshot_id, realm_id).await?,
    )?;
    ensure_same_object(
        &typed,
        &read_by_ref(&author, &typed.snapshot_id, realm_id).await?,
    )?;
    let never_issued = arkret_wire::RealmSnapshotId::from_digest([0x5a; 32]);
    expect_status(
        by_ref_request(&author, &never_issued, realm_id),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;
    let stranger = crate::harness::deployment::additional_controller(
        &deployment,
        "snapshot-mallory",
        "ak:device:01904100-0000-7000-8000-0000000000a2",
    )
    .await?;
    // An account-specific issuance lookup must conceal a reference that
    // has never been issued to this caller.
    expect_status(
        by_ref_request(&stranger, &genesis_typed.snapshot_id, realm_id),
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await?;

    let with_plaintext = author
        .create_realm_with(json!({
            "title": "Extra current family",
            "summary": "Extra current family",
            "public": false,
            "plaintext_visible_services": [server.service_id()]
        }))
        .await?;
    let with_plaintext_id = with_plaintext["realm_id"]
        .as_str()
        .context("plaintext Realm id")?;
    ensure!(
        with_plaintext["event_response"]["commits"]
            .as_array()
            .is_some_and(|commits| commits.len() == 8),
        "facet bootstrap must accept eight Events before the Strand pair: {with_plaintext}"
    );
    // The optional plaintext-services facet is a disclosed Realm singleton:
    // eight bootstrap Commits plus the Strand pair are a complete cut.
    let facet_snapshot = expect_json(
        author
            .post(head_path)
            .json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":with_plaintext_id}})),
        StatusCode::OK,
    )
    .await?;
    let facet_typed: arkret_wire::RealmStateSnapshot =
        checked_small_snapshot(facet_snapshot.clone())
            .context("facet head must be a signed wire snapshot")?;
    ensure!(
        facet_typed.visible_stream_heads.len() == 1
            && facet_typed.visible_stream_heads[0].stream_position == 9
            && facet_typed.current_state_entries.len() == 12
            && facet_typed.current_state_entries.iter().any(|row| matches!(
                row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmPlaintextVisibleServices,
                    ..
                }
            )),
        "facet cut must disclose the plaintext-services row: {facet_snapshot}"
    );
    ensure_paired_calendar_source(&facet_snapshot)?;
    verify_live_station_snapshot(author, &facet_typed).await?;
    // A plain-text message (the facet admits this Station for message
    // content) is part of the same founder cut: the next head carries its
    // `message_revision` row at the message Commit.
    let strand_id = author.default_strand_id(with_plaintext_id)?;
    author
        .send_message(with_plaintext_id, &strand_id, "hello")
        .await?;
    let with_message: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            author.post(head_path).json(
                &serde_json::json!({"stream_ref":{"kind":"realm","realm_id":with_plaintext_id}}),
            ),
            StatusCode::OK,
        )
        .await?,
    )
    .context("head after a message must be a signed wire snapshot")?;
    ensure!(
        with_message.visible_stream_heads[0].stream_position == 10
            && with_message.current_state_entries.len() == facet_typed.current_state_entries.len()
            && !with_message
                .current_state_entries
                .iter()
                .any(|row| matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::MessageRevision { .. },
                        ..
                    }
                )),
        "Message commits must advance the head without adding content to pages"
    );
    ensure_paired_calendar_source(
        &json!({"manifest":&with_message,"page":{"entries":with_message.compact_pages()?[0]}}),
    )?;
    verify_live_station_snapshot(author, &with_message).await?;
    ensure_same_object(
        &with_message,
        &read_by_ref(&author, &with_message.snapshot_id, with_plaintext_id).await?,
    )?;
    // The current HTTP ref resource has no caller-supplied stream selector.
    // The typed consumer must still reject the same ref under another Realm.
    ensure!(
        author
            .sdk()
            .realm_state_snapshot_by_ref(
                &arkret_wire::StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::new(with_plaintext_id.to_owned())?
                },
                &genesis_typed.snapshot_id,
            )
            .await
            .is_err(),
        "exact reference cannot supply current state to a different Realm"
    );
    Ok(())
}

/// A Snapshot issued at `/head` is read back through Garth's typed by-ref
/// client only because the live describe advertises the exact-read bundle,
/// byte-identical to the issued object even after the Realm moves on, and its
/// signature verifies under the Station key taken from the Station's complete
/// live did:webvh history at the Snapshot's signing time (no test constant,
/// no current document). Registered refusals surface as typed Garth refusals.
///
/// The fresh authority bundle and verified Realm tail over the same live
/// Station are exercised by `authority_reads`.
pub async fn exact_snapshot_by_ref_reads_through_garth_with_historical_station_key() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("snapshot-by-ref-typed").await?;
    let author = &deployment.controller;
    let server = &deployment.station;
    let bootstrap = author
        .create_realm_bootstrap_with(json!({
            "title": "Snapshot by ref",
            "summary": "Snapshot by ref",
            "public": false,
            "plaintext_visible_services": []
        }))
        .await?;
    let realm = bootstrap["realm_id"].as_str().context("realm_id")?;
    let realm_id = arkret_wire::RealmId::new(realm.to_owned())?;
    let issued: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            author
                .post("/_arkret/self/realm-state-snapshots/head/resolve")
                .json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm}})),
            StatusCode::OK,
        )
        .await?,
    )
    .context("issued head must be a closed signed snapshot")?;
    // The earlier exact reference stays readable after the Realm moves on.
    author.create_default_strand(realm).await?;

    let http = author.sdk();
    let describe = http
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await
        .context("live Station describe")?;
    ensure!(
        garth::exact_snapshot_read_advertised(&describe),
        "live Station must advertise the exact snapshot read bundle"
    );
    let authority = garth::AuthorityClient::new(http.clone());
    let snapshot = authority
        .exact_snapshot(&describe, &realm_id, &issued.snapshot_id)
        .await
        .context("typed by-ref read")?;
    ensure_same_object(&issued, &snapshot)?;
    let with_signatures: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            by_ref_request(author, &issued.snapshot_id, realm)
                .query(&[("include_authority_signatures", true)]),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure_same_object(&issued, &with_signatures)?;

    let signer_did =
        arkret_identity::verification_method_did(snapshot.signature.verification_method.as_str())?;
    ensure!(
        signer_did.as_str().starts_with("did:webvh:"),
        "the Station must sign with a method-native historical DID: {signer_did}"
    );
    let signer_id = arkret_wire::project_did_to_core_id(&signer_did)?;
    ensure!(
        signer_id.as_str() == server.service_id().as_str(),
        "the Snapshot signer must be the governing Station"
    );
    let resolution = http
        .open_service_resolution(&signer_id)
        .await
        .context("live Station service resolution")?;
    let document = arkret_identity::authenticated_service_document_at(
        &resolution,
        &signer_id,
        snapshot.signature.created_at,
    )
    .context("Station history at the Snapshot signing time")?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &snapshot.signature.verification_method,
        &signer_did,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    let key = arkret_identity::resolve_verification_method_key_from_document(
        &document,
        snapshot.signature.verification_method.as_str(),
    )?
    .public_key;
    let unsigned = arkret_canonical::unsigned_value(&snapshot, &["signature"])?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &key,
    )
    .context("Snapshot must verify under the historical Station key")?;
    let mut tampered = snapshot.clone();
    tampered.signature.signature =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .map_err(anyhow::Error::msg)?;
    ensure!(
        arkret_signatures::detached_object::verify_detached_object_signature(
            &tampered.signature,
            &arkret_canonical::unsigned_value(&tampered, &["signature"])?,
            arkret_wire::DetachedSignatureContext::RealmSnapshot,
            &key,
        )
        .is_err(),
        "a tampered by-ref object must not verify"
    );
    ensure!(
        arkret_identity::authenticated_service_document_at(
            &resolution,
            &signer_id,
            snapshot.signature.created_at - jiff::SignedDuration::from_hours((3650) * 24),
        )
        .is_err(),
        "no Station key exists before the Station's inception"
    );

    let never_issued = arkret_wire::RealmSnapshotId::from_digest([0x5b; 32]);
    let unavailable = authority
        .exact_snapshot(&describe, &realm_id, &never_issued)
        .await
        .unwrap_err();
    ensure!(
        matches!(
            unavailable,
            garth::Error::ExactSnapshotRefused(garth::ExactSnapshotRefusal::Unavailable)
        ),
        "never-issued ref must be the registered unavailable refusal: {unavailable}"
    );
    let stranger = crate::harness::deployment::additional_controller(
        &deployment,
        "snapshot-dave",
        "ak:device:01904100-0000-7000-8000-0000000000a3",
    )
    .await?;
    let hidden = garth::AuthorityClient::new(stranger.sdk())
        .exact_snapshot(&describe, &realm_id, &snapshot.snapshot_id)
        .await
        .unwrap_err();
    ensure!(
        matches!(
            hidden,
            garth::Error::ExactSnapshotRefused(garth::ExactSnapshotRefusal::Unavailable)
        ),
        "an unissued reference must remain unavailable to another Account: {hidden}"
    );
    let mut unadvertised = describe.clone();
    unadvertised
        .supported_operation_bundles
        .retain(|bundle| bundle != "ak.operation_bundle.station.snapshot_exact_read.v1");
    let not_advertised = authority
        .exact_snapshot(&unadvertised, &realm_id, &snapshot.snapshot_id)
        .await
        .unwrap_err();
    ensure!(
        matches!(
            not_advertised,
            garth::Error::ExactSnapshotRefused(garth::ExactSnapshotRefusal::NotAdvertised)
        ),
        "without the advertised bundle the by-ref read must not be attempted"
    );
    Ok(())
}

/// One fresh Account subscribe with a Realm-detail filter; returns the whole
/// first frame after it passes the SDK's closed frame contract.
pub async fn account_detail_frame(
    client: &crate::harness::TestActorClient,
    filter: serde_json::Value,
) -> Result<arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame> {
    let filter = serde_json::from_value(filter)?;
    let frames =
        crate::scenarios::account_stream_api::frames(client, None, Some(filter), false).await?;
    frames.into_iter().find(|frame| frame.kind ==
        arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind::Delta
    ).context("account subscribe returned no delta")
}

pub fn realm_detail(
    frame: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame,
    realm_id: &str,
) -> Result<arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry> {
    ensure!(
        frame.kind
            == arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrameKind::Delta,
        "Realm detail must arrive in a delta frame: {:?}",
        frame.kind
    );
    frame
        .realms_page
        .as_ref()
        .and_then(|realms| realms.entries.get(realm_id))
        .cloned()
        .context("the requested Realm detail is absent")
}

pub fn window_positions(
    entry: &arkret_models_collaboration::sync_frames::account_subscribe::RealmSyncEntry,
) -> Vec<u64> {
    entry
        .committed_events
        .iter()
        .flatten()
        .map(|row| row.commit().stream_position)
        .collect()
}

/// Fresh Coland + real PostgreSQL: an Account frame filtered to one Realm with
/// a limited `max_window_event_count` names a committed-prefix basis only when `/head`
/// already issued the exact snapshot at the window's anchor; that
/// `snapshot_ref` reads back as an independent original signed for that stream. Without
/// a prior issuance the limited window is `preview_only` with no basis. The
/// retired `timeline_limit` member and an unprovable Sidecar selection are
/// refused rather than degraded.
pub async fn limited_account_window_names_issued_basis_or_is_preview_only() -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("account-window-basis").await?;
    let author = &deployment.controller;
    let bootstrap = author
        .create_realm_bootstrap_with(json!({
            "title": "Window basis",
            "summary": "Window basis",
            "public": false,
            "plaintext_visible_services": []
        }))
        .await?;
    let realm_id = bootstrap["realm_id"]
        .as_str()
        .context("realm_id")?
        .to_owned();
    let issued: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            author
                .post("/_arkret/self/realm-state-snapshots/head/resolve").json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id.as_str()}})),
            StatusCode::OK,
        )
        .await?,
    )
    .context("issued head must be a closed signed snapshot")?;
    let anchor = issued
        .visible_stream_heads
        .first()
        .cloned()
        .context("issued head names its stream head")?;
    ensure!(anchor.stream_position == 6, "bootstrap head is position 6");
    author.create_default_strand(&realm_id).await?;

    let frame = account_detail_frame(
        &author,
        json!({"realm_ids": [realm_id], "max_window_event_count": 2}),
    )
    .await?;
    let entry = realm_detail(&frame, &realm_id)?;
    let [window] = entry.streams.as_deref().context("stream windows")? else {
        anyhow::bail!("a single-member Realm has exactly its Realm stream window");
    };
    ensure!(
        window.limited && window.complete && window.max_window_event_count == 2,
        "the limited window must be complete at its own ceiling: {window:?}"
    );
    ensure!(window.next_position == 9, "window head is position 8");
    ensure!(
        window.preview_only.is_none(),
        "an exact reserved basis is not preview: {window:?}"
    );
    let basis = window
        .window_start_basis
        .as_ref()
        .context("an issued anchor snapshot yields a basis")?;
    ensure!(
        basis.anchor_position == anchor.stream_position
            && basis.anchor_commit_ref == anchor.commit_id
            && basis.snapshot_ref != issued.snapshot_id
            && basis.governance_generation == issued.governance_generation,
        "the basis must name the exact issued anchor snapshot: {basis:?}"
    );
    ensure!(
        window_positions(&entry) == vec![7, 8],
        "the window delivers the last two Commits"
    );
    let first = entry
        .committed_events
        .as_ref()
        .and_then(|rows| rows.first())
        .context("window rows")?;
    ensure!(
        first.commit().previous_commit_ref.as_ref() == Some(&anchor.commit_id),
        "the first window row continues the basis anchor"
    );
    ensure!(
        entry.window_snapshot_cursor.is_some(),
        "the frozen window names its identity"
    );
    let current = entry.current.as_ref().context("same-cut current")?;
    ensure!(
        current.realm_id.as_str() == realm_id
            && current.governance_generation == issued.governance_generation
            && current.stream_heads.len() == 1
            && current.stream_heads[0].stream_position == 8
            && current.stream_heads[0].commit_id == window.head_commit_ref,
        "current must be the window head cut: {current:?}"
    );
    // The basis reads back by reference as the exact issued signed object.
    // (This Station's signing seed is not the one `read_by_ref` pins, so the
    // exact-object comparison against the verified `/head` body stands in.)
    let by_ref: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            by_ref_request(&author, &basis.snapshot_ref, &realm_id),
            StatusCode::OK,
        )
        .await?,
    )
    .context("by-ref body must be a closed signed snapshot")?;
    by_ref.validate_purpose()?;
    ensure!(by_ref.purpose == arkret_wire::RealmSnapshotPurpose::StreamHistory);
    let signed = by_ref
        .history_basis
        .as_ref()
        .context("signed history coverage")?;
    ensure!(
        signed.anchor_commit_ref == basis.anchor_commit_ref
            && signed.anchor_position == basis.anchor_position
            && signed.stream_ref == anchor.stream_ref
    );
    ensure!(
        by_ref.current_state_entries == issued.current_state_entries
            && by_ref.visible_stream_heads == issued.visible_stream_heads
            && by_ref.retention_and_history_floor == issued.retention_and_history_floor,
        "independent original must preserve its exact old cut"
    );
    ensure!(
        by_ref.require_full_recovery().is_err(),
        "history must never replace current"
    );
    let reread: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            by_ref_request(&author, &basis.snapshot_ref, &realm_id),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure_same_object(&by_ref, &reread)?;
    // The window's current equals the signed current of a fresh head at 8.
    let at_head: arkret_wire::RealmStateSnapshot = checked_small_snapshot(
        expect_json(
            author
                .post("/_arkret/self/realm-state-snapshots/head/resolve").json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id.as_str()}})),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        at_head.current_state_entries == current.entries,
        "window current differs from the signed head current at the same cut"
    );

    // The whole readable history fits: not limited, no basis needed.
    let whole = realm_detail(
        &account_detail_frame(&author, json!({"realm_ids": [realm_id]})).await?,
        &realm_id,
    )?;
    let whole_window = &whole.streams.as_deref().context("window")?[0];
    ensure!(
        !whole_window.limited
            && whole_window.preview_only.is_none()
            && whole_window.window_start_basis.is_none()
            && window_positions(&whole) == (0..=8).collect::<Vec<_>>(),
        "default max_window_event_count 20 delivers the whole stream: {whole_window:?}"
    );

    // No snapshot was ever issued for this Realm: preview only.
    let unissued = author
        .create_realm_bootstrap_with(json!({
            "title": "Window preview",
            "summary": "Window preview",
            "public": false,
            "plaintext_visible_services": []
        }))
        .await?;
    let unissued_id = unissued["realm_id"]
        .as_str()
        .context("realm_id")?
        .to_owned();
    author.create_default_strand(&unissued_id).await?;
    let preview = realm_detail(
        &account_detail_frame(
            &author,
            json!({
                "realm_ids": [unissued_id],
                "stream_refs": [{"kind": "realm", "realm_id": unissued_id}],
                "max_window_event_count": 2
            }),
        )
        .await?,
        &unissued_id,
    )?;
    let preview_window = &preview.streams.as_deref().context("window")?[0];
    ensure!(
        preview_window.limited
            && preview_window.preview_only == Some(true)
            && preview_window.window_start_basis.is_none()
            && window_positions(&preview) == vec![7, 8],
        "a limited window without an issued anchor is preview only: {preview_window:?}"
    );

    // Private stream selection is independent of the project Realm filter.
    // An unknown or hidden stream must expose no data or position.
    let sidecar = arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [0x5c; 32],
    ));
    let refused = account_detail_frame(
        author,
        json!({
            "stream_refs": [{"kind": "realm", "realm_id": sidecar}]
        }),
    )
    .await?;
    ensure!(
        refused.realms_page.as_ref().is_none_or(|realms| {
            realms.entries.values().all(|entry| {
                entry.streams.as_ref().is_none_or(Vec::is_empty)
                    && entry.committed_events.as_ref().is_none_or(Vec::is_empty)
                    && entry.current.is_none()
            })
        }),
        "an unknown or hidden private stream must not disclose Realm data or advance a window"
    );

    // The retired filter member has no alias.
    let retired = json!({"filter":{"realm_ids": [realm_id], "timeline_limit": 2}});
    expect_status(
        author
            .post("/_arkret/self/account/subscribe")
            .json(&retired),
        StatusCode::BAD_REQUEST,
    )
    .await?;
    Ok(())
}

/// Request a signed snapshot by its exact identity within the selected Realm.
pub fn by_ref_request(
    client: &crate::harness::TestActorClient,
    snapshot_id: &arkret_wire::RealmSnapshotId,
    _realm_id: &str,
) -> reqwest::RequestBuilder {
    client.get(&format!(
        "/_arkret/self/realm-state-snapshots/{}",
        snapshot_id.as_str()
    ))
}

pub async fn read_by_ref(
    client: &crate::harness::TestActorClient,
    snapshot_id: &arkret_wire::RealmSnapshotId,
    realm_id: &str,
) -> Result<arkret_wire::RealmStateSnapshot> {
    let body = expect_json(
        by_ref_request(client, snapshot_id, realm_id),
        StatusCode::OK,
    )
    .await?;
    let snapshot: arkret_wire::RealmStateSnapshot =
        checked_small_snapshot(body).context("by-ref body must be a closed signed snapshot")?;
    ensure!(
        &snapshot.snapshot_id == snapshot_id && snapshot.realm_id.as_str() == realm_id,
        "by-ref response IDs differ from the request"
    );
    verify_live_station_snapshot(client, &snapshot).await?;
    Ok(snapshot)
}

pub fn ensure_same_object(
    issued: &arkret_wire::RealmStateSnapshot,
    read: &arkret_wire::RealmStateSnapshot,
) -> Result<()> {
    ensure!(
        arkret_canonical::canonical_json_bytes(issued)?
            == arkret_canonical::canonical_json_bytes(read)?,
        "by-ref must return the exact issued signed object"
    );
    Ok(())
}

pub async fn verify_live_station_snapshot(
    client: &TestActorClient,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> Result<()> {
    let describe = client
        .sdk()
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    crate::scenarios::strand_watch_live::verify_governing_snapshot(
        client,
        &describe.service_id,
        snapshot,
    )
    .await?;
    let mut identity = serde_json::to_value(snapshot)?;
    let object = identity
        .as_object_mut()
        .context("Snapshot identity object")?;
    object.remove("signature");
    object.remove("snapshot_id");
    let derived = arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
        &arkret_canonical::canonical_json_bytes(&identity)?,
    ));
    ensure!(
        snapshot.snapshot_id == derived,
        "Snapshot ID does not address its canonical identity body"
    );
    Ok(())
}
