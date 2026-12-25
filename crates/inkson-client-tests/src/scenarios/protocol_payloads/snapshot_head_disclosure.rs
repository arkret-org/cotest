use anyhow::{Context, Result, ensure};
use cotest::scenarios::protocol_payloads::snapshot_head_disclosure::*;
use reqwest::StatusCode;
use serde_json::json;

use crate::conformance::account_blocklist_projection::native_account_session;

fn ensure_paired_calendar_source(entries: &[arkret_wire::CurrentState]) -> Result<()> {
    use arkret_wire::{CurrentSelector, CurrentState};
    let strands = entries
        .iter()
        .filter_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                revision,
                ..
            } => Some((strand_id, revision)),
            _ => None,
        })
        .collect::<Vec<_>>();
    let sources = entries
        .iter()
        .filter_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::CalendarScheduleSource { strand_id },
                revision,
                value,
            } => Some((strand_id, revision, value)),
            _ => None,
        })
        .collect::<Vec<_>>();
    ensure!(
        strands.len() == 1 && sources.len() == 1,
        "the founder Strand must have exactly one paired calendar source"
    );
    let (strand, revision) = strands[0];
    let (source_strand, source_revision, value) = sources[0];
    ensure!(
        source_strand == strand && source_revision == revision,
        "calendar source differs from its paired Strand cut"
    );
    let source: arkret_wire::CalendarScheduleSourceValue = serde_json::from_value(value.clone())?;
    let stream = arkret_wire::StreamRef::from_scope(&source.effective_scope, None)?;
    source.validate_for_current(stream.require_realm_id()?, &stream, revision)?;
    ensure!(
        source.source.is_none() && source.metadata_context.is_none(),
        "discussion Strand calendar source must retain its empty schedule intent"
    );
    Ok(())
}

/// A history window names an independently signed, Account-bound original,
/// not the full-recovery object used as its same-cut issuance input.
async fn ensure_issued_cut_and_current_head(
    author: &crate::harness::TestActorClient,
    issued: &arkret_wire::RealmStateSnapshot,
    window: &arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
) -> Result<()> {
    issued.validate_coverage()?;
    let head = issued
        .visible_stream_heads
        .iter()
        .find(|h| h.stream_ref == window.stream_ref)
        .context("issued stream")?;
    ensure!(head.stream_position < window.next_position);
    let original = author
        .sdk()
        .realm_state_snapshot_by_ref(&window.stream_ref, &issued.snapshot_id)
        .await?;
    original.validate_coverage()?;
    cotest::scenarios::protocol_payloads::snapshot_head_disclosure::ensure_same_object(
        issued, &original,
    )?;
    let current = author
        .sdk()
        .realm_state_snapshot_head(&window.stream_ref)
        .await?;
    ensure!(
        current
            .visible_stream_heads
            .iter()
            .any(|head| head.stream_ref == window.stream_ref
                && head.commit_id == window.head_commit_ref
                && head.stream_position.checked_add(1) == Some(window.next_position))
    );
    Ok(())
}

async fn account_detail_frames(
    client: &crate::harness::TestActorClient,
    filter: &serde_json::Value,
    after: Option<&str>,
) -> Result<Vec<arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame>>
{
    let filter = String::from_utf8(arkret_canonical::canonical_json_bytes(filter)?)?;
    let mut query = vec![("filter", filter.as_str())];
    if let Some(after) = after {
        query.push(("after", after));
    }
    let response = client
        .get("/_arkret/self/account/subscribe")
        .query(&query)
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    ensure!(
        status == StatusCode::OK,
        "account subscribe {status}: {body}"
    );
    body.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let frame: arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame =
                serde_json::from_str(line).with_context(|| format!("closed Account frame: {line}"))?;
            frame
                .validate()
                .map_err(|error| anyhow::anyhow!("Account frame contract: {error}: {line}"))?;
            Ok(frame)
        })
        .collect()
}

pub async fn limited_account_window_backfills_without_failing_its_sibling_realm() -> Result<()> {
    let SnapshotAuthor {
        _coauth,
        server: _server,
        author,
    } = snapshot_author("account-window-limited-backfill", "window-frank").await?;
    let native = native_account_session(&author).await?;
    let bootstrap = |title: &str| {
        json!({
            "title": title,
            "summary": title,
            "public": false,
            "plaintext_visible_services": []
        })
    };
    let limited_id = author
        .create_realm_bootstrap_with(bootstrap("Limited backfill"))
        .await?["realm_id"]
        .as_str()
        .context("limited realm_id")?
        .to_owned();
    author.create_default_strand(&limited_id).await?;
    let sibling_id = author
        .create_realm_bootstrap_with(bootstrap("Verified sibling"))
        .await?["realm_id"]
        .as_str()
        .context("sibling realm_id")?
        .to_owned();

    // Coland answers one Realm detail per subscribe turn; continue on the
    // returned cursor until both details arrived, as one projected batch.
    let filter = json!({"realm_ids": [limited_id, sibling_id], "max_window_event_count": 4});
    let mut batch = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..4 {
        for frame in account_detail_frames(&author, &filter, after.as_deref()).await? {
            after = frame.cursor.clone().or(after);
            batch.push(frame);
        }
        let seen = |realm: &str| {
            batch.iter().any(|frame| {
                frame
                    .realms_page
                    .as_ref()
                    .is_some_and(|realms| realms.entries.contains_key(realm))
            })
        };
        if seen(&limited_id) && seen(&sibling_id) {
            break;
        }
    }
    let frame_of = |realm: &str| {
        batch
            .iter()
            .find(|frame| {
                frame
                    .realms_page
                    .as_ref()
                    .is_some_and(|realms| realms.entries.contains_key(realm))
            })
            .with_context(|| format!("the Account batch carries the {realm} detail"))
    };
    let limited_frame = frame_of(&limited_id)?;
    let sibling_frame = frame_of(&sibling_id)?;
    let limited = realm_detail(limited_frame, &limited_id)?;
    let limited_window = &limited
        .streams
        .as_deref()
        .with_context(|| format!("limited window: {limited:?}"))?[0];
    ensure!(
        limited_window.limited
            && limited_window.complete
            && window_positions(&limited) == (2..=5).collect::<Vec<_>>()
            && limited.current.is_some(),
        "the limited stream retains its own current and exact tail: {limited_window:?}"
    );
    let sibling = realm_detail(sibling_frame, &sibling_id)?;
    let sibling_window = &sibling
        .streams
        .as_deref()
        .with_context(|| format!("sibling window: {sibling:?}"))?[0];
    ensure!(
        !sibling_window.limited && window_positions(&sibling) == (0..=3).collect::<Vec<_>>(),
        "the four-Commit sibling fits its window: {sibling_window:?}"
    );

    let http = native.client();
    // Inkson verifies every frame of the batch before projecting any; a
    // limited frame must not reject the batch.
    let mut verified = Vec::new();
    for frame in &batch {
        verified.push(
            inkson::realm_events_engine::verify_account_frame_commits(&http, frame)
                .await
                .context("a limited window must not fail the Account batch")?,
        );
    }
    let proof_of = |target: &arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeFrame| {
        batch
            .iter()
            .position(|frame| std::ptr::eq(frame, target))
            .map(|index| &verified[index])
            .context("verified frame")
    };
    let sibling_proof = proof_of(sibling_frame)?;
    let verified = proof_of(limited_frame)?;
    let limited_stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::new(limited_id.clone())?,
    };
    let sibling_stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::new(sibling_id.clone())?,
    };
    ensure!(
        verified.isolated_streams().is_empty(),
        "the creator's genesis replay settles the limited stream as exact"
    );
    let positions = |stream: &arkret_wire::StreamRef| -> Result<Vec<u64>> {
        Ok(inkson::conformance::own_station_account_pages(verified)?
            .iter()
            .chain(inkson::conformance::own_station_account_pages(
                sibling_proof,
            )?)
            .map(|page| page.rows())
            .collect::<garth::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .filter(|row| &row.commit().stream_ref == stream)
            .map(|row| row.commit().stream_position)
            .collect::<Vec<_>>())
    };
    ensure!(
        positions(&limited_stream)? == (0..=5).collect::<Vec<_>>()
            && positions(&sibling_stream)? == (0..=3).collect::<Vec<_>>(),
        "both streams are verified from genesis through their window heads"
    );
    ensure!(
        sibling_proof.isolated_streams().is_empty(),
        "the full-history sibling has no limited stream"
    );
    ensure!(
        realm_detail(&verified.product_frame(limited_frame), &limited_id)?.current
            == limited.current
            && realm_detail(&sibling_proof.product_frame(sibling_frame), &sibling_id)?.current
                == sibling.current,
        "a backfilled limited stream keeps its same-cut current"
    );

    let mut forged = limited_frame.clone();
    let rows = forged
        .realms_page
        .as_mut()
        .and_then(|realms| realms.entries.get_mut(&limited_id))
        .and_then(|entry| entry.committed_events.as_mut())
        .context("limited rows")?;
    let arkret_wire::CommittedEventView::Full(row) = &mut rows[0] else {
        anyhow::bail!("the creator reads full limited rows");
    };
    row.commit.commit_id = arkret_wire::StreamCommitId::from_digest([0x5d; 32]);
    let isolated =
        inkson::realm_events_engine::verify_account_frame_commits(&http, &forged).await?;
    ensure!(
        isolated.isolated_streams() == std::collections::BTreeSet::from([limited_stream.clone()]),
        "a forged limited row must isolate only its own stream"
    );
    let product = isolated.product_frame(&forged);
    let held = realm_detail(&product, &limited_id)?;
    ensure!(
        held.current.is_none()
            && held
                .committed_events
                .iter()
                .flatten()
                .all(|row| row.commit().stream_ref != limited_stream),
        "a forged row escaped into the limited stream product"
    );
    if std::ptr::eq(limited_frame, sibling_frame) {
        ensure!(
            realm_detail(&product, &sibling_id)?.current == sibling.current,
            "a limited stream fault suppressed an independent current"
        );
    }
    Ok(())
}

pub async fn limited_window_strand_tail_verifies_with_same_cut_current_through_inkson() -> Result<()>
{
    let SnapshotAuthor {
        _coauth,
        server: _server,
        author,
    } = snapshot_author("account-window-strand-tail", "window-grace").await?;
    let native = native_account_session(&author).await?;
    let bootstrap = author
        .create_realm_bootstrap_with(json!({
            "title": "Strand tail",
            "summary": "Strand tail",
            "public": false,
            "plaintext_visible_services": []
        }))
        .await?;
    let realm_id = bootstrap["realm_id"]
        .as_str()
        .context("realm_id")?
        .to_owned();
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::new(realm_id.clone())?,
    };
    let issued = author
        .sdk()
        .realm_state_snapshot_head(&stream)
        .await
        .context("issued head must be a closed signed snapshot")?;
    ensure!(
        issued.visible_stream_heads.len() == 1
            && issued.visible_stream_heads[0].stream_position == 3,
        "bootstrap head is position 3"
    );
    let strand_id = author.create_default_strand(&realm_id).await?;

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
        window_positions(&entry).len() == 2
            && window_positions(&entry)
                .last()
                .and_then(|pos| pos.checked_add(1))
                == Some(window.next_position),
        "expected two contiguous tail commits: {window:?}"
    );
    ensure_issued_cut_and_current_head(&author, &issued, window).await?;
    let current = entry.current.as_ref().context("same-cut current")?;

    let http = native.client();
    let verified = inkson::realm_events_engine::verify_account_frame_commits(&http, &frame)
        .await
        .context("a StrandCreate/default-Strand tail must verify, not fail the frame")?;
    ensure!(
        verified.isolated_streams().is_empty(),
        "the snapshot window settles as exact"
    );
    ensure!(
        inkson::conformance::own_station_account_pages(&verified)?
            .iter()
            .map(|page| page.rows())
            .collect::<garth::Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .filter(|row| row.commit().stream_ref == stream)
            .map(|row| row.commit().stream_position)
            .collect::<Vec<_>>()
            == (0..=5).collect::<Vec<_>>(),
        "the complete verified history includes the two Commits following the issued head"
    );
    let product_frame = verified.product_frame(&frame);
    let product_entry = realm_detail(&product_frame, &realm_id)?;
    let folded = product_entry
        .current
        .as_ref()
        .context("the verified floor and tail admit an exact current")?
        .entries
        .as_slice();
    ensure!(
        folded.len() == 7 && folded == current.entries.as_slice(),
        "the installed current must be the Station's same-cut current: {folded:?}"
    );
    ensure_paired_calendar_source(folded)?;
    let strand = arkret_wire::StrandId::new(strand_id)?;
    ensure!(
        folded.iter().any(|row| matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::RealmSettings,
                value,
                ..
            } if value["default_strand_id"]==json!(strand)
        )) && folded.iter().any(|row| matches!(
            row,
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Strand { strand_id },
                ..
            } if strand_id == &strand
        )),
        "the fold must carry the new Strand and the default pointer"
    );
    let at_head = author.sdk().realm_state_snapshot_head(&stream).await?;
    ensure!(
        at_head.current_state_entries.len() == folded.len()
            && folded
                .iter()
                .all(|row| at_head.current_state_entries.contains(row)),
        "the fold must equal the signed head current at the window head"
    );
    ensure!(
        realm_detail(&verified.product_frame(&frame), &realm_id)?.current == entry.current,
        "the exact window keeps its same-cut current"
    );

    // The client does not fold typed current (client-sync §5.1); it binds the
    // Station's current to the verified cut. A row sourced from a stream the
    // frame never settled fails the whole frame closed.
    let mut forged = frame.clone();
    let forged_entries = &mut forged
        .realms_page
        .as_mut()
        .and_then(|realms| realms.entries.get_mut(&realm_id))
        .and_then(|entry| entry.current.as_mut())
        .context("forged current")?
        .entries;
    if let Some(arkret_wire::CurrentState::Value { revision, .. }) = forged_entries.first_mut() {
        revision.stream_position += 1;
    }
    let Err(error) =
        inkson::realm_events_engine::verify_account_frame_commits(&http, &forged).await
    else {
        anyhow::bail!("a current row outside the verified cut must fail closed");
    };
    ensure!(
        error
            .to_string()
            .contains("Account current row differs from its exact own Station snapshot"),
        "forged current failed for another reason: {error}"
    );
    Ok(())
}

pub async fn message_tail_window_beyond_twenty_commits_verifies_through_inkson() -> Result<()> {
    let SnapshotAuthor {
        _coauth,
        server,
        author,
    } = snapshot_author("account-window-message-tail", "window-heidi").await?;
    let native = native_account_session(&author).await?;
    // Plaintext messages require this Station in settings.plaintext_visible_services.
    // the helper also creates the default Strand (positions 4 and 5).
    let created = author
        .create_realm_with(json!({
            "title": "Message tail",
            "summary": "Message tail",
            "public": false,
            "plaintext_visible_services": [server.service_id()]
        }))
        .await?;
    let realm_id = created["realm_id"].as_str().context("realm_id")?.to_owned();
    let strand_id = author.default_strand_id(&realm_id)?;
    let anchor: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
        serde_json::from_value(author.send_message(&realm_id, &strand_id, "anchor").await?)?;
    anchor.validate()?;
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody::Ordinary(
        arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: anchor_commit,
            ..
        },
    ) = anchor
    else {
        anyhow::bail!("the anchor message must be an accepted ordinary Event");
    };
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::new(realm_id.clone())?,
    };
    let issued = author
        .sdk()
        .realm_state_snapshot_head(&stream)
        .await
        .context("issued head must be a closed signed snapshot")?;
    ensure!(
        issued.visible_stream_heads[0].stream_position == 6
            && issued.visible_stream_heads[0].stream_position == anchor_commit.stream_position
            && issued.visible_stream_heads[0].commit_id == anchor_commit.commit_id
            && issued.current_state_entries.len() == 8,
        "the anchor snapshot is the message cut at position 6: {issued:?}"
    );
    ensure_paired_calendar_source(&issued.current_state_entries)?;
    for index in 0..20 {
        author
            .send_message(&realm_id, &strand_id, &format!("tail {index}"))
            .await?;
    }

    let frame = account_detail_frame(&author, json!({"realm_ids": [realm_id]})).await?;
    let entry = realm_detail(&frame, &realm_id)?;
    let [window] = entry.streams.as_deref().context("stream windows")? else {
        anyhow::bail!("a founder Realm has exactly its Realm stream window");
    };
    ensure!(
        window.limited
            && window.complete
            && window_positions(&entry)
                == (window.next_position - 20..window.next_position).collect::<Vec<_>>(),
        "the default window must carry the twenty-message tail: {window:?}"
    );
    ensure_issued_cut_and_current_head(&author, &issued, window).await?;
    let current = entry.current.as_ref().context("same-cut current")?;
    ensure!(
        current.entries.len() == 28
            && current
                .entries
                .iter()
                .filter(|row| matches!(
                    row,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::MessageRevision { .. },
                        ..
                    }
                ))
                .count()
                == 21,
        "the same-cut current carries every message revision: {current:?}"
    );
    ensure_paired_calendar_source(&current.entries)?;

    let http = native.client();
    let verified = inkson::realm_events_engine::verify_account_frame_commits(&http, &frame)
        .await
        .context("a message tail on a message-bearing floor must verify")?;
    ensure!(
        verified.isolated_streams().is_empty(),
        "the anchored window settles as exact"
    );
    let product_frame = verified.product_frame(&frame);
    ensure!(
        realm_detail(&product_frame, &realm_id)?.current == entry.current,
        "the verified window keeps the Station's same-cut current"
    );
    let at_head = author.sdk().realm_state_snapshot_head(&stream).await?;
    ensure!(
        at_head.visible_stream_heads[0].stream_position == 26
            && at_head.current_state_entries == current.entries,
        "the signed head at the window head equals the same-cut current"
    );

    // Live delta: two more messages continue the delivered window. The next
    // frame on the same cursor carries exactly those two Commits on an exact
    // snapshot at the delivered head 26, and still verifies through Inkson.
    let delivered_head = window.head_commit_ref.clone();
    for index in 0..2 {
        author
            .send_message(&realm_id, &strand_id, &format!("live {index}"))
            .await?;
    }
    let cursor = frame
        .cursor
        .clone()
        .context("the window frame names its cursor")?;
    let delta_frame = account_detail_frames(
        &author,
        &json!({"realm_ids": [realm_id]}),
        Some(cursor.as_str()),
    )
    .await?
    .into_iter()
    .find(|frame| {
        frame
            .realms_page
            .as_ref()
            .is_some_and(|realms| realms.entries.contains_key(&realm_id))
    })
    .context("the continued subscribe delivers the Realm delta")?;
    let delta = realm_detail(&delta_frame, &realm_id)?;
    let [delta_window] = delta.streams.as_deref().context("delta stream windows")? else {
        anyhow::bail!("a founder Realm delta has exactly its Realm stream window");
    };
    ensure!(
        delta
            .committed_events
            .as_ref()
            .and_then(|rows| rows.first())
            .is_some_and(|row| row.commit().previous_commit_ref.as_ref() == Some(&delivered_head))
            && window_positions(&delta)
                == (window.next_position..window.next_position + 2).collect::<Vec<_>>(),
        "the live delta must continue after the delivered head: {delta_window:?}"
    );
    let verified_delta =
        inkson::realm_events_engine::verify_account_frame_commits(&http, &delta_frame)
            .await
            .context("a live delta on the auto-issued head snapshot must verify")?;
    ensure!(
        verified_delta.isolated_streams().is_empty(),
        "the live delta settles as exact"
    );
    Ok(())
}

pub async fn restricted_join_policy_floor_verifies_through_inkson() -> Result<()> {
    let SnapshotAuthor {
        _coauth,
        server,
        author,
    } = snapshot_author("snapshot-join-policy", "join-policy-ivy").await?;
    let native = native_account_session(&author).await?;
    let issuer = server.service_id().to_string();
    let bootstrap = author
        .create_realm_bootstrap_with(json!({
            "title": "Restricted floor",
            "join_rule": "restricted",
            "plaintext_visible_services": [],
            "join_policy": {
                "gates": [{
                    "gate_key": "employee",
                    "kind": "claim_required",
                    "required_claims": ["employee"],
                    "trusted_issuer_ids": [issuer]
                }],
                "combinator": "all"
            }
        }))
        .await?;
    let realm_id = bootstrap["realm_id"]
        .as_str()
        .context("realm_id")?
        .to_owned();
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: arkret_wire::RealmId::new(realm_id.clone())?,
    };
    let issued = author
        .sdk()
        .realm_state_snapshot_head(&stream)
        .await
        .context("a restricted founder cut must be a signed snapshot")?;
    ensure!(
        issued.visible_stream_heads[0].stream_position == 3
            && issued.current_state_entries.iter().any(|row| matches!(
                row,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmSettings,
                    value,
                    ..
                } if value["policy_components"].get("join_policy").is_some() && value["join_rule"]=="restricted"
            )),
        "the signed cut must carry the join policy and restricted rule: {issued:?}"
    );
    author.create_default_strand(&realm_id).await?;
    let frame = account_detail_frame(
        &author,
        json!({"realm_ids": [realm_id], "max_window_event_count": 2}),
    )
    .await?;
    let entry = realm_detail(&frame, &realm_id)?;
    let [window] = entry.streams.as_deref().context("stream windows")? else {
        anyhow::bail!("a founder Realm has exactly its Realm stream window");
    };
    ensure!(
        window_positions(&entry)
            == (window.next_position - 2..window.next_position).collect::<Vec<_>>(),
        "restricted member receives exactly the allowed tail: {window:?}"
    );
    ensure_issued_cut_and_current_head(&author, &issued, window).await?;
    let verified =
        inkson::realm_events_engine::verify_account_frame_commits(&native.client(), &frame)
            .await
            .context("a signed join policy floor must verify")?;
    ensure!(
        verified.isolated_streams().is_empty(),
        "the restricted floor window settles as exact"
    );
    Ok(())
}
