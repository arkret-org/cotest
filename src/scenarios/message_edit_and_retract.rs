//! S5 — a Message author edits and then retracts a plaintext Message through
//! the single Event/StreamCommit carrier (`zh/models/strand-and-message.md`
//! §9.5, `zh/sync/current-state.md` `message_revision` / `object_redaction`).
//!
//! The scenario proves, against a live Coland:
//!
//! 1. Bob joins Alice's Realm by accepting her directed Invite;
//! 2. Alice's `ak.message.revise` of her Message is accepted with a StreamCommit on the Realm
//!    stream, and an exact replay is the stored `duplicate` outcome naming the same Commit;
//! 3. the same edit from Bob, a joined member holding no edit action, and from an account outside
//!    the Realm is `capability_denied` and appends no StreamCommit;
//! 4. Bob's own scan discloses the create and the revise in full, so the latest version he reads is
//!    the revise body;
//! 5. `ak.message.redact` is accepted, after which Bob's scan keeps the create and revise Commit
//!    slots as withheld branches while the redaction itself stays disclosed;
//! 6. a revise of the retracted Message is refused and appends no StreamCommit.

use anyhow::{Context, Result, anyhow, ensure};
use arkret_models_kernel::governance::membership_invite::{
    InviteAcceptPayload, InviteExpectedState,
};
use arkret_wire::InviteId;
use jiff::SignedDuration as ChronoDuration;
use reqwest::StatusCode;
use serde_json::Value;

use crate::harness::{
    CanonicalJsonBody, TestActorClient, expect_json, invite_create_payload, message_redact_payload,
    message_revise_text_payload, submitted_event_id,
};
use crate::scenarios::invite_create_and_dispatch::InviteStation;

/// The committed Realm stream as `(event_ref, disclosed?)` per Commit, plus
/// the disclosed Event of every fully disclosed row.
async fn committed_stream(
    client: &TestActorClient,
    realm_id: &str,
) -> Result<Vec<(String, Option<Value>)>> {
    let scanned = client.stream_committed_tail(realm_id).await?;
    scanned["committed_events"]
        .as_array()
        .ok_or_else(|| anyhow!("committed stream scan missing events: {scanned}"))?
        .iter()
        .map(|item| {
            let event_ref = item["commit"]["event_id"]
                .as_str()
                .ok_or_else(|| anyhow!("committed row has no event_ref: {item}"))?
                .to_owned();
            let disclosed = match item.get("event") {
                Some(event) => Some(event.clone()),
                None => {
                    ensure!(
                        item["event_disclosure"]["status"] == "withheld",
                        "a row without its Event must be the withheld branch: {item}"
                    );
                    None
                }
            };
            Ok((event_ref, disclosed))
        })
        .collect()
}

async fn submit(actor: &TestActorClient, event: arkret_wire::Event) -> Result<(StatusCode, Value)> {
    let response = actor
        .post("/_arkret/self/events")
        .canonical_json(&crate::publication::initial_submission(event, "")?)?
        .send()
        .await?;
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// The registered problem code of a refusal: the final segment of its
/// problem `type` URI.
fn problem_code(body: &Value) -> &str {
    body["type"]
        .as_str()
        .and_then(|kind| kind.rsplit('/').next())
        .unwrap_or("<no problem type>")
}

fn row<'a>(stream: &'a [(String, Option<Value>)], event_id: &str) -> Result<&'a Option<Value>> {
    stream
        .iter()
        .find(|(event_ref, _)| event_ref == event_id)
        .map(|(_, disclosed)| disclosed)
        .ok_or_else(|| anyhow!("the committed stream has no Commit for {event_id}"))
}

pub async fn message_edit_and_retract_run() -> Result<()> {
    let station = InviteStation::spawn("message-edit-and-retract").await?;
    let author = station
        .grant_bearing_client(
            "alice-message-edit-retract",
            "ak:device:01904100-0000-7000-8000-0000000000c5",
        )
        .await
        .context("bootstrap the author client")?;
    let member = station
        .grant_bearing_client(
            "bob-message-edit-retract",
            "ak:device:01904100-0000-7000-8000-0000000000e5",
        )
        .await
        .context("bootstrap the member client")?;
    let outsider = station
        .grant_bearing_client(
            "mallory-message-edit-retract",
            "ak:device:01904100-0000-7000-8000-0000000000d5",
        )
        .await
        .context("bootstrap the outsider client")?;
    let realm_id = author
        .create_realm("Message Edit And Retract")
        .await
        .context("create the Realm")?;
    let strand_id = author.default_strand_id(&realm_id)?;

    // (1) Bob joins by accepting Alice's directed Invite.
    let invited = author
        .submit_event(
            &realm_id,
            "ak.invite.create",
            invite_create_payload(
                &member.actor,
                member.service_id(),
                format!("sha256:{}", "e".repeat(64)),
                arkret_canonical::Timestamp::now() + ChronoDuration::from_hours(24 * 7),
            )?,
        )
        .await
        .context("invite Bob")?;
    member
        .submit_event(
            &realm_id,
            "ak.invite.accept",
            serde_json::to_value(InviteAcceptPayload::directed(
                InviteId::from_event_id(&submitted_event_id(&invited)?),
                InviteExpectedState::Pending,
            ))?,
        )
        .await
        .context("Bob accepts and joins")?;

    let sent = author
        .send_message(&realm_id, &strand_id, "first draft")
        .await
        .context("send the Message")?;
    let message_event_id = submitted_event_id(&sent)?;
    let original_full = serde_json::from_value::<arkret_wire::CommittedEventFullView>(
        author.get_committed_event(&message_event_id).await?,
    )?;
    let original_commit_id = original_full.commit.commit_id;
    let original = original_full.event;

    // (2) the author's edit is committed on the Realm stream.
    let revise = author
        .author_event(
            &realm_id,
            "ak.message.revise",
            message_revise_text_payload(&original, original_commit_id.clone(), "final text")?,
        )
        .await?;
    let (status, revised) = submit(&author, revise.clone()).await?;
    ensure!(
        status == StatusCode::OK && revised["status"] == "committed",
        "the author's revise must be committed: {status} {revised}"
    );
    let revised_commit_id: arkret_wire::StreamCommitId =
        serde_json::from_value(revised["commit"]["commit_id"].clone())?;
    let (status, replayed) = submit(&author, revise.clone()).await?;
    ensure!(
        status == StatusCode::OK
            && replayed["status"] == "duplicate"
            && replayed["commit"] == revised["commit"],
        "an exact revise replay must return the stored Commit: {status} {replayed}"
    );
    let stale_revise = author
        .author_event(
            &realm_id,
            "ak.message.revise",
            message_revise_text_payload(&original, original_commit_id.clone(), "stale text")?,
        )
        .await?;
    let (stale_status, stale_refused) = submit(&author, stale_revise).await?;
    ensure!(
        stale_status == StatusCode::CONFLICT
            && problem_code(&stale_refused) == "failed_precondition"
            && stale_refused["reason_code"] == "commit_revision_mismatch"
            && stale_refused["recovery_class"] == "resync_state_and_rebase",
        "stale expected_commit_id revision mismatch: {stale_status} {stale_refused}"
    );

    // (3) neither a member without an edit action nor an outsider may edit it.
    let before = committed_stream(&author, &realm_id).await?;
    for (label, editor) in [("member", &member), ("outsider", &outsider)] {
        let foreign = editor
            .author_event(
                &realm_id,
                "ak.message.revise",
                message_revise_text_payload(&original, revised_commit_id.clone(), "not yours")?,
            )
            .await?;
        let (status, refused) = submit(editor, foreign).await?;
        ensure!(
            status == StatusCode::FORBIDDEN && problem_code(&refused) == "capability_denied",
            "a {label} revise must be capability_denied: {status} {refused}"
        );
        ensure!(
            committed_stream(&author, &realm_id).await? == before,
            "a refused {label} revise must append no StreamCommit"
        );
    }

    // (4) Bob reads the revise body as the latest version.
    let member_view = committed_stream(&member, &realm_id).await?;
    let revise_row = row(&member_view, revise.event_id.as_str())?
        .as_ref()
        .context("the revise must be disclosed to Bob before retraction")?;
    ensure!(
        revise_row["payload"]["content"]["body"] == "final text",
        "the disclosed latest version must be the revise body: {revise_row}"
    );
    ensure!(
        row(&member_view, message_event_id.as_str())?.is_some(),
        "the original create must be disclosed to Bob before retraction"
    );

    // (5) retraction withholds every version from Bob and keeps its own Commit.
    let mut retraction = message_redact_payload(message_event_id.as_str(), Some("retracted"))?;
    let target = retraction["message_id"].clone();
    let request = serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id},"selector":{"kind":"object_redaction","target_ref":target}});
    let exact = || {
        member
            .post("/_arkret/self/current-state/exact")
            .json(&request)
    };
    expect_json(exact(), StatusCode::NOT_FOUND).await?;
    retraction["preserve"] = serde_json::json!(["created_at", "created_by"]);
    let redacted = expect_json(
        author.post("/_arkret/self/events").canonical_json(
            &crate::publication::initial_submission(
                author
                    .author_event(&realm_id, "ak.message.redact", retraction.clone())
                    .await?,
                "",
            )?,
        )?,
        StatusCode::OK,
    )
    .await
    .context("retract the Message")?;
    let redact_event_id = submitted_event_id(&redacted)?;
    let after = committed_stream(&member, &realm_id).await?;
    ensure!(
        after.len() == member_view.len() + 1,
        "the retraction appends exactly one Commit"
    );
    ensure!(
        row(&after, message_event_id.as_str())?.is_none()
            && row(&after, revise.event_id.as_str())?.is_none(),
        "the retracted create and revise must keep only withheld Commit slots"
    );
    ensure!(
        row(&after, redact_event_id.as_str())?.is_some(),
        "the redaction itself stays disclosed"
    );

    let first = expect_json(exact(), StatusCode::OK).await?;
    let initial = &first["current_state"]["value"]["redacted_message"];
    ensure!(
        initial["created_by"] == serde_json::json!(original.actor_id)
            && initial.get("content").is_none()
    );
    retraction["preserve"] = serde_json::json!(["created_at"]);
    author
        .submit_event(&realm_id, "ak.message.redact", retraction)
        .await?;
    let after = committed_stream(&member, &realm_id).await?;
    let tightened = expect_json(exact(), StatusCode::OK).await?;
    let current = &tightened["current_state"];
    let stub = &current["value"]["redacted_message"];
    ensure!(
        stub.get("created_by").is_none()
            && stub["created_at"].is_string()
            && stub["strand_id"] == serde_json::json!(strand_id)
            && stub["redaction_event_id"] == redact_event_id.as_str()
            && stub["state_changed_at"] == initial["state_changed_at"]
    );
    let assertions = current["value"]["assertions"]
        .as_array()
        .context("missing redaction assertions")?;
    ensure!(assertions.len() == 2);
    for assertion in assertions {
        let id = assertion["tag_id"]
            .as_str()
            .and_then(|t| t.strip_suffix(":0"))
            .context("bad redaction dot")?;
        let event = row(&after, id)?
            .as_ref()
            .context("scan withheld redaction")?;
        ensure!(event["payload"] == assertion["value"]);
    }
    let snapshot = super::strand_watch_live::signed_snapshot(
        &member,
        &arkret_wire::RealmId::new(realm_id.as_str())?,
    )
    .await?;
    ensure!(
        snapshot
            .current_state_entries
            .iter()
            .any(|row| serde_json::to_value(row).ok().as_ref() == Some(current)),
        "snapshot and scan baseline diverge"
    );
    expect_json(
        outsider
            .post("/_arkret/self/current-state/exact")
            .json(&request),
        StatusCode::NOT_FOUND,
    )
    .await?;

    // (6) a retracted Message cannot be edited again.
    let redacted_commit_id: arkret_wire::StreamCommitId =
        serde_json::from_value(current["revision"]["commit_id"].clone())?;
    let too_late = author
        .author_event(
            &realm_id,
            "ak.message.revise",
            message_revise_text_payload(&original, redacted_commit_id, "too late")?,
        )
        .await?;
    let (status, refused) = submit(&author, too_late).await?;
    ensure!(
        !status.is_success() && problem_code(&refused) == "failed_precondition",
        "a revise of a retracted Message must be failed_precondition: {status} {refused}"
    );
    ensure!(
        committed_stream(&member, &realm_id).await? == after,
        "a refused revise must append no StreamCommit"
    );
    for explicit in [false, true] {
        let sent = author
            .send_message(&realm_id, &strand_id, "terminal preserve")
            .await?;
        let id = submitted_event_id(&sent)?;
        let omitted = message_redact_payload(id.as_str(), Some("terminal"))?;
        let mut empty = omitted.clone();
        empty["preserve"] = serde_json::json!([]);
        let signed = if explicit { &empty } else { &omitted };
        author
            .submit_event(&realm_id, "ak.message.redact", signed.clone())
            .await?;
        let query = serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm_id},
            "selector":{"kind":"object_redaction","target_ref":signed["message_id"]}});
        let read = || {
            member
                .post("/_arkret/self/current-state/exact")
                .json(&query)
        };
        let before = expect_json(read(), StatusCode::OK).await?;
        ensure!(&before["current_state"]["value"]["assertions"][0]["value"] == signed);
        let baseline = committed_stream(&member, &realm_id).await?;
        let mut nonempty = omitted.clone();
        nonempty["preserve"] = serde_json::json!(["created_at"]);
        for mut retry in [omitted, empty, nonempty] {
            // A new signed assertion, never the idempotent replay of the terminal event.
            retry["reason"] = serde_json::json!("retry");
            let event = author
                .author_event(&realm_id, "ak.message.redact", retry)
                .await?;
            let (status, error) = submit(&author, event).await?;
            ensure!(
                status == StatusCode::CONFLICT
                    && problem_code(&error) == "failed_precondition"
                    && error["reason_code"] == "redaction_preserve_not_strict_subset",
                "unexpected terminal redaction response {status} {error}"
            );
        }
        ensure!(
            expect_json(read(), StatusCode::OK).await?["current_state"] == before["current_state"]
        );
        ensure!(committed_stream(&member, &realm_id).await? == baseline);
    }
    Ok(())
}
