//! Strand lifecycle and business stage use the same accepted durable object.

use anyhow::{Context as _, Result, ensure};
use arkret_models_collaboration::events_payloads::strand::{
    StrandPatchPayload, StrandStageSetPayload,
};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_models_kernel::governance::realm_lifecycle::StrandStateTransitionPayload;
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, CurrentSelector,
    CurrentState, Event, EventKind, RealmId, StrandId, StreamCommit,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{
    TestActorClient, TestServerGroup, expect_api_error, expect_json, message_create_text_payload,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, grant_realm_actions, membership_payload,
    standard_client, station_env, submit_and_expect_commit,
};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;
use crate::scenarios::strand_watch_live::signed_snapshot;

const GROUP: &str = "strand-lifecycle-live";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002371";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002372";

async fn value(
    client: &TestActorClient,
    realm: &RealmId,
    strand: &StrandId,
    commit: Option<&StreamCommit>,
) -> Result<Value> {
    let snapshot = signed_snapshot(client, realm).await?;
    for entry in snapshot.current_state_entries {
        if let CurrentState::Value {
            selector: CurrentSelector::Strand { strand_id },
            revision,
            value,
        } = entry
        {
            if &strand_id != strand {
                continue;
            }
            if let Some(commit) = commit {
                ensure!(
                    revision.commit_id == commit.commit_id
                        && revision.stream_position == commit.stream_position,
                    "snapshot Strand revision differs from actual accepted Commit"
                );
            }
            return Ok(value);
        }
    }
    anyhow::bail!("signed snapshot omitted the accepted Strand current value")
}

async fn stage(
    client: &TestActorClient,
    realm: &str,
    strand: &StrandId,
    next: &str,
    expected: arkret_wire::StreamCommitId,
) -> Result<Event> {
    let payload = StrandStageSetPayload {
        strand_id: strand.clone(),
        stage: next.to_owned(),
        expected_commit_id: expected,
    };
    client
        .author_event(
            realm,
            EventKind::StrandStageSet.as_str(),
            serde_json::to_value(payload)?,
        )
        .await
}

async fn lifecycle(
    client: &TestActorClient,
    realm: &str,
    strand: &StrandId,
    expected: arkret_wire::StreamCommitId,
    kind: EventKind,
) -> Result<Event> {
    let payload = StrandStateTransitionPayload {
        strand_id: strand.clone(),
        expected_commit_id: expected,
        reason: Some("joint lifecycle acceptance".into()),
    };
    client
        .author_event(realm, kind.as_str(), serde_json::to_value(payload)?)
        .await
}

async fn refuse(
    client: &TestActorClient,
    reader: &TestActorClient,
    event: &Event,
    status: StatusCode,
    code: &str,
    reason: Option<&str>,
) -> Result<()> {
    let body = crate::publication::initial_submission(event.clone(), "")?;
    let problem = expect_api_error(
        client.post("/_arkret/self/events").json(&body),
        status,
        code,
    )
    .await?;
    problem.validate()?;
    if let Some(reason) = reason {
        ensure!(
            problem
                .extensions
                .get("reason_code")
                .and_then(Value::as_str)
                == Some(reason),
            "expected registered reason_code={reason}, got {problem:?}"
        );
    }
    expect_api_error(
        reader.get(&format!(
            "/_arkret/self/committed-events/{}",
            event.event_id
        )),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    Ok(())
}

async fn accept(
    client: &TestActorClient,
    account: &AccountId,
    device: &str,
    event: &Event,
) -> Result<StreamCommit> {
    submit_and_expect_commit(client, account, device, event).await
}

pub async fn run_strand_lifecycle_live() -> Result<()> {
    let Some(db) = database(GROUP)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[station_env(&db.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(GROUP, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (alice, alice_account) =
        standard_client(station, &coauth, "lifecycle-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) = standard_client(station, &coauth, "lifecycle-bob", BOB_DEVICE).await?;
    let realm =
        create_realm_with_join_rule(&alice, "Stage and archive", "public", &[station]).await?;
    let realm_id = RealmId::new(realm.clone())?;
    let strand = StrandId::new(alice.default_strand_id(&realm)?)?;
    let initial = value(&alice, &realm_id, &strand, None).await?;
    ensure!(
        initial["state"] == "active" && initial.get("stage").is_none(),
        "new Strand is not an active initial-stage object"
    );
    let created_strand_commit = signed_snapshot(&alice, &realm_id)
        .await?
        .current_state_entries
        .into_iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                revision,
                ..
            } if strand_id == strand => Some(revision.commit_id),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("missing initial Strand revision"))?;
    let named_patch = alice
        .author_event(
            &realm,
            EventKind::StrandUpdate.as_str(),
            json!({
                "strand_id": strand,
                "expected_commit_id": created_strand_commit,
                "patch": {"metadata.summary": {"$op": "set", "value": "named target accepted"}}
            }),
        )
        .await?;
    let named_commit = accept(&alice, &alice_account, ALICE_DEVICE, &named_patch).await?;
    let named_value = value(&alice, &realm_id, &strand, Some(&named_commit)).await?;
    ensure!(
        named_value["metadata"]["summary"] == "named target accepted"
            && named_value["updated_at"]
                == serde_json::to_value(named_patch.created_at.max(named_commit.committed_at))?,
        "new strand_id payload did not update the exact current target"
    );
    let stale_patch = alice
        .author_event(
            &realm,
            EventKind::StrandUpdate.as_str(),
            json!({
                "strand_id": strand,
                "expected_commit_id": created_strand_commit,
                "patch": {"metadata.summary": {"$op": "set", "value": "stale overwrite"}}
            }),
        )
        .await?;
    refuse(
        &alice,
        &alice,
        &stale_patch,
        StatusCode::CONFLICT,
        "failed_precondition",
        Some("commit_revision_mismatch"),
    )
    .await?;
    ensure!(
        value(&alice, &realm_id, &strand, Some(&named_commit)).await? == named_value,
        "a stale Strand update CAS mutated the current value"
    );
    for target in [
        json!({"target_ref":strand,"expected_commit_id":named_commit.commit_id}),
        json!({"strand_id":strand,"target_ref":strand,"expected_commit_id":named_commit.commit_id}),
        json!({"strand_id":strand.as_str().replace("ak:strand:","ak:message:"),"expected_commit_id":named_commit.commit_id}),
        json!({"strand_id":strand}),
        json!({"strand_id":strand,"expected_commit_id":null}),
    ] {
        let mut payload = target;
        payload["patch"] = json!({"metadata.summary":{"$op":"set","value":"refused target shape"}});
        let event = alice
            .author_event(&realm, EventKind::StrandUpdate.as_str(), payload)
            .await?;
        refuse(
            &alice,
            &alice,
            &event,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            None,
        )
        .await?;
        ensure!(
            value(&alice, &realm_id, &strand, Some(&named_commit)).await? == named_value,
            "a rejected old, dual or wrong-kind target changed the current value"
        );
    }
    let initial_revision = signed_snapshot(&alice, &realm_id)
        .await?
        .current_state_entries
        .into_iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::Strand { strand_id },
                revision,
                ..
            } if strand_id == strand => Some(revision.commit_id),
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("missing Strand revision"))?;
    let first_event = stage(
        &alice,
        &realm,
        &strand,
        "in_progress",
        initial_revision.clone(),
    )
    .await?;
    let first = accept(&alice, &alice_account, ALICE_DEVICE, &first_event).await?;
    ensure!(
        first.stream_position == named_commit.stream_position + 1,
        "invalid single-kind target payload consumed a Commit"
    );
    let first_value = value(&alice, &realm_id, &strand, Some(&first)).await?;
    ensure!(
        first_value["stage"] == "in_progress"
            && first_value["updated_by"]
                == serde_json::to_value(ActorId::account(alice_account.clone()))?,
        "stage update lost full Actor attribution"
    );
    ensure!(
        first_value["stage_changed_at"] == serde_json::to_value(first_event.created_at)?,
        "stage timestamp differs from the accepted Event"
    );
    for expected in [
        initial_revision,
        arkret_wire::StreamCommitId::from_digest([4; 32]),
    ] {
        let bad = stage(&alice, &realm, &strand, "blocked", expected).await?;
        refuse(
            &alice,
            &alice,
            &bad,
            StatusCode::CONFLICT,
            "failed_precondition",
            Some("commit_revision_mismatch"),
        )
        .await?;
        ensure!(
            value(&alice, &realm_id, &strand, Some(&first)).await? == first_value,
            "failed stage CAS changed current value"
        );
    }
    let same_event = stage(
        &alice,
        &realm,
        &strand,
        "in_progress",
        first.commit_id.clone(),
    )
    .await?;
    let same = accept(&alice, &alice_account, ALICE_DEVICE, &same_event).await?;
    ensure!(
        same.stream_position == first.stream_position + 1,
        "failed stage CAS consumed a Commit"
    );
    let same_value = value(&alice, &realm_id, &strand, Some(&same)).await?;
    let mut expected_same = first_value.clone();
    expected_same["updated_at"] =
        serde_json::to_value(same_event.created_at.max(same.committed_at))?;
    ensure!(
        same_value == expected_same,
        "same-stage transition must advance the audit timestamp and preserve stage_changed_at"
    );
    for invalid_archive in [
        json!({"target_ref":strand,"reason":"legacy target_ref"}),
        json!({"strand_id":strand,"reason":"missing expected_commit_id"}),
    ] {
        let bad = alice
            .author_event(&realm, EventKind::StrandArchive.as_str(), invalid_archive)
            .await?;
        refuse(
            &alice,
            &alice,
            &bad,
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
            None,
        )
        .await?;
        ensure!(
            value(&alice, &realm_id, &strand, Some(&same)).await? == same_value,
            "invalid archive schema mutated current Strand value"
        );
    }
    let stale_archive = lifecycle(
        &alice,
        &realm,
        &strand,
        first.commit_id.clone(),
        EventKind::StrandArchive,
    )
    .await?;
    refuse(
        &alice,
        &alice,
        &stale_archive,
        StatusCode::CONFLICT,
        "failed_precondition",
        Some("commit_revision_mismatch"),
    )
    .await?;
    ensure!(
        value(&alice, &realm_id, &strand, Some(&same)).await? == same_value,
        "stale archive expected_commit_id mutated current Strand value"
    );
    let archived_event = lifecycle(
        &alice,
        &realm,
        &strand,
        same.commit_id.clone(),
        EventKind::StrandArchive,
    )
    .await?;
    let archived = accept(&alice, &alice_account, ALICE_DEVICE, &archived_event).await?;
    let archived_value = value(&alice, &realm_id, &strand, Some(&archived)).await?;
    ensure!(
        archived_value["state"] == "archived"
            && archived_value["stage"] == same_value["stage"]
            && archived_value["stage_changed_at"] == same_value["stage_changed_at"],
        "archive changed the independent stage axis"
    );
    let patch: StrandPatchPayload = serde_json::from_value(json!({
        "strand_id": strand,
        "expected_commit_id": archived.commit_id,
        "patch": {"metadata.summary": {"$op": "set", "value": "forbidden while archived"}}
    }))?;
    let update = alice
        .author_event(&realm, EventKind::StrandUpdate.as_str(), patch.to_value()?)
        .await?;
    let message = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(strand.as_str(), "forbidden while archived")?,
        )
        .await?;
    let archived_stage = stage(
        &alice,
        &realm,
        &strand,
        "blocked",
        archived.commit_id.clone(),
    )
    .await?;
    let twice_archive = lifecycle(
        &alice,
        &realm,
        &strand,
        archived.commit_id.clone(),
        EventKind::StrandArchive,
    )
    .await?;
    for refused in [&update, &message, &archived_stage, &twice_archive] {
        refuse(
            &alice,
            &alice,
            refused,
            StatusCode::CONFLICT,
            "failed_precondition",
            Some("strand_not_active"),
        )
        .await?;
        ensure!(
            value(&alice, &realm_id, &strand, Some(&archived)).await? == archived_value,
            "refused archived write changed current"
        );
    }
    let replay_body = crate::publication::initial_submission(archived_event.clone(), "")?;
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            alice.post("/_arkret/self/events").json(&replay_body),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(replay,AuthoritySubmitResponseBody::Accepted {status:AuthorityCommitStatus::Duplicate,commit} if commit==archived),
        "exact archive replay changed its Commit"
    );
    let stale_restore = lifecycle(
        &alice,
        &realm,
        &strand,
        same.commit_id.clone(),
        EventKind::StrandRestore,
    )
    .await?;
    refuse(
        &alice,
        &alice,
        &stale_restore,
        StatusCode::CONFLICT,
        "failed_precondition",
        Some("commit_revision_mismatch"),
    )
    .await?;
    ensure!(
        value(&alice, &realm_id, &strand, Some(&archived)).await? == archived_value,
        "stale restore expected_commit_id mutated current Strand value"
    );
    let restore_event = lifecycle(
        &alice,
        &realm,
        &strand,
        archived.commit_id.clone(),
        EventKind::StrandRestore,
    )
    .await?;
    let restored = accept(&alice, &alice_account, ALICE_DEVICE, &restore_event).await?;
    ensure!(
        restored.stream_position == archived.stream_position + 1,
        "archived refusals/replay consumed a Commit"
    );
    let restored_value = value(&alice, &realm_id, &strand, Some(&restored)).await?;
    ensure!(
        restored_value["state"] == "active"
            && restored_value["stage"] == "in_progress"
            && restored_value["stage_changed_at"] == same_value["stage_changed_at"],
        "restore lost original stage"
    );
    let twice_restore = lifecycle(
        &alice,
        &realm,
        &strand,
        restored.commit_id.clone(),
        EventKind::StrandRestore,
    )
    .await?;
    refuse(
        &alice,
        &alice,
        &twice_restore,
        StatusCode::CONFLICT,
        "failed_precondition",
        Some("strand_not_archived"),
    )
    .await?;
    let next_event = stage(
        &alice,
        &realm,
        &strand,
        "blocked",
        restored.commit_id.clone(),
    )
    .await?;
    let next = accept(&alice, &alice_account, ALICE_DEVICE, &next_event).await?;
    ensure!(
        next.stream_position == restored.stream_position + 1,
        "invalid restore consumed a Commit"
    );
    ensure!(
        value(&alice, &realm_id, &strand, Some(&next)).await?["stage"] == "blocked",
        "restored Strand cannot advance its stage"
    );
    let resumed_message = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(strand.as_str(), "discussion resumes after restore")?,
        )
        .await?;
    let resumed = accept(&alice, &alice_account, ALICE_DEVICE, &resumed_message).await?;
    ensure!(
        resumed.stream_position == next.stream_position + 1,
        "restored discussion did not resume after stage Commit"
    );

    let join = bob
        .author_event(
            &realm,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm,
                bob_account.clone(),
                MembershipPayloadState::Join,
                "stage reader",
            )?,
        )
        .await?;
    let joined = accept(&bob, &bob_account, BOB_DEVICE, &join).await?;
    let denied = stage(&bob, &realm, &strand, "done", next.commit_id.clone()).await?;
    refuse(
        &bob,
        &alice,
        &denied,
        StatusCode::FORBIDDEN,
        "capability_denied",
        None,
    )
    .await?;
    let denied_archive = lifecycle(
        &bob,
        &realm,
        &strand,
        next.commit_id.clone(),
        EventKind::StrandArchive,
    )
    .await?;
    refuse(
        &bob,
        &alice,
        &denied_archive,
        StatusCode::FORBIDDEN,
        "capability_denied",
        None,
    )
    .await?;
    let grant = grant_realm_actions(
        &alice,
        station,
        &realm,
        &bob_account,
        &["ak.strand.stage.set"],
    )
    .await?;
    ensure!(
        grant.stream_position == joined.stream_position + 1,
        "permission refusals consumed a Commit"
    );
    let done_event = stage(&bob, &realm, &strand, "done", next.commit_id.clone()).await?;
    let done = accept(&bob, &bob_account, BOB_DEVICE, &done_event).await?;
    let done_value = value(&bob, &realm_id, &strand, Some(&done)).await?;
    ensure!(
        done_value["stage"] == "done"
            && done_value["state"] == "active"
            && done_value["updated_by"]
                == serde_json::to_value(ActorId::account(bob_account.clone()))?,
        "stage-only grant did not preserve Actor/lifecycle separation"
    );
    // Direct SQL is a read-only assertion of rows accepted through real HTTP.
    let url = db.connect_url.clone();
    let strand_text = strand.to_string();
    let commit_text = done.commit_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut pg = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = pg.query_one(
            "SELECT current_commit_id,value FROM strand_current_states WHERE strand_id=$1",
            &[&strand_text],
        )?;
        ensure!(
            row.get::<_, String>(0) == commit_text && row.get::<_, Value>(1) == done_value,
            "durable Strand row differs from actual signed snapshot"
        );
        Ok(())
    })
    .await
    .context("durable Strand read task")??;
    Ok(())
}
