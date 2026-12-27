//! Fresh, independent Coland and Coauth pairs. No original is injected into the replica.
use arkret_models_applet::exact_current_state::{
    ExactCurrentStateReadResponseBody, ExactCurrentStateSelector, ObjectRedactionSelector,
    PeerExactCurrentStateReadRequestBody,
};
use arkret_models_kernel::authority_commit::PeerStreamScanResponseBody;
use arkret_wire::{MessageId, StreamRef, StreamScanDirection, StreamScanRequestBody};

use super::*;
use crate::harness::deployment::ActualAgentDeployment as Site;
use crate::harness::{message_redact_payload, message_revise_text_payload, send_recorded};
use crate::scenarios::agent_runtime_live::cross_station_agent_join::{
    controller_join, independent_stations,
};
use crate::scenarios::strand_watch_live::signed_snapshot;

struct Withdrawal {
    target: String,
    create: Event,
    revise: Event,
    first: Event,
    last: StreamCommit,
}

async fn publish(
    g: &Site,
    realm: &RealmId,
    kind: EventKind,
    payload: Value,
) -> Result<(Event, StreamCommit)> {
    let event = g
        .controller
        .author_event(realm.as_str(), kind.as_str(), payload)
        .await?;
    let commit =
        submit_and_expect_commit(&g.controller, &g.account, &g.controller.device_id, &event)
            .await?;
    ensure_commit_signed_by(&commit, &g.station)?;
    Ok((event, commit))
}

async fn message(g: &Site, realm: &RealmId, title: &str) -> Result<(Event, StreamCommit)> {
    let strand = g.controller.default_strand_id(realm.as_str())?;
    publish(
        g,
        realm,
        EventKind::MessageCreate,
        message_create_text_payload(&strand, title)?,
    )
    .await
}

async fn withdraw(g: &Site, realm: &RealmId, title: &str) -> Result<Withdrawal> {
    let (create, original) = message(g, realm, title).await?;
    let (revise, _) = publish(
        g,
        realm,
        EventKind::MessageRevise,
        message_revise_text_payload(&create, original.commit_id, "revised")?,
    )
    .await?;
    let mut payload = message_redact_payload(create.event_id.as_str(), Some("withdraw"))?;
    let target = payload["message_id"]
        .as_str()
        .context("missing message")?
        .to_owned();
    payload["preserve"] = json!(["created_at", "created_by"]);
    let (first, _) = publish(g, realm, EventKind::MessageRedact, payload.clone()).await?;
    payload["preserve"] = json!(["created_at"]);
    let (_, last) = publish(g, realm, EventKind::MessageRedact, payload).await?;
    Ok(Withdrawal {
        target,
        create,
        revise,
        first,
        last,
    })
}

async fn exact(
    h: &Site,
    g: &Site,
    realm: &RealmId,
    target: &str,
    expected: StatusCode,
) -> Result<Value> {
    let request = PeerExactCurrentStateReadRequestBody {
        realm_id: realm.clone(),
        requester_account_id: h.account.clone(),
        selector: ExactCurrentStateSelector::ObjectRedaction(
            ObjectRedactionSelector::ObjectRedaction {
                target_ref: target.to_owned(),
            },
        ),
    };
    let (status, bytes) = g
        .station
        .signed_peer_post(
            &h.station,
            "/_arkret/peer/current-state/exact",
            &arkret_canonical::canonical_json_bytes(&request)?,
            g.station.service_id(),
        )
        .await?;
    ensure!(status == expected, "unexpected peer exact status {status}");
    let mut value: Value = serde_json::from_slice(&bytes)?;
    if status == StatusCode::NOT_FOUND {
        let problem: arkret_wire::Problem = serde_json::from_value(value.clone())?;
        problem.validate()?;
        ensure!(
            problem.code() == "not_found"
                && problem.status == 404
                && !value.to_string().contains(target)
        );
        value.as_object_mut().context("problem")?.remove("instance");
    }
    Ok(value)
}

async fn self_exact(
    h: &Site,
    realm: &RealmId,
    target: &str,
    expected: StatusCode,
) -> Result<Value> {
    let response = send_recorded(h.controller.post("/_arkret/self/current-state/exact").json(
        &json!({
            "stream_ref":StreamRef::Realm{realm_id:realm.clone()},
            "selector":{"kind":"object_redaction","target_ref":target}
        }),
    ))
    .await?;
    ensure!(
        response.status == expected,
        "unexpected self exact status {}",
        response.status
    );
    let mut value = response.json()?;
    if expected == StatusCode::NOT_FOUND {
        let problem: arkret_wire::Problem = serde_json::from_value(value.clone())?;
        problem.validate()?;
        ensure!(
            problem.code() == "not_found"
                && problem.status == 404
                && !value.to_string().contains(target)
        );
        value.as_object_mut().context("problem")?.remove("instance");
    }
    Ok(value)
}

// Check a physical full-history peer page independently of H's ordinary
// opening join. The latter's durable anchor must stay at the actual join.
async fn from_zero(
    h: &Site,
    g: &Site,
    realm: &RealmId,
    targets: [&Withdrawal; 2],
) -> Result<Vec<Value>> {
    let stream = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let request = StreamScanRequestBody {
        stream_ref: stream.clone(),
        direction: StreamScanDirection::After(None),
        limit: 100,
    };
    let (status, bytes) = g
        .station
        .signed_peer_post(
            &h.station,
            "/_arkret/peer/streams/scan",
            &arkret_canonical::canonical_json_bytes(&request)?,
            g.station.service_id(),
        )
        .await?;
    ensure!(status == StatusCode::OK, "peer scan status {status}");
    let page: PeerStreamScanResponseBody = serde_json::from_slice(&bytes)?;
    page.validate_for_request(&request)?;
    ensure!(
        !page.truncated
            && page
                .readable_floor
                .as_ref()
                .is_some_and(|f| f.oldest_position == 0)
    );
    let snapshot = signed_snapshot(&g.controller, realm).await?;
    let head = snapshot
        .visible_stream_heads
        .iter()
        .find(|head| head.stream_ref == stream)
        .context("Realm head")?;
    let rows = &page.committed_events;
    let tail = rows.last().context("empty peer scan")?.commit();
    ensure!(tail.commit_id == head.commit_id && tail.stream_position == head.stream_position);
    for (index, row) in rows.iter().enumerate() {
        ensure!(row.commit().stream_position == index as u64 && row.commit().stream_ref == stream);
        if index > 0 {
            ensure!(
                row.commit().previous_commit_ref.as_ref()
                    == Some(&rows[index - 1].commit().commit_id)
            );
        }
    }
    let mut result = Vec::new();
    for item in targets {
        let exact = exact(h, g, realm, &item.target, StatusCode::OK).await?;
        let response: ExactCurrentStateReadResponseBody = serde_json::from_value(exact.clone())?;
        let request = arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody {
            stream_ref: stream.clone(),
            selector: ExactCurrentStateSelector::ObjectRedaction(
                ObjectRedactionSelector::ObjectRedaction {
                    target_ref: item.target.clone(),
                },
            ),
        };
        let mut withheld = 0;
        let mut assertions = 0;
        for row in rows {
            let commit = row.commit();
            if commit.event_ref == item.create.event_id || commit.event_ref == item.revise.event_id
            {
                ensure!(
                    matches!(row, CommittedEventView::Withheld(_)) && row.reducer_input().is_none()
                );
                withheld += 1;
            }
            if commit.event_ref == item.first.event_id || commit.event_ref == item.last.event_ref {
                let event = row.reducer_input().context("missing signed redaction")?;
                response.validate_scan_redaction(
                    &request,
                    snapshot.governance_generation,
                    commit,
                    event,
                )?;
                assertions += 1;
            }
        }
        ensure!(withheld == 2 && assertions == 2);
        let current = &exact["current_state"];
        ensure!(
            snapshot
                .current_state_entries
                .iter()
                .any(|entry| serde_json::to_value(entry).ok().as_ref() == Some(current))
        );
        let stub = &current["value"]["redacted_message"];
        ensure!(
            current["revision"]["commit_id"] == json!(item.last.commit_id)
                && stub["created_at"] == json!(item.create.created_at)
                && stub["strand_id"] == json!(item.create.payload)["strand_id"]
                && stub["redaction_event_id"] == json!(item.first.event_id)
                && stub.get("created_by").is_none()
                && stub.get("content").is_none()
        );
        result.push(current.clone());
    }
    Ok(result)
}

async fn held(url: &str, realm: &RealmId) -> Result<Value> {
    use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;
    let mut rows = acceptance_rows(url).await?;
    // Other background processes may advance their own accounts and transport retries.
    // Compare all Realm-bound rows, including Commit-only chain slots and signer facts.
    for values in rows
        .as_object_mut()
        .context("acceptance footprint")?
        .values_mut()
    {
        values
            .as_array_mut()
            .context("acceptance rows")?
            .retain(|row| row.to_string().contains(realm.as_str()));
    }
    Ok(rows)
}

fn table<'a>(cut: &'a Value, name: &str) -> Result<&'a [Value]> {
    Ok(cut[name].as_array().context("missing acceptance table")?)
}

fn check_held(cut: &Value, item: &Withdrawal, exact: &Value) -> Result<()> {
    let row = table(cut, "object_redaction_current_states")?
        .iter()
        .find(|row| row["target_ref"] == item.target)
        .context("missing installed redaction")?;
    let revision = table(cut, "message_revision_current_states")?
        .iter()
        .find(|row| row["message_id"] == item.target)
        .context("missing installed stub")?;
    for row in [row, revision] {
        ensure!(
            row["current_commit_id"] == json!(item.last.commit_id)
                && row["current_stream_position"] == item.last.stream_position
        );
    }
    ensure!(
        row["value"] == exact["value"]
            && revision["value"].is_null()
            && revision["redacted_message"] == exact["value"]["redacted_message"]
    );
    for original in [&item.create, &item.revise] {
        ensure!(
            !table(cut, "canonical_events")?
                .iter()
                .any(|row| row["envelope"]["event_id"] == json!(original.event_id))
        );
    }
    Ok(())
}

// Leave the accepted disclosure mask and both assertions in place. Only the
// exact lookup's Commit/position join must miss. Never delete a redaction.
async fn stale_position(url: &str, realm: &RealmId, item: &Withdrawal, enable: bool) -> Result<()> {
    let url = url.to_owned();
    let realm = realm.to_string();
    let target = item.target.clone();
    let commit = item.last.commit_id.to_string();
    let position = i64::try_from(item.last.stream_position)?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let (old,new)=if enable {(position,position-1)} else {(position-1,position)};
        ensure!(db.execute("UPDATE object_redaction_current_states SET current_stream_position=$5
            WHERE realm_id=$1 AND target_ref=$2 AND current_commit_id=$3 AND current_stream_position=$4",
            &[&realm,&target,&commit,&old,&new])?==1);
        Ok(())
    }).await?
}

async fn send_gap(h: &Site, g: &Site, marker: &(Event, StreamCommit)) -> Result<()> {
    let body = replication_body(&g.controller, &marker.0, &marker.1).await?;
    let outcomes = replicate(&h.station, &g.station, &body).await?;
    ensure!(
        matches!(outcomes.as_slice(),[CommittedEventReplicationOutcome::Rejected {reason_code}] if reason_code=="dependency_missing"),
        "replica did not detect the missing prefix"
    );
    Ok(())
}

async fn assert_failed_page(
    h: &Site,
    g: &Site,
    realm: &RealmId,
    item: &Withdrawal,
    marker: &(Event, StreamCommit),
) -> Result<()> {
    exact(h, g, realm, &item.target, StatusCode::NOT_FOUND).await?;
    let path = std::path::PathBuf::from(
        std::env::var_os("COTEST_SERVICE_LOG_DIR")
            .context("set COTEST_SERVICE_LOG_DIR for the receiver failure witness")?,
    )
    .join("sidecar-owning-h.log");
    let offset = std::fs::metadata(&path)?.len() as usize;
    let url = h.station.owned_database_url().context("H database")?;
    let before = held(url, realm).await?;
    ensure!(!table(&before, "stream_commits")?.is_empty());
    ensure!(
        !table(&before, "object_redaction_current_states")?
            .iter()
            .any(|row| row["target_ref"] == item.target)
    );
    send_gap(h, g, marker).await?;
    // A rejected marker alone is not evidence the asynchronous receiver attempted
    // the page. Await that exact Realm's terminal convergence failure first.
    let deadline = Instant::now() + HELD_WINDOW;
    loop {
        let data = std::fs::read(&path)?;
        if String::from_utf8_lossy(data.get(offset..).context("receiver log truncated")?)
            .lines()
            .any(|line| {
                line.contains("held replica did not converge")
                    && line.contains(realm.as_str())
                    && line.contains("revision_unavailable")
            })
        {
            break;
        }
        ensure!(
            Instant::now() < deadline,
            "no exact-read failure witness for this Realm"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    ensure!(
        held(url, realm).await? == before,
        "failed peer page changed durable replica state"
    );
    Ok(())
}

async fn exercise() -> Result<()> {
    let (h, g) = independent_stations(None).await?;
    let src = g.station.owned_database_url().context("G database")?;
    let dst = h.station.owned_database_url().context("H database")?;
    let created = g
        .controller
        .create_realm_with(json!({
            "title":"Redaction projection","public":false,"join_rule":"public",
            "history_access":"all_history_for_current_members",
            "plaintext_visible_services":[g.station.service_id(),h.station.service_id()]
        }))
        .await?;
    let realm = RealmId::new(created["realm_id"].as_str().context("Realm")?)?;
    let cold = withdraw(&g, &realm, "before joining").await?;
    let join = controller_join(&h, &g, &realm).await?;
    let initial = held(dst, &realm).await?;
    ensure!(
        table(&initial, "replica_stream_anchors")?
            .iter()
            .any(|row| row["join_commit_id"] == json!(join.commit_id)
                && row["anchor_stream_position"] == join.stream_position)
    );
    let cold_exact = exact(&h, &g, &realm, &cold.target, StatusCode::OK).await?;
    check_held(&initial, &cold, &cold_exact["current_state"])?;
    frozen_authority_live::hold_schedule(src, false).await?;
    let offline = withdraw(&g, &realm, "after joining").await?;
    let marker = message(&g, &realm, "after the gap").await?;
    let currents = from_zero(&h, &g, &realm, [&cold, &offline]).await?;
    ensure!(currents[0] == cold_exact["current_state"]);
    let plain = MessageId::from_event_id(&marker.0.event_id).to_string();
    let absent = MessageId::from_event_id(&join.event_ref).to_string();
    let unknown = exact(&h, &g, &realm, &absent, StatusCode::NOT_FOUND).await?;
    ensure!(exact(&h, &g, &realm, &plain, StatusCode::NOT_FOUND).await? == unknown);
    stale_position(src, &realm, &offline, true).await?;
    let failed = assert_failed_page(&h, &g, &realm, &offline, &marker).await;
    stale_position(src, &realm, &offline, false).await?;
    failed?;
    let retry = message(&g, &realm, "after repair").await?;
    send_gap(&h, &g, &retry).await?;
    let deadline = Instant::now() + HELD_WINDOW;
    loop {
        let cut = held(dst, &realm).await?;
        if table(&cut, "stream_commits")?
            .iter()
            .any(|row| row["commit_id"] == json!(retry.1.commit_id))
        {
            for (item, current) in [(&cold, &currents[0]), (&offline, &currents[1])] {
                check_held(&cut, item, current)?;
                ensure!(
                    self_exact(&h, &realm, &item.target, StatusCode::OK).await?["current_state"]
                        == *current
                );
            }
            for event in [&offline.create, &offline.revise] {
                let slot = table(&cut, "stream_commits")?
                    .iter()
                    .find(|row| row["commit_json"]["event_id"] == json!(event.event_id))
                    .context("withheld Commit missing after repair")?;
                ensure!(
                    slot.get("event_pk") == Some(&Value::Null),
                    "repaired Commit incorrectly links a withheld original"
                );
            }
            break;
        }
        ensure!(Instant::now() < deadline, "repaired page did not converge");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    ensure!(
        self_exact(&h, &realm, &plain, StatusCode::NOT_FOUND).await?
            == self_exact(&h, &realm, &absent, StatusCode::NOT_FOUND).await?
    );
    let (leave, commit) = publish(
        &g,
        &realm,
        EventKind::MemberState,
        membership_payload(
            realm.as_str(),
            h.account.clone(),
            MembershipPayloadState::Leave,
            "removed",
        )?,
    )
    .await?;
    let body = replication_body(&g.controller, &leave, &commit).await?;
    ensure!(matches!(
        replicate(&h.station, &g.station, &body).await?.as_slice(),
        [CommittedEventReplicationOutcome::Stored {}]
    ));
    let self_hidden = self_exact(&h, &realm, &absent, StatusCode::NOT_FOUND).await?;
    let peer_hidden = exact(&h, &g, &realm, &absent, StatusCode::NOT_FOUND).await?;
    for item in [&cold, &offline] {
        ensure!(self_exact(&h, &realm, &item.target, StatusCode::NOT_FOUND).await? == self_hidden);
        ensure!(exact(&h, &g, &realm, &item.target, StatusCode::NOT_FOUND).await? == peer_hidden);
    }
    println!(
        "[redaction-projection] cold_snapshot=1 peer_from_zero=1 withheld_create_and_revise=1 two_assertions=1 exact_failure_zero_writes=1 repaired=1 non_enumerable_after_leave=1"
    );
    Ok(())
}

pub async fn run() -> Result<()> {
    crate::harness::heap_future(exercise).await
}
