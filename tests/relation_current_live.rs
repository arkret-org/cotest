//! Relation §6 and current-state §2.3. The instance comes from the original
//! create/replace event, even when a different commit closes the domain.

use anyhow::{Context as _, Result, bail, ensure};
use arkret_identifiers::RelationId;
use arkret_models_applet::exact_current_state::{
    ExactCurrentState, ExactCurrentStateReadRequestBody as ExactRequest,
    ExactCurrentStateReadResponseBody as ExactResponse, PeerExactCurrentStateReadRequestBody,
    validate_peer_exact_source,
};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_wire::{
    ActorId, CommittedEventFullView, CurrentState, RealmId, StreamCommit, StreamRef,
};
use cotest::harness::deployment::{ActualAgentDeployment, actual_agent_deployment};
use cotest::harness::{CanonicalJsonBody as _, expect_json, heap_future};
use cotest::scenarios::human_device_producer_live as live;
use cotest::scenarios::mls_lifecycle_live::accepted_full_view;
use cotest::scenarios::strand_watch_live::signed_snapshot;
use reqwest::StatusCode;
use serde_json::{Value, json};

struct Pair<'a> {
    governor: &'a ActualAgentDeployment,
    member: &'a ActualAgentDeployment,
    realm: RealmId,
}

#[derive(Clone, Copy)]
enum Phase<'a> {
    Active(&'a str),
    Tombstoned,
    Redacted,
}

impl Pair<'_> {
    async fn submit(&self, kind: &str, payload: Value) -> Result<Box<CommittedEventFullView>> {
        let g = self.governor;
        let event = g
            .controller
            .author_event(self.realm.as_str(), kind, payload)
            .await?;
        let commit = live::submit_and_expect_commit(
            &g.controller,
            &g.account,
            &g.controller.device_id,
            &event,
        )
        .await?;
        commit.validate_content_address()?;
        let original = heap_future(|| accepted_full_view(&g.controller, &event.event_id)).await?;
        ensure!(
            original.event == event
                && original.commit == commit
                && commit.event_ref == event.event_id
                && commit.require_realm_id()? == &self.realm,
            "{kind} lost its original signed event or Realm commit"
        );
        Ok(Box::new(original))
    }

    // Ignore transient transport attempts. Check durable Realm facts, including
    // the association between admitted events and queued federation deliveries.
    async fn footprint(&self) -> Result<Value> {
        let database = self
            .governor
            .station
            .owned_database_url()
            .context("owned governor PG")?
            .to_owned();
        let realm = self.realm.to_string();
        tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
            Ok(db.query_one(
                "SELECT jsonb_build_object(
                    'events',(SELECT jsonb_agg(e.envelope ORDER BY e.pk) FROM canonical_events e WHERE e.realm_id=$1),
                    'commits',(SELECT jsonb_agg(c.commit_json ORDER BY c.stream_key,c.stream_position) FROM stream_commits c WHERE c.realm_id=$1),
                    'relations',(SELECT jsonb_agg(to_jsonb(r) ORDER BY r.domain_key) FROM relation_current_states r WHERE r.realm_id=$1),
                    'history',(SELECT jsonb_agg(to_jsonb(h) ORDER BY h.relation_id) FROM relation_replacement_history h WHERE h.realm_id=$1),
                    'redactions',(SELECT jsonb_agg(to_jsonb(o) ORDER BY o.target_ref) FROM object_redaction_current_states o WHERE o.realm_id=$1),
                    'heads',(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.selector_key) FROM current_state_heads s WHERE s.realm_id=$1),
                    'versions',(SELECT jsonb_agg(to_jsonb(v) ORDER BY v.selector_key,v.revision) FROM current_state_versions v WHERE v.realm_id=$1),
                    'fanout',(SELECT jsonb_agg(to_jsonb(b) ORDER BY b.event_pk,b.outbox_id) FROM event_federation_outbox b JOIN canonical_events e ON e.pk=b.event_pk WHERE e.realm_id=$1))",
                &[&realm],
            )?.get(0))
        }).await?
    }

    async fn refuse(&self, kind: &str, payload: Value) -> Result<()> {
        let client = &self.governor.controller;
        let event = client
            .author_event(self.realm.as_str(), kind, payload)
            .await?;
        let before = self.footprint().await?;
        let response = client
            .post("/_arkret/self/events")
            .canonical_json(&cotest::publication::initial_submission(event, "")?)?
            .send()
            .await?;
        let status = response.status();
        let problem: arkret_wire::Problem = response.json().await?;
        ensure!(
            self.footprint().await? == before,
            "rejected {kind} mutated the authority cut"
        );
        ensure!(
            status == StatusCode::CONFLICT
                && problem.status == 409
                && problem.error_code() == Some(arkret_wire::ErrorCode::FailedPrecondition),
            "expected failed_precondition from {kind}, got {status}"
        );
        Ok(())
    }

    async fn replay(&self, original: &CommittedEventFullView) -> Result<()> {
        let g = self.governor;
        let before = self.footprint().await?;
        let result = live::submit_and_expect_commit(
            &g.controller,
            &g.account,
            &g.controller.device_id,
            &original.event,
        )
        .await?;
        ensure!(
            result == original.commit && self.footprint().await? == before,
            "exact replay produced a new commit or changed the authority cut"
        );
        Ok(())
    }

    // Independently authenticate the peer read with the remote member's
    // actual Account Station. Compare the entire response before decoding it.
    async fn exact(&self, request: &ExactRequest, generation: u64) -> Result<ExactResponse> {
        let g = self.governor;
        let own = expect_json(
            g.controller
                .post("/_arkret/self/current-state/exact")
                .canonical_json(request)?,
            StatusCode::OK,
        )
        .await?;
        let peer = PeerExactCurrentStateReadRequestBody {
            realm_id: self.realm.clone(),
            requester_account_id: self.member.account.clone(),
            selector: request.selector.clone(),
        };
        let signed = g.station.signed_peer_post_request_with_idempotency_key(
            &self.member.station,
            "/_arkret/peer/current-state/exact",
            &arkret_canonical::canonical_json_bytes(&peer)?,
            g.station.service_id(),
            None,
        )?;
        let endpoint = signed.url().clone();
        let response = g.station.http().execute(signed).await?;
        ensure!(
            response.status() == StatusCode::OK
                && response.url() == &endpoint
                && endpoint.scheme() == "https"
                && endpoint.origin() == g.station.base_url().origin(),
            "peer exact read left the governing station or failed: {}",
            response.status()
        );
        validate_peer_exact_source(
            g.station.service_id(),
            g.station.service_id(),
            response
                .headers()
                .get_all("source-service-id")
                .iter()
                .map(|v| v.as_bytes()),
        )?;
        ensure!(
            response.json::<Value>().await? == own,
            "peer and Self relation reads disagree"
        );
        let outcome: ExactResponse = serde_json::from_value(own)?;
        outcome.validate_for_request(request, generation)?;
        Ok(outcome)
    }

    async fn check(
        &self,
        domain: &Value,
        expected: Option<(&RelationId, &StreamCommit, Phase<'_>)>,
    ) -> Result<()> {
        let selector = json!({"kind":"relation","primary_conflict_domain":domain});
        let request: ExactRequest = serde_json::from_value(json!({
            "stream_ref":StreamRef::Realm{realm_id:self.realm.clone()},"selector":selector
        }))?;
        let snapshot =
            heap_future(|| signed_snapshot(&self.governor.controller, &self.realm)).await?;
        ensure!(snapshot.realm_id == self.realm);
        let outcome = heap_future(|| self.exact(&request, snapshot.governance_generation)).await?;
        let mut matching = snapshot.current_state_entries.iter().filter(|entry| {
            let CurrentState::Value { selector: key, .. } = entry;
            json!(key) == selector
        });
        let Some((instance, revision, phase)) = expected else {
            ensure!(
                matches!(outcome, ExactResponse::NeverWritten { .. }) && matching.next().is_none(),
                "unwritten relation domain already had a current value"
            );
            return Ok(());
        };
        let ExactResponse::Present {
            current_state: ExactCurrentState::Relation(row),
            ..
        } = &outcome
        else {
            bail!("written domain lost its relation current");
        };
        let entry = matching
            .next()
            .context("signed snapshot omitted the relation")?;
        ensure!(
            matching.next().is_none() && json!(entry.compact_for_realm(&self.realm)?) == json!(row),
            "snapshot duplicated the relation or disagreed with exact reads"
        );
        ensure!(
            &row.value.id == instance
                && row.revision.commit_id == revision.commit_id
                && row.revision.stream_position == revision.stream_position
                && snapshot.governance_generation == revision.governance_generation,
            "relation bound the wrong creation event or revision"
        );
        let relation = row.relation(&self.realm)?;
        let value = json!(relation);
        ensure!(value["id"] == json!(instance) && value["to_ref"] == domain["to_ref"]);
        match phase {
            Phase::Active(note) => {
                ensure!(value.get("state").is_none() || value["state"] == "active");
                ensure!(
                    value["fields"]["note"] == note
                        && row.value.created_at.is_some()
                        && row.value.created_by.is_some()
                );
            }
            Phase::Tombstoned | Phase::Redacted => {
                ensure!(
                    value["state"] == "tombstoned"
                        && row.value.state_changed_at == Some(revision.committed_at)
                );
                if matches!(phase, Phase::Redacted) {
                    for name in [
                        "created_at",
                        "created_by",
                        "updated_at",
                        "updated_by",
                        "fields",
                        "encrypted_fields",
                    ] {
                        ensure!(
                            value.get(name).is_none(),
                            "redacted relation retained {name}"
                        );
                    }
                    ensure!(
                        snapshot.current_state_entries.iter().any(|entry| {
                            let CurrentState::Value {
                                selector,
                                revision: r,
                                ..
                            } = entry;
                            json!(selector)
                                == json!({"kind":"object_redaction","target_ref":instance})
                                && r.commit_id == revision.commit_id
                                && r.stream_position == revision.stream_position
                        }),
                        "missing matching object redaction"
                    );
                } else {
                    ensure!(row.value.created_at.is_some() && row.value.created_by.is_some());
                }
            }
        }

        // Remove only the mandatory id, leaving both selector and latest
        // revision intact. Neither carrier may invent an instance from them.
        let mut invalid = json!(row);
        ensure!(
            invalid["value"]
                .as_object_mut()
                .context("relation value")?
                .remove("id")
                == Some(json!(instance))
        );
        let (index, entries) = snapshot
            .compact_pages()?
            .into_iter()
            .enumerate()
            .find(|(_, entries)| entries.iter().any(|entry| json!(entry) == json!(row)))
            .context("missing compact relation page")?;
        let page = arkret_wire::SnapshotPage {
            snapshot_id: snapshot.snapshot_id.clone(),
            page_index: u16::try_from(index)?,
            entries,
            next_cursor: None,
        };
        let mut bad_page = json!(page);
        serde_json::from_value::<arkret_wire::SnapshotPage>(bad_page.clone())?;
        let entry = bad_page["entries"]
            .as_array_mut()
            .context("snapshot entries")?
            .iter_mut()
            .find(|entry| entry["selector"] == selector)
            .context("snapshot relation")?;
        *entry = invalid.clone();
        let err = serde_json::from_value::<arkret_wire::SnapshotPage>(bad_page)
            .expect_err("snapshot page accepted relation without id");
        ensure!(
            err.to_string().contains("schema_violation"),
            "missing snapshot id escaped schema rejection"
        );
        let mut bad_exact = json!(outcome);
        bad_exact["current_state"] = invalid;
        ensure!(serde_json::from_value::<ExactResponse>(bad_exact).is_err());
        Ok(())
    }
}

fn assignment(domain: &Value, note: &str) -> Value {
    json!({"relation_kind":"assigned_to","from_ref":domain["from_ref"],
        "to_ref":domain["to_ref"],"fields":{"note":note}})
}

fn tombstone(domain: &Value, instance: &RelationId, expected: &StreamCommit) -> Value {
    json!({"primary_conflict_domain":domain,"relation_id":instance,
        "expected_commit_id":expected.commit_id})
}

async fn exercise(pair: &Pair<'_>) -> Result<()> {
    let strand = pair
        .governor
        .controller
        .default_strand_id(pair.realm.as_str())?;
    let domain = |station: &ActualAgentDeployment| {
        json!({"domain_kind":"tuple","relation_kind":"assigned_to",
        "from_ref":strand,"to_ref":ActorId::account(station.account.clone())})
    };
    let old = domain(pair.governor);
    let new = domain(pair.member);
    pair.check(&old, None).await?;
    let first = pair
        .submit(
            "ak.relation.create",
            json!({"primary_conflict_domain":old,
        "expected_commit_id":null,"relation":assignment(&old,"first")}),
        )
        .await?;
    let id = RelationId::from_event_id(&first.event.event_id);
    pair.check(&old, Some((&id, &first.commit, Phase::Active("first"))))
        .await?;
    let changed = pair
        .submit(
            "ak.relation.update",
            json!({"primary_conflict_domain":old,"relation_id":id,
        "expected_commit_id":first.commit.commit_id,"patch":{"fields.note":"changed"}}),
        )
        .await?;
    pair.check(&old, Some((&id, &changed.commit, Phase::Active("changed"))))
        .await?;

    pair.refuse("ak.relation.tombstone", tombstone(&old, &id, &first.commit))
        .await
        .context("stale revision")?;
    let closed = pair
        .submit(
            "ak.relation.tombstone",
            tombstone(&old, &id, &changed.commit),
        )
        .await?;
    pair.check(&old, Some((&id, &closed.commit, Phase::Tombstoned)))
        .await?;
    pair.refuse(
        "ak.relation.tombstone",
        tombstone(&old, &id, &closed.commit),
    )
    .await
    .context("inactive instance")?;

    let next = pair
        .submit(
            "ak.relation.create",
            json!({"primary_conflict_domain":old,
        "expected_commit_id":closed.commit.commit_id,"relation":assignment(&old,"reborn")}),
        )
        .await?;
    let successor = RelationId::from_event_id(&next.event.event_id);
    ensure!(successor != id, "recreation reused the old instance");
    // Replaying the original close must never close its successor.
    pair.replay(&closed).await?;
    pair.refuse("ak.relation.tombstone", tombstone(&old, &id, &next.commit))
        .await
        .context("old id with current revision")?;
    pair.check(
        &old,
        Some((&successor, &next.commit, Phase::Active("reborn"))),
    )
    .await?;

    pair.check(&new, None).await?;
    let mut replacement = json!({
        "old_primary_conflict_domain":old,"old_relation_id":successor,
        "old_expected_commit_id":next.commit.commit_id,"new_primary_conflict_domain":new,
        "new_expected_commit_id":next.commit.commit_id,"relation":assignment(&new,"reassigned")
    });
    pair.refuse("ak.relation.replace", replacement.clone())
        .await
        .context("unwritten destination with non-null revision")?;
    replacement["new_expected_commit_id"] = Value::Null;
    let moved = pair.submit("ak.relation.replace", replacement).await?;
    let target = RelationId::from_event_id(&moved.event.event_id);
    ensure!(target != successor && target != id);
    pair.check(&old, Some((&successor, &moved.commit, Phase::Tombstoned)))
        .await?;
    pair.check(
        &new,
        Some((&target, &moved.commit, Phase::Active("reassigned"))),
    )
    .await?;

    let erased = pair
        .submit("ak.redaction", json!({"target_ref":target}))
        .await?;
    pair.replay(&erased).await?;
    pair.check(&new, Some((&target, &erased.commit, Phase::Redacted)))
        .await?;
    pair.check(&old, Some((&successor, &moved.commit, Phase::Tombstoned)))
        .await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[serial_test::serial]
async fn current_relation_retains_its_creation_id_across_both_terminal_kinds() -> Result<()> {
    let mut g = heap_future(|| actual_agent_deployment("relation-current-governor")).await?;
    let mut h = heap_future(|| actual_agent_deployment("relation-current-member")).await?;
    ensure!(g.station.service_id() != h.station.service_id() && g.account != h.account);
    g.station
        .restart_with_federation_mesh(&[h.station.url("")])
        .await?;
    h.station
        .restart_with_federation_mesh(&[g.station.url("")])
        .await?;
    let realm: RealmId = live::create_realm_with_join_rule(
        &g.controller,
        "Relation lifecycle",
        "public",
        &[&g.station, &h.station],
    )
    .await?
    .parse()?;
    live::prepare_join(
        &h.controller,
        realm.as_str(),
        &g.station,
        &arkret_identifiers::new_prefixed_uuid7("ak:request:"),
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = h
        .controller
        .author_event(
            realm.as_str(),
            "ak.member.state",
            live::membership_payload(
                realm.as_str(),
                h.account.clone(),
                MembershipPayloadState::Join,
                "Relation member",
            )?,
        )
        .await?;
    let commit =
        live::submit_and_expect_commit(&h.controller, &h.account, &h.controller.device_id, &join)
            .await?;
    let original = heap_future(|| accepted_full_view(&g.controller, &join.event_id)).await?;
    ensure!(
        original.event == join && original.commit == commit,
        "governor and joining station disagree on membership"
    );
    let pair = Pair {
        governor: &g,
        member: &h,
        realm,
    };
    heap_future(|| exercise(&pair)).await
}
