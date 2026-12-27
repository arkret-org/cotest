//! Real authority-cut watch CAS and exact private current reads.

use anyhow::{Context as _, Result, bail, ensure};
use arkret_models_applet::exact_current_state::{
    ExactCurrentState, ExactCurrentStateReadResponseBody,
};
use arkret_models_collaboration::events_payloads::strand::{
    StrandWatchExpectedValue, StrandWatchSetPayload,
};
use arkret_models_collaboration::strand_watch_operations::StrandWatchValue;
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_wire::{
    ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, CommittedEventView, Event,
    EventKind, RealmId, StrandId, StrandWatchLevel, StreamCommit, StreamRef,
};
use reqwest::StatusCode;

use crate::harness::{
    CanonicalJsonBody, TestActorClient, TestServerGroup, expect_api_error, expect_json,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, ensure_never_committed, grant_realm_actions,
    membership_payload, standard_client, station_env, submit_and_expect_commit,
};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;

mod handoff_matrix;
pub(crate) mod owner_transfer;

const GROUP: &str = "strand-watch-current-live";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002361";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002362";

#[derive(Clone)]
pub(crate) struct WatchTarget {
    pub realm_id: RealmId,
    pub strand_id: StrandId,
    pub watcher_actor_id: ActorId,
}

impl WatchTarget {
    pub fn request(
        &self,
    ) -> arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody {
        use arkret_models_applet::exact_current_state::{
            ExactCurrentStateReadRequestBody, ExactCurrentStateSelector,
        };
        use arkret_models_collaboration::strand_watch_operations::{
            StrandWatchCurrentSelector, StrandWatchSelectorKind,
        };
        ExactCurrentStateReadRequestBody {
            stream_ref: StreamRef::Realm {
                realm_id: self.realm_id.clone(),
            },
            selector: ExactCurrentStateSelector::StrandWatch(StrandWatchCurrentSelector {
                kind: StrandWatchSelectorKind::StrandWatch,
                strand_id: self.strand_id.clone(),
                watcher_actor_id: self.watcher_actor_id.clone(),
            }),
        }
    }
}

async fn read(
    client: &TestActorClient,
    target: &WatchTarget,
    generation: u64,
) -> Result<ExactCurrentStateReadResponseBody> {
    let request = &target.request();
    let outcome: ExactCurrentStateReadResponseBody = serde_json::from_value(
        expect_json(
            client
                .post("/_arkret/self/current-state/exact")
                .json(request),
            StatusCode::OK,
        )
        .await?,
    )?;
    outcome
        .validate_for_request(request, generation)
        .map_err(anyhow::Error::msg)?;
    Ok(outcome)
}

pub async fn signed_snapshot(
    client: &TestActorClient,
    realm: &RealmId,
) -> Result<arkret_wire::RealmStateSnapshot> {
    let http = client.sdk();
    let snapshot = http
        .realm_state_snapshot_head(&arkret_wire::StreamRef::Realm {
            realm_id: (realm).clone(),
        })
        .await?;
    let described = http
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    verify_governing_snapshot(client, &described.service_id, &snapshot).await?;
    Ok(snapshot)
}

pub(crate) async fn verify_governing_snapshot(
    client: &TestActorClient,
    governor: &arkret_wire::DidCoreId,
    snapshot: &arkret_wire::RealmStateSnapshot,
) -> Result<()> {
    let http = client.sdk();
    let signer =
        arkret_identity::verification_method_did(snapshot.signature.verification_method.as_str())?;
    let service = arkret_wire::project_did_to_core_id(&signer)?;
    ensure!(
        &service == governor,
        "snapshot signer differs from the serving governing Station"
    );
    let resolution = http.open_service_resolution(&service).await?;
    let document = arkret_identity::authenticated_service_document_at(
        &resolution,
        &service,
        snapshot.signature.created_at,
    )?;
    arkret_identity::validate_verification_method_relationship(
        &document,
        &snapshot.signature.verification_method,
        &signer,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )?;
    let key = arkret_identity::resolve_verification_method_key_from_document(
        &document,
        snapshot.signature.verification_method.as_str(),
    )?
    .public_key;
    let unsigned = arkret_canonical::unsigned_value(snapshot, &["signature"])?;
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &key,
    )?;
    Ok(())
}

fn current(
    outcome: ExactCurrentStateReadResponseBody,
    commit: &StreamCommit,
    value: StrandWatchValue,
) -> Result<()> {
    let ExactCurrentStateReadResponseBody::Present {
        current_state: ExactCurrentState::StrandWatch(result),
        effective_stream_head: stream_head,
        ..
    } = outcome
    else {
        anyhow::bail!("written cell returned never_written");
    };
    ensure!(
        result.value == value
            && result.revision.commit_id == commit.commit_id
            && result.revision.stream_position == commit.stream_position,
        "exact watch value/revision differs from accepted Commit"
    );
    ensure!(
        stream_head.stream_position >= commit.stream_position,
        "read head predates watch"
    );
    Ok(())
}

async fn event(
    client: &TestActorClient,
    realm: &str,
    payload: &StrandWatchSetPayload,
) -> Result<Event> {
    client
        .author_event(
            realm,
            EventKind::StrandWatchSet.as_str(),
            payload.to_value()?,
        )
        .await
}

async fn refused(
    client: &TestActorClient,
    event: &Event,
    status: StatusCode,
    code: &str,
) -> Result<()> {
    let body = crate::publication::initial_submission(event.clone(), "")?;
    expect_api_error(
        client.post("/_arkret/self/events").canonical_json(&body)?,
        status,
        code,
    )
    .await?
    .validate()?;
    ensure_never_committed(
        client,
        &event.event_id,
        std::time::Duration::from_millis(600),
    )
    .await
}

pub async fn run_strand_watch_current_live() -> Result<()> {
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
        standard_client(station, &coauth, "watch-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) = standard_client(station, &coauth, "watch-bob", BOB_DEVICE).await?;
    let realm =
        create_realm_with_join_rule(&alice, "Watch current CAS", "public", &[station]).await?;
    let strand = StrandId::new(alice.default_strand_id(&realm)?)?;
    let request = WatchTarget {
        realm_id: RealmId::new(realm.clone())?,
        strand_id: strand.clone(),
        watcher_actor_id: ActorId::account(alice_account.clone()),
    };
    ensure!(
        matches!(
            read(&alice, &request, 0).await?,
            ExactCurrentStateReadResponseBody::NeverWritten { .. }
        ),
        "fresh selector is not explicitly never_written"
    );
    let premature_revision =
        StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::All, None)
            .with_expected_commit_id(arkret_wire::StreamCommitId::from_digest([1; 32]));
    refused(
        &alice,
        &event(&alice, &realm, &premature_revision).await?,
        StatusCode::CONFLICT,
        "commit_revision_mismatch",
    )
    .await?;
    ensure!(
        matches!(
            read(&alice, &request, 0).await?,
            ExactCurrentStateReadResponseBody::NeverWritten { .. }
        ),
        "failed explicit-null CAS materialized a never-written cell"
    );
    let wrong_station = WatchTarget {
        watcher_actor_id: ActorId::account(arkret_wire::AccountId::new(
            alice_account.principal_id.clone(),
            bob_account.principal_id.clone(),
        )),
        ..request.clone()
    };
    expect_api_error(
        alice
            .post("/_arkret/self/current-state/exact")
            .json(&wrong_station.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    let unknown_strand = WatchTarget {
        strand_id: StrandId::new(
            "ak:strand:AUPBmq7QR4lk0rsMlC7RbEozfyVLQip3G8_BtBgsac5q".to_owned(),
        )?,
        ..request.clone()
    };
    expect_api_error(
        alice
            .post("/_arkret/self/current-state/exact")
            .json(&unknown_strand.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    let other_realm =
        create_realm_with_join_rule(&alice, "Watch foreign strand", "public", &[station]).await?;
    let wrong_realm = WatchTarget {
        realm_id: RealmId::new(other_realm)?,
        ..request.clone()
    };
    expect_api_error(
        alice
            .post("/_arkret/self/current-state/exact")
            .json(&wrong_realm.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    let join = bob
        .author_event(
            &realm,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm,
                bob_account.clone(),
                MembershipPayloadState::Join,
                "watch participant",
            )?,
        )
        .await?;
    submit_and_expect_commit(&bob, &bob_account, BOB_DEVICE, &join).await?;
    expect_api_error(
        bob.post("/_arkret/self/current-state/exact")
            .json(&request.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    let bob_request = WatchTarget {
        watcher_actor_id: ActorId::account(bob_account.clone()),
        ..request.clone()
    };
    expect_api_error(
        alice
            .post("/_arkret/self/current-state/exact")
            .json(&bob_request.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    let initial = StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::All, Some(true));
    let first_event = event(&alice, &realm, &initial).await?;
    let first =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &first_event).await?;
    let first_value = StrandWatchValue::Set(StrandWatchExpectedValue {
        level: StrandWatchLevel::All,
        level_public: Some(true),
    });
    current(read(&alice, &request, 0).await?, &first, first_value)?;
    let first_snapshot = signed_snapshot(&alice, &request.realm_id).await?;
    ensure!(first_snapshot.current_state_entries.iter().any(|entry| matches!(entry,
        arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::StrandWatch { strand_id, watcher_actor_id }, revision, value }
        if strand_id == &request.strand_id && watcher_actor_id == &request.watcher_actor_id
            && revision.commit_id == first.commit_id
            && revision.stream_position == first.stream_position && value == &serde_json::json!({"level":"all","level_public":true})
    )), "signed snapshot omitted or changed the registered complete watch current row");

    for payload in [
        initial.clone(),
        initial
            .clone()
            .with_expected_commit_id(arkret_wire::StreamCommitId::from_digest([2; 32])),
        initial
            .clone()
            .with_expected_commit_id(arkret_wire::StreamCommitId::from_digest([3; 32])),
    ] {
        refused(
            &alice,
            &event(&alice, &realm, &payload).await?,
            StatusCode::CONFLICT,
            "commit_revision_mismatch",
        )
        .await?;
        current(read(&alice, &request, 0).await?, &first, first_value)?;
    }
    let clear = StrandWatchSetPayload::clear(strand.clone())
        .with_expected_commit_id(first.commit_id.clone());
    let clear_event = event(&alice, &realm, &clear).await?;
    let cleared =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &clear_event).await?;
    ensure!(
        cleared.stream_position == first.stream_position + 1,
        "refused CAS advanced stream"
    );
    current(
        read(&alice, &request, 0).await?,
        &cleared,
        StrandWatchValue::Cleared(()),
    )?;
    let body = crate::publication::initial_submission(clear_event.clone(), "")?;
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            alice.post("/_arkret/self/events").canonical_json(&body)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(replay, AuthoritySubmitResponseBody::Accepted { status: AuthorityCommitStatus::Duplicate, commit } if commit == cleared),
        "exact replay changed watch Commit"
    );
    refused(
        &alice,
        &event(&alice, &realm, &initial).await?,
        StatusCode::CONFLICT,
        "commit_revision_mismatch",
    )
    .await?;
    let restored_payload =
        StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::Muted, None)
            .with_expected_commit_id(cleared.commit_id.clone());
    let restored_event = event(&alice, &realm, &restored_payload).await?;
    let restored =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &restored_event).await?;
    ensure!(
        restored.stream_position == cleared.stream_position + 1,
        "replay or failed first-write advanced stream"
    );
    current(
        read(&alice, &request, 0).await?,
        &restored,
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: StrandWatchLevel::Muted,
            level_public: None,
        }),
    )?;

    let private_scan = bob
        .sdk()
        .scan_commit_stream_to_head(
            StreamRef::Realm {
                realm_id: request.realm_id.clone(),
            },
            None,
            1000,
        )
        .await?;
    let watch_view = private_scan
        .committed_events
        .iter()
        .find(|view| view.commit().event_ref == restored_event.event_id)
        .context("joined member scan omitted watch Commit")?;
    ensure!(
        matches!(watch_view, CommittedEventView::Withheld(_)) && watch_view.commit() == &restored,
        "ordinary member scan disclosed a private muted watch Event"
    );
    let private_snapshot = signed_snapshot(&bob, &request.realm_id).await?;
    ensure!(!private_snapshot.current_state_entries.iter().any(|entry| matches!(entry,
        arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::StrandWatch { strand_id, watcher_actor_id }, .. }
        if strand_id == &request.strand_id && watcher_actor_id == &request.watcher_actor_id
    )), "ordinary member signed snapshot disclosed Alice's private muted watch cell");

    let public_payload =
        StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::All, Some(true))
            .with_expected_commit_id(restored.commit_id.clone());
    let public_event = event(&alice, &realm, &public_payload).await?;
    let public_commit =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &public_event).await?;
    let scan = bob
        .sdk()
        .scan_commit_stream_to_head(
            StreamRef::Realm {
                realm_id: request.realm_id.clone(),
            },
            None,
            1000,
        )
        .await?;
    ensure!(
        scan.committed_events
            .iter()
            .any(|view| view.commit().event_ref == public_event.event_id
                && matches!(view, CommittedEventView::Withheld(_))),
        "public opt-in leaked a private muted CAS preimage"
    );
    let public_snapshot = signed_snapshot(&bob, &request.realm_id).await?;
    ensure!(public_snapshot.current_state_entries.iter().any(|entry| matches!(entry,
        arkret_wire::CurrentState::Value { selector: arkret_wire::CurrentSelector::StrandWatch { strand_id, watcher_actor_id }, value, .. }
        if strand_id == &request.strand_id && watcher_actor_id == &request.watcher_actor_id
            && value == &serde_json::json!({"level":"all","level_public":true})
    )), "explicit public opt-in was absent from the member snapshot");
    let next_public =
        StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::Participating, Some(true))
            .with_expected_commit_id(public_commit.commit_id.clone());
    let next_public_event = event(&alice, &realm, &next_public).await?;
    let next_public_commit =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &next_public_event).await?;
    let scan = bob
        .sdk()
        .scan_commit_stream_to_head(
            StreamRef::Realm {
                realm_id: request.realm_id.clone(),
            },
            None,
            1000,
        )
        .await?;
    ensure!(
        scan.committed_events
            .iter()
            .any(|view| view.commit().event_ref == next_public_event.event_id
                && matches!(view, CommittedEventView::Full(_))),
        "fully public watch transition was withheld"
    );

    let bob_payload = StrandWatchSetPayload::set(strand, StrandWatchLevel::Participating, None);
    let no_grant = event(&bob, &realm, &bob_payload).await?;
    refused(&bob, &no_grant, StatusCode::FORBIDDEN, "capability_denied").await?;
    grant_realm_actions(
        &alice,
        station,
        &realm,
        &bob_account,
        &["ak.strand.watch.set"],
    )
    .await?;
    let bob_event = event(&bob, &realm, &bob_payload).await?;
    let bob_commit = submit_and_expect_commit(&bob, &bob_account, BOB_DEVICE, &bob_event).await?;
    current(
        read(&bob, &bob_request, 0).await?,
        &bob_commit,
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: StrandWatchLevel::Participating,
            level_public: None,
        }),
    )?;
    let leave = bob
        .author_event(
            &realm,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm,
                bob_account.clone(),
                MembershipPayloadState::Leave,
                "watch access revoked",
            )?,
        )
        .await?;
    let leave_commit = submit_and_expect_commit(&bob, &bob_account, BOB_DEVICE, &leave).await?;
    expect_api_error(
        bob.post("/_arkret/self/current-state/exact")
            .json(&bob_request.request()),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    let revoked_payload = bob_payload.with_expected_commit_id(bob_commit.commit_id.clone());
    let revoked_event = event(&bob, &realm, &revoked_payload).await?;
    refused(
        &bob,
        &revoked_event,
        StatusCode::FORBIDDEN,
        "capability_denied",
    )
    .await?;
    let final_payload = StrandWatchSetPayload::clear(request.strand_id.clone())
        .with_expected_commit_id(next_public_commit.commit_id.clone());
    let final_event = event(&alice, &realm, &final_payload).await?;
    let final_commit =
        submit_and_expect_commit(&alice, &alice_account, ALICE_DEVICE, &final_event).await?;
    ensure!(
        final_commit.stream_position == leave_commit.stream_position + 1,
        "revoked writer advanced the Realm Commit stream"
    );
    current(
        read(&alice, &request, 0).await?,
        &final_commit,
        StrandWatchValue::Cleared(()),
    )?;
    let visible = alice
        .sdk()
        .committed_event_get(&final_event.event_id)
        .await?;
    ensure!(
        visible.commit() == &final_commit,
        "Alice cannot read the accepted next Commit"
    );
    expect_api_error(
        alice.get(&format!(
            "/_arkret/self/committed-events/{}",
            revoked_event.event_id.as_str()
        )),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    let race = [StrandWatchLevel::All, StrandWatchLevel::Participating];
    let mut candidates = Vec::new();
    for level in race {
        candidates.push(
            event(
                &alice,
                &realm,
                &StrandWatchSetPayload::set(request.strand_id.clone(), level, None)
                    .with_expected_commit_id(final_commit.commit_id.clone()),
            )
            .await?,
        );
    }
    let first = alice.post("/_arkret/self/events").canonical_json(
        &arkret_wire::EventAdmissionSubmission::new(candidates[0].clone()),
    )?;
    let second = alice.post("/_arkret/self/events").canonical_json(
        &arkret_wire::EventAdmissionSubmission::new(candidates[1].clone()),
    )?;
    let (first, second) = tokio::join!(first.send(), second.send());
    let replies = [first?, second?];
    let mut winner = None;
    let mut loser = None;
    for (index, reply) in replies.into_iter().enumerate() {
        match reply.status() {
            StatusCode::OK => {
                let outcome: AuthoritySubmitResponseBody = reply.json().await?;
                let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
                    bail!("CAS race was not committed");
                };
                ensure!(
                    winner.replace((index, commit)).is_none(),
                    "both competing CAS writes won"
                );
            }
            StatusCode::CONFLICT => {
                let problem: serde_json::Value = reply.json().await?;
                ensure!(
                    problem["type"] == "https://arkret.org/problems/failed_precondition"
                        && problem["status"] == 409
                        && problem["reason_code"] == "commit_revision_mismatch"
                        && problem["recovery_class"] == "resync_state_and_rebase",
                    "unexpected CAS race conflict: {problem}"
                );
                loser = Some(index);
            }
            StatusCode::SERVICE_UNAVAILABLE => {
                let problem: serde_json::Value = reply.json().await?;
                ensure!(
                    problem["type"] == "https://arkret.org/problems/temporarily_unavailable",
                    "unexpected CAS race availability refusal: {problem}"
                );
                // Ordering is assigned by the Station. A candidate made on
                // an older head stays unknown until its exact retry rechecks CAS.
                let retry = alice
                    .post("/_arkret/self/events")
                    .canonical_json(&arkret_wire::EventAdmissionSubmission::new(
                        candidates[index].clone(),
                    ))?
                    .send()
                    .await?;
                ensure!(
                    retry.status() == StatusCode::CONFLICT,
                    "exact CAS loser retry was not rejected"
                );
                let problem: serde_json::Value = retry.json().await?;
                ensure!(
                    problem["type"] == "https://arkret.org/problems/failed_precondition"
                        && problem["status"] == 409
                        && problem["reason_code"] == "commit_revision_mismatch"
                        && problem["recovery_class"] == "resync_state_and_rebase",
                    "exact CAS loser retry did not re-evaluate the current value: {problem}"
                );
                loser = Some(index);
            }
            status => bail!(
                "unexpected CAS race response: {status} {}",
                reply.text().await?
            ),
        }
    }
    let (index, commit) = winner.context("CAS race has no winner")?;
    let loser = loser.context("CAS race has no loser")?;
    ensure!(
        commit.stream_position == final_commit.stream_position + 1,
        "competing loser occupied a Commit position"
    );
    current(
        read(&alice, &request, 0).await?,
        &commit,
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: race[index],
            level_public: None,
        }),
    )?;
    expect_api_error(
        alice.get(&format!(
            "/_arkret/self/committed-events/{}",
            candidates[loser].event_id
        )),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;
    println!(
        "[watch-cas-race] actual_concurrent_requests=2 single_commit=1 losing_original_absent=1"
    );
    Ok(())
}

/// Native own-Actor reads and the retained owner-transfer protocol are independent.
pub async fn run_strand_watch_handoff_live() -> Result<()> {
    run_native_handoff(false, true).await
}
pub async fn run_owner_transfer_peer_live() -> Result<()> {
    run_native_handoff(true, false).await
}
pub async fn run_owner_transfer_handoff_live() -> Result<()> {
    run_native_handoff(true, true).await
}

async fn run_native_handoff(owner_transfer: bool, handoff: bool) -> Result<()> {
    let cross_station = true;
    let scenario = if owner_transfer && handoff {
        "owner-transfer-three-station-handoff-live"
    } else if owner_transfer {
        "owner-transfer-two-station-peer-live"
    } else {
        "own-watch-three-station-handoff-live"
    };
    use super::_helpers::coauth_bootstrap::coauth_with_db_available;
    use super::_helpers::native_account::NativeAccountProvisioner;
    use crate::harness::deployment::actual_agent_deployment_configured;
    use crate::harness::external_binary::{COLAND_SPEC, locate_external_binary};

    if !coauth_with_db_available() || locate_external_binary(&COLAND_SPEC).is_none() {
        return skip_or_fail(scenario, "native Station and Account Authority required");
    }
    let mut group = Vec::new();
    let mut databases = Vec::new();
    for index in 0..1 + usize::from(cross_station) + usize::from(handoff) {
        let label = format!("{scenario}-{index}");
        let deployment = crate::harness::heap_future(|| {
            actual_agent_deployment_configured(&label, false, None, &[])
        })
        .await?;
        let database = deployment
            .station
            .configured_database_url()
            .context("native Station DB")?
            .to_owned();
        ensure!(
            !databases.contains(&database),
            "stations share their database"
        );
        databases.push(database);
        group.push(deployment);
    }
    if cross_station {
        let endpoints: Vec<_> = group
            .iter()
            .map(|node| {
                format!(
                    "{}|{}|{}",
                    node.station.base_url(),
                    node.station.service_id(),
                    node.station.trust_domain()
                )
            })
            .collect();
        for (index, node) in group.iter_mut().enumerate() {
            let peers = endpoints
                .iter()
                .enumerate()
                .filter(|(ordinal, _)| *ordinal != index)
                .map(|(_, endpoint)| endpoint.clone())
                .collect::<Vec<_>>();
            node.station.restart_with_federation_mesh(&peers).await?;
        }
    }
    let relay_governor = if cross_station {
        Some(group[1].station.install_scan_gap_relay().await?)
    } else {
        None
    };
    let station = &group[0].station;
    let governor_index = usize::from(cross_station);
    let governor = &group[governor_index].station;
    let (alice, alice_account) = (group[0].controller.clone(), group[0].account.clone());
    let (bob, bob_account) = NativeAccountProvisioner::new(&group[0])
        .provision(station, "own-watch-bob", BOB_DEVICE)
        .await?;
    let governing_controller = group[governor_index].controller.clone();
    let controller = &governing_controller;
    let services = if handoff {
        vec![station, governor, &group[2].station]
    } else if cross_station {
        vec![station, governor]
    } else {
        vec![station]
    };
    let realm = create_realm_with_join_rule(
        controller,
        "Own Watch and owner transfer",
        "public",
        &services,
    )
    .await?;
    let strand = StrandId::new(controller.default_strand_id(&realm)?)?;
    let joining = if cross_station {
        vec![
            (&alice, &alice_account, alice.device_id.as_str()),
            (&bob, &bob_account, bob.device_id.as_str()),
        ]
    } else {
        vec![(&bob, &bob_account, bob.device_id.as_str())]
    };
    for (index, (joining, joining_account, joining_device)) in joining.into_iter().enumerate() {
        if cross_station {
            crate::scenarios::human_device_producer_live::prepare_join(
                joining,
                &realm,
                governor,
                &format!("ak:request:019b0000-0000-7000-8000-{:012}", 2368 + index),
                arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent::MemberJoin,
            )
            .await?;
        }
        let joined = joining
            .author_event(
                &realm,
                EventKind::MemberState.as_str(),
                membership_payload(
                    &realm,
                    joining_account.clone(),
                    MembershipPayloadState::Join,
                    "own Watch member",
                )?,
            )
            .await?;
        submit_and_expect_commit(joining, joining_account, joining_device, &joined).await?;
    }
    if owner_transfer && !handoff {
        return owner_transfer::run(&mut group, controller, &bob, &realm, 1, &databases[1]).await;
    }
    grant_realm_actions(
        controller,
        governor,
        &realm,
        &bob_account,
        &["ak.strand.watch.set"],
    )
    .await?;
    let original = event(
        &bob,
        &realm,
        &StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::Participating, None),
    )
    .await?;
    let accepted = submit_and_expect_commit(&bob, &bob_account, &bob.device_id, &original).await?;
    handoff_matrix::run(
        &mut group,
        &relay_governor.as_ref().context("governor relay")?.control(),
        &databases[1],
        &databases[2],
        controller,
        &bob,
        &realm,
        &strand,
        &original,
        &accepted,
        owner_transfer,
    )
    .await
}
