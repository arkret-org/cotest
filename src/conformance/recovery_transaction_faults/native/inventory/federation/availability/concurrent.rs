//! Two independent authorized Devices submit competing ordinary exclusion Commits.
use arkret_event_draft::EventPayloadExt as _;
use arkret_wire::AccountId;
use reqwest::StatusCode;

use super::super::super::rekey::{check_current, successor};
use super::*;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::additional_controller;

struct Candidate<'a> {
    author: &'a Member,
    event: Event,
    body: Vec<u8>,
    idempotency_key: arkret_wire::UuidV7,
}

impl<'a> Candidate<'a> {
    async fn prepare(
        author: &'a Member,
        group: &mut ArkretMlsGroup,
        old: &Member,
        base: &MlsGroupValue,
    ) -> Result<Self> {
        let submission = remove_candidate(author, group, old, base).await?;
        let event = submission.commit_event.clone();
        let request = SelfAuthoritySubmitRequestBody::MlsCommit(submission);
        request.validate()?;
        Ok(Self {
            author,
            event,
            idempotency_key: request
                .http_idempotency_key()
                .context("MLS exact retry identity")?,
            body: arkret_canonical::canonical_json_bytes(&request.http_body())?,
        })
    }

    fn request(&self) -> reqwest::RequestBuilder {
        self.author
            .client
            .post("/_arkret/self/events")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                "Idempotency-Key",
                self.idempotency_key.as_uuid().to_string(),
            )
            .body(self.body.clone())
    }
}

fn check_losing_response(status: StatusCode, body: &[u8], first_attempt: bool) -> Result<()> {
    let value: Value = serde_json::from_slice(body)?;
    let detail = value["detail"].as_str().unwrap_or_default();
    let head_advanced = first_attempt
        && status == StatusCode::SERVICE_UNAVAILABLE
        && value["type"] == "https://arkret.org/problems/temporarily_unavailable"
        && (detail.starts_with("stream head advanced to position ")
            || detail.contains("deadlock detected"));
    let binding_changed = status == StatusCode::CONFLICT
        && (value["reason_code"] == "governance_binding_mismatch"
            || value["type"] == "https://arkret.org/problems/governance_binding_mismatch");
    ensure!(
        head_advanced || binding_changed,
        "unexpected competition response {status} {value}"
    );
    eprintln!("losing attempt first={first_attempt}: {status} {value}");
    Ok(())
}

fn exact_receipt(status: StatusCode, body: &[u8], winner: &CommittedEventFullView) -> Result<()> {
    ensure!(
        status == StatusCode::OK,
        "winner returned {status} {}",
        String::from_utf8_lossy(body)
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_slice(body)?;
    ensure!(
        matches!(outcome, AuthoritySubmitResponseBody::Accepted{commit,..} if commit == winner.commit),
        "replay did not return the original signed winner"
    );
    Ok(())
}

pub(super) async fn run(
    governor: &mut ActualAgentDeployment,
    departing: &ActualAgentDeployment,
    retained: &ActualAgentDeployment,
) -> Result<()> {
    let owner = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let old = Member::from_client(departing.controller.clone(), departing.account.clone())?;
    let observer = Member::from_client(retained.controller.clone(), retained.account.clone())?;
    let client = additional_controller(
        governor,
        "bob",
        "ak:device:01904100-0000-7000-8000-000000001156",
    )
    .await?;
    let account = AccountId::new(
        client
            .principal
            .as_ref()
            .context("second founding Device")?
            .core_id
            .clone(),
        governor.station.service_id().clone(),
    );
    let other = Member::from_client(client, account)?;
    ensure!(
        owner.actor != other.actor
            && owner.device != other.device
            && owner.key.verifying_key() != other.key.verifying_key()
    );
    let db = governor
        .station
        .owned_database_url()
        .context("governor database")?
        .to_owned();
    let replica = retained
        .station
        .owned_database_url()
        .context("retained database")?;
    let third_db = departing
        .station
        .owned_database_url()
        .context("departing database")?;
    ensure!(db != replica && db != third_db && replica != third_db);
    let (realm, strand) = create_visible(
        governor,
        &[departing, retained],
        "Concurrent authorized Removes",
    )
    .await?;
    let old_join = join(departing, governor, &realm).await?;
    let observer_join = join(retained, governor, &realm).await?;
    let admitted = owner
        .client
        .add_member(realm.as_str(), &other.client)
        .await
        .context("admit the second committer")?;
    let other_join = human::wait_for_committed(
        &owner.client,
        &crate::harness::submitted_event_id(&admitted)?,
    )
    .await?;
    let grant = owner
        .client
        .grant_realm_actions_to_client(
            realm.as_str(),
            &other.client,
            &["ak.event.read", "ak.message.create", "ak.mls.commit"],
        )
        .await?;
    let (mut a, ..) = activate(&owner, &realm).await?;
    let (mut b, first, _) = add_with_join(
        &owner,
        &governor.station,
        &other,
        &governor.station,
        &mut a,
        &current(&owner, &realm).await?,
        &[&owner, &other],
        AdmissionBasis::Preactivation(other_join.commit()),
    )
    .await
    .context("first committer admits the second leaf")?;
    let base = current(&other, &realm).await?;
    let (_, second, _) = add_with_join(
        &other,
        &governor.station,
        &old,
        &departing.station,
        &mut b,
        &base,
        &[&owner, &other, &old],
        AdmissionBasis::Preactivation(&old_join),
    )
    .await
    .context("second committer admits the departing leaf")?;
    a.install_accepted_commit(&second, &base)?;
    install_bindings(&mut a, &[&owner, &other, &old]).await?;
    for (view, member) in [(&first, &owner), (&second, &other)] {
        ensure!(view.event.actor_id == member.actor);
        human::ensure_commit_signed_by(&view.commit, &governor.station)?;
    }
    let base = current(&owner, &realm).await?;
    let roster = [&owner, &other, &old, &observer];
    let (mut reader, last, _) = add_with_join(
        &owner,
        &governor.station,
        &observer,
        &retained.station,
        &mut a,
        &base,
        &roster,
        AdmissionBasis::Preactivation(&observer_join),
    )
    .await
    .context("admit independent writer on retained Station")?;
    b.install_accepted_commit(&last, &base)?;
    install_bindings(&mut b, &roster).await?;
    let head = &last.event.event_id;
    submit_and_open(
        &observer,
        &owner,
        &mut reader,
        &mut a,
        &realm,
        &strand,
        head,
        "writer before exclusion",
    )
    .await?;
    let kick = owner
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                old.account.clone(),
                MembershipPayloadState::Ban,
                "remove key holder",
            )?,
        )
        .await?;
    let kick = human::submit_and_expect_commit(
        &owner.client,
        &owner.account,
        owner.device.as_str(),
        &kick,
    )
    .await?;
    human::wait_for_committed(&observer.client, &kick.event_ref).await?;
    let dirty = current(&owner, &realm).await?;
    ensure!(
        dirty.current_mls_commit_event_ref == *head
            && dirty.epoch == a.epoch()
            && dirty.epoch == b.epoch()
            && dirty.current_key_access_revision > dirty.covered_key_access_revision
    );
    let (paused, _) = message(
        &observer,
        &mut reader,
        &realm,
        &strand,
        head,
        "attempt while exclusion is pending",
    )
    .await?;
    let (status, reason) = response(&observer, &paused).await?;
    ensure!(
        status == StatusCode::CONFLICT
            && (reason["reason_code"] == "epoch_update_required"
                || reason["type"] == "https://arkret.org/problems/epoch_update_required"),
        "independent writer got {status} {reason}"
    );
    ensure!(occurrences(&db, &paused.event_id).await? == (0, 0));
    eprintln!(
        "realm={realm} grant={grant} qualified Adds={} / {} paused event={} {status} {reason}",
        first.commit.commit_id, second.commit.commit_id, paused.event_id
    );

    let left = Candidate::prepare(&owner, &mut a, &old, &dirty)
        .await
        .context("prepare first signed Remove")?;
    let right = Candidate::prepare(&other, &mut b, &old, &dirty)
        .await
        .context("prepare second signed Remove")?;
    let (lp, rp) = (left.event.as_mls_commit()?, right.event.as_mls_commit()?);
    ensure!(
        left.event.event_id != right.event.event_id
            && lp.commit_digest() != rp.commit_digest()
            && lp.governance_binding() == rp.governance_binding()
            && lp.base_group_state_ref() == head
            && lp.base_epoch() == dirty.epoch
            && lp.next_epoch() == dirty.epoch + 1
    );
    let (info, tree) = reader.public_group_state_bytes()?;
    for (author, payload) in [(&owner, &lp), (&other, &rp)] {
        let mut tracker = arkret::MlsPublicGroupTracker::from_external(
            &info,
            &tree,
            reader.group_id().as_str(),
            dirty.epoch,
        )?;
        let transition = tracker.process_public_handshake(&arkret_canonical::base64url_decode(
            payload.commit_base64url(),
        )?)?;
        ensure!(
            matches!(transition, arkret_mls::MlsPublicHandshakeTransition::Commit { sender_leaf:Some(ref leaf), .. } if leaf.actor_id == author.actor)
        );
        ensure!(
            tracker.epoch() == dirty.epoch + 1
                && tracker.governance_binding()? == *payload.governance_binding()
        );
        let leaves = tracker.leaves()?;
        ensure!(leaves.len() == 3 && !leaves.iter().any(|leaf| leaf.actor_id == old.actor));
    }
    let journal = tempfile::tempdir()?;
    for (candidate, group, name) in [(&left, &mut a, "left"), (&right, &mut b, "right")] {
        std::fs::write(
            journal.path().join(format!("{name}.request")),
            &candidate.body,
        )?;
        crate::scenarios::agent_runtime_live::durable_group(
            group,
            &journal.path().join(format!("{name}.json")),
        )?;
    }
    check_current(&db, &dirty).await?;
    let gate = tokio::sync::Barrier::new(2);
    let (l, r) = tokio::try_join!(
        crate::harness::relay_without_receipt(left.request(), Some(&gate)),
        crate::harness::relay_without_receipt(right.request(), Some(&gate)),
    )?;
    // Select the winner independently of both responses captured at the relays.
    let left_rows = occurrences(&db, &left.event.event_id).await?;
    let right_rows = occurrences(&db, &right.event.event_id).await?;
    eprintln!(
        "base={head} epoch={} revision={} proposals {} {} rows={left_rows:?} / {} {} rows={right_rows:?}",
        dirty.epoch,
        dirty.current_key_access_revision,
        left.event.event_id,
        l.0,
        right.event.event_id,
        r.0
    );
    let (won, lost, won_wire, lost_wire) = match (left_rows, right_rows) {
        ((1, 1), (0, 0)) => (&left, &right, l, r),
        ((0, 0), (1, 1)) => (&right, &left, r, l),
        rows => anyhow::bail!(
            "expected one accepted transition: {rows:?}, relay bodies {} / {}",
            String::from_utf8_lossy(&l.1),
            String::from_utf8_lossy(&r.1)
        ),
    };
    let winner = accepted_full_view(&owner.client, &won.event.event_id).await?;
    ensure!(winner.event == won.event);
    human::ensure_commit_signed_by(&winner.commit, &governor.station)?;
    exact_receipt(won_wire.0, &won_wire.1, &winner)?;
    check_losing_response(lost_wire.0, &lost_wire.1, true)?;
    let expected = successor(&dirty, &winner)?;
    ensure!(
        expected.epoch == dirty.epoch + 1
            && expected.covered_key_access_revision == dirty.current_key_access_revision
    );
    let (winning_group, losing_group, loser_name) = if won.event.event_id == left.event.event_id {
        (&mut a, &b, "right")
    } else {
        (&mut b, &a, "left")
    };
    // A retryable response or request-level Problem cannot retire the local pending candidate.
    ensure!(losing_group.has_pending_commit() && losing_group.epoch() == dirty.epoch);
    human::wait_for_committed(&observer.client, &won.event.event_id).await?;
    for group in [&mut *winning_group, &mut reader] {
        group.install_accepted_commit(&winner, &dirty)?;
        install_bindings(group, &[&owner, &other, &observer]).await?;
        ensure!(group.epoch() == expected.epoch);
    }
    for restarted in [false, true] {
        if restarted {
            governor.station.restart_external_process().await?;
        }
        for m in [&owner, &other, &observer] {
            let applied = current(m, &realm).await?;
            ensure!(applied == expected);
            ensure!(
                accepted_full_view(&m.client, &applied.current_mls_commit_event_ref).await?
                    == winner
            );
        }
        let replay = won.request().send().await?;
        exact_receipt(replay.status(), &replay.bytes().await?, &winner)?;
        let replay = lost.request().send().await?;
        check_losing_response(replay.status(), &replay.bytes().await?, false)?;
        ensure!(std::fs::read(journal.path().join(format!("{loser_name}.request")))? == lost.body);
        let sent = submit_and_open(
            &observer,
            won.author,
            &mut reader,
            winning_group,
            &realm,
            &strand,
            &won.event.event_id,
            if restarted {
                "writer after governor restart"
            } else {
                "writer after exclusion"
            },
        )
        .await?;
        for store in [&db[..], replica] {
            unique_winner(store, &winner).await?;
            ensure!(
                occurrences(store, &lost.event.event_id).await? == (0, 0)
                    && occurrences(store, &paused.event_id).await? == (0, 0)
            );
        }
        check_current(&db, &expected).await?;
        eprintln!(
            "restarted={restarted} winner={} loser={} epoch={} message={} identical original receipt, G/C winner=(1,1) loser=(0,0)",
            winner.commit.commit_id, lost.event.event_id, expected.epoch, sent.event_ref
        );
    }
    Ok(())
}
