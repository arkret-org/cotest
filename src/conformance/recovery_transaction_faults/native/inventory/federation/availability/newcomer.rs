//! Three independent native Stations, with membership admitted after group activation.
use super::*;

#[allow(clippy::too_many_arguments)]
async fn exchange(
    owner: &Member,
    peer: &Member,
    owner_group: &mut ArkretMlsGroup,
    peer_group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    head: &EventId,
    phase: &str,
) -> Result<EventId> {
    let forward = submit_and_open(
        owner,
        peer,
        owner_group,
        peer_group,
        realm,
        strand,
        head,
        &format!("governor to retained member {phase}"),
    )
    .await?;
    let reverse = submit_and_open(
        peer,
        owner,
        peer_group,
        owner_group,
        realm,
        strand,
        head,
        &format!("retained member to governor {phase}"),
    )
    .await?;
    eprintln!(
        "{phase}: both stations decrypted, {} / {}",
        forward.event_ref, reverse.event_ref
    );
    Ok(forward.event_ref)
}

pub(super) async fn run(
    governor: &ActualAgentDeployment,
    home: &ActualAgentDeployment,
    third: &ActualAgentDeployment,
    lag: crate::harness::ScanGapControl,
) -> Result<()> {
    let mut outcomes = Vec::new();
    for leave in [true, false] {
        let scenario = crate::harness::heap_future(|| run_case(governor, home, third, leave, &lag)).await;
        if let Err(cause) = scenario {
            let branch = if leave {
                "leave before Add"
            } else {
                "first authorized Add"
            };
            eprintln!("{branch}: {cause:#}");
            outcomes.push(format!("{branch}: {cause:#}"));
        }
    }
    ensure!(outcomes.is_empty(), "{}", outcomes.join(" | "));
    Ok(())
}

async fn run_case(
    governor: &ActualAgentDeployment,
    home: &ActualAgentDeployment,
    third: &ActualAgentDeployment,
    leave: bool,
    lag: &crate::harness::ScanGapControl,
) -> Result<()> {
    let owner = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let newcomer = Member::from_client(home.controller.clone(), home.account.clone())?;
    let peer = Member::from_client(third.controller.clone(), third.account.clone())?;
    let db = governor
        .station
        .owned_database_url()
        .context("governor database")?;
    let title = if leave {
        "Leave before the first Welcome"
    } else {
        "Read from the first winning Add"
    };
    let (realm, strand) = create_visible(governor, &[third, home], title).await?;
    let original_join = join(third, governor, &realm).await?;
    owner.client.grant_realm_actions_to_client(realm.as_str(), &peer.client, &["ak.mls.commit"]).await?;
    let (mut group, ..) = activate(&owner, &realm).await?;
    let (mut peer_group, founding_add) = add_with_join(
        &owner,
        &governor.station,
        &peer,
        &third.station,
        &mut group,
        &current(&owner, &realm).await?,
        &[&owner, &peer],
        if leave { 41 } else { 46 },
        Some(AdmissionBasis::Preactivation(&original_join)),
    )
    .await?;
    let base = current(&owner, &realm).await?;
    let head = &founding_add.event.event_id;
    let before_join = exchange(
        &owner,
        &peer,
        &mut group,
        &mut peer_group,
        &realm,
        &strand,
        head,
        "before membership",
    )
    .await?;
    let admitted = admission::join(&governor.station,&owner,&peer,&newcomer,&base,&realm,Some(lag.clone())).await?;
    ensure!(
        current(&owner, &realm).await? == base,
        "membership join changed the accepted MLS baseline"
    );
    ensure!(!group.member_actor_ids()?.contains(&newcomer.actor));
    let before_add = exchange(
        &owner,
        &peer,
        &mut group,
        &mut peer_group,
        &realm,
        &strand,
        head,
        "joined without a leaf",
    )
    .await?;
    let snapshot = peer_group.export_state_record()?;
    ensure!(
        !mls::recipient_welcomes(&newcomer.client)
            .await?
            .0
            .iter()
            .any(|w| w.realm_id == realm)
    );
    if leave {
        // The package has already been claimed. Freeze an actual signed but unsubmitted Add.
        let _identity = welcome::publish_one(&newcomer).await?;
        let (claims, ..) = admission::claim(&peer,&third.station,&newcomer,&home.station,&admitted).await?;
        let mut candidate =
            ArkretMlsGroup::restore_from_state_record(&peer_group.export_state_record()?)?;
        let (late, delivery) =
            prepare_add(&peer, &newcomer, &mut candidate, &base, &claims.claims[0]).await?;
        exchange(
            &owner,
            &peer,
            &mut group,
            &mut peer_group,
            &realm,
            &strand,
            head,
            "while a KeyPackage claim is outstanding",
        )
        .await?;
        let departure = newcomer
            .client
            .author_event(
                realm.as_str(),
                EventKind::MemberState.as_str(),
                human::membership_payload(
                    realm.as_str(),
                    newcomer.account.clone(),
                    MembershipPayloadState::Leave,
                    "leave before any Add was accepted",
                )?,
            )
            .await?;
        let accepted = human::submit_and_expect_commit(
            &newcomer.client,
            &newcomer.account,
            newcomer.device.as_str(),
            &departure,
        )
        .await?;
        human::ensure_commit_signed_by(&accepted, &governor.station)?;
        ensure!(
            current(&owner, &realm).await? == base,
            "unkeyed leave changed the accepted group"
        );
        let request = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
            approval_signatures: None,

            recovery_source: None,
            commit_event: late.clone(),
            welcomes: vec![delivery],
            idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
        });
        let (status, reason) = mls::post_json(&peer.client, &request).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && reason["type"] == "https://arkret.org/problems/failed_precondition",
            "late Add returned {status} {reason}"
        );
        ensure!(occurrences(db, &late.event_id).await? == (0, 0));
        ensure!(current(&owner, &realm).await? == base);
        let membership_id = accepted.commit_id.to_string();
        let (cut, epoch, tree, held, revision): (String, i64, String, String, i64) = query(db, move |db| {
            let row = db.query_one("SELECT mls_event_ref,epoch,public_tree_ref,access_at_departure,key_access_revision
                FROM mls_membership_departures WHERE membership_commit_id=$1", &[&membership_id])?;
            Ok((row.get(0),row.get(1),row.get(2),row.get(3),row.get(4)))
        }).await?;
        ensure!(
            cut == head.as_str()
                && epoch == i64::try_from(base.epoch)?
                && held == "absent"
                && tree == base.public_tree_ref.as_str()
                && revision == i64::try_from(base.current_key_access_revision)?
        );
        exchange(
            &owner,
            &peer,
            &mut group,
            &mut peer_group,
            &realm,
            &strand,
            head,
            "after unkeyed departure and late Add rejection",
        )
        .await?;
        ensure!(
            !mls::recipient_welcomes(&newcomer.client)
                .await?
                .0
                .iter()
                .any(|w| w.realm_id == realm)
        );
        eprintln!(
            "unkeyed departure {}: membership {} -> {}; tree {} epoch {epoch} revision {revision}; late Add {status}, 0 events / 0 commits",
            realm, admitted.join.commit_id, accepted.commit_id, head
        );
        // C retains the original reservation across membership generations.
        // Rejoining must not make the frozen claim eligible again.
        let readmitted = admission::join(&governor.station,&owner,&peer,&newcomer,&base,&realm,None).await?;
        let mut replay = request.clone();
        if let SelfAuthoritySubmitRequestBody::MlsCommit(ref mut mls) = replay {
            mls.idempotency_key = arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?;
        }
        let (status, reason) = mls::post_json(&peer.client, &replay).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && reason["type"] == "https://arkret.org/problems/failed_precondition",
            "old reservation after rejoin: {status} {reason}"
        );
        ensure!(
            current(&owner, &realm).await? == base
                && occurrences(db, &late.event_id).await? == (0, 0)
        );
        let (_, fresh) = add_with_join(
            &peer,
            &third.station,
            &newcomer,
            &home.station,
            &mut peer_group,
            &base,
            &[&owner, &peer, &newcomer],
            51, Some(AdmissionBasis::Reserved(&readmitted)),
        )
        .await?;
        unique_winner(db, &fresh).await?;
        eprintln!(
            "rejoin {}: old reservation refused; fresh remote-committer receipt won {}",
            readmitted.join.commit_id, fresh.commit.commit_id
        );
    } else {
        let (mut joined, winner) = add_with_join(
            &peer,
            &third.station,
            &newcomer,
            &home.station,
            &mut peer_group,
            &base,
            &[&owner, &peer, &newcomer],
            48, Some(AdmissionBasis::Reserved(&admitted)),
        )
        .await
        .context("admit the new member and install its authorized Welcome")?;
        human::wait_for_committed(&owner.client, &winner.event.event_id).await?;
        group.install_accepted_commit(&winner, &base)?;
        install_bindings(&mut group, &[&owner, &peer, &newcomer]).await?;
        let next = current(&owner, &realm).await?;
        human::ensure_commit_signed_by(&winner.commit, &governor.station)?;
        unique_winner(db, &winner).await?;
        ensure!(
            next.current_mls_commit_event_ref == winner.event.event_id
                && next.epoch == base.epoch + 1
                && next.current_key_access_revision == base.current_key_access_revision
        );
        let prior_group = ArkretMlsGroup::restore_from_state_record(&snapshot)?;
        for event in [&before_join, &before_add] {
            require_unreadable(&peer, &prior_group, &owner, &mut joined, event)
                .await
                .with_context(|| format!("open prior ciphertext {event} with the newcomer"))?;
        }
        let first = exchange(
            &peer,
            &newcomer,
            &mut peer_group,
            &mut joined,
            &realm,
            &strand,
            &winner.event.event_id,
            "new member after winning Add",
        )
        .await
        .context("deliver and decrypt in the newly authorized epoch")?;
        exchange(
            &owner,
            &peer,
            &mut group,
            &mut peer_group,
            &realm,
            &strand,
            &winner.event.event_id,
            "original members after winning Add",
        )
        .await?;
        eprintln!(
            "first authorized epoch {} -> {}, winning Add {}, first readable {}; two earlier ciphertexts refused",
            base.epoch, next.epoch, winner.commit.commit_id, first
        );
    }
    Ok(())
}
