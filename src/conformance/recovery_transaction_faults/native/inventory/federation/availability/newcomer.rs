//! Three independent native Stations, with membership admitted after group activation.
use super::*;

fn verify_winning_claim(
    record: &arkret_models_crypto::KeyPackageClaimRecord,
    join: &arkret_wire::StreamCommit,
    winner: &CommittedEventFullView,
) -> Result<()> {
    let proof = &record.claim_attestation;
    ensure!(
        proof.target_membership_commit_id.as_ref() == Some(&join.commit_id),
        "winning Add used a claim for a different join"
    );
    if std::env::var_os("COTEST_MLS_REQUIRE_INVERTED_CLOCKS").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        ensure!(
            proof.claimed_at > winner.commit.committed_at,
            "expected H's signed claim time {} to exceed G's accepted time {} for join {}",
            proof.claimed_at,
            winner.commit.committed_at,
            join.commit_id
        );
        eprintln!(
            "signed claim {} precedes arrival at G by event order, H timestamp {}ms ahead of winning commit {}",
            join.commit_id,
            proof.claimed_at.as_millisecond() - winner.commit.committed_at.as_millisecond(),
            winner.commit.commit_id
        );
    }
    Ok(())
}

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

// Enrol each controller while its own authentication is fresh. Provisioning
// two further sites and checking executable hashes can outlast that window.
pub(super) async fn enroll(home: &ActualAgentDeployment) -> Result<()> {
    let principal = home
        .controller
        .principal
        .as_ref()
        .context("controller custody")?;
    let method = arkret::DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let sdk = home.controller.sdk();
    let own_station = sdk
        .own_station_result_client()?
        .context("controller native session")?;
    crate::harness::heap_future(|| {
        crate::scenarios::agent_runtime_live::ensure_controller_recovery_policy(
            &home.controller,
            &home.account,
            principal,
            &method,
            &own_station.binding().trust_domain,
        )
    })
    .await?;

    Ok(())
}

pub(super) async fn run(
    governor: &ActualAgentDeployment,
    home: &ActualAgentDeployment,
    third: &ActualAgentDeployment,
    lag: crate::harness::ScanGapControl,
) -> Result<()> {
    if std::env::var("COTEST_MLS_REQUIRE_INVERTED_CLOCKS").as_deref() == Ok("1") {
        let mut leases = std::collections::HashSet::new();
        for (name, site) in [("governor", governor), ("home", home), ("retained", third)] {
            let station = site.station.native_process_identity()?;
            let issuer = site.coauth.server.native_process_identity()?;
            for (process, database) in [
                (
                    station,
                    site.station.owned_database_url().context("Station lease")?,
                ),
                (issuer, site.coauth.pg.connect_url.as_str()),
            ] {
                let lease = reqwest::Url::parse(database)?;
                let identity = (lease.port_or_known_default(), lease.path().to_owned());
                ensure!(leases.insert(identity.clone()), "shared database lease");
                eprintln!("{name} {process} database={identity:?}");
            }
        }
    }
    let newcomer_keys = tempfile::tempdir()?;
    let mut outcomes = Vec::new();
    for leave in [true, false] {
        let scenario = crate::harness::heap_future(|| {
            run_case(governor, home, third, leave, &lag, newcomer_keys.path())
        })
        .await;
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
    newcomer_keys: &std::path::Path,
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
    owner
        .client
        .grant_realm_actions_to_client(realm.as_str(), &peer.client, &["ak.mls.commit"])
        .await?;
    let (mut group, ..) = activate(&owner, &realm).await?;
    let (mut peer_group, founding_add, _) = add_with_join(
        &owner,
        &governor.station,
        &peer,
        &third.station,
        &mut group,
        &current(&owner, &realm).await?,
        &[&owner, &peer],
        AdmissionBasis::Preactivation(&original_join),
    )
    .await?;
    let base = current(&owner, &realm).await?;
    let head = &founding_add.event.event_id;
    if !leave && std::env::var("COTEST_MLS_REQUIRE_INVERTED_CLOCKS").as_deref() == Ok("1") {
        crate::harness::heap_future(|| {
            consent::verify_cut(
                governor,
                &third.station,
                &owner,
                &peer,
                &mut group,
                &founding_add,
                &strand,
            )
        })
        .await
        .context("signed peer consent admission window")?;
    }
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
    let admitted = admission::join(
        (&governor.station, &third.station),
        &owner,
        &peer,
        &newcomer,
        &base,
        &realm,
        Some(lag.clone()),
    )
    .await?;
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
            .any(|w| w
                .effective_scope
                .require_realm_id()
                .expect("Realm delivery")
                .clone()
                == realm)
    );
    if leave {
        // The package has already been claimed. Freeze an actual signed but unsubmitted Add.
        welcome::publish_one_retaining(&newcomer, Some(newcomer_keys)).await?;
        let (claims, ..) =
            admission::claim(&peer, &third.station, &newcomer, &home.station, &admitted).await?;
        let mut candidate =
            ArkretMlsGroup::restore_from_state_record(&peer_group.export_state_record()?)?;
        let (late, delivery, material) =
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
            mls_group_state_material: Some(material.clone()),
            approval_signatures: None,

            recovery_source: None,
            commit_event: late.clone(),
            welcomes: vec![delivery],
            idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
        });
        let (status, reason) = mls::post_self_submission(&peer.client, &request).await?;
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
                .any(|w| w
                    .effective_scope
                    .require_realm_id()
                    .expect("Realm delivery")
                    .clone()
                    == realm)
        );
        eprintln!(
            "unkeyed departure {}: membership {} -> {}; tree {} epoch {epoch} revision {revision}; late Add {status}, 0 events / 0 commits",
            realm, admitted.join.commit_id, accepted.commit_id, head
        );
        // C retains the original reservation across membership generations.
        // Rejoining must not make the frozen claim eligible again.
        let readmitted = admission::join(
            (&governor.station, &third.station),
            &owner,
            &peer,
            &newcomer,
            &base,
            &realm,
            None,
        )
        .await?;
        let mut replay = request.clone();
        if let SelfAuthoritySubmitRequestBody::MlsCommit(ref mut mls) = replay {
            mls.idempotency_key = arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?;
        }
        let (status, reason) = mls::post_self_submission(&peer.client, &replay).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && reason["type"] == "https://arkret.org/problems/duplicate_conflict",
            "rewrapped original after rejoin: {status} {reason}"
        );
        // Exercise G's membership-generation check independently of C's
        // immutable forwarded attempt. Keep the original claim and RFC base.
        let mut stale_group = ArkretMlsGroup::restore_from_state_record(&snapshot)?;
        let (stale, stale_welcome, material) =
            prepare_add(&peer, &newcomer, &mut stale_group, &base, &claims.claims[0]).await?;
        ensure!(stale.event_id != late.event_id);
        let stale_request = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
            mls_group_state_material: Some(material.clone()),
            approval_signatures: None,
            recovery_source: None,
            commit_event: stale.clone(),
            welcomes: vec![stale_welcome],
            idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
        });
        let (status, reason) = mls::post_self_submission(&peer.client, &stale_request).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && reason["type"] == "https://arkret.org/problems/failed_precondition",
            "new Add using the former join claim: {status} {reason}"
        );
        ensure!(
            current(&owner, &realm).await? == base
                && occurrences(db, &late.event_id).await? == (0, 0)
                && occurrences(db, &stale.event_id).await? == (0, 0)
        );
        admission::require_former_join_refused_at_origin(
            &peer,
            &third.station,
            &newcomer,
            &home.station,
            &readmitted,
            &admitted.join.commit_id,
        )
        .await?;
        let (_, fresh, fresh_claim) = add_with_join(
            &peer,
            &third.station,
            &newcomer,
            &home.station,
            &mut peer_group,
            &base,
            &[&owner, &peer, &newcomer],
            AdmissionBasis::Reserved(&readmitted, &governor.station, Some(newcomer_keys)),
        )
        .await?;
        verify_winning_claim(&fresh_claim, &readmitted.join, &fresh)?;
        unique_winner(db, &fresh).await?;
        eprintln!(
            "rejoin {}: old reservation refused; fresh remote-committer receipt won {}",
            readmitted.join.commit_id, fresh.commit.commit_id
        );
    } else {
        let (mut joined, winner, original_claim) = add_with_join(
            &peer,
            &third.station,
            &newcomer,
            &home.station,
            &mut peer_group,
            &base,
            &[&owner, &peer, &newcomer],
            AdmissionBasis::Reserved(&admitted, &governor.station, Some(newcomer_keys)),
        )
        .await
        .context("admit the new member and install its authorized Welcome")?;
        verify_winning_claim(&original_claim, &admitted.join, &winner)?;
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
        // Use the new current head. An obsolete base would independently
        // fail the governance binding before the spent claim can be checked.
        let mut proposed =
            ArkretMlsGroup::restore_from_state_record(&peer_group.export_state_record()?)?;
        install_bindings(&mut proposed, &[&owner, &peer, &newcomer]).await?;
        let (second_event, second_delivery, material) = prepare_leaf_change(
            &peer,
            &newcomer,
            &mut proposed,
            &next,
            &original_claim,
            true,
        )
        .await?;
        ensure!(second_event.event_id != winner.event.event_id);
        let repeated = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
            mls_group_state_material: Some(material.clone()),
            approval_signatures: None,
            recovery_source: None,
            commit_event: second_event.clone(),
            welcomes: vec![second_delivery],
            idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
        });
        let (status, problem) = mls::post_self_submission(&peer.client, &repeated).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && problem["type"] == "https://arkret.org/problems/duplicate_conflict",
            "a second Add for the winning claim returned {status} {problem}"
        );
        ensure!(occurrences(db, &second_event.event_id).await? == (0, 0));
        ensure!(current(&owner, &realm).await? == next);
        unique_winner(db, &winner).await?;
        eprintln!("same signed claim in distinct Add: duplicate_conflict, zero events and commits");
        let reservation = &admitted.receipt.reservation;
        let until_expiry = std::time::Duration::try_from(
            reservation.expires_at - arkret_canonical::Timestamp::now(),
        )
        .unwrap_or_default();
        tokio::time::sleep(until_expiry + std::time::Duration::from_millis(100)).await;
        let terminal = governor
            .station
            .query_join_terminal(
                &third.station,
                &arkret_wire::MlsJoinFinalityRequestBody {
                    admission_id: reservation.admission_id.clone(),
                    join_commit_id: admitted.join.commit_id.clone(),
                    claim_attestation: original_claim.claim_attestation.clone(),
                },
            )
            .await?
            .context("G must issue an AdmittedAdd terminal receipt after the winning Add")?;
        let history = governor
            .controller
            .sdk()
            .open_service_resolution(governor.station.service_id())
            .await?;
        arkret::verify_mls_join_claim_terminal_receipt(&terminal, &history)?;
        ensure!(
            terminal.governor_service_id == *governor.station.service_id()
                && terminal.realm_id == realm
                && terminal.join_commit_id == admitted.join.commit_id
                && terminal.claim_id == original_claim.claim_attestation.claim_id
                && terminal.keypackage_ref.as_str() == original_claim.keypackage_ref.as_str()
                && terminal.terminal_outcome
                    == arkret_wire::MlsJoinClaimTerminalOutcome::AdmittedAdd
                && terminal.winning_terminal_commit_id == winner.commit.commit_id,
            "G must preserve the winning Add in its terminal receipt after the original reservation expires: {terminal:?}"
        );
        third
            .station
            .settle_join_terminal(&reservation.admission_id, &terminal)
            .await?;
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
