//! G, C and H are distinct processes. H is stopped before G accepts the Add.
use arkret_models_collaboration::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRosterRecord,
};
use arkret_models_crypto::{
    KeyPackageClaimRecord, MlsEndpointIdentity, PeerKeyPackagesClaimQueryRequestBody,
    PeerKeyPackagesClaimQueryResponseBody, PeerKeyPackagesClaimQueryState,
};

use super::*;

async fn offline_bindings(
    reader: &Member,
    group: &mut ArkretMlsGroup,
    cut: &MlsGroupValue,
    entry: &KeyPackageClaimRecord,
) -> Result<()> {
    let selector = MlsMemberRosterAuthorityReadRequestBody {
        realm_id: cut.effective_scope.realm_id().clone(),
        effective_scope: cut.effective_scope.clone(),
        mls_group_id: cut.effective_scope.canonical_mls_group_id()?,
        target_epoch: cut.epoch,
        target_commit_event_ref: cut.current_mls_commit_event_ref.clone(),
        caller_actor_id: reader.actor.clone(),
        cursor: None,
    };
    let mut request = selector.clone();
    let mut pages = Vec::new();
    loop {
        let page = reader
            .client
            .sdk()
            .self_mls_roster_authority(&request)
            .await?;
        request.cursor = page.roster.next_cursor.clone();
        pages.push(page);
        if request.cursor.is_none() {
            break;
        }
        ensure!(
            pages.len() < 4,
            "unexpected continuation in a three-leaf group"
        );
    }
    let verified = arkret::verify_mls_member_roster_authority_pages(&pages, &selector)?;
    ensure!(verified.genesis_event_ref == cut.genesis_event_ref);
    let mut records = pages
        .iter()
        .flat_map(|p| &p.roster.records)
        .filter_map(|r| match r {
            MlsRosterRecord::Add {
                claim_attestation,
                commit_event_ref,
                ..
            } if commit_event_ref == &cut.current_mls_commit_event_ref => Some(claim_attestation),
            _ => None,
        });
    let proof = records.next().context("missing frozen Add")?;
    ensure!(records.next().is_none() && proof == &entry.claim_attestation);
    let request = arkret::mls_roster_genesis_material_request(&verified, &pages[0].roster.manifest);
    let genesis = reader
        .client
        .sdk()
        .self_mls_group_state_material(&request)
        .await?;
    arkret::install_verified_mls_self_roster_bindings(group, &pages, &selector, &genesis)
        .map_err(anyhow::Error::msg)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Case {
    ConsumeFirst,
    AckFirst,
    OversizedAdd,
    Approval,
}

pub(super) async fn run(
    g: &mut ActualAgentDeployment,
    h: &mut ActualAgentDeployment,
    c: &mut ActualAgentDeployment,
    case: Case,
) -> Result<()> {
    if case == Case::OversizedAdd {
        // The method history and signed Event must each fit their independent
        // 1 MiB limits. Only their combined roster page exceeds its budget.
        super::super::roster::pages::grow_issuer_history(&mut h.station, 1_025_000).await?;
        let resolution = h
            .controller
            .sdk()
            .open_service_resolution(h.station.service_id())
            .await?;
        let history_bytes = arkret_canonical::canonical_json_bytes(&resolution)?.len();
        ensure!(
            (1_025_000..=1_048_576).contains(&history_bytes),
            "the complete, independently retrievable issuer resolution must fit 1 MiB: {history_bytes}"
        );
        eprintln!("Oversize fixture: authenticated H resolution {history_bytes} bytes");
    }
    let approval_relay = if case == Case::Approval {
        Some(g.station.install_scan_gap_relay().await?)
    } else {
        None
    };
    let acknowledge_first = case == Case::AckFirst;
    let owner = Member::from_client(g.controller.clone(), g.account.clone())?;
    let committer = Member::from_client(c.controller.clone(), c.account.clone())?;
    let target = Member::from_client(h.controller.clone(), h.account.clone())?;
    let (realm, strand) = create_visible(g, &[c, h], "Late Welcome after recipient outage").await?;
    let cj = join(c, g, &realm).await?;
    let hj = join(h, g, &realm).await?;
    owner
        .client
        .grant_realm_actions_to_client(realm.as_str(), &committer.client, &["ak.mls.commit"])
        .await
        .context("authorize the remote member to submit MLS Commits")?;
    let (mut gs, ..) = activate(&owner, &realm).await?;
    let (mut cs, ..) = add_with_join(
        &owner,
        &g.station,
        &committer,
        &c.station,
        &mut gs,
        &current(&owner, &realm).await?,
        &[&owner, &committer],
        AdmissionBasis::Preactivation(&cj),
    )
    .await?;
    if case == Case::Approval {
        owner
            .client
            .grant_realm_actions_to_client(realm.as_str(), &target.client, &["ak.mls.commit"])
            .await?;
        owner.client.submit_event(realm.as_str(), arkret_wire::EventKind::PolicyAction.as_str(),
            serde_json::json!({"action_id":"mls_commit_review","value":{
                "action":"ak.mls.commit","approval_required":true,"min_approver_count":1,"policy_scope":realm
            }})).await?;
    }
    let base = current(&owner, &realm).await?;
    // Publish a leaf covering the signed five-minute claim, then let both expire.
    let leaf_expiry = chrono::Utc::now() + chrono::Duration::minutes(6);
    let identity = if matches!(case, Case::ConsumeFirst | Case::AckFirst) {
        let identity = target.mls_identity()?;
        let package = identity.key_package_record_expiring_at(leaf_expiry)?;
        welcome::publish_package(&target, &identity, package).await?;
        identity
    } else if case == Case::OversizedAdd {
        let identity = target.mls_identity()?;
        let package = identity.key_package_record_with_private_extension(vec![0x51; 770_000])?;
        welcome::publish_package(&target, &identity, package).await?;
        identity
    } else {
        welcome::publish_one(&target).await?
    };
    let checkpoint = tempfile::tempdir()?;
    let identity_file = checkpoint.path().join("identity");
    std::fs::write(&identity_file, identity.export_private_state()?)?;
    drop(identity);
    let (batch, _, request) =
        welcome::claim_first_leaf(&committer, &c.station, &h.station, &target, &base, &hj).await?;
    let [entry] = batch.claims.as_slice() else {
        anyhow::bail!("one recipient required")
    };
    let (event, delivery) = prepare_add(&committer, &target, &mut cs, &base, entry).await?;
    if let Some(relay) = &approval_relay {
        let candidate = super::approval::PendingAdd {
            group: &mut cs,
            base: &base,
            event,
            welcome: delivery,
        };
        return super::approval::run(g, h, c, candidate, relay.control()).await;
    }
    if case == Case::OversizedAdd {
        let signed_size = arkret_canonical::canonical_json_bytes(&event)?.len();
        ensure!(
            signed_size <= arkret_wire::MAX_EVENT_ENVELOPE_BYTES,
            "the signed Commit must fit the Event budget before testing the roster budget: {signed_size}"
        );
        eprintln!("Oversize fixture: complete signed Add Event {signed_size} bytes");
        let submission = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
            approval_signatures: None,
            recovery_source: None,
            commit_event: event.clone(),
            welcomes: vec![delivery.clone()],
            idempotency_key: arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)?,
        });
        let (status, problem) = mls::post_json(&committer.client, &submission).await?;
        ensure!(
            status == reqwest::StatusCode::CONFLICT
                && problem["type"] == "https://arkret.org/problems/failed_precondition",
            "oversized singleton Add returned {status} {problem}"
        );
        let detail = problem["detail"].as_str().unwrap_or_default();
        ensure!(
            detail.contains("a singleton Add exceeds the roster page budget"),
            "G refused the singleton for another reason: {detail}"
        );
        ensure!(
            chrono::Utc::now() < entry.claim_attestation.expires_at,
            "claim expired during the budget test"
        );
        let database = g.station.owned_database_url().context("G database")?;
        no_governing_event(database, &event.event_id).await?;
        ensure!(occurrences(database, &event.event_id).await? == (0, 0));
        ensure!(current(&owner, &realm).await? == base);
        let claim_id = entry.claim_id.clone();
        let frozen: i64 = query(database, move |db| {
            Ok(db
                .query_one(
                    "SELECT count(*) FROM mls_roster_add_claims WHERE claim_id=$1",
                    &[&claim_id],
                )?
                .get(0))
        })
        .await?;
        ensure!(frozen == 0);
        ensure!(
            !mls::recipient_welcomes(&target.client)
                .await?
                .0
                .contains(&delivery)
        );
        eprintln!(
            "Singleton refusal before expiry: {}; no Event, Commit, frozen claim or delivered Welcome",
            problem["detail"].as_str().unwrap_or("no problem detail")
        );
        return Ok(());
    }
    h.station.stop_external_process().await?;
    let winner = welcome::submit_mls_commit_with_group_state(
        &committer,
        &event,
        std::slice::from_ref(&delivery),
        true,
    )
    .await?;
    human::ensure_commit_signed_by(&winner, &g.station)?;
    ensure!(winner.committed_at < entry.claim_attestation.expires_at);
    human::wait_for_committed(&committer.client, &event.event_id).await?;
    let accepted = accepted_full_view(&owner.client, &event.event_id).await?;
    ensure!(accepted.commit == winner);
    gs.install_accepted_commit(&accepted, &base)?;
    cs.install_accepted_commit(&accepted, &base)?;
    let cut = current(&owner, &realm).await?;
    offline_bindings(&owner, &mut gs, &cut, entry).await?;
    offline_bindings(&committer, &mut cs, &cut, entry).await?;
    submit_and_open(
        &owner,
        &committer,
        &mut gs,
        &mut cs,
        &realm,
        &strand,
        &event.event_id,
        "outage forward",
    )
    .await?;
    submit_and_open(
        &committer,
        &owner,
        &mut cs,
        &mut gs,
        &realm,
        &strand,
        &event.event_id,
        "outage reverse",
    )
    .await?;
    eprintln!("G and C verified the whole roster and exchanged ciphertext while H was stopped");
    let wait = (entry.claim_attestation.expires_at.max(leaf_expiry) - chrono::Utc::now())
        .to_std()
        .unwrap_or_default();
    tokio::time::sleep(wait + std::time::Duration::from_secs(1)).await;
    ensure!(winner.committed_at < leaf_expiry && chrono::Utc::now() >= leaf_expiry);
    eprintln!("Restarting H after both the signed KeyPackage leaf and claim expired");
    h.station.start_external_process().await?;
    // Restarting H does not reset the retry schedule already persisted at G.
    // Earlier replications on the same stream may also have to arrive first.
    let peer = h.station.service_id().to_string();
    let realm_id = winner.realm_id.to_string();
    let position = i64::try_from(winner.stream_position)?;
    let retry_delay: i64 = query(g.station.owned_database_url().context("G database")?, move |db| {
        Ok(db.query_one(
            "SELECT GREATEST(0, COALESCE(MAX(o.next_attempt_at), 0) - floor(extract(epoch FROM now()))::bigint)
             FROM federation_outbox o CROSS JOIN LATERAL jsonb_array_elements(o.payload_json::jsonb->'replications') r
             WHERE o.peer_id=$1 AND o.state IN ('pending','pending_route') AND r->'source_commit'->>'realm_id'=$2
               AND (r->'source_commit'->>'stream_position')::bigint <= $3",
            &[&peer, &realm_id, &position],
        )?.get(0))
    }).await?;
    eprintln!("G's scheduled replication retry delay at H restart: {retry_delay}s");
    let timeout = std::time::Duration::from_secs(120 + u64::try_from(retry_delay)?);
    let (_, ack) = welcome::wait_for_recipient_welcome_within(&target.client, &delivery, timeout)
        .await
        .context("cold recipient receives the original Welcome")?;
    let accepted = accepted_full_view(&target.client, &event.event_id).await?;
    ensure!(accepted.commit == winner);
    let recovered = arkret::ArkretMlsIdentity::restore_from_private_state(
        target.actor.clone(),
        MlsEndpointIdentity::human_device(
            target.account.principal_id.clone(),
            target.device.clone(),
        ),
        &std::fs::read(&identity_file)?,
    )?;
    let mut installed =
        ArkretMlsGroup::join_from_verified_welcome_delivery(recovered, &delivery, &accepted)?;
    offline_bindings(&target, &mut installed, &cut, entry)
        .await
        .context("cold recipient reconstructs leaf attribution from the signed roster")?;
    let consume = crate::scenarios::direct_conversation_founding_live::signed_member_consume(
        &target,
        &request.claim_request_id,
        entry,
        &delivery,
        &base.effective_scope,
        installed.epoch(),
    )?;
    // Simulate a client restart after durable installation, before transport.
    // Persist the exact pending command and the MLS state together.
    let mut temporary = tempfile::NamedTempFile::new_in(checkpoint.path())?;
    serde_json::to_writer(
        &mut temporary,
        &(installed.export_state_record()?, &consume),
    )?;
    temporary.as_file().sync_all()?;
    let installed_file = checkpoint.path().join("installed.json");
    temporary.persist(&installed_file)?;
    drop(installed);
    std::fs::remove_file(identity_file)?;
    let (saved_group, original_command): (_, arkret_models_crypto::KeyPackagesConsumeRequestBody) =
        serde_json::from_slice(&std::fs::read(installed_file)?)?;
    let mut restored = ArkretMlsGroup::restore_from_state_record(&saved_group)?;
    let acknowledge = async || -> Result<()> {
        target
            .client
            .post("/_arkret/self/device-messages/ack")
            .canonical_json(&DeviceMessagesAcknowledgementRequestBody {
                acknowledgement_token: ack.clone(),
            })?
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    };
    if acknowledge_first {
        acknowledge().await?;
    }
    let mut original = None;
    for _ in 0..2 {
        let (status, bytes) = crate::scenarios::mls_lifecycle_live::post_bytes_at(
            &target.client,
            "/_arkret/self/keys/keypackages/consume",
            &original_command,
        )
        .await?;
        ensure!(
            status == reqwest::StatusCode::OK,
            "late consume returned {status}"
        );
        let result: arkret_models_crypto::KeyPackagesConsumeResponseBody =
            serde_json::from_slice(&bytes)?;
        ensure!(result.consume_receipt.claim_id == entry.claim_attestation.claim_id);
        if let Some(first) = &original {
            ensure!(first == &bytes, "consume replay changed the receipt");
        } else if case == Case::ConsumeFirst {
            // C reads H after the original deadline and before the recipient ACKs.
            // The accepted batch and the first service-signed receipt are still owed.
            let query = PeerKeyPackagesClaimQueryRequestBody {
                claim_request_id: request.claim_request_id.clone(),
                request_digest: batch.claim_receipt.request_digest.clone(),
            };
            let (status, bytes) = h
                .station
                .signed_peer_post(
                    &c.station,
                    "/_arkret/peer/keys/keypackages/claims/query",
                    &arkret_canonical::canonical_json_bytes(&query)?,
                    h.station.service_id(),
                )
                .await?;
            ensure!(
                status.is_success(),
                "C's consumed-claim read at H returned {status}: {}",
                String::from_utf8_lossy(&bytes)
            );
            let view: PeerKeyPackagesClaimQueryResponseBody = serde_json::from_slice(&bytes)?;
            view.validate_shape()
                .map_err(|error| anyhow::anyhow!("consumed claim query: {error:?}"))?;
            ensure!(
                view.state == PeerKeyPackagesClaimQueryState::Consumed
                    && view.claim_request_id == query.claim_request_id
            );
            ensure!(
                arkret_canonical::canonical_json_bytes(&view.claim_outcome)?
                    == arkret_canonical::canonical_json_bytes(&batch)?,
                "H returned another claim batch"
            );
            ensure!(
                arkret_canonical::canonical_json_bytes(&view.consume_receipt)?
                    == arkret_canonical::canonical_json_bytes(&result.consume_receipt)?,
                "H returned another consume receipt"
            );
        }
        original = Some(bytes);
    }
    let (queued, _) = mls::recipient_welcomes(&target.client).await?;
    ensure!(
        queued.contains(&delivery) != acknowledge_first,
        "unexpected queue state after consume"
    );
    if !acknowledge_first {
        acknowledge().await?;
    }
    submit_and_open(
        &target,
        &committer,
        &mut restored,
        &mut cs,
        &realm,
        &strand,
        &event.event_id,
        "late member sends from the restored state",
    )
    .await
    .context("publish and open the restored member's first ciphertext after consume and ACK")?;
    eprintln!(
        "cold recipient installed after expiry, replayed the original consume and sent from the restored group (ACK first: {acknowledge_first})"
    );
    Ok(())
}
