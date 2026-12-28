//! Lose only the first successful Add response. The recipient still has to
//! authenticate the winning originals and durably join before consuming.
use std::io::Seek as _;

use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::device_messages::{
    DeviceMessagesAcknowledgementRequestBody, RecipientDelivery,
};
use arkret_wire::{
    AuthorityCommitStatus, AuthoritySubmitResponseBody, CommittedEventView, MlsWelcomeDelivery,
    StreamCommit,
};

use super::super::lost_response;
use super::*;
use crate::scenarios::direct_conversation_founding_live::signed_member_consume;

pub(super) async fn verify(
    send: impl Fn() -> reqwest::RequestBuilder,
    target: &Member,
    identity: arkret::ArkretMlsIdentity,
    project: &RealmId,
    allocation: &KeyPackagesClaimResponseBody,
    submission: &SelfAuthoritySubmitRequestBody,
    url: &str,
) -> Result<()> {
    let SelfAuthoritySubmitRequestBody::MlsCommit(add) = submission else {
        bail!("expected a frozen Add")
    };
    let [welcome] = add.welcomes.as_slice() else {
        bail!("expected exactly one device Welcome")
    };
    let (status, first) = lost_response::interrupt(send())
        .await
        .context("lose the Add response")?;
    ensure!(status == StatusCode::OK);
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = serde_json::from_slice(&first)?
    else {
        bail!("the relay did not observe the first committed Add")
    };
    commit.validate_content_address()?;
    ensure!(
        commit.event_ref == add.commit_event.event_id
            && commit.stream_ref == add.commit_event.stream_ref()?
            && commit.stream_position == 3
            && commit.governance_generation == 0
    );
    let winner = durable_state(url).await?;
    verify_winner(&winner, &commit, welcome, allocation, target)?;

    // Rebuild DPoP over the frozen canonical bytes and Idempotency-Key.
    let replay = send().send().await?;
    ensure!(
        replay.status() == StatusCode::OK,
        "lost Add retry returned {}",
        replay.status()
    );
    let AuthoritySubmitResponseBody::Accepted {
        commit: repeated, ..
    } = serde_json::from_slice(&replay.bytes().await?)?
    else {
        bail!("exact Add retry was not accepted")
    };
    ensure!(
        repeated == commit,
        "the Add retry replaced the winning StreamCommit"
    );
    ensure!(
        durable_state(url).await? == winner,
        "exact Add retry changed durable allocation, stream or queue state"
    );
    let http = target.client.sdk();
    let sidecar = welcome
        .effective_scope
        .as_realm_scope()
        .context("private Realm")?;
    let pending = http.sidecar_get(sidecar).await?;
    ensure!(
        pending.mls_context.epoch == 1 && !pending.mls_context.current_controller_device_ready,
        "the target acquired readiness before consume"
    );
    let queue = http.receive_device_messages(None, None).await?;
    let [
        RecipientDelivery::MlsWelcome {
            mls_welcome: delivered,
        },
    ] = queue.deliveries.as_slice()
    else {
        bail!("expected exactly one queued device Welcome")
    };
    ensure!(!queue.has_more && queue.lost != Some(true) && delivered == welcome);
    let own = http
        .own_station_result_client()?
        .context("missing target session")?;
    let original = own.committed_event_get(&delivered.commit_event_ref).await?;
    let CommittedEventView::Full(accepted) =
        garth::own_station_results::consume_welcome_original(&own, delivered, original)
            .await?
            .into_value()?
    else {
        bail!("winning Sidecar Add withheld from its target")
    };
    ensure!(accepted.event == add.commit_event && accepted.commit == commit);
    let creation = garth::own_station_results::read_sidecar_welcome_genesis(
        &own,
        delivered,
        &target.account,
        project,
    )
    .await?;
    let queried = own
        .keypackages_claim_query(&arkret_models_crypto::KeyPackagesClaimQueryRequestBody {
            claim_id: delivered.keypackage_claim_ref.clone(),
        })
        .await?
        .into_value()?;
    ensure!(
        json!(queried) == json!(allocation),
        "target read another allocation"
    );
    let resolution = http
        .open_service_resolution(&target.account.station_id)
        .await?;
    arkret::verify_keypackage_claim_outcome(&queried, &resolution)?;
    let endpoint = garth::mls::LocalMlsEndpoint::device(
        delivered.effective_scope.clone(),
        target.actor.clone(),
        target.device.clone(),
    );
    let claim = garth::mls::verify_welcome_claim(
        delivered,
        &endpoint,
        &accepted,
        &queried,
        &target.account.station_id,
        &target.authorize_event_id,
    )?;
    let mut group = arkret::ArkretMlsGroup::join_from_verified_welcome_delivery(
        identity, delivered, &accepted,
    )?;
    ensure!(group.epoch() == 1);
    let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: delivered.effective_scope.clone(),
        target_commit_event_ref: accepted.event.event_id.clone(),
        target_epoch: group.epoch(),
        caller_actor_id: target.actor.clone(),
        cursor: None,
    };
    let pages = [own
        .self_mls_roster_authority(&request)
        .await?
        .into_value()?];
    ensure!(pages[0].roster.next_cursor.is_none() && pages[0].roster.records.len() == 2);
    let roster = arkret::verify_mls_member_roster_authority_pages(&pages, &request)?;
    let material = own
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &roster,
            &pages[0].roster.manifest,
        ))
        .await?
        .into_value()?;
    arkret::install_verified_mls_self_roster_bindings(&mut group, &pages, &request, &material)
        .map_err(anyhow::Error::msg)?;
    let root = arkret::verified_sidecar_root_context(
        &pages,
        &request,
        group.group_ciphersuite_canonical_id()?,
        &creation.full()?.event,
    )?;
    ensure!(root.genesis_event_ref == pending.mls_context.genesis_event_ref);
    let digest = delivered.durable_receipt_digest()?;
    let mut journal = tempfile::tempfile()?;
    serde_json::to_writer(
        &mut journal,
        &(
            group.export_state_record()?,
            &root,
            &claim.claim_id,
            &digest,
        ),
    )?;
    journal.sync_all()?;
    journal.rewind()?;
    let (saved, basis, id, hash): (
        arkret::MlsGroupStateRecord,
        arkret_models_crypto::ContentRootContext,
        String,
        arkret_wire::Hash,
    ) = serde_json::from_reader(journal)?;
    let restored = arkret::ArkretMlsGroup::restore_from_state_record(&saved)?;
    ensure!(
        basis == root
            && id == claim.claim_id
            && hash == digest
            && restored.epoch() == root.epoch
            && restored.group_id() == group.group_id()
    );
    own.check_session()?;
    let consume = signed_member_consume(
        target,
        &queried.claim_receipt.claim_request_token,
        &claim,
        delivered,
        &root.effective_scope,
        restored.epoch(),
    )?;
    let result = http.keypackages_consume(&consume).await?;
    ensure!(
        result.consume_receipt.request_digest.as_str()
            == arkret_models_crypto::keypackages_consume_request_digest(&consume)?
    );
    let replayed = http.keypackages_consume(&consume).await?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&replayed)?
            == arkret_canonical::canonical_json_bytes(&result)?,
        "device consume replay replaced the signed receipt"
    );
    lost_response::verify_finality(url, &accepted, "queued").await?;
    let active = http.sidecar_get(sidecar).await?;
    ensure!(
        active.mls_context.current_controller_device_ready
            && active.mls_context.epoch == pending.mls_context.epoch
            && active.mls_context.genesis_event_ref == pending.mls_context.genesis_event_ref
    );
    let request = StreamScanRequestBody {
        stream_ref: commit.stream_ref.clone(),
        direction: StreamScanDirection::After(commit.stream_position.checked_sub(1)),
        limit: 2,
    };
    let tail = http.scan_commit_stream(&request).await?;
    tail.validate_for_request(&request)?;
    ensure!(
        !tail.truncated && tail.committed_events == [CommittedEventView::Full(accepted.clone())],
        "target did not converge at the winning Add"
    );
    own.check_session()?;
    let ack = http
        .ack_device_messages(&DeviceMessagesAcknowledgementRequestBody {
            acknowledged_indices: vec![0],
            acknowledgement_token: queue
                .acknowledgement_token
                .context("missing Welcome ACK token")?,
        })
        .await?;
    ensure!(
        ack.pruned_count == 1
            && http
                .receive_device_messages(None, None)
                .await?
                .deliveries
                .is_empty()
    );
    lost_response::verify_finality(url, &accepted, "delivered").await
}

fn verify_winner(
    cut: &Value,
    commit: &StreamCommit,
    welcome: &MlsWelcomeDelivery,
    allocation: &KeyPackagesClaimResponseBody,
    target: &Member,
) -> Result<()> {
    let one = |table: &str| -> Result<&Value> {
        let [row] = cut[table]
            .as_array()
            .context("allocation ledger")?
            .as_slice()
        else {
            bail!("expected a single {table} row")
        };
        Ok(row)
    };
    let binding = one("keypackage_claim_welcome_bindings")?;
    let queue = one("mls_welcome_deliveries")?;
    let receipt = &allocation.claim_receipt;
    ensure!(
        one("peer_keypackage_claims")?["outcome"] == json!(allocation)
            && one("keypackage_claim_sources")?["request_digest"]
                == receipt.request_digest.as_str()
            && binding["source_id"] == receipt.source_id.as_str()
            && binding["claim_request_token"] == receipt.claim_request_token.as_str()
            && binding["welcome_id"] == welcome.welcome_id.as_str()
            && binding["welcome_digest"] == welcome.durable_receipt_digest()?.as_str()
            && binding["claim_id"] == welcome.keypackage_claim_ref.as_str()
            && binding["commit_event_ref"] == commit.event_ref.as_str()
            && binding["consume_receipt"].is_null()
            && queue["state"] == "queued"
            && queue["delivery_json"] == json!(welcome)
            && queue["recipient_device_id"] == target.device.as_str()
            && queue["recipient_authorization_event_ref"] == target.authorize_event_id.as_str(),
        "lost response did not preserve one exact allocation and Welcome"
    );
    let group_id = welcome.effective_scope.canonical_mls_group_id()?;
    let current = cut["acceptance"]["mls_group_current_states"]
        .as_array()
        .context("MLS current")?
        .iter()
        .find(|row| row["mls_group_id"] == group_id.as_str())
        .context("Sidecar MLS head")?;
    ensure!(
        current["current_stream_position"] == commit.stream_position
            && current["current_commit_id"] == commit.commit_id.as_str()
            && current["value"]["current_mls_commit_event_id"] == commit.event_ref.as_str()
            && current["value"]["epoch"] == "1"
            && cut["acceptance"]["stream_commits"]
                .as_array()
                .context("stream ledger")?
                .iter()
                .filter(|row| row["commit_json"] == json!(commit))
                .count()
                == 1,
        "Station StreamCommit and MLS head differ"
    );
    Ok(())
}
