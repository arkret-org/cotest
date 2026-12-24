//! H exercises the formal self operation across G's original tenure and S's successor tenure.
use arkret_models_crypto::{
    ContentRecoveryInventoryEntry, ContentRecoveryScopeCleanupRequestBody as Request,
    ContentRecoveryScopeCleanupResponseBody as PeerResponse,
    ContentRecoveryScopeCleanupSelfDelivery as Response, ContentScopeRetirementProof,
};

use super::*;

fn fresh() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(anyhow::Error::msg)?;
    Ok(arkret_canonical::base64url_encode(bytes))
}

async fn refuse(client: &TestActorClient, request: &Request, expected: &str) -> Result<()> {
    let result = client
        .post(arkret_wire::PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP)
        .canonical_json(request)?
        .send()
        .await?;
    let status = result.status();
    let problem: arkret_wire::Problem = result.json().await?;
    ensure!(
        status == reqwest::StatusCode::CONFLICT && problem.code() == expected,
        "cleanup returned {status} {}, expected {expected}",
        problem.code()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    governor: &mut ActualAgentDeployment,
    successor: &mut ActualAgentDeployment,
    client: &TestActorClient,
    owner: &Member,
    departed: &Member,
    group: &mut ArkretMlsGroup,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
    home_db: &str,
) -> Result<()> {
    let request = Request {
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: fresh()?,
    };
    let initial = request.clone();
    refuse(client, &initial, "failed_precondition")
        .await
        .context("current member at G")?;
    let mut conflicting = initial.clone();
    conflicting.nonce_base64url = fresh()?;
    refuse(client, &conflicting, "duplicate_conflict").await?;

    let realm = entry.effective_scope.require_realm_id()?;
    let ban = owner
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                departed.account.clone(),
                MembershipPayloadState::Ban,
                "remove the recovered member from this group",
            )?,
        )
        .await?;
    let cut =
        human::submit_and_expect_commit(&owner.client, &owner.account, owner.device.as_str(), &ban)
            .await?;
    human::ensure_commit_signed_by(&cut, &governor.station)?;
    refuse(client, &initial, "failed_precondition")
        .await
        .context("retained denial after member loss")?;
    // Advance only the isolated H's minimum Self-refusal cache window. The
    // signed source, stable intent, original governor refusal and fences stay
    // byte-for-byte intact. This avoids a 24-hour wall-clock wait in the test.
    let nonce = request.nonce_base64url.clone();
    let aged = query(home_db, move |db| {
        Ok(db.execute("UPDATE content_recovery_cleanup_receipts r SET accepted_at=accepted_at-interval '25 hours'
            FROM content_recovery_cleanup_intents i WHERE r.intent_id=i.id AND i.custodian='origin'
            AND i.nonce_base64url=$1 AND r.peer_response IS NULL", &[&nonce])?)
    }).await?;
    ensure!(
        aged == 1,
        "the original deterministic refusal was not retained"
    );
    let pending_request = request.clone();
    let pending = client
        .sdk()
        .self_mls_reconcile_recovery_scope(&pending_request)
        .await?;
    ensure!(matches!(&pending.delivery, Response::Pending(_)));
    let nonce = request.nonce_base64url.clone();
    let original_pending = observations(home_db, &nonce, "pending").await?;
    ensure!(original_pending.len() == 1);
    let base = current(owner, realm).await?;
    let remove = remove_candidate(owner, group, departed, &base).await?;
    let event = remove.commit_event.clone();
    let result = crate::scenarios::mls_lifecycle_live::self_submission_request(
        &owner.client,
        &SelfAuthoritySubmitRequestBody::MlsCommit(remove),
    )?
    .send()
    .await?
    .error_for_status()?;
    let accepted = accepted_full_view(&owner.client, &event.event_id).await?;
    let body: AuthoritySubmitResponseBody = result.json().await?;
    ensure!(
        matches!(body, AuthoritySubmitResponseBody::Accepted {commit,..} if commit==accepted.commit)
    );
    human::ensure_commit_signed_by(&accepted.commit, &governor.station)?;
    group.install_accepted_commit(&accepted, &base)?;
    let original: arkret_models_crypto::ContentRecoveryScopeCleanupSelfResponseBody =
        serde_json::from_value(
            crate::harness::expect_json(
                client
                    .post(arkret_wire::PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP)
                    .canonical_json(&request)?,
                reqwest::StatusCode::OK,
            )
            .await?,
        )?;
    let Response::Retired(ref retired) = original.delivery else {
        anyhow::bail!("accepted RFC Remove still pending")
    };
    ensure!(
        matches!(&retired.cleanup.retirement_proof,ContentScopeRetirementProof::Removed {
        governance_station_id,scope_cut,group_state_ref,remaining_old_leaf_count,..}
        if governance_station_id==governor.station.service_id() && scope_cut.commit_id==accepted.commit.commit_id
        && group_state_ref==&event.event_id && *remaining_old_leaf_count==0 )
    );
    ensure!(
        observations(home_db, &nonce, "pending").await? == original_pending,
        "the original pending Peer observation changed"
    );
    let originals = observations(home_db, &nonce, "retired").await?;
    ensure!(originals.len() == 1);
    let PeerResponse::Retired(first_delivery) = serde_json::from_slice(&originals[0].1)? else {
        anyhow::bail!("H did not retain the original verified Peer delivery")
    };
    let (_change, _changed) =
        crate::scenarios::fanout_route_miss_live::origin_binding_live::activate_member_successor(
            &governor.station,
            &mut successor.station,
            &owner.client,
            &owner.account,
            realm.as_str(),
        )
        .await?;
    successor.station.restart_external_process().await?;
    let returned = client
        .sdk()
        .self_mls_reconcile_recovery_scope(&request)
        .await?;
    let Response::Retired(ref delivered) = returned.delivery else {
        anyhow::bail!("successor did not retrieve original proof")
    };
    ensure!(
        delivered.cleanup == retired.cleanup
            && returned.attestor_signing_key == original.attestor_signing_key
    );
    ensure!(
        serde_json::to_value(&returned)?["delivery"]
            .get("delivery_attestation")
            .is_none()
    );
    let later = observations(home_db, &nonce, "retired").await?;
    ensure!(later.len() == 2 && later.contains(&originals[0]));
    let fresh = later
        .iter()
        .find(|observation| *observation != &originals[0])
        .context("missing fresh successor challenge")?;
    let PeerResponse::Retired(successor_delivery) = serde_json::from_slice(&fresh.1)? else {
        anyhow::bail!("H did not retain the fresh successor delivery")
    };
    ensure!(
        successor_delivery
            .delivery_attestation
            .governance_station_id
            == *successor.station.service_id()
            && successor_delivery
                .delivery_attestation
                .governance_generation
                > first_delivery.delivery_attestation.governance_generation
            && successor_delivery.cleanup == first_delivery.cleanup
    );
    ensure!(observations(home_db, &nonce, "pending").await? == original_pending);
    Ok(())
}

async fn observations(database: &str, nonce: &str, state: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let nonce = nonce.to_owned();
    let state = state.to_owned();
    query(database, move |db| {
        Ok(db.query("SELECT c.challenge_base64url,r.peer_response FROM content_recovery_cleanup_intents i
            JOIN content_recovery_cleanup_challenges c ON c.intent_id=i.id
            JOIN content_recovery_cleanup_receipts r ON r.intent_id=c.intent_id AND r.challenge=c.challenge_base64url
            WHERE i.custodian='origin' AND i.nonce_base64url=$1 AND c.observed_state=$2 ORDER BY c.challenge_base64url",
            &[&nonce, &state])?.into_iter().map(|row| (row.get(0),row.get(1))).collect())
    }).await
}
