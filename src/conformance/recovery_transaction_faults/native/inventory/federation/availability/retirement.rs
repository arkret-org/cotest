//! H exercises the formal self operation across G's original tenure and S's successor tenure.
use arkret_models_crypto::{
    ContentRecoveryInventoryEntry, ContentRecoveryScopeCleanupRequestBody as Request,
    ContentRecoveryScopeCleanupResponseBody as Response, ContentScopeRetirementProof,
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
) -> Result<()> {
    let mut request = Request {
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: fresh()?,
        delivery_challenge_base64url: fresh()?,
    };
    let initial = request.clone();
    refuse(client, &initial, "failed_precondition")
        .await
        .context("current member at G")?;
    let mut conflicting = initial.clone();
    conflicting.nonce_base64url = fresh()?;
    conflicting.delivery_challenge_base64url = fresh()?;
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
    request.delivery_challenge_base64url = fresh()?;
    let pending_request = request.clone();
    let pending = client
        .sdk()
        .self_mls_reconcile_recovery_scope(&pending_request)
        .await?;
    ensure!(matches!(&pending.delivery, Response::Pending(_)));
    let base = current(owner, realm).await?;
    let remove = remove_candidate(owner, group, departed, &base).await?;
    let event = remove.commit_event.clone();
    let result = owner
        .client
        .post("/_arkret/self/events")
        .canonical_json(&SelfAuthoritySubmitRequestBody::MlsCommit(remove))?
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
    ensure!(
        client
            .sdk()
            .self_mls_reconcile_recovery_scope(&pending_request)
            .await?
            == pending
    );
    request.delivery_challenge_base64url = fresh()?;
    let original = client
        .sdk()
        .self_mls_reconcile_recovery_scope(&request)
        .await?;
    let Response::Retired(ref retired) = original.delivery else {
        anyhow::bail!("accepted RFC Remove still pending")
    };
    ensure!(
        matches!(&retired.cleanup.retirement_proof,ContentScopeRetirementProof::Removed {
        governance_station_id,scope_cut,group_state_ref,remaining_old_leaf_count,..}
        if governance_station_id==governor.station.service_id() && scope_cut.commit_id==accepted.commit.commit_id
        && group_state_ref==&event.event_id && *remaining_old_leaf_count==0 )
    );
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
    request.delivery_challenge_base64url = fresh()?;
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
            && delivered.delivery_attestation.governance_station_id
                == *successor.station.service_id()
            && delivered.delivery_attestation.governance_generation
                > retired.delivery_attestation.governance_generation
            && delivered.delivery_attestation.delivery_challenge_base64url
                == request.delivery_challenge_base64url
    );
    Ok(())
}
