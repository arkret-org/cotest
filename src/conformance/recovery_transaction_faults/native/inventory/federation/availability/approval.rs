//! Exercise the per-attempt governing result over the real C→G transport.
use arkret_wire::{
    ApprovalContext, ApprovalSignature, ApprovalSignatureInput, ApprovalSignatureProof,
    ApprovalTarget, Did, DidUrl, Hash, MlsWelcomeDelivery, UuidV7,
};

use super::*;

fn new_key() -> Result<UuidV7> {
    Ok(UuidV7::new(mls::fresh_uuid_v7().parse()?)?)
}

async fn vote(
    reviewer: &ActualAgentDeployment,
    event: &Event,
    nonce: String,
) -> Result<ApprovalSignature> {
    let principal = reviewer
        .controller
        .principal
        .as_ref()
        .context("reviewer identity")?;
    let root = ed25519_dalek::SigningKey::from_bytes(&principal.root_key_seed);
    let public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&root.verifying_key().to_bytes());
    // WebVH update keys have their own did:key verification method. G resolves
    // the approval against the approver's update-key history at approved_at.
    let method = format!("did:key:{public}#{public}");
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(root, &method);
    let mut signature = ApprovalSignature {
        input: ApprovalSignatureInput {
            approval_context: ApprovalContext::RealmGovernance {},
            approval_target: ApprovalTarget::Event {
                event_id: event.event_id.clone(),
            },
            request_canonical_digest: Hash::new(arkret_canonical::canonical_sha256(event)?)?,
            operation: arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1.to_owned(),
            action: arkret_wire::CapabilityActionId::MlsCommit,
            realm_id: event.require_realm_id()?.clone(),
            initiating_actor_id: event.actor_id.clone(),
            approver_did: Did::new(&reviewer.controller.actor)?,
            approved_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            nonce,
        },
        proof: ApprovalSignatureProof {
            verification_method: DidUrl::new(method).map_err(anyhow::Error::msg)?,
            signature: String::new(),
        },
    };
    signature.proof.signature = signer.sign_raw_base64url(
        &arkret_signatures::approval_signature::approval_signature_signing_bytes(&signature)?,
    );
    Ok(signature)
}

async fn post(
    origin: &ActualAgentDeployment,
    unit: &MlsCommitSubmission,
) -> Result<(reqwest::StatusCode, serde_json::Value)> {
    mls::post_self_submission(
        &origin.controller,
        &SelfAuthoritySubmitRequestBody::MlsCommit(unit.clone()),
    )
    .await
}

async fn counts(database: &str, event: &Event) -> Result<(i64, i64)> {
    let id = event.event_id.to_string();
    query(database, move |db| {
        let row = db.query_one(
            "SELECT
            (SELECT count(*) FROM mls_roster_add_claims WHERE commit_event_ref=$1),
            (SELECT count(*) FROM event_approval_private_audit WHERE event_id=$1)",
            &[&id],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await
}

async fn shortfall_copies(database: &str, submission: &MlsCommitSubmission) -> Result<(i64, i64)> {
    let key = submission.idempotency_key.as_uuid().to_string();
    query(database, move |db| {
        let row = db.query_one(
            "SELECT
            (SELECT count(*) FROM mls_approval_shortfalls WHERE idempotency_key=$1),
            (SELECT count(*) FROM mls_forward_approval_shortfalls WHERE idempotency_key=$1)",
            &[&key],
        )?;
        Ok((row.get(0), row.get(1)))
    })
    .await
}

pub(super) struct PendingAdd<'a> {
    pub material: arkret_wire::MlsGroupStateMaterial,
    pub group: &'a mut ArkretMlsGroup,
    pub base: &'a MlsGroupValue,
    pub event: Event,
    pub welcome: MlsWelcomeDelivery,
}

pub(super) async fn run(
    governor: &mut ActualAgentDeployment,
    reviewer: &ActualAgentDeployment,
    origin: &mut ActualAgentDeployment,
    candidate: PendingAdd<'_>,
    relay: crate::harness::ScanGapControl,
) -> Result<()> {
    let PendingAdd {
        material,
        group,
        base,
        event,
        welcome,
    } = candidate;
    let database = governor
        .station
        .owned_database_url()
        .context("G database")?;
    let bare = MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        commit_event: event.clone(),
        welcomes: vec![welcome],
        idempotency_key: new_key()?,
        approval_signatures: None,
        recovery_source: None,
    };
    relay.withhold_mls_result(
        &event.event_id,
        arkret_wire::ErrorCode::ClaimRequired.http_status(),
    );
    let (lost, problem) = post(origin, &bare).await?;
    let (drops, probes) = relay.release_mls_result();
    ensure!(
        lost.is_server_error() && drops > 0,
        "G's missing-vote result did not reach the fault boundary: {lost}, drops={drops}, probes={probes}, {problem}"
    );
    let origin_db = origin
        .station
        .owned_database_url()
        .context("C database")?
        .to_owned();
    ensure!(shortfall_copies(database, &bare).await? == (1, 0));
    ensure!(shortfall_copies(&origin_db, &bare).await? == (0, 0));
    let mut supplemented = bare.clone();
    supplemented.idempotency_key = new_key()?;
    supplemented.approval_signatures =
        Some(vec![vote(reviewer, &event, mls::fresh_uuid_v7()).await?]);
    let (premature, problem) = post(origin, &supplemented).await?;
    ensure!(
        premature == reqwest::StatusCode::CONFLICT
            && problem["type"] == "https://arkret.org/problems/duplicate_conflict",
        "a lost response must not authorize a new attempt"
    );
    let (status, problem) = post(origin, &bare).await?;
    ensure!(
        relay.release_mls_result().1 > probes,
        "C did not probe G for the missing result: {status}, problem={problem}"
    );
    ensure!(
        status.as_u16() == arkret_wire::ErrorCode::ClaimRequired.http_status()
            && problem["reason_code"] == "approval_required",
        "expected a verified shortfall: {status} {}",
        problem["type"]
    );
    ensure!(
        occurrences(database, &event.event_id).await? == (0, 0)
            && counts(database, &event).await? == (0, 0)
    );
    no_governing_event(database, &event.event_id).await?;
    ensure!(shortfall_copies(&origin_db, &bare).await? == (0, 1));
    origin.station.restart_external_process().await?;
    ensure!(
        post(origin, &bare).await? == (status, problem.clone()),
        "C did not recover the original shortfall"
    );
    let mut changed_vote = supplemented.clone();
    changed_vote.idempotency_key = bare.idempotency_key;
    let (changed_status, changed) = post(origin, &changed_vote).await?;
    ensure!(
        changed_status == reqwest::StatusCode::CONFLICT
            && changed["type"] == "https://arkret.org/problems/duplicate_conflict"
    );
    relay.withhold_mls_result(&event.event_id, 200);
    let ((lost, _), (other, _)) =
        tokio::try_join!(post(origin, &supplemented), post(origin, &supplemented))?;
    let (new_drops, probes) = relay.release_mls_result();
    ensure!(
        lost.is_server_error()
            && other.is_server_error()
            && new_drops > drops
            && counts(database, &event).await? == (1, 1),
        "the approved Add must win once before C receives its outcome"
    );
    let (accepted, body) = post(origin, &supplemented).await?;
    ensure!(
        relay.release_mls_result().1 > probes,
        "C did not probe G for its accepted outcome: {accepted}, body={body}"
    );
    ensure!(
        accepted.is_success() && body["commit"]["event_id"] == event.event_id.as_str(),
        "supplement returned {accepted} {}",
        body.get("detail").unwrap_or(&body["status"])
    );
    ensure!(
        occurrences(database, &event.event_id).await? == (1, 1)
            && counts(database, &event).await? == (1, 1)
    );
    ensure!(post(origin, &bare).await? == (status, problem));
    ensure!(post(origin, &supplemented).await? == (accepted, body));
    supplemented.idempotency_key = new_key()?;
    let (new_status, new_problem) = post(origin, &supplemented).await?;
    ensure!(
        new_status == reqwest::StatusCode::CONFLICT
            && new_problem["type"] == "https://arkret.org/problems/duplicate_conflict"
    );
    let replicated = human::wait_for_committed(&reviewer.controller, &event.event_id).await?;
    ensure!(
        matches!(replicated, arkret_wire::CommittedEventView::Full(view) if view.event == event),
        "H must receive exactly the original signed Event"
    );
    let recipient_db = reviewer
        .station
        .owned_database_url()
        .context("H database")?;
    ensure!(counts(recipient_db, &event).await?.1 == 0);
    ensure!(shortfall_copies(recipient_db, &bare).await? == (0, 0));
    eprintln!(
        "G retained the verified shortfall; C recovered it after restart; the approved Add consumed one nonce and froze one roster entry; exact attempts recovered both results"
    );
    let full = accepted_full_view(&origin.controller, &event.event_id).await?;
    group.install_accepted_commit(&full, base)?;
    let committer = Member::from_client(origin.controller.clone(), origin.account.clone())?;
    let owner = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let new_member = Member::from_client(reviewer.controller.clone(), reviewer.account.clone())?;
    install_bindings(group, &[&owner, &committer, &new_member]).await?;
    let (cut, mut update) =
        prepare_update(&owner, &committer, group, &event.require_realm_id()?).await?;
    let (missing_status, missing) = post(origin, &update).await?;
    ensure!(missing_status == status && missing["reason_code"] == "approval_required");
    no_governing_event(database, &update.commit_event.event_id).await?;
    let nonce = mls::fresh_uuid_v7();
    update.idempotency_key = new_key()?;
    update.approval_signatures = Some(vec![
        vote(reviewer, &update.commit_event, nonce.clone()).await?,
    ]);
    let (paid, updated) = post(origin, &update).await?;
    ensure!(
        paid.is_success() && updated["commit"]["event_id"] == update.commit_event.event_id.as_str(),
        "no-Add supplement returned {paid} {}",
        updated["detail"]
    );
    ensure!(counts(database, &update.commit_event).await? == (0, 1));
    let full = accepted_full_view(&origin.controller, &update.commit_event.event_id).await?;
    group.install_accepted_commit(&full, &cut)?;
    install_bindings(group, &[&owner, &committer, &new_member]).await?;
    let (_, mut next) =
        prepare_update(&owner, &committer, group, &event.require_realm_id()?).await?;
    next.approval_signatures = Some(vec![vote(reviewer, &next.commit_event, nonce).await?]);
    let (refused, duplicate) = post(origin, &next).await?;
    ensure!(
        !refused.is_success() && duplicate["reason_code"] == "approval_nonce_reused",
        "second Event with a consumed approval nonce returned {refused} {}",
        duplicate["type"]
    );
    no_governing_event(database, &next.commit_event.event_id).await?;
    ensure!(counts(database, &next.commit_event).await? == (0, 0));
    eprintln!(
        "No-Add Commit required its own approval; reuse of its consumed nonce on a new Event rolled back"
    );
    Ok(())
}

async fn prepare_update(
    owner: &Member,
    committer: &Member,
    group: &mut ArkretMlsGroup,
    realm: &RealmId,
) -> Result<(MlsGroupValue, MlsCommitSubmission)> {
    let cut = current(owner, realm).await?;
    let binding = MlsGovernanceBindingPayload::new(
        cut.effective_scope.clone(),
        Some(cut.current_mls_commit_event_ref.clone()),
        cut.epoch,
        cut.epoch + 1,
        cut.current_key_access_revision,
    )?;
    let update = group.self_update_commit_with_governance_binding(&binding)?;
    let (payload, material) = mls::commit_payload_with_public_material(
        group,
        cut.current_mls_commit_event_ref.clone(),
        cut.current_key_access_revision,
        &update,
        binding,
    )?;
    let event = committer
        .client
        .author_event(
            realm.as_str(),
            arkret_wire::EventKind::MlsCommit.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    Ok((
        cut,
        MlsCommitSubmission {
            mls_group_state_material: Some(material.clone()),
            commit_event: event,
            welcomes: Vec::new(),
            idempotency_key: new_key()?,
            approval_signatures: None,
            recovery_source: None,
        },
    ))
}
