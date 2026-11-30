//! Ordinary Human join after Genesis. Use all participant signatures and both real C stages.
use super::*;
use arkret_wire::{
    Base64UrlString, EventAdmissionSubmission, Hash, KeyOperationSignature,
    MembershipCompensationAction, MembershipCompensationDelegation, MembershipCompensationDelegationCore,
    MembershipCompensationDelegationRef, MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation,
    MlsJoinSigner, MlsWelcomeRecipientEndpoint, OperationSignature, RealmCommit, RequestId,
};
use arkret_models_collaboration::governance::realm_join_intake::RealmJoinIntent;
use arkret_models_crypto::{KeyPackagesClaimRequestBody,KeyPackagesClaimResponseBody};
use crate::scenarios::mls_lifecycle_live as lifecycle;
use chrono::{Duration,Utc};

pub(super) struct Admission {
    pub join: RealmCommit,
    member_event: Event,
    lag: Option<HeldReceipt>,
    receipt: MlsJoinAdmissionReceipt,
    request_id: [u8;16],
}

struct HeldReceipt(crate::harness::ScanGapControl);

impl Drop for HeldReceipt {
    fn drop(&mut self) {
        self.0.withhold_join_receipt(None);
    }
}

fn signer(member: &Member) -> MlsJoinSigner {
    MlsJoinSigner {actor_id:member.actor.clone(),endpoint:MlsWelcomeRecipientEndpoint::Device {device_id:member.device.clone()},
        authorization_event_ref:member.authorize_event_id.clone(),verification_method:member.method.clone()}
}

async fn stage(owner: &Member, body: &serde_json::Value) -> Result<serde_json::Value> {
    let result = crate::harness::send_recorded(owner.client.post("/_arkret/self/mls/join-receipts/issue").json(body)).await?;
    ensure!(result.status.is_success(), "join receipt stage: {}", result.context());
    result.json()
}

pub(super) async fn join(governor: &ArkretServer, administrator: &Member, committer: &Member, target: &Member,
    base: &MlsGroupValue, realm: &RealmId, control: Option<crate::harness::ScanGapControl>) -> Result<Admission> {
    human::prepare_join(&target.client,realm.as_str(),governor,
        RequestId::new_v7_at(Utc::now().timestamp_millis() as u64).as_str(),RealmJoinIntent::MemberJoin).await?;
    let event = target.client.author_event(realm.as_str(),EventKind::MemberState.as_str(),
        human::membership_payload(realm.as_str(),target.account.clone(),MembershipPayloadState::Join,"Join with a single-device reservation")?).await?;
    let head = lifecycle::accepted_full_view(&committer.client,&base.current_mls_commit_event_ref).await?.commit;
    let now = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let id = uuid::Uuid::parse_str(&lifecycle::fresh_uuid_v7())?;
    let mut r = MlsJoinReservation {admission_id:id.to_string(), join_event_ref:event.event_id.clone(),
        join_event_envelope_digest:Hash::new(arkret_canonical::canonical_sha256(&event)?).map_err(anyhow::Error::msg)?,
        realm_id:realm.clone(),effective_scope:base.effective_scope.clone(),mls_group_id:base.effective_scope.canonical_mls_group_id()?,
        governance_generation:head.governance_generation,base_group_state_ref:base.current_mls_commit_event_ref.clone(),
        previous_epoch:base.epoch,key_access_revision:base.current_key_access_revision,cipher_suite:base.cipher_suite.clone(),
        target:signer(target),committer:signer(committer),successor:signer(committer),issuer_station_id:committer.account.station_id.clone(),
        issued_at:now,expires_at:now+Duration::minutes(5),post_join_claim_limit:Some(1),
        signature:KeyOperationSignature {kid:arkret_wire::NonEmptyString::new(target.method.as_str()).map_err(anyhow::Error::msg)?,
            signature_algorithm:None,signature:Base64UrlString::new("AA").map_err(anyhow::Error::msg)?}};
    r.signature=arkret_signatures::keypackages::sign_keypackage_signing_input(&target.key.to_bytes(),target.method.as_str(),&r.signing_bytes()?)?;
    let mut request_id=[0u8;16];
    getrandom::fill(&mut request_id)?;
    let reserve=json!({"event":event,"reservation":r,"claim_request_id":arkret_canonical::base64url_encode(request_id)});
    ensure!(stage(committer,&reserve).await? == json!({"reservation":r}));
    let mut commitment=MlsJoinCommitment {reservation:r.clone(),claim_attestation:None,signature:r.signature.clone()};
    commitment.signature=arkret_signatures::keypackages::sign_keypackage_signing_input(&committer.key.to_bytes(),committer.method.as_str(),&commitment.signing_bytes()?)?;
    let issue=json!({"event":event,"commitment":commitment});
    let result=stage(committer,&issue).await?;
    ensure!(stage(committer,&issue).await? == result,"C changed the exact issued receipt on replay");
    let receipt:MlsJoinAdmissionReceipt=serde_json::from_value(result["admission_receipt"].clone())?;
    ensure!(receipt.commitment==commitment);
    let core=MembershipCompensationDelegationCore {admission_id:id,join_event_ref:event.event_id.clone(),join_commit_ref:None,
        reservation_digest:Some(Hash::new(arkret_canonical::canonical_sha256(&r)?).map_err(anyhow::Error::msg)?),
        subject_id:target.actor.clone(),executor_id:committer.actor.clone(),executor_service_id:committer.account.station_id.clone(),
        verification_method:committer.method.clone(),resource_realm_id:realm.clone(),expires_at:r.expires_at,action:MembershipCompensationAction::Leave};
    let mut delegation=MembershipCompensationDelegation {delegation_id:MembershipCompensationDelegationRef::new(
        format!("ak:membership_compensation_delegation:{}",arkret_canonical::canonical_sha256(&core)?)).map_err(anyhow::Error::msg)?,
        core,proof:OperationSignature {verification_method:target.method.clone(),created_at:now,jws:String::new()}};
    delegation.proof.jws=arkret_signatures::jws::sign_jws_ed25519(&delegation.signing_bytes()?,&target.key).map_err(anyhow::Error::msg)?;
    let mut submit=EventAdmissionSubmission::new(event.clone());
    submit.mls_join_admission_receipt=Some(Box::new(receipt.clone()));
    submit.membership_compensation_delegation=Some(Box::new(delegation));
    submit.validate()?;
    let lag = control.map(|control| {
        control.withhold_join_receipt(Some(&event.event_id));
        HeldReceipt(control)
    });
    let result=crate::harness::send_recorded(target.client.post("/_arkret/self/events").json(&submit)).await?;
    ensure!(result.status.is_success(),"member submission with receipt: {}",result.context());
    let disposition:AuthoritySubmitResponseBody=serde_json::from_value(result.json()?)?;
    let AuthoritySubmitResponseBody::Accepted {commit,..}=disposition else {anyhow::bail!("membership was rejected: {disposition:?}")};
    human::ensure_commit_signed_by(&commit,governor)?;
    if lag.is_none() {
        human::ensure_same_commit(&commit,&human::wait_for_committed(&target.client,&event.event_id).await?)?;
    }
    administrator.client.grant_realm_actions_to_client(realm.as_str(),&target.client,&["ak.event.read","ak.message.create"]).await?;
    Ok(Admission {join:commit,member_event:event,lag,receipt,request_id})
}

pub(super) async fn claim(owner:&Member, governor:&ArkretServer, target:&Member, station:&ArkretServer,
    a:&Admission) -> Result<(KeyPackagesClaimResponseBody,Vec<u8>,KeyPackagesClaimRequestBody)> {
    let r=&a.receipt.commitment.reservation;
    let mut request=lifecycle::claim_request_between_scoped(owner,governor,station,target,&r.effective_scope,a.request_id,Duration::minutes(5))?;
    request.target_membership_commit_id=Some(a.join.commit_id.clone());
    request.join_admission_receipt_digest=Some(Hash::new(arkret_canonical::canonical_sha256(&a.receipt)?).map_err(anyhow::Error::msg)?);
    request.mls_join_admission_receipt=Some(Box::new(a.receipt.clone()));
    request.expires_at=request.expires_at.min(r.expires_at);
    lifecycle::sign_device_claim(owner,&mut request)?;
    request.validate_shape()?;
    let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(270);
    let mut backoff = std::time::Duration::from_secs(61);
    if let Some(held) = &a.lag {
        let (_, _) = lifecycle::post_claim(&owner.client,&request).await?;
        let db = station.owned_database_url().context("H database")?;
        loop {
            let request_id = request.claim_request_id.to_string();
            let join_id = a.join.commit_id.to_string();
            let (attempted,allocated,replicated) = query(db,move |db| {
                let row = db.query_one("SELECT EXISTS(SELECT 1 FROM keypackage_claim_attempts WHERE claim_request_id=$1),
                    EXISTS(SELECT 1 FROM mls_post_join_allocations WHERE join_commit_id=$2),
                    EXISTS(SELECT 1 FROM mls_join_winning_receipts WHERE join_commit_id=$2)", &[&request_id,&join_id])?;
                Ok((row.get::<_,bool>(0),row.get::<_,bool>(1),row.get::<_,bool>(2)))
            }).await?;
            ensure!(!allocated && !replicated,"H accepted an allocation before receiving G's winning receipt");
            if attempted && held.0.refused_join_copies()>0 {break}
            ensure!(tokio::time::Instant::now()<deadline,"failed to observe H's real pre-replication request");
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        held.0.withhold_join_receipt(None);
        human::ensure_same_commit(&a.join,&human::wait_for_committed(&target.client,&a.member_event.event_id).await?)?;
        eprintln!("H observed the claim before the winning join receipt and allocated zero packages");
    }
    loop {
        let (status,bytes)=lifecycle::post_claim(&owner.client,&request).await?;
        if status.is_success() {
            let outcome:KeyPackagesClaimResponseBody=serde_json::from_slice(&bytes)?;
            outcome.validate_shape()?;
            let (again,replay)=lifecycle::post_claim(&owner.client,&request).await?;
            ensure!(again.is_success() && replay==bytes,"H failed original post-join allocation replay");
            let db = station.owned_database_url().context("H allocation database")?;
            let join = a.join.commit_id.to_string();
            let digest = request.join_admission_receipt_digest.as_ref().context("receipt digest")?.to_string();
            let (slots,packages): (i64,i64) = query(db, move |connection| {
                let row = connection.query_one("SELECT count(*),COUNT(DISTINCT p.keypackage_id)
                    FROM mls_post_join_allocations a JOIN peer_keypackage_claims p USING (source_id,claim_request_id)
                    WHERE a.join_commit_id=$1 AND a.receipt_digest=$2",&[&join,&digest])?;
                Ok((row.get(0),row.get(1)))
            }).await?;
            ensure!((slots,packages)==(1,1),"H retained {slots} allocations and {packages} packages after replay");
            eprintln!("H recovered join {} with one durable allocation and one package",a.join.commit_id);
            return Ok((outcome,bytes,request))
        }
        let problem:serde_json::Value=serde_json::from_slice(&bytes)?;
        ensure!(tokio::time::Instant::now()<deadline,"post-join allocation timed out: {status} {problem}");
        let wait_ms = problem.pointer("/error/context/retry_after_ms").or_else(|| problem.get("retry_after_ms"))
            .and_then(serde_json::Value::as_u64).unwrap_or(1000).max(1000);
        match problem["type"].as_str().and_then(|t| t.rsplit('/').next()) {
            Some("failed_precondition") => tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await,
            Some("claim_failed") => {
                // Only C's journal can register a replacement after verifying H's
                // zero-allocation receipt. An opaque refusal isn't that authority.
                tokio::time::sleep(backoff.max(std::time::Duration::from_millis(wait_ms))).await;
                let mut next_id = [0u8;16];
                getrandom::fill(&mut next_id)?;
                let next = Base64UrlString::new(arkret_canonical::base64url_encode(next_id)).map_err(anyhow::Error::msg)?;
                let reserve = json!({"event":a.member_event,"reservation":r,"claim_request_id":next});
                ensure!(stage(owner,&reserve).await? == json!({"reservation":r}));
                request.claim_request_id = next;
                lifecycle::sign_device_claim(owner,&mut request)?;
                request.validate_shape()?;
                backoff = backoff.saturating_mul(2);
            }
            _ => anyhow::bail!("post-join allocation: {status} {problem}"),
        }
    }
}
