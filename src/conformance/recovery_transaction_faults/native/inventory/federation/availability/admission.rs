//! Ordinary Human join after Genesis. Use all participant signatures and both real C stages.
use arkret_keystore::KeyStore as _;
use arkret_models_crypto::{KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody};
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_wire::{
    AuthoritySourceId, AuthorizationRef, Base64UrlString, EndpointId, EventAdmissionSubmission,
    Hash, KeyOperationSignature, KeypackageClaimId, MlsJoinAdmissionReceipt,
    MlsJoinClaimTerminalOutcome, MlsJoinCommitment, MlsJoinReservation, MlsJoinSigner,
    MlsJoinTimeoutCompensation, RequestId, StreamCommit, StreamCommitId,
};
use ed25519_dalek::Signer as _;
use jiff::SignedDuration;

use super::*;
use crate::scenarios::mls_lifecycle_live as lifecycle;

pub(in super::super) struct Admission {
    pub join: StreamCommit,
    member_event: Event,
    executor_custody: ExecutorCustody,
    lag: Option<HeldReceipt>,
    pub(super) receipt: MlsJoinAdmissionReceipt,
    request_id: [u8; 16],
}

struct HeldReceipt(crate::harness::ScanGapControl);

impl Drop for HeldReceipt {
    fn drop(&mut self) {
        self.0.withhold_join_receipt(None);
    }
}

fn signer(member: &Member) -> MlsJoinSigner {
    MlsJoinSigner {
        actor_id: member.actor.clone(),
        endpoint: EndpointId::Device {
            device_id: member.device.clone(),
        },
        authorization_event_ref: member.authorize_event_id.clone(),
        verification_method: member.method.clone(),
    }
}

async fn stage(owner: &Member, body: &serde_json::Value) -> Result<serde_json::Value> {
    let request = serde_json::from_value(body.clone())?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match owner
            .client
            .sdk()
            .self_mls_issue_join_receipt(&request)
            .await
        {
            Ok(response) => return Ok(serde_json::to_value(response)?),
            Err(arkret_http_client::Error::Api {
                status: 503,
                ref error,
                ..
            }) if matches!(
                error.error_code(),
                Some(
                    arkret_wire::ErrorCode::RevisionUnavailable
                        | arkret_wire::ErrorCode::TemporarilyUnavailable
                )
            ) && std::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

pub(super) async fn join(
    (governor, origin): (&ArkretServer, &ArkretServer),
    administrator: &Member,
    committer: &Member,
    target: &Member,
    base: &MlsGroupValue,
    realm: &RealmId,
    control: Option<crate::harness::ScanGapControl>,
) -> Result<Admission> {
    let prepared = reserve_self_join(
        governor,
        origin,
        committer,
        target,
        base,
        realm,
        SignedDuration::from_mins(5),
    )
    .await?;
    admit(
        governor,
        administrator,
        committer,
        target,
        target,
        prepared,
        control,
    )
    .await
}

async fn reserve_self_join(
    governor: &ArkretServer,
    origin: &ArkretServer,
    committer: &Member,
    target: &Member,
    base: &MlsGroupValue,
    realm: &RealmId,
    lifetime: SignedDuration,
) -> Result<PreparedAdmission> {
    human::prepare_join(
        &target.client,
        realm.as_str(),
        governor,
        RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64).as_str(),
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let event = target
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                target.account.clone(),
                MembershipPayloadState::Join,
                "Join with a single-device reservation",
            )?,
        )
        .await?;
    reserve_for(
        governor, origin, committer, target, target, base, event, lifetime,
    )
    .await
}

pub(super) struct PreparedAdmission {
    pub submission: EventAdmissionSubmission,
    executor_custody: ExecutorCustody,
    request_id: [u8; 16],
}

#[derive(serde::Serialize, serde::Deserialize)]
struct StoredCompensationOriginal {
    submission: EventAdmissionSubmission,
    reduction_event: Event,
}

struct ExecutorCustody {
    directory: tempfile::TempDir,
    master: zeroize::Zeroizing<[u8; 32]>,
}

impl ExecutorCustody {
    fn reopen(&self) -> Result<arkret_keystore::EncryptedFileKeyStore> {
        Ok(arkret_keystore::EncryptedFileKeyStore::new(
            self.directory.path().join("executor.keystore"),
            "cotest-join-executor",
            *self.master,
        )?)
    }

    fn slot_key(station: &arkret_wire::DidCoreId, admission_id: &str) -> String {
        format!("mls-join-escrow:{station}:{admission_id}")
    }

    fn store_original(
        &self,
        station: &arkret_wire::DidCoreId,
        admission_id: &str,
        submission: &EventAdmissionSubmission,
        reduction_event: &Event,
    ) -> Result<()> {
        let store = self.reopen()?;
        let bytes = serde_json::to_vec(&StoredCompensationOriginal {
            submission: submission.clone(),
            reduction_event: reduction_event.clone(),
        })?;
        store.store(&Self::slot_key(station, admission_id), &bytes)?;
        Ok(())
    }

    fn recover_original(
        &self,
        station: &arkret_wire::DidCoreId,
        admission_id: &str,
    ) -> Result<Option<(EventAdmissionSubmission, Event)>> {
        let store = self.reopen()?;
        let bytes = match store.load(&Self::slot_key(station, admission_id)) {
            Ok(bytes) => bytes,
            Err(error) if error.is_not_found() => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let stored: StoredCompensationOriginal = serde_json::from_slice(&bytes)?;
        Ok(Some((stored.submission, stored.reduction_event)))
    }
}

/// The target authorizes its device. The original Event author signs the conditional action.
pub(super) async fn reserve(
    governor: &ArkretServer,
    origin: &ArkretServer,
    committer: &Member,
    target: &Member,
    author: &Member,
    base: &MlsGroupValue,
    event: Event,
) -> Result<PreparedAdmission> {
    reserve_for(
        governor,
        origin,
        committer,
        target,
        author,
        base,
        event,
        SignedDuration::from_mins(5),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reserve_for(
    governor: &ArkretServer,
    origin: &ArkretServer,
    committer: &Member,
    target: &Member,
    author: &Member,
    base: &MlsGroupValue,
    event: Event,
    lifetime: SignedDuration,
) -> Result<PreparedAdmission> {
    ensure!(event.actor_id == author.actor);
    let realm = &event.require_realm_id()?;
    let head = lifecycle::accepted_full_view(&committer.client, &base.current_mls_commit_event_ref)
        .await?
        .commit;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let id = uuid::Uuid::parse_str(&lifecycle::fresh_uuid_v7())?;
    let mut r = MlsJoinReservation {
        admission_id: id.to_string(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: Hash::new(arkret_canonical::canonical_sha256(&event)?)
            .map_err(anyhow::Error::msg)?,
        realm_id: realm.clone(),
        effective_scope: base.effective_scope.clone(),
        governance_generation: head.governance_generation,
        base_group_state_ref: base.current_mls_commit_event_ref.clone(),
        previous_epoch: base.epoch,
        key_access_revision: base.current_key_access_revision,
        cipher_suite: base.cipher_suite.clone(),
        target: signer(target),
        committer: signer(committer),
        successor: signer(committer),
        issuer_station_id: committer.account.station_id.clone(),
        issued_at: now,
        expires_at: now + lifetime,
        post_join_claim_max_count: Some(1),
        signature: KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(target.method.as_str())
                .map_err(anyhow::Error::msg)?,
            signature_algorithm: None,
            signature: Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
        },
    };
    r.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &target.key.to_bytes(),
        target.method.as_str(),
        &r.signing_bytes()?,
    )?;
    let mut request_id = [0u8; 16];
    getrandom::fill(&mut request_id)?;
    let make_issue = |reservation: &MlsJoinReservation| -> Result<serde_json::Value> {
        let mut commitment = MlsJoinCommitment {
            reservation_digest: Hash::new(arkret_canonical::canonical_sha256(reservation)?)?,
            claim_attestation: None,
            signature: reservation.signature.clone(),
        };
        commitment.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &committer.key.to_bytes(),
            committer.method.as_str(),
            &commitment.signing_bytes()?,
        )?;
        let command = arkret_wire::MlsJoinReceiptIssueRequestBody {
            event: event.clone(),
            reservation: Box::new(reservation.clone()),
            commitment: Box::new(commitment),
            claim_request_id: Base64UrlString::new(arkret_canonical::base64url_encode(request_id))
                .map_err(anyhow::Error::msg)?,
        };
        command.validate()?;
        Ok(serde_json::to_value(command)?)
    };
    ensure!(origin.service_id() == &committer.account.station_id);
    if governor.service_id() != origin.service_id() {
        // The target can sign a valid reservation but has no occupied leaf yet.
        // Reusing this slot for the real reservation also checks zero journal writes.
        let mut unqualified = r.clone();
        unqualified.successor = signer(target);
        unqualified.signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
            &target.key.to_bytes(),
            target.method.as_str(),
            &unqualified.signing_bytes()?,
        )?;
        let negative = make_issue(&unqualified)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let rejected = loop {
            let response = crate::harness::send_recorded(
                committer
                    .client
                    .post("/_arkret/self/mls/join-receipts/issue")
                    .json(&negative),
            )
            .await?;
            if response.status.as_u16() != 503 || std::time::Instant::now() >= deadline {
                break response;
            }
            let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
            ensure!(matches!(
                problem.error_code(),
                Some(
                    arkret_wire::ErrorCode::RevisionUnavailable
                        | arkret_wire::ErrorCode::TemporarilyUnavailable
                )
            ));
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        };
        if rejected.status.as_u16() == 503 {
            let database = origin.owned_database_url().context("C native database")?;
            let realm = base.effective_scope.require_realm_id()?.to_string();
            let selectors = query(database, move |db| {
                Ok(db.query("SELECT selector->>'kind', count(*) FROM replica_authorization_rows WHERE realm_id=$1 GROUP BY 1 ORDER BY 1", &[&realm])?
                    .into_iter().map(|row|(row.get::<_,String>(0),row.get::<_,i64>(1))).collect::<Vec<_>>())
            }).await?;
            eprintln!("C held authorization row kinds after bounded retry: {selectors:?}");
        }
        ensure!(
            rejected.status.as_u16() == 409
                && rejected.json()?["type"] == "https://arkret.org/problems/failed_precondition",
            "C must reject a correctly signed reservation naming a successor without an occupied leaf: {} {}",
            rejected.status,
            rejected.text()
        );
    }
    let issue = make_issue(&r)?;
    let result = stage(committer, &issue).await?;
    ensure!(
        stage(committer, &issue).await? == result,
        "C changed the exact issued receipt on replay"
    );
    let receipt: MlsJoinAdmissionReceipt =
        serde_json::from_value(result["admission_receipt"].clone())?;
    ensure!(
        receipt.reservation == r
            && serde_json::to_value(&receipt.commitment)? == issue["commitment"]
    );
    let mut reduction_event = committer
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            json!({"realm_id": realm, "member_actor_id": target.actor, "membership": "leave"}),
        )
        .await?;
    reduction_event.actor_id = event.actor_id.clone();
    reduction_event.executed_by = Some(committer.actor.clone());
    reduction_event.authorization_ref = Some(
        AuthorizationRef::new(AuthoritySourceId::MLS_JOIN_TIMEOUT_COMPENSATION_V1)
            .map_err(anyhow::Error::msg)?,
    );
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut reduction_event,
        committer.key.to_bytes(),
    )?;
    let mut compensation = MlsJoinTimeoutCompensation {
        realm_id: realm.clone(),
        join_commit_id: StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            r.admission_id.as_bytes(),
        )),
        allocated_leaf_index: 1,
        keypackage_ref: Hash::new(arkret_canonical::canonical_sha256(&json!([
            "keypackage",
            &r.admission_id
        ]))?)
        .map_err(anyhow::Error::msg)?,
        claim_id: KeypackageClaimId::new(format!("ak:keypackage_claim:{}", r.admission_id))
            .map_err(anyhow::Error::msg)?,
        remove_proposal_or_commit_digest: Hash::new(arkret_canonical::canonical_sha256(
            &reduction_event,
        )?)
        .map_err(anyhow::Error::msg)?,
        expires_at: r.expires_at,
        verification_method: author.method.clone(),
        signature: Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .map_err(anyhow::Error::msg)?,
    };
    let sig_bytes = author.key.sign(&compensation.signing_bytes()?).to_bytes();
    compensation.signature = Base64UrlString::new(arkret_canonical::base64url_encode(sig_bytes))
        .map_err(anyhow::Error::msg)?;
    let mut submit = EventAdmissionSubmission::new(event.clone());
    submit.mls_join_admission_receipt = Some(Box::new(receipt.clone()));
    submit.mls_join_timeout_compensation = Some(Box::new(compensation));
    submit.validate()?;
    let author_key = author.key.verifying_key().to_bytes();
    arkret::verify_mls_join_delegation_author(&submit, &author_key, now)?;
    let station_ack = origin.import_join_delegation(&submit, &author_key).await?;
    let history = committer
        .client
        .sdk()
        .open_service_resolution(origin.service_id())
        .await?;
    arkret::verify_mls_join_receipt_signature(&receipt, &history)?;
    let mut master = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(master.as_mut())?;
    let executor_custody = ExecutorCustody {
        directory: tempfile::tempdir()?,
        master,
    };
    executor_custody.store_original(
        origin.service_id(),
        &r.admission_id,
        &submit,
        &reduction_event,
    )?;
    let (recovered, recovered_reduction) = executor_custody
        .recover_original(origin.service_id(), &r.admission_id)?
        .context("executor could not recover its private original")?;
    ensure!(
        recovered.mls_join_timeout_compensation == submit.mls_join_timeout_compensation
            && recovered_reduction == reduction_event
    );
    ensure!(origin.import_join_delegation(&submit, &author_key).await? == station_ack);
    Ok(PreparedAdmission {
        submission: submit,
        request_id,
        executor_custody,
    })
}

pub(super) async fn admit(
    governor: &ArkretServer,
    administrator: &Member,
    committer: &Member,
    target: &Member,
    author: &Member,
    prepared: PreparedAdmission,
    control: Option<crate::harness::ScanGapControl>,
) -> Result<Admission> {
    let admitted = publish_join(governor, author, prepared, control).await?;
    // C must recover the actual accepted J before writing its private claim intent.
    // Holding replication to H must not substitute a sleep or release that barrier.
    human::ensure_same_commit(
        &admitted.join,
        &human::wait_for_committed(&committer.client, &admitted.member_event.event_id).await?,
    )?;
    if admitted.lag.is_none() {
        human::ensure_same_commit(
            &admitted.join,
            &human::wait_for_committed(&target.client, &admitted.member_event.event_id).await?,
        )?;
    }
    administrator
        .client
        .grant_realm_actions_to_client(
            admitted
                .member_event
                .require_realm_id()
                .expect("Realm event")
                .as_str(),
            &target.client,
            &["ak.event.read", "ak.message.create"],
        )
        .await?;
    Ok(admitted)
}

async fn publish_join(
    governor: &ArkretServer,
    author: &Member,
    prepared: PreparedAdmission,
    control: Option<crate::harness::ScanGapControl>,
) -> Result<Admission> {
    let PreparedAdmission {
        submission: submit,
        request_id,
        executor_custody,
    } = prepared;
    let event = &submit.event;
    let lag = control.map(|control| {
        control.withhold_join_receipt(Some(&event.event_id));
        HeldReceipt(control)
    });
    let author_public = author.key.verifying_key().to_bytes();
    let producer = arkret::ProducerVerificationContext {
        actor: author.actor.clone(),
        verification_method: author.method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: author_public.to_vec(),
        },
        digest_suite: event.event_id.digest_suite_code().digest_suite(),
    };
    let verified = arkret::VerifiedSubmission::verify(submit.clone(), |_| Ok(producer.clone()))?;
    let disposition = arkret::submit_reserved_membership(
        &author.client.sdk(),
        &verified,
        &author_public,
        arkret_canonical::Timestamp::now(),
    )
    .await?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = disposition else {
        anyhow::bail!("membership was rejected: {disposition:?}")
    };
    human::ensure_commit_signed_by(&commit, governor)?;
    let receipt = *submit
        .mls_join_admission_receipt
        .context("prepared admission receipt")?;
    Ok(Admission {
        join: commit,
        member_event: submit.event,
        lag,
        receipt,
        request_id,
        executor_custody,
    })
}

/// Keeps the private executor record alive across the hot and cold recovery reads.
pub(crate) struct ReservedRemoteClaim {
    pub request: KeyPackagesClaimRequestBody,
    _executor_custody: ExecutorCustody,
}

pub(crate) async fn reserved_remote_claim(
    source: &ArkretServer,
    destination: &ArkretServer,
    requester: &Member,
    recipient: &Member,
    base: &MlsGroupValue,
    lifetime: SignedDuration,
) -> Result<ReservedRemoteClaim> {
    let admission = join(
        (source, source),
        requester,
        requester,
        recipient,
        base,
        base.effective_scope.require_realm_id()?,
        None,
    )
    .await?;
    let request = signed_claim_request(
        requester,
        source,
        recipient,
        destination,
        &admission,
        &admission.join.commit_id,
        lifetime,
    )?;
    Ok(ReservedRemoteClaim {
        request,
        _executor_custody: admission.executor_custody,
    })
}

fn signed_claim_request(
    owner: &Member,
    origin: &ArkretServer,
    target: &Member,
    station: &ArkretServer,
    a: &Admission,
    join: &arkret_wire::StreamCommitId,
    lifetime: SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    let r = &a.receipt.reservation;
    let mut request = lifecycle::claim_request_between_scoped(
        owner,
        origin,
        station,
        target,
        &r.effective_scope,
        a.request_id,
        lifetime,
    )?;
    request.target_membership_commit_id = Some(join.clone());
    request.mls_join_admission_receipt = Some(Box::new(a.receipt.clone()));
    request.expires_at = request.expires_at.min(r.expires_at);
    lifecycle::sign_device_claim(owner, &mut request)?;
    request.validate_shape()?;
    Ok(request)
}

pub(super) async fn require_former_join_refused_at_origin(
    owner: &Member,
    origin: &ArkretServer,
    target: &Member,
    station: &ArkretServer,
    admission: &Admission,
    former_join: &arkret_wire::StreamCommitId,
) -> Result<()> {
    let request = signed_claim_request(
        owner,
        origin,
        target,
        station,
        admission,
        former_join,
        SignedDuration::from_mins(5),
    )?;
    let mut missing = request.clone();
    missing.target_membership_commit_id = None;
    ensure!(missing.validate_shape().is_err());
    let (status, body) = lifecycle::post_claim(&owner.client, &missing).await?;
    let problem: serde_json::Value = serde_json::from_slice(&body)?;
    ensure!(
        status.is_client_error()
            && problem["type"] == "https://arkret.org/problems/schema_violation",
        "post-join claim missing J returned {status} {problem}"
    );
    let (status, body) = lifecycle::post_claim(&owner.client, &request).await?;
    let problem: serde_json::Value = serde_json::from_slice(&body)?;
    ensure!(
        status.is_client_error() && problem["type"] == "https://arkret.org/problems/claim_failed",
        "signed request with the former J returned {status} {problem}"
    );
    let request_id = request.claim_request_id.to_string();
    let retained: bool = query(origin.owned_database_url().context("C source database")?, move |db| {
        Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM ordinary_keypackage_claim_sources WHERE claim_request_id=$1)",
            &[&request_id])?.get(0))
    }).await?;
    ensure!(
        !retained,
        "C stored a fresh intent for the former membership generation"
    );
    let request_id = request.claim_request_id.to_string();
    let source = request.service_binding.source_id.to_string();
    let allocated: bool = query(station.owned_database_url().context("H claim database")?, move |db| {
        Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_id=$2 AND outcome IS NOT NULL)",
            &[&source, &request_id])?.get(0))
    }).await?;
    ensure!(!allocated, "H issued a package for a missing or former J");
    eprintln!("C refused missing J and former J; no source intent or H allocation");
    Ok(())
}

pub(super) async fn claim(
    owner: &Member,
    governor: &ArkretServer,
    target: &Member,
    station: &ArkretServer,
    a: &Admission,
) -> Result<(
    KeyPackagesClaimResponseBody,
    Vec<u8>,
    KeyPackagesClaimRequestBody,
)> {
    let r = &a.receipt.reservation;
    let mut request = signed_claim_request(
        owner,
        governor,
        target,
        station,
        a,
        &a.join.commit_id,
        SignedDuration::from_mins(5),
    )?;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(270);
    let mut backoff = std::time::Duration::from_secs(61);
    if let Some(held) = &a.lag {
        let (..) = lifecycle::post_claim(&owner.client, &request).await?;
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
            ensure!(
                !allocated && !replicated,
                "H accepted an allocation before receiving G's winning receipt"
            );
            if attempted && held.0.refused_join_copies() > 0 {
                break;
            }
            ensure!(
                tokio::time::Instant::now() < deadline,
                "failed to observe H's real pre-replication request"
            );
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
        held.0.withhold_join_receipt(None);
        human::ensure_same_commit(
            &a.join,
            &human::wait_for_committed(&target.client, &a.member_event.event_id).await?,
        )?;
        eprintln!(
            "H observed the claim before the winning join receipt and allocated zero packages"
        );
    }
    loop {
        let (status, bytes) = lifecycle::post_claim(&owner.client, &request).await?;
        if status.is_success() {
            let outcome: KeyPackagesClaimResponseBody = serde_json::from_slice(&bytes)?;
            outcome.validate_shape()?;
            let (again, replay) = lifecycle::post_claim(&owner.client, &request).await?;
            ensure!(
                again.is_success() && replay == bytes,
                "H failed original post-join allocation replay"
            );
            let db = station
                .owned_database_url()
                .context("H allocation database")?;
            let join = a.join.commit_id.to_string();
            let digest = arkret_canonical::canonical_sha256(
                request
                    .mls_join_admission_receipt
                    .as_deref()
                    .context("join admission receipt")?,
            )?;
            let scope = serde_json::to_value(&r.effective_scope)?;
            let actor = serde_json::to_value(&r.target.actor_id)?;
            let (slots, packages): (i64, i64) = query(db, move |connection| {
                // Count issued packages independently of the slot table. An unbound
                // allocation would be invisible to an inner join through that table.
                let row = connection.query_one(
                    "SELECT
                        (SELECT count(*) FROM mls_post_join_allocations
                         WHERE join_commit_id=$1 AND receipt_digest=$2),
                        (SELECT count(DISTINCT (p.source_id,p.claim_request_id,c->>'claim_id',c->>'keypackage_ref'))
                         FROM peer_keypackage_claims p
                         CROSS JOIN LATERAL jsonb_array_elements(p.outcome->'claims') c
                         WHERE c->'actor_id'=$3 AND c->'claim_attestation'->'intended_scope'=$4
                           AND (c->'claim_attestation'->>'target_membership_commit_id'=$1
                                OR c->'claim_attestation'->>'target_membership_commit_id' IS NULL))",
                    &[&join, &digest, &actor, &scope],
                )?;
                Ok((row.get(0), row.get(1)))
            }).await?;
            ensure!(
                (slots, packages) == (1, 1),
                "H retained {slots} allocation slots and issued {packages} packages after replay"
            );
            eprintln!(
                "H recovered join {} with one durable allocation and one package",
                a.join.commit_id
            );
            return Ok((outcome, bytes, request));
        }
        let problem: serde_json::Value = serde_json::from_slice(&bytes)?;
        ensure!(
            tokio::time::Instant::now() < deadline,
            "post-join allocation timed out: {status} {problem}"
        );
        let wait_ms = problem
            .pointer("/error/context/retry_after_ms")
            .or_else(|| problem.get("retry_after_ms"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(1000)
            .max(1000);
        match problem["type"].as_str().and_then(|t| t.rsplit('/').next()) {
            Some("failed_precondition" | "temporarily_unavailable") => {
                tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await
            }
            Some("claim_failed") => {
                // Only C's journal can register a replacement after verifying H's
                // zero-allocation receipt. An opaque refusal isn't that authority.
                tokio::time::sleep(backoff.max(std::time::Duration::from_millis(wait_ms))).await;
                let mut next_id = [0u8; 16];
                getrandom::fill(&mut next_id)?;
                let next = Base64UrlString::new(arkret_canonical::base64url_encode(next_id))
                    .map_err(anyhow::Error::msg)?;
                let reserve = json!({"event":a.member_event,"reservation":r,"commitment":a.receipt.commitment,"claim_request_id":next});
                let outcome = stage(owner, &reserve).await?;
                ensure!(
                    outcome == json!({"reservation":r})
                        || outcome == json!({"admission_receipt":a.receipt}),
                    "C changed the accepted reservation while issuing a replacement claim request"
                );
                request.claim_request_id = next;
                lifecycle::sign_device_claim(owner, &mut request)?;
                request.validate_shape()?;
                backoff = backoff.saturating_mul(2);
            }
            _ => anyhow::bail!("post-join allocation: {status} {problem}"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CompensationCase {
    AuthorOffline,
    Handoff,
    LateReader,
}

pub(super) async fn author_offline(
    g: &ActualAgentDeployment,
    h: &mut ActualAgentDeployment,
    c: &ActualAgentDeployment,
    case: CompensationCase,
) -> Result<()> {
    use arkret_models_kernel::authority_commit::{
        MembershipCompensationAcceptanceOutcome, MembershipCompensationEvidence,
        MembershipCompensationUnitKind, MembershipCompensationUnitSubmission,
    };
    let owner = Member::from_client(g.controller.clone(), g.account.clone())?;
    let home_member = Member::from_client(h.controller.clone(), h.account.clone())?;
    let local_applicant;
    let target = if case == CompensationCase::LateReader {
        let client = crate::harness::deployment::additional_controller(
            g,
            "compensation-applicant",
            &format!("ak:device:{}", mls::fresh_uuid_v7()),
        )
        .await?;
        let account = arkret_wire::AccountId::new(
            client
                .principal
                .as_ref()
                .context("local applicant")?
                .core_id
                .clone(),
            g.station.service_id().clone(),
        );
        local_applicant = Member::from_client(client, account)?;
        &local_applicant
    } else {
        &home_member
    };
    let executor = Member::from_client(c.controller.clone(), c.account.clone())?;
    let (realm, _) = create_visible(g, &[c, h], "Original author offline at J").await?;
    let cj = super::join(c, g, &realm).await?;
    owner
        .client
        .grant_realm_actions_to_client(realm.as_str(), &executor.client, &["ak.mls.commit"])
        .await?;
    let (mut gs, ..) = activate(&owner, &realm).await?;
    let _occupied = add_with_join(
        &owner,
        &g.station,
        &executor,
        &c.station,
        &mut gs,
        &current(&owner, &realm).await?,
        &[&owner, &executor],
        AdmissionBasis::Preactivation(&cj),
    )
    .await?;
    let base = current(&owner, &realm).await?;
    // This case intentionally dispatches no claim and observes the real signed expiry.
    let prepared = reserve_self_join(
        &g.station,
        &c.station,
        &executor,
        target,
        &base,
        &realm,
        SignedDuration::from_secs(60),
    )
    .await?;
    let a = publish_join(&g.station, target, prepared, None).await?;
    let receiver_join = if case == CompensationCase::LateReader {
        let admitted = join(
            (&g.station, &c.station),
            &owner,
            &executor,
            &home_member,
            &base,
            &realm,
            None,
        )
        .await?;
        ensure!(admitted.join.stream_position > a.join.stream_position);
        Some(admitted.join)
    } else {
        h.station.stop_external_process().await?;
        None
    };
    let r = &a.receipt.reservation;
    human::ensure_same_commit(
        &a.join,
        &human::wait_for_committed(&executor.client, &a.member_event.event_id).await?,
    )?;
    ensure!(
        c.station
            .join_terminal_certificate(&realm, &r.admission_id, &a.join.commit_id)
            .await?
            .is_none(),
        "C certified failure before the closed reservation deadline"
    );
    let wait = std::time::Duration::try_from(r.expires_at - arkret_canonical::Timestamp::now())
        .unwrap_or_default();
    tokio::time::sleep(wait + std::time::Duration::from_millis(100)).await;
    let cert = c
        .station
        .join_terminal_certificate(&realm, &r.admission_id, &a.join.commit_id)
        .await?
        .context("C did not close an expired reservation with no dispatched claims")?;
    ensure!(
        cert.terminal_outcome == MlsJoinClaimTerminalOutcome::CompensatedTimeoutRemove
            && c.station
                .join_terminal_certificate(&realm, &r.admission_id, &a.join.commit_id)
                .await?
                == Some(cert.clone())
    );
    let c_history = executor
        .client
        .sdk()
        .open_service_resolution(c.station.service_id())
        .await?;
    arkret::verify_mls_join_claim_terminal_receipt(&cert, &c_history)?;
    let (recovered, event) = a
        .executor_custody
        .recover_original(c.station.service_id(), &r.admission_id)?
        .context("executor lost its private original")?;
    let mls_join_timeout_compensation = *recovered
        .mls_join_timeout_compensation
        .context("missing recovered timeout compensation")?;
    let unit = MembershipCompensationUnitSubmission {
        unit_kind: MembershipCompensationUnitKind::MembershipCompensation,
        event_submission: EventAdmissionSubmission::new(event.clone()),
        membership_compensation_evidence: MembershipCompensationEvidence {
            mls_join_timeout_compensation,
        },
    };
    unit.validate()?;
    let current_governor = if case == CompensationCase::Handoff {
        // The original author never reconnects. Its Station can hold a new governance tenure.
        h.station.start_external_process().await?;
        let (change, changed) = crate::scenarios::fanout_route_miss_live::origin_binding_live::activate_member_successor(
        &g.station, &mut h.station, &owner.client, &owner.account, realm.as_str(),
    ).await?;
        let replication = crate::scenarios::fanout_route_miss_live::replication_body(
            &owner.client,
            &change,
            &changed,
        )
        .await?;
        crate::scenarios::fanout_route_miss_live::replicate(&c.station, &h.station, &replication)
            .await?;
        human::ensure_same_commit(
            &changed,
            &human::wait_for_committed(&executor.client, &change.event_id).await?,
        )?;
        &h.station
    } else {
        &g.station
    };
    let mut original = None;
    for _ in 0..2 {
        let reply =
            crate::harness::send_recorded(executor.client.post("/_arkret/self/events").json(&unit))
                .await?;
        ensure!(
            reply.status.is_success(),
            "external compensation submission returned {}: {}",
            reply.status,
            reply
                .json()?
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or("no detail")
        );
        let accepted: MembershipCompensationAcceptanceOutcome =
            serde_json::from_value(reply.json()?)?;
        human::ensure_commit_signed_by(&accepted.commit, current_governor)?;
        ensure!(accepted.commit.event_ref == event.event_id);
        if let Some(prior) = &original {
            ensure!(prior == &accepted.commit);
        }
        original = Some(accepted.commit);
    }
    ensure!(
        occurrences(
            current_governor
                .owned_database_url()
                .context("current governor database")?,
            &event.event_id
        )
        .await?
            == (1, 1)
    );
    let received = human::wait_for_committed(&executor.client, &event.event_id).await?;
    let received = received.commit();
    ensure!(Some(received) == original.as_ref());
    let historical_reader = if receiver_join.is_some() {
        &home_member
    } else {
        &executor
    };
    let received_by_reader =
        human::wait_for_committed(&historical_reader.client, &event.event_id).await?;
    human::ensure_same_commit(received, &received_by_reader)?;
    let reader = historical_reader
        .client
        .sdk()
        .own_station_result_client()?
        .context("executor needs a bound native client for historical verification")?;
    if let Some(receiver_join) = receiver_join {
        let cut = reader
            .snapshot_head(&arkret_wire::StreamRef::Realm {
                realm_id: (realm).clone(),
            })
            .await?;
        let cut = cut.value()?;
        ensure!(
            cut.retention_and_history_floor.history_access == arkret_wire::HistoryAccess::SinceJoin
        );
        let floor = cut
            .retention_and_history_floor
            .stream_floors
            .iter()
            .find(|floor| floor.stream_ref == receiver_join.stream_ref)
            .context("receiver has no Realm history floor")?;
        ensure!(
            floor.oldest_position == receiver_join.stream_position
                && floor.oldest_position > a.join.stream_position
        );
        let db = h
            .station
            .owned_database_url()
            .context("late member station database")?;
        let join_id = a.member_event.event_id.to_string();
        let reduction_id = event.event_id.to_string();
        let (earlier_originals, private_openings): (i64,i64) = query(db, move |db| {
            let counts = db.query_one("SELECT
                (SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed'),
                (SELECT count(*) FROM membership_compensation_evidence b JOIN canonical_events e ON e.pk=b.event_pk WHERE e.envelope->>'event_id'=$2)",
                &[&join_id, &reduction_id])?;
            Ok((counts.get(0),counts.get(1)))
        }).await?;
        ensure!((earlier_originals, private_openings) == (0, 0));
    }
    let verified = garth::own_station_results::read_window_dependency(
        &reader,
        &arkret_wire::CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: received.commit_id.clone(),
            stream_ref: received.stream_ref.clone(),
            stream_position: received.stream_position,
        },
    )
    .await?;
    let full = verified.full()?;
    ensure!(full.event == event && &full.commit == received);
    let mut second = unit.clone();
    let next = &mut second.event_submission.event;
    next.created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    crate::harness::refresh_typed_event_proof_with_signing_seed(next, executor.key.to_bytes())?;
    let second_id = next.event_id.clone();
    ensure!(second_id != event.event_id);
    second.validate()?;
    let refused =
        crate::harness::send_recorded(executor.client.post("/_arkret/self/events").json(&second))
            .await?;
    let problem: arkret_wire::Problem = serde_json::from_value(refused.json()?)?;
    ensure!(
        refused.status.is_client_error()
            && problem.error_code() == Some(arkret_wire::ErrorCode::MembershipCompensationConflict),
        "the spent delegation returned {} {}",
        refused.status,
        problem.problem_type
    );
    no_governing_event(
        current_governor
            .owned_database_url()
            .context("current governor database")?,
        &second_id,
    )
    .await?;
    eprintln!(
        "C certified only after expiry; the designated external device recovered its original and G accepted its one reduction without the original author"
    );
    Ok(())
}
