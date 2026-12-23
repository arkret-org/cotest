//! Ordinary Human join after Genesis. Bind a single-use target grant to its signed membership
//! Event.
use arkret_models_crypto::{KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody};
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_wire::{
    Base64UrlString, EndpointId, EventAdmissionSubmission, Hash, KeyOperationSignature,
    MlsJoinClaimTerminalOutcome, MlsJoinKeypackageGrant, MlsJoinSigner, RequestId, StreamCommit,
};
use jiff::SignedDuration;

use super::*;
use crate::scenarios::mls_lifecycle_live as lifecycle;

pub(in super::super) struct Admission {
    pub join: StreamCommit,
    member_event: Event,
    lag: Option<HeldGrant>,
    pub(super) grant: MlsJoinKeypackageGrant,
    request_id: [u8; 16],
}

struct HeldGrant(crate::harness::ScanGapControl);

impl Drop for HeldGrant {
    fn drop(&mut self) {
        self.0.withhold_join_grant(None);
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

pub(super) async fn join(
    governor: &ArkretServer,
    administrator: &Member,
    committer: &Member,
    target: &Member,
    base: &MlsGroupValue,
    realm: &RealmId,
    control: Option<crate::harness::ScanGapControl>,
) -> Result<Admission> {
    let prepared =
        prepare_self_join(governor, target, base, realm, SignedDuration::from_mins(5)).await?;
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

async fn prepare_self_join(
    governor: &ArkretServer,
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
                "Join with a single-device grant",
            )?,
        )
        .await?;
    prepare_grant(target, base, event, lifetime)
}

pub(super) struct PreparedAdmission {
    pub submission: EventAdmissionSubmission,
    request_id: [u8; 16],
}

pub(super) fn prepare_grant(
    target: &Member,
    base: &MlsGroupValue,
    event: Event,
    lifetime: SignedDuration,
) -> Result<PreparedAdmission> {
    ensure!(event.actor_id == target.actor);
    let realm = &event.require_realm_id()?;
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let id = uuid::Uuid::parse_str(&lifecycle::fresh_uuid_v7())?;
    let mut r = MlsJoinKeypackageGrant {
        admission_id: id.to_string(),
        join_event_ref: event.event_id.clone(),
        join_event_envelope_digest: Hash::new(arkret_canonical::canonical_sha256(&event)?)
            .map_err(anyhow::Error::msg)?,
        realm_id: realm.clone(),
        effective_scope: base.effective_scope.clone(),
        target: signer(target),
        issued_at: now,
        expires_at: now + lifetime,
        post_join_claim_max_count: 1,
        timeout_authorization:
            arkret_wire::MlsTimeoutAuthorization::LeaveIfNoAdmittedAddAndNoActiveLeaf,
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
    let mut submit = EventAdmissionSubmission::new(event);
    submit.mls_join_keypackage_grant = Some(Box::new(r));
    submit.validate()?;
    Ok(PreparedAdmission {
        submission: submit,
        request_id,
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
    } = prepared;
    let event = &submit.event;
    let lag = control.map(|control| {
        control.withhold_join_grant(Some(&event.event_id));
        HeldGrant(control)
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
    let disposition = arkret::submit_membership_with_grant(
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
    let grant = *submit
        .mls_join_keypackage_grant
        .context("prepared membership grant")?;
    Ok(Admission {
        join: commit,
        member_event: submit.event,
        lag,
        grant,
        request_id,
    })
}

/// Frozen request for the hot and cold recovery reads.
pub(crate) struct FrozenRemoteClaim {
    pub request: KeyPackagesClaimRequestBody,
}

pub(crate) async fn prepare_remote_claim(
    source: &ArkretServer,
    destination: &ArkretServer,
    requester: &Member,
    recipient: &Member,
    base: &MlsGroupValue,
    lifetime: SignedDuration,
) -> Result<FrozenRemoteClaim> {
    let admission = join(
        source,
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
    Ok(FrozenRemoteClaim { request })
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
    let r = &a.grant;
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
    let request_id = request.claim_request_token.to_string();
    let retained: bool = query(origin.owned_database_url().context("C source database")?, move |db| {
        Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM ordinary_keypackage_claim_sources WHERE claim_request_token=$1)",
            &[&request_id])?.get(0))
    }).await?;
    ensure!(
        !retained,
        "C stored a fresh intent for the former membership generation"
    );
    let request_id = request.claim_request_token.to_string();
    let source = request.service_binding.source_id.to_string();
    let allocated: bool = query(station.owned_database_url().context("H claim database")?, move |db| {
        Ok(db.query_one("SELECT EXISTS(SELECT 1 FROM peer_keypackage_claims WHERE source_id=$1 AND claim_request_token=$2 AND outcome IS NOT NULL)",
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
    let r = &a.grant;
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
            let request_id = request.claim_request_token.to_string();
            let join_id = a.join.commit_id.to_string();
            let (attempted,allocated,replicated) = query(db,move |db| {
                let row = db.query_one("SELECT EXISTS(SELECT 1 FROM keypackage_claim_attempts WHERE claim_request_token=$1),
                    EXISTS(SELECT 1 FROM mls_post_join_allocations WHERE join_commit_id=$2),
                    EXISTS(SELECT 1 FROM mls_join_winning_grants WHERE join_commit_id=$2)", &[&request_id,&join_id])?;
                Ok((row.get::<_,bool>(0),row.get::<_,bool>(1),row.get::<_,bool>(2)))
            }).await?;
            ensure!(
                !allocated && !replicated,
                "H accepted an allocation before receiving G's winning grant"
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
        held.0.withhold_join_grant(None);
        human::ensure_same_commit(
            &a.join,
            &human::wait_for_committed(&target.client, &a.member_event.event_id).await?,
        )?;
        eprintln!("H observed the claim before the winning join grant and allocated zero packages");
    }
    loop {
        let (status, bytes) = lifecycle::post_claim(&owner.client, &request).await?;
        if status.is_success() {
            let outcome: KeyPackagesClaimResponseBody = serde_json::from_slice(&bytes)?;
            outcome
                .validate_for_request(&request)
                .map_err(anyhow::Error::msg)?;
            let (again, replay) = lifecycle::post_claim(&owner.client, &request).await?;
            ensure!(
                again.is_success() && replay == bytes,
                "H failed original post-join allocation replay"
            );
            let db = station
                .owned_database_url()
                .context("H allocation database")?;
            let join = a.join.commit_id.to_string();
            let digest = arkret_canonical::canonical_sha256(r)?;
            let scope = serde_json::to_value(&r.effective_scope)?;
            let actor = serde_json::to_value(&r.target.actor_id)?;
            let (slots, packages): (i64, i64) = query(db, move |connection| {
                // Count issued packages independently of the slot table. An unbound
                // allocation would be invisible to an inner join through that table.
                let row = connection.query_one(
                    "SELECT
                        (SELECT count(*) FROM mls_post_join_allocations
                         WHERE join_commit_id=$1 AND grant_digest=$2),
                        (SELECT count(DISTINCT (c->'claim_attestation'->>'claim_id',c->>'keypackage_ref'))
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
                tokio::time::sleep(backoff.max(std::time::Duration::from_millis(wait_ms))).await;
                let mut next_id = [0u8; 16];
                getrandom::fill(&mut next_id)?;
                let next = Base64UrlString::new(arkret_canonical::base64url_encode(next_id))
                    .map_err(anyhow::Error::msg)?;
                request.claim_request_token = next;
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
    add_with_join(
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
    // Obtain J before requesting the one-use package. Never submit the candidate Add.
    let prepared = prepare_self_join(
        &g.station,
        target,
        &base,
        &realm,
        SignedDuration::from_secs(60),
    )
    .await?;
    let a = publish_join(&g.station, target, prepared, None).await?;
    let site = if case == CompensationCase::LateReader {
        &g.station
    } else {
        &h.station
    };
    let _fresh = welcome::publish_one_retaining(target, None).await?;
    let (claims, ..) = claim(&executor, &c.station, target, site, &a).await?;
    let [record] = claims.claims.as_slice() else {
        anyhow::bail!("expected exactly one claim")
    };
    ensure!(
        record
            .claim_attestation
            .target_membership_commit_id
            .as_ref()
            == Some(&a.join.commit_id)
    );
    let query_body = arkret_wire::MlsJoinFinalityRequestBody {
        join_commit_id: a.join.commit_id.clone(),
        claim_attestation: record.claim_attestation.clone(),
    };
    ensure!(
        g.station
            .query_join_terminal(&c.station, &query_body)
            .await?
            .is_none()
    );
    let receiver_join = if case == CompensationCase::LateReader {
        let admitted = join(
            &g.station,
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
    let r = &a.grant;
    human::ensure_same_commit(
        &a.join,
        &human::wait_for_committed(&executor.client, &a.member_event.event_id).await?,
    )?;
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
    let wait = std::time::Duration::try_from(r.expires_at - arkret_canonical::Timestamp::now())
        .unwrap_or_default();
    tokio::time::sleep(wait).await;
    let cert = tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            if let Some(receipt) = current_governor
                .query_join_terminal(&c.station, &query_body)
                .await?
            {
                break Ok::<_, anyhow::Error>(receipt);
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    })
    .await??;
    ensure!(
        current_governor
            .query_join_terminal(&c.station, &query_body)
            .await?
            .as_ref()
            == Some(&cert)
    );
    let winner = cert.winning_terminal_commit_id.to_string();
    let (event,commit):(arkret_wire::Event,arkret_wire::StreamCommit)=query(current_governor.owned_database_url().context("G database")?,move|db|{
        let row=db.query_one("SELECT e.envelope::text,c.commit_json::text FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE c.commit_id=$1",&[&winner])?;
        Ok((serde_json::from_str(row.get::<_,&str>(0))?,serde_json::from_str(row.get::<_,&str>(1))?))
    }).await?;
    human::ensure_commit_signed_by(&commit, current_governor)?;
    ensure!(
        event.executed_by
            == Some(arkret_wire::ActorId::service(
                current_governor.service_id().clone()
            ))
    );
    ensure!(event.actor_id == target.actor && event.payload["membership"] == "leave");
    let original = Some(commit);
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
    let history: arkret_models_identity::AuthenticatedServiceResolution = serde_json::from_value(
        crate::harness::expect_json(
            current_governor.http().get(current_governor.url(&format!(
                "/_arkret/open/services/{}/resolution",
                current_governor.service_id()
            ))),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    arkret::verify_mls_join_claim_terminal_receipt(&cert, &history)?;
    ensure!(
        cert.realm_id == realm
            && cert.terminal_outcome == MlsJoinClaimTerminalOutcome::CompensatedTimeoutRemove
            && cert.join_commit_id == a.join.commit_id
            && cert.governor_service_id == *current_governor.service_id()
            && cert.keypackage_ref.as_str() == record.keypackage_ref.as_str()
            && cert.claim_id == record.claim_attestation.claim_id
            && cert.winning_terminal_commit_id
                == original
                    .as_ref()
                    .context("missing compensation commit")?
                    .commit_id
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
    ensure!(
        current_governor
            .query_join_terminal(&c.station, &query_body)
            .await?
            .as_ref()
            == Some(&cert)
    );
    Ok(())
}
