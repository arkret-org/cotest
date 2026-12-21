//! Active encrypted groups admit the original member Event before any one-use allocation.
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_wire::{RealmInviteLinkId, RequestId};

use super::*;
use crate::scenarios::native_operation_contracts::realm_invite_links as links;

async fn submit(
    author: &Member,
    prepared: &admission::PreparedAdmission,
) -> Result<Option<arkret_wire::StreamCommit>> {
    membership_outcome(send_membership(author, prepared).await?, prepared)
}

async fn send_membership(
    author: &Member,
    prepared: &admission::PreparedAdmission,
) -> Result<crate::harness::RecordedResponse> {
    crate::harness::send_recorded(
        author
            .client
            .post("/_arkret/self/events")
            .json(&prepared.submission),
    )
    .await
}

async fn competing_outcome(
    author: &Member,
    prepared: &admission::PreparedAdmission,
    response: crate::harness::RecordedResponse,
) -> Result<Option<arkret_wire::StreamCommit>> {
    if response.status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
        ensure!(problem.error_code() == Some(arkret_wire::ErrorCode::TemporarilyUnavailable));
        // Both initial requests finished. Resolve the same signed original at the new cut.
        return submit(author, prepared).await;
    }
    membership_outcome(response, prepared)
}

fn membership_outcome(
    response: crate::harness::RecordedResponse,
    prepared: &admission::PreparedAdmission,
) -> Result<Option<arkret_wire::StreamCommit>> {
    if response.status.is_client_error() {
        let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
        ensure!(
            response.status == reqwest::StatusCode::NOT_FOUND
                && problem.error_code() == Some(arkret_wire::ErrorCode::NotFound),
            "the unavailable link returned a different problem: {}",
            problem.problem_type
        );
        return Ok(None);
    }
    ensure!(
        response.status.is_success(),
        "membership submission: {}",
        response.context()
    );
    let result: AuthoritySubmitResponseBody = serde_json::from_value(response.json()?)?;
    result.validate_for_request(&arkret_wire::AuthoritySubmitRequestBody::Event(
        prepared.submission.clone(),
    ))?;
    match result {
        AuthoritySubmitResponseBody::Accepted { commit, .. } => Ok(Some(commit)),
        AuthoritySubmitResponseBody::Rejected { reason_code, .. } => {
            ensure!(
                reason_code == "not_found",
                "unexpected link rejection: {reason_code}"
            );
            Ok(None)
        }
    }
}

pub(super) async fn knock(target: &Member, governor: &ArkretServer, realm: &RealmId) -> Result<()> {
    let request = RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
    human::prepare_join(
        &target.client,
        realm.as_str(),
        governor,
        request.as_str(),
        RealmJoinIntent::Knock,
    )
    .await?;
    change_membership(
        target,
        realm,
        MembershipPayloadState::Knock,
        "Request entry",
    )
    .await
}

async fn change_membership(
    target: &Member,
    realm: &RealmId,
    membership: MembershipPayloadState,
    reason: &str,
) -> Result<()> {
    let event = target
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(realm.as_str(), target.account.clone(), membership, reason)?,
        )
        .await?;
    let submission = crate::publication::initial_submission(event.clone(), "")?;
    let response =
        crate::harness::send_recorded(target.client.post("/_arkret/self/events").json(&submission))
            .await?;
    ensure!(
        response.status == reqwest::StatusCode::OK,
        "first own membership submission failed: {}",
        response.context()
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(response.json()?)?;
    outcome.validate_for_request(&arkret_wire::AuthoritySubmitRequestBody::Event(
        submission.clone(),
    ))?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        anyhow::bail!("first own membership submission was not accepted");
    };
    arkret::VerifiedProducerEvent::verify(
        submission.event,
        &arkret::ProducerVerificationContext {
            actor: target.actor.clone(),
            verification_method: target.method.clone(),
            public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: target.key.verifying_key().to_bytes().to_vec(),
            },
            digest_suite: realm.digest_suite_code().digest_suite(),
        },
    )?;
    ensure!(commit.event_ref == event.event_id);
    let replay = human::submit_and_expect_commit(
        &target.client,
        &target.account,
        target.device.as_str(),
        &event,
    )
    .await?;
    ensure!(
        replay == commit,
        "membership replay changed the winning Commit"
    );
    Ok(())
}

/// The Realm trusts the governor's registered Station method for this claim.
struct EntryGate<'a> {
    station: &'a ArkretServer,
    policy_digest: arkret_wire::Hash,
}

impl<'a> EntryGate<'a> {
    async fn install(station: &'a ArkretServer, owner: &Member, realm: &RealmId) -> Result<Self> {
        use arkret_models_kernel::events_payloads::realm::RealmPolicyBundlePayload;
        let realm_id = realm.to_string();
        let current: Option<Value> = query(
            station.owned_database_url().context("G database")?,
            move |db| {
                Ok(db
                    .query_opt(
                        "SELECT value FROM realm_policy_bundle_current_states WHERE realm_id=$1",
                        &[&realm_id],
                    )?
                    .map(|row| row.get(0)))
            },
        )
        .await?;
        let mut next = match current {
            Some(value) => {
                let bundle: RealmPolicyBundlePayload = serde_json::from_value(value)?;
                bundle.restate(bundle.policy_revision + 1)
            }
            None => RealmPolicyBundlePayload::new(1),
        };
        next.join_policy = Some(serde_json::from_value(json!({
            "gates":[{"gate_id":"member-credential","kind":"claim_required",
                "required_claims":["member"],"trusted_issuer_ids":[station.service_id()]}],
            "combinator":"all"
        }))?);
        let digest = arkret_canonical::canonical_sha256(&next.join_policy)?;
        owner
            .client
            .submit_event(
                realm.as_str(),
                EventKind::RealmPolicyBundle.as_str(),
                serde_json::to_value(next)?,
            )
            .await?;
        Ok(Self {
            station,
            policy_digest: arkret_wire::Hash::new(digest).map_err(anyhow::Error::msg)?,
        })
    }

    async fn sign_acceptance(&self, applicant: &Member, original: Event) -> Result<Event> {
        use arkret_models_kernel::governance::membership_invite::JoinGateProof;
        let created_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let mut claim: JoinGateProof = serde_json::from_value(json!({
            "gate_id":"member-credential","kind":"claim_required","realm_id":original.require_realm_id().expect("Realm event"),
            "applicant_actor_id":applicant.actor,"policy_digest":self.policy_digest,
            "created_at":arkret_canonical::format_timestamp_canonical(created_at),"issuer_id":self.station.service_id(),"claims":["member"],"proofs":[]
        }))?;
        let mut proof = arkret_wire::PayloadProof {
            verification_method: arkret_wire::DidUrl::new(format!(
                "{}#station-signing",
                self.station.service_did()
            ))
            .map_err(anyhow::Error::msg)?,
            payload_digest: Some(claim.payload_digest()?),
            created_at,
            domain: None,
            audience: None,
            proof_purpose: None,
            signature: None,
            jws: None,
        };
        let detached = arkret_signatures::sign_ed25519_detached_jws(
            &self.station.federation_signing_key()?,
            &arkret_canonical::canonical_json_bytes(&claim.proof_binding_object(&proof)?)?,
        )?;
        proof.signature = Some(
            detached
                .strip_prefix("eyJhbGciOiJFZDI1NTE5In0..")
                .unwrap_or(&detached)
                .to_owned(),
        );
        claim.proofs.push(proof);
        let mut payload = serde_json::to_value(original.payload)?;
        payload["gate_proofs"] = json!([claim]);
        applicant
            .client
            .author_event(
                original.scope_ref.require_realm_id()?.as_str(),
                original.kind.as_str(),
                payload,
            )
            .await
    }
}

async fn create_replicated_link(
    committer_station: &ArkretServer,
    owner: &Member,
    realm: &RealmId,
    lifetime_seconds: i64,
) -> Result<(
    arkret_models_kernel::governance::realm_invite_link::RealmInviteLinkSecret,
    Event,
)> {
    let (secret, event) = links::create(owner, realm, 1, lifetime_seconds).await?;
    let creation =
        crate::scenarios::mls_lifecycle_live::accepted_full_view(&owner.client, &event.event_id)
            .await?;
    // The issuer needs a verified local cut. Do not read the private link through the issuer.
    crate::scenarios::signal_live::wait_for_replica_cut(
        committer_station
            .owned_database_url()
            .context("committer database")?,
        &creation.commit,
    )
    .await?;
    Ok((secret, event))
}

async fn competing_link(
    gate: &EntryGate<'_>,
    c: &ArkretServer,
    owner: &Member,
    committer: &Member,
    targets: [&Member; 2],
    base: &MlsGroupValue,
    realm: &RealmId,
) -> Result<(
    usize,
    admission::PreparedAdmission,
    arkret_wire::StreamCommit,
)> {
    let g = gate.station;
    links::publish_link_preview_policy(owner, realm).await?;
    // A signed reservation alone cannot spend a link after the applicant withdrew their knock.
    let first = targets[0];
    let (withdrawn_secret, creation) = create_replicated_link(c, owner, realm, 3600).await?;
    let withdrawn_link = RealmInviteLinkId::from_event_id(&creation.event_id);
    links::prepare(first, g, realm, &withdrawn_link, &withdrawn_secret).await?;
    let event = links::accept_event(first, realm, &withdrawn_link, &withdrawn_secret).await?;
    let event = gate.sign_acceptance(first, event).await?;
    let withdrawn = admission::reserve(g, c, committer, first, first, base, event).await?;
    change_membership(
        first,
        realm,
        MembershipPayloadState::Leave,
        "Withdraw entry request",
    )
    .await?;
    ensure!(submit(first, &withdrawn).await?.is_none());
    no_governing_event(
        g.owned_database_url().context("G database")?,
        &withdrawn.submission.event.event_id,
    )
    .await?;
    ensure!(links::uses(&links::footprint(g, realm).await?, &withdrawn_link) == 0);
    knock(first, g, realm).await?;
    // Isolate expiry while both the knock and the longer-lived reservation are current.
    let (secret, creation) = create_replicated_link(c, owner, realm, 62).await?;
    let expiring_link = RealmInviteLinkId::from_event_id(&creation.event_id);
    let expires: arkret_canonical::Timestamp = serde_json::from_value(
        creation
            .payload
            .get("expires_at")
            .cloned()
            .context("signed link expiry")?,
    )?;
    links::prepare(first, g, realm, &expiring_link, &secret).await?;
    let event = links::accept_event(first, realm, &expiring_link, &secret).await?;
    let event = gate.sign_acceptance(first, event).await?;
    let expiring = admission::reserve(g, c, committer, first, first, base, event).await?;
    let until_expiry = std::time::Duration::try_from(expires - arkret_canonical::Timestamp::now())
        .unwrap_or_default();
    tokio::time::sleep(until_expiry + std::time::Duration::from_millis(100)).await;
    ensure!(submit(first, &expiring).await?.is_none());
    let database = g.owned_database_url().context("G database")?;
    no_governing_event(database, &expiring.submission.event.event_id).await?;
    ensure!(links::uses(&links::footprint(g, realm).await?, &expiring_link) == 0);
    let (secret, creation) = create_replicated_link(c, owner, realm, 3600).await?;
    let link = RealmInviteLinkId::from_event_id(&creation.event_id);
    let mut prepared = Vec::new();
    for target in targets {
        links::prepare(target, g, realm, &link, &secret).await?;
        let event = links::accept_event(target, realm, &link, &secret).await?;
        let event = gate.sign_acceptance(target, event).await?;
        prepared.push(admission::reserve(g, c, committer, target, target, base, event).await?);
    }
    ensure!(links::uses(&links::footprint(g, realm).await?, &link) == 0);
    let (first, second) = tokio::join!(
        send_membership(targets[0], &prepared[0]),
        send_membership(targets[1], &prepared[1])
    );
    let first = competing_outcome(targets[0], &prepared[0], first?).await?;
    let second = competing_outcome(targets[1], &prepared[1], second?).await?;
    let (winner, commit) = match (first, second) {
        (Some(commit), None) => (0, commit),
        (None, Some(commit)) => (1, commit),
        _ => anyhow::bail!("the last link use must admit exactly one target"),
    };
    no_governing_event(
        g.owned_database_url().context("G database")?,
        &prepared[1 - winner].submission.event.event_id,
    )
    .await?;
    ensure!(submit(targets[winner], &prepared[winner]).await?.as_ref() == Some(&commit));
    ensure!(links::uses(&links::footprint(g, realm).await?, &link) == 1);
    // The losing applicant still has a knock. Even an unused link cannot override a later ban.
    let loser = targets[1 - winner];
    let (secret, creation) = create_replicated_link(c, owner, realm, 3600).await?;
    let unused_link = RealmInviteLinkId::from_event_id(&creation.event_id);
    links::prepare(loser, g, realm, &unused_link, &secret).await?;
    let accept = links::accept_event(loser, realm, &unused_link, &secret).await?;
    let accept = gate.sign_acceptance(loser, accept).await?;
    let barred = admission::reserve(g, c, committer, loser, loser, base, accept).await?;
    let ban = owner
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            human::membership_payload(
                realm.as_str(),
                loser.account.clone(),
                MembershipPayloadState::Ban,
                "Close entry",
            )?,
        )
        .await?;
    human::submit_and_expect_commit(&owner.client, &owner.account, owner.device.as_str(), &ban)
        .await?;
    ensure!(submit(loser, &barred).await?.is_none());
    no_governing_event(database, &barred.submission.event.event_id).await?;
    ensure!(links::uses(&links::footprint(g, realm).await?, &unused_link) == 0);
    Ok((winner, prepared.swap_remove(winner), commit))
}

async fn check_allocation_after_restart(
    origin: &ArkretServer,
    home: &mut ArkretServer,
    committer: &Member,
    target: &Member,
    original: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    outcome: &arkret_models_crypto::KeyPackagesClaimResponseBody,
) -> Result<()> {
    use arkret_models_crypto::{
        PeerKeyPackagesClaimQueryResponseBody, PeerKeyPackagesClaimQueryState,
    };
    async fn peer(
        home: &ArkretServer,
        origin: &ArkretServer,
        request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> Result<PeerKeyPackagesClaimQueryResponseBody> {
        let body = arkret_canonical::canonical_json_bytes(request)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        let (status, bytes) = loop {
            let response = home
                .signed_peer_post_with_idempotency_key(
                    origin,
                    "/_arkret/peer/keys/keypackages/claim",
                    &body,
                    home.service_id(),
                    Some(request.claim_request_token.as_str()),
                )
                .await?;
            if response.0 != reqwest::StatusCode::SERVICE_UNAVAILABLE
                || std::time::Instant::now() >= deadline
            {
                break response;
            }
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        };
        ensure!(
            status.is_success(),
            "peer claim returned {status}: {}",
            String::from_utf8_lossy(&bytes)
        );
        let view: PeerKeyPackagesClaimQueryResponseBody = serde_json::from_slice(&bytes)?;
        view.validate_shape()
            .map_err(|e| anyhow::anyhow!("peer claim shape: {e:?}"))?;
        Ok(view)
    }
    home.restart_external_process().await?;
    let replay = peer(home, origin, original).await?;
    ensure!(
        replay.state == PeerKeyPackagesClaimQueryState::Claimed
            && serde_json::to_value(&replay.claim_outcome)? == serde_json::to_value(outcome)?
    );
    // Make both requests serviceable by inventory alone. They still share the one-use receipt.
    welcome::publish_one(target).await?;
    welcome::publish_one(target).await?;
    let mut attempts = Vec::new();
    for _ in 0..2 {
        let mut fresh = original.clone();
        let mut id = [0u8; 16];
        getrandom::fill(&mut id)?;
        fresh.claim_request_token =
            arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(id))
                .map_err(anyhow::Error::msg)?;
        crate::scenarios::mls_lifecycle_live::sign_device_claim(committer, &mut fresh)?;
        attempts.push(fresh);
    }
    let (first, second) = tokio::try_join!(
        peer(home, origin, &attempts[0]),
        peer(home, origin, &attempts[1])
    )?;
    let home_history = target
        .client
        .sdk()
        .open_service_resolution(home.service_id())
        .await?;
    for (request, result) in attempts.iter().zip([first, second]) {
        ensure!(
            result.state == PeerKeyPackagesClaimQueryState::ClaimFailed
                && result.claim_outcome.is_none()
        );
        let terminal = result
            .terminal_receipt
            .context("H has no signed zero-allocation outcome")?;
        ensure!(
            terminal.claim_request_token == request.claim_request_token
                && &terminal.source_id == origin.service_id()
                && &terminal.destination_id == home.service_id()
                && terminal.request_digest.as_str() == arkret_canonical::canonical_sha256(request)?
                && terminal.terminal_state
                    == arkret_models_crypto::KeyPackageClaimTerminalState::NeverClaimed
        );
        arkret::verify_peer_keypackage_terminal_receipt_signature(
            &terminal,
            home.service_id(),
            &home_history,
        )?;
    }
    let join = original
        .target_membership_commit_id
        .as_ref()
        .context("winning J")?
        .to_string();
    let count: i64 = query(
        home.owned_database_url().context("H database")?,
        move |db| {
            Ok(db
                .query_one(
                    "SELECT count(*) FROM mls_post_join_allocations WHERE join_commit_id=$1",
                    &[&join],
                )?
                .get(0))
        },
    )
    .await?;
    ensure!(
        count == 1,
        "concurrent request IDs changed the frozen allocation"
    );
    Ok(())
}

pub(super) async fn run(
    g: &mut ActualAgentDeployment,
    h: &mut ActualAgentDeployment,
    c: &ActualAgentDeployment,
) -> Result<()> {
    let relay = g.station.install_scan_gap_relay().await?;
    let owner = Member::from_client(g.controller.clone(), g.account.clone())?;
    let committer = Member::from_client(c.controller.clone(), c.account.clone())?;
    let applicant = Member::from_client(h.controller.clone(), h.account.clone())?;
    let client = crate::harness::deployment::additional_controller(
        h,
        "intake-racer",
        "ak:device:01904100-0000-7000-8000-000000000009",
    )
    .await?;
    let account = arkret_wire::AccountId::new(
        client
            .principal
            .as_ref()
            .context("second applicant")?
            .core_id
            .clone(),
        h.station.service_id().clone(),
    );
    let second = Member::from_client(client, account)?;
    for route in ["directed", "link", "reviewer"] {
        let (realm, _) = create_visible(g, &[c, h], route).await?;
        let cj = join(c, g, &realm).await?;
        owner
            .client
            .grant_realm_actions_to_client(realm.as_str(), &committer.client, &["ak.mls.commit"])
            .await?;
        let (mut group, ..) = activate(&owner, &realm).await?;
        let _occupied = add_with_join(
            &owner,
            &g.station,
            &committer,
            &c.station,
            &mut group,
            &current(&owner, &realm).await?,
            &[&owner, &committer],
            AdmissionBasis::Preactivation(&cj),
        )
        .await?;
        let base = current(&owner, &realm).await?;
        let gate = if route == "reviewer" {
            None
        } else {
            Some(EntryGate::install(&g.station, &owner, &realm).await?)
        };
        owner
            .client
            .submit_event(
                realm.as_str(),
                "ak.realm.join_rule",
                json!({"value":if route == "reviewer" { "knock" } else { "knock_restricted" }}),
            )
            .await?;
        let request =
            RequestId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
        let targets = [&applicant, &second];
        knock(&applicant, &g.station, &realm).await?;
        if route == "link" {
            knock(&second, &g.station, &realm).await?;
        }
        let (target, author, prepared, mut prior) = match route {
            "link" => {
                let (winner, prepared, commit) = competing_link(
                    gate.as_ref().context("link entry gate")?,
                    &c.station,
                    &owner,
                    &committer,
                    targets,
                    &base,
                    &realm,
                )
                .await?;
                (targets[winner], targets[winner], prepared, Some(commit))
            }
            "directed" => {
                let event = welcome::prepare_directed_accept(
                    &owner,
                    &g.station,
                    &applicant,
                    realm.as_str(),
                    request.as_str(),
                    'a',
                )
                .await?;
                let event = gate
                    .as_ref()
                    .context("directed entry gate")?
                    .sign_acceptance(&applicant, event)
                    .await?;
                let prepared = admission::reserve(
                    &g.station, &c.station, &committer, &applicant, &applicant, &base, event,
                )
                .await?;
                (&applicant, &applicant, prepared, None)
            }
            _ => {
                let event = owner
                    .client
                    .author_event(
                        realm.as_str(),
                        EventKind::MemberState.as_str(),
                        human::membership_payload(
                            realm.as_str(),
                            applicant.account.clone(),
                            MembershipPayloadState::Join,
                            "Approve the original knock",
                        )?,
                    )
                    .await?;
                let prepared = admission::reserve(
                    &g.station, &c.station, &committer, &applicant, &owner, &base, event,
                )
                .await?;
                (&applicant, &owner, prepared, None)
            }
        };
        if route == "directed" {
            let id = &prepared.submission.event.event_id;
            let control = relay.control();
            control.withhold_join_result(id);
            let lost = crate::harness::send_recorded(
                author
                    .client
                    .post("/_arkret/self/events")
                    .json(&prepared.submission),
            )
            .await?;
            let dropped = control.release_join_result();
            ensure!(
                dropped > 0,
                "directed admission did not reach the response fault"
            );
            if lost.status.is_success() {
                if let AuthoritySubmitResponseBody::Accepted { commit, .. } =
                    serde_json::from_value(lost.json()?)?
                {
                    human::ensure_commit_signed_by(&commit, &g.station)?;
                    ensure!(commit.event_ref == *id);
                    prior = Some(commit);
                }
            } else {
                ensure!(
                    lost.status.is_server_error(),
                    "unexpected admission response: {}",
                    lost.status
                );
            }
            ensure!(
                occurrences(g.station.owned_database_url().context("G database")?, id).await?
                    == (1, 1)
            );
        }
        let admitted = admission::admit(
            &g.station, &owner, &committer, target, author, prepared, None,
        )
        .await?;
        ensure!(prior.as_ref().is_none_or(|commit| commit == &admitted.join));
        welcome::publish_one(target).await?;
        let (batch, _, request) =
            admission::claim(&committer, &c.station, target, &h.station, &admitted).await?;
        ensure!(batch.claims.len() == 1);
        if route == "directed" {
            check_allocation_after_restart(
                &c.station,
                &mut h.station,
                &committer,
                target,
                &request,
                &batch,
            )
            .await?;
        }
        eprintln!("{route}: G accepted J; H replayed one durable allocation");
    }
    Ok(())
}
