//! Cross-Station MLS Welcomes (`zh/crypto-media/encryption-and-audit.md` §2.2
//! "cross-station recipient", `zh/crypto-media/device-lifecycle.md` §9.2.3,
//! `ak.vector.mls.cross_station_welcome_replication.v1`).
//!
//! Against two live Colands with separate PostgreSQL databases, Alice's Realm
//! is governed by Station X and Bob, Carol and Dave live on Station Y:
//!
//! 1. They accept Alice's directed Invites through Y; Bob activates the scope through Y.
//! 2. Bob claims Carol's KeyPackage on Y, the claim destination, and submits his inline Add Commit
//!    with Carol's Welcome to Y, which forwards it to X. X verifies everything but the claim of the
//!    Welcome and writes it into the Commit's committed-replication intent to Y; Y re-verifies the
//!    claim against its own ledger and queues the Welcome in the replica transaction. Carol reads
//!    her claim on Y, joins from the Welcome, ACKs it and consumes the claim against the Welcome
//!    binding Y recorded.
//! 3. Carol, now a member, adds Dave the same way: X signs her forwarded Commit, Y holds its exact
//!    bytes and queues Dave's Welcome, and Dave joins at epoch 2. Carol and Dave read the Commits
//!    they join from on Y, from Y's own typed current, although Bob and Carol authored them.
//! 4. Alice on X claims one of Dave's KeyPackages at Y through X's durable relay: Y executes the
//!    claim as its destination, X answers the stored outcome and replays it exactly, Dave reads it
//!    on Y, Y replays the exact peer command and answers its query, another digest under the same
//!    identity is `duplicate_conflict` at both Stations, Y's privacy failures share one opaque
//!    `claim_failed` view, and X closes a relayed failure as `claim_failed`.

use crate::harness::CanonicalJsonBody as _;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use arkret::{ArkretMlsGroup, MlsEndpointIdentity, MlsGovernanceBindingPayload};
use arkret_models_collaboration::sync_frames::demand_sync::RealmListMembership;
use arkret_models_crypto::{
    KeyPackagesClaimQueryRequestBody, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
    KeyPackagesUploadResponseBody, PeerKeyPackagesClaimQueryRequestBody,
    PeerKeyPackagesClaimQueryResponseBody, PeerKeyPackagesClaimQueryState,
};
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementRequestBody;
use arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority;
use arkret_models_kernel::governance::membership_invite::{
    InviteAcceptPayload, InviteExpectedState,
};
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_models_kernel::mls_roster_authority::{
    MlsMemberRosterAuthorityReadRequestBody, MlsRosterAuthorityReadResponseBody, MlsRosterRecord,
    MlsSelfRosterAuthorityReadResponseBody,
};
use arkret_wire::{
    AuthorityCommitStatus, AuthoritySubmitResponseBody, EndpointId, Event, EventKind, InviteId,
    MlsCommitSubmission, MlsWelcomeDelivery, RealmId, ScopeRef,
};
use jiff::SignedDuration as ChronoDuration;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::external_binary::{COLAND_SPEC, locate_external_binary};
use crate::harness::{
    ArkretServer, TestServerGroup, expect_json, invite_create_payload, test_service_signing_key,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::coauth_bootstrap::coauth_with_db_available;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, ensure_commit_signed_by, grant_realm_actions,
    prepare_join, station_env, submit_and_expect_commit, wait_for_committed,
};
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, create_human_actor_profile,
};
use crate::scenarios::mls_lifecycle_live::{
    ACTIVE_SUITE, Member, accepted_full_view, canonical, claim_request_between,
    claim_request_between_scoped, claim_request_to, claimed_keypackage_record, fresh_uuid_v7,
    json_equal, post_bytes_at, post_claim, post_json_at, post_mls_with_exact_retry, problem_type,
    recipient_welcomes, signed_welcome,
};
use crate::scenarios::protocol_payloads::account_summary::{account_frames, listed_row};

const GROUP: &str = "cross-station-mls-welcome";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002601";
const CAROL_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002603";
const DAVE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002607";
const EVE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002608";
const CLAIM_QUERY: &str = "/_arkret/self/keys/keypackage-claims/resolve";

pub fn genesis_creator_leaf_authority(
    group: &mut ArkretMlsGroup,
    creator: &Member,
) -> Result<MlsGenesisCreatorLeafAuthority> {
    group.install_local_creator_binding(
        creator.actor.clone(),
        Some(creator.authorize_event_id.clone()),
    )?;
    let bindings = group.verified_leaf_bindings()?;
    let [leaf] = bindings.as_slice() else {
        bail!("Genesis requires exactly one verified creator leaf");
    };
    ensure!(leaf.leaf_index == 0 && leaf.actor_id == creator.actor);
    let endpoint = match &leaf.endpoint {
        MlsEndpointIdentity::HumanDevice { device_id, .. } if device_id == &creator.device => {
            EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        _ => bail!("Genesis creator leaf is not the accepted device endpoint"),
    };
    let authority = MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: leaf.signature_key.clone(),
        endpoint,
        authorization_event_ref: leaf
            .device_authorize_event_id
            .clone()
            .context("Genesis creator leaf lacks DeviceAuthorize Event")?,
    };
    authority.validate()?;
    Ok(authority)
}

/// `member` on Y accepts Alice's directed Invite through its own Station.
pub async fn join_through_invite(
    alice: &Member,
    governance: &ArkretServer,
    member: &Member,
    realm: &str,
    request_id: &str,
    invite_digest: char,
) -> Result<arkret_wire::StreamCommit> {
    let accept =
        prepare_directed_accept(alice, governance, member, realm, request_id, invite_digest)
            .await?;
    let join = submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &accept,
    )
    .await?;
    let observed = wait_for_committed(&member.client, &accept.event_id).await?;
    crate::scenarios::human_device_producer_live::ensure_same_commit(&join, &observed)?;
    wait_for_joined_row(member, realm).await?;
    Ok(join)
}

pub(crate) async fn prepare_directed_accept(
    alice: &Member,
    governance: &ArkretServer,
    member: &Member,
    realm: &str,
    request_id: &str,
    invite_digest: char,
) -> Result<Event> {
    let created = alice
        .client
        .submit_event(
            realm,
            EventKind::InviteCreate.as_str(),
            invite_create_payload(
                &member.client.actor,
                member.client.service_id(),
                format!("sha256:{}", invite_digest.to_string().repeat(64)),
                arkret_canonical::Timestamp::now() + ChronoDuration::from_hours(24 * 7),
            )?,
        )
        .await
        .context("commit the directed Invite")?;
    let invite_id = InviteId::from_event_id(&crate::harness::submitted_event_id(&created)?);
    prepare_join(
        &member.client,
        realm,
        governance,
        request_id,
        RealmJoinIntent::InviteAccept {
            invite_id: invite_id.clone(),
        },
    )
    .await?;
    member
        .client
        .author_event(
            realm,
            EventKind::InviteAccept.as_str(),
            serde_json::to_value(InviteAcceptPayload::directed(
                invite_id,
                InviteExpectedState::Pending,
            ))?,
        )
        .await
}

/// Wait until `member`'s realm list on its own Station names `realm` as
/// joined: the member Station holds the anchored replica of the Realm.
async fn wait_for_joined_row(member: &Member, realm: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let frames = account_frames(&member.client, None).await?;
        if listed_row(&frames, realm).is_ok_and(|row| row.membership == RealmListMembership::Join) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("the member Station never listed the joined Realm");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Publish one fresh KeyPackage of `member` on its own Station and return
/// the identity that holds its private state.
pub async fn publish_one(member: &Member) -> Result<arkret::ArkretMlsIdentity> {
    publish_one_retaining(member, None).await
}

pub(crate) fn private_package_path(
    directory: &std::path::Path,
    reference: &str,
) -> std::path::PathBuf {
    directory.join(arkret_canonical::base64url_encode(reference.as_bytes()))
}

/// Persist the matching RFC private provider before making a package available at H.
pub(crate) async fn publish_one_retaining(
    member: &Member,
    directory: Option<&std::path::Path>,
) -> Result<arkret::ArkretMlsIdentity> {
    let identity = member.mls_identity().await?;
    let record = identity.key_package_record()?;
    if let Some(directory) = directory {
        let mut pending = tempfile::NamedTempFile::new_in(directory)?;
        std::io::Write::write_all(&mut pending, &identity.export_private_state()?)?;
        pending.as_file().sync_all()?;
        pending.persist_noclobber(private_package_path(
            directory,
            record.keypackage_ref.as_str(),
        ))?;
    }
    publish_package(member, &identity, record).await?;
    Ok(identity)
}

pub(crate) async fn publish_package(
    member: &Member,
    identity: &arkret::ArkretMlsIdentity,
    record: arkret_models_crypto::MlsKeyPackageRecord,
) -> Result<()> {
    let upload = identity.signed_key_packages_upload_request(&[record], member.method.as_str())?;
    let uploaded: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            member
                .client
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&upload)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        uploaded.accepted_count == 1,
        "the KeyPackage was not published: {uploaded:?}"
    );
    Ok(())
}

/// Claim one of `target`'s KeyPackages for `requester` until its outcome is
/// available on the requester's Station: a claim relayed to another Station
/// answers `failed_precondition` until the relay has stored the outcome, and
/// a claim the destination cannot serve yet is retried under a new id.
pub async fn claim_for(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    target: &Member,
    scope: &ScopeRef,
    seed: u8,
) -> Result<(
    KeyPackagesClaimResponseBody,
    Vec<u8>,
    KeyPackagesClaimRequestBody,
)> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut attempt = 0u8;
    loop {
        let request = claim_request_between_scoped(
            requester,
            source,
            destination,
            target,
            scope,
            [seed.wrapping_add(attempt); 16],
            ChronoDuration::from_mins(5),
        )?;
        loop {
            let (status, bytes) = post_claim(&requester.client, &request).await?;
            if status == StatusCode::OK {
                let outcome: KeyPackagesClaimResponseBody = serde_json::from_slice(&bytes)?;
                outcome
                    .validate_shape()
                    .map_err(|error| anyhow::anyhow!("claim outcome shape: {error:?}"))?;
                return Ok((outcome, bytes, request));
            }
            let kind = problem_type(&bytes)?;
            if Instant::now() >= deadline {
                bail!(
                    "the claim never completed: {status} {}",
                    String::from_utf8_lossy(&bytes)
                );
            }
            if kind == "claim_failed" {
                tokio::time::sleep(Duration::from_secs(2)).await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            ensure!(
                kind == "failed_precondition",
                "the claim was refused: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
        }
        attempt += 1;
    }
}

/// Authorize the exact old-member device after Genesis, then recover the same
/// signed request while its cross-Station result is pending.
pub(crate) async fn claim_first_leaf(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    target: &Member,
    base: &arkret_wire::MlsGroupValue,
    join: &arkret_wire::StreamCommit,
) -> Result<(
    KeyPackagesClaimResponseBody,
    Vec<u8>,
    KeyPackagesClaimRequestBody,
)> {
    claim_allocated_leaf(requester, source, destination, target, base, join, None).await
}

async fn claim_allocated_leaf(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    target: &Member,
    base: &arkret_wire::MlsGroupValue,
    join: &arkret_wire::StreamCommit,
    replaced_leaf: Option<arkret_wire::MlsReplacedLeaf>,
) -> Result<(
    KeyPackagesClaimResponseBody,
    Vec<u8>,
    KeyPackagesClaimRequestBody,
)> {
    use arkret_wire::Base64UrlString;
    let mut request_id = [0u8; 16];
    getrandom::fill(&mut request_id)?;
    let mut request = claim_request_between_scoped(
        requester,
        source,
        destination,
        target,
        &base.effective_scope,
        request_id,
        ChronoDuration::from_mins(5),
    )?;
    let initial = replaced_leaf.is_none();
    authorize_leaf_request(&mut request, requester, target, base, join, replaced_leaf)?;
    if initial {
        let leaf = request
            .leaf_allocation
            .take()
            .context("missing signed first leaf")?;
        let mut consent = arkret_wire::MlsFirstLeafRequestBody {
            realm_id: base
                .effective_scope
                .realm_id()
                .context("ordinary Realm")?
                .clone(),
            caller: leaf.target.clone(),
            target_membership_commit_id: join.commit_id.clone(),
            leaf_allocation: Some(leaf),
        };
        target.client.sdk().self_mls_first_leaf(&consent).await?;
        consent.caller = arkret_wire::MlsJoinSigner {
            actor_id: requester.actor.clone(),
            endpoint: EndpointId::Device {
                device_id: requester.device.clone(),
            },
            authorization_event_ref: requester.authorize_event_id.clone(),
            verification_method: requester.method.clone(),
        };
        consent.leaf_allocation = None;
        let discovered = requester.client.sdk().self_mls_first_leaf(&consent).await?;
        ensure!(
            discovered.target.actor_id == target.actor
                && discovered.genesis_event_ref == base.genesis_event_ref,
            "first-leaf target or Genesis changed"
        );
        request.leaf_allocation = Some(Box::new(discovered));
        crate::scenarios::mls_lifecycle_live::sign_device_claim(requester, &mut request)?;
        request.validate_shape()?;
    }
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let (status, bytes) = post_claim(&requester.client, &request).await?;
        if status == StatusCode::OK {
            let outcome: KeyPackagesClaimResponseBody = serde_json::from_slice(&bytes)?;
            outcome.validate_shape()?;
            outcome
                .validate_for_request(&request)
                .map_err(anyhow::Error::msg)?;
            return Ok((outcome, bytes, request));
        }
        let problem: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            Instant::now() < deadline,
            "old-member claim: {status} {problem}"
        );
        match problem_type(&bytes)?.as_str() {
            "failed_precondition" => {}
            "claim_failed" => {
                // C fences a new participant-signed identity against its verified H receipt.
                tokio::time::sleep(Duration::from_secs(60)).await;
                getrandom::fill(&mut request_id)?;
                request.claim_request_token =
                    Base64UrlString::new(arkret_canonical::base64url_encode(request_id))
                        .map_err(anyhow::Error::msg)?;
                crate::scenarios::mls_lifecycle_live::sign_device_claim(requester, &mut request)?;
            }
            _ => anyhow::bail!("old-member claim: {status} {problem}"),
        }
        let wait_ms = problem
            .pointer("/error/context/retry_after_ms")
            .or_else(|| problem.get("retry_after_ms"))
            .and_then(Value::as_u64)
            .unwrap_or(1000)
            .max(1000);
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
    }
}

/// Bind a prepared claim to the recipient's signed allocation for this membership.
pub(crate) fn authorize_leaf_request(
    request: &mut KeyPackagesClaimRequestBody,
    requester: &Member,
    target: &Member,
    base: &arkret_wire::MlsGroupValue,
    join: &arkret_wire::StreamCommit,
    replaced_leaf: Option<arkret_wire::MlsReplacedLeaf>,
) -> Result<()> {
    use arkret_wire::{Base64UrlString, KeyOperationSignature, MlsJoinSigner, MlsLeafAllocation};
    use ed25519_dalek::Signer as _;
    let participant = |member: &Member| MlsJoinSigner {
        actor_id: member.actor.clone(),
        endpoint: EndpointId::Device {
            device_id: member.device.clone(),
        },
        authorization_event_ref: member.authorize_event_id.clone(),
        verification_method: member.method.clone(),
    };
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce)?;
    let mut grant = MlsLeafAllocation {
        nonce: Base64UrlString::new(arkret_canonical::base64url_encode(nonce))
            .map_err(anyhow::Error::msg)?,
        genesis_event_ref: base.genesis_event_ref.clone(),
        target_membership_commit_id: join.commit_id.clone(),
        effective_scope: base.effective_scope.clone(),
        target: participant(target),
        committer: if replaced_leaf.is_some() {
            arkret_wire::MlsLeafCommitter::Exact(participant(requester))
        } else {
            arkret_wire::MlsLeafCommitter::Current(
                arkret_wire::MlsScopeMember::AnyCurrentScopeMember,
            )
        },
        issued_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        expires_at: request.expires_at,
        replaced_leaf,
        maintenance_authority_event_ref: None,
        signature: None,
    };
    grant.signature = Some(KeyOperationSignature {
        kid: arkret_wire::NonEmptyString::new(target.method.to_string())
            .map_err(anyhow::Error::msg)?,
        signature_algorithm: Some(
            arkret_wire::NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
        ),
        signature: Base64UrlString::new(arkret_canonical::base64url_encode(
            target.key.sign(&grant.signing_bytes()?).to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
    });
    request.target_membership_commit_id = Some(join.commit_id.clone());
    request.leaf_allocation = Some(Box::new(grant));
    crate::scenarios::mls_lifecycle_live::sign_device_claim(requester, request)?;
    request.validate_shape()?;
    Ok(())
}

/// The Welcomes in `member`'s recipient queue once `expected` arrived.
pub async fn wait_for_welcome(
    member: &Member,
    expected: &MlsWelcomeDelivery,
) -> Result<(Vec<MlsWelcomeDelivery>, String)> {
    wait_for_recipient_welcome(&member.client, expected).await
}

pub(crate) async fn wait_for_recipient_welcome(
    recipient: &crate::harness::TestActorClient,
    expected: &MlsWelcomeDelivery,
) -> Result<(Vec<MlsWelcomeDelivery>, String)> {
    wait_for_recipient_welcome_within(recipient, expected, Duration::from_secs(120)).await
}

pub(crate) async fn wait_for_recipient_welcome_within(
    recipient: &crate::harness::TestActorClient,
    expected: &MlsWelcomeDelivery,
    timeout: Duration,
) -> Result<(Vec<MlsWelcomeDelivery>, String)> {
    let deadline = Instant::now() + timeout;
    loop {
        let (queued, token) = recipient_welcomes(recipient).await?;
        if queued.contains(expected) {
            return Ok((queued, token));
        }
        if Instant::now() >= deadline {
            bail!(
                "the expected Welcome did not arrive within {timeout:?} ({} other deliveries)",
                queued.len()
            );
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub(crate) async fn submit_mls_commit(
    material: &arkret_wire::MlsGroupStateMaterial,
    member: &Member,
    commit_event: &arkret_wire::Event,
    welcomes: &[MlsWelcomeDelivery],
) -> Result<arkret_wire::StreamCommit> {
    let submission = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        approval_signatures: None,

        recovery_source: None,

        commit_event: commit_event.clone(),
        welcomes: welcomes.to_vec(),
        idempotency_key: arkret_wire::UuidV7::new(fresh_uuid_v7().parse()?)?,
    });
    submission.validate()?;
    let (status, outcome) = post_mls_with_exact_retry(&member.client, &submission).await?;
    ensure!(
        status == StatusCode::OK,
        "the MLS Commit was not admitted: {status} {outcome}"
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(outcome)?;
    match outcome {
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        } if commit.event_ref == commit_event.event_id => Ok(commit),
        other => bail!("the MLS Commit was not committed: {other:?}"),
    }
}

/// `adder` on Y claims one of `added`'s KeyPackages on their shared Station
/// and submits the inline Add Commit with its Welcome to Y, which forwards it
/// to X; returns the Commit Event, its Welcome, the claim outcome bytes and
/// the Commit X signed.
#[allow(clippy::too_many_arguments)]
async fn forwarded_add(
    y: &ArkretServer,
    adder: &Member,
    adder_group: &mut ArkretMlsGroup,
    added: &Member,
    realm: &str,
    scope: &ScopeRef,
    base: &arkret_wire::EventId,
    base_epoch: u64,
    added_join: &arkret_wire::StreamCommit,
) -> Result<(
    arkret_wire::Event,
    MlsWelcomeDelivery,
    KeyPackagesClaimResponseBody,
    Vec<u8>,
    arkret_wire::StreamCommit,
)> {
    let current = super::agent_runtime_live::current_group(&adder.client, scope).await?;
    let (outcome, bytes, _) = claim_first_leaf(adder, y, y, added, &current, added_join).await?;
    ensure!(
        outcome.claims.len() == 1 && outcome.claims[0].actor_id == added.actor,
        "the claim did not select the added member's KeyPackage: {outcome:?}"
    );
    let binding = MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(base.clone()),
        base_epoch,
        base_epoch + 1,
        0,
    )?;
    let add = adder_group.add_member_with_governance_binding(
        &claimed_keypackage_record(&outcome.claims[0], added)?,
        &binding,
    )?;
    let (payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            adder_group,
            base.clone(),
            0,
            &add.commit,
            binding,
        )?;
    let commit_event = adder
        .client
        .author_event(
            realm,
            EventKind::MlsCommit.as_str(),
            canonical(serde_json::to_value(&payload)?)?,
        )
        .await?;
    let welcome = signed_welcome(adder, &commit_event, added, &add.welcome)?;
    let commit = submit_mls_commit(
        &material,
        adder,
        &commit_event,
        std::slice::from_ref(&welcome),
    )
    .await?;
    Ok((commit_event, welcome, outcome, bytes, commit))
}

/// An exact remote command is recovered from both real durable ledgers after
/// its signed deadline and after restarting both Stations.
pub async fn cross_station_expired_claim_recovery_run() -> Result<()> {
    let (mut source, mut target) = crate::harness::heap_future(|| {
        super::agent_runtime_live::cross_station_agent_join::independent_stations(None)
    })
    .await?;
    let source_database = source
        .station
        .configured_database_url()
        .context("claim source PostgreSQL")?
        .to_owned();
    let destination_database = target
        .station
        .configured_database_url()
        .context("claim destination PostgreSQL")?
        .to_owned();
    let alice = Member::from_client(source.controller.clone(), source.account.clone())?;
    let bob = Member::from_client(target.controller.clone(), target.account.clone())?;
    let realm = RealmId::new(
        create_realm_with_join_rule(
            &alice.client,
            "Claim recovery",
            "public",
            &[&source.station, &target.station],
        )
        .await?,
    )?;
    crate::conformance::recovery_transaction_faults::activate_recovery_group(&alice, &realm)
        .await?;
    let scope = ScopeRef::realm(realm);
    let base = super::agent_runtime_live::current_group(&alice.client, &scope).await?;
    ensure!(base.epoch == 0);
    publish_one(&bob).await?;
    let frozen = crate::conformance::recovery_transaction_faults::prepare_remote_claim(
        &source.station,
        &target.station,
        &alice,
        &bob,
        &base,
        ChronoDuration::from_secs(30),
    )
    .await?;
    let request = frozen.request;
    let original = loop {
        let (status, bytes) = post_claim(&alice.client, &request).await?;
        if status == StatusCode::OK {
            break bytes;
        }
        ensure!(
            arkret_canonical::Timestamp::now() < request.expires_at
                && problem_type(&bytes)? == "failed_precondition",
            "same-identity remote command did not finish: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    let original: KeyPackagesClaimResponseBody = serde_json::from_slice(&original)?;
    original.validate_shape()?;
    original
        .validate_for_request(&request)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        original.claim_receipt.claim_request_token == request.claim_request_token
            && original.claims.len() == 1
            && original.claims[0].actor_id == bob.actor
    );
    while arkret_canonical::Timestamp::now() <= request.expires_at {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let mut original_view = None;
    for cold in [false, true] {
        if cold {
            source.station.restart_external_process().await?;
            target.station.restart_external_process().await?;
        }
        let (status, bytes) = post_claim(&alice.client, &request).await?;
        ensure!(
            status == StatusCode::OK
                && serde_json::from_slice::<Value>(&bytes)? == serde_json::to_value(&original)?,
            "expired source relay recovery cold={cold}: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        let (status, bytes) = peer_post(
            &target.station,
            &source.station,
            PEER_CLAIM,
            &request,
            request.claim_request_token.as_str(),
        )
        .await?;
        ensure!(
            status == StatusCode::OK,
            "expired destination peer recovery cold={cold}: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        let view = peer_view(&bytes)?;
        // The command deadline prevents a fresh allocation. This admitted claim has
        // no consume, revocation or authoritative closure to produce a terminal receipt.
        ensure!(
            view.claim_request_token == request.claim_request_token
                && view.state == PeerKeyPackagesClaimQueryState::Claimed
                && serde_json::to_value(&view.claim_outcome)? == serde_json::to_value(&original)?
                && view.terminal_receipt.is_none(),
            "destination lost the outstanding original after command expiry (cold={cold})"
        );
        let full_view = serde_json::to_value(&view)?;
        let query = PeerKeyPackagesClaimQueryRequestBody {
            claim_request_token: request.claim_request_token.clone(),
            request_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&request)?)?,
        };
        let (status, bytes) = target
            .station
            .signed_peer_post(
                &source.station,
                PEER_CLAIM_QUERY,
                &arkret_canonical::canonical_json_bytes(&query)?,
                target.station.service_id(),
            )
            .await?;
        ensure!(
            status == StatusCode::OK && serde_json::to_value(peer_view(&bytes)?)? == full_view,
            "destination command and query disagree (cold={cold})"
        );
        let ledger = super::mls_lifecycle_live::upload_durable_cut(&destination_database).await?;
        let rows = ledger["peer_keypackage_claims"]
            .as_array()
            .context("destination peer claim ledger")?;
        let mut matching = rows.iter().filter(|row| {
            row["source_id"] == source.station.service_id().as_str()
                && row["claim_request_token"] == request.claim_request_token.as_str()
        });
        let row = matching.next().context("missing destination claim")?;
        ensure!(
            matching.next().is_none()
                && row["state"] == "claimed"
                && row["request_digest"] == query.request_digest.as_str()
                && row["outcome"] == serde_json::to_value(&original)?
                && row["terminal_receipt"].is_null()
                && row["consume_receipt"].is_null(),
            "destination ledger lost its original claim (cold={cold})"
        );
        if let Some(first) = &original_view {
            ensure!(
                first == &full_view,
                "cold restart changed the original peer result"
            );
        } else {
            original_view = Some(full_view);
        }
        for database_url in [&source_database, &destination_database] {
            let before = super::mls_lifecycle_live::upload_durable_cut(database_url).await?;
            let (status, bytes) = post_claim(&alice.client, &request).await?;
            ensure!(
                status == StatusCode::OK,
                "remote second recovery: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            let (status, bytes) = peer_post(
                &target.station,
                &source.station,
                PEER_CLAIM,
                &request,
                request.claim_request_token.as_str(),
            )
            .await?;
            ensure!(
                status == StatusCode::OK,
                "peer second recovery: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            ensure!(
                super::mls_lifecycle_live::upload_durable_cut(database_url).await? == before,
                "remote recovery wrote durable state"
            );
        }
        let mut conflict = request.clone();
        conflict.expires_at -= ChronoDuration::from_secs(1);
        super::mls_lifecycle_live::resign_claim(&alice, &mut conflict)?;
        for peer in [false, true] {
            let source_before =
                super::mls_lifecycle_live::upload_durable_cut(&source_database).await?;
            let target_before =
                super::mls_lifecycle_live::upload_durable_cut(&destination_database).await?;
            let (status, bytes) = if peer {
                peer_post(
                    &target.station,
                    &source.station,
                    PEER_CLAIM,
                    &conflict,
                    conflict.claim_request_token.as_str(),
                )
                .await?
            } else {
                post_claim(&alice.client, &conflict).await?
            };
            ensure!(
                status == StatusCode::CONFLICT && problem_type(&bytes)? == "duplicate_conflict",
                "remote digest conflict peer={peer} cold={cold}: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            ensure!(
                super::mls_lifecycle_live::upload_durable_cut(&source_database).await?
                    == source_before
                    && super::mls_lifecycle_live::upload_durable_cut(&destination_database).await?
                        == target_before,
                "remote digest conflict wrote durable state"
            );
        }
        eprintln!(
            "[keypackage-recovery] path=remote_source_and_destination case=expired_single_use state=claimed cold={cold} exact_outcome=true no_terminal_receipt=true zero_writes=true"
        );
    }
    Ok(())
}

pub async fn cross_station_mls_welcome_run() -> Result<()> {
    cross_station_mls_welcome_original_run().await
}

pub async fn cross_station_native_add_roster_run() -> Result<()> {
    cross_station_native_add_roster_direct_run().await
}

async fn cross_station_mls_welcome_original_run() -> Result<()> {
    use super::agent_runtime_live::cross_station_agent_join::independent_stations_with_home;
    use crate::harness::deployment::{actual_agent_deployment_configured, additional_controller};

    if !coauth_with_db_available() || locate_external_binary(&COLAND_SPEC).is_none() {
        return skip_or_fail(
            GROUP,
            "native Coland, Coauth and issuer PostgreSQL are required",
        );
    }
    // Bob, Carol, Dave, and the non-member Eve all register over loopback at H.
    let home = crate::harness::heap_future(|| {
        actual_agent_deployment_configured("welcome-owning-h", false, Some(4), &[])
    })
    .await?;
    let (home, governor) = independent_stations_with_home(home, None).await?;
    let x = &governor.station;
    let y = &home.station;
    let member_database = y
        .configured_database_url()
        .context("member Station database")?
        .to_owned();
    let member_on_home = async |handle: &str, device: &str| -> Result<Member> {
        let client = additional_controller(&home, handle, device).await?;
        let principal = client.principal.as_ref().context("member Device custody")?;
        let account =
            arkret_wire::AccountId::new(principal.core_id.clone(), y.service_id().clone());
        Member::from_client(client, account)
    };

    // (1) Bob, Carol and Dave on Y join Alice's Realm on X; Bob activates
    //     MLS through Y with the forwarded Genesis material.
    let alice = Member::from_client(governor.controller.clone(), governor.account.clone())?;
    let bob = Member::from_client(home.controller.clone(), home.account.clone())?;
    let carol = member_on_home("xwelcome-carol", CAROL_DEVICE).await?;
    create_human_actor_profile(&bob.client, "Bob Welcome").await?;
    create_human_actor_profile(&carol.client, "Carol Welcome").await?;
    let dave = member_on_home("xwelcome-dave", DAVE_DEVICE).await?;
    let realm =
        create_realm_with_join_rule(&alice.client, "Cross-Station Welcome", "invite", &[x, y])
            .await?;
    let realm_id = RealmId::new(realm.clone())?;
    join_through_invite(
        &alice,
        x,
        &bob,
        &realm,
        "ak:request:019b0000-0000-7000-8000-000000002604",
        'a',
    )
    .await?;
    let carol_join = join_through_invite(
        &alice,
        x,
        &carol,
        &realm,
        "ak:request:019b0000-0000-7000-8000-000000002605",
        'b',
    )
    .await?;
    let dave_join = join_through_invite(
        &alice,
        x,
        &dave,
        &realm,
        "ak:request:019b0000-0000-7000-8000-000000002606",
        'c',
    )
    .await?;
    let bob_grant = grant_realm_actions(
        &alice.client,
        x,
        &realm,
        &bob.account,
        &[
            arkret_wire::CapabilityActionId::MLS_GENESIS,
            arkret_wire::CapabilityActionId::MLS_COMMIT,
        ],
    )
    .await?;
    eprintln!(
        "cross_station_mls_welcome: indefinite Bob MLS grant committed as {}",
        bob_grant.event_ref
    );
    let carol_grant = grant_realm_actions(
        &alice.client,
        x,
        &realm,
        &carol.account,
        &[arkret_wire::CapabilityActionId::MLS_COMMIT],
    )
    .await?;
    eprintln!(
        "cross_station_mls_welcome: indefinite Carol MLS grant committed as {}",
        carol_grant.event_ref
    );
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let group_id = scope.canonical_mls_group_id()?;
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut bob_group = bob
        .mls_identity()
        .await?
        .create_group_with_governance_binding(&scope, &genesis_binding)?;
    let creator_leaf_authority = genesis_creator_leaf_authority(&mut bob_group, &bob)?;
    let (group_info, tree) = bob_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis = bob
        .client
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            canonical(json!({
                "cipher_suite": ACTIVE_SUITE,
                "group_info_ref": group_info_ref,
                "ratchet_tree_ref": tree_ref,
                "governance_binding": genesis_binding,
                "creator_leaf_authority": creator_leaf_authority,
            }))?,
        )
        .await?;
    let genesis_commit =
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &bob.client,
            &bob.account,
            bob.device.as_str(),
            &genesis,
            &genesis_public,
        )
        .await?;
    ensure_commit_signed_by(&genesis_commit, x)?;
    wait_for_committed(&bob.client, &genesis.event_id).await?;
    super::message_mls_cross_station_live::install_bindings(&mut bob_group, &[&bob]).await?;

    // (2) Bob adds Carol through Y. X verifies Carol's Welcome but for its
    //     claim and writes it into the Commit's replication intent to Y,
    //     which re-verifies the claim against its own ledger and queues it.
    let carol_identity = publish_one(&carol).await?;
    let dave_identity = publish_one(&dave).await?;
    let (first_event, carol_welcome, carol_claim, carol_claim_bytes, first_commit) = forwarded_add(
        y,
        &bob,
        &mut bob_group,
        &carol,
        &realm,
        &scope,
        &genesis.event_id,
        0,
        &carol_join,
    )
    .await?;
    ensure_commit_signed_by(&first_commit, x)?;
    let first_accepted = accepted_full_view(&alice.client, &first_event.event_id).await?;
    let (queued, acknowledgement_token) = wait_for_welcome(&carol, &carol_welcome).await?;
    ensure!(
        queued == vec![carol_welcome.clone()],
        "Carol's queue on Y does not hold exactly the replicated Welcome: {queued:?}"
    );
    ensure!(
        accepted_full_view(&carol.client, &first_event.event_id).await? == first_accepted,
        "Carol does not read the exact bytes of Bob's forwarded Commit on Y"
    );
    let claim = carol_claim.claims[0].clone();
    let (status, read) = post_bytes_at(
        &carol.client,
        CLAIM_QUERY,
        &KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
        },
    )
    .await?;
    ensure!(
        status == StatusCode::OK && json_equal(&read, &carol_claim_bytes)?,
        "Carol could not read the original claim outcome on Y: {status}"
    );
    let mut carol_group = ArkretMlsGroup::join_from_verified_welcome_delivery(
        carol_identity,
        &carol_welcome,
        &first_accepted,
    )?;
    ensure!(carol_group.epoch() == 1, "Carol did not join at epoch 1");
    super::message_mls_cross_station_live::install_bindings(&mut carol_group, &[&bob, &carol])
        .await?;
    carol
        .client
        .post("/_arkret/self/device-messages/ack")
        .canonical_json(&DeviceMessagesAcknowledgementRequestBody {
            acknowledged_indices: vec![0],
            acknowledgement_token,
        })?
        .send()
        .await?
        .error_for_status()?;
    let receipt = arkret_models_crypto::RecipientMlsDurableReceipt {
        claim_id: arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,

        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
        )
        .map_err(anyhow::Error::msg)?,
        claim_request_token: carol_claim.claim_receipt.claim_request_token.clone(),
        keypackage_ref: arkret_wire::NonEmptyString::new(claim.keypackage_ref.clone())
            .map_err(anyhow::Error::msg)?,
        recipient: arkret_models_crypto::RecipientMlsDurableSigner::Device {
            recipient_account_id: carol.account.clone(),
            recipient_device_id: carol.device.clone(),
            device_verification_method: carol.method.clone(),
        },
        recipient_id: y.service_id().clone(),
        effective_scope: arkret_wire::ScopeRef::realm(realm_id.clone()),
        mls_epoch: 1,
        welcome_ref: carol_welcome.welcome_id.clone(),
        welcome_digest: carol_welcome.durable_receipt_digest()?,
        durable_at: arkret_canonical::Timestamp::now(),
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(carol.method.to_string())
                .map_err(anyhow::Error::msg)?,
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(anyhow::Error::msg)?,
        },
    };
    let signer = carol.mls_identity().await?;
    let consume = signer.signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
        signer.sign_recipient_mls_durable_receipt(receipt)?,
    )?;
    let (status, consumed) = post_json_at(
        &carol.client,
        "/_arkret/self/keys/keypackages/consume",
        &consume,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Carol could not consume her claim against Y's Welcome binding: {status} {consumed}"
    );

    let base_for_second = super::agent_runtime_live::current_group(&carol.client, &scope).await?;
    // (3) Carol, now a member, adds Dave through Y: her forwarded Commit is
    //     signed by X, held by Y byte for byte, and Dave joins at epoch 2.
    let (second_event, dave_welcome, _, _, second_commit) = forwarded_add(
        y,
        &carol,
        &mut carol_group,
        &dave,
        &realm,
        &scope,
        &first_event.event_id,
        1,
        &dave_join,
    )
    .await?;
    ensure_commit_signed_by(&second_commit, x)?;
    let second_accepted = accepted_full_view(&alice.client, &second_event.event_id).await?;
    wait_for_welcome(&dave, &dave_welcome).await?;
    ensure!(
        accepted_full_view(&dave.client, &second_event.event_id).await? == second_accepted,
        "Dave does not read the exact bytes of Carol's forwarded Commit on Y"
    );
    let mut dave_group = ArkretMlsGroup::join_from_verified_welcome_delivery(
        dave_identity,
        &dave_welcome,
        &second_accepted,
    )?;
    ensure!(dave_group.epoch() == 2, "Dave did not join at epoch 2");
    ensure!(carol_group.install_accepted_commit(&second_accepted, &base_for_second)? == 2);
    super::message_mls_cross_station_live::install_bindings(
        &mut carol_group,
        &[&bob, &carol, &dave],
    )
    .await?;
    super::message_mls_cross_station_live::install_bindings(
        &mut dave_group,
        &[&bob, &carol, &dave],
    )
    .await?;

    // Read the same actual winning roster through the account Station before
    // any later recovery or message flow can obscure the initial read cost.
    let selector = MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: second_accepted.event.scope_ref.clone(),
        target_commit_event_ref: second_accepted.event.event_id.clone(),
        target_epoch: 2,
        caller_actor_id: dave.actor.clone(),
        cursor: None,
    };
    super::mls_roster_installation::verify_full_installation(
        &dave,
        &mut dave_group,
        &selector,
        false,
    )
    .await?;

    // (4) Carol sends an encrypted MIMI Event at the accepted epoch.
    let evidence = super::native_operation_contracts::mimi_message::exercise_cross_station_device(
        x,
        y,
        &alice,
        &carol,
        &realm_id,
        Some((&mut carol_group, &second_accepted)),
    )
    .await?;
    let original: Event = serde_json::from_value(evidence["event"].clone())?;
    let accepted = accepted_full_view(&dave.client, &original.event_id).await?;
    ensure!(
        accepted.event == original && !accepted.event.payload.contains_key("content"),
        "forwarded encrypted MIMI delivery replaced its signed original"
    );
    let payload: arkret_models_collaboration::events_payloads::message::MessageCreatePayload =
        serde_json::from_value(json!(accepted.event.payload))?;
    let envelope = payload
        .encrypted_content
        .context("remote MIMI ciphertext missing")?;
    let sender_domain = String::from_utf8(arkret_models_crypto::mls_basic_credential_identity(
        &carol.actor,
    )?)?;
    let material = crate::harness::content::original_material(
        &dave.client,
        &mut dave_group,
        &accepted.event,
        &envelope,
    )
    .await?;
    let header = envelope.reconstruct_pre_encryption_header(
        arkret::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        EventKind::MessageCreate.as_str(),
        sender_domain,
        None,
        material,
    )?;
    let payload = arkret::encrypted_envelope_to_payload_with_verified_header(&envelope, header)?;
    let opened = arkret::MessageCrypto::decrypt(
        &mut dave_group,
        &arkret::EncryptedMessage {
            message_id: original.event_id.to_string(),
            payload,
        },
    )?;
    ensure!(
        opened
            == arkret_canonical::canonical_json_bytes(&arkret::ContentBlock::text(
                "remote native original"
            ))?,
        "actual recipient failed to authenticate the forwarded MIMI ciphertext"
    );
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("mimi-remote-device-encrypted.json"),
            serde_json::to_vec_pretty(&evidence)?,
        )?;
    }
    println!(
        "remote Account Device MIMI encrypted slots, rejected signatures, exact replay and real recipient decryption verified"
    );

    // (5) Dave signs a replacement for his accepted Add. Alice claims on her
    //     Station, and Y answers the relayed request as the claim destination.
    publish_one(&dave).await?;
    let current = super::agent_runtime_live::current_group(&alice.client, &scope).await?;
    let (relayed, relayed_bytes, relayed_request) = claim_allocated_leaf(
        &alice,
        x,
        y,
        &dave,
        &current,
        &dave_join,
        Some(arkret_wire::MlsReplacedLeaf {
            commit_event_ref: second_event.event_id.clone(),
            consumed_proposal_ordinal: Some(0),
        }),
    )
    .await?;
    ensure!(
        relayed.claims.len() == 1 && relayed.claims[0].actor_id == dave.actor,
        "the relayed claim did not select Dave's KeyPackage: {relayed:?}"
    );
    let eve = member_on_home("xwelcome-eve", EVE_DEVICE).await?;
    peer_claim_at_destination(
        x,
        y,
        &alice,
        &dave,
        &eve,
        &realm_id,
        group_id.as_str(),
        &relayed_request,
        &relayed_bytes,
        &member_database,
    )
    .await
}

/// Governance X's founder adds a real member on Y. The requester's existing
/// Realm root authority avoids the separate 2161 cross-Station Grant witness
/// gap while every recipient claim, remote Welcome and peer proof stays live.
async fn cross_station_native_add_roster_direct_run() -> Result<()> {
    let Some(governance_database) = database(GROUP)? else {
        bail!("MLS Add roster live requires an isolated governance PostgreSQL database");
    };
    let Some(member_database) = database(GROUP)? else {
        bail!("MLS Add roster live requires an isolated recipient PostgreSQL database");
    };
    ensure!(
        governance_database.connect_url != member_database.connect_url,
        "MLS Add roster must use two isolated PostgreSQL databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let group = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[
            station_env(&governance_database.connect_url, &coauth),
            station_env(&member_database.connect_url, &coauth),
        ],
    )
    .await?
    .context("MLS Add roster live requires a prebuilt real Coland binary")?;
    let x = group.server(0);
    let y = group.server(1);
    let alice = Member::provision(x, &coauth, "xroster-alice", ALICE_DEVICE).await?;
    let carol = Member::provision(y, &coauth, "xroster-carol", CAROL_DEVICE).await?;
    create_human_actor_profile(&carol.client, "Carol Roster").await?;
    let realm =
        create_realm_with_join_rule(&alice.client, "Cross-Station MLS Roster", "invite", &[x, y])
            .await?;
    let carol_join = join_through_invite(
        &alice,
        x,
        &carol,
        &realm,
        "ak:request:019b0000-0000-7000-8000-000000002609",
        'd',
    )
    .await?;
    let realm_id = RealmId::new(realm.clone())?;
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut alice_group = alice
        .mls_identity()
        .await?
        .create_group_with_governance_binding(&scope, &genesis_binding)?;
    let creator_leaf_authority = genesis_creator_leaf_authority(&mut alice_group, &alice)?;
    let (group_info, tree) = alice_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis = alice
        .client
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            canonical(json!({
                "cipher_suite": ACTIVE_SUITE,
                "group_info_ref": group_info_ref,
                "ratchet_tree_ref": tree_ref,
                "governance_binding": genesis_binding,
                "creator_leaf_authority": creator_leaf_authority,
            }))?,
        )
        .await?;
    let genesis_commit =
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &alice.client,
            &alice.account,
            ALICE_DEVICE,
            &genesis,
            &genesis_public,
        )
        .await?;
    ensure_commit_signed_by(&genesis_commit, x)?;
    let _ = publish_one(&carol).await?;
    let current = super::agent_runtime_live::current_group(&alice.client, &scope).await?;
    let (claim, ..) = claim_first_leaf(&alice, x, y, &carol, &current, &carol_join).await?;
    ensure!(claim.claims.len() == 1 && claim.claims[0].actor_id == carol.actor);
    let binding =
        MlsGovernanceBindingPayload::new(scope.clone(), Some(genesis.event_id.clone()), 0, 1, 0)?;
    let add = alice_group.add_member_with_governance_binding(
        &claimed_keypackage_record(&claim.claims[0], &carol)?,
        &binding,
    )?;
    let (payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            &alice_group,
            genesis.event_id.clone(),
            0,
            &add.commit,
            binding,
        )?;
    let commit_event = alice
        .client
        .author_event(
            &realm,
            EventKind::MlsCommit.as_str(),
            canonical(serde_json::to_value(&payload)?)?,
        )
        .await?;
    let welcome = signed_welcome(&alice, &commit_event, &carol, &add.welcome)?;
    let commit = submit_mls_commit(
        &material,
        &alice,
        &commit_event,
        std::slice::from_ref(&welcome),
    )
    .await?;
    ensure_commit_signed_by(&commit, x)?;
    wait_for_welcome(&carol, &welcome).await?;
    let claim_id = claim.claims[0].claim_id.clone();
    let event_id = commit_event.event_id.to_string();
    let db = x
        .configured_database_url()
        .context("governor database")?
        .to_owned();
    let proof =
        tokio::task::spawn_blocking(move || -> Result<arkret_wire::KeyPackageClaimAttestation> {
            let mut db = postgres::Client::connect(&db, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT claim_attestation,claim_issuer_resolution FROM mls_roster_add_claims
            WHERE claim_id=$1 AND commit_event_ref=$2",
                &[&claim_id, &event_id],
            )?;
            let proof: arkret_wire::KeyPackageClaimAttestation =
                serde_json::from_value(row.get(0))?;
            let history = serde_json::from_value(row.get(1))?;
            arkret::verify_keypackage_claim_attestation(
                &proof,
                &proof.issuer_station_id,
                &history,
            )?;
            Ok(proof)
        })
        .await??;
    ensure!(
        proof == claim.claims[0].claim_attestation,
        "G did not freeze H's exact native signature"
    );
    roster_authority_http_round_trip(x, y, &scope, &genesis.event_id, &commit_event, &carol).await
}

async fn roster_authority_http_round_trip(
    governance: &ArkretServer,
    recipient_station: &ArkretServer,
    scope: &ScopeRef,
    genesis_ref: &arkret_wire::EventId,
    commit_event: &arkret_wire::Event,
    recipient: &Member,
) -> Result<()> {
    let request = MlsMemberRosterAuthorityReadRequestBody {
        effective_scope: scope.clone(),
        target_commit_event_ref: commit_event.event_id.clone(),
        target_epoch: 1,
        caller_actor_id: recipient.actor.clone(),
        cursor: None,
    };
    let (status, body) = post_json_at(
        &recipient.client,
        arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY,
        &request,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "member roster self read failed: {status} {body}"
    );
    let self_result: MlsSelfRosterAuthorityReadResponseBody = serde_json::from_value(body)?;
    let peer_request = arkret::verify_mls_member_roster_authority_pages(
        std::slice::from_ref(&self_result),
        &request,
    )?;
    ensure!(
        &peer_request.genesis_event_ref == genesis_ref,
        "own Station derived a different accepted roster Genesis"
    );
    let self_page = self_result.roster;
    // Use otherwise valid legacy values so a refusal cannot be explained by
    // malformed nonce or digest syntax. Both selectors are now closed.
    for (field, value) in [
        (
            "installation_nonce",
            arkret_canonical::base64url_encode([9; 32]),
        ),
        (
            "full_manifest_digest",
            arkret_canonical::canonical_sha256(&self_page.manifest)?,
        ),
    ] {
        let mut legacy = serde_json::to_value(&request)?;
        legacy[field] = serde_json::json!(value);
        let (status, problem) = post_json_at(
            &recipient.client,
            arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY,
            &legacy,
        )
        .await?;
        ensure!(
            status == StatusCode::UNPROCESSABLE_ENTITY
                && problem_type(&serde_json::to_vec(&problem)?)? == "schema_violation",
            "self roster admitted retired {field}: {status} {problem}"
        );
        let mut legacy = serde_json::to_value(&peer_request)?;
        legacy[field] = serde_json::json!(value);
        let (status, problem) = governance
            .signed_peer_post(
                recipient_station,
                arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
                &arkret_canonical::canonical_json_bytes(&legacy)?,
                governance.service_id(),
            )
            .await?;
        ensure!(
            status == StatusCode::UNPROCESSABLE_ENTITY
                && problem_type(&problem)? == "schema_violation",
            "peer roster admitted retired {field}: {status}"
        );
    }
    let (status, bytes) = governance
        .signed_peer_post(
            recipient_station,
            arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
            &arkret_canonical::canonical_json_bytes(&peer_request)?,
            governance.service_id(),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "member roster peer read failed: {status} {}",
        String::from_utf8_lossy(&bytes)
    );
    let peer_page: MlsRosterAuthorityReadResponseBody = serde_json::from_slice(&bytes)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&self_page.records)?
            == arkret_canonical::canonical_json_bytes(&peer_page.records)?,
        "self and peer reads returned different accepted roster records"
    );
    ensure!(
        self_page.manifest.records_digest == peer_page.manifest.records_digest
            && self_page.manifest.authority_head_commit_event_ref
                == peer_page.manifest.authority_head_commit_event_ref,
        "self and peer reads signed different roster cuts"
    );
    ensure!(
        self_page.page_index == 0
            && self_page.next_cursor.is_none()
            && self_page.manifest.total_record_count == 2
            && self_page.manifest.page_count == 1
            && self_page.records.len() == 2,
        "complete Genesis+Add roster was not returned"
    );
    ensure!(
        self_page.manifest.records_digest.as_str()
            == arkret_canonical::canonical_sha256(&self_page.records)?,
        "governance roster digest differs from exact records"
    );
    let (_, governance_seed) = test_service_signing_key(&format!("{GROUP}-0"));
    let governance_key = ed25519_dalek::SigningKey::from_bytes(&governance_seed);
    let method = format!("{}#station-signing", governance.service_did());
    peer_page.validate_selection(&peer_request)?;
    ensure!(peer_page.service_resolutions.len() == 1);
    for manifest in [&self_page.manifest, &peer_page.manifest] {
        manifest.validate_for_request(&peer_request)?;
        arkret_signatures::keypackages::verify_keypackage_signing_input(
            &governance_key.verifying_key().to_bytes(),
            &method,
            &manifest.signing_bytes()?,
            &manifest.signature,
        )?;
    }
    ensure!(
        matches!(&self_page.records[0], MlsRosterRecord::Genesis { genesis_event_ref, .. } if genesis_event_ref == genesis_ref),
        "roster Genesis does not match accepted group"
    );
    let MlsRosterRecord::Add {
        commit_event_ref,
        proposal_wire_base64url,
        claim_attestation: attestation,
        ..
    } = &self_page.records[1]
    else {
        bail!("roster lacks the accepted Add record");
    };
    ensure!(commit_event_ref == &commit_event.event_id && attestation.actor_id == recipient.actor);
    let proposal = arkret_mls::verify_add_proposal_leaf_at(
        &arkret_canonical::base64url::base64url_decode(proposal_wire_base64url.as_str())?,
        attestation.claimed_at,
    )?;
    ensure!(
        proposal.actor_id == recipient.actor
            && proposal.leaf_signature_key == attestation.leaf_signature_key_base64url
    );

    let mut wrong_caller = request.clone();
    wrong_caller.caller_actor_id = arkret_wire::ActorId::service(governance.service_id().clone());
    let (status, _) = post_json_at(
        &recipient.client,
        arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY,
        &wrong_caller,
    )
    .await?;
    ensure!(
        status == StatusCode::NOT_FOUND,
        "wrong self Actor escaped roster gate: {status}"
    );
    let (status, _) = governance
        .signed_peer_post(
            governance,
            arkret_wire::PATH_PEER_MLS_ROSTER_AUTHORITY,
            &arkret_canonical::canonical_json_bytes(&peer_request)?,
            governance.service_id(),
        )
        .await?;
    ensure!(
        status == StatusCode::NOT_FOUND,
        "wrong peer source escaped roster gate: {status}"
    );
    let mut invalid_cursor = request;
    invalid_cursor.cursor = Some("!".to_owned());
    let (status, body) = post_json_at(
        &recipient.client,
        arkret_wire::PATH_SELF_MLS_ROSTER_AUTHORITY,
        &invalid_cursor,
    )
    .await?;
    let malformed = arkret_wire::ErrorCode::InvalidRequest;
    ensure!(
        status.as_u16() == malformed.http_status()
            && body["type"] == malformed.type_uri()
            && body["status"] == malformed.http_status()
            && body.get("reason_code").is_none(),
        "malformed roster cursor reached the wrong rejection: {status} {body}"
    );
    Ok(())
}

const PEER_CLAIM: &str = "/_arkret/peer/keys/keypackages/claim";
const PEER_CLAIM_QUERY: &str = "/_arkret/peer/keys/keypackage-claims/resolve";

/// POST `body` to `receiver` as the peer command `source` signs, under the
/// claim's `Idempotency-Key`.
async fn peer_post(
    receiver: &ArkretServer,
    source: &ArkretServer,
    path: &str,
    body: &impl serde::Serialize,
    claim_request_token: &str,
) -> Result<(StatusCode, Vec<u8>)> {
    receiver
        .signed_peer_post_with_idempotency_key(
            source,
            path,
            &arkret_canonical::canonical_json_bytes(body)?,
            receiver.service_id(),
            Some(claim_request_token),
        )
        .await
}

/// The peer command view `bytes` carries, with its state.
fn peer_view(bytes: &[u8]) -> Result<PeerKeyPackagesClaimQueryResponseBody> {
    let view: PeerKeyPackagesClaimQueryResponseBody = serde_json::from_slice(bytes)?;
    view.validate_shape()
        .map_err(|error| anyhow::anyhow!("peer claim view shape: {error:?}"))?;
    Ok(view)
}

/// The outward shape of one claim failure: status, the view's closed field
/// names, its state and error code.
fn failure_shape(status: StatusCode, bytes: &[u8]) -> Result<(StatusCode, Vec<String>, Value)> {
    let value: Value = serde_json::from_slice(bytes)?;
    let fields = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    Ok((
        status,
        fields,
        json!([value.get("state"), value.get("error_code")]),
    ))
}

/// The destination side of a claim relayed from X (`device-lifecycle.md`
/// §9.2.3): X's exact replay answers the stored outcome, Dave reads it on Y,
/// Y replays the exact peer command and answers its query with the same
/// outcome, refuses another digest under the same identity with
/// `duplicate_conflict` at both Stations, and every privacy failure is the
/// same opaque `claim_failed` view, which X's relay closes for its caller.
#[allow(clippy::too_many_arguments)]
async fn peer_claim_at_destination(
    x: &ArkretServer,
    y: &ArkretServer,
    requester: &Member,
    target: &Member,
    outsider: &Member,
    realm_id: &RealmId,
    group_id: &str,
    request: &KeyPackagesClaimRequestBody,
    outcome_bytes: &[u8],
    destination_database_url: &str,
) -> Result<()> {
    let (status, replay) = post_claim(&requester.client, request).await?;
    ensure!(
        status == StatusCode::OK && json_equal(&replay, outcome_bytes)?,
        "X's exact replay of the relayed claim did not answer its stored outcome: {status}"
    );
    let outcome: Value = serde_json::from_slice(outcome_bytes)?;
    let claim_id = outcome["claims"][0]["claim_id"]
        .as_str()
        .context("the relayed outcome names no claim")?
        .to_owned();
    let (status, read) = post_bytes_at(
        &target.client,
        CLAIM_QUERY,
        &KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(claim_id)?,
        },
    )
    .await?;
    ensure!(
        status == StatusCode::OK && json_equal(&read, outcome_bytes)?,
        "Dave could not read the relayed claim on Y: {status}"
    );

    // The service signature covers each malformed canonical body, so these
    // refusals exercise DTO admission after real peer authentication.
    let mut agent_selector = request.clone();
    agent_selector.leaf_allocation = None;
    agent_selector.target_membership_commit_id = None;
    agent_selector.target_account_id = None;
    agent_selector.target_device_ids.clear();
    agent_selector.target_agent_id = Some(target.account.principal_id.clone());
    agent_selector.target_agent_verification_method = Some(target.method.clone());
    agent_selector.target_agent_key_authorize_event_id = Some(target.authorize_event_id.clone());
    super::mls_lifecycle_live::sign_device_claim(requester, &mut agent_selector)?;
    agent_selector.validate_shape()?;
    let mut agent_empty = serde_json::to_value(&agent_selector)?;
    agent_empty["target_device_ids"] = json!([]);
    let mut malformed = vec![("agent_present_empty", agent_empty)];
    for (name, field, value) in [
        ("human_empty", "target_device_ids", json!([])),
        ("human_null", "target_device_ids", Value::Null),
        (
            "duplicate_devices",
            "target_device_ids",
            json!([target.device, target.device]),
        ),
        ("empty_capabilities", "required_capabilities", json!([])),
        (
            "duplicate_capabilities",
            "required_capabilities",
            json!(["ak.content.v1", "ak.content.v1"]),
        ),
        ("zero_timeout", "timeout_ms", json!(0)),
    ] {
        let mut value_body = serde_json::to_value(request)?;
        value_body[field] = value;
        malformed.push((name, value_body));
    }
    for (name, body) in malformed {
        let before =
            super::mls_lifecycle_live::upload_durable_cut(destination_database_url).await?;
        let (status, bytes) = peer_post(
            y,
            x,
            PEER_CLAIM,
            &body,
            request.claim_request_token.as_str(),
        )
        .await?;
        ensure!(
            status == StatusCode::UNPROCESSABLE_ENTITY
                && problem_type(&bytes)? == "schema_violation",
            "{name} peer claim bypassed DTO admission: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        ensure!(
            super::mls_lifecycle_live::upload_durable_cut(destination_database_url).await?
                == before,
            "{name} peer claim changed inventory, claim or Welcome state"
        );
    }

    // Y: the exact peer command replays its stored outcome, and the query
    // under the exact digest answers the same view.
    let (status, replayed) = peer_post(
        y,
        x,
        PEER_CLAIM,
        request,
        request.claim_request_token.as_str(),
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Y refused the exact peer replay: {status} {}",
        String::from_utf8_lossy(&replayed)
    );
    let replayed = peer_view(&replayed)?;
    ensure!(
        replayed.state == PeerKeyPackagesClaimQueryState::Claimed
            && serde_json::to_value(&replayed.claim_outcome)? == outcome,
        "Y's exact peer replay is not the stored claimed outcome: {replayed:?}"
    );
    let digest = arkret_wire::Hash::new(arkret_canonical::canonical_sha256(request)?)?;
    let (status, queried) = peer_post(
        y,
        x,
        PEER_CLAIM_QUERY,
        &PeerKeyPackagesClaimQueryRequestBody {
            claim_request_token: request.claim_request_token.clone(),
            request_digest: digest,
        },
        request.claim_request_token.as_str(),
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Y refused the claim query: {status}"
    );
    let queried = peer_view(&queried)?;
    ensure!(
        queried.state == PeerKeyPackagesClaimQueryState::Claimed
            && serde_json::to_value(&queried.claim_outcome)? == outcome,
        "Y's claim query is not the stored claimed outcome: {queried:?}"
    );

    // The same identity under another digest is duplicate_conflict at X and
    // at Y, and changes nothing.
    let mut altered = request.clone();
    altered.expires_at -= ChronoDuration::from_secs(1);
    super::mls_lifecycle_live::sign_device_claim(requester, &mut altered)?;
    ensure!(
        altered.claim_request_token == request.claim_request_token
            && arkret_canonical::canonical_json_bytes(&altered)?
                != arkret_canonical::canonical_json_bytes(request)?,
        "the altered claim does not reuse the identity with another body"
    );
    for (station, (status, body)) in [
        ("X", post_claim(&requester.client, &altered).await?),
        (
            "Y",
            peer_post(
                y,
                x,
                PEER_CLAIM,
                &altered,
                altered.claim_request_token.as_str(),
            )
            .await?,
        ),
    ] {
        ensure!(
            problem_type(&body)? == "duplicate_conflict",
            "{station} answered another digest under the same claim identity with {status} {}",
            String::from_utf8_lossy(&body)
        );
    }
    let (_, still) = post_claim(&requester.client, request).await?;
    ensure!(
        json_equal(&still, outcome_bytes)?,
        "the conflicting claim changed X's stored outcome"
    );

    // Privacy failures at Y share one opaque view: a target outside the
    // Realm, an unknown target device, an exhausted target and an unknown
    // Realm.
    let unknown_device =
        arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-0000000026ff".to_owned())?;
    let unknown_realm = RealmId::new(format!("ak:realm:A{}", "Q".repeat(43)))?;
    let failures = [
        ((&outsider.account, &outsider.device), realm_id, 0x71u8),
        ((&target.account, &unknown_device), realm_id, 0x72),
        ((&target.account, &target.device), realm_id, 0x73),
        ((&target.account, &target.device), &unknown_realm, 0x74),
    ];
    let mut shapes = Vec::new();
    for (target_endpoint, realm, id) in failures {
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let failing = claim_request_to(
            requester,
            x,
            y,
            target_endpoint,
            realm,
            &scope.canonical_mls_group_id()?,
            [id; 16],
            ChronoDuration::from_mins(5),
        )?;
        let (status, body) = peer_post(
            y,
            x,
            PEER_CLAIM,
            &failing,
            failing.claim_request_token.as_str(),
        )
        .await?;
        shapes.push(failure_shape(status, &body)?);
    }
    ensure!(
        shapes.windows(2).all(|pair| pair[0] == pair[1])
            && shapes[0].0 == StatusCode::OK
            && shapes[0].2 == json!(["claim_failed", "claim_failed"]),
        "Y's privacy failures are not one opaque claim_failed view: {shapes:?}"
    );

    // Through X's relay the exhausted target closes as claim_failed.
    let relayed_failure = claim_request_between(
        requester,
        x,
        y,
        target,
        realm_id,
        group_id,
        [0x75; 16],
        ChronoDuration::from_mins(5),
    )?;
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let (status, body) = post_claim(&requester.client, &relayed_failure).await?;
        let kind = problem_type(&body)?;
        if kind == "claim_failed" {
            break;
        }
        ensure!(
            kind == "failed_precondition" && Instant::now() < deadline,
            "X did not close the relayed failure as claim_failed: {status} {}",
            String::from_utf8_lossy(&body)
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}
