//! Inkson grants a single KeyPackage on a signed membership Event.
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use cotest::scenarios::human_device_producer_live as human;
use cotest::scenarios::mls_lifecycle_live::{Member, PrivateJoinClient, PrivateJoinFixture};
use inkson::conformance::private_join as client;
use inkson::secure_key_store::{
    ActiveDeviceSeedScope, active_device_seed_scope, set_active_device_seed_scope,
};
use inkson::sync_engine::NativeAccountHost;

use super::account_blocklist_projection::{
    ActiveEndpointSigner, native_call_endpoint, native_empty_endpoint,
};

struct Device {
    scope: ActiveDeviceSeedScope,
    previous: Option<ActiveDeviceSeedScope>,
    _signer: ActiveEndpointSigner,
}

impl Device {
    fn open(member: &Member) -> Result<Self> {
        let signer = ActiveEndpointSigner::install(member)?;
        let previous = active_device_seed_scope();
        set_active_device_seed_scope(Some((&member.account, &member.device)));
        Ok(Self {
            scope: ActiveDeviceSeedScope {
                authority: member.account.clone(),
                device_id: member.device.clone(),
            },
            previous,
            _signer: signer,
        })
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        set_active_device_seed_scope(self.previous.as_ref().map(|s| (&s.authority, &s.device_id)));
    }
}

pub struct PrivateAdmission;

#[async_trait::async_trait(?Send)]
impl PrivateJoinClient for PrivateAdmission {
    async fn join(&self, fixture: PrivateJoinFixture<'_>) -> Result<()> {
        let dir = tempfile::tempdir()?;
        let committer = fixture.committer;
        let target = fixture.target;
        let realm = fixture.realm;
        let host = Box::pin(native_call_endpoint(
            committer,
            realm,
            fixture.group_event,
            fixture.group,
            &dir.path().join("committer.json"),
        ))
        .await?;
        let first = Box::pin(admit_member(&fixture, &host, &dir.path().join("first"))).await?;
        let recipient = {
            let _device = Device::open(target)?;
            Box::pin(native_empty_endpoint(
                target,
                realm,
                &dir.path().join("recipient.json"),
            ))
            .await?
        };
        let first_welcome = Box::pin(install_welcome(&fixture, &recipient, &first)).await?;

        let leave = target
            .client
            .author_event(
                realm.as_str(),
                arkret_wire::EventKind::MemberState.as_str(),
                human::membership_payload(
                    realm.as_str(),
                    target.account.clone(),
                    MembershipPayloadState::Leave,
                    "leave before a new private join",
                )?,
            )
            .await?;
        human::submit_and_expect_commit(
            &target.client,
            &target.account,
            target.device.as_str(),
            &leave,
        )
        .await?;
        {
            let _device = Device::open(committer)?;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
            loop {
                Box::pin(host.catch_up_selected_realm_until_complete(realm)).await?;
                if !client::group_members(&host, realm)?.contains(&target.actor) {
                    break;
                }
                ensure!(
                    tokio::time::Instant::now() < deadline,
                    "the departed member still occupies an MLS leaf"
                );
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            // The removal was submitted in the Account projector's post-commit hook.
            // Read its accepted group state before signing the next grant.
            Box::pin(host.catch_up_selected_realm_until_complete(realm)).await?;
        }
        let second = Box::pin(admit_member(&fixture, &host, &dir.path().join("second"))).await?;
        let second_welcome = Box::pin(install_welcome(&fixture, &recipient, &second)).await?;
        ensure!(
            first.target_membership_commit_id != second.target_membership_commit_id,
            "membership Commit ID reused"
        );
        ensure!(
            first.claim_request_token != second.claim_request_token,
            "claim request ID reused across joins"
        );
        ensure!(
            first_welcome.commit_event_ref != second_welcome.commit_event_ref,
            "MLS Add Event ID reused across joins"
        );
        ensure!(
            first_welcome.welcome_id != second_welcome.welcome_id,
            "Welcome ID reused across joins"
        );
        Ok(())
    }
}

async fn install_welcome(
    fixture: &PrivateJoinFixture<'_>,
    recipient: &NativeAccountHost,
    claim: &arkret_wire::KeyPackageClaimAttestation,
) -> Result<arkret_wire::MlsWelcomeDelivery> {
    let _device = Device::open(fixture.target)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    loop {
        Box::pin(recipient.catch_up_selected_realm_until_complete(fixture.realm))
            .await
            .context("catch up the recipient Account window for its current membership")?;
        if let Some(welcome) =
            Box::pin(client::installed_welcome(recipient, fixture.realm, claim)).await?
        {
            ensure!(
                welcome.recipient_actor_id == fixture.target.actor
                    && client::group_members(recipient, fixture.realm)?
                        .contains(&fixture.target.actor),
                "installed group lacks its own admitted Actor"
            );
            return Ok(welcome);
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "recipient did not install its accepted Welcome for claim {}",
            claim.claim_id
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn admit_member(
    fixture: &PrivateJoinFixture<'_>,
    host: &NativeAccountHost,
    dir: &Path,
) -> Result<arkret_wire::KeyPackageClaimAttestation> {
    let PrivateJoinFixture {
        station,
        committer,
        target,
        realm,
        ..
    } = *fixture;
    let room = realm.as_str();
    std::fs::create_dir(dir)?;
    let identity = target.mls_identity().await?;
    let package = identity.key_package_record()?;
    inkson::mls::runtime::store_mls_key_package_identity_state_durable(
        inkson::secure_key_store::default_secure_key_store("inkson").as_ref(),
        &target.account,
        &target.device,
        package.keypackage_ref.as_str(),
        &identity.export_private_state()?,
    )
    .await?;
    let upload = identity.signed_key_packages_upload_request(
        std::slice::from_ref(&package),
        target.method.as_str(),
    )?;
    target
        .client
        .sdk()
        .keypackages_upload(&upload)
        .await
        .context("upload the target device KeyPackage")?;
    human::prepare_join(
        &target.client,
        room,
        station,
        arkret_wire::RequestId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64
        )
        .as_str(),
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let event = target
        .client
        .author_event(
            room,
            arkret_wire::EventKind::MemberState.as_str(),
            human::membership_payload(
                room,
                target.account.clone(),
                MembershipPayloadState::Join,
                "device membership",
            )?,
        )
        .await?;
    let grant = {
        let _device = Device::open(target)?;
        let grant = client::membership_grant(&target.client.sdk(), &event)
            .await?
            .context("membership grant")?;
        let mut submission = arkret_wire::EventAdmissionSubmission::new(event.clone());
        submission.mls_join_keypackage_grant = Some(Box::new(grant.clone()));
        let key = target.key.verifying_key().to_bytes();
        let producer = arkret::ProducerVerificationContext {
            actor: target.actor.clone(),
            verification_method: target.method.clone(),
            public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.to_vec(),
            },
            digest_suite: event.event_id.digest_suite_code().digest_suite(),
        };
        let verified = arkret::VerifiedSubmission::verify(submission, |_| Ok(producer.clone()))?;
        let outcome = arkret::submit_membership_with_grant(
            &target.client.sdk(),
            &verified,
            &key,
            arkret_canonical::Timestamp::now(),
        )
        .await?;
        ensure!(matches!(
            outcome,
            arkret_wire::AuthoritySubmitResponseBody::Accepted { .. }
        ));
        grant
    };
    let accepted = committer
        .client
        .sdk()
        .committed_event_get(&event.event_id)
        .await?;
    ensure!(
        accepted.commit().event_ref == event.event_id
            && accepted.commit().stream_ref
                == arkret_wire::StreamRef::Realm {
                    realm_id: realm.clone()
                }
    );
    let device = Device::open(committer)?;
    Box::pin(host.catch_up_selected_realm_until_complete(realm)).await?;
    Box::pin(client::admit_joined_members(host, realm)).await?;
    // The ordinary admission already made this request. Read the same signed result
    // twice before the recipient consumes its KeyPackage.
    let first = client::claim(
        committer.client.sdk(),
        &device.scope,
        &grant.target,
        &event.scope_ref,
        accepted.commit(),
    )
    .await
    .context("claim the package against the accepted membership")?;
    let replay = client::claim(
        committer.client.sdk(),
        &device.scope,
        &grant.target,
        &event.scope_ref,
        accepted.commit(),
    )
    .await?;
    ensure!(
        first.claims.len() == 1
            && arkret_canonical::canonical_json_bytes(&first)?
                == arkret_canonical::canonical_json_bytes(&replay)?
    );
    let claim = first
        .claims
        .into_iter()
        .next()
        .context("missing target claim")?
        .claim_attestation;
    ensure!(
        claim.target_membership_commit_id.as_ref() == Some(&accepted.commit().commit_id)
            && claim.claim_request_token == first.claim_receipt.claim_request_token
            && claim.actor_id == target.actor,
        "claim does not attest this target and its accepted membership"
    );
    Ok(claim)
}
