//! Private JSON delivery through Inkson's membership form operations and a real Station.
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

fn exchange(dir: &Path, name: &str, json: &str) -> Result<String> {
    let path = dir.join(name);
    client::write_private_json(&path, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::metadata(&path)?.permissions().mode() & 0o077 == 0,
            "private handoff readable by another user"
        );
    }
    Ok(std::fs::read_to_string(path)?)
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
            // Read its accepted group state before issuing the next reservation.
            Box::pin(host.catch_up_selected_realm_until_complete(realm)).await?;
        }
        let second = Box::pin(admit_member(&fixture, &host, &dir.path().join("second"))).await?;
        let second_welcome = Box::pin(install_welcome(&fixture, &recipient, &second)).await?;
        ensure!(
            first.target_membership_commit_id != second.target_membership_commit_id,
            "membership Commit ID reused"
        );
        ensure!(
            first.claim_request_id != second.claim_request_id,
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
        executor,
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
    let _endpoint = {
        let device = Device::open(executor)?;
        client::export_endpoint(&executor.client.sdk(), &device.scope)
            .await
            .context("export the designated executor")?
    };
    let _endpoint = exchange(dir, "executor.json", &_endpoint)?;
    let settings = {
        let device = Device::open(committer)?;
        client::prepare_settings(
            &committer.client.sdk(),
            &device.scope,
            room,
            "",
            &host.state_store_handle(),
        )
        .await
        .context("read admission settings from the committer’s verified group")?
    };
    let settings = exchange(dir, "settings.json", &settings)?;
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
                "private JSON membership",
            )?,
        )
        .await?;
    let (original, reservation) = {
        let device = Device::open(target)?;
        client::prepare_original(&device.scope, room).await?;
        ensure!(client::capture_prepared_original(&event, &target.account).await?);
        let original = exchange(
            dir,
            "event.json",
            &client::export_original(&device.scope, room)?,
        )?;
        let reservation = client::sign_reservation(
            &target.client.sdk(),
            &device.scope,
            room,
            &original,
            &settings,
        )
        .await
        .context("target signs the reservation")?;
        (original, exchange(dir, "reservation.json", &reservation)?)
    };
    let receipt = {
        let device = Device::open(committer)?;
        let receipt = client::issue(
            &committer.client.sdk(),
            &device.scope,
            room,
            &original,
            &reservation,
        )
        .await
        .context("committer obtains the Station receipt")?;
        ensure!(
            client::issue(
                &committer.client.sdk(),
                &device.scope,
                room,
                &original,
                &reservation
            )
            .await?
                == receipt
        );
        exchange(dir, "receipt.json", &receipt)?
    };
    let parsed_receipt: arkret_wire::MlsJoinAdmissionReceipt = serde_json::from_str(&receipt)?;
    let admission_id = &parsed_receipt.reservation.admission_id;
    let compensation_params = serde_json::to_string(&serde_json::json!({
        "join_commit_id": arkret_wire::StreamCommitId::from_digest(
            arkret_canonical::sha256_bytes(admission_id.as_bytes())
        ),
        "allocated_leaf_index": 1,
        "keypackage_ref": package.keypackage_ref,
        "claim_id": format!("ak:keypackage_claim:{admission_id}"),
        "remove_proposal_or_commit_digest": arkret_canonical::canonical_sha256(
            &serde_json::json!(["remove", admission_id])
        )?,
    }))?;
    let compensation_params = exchange(dir, "compensation-input.json", &compensation_params)?;
    let delivery = {
        let device = Device::open(target)?;
        client::delegate(
            &target.client.sdk(),
            &device.scope,
            room,
            &original,
            &receipt,
            &compensation_params,
        )
        .await
        .context("author pre-signs G-escrowed timeout compensation")?
    };
    let delivery = exchange(dir, "delegation.json", &delivery)?;
    let submission: arkret_wire::EventAdmissionSubmission = serde_json::from_value(
        serde_json::from_str::<serde_json::Value>(&delivery)?["submission"].clone(),
    )?;
    ensure!(
        submission
            .mls_join_timeout_compensation
            .as_ref()
            .context("missing timeout compensation")?
            .realm_id
            == *realm
    );
    let station_ack = station
        .import_join_delegation(&submission, &target.key.verifying_key().to_bytes())
        .await
        .context("station records the original")?;
    let station_ack = exchange(
        dir,
        "station-ack.json",
        &serde_json::to_string(&station_ack)?,
    )?;
    {
        let device = Device::open(committer)?;
        ensure!(
            client::accept(
                &committer.client.sdk(),
                &device.scope,
                "ak:realm:wrong",
                &delivery
            )
            .await
            .is_err(),
            "committer accepted timeout compensation for another Realm"
        );
    }
    let executor_ack = {
        let device = Device::open(executor)?;
        client::accept(&executor.client.sdk(), &device.scope, room, &delivery)
            .await
            .context("designated executor records the original")?
    };
    let executor_ack = exchange(dir, "executor-ack.json", &executor_ack)?;
    {
        let device = Device::open(target)?;
        ensure!(
            client::publish(
                &target.client.sdk(),
                &device.scope,
                "ak:realm:wrong",
                &delivery,
                &station_ack,
                &executor_ack,
            )
            .await
            .is_err()
        );
        client::publish(
            &target.client.sdk(),
            &device.scope,
            room,
            &delivery,
            &station_ack,
            &executor_ack,
        )
        .await
        .context("publish membership with G-escrowed timeout compensation")?;
        client::publish(
            &target.client.sdk(),
            &device.scope,
            room,
            &delivery,
            &station_ack,
            &executor_ack,
        )
        .await?;
    }
    {
        let device = Device::open(target)?;
        client::end_preparation(&device.scope, room, &original).await?;
    }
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
        &event,
        accepted.commit(),
    )
    .await
    .context("claim the package against the accepted membership")?;
    let replay = client::claim(
        committer.client.sdk(),
        &device.scope,
        &event,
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
            && claim.claim_request_id == first.claim_request_id
            && claim.actor_id == target.actor,
        "claim does not attest this target and its accepted membership"
    );
    Ok(claim)
}
