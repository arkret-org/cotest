//! Private JSON delivery through Inkson's membership form operations and a real Station.
use std::path::Path;

use anyhow::{Context, Result, ensure};
use arkret_models_collaboration::governance::membership_invite::MembershipPayloadState;
use arkret_models_collaboration::governance::realm_join_intake::RealmJoinIntent;
use cotest::scenarios::human_device_producer_live as human;
use cotest::scenarios::mls_lifecycle_live::{Member, PrivateJoinClient, PrivateJoinFixture};
use inkson::conformance::private_join as client;
use inkson::secure_key_store::{
    ActiveDeviceSeedScope, active_device_seed_scope, set_active_device_seed_scope,
};

use super::account_blocklist_projection::{ActiveEndpointSigner, native_call_endpoint};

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
        let PrivateJoinFixture {
            station,
            committer,
            target,
            executor,
            realm,
            group_event,
            group,
        } = fixture;
        let dir = tempfile::tempdir()?;
        let room = realm.as_str();
        let host = Box::pin(native_call_endpoint(
            committer,
            realm,
            group_event,
            group,
            &dir.path().join("committer.json"),
        ))
        .await
        .context("open the committer at the accepted group")?;
        let identity = target.mls_identity()?;
        let package = identity.key_package_record()?;
        let upload =
            identity.signed_key_packages_upload_request(&[package], target.method.as_str())?;
        target
            .client
            .sdk()
            .keypackages_upload(&upload)
            .await
            .context("upload the target device KeyPackage")?;
        let endpoint = {
            let device = Device::open(executor)?;
            client::export_endpoint(&executor.client.sdk(), &device.scope)
                .await
                .context("export the designated executor")?
        };
        let endpoint = exchange(dir.path(), "executor.json", &endpoint)?;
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
        let settings = exchange(dir.path(), "settings.json", &settings)?;
        human::prepare_join(
            &target.client,
            room,
            station,
            arkret_wire::RequestId::new_v7_at(chrono::Utc::now().timestamp_millis() as u64)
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
                dir.path(),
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
            (
                original,
                exchange(dir.path(), "reservation.json", &reservation)?,
            )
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
            exchange(dir.path(), "receipt.json", &receipt)?
        };
        let delivery = {
            let device = Device::open(target)?;
            client::delegate(
                &target.client.sdk(),
                &device.scope,
                room,
                &original,
                &receipt,
                &endpoint,
            )
            .await
            .context("author delegates the original to the executor")?
        };
        let delivery = exchange(dir.path(), "delegation.json", &delivery)?;
        let submission: arkret_wire::EventAdmissionSubmission = serde_json::from_value(
            serde_json::from_str::<serde_json::Value>(&delivery)?["submission"].clone(),
        )?;
        ensure!(
            submission
                .membership_compensation_delegation
                .as_ref()
                .context("missing delegation")?
                .core
                .executor_id
                == executor.actor
        );
        let station_ack = station
            .import_join_delegation(&submission, &target.key.verifying_key().to_bytes())
            .await
            .context("station records the original")?;
        let station_ack = exchange(
            dir.path(),
            "station-ack.json",
            &serde_json::to_string(&station_ack)?,
        )?;
        {
            let device = Device::open(committer)?;
            ensure!(
                client::accept(&committer.client.sdk(), &device.scope, room, &delivery)
                    .await
                    .is_err(),
                "committer accepted another executor's original"
            );
        }
        let executor_ack = {
            let device = Device::open(executor)?;
            client::accept(&executor.client.sdk(), &device.scope, room, &delivery)
                .await
                .context("designated executor records the original")?
        };
        let executor_ack = exchange(dir.path(), "executor-ack.json", &executor_ack)?;
        {
            let device = Device::open(target)?;
            ensure!(
                client::publish(
                    &target.client.sdk(),
                    &device.scope,
                    room,
                    &delivery,
                    &station_ack,
                    "{}"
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
            .context("publish membership with both acknowledgements")?;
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
        let accepted = committer
            .client
            .sdk()
            .committed_event_get(&event.event_id)
            .await?;
        ensure!(
            accepted.commit().event_ref == event.event_id && accepted.commit().realm_id == *realm
        );
        let device = Device::open(committer)?;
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
        Ok(())
    }
}
