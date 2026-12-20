//! S2 — a directed `ak.invite.create` is admitted by the Realm's governing
//! Station through the single Event/StreamCommit carrier and then privately
//! delivered to a same-Station invitee through `ak.self.invites.command.dispatch.v1`
//! (`zh/sync/invite-addressing.md` §7).
//!
//! The scenario proves, against a live Coland:
//!
//! 1. the create is accepted with a StreamCommit on the Realm stream;
//! 2. dispatching that committed Event lands one delivery entry for the Invite in the invitee's
//!    holder-private `ak.account.invite_delivery` cell;
//! 3. an exact replay of the same dispatch succeeds and leaves the delivery cell at the same
//!    revision and bytes, so the invitee is never delivered twice;
//! 4. an exact replay of the create itself is the stored `duplicate` outcome naming the same
//!    StreamCommit.

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::invite_addressing::InviteDelivery;
use arkret_wire::{AccountDataKey, InviteReceiveAction};
use reqwest::StatusCode;
use serde_json::Value;

use crate::harness::{ArkretServer, TestActorClient, expect_json};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::coauth_bootstrap::{EphemeralPg, spawn_ephemeral_postgres_for};
use crate::scenarios::bridge_contracts::session_grant::mock_session_grant;
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, actor_did_for_service_did,
    spawn_with_harness_account_authority_at,
};
use crate::scenarios::invite_service_fanout_live::{
    account_data_row, prepare_explicit_invite, set_explicit_address_behavior,
};
use crate::scenarios::security_rotation_live::rotation_station_env;

/// One Station whose Account Authority and session-grant introspection is a
/// mock Coauth, so an Account can hold the standard session grant that
/// `ak.self.events.command.submit.v1` requires of every producer.
pub struct InviteStation {
    pub server: ArkretServer,
    coauth: MockCoauthIntrospectionServer,
    _database: EphemeralPg,
}

impl InviteStation {
    pub async fn spawn(name: &str) -> Result<Self> {
        let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?.context(
            "the invite scenarios need PostgreSQL; set COTEST_COLAND_DATABASE_URL or make Docker available",
        )?;
        let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
            HARNESS_INTERNAL_AUTHORITY_SECRET,
        )
        .await?;
        let env = rotation_station_env(&coauth);
        let env = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect::<Vec<_>>();
        let server =
            spawn_with_harness_account_authority_at(name, &database.connect_url, &env).await?;
        Ok(Self {
            server,
            coauth,
            _database: database,
        })
    }

    /// Provision `label`'s principal with `device` as its founding device and
    /// return a client presenting that device's standard session grant.
    pub async fn grant_bearing_client(&self, label: &str, device: &str) -> Result<TestActorClient> {
        grant_bearing_client(&self.server, &self.coauth, label, device).await
    }
}

async fn grant_bearing_client(
    server: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    label: &str,
    device: &str,
) -> Result<TestActorClient> {
    let actor = actor_did_for_service_did(server.service_did(), label)?;
    let provisioned = server.demo_client(&actor, device).await?;
    let principal = provisioned
        .principal
        .as_ref()
        .context("the provisioned client carries its principal")?
        .clone();
    let grant = mock_session_grant(
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        server.service_id().as_str(),
    );
    coauth.bind_founding_device_grant(
        &grant,
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        principal.founding_authorize_event_id.as_str(),
        &principal.device_signing_key.verifying_key(),
    )?;
    server.client_with_founding_device_grant(&principal, grant)
}

fn delivery_entries_for(content: &Value, invite_id: &str) -> Result<usize> {
    let delivery: InviteDelivery = serde_json::from_value(content.clone())
        .context("invite_delivery account-data cell is not an InviteDelivery")?;
    Ok(delivery
        .delivery_entries
        .iter()
        .filter(|entry| entry.invite_id.as_str() == invite_id)
        .count())
}

/// A pair of real Stations with private, fixture-owned databases and the
/// account authority needed for the existing normal SecurityRotation flow.
pub struct RotationInviteStations {
    pub group: crate::harness::TestServerGroup,
    pub coauth: MockCoauthIntrospectionServer,
    source_db: EphemeralPg,
    _holder_db: EphemeralPg,
}

struct DispatchRow {
    id: String,
    state: String,
    last_http_status: Option<i32>,
    payload: String,
}

impl RotationInviteStations {
    pub async fn spawn() -> Result<Self> {
        let fresh_db = || {
            spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?
                .context("rotation Invite requires a fresh fixture database")
        };
        let source_db = fresh_db()?;
        let holder_db = fresh_db()?;
        ensure!(
            source_db.connect_url != holder_db.connect_url,
            "fixture databases must be distinct"
        );
        let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
            HARNESS_INTERNAL_AUTHORITY_SECRET,
        )
        .await?;
        let env = |db: &EphemeralPg| {
            let mut env = rotation_station_env(&coauth);
            env.push(("DATABASE_URL".to_owned(), db.connect_url.clone()));
            env
        };
        let mut source_env = env(&source_db);
        source_env.push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "true".to_owned()));
        let group = crate::harness::TestServerGroup::try_multi_external_with_node_envs(
            "invite-rotation-provenance",
            &[source_env, env(&holder_db)],
        )
        .await?
        .context("rotation Invite requires a prebuilt managed Coland pair")?;
        Ok(Self {
            group,
            coauth,
            source_db,
            _holder_db: holder_db,
        })
    }

    async fn original_dispatch_rows(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> Result<Vec<DispatchRow>> {
        let db = self.source_db.connect_url.clone();
        let peer = self.group.server(1).service_id().to_string();
        let event = event_id.to_string();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let mut client = postgres::Client::connect(&db, postgres::NoTls)?;
            let mut tx = client.build_transaction().read_only(true).start()?;
            let rows = tx.query(
                "SELECT id, state, last_http_status, payload_json FROM federation_outbox
                 WHERE endpoint = '/_arkret/peer/invites' AND peer_id = $1
                   AND payload_json::jsonb #>> '{invite_event,event_id}' = $2",
                &[&peer, &event],
            )?;
            rows.iter()
                .map(|row| {
                    Ok(DispatchRow {
                        id: row.try_get(0)?,
                        state: row.try_get(1)?,
                        last_http_status: row.try_get(2)?,
                        payload: row.try_get(3)?,
                    })
                })
                .collect()
        })
        .await?
    }
    async fn dispatch_row(&self, event_id: &arkret_wire::EventId) -> Result<DispatchRow> {
        let rows = self.original_dispatch_rows(event_id).await?;
        let [row] = rows.try_into().map_err(|rows: Vec<DispatchRow>| {
            anyhow::anyhow!("expected one Invite outbox row, got {}", rows.len())
        })?;
        Ok(row)
    }

    /// Read the exact real remote dispatch row after the production Station
    /// has enqueued it. This only permits the fixed sender fixture database,
    /// fixed receiver Station, registered route, and exact original Event.
    /// Private locator retry payloads are encrypted and intentionally cannot
    /// satisfy this observer; the recorded scenario uses explicit addresses.
    pub async fn observe_original_dispatch(
        &self,
        event_id: &arkret_wire::EventId,
    ) -> Result<arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody>
    {
        let row = self.dispatch_row(event_id).await?;
        let original: arkret_models_kernel::governance::invite_addressing::InviteDeliveryRequestBody =
            serde_json::from_str(&row.payload)?;
        original.validate_for_submission()?;
        ensure!(
            original.invite_event.event_id == *event_id
                && original.invite_address.account_id.station_id
                    == *self.group.server(1).service_id(),
            "sender row is not the requested original Invite and destination"
        );
        Ok(original)
    }
}

/// Verify a new Station delivery of an accepted original whose signing device
/// has since been retired. The second dispatch only verifies idempotency.
pub async fn invite_original_dispatch_after_device_rotation() -> Result<()> {
    use crate::scenarios::human_device_producer_live::wait_for_accepted_revoke;
    use crate::scenarios::security_rotation_live::{
        DEVICE_C, RotationFixture, create, rotation_fixture,
    };

    let stations = RotationInviteStations::spawn().await?;
    let source_station = stations.group.server(0);
    let holder_station = stations.group.server(1);
    let RotationFixture {
        client_a,
        client_b,
        client_c,
        signer,
        seed_a,
        old,
        selected,
        ..
    } = rotation_fixture(source_station, &stations.coauth, "invite-rotating-human").await?;
    let holder = holder_station
        .register_client(
            &actor_did_for_service_did(holder_station.service_did(), "invite-rotated-holder")?,
            "invite-rotated-holder",
            "ak:device:01904100-0000-7000-8000-0000000000b3",
        )
        .await?;
    set_explicit_address_behavior(&holder, InviteReceiveAction::Notify).await?;
    let admitted_device = client_c
        .principal
        .as_ref()
        .context("admitted Device C custody")?;
    ensure!(admitted_device.device_id.as_str() == DEVICE_C);
    let verification_method = arkret_wire::DidUrl::new(format!(
        "{}#{}",
        admitted_device.did, admitted_device.device_id
    ))
    .map_err(anyhow::Error::msg)?;
    crate::harness::register_additional_event_signing_identity(
        &client_c.actor,
        admitted_device.device_signing_key.to_bytes(),
        verification_method.clone(),
        source_station.service_id().clone(),
    );
    let prepared = prepare_explicit_invite(&client_c, &holder, "Invite Original Rotation").await?;
    let original: arkret_wire::CommittedEventFullView = serde_json::from_value(
        client_a
            .get_committed_event(&prepared.event_id)
            .await
            .context("read accepted original Invite before rotation")?,
    )?;
    let original_method = original
        .event
        .producer_proof
        .as_ref()
        .context("accepted original Human proof")?;
    ensure!(
        original_method.verification_method == verification_method,
        "accepted Invite did not name the admitted Device C as producer"
    );
    ensure!(
        original.commit.producer_signer_fact_digest.is_some(),
        "missing frozen signer fact digest"
    );
    let request = &prepared.request;
    let id = prepared.invite_id.as_str();

    let (rotation, _) = signer
        .rotation(
            "fa01",
            DEVICE_C,
            seed_a,
            seed_a,
            &old,
            &selected.active_series.authority_commit_id,
        )
        .await
        .context("prepare rotation with authenticated Account Authority approval")?;
    let transaction = create(&client_a, &rotation)
        .await
        .context("submit approved rotation")?;
    wait_for_accepted_revoke(&client_a, &transaction).await?;

    let send = |client: &TestActorClient| {
        client
            .post("/_arkret/self/invites/dispatch")
            .header("idempotency-key", id)
            .json(request)
    };
    ensure!(
        stations
            .original_dispatch_rows(&prepared.event_id)
            .await?
            .is_empty(),
        "accepted Invite was already sent before the retired-device probe"
    );
    let retired = crate::harness::send_recorded(send(&client_c)).await?;
    let retired_status = retired.status;
    let retired_problem: arkret_wire::Problem = serde_json::from_slice(&retired.body)?;
    ensure!(
        retired_problem.status == retired_status.as_u16()
            && matches!(
                (retired_status, retired_problem.code()),
                (StatusCode::CONFLICT, "device_revoked")
                    | (StatusCode::UNAUTHORIZED, "auth_expired")
            ),
        "retired original device did not receive a registered rotation refusal: {retired_status} {}: {}",
        retired_problem.code(),
        retired_problem.detail
    );
    ensure!(
        stations
            .original_dispatch_rows(&prepared.event_id)
            .await?
            .is_empty(),
        "retired device left a matching Invite outbox row"
    );
    let first = expect_json(send(&client_b), StatusCode::OK).await?;
    ensure!(
        first["status"] == "accepted",
        "new active device did not dispatch the original"
    );

    let transmitted = stations
        .observe_original_dispatch(&prepared.event_id)
        .await?;
    ensure!(
        transmitted.invite_event == original.event && transmitted.invite_commit == original.commit,
        "Station did not freeze the original Invite Event and accepted Commit"
    );
    let fact = &transmitted.producer_signer_fact;
    let suite = original.event.event_id.digest_suite_code().digest_suite();
    fact.validate_commit_binding(&original, suite)?;
    let bytes = arkret_signatures::EventProofBuilder::new().envelope_bytes(&original.event)?;
    let original_key_bytes =
        arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())?;
    ensure!(
        original_key_bytes.as_slice()
            == admitted_device
                .device_signing_key
                .verifying_key()
                .as_bytes(),
        "transported frozen signer fact is not the admitted Device C key"
    );
    let original_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: original_key_bytes,
    };
    arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
        original_method,
        &bytes,
        &original.event.actor_id,
        &original_key,
        suite,
    )?;

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(75);
    let received = loop {
        if let Ok(row) = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await
            && delivery_entries_for(&row.content, id)? == 1
        {
            break row;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "receiver never admitted exactly one original Invite"
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    };
    let repeat = expect_json(send(&client_b), StatusCode::OK).await?;
    ensure!(
        repeat["status"] == "accepted" || repeat["status"] == "duplicate",
        "exact replay refused"
    );
    let after = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        received.revision == after.revision && received.content == after.content,
        "exact replay changed recipient delivery state"
    );
    let repeated = stations
        .observe_original_dispatch(&prepared.event_id)
        .await?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&repeated)?
            == arkret_canonical::canonical_json_bytes(&transmitted)?,
        "exact replay changed the one frozen outbox row"
    );
    Ok(())
}

pub async fn invite_create_and_dispatch_run() -> Result<()> {
    let station = InviteStation::spawn("invite-create-and-dispatch").await?;
    let server = &station.server;
    let inviter = station
        .grant_bearing_client(
            "alice-invite-create-dispatch",
            "ak:device:01904100-0000-7000-8000-0000000000a3",
        )
        .await
        .context("bootstrap inviter client")?;
    let holder = server
        .register_client(
            &actor_did_for_service_did(server.service_did(), "bob-invite-create-dispatch")?,
            "bob-invite-create-dispatch",
            "ak:device:01904100-0000-7000-8000-0000000000b3",
        )
        .await
        .context("bootstrap invitee client")?;
    set_explicit_address_behavior(&holder, InviteReceiveAction::Notify)
        .await
        .context("allow explicit-address invites to notify")?;

    let prepared = prepare_explicit_invite(&inviter, &holder, "Invite Create And Dispatch")
        .await
        .context("commit the directed invite create")?;
    let invite_event_id = prepared.event_id.clone();
    let invite_id = prepared.invite_id.to_string();

    // (1) the create is on the Realm stream behind a StreamCommit.
    let committed = inviter
        .get_committed_event(&invite_event_id)
        .await
        .context("read the committed invite create")?;
    ensure!(
        committed["commit"]["event_id"] == invite_event_id.as_str()
            && committed["commit"]["stream_ref"]["kind"] == "realm",
        "the invite create must be committed on its Realm stream: {committed}"
    );

    // (2) dispatch delivers exactly one entry to the invitee.
    let dispatched = expect_json(
        inviter
            .post("/_arkret/self/invites/dispatch")
            .header("idempotency-key", invite_id.as_str())
            .json(&prepared.request),
        StatusCode::OK,
    )
    .await
    .context("dispatch the committed invite")?;
    ensure!(
        dispatched["status"] == "accepted",
        "a notify dispatch must be accepted: {dispatched}"
    );
    let delivered = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY)
        .await
        .context("read the invitee delivery cell")?;
    ensure!(
        delivery_entries_for(&delivered.content, &invite_id)? == 1,
        "the invitee must hold exactly one delivery entry for {invite_id}: {}",
        delivered.content
    );

    // (3) an exact dispatch replay delivers nothing new.
    let replayed = expect_json(
        inviter
            .post("/_arkret/self/invites/dispatch")
            .header("idempotency-key", invite_id.as_str())
            .json(&prepared.request),
        StatusCode::OK,
    )
    .await
    .context("replay the dispatch")?;
    ensure!(
        replayed["status"] == "accepted" || replayed["status"] == "duplicate",
        "an exact dispatch replay must succeed idempotently: {replayed}"
    );
    let after_replay = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY)
        .await
        .context("re-read the invitee delivery cell")?;
    ensure!(
        after_replay.revision == delivered.revision && after_replay.content == delivered.content,
        "an exact dispatch replay must not touch the delivery cell"
    );

    // (4) an exact replay of the create returns its stored Commit.
    let create_event = serde_json::from_value::<arkret_wire::Event>(committed["event"].clone())
        .context("committed invite create is not a typed Event")?;
    let replay = inviter
        .submit_authored_event(&create_event)
        .await
        .context("replay the invite create")?;
    ensure!(
        replay["status"] == "duplicate" && replay["commit"] == committed["commit"],
        "an exact create replay must return the stored Commit: {replay}"
    );
    Ok(())
}

/// Recover a queued explicit Invite after a transient receiver-side HTTP fault.
/// The relay serves only the failure; normal routing, retry and final admission
/// remain the native Stations' responsibility.
pub async fn queued_invite_recovers_after_transient_receiver_outage() -> Result<()> {
    use crate::scenarios::invite_service_fanout_live::find_account_data_row;

    const PEER_PATH: &str = "/_arkret/peer/invites";
    let mut stations = RotationInviteStations::spawn().await?;
    let relay = stations
        .group
        .server_mut(1)
        .install_service_route_relay()
        .await?;
    let control = relay.control();
    let receiver = stations.group.server(1);
    let inviter = grant_bearing_client(
        stations.group.server(0),
        &stations.coauth,
        "invite-recovery-sender",
        "ak:device:01904100-0000-7000-8000-0000000000a3",
    )
    .await?;
    let holder = receiver
        .register_client(
            &actor_did_for_service_did(receiver.service_did(), "invite-recovery-holder")?,
            "invite-recovery-holder",
            "ak:device:01904100-0000-7000-8000-0000000000b3",
        )
        .await?;
    set_explicit_address_behavior(&holder, InviteReceiveAction::Notify).await?;
    let prepared = prepare_explicit_invite(&inviter, &holder, "Queued Invite Recovery").await?;
    let id = prepared.invite_id.as_str();

    control.reply(
        PEER_PATH,
        503,
        arkret_canonical::canonical_json_bytes(&serde_json::json!({
            "type": "https://arkret.org/problems/temporarily_unavailable",
            "title": "Temporarily unavailable",
            "status": 503,
            "detail": "native test network fault"
        }))?,
    );
    let response = expect_json(
        inviter
            .post("/_arkret/self/invites/dispatch")
            .header("idempotency-key", id)
            .json(&prepared.request),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        response["status"] == "accepted",
        "Station did not queue the Invite"
    );

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(50);
    let pending = loop {
        let snapshot = stations.dispatch_row(&prepared.event_id).await?;
        if snapshot.state == "pending" && snapshot.last_http_status == Some(503) {
            break snapshot;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "no durable 503 retry: {} {:?}",
            snapshot.state,
            snapshot.last_http_status
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    };
    ensure!(
        control.requests(PEER_PATH) >= 1 && relay.forwarded_requests(receiver, PEER_PATH)? == 0,
        "fault must block only the actual peer delivery before receiver admission"
    );
    if let Some(row) =
        find_account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?
    {
        ensure!(
            delivery_entries_for(&row.content, id)? == 0,
            "Invite landed during the fault"
        );
    }
    let frozen = stations
        .observe_original_dispatch(&prepared.event_id)
        .await?;
    let committed: arkret_wire::CommittedEventFullView =
        serde_json::from_value(inviter.get_committed_event(&prepared.event_id).await?)?;
    ensure!(
        frozen.invite_event == committed.event && frozen.invite_commit == committed.commit,
        "queued payload must be the original committed Invite"
    );

    control.clear();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(75);
    loop {
        let current = stations.dispatch_row(&prepared.event_id).await?;
        ensure!(
            current.id == pending.id && current.payload == pending.payload,
            "retry changed the frozen outbox row"
        );
        if current.state == "delivered" {
            ensure!(
                current.last_http_status == Some(200),
                "real receiver did not acknowledge delivery"
            );
            break;
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "queued Invite never reached delivered: {} {:?}",
            current.state,
            current.last_http_status
        );
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    let row = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        delivery_entries_for(&row.content, id)? == 1,
        "receiver did not persist exactly one Invite"
    );
    ensure!(
        relay.forwarded_requests(receiver, PEER_PATH)? == 1,
        "restored route must deliver the same Invite once without a new sender request"
    );
    Ok(())
}
