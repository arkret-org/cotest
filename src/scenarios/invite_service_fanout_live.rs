//! Live acceptance for Station actor-private invite fanout.
//!
//! The durable source of truth for invite delivery and quarantine is the
//! holder's account-data revision guard. `ak.account_data.update` is only a
//! wake-up hint, so this scenario checks both sides of every write:
//!
//! 1. `ak.account.invite_delivery` after a notify decision;
//! 2. `ak.account.holder_quarantine` after a quarantine decision; and
//! 3. the same quarantine cell after a matching consent revoke invalidates it.
//!
//! Both active holder devices independently read account-data list/resource
//! state and their own live queue. Every envelope is deserialized through the
//! SDK's recipient-delivery branch and must carry the local Station as sender,
//! the holder account as recipient, and the exact revision/content returned by
//! account-data CAS. The notify branch also
//! keeps an account-subscribe long poll open before dispatch and proves that the
//! durable fanout wakes it with the invite-delivery update.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use arkret_identifiers::{DidCoreId, InviteId};
use arkret_models_collaboration::consent_operations::ConsentView;
use arkret_models_collaboration::device_messages::{
    DeviceMessageEnvelope, DeviceMessageSender, DeviceMessagesAcknowledgementRequestBody,
    DeviceMessagesGetResponseBody, RecipientDelivery,
};
use arkret_models_collaboration::events_payloads::consent::{
    ConsentExpectedCurrent, ConsentPeer, ConsentPermission, ConsentReplacePayload,
};
use arkret_models_collaboration::governance::invite_addressing::{
    IntroductionEvidence, InviteAddress, InviteReceivePolicy, SelfInviteDispatchRequestBody,
};
use arkret_models_identity::ServiceResolutionCarrier;
use arkret_models_identity::account::{AccountDataEntry, AccountDataList};
use arkret_wire::{
    AccountDataKey, AccountId, ActorId, ConsentScope, EventAdmissionSubmission, InviteReceiveAction,
};
use chrono::{Duration as ChronoDuration, Utc};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{
    TestActorClient, TestServerGroup, actor_core_id, expect_account_subscribe_delta, expect_json,
    invite_create_payload,
};
use crate::scenarios::identity_test_support::actor_did_for_service_did;

mod consent_delivery_race;
mod consent_invite_matrix;
pub(crate) use consent_delivery_race::verify_consent_delivery_race;
pub use consent_invite_matrix::run_current_invite_matrix;

fn account_data_update_matches(envelope: &DeviceMessageEnvelope, row: &AccountDataEntry) -> bool {
    envelope.kind.as_str() == "ak.account_data.update"
        && serde_json::to_value(&envelope.content).expect("JSON content map is serializable")
            == json!({
                "operation": "put",
                "account_data_key": row.account_data_key,
                "revision": row.revision,
                "content": row.content,
                "updated_at": arkret_canonical::format_timestamp_canonical(row.updated_at),
            })
}

#[derive(Debug)]
pub(crate) struct DispatchedInvite {
    pub(crate) outcome: Value,
    #[allow(dead_code)]
    pub(crate) invite_id: InviteId,
}

#[derive(Debug)]
pub(crate) struct PreparedInvite {
    pub(crate) request: SelfInviteDispatchRequestBody,
    #[allow(dead_code)]
    pub(crate) invite_id: InviteId,
}

pub(crate) async fn set_explicit_address_behavior(
    holder: &TestActorClient,
    behavior: InviteReceiveAction,
) -> Result<()> {
    let current = expect_json(
        holder.get("/_arkret/self/invite-receive-policy"),
        StatusCode::OK,
    )
    .await?;
    let mut policy: InviteReceivePolicy = serde_json::from_value(current)
        .context("invite-receive-policy response is not an InviteReceivePolicy")?;
    if !policy
        .holder_allowed_introduction_kinds
        .iter()
        .any(|kind| kind == "explicit_address")
    {
        policy
            .holder_allowed_introduction_kinds
            .push("explicit_address".to_owned());
    }
    if !policy
        .holder_allowed_introduction_kinds
        .iter()
        .any(|kind| kind == "same_station")
    {
        policy
            .holder_allowed_introduction_kinds
            .push("same_station".to_owned());
    }
    policy.explicit_address_behavior = behavior;
    let updated = expect_json(
        holder
            .put("/_arkret/self/invite-receive-policy")
            .json(&policy),
        StatusCode::OK,
    )
    .await?;
    let updated: InviteReceivePolicy = serde_json::from_value(updated)
        .context("updated invite-receive-policy is not an InviteReceivePolicy")?;
    ensure!(
        updated.explicit_address_behavior == policy.explicit_address_behavior,
        "Station changed explicit_address_behavior"
    );
    Ok(())
}

pub(crate) async fn prepare_explicit_invite(
    inviter: &TestActorClient,
    holder: &TestActorClient,
    label: &str,
) -> Result<PreparedInvite> {
    prepare_invite_with_evidence(
        inviter,
        holder,
        label,
        IntroductionEvidence::ExplicitAddress,
    )
    .await
}

pub(crate) async fn prepare_invite_with_evidence(
    inviter: &TestActorClient,
    holder: &TestActorClient,
    label: &str,
    evidence: IntroductionEvidence,
) -> Result<PreparedInvite> {
    let realm_id = inviter.create_realm(label).await?;
    let payload = invite_create_payload(
        &holder.actor,
        holder.service_id(),
        arkret_canonical::canonical_sha256(&evidence)?,
        Utc::now() + ChronoDuration::days(7),
    )?;
    let accepted = inviter
        .submit_event(&realm_id, "ak.invite.create", payload)
        .await?;
    let event_id = crate::harness::submitted_event_id(&accepted)?;
    let service_id = DidCoreId::new(holder.service_id().to_owned())?;
    let service_resolution = ServiceResolutionCarrier::Inline {
        inline: holder.sdk().open_service_resolution(&service_id).await?,
    };
    let request = SelfInviteDispatchRequestBody {
        schema: arkret_wire::SchemaId::INVITE_DELIVERY_REQUEST_V1.to_owned(),
        invite_event_id: event_id.clone(),
        invite_address: InviteAddress::station(
            DidCoreId::new(actor_core_id(&holder.actor)?)?,
            service_id,
            service_resolution,
        ),
        introduction_evidence: evidence,
        idempotency_key: event_id.to_string(),
    };
    Ok(PreparedInvite {
        request,
        invite_id: InviteId::from_event_id(&event_id),
    })
}

pub(crate) async fn dispatch_explicit_invite(
    inviter: &TestActorClient,
    prepared: PreparedInvite,
) -> Result<DispatchedInvite> {
    let outcome = expect_json(
        inviter
            .post("/_arkret/self/invites/dispatch")
            .json(&prepared.request),
        StatusCode::OK,
    )
    .await?;
    Ok(DispatchedInvite {
        outcome,
        invite_id: prepared.invite_id,
    })
}

pub(crate) async fn create_and_dispatch_explicit_invite(
    inviter: &TestActorClient,
    holder: &TestActorClient,
    label: &str,
) -> Result<DispatchedInvite> {
    dispatch_explicit_invite(
        inviter,
        prepare_explicit_invite(inviter, holder, label).await?,
    )
    .await
}

pub(crate) async fn account_data_row(
    holder: &TestActorClient,
    key: &str,
) -> Result<AccountDataEntry> {
    // Service-written invite cells are registered plaintext account data. The
    // holder-readable list is their canonical read surface; the single-key
    // resource route deliberately accepts only encrypted private-key patterns.
    let listed_value =
        expect_json(holder.get("/_arkret/self/account-data"), StatusCode::OK).await?;
    let listed: AccountDataList = serde_json::from_value(listed_value)
        .context("account-data list is not an AccountDataList")?;
    listed
        .account_data_entries
        .into_iter()
        .find(|entry| entry.account_data_key == key)
        .ok_or_else(|| anyhow!("account-data list omitted {key}"))
}

async fn account_data_row_on_both_devices(
    primary: &TestActorClient,
    secondary: &TestActorClient,
    key: &str,
) -> Result<AccountDataEntry> {
    let primary_row = account_data_row(primary, key).await?;
    let secondary_row = account_data_row(secondary, key).await?;
    ensure!(
        secondary_row.account_data_key == primary_row.account_data_key
            && secondary_row.revision == primary_row.revision
            && secondary_row.content == primary_row.content
            && secondary_row.updated_at == primary_row.updated_at,
        "active holder devices disagree on account-data {key}: primary={} secondary={}",
        serde_json::to_string(&primary_row)?,
        serde_json::to_string(&secondary_row)?
    );
    Ok(primary_row)
}

fn contains_retired_server_device(value: &Value) -> bool {
    match value {
        Value::String(value) => value.starts_with("server:"),
        Value::Array(values) => values.iter().any(contains_retired_server_device),
        Value::Object(values) => values.values().any(contains_retired_server_device),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

#[derive(Default)]
struct FanoutTracker {
    rows: Vec<AccountDataEntry>,
    acknowledged_ids: HashSet<String>,
}

async fn receive_verified_fanout_batch(
    holder: &TestActorClient,
    expected_service_id: &str,
    tracker: &mut FanoutTracker,
) -> Result<Vec<DeviceMessageEnvelope>> {
    let polled = expect_json(holder.get("/_arkret/self/device-messages"), StatusCode::OK).await?;
    let outcome: DeviceMessagesGetResponseBody = serde_json::from_value(polled.clone())
        .with_context(|| format!("to-device response is not closed SDK wire data: {polled}"))?;
    ensure!(
        outcome.lost != Some(true),
        "invite fanout queue lost deliveries"
    );
    let holder_core_id = actor_core_id(&holder.actor)?;
    let mut messages = Vec::new();
    let mut batch_ids = HashSet::new();
    for delivery in &outcome.deliveries {
        let RecipientDelivery::DeviceMessage {
            device_message: envelope,
        } = delivery
        else {
            bail!("unexpected non-DeviceMessage in invite fanout: {delivery:?}");
        };
        ensure!(
            matches!(&envelope.sender, DeviceMessageSender::Station { sender_id }
                if sender_id.as_str() == expected_service_id),
            "actor-private account-data fanout did not use the local Service sender"
        );
        ensure!(
            envelope.recipient_account_id.principal_id.as_str() == holder_core_id
                && envelope.recipient_account_id.station_id.as_str() == expected_service_id,
            "Service fanout recipient AccountId must identify the exact holder account"
        );
        ensure!(
            envelope.recipient_device_id.as_str() == holder.device_id,
            "Service fanout reached the wrong holder device"
        );
        ensure!(
            tracker
                .rows
                .iter()
                .any(|row| account_data_update_matches(envelope, row)),
            "fanout does not match an independently read accepted account-data row: {envelope:?}"
        );
        let envelope_value = serde_json::to_value(envelope)?;
        ensure!(
            envelope_value.get("sender_device_id").is_none(),
            "Service fanout must not synthesize sender_device_id: {envelope_value}"
        );
        ensure!(
            !contains_retired_server_device(&envelope_value),
            "Service fanout must not contain a retired server:* fake device: {envelope_value}"
        );
        let id = envelope.device_message_id.to_string();
        ensure!(
            !tracker.acknowledged_ids.contains(&id) && batch_ids.insert(id),
            "fanout repeated an already ACKed or duplicate message id: {envelope:?}"
        );
        messages.push(envelope.clone());
    }
    if messages.is_empty() {
        ensure!(
            !outcome.has_more,
            "empty fanout page omitted pending deliveries"
        );
        return Ok(messages);
    }
    let acknowledgement_token = outcome
        .acknowledgement_token
        .context("non-empty to-device response omitted acknowledgement_token")?;
    let ack_request = DeviceMessagesAcknowledgementRequestBody {
        acknowledgement_token,
    };
    let ack_raw = expect_json(
        holder
            .post("/_arkret/self/device-messages/ack")
            .json(&ack_request),
        StatusCode::OK,
    )
    .await?;
    let ack: arkret_models_collaboration::device_messages::DeviceMessagesAcknowledgementResponseBody =
        serde_json::from_value(ack_raw)?;
    ensure!(
        ack.pruned_count == messages.len() as u64,
        "to-device ACK did not prune exactly the fully verified batch"
    );
    let repeated: arkret_models_collaboration::device_messages::DeviceMessagesAcknowledgementResponseBody =
        serde_json::from_value(
            expect_json(
                holder
                    .post("/_arkret/self/device-messages/ack")
                    .json(&ack_request),
                StatusCode::OK,
            )
            .await?,
        )?;
    ensure!(
        repeated.pruned_count == 0,
        "repeated ACK was not an idempotent no-op"
    );
    eprintln!(
        "[invite-fanout] device={} verified_batch={} ack_pruned={} repeat_ack=0",
        holder.device_id,
        messages.len(),
        ack.pruned_count
    );
    tracker.acknowledged_ids.extend(batch_ids);
    Ok(messages)
}

async fn assert_service_account_data_fanout(
    holder: &TestActorClient,
    expected_service_id: &str,
    expected_row: &AccountDataEntry,
    tracker: &mut FanoutTracker,
) -> Result<()> {
    // Only independently read CAS originals authorize a notification, including
    // later worker hints that repeat an older accepted row under a new id.
    tracker.rows.push(expected_row.clone());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let messages = receive_verified_fanout_batch(holder, expected_service_id, tracker).await?;
        if messages
            .iter()
            .any(|message| account_data_update_matches(message, expected_row))
        {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "no account-data fanout for {} revision {} on {} before timeout",
            expected_row.account_data_key,
            expected_row.revision,
            holder.device_id
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn drain_known_fanout(
    holder: &TestActorClient,
    expected_service_id: &str,
    tracker: &mut FanoutTracker,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut empty_since = Instant::now();
    loop {
        let messages = receive_verified_fanout_batch(holder, expected_service_id, tracker).await?;
        if !messages.is_empty() {
            empty_since = Instant::now();
        } else if empty_since.elapsed() >= Duration::from_secs(2) {
            return Ok(());
        }
        ensure!(
            Instant::now() < deadline,
            "known fanout did not settle on {}",
            holder.device_id
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub(crate) async fn grant_invite_consent(
    holder: &TestActorClient,
    peer: &TestActorClient,
) -> Result<(ConsentView, arkret_wire::Event)> {
    grant_scoped_consent(holder, peer, ConsentScope::Invite).await
}

pub(crate) async fn read_consent_set(
    holder: &TestActorClient,
    peer: &ConsentPeer,
) -> Result<(ConsentExpectedCurrent, Vec<ConsentPermission>)> {
    use arkret_models_collaboration::call_invitation::{
        ConsentCurrentReadRequestBody, ConsentCurrentReadState,
    };
    let principal = holder.principal.as_ref().context("holder has no PCR")?;
    let account = AccountId::new(
        principal.core_id.clone(),
        DidCoreId::new(holder.service_id())?,
    );
    let request = ConsentCurrentReadRequestBody {
        holder_account_id: account.clone(),
        peer: peer.clone(),
        audience_actor_id: ActorId::service(account.station_id),
        nonce: {
            let mut bytes = [0_u8; 32];
            getrandom::fill(&mut bytes).map_err(anyhow::Error::msg)?;
            arkret_canonical::base64url_encode(bytes)
        },
    };
    let outcome = holder.sdk().consent_current_read(&request).await?;
    holder.verify_consent_current_read(&request, &outcome)?;
    let mut bad_proof = outcome.clone();
    bad_proof.proof.jws.clear();
    ensure!(
        holder
            .verify_consent_current_read(&request, &bad_proof)
            .is_err(),
        "a malformed Consent current proof supplied an editing prestate"
    );
    match outcome.current {
        ConsentCurrentReadState::NeverWritten => Ok((ConsentExpectedCurrent::NeverWritten, vec![])),
        ConsentCurrentReadState::Present {
            current_state: result,
        } => Ok((
            ConsentExpectedCurrent::Present {
                commit_id: result.revision.commit_id,
            },
            result.value.permissions,
        )),
    }
}

pub(crate) async fn submit_consent_set(
    holder: &TestActorClient,
    payload: ConsentReplacePayload,
) -> Result<(ConsentView, arkret_wire::Event)> {
    let principal = holder.principal.as_ref().context("holder has no PCR")?;
    let event = holder
        .author_event(
            principal.pcr_realm_id.as_str(),
            "ak.consent.replace",
            serde_json::to_value(&payload)?,
        )
        .await?;
    let result =
        super::consent_call_context::submit_and_read_consent(holder, &event, &payload.peer).await?;
    Ok((result, event))
}

pub(super) async fn grant_scoped_consent(
    holder: &TestActorClient,
    peer: &TestActorClient,
    scope: ConsentScope,
) -> Result<(ConsentView, arkret_wire::Event)> {
    let peer_principal = peer.principal.as_ref().context("peer has no PCR")?;
    let peer = ConsentPeer::Actor {
        actor_id: ActorId::account(AccountId::new(
            peer_principal.core_id.clone(),
            DidCoreId::new(peer.service_id())?,
        )),
    };
    let (expected_current, mut permissions) = read_consent_set(holder, &peer).await?;
    permissions.retain(|permission| permission.consent_scope != scope);
    permissions.push(ConsentPermission {
        consent_scope: scope,
        not_before: None,
        expires_at: Some(arkret_canonical::normalize_timestamp_canonical(
            Utc::now() + ChronoDuration::days(1),
        )),
        constraints: None,
        evidence_ref: None,
        reason: Some("cotest_holder_quarantine_invalidation".to_owned()),
    });
    permissions.sort_by_key(|permission| match permission.consent_scope {
        ConsentScope::Invite => 0,
        ConsentScope::VoiceCall => 1,
        ConsentScope::VideoCall => 2,
        ConsentScope::Presence => 3,
    });
    let (view, event) = submit_consent_set(
        holder,
        ConsentReplacePayload {
            peer,
            expected_current,
            permissions,
        },
    )
    .await?;
    ensure!(
        view.permission_scopes.contains(&scope),
        "replacement omitted its concrete scope"
    );
    Ok((view, event))
}
async fn revoke_invite_consent(
    holder: &TestActorClient,
    granted: ConsentView,
) -> Result<(ConsentView, arkret_wire::Event)> {
    let (expected_current, mut permissions) = read_consent_set(holder, &granted.peer).await?;
    permissions.retain(|permission| permission.consent_scope != ConsentScope::Invite);
    let (view, event) = submit_consent_set(
        holder,
        ConsentReplacePayload {
            peer: granted.peer,
            expected_current,
            permissions,
        },
    )
    .await?;
    Ok((view, event))
}

async fn grant_then_revoke_invite_consent(
    holder: &TestActorClient,
    peer: &TestActorClient,
) -> Result<ConsentView> {
    let (granted, _) = grant_invite_consent(holder, peer).await?;
    let (view, _) = revoke_invite_consent(holder, granted).await?;
    Ok(view)
}

async fn assert_notify_invite_wakes_account_subscribe(
    inviter: &TestActorClient,
    holder: &TestActorClient,
    expected_service_id: &str,
    label: &str,
    tracker: &mut FanoutTracker,
    wake_budget: Duration,
) -> Result<AccountDataEntry> {
    set_explicit_address_behavior(holder, InviteReceiveAction::Notify)
        .await
        .context("set notify receive policy")?;
    let prepared = prepare_explicit_invite(inviter, holder, label)
        .await
        .context("prepare notify invite before opening account subscribe")?;
    let baseline = expect_account_subscribe_delta(
        holder.get("/_arkret/self/account/subscribe?catchup=true"),
        StatusCode::OK,
    )
    .await
    .context("establish holder account-subscribe baseline")?;
    let cursor = baseline["cursor"]
        .as_str()
        .ok_or_else(|| anyhow!("holder account-subscribe baseline omitted cursor: {baseline}"))?
        .to_owned();
    let inviter_for_dispatch = inviter.clone();
    let dispatch = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        dispatch_explicit_invite(&inviter_for_dispatch, prepared).await
    });
    let wake_started = Instant::now();
    let invite_delta = expect_account_subscribe_delta(
        holder.get(&format!(
            "/_arkret/self/account/subscribe?catchup=true&after={cursor}"
        )),
        StatusCode::OK,
    );
    let (invite_delta, delivered) = tokio::join!(invite_delta, dispatch);
    let wake_elapsed = wake_started.elapsed();
    let delivered = delivered
        .context("invite dispatch task panicked")?
        .context("create and dispatch notify invite")?;
    let invite_delta = match invite_delta {
        Ok(delta) => delta,
        Err(error) => {
            let queued = expect_json(holder.get("/_arkret/self/device-messages"), StatusCode::OK)
                .await
                .unwrap_or(Value::Null);
            return Err(error).with_context(|| {
                format!(
                    "wait for invite-delivery account-subscribe wakeup; dispatch outcome was {}; queued device messages were {queued}",
                    delivered.outcome
                )
            });
        }
    };
    ensure!(
        wake_elapsed < wake_budget,
        "invite delivery did not wake the holder account subscribe promptly: {wake_elapsed:?}"
    );
    ensure!(
        delivered.outcome["status"] == "accepted",
        "notify dispatch was not accepted: {}",
        delivered.outcome
    );
    let delivery_row = account_data_row(holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY)
        .await
        .context("read invite delivery CAS row")?;
    // An Account frame carries its own `to_device` container, not the
    // device_messages GET outcome (which alone owes `has_more`).
    let subscribe_messages: arkret_models_collaboration::sync_frames::account_subscribe::RecipientDeliveryContainer = serde_json::from_value(
        invite_delta
            .get("to_device")
            .cloned()
            .ok_or_else(|| anyhow!("invite wake delta omitted to_device: {invite_delta}"))?,
    )
    .with_context(|| format!("invite wake delta has invalid to_device data: {invite_delta}"))?;
    ensure!(
        subscribe_messages.deliveries.iter().any(|delivery| {
            matches!(
                delivery,
                RecipientDelivery::DeviceMessage { device_message }
                    if account_data_update_matches(device_message, &delivery_row)
            )
        }),
        "account subscribe woke without the durable invite-delivery update: {invite_delta}"
    );
    ensure!(
        delivery_row.content["delivery_entries"]
            .as_array()
            .is_some_and(|entries| entries.iter().any(|entry| {
                entry["invite_id"].as_str() == Some(delivered.invite_id.as_str())
            })),
        "invite_delivery cell omitted the dispatched invite from delivery_entries: {}",
        delivery_row.content
    );
    assert_service_account_data_fanout(holder, expected_service_id, &delivery_row, tracker).await?;
    Ok(delivery_row)
}

/// Prove the user-visible notify path with one registered holder device. This
/// scenario deliberately needs no secondary-device pairing handoff bundle.
pub async fn invite_notification_wakeup_live_run() -> Result<()> {
    let group = TestServerGroup::single("invite-notification-wakeup-live").await?;
    let server = group.server(0);
    let inviter = server
        .standard_client(
            &actor_did_for_service_did(server.service_did(), "alice-invite-notification-wakeup")?,
            "ak:device:01904100-0000-7000-8000-0000000000c1",
        )
        .await
        .context("bootstrap inviter client")?;
    let holder_did =
        actor_did_for_service_did(server.service_did(), "bob-invite-notification-wakeup")?;
    let holder = server
        .standard_register_client(
            &holder_did,
            "bob-invite-notification-wakeup",
            "ak:device:01904100-0000-7000-8000-0000000000d1",
        )
        .await
        .context("bootstrap holder client")?;
    let mut tracker = FanoutTracker::default();
    assert_notify_invite_wakes_account_subscribe(
        &inviter,
        &holder,
        server.service_id().as_str(),
        "Invite Notification Wakeup",
        &mut tracker,
        Duration::from_secs(3),
    )
    .await?;
    Ok(())
}

/// Check the removed self routes and the signed replacement invite delivery across real Stations.
pub async fn cross_station_invite_notification_uses_account_data() -> Result<()> {
    use crate::scenarios::agent_runtime_live::coauth_session_evidence::actual_agent_deployment;

    let mut source = actual_agent_deployment("canonical-invite-source").await?;
    let mut holder = actual_agent_deployment("canonical-invite-holder").await?;
    source.station.restart_with_federation_mesh(&[holder.station.base_url().to_string()]).await?;
    holder.station.restart_with_federation_mesh(&[source.station.base_url().to_string()]).await?;
    let client = &holder.controller;
    for path in [
        "/_arkret/self/consent/results/replace",
        "/_arkret/self/account/profile",
        "/_arkret/self/authz/check",
    ] {
        let result = client.post(path).json(&json!({})).send().await?;
        ensure!(result.status() == StatusCode::NOT_FOUND, "retired POST {path}: {}", result.status());
    }
    for path in [
        "/_arkret/self/consent/result",
        "/_arkret/self/account/describe",
        "/_arkret/self/authz/invites",
    ] {
        let result = client.get(path).send().await?;
        ensure!(result.status() == StatusCode::NOT_FOUND, "retired GET {path}: {}", result.status());
    }
    let mut tracker = FanoutTracker::default();
    assert_notify_invite_wakes_account_subscribe(
        &source.controller, client, holder.station.service_id().as_str(),
        "Cross-Station Invite Notification", &mut tracker, Duration::from_secs(10),
    ).await?;
    println!("cross-Station invitation used holder-private Account Data and woke the authenticated subscriber");
    Ok(())
}

/// Execute all three Station CAS materializer fanout branches against
/// a live Coland process.
pub async fn invite_service_fanout_live_run() -> Result<()> {
    let group = TestServerGroup::single("invite-service-fanout-live").await?;
    let server = group.server(0);
    let inviter = server
        .standard_client(
            &actor_did_for_service_did(server.service_did(), "alice-invite-service-fanout")?,
            "ak:device:01904100-0000-7000-8000-0000000000a1",
        )
        .await
        .context("bootstrap inviter client")?;
    let holder_did = actor_did_for_service_did(server.service_did(), "bob-invite-service-fanout")?;
    let holder = server
        .standard_register_client(
            &holder_did,
            "bob-invite-service-fanout",
            "ak:device:01904100-0000-7000-8000-0000000000b1",
        )
        .await
        .context("bootstrap holder client")?;
    let holder_secondary = server
        .standard_client(
            &holder_did,
            "ak:device:01904100-0000-7000-8000-0000000000b2",
        )
        .await
        .context("bootstrap secondary active holder device")?;

    let mut primary_tracker = FanoutTracker::default();
    let mut secondary_tracker = FanoutTracker::default();
    let delivery_row = assert_notify_invite_wakes_account_subscribe(
        &inviter,
        &holder,
        server.service_id().as_str(),
        "Invite Service Fanout Notify",
        &mut primary_tracker,
        Duration::from_secs(3),
    )
    .await?;
    let secondary_delivery_row =
        account_data_row(&holder_secondary, AccountDataKey::ACCOUNT_INVITE_DELIVERY)
            .await
            .context("read invite delivery CAS row on secondary active device")?;
    ensure!(
        secondary_delivery_row.revision == delivery_row.revision
            && secondary_delivery_row.content == delivery_row.content
            && secondary_delivery_row.updated_at == delivery_row.updated_at,
        "secondary holder device disagrees on invite delivery CAS row"
    );
    assert_service_account_data_fanout(
        &holder_secondary,
        server.service_id().as_str(),
        &secondary_delivery_row,
        &mut secondary_tracker,
    )
    .await?;

    set_explicit_address_behavior(&holder, InviteReceiveAction::Quarantine)
        .await
        .context("set quarantine receive policy")?;
    let quarantined =
        create_and_dispatch_explicit_invite(&inviter, &holder, "Invite Service Fanout Quarantine")
            .await
            .context("create and dispatch quarantined invite")?;
    ensure!(
        quarantined.outcome["status"] == "deferred"
            && quarantined.outcome.get("disclosed_outcome").is_none(),
        "quarantine must be an opaque deferred outcome: {}",
        quarantined.outcome
    );
    let quarantine_row = account_data_row_on_both_devices(
        &holder,
        &holder_secondary,
        AccountDataKey::ACCOUNT_HOLDER_QUARANTINE,
    )
    .await?;
    ensure!(
        quarantine_row.content["schema"] == "ak.schema.holder_quarantine.v1"
            && quarantine_row.content["quarantine_entries"]
                .as_array()
                .is_some_and(|entries| !entries.is_empty()),
        "holder_quarantine cell is not the closed non-empty v1 shape: {}",
        quarantine_row.content
    );
    let source_actor = ActorId::account(AccountId::new(
        inviter
            .principal
            .as_ref()
            .context("inviter has no PCR")?
            .core_id
            .clone(),
        DidCoreId::new(inviter.service_id())?,
    ));
    let entry = quarantine_row.content["quarantine_entries"]
        .as_array()
        .and_then(|entries| entries.first())
        .context("quarantine omitted its authenticated source")?;
    ensure!(
        entry["source_peer_actor_id"] == serde_json::to_value(&source_actor)?,
        "quarantine did not retain the complete authenticated source Actor"
    );
    assert_service_account_data_fanout(
        &holder,
        server.service_id().as_str(),
        &quarantine_row,
        &mut primary_tracker,
    )
    .await?;
    assert_service_account_data_fanout(
        &holder_secondary,
        server.service_id().as_str(),
        &quarantine_row,
        &mut secondary_tracker,
    )
    .await?;

    let revoked = grant_then_revoke_invite_consent(&holder, &inviter).await?;
    ensure!(
        revoked.permission_scopes.is_empty(),
        "consent revoke did not produce revoked current state: {revoked:?}"
    );
    let invalidated_row = account_data_row_on_both_devices(
        &holder,
        &holder_secondary,
        AccountDataKey::ACCOUNT_HOLDER_QUARANTINE,
    )
    .await?;
    ensure!(
        invalidated_row.revision == quarantine_row.revision + 1,
        "consent revoke did not CAS-advance holder_quarantine revision"
    );
    ensure!(
        invalidated_row.content["quarantine_entries"]
            .as_array()
            .is_some_and(Vec::is_empty)
            && invalidated_row.content["last_invalidation"]["reason"] == "consent_revoke"
            && invalidated_row.content["last_invalidation"]["peer_actor_id"]
                == serde_json::to_value(&source_actor)?
            && invalidated_row.content["last_invalidation"]["removed_entry_count"] == json!(1),
        "consent revoke did not persist the closed quarantine invalidation: {}",
        invalidated_row.content
    );
    assert_service_account_data_fanout(
        &holder,
        server.service_id().as_str(),
        &invalidated_row,
        &mut primary_tracker,
    )
    .await?;
    assert_service_account_data_fanout(
        &holder_secondary,
        server.service_id().as_str(),
        &invalidated_row,
        &mut secondary_tracker,
    )
    .await?;

    for (active_holder, tracker) in [
        (&holder, &mut primary_tracker),
        (&holder_secondary, &mut secondary_tracker),
    ] {
        drain_known_fanout(active_holder, server.service_id().as_str(), tracker).await?;
        let drained = expect_json(
            active_holder.get("/_arkret/self/device-messages"),
            StatusCode::OK,
        )
        .await?;
        let drained: DeviceMessagesGetResponseBody = serde_json::from_value(drained)?;
        ensure!(
            drained.lost != Some(true) && !drained.has_more,
            "final fanout poll lost or omitted deliveries"
        );
        if !drained.deliveries.is_empty() {
            bail!(
                "acked actor-private fanout queue did not drain for {}: {drained:?}",
                active_holder.device_id
            );
        }
    }
    Ok(())
}

/// One live holder current chain with an actual invite admission consumer.
pub async fn consent_current_and_invite_gate_live_run() -> Result<()> {
    use arkret_models_collaboration::consent_operations::ConsentList;
    let group = TestServerGroup::single("consent-current-invite-gate").await?;
    let server = group.server(0);
    let inviter = server
        .standard_client(
            &actor_did_for_service_did(server.service_did(), "consent-inviter")?,
            "ak:device:01904100-0000-7000-8000-0000000000e1",
        )
        .await?;
    let holder = server
        .standard_register_client(
            &actor_did_for_service_did(server.service_did(), "consent-holder")?,
            "consent-holder",
            "ak:device:01904100-0000-7000-8000-0000000000e2",
        )
        .await?;
    let current = expect_json(
        holder.get("/_arkret/self/invite-receive-policy"),
        StatusCode::OK,
    )
    .await?;
    let mut policy: InviteReceivePolicy = serde_json::from_value(current)?;
    policy.consent_profile = arkret_wire::ConsentProfile::RequireExplicitConsent;
    expect_json(
        holder
            .put("/_arkret/self/invite-receive-policy")
            .json(&policy),
        StatusCode::OK,
    )
    .await?;
    let (granted, grant_event) = grant_invite_consent(&holder, &inviter).await?;
    let retry_body = EventAdmissionSubmission::new(grant_event.clone());
    let duplicate: Value = expect_json(
        holder.post("/_arkret/self/events").json(&retry_body),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        duplicate["status"] == "duplicate"
            && duplicate["commit"]["commit_id"] == granted.revision.commit_id.as_str(),
        "HTTP grant replay changed its original committed result"
    );
    expect_json(
        inviter.post("/_arkret/self/events").json(&retry_body),
        StatusCode::FORBIDDEN,
    )
    .await?;
    let listed: ConsentList = serde_json::from_value(
        expect_json(holder.get("/_arkret/self/consent/results"), StatusCode::OK).await?,
    )?;
    ensure!(
        listed.consents == vec![granted.clone()],
        "list does not contain exact committed Consent"
    );
    let signed = super::consent_call_context::read_peer_current(&holder, &granted.peer).await?;
    ensure!(
        signed.expected_current()
            == ConsentExpectedCurrent::Present {
                commit_id: granted.revision.commit_id.clone()
            },
        "signed exact-peer Consent read differs from the accepted revision"
    );
    let peer_list: ConsentList = serde_json::from_value(
        expect_json(inviter.get("/_arkret/self/consent/results"), StatusCode::OK).await?,
    )?;
    ensure!(
        peer_list.consents.is_empty(),
        "peer sees holder private Consent"
    );
    let evidence = IntroductionEvidence::ConsentGrant {
        consent_grant_ref: grant_event.event_id.clone(),
    };
    let prepared =
        prepare_invite_with_evidence(&inviter, &holder, "Consent active invite", evidence.clone())
            .await?;
    dispatch_explicit_invite(&inviter, prepared).await?;
    let notified = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    let (stale_expected_current, stale_permissions) =
        read_consent_set(&holder, &granted.peer).await?;
    ensure!(
        stale_expected_current
            == ConsentExpectedCurrent::Present {
                commit_id: granted.revision.commit_id.clone(),
            }
            && stale_permissions
                .iter()
                .any(|permission| permission.consent_scope == ConsentScope::Invite),
        "the stale candidate must freeze the actual still-granted full set and Commit ID"
    );
    let stale_event = holder
        .author_event(
            holder
                .principal
                .as_ref()
                .context("holder PCR")?
                .pcr_realm_id
                .as_str(),
            "ak.consent.replace",
            serde_json::to_value(ConsentReplacePayload {
                peer: granted.peer.clone(),
                expected_current: stale_expected_current,
                permissions: stale_permissions,
            })?,
        )
        .await?;
    let preflight_before_revoke = prepare_invite_with_evidence(
        &inviter,
        &holder,
        "Consent prepared before revoke",
        evidence.clone(),
    )
    .await?;
    let (revoked, revoke_event) = revoke_invite_consent(&holder, granted.clone()).await?;
    ensure!(
        revoked.permission_scopes.is_empty(),
        "revoke did not close current"
    );
    ensure!(
        revoked.revision.commit_id != granted.revision.commit_id
            && stale_event.event_id != revoke_event.event_id
            && stale_event.payload.get("permissions") != revoke_event.payload.get("permissions"),
        "a stale full-set candidate must differ from the accepted revoke independently of timestamps"
    );
    let stale = expect_json(
        holder
            .post("/_arkret/self/events")
            .json(&EventAdmissionSubmission::new(stale_event)),
        StatusCode::CONFLICT,
    )
    .await?;
    ensure!(
        stale["type"] == "https://arkret.org/problems/failed_precondition",
        "stale Consent did not keep its registered CAS error"
    );
    let signed = super::consent_call_context::read_peer_current(&holder, &granted.peer).await?;
    ensure!(
        signed.expected_current()
            == ConsentExpectedCurrent::Present {
                commit_id: revoked.revision.commit_id.clone()
            },
        "signed exact-peer Consent read differs from the accepted revision"
    );
    let old_result: Value = expect_json(
        holder.post("/_arkret/self/events").json(&retry_body),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        old_result["commit"] == duplicate["commit"],
        "exact old grant replay lost the original result"
    );
    let current: ConsentList = serde_json::from_value(
        expect_json(holder.get("/_arkret/self/consent/results"), StatusCode::OK).await?,
    )?;
    ensure!(
        current.consents == vec![revoked],
        "old grant replay reactivated current Consent"
    );
    let dropped = dispatch_explicit_invite(&inviter, preflight_before_revoke).await?;
    ensure!(
        dropped.outcome["status"] == "deferred"
            && dropped.outcome.get("disclosed_outcome").is_none(),
        "revoked Consent delivery leaked a decision"
    );
    let unchanged = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        unchanged.revision == notified.revision && unchanged.content == notified.content,
        "revoked Consent changed holder invite delivery"
    );
    generic_consent_opaque_timings(
        server,
        &inviter,
        &holder,
        IntroductionEvidence::ConsentGrant {
            consent_grant_ref: grant_event.event_id.clone(),
        },
    )
    .await?;
    // An explicit full set remains one signed replacement and one revision.
    let (expected_current, _) = read_consent_set(&holder, &granted.peer).await?;
    let permissions = ConsentScope::ALL
        .iter()
        .map(|scope| ConsentPermission {
            consent_scope: *scope,
            not_before: None,
            expires_at: None,
            constraints: Some(vec![]),
            evidence_ref: None,
            reason: Some("explicit four scopes".into()),
        })
        .collect::<Vec<_>>();
    let (all, all_event) = submit_consent_set(
        &holder,
        ConsentReplacePayload {
            peer: granted.peer.clone(),
            expected_current,
            permissions: permissions.clone(),
        },
    )
    .await?;
    ensure!(all.permission_scopes == ConsentScope::ALL);
    let (expected_current, reloaded) = read_consent_set(&holder, &granted.peer).await?;
    ensure!(
        reloaded == permissions,
        "complete read lost optional permission details"
    );
    let prepared = prepare_invite_with_evidence(
        &inviter,
        &holder,
        "explicit full-set Invite permission",
        IntroductionEvidence::ConsentGrant {
            consent_grant_ref: all_event.event_id,
        },
    )
    .await?;
    dispatch_explicit_invite(&inviter, prepared).await?;
    let delivered = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        delivered.revision > unchanged.revision,
        "the explicit full set did not authorize Invite delivery"
    );
    let (empty, _) = submit_consent_set(
        &holder,
        ConsentReplacePayload {
            peer: granted.peer.clone(),
            expected_current,
            permissions: vec![],
        },
    )
    .await?;
    let (empty_current, remaining) = read_consent_set(&holder, &granted.peer).await?;
    ensure!(
        remaining.is_empty()
            && empty_current
                == ConsentExpectedCurrent::Present {
                    commit_id: empty.revision.commit_id
                },
        "clearing the full set must retain an accepted present revision"
    );
    let unchanged = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    // Another permission in the same exact-peer set cannot authorize invite.
    let (voice, voice_event) =
        grant_scoped_consent(&holder, &inviter, ConsentScope::VoiceCall).await?;
    let prepared = prepare_invite_with_evidence(
        &inviter,
        &holder,
        "voice cannot authorize invite",
        IntroductionEvidence::ConsentGrant {
            consent_grant_ref: voice_event.event_id,
        },
    )
    .await?;
    dispatch_explicit_invite(&inviter, prepared).await?;
    let after = account_data_row(&holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        after.revision == unchanged.revision && after.content == unchanged.content,
        "voice scope authorized an Invite"
    );
    let (invite, _) = grant_invite_consent(&holder, &inviter).await?;
    ensure!(invite.permission_scopes == vec![ConsentScope::Invite, ConsentScope::VoiceCall]);
    let (without_invite, _) = revoke_invite_consent(&holder, invite).await?;
    ensure!(
        without_invite.permission_scopes == voice.permission_scopes,
        "removing invite changed the other permission"
    );
    verify_full_set_concurrent_replacement(&holder, without_invite.peer).await?;
    println!(
        "[0179-live] exact_replace_replay=1 stale_cas_rejected=1 present_empty=1 concrete_scope_gate=1 unrelated_permission_preserved=1 opaque_deferred=1"
    );
    Ok(())
}

async fn verify_full_set_concurrent_replacement(
    holder: &TestActorClient,
    peer: ConsentPeer,
) -> Result<()> {
    use crate::harness::CanonicalJsonBody;
    let (expected_current, _) = read_consent_set(holder, &peer).await?;
    let permissions: Vec<ConsentPermission> = serde_json::from_value(json!([
        {"consent_scope":"voice_call", "expires_at":"2026-01-01T00:00:00.000Z", "constraints":[]},
        {"consent_scope":"presence", "not_before":"2099-01-01T00:00:00.000Z",
         "constraints":[{"unregistered":{"retain":true}}], "evidence_ref":"", "reason":""}
    ]))?;
    submit_consent_set(
        holder,
        ConsentReplacePayload {
            peer: peer.clone(),
            expected_current,
            permissions: permissions.clone(),
        },
    )
    .await?;
    let (expected_current, complete) = read_consent_set(holder, &peer).await?;
    ensure!(
        complete == permissions,
        "editing read dropped expired/future entries, unknown constraints or optional presence"
    );
    let retained = vec![complete[1].clone()];
    let (removed, _) = submit_consent_set(
        holder,
        ConsentReplacePayload {
            peer: peer.clone(),
            expected_current,
            permissions: retained.clone(),
        },
    )
    .await?;
    let (expected_current, full) = read_consent_set(holder, &peer).await?;
    ensure!(
        full == retained && removed.permission_scopes == vec![ConsentScope::Presence],
        "removing voice changed the complete presence entry"
    );

    let pcr = holder
        .principal
        .as_ref()
        .context("holder PCR")?
        .pcr_realm_id
        .as_str();
    let mut contenders = Vec::new();
    for reason in ["left", "right"] {
        let mut permissions = full.clone();
        permissions[0].reason = Some(reason.to_owned());
        let event = holder
            .author_event(
                pcr,
                "ak.consent.replace",
                serde_json::to_value(ConsentReplacePayload {
                    peer: peer.clone(),
                    expected_current: expected_current.clone(),
                    permissions,
                })?,
            )
            .await?;
        contenders.push(EventAdmissionSubmission::new(event));
    }
    let (left, right) = tokio::join!(
        holder
            .post("/_arkret/self/events")
            .canonical_json(&contenders[0])?
            .send(),
        holder
            .post("/_arkret/self/events")
            .canonical_json(&contenders[1])?
            .send(),
    );
    let mut winner = None;
    for (index, response) in [left?, right?].into_iter().enumerate() {
        let status = response.status();
        let body: Value = response.json().await?;
        if status == StatusCode::OK {
            ensure!(
                winner.is_none(),
                "two writers accepted the same prior revision"
            );
            winner = Some((
                index,
                serde_json::from_value::<arkret_wire::RealmCommit>(body["commit"].clone())?,
            ));
        } else {
            ensure!(
                status == StatusCode::CONFLICT
                    && body["type"] == "https://arkret.org/problems/failed_precondition",
                "stale concurrent write did not fail at CAS: {status} {body}"
            );
        }
    }
    let (winner_index, winner_commit) =
        winner.context("neither concurrent replacement committed")?;
    let signed_permissions: ConsentReplacePayload = serde_json::from_value(Value::Object(
        contenders[winner_index]
            .event
            .payload
            .clone()
            .into_iter()
            .collect(),
    ))?;
    let (expected_current, winner_permissions) = read_consent_set(holder, &peer).await?;
    ensure!(
        expected_current
            == ConsentExpectedCurrent::Present {
                commit_id: winner_commit.commit_id.clone()
            }
            && winner_permissions == signed_permissions.permissions,
        "current did not retain exactly the winning signed set"
    );
    let (empty, _) = submit_consent_set(
        holder,
        ConsentReplacePayload {
            peer: peer.clone(),
            expected_current,
            permissions: vec![],
        },
    )
    .await?;
    let replay: Value = expect_json(
        holder
            .post("/_arkret/self/events")
            .json(&contenders[winner_index]),
        StatusCode::OK,
    )
    .await?;
    let (current, permissions) = read_consent_set(holder, &peer).await?;
    ensure!(
        replay["commit"] == serde_json::to_value(winner_commit)?
            && permissions.is_empty()
            && current
                == ConsentExpectedCurrent::Present {
                    commit_id: empty.revision.commit_id
                },
        "old accepted replay reexecuted CAS or turned present empty into never_written"
    );
    println!(
        "[0179-set] complete_optional_preservation=1 concurrent_cas_one_winner=1 old_replay_keeps_present_empty=1"
    );
    Ok(())
}

async fn generic_consent_opaque_timings(
    server: &crate::harness::ArkretServer,
    revoked: &TestActorClient,
    holder: &TestActorClient,
    evidence: IntroductionEvidence,
) -> Result<()> {
    use arkret_models_collaboration::governance::invite_addressing::InviteDeliveryResponseBody;

    let never = server
        .standard_client(
            &actor_did_for_service_did(server.service_did(), "consent-never-matching")?,
            "ak:device:01904100-0000-7000-8000-0000000000e3",
        )
        .await?;
    let mut requests = [
        prepare_invite_with_evidence(
            revoked,
            holder,
            "opaque revoked actual Invite",
            evidence.clone(),
        )
        .await?
        .request,
        prepare_invite_with_evidence(
            &never,
            holder,
            "opaque never-matching actual Invite",
            evidence,
        )
        .await?
        .request,
    ];
    let before = account_data_row(holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    let mut samples = [Vec::new(), Vec::new()];
    for sample in 0..26 {
        for class in [sample % 2, 1 - sample % 2] {
            requests[class].idempotency_key = format!("consent-opaque-{class}-{sample}");
            let client = if class == 0 { revoked } else { &never };
            // Compare complete HTTP exchanges, excluding client DPoP/DTO
            // work and the harness's validation and evidence writes.
            let request = client
                .post("/_arkret/self/invites/dispatch")
                .json(&requests[class]);
            let response = crate::harness::expect_response(request, StatusCode::OK).await?;
            let elapsed = response.http_elapsed().as_secs_f64();
            let response: InviteDeliveryResponseBody = serde_json::from_value(response.json()?)?;
            ensure!(response.status==arkret_models_collaboration::governance::invite_addressing::InviteDeliveryOutcomeStatus::Deferred && response.disclosed_outcome.is_none() && response.retry_after_ms.is_none(),"generic Invite disclosed Consent history");
            if sample >= 2 {
                samples[class].push(elapsed);
            }
        }
    }
    let mut distance = 0f64;
    for value in samples.iter().flatten() {
        let left = samples[0].iter().filter(|x| *x <= value).count() as f64 / 24.0;
        let right = samples[1].iter().filter(|x| *x <= value).count() as f64 / 24.0;
        distance = distance.max((left - right).abs());
    }
    ensure!(
        distance <= 1.63f64 * (2.0f64 / 24.0f64).sqrt(),
        "generic Invite Consent-history timing separated: KS={distance}; revoked_seconds={:?}; never_matching_seconds={:?}",
        samples[0],
        samples[1],
    );
    let after = account_data_row(holder, AccountDataKey::ACCOUNT_INVITE_DELIVERY).await?;
    ensure!(
        before.revision == after.revision && before.content == after.content,
        "opaque denied samples changed Invite delivery"
    );
    println!(
        "[2141-live] actual_generic_invite_revoked_never_opaque=1 timing_samples_per_class=24 alpha=0.01 zero_delivery_writes=1"
    );
    Ok(())
}
