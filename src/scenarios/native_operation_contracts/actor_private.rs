//! Revoke an installed route and replay its exact private outcome.
use arkret_wire::{ActorPrivateEventSubmitRequestBody, ActorPrivateEventSubmitResponseBody};

use super::*;
use crate::harness::{ArkretServer, TestActorClient, expect_json, expect_response};

async fn durable(database: &str, event: &arkret_wire::Event) -> Result<Value> {
    let database = database.to_owned();
    let id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || ->Result<Value> {
        let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=db.query_one("SELECT to_jsonb(e),to_jsonb(r),(SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1),(SELECT count(*) FROM stream_commits WHERE commit_json->>'event_id'=$1) FROM actor_private_events e JOIN device_push_routes r ON r.accepted_event_id=e.event_id WHERE e.event_id=$1",&[&id])?;
        Ok(json!({"event_original":row.get::<_,Value>(0),"route":row.get::<_,Value>(1),"shared_events":row.get::<_,i64>(2),"stream_commits":row.get::<_,i64>(3)}))
    }).await?
}

pub(super) async fn exercise(
    station: &mut ArkretServer,
    client: &TestActorClient,
    account: &arkret_wire::AccountId,
) -> Result<Value> {
    let principal = client
        .principal
        .as_ref()
        .context("actual admitted device custody")?;
    use crate::scenarios::_helpers::floria_bootstrap::{NativeFloria, NativePushProvider};
    let gateway = NativeFloria::spawn_required(station, NativePushProvider::spawn().await?).await?;
    station
        .restart_with_native_push_gateway(
            &gateway.identity.resolution,
            &gateway.identity.verification_method,
        )
        .await?;
    let intent = arkret_push::PushRegisterDeviceIntent {
        request_id: arkret_wire::RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))?,
        device_id: principal.device_id.clone(),
        push_gateway_url: format!("{}/_arkret/edge/push/notify", gateway.server.base_url),
        push_key: arkret_push::PushKey::new(format!(
            "native-private-{}",
            uuid::Uuid::new_v4().simple()
        ))
        .map_err(anyhow::Error::msg)?,
        platform: None,
        app_id: Some("org.arkret.native-push".into()),
        display_name: None,
        visible_notification_opt_in: Some(false),
    };
    let registration = client
        .signed_push_registration(intent, &gateway.identity.service_id, 0)
        .await?;
    let registered = client.sdk().push_register_device(&registration).await?;
    let route = registration
        .event
        .payload
        .get("push_route")
        .and_then(Value::as_str)
        .context("signed active route")?;
    let intent = arkret_push::PushUnregisterDeviceIntent {
        registration_id: registered.registration_id.clone(),
    };
    let revoke = client.signed_push_revocation(intent, route, 1).await?;
    let event = revoke.event.clone();
    ensure!(event.actor_id == arkret_wire::ActorId::account(account.clone()));
    let request = ActorPrivateEventSubmitRequestBody {
        event: event.clone(),
    };
    request.validate()?;
    let send = || {
        client
            .post("/_arkret/self/actor-private-events")
            .json(&request)
    };
    // The generic private endpoint may replay a retained outcome. Only the
    // signed unregistration operation can create the original tombstone.
    expect_response(send(), reqwest::StatusCode::CONFLICT).await?;
    let revoked = expect_response(
        client
            .post("/_arkret/edge/push/device-registrations/unregister")
            .json(&revoke),
        reqwest::StatusCode::NO_CONTENT,
    )
    .await?;
    ensure!(revoked.body.is_empty());
    let response: ActorPrivateEventSubmitResponseBody =
        serde_json::from_value(expect_json(send(), reqwest::StatusCode::OK).await?)?;
    response.validate_for_request(&request)?;
    ensure!(
        matches!(
            &response,
            ActorPrivateEventSubmitResponseBody::DevicePushRoute { revision: 2, .. }
        ),
        "first native tombstone did not advance its actual CAS high-water"
    );
    let database = station
        .configured_database_url()
        .context("native private storage")?;
    let original = durable(database, &event).await?;
    let replay: ActorPrivateEventSubmitResponseBody =
        serde_json::from_value(expect_json(send(), reqwest::StatusCode::OK).await?)?;
    let after = durable(database, &event).await?;
    ensure!(
        replay == response && after == original,
        "private Event retry rewrote its accepted original or incremented revision"
    );
    ensure!(
        original["event_original"]["envelope"] == json!(event)
            && original["event_original"]["outcome"] == json!(response)
            && original["route"]["route_value"] == json!(event.payload)
            && original["route"]["revoked"] == true
            && original["route"]["revision"] == 2
            && original["shared_events"] == 0
            && original["stream_commits"] == 0,
        "private tombstone is absent, changed, or leaked into shared history"
    );
    let authorization = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        client,
        &principal.founding_authorize_event_id,
    )
    .await?;
    Ok(
        json!({"registration":registration,"registered":registered,"unregistration":revoke,"request":request,"response":response,"replay":replay,"original":original,"after":after,"device_authorization":authorization}),
    )
}

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    let request: ActorPrivateEventSubmitRequestBody =
        serde_json::from_value(evidence["request"].clone())?;
    let response: ActorPrivateEventSubmitResponseBody =
        serde_json::from_value(evidence["response"].clone())?;
    response.validate_for_request(&request)?;
    let authorization: arkret_wire::CommittedEventFullView =
        serde_json::from_value(evidence["device_authorization"].clone())?;
    verify_native_pcr_commits(observations, std::slice::from_ref(&authorization))?;
    let device: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
        serde_json::from_value(json!(authorization.event.payload))?;
    let proof = request
        .event
        .producer_proof
        .as_ref()
        .context("actual private Event proof")?;
    request
        .event
        .verify_producer_proof_self_consistency(arkret_canonical::DigestSuite::Sha256)?;
    let key = arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
        value: device
            .device_public_key_did
            .as_str()
            .strip_prefix("did:key:")
            .context("accepted device public key")?
            .to_owned(),
    };
    let event_digest = arkret_wire::Hash::new(
        request
            .event
            .event_digest_with_digest_suite(arkret_canonical::DigestSuite::Sha256)?,
    )?;
    arkret_signatures::verify_ed25519_event_binding(
        proof,
        &event_digest,
        &request.event.actor_id,
        &key,
    )?;
    ensure!(
        request.event.actor_id == authorization.event.actor_id
            && request.event.require_realm_id()? == authorization.event.require_realm_id()?
            && proof
                .verification_method
                .as_str()
                .ends_with(&format!("#{}", device.device_id)),
        "private Event has another accepted Account or device signer"
    );
    Ok(())
}
