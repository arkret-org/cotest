//! Station-owned authenticated push registration against a Gateway URL the
//! Station has not onboarded.
//!
//! push-notifications.md §3.3: a bare `push_gateway_url` never establishes
//! trust. The Station resolves it only to a pre-onboarded canonical Gateway
//! origin and service DID and fails closed otherwise, so registering with an
//! arbitrary origin must be rejected with the operation's registered
//! `push_gateway_unreachable` and must install nothing. Because nothing was
//! installed, §3.2 unregistration of the same device is the idempotent 204.
//!
//! The onboarded-Gateway success path needs a live Gateway that publishes its
//! verifiable service resolution and role-scoped Describe; it belongs to the
//! joint `ak.vector.push.registration_handoff_lifecycle.v1` run, not to this
//! single-Station payload walk.

use anyhow::{Context, Result, ensure};
use arkret_push::{PushKey, PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
use reqwest::StatusCode;

use crate::harness::{TestActorClient, expect_api_error, expect_response};

const NOT_ONBOARDED_GATEWAY_URL: &str = "https://push.example";
const APP_ID: &str = "inkson";

pub async fn run(client: &TestActorClient) -> Result<()> {
    let request_id = arkret_wire::RequestId::new(format!("ak:request:{}", uuid::Uuid::now_v7()))?;
    // Retrying must not turn a refused registration into a half-installed one.
    for attempt in ["first", "retry"] {
        register_with_not_onboarded_gateway(client, &request_id)
            .await
            .with_context(|| format!("{attempt} registration with a non-onboarded Gateway"))?;
    }
    unregister_is_idempotent_without_installation(client).await
}

async fn register_with_not_onboarded_gateway(
    client: &TestActorClient,
    request_id: &arkret_wire::RequestId,
) -> Result<()> {
    let signed = client
        .signed_push_registration(
            PushRegisterDeviceIntent {
                request_id: request_id.clone(),
                push_gateway_url: NOT_ONBOARDED_GATEWAY_URL.to_owned(),
                push_key: PushKey::new("opaque").map_err(anyhow::Error::msg)?,
                platform: Some("desktop".to_owned()),
                app_id: Some(APP_ID.to_owned()),
                visible_notification_opt_in: Some(false),
            },
            &arkret_wire::DidCoreId::new("ak:did_core:web:push.example")?,
            0,
        )
        .await?;
    for (field, value) in [
        ("device_id", client.device_id.as_str()),
        ("display_name", "legacy name"),
    ] {
        let mut legacy = serde_json::to_value(&signed)?;
        legacy[field] = serde_json::json!(value);
        expect_api_error(
            client
                .post("/_arkret/edge/push/device-registrations/register")
                .json(&legacy),
            StatusCode::UNPROCESSABLE_ENTITY,
            "schema_violation",
        )
        .await?;
    }
    let problem = expect_api_error(
        client
            .post("/_arkret/edge/push/device-registrations/register")
            .json(&signed),
        StatusCode::SERVICE_UNAVAILABLE,
        "push_gateway_unreachable",
    )
    .await?;
    let rendered = serde_json::to_string(&problem)?;
    ensure!(
        !rendered.contains("opaque"),
        "a refused registration must not echo the provider route: {rendered}"
    );
    Ok(())
}

async fn unregister_is_idempotent_without_installation(client: &TestActorClient) -> Result<()> {
    let response = expect_response(
        client
            .post("/_arkret/edge/push/device-registrations/unregister")
            .json(
                &client
                    .signed_push_revocation(
                        PushUnregisterDeviceIntent {
                            push_registration_handle: arkret_push::PushRegistrationId::new(
                                "registration-never-installed",
                            )
                            .map_err(anyhow::Error::msg)?,
                        },
                        &format!("gateway:{}", "0".repeat(64)),
                        0,
                    )
                    .await?,
            ),
        StatusCode::NO_CONTENT,
    )
    .await?;
    ensure!(
        response.body.is_empty(),
        "unregister-device 204 must carry no entity body"
    );
    Ok(())
}
