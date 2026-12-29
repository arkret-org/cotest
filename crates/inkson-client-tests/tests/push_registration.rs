//! Bind the Inkson and Chime requests to the normative vectors and actual Station commits.
use anyhow::{Context, Result, bail, ensure};
use arkret_canonical::canonical_sha256;
use arkret_wire::ServiceOperationId::{
    EdgePushDeviceRegistrationCommandRegisterV1 as Register,
    EdgePushDeviceRegistrationCommandUnregisterV1 as Unregister,
};
use chime::{ArkretPushClient, PushRegistrationError};
use cotest::harness::deployment::actual_agent_deployment;
use cotest::harness::{
    ArkretServer, ClientSession, TestActorClient, expect_api_error, next_typed_id,
};
use cotest::scenarios::_helpers::floria_bootstrap::{NativeFloria, NativePushProvider};
use inkson::push::registration::{RegisterContext, build_register_request};
use inkson::push::{build_unregister_request, registration_state_from_response};
use serde_json::{Value, json};

fn vector(operation: &str) -> Result<Value> {
    let fixture =
        cotest::conformance::load_artifact_json("fixtures/push-notify-outcome-fixture.json")?;
    fixture["registration_intents"]
        .as_array()
        .context("registration vectors")?
        .iter()
        .find(|v| v["operation"] == operation)
        .cloned()
        .context("operation vector")
}

#[test]
fn chime_preserves_optional_intent_fields() -> Result<()> {
    let v = vector(Register.as_str())?;
    let body = &v["body"];
    let device = "ak:device:01904100-0000-7000-8000-000000000004";
    let mut request = chime::build_register_device_request(
        &chime::PushDeviceConfig {
            account_id: None,
            device_id: device,
            credential: chime::PlatformPushCredential {
                token: body["push_key"].as_str().context("fixture token")?,
                platform: None,
            },
            app_id: None,
            domestic_app_id: None,
            visible_notification_opt_in: false,
            request_id: Some(body["request_id"].as_str().context("fixture request")?),
        },
        &chime::GatewayBinding::new(
            chime::PushGatewayType::Standard,
            body["push_gateway_url"]
                .as_str()
                .context("fixture gateway")?,
        ),
        &chime::PushPreferences::default(),
    )?;
    request.visible_notification_opt_in = None;
    assert_eq!(json!(request.intent()?), *body);
    assert_eq!(
        json!(request.registration_intent_digest()?),
        v["registration_intent_digest"]
    );
    request.visible_notification_opt_in = Some(false);
    assert_ne!(
        json!(request.registration_intent_digest()?),
        v["registration_intent_digest"]
    );
    let v = vector(Unregister.as_str())?;
    let account = arkret_wire::AccountId::new(
        arkret_wire::DidCoreId::new("ak:did_core:web:alice.example")?,
        arkret_wire::DidCoreId::new("ak:did_core:web:station.example")?,
    );
    let revoke = chime::build_unregister_device_request(
        &account,
        device,
        v["body"]["push_registration_handle"]
            .as_str()
            .context("fixture handle")?,
    )?;
    assert_eq!(json!(revoke.intent()), v["body"]);
    assert_eq!(
        json!(revoke.registration_intent_digest()?),
        v["registration_intent_digest"]
    );
    Ok(())
}

fn transport(client: &TestActorClient, station_url: &str) -> Result<ArkretPushClient> {
    let ClientSession::Canonical { grant, signing_key } = client.session() else {
        bail!("expected canonical device session")
    };
    let key = signing_key.clone();
    let ca = std::fs::read(std::env::var("COTEST_RUN_SCOPED_CA_PEM")?)?;
    Ok(ArkretPushClient::new(station_url)
        .with_station_ca_pem(&ca)?
        .with_dpop_session(grant.clone(), move |url, grant| {
            let key = key.clone();
            Box::pin(async move {
                garth::session::dpop::build_http_dpop_proof(
                    arkret_http_client::DpopProofRequest::new("POST", url.as_str())
                        .access_token(grant.to_owned()),
                    &key,
                )
                .map_err(|_| PushRegistrationError::MissingField("dpop"))
            })
        }))
}

async fn snapshot(station: &ArkretServer, gateway: &NativeFloria) -> Result<Value> {
    let source = station
        .owned_database_url()
        .context("owned Station database")?
        .to_owned();
    let sink = gateway.database.connect_url.clone();
    let observations = gateway.observations()?;
    let ingress = observations["forwarded"]
        .as_array()
        .context("gateway ingress")?;
    let forwarded = ingress.len();
    // The relay also records the startup health probe.
    let applied = ingress
        .iter()
        .filter(|row| {
            row["public_target"]
                .as_str()
                .is_some_and(|url| url.ends_with("/_arkret/edge/push/registrations/apply"))
                && row["method"] == "POST"
                && row["response_status"] == 200
        })
        .count();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut state = json!({"forwarded": forwarded, "applied": applied});
        let station_tables = [
            "actor_private_events",
            "device_push_routes",
            "push_devices",
            "push_registration_handoff_intents",
        ];
        let gateway_tables = ["floria_push_registration_handoffs"];
        for (url, tables) in [(source, &station_tables[..]), (sink, &gateway_tables[..])] {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            for table in tables {
                let sql = format!(
                    "SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text), '[]'::jsonb) FROM {table} r"
                );
                state[*table] = db.query_one(&sql, &[])?.get(0);
            }
        }
        Ok(state)
    })
    .await?
}

async fn reject_changes(
    client: &TestActorClient,
    station: &ArkretServer,
    gateway: &NativeFloria,
    operation: arkret_wire::ServiceOperationId,
    mut request: Value,
) -> Result<()> {
    let mut intent = request.clone();
    intent.as_object_mut().context("request")?.remove("event");
    let op = operation.as_str();
    let mut payload = request["event"]["payload"].clone();
    ensure!(
        payload["registration_intent_digest"]
            == canonical_sha256(&json!({"operation":op,"body":intent}))?,
        "unexpected signed digest for {op}"
    );
    payload["registration_intent_digest"] =
        json!(canonical_sha256(&json!({"operation_id":op,"body":intent}))?);
    let mut wrong = request.clone();
    let realm = &client.principal.as_ref().context("principal")?.pcr_realm_id;
    wrong["event"] = json!(
        client
            .author_event(realm.as_str(), "ak.device.push_route", payload)
            .await?
    );
    let path = match operation {
        Register => {
            request["push_key"] = json!("another-provider-token");
            "/_arkret/edge/push/device-registrations/register"
        }
        Unregister => {
            request["push_registration_handle"] =
                vector(op)?["body"]["push_registration_handle"].clone();
            "/_arkret/edge/push/device-registrations/unregister"
        }
        _ => bail!("unexpected push operation"),
    };
    let initial = snapshot(station, gateway).await?;
    for (case, bad) in [("operation_id", wrong), ("changed intent", request)] {
        expect_api_error(
            client.post(path).json(&bad),
            reqwest::StatusCode::FORBIDDEN,
            "capability_denied",
        )
        .await
        .with_context(|| format!("{op} {case}"))?;
        ensure!(
            snapshot(station, gateway).await? == initial,
            "{op} {case} modified persistence or contacted gateway"
        );
    }
    Ok(())
}

fn check_commit(
    state: &Value,
    event: &arkret_wire::Event,
    revision: u64,
    revoked: bool,
    handle: &str,
) -> Result<()> {
    let handoffs = state["floria_push_registration_handoffs"]
        .as_array()
        .context("gateway handoffs")?;
    let expected = if revoked { "revoked" } else { "active" };
    ensure!(
        state["applied"] == revision,
        "expected {revision} successful gateway calls, observed {}",
        state["applied"]
    );
    ensure!(
        handoffs.len() == 1
            && handoffs[0]["push_registration_handle"] == handle
            && handoffs[0]["state"] == expected
            && handoffs[0]["route_ciphertext"].is_null() == revoked,
        "unexpected gateway handoff for {expected}"
    );
    ensure!(
        state["push_devices"]
            .as_array()
            .context("installed devices")?
            .len()
            == usize::from(!revoked),
        "unexpected Station installation for {expected}"
    );
    let rows = state["device_push_routes"]
        .as_array()
        .context("Station routes")?;
    ensure!(rows.len() == 1, "expected one route");
    let row = &rows[0];
    ensure!(
        row["accepted_event_id"] == json!(event.event_id)
            && row["revision"] == revision
            && row["revoked"] == revoked,
        "unexpected Station route commit"
    );
    ensure!(
        state["actor_private_events"]
            .as_array()
            .context("private events")?
            .iter()
            .any(|r| r["envelope"] == json!(event)),
        "signed event was not persisted intact"
    );
    Ok(())
}

async fn lifecycle() -> Result<()> {
    let mut deployment = actual_agent_deployment("inkson-push").await?;
    let station = &mut deployment.station;
    let client = &deployment.controller;
    let gateway = NativeFloria::spawn_required(station, NativePushProvider::spawn().await?).await?;
    station
        .restart_with_native_push_gateway(
            &gateway.identity.resolution,
            &gateway.identity.verification_method,
        )
        .await?;
    let ctx = RegisterContext {
        station_url: station.base_url().to_string(),
        floria_gateway_url: format!("{}/_arkret/edge/push/notify", gateway.server.base_url),
        device_id: client.device_id.clone(),
        account_id: Some(deployment.account.clone()),
    };
    let http = transport(client, &ctx.station_url)?;
    let mut register = build_register_request(&ctx, "inkson-test-provider-token")?;
    inkson::push::ensure_production_register_request(&register)?;
    register.request_id = Some(arkret_wire::RequestId::new(next_typed_id("request"))?);
    let signed = client
        .signed_push_registration(register.intent()?, &gateway.identity.service_id, 0)
        .await?;
    register.event = Some(signed.event.clone());
    ensure!(
        json!(register.to_sdk_request()?) == json!(signed),
        "registration changed before POST"
    );
    reject_changes(client, station, &gateway, Register, json!(signed)).await?;
    let accepted = http.register_device_with_request(&register).await?.body;
    ensure!(
        accepted.accepted_event_id == signed.event.event_id && accepted.revision == 1,
        "registration response mismatch"
    );
    let installed = snapshot(station, &gateway).await?;
    check_commit(
        &installed,
        &signed.event,
        1,
        false,
        accepted.push_registration_handle.as_str(),
    )?;
    let state = registration_state_from_response(&register, &accepted);
    let mut revoke = build_unregister_request(&ctx.device_id, Some(&state))?;
    let route = signed
        .event
        .payload
        .get("push_route")
        .and_then(Value::as_str)
        .context("signed route")?;
    let revoked = client
        .signed_push_revocation(revoke.intent(), route, accepted.revision)
        .await?;
    revoke.event = Some(revoked.event.clone());
    ensure!(
        json!(revoke.to_sdk_request()?) == json!(revoked),
        "revocation changed before POST"
    );
    reject_changes(client, station, &gateway, Unregister, json!(revoked)).await?;
    http.unregister_device_with_request(&revoke).await?;
    let removed = snapshot(station, &gateway).await?;
    check_commit(
        &removed,
        &revoked.event,
        2,
        true,
        accepted.push_registration_handle.as_str(),
    )?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn inkson_chime_signed_registration_lifecycle() -> Result<()> {
    tokio::task::LocalSet::new()
        .run_until(cotest::harness::heap_future(lifecycle))
        .await
}
