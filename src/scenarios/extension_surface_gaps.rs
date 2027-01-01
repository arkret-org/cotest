use anyhow::Result;
use arkret::{AgentKeyScope, AgentKeyScopeResource, AgentKeyScopeResourceKind};
use arkret_models_discovery::ServiceDescribe;
use arkret_models_kernel::device_pairing::{
    DevicePairingCode, DevicePairingRequestId, DevicePairingResolveRequestBody, DevicePairingState,
    DevicePairingStatusRequestBody, DevicePairingStatusResponseBody,
};
use arkret_wire::NonEmptyString;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{ArkretServer, TestServerGroup, expect_api_error, expect_json};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, actor_did_for_service_did,
};

pub async fn applet_lifecycle_surfaces_are_advertised_when_routes_exist() -> Result<()> {
    let group = TestServerGroup::single("extension-surface-applet").await?;
    let server = group.server(0);
    let describe = expect_json(
        server
            .http()
            .get(server.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    let advertised = describe["supported_operation_bundles"]
        .as_array()
        .expect("supported_operation_bundles is an array")
        .iter()
        .filter_map(Value::as_str)
        .filter_map(arkret_wire::operation_bundle_descriptor)
        .flat_map(|bundle| bundle.members)
        .map(|binding| binding.operation_id.as_str())
        .collect::<Vec<_>>();
    for required in [
        "ak.edge.applet.read.ping.v1",
        "ak.edge.applet.read.describe.v1",
        "ak.self.applet.install.read.preview.v1",
        "ak.self.applet.command.install.v1",
        "ak.self.applet.command.revoke.v1",
        "ak.self.applet.configuration.command.submit.v1",
    ] {
        assert!(
            advertised.contains(&required),
            "missing advertised applet operation {required}; advertised={advertised:#?}"
        );
    }
    let path = "/_arkret/edge/applets/ping";
    let signed = server.signed_peer_get_request(server, path, server.service_id())?;
    let ping: arkret_models_applet::AppletPingResponseBody = server
        .http()
        .execute(signed)
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(ping.service_id, server.service_id().clone());
    assert_eq!(ping.protocol_version.as_str(), "1.0");
    let applet_describe: ServiceDescribe = serde_json::from_value(
        expect_json(
            server
                .http()
                .get(server.url("/_arkret/edge/applets/describe")),
            StatusCode::OK,
        )
        .await?,
    )?;
    applet_describe.validate()?;
    assert!(
        applet_describe
            .supports_operation(arkret_wire::ServiceOperationId::EdgeAppletReadDescribeV1)
    );

    Ok(())
}

pub async fn agent_lifecycle_surfaces_are_advertised_when_routes_exist() -> Result<()> {
    let group = TestServerGroup::single("extension-surface-agent").await?;
    let server = group.server(0);
    let alice_did = actor_did_for_service_did(server.service_did(), "alice-agent")?;
    let alice = server
        .standard_client(&alice_did, "ak:device:01904100-0000-7000-8000-0000000000a1")
        .await?;

    let describe = expect_json(
        server
            .http()
            .get(server.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    let advertised = describe["supported_operation_bundles"]
        .as_array()
        .expect("supported_operation_bundles is an array")
        .iter()
        .filter_map(Value::as_str)
        .filter_map(arkret_wire::operation_bundle_descriptor)
        .flat_map(|bundle| bundle.members)
        .map(|binding| binding.operation_id.as_str())
        .collect::<Vec<_>>();
    for required in [
        "ak.self.agent.command.provision.v1",
        "ak.self.agent.read.list.v1",
        "ak.self.agent.resource.get.v1",
        "ak.self.events.command.submit.v1",
        "ak.self.agent.participation.resource.get.v1",
        "ak.self.sidecar.command.ensure.v1",
    ] {
        assert!(
            advertised.contains(&required),
            "missing advertised agent operation {required}; advertised={advertised:#?}"
        );
    }

    let empty_list: arkret_models_collaboration::agent_operations::AgentPage =
        serde_json::from_value(
            expect_json(alice.get("/_arkret/self/agents"), StatusCode::OK).await?,
        )?;
    assert!(empty_list.agents.is_empty() && !empty_list.has_more);

    let requested_operation = "ak.self.events.command.submit.v1";
    let principal = alice
        .principal
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing Agent controller"))?;
    let account =
        arkret_wire::AccountId::new(principal.core_id.clone(), server.service_id().clone());
    let provision = super::agent_runtime_live::owned_agent_request(
        server,
        &alice,
        &account,
        "planner",
        &AgentKeyScope {
            actions: vec![
                requested_operation.to_owned(),
                "ak.message.create".to_owned(),
            ],
            resources: vec![AgentKeyScopeResource {
                kind: AgentKeyScopeResourceKind::Operation,
                realm_id: None,
                resource_ref: None,
                schema_ref: None,
                operation: Some(requested_operation.to_owned()),
                service_id: None,
            }],
            constraints: Default::default(),
        },
    )?;
    let provision_error = expect_api_error(
        alice
            .post("/_arkret/self/agents")
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .json(&provision),
        StatusCode::CONFLICT,
        "failed_precondition",
    )
    .await?;
    assert_eq!(
        provision_error
            .extensions
            .get("reason_code")
            .and_then(Value::as_str),
        Some(arkret_wire::ReasonCode::AGENT_KEY_SCOPE_REAUTHORIZATION_REQUIRED)
    );

    Ok(())
}

pub async fn device_pairing_handoff_bundle_selects_all_canonical_routes() -> Result<()> {
    // The authenticated create path runs against real Coauth in native_operation_contracts.
    let authority = MockCoauthIntrospectionServer::spawn_with_pairing_handoff(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let authority_origin = authority.origin();
    let server = ArkretServer::spawn_with_env(
        "extension-surface-device-pairing",
        &[("COLAND_ACCOUNT_AUTHORITY_URL", authority_origin.as_str())],
    )
    .await?;
    let describe = expect_json(
        server
            .http()
            .get(server.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    assert!(
        describe["supported_operation_bundles"]
            .as_array()
            .expect("supported_operation_bundles is an array")
            .iter()
            .any(|bundle| {
                bundle.as_str()
                    == Some("ak.operation_bundle.station.device_pairing_handoff_read.v1")
            }),
        "Station must advertise the registered device-pairing handoff bundle"
    );

    let request_id = DevicePairingRequestId::new(format!(
        "ak:device_pairing_request:{}",
        crate::scenarios::mls_lifecycle_live::fresh_uuid_v7()
    ))?;
    let pairing_code = DevicePairingCode::new("ABCDEFGH".to_owned())?;
    authority.seed_ready_pairing(request_id.clone(), pairing_code.clone());
    let token = URL_SAFE_NO_PAD.encode(arkret_canonical::canonical_json_bytes(&json!({
        "c":"ABCDEFGJ","r":request_id.as_str()
    }))?);
    let removed = server
        .http()
        .post(server.url("/_arkret/open/device-pairing/requests"))
        .json(&crate::harness::NonProtocolTestBody::new(json!({})))
        .send()
        .await?;
    assert_eq!(removed.status(), StatusCode::NOT_FOUND);
    expect_api_error(
        server
            .http()
            .post(server.url("/_arkret/open/device-pairings/resolve"))
            .json(&DevicePairingResolveRequestBody {
                pairing_token: NonEmptyString::new(token).map_err(anyhow::Error::msg)?,
            }),
        StatusCode::NOT_FOUND,
        "not_found",
    )
    .await?;

    // Only the exact credential can read the ready status.
    let status: DevicePairingStatusResponseBody = serde_json::from_value(
        expect_json(
            server
                .http()
                .post(server.url("/_arkret/open/device-pairings/status"))
                .json(&DevicePairingStatusRequestBody {
                    device_pairing_request_id: request_id,
                    pairing_code,
                }),
            StatusCode::OK,
        )
        .await?,
    )?;
    assert_eq!(status.state, DevicePairingState::ReadyForClaim);
    assert!(
        status.device_id.is_none() && status.authorized_event_ref.is_none(),
        "an unapproved record exposes no device identity and no authorization"
    );
    assert_eq!(authority.pairing_calls(), ["resolve", "status"]);
    Ok(())
}
