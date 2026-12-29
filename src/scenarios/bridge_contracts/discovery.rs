use anyhow::Result;
use reqwest::StatusCode;

use crate::harness::{ArkretServer, expect_json};

pub async fn principal_bridge_contracts_are_discoverable() -> Result<()> {
    let server = ArkretServer::spawn("bridge-contracts").await?;

    let describe = expect_json(
        server
            .http()
            .get(server.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    let oidc = describe["authentication_metadata"]["methods"]
        .as_array()
        .and_then(|methods| methods.iter().find(|method| method["method"] == "oidc"))
        .expect("configured Station must advertise OIDC");
    assert_eq!(
        oidc["grant_exchange"],
        serde_json::json!({
            "kind": "account_handoff"
        })
    );
    assert!(oidc.get("proof_kind").is_none());

    let station: arkret_models_discovery::ServiceDescribe = serde_json::from_value(describe)?;
    station.validate()?;
    for operation in [
        arkret_wire::ServiceOperationId::SelfAccountReadViewerV1,
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
    ] {
        assert!(station.supports_operation(operation), "missing {operation}");
    }

    Ok(())
}
