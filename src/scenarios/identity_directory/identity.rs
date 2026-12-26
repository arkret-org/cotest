//! Exercise cold start and the method-native public hosting surface.
use anyhow::{Result, ensure};

use crate::harness::ArkretServer;

pub async fn station_self_hosts_verified_method_history() -> Result<()> {
    let station = ArkretServer::spawn("self-hosted-identity").await?;
    let did = arkret_wire::Did::new(station.service_did().to_string())?;
    let history = station.hosted_webvh_history(&did).await?;
    ensure!(
        history.len() == 1 && history[0]["state"]["id"] == did.as_str(),
        "a new Station must host exactly its own inception"
    );
    ensure!(
        &arkret_wire::project_did_to_core_id(&did)? == station.service_id(),
        "service description differs from the hosted identity"
    );
    let public = station
        .http()
        .get(station.url("/.well-known/did.jsonl"))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    ensure!(
        serde_json::from_str::<serde_json::Value>(&public)? == history[0],
        "well-known discovery did not return the original service inception"
    );
    Ok(())
}
