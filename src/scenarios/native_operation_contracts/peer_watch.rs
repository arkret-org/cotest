//! The original Account Station forwards only its own Actor's exact read.
use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::Member;
pub(super) async fn exercise(
    governor: &ArkretServer,
    home: &ArkretServer,
    owner: &Member,
    watcher: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<Value> {
    let evidence = super::watch_current::exercise(governor, owner, watcher, realm).await?;
    // The Self request observes the end-user result. Exercise the signed
    // Account Station hop independently against the same cleared Watch.
    let selector = serde_json::from_value(evidence["request"]["selector"].clone())?;
    let request = arkret_models_applet::exact_current_state::PeerExactCurrentStateReadRequestBody {
        realm_id: realm.clone(),
        requester_account_id: watcher.account.clone(),
        selector,
    };
    let signed = governor.signed_peer_post_request_with_idempotency_key(
        home,
        "/_arkret/peer/current-state/exact",
        &arkret_canonical::canonical_json_bytes(&request)?,
        governor.service_id(),
        None,
    )?;
    let original = signed
        .try_clone()
        .context("retain signed peer Watch read")?;
    let response = governor.http().execute(signed).await?;
    let status = response.status();
    ensure!(
        response.url() == original.url()
            && response.url().scheme() == "https"
            && response.url().origin() == governor.base_url().origin(),
        "peer Watch response left its pinned station endpoint"
    );
    if status == reqwest::StatusCode::OK {
        arkret_models_applet::exact_current_state::validate_peer_exact_source(
            governor.service_id(),
            governor.service_id(),
            response
                .headers()
                .get_all("source-service-id")
                .iter()
                .map(|v| v.as_bytes()),
        )?;
    }
    let body = response.bytes().await?;
    cotest_test_support::operation_observation::record_response(
        Some(&original),
        status.as_u16(),
        &body,
    )?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "signed peer Watch read: {status}"
    );
    ensure!(
        serde_json::from_slice::<Value>(&body)? == evidence["cleared"],
        "peer Watch differs from Self delivery"
    );
    Ok(evidence)
}
pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    ensure!(
        observations
            .exchanges
            .iter()
            .any(|row| row.operation_id.as_str() == "ak.peer.current_state.read.exact.v1"),
        "own Watch read did not cross its original Account Station"
    );
    super::watch_current::verify(observations, evidence)
}
