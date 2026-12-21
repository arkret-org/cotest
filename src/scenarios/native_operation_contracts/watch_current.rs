//! Exact private Watch reads by their own full Actor, without audit elevation.
use arkret_models_applet::exact_current_state::{
    ExactCurrentState, ExactCurrentStateReadResponseBody,
};
use arkret_models_collaboration::events_payloads::strand::{
    StrandWatchExpectedValue, StrandWatchSetPayload,
};
use arkret_models_collaboration::strand_watch_operations::StrandWatchValue;
use arkret_wire::StrandWatchLevel;

use super::*;
use crate::harness::{ArkretServer, expect_json};
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};
use crate::scenarios::strand_watch_live::WatchTarget;

pub(super) async fn exercise(
    station: &ArkretServer,
    owner: &Member,
    watcher: &Member,
    realm: &arkret_wire::RealmId,
) -> Result<Value> {
    let strand: arkret_wire::StrandId = owner.client.default_strand_id(realm.as_str())?.parse()?;
    let grant = crate::scenarios::human_device_producer_live::grant_realm_actions(
        &owner.client,
        station,
        realm.as_str(),
        &watcher.account,
        &["ak.strand.watch.set"],
    )
    .await?;
    let grant = mls::accepted_full_view(&owner.client, &grant.event_ref).await?;
    let request = WatchTarget {
        realm_id: realm.clone(),
        strand_id: strand.clone(),
        watcher_actor_id: watcher.actor.clone(),
    }
    .request();
    request.validate().map_err(anyhow::Error::msg)?;
    // Capture the actual HTTP exchange for the independent operation verifier.
    let read = || async {
        let path = arkret_wire::ServiceOperationId::SelfCurrentStateReadExactV1
            .descriptor()
            .http_path;
        let body = expect_json(
            watcher.client.post(path).json(&request),
            reqwest::StatusCode::OK,
        )
        .await?;
        Ok::<ExactCurrentStateReadResponseBody, anyhow::Error>(serde_json::from_value(body)?)
    };
    let before = read().await?;
    before
        .validate_for_request(&request, 0)
        .map_err(anyhow::Error::msg)?;
    let payload = StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::All, None);
    let event = watcher
        .client
        .author_event(
            realm.as_str(),
            arkret_wire::EventKind::StrandWatchSet.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &watcher.client,
        &watcher.account,
        watcher.device.as_str(),
        &event,
    )
    .await?;
    let watch = mls::accepted_full_view(&watcher.client, &event.event_id).await?;
    let current = read().await?;
    current
        .validate_for_request(&request, 0)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&current, ExactCurrentStateReadResponseBody::Present { current_state: ExactCurrentState::StrandWatch(current_state), .. } if current_state.revision.commit_id == watch.commit.commit_id),
        "own current read changed its accepted source"
    );
    let clear = StrandWatchSetPayload::clear(strand).with_expected_value(StrandWatchValue::Set(
        StrandWatchExpectedValue {
            level: StrandWatchLevel::All,
            level_public: None,
        },
    ));
    let event = watcher
        .client
        .author_event(
            realm.as_str(),
            arkret_wire::EventKind::StrandWatchSet.as_str(),
            serde_json::to_value(clear)?,
        )
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        &watcher.client,
        &watcher.account,
        watcher.device.as_str(),
        &event,
    )
    .await?;
    let clear = mls::accepted_full_view(&watcher.client, &event.event_id).await?;
    let cleared = read().await?;
    cleared
        .validate_for_request(&request, 0)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&cleared, ExactCurrentStateReadResponseBody::Present { current_state: ExactCurrentState::StrandWatch(current_state), .. } if current_state.value == StrandWatchValue::Cleared(()) && current_state.revision.commit_id == clear.commit.commit_id),
        "cleared own Watch became absence"
    );
    Ok(
        json!({"grant":grant,"request":request,"before":before,"watch":watch,"current":current,"clear":clear,"cleared":cleared}),
    )
}

pub(super) fn verify(observations: &NativeOperationObservations, evidence: &Value) -> Result<()> {
    let sources = ["grant", "watch", "clear"]
        .into_iter()
        .map(|key| serde_json::from_value(evidence[key].clone()))
        .collect::<std::result::Result<Vec<arkret_wire::CommittedEventFullView>, _>>()?;
    verify_native_station_commits(observations, &sources)?;
    let request: arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody =
        serde_json::from_value(evidence["request"].clone())?;
    for key in ["before", "current", "cleared"] {
        let response: ExactCurrentStateReadResponseBody =
            serde_json::from_value(evidence[key].clone())?;
        response
            .validate_for_request(&request, 0)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}
