//! Exact private Watch reads by their own full Actor, without audit elevation.
use arkret_models_collaboration::events_payloads::strand::{
    StrandWatchExpectedValue, StrandWatchLevel, StrandWatchSetPayload,
};
use arkret_models_collaboration::strand_watch_operations::{
    StrandWatchCurrentRequestBody, StrandWatchCurrentResponseBody, StrandWatchValue,
};

use super::*;
use crate::harness::ArkretServer;
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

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
    let request = StrandWatchCurrentRequestBody {
        realm_id: realm.clone(),
        strand_id: strand.clone(),
        watcher_actor_id: watcher.actor.clone(),
    };
    let before = watcher.client.sdk().strand_watch_current(&request).await?;
    before
        .validate_for_request(&request)
        .map_err(anyhow::Error::msg)?;
    let payload = StrandWatchSetPayload::set(
        strand.clone(),
        watcher.actor.clone(),
        StrandWatchLevel::All,
        None,
    );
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
    let watch = mls::accepted_full_view(&owner.client, &event.event_id).await?;
    let current = watcher.client.sdk().strand_watch_current(&request).await?;
    current
        .validate_for_request(&request)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&current, StrandWatchCurrentResponseBody::Current { current_state, .. } if current_state.revision.commit_id == watch.commit.commit_id),
        "own current read changed its accepted source"
    );
    let clear = StrandWatchSetPayload::clear(strand, watcher.actor.clone()).with_expected_value(
        StrandWatchValue::Set(StrandWatchExpectedValue {
            level: StrandWatchLevel::All,
            level_public: None,
        }),
    );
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
    let clear = mls::accepted_full_view(&owner.client, &event.event_id).await?;
    let cleared = watcher.client.sdk().strand_watch_current(&request).await?;
    cleared
        .validate_for_request(&request)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&cleared, StrandWatchCurrentResponseBody::Current { current_state, .. } if current_state.value == StrandWatchValue::Cleared(()) && current_state.revision.commit_id == clear.commit.commit_id),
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
    let request: StrandWatchCurrentRequestBody =
        serde_json::from_value(evidence["request"].clone())?;
    for key in ["before", "current", "cleared"] {
        let response: StrandWatchCurrentResponseBody =
            serde_json::from_value(evidence[key].clone())?;
        response
            .validate_for_request(&request)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(())
}
