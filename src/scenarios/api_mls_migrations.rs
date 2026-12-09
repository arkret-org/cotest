//! API-only consumers of the existing real accepted-device/MLS lifecycle.

use anyhow::{Context, Result, ensure};
use arkret::{ArkretMlsGroup, CommitStreamRef, EventId, RealmId, ScopeRef, StreamScanResponseBody};
use serde_json::json;

use super::_helpers::native_account::NativeAccountProvisioner;
use super::mls_lifecycle_live::Member;
use crate::harness::{ArkretServer, TestActorClient};

mod discussion;
mod receipts;

#[derive(Clone, Copy)]
pub enum MlsApiCase {
    MarkerPrivacy,
    Discussion,
    ReceiptSignals,
}

pub(super) struct MlsApiContext<'a> {
    source: &'a Member,
    holder: &'a Member,
    station: &'a ArkretServer,
    issuer: &'a NativeAccountProvisioner,
    realm: &'a RealmId,
    strand: &'a str,
    state: &'a EventId,
    source_group: &'a mut ArkretMlsGroup,
    holder_group: &'a mut ArkretMlsGroup,
    receipt_policy_probe: Option<receipts::ScopePolicyRestartProbe>,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn exercise(
    case: MlsApiCase,
    source: &Member,
    holder: &Member,
    station: &ArkretServer,
    issuer: &NativeAccountProvisioner,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    source_group: &mut ArkretMlsGroup,
    holder_group: &mut ArkretMlsGroup,
) -> Result<Option<receipts::ScopePolicyRestartProbe>> {
    let mut ctx = MlsApiContext {
        source,
        holder,
        station,
        issuer,
        realm,
        strand,
        state,
        source_group,
        holder_group,
        receipt_policy_probe: None,
    };
    match case {
        MlsApiCase::MarkerPrivacy => marker_privacy(&mut ctx).await,
        MlsApiCase::Discussion => discussion::run(&mut ctx).await,
        MlsApiCase::ReceiptSignals => receipts::run(&mut ctx).await,
    }?;
    Ok(ctx.receipt_policy_probe)
}

pub(crate) async fn scan(
    client: &TestActorClient,
    scope: &ScopeRef,
) -> Result<StreamScanResponseBody> {
    let stream = match scope {
        ScopeRef::Realm { realm_id } => CommitStreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        _ => anyhow::bail!("ordinary discussion requires a Realm stream"),
    };
    let scan = client
        .sdk()
        .scan_commit_stream_to_head(scope.realm_id().clone(), stream, None, 1000)
        .await?;
    ensure!(
        !scan.truncated,
        "API migration cannot assert over a partial stream"
    );
    for item in &scan.committed_events {
        item.validate_shape()?;
    }
    Ok(scan)
}

async fn marker_privacy(ctx: &mut MlsApiContext<'_>) -> Result<()> {
    use arkret_models_collaboration::sync_frames::account_subscribe::NotificationData;
    use arkret_wire::OrdinaryNotificationKind;

    super::human_device_producer_live::grant_realm_actions(
        &ctx.source.client,
        ctx.station,
        ctx.realm.as_str(),
        &ctx.holder.account,
        &["ak.message.create"],
    )
    .await?;
    let secret = "R03-ENCRYPTED-MENTION-CANARY";
    let content: arkret::ContentBlock = serde_json::from_value(
        json!({"kind":"ak.content.text","body":secret,"format":"plain",
        "mentions":[{"kind":"mention","subject_account_id":ctx.source.account}]}),
    )?;
    let message = super::message_mls_cross_station_live::submit_and_open_content(
        ctx.holder,
        ctx.source,
        ctx.holder_group,
        ctx.source_group,
        ctx.realm,
        ctx.strand,
        ctx.state,
        content,
        ScopeRef::Realm {
            realm_id: ctx.realm.clone(),
        },
    )
    .await?;
    let frames = super::account_stream_api::frames(&ctx.source.client, None, None, true).await?;
    for frame in frames {
        if let Some(notifications) = frame.notifications {
            for delta in notifications.items {
                delta.validate_shape()?;
                let serialized = serde_json::to_string(&delta)?;
                ensure!(!serialized.contains(secret), "notification leaked encrypted content");
                match &delta.data {
                    Some(NotificationData::OrdinaryProjection(content)) => ensure!(
                        content.source_event_id != message.event_ref
                            || content.notification_kind != OrdinaryNotificationKind::Mention,
                        "Station classified an encrypted mention without the plaintext"
                    ),
                    Some(NotificationData::AgentRuntimeApproval(_)) => ensure!(
                        !serialized.contains(message.event_ref.as_str()),
                        "ordinary source Event entered the Agent approval branch"
                    ),
                    _ => {}
                }
            }
        }
    }
    println!(
        "private_marker: account notification deltas keep the real MLS mention private"
    );
    Ok(())
}
