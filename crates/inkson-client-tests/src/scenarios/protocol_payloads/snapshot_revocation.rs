//! Isolate a revoked history stream and durably checkpoint independent Account work.

use std::collections::BTreeSet;
use std::sync::Mutex;

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_wire::{
    ActorId, CurrentSelector, CurrentState, Event, EventKind, RealmId, RealmStateSnapshot,
    StreamRef,
};
use cotest::harness::TestActorClient;
use cotest::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, membership_payload, prepare_join, submit_and_expect_commit,
};
use garth::{AccountSubscribeBatch, AccountSubscribeParameters, AccountSubscribeTransport};
use inkson::sync_engine::NativeAccountHost;

struct RevokeAfterIssuance {
    author: TestActorClient,
    http: arkret_http_client::Client,
    leave: Event,
    account_id: arkret_wire::AccountId,
    issued: RealmStateSnapshot,
    revoked: StreamRef,
    held: Mutex<Option<(AccountSubscribeBatch, RealmStateSnapshot)>>,
}

impl RevokeAfterIssuance {
    async fn history_original(
        &self,
        window: &arkret_models_collaboration::sync_frames::account_sync::RealmStreamWindow,
    ) -> Result<RealmStateSnapshot> {
        self.issued.validate_coverage()?;
        let original = self
            .http
            .realm_state_snapshot_by_ref(&window.stream_ref, &self.issued.snapshot_id)
            .await?;
        original.validate_coverage()?;
        cotest::scenarios::protocol_payloads::snapshot_head_disclosure::ensure_same_object(
            &self.issued,
            &original,
        )?;
        ensure!(
            original
                .active_realm_member_revision(&ActorId::account(self.account_id.clone()))
                .is_some()
        );
        ensure!(
            original
                .visible_stream_heads
                .iter()
                .any(|head| head.stream_ref == window.stream_ref)
        );
        let mut identity = serde_json::to_value(&original)?;
        let identity = identity.as_object_mut().context("snapshot identity")?;
        identity.remove("snapshot_id");
        identity.remove("signature");
        ensure!(
            original.snapshot_id
                == arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
                    arkret_canonical::canonical_json_bytes(identity)?
                )),
            "the actual history original must retain its content ID"
        );
        Ok(original)
    }
}

impl AccountSubscribeTransport for RevokeAfterIssuance {
    async fn subscribe(
        &self,
        request: &AccountSubscribeParameters,
    ) -> garth::Result<
        arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeReadAction,
    > {
        let batch = self.http.account_subscribe_batch(request).await?;
        let window = |stream: &StreamRef| {
            batch
                .frames
                .iter()
                .flat_map(|frame| frame.realms_page.iter())
                .flat_map(|realms| realms.entries.values())
                .flat_map(|entry| entry.streams.iter().flatten())
                .find(|window| &window.stream_ref == stream)
                .cloned()
                .ok_or_else(|| {
                    garth::Error::Protocol(
                        "actual Account frame omitted a required Realm window".into(),
                    )
                })
        };
        let revoked_window = window(&self.revoked)?;
        if self
            .issued
            .visible_stream_heads
            .iter()
            .find(|head| head.stream_ref == revoked_window.stream_ref)
            .and_then(|head| head.stream_position.checked_add(21))
            != Some(revoked_window.next_position)
        {
            return Err(garth::Error::Protocol(
                "expected the twenty accepted messages after the issued cut".into(),
            ));
        }
        let revoked = self
            .history_original(&revoked_window)
            .await
            .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        if self.held.lock().unwrap().is_some() {
            return Err(garth::Error::Protocol(
                "refused Account frame unexpectedly retried".into(),
            ));
        }
        submit_and_expect_commit(
            &self.author,
            &self.account_id,
            &self.author.device_id,
            &self.leave,
        )
        .await
        .map_err(|error| garth::Error::Protocol(error.to_string()))?;
        *self.held.lock().unwrap() = Some((batch.clone(), revoked));
        Ok(arkret_models_collaboration::sync_frames::account_subscribe::AccountSubscribeReadAction::Batch(batch))
    }
}

pub async fn unrelated_scope_revocation_isolates_only_its_native_account_stream() -> Result<()> {
    cotest::harness::heap_future(run).await
}

async fn run() -> Result<()> {
    let fixture = cotest::scenarios::protocol_payloads::snapshot_head_disclosure::snapshot_author(
        "native-snapshot-revocation",
        "snapshot-revocation-alice",
    )
    .await?;
    let author = &fixture.author;
    let native =
        crate::conformance::account_blocklist_projection::native_account_session(author).await?;
    let founder = cotest::scenarios::mls_lifecycle_live::Member::provision(
        &fixture.server,
        &fixture._coauth,
        "revocation-founder",
        "ak:device:01904100-0000-7000-8000-0000000000f2",
    )
    .await?;
    let realm = RealmId::new(
        create_realm_with_join_rule(
            &founder.client,
            "Revocable membership",
            "public",
            &[&fixture.server],
        )
        .await?,
    )?;
    let independent = RealmId::new(author.create_realm("Readable after withdrawal").await?)?;
    let independent_stream = StreamRef::Realm {
        realm_id: independent.clone(),
    };
    let revoked = StreamRef::Realm {
        realm_id: realm.clone(),
    };
    let target_original = author
        .sdk()
        .realm_state_snapshot_head(&independent_stream)
        .await?;
    let principal = author.principal.as_ref().context("founder")?;
    let account_id = arkret_wire::AccountId::new(
        principal.core_id.clone(),
        fixture.server.service_id().clone(),
    );
    prepare_join(
        author,
        realm.as_str(),
        &fixture.server,
        "ak:request:019b0000-0000-7000-8000-000000002801",
        RealmJoinIntent::MemberJoin,
    )
    .await?;
    let join = author
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            membership_payload(
                realm.as_str(),
                account_id.clone(),
                MembershipPayloadState::Join,
                "read shared history",
            )?,
        )
        .await?;
    submit_and_expect_commit(author, &account_id, &author.device_id, &join).await?;
    let strand_id = founder.client.default_strand_id(realm.as_str())?;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("native-account.json");
    let host = NativeAccountHost::new_for_realm(
        native.client(),
        account_id.clone(),
        principal.device_id.clone(),
        inkson::LocalStateStore::with_path(&path),
        realm.clone(),
    )
    .await?;
    host.catch_up_selected_realm_until_complete(&realm).await?;
    let issued = author.sdk().realm_state_snapshot_head(&revoked).await?;
    for index in 0..20 {
        let payload = cotest::harness::message_create_text_payload_for_strand(
            arkret_wire::StrandId::new(strand_id.clone())?,
            &format!("Held history {index}"),
        )?;
        let event = founder
            .client
            .author_event(realm.as_str(), EventKind::MessageCreate.as_str(), payload)
            .await?;
        submit_and_expect_commit(
            &founder.client,
            &founder.account,
            &founder.client.device_id,
            &event,
        )
        .await?;
    }
    let before = serde_json::to_value(host.state_store().load())?;
    let checkpoint = host.state_store().conformance_account_checkpoint_token()?;
    let leave = author
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            membership_payload(
                realm.as_str(),
                account_id.clone(),
                MembershipPayloadState::Leave,
                "withdraw during disclosure",
            )?,
        )
        .await?;
    let rail = RevokeAfterIssuance {
        author: author.clone(),
        http: native.client(),
        leave,
        account_id: account_id.clone(),
        issued: issued.clone(),
        revoked,
        held: Default::default(),
    };
    host.catch_up_with_conformance_transport(&rail).await?;
    let isolated = serde_json::to_value(host.state_store().load())?;
    let key = serde_json::to_string(&rail.revoked)?;
    let independent_key = serde_json::to_string(&independent_stream)?;
    let blocked = &isolated["degraded_streams"][&key];
    ensure!(
        blocked["reason"] == "stream_resync_required"
            && blocked["pending_target_head"]["stream_ref"] == serde_json::to_value(&rail.revoked)?
            && blocked["last_valid_head"] == before["verified_commit_stream_cursors"][&key]
            && isolated["verified_commit_stream_cursors"][&key]
                == before["verified_commit_stream_cursors"][&key]
            && isolated["degraded_streams"][&independent_key].is_null(),
        "withdrawal must isolate only its own stream and retain its last verified head"
    );
    ensure!(
        host.state_store().conformance_account_checkpoint_token()? != checkpoint,
        "the held Account frame did not durably checkpoint its healthy products"
    );
    let (_, revoked_original) = rail
        .held
        .lock()
        .unwrap()
        .clone()
        .context("held actual Account frame")?;
    let still_readable = rail
        .http
        .realm_state_snapshot_by_ref(&independent_stream, &target_original.snapshot_id)
        .await?;
    cotest::scenarios::protocol_payloads::snapshot_head_disclosure::ensure_same_object(
        &target_original,
        &still_readable,
    )?;
    let revoked_read = rail
        .http
        .realm_state_snapshot_by_ref(&rail.revoked, &revoked_original.snapshot_id)
        .await
        .map_err(garth::Error::from);
    let full_read = rail
        .http
        .realm_state_snapshot_by_ref(&rail.revoked, &issued.snapshot_id)
        .await
        .map_err(garth::Error::from);
    ensure!(
        [&revoked_read, &full_read].iter().all(|read| matches!(read,
            Err(garth::Error::Api { status:403, error, .. })
                if error.error_code() == Some(arkret_wire::ErrorCode::CapabilityDenied))),
        "the revoked history original and its covered full recovery original must both be wholly unavailable"
    );
    let current = author
        .sdk()
        .realm_state_snapshot_head(&independent_stream)
        .await?;
    ensure!(current.visible_stream_heads.iter().any(
        |head| matches!(&head.stream_ref, StreamRef::Realm { realm_id } if realm_id == &independent)
    ));
    drop(host);
    let host = NativeAccountHost::new_for_realm(
        native.client(),
        account_id.clone(),
        principal.device_id.clone(),
        inkson::LocalStateStore::with_path(&path),
        independent.clone(),
    )
    .await?;
    let reopened = serde_json::to_value(host.state_store().load())?;
    ensure!(
        reopened["degraded_streams"][&key] == *blocked,
        "reopening dropped the blocked target"
    );
    host.catch_up_selected_realm_until_complete(&independent)
        .await?;
    ensure!(
        host.state_store().conformance_account_checkpoint_token()? != checkpoint,
        "fresh lawful Account window did not recover its checkpoint"
    );
    let after = serde_json::to_value(host.state_store().conformance_committed_account_state()?)?;
    drop(host);
    let cold = NativeAccountHost::new_for_realm(
        native.client(),
        account_id,
        principal.device_id.clone(),
        inkson::LocalStateStore::with_path(&path),
        independent,
    )
    .await?;
    ensure!(
        serde_json::to_value(cold.state_store().conformance_committed_account_state()?)? == after,
        "cold reopening changed the recovered durable Account root"
    );
    println!(
        "[2133-account-revocation] actual_held_frame=1 unrelated_scope_revoked=1 target_still_readable=1 whole_original_unavailable=1 revoked_stream_isolated=1 independent_checkpoint_advanced=1 fresh_window_recovered=1 cold_root_preserved=1"
    );
    Ok(())
}
