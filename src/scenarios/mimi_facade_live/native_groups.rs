//! Each enrolled account exercises its own accepted MLS group and MIMI room.
use arkret_wire::{CurrentSelector, CurrentState, Event, MlsGroupValue, RealmCommit, ScopeRef};

use super::*;
use crate::scenarios::_helpers::native_account::NativeAccountProvisioner;
use crate::scenarios::agent_runtime_live::coauth_session_evidence::actual_agent_deployment;
use crate::scenarios::human_device_producer_live::ensure_commit_signed_by;

pub(super) async fn accept_genesis(
    member: &Member,
    scope: &ScopeRef,
) -> Result<(arkret::MlsGovernanceBindingPayload, Event, RealmCommit)> {
    let governance = arkret::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut mls = member
        .mls_identity()?
        .create_group_with_governance_binding(scope, &governance)?;
    let leaf = crate::scenarios::cross_station_mls_welcome::genesis_creator_leaf_authority(
        &mut mls, member,
    )?;
    let (info, tree) = mls.public_group_state_bytes()?;
    let info_ref = crate::scenarios::mls_lifecycle_live::upload_public_blob(
        &member.client,
        scope.realm_id(),
        &info,
    )
    .await?;
    let tree_ref = crate::scenarios::mls_lifecycle_live::upload_public_blob(
        &member.client,
        scope.realm_id(),
        &tree,
    )
    .await?;
    let genesis=member.client.author_event(scope.realm_id().as_str(),EventKind::MlsGenesis.as_str(),json!({
        "cipher_suite":crate::scenarios::mls_lifecycle_live::ACTIVE_SUITE,"group_info_ref":info_ref,"ratchet_tree_ref":tree_ref,
        "governance_binding":governance,"creator_leaf_authority":leaf,"created_at":arkret_canonical::format_timestamp_canonical(chrono::Utc::now())
    })).await?;
    let commit = submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &genesis,
    )
    .await?;
    Ok((governance, genesis, commit))
}

async fn verify_room(
    station: &ArkretServer,
    member: &Member,
    provider: &str,
    title: &str,
) -> Result<ScopeRef> {
    let realm = create_realm_with_join_rule(&member.client, title, "public", &[station]).await?;
    let strand = member.client.default_strand_id(&realm)?;
    let scope = ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::new(realm.clone())?,
    };
    let group_id = scope.canonical_mls_group_id()?;
    let (_, genesis, genesis_commit) = accept_genesis(member, &scope).await?;
    ensure_commit_signed_by(&genesis_commit, station)?;
    let room = format!("{provider}/rooms/{strand}");
    let payload = json!({
        "profile":"ak.profile.mimi_interop.v1",
        "mimi_room_uri":room,
        "binding_scope":{"realm_id":realm,"strand_id":strand},
        "hub_provider_id":station.service_id(),
        "local_provider_role":"hub",
        "status":"accepted",
        "mls_group_id":group_id
    });
    let binding = member
        .client
        .author_event(&realm, EventKind::MimiRoomBinding.as_str(), payload.clone())
        .await?;
    let binding_commit = submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &binding,
    )
    .await?;
    ensure_commit_signed_by(&binding_commit, station)?;
    let snapshot = member
        .client
        .sdk()
        .realm_state_snapshot_head(scope.realm_id())
        .await?;
    let group = snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            CurrentState::Value {
                selector: CurrentSelector::MlsGroup { scope_ref },
                source_stream_ref,
                revision,
                value,
            } if scope_ref == &scope
                && source_stream_ref == &genesis_commit.stream_ref
                && revision.commit_id == genesis_commit.commit_id
                && revision.stream_position == genesis_commit.stream_position =>
            {
                Some(value)
            }
            _ => None,
        })
        .context("own snapshot lacks the accepted Genesis revision")?;
    let group: MlsGroupValue = serde_json::from_value(group.clone())?;
    ensure!(
        group.effective_scope == scope
            && group.genesis_event_ref == genesis.event_id
            && group.current_mls_commit_event_ref == genesis.event_id
            && group.epoch == 0,
        "the native group current differs from its accepted Genesis"
    );
    let row = snapshot.current_state_entries.iter().find(|row| matches!(row,
        CurrentState::Value { selector: CurrentSelector::MimiRoomBinding { mimi_room_uri }, source_stream_ref, revision, .. }
            if mimi_room_uri.as_str() == room && source_stream_ref == &binding_commit.stream_ref
                && revision.commit_id == binding_commit.commit_id && revision.stream_position == binding_commit.stream_position
    )).context("own snapshot lacks the accepted MIMI binding revision")?;
    let current: arkret_models_collaboration::events_payloads::mimi::CurrentMimiRoomBinding =
        serde_json::from_value(serde_json::to_value(row)?)?;
    current.validate()?;
    ensure!(
        serde_json::to_value(&current.value)? == payload,
        "MIMI room binding changed after acceptance"
    );
    eprintln!(
        "[mimi-native-room] {}",
        json!({"realm":realm,"group_id":group_id,"genesis_commit":genesis_commit.commit_id,
        "binding_commit":binding_commit.commit_id,"snapshot_id":snapshot.snapshot_id})
    );
    Ok(scope)
}

pub async fn verify_native_group_bindings() -> Result<()> {
    let deployment = actual_agent_deployment("mimi-native-room-bindings").await?;
    let first = Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let second = Member::provision_native(
        &deployment.station,
        &NativeAccountProvisioner::new(&deployment),
        "mimi-second-room-owner",
        "ak:device:01904100-0000-7000-8000-000000002882",
    )
    .await?;
    let public = deployment.station.sdk()?;
    let station = arkret_models_discovery::StationConnectionBinding::from_description(
        &deployment.station.base_url(),
        &public.describe().await?,
        true,
    )?;
    ensure!(
        &station.service_id == deployment.station.service_id(),
        "local Station identity differs from its description"
    );
    let directory = public
        .mimi_provider_directory_from_own_station(
            &station,
            None,
            &[],
            chrono::Duration::minutes(5),
            arkret_http_client::mimi_directory::OutboundPolicy::local_development(),
        )
        .await?;
    let provider = directory.directory().mimi.provider_id.as_str();
    let first_scope = verify_room(
        &deployment.station,
        &first,
        provider,
        "MIMI native room one",
    )
    .await?;
    let second_scope = verify_room(
        &deployment.station,
        &second,
        provider,
        "MIMI native room two",
    )
    .await?;
    ensure!(
        first_scope != second_scope
            && first_scope.canonical_mls_group_id()? != second_scope.canonical_mls_group_id()?,
        "independent Rooms require distinct native groups"
    );
    Ok(())
}
