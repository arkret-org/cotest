//! Registered Watch commands with an actually provisioned and paired Agent.
use arkret_models_applet::exact_current_state::{
    ExactCurrentState, ExactCurrentStateReadResponseBody,
};
use arkret_models_collaboration::events_payloads::strand::{
    StrandWatchExpectedValue, StrandWatchSetPayload,
};
use arkret_models_collaboration::strand_watch_operations::StrandWatchValue;
use arkret_wire::{EventKind, StrandWatchLevel};

use super::*;
use crate::scenarios::human_device_producer_live::grant_realm_actions;
use crate::scenarios::strand_watch_live::WatchTarget;

pub async fn run_registered_agent_watch_live() -> Result<()> {
    let name = "registered-agent-watch-live";
    let Some(db) = database(name)? else {
        return Ok(());
    };
    let issuer = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let mut env = station_env(&db.connect_url, &issuer);
    env.push((
        "RUST_LOG".to_owned(),
        "coland_storage_postgres=debug,coland_http=debug".to_owned(),
    ));
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(name, &[env]).await?
    else {
        return skip_or_fail(name, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (controller, account) =
        standard_client(station, &issuer, "watch-controller", CONTROLLER_DEVICE).await?;
    let mut operations = runtime_operations().to_vec();
    operations.extend([
        "ak.self.events.command.submit.v1",
        "ak.self.committed_event.read.scan.v1",
        "ak.self.committed_event.stream.subscribe.v1",
        "ak.strand.watch.set",
        "ak.event.read",
        "ak.object.read",
        "ak.strand.read",
        "ak.self.current_state.read.exact.v1",
    ]);
    let created = controller
        .create_realm_with(json!({
            "title":"Agent Watch", "summary":"Own current Watch", "public":false,
            "join_rule":"public", "plaintext_visible_services":[station.service_id()]
        }))
        .await?;
    let realm: RealmId = created["realm_id"].as_str().context("Realm id")?.parse()?;
    let mut scope = requested_scope(&operations)?;
    scope.resources.push(serde_json::from_value(
        json!({"kind":"realm","realm_id":realm}),
    )?);
    scope.resources.push(serde_json::from_value(
        json!({"kind":"strand","realm_id":realm,
        "resource_ref":controller.default_strand_id(realm.as_str())?}),
    )?);
    let agent = AgentRuntimeSession::establish_observed(
        station,
        AgentSessionIssuer::Fixture(&issuer),
        &controller,
        &account,
        "watch-agent",
        scope,
        None,
    )
    .await?;
    let view = controller
        .sdk()
        .agent_get(agent.agent_account.principal_id.as_str())
        .await?;
    let key_state = view.key_state.context("active Agent key state")?;
    key_state.validate_signer_evidence_delivery()?;
    let Some(arkret_wire::CommittedEventView::Full(source)) =
        key_state.current_key_authorization.as_deref()
    else {
        bail!("active Agent view omitted its accepted authorize original");
    };
    ensure!(
        source.event.actor_id.as_account_id() == Some(&agent.agent_account)
            && source.event.event_id == agent.key_authorization,
        "controller view did not bind the actual paired Agent authorization"
    );
    let mut missing_source = key_state.clone();
    missing_source.current_key_authorization = None;
    ensure!(
        missing_source.validate_signer_evidence_delivery().is_err(),
        "compact-only Agent source bypassed validation"
    );
    let mut wrong_expiry = key_state.clone();
    wrong_expiry.active_authorizations.make_present()[0].expires_at =
        Some(arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours(1));
    ensure!(
        wrong_expiry.validate_signer_evidence_delivery().is_err(),
        "Agent current source did not bind the active authorization expiry"
    );
    let mut tampered_source = key_state.clone();
    if let Some(arkret_wire::CommittedEventView::Full(source)) =
        tampered_source.current_key_authorization.as_deref_mut()
    {
        source.event.payload.insert(
            "audience".to_owned(),
            json!(["ak:did_core:web:other.example"]),
        );
    }
    ensure!(
        tampered_source.validate_signer_evidence_delivery().is_err(),
        "mutated authorize original retained an accepted Agent source"
    );
    let generation: EventId = created["event_response"]["commits"]
        .as_array()
        .and_then(|v| v.last())
        .and_then(|v| v["event_id"].as_str())
        .context("creator generation")?
        .parse()?;
    let mut joined = MembershipPayload::join(
        realm.clone(),
        ActorId::account(agent.agent_account.clone()),
        "controller admits its Agent",
    );
    joined.agent_controller_binding = Some(AgentControllerMembershipBinding {
        controller_account_id: account.clone(),
        controller_membership_generation_ref: generation,
        controller_terminal_event_ref: None,
    });
    let accepted = controller
        .submit_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            joined.to_value()?,
        )
        .await?;
    ensure!(
        accepted["status"] == "committed",
        "Agent membership not accepted: {accepted}"
    );
    grant_realm_actions(
        &controller,
        station,
        realm.as_str(),
        &agent.agent_account,
        &["ak.strand.watch.set"],
    )
    .await?;
    let public_mode = arkret_models_collaboration::agent_interaction::AgentInteractionSetPayload {
        agent_account_id: agent.agent_account.clone(),
        interaction_mode:
            arkret_models_collaboration::agent_interaction::AgentInteractionMode::Public,
        expected_commit_id: None,
    };
    let mode: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
        controller
            .submit_event(
                realm.as_str(),
                EventKind::AgentInteractionSet.as_str(),
                serde_json::to_value(&public_mode)?,
            )
            .await?,
    )?;
    let arkret_wire::AuthoritySubmitResponseBody::Accepted {
        commit: public_commit,
        ..
    } = mode
    else {
        bail!("Public mode not accepted");
    };
    let strand = controller.default_strand_id(realm.as_str())?;

    let watcher = ActorId::account(agent.agent_account.clone());
    let strand: arkret_wire::StrandId = strand.parse()?;
    let request = WatchTarget {
        realm_id: realm.clone(),
        strand_id: strand.clone(),
        watcher_actor_id: watcher.clone(),
    }
    .request();
    let payload = StrandWatchSetPayload::set(strand.clone(), StrandWatchLevel::All, None);
    let event = agent
        .runtime
        .author_event(
            realm.as_str(),
            EventKind::StrandWatchSet.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    let accepted = agent.runtime.submit_authored_event(&event).await?;
    ensure!(
        accepted["status"] == "committed",
        "Agent own Watch was not accepted: {accepted}"
    );
    let current = agent.runtime.sdk().exact_current_state(&request, 0).await?;
    current
        .validate_for_request(&request, 0)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&current, ExactCurrentStateReadResponseBody::Present { current_state: ExactCurrentState::StrandWatch(current_state), .. } if current_state.value == StrandWatchValue::Set(StrandWatchExpectedValue { level: StrandWatchLevel::All, level_public: None })),
        "Agent own Watch did not retain its current value"
    );
    let clear = StrandWatchSetPayload::clear(strand).with_expected_value(StrandWatchValue::Set(
        StrandWatchExpectedValue {
            level: StrandWatchLevel::All,
            level_public: None,
        },
    ));
    let event = agent
        .runtime
        .author_event(
            realm.as_str(),
            EventKind::StrandWatchSet.as_str(),
            serde_json::to_value(clear)?,
        )
        .await?;
    let accepted = agent.runtime.submit_authored_event(&event).await?;
    ensure!(
        accepted["status"] == "committed",
        "Agent own Watch clear was not accepted: {accepted}"
    );
    let current = agent.runtime.sdk().exact_current_state(&request, 0).await?;
    current
        .validate_for_request(&request, 0)
        .map_err(anyhow::Error::msg)?;
    ensure!(
        matches!(&current, ExactCurrentStateReadResponseBody::Present { current_state: ExactCurrentState::StrandWatch(current_state), .. } if current_state.value == StrandWatchValue::Cleared(())),
        "Agent own Watch clear became absence"
    );
    let _ = public_commit;
    Ok(())
}
