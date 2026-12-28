//! Private collaboration requires a fresh project head. The owner's retained
//! history remains readable after the independent project Station goes offline.
use std::cell::OnceCell;

use arkret_models_collaboration::agent_operations::SidecarView;
use arkret_models_collaboration::sidecar::SidecarAccessReadiness;
use arkret_models_crypto::ContentRootContext;

use super::*;
use crate::harness::deployment::ActualAgentDeployment;
use crate::scenarios::_helpers::acceptance_footprint::acceptance_rows;
use crate::scenarios::human_device_producer_live::{
    ensure_commit_signed_by, ensure_same_commit, wait_for_committed,
};

pub(super) async fn replicated_enrollment(
    controller: &Member,
    governor: &ActualAgentDeployment,
    sidecar: &RealmId,
    enrolled: &arkret_wire::StreamCommit,
    original: &Event,
    controller_join: &EventId,
) -> Result<SidecarView> {
    ensure_commit_signed_by(enrolled, &governor.station)?;
    for client in [&governor.controller, &controller.client] {
        let held = wait_for_committed(client, &original.event_id).await?;
        ensure_same_commit(enrolled, &held)?;
        ensure!(held.reducer_input() == Some(original));
    }
    // Replication can advance before the next independent signed head batch.
    // No private operation asks G for an on-demand freshness proof.
    tokio::time::timeout(Duration::from_secs(90), async {
        loop {
            let view = controller.client.sdk().sidecar_get(sidecar).await?;
            if let Some([entry]) = view.current_permissions.as_deref() {
                ensure!(
                    &entry.controller_join_event_id == controller_join
                        && entry.agent_join_event_id == original.event_id
                        && entry.permission_commit_id.is_none()
                        && !entry.reply_allowed,
                    "private reader does not match the replicated membership generation"
                );
                return Ok(view);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .context("project subscription did not cover the accepted Agent membership")?
}

pub(super) fn check_scope(
    claims: &arkret_models_identity::SessionGrantMetadata,
    agent: &AgentRuntimeSession,
    project: &RealmId,
    writable: bool,
) -> Result<()> {
    let scope = claims.scope_details.as_ref().context("private scope")?;
    let selected = std::slice::from_ref(project);
    let permits = |action: &str| claims.scopes.iter().any(|v| v == action);
    ensure!(
        claims.account_id == agent.agent_account
            && scope.controller_principal_id == agent.controller_account.principal_id
            && scope.agent_key_authorization_ref == agent.key_authorization
            && scope.realm_ids.as_slice() == selected
            && scope.resources.realm_ids.as_slice() == selected
            && scope.strand_ids.is_empty()
            && scope.resources.strand_ids.is_empty()
            && scope.constraints.allowed_strand_ids.is_none()
            && scope.capability_grant_refs.is_empty()
            && permits("ak.event.read")
            && permits(ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1)
            && !permits("ak.message.create")
            && permits(arkret_wire::CapabilityActionId::SIDECAR_WRITE) == writable,
        "Agent session does not match the exact private reader and project"
    );
    Ok(())
}

#[derive(Default)]
pub(super) struct PendingRoot(OnceCell<ContentRootContext>);

#[async_trait::async_trait(?Send)]
impl JoinObserver for PendingRoot {
    async fn before_consume(
        &self,
        _controller: &Member,
        agent: &AgentRuntimeSession,
        _controller_group: &mut arkret::ArkretMlsGroup,
        agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        durable_state_path: &std::path::Path,
    ) -> Result<()> {
        ensure!(
            durable_state_path.is_file(),
            "Welcome not durable before consume"
        );
        agent_group.verify_installed_historical_base(accepted, &accepted.event.event_id)?;
        let context = crate::harness::content::root_context(
            &agent.runtime,
            agent_group,
            &accepted.event.event_id,
        )
        .await
        .context("verify Agent handshake before its history floor advances")?;
        context.validate()?;
        ensure!(
            context.epoch == agent_group.epoch()
                && context.cipher_suite == agent_group.group_ciphersuite_canonical_id()?
                && context.backup_strategy_ref == accepted.event.require_realm_id()?.event_id()
        );
        ensure!(self.0.set(context).is_ok(), "unexpected second Welcome");
        Ok(())
    }
}

impl PendingRoot {
    pub(super) fn into_context(
        self,
        accepted: &arkret_wire::CommittedEventFullView,
    ) -> Result<ContentRootContext> {
        let context = self
            .0
            .into_inner()
            .context("missing pre-consume Agent context")?;
        ensure!(
            context.group_state_ref == accepted.event.event_id
                && context.effective_scope == accepted.event.scope_ref
        );
        Ok(context)
    }
}

pub(super) fn assert_suspended_collaboration(view: &SidecarView) -> Result<()> {
    ensure!(
        view.access_readiness == SidecarAccessReadiness::EpochUpdateRequired
            && view.current_permissions.is_none()
            && view.effective_endpoints.is_empty(),
        "expired project authority still permits private collaboration"
    );
    Ok(())
}

pub(super) async fn expire_and_refuse_attach(
    governor: &mut ActualAgentDeployment,
    home: &ActualAgentDeployment,
    sidecar: &RealmId,
    strand: &arkret_wire::StrandId,
    attachment: &Event,
) -> Result<()> {
    governor.station.stop_external_process().await?;
    governor.coauth.kill_immediately()?;
    let budget = arkret_wire::ProtocolTimeToleranceScenario::ProjectHeadFreshness
        .rule()
        .max_elapsed_ms
        .context("project head request budget")?;
    tokio::time::sleep(Duration::from_millis(u64::try_from(budget)?) + Duration::from_secs(1))
        .await;
    let client = &home.controller;
    let before = client.sdk().sidecar_get(sidecar).await?;
    assert_suspended_collaboration(&before)?;
    // An exact replay would be entitled to its old receipt. This is a new
    // revision of the verified placement and requires current project access.
    let revision = crate::harness::event_envelope_for_device(
        &client.actor,
        &client.device_id,
        &home.account.station_id,
        sidecar.as_str(),
        arkret_wire::EventKind::SidecarContextAttach.as_str(),
        json!({
            "source_context_ref":{"kind":"strand","strand_id":strand},
            "revision":2,
            "predecessor_event_id":attachment.event_id,
        }),
    );
    let database = home
        .station
        .owned_database_url()
        .context("H durable store")?;
    let cut = acceptance_rows(database).await?;
    let problem = crate::harness::expect_api_error(
        client.post("/_arkret/self/events").canonical_json(
            &arkret_wire::EventAdmissionSubmission::new(revision.clone()),
        )?,
        StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
    )
    .await?;
    problem.validate()?;
    ensure!(
        acceptance_rows(database).await? == cut,
        "refused placement changed accepted history, projections or outboxes"
    );
    crate::harness::expect_api_error(
        client.get(&format!(
            "/_arkret/self/committed-events/{}",
            revision.event_id
        )),
        StatusCode::NOT_FOUND,
        arkret_wire::ErrorCode::NOT_FOUND,
    )
    .await?;
    println!(
        "[home-sidecar] expired project head refused a new attachment with 503 and no accepted writes"
    );
    Ok(())
}
