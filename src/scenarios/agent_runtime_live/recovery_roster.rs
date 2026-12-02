//! A replacement runtime re-enters an existing group at a separate governor.
use arkret_models_collaboration::authority_commit::HistoricalProducerSignerFact;
use arkret_models_collaboration::events_payloads::MlsCommitPayload;
use arkret_models_collaboration::session_grants::RequestedAgentSessionGrantScope;
use arkret_models_crypto::{ContentRecoveryBinding, ContentRecoveryInventory};
use arkret_wire::{CommittedEventFullView, EventKind, MlsGroupValue};

use super::*;
use crate::harness::CanonicalJsonBody as _;
use crate::scenarios::human_device_producer_live as human;
use crate::scenarios::mls_lifecycle_live::{Member, accepted_full_view};

pub(super) fn operations() -> Vec<&'static str> {
    vec![
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_UPLOAD_CREATE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_READ_CLAIM_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
        ServiceOperationId::SELF_ACCOUNT_STREAM_SUBSCRIBE_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        ServiceOperationId::SELF_REALM_READ_STREAMS_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_READ_MANIFEST_HEAD_V1,
        ServiceOperationId::SELF_MLS_READ_ROSTER_AUTHORITY_V1,
        ServiceOperationId::SELF_MLS_READ_GROUP_STATE_MATERIAL_V1,
        ServiceOperationId::SELF_BLOB_UPLOAD_CREATE_V1,
        "ak.event.read",
    ]
}

pub(super) struct Realm {
    governor: ActualAgentDeployment,
    pub realm: RealmId,
    controller_join: EventId,
    pub(super) deferred_realm: RealmId,
    deferred_controller_join: EventId,
    controller_pcr: RealmId,
}

pub(super) struct Joined {
    pub realm: Realm,
    add: CommittedEventFullView,
    established: arkret::ArkretMlsGroup,
}

use crate::scenarios::cross_station_mls_welcome::queue_isolation::InterruptedJoin;

struct AgentWelcomeRead<'a> {
    deferred: arkret_wire::MlsWelcomeDelivery,
    outage: std::cell::RefCell<Option<AgentQueueOutage<'a>>>,
}

struct AgentQueueOutage<'a> {
    home: &'a mut crate::harness::ArkretServer,
    governor: &'a mut crate::harness::ArkretServer,
    join: InterruptedJoin,
}

#[async_trait::async_trait(?Send)]
impl crate::scenarios::sidecar_authority_live::private_reply::JoinObserver
    for AgentWelcomeRead<'_>
{
    async fn before_consume(
        &self,
        _controller: &Member,
        agent: &AgentRuntimeSession,
        _controller_group: &mut arkret::ArkretMlsGroup,
        _agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &CommittedEventFullView,
        _durable_state_path: &std::path::Path,
    ) -> Result<()> {
        use crate::scenarios::cross_station_mls_welcome::{
            acknowledge_welcomes, subscribed_welcome_token_excluding,
        };
        use crate::scenarios::mls_lifecycle_live::recipient_welcomes;
        let (items, list_token) = recipient_welcomes(&agent.runtime).await?;
        let [welcome] = items.as_slice() else {
            anyhow::bail!("expected only the healthy group's native Welcome");
        };
        ensure!(welcome.commit_event_ref == accepted.event.event_id);
        let token =
            subscribed_welcome_token_excluding(&agent.runtime, welcome, &self.deferred).await?;
        let outage = self
            .outage
            .borrow_mut()
            .take()
            .context("original queue outage")?;
        outage.governor.stop_external_process().await?;
        outage.home.restart_external_process().await?;
        ensure!(recipient_welcomes(&agent.runtime).await?.0 == items);
        outage.join.restore().await?;
        let (restored, _) = recipient_welcomes(&agent.runtime).await?;
        ensure!(restored == [welcome.clone(), self.deferred.clone()]);
        ensure!(acknowledge_welcomes(&agent.runtime, &token).await? == 1);
        ensure!(acknowledge_welcomes(&agent.runtime, &token).await? == 0);
        ensure!(acknowledge_welcomes(&agent.runtime, &list_token).await? == 0);
        let (remaining, last) = recipient_welcomes(&agent.runtime).await?;
        ensure!(remaining.as_slice() == std::slice::from_ref(&self.deferred));
        ensure!(acknowledge_welcomes(&agent.runtime, &last).await? == 1);
        outage.governor.start_external_process().await?;
        outage.home.restart_external_process().await?;
        ensure!(acknowledge_welcomes(&agent.runtime, &last).await? == 0);
        ensure!(recipient_welcomes(&agent.runtime).await?.0.is_empty());
        Ok(())
    }
}

impl Realm {
    pub(super) async fn create(
        home: &ActualAgentDeployment,
        governor: ActualAgentDeployment,
    ) -> Result<Self> {
        let (realm, controller_join) =
            Self::create_membership(home, &governor, "Agent recovery roster").await?;
        let (deferred_realm, deferred_controller_join) =
            Self::create_membership(home, &governor, "Deferred Agent Welcome").await?;
        Ok(Self {
            governor,
            realm,
            controller_join,
            deferred_realm,
            deferred_controller_join,
            controller_pcr: home
                .controller
                .principal
                .as_ref()
                .context("controller PCR")?
                .pcr_realm_id
                .clone(),
        })
    }

    async fn create_membership(
        home: &ActualAgentDeployment,
        governor: &ActualAgentDeployment,
        title: &str,
    ) -> Result<(RealmId, EventId)> {
        let project = governor.controller.create_realm_with(json!({"title":title,"public":false,
            "join_rule":"public","plaintext_visible_services":[home.station.service_id(),governor.station.service_id()]})).await?;
        let realm: RealmId = serde_json::from_value(project["realm_id"].clone())?;
        let controller = cross_station_agent_join::controller_join(home, governor, &realm).await?;
        governor
            .controller
            .grant_realm_actions_to_client(realm.as_str(), &home.controller, &["ak.event.read"])
            .await?;
        Ok((realm, controller.event_ref))
    }

    pub(super) async fn join(
        mut self,
        home: &mut ActualAgentDeployment,
        agent: &mut AgentRuntimeSession,
        ops: &[&str],
    ) -> Result<Joined> {
        let governor = &self.governor;
        let member = Member::from_client(governor.controller.clone(), governor.account.clone())?;
        for (realm, controller_join) in [
            (&self.deferred_realm, &self.deferred_controller_join),
            (&self.realm, &self.controller_join),
        ] {
            let event =
                cross_station_agent_join::agent_join_event(home, agent, realm, controller_join)
                    .await?;
            let accepted = human::submit_and_expect_commit(
                &home.controller,
                &home.account,
                &home.controller.device_id,
                &event,
            )
            .await?;
            human::ensure_commit_signed_by(&accepted, &governor.station)?;
        }
        let mut realm_ids = vec![self.realm.clone(), self.deferred_realm.clone()];
        realm_ids.sort();
        let (grant, request) = coauth_session_evidence::issue_runtime_session_outcome(
            &home.station,
            home.coauth.base_url(),
            &home.coauth.pg.connect_url,
            &agent.agent_account.principal_id,
            &agent.key_authorization,
            &agent.verification_method,
            &agent.runtime_key,
            ops,
            RequestedAgentSessionGrantScope {
                realm_ids,
                strand_ids: vec![],
                track_names: vec![],
            },
        )
        .await?;
        let fragment = agent
            .verification_method
            .as_str()
            .split_once('#')
            .context("accepted Agent method")?
            .1;
        agent.runtime = home
            .station
            .client_with_issued_agent_session(
                agent.agent_did.as_str(),
                fragment,
                agent.runtime_key.clone(),
                home.coauth.base_url(),
                request,
                grant,
            )
            .await?;
        let (mut first_group, first_genesis, ..) =
            crate::conformance::recovery_transaction_faults::activate_recovery_group(
                &member,
                &self.deferred_realm,
            )
            .await?;
        let (first_add, _) =
            crate::scenarios::sidecar_authority_live::private_reply::join_agent_and_consume(
                &member,
                agent,
                &mut first_group,
                &first_genesis,
                None,
                false,
            )
            .await?;
        let (mut first_page, _) =
            crate::scenarios::mls_lifecycle_live::recipient_welcomes(&agent.runtime).await?;
        ensure!(first_page.len() == 1);
        let deferred = first_page
            .pop()
            .context("unacknowledged original Agent Welcome")?;
        ensure!(deferred.commit_event_ref == first_add.event.event_id);
        let join = InterruptedJoin::interrupt(
            home.station
                .owned_database_url()
                .context("owned Agent recipient database")?,
            &deferred,
        )
        .await?;
        ensure!(
            crate::scenarios::mls_lifecycle_live::recipient_welcomes(&agent.runtime)
                .await?
                .0
                .is_empty()
        );
        let observer = AgentWelcomeRead {
            deferred,
            outage: std::cell::RefCell::new(Some(AgentQueueOutage {
                home: &mut home.station,
                governor: &mut self.governor.station,
                join,
            })),
        };
        let (mut group, genesis, ..) =
            crate::conformance::recovery_transaction_faults::activate_recovery_group(
                &member,
                &self.realm,
            )
            .await?;
        let (add, _) =
            crate::scenarios::sidecar_authority_live::private_reply::join_agent_and_consume(
                &member,
                agent,
                &mut group,
                &genesis,
                Some(&observer),
                false,
            )
            .await
            .context("governor adds the original runtime with H's signed claim")?;
        drop(observer);
        Ok(Joined {
            realm: self,
            add,
            established: group,
        })
    }
}

impl Joined {
    pub(super) async fn recover(
        mut self,
        agent: &AgentRuntimeSession,
        inventory: &ContentRecoveryInventory,
    ) -> Result<()> {
        let governor = &self.realm.governor;
        ensure!(
            inventory
                .entries
                .iter()
                .any(|entry| entry.effective_scope
                    == ScopeRef::realm(self.realm.deferred_realm.clone())),
            "second remote Agent group missing from the replacement inventory"
        );
        let RekeyedRuntime {
            mut group,
            external,
            removed,
            middle,
        } = replace_runtime_leaf(governor, agent, inventory, &self.add, &mut self.established)
            .await?;
        let actor = ActorId::account(agent.agent_account.clone());
        let scope = self.add.event.scope_ref.clone();
        let entry = inventory
            .entries
            .iter()
            .find(|e| e.effective_scope == scope)
            .context("remote Agent inventory item")?;
        let [old] = entry.old_leaves.as_slice() else {
            bail!("expected only the superseded runtime")
        };
        let endpoint = arkret::MlsEndpointIdentity::agent_runtime(
            agent.agent_account.principal_id.clone(),
            agent.verification_method.clone(),
            agent.key_authorization.clone(),
        )?;
        for (client, caller, verifier) in [
            (&agent.runtime, actor.clone(), &mut group),
            (
                &governor.controller,
                ActorId::account(governor.account.clone()),
                &mut self.established,
            ),
        ] {
            let req = arkret::MlsMemberRosterAuthorityReadRequestBody {
                realm_id: self.realm.realm.clone(),
                effective_scope: scope.clone(),
                mls_group_id: scope.canonical_mls_group_id()?,
                target_commit_event_ref: removed.event.event_id.clone(),
                target_epoch: middle.epoch + 1,
                caller_actor_id: caller,
                cursor: None,
            };
            let page = client.sdk().self_mls_roster_authority(&req).await?;
            let [
                arkret::MlsRosterRecord::Genesis { .. },
                arkret::MlsRosterRecord::Add { .. },
                record @ arkret::MlsRosterRecord::Recovery {
                    commit_event,
                    covering_commit,
                    producer_signer_fact: HistoricalProducerSignerFact::AgentRuntime(fact),
                    recovery_source,
                    ..
                },
            ] = page.roster.records.as_slice()
            else {
                bail!("runtime recovery roster omitted its native signer evidence")
            };
            let keys = page
                .recovery_signing_keys
                .as_deref()
                .context("home key projection")?;
            let [key] = keys else {
                bail!("expected one recovery signing key")
            };
            ensure!(
                commit_event == &external.event
                    && covering_commit == &external.commit
                    && fact.actor_id == actor
                    && fact.verification_method == agent.verification_method
                    && fact.authorization_event_ref == agent.key_authorization
                    && fact.public_key_base64url == inventory.replacement.signature_key_base64url
                    && key.public_key_base64url.as_str() == fact.public_key_base64url
                    && key.record_digest.as_str() == arkret_canonical::canonical_sha256(record)?
                    && recovery_source.attestation.replacement == inventory.replacement
                    && recovery_source.origin_resolution.service_id
                        == agent.agent_account.station_id
            );
            let peer = arkret::verify_mls_member_roster_authority_pages(
                std::slice::from_ref(&page),
                &req,
            )?;
            let first = client
                .sdk()
                .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
                    &peer,
                    &page.roster.manifest,
                ))
                .await?;
            let encoded = arkret_canonical::canonical_json_string(record)?;
            ensure!(
                !encoded.contains(self.realm.controller_pcr.as_str())
                    && !encoded.contains("requested_scope_disclosure")
                    && !encoded.contains("history_custody")
            );
            let arkret::MlsRosterRecord::Recovery {
                producer_signer_fact,
                ..
            } = record
            else {
                unreachable!()
            };
            arkret_identity::account_device_signer_evidence::verify_historical_producer_event_signature(
                commit_event, producer_signer_fact, commit_event.event_id.digest_suite_code().digest_suite(),
            )?;
            let base_material = client
                .sdk()
                .self_mls_group_state_material(&arkret::mls_roster_recovery_material_request(
                    record, &peer,
                )?)
                .await?;
            arkret::verify_mls_recovery_roster_path(record, &base_material)?;
            let materials =
                std::collections::BTreeMap::from([(commit_event.event_id.clone(), base_material)]);
            ensure!(
                arkret::install_verified_mls_self_roster_bindings_with_recovery(
                    verifier,
                    std::slice::from_ref(&page),
                    &req,
                    &first,
                    &Default::default()
                )
                .is_err()
            );
            let mut wrong = page.clone();
            wrong
                .recovery_signing_keys
                .as_mut()
                .context("projected keys")?[0]
                .public_key_base64url =
                arkret_wire::Base64UrlString::new(old.endpoint.signature_key_base64url.clone())
                    .map_err(anyhow::Error::msg)?;
            ensure!(
                arkret::install_verified_mls_self_roster_bindings_with_recovery(
                    verifier,
                    &[wrong],
                    &req,
                    &first,
                    &materials
                )
                .is_err()
            );
            arkret::install_verified_mls_self_roster_bindings_with_recovery(
                verifier,
                &[page],
                &req,
                &first,
                &materials,
            )
            .map_err(anyhow::Error::msg)?;
            let leaves = verifier.verified_leaf_bindings()?;
            ensure!(
                leaves.len() == 2
                    && leaves
                        .iter()
                        .any(|l| l.actor_id == actor && l.endpoint == endpoint)
                    && leaves.iter().all(|l| l.leaf_index != old.leaf_index)
            );
        }
        Ok(())
    }
}

pub(super) struct RekeyedRuntime {
    pub group: arkret::ArkretMlsGroup,
    pub external: CommittedEventFullView,
    pub removed: CommittedEventFullView,
    pub middle: MlsGroupValue,
}

/// Both the local Agent PCR and a remote collaboration Realm use the same
/// superseding native runtime and the original member's accepted MLS state.
pub(super) async fn replace_runtime_leaf(
    governor: &ActualAgentDeployment,
    agent: &AgentRuntimeSession,
    inventory: &ContentRecoveryInventory,
    add: &CommittedEventFullView,
    established: &mut arkret::ArkretMlsGroup,
) -> Result<RekeyedRuntime> {
    let scope = add.event.scope_ref.clone();
    let actor = ActorId::account(agent.agent_account.clone());
    let entry = inventory
        .entries
        .iter()
        .find(|e| e.effective_scope == scope)
        .context("remote Agent inventory item")?;
    let [old] = entry.old_leaves.as_slice() else {
        bail!("expected only the superseded runtime")
    };
    ensure!(old.endpoint.actor_id == actor && entry.base_group_state_ref == add.event.event_id);
    let base = super::content_mls_evidence::current_group(&governor.controller, &scope).await?;
    let material =
        crate::scenarios::call_recording_live::material_request_for_actor(&actor, &base, add)?;
    if scope == ScopeRef::realm(agent.agent_pcr.clone()) {
        let mut wrong = material.clone();
        wrong.target_commit_event_ref = entry.genesis_event_ref.clone();
        let rejection = agent
            .runtime
            .post("/_arkret/self/mls/group-state-material/query")
            .canonical_json(&wrong)?
            .send()
            .await?;
        ensure!(
            rejection.status() == StatusCode::NOT_FOUND,
            "replacement public material must bind the inventoried predecessor: {}",
            rejection.status()
        );
        let body = rejection.bytes().await?;
        ensure!(
            !String::from_utf8_lossy(&body).contains("group_info_base64url"),
            "denied predecessor disclosed MLS bytes"
        );
    }
    let public = agent
        .runtime
        .sdk()
        .self_mls_group_state_material(&material)
        .await?;
    let recovery = ContentRecoveryBinding {
        replacement: inventory.replacement.clone(),
        authorization_event_ref: agent.key_authorization.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
        base_group_state_ref: add.event.event_id.clone(),
        expected_epoch: base.epoch,
    };
    let binding = next_binding(&base)?;
    let identity = arkret::ArkretMlsIdentity::new_agent(
        actor.clone(),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
        arkret::ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
    )?;
    let candidate = arkret::PreparedMlsRecoveryExternalCommit::prepare(
        identity, add, &public, &base, &recovery, &binding,
    )?;
    let external = publish(
        agent,
        &base,
        candidate.commit(),
        binding,
        recovery.clone(),
        candidate.public_group_state_bytes()?,
    )
    .await?;
    human::ensure_commit_signed_by(&external.commit, &governor.station)?;
    let mut bindings = established.verified_leaf_bindings()?;
    let (info, tree) = candidate.public_group_state_bytes()?;
    let new_leaf = arkret::MlsPublicGroupTracker::from_external(
        &info,
        &tree,
        scope.canonical_mls_group_id()?.as_str(),
        base.epoch + 1,
    )?
    .leaves()?
    .into_iter()
    .find(|l| {
        l.actor_id == actor
            && l.signature_key.as_str() == inventory.replacement.signature_key_base64url
    })
    .context("signed replacement leaf")?;
    let endpoint = arkret::MlsEndpointIdentity::agent_runtime(
        agent.agent_account.principal_id.clone(),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
    )?;
    bindings.push(arkret::MlsVerifiedLeafBinding {
        leaf_index: new_leaf.leaf_index,
        actor_id: actor.clone(),
        endpoint: endpoint.clone(),
        signature_key: new_leaf.signature_key,
        device_authorize_event_id: None,
    });
    let mut group = candidate.install_accepted(&external, bindings)?;
    let middle = super::content_mls_evidence::current_group(&governor.controller, &scope).await?;
    ensure!(
        middle.current_mls_commit_event_ref == external.event.event_id
            && middle.epoch == base.epoch + 1
    );
    established.install_accepted_commit(&external, &base)?;
    let binding = next_binding(&middle)?;
    let removal = group
        .remove_members_by_leaf_indices_with_governance_binding(&[old.leaf_index], &binding)?;
    let material = group.pending_public_group_state_bytes(&removal.commit, &binding)?;
    let removed = publish(
        agent,
        &middle,
        &removal.commit,
        binding,
        ContentRecoveryBinding {
            base_group_state_ref: external.event.event_id.clone(),
            expected_epoch: middle.epoch,
            ..recovery
        },
        material,
    )
    .await?;
    human::ensure_commit_signed_by(&removed.commit, &governor.station)?;
    group.install_accepted_commit(&removed, &middle)?;
    established.install_accepted_commit(&removed, &middle)?;
    Ok(RekeyedRuntime {
        group,
        external,
        removed,
        middle,
    })
}

fn next_binding(base: &MlsGroupValue) -> Result<arkret::MlsGovernanceBindingPayload> {
    Ok(arkret::MlsGovernanceBindingPayload::new(
        base.effective_scope.clone(),
        Some(base.current_mls_commit_event_ref.clone()),
        base.epoch,
        base.epoch + 1,
        base.current_key_access_revision,
    )?)
}

async fn publish(
    agent: &AgentRuntimeSession,
    base: &MlsGroupValue,
    handshake: &arkret::MlsCommitEnvelope,
    binding: arkret::MlsGovernanceBindingPayload,
    recovery: ContentRecoveryBinding,
    public: (Vec<u8>, Vec<u8>),
) -> Result<CommittedEventFullView> {
    let info = super::direct_mls_evidence::blob(&agent.runtime, &public.0).await?;
    let tree = super::direct_mls_evidence::blob(&agent.runtime, &public.1).await?;
    let payload = MlsCommitPayload::new(
        base.current_mls_commit_event_ref.clone(),
        base.current_key_access_revision,
        handshake,
        binding,
        info,
        tree,
    )?
    .with_recovery_binding(recovery)?;
    let event = agent.author_scoped_event(
        EventKind::MlsCommit,
        base.effective_scope.clone(),
        serde_json::to_value(payload)?,
        vec![],
    )?;
    let submission = arkret_wire::MlsCommitSubmission {
        commit_event: event.clone(),
        welcomes: vec![],
        approval_signatures: None,
        recovery_source: None::<arkret_wire::NoRecoverySource>,
        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
    };
    let result: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            agent
                .runtime
                .post("/_arkret/self/events")
                .canonical_json(&submission)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        status: AuthorityCommitStatus::Committed,
        commit,
    } = result
    else {
        bail!("runtime recovery Commit was not accepted")
    };
    let original = accepted_full_view(&agent.runtime, &event.event_id).await?;
    ensure!(original.event == event && original.commit == commit);
    Ok(original)
}
