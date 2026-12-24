//! A replacement runtime re-enters an existing group at a separate governor.
use arkret_models_crypto::{ContentRecoveryBinding, ContentRecoveryInventory};
use arkret_models_kernel::authority_commit::HistoricalProducerSignerFact;
use arkret_models_kernel::events_payloads::mls::MlsCommitPayload;
use arkret_models_kernel::session_grants::RequestedAgentSessionGrantScope;
use arkret_wire::{CommittedEventFullView, EventKind, MlsGroupValue};

use super::*;
use crate::scenarios::human_device_producer_live as human;
use crate::scenarios::mls_lifecycle_live::{Member, accepted_full_view};

pub(super) fn operations() -> Vec<&'static str> {
    vec![
        ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
        ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_UPLOAD_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_CLAIM_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGE_DISPOSAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_KEYS_KEYPACKAGES_COMMAND_CONSUME_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
        ServiceOperationId::SELF_DEVICE_MESSAGES_COMMAND_ACK_V1,
        ServiceOperationId::SELF_REALM_STREAM_READ_LIST_V1,
        ServiceOperationId::SELF_REALM_STATE_SNAPSHOT_HEAD_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_ROSTER_AUTHORITY_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_GROUP_STATE_MATERIAL_READ_RESOLVE_V1,
        ServiceOperationId::SELF_MLS_RECOVERY_SCOPE_COMMAND_RECONCILE_V1,
        "ak.event.read",
    ]
}

pub(super) struct Realm {
    governor: ActualAgentDeployment,
    pub realm: RealmId,
    controller_join: EventId,
    controller_pcr: RealmId,
}

pub(super) struct Joined {
    pub realm: Realm,
    add: CommittedEventFullView,
    established: arkret::ArkretMlsGroup,
}

impl Realm {
    pub(super) async fn create(
        home: &ActualAgentDeployment,
        governor: ActualAgentDeployment,
    ) -> Result<Self> {
        let project = governor.controller.create_realm_with(json!({"title":"Agent recovery roster","public":false,
            "join_rule":"public","plaintext_visible_services":[home.station.service_id(),governor.station.service_id()]})).await?;
        let realm: RealmId = serde_json::from_value(project["realm_id"].clone())?;
        let controller = cross_station_agent_join::controller_join(home, &governor, &realm).await?;
        let grant = governor
            .controller
            .grant_realm_actions_to_client(realm.as_str(), &home.controller, &["ak.event.read"])
            .await?;
        let grant = arkret_identifiers::GrantId::new(grant)?;
        let grant_event = EventId::from_token_bytes(grant.token_bytes())?;
        let grant_view = human::wait_for_committed(&governor.controller, &grant_event).await?;
        human::wait_for_signed_member_cut(
            &home.controller,
            &governor.controller,
            governor.station.service_id(),
            realm.as_str(),
            grant_view.commit(),
        )
        .await
        .context("home installs the governing controller join and grant before Agent admission")?;
        Ok(Self {
            governor,
            realm,
            controller_join: controller.event_ref,
            controller_pcr: home
                .controller
                .principal
                .as_ref()
                .context("controller PCR")?
                .pcr_realm_id
                .clone(),
        })
    }

    pub(super) async fn join(
        self,
        home: &ActualAgentDeployment,
        agent: &mut AgentRuntimeSession,
        ops: &[&str],
    ) -> Result<Joined> {
        let governor = &self.governor;
        let member = Member::from_client(governor.controller.clone(), governor.account.clone())?;
        let event = cross_station_agent_join::agent_join_event(
            home,
            agent,
            &self.realm,
            &self.controller_join,
        )
        .await?;
        let accepted = human::submit_and_expect_commit(
            &home.controller,
            &home.account,
            &home.controller.device_id,
            &event,
        )
        .await?;
        human::ensure_commit_signed_by(&accepted, &governor.station)?;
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
                realm_ids: vec![self.realm.clone()],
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
        let (mut group, genesis, _, accepted_genesis) =
            crate::conformance::recovery_transaction_faults::activate_recovery_group(
                &member,
                &self.realm,
            )
            .await?;
        human::wait_for_signed_member_cut(
            &home.controller,
            &governor.controller,
            governor.station.service_id(),
            self.realm.as_str(),
            &accepted_genesis.commit,
        )
        .await
        .context("home member verifies the governing MLS Genesis before receiving its Welcome")?;
        let add_result =
            crate::scenarios::sidecar_authority_live::private_reply::join_agent_and_consume(
                &member, agent, &mut group, &genesis, None, false, false,
            )
            .await;
        if let Some(output) = std::env::var_os("COTEST_ROSTER_POSITION_RECEIPT") {
            let status = std::process::Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/scripts/roster_position_receipt.py"
                ))
                .arg(output)
                .env(
                    "ROSTER_HOME_DB",
                    home.station
                        .configured_database_url()
                        .context("home test database")?,
                )
                .env(
                    "ROSTER_GOVERNOR_DB",
                    governor
                        .station
                        .configured_database_url()
                        .context("governor test database")?,
                )
                .env("ROSTER_REALM", self.realm.as_str())
                .env("ROSTER_CONTROLLER", serde_json::to_string(&home.account)?)
                .env("ROSTER_AGENT", serde_json::to_string(&agent.agent_account)?)
                .status()
                .context("read roster position inventory")?;
            ensure!(status.success(), "roster position inventory unavailable");
        }
        let (add, _) =
            add_result.context("governor adds the original runtime with H's signed claim")?;
        eprintln!("authorized_roster_stage=original_welcome_consumed");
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
        recovery_reader: &TestActorClient,
        inventory: &ContentRecoveryInventory,
        check_incomplete_material: bool,
        unqualified_readers: &[&TestActorClient],
    ) -> Result<()> {
        let governor = &self.realm.governor;
        let scope = self.add.event.scope_ref.clone();
        let actor = ActorId::account(agent.agent_account.clone());
        let entry = inventory
            .entries
            .iter()
            .find(|e| e.effective_scope == scope)
            .context("remote Agent inventory item")?;
        crate::scenarios::_helpers::recovery_scope::reconcile_participating_scope(
            recovery_reader,
            inventory,
            entry,
        )
        .await?;
        let old = self
            .established
            .verified_leaf_bindings()?
            .into_iter()
            .find(|l| l.actor_id == actor)
            .context("expected old Agent leaf binding")?;
        let base = super::content_mls_evidence::current_group(&governor.controller, &scope)
            .await
            .context("governing member reads the current group before replacement")?;
        let public = agent
            .runtime
            .sdk()
            .self_mls_group_state_material(
                &crate::scenarios::call_recording_live::material_request_for_actor(
                    &actor, &base, &self.add,
                )?,
            )
            .await
            .context("current replacement reads the accepted public group material")?;
        let recovery = ContentRecoveryBinding {
            replacement: inventory.replacement.clone(),
            authorization_event_ref: agent.key_authorization.clone(),
            inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
            base_group_state_ref: self.add.event.event_id.clone(),
            expected_epoch: base.epoch,
        };
        let binding = next_binding(&base)?;
        let identity = arkret::ArkretMlsIdentity::new_agent(
            actor.clone(),
            agent.verification_method.clone(),
            agent.key_authorization.clone(),
            arkret::ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
        )?
        .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
        let candidate = arkret::PreparedMlsRecoveryExternalCommit::prepare(
            identity, &self.add, &public, &base, &recovery, &binding,
        )?;
        let external = publish(
            agent,
            &base,
            candidate.commit(),
            binding,
            recovery.clone(),
            candidate.public_group_state_bytes()?,
        )
        .await
        .context("current replacement publishes the recovery external Commit")?;
        human::ensure_commit_signed_by(&external.commit, &governor.station)?;
        let path = format!("/_arkret/self/committed-events/{}", external.event.event_id);
        for reader in unqualified_readers {
            let status = reader.get(&path).send().await?.status();
            ensure!(
                matches!(
                    status,
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
                ),
                "superseded or unrelated reader received recovery original status {status}"
            );
        }
        eprintln!("authorized_roster_stage=external_commit");
        let mut bindings = self.established.verified_leaf_bindings()?;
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
        let middle =
            super::content_mls_evidence::current_group(&governor.controller, &scope).await?;
        ensure!(
            middle.current_mls_commit_event_ref == external.event.event_id
                && middle.epoch == base.epoch + 1
        );
        self.established.install_accepted_commit(&external, &base)?;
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
        .await
        .context("current replacement publishes the old leaf removal")?;
        human::ensure_commit_signed_by(&removed.commit, &governor.station)?;
        eprintln!("authorized_roster_stage=remove_old_leaf");
        group.install_accepted_commit(&removed, &middle)?;
        self.established
            .install_accepted_commit(&removed, &middle)?;
        for (client, caller, verifier) in [
            (&agent.runtime, actor.clone(), &mut group),
            (
                &governor.controller,
                ActorId::account(governor.account.clone()),
                &mut self.established,
            ),
        ] {
            let req = arkret::MlsMemberRosterAuthorityReadRequestBody {
                effective_scope: scope.clone(),
                target_commit_event_ref: removed.event.event_id.clone(),
                target_epoch: middle.epoch + 1,
                caller_actor_id: caller,
                cursor: None,
            };
            let page = client
                .sdk()
                .self_mls_roster_authority(&req)
                .await
                .context("current member reads the replacement roster")?;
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
                    && commit_event
                        .actual_signer()
                        .as_account_id()
                        .context("expected account")?
                        .station_id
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
            if check_incomplete_material {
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
                    arkret_wire::Base64UrlString::new(old.signature_key.as_str().to_owned())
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
            }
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
        eprintln!("authorized_roster_stage=both_verified_rosters");
        Ok(())
    }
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
    let info = arkret_wire::BlobRef::from_bytes(&public.0);
    let tree = arkret_wire::BlobRef::from_bytes(&public.1);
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
        mls_group_state_material: Some(arkret_wire::MlsGroupStateMaterial::from_bytes(
            &public.0, &public.1,
        )),
        commit_event: event.clone(),
        welcomes: vec![],
        approval_signatures: None,
        recovery_source: None::<arkret_wire::NoRecoverySource>,
        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7())?,
    };
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
        submission,
    );
    let result: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            crate::scenarios::mls_lifecycle_live::self_submission_request(
                &agent.runtime,
                &request,
            )?,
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
