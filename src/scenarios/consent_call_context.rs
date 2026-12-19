//! Actual accepted-device, membership and MLS source for Consent call acceptance.
use anyhow::{Context, Result, ensure};
use arkret::{ArkretMlsGroup, MlsGovernanceBindingPayload};
use arkret_http_client::own_station_results::{
    BoundOwnStationResponse, ConsentCurrentReadAuthority,
};
use arkret_models_collaboration::consent_operations::{
    ConsentCurrentReadRequestBody, ConsentCurrentReadState,
    HumanSelfConsentCurrentReadResponseBody, SelfConsentCurrentReadResponseBody,
};
use arkret_models_kernel::events_payloads::consent::{ConsentPeer, ConsentPermission};
use arkret_wire::{
    AuthoritySubmitResponseBody, EventId, EventKind, MlsCommitSubmission, RealmId, ScopeRef,
};

use super::_helpers::native_account::NativeAccountProvisioner;
use super::agent_runtime_live::coauth_session_evidence::{
    ActualAgentDeployment, actual_agent_deployment_configured,
};
use super::agent_runtime_live::{current_group, install_roster};
use super::cross_station_mls_welcome::{
    claim_first_leaf, genesis_creator_leaf_authority, join_through_invite, publish_one,
    wait_for_welcome,
};
use super::human_device_producer_live::{create_realm_with_join_rule, grant_realm_actions};
use super::mls_lifecycle_live::{
    ACTIVE_SUITE, Member, accepted_full_view, canonical, claimed_keypackage_record, fresh_uuid_v7,
    post_self_submission, signed_welcome,
};
use crate::harness::{ArkretServer, CanonicalJsonBody};

/// A Human fixture cut fenced by its original authenticated live session.
pub struct HumanConsentCut(
    BoundOwnStationResponse<ConsentCurrentReadRequestBody, SelfConsentCurrentReadResponseBody>,
);

impl HumanConsentCut {
    pub fn request(&self) -> &ConsentCurrentReadRequestBody {
        self.0.request()
    }

    pub fn value(&self) -> Result<&HumanSelfConsentCurrentReadResponseBody> {
        let SelfConsentCurrentReadResponseBody::HumanSelf(value) = self.0.value()? else {
            anyhow::bail!("fixed Human holder did not receive the closed own-Station result")
        };
        Ok(value)
    }

    pub fn expected_commit_id(&self) -> Result<Option<arkret_wire::StreamCommitId>> {
        Ok(match &self.value()?.current {
            ConsentCurrentReadState::Present { current_state } => {
                Some(current_state.revision.commit_id.clone())
            }
            ConsentCurrentReadState::NeverWritten => None,
        })
    }

    pub fn current_permissions(&self) -> Result<Option<&[ConsentPermission]>> {
        Ok(match &self.value()?.current {
            ConsentCurrentReadState::Present { current_state } => {
                Some(&current_state.value.permissions)
            }
            ConsentCurrentReadState::NeverWritten => None,
        })
    }
}

/// Read the exact peer cut through the fixed Human holder's own Station.
pub async fn read_peer_current(
    holder: &crate::harness::TestActorClient,
    peer: &ConsentPeer,
) -> Result<HumanConsentCut> {
    let principal = holder
        .principal
        .as_ref()
        .context("accepted holder identity")?;
    let account =
        arkret_wire::AccountId::new(principal.core_id.clone(), holder.service_id().parse()?);
    let client = holder
        .sdk()
        .own_station_result_client()?
        .context("Consent read requires a bound native session")?;
    ensure!(client.session()?.account_id() == &account);

    let pcr = &principal.pcr_realm_id;
    let genesis_id =
        EventId::from_digest(pcr.digest_suite_code().digest_suite(), pcr.digest_bytes());
    let genesis = client.committed_event_get(&genesis_id).await?;
    let authority = ConsentCurrentReadAuthority::from_human_genesis(&account, pcr, &genesis)?;

    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(anyhow::Error::msg)?;
    let request = ConsentCurrentReadRequestBody {
        holder_account_id: account.clone(),
        peer: peer.clone(),
        audience_actor_id: arkret_wire::ActorId::service(account.station_id),
        nonce: arkret_canonical::base64url_encode(nonce),
    };
    let outcome = HumanConsentCut(
        client
            .consent_current_self(&request, pcr, &authority)
            .await?,
    );

    nonce[0] ^= 1;
    let mut other_request = request;
    other_request.nonce = arkret_canonical::base64url_encode(nonce);
    ensure!(
        outcome
            .value()?
            .validate_for_request(&other_request, arkret_canonical::Timestamp::now())
            .is_err(),
        "the own-Station Consent result rebound to a different request nonce"
    );
    Ok(outcome)
}

pub async fn replace_peer_permissions(
    holder: &crate::harness::TestActorClient,
    peer: arkret_models_kernel::events_payloads::consent::ConsentPeer,
    current: &HumanConsentCut,
    permissions: Vec<arkret_models_kernel::events_payloads::consent::ConsentPermission>,
) -> Result<(
    arkret_models_collaboration::consent_operations::ConsentView,
    arkret_wire::Event,
)> {
    use arkret_models_kernel::events_payloads::consent::ConsentReplacePayload;
    let principal = holder.principal.as_ref().context("accepted holder PCR")?;
    let client = holder
        .sdk()
        .own_station_result_client()?
        .context("Consent replacement requires a bound native session")?;
    ensure!(
        client.session()? == current.0.session()
            && current.value()?.realm_id == principal.pcr_realm_id
            && current.request().peer == peer,
        "replacement read belongs to another session, holder or peer"
    );
    if let arkret_models_collaboration::consent_operations::ConsentCurrentReadState::Present {
        current_state: row,
    } = &current.value()?.current
    {
        ensure!(
            &row.selector.peer_id == peer.actor_id(),
            "replacement read belongs to another exact peer"
        );
    }
    let payload = ConsentReplacePayload {
        peer: peer.clone(),
        expected_commit_id: current.expected_commit_id()?,
        permissions,
    };
    payload.validate()?;
    let event = holder
        .author_event(
            principal.pcr_realm_id.as_str(),
            EventKind::ConsentReplace.as_str(),
            serde_json::to_value(&payload)?,
        )
        .await?;
    current.value()?;
    let view = submit_and_read_consent(holder, &event, &peer).await?;
    ensure!(
        view.peer == peer
            && view.permission_scopes
                == payload
                    .permissions
                    .iter()
                    .map(|item| item.consent_scope)
                    .collect::<Vec<_>>(),
        "replacement summary differs from its exact signed target"
    );
    Ok((view, event))
}

pub async fn submit_and_read_consent(
    holder: &crate::harness::TestActorClient,
    event: &arkret_wire::Event,
    peer: &arkret_models_kernel::events_payloads::consent::ConsentPeer,
) -> Result<arkret_models_collaboration::consent_operations::ConsentView> {
    use arkret_models_collaboration::consent_operations::ConsentView;
    let submission = arkret_wire::EventAdmissionSubmission::new(event.clone());
    let response = crate::harness::expect_json(
        holder
            .post("/_arkret/self/events")
            .canonical_json(&submission)?,
        reqwest::StatusCode::OK,
    )
    .await?;
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(response)?;
    outcome.validate_for_request(&arkret_wire::AuthoritySubmitRequestBody::Event(submission))?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        anyhow::bail!("Consent replacement must return an accepted Commit");
    };
    let current = read_peer_current(holder, peer).await?;
    let ConsentCurrentReadState::Present { current_state } = &current.value()?.current else {
        anyhow::bail!("accepted Consent row is missing");
    };
    ensure!(
        current_state.revision.commit_id == commit.commit_id,
        "authenticated Consent current differs from the accepted Commit"
    );
    let view = ConsentView {
        peer: peer.clone(),
        permission_scopes: current_state
            .value
            .permissions
            .iter()
            .map(|permission| permission.consent_scope)
            .collect(),
        updated_at: commit.committed_at,
        revision: current_state.revision.clone(),
    };
    view.validate()?;
    Ok(view)
}

pub struct ConsentStations(Vec<ActualAgentDeployment>);

impl ConsentStations {
    pub fn server(&self, index: usize) -> &ArkretServer {
        &self.0[index].station
    }

    pub fn server_mut(&mut self, index: usize) -> &mut ArkretServer {
        &mut self.0[index].station
    }

    pub fn database_url(&self, index: usize) -> Result<&str> {
        self.server(index)
            .owned_database_url()
            .context("Consent Station database")
    }
}

pub struct ConsentCallContext {
    pub stations: ConsentStations,
    pub caller: Member,
    pub holder: Member,
    pub denied_holder: Member,
    pub realm: RealmId,
    pub accepted_group: EventId,
    pub caller_group: ArkretMlsGroup,
    pub holder_group: ArkretMlsGroup,
    pub denied_group: ArkretMlsGroup,
}

impl ConsentCallContext {
    pub async fn create(namespace: &str, holder_env: &[(String, String)]) -> Result<Self> {
        Self::create_with_node_envs(namespace, &[Vec::new(), holder_env.to_vec(), Vec::new()]).await
    }

    pub async fn create_with_node_envs(
        namespace: &str,
        node_envs: &[Vec<(String, String)>; 3],
    ) -> Result<Self> {
        let mut deployments = Vec::with_capacity(node_envs.len());
        for (index, options) in node_envs.iter().enumerate() {
            let label = format!("{namespace}-{index}");
            let deployment = crate::harness::heap_future(|| {
                actual_agent_deployment_configured(&label, false, None, options)
            })
            .await?;
            deployments.push(deployment);
        }
        let endpoints: Vec<_> = deployments.iter().map(|d| d.station.url("")).collect();
        for (index, deployment) in deployments.iter_mut().enumerate() {
            let peers = endpoints
                .iter()
                .enumerate()
                .filter(|(other, _)| *other != index)
                .map(|(_, endpoint)| endpoint.clone())
                .collect::<Vec<_>>();
            deployment
                .station
                .restart_with_federation_mesh(&peers)
                .await?;
        }
        let stations = ConsentStations(deployments);
        let a = stations.server(0);
        let b = stations.server(1);
        let caller = Member::from_client(
            stations.0[0].controller.clone(),
            stations.0[0].account.clone(),
        )?;
        let members = NativeAccountProvisioner::new(&stations.0[1]);
        let holder = Member::provision_native(
            b,
            &members,
            "consent-call-holder",
            "ak:device:01904100-0000-7000-8000-000000002d02",
        )
        .await?;
        let denied_holder = Member::provision_native(
            b,
            &members,
            "consent-call-denied",
            "ak:device:01904100-0000-7000-8000-000000002d03",
        )
        .await?;
        eprintln!("[2141-live] actual three Station processes ready");
        let realm = RealmId::new(
            create_realm_with_join_rule(&caller.client, "Consent call current", "invite", &[a, b])
                .await?,
        )?;
        let mut member_joins = Vec::new();
        for (member, request, seed) in [
            (
                &holder,
                "ak:request:019b0000-0000-7000-8000-000000002d04",
                'e',
            ),
            (
                &denied_holder,
                "ak:request:019b0000-0000-7000-8000-000000002d05",
                'f',
            ),
        ] {
            let join =
                join_through_invite(&caller, a, member, realm.as_str(), request, seed).await?;
            member_joins.push((member, join));
            grant_realm_actions(
                &caller.client,
                a,
                realm.as_str(),
                &member.account,
                &[arkret_wire::CapabilityActionId::CALL_JOIN],
            )
            .await?;
        }
        grant_realm_actions(
            &caller.client,
            a,
            realm.as_str(),
            &caller.account,
            &[
                arkret_wire::CapabilityActionId::CALL_JOIN,
                arkret_wire::CapabilityActionId::CALL_SIGNAL_SEND,
            ],
        )
        .await?;
        let scope = ScopeRef::Realm {
            realm_id: realm.clone(),
        };
        let mut caller_group = caller
            .mls_identity()
            .await?
            .create_group_with_governance_binding(
                &scope,
                &MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?,
            )?;
        let creator_leaf_authority = genesis_creator_leaf_authority(&mut caller_group, &caller)?;
        let (info, tree) = caller_group.public_group_state_bytes()?;
        let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
        let tree_ref = arkret_wire::BlobRef::from_bytes(&tree);
        let genesis = caller
            .client
            .author_event(
                realm.as_str(),
                EventKind::MlsGenesis.as_str(),
                canonical(serde_json::to_value(arkret::MlsGenesisPayload {
                    cipher_suite: arkret::NonEmptyString::new(ACTIVE_SUITE.to_owned())
                        .map_err(anyhow::Error::msg)?,
                    group_info_ref: arkret_wire::BlobRef::new(
                        arkret_wire::BlobRef::from_bytes(&info).to_string(),
                    )?,
                    ratchet_tree_ref: tree_ref.clone(),
                    creator_leaf_authority,
                    governance_binding: MlsGovernanceBindingPayload::new(
                        scope.clone(),
                        None,
                        0,
                        0,
                        0,
                    )?,
                })?)?,
            )
            .await?;
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &caller.client,
            &caller.account,
            caller.device.as_str(),
            &genesis,
            &genesis_public,
        )
        .await?;
        let mut base = current_group(&caller.client, &scope).await?;
        ensure!(
            base.epoch == 0
                && base.genesis_event_ref == genesis.event_id
                && base.current_mls_commit_event_ref == genesis.event_id
                && base.public_tree_ref == tree_ref,
            "the governance snapshot must name the accepted MLS Genesis"
        );
        let mut joined: Vec<(&Member, ArkretMlsGroup)> = Vec::new();
        for (index, (member, join)) in member_joins.into_iter().enumerate() {
            let identity = publish_one(member).await?;
            let (claim, ..) = claim_first_leaf(&caller, a, b, member, &base, &join).await?;
            ensure!(
                claim.claims.len() == 1
                    && claim.claims[0].actor_id == member.actor
                    && claim.claims[0].device_authorize_event_id.as_ref()
                        == Some(&member.authorize_event_id),
                "first-leaf claim selected a different device"
            );
            let binding = MlsGovernanceBindingPayload::new(
                scope.clone(),
                Some(base.current_mls_commit_event_ref.clone()),
                base.epoch,
                base.epoch + 1,
                base.current_key_access_revision,
            )?;
            let add = caller_group.add_member_with_governance_binding(
                &claimed_keypackage_record(&claim.claims[0], member)?,
                &binding,
            )?;
            let (commit_payload, material) =
                crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
                    &caller_group,
                    base.current_mls_commit_event_ref.clone(),
                    base.current_key_access_revision,
                    &add.commit,
                    binding,
                )?;
            let event = caller
                .client
                .author_event(
                    realm.as_str(),
                    EventKind::MlsCommit.as_str(),
                    canonical(serde_json::to_value(commit_payload)?)?,
                )
                .await?;
            let welcome = signed_welcome(&caller, &event, member, &add.welcome)?;
            let request =
                arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
                    MlsCommitSubmission {
                        mls_group_state_material: Some(material.clone()),
                        approval_signatures: None,

                        recovery_source: None,
                        commit_event: event.clone(),
                        welcomes: vec![welcome.clone()],
                        idempotency_key: arkret_wire::UuidV7::new(fresh_uuid_v7().parse()?)?,
                    },
                );
            let (status, outcome) = post_self_submission(&caller.client, &request).await?;
            ensure!(
                status == reqwest::StatusCode::OK,
                "actual MLS add {index} failed: {status} {outcome}"
            );
            ensure!(matches!(
                serde_json::from_value::<AuthoritySubmitResponseBody>(outcome)?,
                AuthoritySubmitResponseBody::Accepted { .. }
            ));
            let accepted = accepted_full_view(&caller.client, &event.event_id).await?;
            caller_group.install_accepted_commit(&accepted, &base)?;
            let expected_records = index + 2;
            install_roster(
                &caller.client,
                caller.actor.clone(),
                &mut caller_group,
                &accepted,
                expected_records,
            )
            .await
            .with_context(|| format!("install caller roster for accepted Add {index}"))?;
            wait_for_welcome(member, &welcome).await?;
            let remote = accepted_full_view(&member.client, &event.event_id).await?;
            ensure!(
                accepted == remote,
                "member Station changed the accepting Commit"
            );
            for (owner, group) in &mut joined {
                group.install_accepted_commit(&remote, &base)?;
                install_roster(
                    &owner.client,
                    owner.actor.clone(),
                    group,
                    &remote,
                    expected_records,
                )
                .await
                .with_context(|| format!("advance joined member roster for Add {index}"))?;
            }
            let mut member_group =
                ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &remote)?;
            install_roster(
                &member.client,
                member.actor.clone(),
                &mut member_group,
                &remote,
                expected_records,
            )
            .await
            .with_context(|| format!("install Welcome recipient roster for Add {index}"))?;
            joined.push((member, member_group));
            let next = current_group(&caller.client, &scope).await?;
            ensure!(
                next.current_mls_commit_event_ref == event.event_id && next.epoch == base.epoch + 1,
                "the governance snapshot must name the accepted MLS Add"
            );
            base = next;
        }
        let [(_, holder_group), (_, denied_group)]: [(&Member, ArkretMlsGroup); 2] = joined
            .try_into()
            .map_err(|_| anyhow::anyhow!("Consent setup requires two joined member groups"))?;
        Ok(Self {
            stations,
            caller,
            holder,
            denied_holder,
            realm,
            accepted_group: base.current_mls_commit_event_ref,
            caller_group,
            holder_group,
            denied_group,
        })
    }
}
