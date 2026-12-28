//! A real runtime leaf admitted into an accepted Realm or native Sidecar group.

use anyhow::{Context, Result, ensure};
use arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementRequestBody;
use arkret_wire::ScopeRef;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use serde_json::json;

use super::*;
use crate::harness::CanonicalJsonBody as _;
use crate::scenarios::agent_runtime_live::AgentRuntimeSession;
use crate::scenarios::cross_station_mls_welcome::wait_for_recipient_welcome;
use crate::scenarios::mls_lifecycle_live::{accepted_full_view, post_self_submission};

#[async_trait::async_trait(?Send)]
pub(crate) trait JoinObserver {
    fn receipt_loss_database(&self) -> Option<&str> {
        None
    }

    async fn before_submission(
        &self,
        _controller: &Member,
        _agent: &AgentRuntimeSession,
        _submission: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
        _claim_request: &arkret_models_crypto::KeyPackagesClaimRequestBody,
    ) -> Result<()> {
        Ok(())
    }

    async fn before_consume(
        &self,
        controller: &Member,
        agent: &AgentRuntimeSession,
        controller_group: &mut arkret::ArkretMlsGroup,
        agent_group: &mut arkret::ArkretMlsGroup,
        accepted: &arkret_wire::CommittedEventFullView,
        durable_state_path: &std::path::Path,
    ) -> Result<()>;
}

pub(crate) async fn join_agent(
    controller: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    genesis: &arkret_wire::Event,
) -> Result<(arkret_wire::CommittedEventFullView, arkret::ArkretMlsGroup)> {
    join_agent_and_consume(controller, agent, group, genesis, None, true, false).await
}

pub(crate) async fn join_agent_with_observer(
    controller: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    genesis: &arkret_wire::Event,
    observer: Option<&dyn JoinObserver>,
) -> Result<(arkret_wire::CommittedEventFullView, arkret::ArkretMlsGroup)> {
    join_agent_and_consume(controller, agent, group, genesis, observer, true, true).await
}

/// The cross-Station scenario supplies its own governing history and queue probes.
pub(crate) async fn join_agent_and_consume(
    controller: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    genesis: &arkret_wire::Event,
    observer: Option<&dyn JoinObserver>,
    check_local_snapshot: bool,
    private: bool,
) -> Result<(arkret_wire::CommittedEventFullView, arkret::ArkretMlsGroup)> {
    admit_and_consume(
        controller,
        agent,
        group,
        genesis,
        JoinOptions {
            private,
            observer,
            check_local_snapshot: Some(check_local_snapshot),
            ..Default::default()
        },
    )
    .await
    .map(|outcome| (outcome.state, outcome.receiver))
}

pub(crate) async fn join_history_generation(
    controller: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    predecessor: &arkret_wire::Event,
    current: Option<&arkret_wire::MlsGroupValue>,
) -> Result<ConsumedAdmission> {
    admit_and_consume(
        controller,
        agent,
        group,
        predecessor,
        JoinOptions {
            private: true,
            current,
            lifecycle: true,
            ..Default::default()
        },
    )
    .await
}

pub(crate) struct ConsumedAdmission {
    pub(crate) installed: arkret_wire::MlsGroupValue,
    pub(crate) state: arkret_wire::CommittedEventFullView,
    pub(crate) receiver: arkret::ArkretMlsGroup,
    pub(crate) claim: String,
    pub(crate) keypackage: String,
    pub(crate) welcome: arkret_wire::MlsWelcomeDeliveryId,
}

#[derive(Default)]
struct JoinOptions<'a> {
    observer: Option<&'a dyn JoinObserver>,
    check_local_snapshot: Option<bool>,
    private: bool,
    current: Option<&'a arkret_wire::MlsGroupValue>,
    lifecycle: bool,
}

/// Encrypted Sidecars admit the endpoint with the actual Add and durable
/// Welcome receipt. Only plaintext endpoints sign endpoint.confirm.
pub(super) async fn set_private_permission(
    controller: &Member,
    sidecar_id: &arkret_wire::RealmId,
    agent: &arkret_wire::AccountId,
) -> Result<()> {
    use arkret_models_collaboration::events_payloads::sidecar::SidecarPermissionSetPayload;

    use crate::scenarios::human_device_producer_live::submit_and_expect_commit;
    let client = &controller.client;
    let view = client.sdk().sidecar_get(sidecar_id).await?;
    let admission = view
        .current_permissions
        .iter()
        .flatten()
        .find(|a| &a.agent_account_id == agent)
        .context("current project Agent")?;
    let permission = SidecarPermissionSetPayload {
        agent_account_id: agent.clone(),
        controller_join_event_id: admission.controller_join_event_id.clone(),
        agent_join_event_id: admission.agent_join_event_id.clone(),
        admission_generation: admission.admission_generation,
        expected_commit_id: admission.permission_commit_id.clone(),
        reply_allowed: true,
        call_initiate_allowed: false,
        allowed_call_media: arkret_models_collaboration::call_invitation::CallInvitationMedia {
            audio: false,
            video: false,
            screen: false,
        },
        recording_allowed: false,
        transcription_allowed: false,
    };
    permission.validate()?;
    for (kind, body) in [(
        arkret_wire::EventKind::SidecarPermissionSet,
        json!(permission),
    )] {
        let mut control = client
            .author_event(view.sidecar.source_realm_id.as_str(), kind.as_str(), body)
            .await?;
        control.scope_ref = ScopeRef::Realm {
            realm_id: sidecar_id.clone(),
        };
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut control,
            controller.key.to_bytes(),
        )?;
        let commit = submit_and_expect_commit(
            client,
            &controller.account,
            controller.device.as_str(),
            &control,
        )
        .await?;
        ensure!(commit.stream_ref == control.stream_ref()? && commit.event_ref == control.event_id);
    }
    Ok(())
}

async fn admit_and_consume(
    controller: &Member,
    agent: &AgentRuntimeSession,
    group: &mut arkret::ArkretMlsGroup,
    predecessor: &arkret_wire::Event,
    options: JoinOptions<'_>,
) -> Result<ConsumedAdmission> {
    let JoinOptions {
        observer,
        check_local_snapshot,
        current,
        lifecycle,
        private,
    } = options;
    let scope = &predecessor.scope_ref;
    let is_sidecar = private;
    let sidecar_id = match scope {
        ScopeRef::Realm { realm_id } if is_sidecar => Some(realm_id),
        ScopeRef::Realm { .. } => None,
        _ => anyhow::bail!("Realm or native Sidecar required"),
    };
    let realm = match sidecar_id {
        Some(id) => {
            set_private_permission(controller, id, &agent.agent_account).await?;
            controller
                .client
                .sdk()
                .sidecar_get(id)
                .await?
                .sidecar
                .source_realm_id
        }
        None => scope.require_realm_id()?.clone(),
    };
    let identity = arkret::ArkretMlsIdentity::new_agent(
        arkret_wire::ActorId::account(agent.agent_account.clone()),
        agent.verification_method.clone(),
        agent.key_authorization.clone(),
        arkret::ArkretMlsSigner::from_ed25519_signing_key(agent.runtime_key.clone()),
    )?
    .with_endpoint_auth_bundle(agent.endpoint_bundle.clone())?;
    let package = identity.key_package_record()?;
    let upload = identity.signed_key_packages_upload_request(
        std::slice::from_ref(&package),
        agent.verification_method.as_str(),
    )?;
    ensure!(
        agent
            .runtime
            .sdk()
            .keypackages_upload(&upload)
            .await
            .context("private runtime KeyPackage upload")?
            .accepted_count
            == 1
    );
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut nonce = [47u8; 16];
    if lifecycle {
        getrandom::fill(&mut nonce)
            .map_err(|error| anyhow::anyhow!("fresh admission claim ID: {error}"))?;
    }
    let mut claim: arkret_models_crypto::KeyPackagesClaimRequestBody = serde_json::from_value(
        json!({
            "claim_request_token":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce),
            "target_agent_account_id":agent.agent_account,
            "target_agent_verification_method":agent.verification_method,
            "target_agent_key_authorize_event_id":agent.key_authorization,
            "target_keypackage_ref":package.keypackage_ref,
            "requester_account_id":controller.account,"intended_scope":scope,
            "mls_group_id":scope.canonical_mls_group_id()?,"claim_kind":"realm_membership",
            "required_capabilities":["ak.content.v1"],
            "expires_at":arkret_canonical::format_timestamp_canonical(now+jiff::SignedDuration::from_mins(4)),
            "service_binding":{"source_id":controller.account.station_id,"destination_id":agent.agent_account.station_id},
            "requester_authorization":{"kind":"device","verification_method":controller.method,
                "requester_device_id":controller.device,"device_authorize_event_id":controller.authorize_event_id,
                "signed_at":arkret_canonical::format_timestamp_canonical(now),
                "signature":{"verification_method":controller.method,"signature":"AA"}}
        }),
    )?;
    let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &claim.unsigned_request(),
        &claim.service_binding,
        &claim.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut claim.requester_authorization
    else {
        unreachable!()
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(controller.key.sign(&bytes).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    let (claimed, _) = crate::scenarios::native_operation_contracts::await_source_claim(
        &controller.client,
        &claim,
    )
    .await?;
    ensure!(claimed.claims.len() == 1);
    let resolution = agent
        .runtime
        .sdk()
        .open_service_resolution(&agent.agent_account.station_id)
        .await?;
    arkret::verify_keypackage_claim_outcome(&claimed, &resolution)?;
    let selected = &claimed.claims[0];
    ensure!(selected.authorization_event_id == agent.key_authorization);
    let base = if let Some(resolved) = current {
        ensure!(
            resolved.current_mls_commit_event_ref == predecessor.event_id
                && &resolved.effective_scope == scope
                && resolved.epoch == group.epoch(),
            "accepted group current is not the local predecessor"
        );
        resolved.clone()
    } else {
        let genesis_payload: arkret_models_kernel::events_payloads::mls::MlsGenesisPayload =
            serde_json::from_value(serde_json::to_value(&predecessor.payload)?)?;
        ensure!(genesis_payload.governance_binding.effective_scope() == scope);
        let revision = genesis_payload.governance_binding.key_access_revision();
        genesis_payload.validate()?;
        arkret_wire::MlsGroupValue {
            effective_scope: scope.clone(),
            genesis_event_ref: predecessor.event_id.clone(),
            cipher_suite: genesis_payload.cipher_suite,
            current_mls_commit_event_ref: predecessor.event_id.clone(),
            epoch: 0,
            current_key_access_revision: revision,
            covered_key_access_revision: revision,
            public_tree_ref: genesis_payload.ratchet_tree_ref,
        }
    };
    let revision = base.current_key_access_revision;
    let target_epoch = base.epoch.checked_add(1).context("MLS epoch exhausted")?;
    let binding = if let Some(sidecar_id) = sidecar_id {
        let view = controller.client.sdk().sidecar_get(sidecar_id).await?;
        arkret::MlsGovernanceBindingPayload::realm(
            sidecar_id.clone(),
            Some(predecessor.event_id.clone()),
            base.epoch,
            target_epoch,
            revision,
        )?
    } else {
        arkret::MlsGovernanceBindingPayload::new(
            scope.clone(),
            Some(predecessor.event_id.clone()),
            base.epoch,
            target_epoch,
            revision,
        )?
    };
    let add = group.add_member_with_governance_binding(
        &arkret::mls_key_package_record_from_claim(selected)?,
        &binding,
    )?;
    let (payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            group,
            predecessor.event_id.clone(),
            if current.is_some() { revision } else { 0 },
            &add.commit,
            binding,
        )?;
    let mut event = controller
        .client
        .author_event(
            realm.as_str(),
            EventKind::MlsCommit.as_str(),
            canonical(serde_json::to_value(payload)?)?,
        )
        .await?;
    event.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut event,
        controller.key.to_bytes(),
    )?;
    let mut welcome = arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(
            arkret_canonical::Timestamp::now().as_millisecond() as u64,
        ),

        effective_scope: scope.clone(),
        commit_event_ref: event.event_id.clone(),
        recipient_actor_id: arkret_wire::ActorId::account(agent.agent_account.clone()),
        recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method: agent.verification_method.clone(),
        },
        keypackage_claim_ref: add.welcome.keypackage_claim_ref,
        ciphertext_base64url: add.welcome.ciphertext_base64url,
        producer_proof: arkret_wire::DetachedObjectSignature {
            verification_method: controller.method.clone(),
            created_at: now,
            signature: arkret_wire::Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
        },
    };
    let mut unsigned = serde_json::to_value(&welcome)?;
    unsigned.as_object_mut().unwrap().remove("producer_proof");
    welcome.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        controller.method.clone(),
        now,
        &controller.key,
    )?;
    let submission =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
            arkret_wire::MlsCommitSubmission {
                mls_group_state_material: Some(material.clone()),
                approval_signatures: None,

                recovery_source: None,

                commit_event: event.clone(),
                welcomes: vec![welcome.clone()],
                idempotency_key: arkret_wire::UuidV7::new(
                    crate::scenarios::mls_lifecycle_live::fresh_uuid_v7().parse()?,
                )?,
            },
        );
    if let Some(observer) = observer {
        observer
            .before_submission(controller, agent, &submission, &claim)
            .await?;
    }
    let (status, result) = post_self_submission(&controller.client, &submission).await?;
    ensure!(
        status == reqwest::StatusCode::OK,
        "Sidecar Add refused: {status} {result}"
    );
    let accepted = accepted_full_view(&controller.client, &event.event_id).await?;
    ensure!(group.install_accepted_commit(&accepted, &base)? == target_epoch);
    let (queued, acknowledgement_token) = wait_for_recipient_welcome(&agent.runtime, &welcome)
        .await
        .context("private runtime Welcome queue")?;
    ensure!(queued == vec![welcome.clone()]);
    let queried = agent
        .runtime
        .sdk()
        .keypackages_claim_query(&arkret_models_crypto::KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(selected.claim_id.clone())?,
        })
        .await
        .context("private runtime claim receipt query")?;
    arkret::verify_keypackage_claim_outcome(&queried, &resolution)?;
    let endpoint = garth::mls::LocalMlsEndpoint::agent_runtime(
        scope.clone(),
        arkret_wire::ActorId::account(agent.agent_account.clone()),
        agent.verification_method.clone(),
    );
    garth::mls::verify_welcome_claim(
        &welcome,
        &endpoint,
        &accepted,
        &queried,
        &agent.agent_account.station_id,
        &agent.key_authorization,
    )?;
    let mut agent_group =
        arkret::ArkretMlsGroup::join_from_verified_welcome_delivery(identity, &welcome, &accepted)?;
    let track_recovery = std::env::var_os("COTEST_ROSTER_POSITION_RECEIPT").is_some();
    if track_recovery {
        eprintln!("authorized_roster_stage=original_welcome_opened");
    }
    for (http, participant_group, actor, role) in [
        (
            controller.client.sdk(),
            &mut *group,
            controller.actor.clone(),
            "founder",
        ),
        (
            agent.runtime.sdk(),
            &mut agent_group,
            arkret_wire::ActorId::account(agent.agent_account.clone()),
            "joining_agent",
        ),
    ] {
        let request = arkret::MlsMemberRosterAuthorityReadRequestBody {
            effective_scope: scope.clone(),
            target_commit_event_ref: event.event_id.clone(),
            target_epoch,
            caller_actor_id: actor,
            cursor: None,
        };
        let page = http
            .self_mls_roster_authority(&request)
            .await
            .inspect_err(|failure| {
                if track_recovery
                    && let arkret_http_client::Error::Api { status, error, .. } = failure
                {
                    let code = error
                        .error_code()
                        .map_or("unregistered", |code| code.as_str());
                    let reason = error
                        .extensions
                        .get("reason_code")
                        .and_then(serde_json::Value::as_str)
                        .filter(|reason| arkret_wire::ReasonCode::is_registered(reason))
                        .unwrap_or("none");
                    eprintln!("authorized_roster_problem={role} {status} {code} {reason}");
                }
            })
            .with_context(|| format!("read the {role} roster at the accepted Add"))?;
        if track_recovery {
            eprintln!("authorized_roster_stage={role}_roster_received");
        }
        // The roster retains one Genesis and one proof per accepted Add, including prior
        // admissions.
        let expected_records = if current.is_some() { 3 } else { 2 };
        ensure!(page.roster.records.len() == expected_records && page.roster.next_cursor.is_none());
        let peer = arkret::verify_mls_member_roster_authority_pages(
            std::slice::from_ref(&page),
            &request,
        )?;
        let material = http
            .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
                &peer,
                &page.roster.manifest,
            ))
            .await
            .with_context(|| format!("read the {role} genesis material for the accepted roster"))?;
        arkret::install_verified_mls_self_roster_bindings(
            participant_group,
            &[page],
            &request,
            &material,
        )
        .map_err(anyhow::Error::msg)?;
    }
    // The original group and exact accepted transition are durably saved before
    // the runtime submits its endpoint's consume receipt.
    let journal = tempfile::tempdir()?;
    let bytes = serde_json::to_vec(&agent_group.export_state_record()?)?;
    let journal_path = journal.path().join("agent-group.json");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&journal_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
    }
    let restored: arkret::MlsGroupStateRecord =
        serde_json::from_slice(&std::fs::read(&journal_path)?)?;
    agent_group = arkret::ArkretMlsGroup::restore_from_state_record(&restored)?;
    let receipt = arkret_models_crypto::RecipientMlsDurableReceipt {
        claim_id: arkret_wire::KeypackageClaimId::new(selected.claim_id.clone())?,

        domain: arkret_wire::NonEmptyString::new(
            arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1,
        )
        .map_err(anyhow::Error::msg)?,
        claim_request_token: claim.claim_request_token,
        keypackage_ref: arkret_wire::NonEmptyString::new(selected.keypackage_ref.clone())
            .map_err(anyhow::Error::msg)?,
        recipient_actor_id: arkret_wire::ActorId::account(agent.agent_account.clone()),
        recipient_endpoint: arkret_wire::EndpointId::AgentRuntime {
            verification_method: agent.verification_method.clone().clone(),
        },
        authorization_event_id: agent.key_authorization.clone(),
        recipient_id: agent.agent_account.station_id.clone(),
        effective_scope: scope.clone(),
        mls_epoch: target_epoch,
        welcome_ref: welcome.welcome_id.clone(),
        welcome_digest: welcome.durable_receipt_digest()?,
        durable_at: arkret_canonical::Timestamp::now(),
        signature: arkret_models_crypto::KeyOperationSignature {
            kid: arkret_wire::NonEmptyString::new(agent.verification_method.to_string())
                .map_err(anyhow::Error::msg)?,
            signature_algorithm: None,
            signature: arkret_wire::Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
        },
    };
    let receipt = agent_group
        .identity()
        .sign_recipient_mls_durable_receipt(receipt)?;
    let consume = agent_group.identity().signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(selected.claim_id.clone())?,
        receipt,
    )?;
    if let Some(observer) = observer {
        observer
            .before_consume(
                controller,
                agent,
                group,
                &mut agent_group,
                &accepted,
                &journal_path,
            )
            .await?;
    }
    let signed_digest = arkret_models_crypto::keypackages_consume_request_digest(&consume)?;
    let mut unsigned = serde_json::to_value(&consume)?;
    unsigned.as_object_mut().unwrap().remove("signature");
    ensure!(signed_digest != arkret_canonical::canonical_sha256(&unsigned)?);
    let loss_database = observer.and_then(|probe| probe.receipt_loss_database());
    let interrupt = loss_database.is_some();
    let original = if interrupt {
        let (status, raw) = super::lost_response::interrupt(
            agent
                .runtime
                .post("/_arkret/self/keys/keypackages/consume")
                .canonical_json(&consume)?,
        )
        .await
        .context("lose the first consume receipt")?;
        ensure!(status == reqwest::StatusCode::OK);
        Some(serde_json::from_slice::<
            arkret_models_crypto::KeyPackagesConsumeResponseBody,
        >(&raw)?)
    } else {
        None
    };
    let consumed = agent
        .runtime
        .sdk()
        .keypackages_consume(&consume)
        .await
        .context("consume the private Welcome after durable MLS restore")?;
    ensure!(
        consumed.consume_receipt.request_digest.as_str() == signed_digest,
        "Sidecar consume receipt did not bind the complete signed command"
    );
    if let Some(original) = original {
        ensure!(
            arkret_canonical::canonical_json_bytes(&original)?
                == arkret_canonical::canonical_json_bytes(&consumed)?,
            "consume retry replaced the lost receipt"
        );
    }
    if let Some(url) = loss_database {
        super::lost_response::verify_finality(url, &accepted, "queued").await?;
    }
    let ack = DeviceMessagesAcknowledgementRequestBody {
        acknowledged_indices: vec![0],
        acknowledgement_token,
    };
    let send = || {
        agent
            .runtime
            .post("/_arkret/self/device-messages/ack")
            .canonical_json(&ack)
    };
    if lifecycle && !interrupt {
        send()?.send().await?.error_for_status()?;
    }
    let installed = installed_group_value(&base, &accepted)?;
    let outcome = |state, receiver| ConsumedAdmission {
        installed: installed.clone(),
        state,
        receiver,
        claim: selected.claim_id.clone(),
        keypackage: selected.keypackage_ref.clone(),
        welcome: welcome.welcome_id.clone(),
    };
    let Some(check_local_snapshot) = check_local_snapshot else {
        return Ok(outcome(accepted, agent_group));
    };
    let replay = agent.runtime.sdk().keypackages_consume(&consume).await?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&replay)?
            == arkret_canonical::canonical_json_bytes(&consumed)?,
        "Sidecar consume replay replaced its original receipt"
    );
    if let Some(sidecar_id) = sidecar_id.filter(|_| check_local_snapshot) {
        let view = controller.client.sdk().sidecar_get(sidecar_id).await?;
        ensure!(
            view.effective_endpoints
                .iter()
                .map(|entry| &entry.agent_account_id)
                .collect::<Vec<_>>()
                == vec![&agent.agent_account],
            "Sidecar did not activate after full-command consume and exact replay: {view:?}"
        );
        let http = agent.runtime.sdk();
        let stream = arkret_wire::StreamRef::from_scope(scope, None)?;
        ensure!(
            http.realm_state_snapshot_head(&arkret_wire::StreamRef::Realm {
                realm_id: controller
                    .client
                    .principal
                    .as_ref()
                    .context("controller PCR")?
                    .pcr_realm_id
                    .clone()
            })
            .await
            .is_err(),
            "private enrollment exposed the controller PCR snapshot to the Agent"
        );
        let mut forward = Vec::new();
        for direction in [
            arkret_wire::StreamScanDirection::After(None),
            arkret_wire::StreamScanDirection::Before(None),
        ] {
            let request = arkret_wire::StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction,
                limit: 100,
            };
            let page = http.scan_commit_stream(&request).await.with_context(|| {
                format!("post-consume private stream scan {:?}", request.direction)
            })?;
            page.validate_for_request(&request)?;
            ensure!(
                !page.truncated
                    && page.committed_events.iter().any(|row| row
                        .reducer_input()
                        .is_some_and(|event| event.event_id == accepted.event.event_id)),
                "effective Agent scan lacks its real consumed transition"
            );
            let ids = page
                .committed_events
                .iter()
                .map(|row| row.commit().commit_id.clone())
                .collect::<Vec<_>>();
            if matches!(
                request.direction,
                arkret_wire::StreamScanDirection::After(_)
            ) {
                if interrupt {
                    ensure!(
                        page.committed_events.first().is_some_and(
                            |item| item.commit().commit_id == accepted.commit.commit_id
                        ) && page.committed_events.len() >= 2,
                        "private catch-up must start at the winning Add and include its successor"
                    );
                    let mut checkpoint = tempfile::NamedTempFile::new_in(journal.path())?;
                    serde_json::to_writer(&mut checkpoint, &ids)?;
                    checkpoint.as_file().sync_all()?;
                    checkpoint.persist(journal.path().join("readback.json"))?;
                }
                forward = ids;
            } else {
                ensure!(
                    ids == forward.iter().rev().cloned().collect::<Vec<_>>(),
                    "effective Agent forward/backward scans disagree"
                );
            }
        }
        eprintln!(
            "[2133-effective-agent] actual_openmls_welcome=1 durable_restore=1 signed_consume=1 private_current=1 exact_by_ref=1 bidirectional_scan=1"
        );
    }
    if let Some(url) = loss_database {
        let checkpoint: Vec<arkret_wire::StreamCommitId> =
            serde_json::from_slice(&std::fs::read(journal.path().join("readback.json"))?)?;
        ensure!(checkpoint.first() == Some(&accepted.commit.commit_id));
        let (status, raw) = super::lost_response::interrupt(send()?)
            .await
            .context("lose the first queue ACK")?;
        ensure!(
            status == reqwest::StatusCode::OK && pruned_count(&raw)? == 1,
            "first ACK must release one queued Welcome"
        );
        let response = send()?.send().await?.error_for_status()?;
        ensure!(
            response.status() == reqwest::StatusCode::OK
                && pruned_count(&response.bytes().await?)? == 0,
            "ACK retry must not release capacity twice"
        );
        super::lost_response::verify_finality(url, &accepted, "delivered").await?;
    }
    Ok(outcome(accepted, agent_group))
}

pub(crate) fn installed_group_value(
    prior: &arkret_wire::MlsGroupValue,
    accepted: &arkret_wire::CommittedEventFullView,
) -> Result<arkret_wire::MlsGroupValue> {
    let payload: arkret_models_kernel::events_payloads::mls::MlsCommitPayload =
        serde_json::from_value(serde_json::to_value(&accepted.event.payload)?)?;
    ensure!(
        payload.base_group_state_ref() == &prior.current_mls_commit_event_ref
            && payload.base_epoch() == prior.epoch
            && prior.effective_scope == accepted.event.scope_ref
    );
    Ok(arkret_wire::MlsGroupValue {
        current_mls_commit_event_ref: accepted.event.event_id.clone(),
        epoch: payload.next_epoch(),
        covered_key_access_revision: payload.covered_key_access_revision(),
        public_tree_ref: payload.ratchet_tree_ref().clone(),
        ..prior.clone()
    })
}

fn pruned_count(bytes: &[u8]) -> Result<u64> {
    let ack: arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementResponseBody =
        serde_json::from_slice(bytes)?;
    Ok(ack.pruned_count)
}
