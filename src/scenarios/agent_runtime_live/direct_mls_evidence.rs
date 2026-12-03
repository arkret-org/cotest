//! The accepted owned Direct's actual MLS bootstrap, durable Agent and binding.

use arkret::{ArkretMlsGroup, MlsGovernanceBindingPayload};
use arkret_models_collaboration::direct_conversation::{
    DirectConversationResolveRequestBody, DirectConversationResolveResponseBody,
};

use super::*;

pub(super) struct Joined {
    pub realm: RealmId,
    pub strand: arkret_wire::StrandId,
    pub binding: EventId,
    pub state_ref: EventId,
    pub controller: ArkretMlsGroup,
    pub agent: ArkretMlsGroup,
}

fn authored(
    controller: &TestActorClient,
    account: &AccountId,
    kind: &str,
    scope: ScopeRef,
    payload: serde_json::Value,
    created_at: chrono::DateTime<Utc>,
    bootstrap: Option<&EventId>,
) -> Result<Event> {
    let principal = controller
        .principal
        .as_ref()
        .context("accepted controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let signer = arkret_test_kit::seeded_signer_for_seed(
        principal.device_signing_key.to_bytes(),
        Did::new(controller.actor.clone())?,
        method,
    );
    let mut event = arkret_wire::test_support::raw_event_at(
        kind,
        scope,
        account.principal_id.clone(),
        account.station_id.clone(),
        payload,
        created_at,
    )?;
    if let Some(reference) = bootstrap {
        event.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(
                "ak.authority.direct_conversation_bootstrap_participant.v1".to_owned(),
            )
            .map_err(anyhow::Error::msg)?,
        );
        event.semantic_refs.push(arkret_wire::SemanticRef::new(
            reference.to_string(),
            "direct_conversation_founding_unit",
        ));
    }
    Ok(arkret_test_kit::sign_verifiable_event(
        event,
        &signer,
        arkret::canonical::DigestSuite::Sha256,
    )?
    .expect_verifiable())
}

async fn submit(controller: &TestActorClient, event: &Event) -> Result<arkret_wire::RealmCommit> {
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(
                    &arkret_wire::EventAdmissionSubmission::new(event.clone()),
                )?),
            StatusCode::OK,
        )
        .await?,
    )?;
    match outcome {
        AuthoritySubmitResponseBody::Accepted {
            status: AuthorityCommitStatus::Committed,
            commit,
        } if commit.event_ref == event.event_id => Ok(commit),
        other => bail!("submitted Event did not commit: {other:?}"),
    }
}

pub(super) async fn blob(
    controller: &TestActorClient,
    bytes: &[u8],
) -> Result<arkret_wire::BlobRef> {
    let value = expect_json(
        controller.post("/_arkret/self/blob/upload").multipart(
            crate::scenarios::delivery_media::blob_upload_form(bytes, "application/octet-stream")?,
        ),
        StatusCode::OK,
    )
    .await?;
    Ok(arkret_wire::BlobRef::new(
        value["blob_ref"]
            .as_str()
            .context("unbound public MLS Blob")?,
    )?)
}

async fn capture_claim_diagnostics(
    station: &ArkretServer,
    request: &KeyPackagesClaimRequestBody,
) -> Result<()> {
    let url = station
        .owned_database_url()
        .context("owned Direct claim database")?
        .to_owned();
    let state = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
        let mut connection = postgres::Client::connect(&url, postgres::NoTls)?;
        let mut transaction = connection
            .build_transaction()
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()?;
        transaction.batch_execute("SET TRANSACTION READ ONLY")?;
        let state = transaction.query_one(
            "SELECT jsonb_build_object(\
                'packages',(SELECT COALESCE(jsonb_agg(to_jsonb(k)),'[]'::jsonb) FROM mls_key_packages k),\
                'claims',(SELECT COALESCE(jsonb_agg(to_jsonb(c)),'[]'::jsonb) FROM peer_keypackage_claims c),\
                'agent_status',(SELECT COALESCE(jsonb_agg(to_jsonb(s)),'[]'::jsonb) FROM agent_status_current_states s),\
                'agent_keys',(SELECT COALESCE(jsonb_agg(to_jsonb(k)),'[]'::jsonb) FROM agent_key_current_states k),\
                'accounts',(SELECT COALESCE(jsonb_agg(jsonb_build_object('pk',a.pk,'principal_id',a.principal_id,'station_id',a.station_id)),'[]'::jsonb) FROM accounts a))",
            &[],
        )?.get(0);
        transaction.rollback()?;
        Ok(state)
    })
    .await??;
    let directory = std::env::var_os("COTEST_SERVICE_LOG_DIR")
        .or_else(|| std::env::var_os("COTEST_ARTIFACT_DIR"))
        .context("owned Direct claim diagnostic directory")?;
    std::fs::write(
        std::path::PathBuf::from(directory).join(format!(
            "direct-claim-private-diagnostic-{}.json",
            request.claim_request_id
        )),
        serde_json::to_vec_pretty(&json!({"request":request,"state":state}))?,
    )?;
    Ok(())
}

/// Public endpoint of the Agent whose actual published package the controller claims.
pub(super) struct Recipient<'a> {
    pub controller: &'a AccountId,
    pub account: &'a AccountId,
    pub method: &'a DidUrl,
    pub authorization: &'a EventId,
}

pub(super) struct ControllerAdd {
    pub controller: ArkretMlsGroup,
    pub request: KeyPackagesClaimRequestBody,
    pub claim: arkret_models_crypto::KeyPackageClaimRecord,
    pub welcome: arkret_wire::MlsWelcomeDelivery,
    pub accepted: arkret_wire::CommittedEventFullView,
}

/// The controller side uses only public recipient evidence. The consumer keeps
/// exclusive custody of the private package, including when it is another process.
pub(super) async fn send_controller_add(
    station: &ArkretServer,
    controller_client: &TestActorClient,
    recipient: Recipient<'_>,
    founded: &direct_evidence::Founded,
    package_ref: &str,
) -> Result<ControllerAdd> {
    admit_agent(
        station,
        controller_client,
        recipient,
        &founded.coordinates.realm_id,
        Some(&founded.create_ref),
        package_ref,
    )
    .await
}

async fn admit_agent(
    station: &ArkretServer,
    controller_client: &TestActorClient,
    recipient: Recipient<'_>,
    realm: &RealmId,
    direct_founding: Option<&EventId>,
    package_ref: &str,
) -> Result<ControllerAdd> {
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let principal = controller_client
        .principal
        .as_ref()
        .context("accepted controller")?;
    let method = DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let identity = ArkretMlsIdentity::new_human_device(
        ActorId::account(recipient.controller.clone()),
        principal.device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(principal.device_signing_key.clone()),
    )?;
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut controller = identity.create_group_with_governance_binding(&scope, &genesis_binding)?;
    controller.install_local_creator_binding(
        ActorId::account(recipient.controller.clone()),
        Some(principal.founding_authorize_event_id.clone()),
    )?;
    let leaves = controller.verified_leaf_bindings()?;
    let [creator] = leaves.as_slice() else {
        bail!("Genesis requires one controller leaf");
    };
    let creator_authority =
        arkret_models_collaboration::events_payloads::MlsGenesisCreatorLeafAuthority {
            leaf_signature_key_base64url: creator.signature_key.clone(),
            endpoint: arkret_wire::MlsWelcomeRecipientEndpoint::Device {
                device_id: principal.device_id.clone(),
            },
            authorization_event_ref: principal.founding_authorize_event_id.clone(),
        };
    let (info, tree) = controller.public_group_state_bytes()?;
    let (info_ref, tree_ref) = if direct_founding.is_some() {
        (
            blob(controller_client, &info).await?,
            blob(controller_client, &tree).await?,
        )
    } else {
        use crate::scenarios::mls_lifecycle_live::upload_public_blob;
        (
            arkret_wire::BlobRef::new(upload_public_blob(controller_client, realm, &info).await?)?,
            arkret_wire::BlobRef::new(upload_public_blob(controller_client, realm, &tree).await?)?,
        )
    };
    let created_at = arkret_canonical::normalize_timestamp_canonical(Utc::now());
    let payload = json!({
        "cipher_suite": crate::scenarios::mls_lifecycle_live::ACTIVE_SUITE,
        "group_info_ref": info_ref, "ratchet_tree_ref": tree_ref,
        "creator_leaf_authority": creator_authority, "governance_binding": genesis_binding,
        "created_at": arkret_canonical::format_timestamp_canonical(created_at),
    });
    let genesis = if direct_founding.is_some() {
        authored(
            controller_client,
            recipient.controller,
            "ak.mls.genesis",
            scope.clone(),
            payload,
            created_at,
            None,
        )?
    } else {
        controller_client
            .author_event(realm.as_str(), "ak.mls.genesis", payload)
            .await?
    };
    submit(controller_client, &genesis).await?;
    let mut claim_entropy = [0_u8; 16];
    getrandom::fill(&mut claim_entropy)
        .map_err(|error| anyhow::anyhow!("claim entropy: {error}"))?;
    let mut request: KeyPackagesClaimRequestBody = serde_json::from_value(json!({
        "claim_request_id":URL_SAFE_NO_PAD.encode(claim_entropy),
        "target_agent_id":recipient.account.principal_id,
        "target_agent_verification_method":recipient.method,
        "target_agent_key_authorize_event_id":recipient.authorization,
        "intended_realm_id":realm,"effective_scope":scope,"mls_group_id":scope.canonical_mls_group_id()?,
        "claim_purpose":"realm_membership","required_capabilities":["ak.content.v1"],
        "target_keypackage_ref":package_ref,
        "expires_at":arkret_canonical::format_timestamp_canonical(Utc::now()+chrono::Duration::minutes(4)),
        "requester_account_id":recipient.controller,
        "service_binding":{"source_id":station.service_id(),"destination_id":station.service_id()},
        "requester_authorization":{"kind":"device","verification_method":method,
            "requester_device_id":principal.device_id,"device_authorize_event_id":principal.founding_authorize_event_id,
            "signed_at":arkret_canonical::format_timestamp_canonical(Utc::now()),
            "signature":{"kid":method,"signature_algorithm":"Ed25519","signature":"AA"}}
    }))?;
    let signed = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut request.requester_authorization
    else {
        unreachable!()
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        URL_SAFE_NO_PAD.encode(principal.device_signing_key.sign(&signed).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    let claim_result = expect_json(
        controller_client
            .post("/_arkret/self/keys/keypackages/claim")
            .header("idempotency-key", request.claim_request_id.as_str())
            .header("Content-Type", "application/json")
            .body(arkret_canonical::canonical_json_bytes(&request)?),
        StatusCode::OK,
    )
    .await;
    if direct_founding.is_some() && claim_result.is_err() {
        let captured = capture_claim_diagnostics(station, &request).await;
        eprintln!(
            "[agent-direct-claim-diagnostic] read_only_snapshot_saved={} raw_local_only=1",
            captured.is_ok()
        );
    }
    let claims: arkret_models_crypto::KeyPackagesClaimResponseBody =
        serde_json::from_value(claim_result?)?;
    let [claim] = claims.claims.as_slice() else {
        bail!("claim did not select one Agent package");
    };
    let resolution = controller_client
        .sdk()
        .open_service_resolution(station.service_id())
        .await?;
    arkret::verify_keypackage_claim_outcome(&claims, &resolution)?;
    ensure!(
        claim.keypackage_ref == package_ref,
        "Station selected another package"
    );
    let binding =
        MlsGovernanceBindingPayload::new(scope.clone(), Some(genesis.event_id.clone()), 0, 1, 0)?;
    let add = controller.add_member_with_governance_binding(
        &arkret::mls_key_package_record_from_claim(claim)?,
        &binding,
    )?;
    let payload = serde_json::to_value(
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            controller_client,
            &controller,
            genesis.event_id.clone(),
            0,
            &add.commit,
            binding,
        )
        .await?,
    )?;
    let commit = if let Some(founding) = direct_founding {
        authored(
            controller_client,
            recipient.controller,
            "ak.mls.commit",
            scope.clone(),
            payload,
            Utc::now(),
            Some(founding),
        )?
    } else {
        controller_client
            .author_event(realm.as_str(), "ak.mls.commit", payload)
            .await?
    };
    let mut welcome = arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(u64::try_from(
            Utc::now().timestamp_millis(),
        )?),
        realm_id: realm.clone(),
        effective_scope: scope.clone(),
        commit_event_ref: commit.event_id.clone(),
        recipient_actor_id: ActorId::account(recipient.account.clone()),
        recipient_endpoint: arkret_wire::MlsWelcomeRecipientEndpoint::AgentRuntime {
            verification_method: recipient.method.clone(),
        },
        keypackage_claim_ref: add.welcome.keypackage_claim_ref.clone(),
        ciphertext_base64url: add.welcome.ciphertext_base64url.clone(),
        producer_proof: arkret_wire::DetachedObjectSignature {
            context: arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            signature_algorithm: arkret_wire::DetachedSignatureAlgorithm::Ed25519,
            verification_method: method.clone(),
            signed_digest: arkret_wire::Hash::new(format!("sha256:{}", "0".repeat(64)))?,
            created_at: Utc::now(),
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(anyhow::Error::msg)?,
        },
    };
    let mut unsigned = serde_json::to_value(&welcome)?;
    unsigned
        .as_object_mut()
        .context("Welcome object")?
        .remove("producer_proof");
    welcome.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        method.clone(),
        arkret_canonical::normalize_timestamp_canonical(Utc::now()),
        &principal.device_signing_key,
    )?;
    let submission: arkret_wire::MlsCommitSubmission = arkret_wire::MlsCommitSubmission {
        approval_signatures: None,

        recovery_source: None,

        commit_event: commit.clone(),
        welcomes: vec![welcome.clone()],
        idempotency_key: arkret_wire::UuidV7::new(unique_uuid7().parse()?)?,
    };
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller_client
                .post("/_arkret/self/events")
                .header("Content-Type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&submission)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(&outcome, AuthoritySubmitResponseBody::Accepted { status: AuthorityCommitStatus::Committed, commit: accepted } if accepted.event_ref == commit.event_id),
        "controller MLS Add was not accepted: {outcome:?}"
    );
    let accepted = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        controller_client,
        &commit.event_id,
    )
    .await?;
    let base = arkret_wire::MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: genesis.event_id.clone(),
        cipher_suite: NonEmptyString::new("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
            .map_err(anyhow::Error::msg)?,
        current_mls_commit_event_ref: genesis.event_id.clone(),
        epoch: 0,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: tree_ref,
    };
    controller.install_accepted_commit(&accepted, &base)?;
    Ok(ControllerAdd {
        controller,
        request,
        claim: claim.clone(),
        welcome,
        accepted,
    })
}

pub(super) struct MemberGroups {
    pub state_ref: EventId,
    pub controller: ArkretMlsGroup,
    pub agent: ArkretMlsGroup,
}

/// Enroll an authorized Agent in an ordinary Realm using its own runtime
/// session and the controller's accepted membership and Device key.
pub(super) async fn enroll_ordinary_group(
    station: &ArkretServer,
    controller: &TestActorClient,
    session: &AgentRuntimeSession,
    realm: &RealmId,
) -> Result<MemberGroups> {
    enroll_group(station, controller, session, &session.runtime, realm, None).await
}

async fn enroll_group(
    station: &ArkretServer,
    controller_client: &TestActorClient,
    agent_session: &AgentRuntimeSession,
    runtime: &TestActorClient,
    realm: &RealmId,
    direct_founding: Option<&EventId>,
) -> Result<MemberGroups> {
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let agent_identity = ArkretMlsIdentity::new_agent(
        ActorId::account(agent_session.agent_account.clone()),
        agent_session.verification_method.clone(),
        agent_session.key_authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(agent_session.runtime_key.clone()),
    )?;
    let package = agent_identity.key_package_record()?;
    let private = tempfile::NamedTempFile::new()?;
    std::fs::write(private.path(), agent_identity.export_private_state()?)?;
    private.as_file().sync_all()?;
    let upload = agent_identity.signed_key_packages_upload_request(
        std::slice::from_ref(&package),
        agent_session.verification_method.as_str(),
    )?;
    let uploaded = runtime.sdk().keypackages_upload(&upload).await?;
    ensure!(
        uploaded.accepted_count == 1
            && uploaded.rejections.is_empty()
            && uploaded.keypackage_refs == [package.keypackage_ref.to_string()],
        "Agent KeyPackage publication was not accepted exactly: {uploaded:?}"
    );
    let ControllerAdd {
        mut controller,
        request,
        claim,
        welcome,
        accepted,
    } = admit_agent(
        station,
        controller_client,
        Recipient {
            controller: &agent_session.controller_account,
            account: &agent_session.agent_account,
            method: &agent_session.verification_method,
            authorization: &agent_session.key_authorization,
        },
        realm,
        direct_founding,
        package.keypackage_ref.as_str(),
    )
    .await?;
    let commit = &accepted.event;
    let (queued, acknowledgement_token) =
        crate::scenarios::mls_lifecycle_live::recipient_welcomes(runtime).await?;
    ensure!(queued.contains(&welcome));
    let own_claims = runtime
        .sdk()
        .keypackages_claim_query(&arkret_models_crypto::KeyPackagesClaimQueryRequestBody {
            claim_id: arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
        })
        .await?;
    garth::mls::verify_welcome_claim(
        &welcome,
        &garth::mls::LocalMlsEndpoint::agent_runtime(
            realm.clone(),
            ActorId::account(agent_session.agent_account.clone()),
            agent_session.verification_method.clone(),
        ),
        &accepted,
        &own_claims,
        station.service_id(),
        &agent_session.key_authorization,
    )?;
    let restored = ArkretMlsIdentity::restore_from_private_state(
        ActorId::account(agent_session.agent_account.clone()),
        MlsEndpointIdentity::agent_runtime(
            agent_session.agent_account.principal_id.clone(),
            agent_session.verification_method.clone(),
            agent_session.key_authorization.clone(),
        )?,
        &std::fs::read(private.path())?,
    )?;
    let mut agent =
        ArkretMlsGroup::join_from_verified_welcome_delivery(restored, &welcome, &accepted)?;
    let roster = arkret::MlsMemberRosterAuthorityReadRequestBody {
        realm_id: realm.clone(),
        effective_scope: scope.clone(),
        mls_group_id: scope.canonical_mls_group_id()?,
        target_commit_event_ref: commit.event_id.clone(),
        target_epoch: 1,
        caller_actor_id: ActorId::account(agent_session.agent_account.clone()),
        cursor: None,
    };
    let page = runtime.sdk().self_mls_roster_authority(&roster).await?;
    ensure!(page.roster.next_cursor.is_none() && page.roster.records.len() == 2);
    let peer =
        arkret::verify_mls_member_roster_authority_pages(std::slice::from_ref(&page), &roster)?;
    let public = runtime
        .sdk()
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &peer,
            &page.roster.manifest,
        ))
        .await?;
    arkret::install_verified_mls_self_roster_bindings(&mut agent, &[page], &roster, &public)
        .map_err(anyhow::Error::msg)?;
    let mut controller_roster = roster.clone();
    controller_roster.caller_actor_id = ActorId::account(agent_session.controller_account.clone());
    let controller_page = controller_client
        .sdk()
        .self_mls_roster_authority(&controller_roster)
        .await?;
    let peer = arkret::verify_mls_member_roster_authority_pages(
        std::slice::from_ref(&controller_page),
        &controller_roster,
    )?;
    let public = controller_client
        .sdk()
        .self_mls_group_state_material(&arkret::mls_roster_genesis_material_request(
            &peer,
            &controller_page.roster.manifest,
        ))
        .await?;
    arkret::install_verified_mls_self_roster_bindings(
        &mut controller,
        &[controller_page],
        &controller_roster,
        &public,
    )
    .map_err(anyhow::Error::msg)?;
    let directory = tempfile::tempdir()?;
    agent = persist_and_reopen_agent_welcome(
        &agent,
        &welcome,
        &own_claims,
        &directory.path().join("welcome"),
    )?;
    let receipt = agent.identity().sign_recipient_mls_durable_receipt(
        arkret_models_crypto::RecipientMlsDurableReceipt {
            domain: NonEmptyString::new(
                arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
            )
            .map_err(anyhow::Error::msg)?,
            claim_request_id: request.claim_request_id.clone(),
            keypackage_ref: NonEmptyString::new(claim.keypackage_ref.clone())
                .map_err(anyhow::Error::msg)?,
            recipient: arkret_models_crypto::RecipientMlsDurableSigner::Agent {
                recipient_agent_id: agent_session.agent_account.principal_id.clone(),
                recipient_agent_verification_method: agent_session.verification_method.clone(),
                agent_key_authorize_event_id: agent_session.key_authorization.clone(),
            },
            recipient_id: station.service_id().clone(),
            realm_id: realm.clone(),
            mls_group_id: request.mls_group_id.clone(),
            mls_epoch: 1,
            welcome_ref: welcome.welcome_id.clone(),
            welcome_digest: welcome.durable_receipt_digest()?,
            durable_at: Utc::now(),
            signature: arkret_models_crypto::KeyOperationSignature {
                kid: NonEmptyString::new(agent_session.verification_method.to_string())
                    .map_err(anyhow::Error::msg)?,
                signature_algorithm: None,
                signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                    .map_err(anyhow::Error::msg)?,
            },
        },
    )?;
    let consume = agent.identity().signed_key_packages_consume_request(
        arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
        receipt,
    )?;
    let consume = persist_and_reopen_agent_consume(&consume, &directory.path().join("consume"))?;
    runtime.sdk().keypackages_consume(&consume).await?;
    runtime
        .post("/_arkret/self/device-messages/ack")
        .header("Content-Type", "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &arkret_models_collaboration::device_messages::DeviceMessagesAcknowledgementRequestBody {
                acknowledgement_token,
            },
        )?)
        .send()
        .await?
        .error_for_status()?;
    Ok(MemberGroups {
        state_ref: commit.event_id.clone(),
        controller,
        agent,
    })
}

pub(super) async fn join(
    station: &ArkretServer,
    controller_client: &TestActorClient,
    agent_session: &AgentRuntimeSession,
    runtime: &TestActorClient,
    founded: direct_evidence::Founded,
) -> Result<Joined> {
    let realm = founded.coordinates.realm_id.clone();
    let strand = founded.coordinates.main_strand_id.clone();
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let MemberGroups {
        state_ref,
        controller,
        agent,
    } = enroll_group(
        station,
        controller_client,
        agent_session,
        runtime,
        &realm,
        Some(&founded.create_ref),
    )
    .await?;
    let payload = arkret_models_collaboration::events_payloads::direct_conversation::DirectConversationBoundPayload {
        pair_key: founded.coordinates.pair_key, unordered_participant_ids: vec![ActorId::account(agent_session.controller_account.clone()), ActorId::account(agent_session.agent_account.clone())], realm_id: realm.clone(), main_strand_id: founded.coordinates.main_strand_id, founding_unit_digest: founded.plan.founding_unit_digest, authorization_basis: founded.authorization_basis, initial_exact_pair_group_state_ref: state_ref.clone(), created_at: arkret_canonical::normalize_timestamp_canonical(Utc::now()),
    };
    let controller_bound = authored(
        controller_client,
        &agent_session.controller_account,
        "ak.direct_conversation.bound",
        scope.clone(),
        serde_json::to_value(&payload)?,
        Utc::now(),
        Some(&founded.create_ref),
    )?;
    let binding_commit = submit(controller_client, &controller_bound).await?;
    let mut agent_bound = agent_session.author_scoped_event(
        arkret_wire::EventKind::DirectConversationBound,
        scope,
        serde_json::to_value(&payload)?,
        vec![arkret_wire::SemanticRef::new(
            founded.create_ref.to_string(),
            "direct_conversation_founding_unit",
        )],
    )?;
    agent_bound.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(
            "ak.authority.direct_conversation_bootstrap_participant.v1".to_owned(),
        )
        .map_err(anyhow::Error::msg)?,
    );
    crate::harness::refresh_typed_event_proof_with_signing_seed(
        &mut agent_bound,
        agent_session.runtime_key.to_bytes(),
    )?;
    let loser = expect_json(
        runtime
            .post("/_arkret/self/events")
            .json(&arkret_wire::EventAdmissionSubmission::new(
                agent_bound.clone(),
            )),
        StatusCode::CONFLICT,
    )
    .await?;
    ensure!(
        loser["type"] == "https://arkret.org/problems/duplicate_conflict",
        "equivalent Agent binding was accepted: {loser:?}"
    );
    ensure!(
        runtime
            .sdk()
            .committed_event_get(&agent_bound.event_id)
            .await
            .is_err(),
        "losing binding Event left a committed write"
    );
    let retry: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            controller_client.post("/_arkret/self/events").json(
                &arkret_wire::EventAdmissionSubmission::new(controller_bound.clone()),
            ),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        matches!(&retry, AuthoritySubmitResponseBody::Accepted { status: AuthorityCommitStatus::Duplicate, commit }
        if commit == &binding_commit && commit.event_ref == controller_bound.event_id),
        "exact controller binding retry did not replay its original Commit: {retry:?}"
    );
    let result = controller_client
        .sdk()
        .direct_conversation_resolve(&DirectConversationResolveRequestBody {
            peer: arkret_models_collaboration::contact_operations::ContactPeer::Agent {
                actor_id: ActorId::account(agent_session.agent_account.clone()),
                controller_account_id: agent_session.controller_account.clone(),
            },
        })
        .await?;
    let DirectConversationResolveResponseBody::Found {
        coordinates,
        group_state_ref,
        ..
    } = result
    else {
        bail!("accepted Direct MLS binding did not resolve Found");
    };
    ensure!(group_state_ref == state_ref);
    let binding = coordinates
        .binding_event_ref
        .context("found Direct accepted binding")?;
    ensure!(
        binding == controller_bound.event_id,
        "resolver substituted the losing bound Event"
    );
    println!(
        "[agent-direct-mls] actual_genesis_add_welcome=1 verified_complete_roster=1 durable_private_reopen=1 actual_claim_consume=1 single_binding_ref=1 equivalent_loser_zero_write=1 exact_replay=1 resolver_found=1"
    );
    Ok(Joined {
        realm,
        strand,
        binding,
        state_ref,
        controller,
        agent,
    })
}
