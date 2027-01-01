//! Native KeyPackage lifecycle with real issued members and a restored durable MLS snapshot.
use anyhow::Result;
use arkret::{ArkretMlsGroup, MlsGovernanceBindingPayload};
use arkret_models_crypto::*;
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::device_messages::DeviceMessagesAcknowledgementRequestBody;
use arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority;
use arkret_wire::{
    ActorId, Base64UrlString, DeviceId, DidUrl, EndpointId, EventKind, MlsCommitSubmission,
    NonEmptyString, ScopeRef,
};

use super::*;
use crate::harness::{
    CanonicalClientRequest, CanonicalJsonBody as _, TestActorClient, expect_json,
};
use crate::scenarios::mls_lifecycle_live::{self as mls, Member};

const SCOPE: [&str; 25] = [
    "ak.self.keys.keypackages.command.claim.v1",
    "ak.self.keys.keypackage_claim.read.resolve.v1",
    "ak.self.keys.keypackages.command.consume.v1",
    "ak.self.keys.keypackages.command.revoke.v1",
    "ak.peer.mimi.strand.command.update.v1",
    "ak.peer.mimi.consent.command.request.v1",
    "ak.peer.mimi.consent.command.update.v1",
    "ak.open.mimi.identifier.read.lookup.v1",
    "ak.peer.mimi.key_material.exchange.request.v1",
    "ak.peer.realm_join.read.bootstrap.v1",
    "ak.peer.realm_join.read.preview.v1",
    "ak.peer.keys.read.lookup.v1",
    "ak.peer.signal.command.relay.v1",
    "ak.peer.mimi.message.command.submit.v1",
    "ak.peer.mimi.strand.command.notify.v1",
    "ak.self.current_state.read.exact.v1",
    "ak.self.call.media_token.exchange.issue.v1",
    "ak.peer.invites.command.submit.v1",
    "ak.self.mls.first_leaf.command.reconcile.v1",
    "ak.peer.mls.first_leaf.command.reconcile.v1",
    "ak.self.mls.removal_target.read.resolve.v1",
    "ak.peer.mls.removal_target.read.resolve.v1",
    "ak.peer.mls.claim_finality.read.resolve.v1",
    "ak.self.keys.keypackage_disposal.read.resolve.v1",
    "ak.peer.call.media_token.exchange.issue.v1",
];

pub(super) fn member(client: TestActorClient, station: &arkret_wire::DidCoreId) -> Result<Member> {
    let principal = client
        .principal
        .as_ref()
        .context("native member custody absent")?;
    let account = arkret_wire::AccountId::new(principal.core_id.clone(), station.clone());
    Ok(Member {
        actor: ActorId::account(account.clone()),
        account,
        device: principal.device_id.clone(),
        method: DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
            .map_err(anyhow::Error::msg)?,
        key: principal.device_signing_key.clone(),
        authorize_event_id: principal.founding_authorize_event_id.clone(),
        client,
    })
}

// These are propagation phases, not inferred HTTP facts or domain proof.
struct FailurePhase(std::sync::Mutex<(&'static str, u32)>);

impl FailurePhase {
    fn mark(&self, stage: &'static str, line: u32) {
        if let Ok(mut phase) = self.0.lock() {
            *phase = (stage, line);
        }
    }

    fn retain_failure(&self) {
        let Some(directory) = std::env::var_os("COTEST_NATIVE_FAILURE_DIAGNOSTICS_DIR") else {
            return;
        };
        let Ok(phase) = self.0.lock() else {
            return;
        };
        let source = file!();
        if source != "src/scenarios/native_operation_contracts/mls_interop.rs" || phase.1 == 0 {
            return;
        }
        // Failure to retain a diagnostic must never replace the original error.
        let retained = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(std::path::PathBuf::from(directory).join("mls-interop.json"))?;
            file.write_all(&serde_json::to_vec(&json!({
                "case": "mls_interop_retains_native_claims_mls_and_mimi_originals",
                "stage": phase.0,
                "source": source,
                "line": phase.1,
                "status": null,
                "error_code": null
            }))?)
        };
        let _ = retained();
    }
}

pub(super) async fn run() -> Result<()> {
    let phase = FailurePhase(std::sync::Mutex::new(("deployment", 0)));
    let result = run_with_phase(&phase).await;
    if result.is_err() {
        phase.retain_failure();
    }
    result
}

async fn run_with_phase(phase: &FailurePhase) -> Result<()> {
    let (result,observations)=observe(crate::harness::heap_future(|| async {
        phase.mark("deployment", line!());
        let deployment=crate::harness::heap_future(|| crate::harness::deployment::actual_agent_deployment("native-keypackage-lifecycle")).await?;
        phase.mark("recipient_session", line!());
        let device=DeviceId::new(arkret_identifiers::new_prefixed_uuid7("ak:device:"))?;
        let ca=deployment.station.tls_ca_path().context("owned Station CA absent")?;
        let bob_http=reqwest::Client::builder().tls_backend_rustls().tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?).cookie_store(true).redirect(reqwest::redirect::Policy::none()).timeout(std::time::Duration::from_secs(45)).build()?;
        let bob=crate::harness::heap_future(|| deployment.station.canonical_client(CanonicalClientRequest { http:&bob_http,endpoints:&deployment.endpoints,oidc_client_id:&deployment.oidc_client_id,handle:"bob",password:"1amTester!",device_id:device.as_str(),display_name:"MLS recipient" })).await?;
        let bob=member(bob,deployment.station.service_id())?;
        let alice=member(deployment.controller,deployment.station.service_id())?;
        let stations=[&deployment.station];
        phase.mark("realm_membership", line!());
        let realm:arkret_wire::RealmId=crate::harness::heap_future(|| crate::scenarios::human_device_producer_live::create_realm_with_join_rule(&alice.client,"Native KeyPackage lifecycle","public",&stations)).await?.parse()?;
        let realm_genesis=mls::accepted_full_view(&alice.client,&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,realm.digest_bytes())).await?;
        let join=bob.client.author_event(realm.as_str(),EventKind::MemberState.as_str(),crate::scenarios::human_device_producer_live::membership_payload(realm.as_str(),bob.account.clone(),arkret_models_kernel::governance::membership_invite::MembershipPayloadState::Join,"native MLS recipient")?).await?;
        let joined=crate::scenarios::human_device_producer_live::submit_and_expect_commit(&bob.client,&bob.account,bob.device.as_str(),&join).await?;
        let bob_identity=bob.mls_identity().await?;
        phase.mark("keypackage_upload", line!());
        let first=bob_identity.key_package_record()?;
        let spare=bob_identity.key_package_record()?;
        let upload=bob_identity.signed_key_packages_upload_request(&[first.clone(),spare.clone()],bob.method.as_str())?;
        let uploaded:KeyPackagesUploadResponseBody=serde_json::from_value(expect_json(bob.client.post("/_arkret/self/keys/keypackages/upload").json(&upload),reqwest::StatusCode::OK).await?)?;
        ensure!(uploaded.accepted_count==2,"native KeyPackages were not accepted");
        let scope=ScopeRef::Realm { realm_id:realm.clone() };
        let group_id=scope.canonical_mls_group_id()?;
        phase.mark("mls_genesis", line!());
        let genesis_binding=MlsGovernanceBindingPayload::new(scope.clone(),None,0,0,0)?;
        let mut alice_group=alice.mls_identity().await?.create_group_with_governance_binding(&scope,&genesis_binding)?;
        alice_group.install_local_creator_binding(alice.actor.clone(),Some(alice.authorize_event_id.clone()))?;
        let leaves=alice_group.verified_leaf_bindings()?;
        let [creator]=leaves.as_slice() else {anyhow::bail!("MLS genesis must have the exact founding leaf")};
        let creator_authority=MlsGenesisCreatorLeafAuthority { leaf_signature_key_base64url:creator.signature_key.clone(),endpoint:EndpointId::Device { device_id:alice.device.clone() },authorization_event_ref:alice.authorize_event_id.clone() };
        let (info,tree)=alice_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
        let info_ref=arkret_wire::BlobRef::from_bytes(&info).to_string();
        let tree_ref=arkret_wire::BlobRef::from_bytes(&tree).to_string();
        let genesis=alice.client.author_event(realm.as_str(),EventKind::MlsGenesis.as_str(),mls::canonical(json!({"cipher_suite":mls::ACTIVE_SUITE,"group_info_ref":info_ref,"ratchet_tree_ref":tree_ref,"governance_binding":genesis_binding,"creator_leaf_authority":creator_authority,}))?).await?;
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(&alice.client,&alice.account,alice.device.as_str(),&genesis, &genesis_public).await?;
        crate::scenarios::message_mls_cross_station_live::install_bindings(&mut alice_group,&[&alice]).await?;
        let base=crate::scenarios::agent_runtime_live::current_group(&alice.client,&scope).await?;
        ensure!(base.genesis_event_ref==genesis.event_id && base.epoch==0,"native first-leaf claim does not reference the accepted MLS Genesis");
        let mut request_id=[0u8;16];getrandom::fill(&mut request_id).context("obtain claim OS entropy")?;
        phase.mark("keypackage_claim", line!());
        let mut claim_request=mls::claim_request_between(&alice,&deployment.station,&deployment.station,&bob,&realm,group_id.as_str(),request_id,jiff::SignedDuration::from_mins(4))?;
        crate::scenarios::cross_station_mls_welcome::authorize_leaf_request(&mut claim_request,&alice,&bob,&base,&joined,None)?;
        let leaf = claim_request.leaf_allocation.as_ref().context("missing signed first leaf")?;
        let mut first_request = arkret_wire::MlsFirstLeafRequestBody {
            realm_id: realm.clone(),
            caller: leaf.target.clone(),
            target_membership_commit_id: joined.commit_id.clone(),
            leaf_allocation: Some(leaf.clone()),
        };
        let leaf_path = "/_arkret/self/mls/first-leaves/reconcile";
        let published = expect_json(bob.client.post(leaf_path).json(&first_request), reqwest::StatusCode::OK).await?;
        first_request.leaf_allocation = None;
        // Only a current MLS leaf may retrieve a newly joined member's consent.
        first_request.caller = arkret_wire::MlsJoinSigner {
            actor_id: alice.actor.clone(),
            endpoint: EndpointId::Device { device_id: alice.device.clone() },
            authorization_event_ref: alice.authorize_event_id.clone(),
            verification_method: alice.method.clone(),
        };
        let disclosed = super::peer_membership_reads::peer(&deployment.station,
            "/_arkret/peer/mls/first-leaves/reconcile", &first_request).await?;
        ensure!(published == disclosed && disclosed == json!(leaf), "first leaf changed between owner publication and peer lookup");
        let send_claim=||alice.client.post("/_arkret/self/keys/keypackages/claim").header("Idempotency-Key",claim_request.claim_request_token.as_str()).json(&claim_request);
        let original=expect_json(send_claim(),reqwest::StatusCode::OK).await?;
        ensure!(expect_json(send_claim(),reqwest::StatusCode::OK).await?==original,"claim retry changed the original");
        let claimed:KeyPackagesClaimResponseBody=serde_json::from_value(original.clone())?;
        claimed.validate_shape().map_err(anyhow::Error::msg)?;
        ensure!(claimed.claims.len()==1,"native claim omitted the actual recipient package");
        let claim=&claimed.claims[0];
        ensure!(claim.actor_id==bob.actor && claim.endpoint.device_id()==Some(&bob.device) && claim.authorization_event_id == bob.authorize_event_id,"claim changed its accepted Device");
        let query=KeyPackagesClaimQueryRequestBody { claim_id:claim.claim_id.clone().parse()? };
        let queried=expect_json(bob.client.post("/_arkret/self/keys/keypackage-claims/resolve").json(&query),reqwest::StatusCode::OK).await?;
        ensure!(queried==original,"recipient claim lookup changed the original outcome");
        phase.mark("mls_add_welcome", line!());
        let add_binding=MlsGovernanceBindingPayload::new(scope.clone(),Some(genesis.event_id.clone()),0,1,0)?;
        let add=alice_group.add_member_with_governance_binding(&mls::claimed_keypackage_record(claim,&bob)?,&add_binding)?;
        let (payload, material) = mls::commit_payload_with_public_material(&alice_group,genesis.event_id.clone(),0,&add.commit,add_binding)?;
        let commit_event=alice.client.author_event(realm.as_str(),EventKind::MlsCommit.as_str(),mls::canonical(serde_json::to_value(payload)?)?).await?;
        let welcome=mls::signed_welcome(&alice,&commit_event,&bob,&add.welcome)?;
        let submission=SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
    mls_group_state_material: Some(material.clone()),
    approval_signatures: None,

    recovery_source: None,
 commit_event:commit_event.clone(),welcomes:vec![welcome.clone()],idempotency_key:arkret_wire::UuidV7::new(mls::fresh_uuid_v7().parse()?)? });
        let accepted_genesis=mls::accepted_full_view(&alice.client,&genesis.event_id).await?;
        let accepted=expect_json(crate::scenarios::mls_lifecycle_live::self_submission_request(&alice.client, &submission)?,reqwest::StatusCode::OK).await?;
        let committed=mls::accepted_full_view(&alice.client,&commit_event.event_id).await?;
        let base=arkret_wire::MlsGroupValue { effective_scope:scope.clone(),genesis_event_ref:genesis.event_id.clone(),cipher_suite:NonEmptyString::new(mls::ACTIVE_SUITE).map_err(anyhow::Error::msg)?,current_mls_commit_event_ref:genesis.event_id.clone(),epoch:0,current_key_access_revision:0,covered_key_access_revision:0,public_tree_ref:tree_ref.parse()? };
        ensure!(alice_group.install_accepted_commit(&committed,&base)?==1,"sender did not install its accepted Add");
        crate::scenarios::message_mls_cross_station_live::install_bindings(&mut alice_group,&[&alice,&bob]).await?;
        let (queued,ack)=mls::recipient_welcomes(&bob.client).await?;
        ensure!(queued==vec![welcome.clone()],"recipient did not receive the exact admitted Welcome");
        let mut bob_group=ArkretMlsGroup::join_from_verified_welcome_delivery(bob_identity,&welcome,&committed)?;
        crate::scenarios::message_mls_cross_station_live::install_bindings(&mut bob_group,&[&alice,&bob]).await?;
        phase.mark("durable_snapshot", line!());
        let record=bob_group.export_state_record()?;
        let bytes=serde_json::to_vec(&record)?;
        let mut durable=tempfile::NamedTempFile::new()?;
        use std::io::Write as _;
        durable.write_all(&bytes)?;durable.as_file().sync_all()?;
        let restored_record:MlsGroupStateRecord=serde_json::from_slice(&std::fs::read(durable.path())?)?;
        let mut restored=ArkretMlsGroup::restore_from_state_record(&restored_record)?;
        crate::scenarios::message_mls_cross_station_live::install_bindings(&mut restored,&[&alice,&bob]).await?;
        ensure!(restored.epoch()==1 && restored.group_id()==group_id,"recipient durable snapshot did not restore the accepted group");
        bob.client.post("/_arkret/self/device-messages/ack").canonical_json(&DeviceMessagesAcknowledgementRequestBody { acknowledged_indices: vec![0], acknowledgement_token:ack })?.send().await?.error_for_status()?;
        phase.mark("keypackage_consume", line!());
        let receipt=RecipientMlsDurableReceipt {
            claim_id: claim.claim_id.clone().parse()?,
 domain:NonEmptyString::new(arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1).map_err(anyhow::Error::msg)?,claim_request_token:claim_request.claim_request_token.clone(),keypackage_ref:NonEmptyString::new(claim.keypackage_ref.clone()).map_err(anyhow::Error::msg)?,recipient_actor_id:arkret_wire::ActorId::account(bob.account.clone()),
recipient_endpoint:arkret_wire::EndpointId::Device {device_id:bob.device.clone()},
authorization_event_id:claim.authorization_event_id.clone(),recipient_id:deployment.station.service_id().clone(),effective_scope:arkret_wire::ScopeRef::realm(realm.clone()),mls_epoch:restored.epoch(),welcome_ref:welcome.welcome_id.clone(),welcome_digest:welcome.durable_receipt_digest()?,durable_at:arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),signature:KeyOperationSignature { kid:NonEmptyString::new(bob.method.to_string()).map_err(anyhow::Error::msg)?,signature_algorithm:None,signature:Base64UrlString::new("AA").map_err(anyhow::Error::msg)? } };
        let signer=bob.mls_identity().await?;
        let consume=signer.signed_key_packages_consume_request(claim.claim_id.clone().parse()?,signer.sign_recipient_mls_durable_receipt(receipt)?)?;
        let consumed=expect_json(bob.client.post("/_arkret/self/keys/keypackages/consume").json(&consume),reqwest::StatusCode::OK).await?;
        ensure!(expect_json(bob.client.post("/_arkret/self/keys/keypackages/consume").json(&consume),reqwest::StatusCode::OK).await?==consumed,"consume retry changed the accepted durable receipt");
        phase.mark("keypackage_revoke", line!());
        let unused=if claim.keypackage_ref==first.keypackage_ref.to_string() {spare.keypackage_ref.to_string()} else {first.keypackage_ref.to_string()};
        let revoke=KeyPackagesRevokeRequestBody {keypackage_refs:vec![unused.clone()],endpoint:arkret_wire::EndpointId::Device {device_id:bob.device.clone()},agent_key_authorize_event_id:None,reason:None};
        let revoked=expect_json(bob.client.post("/_arkret/self/keys/keypackages/revoke").json(&revoke),reqwest::StatusCode::OK).await?;
        ensure!(revoked["revoked_keypackage_digests"]==json!([unused]),"native revoke did not remove the unused accepted package");
        let membership=mls::accepted_full_view(&bob.client,&join.event_id).await?;
        phase.mark("owner_disposal", line!());
        let disposed = expect_json(bob.client.post("/_arkret/self/keys/keypackage-disposals/resolve")
            .json(&arkret_wire::KeyPackageDisposalRequestBody {
                keypackage_ref: NonEmptyString::new(unused.clone()).map_err(anyhow::Error::msg)?,
            }), reqwest::StatusCode::OK).await?;
        ensure!(disposed["disposable"] == true && disposed["keypackage_ref"] == json!(unused),
            "revoked package not disposable to its exact owner");
        let finality = super::peer_membership_reads::peer(&deployment.station,
            "/_arkret/peer/mls/claim-finality/resolve", &json!({"claim_attestation":claim.claim_attestation})).await?;
        let proof: arkret_wire::MlsClaimFinalityProof = serde_json::from_value(finality["proof"].clone())?;
        ensure!(proof.claim_attestation == claim.claim_attestation && proof.commit_event_ref.as_ref() == Some(&commit_event.event_id)
            && proof.is_timely_at(arkret_canonical::Timestamp::now()), "finality did not bind the original accepted claim");
        let removal_request = arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadRequestBody {
            effective_scope: scope.clone(), genesis_event_ref: genesis.event_id.clone(),
            current_mls_commit_event_ref: commit_event.event_id.clone(), caller_actor_id: alice.actor.clone(),
            endpoint: arkret_wire::EndpointId::Device { device_id: alice.device.clone() },
            authorization_event_ref: alice.authorize_event_id.clone(), recovery_authorization_event_ref: None,
        };
        let local = expect_json(alice.client.post("/_arkret/self/mls/removal-targets/resolve")
            .json(&removal_request), reqwest::StatusCode::OK).await?;
        let remote = super::peer_membership_reads::peer(&deployment.station,
            "/_arkret/peer/mls/removal-targets/resolve", &removal_request).await?;
        let targets: arkret_models_kernel::mls_roster_authority::MlsRemovalTargetsReadResponseBody =
            serde_json::from_value(local.clone())?;
        targets.validate_for_request(&removal_request)?;
        ensure!(local == remote && targets.removal_leaf_indices.is_empty() && targets.epoch == restored.epoch(),
            "different removal plan or fabricated eviction for current leaves");
        phase.mark("mimi_control", line!());
        let mimi_control=crate::harness::heap_future(|| super::mimi_control::exercise(&deployment.station,&alice,&bob,&membership.commit,&committed)).await?;
        phase.mark("peer_membership_reads", line!());
        let peer_reads=crate::harness::heap_future(|| super::peer_membership_reads::exercise(&deployment.station,&alice,&bob,&realm,&membership)).await?;
        phase.mark("peer_signal", line!());
        let signal=crate::harness::heap_future(|| super::peer_signal::exercise(&deployment.station,&alice,&bob,&realm,&commit_event.event_id,&mut alice_group,&mut restored)).await?;
        phase.mark("mimi_message", line!());
        let binding:arkret_wire::CommittedEventFullView=serde_json::from_value(mimi_control["binding_commit"].clone())?;
        let mimi_message=crate::harness::heap_future(|| super::mimi_message::exercise(&deployment.station,&alice,&bob,&mut alice_group,&mut restored,&realm,&commit_event.event_id,&binding)).await?;
        phase.mark("mimi_notify", line!());
        let mimi_notify=crate::harness::heap_future(|| super::mimi_notify::exercise(&deployment.station,&bob,&realm,&binding,&mimi_message)).await?;
        phase.mark("watch_current", line!());
        let watch_current=crate::harness::heap_future(|| super::watch_current::exercise(&deployment.station,&alice,&bob,&realm)).await?;
        phase.mark("media_token", line!());
        let media_token=crate::harness::heap_future(|| super::media_token::exercise(&deployment.station,&alice,&realm,&bob,&mut restored,&commit_event.event_id)).await?;
        phase.mark("peer_invite", line!());
        let peer_invite=crate::harness::heap_future(|| super::peer_invite::exercise(&deployment.station,&alice,&bob)).await?;
        phase.mark("authority_originals", line!());
        let database=deployment.station.configured_database_url().context("native database absent")?.to_owned();
        let claim_id=claim.claim_id.clone();
        let originals=tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut db=postgres::Client::connect(&database,postgres::NoTls)?;
            let binding:Value=db.query_one("SELECT to_jsonb(b) FROM keypackage_claim_welcome_bindings b WHERE claim_id=$1",&[&claim_id])?.get(0);
            let ledger:Value=db.query_one("SELECT to_jsonb(c) FROM peer_keypackage_claims c WHERE source_id=$1 AND claim_request_token=$2",&[&binding["source_id"].as_str().context("claim source absent")?,&binding["claim_request_token"].as_str().context("claim request absent")?])?.get(0);
            let revoked:Value=db.query_one("SELECT to_jsonb(k) FROM mls_key_packages k WHERE keypackage_ref=$1",&[&unused])?.get(0);
            Ok(json!({"welcome_binding":binding,"claim":ledger,"revoked_package":revoked}))
        }).await??;
        retain_diagnostic("mls-lifecycle",&json!({"originals":originals,"claim":original,"consumed":consumed,"revoked":revoked}))?;
        ensure!(originals["claim"]["state"]=="consumed" && originals["claim"]["outcome"]==original && originals["revoked_package"]["claimed_by_mls_group_id"]=="revoked" && originals["revoked_package"]["claim_expires_at_unix_ms"].is_null(),"native KeyPackage ledger lost its accepted lifecycle");
        Ok::<_,anyhow::Error>(json!({"finality":finality,"mimi_notify":mimi_notify,"mimi_message":mimi_message,"watch_current":watch_current,"media_token":media_token,"peer_invite":peer_invite,"peer_reads":peer_reads,"signal":signal,"mimi_control":mimi_control,"claim_request":claim_request,"claim":claimed,"query":queried,"upload":upload,"uploaded":uploaded,"member_join":join,"member_join_commit":joined,"genesis":genesis,"accepted_genesis":accepted_genesis,"realm_genesis":realm_genesis,"submission":submission,"accepted":accepted,"committed":committed,"welcome":welcome,"consume_request":consume,"consumed":consumed,"revoke_request":revoke,"revoked":revoked,"durable_snapshot_digest":arkret_canonical::sha256_digest(&bytes),"restored_epoch":restored.epoch(),"authority_originals":originals,"processes":[deployment.coauth.server.native_process_identity()?,deployment.station.native_process_identity()?]}))
    })).await;
    let retained = retain_attempt("mls-interop", &observations);
    if retained.is_err() {
        phase.mark("retain_attempt", line!());
    }
    retained?;
    let mut artifact = result?;
    phase.mark("verify_schemas", line!());
    validate_exchange_schemas(&observations, &SCOPE)?;
    for exchange in &observations.exchanges {
        if SCOPE[18..].contains(&exchange.operation_id.as_str())
            && exchange.operation_id.as_str().starts_with("ak.peer.")
        {
            verify_native_station_http_request(&observations, exchange, &[])?;
        }
    }
    let proof: arkret_wire::MlsClaimFinalityProof =
        serde_json::from_value(artifact["finality"]["proof"].clone())?;
    verify_native_station_keypackage_signature(
        &observations,
        &proof.signature,
        proof.checked_at,
        &proof.signing_bytes()?,
    )?;
    phase.mark("verify_claim_receipt", line!());
    let claimed: KeyPackagesClaimResponseBody = serde_json::from_value(artifact["claim"].clone())?;
    let original_request: KeyPackagesClaimRequestBody =
        serde_json::from_value(artifact["claim_request"].clone())?;
    claimed
        .validate_for_request(&original_request)
        .map_err(anyhow::Error::msg)
        .context("native claim receipt changed the actual request selectors")?;
    verify_native_station_keypackage_signature(
        &observations,
        &claimed.claim_receipt.signature,
        claimed.claim_receipt.claimed_at,
        &peer_keypackage_claim_receipt_signing_bytes(&claimed.claim_receipt)?,
    )?;
    phase.mark("verify_consume_receipt", line!());
    let consumed: KeyPackagesConsumeResponseBody =
        serde_json::from_value(artifact["consumed"].clone())?;
    let request: RecipientMlsDurableReceipt =
        serde_json::from_value(artifact["consume_request"].clone())?;
    let receipt = consumed
        .consume_receipt
        .reconstruct(request.clone())
        .map_err(anyhow::Error::msg)?;
    receipt.validate_shape().map_err(anyhow::Error::msg)?;
    ensure!(
        receipt.request_digest.as_str() == keypackages_consume_request_digest(&request)?
            && consumed.consume_signing_key.verification_method.as_str()
                == receipt.signature.kid.as_str(),
        "native consume receipt changed its exact request"
    );
    verify_native_station_keypackage_signature(
        &observations,
        &receipt.signature,
        receipt.consumed_at,
        &receipt.canonical_signing_bytes()?,
    )?;
    phase.mark("verify_stream_commits", line!());
    let views = ["realm_genesis", "accepted_genesis", "committed"]
        .map(|member| serde_json::from_value(artifact[member].clone()))
        .into_iter()
        .collect::<std::result::Result<Vec<arkret_wire::CommittedEventFullView>, _>>()?;
    verify_native_station_commits(&observations, &views)?;
    for view in &views {
        ensure!(
            view.commit.governance_generation == 0
                && view.commit.authority_ref
                    == arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                        views[0].event.event_id.clone()
                    ),
            "MLS commit changed its accepted Realm governor"
        );
    }
    phase.mark("verify_mimi_control", line!());
    super::mimi_control::verify(&observations, &artifact["mimi_control"])?;
    phase.mark("verify_bootstrap_current", line!());
    let binding: arkret_wire::CommittedEventFullView =
        serde_json::from_value(artifact["mimi_control"]["binding_commit"].clone())?;
    let mut value = serde_json::to_value(&binding.event.payload)?;
    let room = value
        .as_object_mut()
        .and_then(|body| body.remove("mimi_room_uri"))
        .context("binding room URI")?;
    let stored = &artifact["peer_reads"]["bootstrap"]["snapshot"];
    let assembled = arkret_wire::stored_snapshot::deserialize(stored.clone())?;
    let snapshot = &stored["manifest"];
    ensure!(
        snapshot["realm_id"] == json!(binding.event.scope_ref.require_realm_id()?)
            && snapshot["visible_stream_heads"]
                .as_array()
                .context("visible heads")?
                .iter()
                .any(|head| {
                    head["stream_ref"] == json!(binding.commit.stream_ref)
                        && head["stream_position"].as_u64().is_some_and(|pos| {
                            pos > binding.commit.stream_position
                                || (pos == binding.commit.stream_position
                                    && head["commit_id"] == json!(binding.commit.commit_id))
                        })
                }),
        "bootstrap does not cover the accepted binding stream"
    );
    let expected = json!({
        "selector":{"kind":"mimi_room_binding", "mimi_room_uri":room},
        "revision":{"commit_id":binding.commit.commit_id, "stream_position":binding.commit.stream_position},
        "value":value
    });
    ensure!(
        assembled
            .compact_pages()?
            .iter()
            .flatten()
            .any(|entry| json!(entry) == expected),
        "peer bootstrap omitted or changed its accepted MIMI binding Current"
    );
    phase.mark("verify_mimi_message", line!());
    super::mimi_message::verify(&observations, &artifact["mimi_message"])?;
    phase.mark("verify_mimi_notify", line!());
    super::mimi_notify::verify(
        &observations,
        &artifact["mimi_notify"],
        &artifact["mimi_message"],
    )?;
    phase.mark("verify_watch_current", line!());
    super::watch_current::verify(&observations, &artifact["watch_current"])?;
    phase.mark("verify_media_token", line!());
    super::media_token::verify(&observations, &artifact["media_token"])?;
    phase.mark("verify_peer_invite", line!());
    super::peer_invite::verify(&observations, &artifact["peer_invite"])?;
    phase.mark("verify_peer_membership_reads", line!());
    super::peer_membership_reads::verify(&observations, &artifact["peer_reads"])?;
    phase.mark("verify_peer_signal", line!());
    super::peer_signal::verify(&observations, &artifact["signal"])?;
    phase.mark("retain_evidence", line!());
    artifact["case"] = json!("mls_interop");

    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("mls-interop.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
