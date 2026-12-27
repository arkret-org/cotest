//! Recovery success is bound to native originals and the issuer's exact opaque record.
use arkret_models_crypto::{RecoveryTransactionCompletion, SecurityTransaction};
use arkret_models_identity::{IssueRecoveryCompletionGrantResponseBody, SessionGrantMetadata};

use super::*;
use crate::harness::{ClientSession, expect_json};
use crate::scenarios::_helpers::canonical_api::CanonicalApiFixture;
use crate::scenarios::human_pcr_station_binding::recovery;

const SCOPE: [&str; 8] = [
    "ak.self.endpoint_reconfirmation.command.register.v1",
    "ak.gate.station.endpoint_reconfirmation.command.exchange.v1",
    "ak.self.recovery_session.command.create.v1",
    "ak.self.recovery_session.proof.command.submit.v1",
    "ak.self.recovery_session.resource.get.v1",
    "ak.self.security_transaction.command.create.v1",
    "ak.self.security_transaction.resource.get.v1",
    "ak.gate.account.recovery_completion_grant.command.issue.v1",
];

pub(super) async fn run() -> Result<()> {
    let (result, observations) = observe(async {
        let deployment = crate::harness::deployment::actual_agent_deployment("native-policy-recovery").await?;
        let survivor = crate::harness::heap_future(|| super::device_pairing::pair(&deployment)).await?;
        let http = deployment.http.clone();
        let coauth_origin = deployment.coauth.base_url().to_owned();
        let issuer_database = deployment.coauth.pg.connect_url.clone();
        let fixture = CanonicalApiFixture::from_owned(deployment.station, deployment.controller, deployment.http, deployment.endpoints, deployment.oidc_client_id);
        let authority = recovery::prepare_recovery_authority(&fixture.client).await?;
        let policy = crate::scenarios::mls_lifecycle_live::accepted_full_view(&fixture.client, &authority.policy_event.event_id).await?;
        ensure!(policy.event == authority.policy_event, "policy admission changed the signed original");
        let prepared = recovery::prepare_native(&fixture, &authority.method, authority.seed).await?;
        let reanchor_refusal = prepared.reject_reanchor_authority_mismatch().await?;
        let completed = prepared.submit_native().await?;
        let url = format!("{coauth_origin}/_arkret/gate/account/recovery-completion-grants/issue");
        let issue = || -> Result<_> {
            let proof = arkret_signatures::dpop::build_dpop_proof(
                &arkret_signatures::dpop::DpopProofRequest::new("POST", &url).access_token(&completed.handoff.account_handoff_grant).canonical_request_digest(completed.request.canonical_request_digest()?),
                &completed.handoff.device_key.signing_key(),
            )?.proof_jwt;
            Ok(http.post(&url).header("Authorization", format!("DPoP {}", completed.handoff.account_handoff_grant)).header("DPoP", proof).json(&completed.request))
        };
        let issued = cotest_test_support::operation_observation::send_json_exchange(arkret_wire::ServiceOperationId::GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1, issue()?).await?;
        let replay = cotest_test_support::operation_observation::send_json_exchange(arkret_wire::ServiceOperationId::GATE_ACCOUNT_RECOVERY_COMPLETION_GRANT_COMMAND_ISSUE_V1, issue()?).await?;
        ensure!(issued == replay, "completion replay changed the original issuance");
        let response: IssueRecoveryCompletionGrantResponseBody = serde_json::from_value(issued.clone())?;
        let grant = response.issued_session;
        grant.validate_binding(
            &completed.completion.recovery_receipt.session_grant_ref.issuer_id,
            &completed.completion.recovery_receipt.account_id,
            &completed.request.initial_session.audience_id,
            &completed.request.initial_session.session_public_key,
            arkret_canonical::Timestamp::now(),
        )?;
        garth::SessionGrantState::from_initial_registration_outcome(&completed.request.initial_session, grant.clone(), response.issued_at)?;
        let native = &completed.completion;
        let c = &native.completion_attestation;
        let mut principal = completed.candidate.principal.clone().context("replacement custody absent")?;
        principal.founding_authorize_event_id = c.device_authorization_event_ref.event_id.clone();
        let ClientSession::Canonical { signing_key, .. } = completed.candidate.session() else { anyhow::bail!("native recovery requires canonical holder custody") };
        let client = fixture.server.actor_client(principal.did.as_str(), principal.device_id.as_str(), ClientSession::Canonical { grant: grant.session_grant.as_str().to_owned(), signing_key: signing_key.clone() }, Some(principal.clone()))?;
        crate::harness::heap_future(|| survivor.reconfirm(&client, &http, fixture.server.base_url())).await?;
        let transaction: SecurityTransaction = serde_json::from_value(expect_json(client.get(&format!("/_arkret/self/security-transactions/{}", c.transaction_id)), reqwest::StatusCode::OK).await?)?;
        ensure!(matches!(&transaction, SecurityTransaction::Recovery(value) if value == native), "resource lost the full original signed R or C");
        let authorize = crate::scenarios::mls_lifecycle_live::accepted_full_view(&client, &c.device_authorization_event_ref.event_id).await?;
        let reanchor = crate::scenarios::mls_lifecycle_live::accepted_full_view(&client, &c.reanchor_event_ref.event_id).await?;
        ensure!(authorize.commit.realm_id() == Some(&policy.commit.require_realm_id().expect("Realm commit").clone()) && reanchor.commit.realm_id() == Some(&policy.commit.require_realm_id().expect("Realm commit").clone())
            && authorize.commit.governance_generation == policy.commit.governance_generation, "Human recovery changed PCR lineage or governor");
        let hpke = arkret_crypto::identity_root::derive_identity_recovery_key_material(&principal.device_signing_key.to_bytes(), 0)?;
        ensure!(principal.device_hpke_private_key.as_ref().context("replacement HPKE custody absent")?.as_slice() == hpke.backup_hpke_serialized_private_key.as_slice(), "replacement HPKE custody differs from its submitted key");
        let station_database = fixture.server.configured_database_url().context("owned Station database absent")?.to_owned();
        let transaction_id = c.transaction_id.to_string();
        let issuer_id = grant.issuer_id.to_string();
        let principal_id = grant.account_id.principal_id.to_string();
        let account_station_id = grant.account_id.station_id.to_string();
        let token = grant.session_grant.as_str().to_owned();
        let originals = tokio::task::spawn_blocking(move || -> Result<Value> {
            let mut station = postgres::Client::connect(&station_database, postgres::NoTls)?;
            let raw_id = transaction_id.strip_prefix("ak:transaction:").context("transaction id prefix")?;
            let transaction = station.query_one("SELECT to_jsonb(t), canonical_request FROM security_transactions t WHERE id::text=$1 AND principal_id=$2 AND station_id=$3", &[&raw_id,&principal_id,&account_station_id])?;
            let canonical: Vec<u8> = transaction.get(1);
            let sessions = station.query("SELECT to_jsonb(s) FROM recovery_sessions s WHERE transaction_id::text=$1", &[&raw_id])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
            let mut issuer = postgres::Client::connect(&issuer_database, postgres::NoTls)?;
            let issuance = issuer.query_one("SELECT to_jsonb(i)-'canonical_request'-'canonical_outcome', encode(o.outcome_digest,'hex')
                FROM recovery_completion_grant_issuances i JOIN oauth_session_grant_operations o ON o.id=i.session_grant_operation_id AND o.issuer_id=i.issuer_id
                WHERE i.issuer_id=$1 AND i.principal_id=$2 AND i.account_station_id=$3 AND i.transaction_id=$4 AND o.state='committed'
                AND octet_length(i.canonical_request)>0 AND octet_length(i.canonical_outcome)>0", &[&issuer_id,&principal_id,&account_station_id,&transaction_id])?;
            let grant = issuer.query_one("SELECT to_jsonb(g), canonical_metadata FROM oauth_session_grants g WHERE issuer_id=$1 AND credential_digest=$2", &[&issuer_id,&arkret_canonical::sha256_bytes(token.as_bytes()).as_slice()])?;
            let metadata_bytes: Vec<u8> = grant.get(1);
            let metadata: SessionGrantMetadata = serde_json::from_slice(&metadata_bytes)?;
            metadata.validate()?;
            ensure!(arkret_canonical::canonical_json_bytes(&metadata)? == metadata_bytes, "issuer metadata was not stored as its exact canonical record");
            Ok(json!({"transaction":transaction.get::<_,Value>(0), "transaction_request":serde_json::from_slice::<Value>(&canonical)?, "transaction_request_bytes":arkret_canonical::base64url_encode(&canonical),
                "sessions":sessions,"issuance":issuance.get::<_,Value>(0),"issuance_outcome_digest":issuance.get::<_,String>(1),"grant":grant.get::<_,Value>(0),"metadata":metadata,"metadata_bytes":arkret_canonical::base64url_encode(&metadata_bytes)}))
        }).await??;
        let metadata: SessionGrantMetadata = serde_json::from_value(originals["metadata"].clone())?;
        let binding = metadata.device_binding.as_ref().context("completion Device binding absent")?;
        ensure!(metadata.credential_class == arkret_models_identity::SessionGrantCredentialClass::Standard
            && metadata.account_id == grant.account_id && metadata.grant_ref() == grant.grant_ref()
            && metadata.not_before <= arkret_canonical::Timestamp::now() && metadata.expires_at == grant.expires_at && metadata.expires_at > arkret_canonical::Timestamp::now()
            && metadata.cnf_jkt == completed.request.initial_session.session_public_key.thumbprint_sha256()?
            && binding.authorization_event_id == c.device_authorization_event_ref.event_id && binding.device_generation == c.new_device_generation,
            "completion issuer record differs from its exact accepted native authorization, generation or holder");
        let durable_native: RecoveryTransactionCompletion = serde_json::from_value(originals["transaction"]["recovery_completion"].clone())?;
        ensure!(originals["issuance"]["canonical_request_digest"] == json!(completed.request.canonical_request_digest()?)
            && originals["issuance_outcome_digest"] == json!(arkret_canonical::sha256_hex(arkret_canonical::canonical_json_bytes(&issued)?))
            && durable_native == *native
             , "Recovery native closure differs from served originals");
        ensure!(originals["sessions"].as_array().is_some_and(|rows| rows.len()==1 && rows[0]["state"]=="completed"), "recovery session did not complete durably");
        Ok::<_, anyhow::Error>(json!({"survivor":survivor.view,"policy":policy,"transaction":transaction,"completion_request":completed.request,"issued":issued,"metadata":metadata,"reanchor":reanchor,"reanchor_refusal":reanchor_refusal,"authorize":authorize,"authority_originals":originals,"processes":[deployment.coauth.server.native_process_identity()?,fixture.server.native_process_identity()?]}))
    }).await;
    retain_attempt("account-policy-recovery", &observations)?;
    let result = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    let views = ["policy", "reanchor", "authorize"]
        .map(|member| serde_json::from_value(result[member].clone()))
        .into_iter()
        .collect::<std::result::Result<Vec<arkret_wire::CommittedEventFullView>, _>>()?;
    verify_native_pcr_commits(&observations, &views)?;
    views[2].commit.validate_successor_of(&views[1].commit)?;
    let mut artifact = result;
    artifact["case"] = json!("account_policy_recovery");
    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("account-policy-recovery.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}

/// The fixture has one PCR writer. Read the latest original and its device
/// generation in one independent PostgreSQL statement after each live GET.
async fn recovery_checkpoint(
    deployment: &crate::harness::deployment::ActualAgentDeployment,
    pcr: &arkret_wire::RealmId,
    view: &arkret_models_crypto::RecoveryPolicyStatusView,
) -> Result<arkret_wire::StreamCommit> {
    view.validate_for_pcr(&deployment.account, pcr)?;
    let head = view
        .authority_stream_head
        .as_ref()
        .context("missing recovery checkpoint")?;
    let database = deployment
        .station
        .configured_database_url()
        .context("owned Station database absent")?
        .to_owned();
    let realm = pcr.to_string();
    let (commit, generation) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT c.commit_json, (g.value->>'current_device_generation')::bigint
             FROM stream_commits c
             JOIN pcr_device_generation_current_states g USING (realm_id)
             WHERE c.realm_id=$1 AND c.stream_ref->>'kind'='realm'
             ORDER BY c.stream_position DESC LIMIT 1",
            &[&realm],
        )?;
        let commit: arkret_wire::StreamCommit =
            serde_json::from_value(row.try_get::<_, Value>(0)?)?;
        Ok((commit, u64::try_from(row.try_get::<_, i64>(1)?)?))
    })
    .await??;
    commit.validate_shape()?;
    ensure!(
        head.stream_ref == commit.stream_ref
            && head.stream_position == commit.stream_position
            && head.commit_id == commit.commit_id
            && view.current_device_generation == Some(generation),
        "recovery checkpoint and generation differ from the current PCR cut"
    );
    Ok(commit)
}

/// Same-generation revocation and republication through the real Account
/// Authority and PCR. The recovery key and device produce different proofs.
pub(super) async fn successor_republication() -> Result<()> {
    use arkret_models_crypto::{
        RecoveryPolicy, RecoveryPolicyStatusView, recovery_policy_signature_transcript_bytes,
    };
    use arkret_signatures::endpoint_auth::{
        recovery_policy_certificate_input, republication_device_approval_input, sign_endpoint_input,
    };
    use arkret_wire::{
        EndpointAuthorityMethod, EndpointAuthorityProof, EndpointCustodyMode, RecoveryMethod,
        RecoveryPolicyCert, RepublicationDeviceApproval,
    };
    use cotest_test_support::native_content::approved_recovery_policy_submission;

    let deployment =
        crate::harness::deployment::actual_agent_deployment("recovery-policy-successor").await?;
    let author = &deployment.controller;
    let account = &deployment.account;
    let principal = author
        .principal
        .as_ref()
        .context("local founding custody")?;
    let http = author.sdk();
    let method = arkret_wire::DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
        .map_err(anyhow::Error::msg)?;
    let status: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    let pcr = &principal.pcr_realm_id;
    let original_head = recovery_checkpoint(&deployment, pcr, &status).await?;
    // A different valid Realm is not this account's PCR. The status cannot
    // establish its own stream identity, even with a well-formed checkpoint.
    let other = arkret_wire::RealmId::from_event_id(&principal.founding_authorize_event_id);
    ensure!(&other != pcr && status.validate_for_pcr(account, &other).is_err());
    let mut wire = serde_json::to_value(&status)?;
    let mut malformed = wire["authority_stream_head"].clone();
    malformed["evaluated_at"] = wire["evaluated_at"].clone();
    for invalid in [json!({}), malformed] {
        wire["authority_stream_head"] = invalid;
        ensure!(serde_json::from_value::<RecoveryPolicyStatusView>(wire.clone()).is_err());
    }
    wire.as_object_mut()
        .context("recovery policy view")?
        .remove("authority_stream_head");
    ensure!(
        serde_json::from_value::<RecoveryPolicyStatusView>(wire)?
            .validate_shape()
            .is_err()
    );
    let evidence = status
        .current_endpoint_auth_bundle
        .as_ref()
        .context("missing PCR evidence")?;
    ensure!(&evidence.account_id == account && evidence.capability_certificates.is_empty());
    ensure!(
        status
            .policy_signer_capability_path
            .as_ref()
            .is_some_and(Vec::is_empty),
        "founding anchor must disclose no device directory or delegations"
    );
    let initial = status
        .active_policy
        .as_ref()
        .context("initial accepted policy")?;
    let original = &initial.policy;
    let material = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &deployment.controller_recovery_words,
        "",
        0,
    )?;
    let recovery_kid = original
        .methods
        .iter()
        .find_map(|method| match method {
            RecoveryMethod::RecoveryUnlock { keys } => keys
                .iter()
                .find(|key| key.public_key_multibase == material.recovery_proof_public_key_multikey)
                .map(|key| key.verification_method.clone()),
            _ => None,
        })
        .context("original policy does not authorize the held recovery key")?;
    let initial_bundle = author
        .verified_mls_device(
            account,
            &principal.device_id,
            &principal.founding_authorize_event_id,
        )
        .await?;
    let generation = &initial_bundle
        .bundle
        .generation_entries
        .last()
        .context("initial generation")?
        .certificate;
    ensure!(
        generation.device_generation == 1
            && generation.initial_recovery_policy.policy_revision == original.policy_revision
    );

    let sign_policy =
        |previous: &RecoveryPolicy, methods: Vec<RecoveryMethod>| -> Result<RecoveryPolicy> {
            let mut policy = previous.clone();
            policy.supersedes_id = Some(previous.policy_id.clone());
            policy.policy_id =
                arkret_wire::PolicyId::new(format!("ak:policy:{}", uuid::Uuid::now_v7()))?;
            policy.policy_revision += 1;
            policy.methods = methods;
            let at =
                arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            policy.issued_at = at;
            policy.not_before = Some(at);
            policy.signature_proof.signature = sign_endpoint_input(
                &recovery_policy_signature_transcript_bytes(&policy)?,
                &principal.device_signing_key.to_bytes(),
            )?;
            policy.validate_shape()?;
            Ok(policy)
        };
    let certificate = |previous: &arkret_wire::EndpointRecoveryPolicyCore,
                       policy: &RecoveryPolicy,
                       republication: bool|
     -> Result<RecoveryPolicyCert> {
        let mut cert = RecoveryPolicyCert {
            account_id: account.clone(),
            device_generation: generation.device_generation,
            previous_policy_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(
                previous,
            )?)?,
            policy: arkret_wire::EndpointRecoveryPolicyCore {
                policy_revision: policy.policy_revision,
                policy_digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(policy)?)?,
                custody_mode: EndpointCustodyMode::SelfCustodial,
                methods: policy.methods.clone(),
                cooldown_ms: policy.cooldown_ms.unwrap_or_default(),
                not_before: policy.not_before.unwrap_or(policy.issued_at),
                expires_at: policy.expires_at,
            },
            authority_proof: EndpointAuthorityProof {
                method: EndpointAuthorityMethod::RecoveryUnlock,
                signer_kids: vec![recovery_kid.clone()],
                device_witnesses: vec![],
                recovery_service_audience: None,
                signatures: vec![],
            },
            republication_device_approval: republication.then(|| RepublicationDeviceApproval {
                approver_device_id: principal.device_id.clone(),
                capability_path: vec![],
                signature: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    [0; 64],
                ))
                .unwrap(),
            }),
        };
        if republication {
            let signature = sign_endpoint_input(
                &republication_device_approval_input(&cert)?,
                &principal.device_signing_key.to_bytes(),
            )?;
            cert.republication_device_approval
                .as_mut()
                .unwrap()
                .signature = signature;
        }
        cert.authority_proof.signatures = vec![sign_endpoint_input(
            &recovery_policy_certificate_input(&cert)?,
            &material.recovery_proof_seed,
        )?];
        Ok(cert)
    };
    let event = |policy: &RecoveryPolicy,
                 cert: Option<&RecoveryPolicyCert>|
     -> Result<arkret_wire::Event> {
        let issued =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let mut payload = json!({"policy_id":policy.policy_id,"value":policy});
        if let Some(cert) = cert {
            payload["recovery_policy_certificate"] = serde_json::to_value(cert)?;
        }
        let mut event =
            arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::PolicySet>::new(
                arkret_wire::ScopeRef::Realm {
                    realm_id: principal.pcr_realm_id.clone(),
                },
                arkret_wire::ActorId::account(account.clone()),
                serde_json::from_value(payload)?,
            )?
            .author_with_digest_suite(issued, arkret_canonical::DigestSuite::Sha256)?;
        arkret_signatures::sign_event(
            &mut event,
            &arkret_signatures::Ed25519PayloadSigner::new(
                principal.device_signing_key.clone(),
                principal.did.clone(),
                method.clone(),
            ),
            arkret_signatures::SignEventOptions::new().with_created_at(issued),
        )?;
        Ok(event.into_event())
    };
    let verify = |submission| -> Result<
        arkret_identity::VerifiedSubmission<arkret_wire::EventAdmissionSubmission>,
    > {
        Ok(arkret_identity::VerifiedSubmission::verify(
            submission,
            |_| {
                Ok(arkret_identity::ProducerVerificationContext {
                    actor: arkret_wire::ActorId::account(account.clone()),
                    verification_method: method.clone(),
                    public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                        bytes: principal
                            .device_signing_key
                            .verifying_key()
                            .to_bytes()
                            .to_vec(),
                    },
                    digest_suite: arkret_canonical::DigestSuite::Sha256,
                })
            },
        )?)
    };
    let revoked = sign_policy(original, vec![])?;
    let missing =
        verify(approved_recovery_policy_submission(&http, event(&revoked, None)?).await?)?;
    ensure!(
        http.submit_recovery_policy(&missing).await.is_err(),
        "missing certificate accepted"
    );
    let unchanged: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    ensure!(
        recovery_checkpoint(&deployment, pcr, &unchanged).await? == original_head,
        "missing certificate advanced the PCR"
    );
    ensure!(
        unchanged
            .active_policy
            .as_ref()
            .map(|p| &p.acceptance_basis_ref)
            == Some(&initial.acceptance_basis_ref)
    );
    let revoke_cert = certificate(&generation.initial_recovery_policy, &revoked, false)?;
    let revoke = verify(
        approved_recovery_policy_submission(&http, event(&revoked, Some(&revoke_cert))?).await?,
    )?;
    let revoke_commit = http.submit_recovery_policy(&revoke).await?;
    let revoked_status: RecoveryPolicyStatusView =
        http.get("/_arkret/self/recovery-policy").await?;
    let revoked_head = recovery_checkpoint(&deployment, pcr, &revoked_status).await?;
    ensure!(
        revoked_head == revoke_commit,
        "revocation checkpoint differs from the accepted Commit"
    );
    revoked_head.validate_successor_of(&original_head)?;
    status.check_successor(
        revoked_status
            .authority_stream_head
            .as_ref()
            .context("revoked checkpoint")?,
    )?;
    ensure!(
        revoked_status
            .check_successor(
                status
                    .authority_stream_head
                    .as_ref()
                    .context("initial checkpoint")?
            )
            .is_err(),
        "old checkpoint accepted after revocation"
    );
    ensure!(
        revoked_status.publication_authority_context.is_none()
            && revoked_status
                .publication_authority_context_digest
                .is_none()
            && revoked_status
                .active_policy
                .as_ref()
                .is_some_and(|s| s.policy.revokes_recovery())
    );
    let mut absent_original = serde_json::to_value(&revoked_status)?;
    absent_original["active_policy"]
        .as_object_mut()
        .context("revocation summary")?
        .remove("policy");
    ensure!(serde_json::from_value::<RecoveryPolicyStatusView>(absent_original).is_err());
    let mut mixed = revoked_status.clone();
    mixed
        .active_policy
        .as_mut()
        .context("revocation summary")?
        .methods = original.methods.clone();
    ensure!(mixed.validate_shape().is_err());
    ensure!(revoked_status.active_policy.as_ref().map(|p| &p.policy) == Some(&revoked));
    let restored = sign_policy(&revoked, original.methods.clone())?;
    let without_device = certificate(&revoke_cert.policy, &restored, false)?;
    let rejected = verify(
        approved_recovery_policy_submission(&http, event(&restored, Some(&without_device))?)
            .await?,
    )?;
    ensure!(
        http.submit_recovery_policy(&rejected).await.is_err(),
        "republication without device approval accepted"
    );
    let after_refusal: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    ensure!(
        recovery_checkpoint(&deployment, pcr, &after_refusal).await? == revoked_head,
        "missing device approval advanced the PCR"
    );
    ensure!(
        after_refusal
            .active_policy
            .as_ref()
            .map(|p| &p.acceptance_basis_ref)
            == Some(&revoke_commit.commit_id)
    );
    let restored_cert = certificate(&revoke_cert.policy, &restored, true)?;
    let publish = verify(
        approved_recovery_policy_submission(&http, event(&restored, Some(&restored_cert))?).await?,
    )?;
    let accepted = http.submit_recovery_policy(&publish).await?;
    ensure!(
        http.submit_recovery_policy(&publish).await? == accepted,
        "exact retry changed accepted Commit"
    );
    let after: RecoveryPolicyStatusView = http.get("/_arkret/self/recovery-policy").await?;
    let restored_head = recovery_checkpoint(&deployment, pcr, &after).await?;
    ensure!(
        restored_head == accepted,
        "republication or exact retry changed the checkpoint"
    );
    restored_head.validate_successor_of(&revoked_head)?;
    let head = after
        .authority_stream_head
        .as_ref()
        .context("restored checkpoint")?;
    revoked_status.check_successor(head)?;
    let mut fork = head.clone();
    fork.commit_id = revoke_commit.commit_id.clone();
    ensure!(
        after.check_successor(&fork).is_err(),
        "same-position fork accepted"
    );
    ensure!(after.active_policy.as_ref().map(|p| &p.policy) == Some(&restored));
    let verified = author
        .verified_mls_device(
            account,
            &principal.device_id,
            &principal.founding_authorize_event_id,
        )
        .await?;
    let entry = verified
        .bundle
        .generation_entries
        .last()
        .context("verified final generation")?;
    ensure!(
        entry.certificate == *generation
            && entry
                .policy_updates
                .ends_with(&[revoke_cert, restored_cert]),
        "independent Garth verification did not retain the exact same-generation successor chain"
    );
    Ok(())
}
