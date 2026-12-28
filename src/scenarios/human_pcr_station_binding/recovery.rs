//! Real account-auth recovery, accepted native units and issuer generation fences.
use anyhow::{Context, Result, ensure};
use arkret_models_crypto::*;
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
    DeviceReanchorPayload, device_authorize_payload_digest,
};
use arkret_wire::*;
use ed25519_dalek::Signer as _;

use crate::harness::{
    CanonicalJsonBody as _, TestActorClient, event_envelope_for_device, expect_api_error,
    expect_json,
};
use crate::scenarios::_helpers::canonical_api::CanonicalApiFixture;
use crate::scenarios::device_revoke_live::{
    DeviceAuthor, create_verified_recovery_unlock_session_bound,
};

fn base64url(value: impl Into<String>) -> Result<Base64UrlString> {
    Base64UrlString::new(value).map_err(anyhow::Error::msg)
}
fn nonempty(value: impl Into<String>) -> Result<NonEmptyString> {
    NonEmptyString::new(value).map_err(anyhow::Error::msg)
}
fn verification_method(value: impl Into<String>) -> Result<DidUrl> {
    DidUrl::new(value).map_err(anyhow::Error::msg)
}
fn sign(key: &ed25519_dalek::SigningKey, bytes: &[u8]) -> Result<Base64UrlString> {
    base64url(arkret_canonical::base64url_encode(
        key.sign(bytes).to_bytes(),
    ))
}
fn unique(prefix: &str) -> String {
    arkret_identifiers::new_prefixed_uuid7(prefix)
}

/// The public create response carries C, while the client retains its exact
/// submitted R. Reconstruct the complete native object only after binding
/// the response to that original request.
pub(crate) fn completion_from_create_response(
    response: RecoveryCreateResponseBody,
    request: &RecoveryTransactionCreateRequestBody,
) -> Result<RecoveryTransactionCompletion> {
    let completion = RecoveryTransactionCompletion {
        transaction_id: response.transaction_id,
        kind: response.kind,
        account_id: response.account_id,
        created_at: response.created_at,
        recovery_receipt: request.recovery_receipt.clone(),
        completion_attestation: response.completion_attestation,
    };
    completion.validate_for_request(request)?;
    Ok(completion)
}

pub(crate) struct CompletedCandidate {
    pub(crate) candidate: TestActorClient,
    gate: arkret_http_client::Client,
    pub(crate) request: arkret_models_identity::RecoveryCompletionGrantRequestBody,
    pub(crate) completion: RecoveryTransactionCompletion,
    pub(crate) handoff: cotest_test_support::provisioning::AccountHandoff,
}

pub(crate) struct PreparedCandidate {
    pub(crate) candidate: TestActorClient,
    gate: arkret_http_client::Client,
    pub(crate) create: RecoveryTransactionCreateRequestBody,
    initial: arkret_models_identity::InitialSessionGrantIntent,
    handoff: cotest_test_support::provisioning::AccountHandoff,
}

pub(crate) async fn complete_native(
    fixture: &CanonicalApiFixture,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<CompletedCandidate> {
    prepare_native(fixture, recovery_method, recovery_seed)
        .await?
        .submit_native()
        .await
}

/// Freeze the actual verified Session and signed R before its single native POST.
/// Fault tests use this same production request, without manufacturing accepted C.
pub(crate) async fn prepare_native(
    fixture: &CanonicalApiFixture,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<PreparedCandidate> {
    let (candidate, gate, initial, handoff, grant_ref) = fixture.recovery_candidate().await?;
    let custody = candidate.principal.as_ref().context("candidate custody")?;
    let author = DeviceAuthor::from_client(&candidate)?;
    let session = create_verified_recovery_unlock_session_bound(
        &candidate,
        &author,
        recovery_method,
        recovery_seed,
        custody.device_signing_key.to_bytes(),
        (
            grant_ref,
            base64url(initial.session_public_key.thumbprint_sha256()?)?,
        ),
        crate::scenarios::_helpers::coauth_bootstrap::JOINT_TRUST_DOMAIN.parse()?,
    )
    .await?;
    let session: RecoverySession = serde_json::from_value(
        expect_json(
            candidate.get(&format!(
                "/_arkret/self/recovery-sessions/{}",
                session.recovery_session_id
            )),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        session.state == RecoverySessionState::Verified,
        "real recovery factor did not verify"
    );
    let create = signed_recovery_request(custody, &session, recovery_method, recovery_seed)?;
    Ok(PreparedCandidate {
        candidate,
        gate,
        create,
        initial,
        handoff,
    })
}

/// Sign the reanchor and replacement authorization against the verified PCR head.
/// Both the native issuer and the introspection fixture submit this exact request.
pub(crate) fn signed_recovery_request(
    custody: &crate::harness::ProvisionedTestPrincipal,
    session: &RecoverySession,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<RecoveryTransactionCreateRequestBody> {
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let next = session
        .current_device_generation
        .checked_add(1)
        .context("generation overflow")?;
    let hpke = arkret_crypto::identity_root::derive_identity_recovery_key_material(
        &custody.device_signing_key.to_bytes(),
        0,
    )?;
    let cert = garth::endpoint_auth::issue_recovery_generation(
        &session.current_endpoint_auth_bundle,
        garth::endpoint_auth::ReplacementAnchor {
            device_id: custody.device_id.clone(),
            signing_key: custody.device_signing_key.verifying_key().to_bytes(),
            hpke_key: hpke.backup_hpke_public_key,
            algorithms: vec!["Ed25519".into(), "HPKE-X25519-HKDF-SHA256-AES128GCM".into()],
        },
        now,
        EndpointAuthorityMethod::RecoveryUnlock,
        recovery_method.clone(),
        &recovery_seed,
        |bytes| Ok(custody.device_signing_key.sign(bytes).to_bytes().to_vec()),
    )?;
    ensure!(cert.device_generation == next && cert.account_id == session.account_id);
    let authorize = DeviceAuthorizePayload {
        account_generation_certificate: Some(cert.clone()),
        endpoint_capability_certificate: None,
        device_id: custody.device_id.clone(),
        device_public_key_did: arkret_wire::DidKey::new(format!(
            "did:key:{}",
            arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                custody.device_signing_key.verifying_key().as_bytes()
            )
        ))
        .map_err(anyhow::Error::msg)?,
        hpke_key: nonempty(hpke.backup_hpke_public_key_multikey.clone())?,
        algorithms: vec![
            nonempty("Ed25519")?,
            nonempty("HPKE-X25519-HKDF-SHA256-AES128GCM")?,
        ],
        device_key_algorithm: nonempty("Ed25519")?,
        authorized_by: DeviceOrPrincipalRef::Principal(session.account_id.principal_id.clone()),
        scopes: None,
        not_before: now,
        expires_at: None,
        authorization_binding_kind: DeviceAuthorizationBindingKind::PcrRecovery,
        authorized_device_generation: next,
        device_signature: None,
        recovery_session_id: Some(session.recovery_session_id.clone()),
        pairing_proof_context: None,
        pairing_challenge_transcript_digest: None,
    };
    let reanchor = DeviceReanchorPayload {
        account_generation_certificate: Some(cert),
        recovery_authority_kind: RecoveryAuthorityKind::PcrPolicy,
        recovery_policy_id: session.policy_id.clone(),
        recovery_policy_revision: session.policy_revision,
        recovery_session_id: session.recovery_session_id.clone(),
        previous_device_generation: session.current_device_generation,
        new_device_generation: next,
        did_root_evidence_digest: None,
        replacement_authorize_payload_digest: device_authorize_payload_digest(
            &serde_json::to_value(&authorize)?,
            arkret_canonical::DigestSuite::Sha256,
        )?,
    };
    let events = [
        event_envelope_for_device(
            custody.did.as_str(),
            custody.device_id.as_str(),
            &session.account_id.station_id,
            custody.pcr_realm_id.as_str(),
            EventKind::DeviceReanchor.as_str(),
            serde_json::to_value(reanchor)?,
        ),
        event_envelope_for_device(
            custody.did.as_str(),
            custody.device_id.as_str(),
            &session.account_id.station_id,
            custody.pcr_realm_id.as_str(),
            EventKind::DeviceAuthorize.as_str(),
            serde_json::to_value(authorize)?,
        ),
    ];
    let proof = session
        .proof_summary
        .as_ref()
        .context("verified recovery proof absent")?;
    let method = verification_method(format!("{}#{}", custody.did, custody.device_id))?;
    let mut receipt = RecoveryReceipt {
        extensions: Default::default(),
        schema: SchemaId::RECOVERY_RECEIPT_V1.to_owned(),
        receipt_id: unique("ak:receipt:").parse()?,
        transaction_id: unique("ak:transaction:").parse()?,
        account_id: session.account_id.clone(),
        expires_at: session.expires_at,
        recovery_session_id: session.recovery_session_id.clone(),
        session_grant_ref: session.session_grant_ref.clone(),
        session_grant_cnf_jkt: session.session_grant_cnf_jkt.clone(),
        policy_id: session.policy_id.clone(),
        policy_revision: session.policy_revision,
        trust_domain: session.trust_domain.clone(),
        new_device_id: custody.device_id.clone(),
        identity_model: RecoveryIdentityModel::PcrPolicy,
        recovery_authority_kind: RecoveryAuthorityKind::PcrPolicy,
        previous_device_generation: session.current_device_generation,
        new_device_generation: next,
        proof_summary: RecoveryProofSummary {
            kind: proof.kind,
            proof_digest: proof.proof_digest.clone(),
        },
        recovery_unit: RecoveryUnit {
            predecessor_ref: session.realm_stream_head.commit_id.clone(),
            events: events.map(EventAdmissionSubmission::new),
        },
        unlocked_backups: Vec::new(),
        welcome_count: 0,
        welcome_realm_summaries: None,
        outcome: RecoveryReceiptOutcome::Completed,
        outcome_reason_code: None,
        started_at: session.created_at,
        completed_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        signature_proof: RecoveryReceiptSignatureProof {
            verification_method: method.clone(),
            signature_algorithm: "Ed25519".into(),
            signature: base64url("A".repeat(86))?,
        },
    };
    receipt.validate_for_session(session, receipt.completed_at)?;
    receipt.signature_proof.signature = sign(
        &custody.device_signing_key,
        &receipt.signature_transcript_bytes()?,
    )?;
    Ok(RecoveryTransactionCreateRequestBody::new(receipt)?)
}

impl PreparedCandidate {
    pub(crate) async fn reject_reanchor_authority_mismatch(&self) -> Result<serde_json::Value> {
        let custody = self
            .candidate
            .principal
            .as_ref()
            .context("candidate custody")?;
        let mut receipt = serde_json::to_value(&self.create.recovery_receipt)?;
        let proof = receipt
            .as_object_mut()
            .context("signed RecoveryReceipt must be an object")?
            .remove("signature_proof")
            .context("RecoveryReceipt signature proof is absent")?;
        receipt["policy_revision"] =
            serde_json::json!(self.create.recovery_receipt.policy_revision + 1);
        // Sign structurally valid bytes with conflicting policy bindings. The
        // normal signer rejects the mismatch before constructing its transcript.
        let mut transcript = b"ak.identity.recovery_receipt.signature.v1\n".to_vec();
        transcript.extend(arkret_canonical::canonical_json_bytes(&receipt)?);
        receipt["signature_proof"] = proof;
        receipt["signature_proof"]["signature"] =
            serde_json::to_value(sign(&custody.device_signing_key, &transcript)?)?;
        let mut request = serde_json::to_value(&self.create)?;
        request["recovery_receipt"] = receipt;
        let problem = expect_api_error(
            self.candidate
                .post("/_arkret/self/security-transactions")
                .canonical_json(&request)?,
            reqwest::StatusCode::CONFLICT,
            arkret_wire::ReasonCode::DEVICE_REANCHOR_AUTHORITY_MISMATCH,
        )
        .await?;
        let session: RecoverySession = serde_json::from_value(
            expect_json(
                self.candidate.get(&format!(
                    "/_arkret/self/recovery-sessions/{}",
                    self.create.recovery_receipt.recovery_session_id
                )),
                reqwest::StatusCode::OK,
            )
            .await?,
        )?;
        ensure!(
            session.state == RecoverySessionState::Verified && session.transaction_id.is_none(),
            "rejected RecoveryReceipt consumed the verified session"
        );
        Ok(serde_json::to_value(problem)?)
    }

    pub(crate) async fn submit_native(self) -> Result<CompletedCandidate> {
        let body = SecurityTransactionCreateRequestBody::Recovery(self.create.clone());
        let candidate = &self.candidate;
        let create = &self.create;
        let projected: RecoveryCreateResponseBody = serde_json::from_value(
            expect_json(
                candidate
                    .post("/_arkret/self/security-transactions")
                    .canonical_json(&body)?,
                reqwest::StatusCode::OK,
            )
            .await?,
        )?;
        let replay = expect_json(
            candidate
                .post("/_arkret/self/security-transactions")
                .canonical_json(&body)?,
            reqwest::StatusCode::OK,
        )
        .await?;
        ensure!(
            replay == serde_json::to_value(&projected)?,
            "Recovery create replay differed"
        );
        let completion = completion_from_create_response(projected, create)?;
        self.finish(completion)
    }

    pub(crate) fn finish(
        self,
        completion: RecoveryTransactionCompletion,
    ) -> Result<CompletedCandidate> {
        completion.validate_for_request(&self.create)?;
        let Self {
            candidate,
            gate,
            create,
            initial,
            handoff,
        } = self;
        let receipt = create.recovery_receipt;
        let custody = candidate.principal.as_ref().context("candidate custody")?;
        let method = verification_method(format!("{}#{}", custody.did, custody.device_id))?;
        // The ordinary client sends only frozen R to AA. C is carried from the
        // original Station to AA by the existing authenticated server channel.
        let proof_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let handoff_expires = handoff.expires_at.parse::<arkret_canonical::Timestamp>()?;
        let mut possession = AcceptedDeviceIssuePossessionProof {
            context: AcceptedDevicePossessionProofContext::V1,
            purpose: AcceptedDeviceIssuePossessionPurpose::RecoveryCompletionGrantIssue,
            request_id: unique("ak:request:").parse()?,
            account_subject: handoff.account_subject.clone(),
            account_handoff_grant_digest: Hash::new(arkret_canonical::sha256_digest(
                handoff.account_handoff_grant.as_bytes(),
            ))?,
            account_id: receipt.account_id.clone(),
            device_id: custody.device_id.clone(),
            audience_id: initial.audience_id.clone(),
            holder_jkt: initial.session_public_key.thumbprint_sha256()?,
            session_intent_digest:
                arkret_models_identity::RecoveryCompletionGrantRequestBody::session_intent_digest(
                    &receipt.transaction_id,
                    &receipt.receipt_digest()?,
                    &initial,
                )?,
            issued_at: proof_at,
            expires_at: (proof_at + jiff::SignedDuration::from_secs(300)).min(handoff_expires),
            verification_method: method,
            signature: base64url("A".repeat(86))?,
        };
        possession.signature = sign(
            &custody.device_signing_key,
            &possession.canonical_signing_bytes()?,
        )?;
        let request = arkret_models_identity::RecoveryCompletionGrantRequestBody::new(
            receipt.transaction_id.clone(),
            receipt.receipt_digest()?,
            initial,
            possession,
        )?;
        Ok(CompletedCandidate {
            candidate,
            gate,
            request,
            completion,
            handoff,
        })
    }
}

pub(crate) struct RecoveryAuthority {
    pub(crate) method: DidUrl,
    pub(crate) seed: [u8; 32],
    pub(crate) words: zeroize::Zeroizing<String>,
    pub(crate) policy_event: Event,
}

pub(crate) async fn prepare_recovery_authority(
    founding: &TestActorClient,
) -> Result<RecoveryAuthority> {
    prepare_recovery_authority_with_trusted_service(founding, None).await
}

pub(crate) async fn prepare_recovery_authority_with_trusted_service(
    founding: &TestActorClient,
    service: Option<TrustedRecoveryServiceEntry>,
) -> Result<RecoveryAuthority> {
    let words = founding
        .principal
        .as_ref()
        .context("actual Human registration")?
        .native_root_rotation
        .as_ref()
        .context("registered recovery custody")?
        .recovery_words
        .clone();
    prepare_word_policy(founding, words, service).await
}

pub(crate) async fn registered_word_policy(
    founding: &TestActorClient,
    words: zeroize::Zeroizing<String>,
) -> Result<RecoveryAuthority> {
    let keys = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &words, "", 0,
    )?;
    ensure!(
        keys.root_seed
            == founding
                .principal
                .as_ref()
                .context("actual Human registration")?
                .root_key_seed,
        "offline recovery words differ from the accepted founding key"
    );
    prepare_word_policy(founding, words, None).await
}

async fn prepare_word_policy(
    founding: &TestActorClient,
    words: zeroize::Zeroizing<String>,
    service: Option<TrustedRecoveryServiceEntry>,
) -> Result<RecoveryAuthority> {
    let custody = founding.principal.as_ref().context("founding custody")?;
    let registered = custody
        .founding_policy
        .as_ref()
        .context("registered recovery custody")?;
    let backup = arkret_crypto::identity_root::derive_identity_recovery_key_material_from_bip39(
        &words, "", 0,
    )?;
    ensure!(
        backup.root_seed == custody.root_key_seed,
        "recovery words are not the registered root"
    );
    let seed = backup.recovery_proof_seed;
    let mut policy = registered.clone();
    let method = policy
        .methods
        .iter()
        .find_map(|entry| match entry {
            RecoveryMethod::RecoveryUnlock { keys } => keys
                .iter()
                .find(|key| {
                    key.public_key_multibase == backup.recovery_proof_public_key_multikey
                        && key.backup_hpke.public_key_multibase
                            == backup.backup_hpke_public_key_multikey
                })
                .map(|key| key.verification_method.clone()),
            _ => None,
        })
        .context("registered words do not match the frozen policy")?;
    let audit = founding
        .sdk()
        .principal_resolution_audit(
            &arkret_models_identity::PrincipalResolutionAuditRequestBody::new(
                policy.account_id.clone(),
            ),
        )
        .await?;
    audit.validate()?;
    let mut event = audit.initial_recovery_policy_event;
    ensure!(
        event.payload["value"] == serde_json::to_value(&policy)?,
        "founding policy differs from registered original"
    );
    if let Some(service) = service {
        use arkret_signatures::endpoint_auth::{
            recovery_policy_certificate_input, sign_endpoint_input,
        };
        let previous = policy.clone();
        policy.policy_id = PolicyId::new(unique("ak:policy:"))?;
        policy.supersedes_id = Some(previous.policy_id.clone());
        policy.policy_revision += 1;
        policy.issued_at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        policy.not_before = Some(policy.issued_at);
        policy.methods.push(RecoveryMethod::TrustedRecoveryService {
            services: vec![service],
        });
        policy.signature_proof.signature = sign(
            &custody.device_signing_key,
            &recovery_policy_signature_transcript_bytes(&policy)?,
        )?;
        let original = founding
            .sdk()
            .committed_event_get(&custody.founding_authorize_event_id)
            .await?;
        let CommittedEventView::Full(original) = original else {
            anyhow::bail!("registration original unavailable");
        };
        let generation: AccountGenerationCert = serde_json::from_value(
            original.event.payload["account_generation_certificate"].clone(),
        )?;
        let mut cert = RecoveryPolicyCert {
            account_id: policy.account_id.clone(),
            device_generation: generation.device_generation,
            previous_policy_digest: Hash::new(arkret_canonical::canonical_sha256(
                &generation.initial_recovery_policy,
            )?)?,
            policy: EndpointRecoveryPolicyCore {
                policy_revision: policy.policy_revision,
                policy_digest: Hash::new(arkret_canonical::canonical_sha256(&policy)?)?,
                custody_mode: EndpointCustodyMode::EnterpriseCustodial,
                methods: policy.methods.clone(),
                cooldown_ms: policy.cooldown_ms.unwrap_or_default(),
                not_before: policy.not_before.unwrap_or(policy.issued_at),
                expires_at: policy.expires_at,
            },
            authority_proof: EndpointAuthorityProof {
                method: EndpointAuthorityMethod::RecoveryUnlock,
                signer_kids: vec![method.clone()],
                device_witnesses: vec![],
                recovery_service_audience: None,
                signatures: vec![],
            },
            republication_device_approval: None,
        };
        cert.authority_proof.signatures = vec![sign_endpoint_input(
            &recovery_policy_certificate_input(&cert)?,
            &seed,
        )?];
        event = publish_word_policy(founding, &policy, &cert).await?;
    }
    Ok(RecoveryAuthority {
        method,
        seed,
        words,
        policy_event: event,
    })
}

async fn publish_word_policy(
    founding: &TestActorClient,
    policy: &RecoveryPolicy,
    cert: &RecoveryPolicyCert,
) -> Result<Event> {
    let custody = founding.principal.as_ref().context("founding custody")?;
    let mut payload = serde_json::json!({"policy_id":policy.policy_id,"value":policy});
    payload["recovery_policy_certificate"] = serde_json::to_value(cert)?;
    let event = founding
        .author_event(
            custody.pcr_realm_id.as_str(),
            EventKind::PolicySet.as_str(),
            payload,
        )
        .await?;
    use crate::scenarios::device_revoke_live::submit_approved_recovery_policy;
    let unapproved = arkret_wire::EventAdmissionSubmission::new(event.clone());
    let refused = submit_approved_recovery_policy(founding, &unapproved).await?;
    ensure!(
        refused.status() == reqwest::StatusCode::CONFLICT,
        "recovery policy without Authority approval returned {}",
        refused.status()
    );
    let authority = founding
        .sdk()
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?
        .authentication_metadata
        .account_authority
        .context("missing Account Authority")?;
    let gate = founding
        .sdk()
        .with_account_gate(&authority.gate_account_base_url)?;
    let endpoint = gate
        .base_url()
        .join("/_arkret/gate/account/recovery-policy-approvals")?;
    let target =
        arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody::for_event(
            &event,
        )?;
    let response = cotest_test_support::operation_observation::send_json_exchange(
        "ak.gate.account.recovery_policy_approval.command.issue.v1",
        founding.post(endpoint.as_str()).json(&target),
    )
    .await?;
    let mut approved = arkret_wire::EventAdmissionSubmission::new(event.clone());
    approved.recovery_policy_approval = Some(Box::new(serde_json::from_value(response)?));
    let approval = approved.recovery_policy_approval.as_ref().context(
        "ak.gate.account.recovery_policy_approval.command.issue.v1 returned no approval",
    )?;
    let target =
        arkret_wire::recovery_policy_approval::RecoveryPolicyApprovalRequestBody::for_event(
            &event,
        )?;
    ensure!(
        approval.core.target == target
            && event.actor_id.as_account_id() == Some(&approval.core.account_id)
            && approval.core.device_id == custody.device_id,
        "recovery policy approval does not bind the signed Event, account and Device"
    );
    let response = submit_approved_recovery_policy(founding, &approved).await?;
    ensure!(
        response.status().is_success(),
        "real recovery policy publication failed: {} {}",
        response.status(),
        response.text().await?
    );
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = response.json().await?
    else {
        anyhow::bail!("recovery policy did not return its source Commit")
    };
    ensure!(commit.event_ref == event.event_id);
    let replay: arkret_wire::AuthoritySubmitResponseBody =
        submit_approved_recovery_policy(founding, &approved)
            .await?
            .error_for_status()?
            .json()
            .await?;
    ensure!(
        matches!(replay, arkret_wire::AuthoritySubmitResponseBody::Accepted {
        status: arkret_wire::AuthorityCommitStatus::Duplicate, commit: original
    } if original == commit),
        "exact replay did not preserve the original signed StreamCommit"
    );
    Ok(event)
}

pub(super) async fn verify_recovery_generation_boundary(
    fixture: &CanonicalApiFixture,
    authority: &RecoveryAuthority,
) -> Result<()> {
    let custody = fixture
        .client
        .principal
        .as_ref()
        .context("original custody")?;
    // The first accepted completion is held before issuance. A second real
    // recovery advances the native generation, so no replay record can mask
    // whether the issuer checked the first replacement's current binding.
    let stale = complete_native(fixture, &authority.method, authority.seed)
        .await
        .context("prepare the first accepted replacement")?;
    let current = complete_native(fixture, &authority.method, authority.seed)
        .await
        .context("prepare the next accepted replacement")?;
    ensure!(
        stale
            .completion
            .recovery_receipt
            .new_device_generation
            .checked_add(1)
            == Some(current.completion.recovery_receipt.new_device_generation)
            && stale
                .completion
                .completion_attestation
                .device_authorization_event_ref
                .event_id
                != current
                    .completion
                    .completion_attestation
                    .device_authorization_event_ref
                    .event_id,
        "two native recoveries did not accept distinct consecutive generations"
    );
    let refused = super::require_device_denial(
        stale
            .gate
            .issue_recovery_completion_grant(&stale.request)
            .await
            .map_err(anyhow::Error::from),
        "recovery-completion",
    )?;
    ensure!(
        matches!(
            refused.as_str(),
            "device_revoked" | "device_generation_fenced"
        ),
        "stale recovery completion did not reach its real current-device/generation fence: {refused}"
    );
    let accepted = current
        .gate
        .issue_recovery_completion_grant(&current.request)
        .await
        .context("redeem the current replacement grant")?;
    let grant = accepted.issued_session;
    let current_receipt = &current.completion.recovery_receipt;
    grant.validate_binding(
        &current_receipt.session_grant_ref.issuer_id,
        &current_receipt.account_id,
        &current.request.initial_session.audience_id,
        &current.request.initial_session.session_public_key,
        arkret_canonical::Timestamp::now(),
    )?;
    ensure!(
        grant.account_id == current_receipt.account_id
            && grant.device_id.as_ref() == Some(&current_receipt.new_device_id)
            && grant.issuer_id == current_receipt.session_grant_ref.issuer_id,
        "completion changed the full Account, issuer or accepted replacement Device"
    );
    garth::SessionGrantState::from_initial_registration_outcome(
        &current.request.initial_session,
        grant.clone(),
        accepted.issued_at,
    )?;
    let mut accepted_principal = current
        .candidate
        .principal
        .clone()
        .context("replacement custody")?;
    accepted_principal.founding_authorize_event_id = current
        .completion
        .completion_attestation
        .device_authorization_event_ref
        .event_id
        .clone();
    let client = fixture.server.actor_client(
        current.candidate.principal.as_ref().unwrap().did.as_str(),
        current
            .candidate
            .principal
            .as_ref()
            .unwrap()
            .device_id
            .as_str(),
        match current.candidate.session() {
            crate::harness::ClientSession::Canonical { signing_key, .. } => {
                crate::harness::ClientSession::Canonical {
                    grant: grant.session_grant.as_str().to_owned(),
                    signing_key: signing_key.clone(),
                }
            }
            _ => anyhow::bail!("recovery used a development bearer"),
        },
        Some(accepted_principal),
    )?;
    let projection = client
        .sdk()
        .current_principal(&current.completion.completion_attestation.account_id.clone())
        .await
        .context("read the new principal from the original Station")?;
    ensure!(
        projection.principal_control_realm_id == custody.pcr_realm_id,
        "recovery replaced the PCR lineage"
    );
    let original = crate::scenarios::mls_lifecycle_live::accepted_full_view(
        &client,
        &current
            .completion
            .completion_attestation
            .device_authorization_event_ref
            .event_id,
    )
    .await?;
    ensure!(
        original.commit.governance_generation == 0
            && original.commit.realm_id() == Some(&custody.pcr_realm_id),
        "native recovery changed Human PCR tenure or lost its accepted history"
    );
    println!(
        "[2343-coauth-recovery] actual_restricted_grants=2 accepted_recovery_units=2 stale_completion_denied=1 current_completion_standard=1 account_station_preserved=1"
    );
    Ok(())
}
