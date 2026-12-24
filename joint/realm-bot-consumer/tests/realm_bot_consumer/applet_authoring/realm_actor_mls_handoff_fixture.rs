// Included inside realm_actor_mls_fixture; all recipients are real accepted Devices.
async fn admission_authorize_recipient(
    fixture: &Fixture,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    key_seed: u8,
) -> coland_storage::AppletManagedDeviceAuthority {
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .applet_realm_actor_creations(&fixture.realm, &candidate.applet_id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|p| {
            crate::applet_authoring::realm_native_fixture::BoundBot::from_event(&p.event).actor_id
                == candidate.actor_id
        })
        .unwrap();
    let device = boxed_step(|| {
        super::realm_native_fixture::authorize_obligation_device(
            fixture,
            candidate,
            &accepted.commit,
            key_seed,
        )
    })
    .await;
    fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            &device,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap()
}

#[allow(
    clippy::too_many_arguments,
    reason = "The fixture keeps independent signed originals, accepted references and source-time coordinates explicit."
)]
async fn admission_add_boundary_recipient(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    source: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    group: &mut arkret_mls::ArkretMlsGroup,
    recipient: &coland_storage::AppletManagedDeviceAuthority,
    seed: &[u8; 32],
    lifetime: jiff::SignedDuration,
) -> (
    arkret_mls::ArkretMlsIdentity,
    arkret_wire::MlsWelcomeDelivery,
    arkret_wire::CommittedEventFullView,
    KeyPackagesClaimResponseBody,
) {
    let identity = arkret_mls::ArkretMlsIdentity::new_realm_device(
        recipient.actor_id.clone(),
        recipient.device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(seed)),
    )
    .unwrap();
    let upload = admission_upload(&identity, recipient, seed, false);
    let reference = boxed_step(|| admission_native_upload(fixture, recipient, seed, &upload)).await;
    let mut request = admission_signed_claim(
        source,
        recipient,
        &candidate.creation_scope,
        &reference,
        false,
    );
    request.expires_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() + lifetime,
    );
    let input = keypackage_claim_authorization_signing_bytes(
        &request.unsigned_request(),
        &request.service_binding,
        &request.requester_authorization,
    )
    .unwrap();
    let PeerKeyPackageRequesterAuthorization::RealmDevice {
        verification_method,
        signature,
        ..
    } = &mut request.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &[79; 32],
        verification_method.as_str(),
        &input,
    )
    .unwrap();
    request.validate_shape().unwrap();
    let (status, value) = boxed_step(|| {
        device_post(
            fixture,
            source,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            json!(request),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "real signed recipient claim: {value}"
    );
    let claim: KeyPackagesClaimResponseBody = serde_json::from_value(value).unwrap();
    claim.validate_for_request(&request).unwrap();
    assert_eq!(claim.claims.len(), 1);
    assert_eq!(claim.claims[0].actor_id, recipient.actor_id);
    assert_eq!(
        claim.claims[0].device_id.as_ref(),
        Some(&recipient.device_id)
    );
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&candidate.creation_scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let binding = MlsGovernanceBindingPayload::new(
        candidate.creation_scope.clone(),
        Some(current.current_mls_commit_event_ref.clone()),
        current.epoch,
        current.epoch + 1,
        current.current_key_access_revision,
    )
    .unwrap();
    let added = group
        .add_member_with_governance_binding(
            &arkret_mls::mls_key_package_record_from_claim(&claim.claims[0]).unwrap(),
            &binding,
        )
        .unwrap();
    let (payload, material) = super::realm_actor_mls_fixture::commit_payload(
        group,
        current.current_mls_commit_event_ref.clone(),
        current.current_key_access_revision,
        &added.commit,
        binding,
    )
    .unwrap();
    let signer = Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[79; 32]),
        source.native_did.clone(),
        DidUrl::new(format!("{}#{}", source.native_did, source.device_id)).unwrap(),
    );
    let event = signed_event(
        package,
        candidate.actor_id.clone(),
        candidate.creation_scope.clone(),
        EventKind::MlsCommit,
        json!(payload),
        Some(child),
        &signer,
    );
    let at = event.created_at;
    let method = DidUrl::new(format!("{}#{}", source.native_did, source.device_id)).unwrap();
    let mut welcome = arkret_wire::MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new(format!(
            "ak:mls_welcome_delivery:{}",
            uuid::Uuid::now_v7()
        ))
        .unwrap(),

        effective_scope: candidate.creation_scope.clone(),
        commit_event_ref: event.event_id.clone(),
        recipient_actor_id: recipient.actor_id.clone(),
        recipient_endpoint: arkret_wire::EndpointId::Device {
            device_id: recipient.device_id.clone(),
        },
        keypackage_claim_ref: added.welcome.keypackage_claim_ref,
        ciphertext_base64url: added.welcome.ciphertext_base64url,
        producer_proof: arkret_signatures::detached_object::sign_detached_object(
            &Value::Null,
            arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
            method.clone(),
            at,
            &SigningKey::from_bytes(&[79; 32]),
        )
        .unwrap(),
    };
    welcome.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::unsigned_value(&welcome, &["producer_proof"]).unwrap(),
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        method,
        at,
        &SigningKey::from_bytes(&[79; 32]),
    )
    .unwrap();
    let submission = SelfAuthoritySubmitRequestBody::MlsCommit(arkret_wire::MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        approval_signatures: None,

        recovery_source: None,

        commit_event: event.clone(),
        welcomes: vec![welcome.clone()],
        idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7()).unwrap(),
    });
    let (status, accepted) = boxed_step(|| {
        device_post(
            fixture,
            source,
            "/_arkret/self/events",
            ServiceOperationId::SelfEventsCommandSubmitV1,
            json!(submission),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual native Add for independent handoff boundary: {accepted}"
    );
    let original = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    let original = arkret_wire::CommittedEventFullView {
        event: original.event,
        commit: original.commit,
    };
    group.install_accepted_commit(&original, &current).unwrap();
    boxed_step(|| obligation_install_native_roster(fixture, source, &[79; 32], &original, group))
        .await;
    (identity, welcome, original, claim)
}

async fn admission_prepared_queue_boundaries(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    source: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    group: &mut arkret_mls::ArkretMlsGroup,
) {
    let authority = boxed_step(|| {
        admission_authorize_recipient(
            fixture,
            candidate,
            94,
        )
    })
    .await;
    let (_identity, welcome, _original, claim) = boxed_step(|| {
        admission_add_boundary_recipient(
            fixture,
            package,
            candidate,
            source,
            child,
            group,
            &authority,
            &[94; 32],
            jiff::SignedDuration::from_secs(60),
        )
    })
    .await;
    boxed_step(|| {
        super::realm_native_fixture::native_prepared_queue_handoff_boundaries(
            fixture,
            &authority,
            &[94; 32],
            &welcome,
            claim.claim_receipt.expires_at,
        )
    })
    .await;
}
