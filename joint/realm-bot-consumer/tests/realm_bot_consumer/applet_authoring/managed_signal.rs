// The outer Applet signature and the managed Device proof are independent.
async fn managed_signal(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &BoundBot,
    device: &arkret_wire::DeviceId,
) {
    use arkret_models_collaboration::{SignalProductAuthority, SignalStreamFrame};
    use arkret_wire::PayloadSigner as _;
    use coland_storage::MlsGroupCurrentStore as _;
    use coland_test_support::AppStateTestExt as _;
    let authority = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            device,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let realm = fixture.realm.clone();
    let strand = fixture.admin_event(EventKind::StrandCreate, ScopeRef::realm(realm.clone()), json!({"object":{
            "schema":"ak.schema.strand.v1","realm_id":realm,"tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Generic grant resource"},"state":"active","created_by":ActorId::account(fixture.pcr.history.account.clone()),
            "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }}));
    let mut strand = strand;
    strand.payload.get_mut("object").unwrap()["created_at"] = json!(
        arkret_canonical::format_timestamp_canonical(strand.created_at)
    );
    let strand = fixture.sign_admin(strand);
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.event_id);
    realm_native_fixture::boxed_step(|| accepted_admin_domain_event(fixture, strand)).await;

    let child = boxed_step(|| {
        realm_actor_mls_fixture::business_grant(fixture, package, &candidate.actor_id)
    })
    .await;
    let mut group = boxed_step(|| {
        realm_actor_mls_fixture::genesis(fixture, package, candidate, device, &authority, &child)
    })
    .await;
    let scope = &candidate.creation_scope;
    let strand = &strand_id;
    let persistence = fixture.state.test_persistence();
    let source = persistence.authority_commits();
    let stream = arkret_wire::StreamRef::from_scope(scope, None).unwrap();
    let before = source.stream_head(&stream).await.unwrap().unwrap();
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let method = DidUrl::new(format!("{}#{}", authority.native_did, device)).unwrap();
    let sent = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let actor = candidate.actor_id.clone();
    let mut envelope = arkret_wire::SignalEnvelope {
        scope_ref: scope.clone(),
        sender_actor_id: actor.clone(),
        sender_endpoint: arkret_wire::EndpointId::Device { device_id: device.clone() },
        authority_commit_id: before.commit_id.clone(),
        signal_class: arkret_wire::SignalClass::Session,
        sent_at: sent,
        expires_at: sent + jiff::SignedDuration::from_secs(25),
        encrypted_payload: serde_json::from_value(serde_json::json!({
            "encryption_profile": "ak.signal_exporter_aead.v1", "key_ref": {"group_state_ref": current.current_mls_commit_event_ref},
            "purpose": "ak.signal.v1", "aead_profile": group.group_ciphersuite_canonical_id().unwrap(),
            "epoch": group.epoch().to_string(), "nonce": "", "ciphertext": ""
        })).unwrap(),
        proof: arkret_wire::SignalProof {
            verification_method: method.clone(),
            domain: None,
            audience: None,
            signature: None,
        },
    };
    let plaintext = arkret_canonical::canonical_json_bytes(&json!({
        "kind":"ak.typing", "target_ref":{"kind":"strand","strand_id":strand}, "typing":true, "payload_sequence":"1", "ttl_ms":25000
    })).unwrap();
    let opened =
        arkret_models_collaboration::signal_plaintext::open_signal_plaintext(&plaintext).unwrap();
    opened
        .bind_to_envelope(&actor, envelope.sent_at, envelope.expires_at)
        .unwrap();
    envelope.encrypted_payload = group
        .encrypt_signal_payload(&envelope.aead_binding(), &plaintext)
        .unwrap()
        .encrypted_payload;

    let signer = arkret_signatures::Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[79; 32]),
        authority.native_did.clone(),
        method.clone(),
    );
    envelope.proof.signature = Some(arkret_canonical::base64url_encode(
        signer
            .sign_raw(&envelope.proof_binding_bytes().unwrap())
            .unwrap(),
    ));
    envelope.validate_structural().unwrap();

    let url = format!(
        "{}/_arkret/self/signals/subscribe?max_duration_ms=5000&heartbeat_ms=100",
        fixture.state.config().public_base_url.trim_end_matches('/')
    );
    let proof = arkret_signatures::dpop::build_dpop_proof(
        &arkret_signatures::dpop::DpopProofRequest::new("GET", &url)
            .access_token(fixture.token.clone()),
        &fixture.holder_key,
    )
    .unwrap();
    let mut response = native_http_client(std::time::Duration::from_secs(15))
        .get(&url)
        .header("authorization", format!("DPoP {}", fixture.token))
        .header("dpop", proof.header_value)
        .header("accept", "application/x-ndjson")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let mut bytes = Vec::new();
    while !bytes.contains(&b'\n') {
        bytes.extend_from_slice(
            &response
                .chunk()
                .await
                .unwrap()
                .expect("subscription heartbeat"),
        );
    }
    let transaction = |item| {
        json!(arkret_models_applet::AppletEventTransactionRequestBody {
            applet_id: package.applet_id.clone(),
            source_id: package.service_id.clone(),
            events: vec![],
            signals: vec![item],
        })
    };
    let body = transaction(envelope.clone());
    let mut non_managed = envelope.clone();
    non_managed.sender_actor_id = ActorId::account(fixture.pcr.history.account.clone());
    let mixed = json!(arkret_models_applet::AppletEventTransactionRequestBody {
        applet_id: package.applet_id.clone(),
        source_id: package.service_id.clone(),
        events: vec![],
        signals: vec![envelope.clone(), non_managed],
    });
    let (status, problem) = epoch_transaction(fixture, package, &mixed, "managed-original").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/schema_violation"
    );
    // Reusing the key with a valid batch proves the 422 did not claim a slot.
    for identity in ["managed-original", "managed-original", "managed-fresh-key"] {
        let (status, receipt) = epoch_transaction(fixture, package, &body, identity).await;
        assert_eq!(status, StatusCode::OK, "{receipt}");
        assert_eq!(
            receipt,
            json!({"status":"accepted","committed_event_refs":[]})
        );
    }
    let mut forged = envelope.clone();
    let mut signature =
        arkret_canonical::base64url_decode(forged.proof.signature.as_ref().unwrap()).unwrap();
    signature[0] ^= 1;
    forged.proof.signature = Some(arkret_canonical::base64url_encode(signature));
    let forged_digest = forged.envelope_digest().unwrap();
    let (status, rejected) =
        epoch_transaction(fixture, package, &transaction(forged.clone()), "managed-forged").await;
    assert_eq!(status, StatusCode::OK, "{rejected}");
    assert_eq!(rejected["status"], "rejected");
    assert_eq!(rejected["rejections"][0]["envelope_digest"], json!(forged_digest));
    assert!(rejected["rejections"][0].get("event_id").is_none());
    assert_eq!(rejected["rejections"][0]["reason_code"], "proof_invalid");
    assert!(rejected.get("committed_event_refs").is_none());

    // Step 2 (proof_invalid) dominates Step 3 (signal_ttl_out_of_range), while
    // Step 1 (unknown/inactive managed actor -> signal_class_denied) dominates Step 2.
    let mut forged_and_overlong = forged.clone();
    forged_and_overlong.expires_at = sent + jiff::SignedDuration::from_secs(600);
    let (_, step2_wins) = epoch_transaction(
        fixture,
        package,
        &transaction(forged_and_overlong.clone()),
        "managed-step2-before-step3",
    )
    .await;
    assert_eq!(step2_wins["rejections"][0]["reason_code"], "proof_invalid");
    assert_eq!(
        step2_wins["rejections"][0]["envelope_digest"],
        json!(forged_and_overlong.envelope_digest().unwrap())
    );

    let mut unknown_bot = forged_and_overlong;
    unknown_bot.sender_actor_id = ActorId::realm(arkret_wire::RealmActorId::from_creation(
        realm.clone(),
        &arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [251; 32]),
    ));
    let (_, step1_wins) = epoch_transaction(
        fixture,
        package,
        &transaction(unknown_bot.clone()),
        "managed-step1-before-step2",
    )
    .await;
    assert_eq!(
        step1_wins["rejections"][0]["reason_code"],
        "signal_class_denied"
    );
    assert_eq!(
        step1_wins["rejections"][0]["envelope_digest"],
        json!(unknown_bot.envelope_digest().unwrap())
    );

    // Oversized >64 inbound signals batch is rejected at Layer I with 422 schema_violation.
    let oversized = json!({
        "applet_id": package.applet_id,
        "source_id": package.service_id,
        "signals": vec![envelope.clone(); 65],
    });
    let (over_status, over_problem) =
        epoch_transaction(fixture, package, &oversized, "managed-oversized-65").await;
    assert_eq!(over_status, StatusCode::UNPROCESSABLE_ENTITY, "{over_problem}");
    assert_eq!(
        over_problem["type"],
        "https://arkret.org/problems/schema_violation"
    );
    bytes.extend_from_slice(&response.bytes().await.unwrap());
    let mut delivered = 0;
    for line in bytes.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        let frame: SignalStreamFrame = serde_json::from_slice(line).unwrap();
        frame.validate().unwrap();
        match frame {
            SignalStreamFrame::Heartbeat => (),
            SignalStreamFrame::Drain {
                reason: None,
                reconnect_after_ms: Some(_),
            } => {
                assert_eq!(
                    delivered, 1,
                    "the timed subscription must deliver exactly once before drain"
                );
            }
            SignalStreamFrame::Signal {
                envelope: received,
                delivery_authority,
            } => {
                delivered += 1;
                assert_eq!(received, envelope);
                delivery_authority
                    .validate_for_recipient(&received, &fixture.pcr.history.account)
                    .unwrap();
                assert_eq!(
                    delivery_authority.key.authorization_ref,
                    authority.authorization_ref.event_id
                );
                arkret_signatures::verify_ed25519_signal_proof(
                    &received,
                    &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                        bytes: authority.public_key.to_vec(),
                    },
                )
                .unwrap();
                let Some(SignalProductAuthority::Realm(material)) =
                    delivery_authority.product_authority.as_deref()
                else {
                    panic!("missing managed product authority")
                };
                assert!(arkret_policy::signal_authorization::typing_allowed(
                    material,
                    &actor,
                    scope,
                    strand,
                    arkret_policy::signal_authorization::SignalPolicyTimes {
                        sent_at: sent,
                        now: arkret_canonical::Timestamp::now()
                    }
                ));
                let mut missing_parent = (**material).clone();
                missing_parent.grants.retain(|grant| !matches!(&grant.subject,
                    arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(ActorId::Service { .. })));
                assert!(!arkret_policy::signal_authorization::typing_allowed(
                    &missing_parent,
                    &actor,
                    scope,
                    strand,
                    arkret_policy::signal_authorization::SignalPolicyTimes {
                        sent_at: sent,
                        now: arkret_canonical::Timestamp::now()
                    }
                ));
                let applet = material.applet.as_ref().unwrap();
                assert_eq!(applet.registration_epoch, package.registration_epoch);
                assert_eq!(applet.applet_id, package.applet_id);
                assert_eq!(applet.service_id, package.service_id);
            }
            _ => panic!("unexpected frame in typing stream"),
        }
    }
    assert_eq!(delivered, 1);
    assert_eq!(source.stream_head(&stream).await.unwrap().unwrap(), before);
    boxed_step(|| revoke_joined_bot(fixture, package, candidate)).await;
    let (status, problem) = epoch_transaction(fixture, package, &body, "managed-revoked").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["reason_code"], "applet_revoked");
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/capability_denied"
    );
}
