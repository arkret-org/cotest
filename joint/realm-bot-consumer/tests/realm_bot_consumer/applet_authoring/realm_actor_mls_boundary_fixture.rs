// Included by realm_actor_mls_fixture.rs. Every case needs a fresh real setup;
// held response cuts from separate cases must never be nested on one Realm.

#[derive(Clone, Copy, Debug)]
pub(super) enum BoundaryCase {
    WorkerPublicationBudget,
    HumanPcrHandoff,
    ClaimExpiry,
    QueryExpiry,
    EncryptedReadExpiry,
    ExactCurrentFloor,
    MaterialExpiry,
    SnapshotExpiry,
}

pub(super) async fn prepare_boundary_current_source(
    fixture: &Fixture,
) -> (arkret_wire::StrandId, EventId) {
    let scope = ScopeRef::Realm {
        realm_id: fixture.realm.clone(),
    };
    let mut event = fixture.admin_event(EventKind::StrandCreate, scope, json!({"object":{
        "schema":"ak.schema.strand.v1","realm_id":fixture.realm,
        "schema_refs":["ak.schema.calendar_event.v1"],
        "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
        "metadata":{"title":"Boundary current source before native membership","fields":{"calendar":{
            "start":"2026-10-19","end":"2026-10-20","timezone":"Etc/UTC","tzdb_version":"2025a","all_day":true,"status":"confirmed"}}},
        "state":"active","created_by":ActorId::account(fixture.pcr.history.account.clone()),
        "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
    }}));
    event.payload.get_mut("object").unwrap()["created_at"] = json!(
        arkret_canonical::format_timestamp_canonical(event.created_at)
    );
    event = fixture.sign_admin(event);
    let source = event.event_id.clone();
    let strand = arkret_wire::StrandId::from_event_id(&source);
    boxed_step(|| submit_human_event(fixture, event)).await;
    (strand, source)
}

// This invokes the actual registered Salvo route and real HTTP-signature
// authentication, retaining its production streaming response body. Reading
// the body later exercises the real handoff guard, not a fabricated response.
async fn boundary_native_response(
    fixture: &Fixture,
    state: &AppState,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    path: &str,
    operation: ServiceOperationId,
    body: Option<Value>,
) -> salvo::Response {
    let metadata = AppletManagedDeviceMetadata {
        actor_id: authority.actor_id.clone(),
        device_id: authority.device_id.clone(),
        authorization_event_id: authority.authorization_ref.event_id.clone(),
        applet_id: authority.applet_id.clone(),
        effective_scope: ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        },
    };
    let uri = format!(
        "{}{path}",
        state.config().public_base_url.trim_end_matches('/')
    );
    let url = url::Url::parse(&uri).unwrap();
    let mut headers = vec![
        (
            "destination-service-id".into(),
            state.service_core_id().to_string(),
        ),
        (
            "arkret-managed-device".into(),
            metadata.to_header_value().unwrap(),
        ),
    ];
    let bytes = body
        .as_ref()
        .map(|value| arkret_canonical::canonical_json_bytes(value).unwrap());
    let digest = bytes.as_ref().map(|value| content_digest_header(value));
    let mut covered = vec![];
    if let Some(value) = &body {
        headers.push(("content-type".into(), "application/json".into()));
        headers.push(("content-digest".into(), digest.clone().unwrap()));
        covered.push("content-digest");
        if operation.descriptor().idempotency_mechanism == Some("idempotency_key") {
            let id = value
                .get("claim_request_token")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
            headers.push(("idempotency-key".into(), id));
            covered.push("idempotency-key");
        }
    }
    let verb = if body.is_some() { "POST" } else { "GET" };
    assert!(operation.matches_http_request(verb, url.path()));
    let parts = SignedRequestParts {
        method: verb.into(),
        target_uri: uri.clone(),
        authority: url[url::Position::BeforeHost..url::Position::AfterPort].into(),
        path: path.into(),
        headers,
        body_digest: digest,
    };
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let method = format!("did:key:{fingerprint}#{fingerprint}");
    let signed = sign_http_message_for_scenario(
        &parts,
        HttpSignatureScenario::AppletManagedDeviceV1,
        &covered,
        "sig1",
        &method,
        arkret_canonical::Timestamp::now().as_second(),
        &SigningKey::from_bytes(&[79; 32]),
    )
    .unwrap();
    let mut request = if body.is_some() {
        TestClient::post(uri)
    } else {
        TestClient::get(uri)
    };
    for (name, value) in parts.headers {
        request = request.add_header(
            salvo::http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value,
            true,
        );
    }
    if let Some(bytes) = bytes {
        request = request.body(bytes);
    }
    request
        .add_header("signature-input", signed.signature_input_header, true)
        .add_header("signature", signed.signature_header, true)
        .send(&service(state.clone()))
        .await
}

async fn boundary_reopen(fixture: &Fixture) -> AppState {
    let state = boxed_step(|| {
        coland_test_support::app_state_with_persistence(
            fixture.state.config().clone(),
            Arc::new(coland_storage_postgres::PgPersistenceStore::new(
                fixture.pool.clone(),
            )),
        )
    })
    .await;
    boxed_step(|| state.hydrate()).await.unwrap();
    assert_eq!(state.service_core_id(), fixture.state.service_core_id());
    state
}

async fn boundary_publish_human(fixture: &Fixture) -> arkret_wire::KeyPackageRef {
    let history = &fixture.pcr.history;
    boundary_publish_endpoint(
        fixture,
        history.founding_device_id.clone(),
        history.founding_device_signing_seed,
        history.founding_endpoint(),
        &history.device_verification_method,
    )
    .await
}

async fn boundary_publish_endpoint(
    fixture: &Fixture,
    device: arkret_wire::DeviceId,
    seed: [u8; 32],
    endpoint: arkret_wire::EndpointAuthBundleEntry,
    method: &arkret_wire::DidUrl,
) -> arkret_wire::KeyPackageRef {
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        ActorId::account(fixture.pcr.history.account.clone()),
        device,
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&seed)),
    )
    .unwrap()
    .with_endpoint_auth_bundle(endpoint)
    .unwrap();
    let upload = identity
        .signed_key_packages_upload_request(
            &[identity.key_package_record().unwrap()],
            method.as_str(),
        )
        .unwrap();
    let reference =
        arkret_wire::KeyPackageRef::new(upload.keypackages[0].keypackage_ref.as_str()).unwrap();
    let upload_body = json!(upload);
    let (status, value) = boxed_step(|| {
        fixture.admin_post(
            "/_arkret/self/keys/keypackages/upload",
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1.as_str(),
            &upload_body,
            None,
        )
    })
    .await;
    assert_eq!(status, StatusCode::OK, "real Human publication: {value}");
    assert_eq!(
        serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadResponseBody>(
            value.clone()
        )
        .unwrap()
        .accepted_count,
        1
    );
    reference
}

// #60 + #61. The first package does not exist when worker B starts. All six
// commands use the same accepted complete RealmActor and genuine Device key.
async fn boundary_worker_publication_and_budget(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
) {
    use coland_storage::MlsKeyPackageStore as _;
    let reopened = boxed_step(|| boundary_reopen(fixture)).await;
    let store = coland_storage_postgres::PgMlsKeyPackageStore {
        pool: fixture.pool.clone(),
    };
    let mut originals = vec![];
    let mut commands = vec![];
    for index in 0..6 {
        let reference = boxed_step(|| boundary_publish_human(fixture)).await;
        let row = store.get_by_ref(reference.as_str()).await.unwrap().unwrap();
        assert!(row.claimed_by_mls_group_id.is_none());
        let command = claim_request_with_lifetime(
            authority,
            fixture,
            reference.as_str(),
            jiff::SignedDuration::from_mins(4),
        );
        let state = if index % 2 == 0 {
            &reopened
        } else {
            &fixture.state
        };
        let mut response = boxed_step(|| {
            boundary_native_response(
                fixture,
                state,
                authority,
                "/_arkret/self/keys/keypackages/claim",
                ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
                Some(json!(command)),
            )
        })
        .await;
        let status = response.status_code.unwrap();
        let bytes = response.take_bytes(None).await.unwrap().to_vec();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        if index < 5 {
            assert_eq!(
                status,
                StatusCode::OK,
                "real native worker attempt {index}: {value}"
            );
            let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(value).unwrap();
            assert_eq!(outcome.claims.len(), 1);
            assert_eq!(outcome.claims[0].keypackage_ref, reference.as_str());
            assert_eq!(
                outcome.claims[0].actor_id,
                ActorId::account(fixture.pcr.history.account.clone())
            );
            originals.push(bytes);
        } else {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "sixth shared native budget attempt: {value}"
            );
            assert_eq!(value["type"], "https://arkret.org/problems/invalid_request");
            assert_eq!(value["reason_code"], "claim_failed");
            assert!(
                store
                    .get_by_ref(reference.as_str())
                    .await
                    .unwrap()
                    .unwrap()
                    .claimed_by_mls_group_id
                    .is_none()
            );
            let row = store
                .get_peer_claim(
                    command.service_binding.source_id.as_str(),
                    command.claim_request_token.as_str(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.state, "claim_failed");
            assert!(row.keypackage_id.is_none() && row.outcome.is_none());
        }
        commands.push(command);
    }
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    let mut replay = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(commands[0])),
        )
    })
    .await;
    assert_eq!(replay.status_code, Some(StatusCode::OK));
    assert_eq!(
        replay.take_bytes(None).await.unwrap().as_ref(),
        originals[0].as_slice()
    );
    let mut denied = boxed_step(|| {
        boundary_native_response(
            fixture,
            &reopened,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(commands[5])),
        )
    })
    .await;
    assert_eq!(denied.status_code, Some(StatusCode::BAD_REQUEST));
    let value: Value = denied.take_json().await.unwrap();
    assert_eq!(value["type"], "https://arkret.org/problems/invalid_request");
    assert_eq!(value["reason_code"], "claim_failed");
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before,
        "accepted/denied original retries may not make another budget decision or replace material"
    );
}

async fn boundary_install_deadline(
    fixture: &Fixture,
    package: &AppletPackage,
    child: &GrantId,
) -> arkret_canonical::Timestamp {
    let record = fixture
        .state
        .test_persistence()
        .applets()
        .get(
            package.applet_id.as_str(),
            package.service_id.as_str(),
            &coland_storage::applet_effective_scope_key(&ScopeRef::Realm {
                realm_id: fixture.realm.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let originals: Vec<Event> =
        serde_json::from_value(record["capability_grant_events"].clone()).unwrap();
    assert!(!originals.is_empty());
    let mut deadline = None;
    for event in originals {
        assert_ne!(
            &GrantId::from_event_id(&event.event_id),
            child,
            "separate durable business authority must not be an expiring installation original"
        );
        let payload: CapabilityGrantPayload = serde_json::from_value(json!(event.payload)).unwrap();
        let expiries: Vec<_> = payload
            .grant
            .constraints
            .iter()
            .filter(|c| {
                c.constraint_kind == GrantConstraintKind::Temporal
                    && c.effect == GrantConstraintEffect::Allow
            })
            .filter_map(|c| c.expires_at)
            .collect();
        assert_eq!(
            expiries.len(),
            1,
            "fresh real installation must give every original one independent finite window"
        );
        if let Some(expected) = deadline {
            assert_eq!(expected, expiries[0]);
        } else {
            deadline = Some(expiries[0]);
        }
    }
    let deadline = deadline.unwrap();
    assert!(
        deadline > arkret_canonical::Timestamp::now(),
        "finite installation expired during genuine setup; do not enlarge production TTL or fake time"
    );
    deadline
}

async fn boundary_wait_until(deadline: arkret_canonical::Timestamp) {
    assert!(
        arkret_canonical::Timestamp::now() < deadline,
        "must prepare the real response while authorization is live"
    );
    tokio::time::sleep(
        std::time::Duration::try_from(deadline - arkret_canonical::Timestamp::now()).unwrap()
            + std::time::Duration::from_millis(80),
    )
    .await;
    assert!(arkret_canonical::Timestamp::now() >= deadline);
}

async fn boundary_business_source_expired(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    deadline: arkret_canonical::Timestamp,
) {
    let rows = fixture
        .state
        .test_persistence()
        .capability_grant_current_states()
        .snapshot_for_realm(&fixture.realm)
        .await
        .unwrap();
    let grants = rows
        .into_iter()
        .map(|row| (row.grant_id, row.value))
        .collect::<BTreeMap<_, _>>();
    let current = |at| {
        arkret_policy::grant_authority::current_subject_grants(&authority.actor_id,"ak.event.read",
        &arkret_wire::WireResourceSelector::realm(fixture.realm.clone()),&grants,at,
        |reference|matches!(reference,IssuerAuthorityRef::RealmRoot{realm_id,authority_event_ref,authority_generation}
            if realm_id==&fixture.realm && Some(authority_event_ref)==fixture.authority_event_ref.as_ref() && *authority_generation==0)).unwrap()
    };
    // The terminal child is issued by the installed Service, so its
    // accepted parent must remain current for the entire read.
    assert!(
        current(deadline - jiff::SignedDuration::from_millis(1))
            .iter()
            .any(|grant| &grant.id == child),
        "the terminal grant was not usable just before the installation cutoff"
    );
    assert!(
        !current(arkret_canonical::Timestamp::now())
            .iter()
            .any(|grant| &grant.id == child),
        "a terminal grant outlived its signed installation source"
    );
}

async fn boundary_exact_current(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    source: &(arkret_wire::StrandId, EventId),
) -> arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody {
    use arkret_models_applet::exact_current_state::*;
    let path = format!("/_arkret/self/committed-events/{}", source.1);
    let mut historical = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    if historical.status_code == Some(StatusCode::OK) {
        let value: arkret_wire::CommittedEventView = historical.take_json().await.unwrap();
        assert!(
            !matches!(value, arkret_wire::CommittedEventView::Full(_)),
            "pre-join original must remain below the real history floor"
        );
    } else {
        assert_eq!(historical.status_code, Some(StatusCode::NOT_FOUND));
    }
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: fixture.realm.clone(),
        },
        selector: ExactCurrentStateSelector::CalendarScheduleSource(
            CalendarScheduleSourceExactSelector {
                kind: CalendarScheduleSourceExactSelectorKind::CalendarScheduleSource,
                strand_id: source.0.clone(),
            },
        ),
    };
    request.validate().unwrap();
    let mut response = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let outcome: ExactCurrentStateReadResponseBody = response.take_json().await.unwrap();
    let ExactCurrentStateReadResponseBody::Present {
        governance_generation,
        current_state: ExactCurrentState::CalendarScheduleSource(row),
        ..
    } = &outcome
    else {
        panic!("actual below-floor source current missing")
    };
    outcome
        .validate_for_request(&request, *governance_generation)
        .unwrap();
    assert_eq!(
        row.value.effective_scope,
        ScopeRef::Realm {
            realm_id: fixture.realm.clone()
        }
    );
    assert_eq!(row.value.source.as_ref().unwrap().event_id, source.1);
    assert!(row.value.metadata_context.is_none());
    let reopened = boxed_step(|| boundary_reopen(fixture)).await;
    let mut cold = boxed_step(|| {
        boundary_native_response(
            fixture,
            &reopened,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(cold.status_code, Some(StatusCode::OK));
    let cold: ExactCurrentStateReadResponseBody = cold.take_json().await.unwrap();
    assert_eq!(json!(outcome), json!(cold));
    request
}

// #57 and #63 run separately, each with a genuinely accepted finite install.
// A claim's own four-minute lease and the Device lifetime remain live at expiry.
async fn boundary_claim_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    query_owner: bool,
) {
    let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let (command, outcome) = if query_owner {
        boxed_step(|| boundary_claim_native_recipient(fixture, authority)).await
    } else {
        let reference = boxed_step(|| boundary_publish_human(fixture)).await;
        let command = claim_request_with_lifetime(
            authority,
            fixture,
            reference.as_str(),
            jiff::SignedDuration::from_mins(4),
        );
        let (status, value) = boxed_step(|| {
            device_post(
                fixture,
                authority,
                "/_arkret/self/keys/keypackages/claim",
                ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
                json!(command),
            )
        })
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "real native claim before separate consent expiry: {value}"
        );
        (command, serde_json::from_value(value).unwrap())
    };
    assert!(outcome.claim_receipt.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let (path, operation, body) = if query_owner {
        (
            "/_arkret/self/keys/keypackage-claims/resolve",
            ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            json!(KeyPackagesClaimQueryRequestBody {
                claim_id: arkret_wire::KeypackageClaimId::new(outcome.claims[0].claim_id.as_str())
                    .unwrap()
            }),
        )
    } else {
        (
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            json!(command),
        )
    };
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            path,
            operation,
            Some(body.clone()),
        )
    })
    .await;
    assert_eq!(
        prepared.status_code,
        Some(StatusCode::OK),
        "real native response must prepare before finite install authorization ends"
    );
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(
        arkret_canonical::Timestamp::now() < outcome.claim_receipt.expires_at
            && arkret_canonical::Timestamp::now() < authority.expires_at
    );
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "actual prepared original must not disclose after independent installation E2EE authorization expiry"
    );
    drop(prepared);
    boxed_step(|| boundary_business_source_expired(fixture, authority, child, deadline)).await;
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            path,
            operation,
            Some(body),
        )
    })
    .await;
    assert_eq!(
        refused.status_code,
        Some(if query_owner {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_REQUEST
        })
    );
    let problem: Value = refused.take_json().await.unwrap();
    assert_eq!(
        problem["type"],
        if query_owner {
            "https://arkret.org/problems/not_found"
        } else {
            "https://arkret.org/problems/invalid_request"
        }
    );
    assert!(problem.get("claims").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

async fn boundary_claim_native_recipient(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
) -> (KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody) {
    let identity = arkret_mls::ArkretMlsIdentity::new_realm_device(
        authority.actor_id.clone(),
        authority.device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&[79; 32])),
    )
    .unwrap();
    let method = format!("{}#{}", authority.native_did, authority.device_id);
    let mut upload = identity
        .signed_key_packages_upload_request(&[identity.key_package_record().unwrap()], &method)
        .unwrap();
    upload.mls_group_id = Some(
        ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        }
        .canonical_mls_group_id()
        .unwrap(),
    );
    let (status, value) = boxed_step(|| {
        device_post(
            fixture,
            authority,
            "/_arkret/self/keys/keypackages/upload",
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            json!(upload),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine native recipient publication: {value}"
    );
    assert_eq!(
        serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadResponseBody>(
            value.clone()
        )
        .unwrap()
        .accepted_count,
        1
    );
    let history = &fixture.pcr.history;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut command = claim_request_with_lifetime(
        authority,
        fixture,
        &upload.keypackages[0].keypackage_ref,
        jiff::SignedDuration::from_mins(4),
    );
    command.requester_actor_id = None;
    command.requester_account_id = Some(history.account.clone());
    command.target_account_id = None;
    command.target_actor_id = Some(authority.actor_id.clone());
    command.target_device_ids = vec![authority.device_id.clone()];
    command.requester_authorization = PeerKeyPackageRequesterAuthorization::Device {
        verification_method: history.device_verification_method.clone(),
        requester_device_id: history.founding_device_id.clone(),
        device_authorize_event_id: history
            .events
            .iter()
            .find(|e| e.kind == EventKind::DeviceAuthorize)
            .unwrap()
            .event_id
            .clone(),
        signed_at: at,
        signature: arkret_signatures::keypackages::keypackage_signature_from_bytes(
            history.device_verification_method.as_str(),
            &[0; 64],
        )
        .unwrap(),
    };
    let input = keypackage_claim_authorization_signing_bytes(
        &command.unsigned_request(),
        &command.service_binding,
        &command.requester_authorization,
    )
    .unwrap();
    let PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut command.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &history.founding_device_signing_seed,
        history.device_verification_method.as_str(),
        &input,
    )
    .unwrap();
    command.validate_shape().unwrap();
    let command_body = json!(command);
    let (status, value) = boxed_step(|| {
        fixture.admin_post(
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1.as_str(),
            &command_body,
            Some(command.claim_request_token.as_str()),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine Human claim of native recipient: {value}"
    );
    let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(value).unwrap();
    assert_eq!(outcome.claims.len(), 1);
    assert_eq!(outcome.claims[0].actor_id, authority.actor_id);
    assert_eq!(
        outcome.claims[0].device_id.as_ref(),
        Some(&authority.device_id)
    );
    assert_eq!(
        outcome.claims[0].device_authorize_event_id.as_ref(),
        Some(&authority.authorization_ref.event_id)
    );
    (command, outcome)
}

async fn boundary_encrypted_message(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    strand_id: &arkret_wire::StrandId,
    group: &mut arkret_mls::ArkretMlsGroup,
) -> Event {
    let scope = candidate.creation_scope.clone();
    let mut payload =
        arkret_models_collaboration::events_payloads::message::MessageCreatePayload::with_content(
            strand_id.clone(),
            "discussion",
            arkret_models_collaboration::events_payloads::message::ContentBlock::new(
                arkret_models_collaboration::events_payloads::message::ContentBlockKind::Text,
                "Real native encrypted bytes before independent E2EE consent expiry",
            ),
        );
    let signer = Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[79; 32]),
        authority.native_did.clone(),
        DidUrl::new(format!("{}#{}", authority.native_did, authority.device_id)).unwrap(),
    );
    let mut original = signed_event(
        package,
        candidate.actor_id.clone(),
        scope.clone(),
        EventKind::MessageCreate,
        json!(payload),
        Some(child),
        &signer,
    );
    let content = arkret_canonical::canonical_json_bytes(&payload.content.take().unwrap()).unwrap();
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let header = arkret_models_crypto::encrypted_envelope::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        arkret_models_collaboration::events_payloads::message::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        EventKind::MessageCreate.as_str(),
        group.epoch(),
        current.current_mls_commit_event_ref.clone(),
        group.local_content_sender_domain().unwrap(),
        arkret_models_crypto::encrypted_envelope::EventContentRoutingContext::None,
        super::realm_actor_mls_fixture::content_material(
            fixture,
            group,
            &original,
            &current.current_mls_commit_event_ref,
        )
        .await,
    )
    .unwrap();
    payload.encrypted_content = Some(
        arkret_mls::encrypted_envelope_from_payload(
            &group.encrypt_payload(header, &content).unwrap(),
        )
        .unwrap(),
    );
    original.payload = serde_json::from_value(json!(payload)).unwrap();
    coland_test_support::mls_content::resign(&mut original, [79; 32]).unwrap();
    let event = original;
    let (status, value) = boxed_step(|| {
        device_post(
            fixture,
            authority,
            "/_arkret/self/events",
            ServiceOperationId::SelfEventsCommandSubmitV1,
            json!(SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone())
            )),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine native encrypted Message acceptance: {value}"
    );
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.event, event);
    assert!(event.payload.contains_key("encrypted_content"));
    assert!(!event.payload.contains_key("content"));
    event
}

// #80: original encrypted Message, live separate read parent and live Device,
// but all original installation authorization grants expire before body read.
async fn boundary_encrypted_read_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    strand_id: &arkret_wire::StrandId,
    group: &mut arkret_mls::ArkretMlsGroup,
) {
    let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    assert!(
        authority.scopes.permits(
            &candidate.creation_scope,
            &[
                arkret_wire::CapabilityActionId::EventRead,
                arkret_wire::CapabilityActionId::ObjectReadContent,
            ],
        ),
        "the original native Device must authorize both Event and full Message content reading"
    );
    let event = boxed_step(|| {
        boundary_encrypted_message(
            fixture, package, candidate, authority, child, strand_id, group,
        )
    })
    .await;
    let path = format!("/_arkret/self/committed-events/{}", event.event_id);
    assert!(
        arkret_canonical::Timestamp::now() < deadline,
        "the initial positive encrypted read must precede the original installation deadline"
    );
    let mut positive = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    let positive_status = positive.status_code;
    let positive_body = positive.take_bytes(None).await.unwrap();
    assert_eq!(
        positive_status,
        Some(StatusCode::OK),
        "initial positive encrypted Message read: {}",
        String::from_utf8_lossy(&positive_body)
    );
    let positive: arkret_wire::CommittedEventView = serde_json::from_slice(&positive_body).unwrap();
    let arkret_wire::CommittedEventView::Full(original) = positive else {
        panic!("actual encrypted original must initially be Full")
    };
    assert_eq!(original.event, event);
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    assert_eq!(prepared.status_code, Some(StatusCode::OK));
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(arkret_canonical::Timestamp::now() < authority.expires_at);
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "actual prepared ciphertext must not be disclosed after original installation consent expires"
    );
    drop(prepared);
    boxed_step(|| boundary_business_source_expired(fixture, authority, child, deadline)).await;
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::NOT_FOUND));
    let problem: Value = refused.take_json().await.unwrap();
    assert!(problem.get("event").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

// A terminal grant cannot narrow an independently current Service read path.
// Expire the signed installation itself and check both prepared and fresh reads.
async fn boundary_exact_floor_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    source: &(arkret_wire::StrandId, EventId),
) {
    let request = boxed_step(|| boundary_exact_current(fixture, authority, source)).await;
    let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let mut positive = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(positive.status_code, Some(StatusCode::OK));
    let positive: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody =
        positive.take_json().await.unwrap();
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(prepared.status_code, Some(StatusCode::OK));
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "prepared below-floor minimal current row must still require live read authority"
    );
    drop(prepared);
    boxed_step(|| boundary_business_source_expired(fixture, authority, child, deadline)).await;
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::NOT_FOUND));
    let problem: Value = refused.take_json().await.unwrap();
    assert!(problem.get("entry").is_none());
    assert!(problem.get("current_state").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
    assert!(matches!(
        positive,
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody::Present { .. }
    ));
}

#[allow(
    clippy::too_many_arguments,
    reason = "The fixture keeps independent signed originals, accepted references and source-time coordinates explicit."
)]
pub(super) async fn realm_actor_mls_boundary(
    fixture: &Fixture,
    native: &super::realm_native_fixture::NativeService,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    device: &DeviceId,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    source: (arkret_wire::StrandId, EventId),
    case: BoundaryCase,
) {
    assert_eq!(&candidate.actor_id, &authority.actor_id);
    assert_eq!(device, &authority.device_id);
    if matches!(case, BoundaryCase::HumanPcrHandoff) {
        boxed_step(|| {
            boundary_human_pcr_handoff(fixture, package, candidate, device, authority, child)
        })
        .await;
        return;
    }
    let mut group =
        boxed_step(|| genesis(fixture, package, candidate, device, authority, child)).await;
    match case {
        BoundaryCase::WorkerPublicationBudget => {
            boxed_step(|| boundary_worker_publication_and_budget(fixture, authority)).await
        }
        BoundaryCase::HumanPcrHandoff => unreachable!("handled before MLS Genesis"),
        BoundaryCase::ClaimExpiry => {
            boxed_step(|| boundary_claim_expiry(fixture, package, authority, child, false)).await
        }
        BoundaryCase::QueryExpiry => {
            boxed_step(|| boundary_claim_expiry(fixture, package, authority, child, true)).await
        }
        BoundaryCase::EncryptedReadExpiry => {
            boxed_step(|| {
                boundary_encrypted_read_expiry(
                    fixture, package, candidate, authority, child, &source.0, &mut group,
                )
            })
            .await
        }
        BoundaryCase::MaterialExpiry => {
            let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
            boxed_step(|| {
                admission_material_expiry(fixture, candidate, authority, &mut group, deadline)
            })
            .await;
            boxed_step(|| boundary_business_source_expired(fixture, authority, child, deadline))
                .await;
        }
        BoundaryCase::SnapshotExpiry => {
            let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
            boxed_step(|| admission_snapshot_expiry(fixture, authority, deadline)).await;
            boxed_step(|| boundary_business_source_expired(fixture, authority, child, deadline))
                .await;
        }
        BoundaryCase::ExactCurrentFloor => {
            boxed_step(|| boundary_exact_floor_expiry(fixture, package, authority, child, &source))
                .await
        }
    }
}

pub(super) async fn run_boundary(
    fixture: &Fixture,
    native: &super::realm_native_fixture::NativeService,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    device: &DeviceId,
    source: (arkret_wire::StrandId, EventId),
    case: BoundaryCase,
) {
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
    let child = boxed_step(|| business_grant(fixture, package, &candidate.actor_id)).await;
    boxed_step(|| {
        realm_actor_mls_boundary(
            fixture, native, package, candidate, device, &authority, &child, source, case,
        )
    })
    .await;
}

// #59. The only PCR here belongs to the genuine Human counterpart. The native
// requester retains its complete RealmActor identity and has no personal PCR.
async fn boundary_refresh_accepted_human_pcr(human: &mut Fixture) {
    let persistence = human.state.test_persistence();
    // Pin the serving Station and its actual self-event signer independently
    // of the Commit being checked. The durable Service document must publish
    // this exact method as an assertion method with the runtime's public key.
    let expected_method = human
        .state
        .service_verification_method("federation-fanout-key")
        .unwrap();
    let stored = human.state.stored_service_identity().await.unwrap();
    stored.validate().unwrap();
    assert_eq!(
        stored.identity.service_id,
        human.pcr.history.account.station_id
    );
    assert_eq!(stored.identity.did, human.state.service_did());
    assert_eq!(stored.did_document.id, stored.identity.did);
    assert!(
        stored
            .did_document
            .assertion_method
            .iter()
            .any(|method| method == expected_method.as_str())
    );
    let document: arkret_models_identity::W3cDidDocument =
        serde_json::from_value(serde_json::to_value(&stored.did_document).unwrap()).unwrap();
    let commit_key =
        arkret_identity::public_key_material_from_document(&document, &expected_method).unwrap();
    assert_eq!(
        commit_key.ed25519_bytes().unwrap(),
        human.state.station_verifying_key().to_bytes()
    );
    let history = &mut human.pcr.history;
    assert_eq!(history.events.len(), history.commits.len());
    let stream = history.commits[0].stream_ref.clone();
    let cached = history.commits.last().unwrap().clone();
    // A local fixture cache is never an authority source. Confirm its entire
    // prefix against the actual accepted originals before extending it.
    for (event, commit) in history.events.iter().zip(&history.commits) {
        let accepted = persistence
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&accepted.event, event);
        assert_eq!(&accepted.commit, commit);
    }
    let head = persistence
        .authority_commits()
        .stream_head(&stream)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.stream_ref, stream);
    assert!(head.stream_position >= cached.stream_position);
    let mut cursor = head.commit_id.clone();
    let mut missing = Vec::new();
    while cursor != cached.commit_id {
        assert!(
            missing.len() < 32,
            "bounded fixture PCR refresh must reach its accepted prefix"
        );
        let accepted = persistence
            .authority_commits()
            .committed_event_by_commit_id(&cursor)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.commit.commit_id, cursor);
        assert_eq!(accepted.commit.stream_ref, stream);
        assert!(accepted.commit.stream_position > cached.stream_position);
        assert_eq!(accepted.commit.event_ref, accepted.event.event_id);
        assert_eq!(
            accepted.event.actor_id,
            ActorId::account(history.account.clone())
        );
        assert_eq!(
            accepted.event.scope_ref,
            ScopeRef::Realm {
                realm_id: history.events[0]
                    .require_realm_id()
                    .expect("Realm event")
                    .clone()
            }
        );
        accepted.commit.validate_shape().unwrap();
        accepted.commit.validate_content_address().unwrap();
        let suite = accepted
            .event
            .require_realm_id()
            .expect("Realm fixture")
            .digest_suite_code()
            .digest_suite();
        accepted
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .unwrap();
        let proof = accepted.event.producer_proof.as_ref().unwrap();
        assert_eq!(
            proof.verification_method,
            history.device_verification_method
        );
        arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
            proof,
            &arkret_signatures::EventProofBuilder::new()
                .envelope_bytes(&accepted.event)
                .unwrap(),
            &accepted.event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: SigningKey::from_bytes(&history.founding_device_signing_seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
            suite,
        )
        .unwrap();
        assert_eq!(
            accepted.commit.signature.verification_method,
            expected_method
        );
        arkret_signatures::detached_object::verify_detached_object_signature(
            &accepted.commit.signature,
            &arkret_canonical::unsigned_value(&accepted.commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &commit_key,
        )
        .unwrap();
        cursor = accepted
            .commit
            .previous_commit_ref
            .clone()
            .expect("accepted PCR suffix must retain its previous Commit");
        missing.push(accepted);
    }
    for accepted in missing.into_iter().rev() {
        assert_eq!(
            accepted.commit.stream_position,
            history.commits.len() as u64
        );
        assert_eq!(
            accepted.commit.previous_commit_ref.as_ref(),
            Some(&history.commits.last().unwrap().commit_id)
        );
        history.events.push(accepted.event);
        history.commits.push(accepted.commit);
    }
    assert_eq!(history.commits.last().unwrap().commit_id, head.commit_id);
    assert_eq!(
        history.commits.last().unwrap().stream_position,
        head.stream_position
    );
}

async fn boundary_human_pcr_handoff(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    device: &DeviceId,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
) {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct ReaderPid {
        #[diesel(sql_type=diesel::sql_types::Integer)]
        pid: i32,
    }
    #[derive(diesel::QueryableByName)]
    struct PcrWriter {
        #[diesel(sql_type=diesel::sql_types::Integer)]
        pid: i32,
        #[diesel(sql_type=diesel::sql_types::Array<diesel::sql_types::Integer>)]
        blocked_by: Vec<i32>,
        #[diesel(sql_type=diesel::sql_types::Text)]
        realm_id: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        row_ctid: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        tuple_lock_mode: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        query: String,
    }
    #[derive(diesel::QueryableByName)]
    struct LockGraph {
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        payload: Value,
    }
    const IDLE_TRANSACTIONS: &str = "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user AND pid<>pg_backend_pid() AND state='idle in transaction'";
    let mut human = boxed_step(|| {
        Fixture::new_at(
            fixture.pool.clone(),
            Some(fixture.state.config().public_base_url.clone()),
            Some([180; 32]),
        )
    })
    .await;
    assert_eq!(
        human.state.service_core_id(),
        fixture.state.service_core_id(),
        "counterpart must be a different accepted Human PCR at this Station"
    );
    assert_ne!(human.pcr.history.account, fixture.pcr.history.account);
    boxed_step(|| boundary_refresh_accepted_human_pcr(&mut human)).await;
    let human_persistence = human.state.test_persistence();
    let target = boxed_step(|| {
        human
            .pcr
            .admit_accepted_device(human_persistence.as_ref(), [181; 32])
    })
    .await
    .unwrap();
    let target_id = arkret_wire::DeviceId::new(target.authorization.device_id.clone()).unwrap();
    let target_event = target.authorization.authorization_ref.event_id.clone();
    assert_eq!(
        human
            .state
            .test_persistence()
            .device_revocations()
            .pcr_device_admission(
                &human.pcr.history.account,
                &target_id,
                arkret_canonical::Timestamp::now()
            )
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    // Both Accounts are hosted by this Station. The ordinary fixture Realm's
    // accepted join rule is public, so use the real Human's self-signed join;
    // recording a "remote" authority at its own Station would be invalid.
    let join = human.admin_event(
        EventKind::MemberState,
        ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        },
        json!(
            arkret_models_kernel::governance::membership_invite::MembershipPayload::join_realm(
                fixture.realm.clone(),
                ActorId::account(human.pcr.history.account.clone()),
            )
        ),
    );
    let join_body = json!(SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(join)
    ));
    let (status, value) = boxed_step(|| {
        human.admin_post(
            "/_arkret/self/events",
            ServiceOperationId::SelfEventsCommandSubmitV1.as_str(),
            &join_body,
            None,
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual local Human joins the native requester's public Realm: {value}"
    );
    let joined: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(value).unwrap();
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = joined else {
        panic!("local Human membership was not accepted")
    };
    // A native committer can add an existing Human's first leaf. The Human
    // joins before MLS Genesis and explicitly authorizes that device allocation.
    boxed_step(|| genesis(fixture, package, candidate, device, authority, child)).await;
    // Upload uses this Human's own true session/Device, not the native key.
    // Only the independent founding Device can revoke its child. Publish
    // and claim against the child using its own session and accepted chain.
    (human.holder_key, human.token) = Fixture::issue_session(
        &human.state,
        &human.pcr,
        &target_id,
        &target_event,
        &human.introspection_slot,
        [182; 32],
    );
    let endpoint = human_persistence
        .endpoint_auth_bundle(
            &human.pcr.history.account,
            &target_event,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap();
    let reference = boxed_step(|| {
        boundary_publish_endpoint(
            &human,
            target_id.clone(),
            target.signing_seed,
            endpoint,
            &target.verification_method,
        )
    })
    .await;
    let mut command = claim_request_with_lifetime(
        authority,
        &human,
        reference.as_str(),
        jiff::SignedDuration::from_mins(4),
    );
    command.target_device_ids = vec![target_id.clone()];
    use arkret_wire::{EndpointId, MlsJoinSigner, MlsLeafAllocation};
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&command.intended_scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let method = target.verification_method.clone();
    let committer_method =
        DidUrl::new(format!("{}#{}", authority.native_did, authority.device_id)).unwrap();
    let mut grant = MlsLeafAllocation {
        nonce: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            rand::random::<[u8; 32]>(),
        ))
        .unwrap(),
        genesis_event_ref: current.genesis_event_ref,
        target_membership_commit_id: commit.commit_id.clone(),
        effective_scope: command.intended_scope.clone(),
        target: MlsJoinSigner {
            actor_id: ActorId::account(human.pcr.history.account.clone()),
            endpoint: EndpointId::Device {
                device_id: target_id.clone(),
            },
            authorization_event_ref: target_event.clone(),
            verification_method: method.clone(),
        },
        committer: arkret_wire::MlsLeafCommitter::Current(
            arkret_wire::MlsScopeMember::AnyCurrentScopeMember,
        ),
        issued_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        expires_at: command.expires_at,
        replaced_leaf: None,
        maintenance_authority_event_ref: None,
        signature: None,
    };
    grant.signature = Some(
        arkret_signatures::keypackages::sign_keypackage_signing_input(
            &target.signing_seed,
            method.as_str(),
            &grant.signing_bytes().unwrap(),
        )
        .unwrap(),
    );
    command.target_membership_commit_id = Some(commit.commit_id);
    command.leaf_allocation = Some(Box::new(grant));
    sign_native_claim(&mut command, &committer_method);
    let mut monitor = fixture.pool.get().await.unwrap();
    let before_body = diesel::sql_query(IDLE_TRANSACTIONS)
        .load::<ReaderPid>(&mut monitor)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.pid)
        .collect::<std::collections::BTreeSet<_>>();
    let mut response = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(command)),
        )
    })
    .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let readers = diesel::sql_query(IDLE_TRANSACTIONS)
        .load::<ReaderPid>(&mut monitor)
        .await
        .unwrap();
    let readers: Vec<i32> = readers
        .into_iter()
        .map(|row| row.pid)
        .filter(|pid| !before_body.contains(pid))
        .collect();
    assert!(
        !readers.is_empty(),
        "real prepared response must retain its DB cut"
    );
    let counterpart_pcr = human.pcr.history.events[0]
        .require_realm_id()
        .expect("Realm event")
        .clone();
    assert_eq!(
        counterpart_pcr,
        human.pcr.unit.transactions[0]
            .event
            .require_realm_id()
            .expect("Realm fixture")
    );
    let (writer_phase, writer_phase_rx) = tokio::sync::watch::channel("not_started");
    let revoke = boxed_step(|| boundary_terminal_human_revoke(&human, &target, &writer_phase));
    tokio::pin!(revoke);
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut revoke_finished = false;
    let blocked = loop {
        let early = tokio::select! {
            _=&mut revoke=>true,
            _=tokio::time::sleep(std::time::Duration::from_millis(20))=>false,
        };
        if early {
            revoke_finished = true;
            break Err("actual Human revocation completed before body handoff");
        }
        let phase = *writer_phase_rx.borrow();
        // Confirm the writer is blocked on the exact PCR row held for the response.
        let writers = diesel::sql_query("SELECT a.pid,pg_blocking_pids(a.pid) AS blocked_by,t.realm_id,t.ctid::text AS row_ctid,l.mode AS tuple_lock_mode,a.query FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid CROSS JOIN realm_authorities t WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid() AND a.wait_event_type='Lock' AND t.realm_id=$2 AND l.locktype='tuple' AND l.relation='realm_authorities'::regclass AND l.page=split_part(trim(both '()' from t.ctid::text),',',1)::integer AND l.tuple=split_part(trim(both '()' from t.ctid::text),',',2)::integer AND pg_blocking_pids(a.pid) && $1::integer[] AND $3='revoke_commit' AND a.query ILIKE '%SELECT realm_id FROM realm_authorities%' AND a.query ILIKE '%FOR UPDATE%'")
            .bind::<diesel::sql_types::Array<diesel::sql_types::Integer>, _>(&readers)
            .bind::<diesel::sql_types::Text, _>(counterpart_pcr.as_str())
            .bind::<diesel::sql_types::Text, _>(phase)
            .load::<PcrWriter>(&mut monitor).await.unwrap();
        if writers.len() > 1 {
            break Err("multiple writers matched the exact counterpart PCR/body cut");
        }
        if let Some(writer) = writers.into_iter().next() {
            assert_eq!(writer.realm_id, counterpart_pcr.as_str());
            assert!(writer.blocked_by.iter().any(|pid| readers.contains(pid)));
            break Ok(json!({"writer_pid":writer.pid,"phase":phase,
                "body_pids":readers,"blocked_by":writer.blocked_by,
                "counterpart_pcr":writer.realm_id,"row_ctid":writer.row_ctid,
                "tuple_lock_mode":writer.tuple_lock_mode,"query":writer.query}));
        }
        if tokio::time::Instant::now() >= until {
            break Err("actual counterpart PCR writer never reached the held response cut");
        }
    };
    let graph = diesel::sql_query("SELECT jsonb_build_object('activity',coalesce((SELECT jsonb_agg(jsonb_build_object('pid',a.pid,'state',a.state,'wait_event_type',a.wait_event_type,'wait_event',a.wait_event,'query',a.query,'blocked_by',pg_blocking_pids(a.pid)) ORDER BY a.pid) FROM pg_stat_activity a WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid()),'[]'::jsonb),'locks',coalesce((SELECT jsonb_agg(jsonb_build_object('pid',l.pid,'locktype',l.locktype,'mode',l.mode,'granted',l.granted,'relation',l.relation::regclass::text,'page',l.page,'tuple',l.tuple,'transactionid',l.transactionid::text) ORDER BY l.pid,l.locktype,l.mode) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid()),'[]'::jsonb)) AS payload")
        .get_result::<LockGraph>(&mut monitor).await.unwrap();
    let phase = *writer_phase_rx.borrow();
    eprintln!(
        "W07 PCR body-handoff evidence: {}",
        json!({"phase":phase,
        "counterpart_pcr":counterpart_pcr,"body_pids":readers,
        "matched_writer":blocked.as_ref().ok(),"error":blocked.as_ref().err(),
        "graph":graph.payload})
    );
    drop(monitor);
    let received = response.take_json::<KeyPackagesClaimResponseBody>().await;
    drop(response);
    // Always release the held response before finishing this real writer.
    if !revoke_finished {
        tokio::time::timeout(std::time::Duration::from_secs(15), &mut revoke)
            .await
            .expect("Human revocation remains blocked after body release");
    }
    blocked.unwrap();
    let received = received.unwrap();
    assert_eq!(
        human
            .state
            .test_persistence()
            .device_revocations()
            .pcr_device_admission(
                &human.pcr.history.account,
                &target_id,
                arkret_canonical::Timestamp::now()
            )
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Revoked,
        "The PCR reader must observe the accepted revoke after handoff"
    );
    assert_eq!(received.claims.len(), 1);
    assert_eq!(
        received.claims[0].actor_id,
        ActorId::account(human.pcr.history.account.clone())
    );
    assert_eq!(received.claims[0].device_id.as_ref(), Some(&target_id));
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(command)),
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::BAD_REQUEST));
    let problem: Value = refused.take_json().await.unwrap();
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/invalid_request"
    );
    assert_eq!(problem["reason_code"], "claim_failed");
    assert!(problem.get("claims").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

async fn boundary_terminal_human_revoke(
    fixture: &Fixture,
    target: &coland_test_support::pcr_genesis::AcceptedDevice,
    writer_phase: &tokio::sync::watch::Sender<&'static str>,
) {
    use coland_storage::DeviceRevokeWrite;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let account = fixture.pcr.history.account.clone();
    let device = arkret_wire::DeviceId::new(target.authorization.device_id.clone()).unwrap();
    let authorizer = fixture.pcr.history.founding_device_id.clone();
    let sign_as_founder = |mut event: Event| {
        event.producer_proof = None;
        coland_test_support::signed_event::sign_fixture_event(
            event,
            fixture.pcr.history.did.as_str(),
            authorizer.as_str(),
            fixture.pcr.history.founding_device_signing_seed,
        )
    };
    let stream = fixture.pcr.unit.transactions[1].commit.stream_ref.clone();
    let _ = writer_phase.send_replace("revoke_prepare");
    let revoke = sign_as_founder(fixture.admin_event(EventKind::DeviceRevoke,ScopeRef::Realm {realm_id:stream.require_realm_id().expect("Realm fixture").clone()},json!({"device_id":device,"revoked_by":authorizer,"revoked_at":arkret_canonical::format_timestamp_canonical(at),"reason":"device_lost"})));
    let approval = coland_test_support::approve_device_revoke(&account, &authorizer, &revoke);
    let transaction = coland_services::authority_commit::AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::from_shared(
            fixture.state.test_persistence(),
        ),
        0,
    )
    .prepare_self_event_transaction(
        &revoke,
        &fixture.state.service_core_id(),
        fixture
            .state
            .service_verification_method("station-signing")
            .unwrap(),
        fixture.state.station_signing_key().as_ref(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )
    .await
    .unwrap();
    let _ = writer_phase.send_replace("revoke_commit");
    let commit = fixture
        .state
        .test_persistence()
        .security_transactions()
        .commit_device_revoke(DeviceRevokeWrite {
            approval,
            commit: transaction,
            queued_at: at,
        })
        .await
        .unwrap();
    assert_eq!(commit.event_ref, revoke.event_id);
    let _ = writer_phase.send_replace("completed");
}
