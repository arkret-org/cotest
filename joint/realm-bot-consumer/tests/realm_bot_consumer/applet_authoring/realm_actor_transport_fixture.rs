// Included inside the real Realm actor fixture so these checks share its
// original Service creation, endorsed endpoint and authenticated HTTP path.

pub(super) async fn native_business_footprint(fixture: &Fixture) -> Value {
    use diesel::sql_types::Jsonb;
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let mut connection = fixture.pool.get().await.unwrap();
    let mut result = serde_json::Map::new();
    for table in [
        "canonical_events",
        "stream_commits",
        "realm_actor_creations",
        "realm_ghost_current_states",
        "realm_actor_current_states",
        "realm_actor_private_signer_facts",
        "realm_actor_operation_outcomes",
        "applet_authoring_completions",
        "principal_resolutions",
        "accounts",
        "pcr_device_generation_current_states",
        "capability_quota_counters",
        "capability_quota_buckets",
        "capability_quota_consumptions",
        "peer_keypackage_claims",
        "keypackage_claim_welcome_bindings",
        "realm_keypackage_claim_sources",
        "keypackage_claim_sources",
        "member_state_current_states",
        "actor_profile_current_states",
        "applet_managed_identities",
    ] {
        let row = diesel::sql_query(format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb) AS value FROM {table} r"
        ))
        .get_result::<Row>(&mut connection)
        .await
        .unwrap();
        result.insert(table.to_owned(), row.value);
    }
    Value::Object(result)
}

async fn realm_device_transport_refusals(
    fixture: &Fixture,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    original_metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    original_request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    original: &coland_storage::CommittedEventRecord,
) {
    let authority = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            &original_metadata.device_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(authority.actor_id, candidate.actor_id);
    assert!(authority.actor_id.as_account_id().is_none());
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let method = DidUrl::new(format!("did:key:{fingerprint}#{fingerprint}")).unwrap();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    for fault in [
        "wrong_destination",
        "changed_body",
        "wrong_signature",
        "expired_signature",
        "mixed_credentials",
        "wrong_authorization",
        "unknown_device",
        "wrong_applet",
    ] {
        let mut metadata = original_metadata.clone();

        match fault {
            "wrong_authorization" => {
                metadata.authorization_event_id =
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0xb1; 32]);
            }
            "unknown_device" => {
                metadata.device_id =
                    arkret_wire::DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7()))
                        .unwrap();
            }
            "wrong_applet" => {
                metadata.applet_id =
                    AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap();
            }
            _ => {}
        }
        let (status, problem) = managed_device_post_with_fault(
            fixture,
            &metadata,
            &method,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
            &json!(original_request),
            &[79; 32],
            Some(fault),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{fault}: {problem}");
        let expected_problem = match fault {
            "wrong_destination" | "changed_body" | "wrong_signature" => {
                assert_eq!(problem["recovery_class"], "fail_terminal_no_retry", "{fault}: {problem}");
                "signature_invalid"
            }
            "expired_signature" => {
                assert_eq!(problem["recovery_class"], "refresh_auth_and_retry", "{fault}: {problem}");
                "auth_expired"
            }
            _ => "unauthenticated",
        };
        assert_eq!(
            problem["type"],
            format!("https://arkret.org/problems/{expected_problem}"),
            "{fault}: {problem}"
        );
        assert_eq!(
            boxed_step(|| native_business_footprint(fixture)).await,
            before,
            "{fault}: {problem}"
        );
    }
    // The transport signs the exact bytes. Only the complete producer Event
    // exceeds its budget; its enclosing operation still fits.
    let mut oversized = json!(original_request);
    oversized["event"]["payload"]["x_padding"] = json!("");
    let original_size = arkret_canonical::canonical_json_bytes(&oversized["event"])
        .unwrap()
        .len();
    oversized["event"]["payload"]["x_padding"] =
        json!("a".repeat(arkret_wire::MAX_EVENT_ENVELOPE_BYTES + 1 - original_size));
    let (status, problem) = managed_device_post(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &oversized,
        &[79; 32],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{problem}");
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/payload_too_large"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );

    let (status, problem) = managed_device_post_with_fault(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(original_request),
        &[79; 32],
        Some("replay_signature"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Device signature replay: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/signature_invalid"
    );
    assert_eq!(problem["recovery_class"], "fail_terminal_no_retry");
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );

    // A new valid HTTP proof recovers the original accepted join and Commit.
    let (status, replay) = managed_device_post(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(original_request),
        &[79; 32],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "real native exact replay: {replay}");
    let recovered = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.event, original.event);
    assert_eq!(recovered.commit, original.commit);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
    // The creation deadline bounds admission. An endorsed endpoint remains
    // current until its roster or parent authority changes.
    let later = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            &original_metadata.device_id,
            candidate.expires_at + jiff::SignedDuration::from_secs(1),
        )
        .await
        .unwrap()
        .expect("accepted endpoint remains current past creation deadline");
    assert_eq!(later.authorization_ref, authority.authorization_ref);
    assert_eq!(later.public_key, authority.public_key);
}

async fn realm_creation_writer_failure_rolls_back(
    fixture: &Fixture,
    package: &AppletPackage,
    original_request: &Value,
) {
    use diesel_async::SimpleAsyncConnection as _;
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    for table in ["realm_actor_current_states", "applet_authoring_completions"] {
        {
            let mut connection = fixture.pool.get().await.unwrap();
            connection.batch_execute(&format!(
            "CREATE FUNCTION test_realm_actor_creation_writer_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'actual Realm actor current writer failure'; END $$; CREATE TRIGGER test_realm_actor_creation_writer_failure BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION test_realm_actor_creation_writer_failure();"
        )).await.unwrap();
        }
        let (status, problem) = fixture
            .service_post(
                package,
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                original_request,
                "actual-realm-actor-writer-failure",
            )
            .await;
        {
            let mut connection = fixture.pool.get().await.unwrap();
            connection.batch_execute(&format!("DROP TRIGGER test_realm_actor_creation_writer_failure ON {table}; DROP FUNCTION test_realm_actor_creation_writer_failure();")).await.unwrap();
        }
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "writer failure: {problem}"
        );
        assert_eq!(
            problem["type"],
            "https://arkret.org/problems/internal_error"
        );
        assert_eq!(
            boxed_step(|| native_business_footprint(fixture)).await,
            before,
            "the actual writer must roll back queued original, Commit, creation, private current and quota together"
        );
    }
}

async fn realm_creation_quota_grant(
    fixture: &Fixture,
    source: &Event,
    limit: u64,
) -> arkret_wire::GrantId {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let mut payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
        serde_json::from_value(json!(source.payload)).unwrap();
    payload.grant.constraints.make_present().push(
        serde_json::from_value(json!({
            "constraint_kind":"quota","constraint_subkind":"rate","effect":"allow",
            "max_operation_count":limit,"period_ms":86400000,"constraint_scope":"per_realm"
        }))
        .unwrap(),
    );
    payload.grant.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let event = fixture.admin_event(
        EventKind::CapabilityGrant,
        source.scope_ref.clone(),
        json!(payload),
    );
    let grant = arkret_wire::GrantId::from_event_id(&event.event_id);
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    let (status, outcome) = fixture
        .admin_post(
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual creation quota grant: {outcome}"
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
    grant
}

async fn realm_creation_uniqueness_refuses_new_originals(
    fixture: &Fixture,
    package: &AppletPackage,
    registration: &EventId,
    original_grant: &Event,
    winner: &crate::applet_authoring::realm_native_fixture::BoundBot,
    original: &coland_storage::CommittedEventRecord,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let grant = arkret_wire::GrantId::from_event_id(&original_grant.event_id);
    assert!(
        original_grant.payload["grant"]["constraints"]
            .as_array()
            .is_none_or(|constraints| constraints.iter().all(|c| c["constraint_kind"] != "quota"))
    );
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let (mut candidate, signer) = realm_candidate(package, &fixture.realm, registration, &grant);
    let mut payload = candidate.payload.clone();
    payload.request_id = winner.request_id.clone();
    let candidate = bind_endpoint(payload, candidate.issued_at, &signer, 79);
    let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
        candidate.payload.clone(),
        arkret_canonical::DigestSuite::Sha256,
        candidate.issued_at,
        &signer,
    )
    .unwrap();
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    request.validate().unwrap();
    let (status, problem) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "occupied-request",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "request uniqueness: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/duplicate_conflict"
    );
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "a different signed request original leaves no identity/current/fact/Commit/quota/completion"
    );
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(original.event.clone()),
    );
    let (status, body) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "occupied-keys-winner-exact-retry",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "original retry after conflicts: {body}"
    );
    let replay = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.event, original.event);
    assert_eq!(replay.commit, original.commit);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
}

async fn realm_creation_quota_exhaustion(
    fixture: &Fixture,
    package: &AppletPackage,
    registration: &EventId,
    grant: &arkret_wire::GrantId,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let counters = before["capability_quota_counters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["grant_id"] == json!(grant))
        .collect::<Vec<_>>();
    assert_eq!(
        counters.len(),
        1,
        "the accepted original spends exactly one real quota counter"
    );
    assert_eq!(counters[0]["consumed"], 1);
    assert_eq!(
        before["capability_quota_consumptions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["grant_id"] == json!(grant))
            .count(),
        1,
        "the exact accepted retry cannot create another quota identity"
    );
    let (candidate, signer) = realm_candidate(package, &fixture.realm, registration, grant);
    retain_candidate_preview(fixture, package, &candidate).await;
    let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
        candidate.payload.clone(),
        arkret_canonical::DigestSuite::Sha256,
        candidate.issued_at,
        &signer,
    )
    .unwrap();
    let request =
        SelfAuthoritySubmitRequestBody::Event(arkret_wire::EventAdmissionSubmission::new(event));
    request.validate().unwrap();
    let (status, problem) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "realm-actor-creation-quota-exhausted",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "second real creation after exhausted quota: {problem}"
    );
    assert_eq!(problem["type"], "https://arkret.org/problems/rate_limited");
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "a second valid creation cannot retain identity/current/source/Commit or spend quota after refusal"
    );
}

fn bot_service_event(
    package: &AppletPackage,
    realm: &RealmId,
    kind: EventKind,
    payload: Value,
) -> Event {
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        kind.as_str(),
        ScopeRef::RealmControl {
            realm_id: realm.clone(),
        },
        ActorId::service(package.service_id.clone()),
        payload,
        at,
    )
    .unwrap();
    event.applet_id = Some(package.applet_id.clone());
    let signer = Ed25519PayloadSigner::new(
        applet_service_signing_key(&package.webhook_signature_policy.key_ref),
        applet_service_did(package),
        package.webhook_signature_policy.key_ref.clone(),
    );
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    authored.into_event()
}
async fn bot_service_submit(
    fixture: &Fixture,
    package: &AppletPackage,
    event: &Event,
) -> (StatusCode, Value) {
    let request = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1.as_str(),
            &json!(request),
            event.event_id.as_str(),
        )
        .await
}

async fn ghost_external_uniqueness(
    fixture: &Fixture,
    package: &AppletPackage,
    grant: &arkret_wire::GrantId,
) {
    use arkret_models_kernel::events_payloads::realm::{GhostExternalRef, RealmGhostCreatePayload};

    let signer = Ed25519PayloadSigner::new(
        applet_service_signing_key(&package.webhook_signature_policy.key_ref),
        applet_service_did(package),
        package.webhook_signature_policy.key_ref.clone(),
    );
    let external = GhostExternalRef {
        protocol: "fixture".into(),
        external_instance_id: "bridge-native".into(),
        external_user_id: format!("external-{}", uuid::Uuid::now_v7()),
    };
    let create = |name: &str| {
        realm_actor_mls_fixture::signed_event(
            package,
            ActorId::service(package.service_id.clone()),
            ScopeRef::RealmControl {
                realm_id: fixture.realm.clone(),
            },
            EventKind::RealmGhostCreate,
            json!(RealmGhostCreatePayload {
                applet_id: package.applet_id.clone(),
                authorization_ref: grant.clone(),
                external_ref: external.clone(),
                display_name: name.into(),
                avatar_blob_ref: None,
            }),
            Some(grant),
            &signer,
        )
    };
    let send = |event: Event, key: &'static str| async move {
        let (status, value) = fixture
            .service_post(
                package,
                "/_arkret/edge/applets/transactions",
                arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
                &json!(AppletEventTransactionRequestBody {
                    applet_id: package.applet_id.clone(),
                    source_id: package.service_id.clone(),
                    events: vec![event],
                    signals: vec![],
                }),
                key,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "Ghost transaction: {value}");
        serde_json::from_value::<AppletTransactionResponseBody>(value).unwrap()
    };

    let original = create("Accepted external user");
    let accepted = boxed_step(|| send(original.clone(), "ghost-winner")).await;
    assert_eq!(
        accepted.status(),
        AppletTransactionStatus::Accepted,
        "{accepted:?}"
    );
    let [winner] = accepted.committed_event_refs() else {
        panic!("one committed Ghost creation required");
    };
    assert_eq!(winner.event_id, original.event_id);
    assert_eq!(
        winner.stream_ref,
        StreamRef::RealmControl {
            realm_id: fixture.realm.clone()
        }
    );
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let competing = create("Another mapping of the same user");
    assert_ne!(competing.event_id, original.event_id);
    assert_eq!(
        competing.payload.get("external_ref"),
        original.payload.get("external_ref")
    );
    let refused = boxed_step(|| send(competing.clone(), "occupied-external")).await;
    assert_eq!(
        refused.status(),
        AppletTransactionStatus::Rejected,
        "{refused:?}"
    );
    let [failure] = refused.rejections() else {
        panic!("one rejected external tuple required");
    };
    assert_eq!(failure.event_id.as_ref(), Some(&competing.event_id));
    assert_eq!(json!(failure.reason_code), json!("duplicate_conflict"));
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&competing.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
    let replay = boxed_step(|| send(original.clone(), "ghost-winner-replay")).await;
    assert_eq!(replay, accepted);
    let stored = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.event, original);
    assert_eq!(stored.commit.commit_id, winner.commit_id);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
}
