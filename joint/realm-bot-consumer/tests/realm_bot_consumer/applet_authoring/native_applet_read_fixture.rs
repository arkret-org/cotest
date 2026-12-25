async fn query_managed_actor(
    fixture: &Fixture,
    service: &NativeService,
    actor: &ActorId,
) -> arkret_http_client::Result<arkret_models_applet::AppletActorView> {
    let base: url::Url = service.package.base_url.parse().unwrap();
    assert_eq!(
        base.host_str(),
        Some("127.0.0.1"),
        "the fixture must own the loopback endpoint"
    );
    let client = arkret_http_client::Client::builder(base)
        .allow_insecure_localhost()
        .tls_certs_only(native_roots())
        .timeout(std::time::Duration::from_secs(30))
        .retry(arkret_http_client::RetryConfig::disabled())
        .http_message_signer(arkret_http_client::HttpMessageSigner::new(
            fixture
                .state
                .service_verification_method("station-signing")
                .unwrap()
                .to_string(),
            fixture.state.station_signing_key().as_ref().clone(),
        ))
        .build()
        .unwrap();
    client
        .applet_actor(
            &fixture.state.service_core_id(),
            &service.package.service_id,
            actor,
        )
        .await
}

async fn native_applet_reads(
    fixture: &Fixture,
    native: &NativeService,
    candidate: &crate::applet_authoring::realm_native_fixture::BoundBot,
    edge: &arkret_bridge_runtime::ArkretEdge,
) {
    if !super::native_read_evidence::recording() {
        return;
    }
    let view = boxed_step(|| query_managed_actor(fixture, native, &candidate.actor_id))
        .await
        .unwrap();
    assert!(view.exists);
    assert_eq!(view.actor_id.as_ref(), Some(&candidate.actor_id));
    let originals = fixture
        .state
        .test_persistence()
        .authority_commits()
        .applet_realm_actor_creations(&fixture.realm, &candidate.applet_id, None)
        .await
        .unwrap();
    let original = originals
        .iter()
        .find(|original| {
            crate::applet_authoring::realm_native_fixture::BoundBot::from_event(&original.event)
                .actor_id
                == candidate.actor_id
        })
        .unwrap();
    let request = arkret_models_applet::AppletActorResolveRequestBody {
        actor_id: candidate.actor_id.clone(),
    };
    let originals = json!({"creation":{"event":original.event,"commit":original.commit},"applet_package":native.package});
    super::native_read_evidence::capture(
        arkret_wire::ServiceOperationId::EdgeAppletActorReadResolveV1,
        "POST",
        "/_arkret/edge/applets/actors/resolve",
        Some(json!(request)),
        json!(view),
        originals,
    );
    assert_eq!(
        candidate.actor_role,
        arkret_models_applet::applet::RealmActorCreatePayloadActorRole::Bot
    );
    let record = PgAppletStore {
        pool: fixture.pool.clone(),
    }
    .get(
        candidate.applet_id.as_str(),
        native.package.service_id.as_str(),
        &coland_storage::applet_effective_scope_key(&candidate.creation_scope).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let grant: Event = serde_json::from_value(
        record["capability_grant_events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["payload"]["grant"]["actions"] == json!(["ak.realm.ghost.create"]))
            .expect("exact Ghost creation grant")
            .clone(),
    )
    .unwrap();
    let authorization_ref = arkret_wire::GrantId::from_event_id(&grant.event_id);
    let identity = arkret_models_kernel::events_payloads::realm::GhostExternalRef {
        protocol: "fixture".into(),
        external_instance_id: "bridge-native".into(),
        external_user_id: " U-%+1 ".into(),
    };
    let external = arkret_models_applet::GhostExternalTuple::from(&identity);
    let payload = arkret_models_kernel::events_payloads::realm::RealmGhostCreatePayload {
        applet_id: candidate.applet_id.clone(),
        authorization_ref: authorization_ref.clone(),
        external_ref: identity,
        display_name: "External visitor".into(),
        avatar_blob_ref: None,
    };
    let intent = edge
        .service_intent::<arkret_wire::event_spec::RealmGhostCreate>(&fixture.realm, payload)
        .unwrap()
        .with_authorization_ref(authorization_ref.into());
    let authored = edge
        .author_and_sign(&fixture.realm, "fixture/bridge-native/visitor", intent)
        .await
        .unwrap();
    edge.submit_event(&authored).await.unwrap();
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(authored.event_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&accepted.event, authored.event());
    let actor = arkret_wire::GhostActorId::new(arkret_wire::RealmGhostId::from_creation(
        fixture.realm.clone(),
        authored.event_id(),
    ));
    // Creation receipts prove identity but do not attest the current status.
    assert_eq!(actor.realm_ghost_id().realm_id, fixture.realm);
    let original: arkret_models_kernel::events_payloads::realm::RealmGhostCreatePayload =
        serde_json::from_value(json!(accepted.event.payload)).unwrap();
    assert_eq!(
        arkret_models_applet::GhostExternalTuple::from(&original.external_ref),
        external
    );
    let query = arkret_models_applet::AppletGhostLookupQuery {
        applet_id: candidate.applet_id.clone(),
        realm_id: fixture.realm.clone(),
        protocol: external.protocol.clone(),
        external_instance_id: external.external_instance_id.clone(),
        external_id: external.external_id.clone(),
    };
    let resolved = boxed_step(|| edge.resolve_ghost(&query)).await.unwrap();
    assert_eq!(resolved.as_ref(), Some(&actor));
    // Retain the complete signed-request response at its verification cut.
    // The Bridge convenience method returns just the active identity.
    let station: url::Url = fixture.state.config().public_base_url.parse().unwrap();
    let method = &native.package.webhook_signature_policy.key_ref;
    let client = arkret_http_client::Client::builder(station)
        .allow_insecure_localhost()
        .tls_certs_only(native_roots())
        .timeout(std::time::Duration::from_secs(30))
        .retry(arkret_http_client::RetryConfig::disabled())
        .http_message_signer(arkret_http_client::HttpMessageSigner::new(
            method.to_string(),
            applet_service_signing_key(method),
        ))
        .build()
        .unwrap();
    let destination = fixture.state.service_core_id();
    let response = boxed_step(|| {
        client.applet_resolve_ghost(&native.package.service_id, &destination, &query)
    })
    .await
    .unwrap();
    assert_eq!(response.actor_id.as_ref(), Some(&actor));
    assert_eq!(response.external_ref.as_ref(), Some(&external));
    assert_eq!(
        response.status,
        Some(arkret_models_kernel::events_payloads::realm::RealmGhostStatus::Active)
    );
    let path = format!(
        "/_arkret/edge/applets/ghosts/resolve?{}",
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("applet_id", query.applet_id.as_str())
            .append_pair("realm_id", query.realm_id.as_str())
            .append_pair("protocol", &query.protocol)
            .append_pair("external_instance_id", &query.external_instance_id)
            .append_pair("external_id", &query.external_id)
            .finish()
    );
    super::native_read_evidence::capture(
        arkret_wire::ServiceOperationId::EdgeAppletGhostReadResolveV1,
        "GET",
        &path,
        None,
        json!(response),
        json!({"creation":{"event":accepted.event,"commit":accepted.commit},"applet_package":native.package}),
    );
    let old = format!(
        "{}/_arkret/edge/applet/third-party/users",
        native.package.base_url.trim_end_matches('/')
    );
    let response = native_http_client(std::time::Duration::from_secs(30))
        .get(old)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
}
