// The Station endorses the Device in RealmActorCreate. Fail the first local
// materialization of that endpoint, then fail the accepted KeyPackage upload CAS.
#[derive(Clone)]
struct NativeRuntimeRecoveryWrite {
    phase: usize,
    key: String,
    previous: Option<String>,
    proposed: String,
}

#[derive(Default)]
struct NativeRuntimeRecoveryFault {
    armed: std::sync::atomic::AtomicUsize,
    hits: std::sync::Mutex<Vec<NativeRuntimeRecoveryWrite>>,
}

impl NativeRuntimeRecoveryFault {
    fn arm(&self, phase: usize) {
        assert!(phase > 0);
        assert_eq!(
            self.armed.swap(phase, std::sync::atomic::Ordering::SeqCst),
            0,
            "previous runtime outcome failure must have fired"
        );
    }

    fn before_compare_exchange(
        &self,
        expected: &[(String, Option<String>)],
        writes: &[(String, Option<String>)],
        inner: &arkret_bridge_runtime::FileAuthoringStore,
    ) -> arkret_bridge_runtime::Result<()> {
        use std::sync::atomic::Ordering;

        use arkret_bridge_runtime::AuthoringStore as _;
        let phase = self.armed.load(Ordering::SeqCst);
        if phase == 0 {
            return Ok(());
        }
        let Some((key, previous)) = expected.iter().find(|(key, value)| {
            key.starts_with("managed-device/v1/")
                && value.is_some() == (phase == 2)
                && writes
                    .iter()
                    .any(|(candidate, value)| candidate == key && value.is_some())
        }) else {
            return Ok(());
        };
        if self
            .armed
            .compare_exchange(phase, 0, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Ok(());
        }
        let proposed = writes
            .iter()
            .find(|(candidate, _)| candidate == key)
            .and_then(|(_, value)| value.as_ref())
            .expect("Device outcome must update its original encrypted custody");
        assert_eq!(inner.load(key)?.as_ref(), previous.as_ref());
        assert_ne!(previous.as_ref(), Some(proposed));
        self.hits.lock().unwrap().push(NativeRuntimeRecoveryWrite {
            phase,
            key: key.clone(),
            previous: previous.clone(),
            proposed: proposed.clone(),
        });
        Err(arkret_bridge_runtime::BridgeError::App(format!(
            "injected native runtime outcome phase={phase}"
        )))
    }

    fn unchanged_pending(
        &self,
        phase: usize,
        path: &std::path::Path,
    ) -> NativeRuntimeRecoveryWrite {
        use arkret_bridge_runtime::AuthoringStore as _;
        let hits = self.hits.lock().unwrap();
        let exact = hits
            .iter()
            .filter(|hit| hit.phase == phase)
            .collect::<Vec<_>>();
        assert_eq!(exact.len(), 1, "each actual outcome CAS must fail once");
        let hit = exact[0].clone();
        let store = arkret_bridge_runtime::FileAuthoringStore::new(path.to_owned()).unwrap();
        assert_eq!(store.load(&hit.key).unwrap(), hit.previous);
        assert_ne!(store.load(&hit.key).unwrap(), Some(hit.proposed.clone()));
        hit
    }
}

async fn runtime_recovery_creation(
    fixture: &Fixture,
    actor: &ActorId,
) -> coland_storage::CommittedEventRecord {
    let id = actor.as_realm_actor_id().unwrap().bot_id.event_id();
    let original = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event.event_id, id);
    assert_eq!(original.event.kind, EventKind::RealmActorCreate);
    assert_eq!(&BoundBot::from_event(&original.event).actor_id, actor);
    original
}

async fn run_native_runtime_recovery<F>(
    fixture: &Fixture,
    package: &AppletPackage,
    actor: &ActorId,
    scope: &ScopeRef,
    make_edge: &F,
    path: &std::path::Path,
    fault: &NativeRuntimeRecoveryFault,
) where
    F: Fn() -> Arc<arkret_bridge_runtime::ArkretEdge>,
{
    use arkret_bridge_runtime::AuthoringStore as _;
    use arkret_bridge_runtime::managed_device::ManagedDeviceRuntime;

    let original = boxed_step(|| runtime_recovery_creation(fixture, actor)).await;
    let bot = BoundBot::from_event(&original.event);
    assert_eq!(&bot.creation_scope, scope);
    assert_eq!(bot.applet_id, package.applet_id);
    assert_eq!(bot.service_id, package.service_id);
    assert_eq!(bot.active_endpoint_keys.len(), 1);
    let endpoint = &bot.active_endpoint_keys[0];
    let accepted = boxed_step(|| native_business_footprint(fixture)).await;
    let edge = make_edge();
    let runtime = ManagedDeviceRuntime::new(edge.clone()).unwrap();
    // Creation already committed the endpoint. No separate authorization
    // Event or pending Device command may be created during bootstrap.
    fault.arm(1);
    let error = boxed_step(|| runtime.device_for_actor(actor))
        .await
        .err()
        .expect("accepted Device outcome persistence must fail");
    assert!(
        error
            .to_string()
            .contains("injected native runtime outcome phase=1"),
        "{error}"
    );
    let pending_device = fault.unchanged_pending(1, path);
    assert!(pending_device.previous.is_none());
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        accepted
    );
    drop(runtime);
    drop(edge);

    // A fresh store must reconstruct local custody from the same endorsed key.
    let edge = make_edge();
    let runtime = ManagedDeviceRuntime::new(edge.clone()).unwrap();
    assert_eq!(
        arkret_bridge_runtime::FileAuthoringStore::new(path.to_owned())
            .unwrap()
            .load(&pending_device.key)
            .unwrap(),
        pending_device.previous
    );
    let device = boxed_step(|| runtime.device_for_actor(actor))
        .await
        .unwrap();
    assert_eq!(device.actor_id, *actor);
    assert_eq!(device.effective_scope(), scope);
    assert_eq!(device.device_id, endpoint.device_id);
    assert_eq!(device.authorization_event_id, original.event.event_id);
    assert_eq!(device.authorization_commit, original.commit);
    assert_eq!(
        boxed_step(|| runtime_recovery_creation(fixture, actor)).await,
        original
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        accepted
    );

    boxed_step(|| realm_actor_mls_fixture::business_parent(fixture, package, actor, scope)).await;
    boxed_step(|| runtime.ensure_realm_membership(&device))
        .await
        .unwrap();
    let packages_before = fixture
        .state
        .test_persistence()
        .mls_key_packages()
        .snapshot_all()
        .await
        .unwrap();
    assert!(
        packages_before
            .iter()
            .all(|row| &row.owner_actor_id != actor)
    );
    // This public production method fsyncs the private identity/bundles and
    // exact signed request before permitting the first publication attempt.
    let request = boxed_step(|| runtime.prepare_mls_key_packages(&device, 2))
        .await
        .unwrap()
        .unwrap();
    let request_bytes = arkret_canonical::canonical_json_bytes(&request).unwrap();
    assert_eq!(request.actor_id, *actor);
    assert_eq!(
        request.endpoint,
        arkret_wire::EndpointId::Device {
            device_id: device.device_id.clone(),
        }
    );
    assert_eq!(request.keypackages.len(), 2);
    assert!(
        runtime
            .mls_key_package_inventory(&device)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    let store = arkret_bridge_runtime::FileAuthoringStore::new(path.to_owned()).unwrap();
    let pending_package = store.load(&pending_device.key).unwrap().unwrap();
    drop(store);
    fault.arm(2);
    let error = boxed_step(|| runtime.maintain_mls_key_packages(&device, 2))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("injected native runtime outcome phase=2"),
        "{error}"
    );
    let failed_publication = fault.unchanged_pending(2, path);
    assert_eq!(failed_publication.key, pending_device.key);
    assert_eq!(failed_publication.previous.as_ref(), Some(&pending_package));
    assert!(
        runtime
            .mls_key_package_inventory(&device)
            .await
            .unwrap()
            .entries
            .is_empty(),
        "unknown remote outcome must not count as durable local published inventory"
    );
    let published = fixture
        .state
        .test_persistence()
        .mls_key_packages()
        .snapshot_all()
        .await
        .unwrap();
    assert_eq!(
        published.len(),
        packages_before.len() + request.keypackages.len()
    );
    for entry in &request.keypackages {
        let rows = published
            .iter()
            .filter(|row| row.id == entry.keypackage_id)
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 1);
        let row = rows[0];
        assert_eq!(&row.owner_actor_id, actor);
        assert_eq!(row.effective_scope.as_ref(), Some(scope));
        assert_eq!(row.device_id.as_deref(), Some(device.device_id.as_str()));
        assert_eq!(
            row.device_authorize_event_id.as_deref(),
            Some(device.authorization_event_id.as_str())
        );
        assert_eq!(row.keypackage_ref, entry.keypackage_ref);
        assert_eq!(
            row.key_package_bytes,
            arkret_canonical::base64url_decode(entry.keypackage.as_str()).unwrap()
        );
        assert!(row.claimed_at.is_none());
        assert!(row.consumed_at.is_none());
    }
    let accepted_packages = boxed_step(|| native_business_footprint(fixture)).await;
    drop(device);
    drop(runtime);
    drop(edge);

    let edge = make_edge();
    let runtime = ManagedDeviceRuntime::new(edge.clone()).unwrap();
    assert_eq!(
        arkret_bridge_runtime::FileAuthoringStore::new(path.to_owned())
            .unwrap()
            .load(&failed_publication.key)
            .unwrap(),
        Some(pending_package)
    );
    let device = boxed_step(|| runtime.device_for_actor(actor))
        .await
        .unwrap();
    assert_eq!(device.authorization_event_id, original.event.event_id);
    assert_eq!(device.authorization_commit, original.commit);
    let replay = boxed_step(|| runtime.prepare_mls_key_packages(&device, 2))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&replay).unwrap(),
        request_bytes,
        "cold publication must recover the original complete signed request"
    );
    boxed_step(|| runtime.maintain_mls_key_packages(&device, 2))
        .await
        .unwrap();
    let inventory = runtime.mls_key_package_inventory(&device).await.unwrap();
    assert_eq!(inventory.entries.len(), request.keypackages.len());
    assert_eq!(
        inventory.usable_single_use_count(arkret_canonical::Timestamp::now()),
        request.keypackages.len()
    );
    for entry in &request.keypackages {
        let retained = inventory.entries.get(&entry.keypackage_id).unwrap();
        assert_eq!(retained.keypackage_ref.as_str(), entry.keypackage_ref);
        assert!(
            retained.has_private_state,
            "the original private bundle must survive the cold reopen"
        );
    }
    assert!(
        boxed_step(|| runtime.prepare_mls_key_packages(&device, 2))
            .await
            .unwrap()
            .is_none()
    );
    let mut final_packages = fixture
        .state
        .test_persistence()
        .mls_key_packages()
        .snapshot_all()
        .await
        .unwrap();
    let mut published = published;
    final_packages.sort_by(|a, b| a.id.cmp(&b.id));
    published.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(
        final_packages, published,
        "retry must preserve exact accepted public package rows"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        accepted_packages
    );
    assert_eq!(
        boxed_step(|| runtime_recovery_creation(fixture, actor)).await,
        original
    );
    assert_eq!(fault.hits.lock().unwrap().len(), 2);
    eprintln!(
        "native runtime recovery: creation-endorsed Device and KeyPackage publication retained their original Commit and private bundles across two cold reopens"
    );
}
