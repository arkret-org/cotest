//! Applet and Realm actor admission through the shared production-HTTP fixtures.
//! Bot/Ghost creation has one realm_control original, no Account/PCR aggregate.

use super::{applet_authoring, ordinary_realm};

#[tokio::test]
async fn service_install_is_atomic_and_cannot_inject_bot_account_or_actor_inventory() {
    use coland_storage::contract_tests::{
        AppletFormalCommitContractStores, assert_applet_formal_commit_transaction_contract,
    };
    use coland_storage_postgres::{
        PgAppletStore, PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgEventStore,
    };
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let unit_of_work = PgEventCommitUnitOfWork::new(pool.clone());
    let authority = PgAuthorityCommitStore { pool: pool.clone() };
    let events = PgEventStore { pool: pool.clone() };
    let factory = Box::pin(applet_authoring::AppletAuthoringFactory::new(pool.clone())).await;
    let applets = PgAppletStore { pool };
    Box::pin(assert_applet_formal_commit_transaction_contract(
        AppletFormalCommitContractStores {
            unit_of_work: &unit_of_work,
            authority: &authority,
            events: &events,
            applets: &applets,
            factory: &factory,
        },
        &format!("server-formal-applet-{}", uuid::Uuid::now_v7()),
    ))
    .await;
}

#[tokio::test]
async fn ghost_creation_quota_rolls_back_with_the_unit_and_counts_exact_retry_once() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_creation(database.pool())).await;
}

#[tokio::test]
async fn applet_signal_managed_device_original_replay_and_forgery() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::applet_signal(database.pool())).await;
}

#[tokio::test]
async fn realm_device_mls_remote_account_claim_welcome_and_consume_keep_originals() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_mls(database.pool())).await;
}

#[tokio::test]
async fn realm_runtime_cold_recovery_and_native_messages_use_real_https() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_runtime(database.pool())).await;
}

#[tokio::test]
async fn realm_runtime_restricted_device_cannot_borrow_sibling_read_rights() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_restricted_reader_runtime(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn configuration_review_and_lost_creation_response_recover_the_exact_original() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_applet_configuration(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn widget_native_inventory_preserves_consent_scope_and_all_three_revoke_modes() {
    Box::pin(applet_authoring::widget_inventory_native_install_and_revoke()).await;
}

#[tokio::test]
async fn realm_device_welcome_checkpoint_lost_consume_and_cold_ack_preserve_originals() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bridge_welcome_recovery_boundaries(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_install_admission_rechecks_each_e2ee_choice_and_policy() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_install_admission(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_service_epoch_b_revokes_a_and_recovers_exact_originals() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    ordinary_realm::case_future(|| {
        applet_authoring::realm_native_service_epoch_revoke(database.pool())
    })
    .await;
}

#[tokio::test]
async fn native_terminal_sources_preserve_safe_reaffirmation_and_reject_reinstall() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    ordinary_realm::case_future(|| {
        applet_authoring::realm_native_continuous_registration_sources(database.pool())
    })
    .await;
}

#[tokio::test]
async fn native_authority_admission_preserves_identity_sources_and_exact_retries() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_authority_admission(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_keypackage_admission_rejects_opaque_identity_and_preserves_exact_consumption() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_mls_admission(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_reviews_keep_candidate_grant_and_postimage_approvals_independent() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_review_admission(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_workers_share_claim_budget_and_observe_later_publication() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_worker_publication_budget(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_claim_handoff_holds_the_real_human_counterpart_pcr() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_human_pcr_handoff(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_claim_handoff_rechecks_original_e2ee_install_expiry() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_claim_e2ee_expiry(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_query_handoff_rechecks_original_e2ee_install_expiry() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_query_e2ee_expiry(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_encrypted_read_handoff_rechecks_original_e2ee_install_expiry() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_encrypted_read_e2ee_expiry(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_exact_current_below_history_floor_requires_its_live_read_source() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_exact_current_floor(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_authorization_and_keypackage_upload_recover_exact_originals_after_local_outcome_failure()
 {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_runtime_recovery(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_bridge_epoch_restart_recovers_unacknowledged_a_without_duplicate_effects() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    ordinary_realm::case_future(|| {
        applet_authoring::realm_native_bridge_epoch_ack_recovery(database.pool())
    })
    .await;
}

#[tokio::test]
async fn bot_native_device_delivery_and_management_destination_are_independent() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_bot_delivery_audit(database.pool())).await;
}

#[tokio::test]
async fn postgres_applet_parent_sources_keep_exact_installation_instances() {
    ordinary_realm::case_future(|| async {
        use coland_storage::contract_tests::AppletFormalCommitFactory as _;
        use coland_storage::AppletStore as _;
        use diesel::sql_types::Text;
        use diesel_async::RunQueryDsl as _;
        use coland_storage_postgres::PgAppletStore;
        let database=coland_storage_postgres::test_database::TestDatabase::lease().await;
        let pool=database.pool();

        let factory=Box::pin(applet_authoring::AppletAuthoringFactory::new(pool.clone())).await;
        let store=PgAppletStore{pool:pool.clone()};
        let applet=arkret_wire::AppletId::new(format!("ak:applet:{}",uuid::Uuid::now_v7())).unwrap();
        let first=ordinary_realm::case_future(||factory.prepare_install(&applet,"instance-target")).await;
        let accepted=ordinary_realm::case_future(||first.commit(&store)).await.unwrap();
        let first_body:arkret_models_applet::AppletInstallResponseBody=serde_json::from_value(accepted.response_body.clone()).unwrap();
        let replay=ordinary_realm::case_future(||first.commit(&store)).await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.response_body,accepted.response_body);
        assert_eq!(replay.committed_event_refs,accepted.committed_event_refs);

        let reaffirm=ordinary_realm::case_future(||factory.prepare_install(&applet,"instance-target")).await;
        let accepted=ordinary_realm::case_future(||reaffirm.commit(&store)).await.unwrap();
        assert!(!accepted.replayed);
        let reaffirm_body:arkret_models_applet::AppletInstallResponseBody=serde_json::from_value(accepted.response_body).unwrap();
        assert_eq!(reaffirm_body.install_handle,first_body.install_handle,"continuous safe registration reaffirmation retains the real installation instance");

        // A second real scope keeps the global identity active, so the next
        // branch isolates scope close/reinstall rather than global reactivation.
        let keeper=ordinary_realm::case_future(||factory.prepare_install(&applet,"instance-keeper:scope-right")).await;
        let accepted=ordinary_realm::case_future(||keeper.commit(&store)).await.unwrap();
        let keeper_body:arkret_models_applet::AppletInstallResponseBody=serde_json::from_value(accepted.response_body).unwrap();
        assert_ne!(keeper_body.install_handle,first_body.install_handle);
        let mixed_generic=ordinary_realm::case_future(||factory.registration_only_parent(
            &keeper,&first.effective_scope,
        )).await;
        let key=coland_storage::applet_effective_scope_key(&first.effective_scope).unwrap();
        let expected=store.get(applet.as_str(),first_body.service_id.as_str(),&key).await.unwrap().unwrap();
        let target:arkret_wire::DidCoreId=serde_json::from_value(expected["target_station_id"].clone()).unwrap();
        let at=arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let mut closed=expected.clone();
        closed["status"]=serde_json::json!("revoked");
        closed["revoked_at"]=serde_json::json!(arkret_canonical::format_timestamp_canonical(at));
        let fence=store.fence_installation(applet.as_str(),first_body.service_id.as_str(),&key,target.as_str(),&expected,closed,at).await.unwrap();
        assert!(fence.updated);
        assert!(!fence.globally_fenced,"the second accepted scope still owns the same global identity");

        let probe = arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody {
            effective_scope: first.effective_scope.clone(),
            grant_ids: vec![],
        };
        let document = factory.service_document(&applet).await;
        let inactive = ordinary_realm::case_future(||store.authority_material(
            &applet, &first_body.service_id, &document, &target, &probe,
        )).await.unwrap();
        inactive.validate_for_request(&applet, &probe).unwrap();
        assert!(inactive.registration.is_none());
        assert!(inactive.current_states.is_empty() && inactive.grant_events.is_empty());

        let reinstalled=ordinary_realm::case_future(||factory.prepare_install(&applet,"instance-target")).await;
        let accepted=ordinary_realm::case_future(||reinstalled.commit(&store)).await.unwrap();
        let reinstalled_body:arkret_models_applet::AppletInstallResponseBody=serde_json::from_value(accepted.response_body).unwrap();
        assert_eq!(reinstalled_body.registration_epoch,first_body.registration_epoch);
        assert_ne!(reinstalled_body.install_handle,first_body.install_handle,"same epoch cannot revive a closed installation instance");
        // Read the actual signed historical material after a same-epoch
        // replacement. A current installation at a new I cannot make the old
        // accepted parent active, and governance heads remain Realm-scoped.
        let old_request=arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody {
            effective_scope:first.effective_scope.clone(),
            grant_ids:first_body.capability_grant_refs.clone(),
        };
        let active = ordinary_realm::case_future(||store.authority_material(
            &applet, &first_body.service_id, &document, &target, &probe,
        )).await.unwrap();
        active.validate_for_request(&applet, &probe).unwrap();
        assert_eq!(active.registration.unwrap().event.event_id, reinstalled_body.registration_event_ref);
        assert!(active.current_states.is_empty() && active.grant_events.is_empty());
        let old_material=ordinary_realm::case_future(||store.authority_material(
            &applet,&first_body.service_id,&document,&target,&old_request,
        )).await.unwrap();
        old_material.validate_structural().unwrap();
        assert_eq!(old_material.registration.as_ref().expect("grant registration").event.event_id,first_body.registration_event_ref);
        assert!(matches!(old_material.current_binding,
            arkret_models_applet::applet_installation_authority::AppletInstallationCurrentBinding::Inactive));
        for current in &old_material.current_states {
            let arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody::Present {
                effective_stream_head,current_state:arkret_models_applet::exact_current_state::ExactCurrentState::CapabilityGrant(_row),..
            }=current else {panic!("old parent returns its exact Grant current");};
            assert_eq!(effective_stream_head.stream_ref,arkret_wire::StreamRef::Realm{realm_id:first.effective_scope.require_realm_id().unwrap().clone()});
        }
        let mut wrong_scope=old_request.clone();
        wrong_scope.effective_scope=keeper.effective_scope.clone();
        assert!(ordinary_realm::case_future(||store.authority_material(
            &applet,&first_body.service_id,&document,&target,&wrong_scope,
        )).await.is_err(),"an installation in another Realm cannot authorize this Service");

        // NULL generic and Some(I) parents of the same original registration
        // remain a valid historical material group. NULL supplies no finite I
        // and cannot erase the known closed instance's Inactive result.
        let keeper_key=coland_storage::applet_effective_scope_key(&keeper.effective_scope).unwrap();
        let keeper_record=store.get(applet.as_str(),keeper_body.service_id.as_str(),&keeper_key).await.unwrap().unwrap();
        let mut keeper_closed=keeper_record.clone();
        let at=arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        keeper_closed["status"]=serde_json::json!("revoked");
        keeper_closed["revoked_at"]=serde_json::json!(arkret_canonical::format_timestamp_canonical(at));
        assert!(store.fence_installation(applet.as_str(),keeper_body.service_id.as_str(),
            &keeper_key,target.as_str(),&keeper_record,keeper_closed,at).await.unwrap().updated);
        let mut mixed_ids=keeper_body.capability_grant_refs.clone();
        mixed_ids.push(mixed_generic.clone());
        let mixed_request=arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody {
            effective_scope:keeper.effective_scope.clone(),grant_ids:mixed_ids,
        };
        let mixed=ordinary_realm::case_future(||store.authority_material(
            &applet,&keeper_body.service_id,&document,&target,&mixed_request,
        )).await.unwrap();
        mixed.validate_structural().unwrap();
        assert!(matches!(mixed.current_binding,
            arkret_models_applet::applet_installation_authority::AppletInstallationCurrentBinding::Inactive));
        assert_eq!(mixed.registration.as_ref().expect("grant registration").event.event_id,keeper_body.registration_event_ref);
        let generic=ordinary_realm::case_future(||factory.registration_only_parent(&reinstalled,&keeper.effective_scope)).await;
        let mut expected_sources=std::collections::BTreeMap::new();
        for body in [&first_body,&reaffirm_body,&keeper_body,&reinstalled_body] {
            for grant in &body.capability_grant_refs {
                assert!(expected_sources.insert(grant.to_string(),(body.install_handle.clone(),body.registration_event_ref.to_string())).is_none());
            }
        }
        #[derive(diesel::QueryableByName)]
        struct Source {
            #[diesel(sql_type=Text)] grant_id:String,
            #[diesel(sql_type=diesel::sql_types::Nullable<Text>)] install_handle:Option<String>,
            #[diesel(sql_type=Text)] registration_event_ref:String,
            #[diesel(sql_type=Text)] status:String,
        }
        let mut conn=pool.get().await.unwrap();
        let sources=diesel::sql_query("SELECT s.grant_id,s.install_handle,s.registration_event_ref,g.status FROM applet_grant_registration_sources s JOIN capability_grant_current_states g ON g.realm_id=s.realm_id AND g.grant_id=s.grant_id WHERE s.applet_id=$1 ORDER BY s.grant_id")
            .bind::<Text,_>(applet.as_str()).load::<Source>(&mut *conn).await.unwrap();
        assert_eq!(sources.len(),expected_sources.len()+2);
        for source in sources {
            assert_eq!(source.status,"active","closing an installation did not silently revoke or rewrite the old accepted parent");
            if source.grant_id==mixed_generic.as_str() {
                assert!(source.install_handle.is_none());
                assert_eq!(source.registration_event_ref,keeper_body.registration_event_ref.as_str());
                continue;
            }
            if source.grant_id==generic.as_str() {
                assert!(source.install_handle.is_none(),"generic multi-resource registration provenance cannot masquerade as finite installation proof");
                assert_eq!(source.registration_event_ref,reinstalled_body.registration_event_ref.as_str());
                continue;
            }
            let expected=expected_sources.remove(&source.grant_id).expect("only actually accepted parent sources exist");
            assert_eq!((source.install_handle,source.registration_event_ref),(Some(expected.0),expected.1),"each source retains its original accepted instance and registration");
        }
        assert!(expected_sources.is_empty());
        // A broken instance projection is not proof of revocation. A probe
        // must fail closed instead of returning an authoritative Inactive.
        let changed = diesel::sql_query("UPDATE applet_registration_current_states SET instance_event_ref='missing' WHERE applet_id=$1 AND realm_id=$2")
            .bind::<Text,_>(applet.as_str())
            .bind::<Text,_>(first.effective_scope.require_realm_id().unwrap().as_str())
            .execute(&mut *conn).await.unwrap();
        assert_eq!(changed, 1);
        drop(conn);
        assert!(ordinary_realm::case_future(||store.authority_material(
            &applet, &first_body.service_id, &document, &target, &probe,
        )).await.is_err());
    }).await;
}

#[tokio::test]
async fn native_material_handoff_rechecks_signed_installation_expiry() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_material_expiry(
        database.pool(),
    ))
    .await;
}

#[tokio::test]
async fn native_snapshot_handoff_rechecks_signed_installation_expiry() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    Box::pin(applet_authoring::realm_native_snapshot_expiry(
        database.pool(),
    ))
    .await;
}
