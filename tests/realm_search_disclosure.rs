//! End-to-end PostgreSQL storage and Garth client disclosure verification for
//! authorized single-Realm search (`ak.self.realm.content.read.search.v1`,
//! `privacy-preserving-search.md` §4.1).

use std::collections::BTreeSet;

use arkret_models_collaboration::objects::queries::{SearchObjectKind, SearchRequestBody};
use arkret_wire::{
    ActorId, BlobRef, EventKind, MessageId, MlsGroupValue, NonEmptyString, ReasonCode, ScopeRef,
    SpaceId, StrandId,
};
use coland_storage::{
    EventCommitUnitOfWork, MembershipPort, MlsGroupCurrentRecord, MlsGroupCurrentStore,
};
use coland_storage_postgres::test_fixtures::ordinary_realm::{
    current_settings_update, human_profile, message_payload, next_human_request_for_actor,
    next_request, open_discussion, source_request, station,
};
use coland_storage_postgres::{
    PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgMlsGroupCurrentStore, TestDatabase,
};
use serde_json::json;

fn basic_query(query: &str) -> SearchRequestBody {
    SearchRequestBody {
        query: query.to_owned(),
        space_ids: None,
        strand_ids: None,
        object_kinds: None,
        stages: None,
        states: None,
        assigned_actor_ids: None,
        time_range: None,
        include_committed_events: Some(false),
        cursor: None,
        limit: Some(25),
    }
}

#[test]
fn realm_search_enforces_snippet_gates_since_join_filters_cursor_binding_and_revocation() {
    std::thread::Builder::new()
        .name("realm-search-disclosure".into())
        .stack_size(32 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(32 * 1024 * 1024)
                .build()
                .unwrap();
            rt.block_on(Box::pin(run_realm_search_disclosure()));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[inline(never)]
async fn run_realm_search_disclosure() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let search_store = PgAuthorityCommitStore { pool: pool.clone() };
    let st = station();

    let discussion = Box::pin(open_discussion(&pool, "search-disclosure-main")).await;
    let other_discussion = Box::pin(open_discussion(&pool, "search-disclosure-other")).await;
    let realm = discussion.realm_id();
    let other_realm = other_discussion.realm_id();
    let at = discussion.committed_at();
    let founder_did = discussion.unit.transactions[0]
        .event
        .actor_id
        .signing_principal_id()
        .unwrap()
        .clone();
    let founder_actor = discussion.unit.transactions[0].event.actor_id.clone();

    let bob_account = Box::pin(human_profile::admit(&pool, &st, "search-bob")).await;
    let bob_actor = ActorId::account(bob_account.clone());

    // 1. Pre-join message before Bob ever joins the `since_join` Realm.
    let pre_join_msg = Box::pin(source_request(
        &pool,
        discussion.message_after(
            &discussion.head.authority_commit,
            "alpha prejoin secret",
            at,
        ),
    ))
    .await;
    uow.commit_event(pre_join_msg.clone()).await.unwrap();
    let pre_join_msg_id =
        MessageId::from_event_id(&pre_join_msg.authority_commit.event.event_id).to_string();

    // 2. Enable authorized_plaintext search in non-MLS Realm WITHOUT search_snippet (carrying
    //    `plaintext` and `reversible_summary`, plus empty `plaintext_visible_services`).
    let mut settings_payload = current_settings_update(
        &pool,
        &pre_join_msg.authority_commit,
        "search_policy",
        json!({
            "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
            "allowed_service_ids": [],
            "data_classes": ["plaintext", "reversible_summary"],
            "revocation_behavior": "fail_closed"
        }),
    )
    .await;
    settings_payload["settings"]["plaintext_visible_services"] = json!([]);
    let enable_no_snippet = Box::pin(source_request(
        &pool,
        next_request(
            &pre_join_msg.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            settings_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(enable_no_snippet.clone()).await.unwrap();

    let founder_no_snippet_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap()
        .expect("founder is an active member");
    cotest::scenarios::native_operation_contracts::validate_operation_response(
        arkret_wire::ServiceOperationId::SelfRealmContentReadSearchV1,
        &founder_no_snippet_resp,
    )
    .expect("search result must satisfy the registered response schema");
    assert_eq!(founder_no_snippet_resp.matches.len(), 1);
    assert_eq!(
        founder_no_snippet_resp.matches[0].snippet, None,
        "plaintext and reversible_summary must never substitute for explicit search_snippet"
    );

    // 3. Upgrade search_policy to include `search_snippet` on the non-MLS Realm.
    let enable_with_snippet_payload = current_settings_update(
        &pool,
        &enable_no_snippet.authority_commit,
        "search_policy",
        json!({
            "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
            "allowed_service_ids": [],
            "data_classes": ["search_snippet"],
            "revocation_behavior": "fail_closed"
        }),
    )
    .await;
    let enable_with_snippet = Box::pin(source_request(
        &pool,
        next_request(
            &enable_no_snippet.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            enable_with_snippet_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(enable_with_snippet.clone()).await.unwrap();

    let founder_with_snippet_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(founder_with_snippet_resp.matches.len(), 1);
    assert!(
        founder_with_snippet_resp.matches[0]
            .snippet
            .as_deref()
            .is_some_and(|s| s.contains("alpha prejoin secret")),
        "non-MLS scope with search_snippet in search_policy must disclose snippet without E2EE plaintext_visible_services"
    );

    // Restore the fixture's message-admission plaintext service entry (which grants only
    // `message_content` and neither `full_text_index` nor `search_snippet`) so subsequent
    // plaintext `ak.message.create` events can be admitted in Steps 4–5 while still lacking
    // E2EE search authorization in Step 7.
    let restore_msg_admission_payload = current_settings_update(
        &pool,
        &enable_with_snippet.authority_commit,
        "plaintext_visible_services",
        discussion.unit.transactions[2].event.payload["settings"]["plaintext_visible_services"]
            .clone(),
    )
    .await;
    let restore_msg_admission = Box::pin(source_request(
        &pool,
        next_request(
            &enable_with_snippet.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            restore_msg_admission_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(restore_msg_admission.clone())
        .await
        .unwrap();

    // 4. Bob joins -> sees post-join message, never sees pre-join message; then Bob leaves ->
    //    misses intermediate message -> rejoins -> only sees post-rejoin message.
    let bob_join_1 = Box::pin(source_request(
        &pool,
        next_human_request_for_actor(
            &restore_msg_admission.authority_commit,
            EventKind::MemberState,
            bob_actor.clone(),
            json!({
                "realm_id": realm,
                "member_actor_id": bob_actor,
                "membership": "join"
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(bob_join_1.clone()).await.unwrap();

    let first_visit_msg = Box::pin(source_request(
        &pool,
        discussion.message_after(
            &bob_join_1.authority_commit,
            "alpha first visit visible",
            at,
        ),
    ))
    .await;
    uow.commit_event(first_visit_msg.clone()).await.unwrap();
    let first_visit_msg_id =
        MessageId::from_event_id(&first_visit_msg.authority_commit.event.event_id).to_string();

    let bob_first_search = search_store
        .authorized_plaintext_search(&realm, &bob_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap()
        .unwrap();
    let bob_first_refs: Vec<&str> = bob_first_search
        .matches
        .iter()
        .map(|m| m.object_ref.as_str())
        .collect();
    assert_eq!(bob_first_refs, vec![first_visit_msg_id.as_str()]);
    assert!(!bob_first_refs.contains(&pre_join_msg_id.as_str()));

    let bob_leave = Box::pin(source_request(
        &pool,
        next_human_request_for_actor(
            &first_visit_msg.authority_commit,
            EventKind::MemberState,
            bob_actor.clone(),
            json!({
                "realm_id": realm,
                "member_actor_id": bob_actor,
                "membership": "leave"
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(bob_leave.clone()).await.unwrap();

    // While Bob is departed, search returns None (404 non-disclosure).
    assert!(
        search_store
            .authorized_plaintext_search(&realm, &bob_actor, &st, &basic_query("alpha"), at)
            .await
            .unwrap()
            .is_none()
    );

    let while_left_msg = Box::pin(source_request(
        &pool,
        discussion.message_after(&bob_leave.authority_commit, "alpha while bob departed", at),
    ))
    .await;
    uow.commit_event(while_left_msg.clone()).await.unwrap();

    let bob_rejoin = Box::pin(source_request(
        &pool,
        next_human_request_for_actor(
            &while_left_msg.authority_commit,
            EventKind::MemberState,
            bob_actor.clone(),
            json!({
                "realm_id": realm,
                "member_actor_id": bob_actor,
                "membership": "join",
                "reason": "rejoin after departure"
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(bob_rejoin.clone()).await.unwrap();

    let post_rejoin_msg = Box::pin(source_request(
        &pool,
        discussion.message_after(&bob_rejoin.authority_commit, "alpha after bob rejoined", at),
    ))
    .await;
    uow.commit_event(post_rejoin_msg.clone()).await.unwrap();
    let post_rejoin_msg_id =
        MessageId::from_event_id(&post_rejoin_msg.authority_commit.event.event_id).to_string();

    let bob_rejoin_search = search_store
        .authorized_plaintext_search(&realm, &bob_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap()
        .unwrap();
    let bob_rejoin_refs: Vec<&str> = bob_rejoin_search
        .matches
        .iter()
        .map(|m| m.object_ref.as_str())
        .collect();
    assert_eq!(
        bob_rejoin_refs,
        vec![post_rejoin_msg_id.as_str()],
        "leave-and-rejoin under since_join must anchor floor to the active rejoin commit"
    );

    // 5. Space + Strand + assigned_actor_ids + space_ids structured filtering.
    let space_create = Box::pin(source_request(
        &pool,
        next_request(
            &post_rejoin_msg.authority_commit,
            EventKind::SpaceCreate,
            &founder_did,
            json!({
                "object": {
                    "schema": "ak.schema.space.v1",
                    "realm_id": realm,
                    "kind": "topic",
                    "title": "Omega Architecture Space",
                    "created_by": founder_actor,
                    "created_at": arkret_canonical::format_timestamp_canonical(at)
                }
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(space_create.clone()).await.unwrap();
    let space_id = SpaceId::from_event_id(&space_create.authority_commit.event.event_id);

    let strand_in_space = Box::pin(source_request(
        &pool,
        next_request(
            &space_create.authority_commit,
            EventKind::StrandCreate,
            &founder_did,
            json!({
                "object": {
                    "schema": "ak.schema.strand.v1",
                    "realm_id": realm,
                    "tracks": {"discussion": {"primary": true, "profile": "discussion"}},
                    "topic": {"space_id": space_id, "rank": "a0"},
                    "metadata": {"title": "Omega Assigned Task"},
                    "state": "active",
                    "created_by": founder_actor,
                    "created_at": arkret_canonical::format_timestamp_canonical(at)
                }
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(strand_in_space.clone()).await.unwrap();
    let scoped_strand_id =
        StrandId::from_event_id(&strand_in_space.authority_commit.event.event_id);

    let msg_in_space = Box::pin(source_request(
        &pool,
        next_request(
            &strand_in_space.authority_commit,
            EventKind::MessageCreate,
            &founder_did,
            message_payload(&scoped_strand_id, "omega scoped discussion note"),
            at,
        ),
    ))
    .await;
    uow.commit_event(msg_in_space.clone()).await.unwrap();
    let scoped_msg_id =
        MessageId::from_event_id(&msg_in_space.authority_commit.event.event_id).to_string();

    // Admit a real `ak.relation.create` (`assigned_to`) event for `scoped_strand_id -> bob_actor`
    // and verify `assigned_actor_ids` and `space_ids` filters.
    let assign_rel = Box::pin(source_request(
        &pool,
        next_request(
            &msg_in_space.authority_commit,
            EventKind::RelationCreate,
            &founder_did,
            json!({
                "primary_conflict_domain": {
                    "domain_kind": "tuple",
                    "relation_kind": "assigned_to",
                    "from_ref": scoped_strand_id,
                    "to_ref": bob_actor
                },
                "expected_commit_id": null,
                "relation": {
                    "relation_kind": "assigned_to",
                    "from_ref": scoped_strand_id,
                    "to_ref": bob_actor
                }
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(assign_rel.clone()).await.unwrap();

    let mut space_msg_req = basic_query("omega");
    space_msg_req.space_ids = Some(vec![space_id.clone()]);
    space_msg_req.object_kinds = Some(vec![SearchObjectKind::Message]);
    let space_msg_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &space_msg_req, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(space_msg_resp.matches.len(), 1);
    assert_eq!(space_msg_resp.matches[0].object_ref, scoped_msg_id);

    let mut assigned_req = basic_query("omega");
    assigned_req.assigned_actor_ids = Some(vec![bob_actor.clone()]);
    let assigned_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &assigned_req, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(assigned_resp.matches.len(), 1);
    assert_eq!(
        assigned_resp.matches[0].object_ref,
        scoped_strand_id.as_str()
    );

    let mut wrong_assignee_req = basic_query("omega");
    wrong_assignee_req.assigned_actor_ids = Some(vec![founder_actor.clone()]);
    let wrong_assignee_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &wrong_assignee_req, at)
        .await
        .unwrap()
        .unwrap();
    assert!(wrong_assignee_resp.matches.is_empty());

    // 6. Pagination cursor context binding (cross-Realm & tampered query) + mid-page redaction &
    //    policy revocation.
    let mut page1_req = basic_query("alpha");
    page1_req.limit = Some(2);
    let page1_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &page1_req, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(page1_resp.matches.len(), 2);
    assert!(page1_resp.has_more);
    let next_cursor = page1_resp.next_cursor.clone().expect("cursor emitted");

    let mut cross_realm_req = page1_req.clone();
    cross_realm_req.cursor = Some(next_cursor.clone());
    let cross_realm_err = search_store
        .authorized_plaintext_search(&other_realm, &founder_actor, &st, &cross_realm_req, at)
        .await
        .unwrap_err();
    assert!(
        cross_realm_err
            .to_string()
            .contains(ReasonCode::CURSOR_INTEGRITY_INVALID),
        "reusing cursor on another Realm must fail with cursor_integrity_invalid: {cross_realm_err}"
    );

    let mut tampered_query_req = page1_req.clone();
    tampered_query_req.query = "omega".into();
    tampered_query_req.cursor = Some(next_cursor.clone());
    let tampered_err = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &tampered_query_req, at)
        .await
        .unwrap_err();
    assert!(
        tampered_err
            .to_string()
            .contains(ReasonCode::CURSOR_INTEGRITY_INVALID),
        "tampering query with an existing cursor must fail with cursor_integrity_invalid"
    );

    // Mid-pagination: commit a real `ak.message.redact` over `pre_join_msg_id`
    // and revoke `search_snippet` from `search_policy` before fetching page 2 with `next_cursor`!
    let redact_msg = Box::pin(source_request(
        &pool,
        next_request(
            &assign_rel.authority_commit,
            EventKind::MessageRedact,
            &founder_did,
            json!({
                "message_id": pre_join_msg_id,
                "reason": "sensitive pre-join note"
            }),
            at,
        ),
    ))
    .await;
    uow.commit_event(redact_msg.clone()).await.unwrap();

    let revoke_snippet_payload = current_settings_update(
        &pool,
        &redact_msg.authority_commit,
        "search_policy",
        json!({
            "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
            "allowed_service_ids": [st],
            "data_classes": ["plaintext"],
            "revocation_behavior": "fail_closed"
        }),
    )
    .await;
    let revoke_snippet = Box::pin(source_request(
        &pool,
        next_request(
            &redact_msg.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            revoke_snippet_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(revoke_snippet.clone()).await.unwrap();

    let mut page2_req = page1_req.clone();
    page2_req.cursor = Some(next_cursor);
    let page2_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &page2_req, at)
        .await
        .unwrap()
        .unwrap();
    assert!(
        page2_resp
            .matches
            .iter()
            .all(|m| m.object_ref != pre_join_msg_id && m.snippet.is_none()),
        "mid-pagination redaction and search_snippet revocation must immediately take effect on page 2"
    );

    // Client-side Garth disclosure sanitizer also strips revoked snippets and locally redacted
    // targets.
    let mut cached_client_page = founder_with_snippet_resp;
    let mut client_redacted = BTreeSet::new();
    client_redacted.insert(pre_join_msg_id.clone());
    garth::authorized_search::sanitize_search_response_for_disclosure(
        &mut cached_client_page,
        false,
        &client_redacted,
    );
    assert!(cached_client_page.matches.is_empty());

    // 7. Activate MLS on the Realm via `PgMlsGroupCurrentStore::seed_test_current` and prove
    //    single-entry vs split-entry `plaintext_visible_services` gates.
    PgMlsGroupCurrentStore { pool: pool.clone() }
        .seed_test_current(&MlsGroupCurrentRecord {
            value: MlsGroupValue {
                effective_scope: ScopeRef::realm(realm.clone()),
                genesis_event_ref: revoke_snippet.authority_commit.event.event_id.clone(),
                cipher_suite: NonEmptyString::new("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
                    .unwrap(),
                current_mls_commit_event_ref: revoke_snippet
                    .authority_commit
                    .event
                    .event_id
                    .clone(),
                epoch: 1,
                current_key_access_revision: 0,
                covered_key_access_revision: 0,
                public_tree_ref: BlobRef::from_sha256([0x44; 32]),
            },
            public_state: vec![1, 2, 3],
            current_commit_id: revoke_snippet.authority_commit.commit.commit_id.clone(),
            current_stream_position: revoke_snippet.authority_commit.commit.stream_position,
        })
        .await
        .unwrap();

    // Without a qualifying `plaintext_visible_services` entry covering `full_text_index`,
    // active-MLS server search fails closed with `encrypted_scope_server_search_forbidden`.
    let mls_denied_err = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap_err();
    assert!(
        mls_denied_err
            .to_string()
            .contains(ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN)
    );

    // Split entries across two `station` grants must also fail closed when querying all kinds,
    // and must omit `snippet` when querying `message` only (since `search_snippet` is on the second
    // entry).
    let mut split_mls_payload = current_settings_update(
        &pool,
        &revoke_snippet.authority_commit,
        "search_policy",
        json!({
            "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
            "allowed_service_ids": [st],
            "data_classes": ["search_snippet"],
            "revocation_behavior": "fail_closed"
        }),
    )
    .await;
    split_mls_payload["settings"]["plaintext_visible_services"] = json!([
        {
            "service_id": st,
            "service_kind": "station",
            "purposes": ["full_text_index", "search_snippet"],
            "data_classes": ["full_text_index", "message_content"],
            "visibility": "private_plaintext"
        },
        {
            "service_id": st,
            "service_kind": "station",
            "purposes": ["full_text_index"],
            "data_classes": ["strand_content", "search_snippet"],
            "visibility": "private_plaintext"
        }
    ]);
    let split_mls = Box::pin(source_request(
        &pool,
        next_request(
            &revoke_snippet.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            split_mls_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(split_mls.clone()).await.unwrap();

    assert!(
        search_store
            .authorized_plaintext_search(&realm, &founder_actor, &st, &basic_query("alpha"), at)
            .await
            .unwrap_err()
            .to_string()
            .contains(ReasonCode::ENCRYPTED_SCOPE_SERVER_SEARCH_FORBIDDEN)
    );

    let mut msg_only_req = basic_query("alpha");
    msg_only_req.object_kinds = Some(vec![SearchObjectKind::Message]);
    let msg_only_mls_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &msg_only_req, at)
        .await
        .unwrap()
        .unwrap();
    assert!(!msg_only_mls_resp.matches.is_empty());
    assert!(
        msg_only_mls_resp
            .matches
            .iter()
            .all(|m| m.snippet.is_none()),
        "active-MLS search must never splice search_snippet from a second non-qualifying service entry"
    );

    // Single unexpired `station` entry covering `full_text_index`, `message_content`,
    // `strand_content`, and `search_snippet` succeeds and returns snippets!
    let mut full_mls_payload = current_settings_update(
        &pool,
        &split_mls.authority_commit,
        "plaintext_visible_services",
        json!([
            {
                "service_id": st,
                "service_kind": "station",
                "purposes": ["full_text_index"],
                "data_classes": ["full_text_index", "message_content", "strand_content", "search_snippet"],
                "visibility": "private_plaintext"
            }
        ]),
    )
    .await;
    let _ = &mut full_mls_payload;
    let full_mls = Box::pin(source_request(
        &pool,
        next_request(
            &split_mls.authority_commit,
            EventKind::RealmSettingsUpdate,
            &founder_did,
            full_mls_payload,
            at,
        ),
    ))
    .await;
    uow.commit_event(full_mls).await.unwrap();

    let full_mls_resp = search_store
        .authorized_plaintext_search(&realm, &founder_actor, &st, &basic_query("alpha"), at)
        .await
        .unwrap()
        .unwrap();
    assert!(!full_mls_resp.matches.is_empty());
    assert!(
        full_mls_resp
            .matches
            .iter()
            .all(|m| m.snippet.as_deref().is_some_and(|s| s.contains("alpha"))),
        "active-MLS search with single entry covering base classes and search_snippet must disclose snippets"
    );
}
