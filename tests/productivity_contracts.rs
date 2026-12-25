use std::collections::BTreeSet;
use std::path::PathBuf;

use arkret_models_collaboration::objects::productivity::{
    DraftKind, draft_account_data_key, saved_account_data_key, scheduled_send_account_data_key,
    search_index_manifest_account_data_key, snooze_account_data_key,
    validate_private_account_data_key,
};
use arkret_schema_conformance::event_payload_validator_catalog_from_spec_artifacts;
use arkret_wire::{MessageId, RealmId, ScheduledSendId};
use serde_json::{Value, json};

fn artifacts_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("cotest is under workspace root")
        .join("arkret/spec/v1/artifacts")
}

fn load_registry(file: &str) -> Value {
    let path = artifacts_root().join("registry").join(file);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|err| panic!("parse {}: {err}", path.display()))
}

#[test]
fn productivity_registry_entries_are_present_and_exact() {
    let event_registry = load_registry("event-kind-registry.json");
    let event_kinds: BTreeSet<_> = event_registry["event_kinds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["event_kind"].as_str())
        .collect();
    for expected in [
        arkret_wire::event_kind_str::RSVP_SET,
        arkret_wire::event_kind_str::PIN_ADD,
        arkret_wire::event_kind_str::PIN_REMOVE,
        arkret_wire::event_kind_str::PIN_REORDER,
        arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE,
    ] {
        assert!(
            event_kinds.contains(expected),
            "missing event kind {expected}"
        );
    }

    let capability_registry = load_registry("capability-action-registry.json");
    let actions: BTreeSet<_> = capability_registry["actions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["action"].as_str())
        .collect();
    for expected in [
        "ak.rsvp.set",
        "ak.pin.add",
        "ak.pin.remove",
        "ak.pin.reorder",
        arkret_wire::CapabilityActionId::RealmSearchPolicy.as_str(),
    ] {
        assert!(
            actions.contains(expected),
            "missing capability action {expected}"
        );
    }
    assert!(!actions.contains("ak.pin.*"));

    let account_registry = load_registry("account-data-key-registry.json");
    let key_patterns: BTreeSet<_> = account_registry["account_data_key_patterns"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry["key_pattern"].as_str())
        .collect();
    for expected in [
        "ak.reminder.<id>",
        "ak.scheduled_send.<scheduled_send_id>",
        "ak.snooze.<target_key>",
        "ak.saved_item.<collection_key>.<target_key>",
        "ak.draft.<kind>.<target_key>.<slot_key>",
        "ak.search.index_manifest.<scope_key>",
    ] {
        assert!(
            key_patterns.contains(expected),
            "missing account-data key pattern {expected}"
        );
    }
}

#[test]
fn productivity_payload_validator_accepts_current_fields_and_rejects_drafts() {
    let catalog = event_payload_validator_catalog_from_spec_artifacts(artifacts_root()).unwrap();

    // Schedule basis refs are the accepted schedule-defining Event IDs.
    const BASIS: &str = "ak:event:AZk4PXzJ6MpkxXnYTUmgXzeIYNd0Wfnz3N0hwLHNV6Xq";
    // The response lives inside the complete entry together with the schedule
    // basis, so both converge as one lattice value.
    catalog
        .validate_payload(
            arkret_wire::event_kind_str::RSVP_SET,
            &json!({
                "event_strand_id": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "occurrence": null,
                "entry": {
                    "schedule_basis_event_ids": [BASIS],
                    "response": {"status": "accepted"}
                }
            }),
        )
        .unwrap();
    assert!(
        catalog
            .validate_payload(
                arkret_wire::event_kind_str::RSVP_SET,
                &json!({
                    "event_strand_id": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    "occurrence": null,
                    "entry": {
                        "schedule_basis_event_ids": [BASIS],
                        "response": {"status": "yes"}
                    }
                }),
            )
            .is_err(),
        "old RSVP status aliases must not validate"
    );
    assert!(
        catalog
            .validate_payload(
                arkret_wire::event_kind_str::RSVP_SET,
                &json!({
                    "event_strand_id": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    "occurrence": null,
                    "status": "accepted"
                }),
            )
            .is_err(),
        "the pre-closure flat payload must not validate"
    );
    assert!(
        catalog
            .validate_payload(
                arkret_wire::event_kind_str::RSVP_SET,
                &json!({
                    "event_strand_id": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                    "occurrence": null,
                    "entry": {"schedule_basis_event_ids": [BASIS]}
                }),
            )
            .is_err(),
        "an entry with neither response branch must not validate"
    );

    let pin_scope = json!({
        "kind": "strand",
        "id": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19"
    });
    catalog
        .validate_payload(
            arkret_wire::event_kind_str::PIN_ADD,
            &json!({
                "pin_scope": pin_scope,
                "target_ref": "ak:message:ASeIBHNVQyeIcU4aBIt2t2BF_ikuVMH0kNru_HgO_gG1",
                "rank": "a0"
            }),
        )
        .unwrap();

    let acceptance: Value = serde_json::from_slice(
        &std::fs::read(artifacts_root().join("fixtures/event-acceptance-fixture.json")).unwrap(),
    )
    .unwrap();
    let mut payload = acceptance["event_cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["case_id"] == "realm_settings_update")
        .unwrap()["input"]["payload"]
        .clone();
    payload["settings"]["search_policy"] = json!({
        "enabled_profile_refs": ["ak.profile.search.client_index.v1"],
        "allowed_service_ids": ["ak:did_core:web:search.example"],
        "data_classes": ["encrypted_index"],
        "index_retention_ms": 86400000,
        "revocation_behavior": "fail_closed"
    });
    catalog
        .validate_payload(arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE, &payload)
        .unwrap();
    payload["settings"]["search_policy"] = json!({
        "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
        "allowed_service_ids": [],
        "data_classes": ["search_snippet"],
        "revocation_behavior": "fail_closed"
    });
    catalog
        .validate_payload(arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE, &payload)
        .unwrap();
    payload["settings"]["search_policy"] = json!({
        "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
        "allowed_service_ids": [],
        "data_classes": ["search_snippet", "search_snippet"]
    });
    assert!(
        catalog
            .validate_payload(arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE, &payload)
            .is_err(),
        "duplicate search_policy.data_classes must be rejected"
    );
    payload["settings"]["search_policy"] = json!({
        "enabled_profile_refs": ["ak.profile.search.authorized_plaintext.v1"],
        "allowed_service_ids": [],
        "data_classes": ["message_content"]
    });
    assert!(
        catalog
            .validate_payload(arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE, &payload)
            .is_err(),
        "unrelated plaintext data classes must be rejected from search_policy"
    );
    payload["settings"]["search_policy"] = json!({
        "profile_refs": ["ak.profile.search.blind_index.v1"],
        "service_ids": ["did:web:search.example"],
        "data_classes": ["encrypted_index"],
        "shard_id": "old-field"
    });
    assert!(
        catalog
            .validate_payload(arkret_wire::event_kind_str::REALM_SETTINGS_UPDATE, &payload)
            .is_err(),
        "old search policy field names must not validate"
    );
}

#[test]
fn encrypted_index_manifest_and_productivity_objects_enforce_canonical_hlc_nonce_and_scope() {
    use arkret_models_collaboration::objects::productivity::{
        DraftSyncValue, EncryptedIndexManifest, ReminderValue, SavedItemValue, SnoozeValue,
    };

    let ns = [0x42u8; 32];
    let collab_realm =
        RealmId::new("ak:realm:AT1FV5Oc-IicigRsbtaKiJcXWc0f4WBgwlQTJk_XFuyQ").unwrap();
    let sidecar_realm =
        RealmId::new("ak:realm:AY6DJbBwavsGTQuBZZiqqw9MVcqPZ8QX8invQ3i2kpi7").unwrap();
    let valid_hlc = "000001900000-0000-00000001";

    let manifest_json = json!({
        "scope_ref": {"kind": "realm", "realm_id": sidecar_realm},
        "index_generation": 2,
        "updated_hlc": valid_hlc,
        "shards": [{
            "shard_key": "0011223344556677",
            "format_name": "tantivy.v1",
            "key_base64url": "A".repeat(43),
            "nonce_base64url": "B".repeat(32),
            "blob_ref": arkret_wire::BlobRef::from_sha256([0x33; 32])
        }]
    });
    let manifest: EncryptedIndexManifest = serde_json::from_value(manifest_json.clone()).unwrap();
    let sidecar_key = search_index_manifest_account_data_key(
        &ns,
        &arkret_wire::ScopeRef::realm(sidecar_realm.clone()),
    )
    .unwrap();
    manifest
        .validate_for_known_chat_scope(&ns, &sidecar_key, &sidecar_realm, false)
        .unwrap();

    assert!(
        manifest
            .validate_for_known_chat_scope(&ns, &sidecar_key, &collab_realm, false)
            .is_err(),
        "Sidecar manifest must never borrow or match parent project Realm coordinate"
    );
    assert!(
        manifest
            .validate_for_known_chat_scope(&ns, &sidecar_key, &sidecar_realm, true)
            .is_err(),
        "PCR scope must never accept a search index manifest"
    );

    for invalid_scope in [
        json!({"kind": "realm_control", "realm_id": sidecar_realm}),
        json!({"kind": "realm_genesis"}),
    ] {
        let mut bad_scope = manifest_json.clone();
        bad_scope["scope_ref"] = invalid_scope;
        assert!(serde_json::from_value::<EncryptedIndexManifest>(bad_scope).is_err());
    }

    for invalid_hlc in [
        "fixture-1",
        "1770000000000:1:test",
        "000001900000-0000-0000000G",
    ] {
        let mut bad = manifest_json.clone();
        bad["updated_hlc"] = json!(invalid_hlc);
        assert!(serde_json::from_value::<EncryptedIndexManifest>(bad).is_err());

        assert!(
            serde_json::from_value::<ReminderValue>(json!({
                "target_ref": "ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "due_at": "2026-12-30T00:00:00.000Z",
                "updated_hlc": invalid_hlc
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<SnoozeValue>(json!({
                "target_ref": "ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "snooze_expires_at": "2026-12-30T00:00:00.000Z",
                "updated_hlc": invalid_hlc
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<SavedItemValue>(json!({
                "collection_title": "Inbox",
                "target_ref": "ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "updated_hlc": invalid_hlc
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<DraftSyncValue>(json!({
                "kind": "message",
                "target_ref": "ak:strand:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19",
                "draft_slot": "main",
                "content": {"kind": "ak.content.text", "body": "draft"},
                "updated_hlc": invalid_hlc,
                "origin_device_id": "ak:device:01904100-0000-7000-8000-000000000009",
                "retention_expires_at": "2026-12-30T00:00:00.000Z"
            }))
            .is_err()
        );
    }
}

#[test]
fn private_account_data_keys_do_not_leak_raw_refs() {
    let ns = b"cotest productivity namespace";
    let message_id =
        MessageId::new("ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19").unwrap();
    let scheduled_send_id =
        ScheduledSendId::new("ak:scheduled_send:01904100-0000-7000-8000-000000000003").unwrap();
    let realm_id = RealmId::new("ak:realm:AT1FV5Oc-IicigRsbtaKiJcXWc0f4WBgwlQTJk_XFuyQ").unwrap();
    let target_ref = message_id.as_str();

    let scheduled_send_key = scheduled_send_account_data_key(&scheduled_send_id);
    validate_private_account_data_key(&scheduled_send_key).unwrap();
    assert_eq!(
        scheduled_send_key,
        format!("ak.scheduled_send.{}", scheduled_send_id.as_str()),
        "scheduled-send key must use its producer-allocated plan identity"
    );

    let keys = [
        snooze_account_data_key(ns, target_ref).unwrap(),
        saved_account_data_key(ns, "Inbox", target_ref).unwrap(),
        draft_account_data_key(ns, DraftKind::Message, target_ref, "main").unwrap(),
        search_index_manifest_account_data_key(ns, &arkret_wire::ScopeRef::Realm { realm_id })
            .unwrap(),
    ];
    for key in keys {
        validate_private_account_data_key(&key).unwrap();
        assert!(
            !key.contains(target_ref),
            "account-data key leaked raw target ref: {key}"
        );
        assert!(!key.contains("Inbox"), "saved key leaked collection title");
    }

    assert!(
        validate_private_account_data_key(
            "ak.draft.message:ak:message:AdkQ-RmB1a8zyc52yl9GWAsodQ_EUle1WAVZqbO7pc19:main"
        )
        .is_err(),
        "raw typed refs in private account-data keys must be rejected"
    );
}

// ── Scheduled-send plan lifecycle (spec `models/personal-productivity.md` §4) ──
