//! Canonical names, scoped identifiers and producer signatures share one contract.

use std::collections::BTreeSet;
use std::path::PathBuf;

use arkret_canonical::DigestSuite;
use arkret_models_applet::FieldDefinition;
use arkret_models_collaboration::events_payloads::preview::PreviewPolicyPayloadValueToken;
use arkret_models_identity::handle_claim::HandleClaimVariant;
use arkret_models_kernel::governance::agent_participation::AgentParticipationResponseBody;
use arkret_models_kernel::governance::grant_constraint::GrantConstraint;
use arkret_models_kernel::governance::realm_invite_link::{
    RealmInviteLinkCreatePayload, RealmInviteLinkLimits, RealmInviteLinkView,
};
use arkret_schema_conformance::{
    ProtocolSchemaRegistry, event_payload_validator_catalog_from_spec_artifacts,
    schema_registry_from_spec_artifacts,
};
use arkret_signatures::Ed25519PayloadSigner;
use arkret_signatures::proof::PublicKeyMaterial;
use arkret_test_kit::signed_event::SignedEventFixtureBuilder;
use arkret_wire::{AccountId, ActorId, AgentKeyId, Did, DidCoreId, DidUrl, RealmId, ScopeRef};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const TOKEN: &str = "Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
const REALM: &str = "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir";

fn artifacts() -> PathBuf {
    arkret_schema_conformance::default_spec_artifacts_dir()
        .expect("canonical Spec artifacts are required for naming interoperability")
}

fn account() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station.example").unwrap(),
    )
}

fn fragment(registry: &mut ProtocolSchemaRegistry, file: &str, pointer: &str) -> String {
    let document =
        serde_json::from_slice(&std::fs::read(artifacts().join("schemas").join(file)).unwrap())
            .unwrap();
    let key = format!("test.naming.{file}{pointer}");
    registry
        .register_fragment(&key, document, format!("#{pointer}"))
        .unwrap();
    key
}

fn canonical_fields<T: DeserializeOwned + Serialize>(
    registry: &mut ProtocolSchemaRegistry,
    file: &str,
    pointer: &str,
    positive: Value,
    names: &[&str],
) {
    let key = fragment(registry, file, pointer);
    registry.validate_value(&key, &positive).unwrap();
    let typed: T = serde_json::from_value(positive.clone()).unwrap();
    let serialized = serde_json::to_value(typed).unwrap();
    registry.validate_value(&key, &serialized).unwrap();
    for &name in names {
        assert_eq!(
            serialized.get(name),
            Some(&positive[name]),
            "{key} omitted {name}"
        );
    }
}

#[test]
fn canonical_fields_round_trip_through_their_registered_schemas() {
    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    canonical_fields::<GrantConstraint>(
        &mut registry,
        "grant-constraint.schema.json",
        "",
        json!({"constraint_kind":"claim_based","constraint_subkind":"approval",
            "effect":"require_review","approval_required":true,
            "approval_principal_ids":["ak:did_core:web:bob.example"],
            "approval_threshold":"unanimous","timeout_ms":60000}),
        &["approval_principal_ids", "timeout_ms"],
    );
    canonical_fields::<FieldDefinition>(
        &mut registry,
        "applet-edge-operations.schema.json",
        "/$defs/field_definition",
        json!({"field_required":true,"value_kind":"string"}),
        &["field_required"],
    );
    canonical_fields::<PreviewPolicyPayloadValueToken>(
        &mut registry,
        "event-payload.schema.json",
        "/$defs/preview_policy_payload/properties/value/properties/token",
        json!({"token_required":true,"target_digest_binding_required":true}),
        &["token_required", "target_digest_binding_required"],
    );
    canonical_fields::<RealmInviteLinkCreatePayload>(
        &mut registry,
        "realm-invite-link.schema.json",
        "/$defs/create_payload",
        json!({"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "expires_at":"2026-11-13T00:00:00.000Z","max_use_count":2}),
        &["max_use_count"],
    );
    canonical_fields::<RealmInviteLinkLimits>(
        &mut registry,
        "realm-invite-link.schema.json",
        "/$defs/limits",
        json!({"max_lifetime_ms":60000,"max_use_count_per_link":2}),
        &["max_use_count_per_link"],
    );
    canonical_fields::<RealmInviteLinkView>(
        &mut registry,
        "realm-invite-link.schema.json",
        "/$defs/view",
        json!({"realm_invite_link_id":format!("ak:realm_invite_link:{TOKEN}"),"realm_id":REALM,
            "inviter_account_id":account(),"expires_at":"2026-11-13T00:00:00.000Z",
            "max_use_count":2,"use_count":0,"status":"active",
            "create_event_id":format!("ak:event:{TOKEN}"),"evaluated_at":"2026-11-12T00:00:00.000Z"}),
        &["max_use_count", "evaluated_at"],
    );

    let key = fragment(
        &mut registry,
        "realm-invite-link.schema.json",
        "/$defs/create_payload",
    );
    for count in [0_u64, u64::from(u32::MAX) + 1] {
        let value = json!({"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "expires_at":"2026-11-13T00:00:00.000Z","max_use_count":count});
        assert!(registry.validate_value(&key, &value).is_err());
        if let Ok(typed) = serde_json::from_value::<RealmInviteLinkCreatePayload>(value) {
            assert!(typed.validate().is_err());
        }
    }
    let token = fragment(
        &mut registry,
        "event-payload.schema.json",
        "/$defs/preview_policy_payload/properties/value/properties/token",
    );
    assert!(
        registry
            .validate_value(&token, &json!({"target_digest_binding_required":false}))
            .is_err()
    );
    for value in [json!(false), Value::Null] {
        assert!(
            serde_json::from_value::<PreviewPolicyPayloadValueToken>(
                json!({"target_digest_binding_required":value})
            )
            .is_err()
        );
    }
}

#[test]
fn push_and_query_fields_match_canonical_schemas() {
    use arkret_models_collaboration::events_payloads::preview::PreviewPolicyPayloadValueHistory;
    use arkret_models_collaboration::objects::queries::FieldFilter;
    use arkret_models_collaboration::sync_frames::account_subscribe::AccountFilter;
    use arkret_push::PushCounts;

    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    canonical_fields::<PushCounts>(
        &mut registry,
        "push-operations.schema.json",
        "/$defs/counts",
        json!({"unread_increment_count": 3}),
        &["unread_increment_count"],
    );
    canonical_fields::<FieldFilter>(
        &mut registry,
        "query.schema.json",
        "/$defs/field_filter",
        json!({"field": "kind", "operator": "eq", "value": "task"}),
        &["operator"],
    );
    canonical_fields::<AccountFilter>(
        &mut registry,
        "account-subscribe-frame.schema.json",
        "/$defs/account_filter",
        json!({"realm_ids": [REALM], "max_window_event_count": 2}),
        &["max_window_event_count"],
    );
    canonical_fields::<PreviewPolicyPayloadValueHistory>(
        &mut registry,
        "event-payload.schema.json",
        "/$defs/preview_policy_payload/properties/value/properties/history",
        json!({"range": "last_n_events", "content": "redacted", "member_events_allowed": true}),
        &["member_events_allowed"],
    );
}

#[test]
fn boolean_query_filters_preserve_grammar() {
    use arkret_models_collaboration::objects::queries::Filter;

    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    let key = fragment(&mut registry, "query.schema.json", "/$defs/query_filter");
    let predicate = json!({"field": "kind", "operator": "eq", "value": "task"});
    for value in [
        predicate.clone(),
        json!({"and": [predicate, {"not": {"or": [predicate]}}]}),
    ] {
        registry.validate_value(&key, &value).unwrap();
        let filter: Filter = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(filter).unwrap(), value);
    }
    for value in [
        json!({"and": [predicate], "operator": "eq"}),
        json!({"and": [predicate], "or": [predicate]}),
    ] {
        assert!(registry.validate_value(&key, &value).is_err());
        assert!(serde_json::from_value::<Filter>(value).is_err());
    }
}

#[test]
fn agent_key_selector_matches_every_event_evidence_and_projection_carrier() {
    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    let carriers = [
        ("event-payload.schema.json", "/$defs/agent_key_id"),
        (
            "event-payload.schema.json",
            "/$defs/agent_key_authorize_payload/properties/key_id",
        ),
        (
            "event-payload.schema.json",
            "/$defs/agent_key_authorize_payload/properties/supersedes/items/properties/key_id",
        ),
        (
            "event-payload.schema.json",
            "/$defs/agent_key_revoke_payload/properties/key_id",
        ),
        (
            "agent-operations.schema.json",
            "/$defs/agent_key_authorization_state/properties/key_id",
        ),
        (
            "agent-authority-evidence.schema.json",
            "/$defs/agent_key_authorization/properties/agent_key_id",
        ),
        (
            "current-state.schema.json",
            "/$defs/current_agent_key/properties/selector/properties/agent_key_id",
        ),
    ];
    let prefix = "did:web:example.org#";
    let samples = [
        ("runtime-key:one".to_owned(), true),
        ("a".repeat(256), true),
        (
            format!("{prefix}{}", "a".repeat(256 - prefix.chars().count())),
            true,
        ),
        (String::new(), false),
        ("a".repeat(257), false),
        ("ak:key:example".to_owned(), false),
        (
            format!("{prefix}{}", "a".repeat(257 - prefix.chars().count())),
            false,
        ),
        (format!("{prefix}🦀"), false),
        (format!("did:web:{}#key", "🦀".repeat(244)), true),
        (format!("did:web:{}#key", "🦀".repeat(245)), false),
        ("local\n".to_owned(), false),
        (format!("{prefix}key\n"), false),
    ];
    for (file, pointer) in carriers {
        let key = fragment(&mut registry, file, pointer);
        for (literal, expected) in &samples {
            assert_eq!(
                registry.validate_value(&key, &json!(literal)).is_ok(),
                *expected,
                "{file}{pointer}: {literal:?}"
            );
            assert_eq!(AgentKeyId::new(literal.clone()).is_ok(), *expected);
            let parsed = serde_json::from_value::<AgentKeyId>(json!(literal));
            assert_eq!(parsed.is_ok(), *expected);
            if let Ok(value) = parsed {
                assert_eq!(value.as_str(), literal);
                assert_eq!(serde_json::to_value(value).unwrap(), json!(literal));
            }
        }
    }
}

#[test]
fn existing_principal_types_reject_wrong_kind_and_bare_did_carriers() {
    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    let claim = fragment(
        &mut registry,
        "handle-claim.schema.json",
        "/$defs/claim_variant",
    );
    let participation = fragment(
        &mut registry,
        "agent-operations.schema.json",
        "/$defs/agent_participation_response_body",
    );
    for value in [
        "ak:did_core:web:organization.example",
        "did:web:organization.example",
        "not-a-principal",
    ] {
        let expected = value.starts_with("ak:did_core:");
        let claim_value = json!({"kind":"organization_handle","organization_id":value});
        assert_eq!(
            registry.validate_value(&claim, &claim_value).is_ok(),
            expected
        );
        assert_eq!(
            serde_json::from_value::<HandleClaimVariant>(claim_value).is_ok(),
            expected
        );
        let response = json!({"agent_id":value,"participation_entries":[],"has_more":false});
        assert_eq!(
            registry.validate_value(&participation, &response).is_ok(),
            expected
        );
        assert_eq!(
            serde_json::from_value::<AgentParticipationResponseBody>(response).is_ok(),
            expected
        );
    }
}

fn scoped_nodes(node: &Value, pointer: &str, out: &mut Vec<(String, String, usize)>) {
    if let Some(object) = node.as_object() {
        if let Some(reference) = object.get("$ref").and_then(Value::as_str)
            && let Some(profile) = reference
                .strip_prefix("./")
                .unwrap_or(reference)
                .strip_prefix("string-profiles.schema.json#/$defs/")
            && [
                "realm_action_name",
                "membership_admission_handle",
                "agent_confirmation_handle",
                "agent_draft_handle",
                "media_focus_handle",
                "applet_install_handle",
                "agent_rejection_handle",
                "organization_statement_handle",
            ]
            .contains(&profile)
        {
            out.push((
                pointer.to_owned(),
                profile.to_owned(),
                object
                    .get("maxLength")
                    .and_then(Value::as_u64)
                    .unwrap_or(256) as usize,
            ));
        }
        for (name, child) in object {
            scoped_nodes(
                child,
                &format!("{pointer}/{}", name.replace('~', "~0").replace('/', "~1")),
                out,
            );
        }
    } else if let Some(array) = node.as_array() {
        for (index, child) in array.iter().enumerate() {
            scoped_nodes(child, &format!("{pointer}/{index}"), out);
        }
    }
}

#[test]
fn every_scoped_identifier_carrier_preserves_literals_and_code_point_bounds() {
    let mut registry = schema_registry_from_spec_artifacts(artifacts()).unwrap();
    let mut seen = BTreeSet::new();
    let mut carrier_count = 0;
    let mut uuid_carrier_count = 0;
    for entry in std::fs::read_dir(artifacts().join("schemas")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "json") {
            continue;
        }
        let document: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut nodes = Vec::new();
        scoped_nodes(&document, "", &mut nodes);
        for (pointer, profile, maximum) in nodes {
            seen.insert(profile);
            carrier_count += 1;
            let file = path.file_name().unwrap().to_str().unwrap();
            let key = fragment(&mut registry, file, &pointer);
            if document.pointer(&pointer).unwrap()["format"] == "uuid" {
                uuid_carrier_count += 1;
                let literal = "01904100-0000-7000-8000-000000000001";
                registry.validate_value(&key, &json!(literal)).unwrap();
                arkret_wire::validate_bounded_non_typed_identifier(literal, maximum).unwrap();
                for literal in [
                    String::new(),
                    "ak:did_core:web:example.org".to_owned(),
                    " ".to_owned(),
                    "e\u{301}".repeat(maximum / 2),
                    "🦀".repeat(maximum),
                    "🦀".repeat(maximum + 1),
                ] {
                    assert!(
                        registry.validate_value(&key, &json!(literal)).is_err(),
                        "{file}{pointer}: UUID owner constraint must remain in force"
                    );
                }
                continue;
            }
            for literal in [
                " ".to_owned(),
                "e\u{301}".repeat(maximum / 2),
                "🦀".repeat(maximum),
            ] {
                registry.validate_value(&key, &json!(literal)).unwrap();
                arkret_wire::validate_bounded_non_typed_identifier(&literal, maximum).unwrap();
            }
            for literal in [
                String::new(),
                "ak:did_core:web:example.org".to_owned(),
                "🦀".repeat(maximum + 1),
            ] {
                assert!(
                    registry.validate_value(&key, &json!(literal)).is_err(),
                    "{file}{pointer}"
                );
                assert!(
                    arkret_wire::validate_bounded_non_typed_identifier(&literal, maximum).is_err()
                );
            }
        }
    }
    assert_eq!(
        seen.len(),
        8,
        "scoped-profile test unexpectedly lost its declaration surface"
    );
    assert_eq!(carrier_count, 28, "scoped carrier inventory drifted");
    assert_eq!(uuid_carrier_count, 4, "UUID owner inventory drifted");
}

#[test]
fn canonical_payloads_bind_event_ids_and_original_signatures() {
    let catalog = event_payload_validator_catalog_from_spec_artifacts(artifacts()).unwrap();
    let signer = Ed25519PayloadSigner::from_did_key_seed(
        [73; 32],
        Did::new("did:web:alice.example").unwrap(),
        DidUrl::new("did:web:alice.example#key-1").unwrap(),
    );
    let actor = ActorId::account(account());
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: signer.verifying_key().to_bytes().to_vec(),
    };
    let preview = json!({"value":{"preview_kind":"directory_card","audiences":["anonymous"],
        "fields":["title"],"token":{"token_required":true,"target_digest_binding_required":true}}});
    for (kind, payload) in [
        (
            "ak.realm_invite_link.create",
            json!({"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "expires_at":"2026-11-13T00:00:00.000Z","max_use_count":2}),
        ),
        ("ak.realm.settings.update", {
            let mut settings = json!({"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}});
            settings["preview_policy"] = preview["value"].clone();
            json!({"expected_commit_id":null,"settings":settings})
        }),
    ] {
        catalog.validate_payload(kind, &payload).unwrap();
        let event = SignedEventFixtureBuilder::new(
            kind,
            ScopeRef::Realm {
                realm_id: RealmId::new(REALM).unwrap(),
            },
            actor.clone(),
            payload,
        )
        .with_created_at(
            arkret_canonical::Timestamp::from_utc_calendar(2026, 11, 12, 0, 0, 0).unwrap(),
        )
        .sign_verifiable(&signer)
        .unwrap()
        .expect_verifiable();
        event
            .verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)
            .unwrap();
        arkret_signatures::verify_event_producer_proof(&event, &public_key, DigestSuite::Sha256)
            .unwrap();
    }
}
