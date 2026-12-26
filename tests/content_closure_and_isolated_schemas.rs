//! Cross-crate contract tests for signed content closure, extension round-trips,
//! media `oneOf` exclusivity, isolated schema entrypoints, reserved reason-code
//! non-emission, and recovery carrier bindings.

use arkret_identity::service_identity::DidCoreIdentityBundle;
use arkret_models_collaboration::events_payloads::message::validate_content_block;
use arkret_models_collaboration::objects::strand::{MessageMetadata, StrandMetadata};
use arkret_models_collaboration::portable_export::PortableExportArchive;
use arkret_models_collaboration::sidecar::SidecarExchangeControl;
use arkret_models_collaboration::signal_plaintext::TypingPlaintext;
use arkret_models_collaboration::synthesis_collab_signal::SynthesisCollabSignalPlaintext;
use arkret_models_crypto::recovery_policy::RecoveryPolicySummary;
use arkret_models_crypto::{
    RecoveryCreateResponseBody, RecoveryTransactionCompletion, RecoveryTransactionCreateRequestBody,
};
use arkret_models_kernel::governance::realm_invite_link::RealmInviteLinkToken;
use arkret_policy::grant_authority::AuthorityError;
use arkret_wire::{BlobRef, SchemaId};
use serde_json::json;

#[test]
fn known_content_branches_reject_extra_keys_and_media_oneof_enforces_exclusivity() {
    for valid_known in [
        json!({"kind": "ak.content.text", "body": "hello"}),
        json!({"kind": "ak.content.code", "body": "fn main() {}", "language": "rust"}),
        json!({"kind": "ak.content.location", "body": "HQ", "latitude": 312304, "longitude": 1214737}),
        json!({"kind": "ak.content.composite", "body": "summary", "parts": [{"kind": "ak.content.text", "body": "part 1"}]}),
    ] {
        validate_content_block(&valid_known).unwrap();
        let mut with_extra = valid_known.clone();
        with_extra["undeclared_extra"] = json!("forbidden");
        assert!(
            validate_content_block(&with_extra).is_err(),
            "known branch must reject undeclared extra property: {with_extra}"
        );
    }

    assert!(
        validate_content_block(&json!({
            "kind": "ak.content.unregistered_future_kind",
            "body": "must fail"
        }))
        .is_err(),
        "unregistered ak.content.* kind must fail closed"
    );

    let ext = json!({
        "kind": "com.example.card",
        "body": "Custom card fallback",
        "x_card_theme": "compact",
        "com.example.card_id": "c-42"
    });
    validate_content_block(&ext).unwrap();
    let jcs_before = arkret_canonical::canonical_json_bytes(&ext).unwrap();
    let parsed_ext =
        arkret_models_collaboration::events_payloads::message::ContentBlock::from_value(
            ext.clone(),
        )
        .unwrap();
    let jcs_after =
        arkret_canonical::canonical_json_bytes(&parsed_ext.to_value().unwrap()).unwrap();
    assert_eq!(
        jcs_before, jcs_after,
        "signed extension content block must round-trip JCS byte-for-byte"
    );

    let blob = BlobRef::from_sha256([0x55; 32]);
    let blob_fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../arkret/spec/v1/artifacts/fixtures/blob-content-key-fixture.json"
    ))
    .unwrap();
    let base_enc_attachment = blob_fixture["descriptor_cases"][0]["descriptor"].clone();

    for (media_kind, mime) in [
        ("ak.content.image", "image/png"),
        ("ak.content.video", "video/mp4"),
        ("ak.content.audio", "audio/ogg"),
        ("ak.content.file", "application/octet-stream"),
    ] {
        let mut enc_attachment = base_enc_attachment.clone();
        enc_attachment["media_type"] = json!(mime);

        let mut plaintext = json!({
            "kind": media_kind,
            "body": "attachment",
            "blob_ref": blob,
            "media_type": mime,
            "size_bytes": 100
        });
        let mut encrypted = json!({
            "kind": media_kind,
            "body": "encrypted attachment",
            "attachment": enc_attachment.clone()
        });
        let mut mixed = json!({
            "kind": media_kind,
            "body": "mixed",
            "blob_ref": blob,
            "media_type": mime,
            "size_bytes": 100,
            "attachment": enc_attachment
        });
        if media_kind == "ak.content.file" {
            plaintext["filename"] = json!("report.pdf");
            encrypted["filename"] = json!("report.pdf");
            mixed["filename"] = json!("report.pdf");
        }
        validate_content_block(&plaintext).unwrap();
        validate_content_block(&encrypted).unwrap();
        assert!(
            validate_content_block(&mixed).is_err(),
            "{media_kind} must reject mixed plaintext and encrypted attachment fields"
        );
    }
}

#[test]
fn metadata_extensions_round_trip_jcs_and_reject_reducer_reserved_keys() {
    let strand_meta_wire = json!({
        "title": "Architecture review",
        "x_client_layout": {"collapsed": false, "order": [3, 1, 2]},
        "fields": {
            "review_owner": "security",
            "x_custom_tag": "v1"
        }
    });
    let strand_meta: StrandMetadata = serde_json::from_value(strand_meta_wire.clone()).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&strand_meta).unwrap(),
        arkret_canonical::canonical_json_bytes(&strand_meta_wire).unwrap()
    );

    for bad_strand_meta in [
        json!({"unnamespaced_top": 1}),
        json!({"x_crit_must_understand": true}),
        json!({"stage": "done"}),
        json!({"fields": {"status": "open"}}),
        json!({"fields": {"encrypted_secret": "nope"}}),
    ] {
        assert!(
            serde_json::from_value::<StrandMetadata>(bad_strand_meta.clone()).is_err(),
            "StrandMetadata must reject {bad_strand_meta}"
        );
    }

    let msg_meta_wire = json!({
        "x_delivery_hint": "urgent",
        "fields": {
            "x_ticket_ref": "INC-100",
            "com.example.workflow": "triage"
        }
    });
    let msg_meta: MessageMetadata = serde_json::from_value(msg_meta_wire.clone()).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&msg_meta).unwrap(),
        arkret_canonical::canonical_json_bytes(&msg_meta_wire).unwrap()
    );
    for bad_msg_meta in [
        json!({"unnamespaced": "bad"}),
        json!({"x_crit_flag": 1}),
        json!({"redacted": true}),
        json!({"fields": {"unnamespaced_field": "bad"}}),
        json!({"fields": {"revision_root_id": "bad"}}),
    ] {
        assert!(
            serde_json::from_value::<MessageMetadata>(bad_msg_meta.clone()).is_err(),
            "MessageMetadata must reject {bad_msg_meta}"
        );
    }
}

#[test]
fn isolated_schemas_and_reserved_reason_codes_respect_retirement_and_closure() {
    assert!(
        SchemaId::from_wire("ak.schema.device_reanchor.v1").is_none(),
        "retired wrapper schema ak.schema.device_reanchor.v1 must not remain registered"
    );
    assert!(SchemaId::from_wire("ak.schema.rsvp.v1").is_some());
    assert!(SchemaId::from_wire("ak.schema.pin.v1").is_some());

    let strand_id = "ak:strand:AT1FV5Oc-IicigRsbtaKiJcXWc0f4WBgwlQTJk_XFuyQ";
    let typing: TypingPlaintext = serde_json::from_value(json!({
        "kind": "ak.typing",
        "payload_sequence": "1",
        "target_ref": {
            "kind": "strand",
            "strand_id": strand_id
        },
        "typing": true,
        "ttl_ms": 3000
    }))
    .unwrap();
    arkret_models_collaboration::signal_plaintext::validate_signal_plaintext(&typing).unwrap();
    assert!(
        serde_json::from_value::<TypingPlaintext>(json!({
            "kind": "ak.typing",
            "payload_sequence": "1",
            "target_ref": {
                "kind": "strand",
                "strand_id": strand_id
            },
            "typing": true,
            "ttl_ms": 3000,
            "extra": 1
        }))
        .is_err()
    );

    let synth: SynthesisCollabSignalPlaintext = serde_json::from_value(json!({
        "kind": "cursor_presence",
        "strand_id": strand_id,
        "base_synthesis_commit_id": null,
        "payload_sequence": "1",
        "anchor_offset": 0,
        "head_offset": 4
    }))
    .unwrap();
    synth.validate().unwrap();
    assert!(
        serde_json::from_value::<SynthesisCollabSignalPlaintext>(json!({
            "kind": "cursor_presence",
            "strand_id": strand_id,
            "payload_sequence": "1",
            "anchor_offset": 0,
            "head_offset": 4
        }))
        .is_err(),
        "omitting required nullable base_synthesis_commit_id must fail closed"
    );

    assert!(serde_json::from_value::<SidecarExchangeControl>(json!({"unknown": 1})).is_err());
    let target_realm =
        arkret_wire::RealmId::new("ak:realm:AT1FV5Oc-IicigRsbtaKiJcXWc0f4WBgwlQTJk_XFuyQ").unwrap();
    assert!(RealmInviteLinkToken::decode("not-a-valid-token", &target_realm).is_err());
    assert!(serde_json::from_value::<PortableExportArchive>(json!({"unknown": 1})).is_err());
    assert!(serde_json::from_value::<DidCoreIdentityBundle>(json!({"unknown": 1})).is_err());

    assert_eq!(
        AuthorityError::Closed.to_string(),
        "grant_exceeds_issuer_authority",
        "closed ancestor on grant evaluation must never emit reserved grant_revoked_upstream"
    );
    for reserved in [
        "grant_revoked_upstream",
        "partial_auth_state",
        "reaction_scope_mismatch",
        "reaction_target_unsupported",
        "realm_terminal_state",
    ] {
        assert_ne!(AuthorityError::Closed.to_string(), reserved);
    }
}

#[test]
fn recovery_policy_summary_rejects_any_mirror_field_drift() {
    let policy_json = json!({
        "schema": "ak.schema.recovery_policy.v1",
        "policy_id": "ak:policy:01904100-0000-7000-8000-000000000011",
        "account_id": {
            "principal_id": "ak:did_core:web:alice.example",
            "station_id": "ak:did_core:web:station.example"
        },
        "policy_revision": 2,
        "supersedes_id": "ak:policy:01904100-0000-7000-8000-000000000010",
        "trust_domain": "ak:trust_domain:station.example",
        "methods": [],
        "issued_at": "2026-12-25T00:00:00.000Z",
        "expires_at": "2027-12-25T00:00:00.000Z",
        "signature_proof": {
            "verification_method": "did:web:alice.example#root",
            "signature_algorithm": "Ed25519",
            "signature": arkret_canonical::base64url_encode([0x22; 64])
        }
    });
    let summary_json = json!({
        "policy_id": policy_json["policy_id"],
        "account_id": policy_json["account_id"],
        "policy_revision": 2,
        "acceptance_basis_commit_id": "ak:stream_commit:ARNRmzDi2r78zveOLmoHOb6AephFMwVuGE1fwXmCoeo4",
        "recovery_policy_ref": {
            "policy_id": policy_json["policy_id"],
            "policy_revision": 2
        },
        "trust_domain": "ak:trust_domain:station.example",
        "supersedes_id": policy_json["supersedes_id"],
        "issued_at": "2026-12-25T00:00:00.000Z",
        "expires_at": "2027-12-25T00:00:00.000Z",
        "accepted_at": "2026-12-25T00:00:05.000Z",
        "policy": policy_json,
        "methods": []
    });
    let mut valid: RecoveryPolicySummary = serde_json::from_value(summary_json.clone()).unwrap();
    valid.validate_shape().unwrap();
    valid.recovery_policy_ref = None;
    valid.validate_shape().unwrap();

    for (mutated_field, bad_val) in [
        (
            "policy_id",
            json!("ak:policy:01904100-0000-7000-8000-000000000099"),
        ),
        (
            "account_id",
            json!({"principal_id": "ak:did_core:web:bob.example", "station_id": "ak:did_core:web:station.example"}),
        ),
        ("policy_revision", json!(3)),
        ("trust_domain", json!("ak:trust_domain:evil.example")),
        (
            "supersedes_id",
            json!("ak:policy:01904100-0000-7000-8000-000000000009"),
        ),
        ("issued_at", json!("2026-12-25T00:01:00.000Z")),
        ("expires_at", json!("2027-12-26T00:00:00.000Z")),
        ("methods", json!([{"kind":"did_root"}])),
        (
            "recovery_policy_ref",
            json!({"policy_id": "ak:policy:01904100-0000-7000-8000-000000000099", "policy_revision": 2}),
        ),
        (
            "recovery_policy_ref",
            json!({"policy_id": policy_json["policy_id"], "policy_revision": 3}),
        ),
    ] {
        let mut drifted = summary_json.clone();
        drifted[mutated_field] = bad_val;
        if mutated_field != "recovery_policy_ref" {
            drifted
                .as_object_mut()
                .unwrap()
                .remove("recovery_policy_ref");
        }
        let summary: RecoveryPolicySummary = serde_json::from_value(drifted).unwrap();
        assert!(
            summary.validate_shape().is_err(),
            "drifted mirror field `{mutated_field}` must fail RecoveryPolicySummary::validate_shape"
        );
    }
}

#[test]
fn recovery_create_binds_response_and_attestation_to_request_receipt() {
    let fixture = arkret_schema_conformance::spec_json_artifact(
        "fixtures/security-transaction-resilience-fixture.json",
    )
    .unwrap();
    let kat = &fixture["single_submit_recovery_kat"];
    let request = RecoveryTransactionCreateRequestBody::new(
        serde_json::from_value(kat["receipt"].clone()).unwrap(),
    )
    .unwrap();
    let expected: RecoveryTransactionCompletion =
        serde_json::from_value(kat["expected_outcome"].clone()).unwrap();
    let response = RecoveryCreateResponseBody::from_completion(&expected);
    assert_eq!(
        response.clone().into_verified_completion(&request).unwrap(),
        expected
    );
    for (field, value) in [
        (
            "account_id",
            json!({"principal_id": "ak:did_core:web:bob.example", "station_id": "ak:did_core:web:station.example"}),
        ),
        (
            "transaction_id",
            json!("ak:transaction:019ba000-0000-7000-8000-000000000099"),
        ),
    ] {
        for nested in [false, true] {
            let mut body = serde_json::to_value(&response).unwrap();
            let target = if nested {
                &mut body["completion_attestation"]
            } else {
                &mut body
            };
            target[field] = value.clone();
            let changed: RecoveryCreateResponseBody = serde_json::from_value(body).unwrap();
            assert!(
                changed.into_verified_completion(&request).is_err(),
                "{field}, nested={nested}"
            );
        }
    }
}
