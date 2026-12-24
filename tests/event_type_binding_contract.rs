use arkret_canonical::{DigestSuite, canonical_json_bytes};
use arkret_event_draft::{EventPayloadExt, TypedEventDraft};
use arkret_models_collaboration::events_payloads::{ContentBlock, MessageCreatePayload};
use arkret_wire::{
    AccountId, ActorId, Did, DidCoreId, Event,
    RealmId, ScopeRef,
    StrandId, WireError, event_spec,
};

const REALM_ID: &str = "ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir";
const ACTOR_DID: &str = "did:webvh:z6mkfixture:alice.example";
const ACTOR_ID: &str = "ak:did_core:webvh:z6mkfixture";
const STRAND_ID: &str = "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";

fn scope() -> ScopeRef {
    ScopeRef::Realm {
        realm_id: RealmId::new(REALM_ID).unwrap(),
    }
}

fn actor() -> ActorId {
    let projected = arkret_wire::project_did_to_core_id(&Did::new(ACTOR_DID).unwrap()).unwrap();
    assert_eq!(projected.as_str(), ACTOR_ID);
    ActorId::account(AccountId::new(projected, station()))
}

fn station() -> DidCoreId {
    DidCoreId::new("ak:did_core:web:principal.example").unwrap()
}

fn created_at() -> arkret_canonical::Timestamp {
    arkret_canonical::Timestamp::from_utc_calendar(2026, 8, 9, 1, 2, 3).unwrap()
}

fn message_event() -> Event {
    let payload = MessageCreatePayload::with_content(
        StrandId::new(STRAND_ID).unwrap(),
        "discussion",
        ContentBlock::text("typed authoring KAT"),
    );
    TypedEventDraft::<event_spec::MessageCreate>::new(scope(), actor(), payload)
        .unwrap()
        .author_with_digest_suite(created_at(), DigestSuite::Sha256)
        .unwrap()
        .into_event()
}

#[test]
fn typed_event_cross_family_canonical_kats_are_fixed() {
    let message = message_event();
    let settings = TypedEventDraft::<event_spec::RealmSettingsUpdate>::new(
        scope(),
        actor(),
        serde_json::from_value(serde_json::json!({"expected_commit_id":null,"settings":{"join_rule":"invite","discoverability":{"discoverability":"invite_only"},"history_access":"since_join","schema_refs":["ak.schema.realm.v1"],"default_strand_id":null,
    "preview_policy":{"preview_kind":"none","audiences":["invited"],"fields":["title"]},
    "asset_privacy_policy":{"download_mode":"provider_proxy","direct_download_allowed":false,"client_digest_check_required":true},
    "read_receipt_policy":{"disclosure":"disabled"},
    "search_policy":{"enabled_profile_refs":[],"allowed_service_ids":[],"data_classes":[]},
    "plaintext_visible_services":[],"media_service":null,"policy_components":{"policy_revision":1,"federation_policy":"closed"}}})).unwrap(),
    )
    .unwrap()
    .author_with_digest_suite(created_at(), DigestSuite::Sha256)
    .unwrap();

    let message_bytes = canonical_json_bytes(&message.digest_payload().unwrap()).unwrap();
    let settings_bytes = canonical_json_bytes(&settings.digest_payload().unwrap()).unwrap();
    assert_eq!(
        message_bytes,
        br#"{"actor_id":{"account_id":{"principal_id":"ak:did_core:webvh:z6mkfixture","station_id":"ak:did_core:web:principal.example"},"kind":"account"},"created_at":"2026-08-09T01:02:03.000Z","kind":"ak.message.create","payload":{"content":{"body":"typed authoring KAT","format":"plain","kind":"ak.content.text"},"strand_id":"ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9","track_name":"discussion"},"scope_ref":{"kind":"realm","realm_id":"ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir"}}"#
    );
    assert_eq!(
        settings_bytes,
        br#"{"actor_id":{"account_id":{"principal_id":"ak:did_core:webvh:z6mkfixture","station_id":"ak:did_core:web:principal.example"},"kind":"account"},"created_at":"2026-08-09T01:02:03.000Z","kind":"ak.realm.settings.update","payload":{"expected_commit_id":null,"settings":{"asset_privacy_policy":{"client_digest_check_required":true,"direct_download_allowed":false,"download_mode":"provider_proxy"},"default_strand_id":null,"discoverability":{"discoverability":"invite_only"},"history_access":"since_join","join_rule":"invite","media_service":null,"plaintext_visible_services":[],"policy_components":{"federation_policy":"closed","policy_revision":1},"preview_policy":{"audiences":["invited"],"fields":["title"],"preview_kind":"none"},"read_receipt_policy":{"disclosure":"disabled"},"schema_refs":["ak.schema.realm.v1"],"search_policy":{"allowed_service_ids":[],"data_classes":[],"enabled_profile_refs":[]}}},"scope_ref":{"kind":"realm","realm_id":"ak:realm:ARQRpvtCGBgQfVQzTK4_Hgbg0D0HSnc3gPCvXOQUICir"}}"#
    );
    assert_eq!(
        message.event_id.as_str(),
        "ak:event:ASA1BIvr4D2VzvU7KjG0c0vM_mK7aFglkCc9oItsJ6n8"
    );
    assert_eq!(
        settings.event_id.as_str(),
        "ak:event:Af_Pi300ocy4Hl3n_FSdn_lQkh6awNb1cdqxbytpIloy"
    );
    assert_ne!(message_bytes, settings_bytes);
}

#[test]
fn checked_accessor_separates_kind_mismatch_from_payload_invalid() {
    let message = message_event();
    assert!(matches!(
        message.typed_payload::<event_spec::RealmSettingsUpdate>(),
        Err(WireError::PayloadKindMismatch { .. })
    ));

    let mut wrong_family_wire = serde_json::to_value(&message).unwrap();
    wrong_family_wire["kind"] = serde_json::json!(event_spec::RealmSettingsUpdate::KIND_STR);
    let wrong_family: Event = serde_json::from_value(wrong_family_wire).unwrap();
    assert!(matches!(
        wrong_family.typed_payload::<event_spec::RealmSettingsUpdate>(),
        Err(WireError::PayloadInvalid { .. })
    ));
}

#[test]
fn typed_authored_event_round_trips_at_the_wire_boundary() {
    let event = message_event();
    let wire = serde_json::to_vec(&event).unwrap();
    let decoded: Event = serde_json::from_slice(&wire).unwrap();
    assert_eq!(decoded, event);
    decoded
        .verify_event_id_matches_content_with_digest_suite(DigestSuite::Sha256)
        .unwrap();
}
