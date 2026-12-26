//! Call-state media lifecycle conformance vectors (§12.16–§12.19).
//!
//! 5 vectors covering the recording-retention / recording-result artifact /
//! transcribe / moderation /
//! P2P→SFU-upgrade additions to `ak.call.state`:
//!
//! - `ak.vector.call_state.recording_retention_lock.v1`
//! - `ak.vector.call_state.recording_result_artifact_shape.v1`
//! - `ak.vector.call_state.transcribe_lifecycle.v1`
//! - `ak.vector.call_state.moderator_kick_ban.v1`
//! - `ak.vector.call_state.p2p_to_sfu_upgrade.v1`
//!
//! These are SDK-pure wire-shape pins. They lock the spelling of the new
//! reason codes (cotest mirrors the spec `error-code-registry.json`), the
//! transcript / recording MLS-Exporter labels and their distinct Context
//! field shapes (`exporter-label-registry.json`), the audit-lock-over-TTL
//! deletion gate, the moderation OR-Set token-reissue gate,
//! and the oldest-membership P2P→SFU upgrade, so
//! a downstream coland reducer regression hard-fails before reaching a live
//! integration target (see the `#[ignore]` live legs under `tests/`).
//!
//! `legal_hold_active` is the one reason code already minted in
//! `arkret_wire::error_codes`; the rest are pinned as local consts until the SDK
//! error enum grows them.

use anyhow::{Result, bail};
use arkret_canonical::Timestamp;
use arkret_identifiers::{
    BlobRef, CallId, DidCoreId, EventId, GrantId, Hash, PolicyId, RealmId, StreamCommitId,
};
use arkret_models_collaboration::events_payloads::call::{
    CallRecordingArtifact, CallRecordingDeletionAudit, CallRecordingDeletionStatus,
    CallRecordingDeletionTrigger, CallRecordingEncryption, CallRecordingEncryptionAlgorithm,
    CallRecordingEncryptionContext, CallRecordingId, CallRecordingMetadata, CallRecordingRetention,
    CallRecordingStartPayload, CallRecordingState, CallRecordingTransition, CallStatePayload,
    CallTranscriptMetadata, CallTranscriptState, CallTranscriptTransition,
};
use arkret_models_crypto::{
    EncryptedAttachmentGroupStateRef, EncryptedAttachmentKeyAlgorithm, EncryptedAttachmentKeyRef,
};
use arkret_wire::{Base64UrlString, ExporterLabelId};
use serde_json::{Value, json};

// ── Canonical vector ids (registered in vector-registry.json) ───────────────

pub const VECTOR_ID_RECORDING_RETENTION_LOCK: &str =
    "ak.vector.call_state.recording_retention_lock.v1";
pub const VECTOR_ID_RECORDING_RESULT_ARTIFACT_SHAPE: &str =
    "ak.vector.call_state.recording_result_artifact_shape.v1";
pub const VECTOR_ID_TRANSCRIBE_LIFECYCLE: &str = "ak.vector.call_state.transcribe_lifecycle.v1";
pub const VECTOR_ID_MODERATOR_KICK_BAN: &str = "ak.vector.call_state.moderator_kick_ban.v1";
pub const VECTOR_ID_P2P_TO_SFU_UPGRADE: &str = "ak.vector.call_state.p2p_to_sfu_upgrade.v1";

/// Canonical list of the 5 call-state media-lifecycle vector ids.
pub const ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_RECORDING_RETENTION_LOCK,
    VECTOR_ID_RECORDING_RESULT_ARTIFACT_SHAPE,
    VECTOR_ID_TRANSCRIBE_LIFECYCLE,
    VECTOR_ID_MODERATOR_KICK_BAN,
    VECTOR_ID_P2P_TO_SFU_UPGRADE,
];

const CALL_STATE_MEDIA_LIFECYCLE_FIXTURE_FILE: &str = "call-state-media-lifecycle-fixture.json";
pub const CALL_MEDIA_LIFECYCLE_ENTRYPOINT: &str = "ak.suite.call.media_lifecycle.v1";

fn validate_call_state_media_lifecycle_fixture_metadata() -> Result<()> {
    let fixture = super::load_fixture_value(CALL_STATE_MEDIA_LIFECYCLE_FIXTURE_FILE)?;
    super::validate_fixture_runner(
        &fixture,
        "named_suite",
        Some("ak.suite.call.media_lifecycle.v1"),
    )?;
    let covers = fixture
        .get("covers_vectors")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            anyhow::anyhow!("call-state media-lifecycle fixture missing covers_vectors[]")
        })?;
    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("call-state media-lifecycle fixture missing cases[]"))?;

    for vector_id in ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS {
        if !covers
            .iter()
            .any(|entry| entry.as_str() == Some(*vector_id))
        {
            bail!("call-state media-lifecycle fixture missing covers_vectors entry {vector_id}");
        }
        if !cases.iter().any(|case| {
            case.get("vector").and_then(Value::as_str) == Some(*vector_id)
                && case
                    .get("assertions")
                    .and_then(Value::as_array)
                    .is_some_and(|assertions| !assertions.is_empty())
        }) {
            bail!("call-state media-lifecycle fixture missing asserted case {vector_id}");
        }
    }

    Ok(())
}

// ── Reason-code spelling pins (error-code-registry.json) ────────────────────
//
// Mirrors the canonical spelling. Remaining local pins cover codes not yet
// surfaced as SDK constants.

// `arkret_wire::ReasonCode::TRANSCRIPTION_DENIED` /
// `arkret_wire::ReasonCode::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED` now come from
// `arkret_wire::error_codes` (imported above) instead of local pins.

// ── Exporter-label pins (exporter-label-registry.json) ──────────────────────

// ─── §12.16 — recording_retention_lock ─────────────────────────────────────

/// Minimal retention descriptor mirroring `recording_result.retention`.
#[derive(Clone, Debug)]
struct RetentionState {
    audit_lock: bool,
    retention_expired: bool,
    deletion_trigger: &'static str,
}

/// Audit-lock precedence: a delete is permitted only when the audit lock is
/// clear AND the retention TTL has elapsed under a `retention_expiry` trigger.
/// An active audit lock blocks deletion regardless of TTL → `legal_hold_active`.
fn try_delete_recording(state: &RetentionState) -> std::result::Result<(), &'static str> {
    if state.audit_lock {
        return Err(arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE);
    }
    if !state.retention_expired || state.deletion_trigger != "retention_expiry" {
        return Err("retention_active");
    }
    Ok(())
}

/// Entering capture requires the recording-start result to confirm consent.
fn capture_consent_ok(consent_confirmed: bool) -> std::result::Result<(), &'static str> {
    if consent_confirmed {
        Ok(())
    } else {
        Err(arkret_wire::ReasonCode::RECORDING_CONSENT_REQUIRED)
    }
}

pub fn run_recording_retention_lock_vector() -> Result<()> {
    if arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE != "legal_hold_active" {
        bail!("arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE spelling drifted: legal_hold_active");
    }

    // Step 2 — delete before TTL with audit_lock set → legal_hold_active.
    let locked_before = RetentionState {
        audit_lock: true,
        retention_expired: false,
        deletion_trigger: "retention_expiry",
    };
    match try_delete_recording(&locked_before) {
        Err(code) if code == arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE => {}
        other => {
            bail!("delete before TTL under audit_lock must be legal_hold_active, got {other:?}")
        }
    }

    // Step 3 — delete after TTL but audit_lock still set → legal_hold_active
    // (audit_lock takes precedence over TTL and capability).
    let locked_after = RetentionState {
        audit_lock: true,
        retention_expired: true,
        deletion_trigger: "retention_expiry",
    };
    match try_delete_recording(&locked_after) {
        Err(code) if code == arkret_wire::ReasonCode::LEGAL_HOLD_ACTIVE => {}
        other => {
            bail!("delete after TTL under audit_lock must be legal_hold_active, got {other:?}")
        }
    }

    // Step 4 — capture start without consent_confirmed.
    match capture_consent_ok(false) {
        Err(code) if code == arkret_wire::ReasonCode::RECORDING_CONSENT_REQUIRED => {}
        other => bail!("capture without consent must be recording_consent_required, got {other:?}"),
    }

    // Controls — audit_lock clear + TTL elapsed deletes; consent set captures.
    let unlocked = RetentionState {
        audit_lock: false,
        retention_expired: true,
        deletion_trigger: "retention_expiry",
    };
    try_delete_recording(&unlocked)
        .map_err(|code| anyhow::anyhow!("control delete unexpectedly rejected: {code}"))?;
    capture_consent_ok(true)
        .map_err(|code| anyhow::anyhow!("control capture unexpectedly rejected: {code}"))?;
    Ok(())
}

// ─── §12.16.1 — recording_result_artifact_shape ────────────────────────────

fn ts(value: &str) -> Timestamp {
    arkret_canonical::parse_timestamp_canonical(value).unwrap()
}

fn realm_id() -> RealmId {
    RealmId::new("ak:realm:AXvhSdy6b-PYcJNuFcYsp-gKHjg-PECuUtuV08YJYwhK").unwrap()
}

fn call_id() -> CallId {
    CallId::new("ak:call:AWRz9zKjOlGmvDeLp4ws-Eb6jsg4I5jJdj5J8o3cGYz0").unwrap()
}

fn start_event_id() -> EventId {
    EventId::new("ak:event:ARHMhWPvHwsRKYQXNhB6wm4cESEe1fbHz6rJWPRl9wHY").unwrap()
}

// Symbolic source coordinates for pure wire vectors, not accepted native facts.
// The result guard names the pending artifact axis, not the stop FSM axis.
fn pending_artifact_commit_id() -> StreamCommitId {
    StreamCommitId::from_digest([0x71; 32])
}

fn stop_event_id() -> EventId {
    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x72; 32])
}

fn hash(ch: char) -> Hash {
    Hash::new(format!("sha256:{}", ch.to_string().repeat(64))).unwrap()
}

fn valid_recording_artifact() -> CallRecordingArtifact {
    let recording_id =
        CallRecordingId::new("rtc-recording-019a7360-0000-7000-8000-000000000002").unwrap();
    CallRecordingArtifact {
        schema: arkret_wire::SchemaId::CALL_RECORDING_ARTIFACT_V1.to_owned(),
        scope_ref: arkret_wire::ScopeRef::realm(realm_id()),
        call_id: call_id(),
        recording_id: recording_id.clone(),
        recording_start_event_id: start_event_id(),
        // The content-addressed blob ref is the only ciphertext digest carrier
        // the artifact has (`conformance/encoding.md` §4.0.1); there is no
        // sibling content_digest or ciphertext_digest beside it.
        blob_ref: BlobRef::from_digest(arkret_canonical::DigestSuite::Sha256, [0xaa; 32]),
        // One full 1 MiB plaintext segment plus its 16-byte AEAD tag.
        size_bytes: 1_048_592,
        duration_ms: 42_000,
        media_type: "video/mp4".to_owned(),
        encryption: CallRecordingEncryption {
            key_commitment: arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"Recording shape fixture")).unwrap(),
            encryption_algorithm:
                CallRecordingEncryptionAlgorithm::MlsExporterAeadXchacha20poly1305Stream,
            exporter_label: ExporterLabelId::RTC_RECORDING_KEY_V1.to_owned(),
            context: CallRecordingEncryptionContext {
                scope_ref: arkret_wire::ScopeRef::realm(realm_id()),
                call_id: call_id(),

                recording_id,
                origin:arkret_models_collaboration::events_payloads::call::CaptureOrigin::MediaService{focus_handle:"fra-1".into(),media_service_id:DidCoreId::new("ak:did_core:web:recorder.example").unwrap()},
                recording_start_event_id: start_event_id(),
            },
            key_ref: EncryptedAttachmentKeyRef {
                algorithm: EncryptedAttachmentKeyAlgorithm::Mls,
                group_state_ref: EncryptedAttachmentGroupStateRef::Event(EventId::from_digest(
                    arkret_canonical::DigestSuite::Sha256,
                    [0x73; 32],
                )),
            },
            // Fixed descriptor bytes only: this vector does not encrypt media.
            nonce_prefix: Base64UrlString::new(arkret_canonical::base64url_encode([0x74; 19]))
                .unwrap(),
            segment_bytes: 1_048_576,
        },
        retention_policy_id: Some(
            PolicyId::new("ak:policy:019a7360-0000-7000-8000-000000000005").unwrap(),
        ),
        retention: CallRecordingRetention {
            retention_expires_at: Some(ts("2026-06-20T00:00:00.000Z")),
            deletion_trigger: Some(CallRecordingDeletionTrigger::RetentionExpiry),
            audit_lock: Some(false),
            consent_confirmed: Some(true),
        },
        produced_by: arkret_models_collaboration::events_payloads::call::CaptureProducer::MediaService{service_id:DidCoreId::new("ak:did_core:web:recorder.example").unwrap()},
        recording_initiator_capability_ref: Some(GrantId::new(
            "ak:grant:AY8a0-KhSVbHOk2IStjbvFlEdGofW0ZyqMsOoZu6_Cqv",
        )
        .unwrap()),
        created_at: ts("2026-06-19T00:00:00.000Z"),
        deletion_audit: None,
    }
}

fn completed_deletion_audit() -> CallRecordingDeletionAudit {
    CallRecordingDeletionAudit {
        trigger: CallRecordingDeletionTrigger::RetentionExpiry,
        status: CallRecordingDeletionStatus::Completed,
        requested_by: None,
        trigger_event_id: None,
        requested_at: ts("2026-06-20T00:00:00.000Z"),
        completed_at: Some(ts("2026-06-20T00:00:01.000Z")),
        erasure_receipt_ref: Some("ak:receipt:019a7360-0000-7000-8000-000000000007".to_owned()),
        legal_hold_ref: None,
        failure_reason_code: None,
    }
}

fn ready_call_state_payload(artifact: Option<CallRecordingArtifact>) -> CallStatePayload {
    CallStatePayload {
        call_id: call_id(),
        state_transition: None,
        focus: None,
        recording_transition: Some(CallRecordingTransition {
            recording_id: CallRecordingId::new(
                "rtc-recording-019a7360-0000-7000-8000-000000000002",
            )
            .unwrap(),
            from: arkret_models_collaboration::events_payloads::call::CallRecordingTransitionFrom::Stopped,
            to: CallRecordingState::Ready,
            expected_commit_id: Some(pending_artifact_commit_id()),
            timeout_basis: None,
            capture_metadata: Some(
                artifact
                    .map(CallRecordingMetadata::ready)
                    .unwrap_or_default(),
            ),
        }),
        transcript_transition: None,
        roster_delta: None,
        moderation_delta: None,
    }
}

fn value_has_backend_direct_ref(value: &Value) -> bool {
    match value {
        Value::String(value) => {
            let lower = value.to_ascii_lowercase();
            lower.contains("http://")
                || lower.contains("https://")
                || lower.contains("s3://")
                || lower.contains("gs://")
                || lower.contains("s3.amazonaws.com")
                || lower.contains("storage.googleapis.com")
                || lower.contains("livekit")
        }
        Value::Array(values) => values.iter().any(value_has_backend_direct_ref),
        Value::Object(object) => object.iter().any(|(key, value)| {
            matches!(
                key.as_str(),
                "url" | "download_url" | "recording_url" | "destination" | "external_url"
            ) || value_has_backend_direct_ref(value)
        }),
        _ => false,
    }
}

fn evaluate_recording_result_artifact_shape(value: Value) -> std::result::Result<(), &'static str> {
    if value_has_backend_direct_ref(&value) {
        return Err(arkret_wire::ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED);
    }
    let payload: CallStatePayload =
        serde_json::from_value(value).map_err(|_| arkret_wire::ErrorCode::SCHEMA_VIOLATION)?;
    payload.validate_recording_result_artifact()?;
    if payload
        .recording_transition
        .as_ref()
        .is_none_or(|transition| transition.to != CallRecordingState::Ready)
    {
        return Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
    }
    Ok(())
}

// Deletion is a separate service audit, never a rewrite of the accepted Ready event.
fn validate_completed_deletion(
    ready: &CallRecordingArtifact,
    audit: Option<&CallRecordingDeletionAudit>,
) -> std::result::Result<(), &'static str> {
    let audit = audit.ok_or(arkret_wire::ErrorCode::SCHEMA_VIOLATION)?;
    if audit.status != CallRecordingDeletionStatus::Completed
        || audit
            .erasure_receipt_ref
            .as_deref()
            .is_none_or(str::is_empty)
        || Some(audit.trigger) != ready.retention.deletion_trigger
    {
        return Err(arkret_wire::ErrorCode::SCHEMA_VIOLATION);
    }
    Ok(())
}

pub fn run_recording_result_artifact_shape_vector() -> Result<()> {
    if arkret_wire::SchemaId::CALL_RECORDING_ARTIFACT_V1 != "ak.schema.call_recording_artifact.v1" {
        bail!(
            "CallRecordingArtifact schema spelling drifted: {}",
            arkret_wire::SchemaId::CALL_RECORDING_ARTIFACT_V1
        );
    }
    if arkret_wire::ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED
        != "recording_artifact_pipeline_bypassed"
    {
        bail!(
            "arkret_wire::ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED spelling drifted: recording_artifact_pipeline_bypassed"
        );
    }

    let valid = valid_recording_artifact();
    valid.validate()?;
    if arkret_models_collaboration::events_payloads::call::recording_stream_geometry(
        valid.size_bytes,
        valid.encryption.segment_bytes,
    )? != (1_048_576, 1)
    {
        bail!("recording wire fixture lost its exact ciphertext STREAM geometry");
    }
    evaluate_recording_result_artifact_shape(serde_json::to_value(ready_call_state_payload(
        Some(valid.clone()),
    ))?)
    .map_err(|code| anyhow::anyhow!("valid recording control rejected before mutations: {code}"))?;

    match evaluate_recording_result_artifact_shape(serde_json::to_value(ready_call_state_payload(
        None,
    ))?) {
        Err(code) if code == arkret_wire::ErrorCode::SCHEMA_VIOLATION => {}
        other => bail!("ready recording without artifact must be schema_violation, got {other:?}"),
    }

    let mut direct_result =
        serde_json::to_value(ready_call_state_payload(Some(valid_recording_artifact()))).unwrap();
    direct_result["recording_transition"]["capture_metadata"]["recording_url"] =
        json!("https://s3.amazonaws.com/bucket/recording.mp4");
    match evaluate_recording_result_artifact_shape(direct_result) {
        Err(code) if code == arkret_wire::ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED => {}
        other => bail!("backend direct result URL must be pipeline bypass, got {other:?}"),
    }

    let mut direct_artifact =
        serde_json::to_value(ready_call_state_payload(Some(valid_recording_artifact()))).unwrap();
    direct_artifact["recording_transition"]["capture_metadata"]["artifact"]["destination"] =
        json!("livekit://egress/recording-1");
    match evaluate_recording_result_artifact_shape(direct_artifact) {
        Err(code) if code == arkret_wire::ReasonCode::RECORDING_ARTIFACT_PIPELINE_BYPASSED => {}
        other => {
            bail!("backend direct artifact destination must be pipeline bypass, got {other:?}")
        }
    }

    let audit = completed_deletion_audit();
    cotest_test_support::wire::validate_spec_json_value(
        "schemas/call-recording-artifact.schema.json#/$defs/call_recording_deletion_audit",
        &serde_json::to_value(&audit)?,
    )?;
    validate_completed_deletion(&valid, Some(&audit))
        .map_err(|code| anyhow::anyhow!("valid service deletion audit rejected: {code}"))?;
    let mut premature = valid.clone();
    premature.deletion_audit = Some(audit.clone());
    premature.validate()?;
    match evaluate_recording_result_artifact_shape(serde_json::to_value(ready_call_state_payload(
        Some(premature),
    ))?) {
        Err(code) if code == arkret_wire::ErrorCode::SCHEMA_VIOLATION => {}
        other => bail!("Ready cannot claim a completed deletion, got {other:?}"),
    }
    let mut missing_receipt = audit;
    missing_receipt.erasure_receipt_ref = None;
    for invalid in [None, Some(&missing_receipt)] {
        match validate_completed_deletion(&valid, invalid) {
            Err(code) if code == arkret_wire::ErrorCode::SCHEMA_VIOLATION => {}
            other => bail!("completed deletion requires audit and erasure receipt, got {other:?}"),
        }
    }
    let mut invalid_artifact = valid;
    invalid_artifact.deletion_audit = Some(missing_receipt);
    if invalid_artifact.validate().is_ok() {
        bail!("the SDK accepted a deletion audit without an erasure receipt");
    }

    for terminal_from in ["ready", "failed"] {
        let mut from_terminal =
            serde_json::to_value(ready_call_state_payload(Some(valid_recording_artifact())))
                .unwrap();
        from_terminal["recording_transition"]["from"] = json!(terminal_from);
        if cotest_test_support::wire::validate_spec_json_value(
            "schemas/event-payload.schema.json#/$defs/call_state_payload",
            &from_terminal,
        )
        .is_ok()
        {
            bail!(
                "recording_transition from terminal state {terminal_from} must be schema_violation"
            );
        }
    }
    Ok(())
}

// ─── §12.17 — transcribe_lifecycle ─────────────────────────────────────────

/// Transcription requires the `ak.call.transcribe` capability.
fn transcribe_authorised(has_transcribe_cap: bool) -> std::result::Result<(), &'static str> {
    if has_transcribe_cap {
        Ok(())
    } else {
        Err(arkret_wire::ReasonCode::TRANSCRIPTION_DENIED)
    }
}

/// Transcript artifacts MUST use the dedicated `ak.rtc.transcript_key.v1`
/// label with a non-empty Context; reusing the SFrame / recording label or an
/// empty Context fails closed with `transcription_artifact_pipeline_bypassed`.
fn transcript_key_source_ok(
    label: &str,
    context_fields: &[&str],
) -> std::result::Result<(), &'static str> {
    if label != ExporterLabelId::RTC_TRANSCRIPT_KEY_V1 {
        return Err(arkret_wire::ReasonCode::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED);
    }
    if context_fields.is_empty() {
        return Err(arkret_wire::ReasonCode::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED);
    }
    Ok(())
}

pub fn run_transcribe_lifecycle_vector() -> Result<()> {
    let reference = valid_recording_artifact();
    let start_value = json!({
        "call_id": call_id().to_string(),
        "recording_id": "transcript-019a7360-0000-7000-8000-000000000002",
        "capture_producer":{"kind":"media_service","service_id":"ak:did_core:web:recorder.example"},
        "capture_kind": "transcript",
        "recording_media_kind": "audio",
        "visible_notice": true,
        "capture_metadata": {
            "key_ref": reference.encryption.key_ref,
            "retention": {
                "consent_confirmed": true
            }
        }
    });
    let start_payload = serde_json::from_value::<CallRecordingStartPayload>(start_value.clone())
        .map_err(|error| anyhow::anyhow!("valid transcript start rejected: {error}"))?;
    start_payload
        .validate()
        .map_err(|error| anyhow::anyhow!("valid transcript start rejected: {error}"))?;
    let mut missing_mode = start_value.clone();
    missing_mode
        .as_object_mut()
        .unwrap()
        .remove("recording_media_kind");
    if serde_json::from_value::<CallRecordingStartPayload>(missing_mode).is_ok() {
        bail!("recording start without mode must be schema_violation");
    }
    let mut noncanonical_recording_id = start_value;
    noncanonical_recording_id["recording_id"] = json!("transcript id");
    if serde_json::from_value::<CallRecordingStartPayload>(noncanonical_recording_id).is_ok() {
        bail!("recording start with noncanonical recording_id must be schema_violation");
    }

    // Step 1 — transcribe without capability is denied.
    match transcribe_authorised(false) {
        Err(code) if code == arkret_wire::ReasonCode::TRANSCRIPTION_DENIED => {}
        other => bail!("transcribe without cap must be transcription_denied, got {other:?}"),
    }
    transcribe_authorised(true)
        .map_err(|code| anyhow::anyhow!("authorised transcribe unexpectedly denied: {code}"))?;

    // Step 2 — reusing the SFrame label or empty Context is bypass.
    for (label, context) in [
        (ExporterLabelId::RTC_FRAME_KEY_V1, &["realm_id"][..]),
        (ExporterLabelId::RTC_RECORDING_KEY_V1, &["realm_id"][..]),
        (ExporterLabelId::RTC_TRANSCRIPT_KEY_V1, &[][..]),
    ] {
        match transcript_key_source_ok(label, context) {
            Err(code)
                if code == arkret_wire::ReasonCode::TRANSCRIPTION_ARTIFACT_PIPELINE_BYPASSED => {}
            other => bail!(
                "transcript key reuse ({label}, {context:?}) must be \
                 transcription_artifact_pipeline_bypassed, got {other:?}"
            ),
        }
    }

    // Step 3 — dedicated label + full Context is accepted.
    let transcript_context = [
        "scope_ref",
        "call_id",
        "focus_handle",
        "recording_id",
        "media_service_id",
        "transcript_start_event_id",
    ];
    transcript_key_source_ok(ExporterLabelId::RTC_TRANSCRIPT_KEY_V1, &transcript_context)
        .map_err(|code| anyhow::anyhow!("control transcript key unexpectedly rejected: {code}"))?;

    use arkret_models_collaboration::events_payloads::call::{
        CallTranscriptArtifact, CallTranscriptEncryption, CallTranscriptEncryptionContext,
    };
    let transcript_artifact = CallTranscriptArtifact {
        schema: CallTranscriptArtifact::SCHEMA.into(),
        scope_ref: reference.scope_ref.clone(),
        call_id: reference.call_id.clone(),
        recording_id: start_payload.recording_id.clone(),
        transcript_start_event_id: start_event_id(),
        blob_ref: reference.blob_ref,
        size_bytes: reference.size_bytes,
        media_type: "text/vtt".into(),
        language: Some("en-US".into()),
        encryption: CallTranscriptEncryption {
            key_commitment: arkret_wire::Hash::new(arkret_canonical::sha256_digest(
                b"Transcript shape fixture",
            ))
            .unwrap(),
            encryption_algorithm: reference.encryption.encryption_algorithm,
            exporter_label: ExporterLabelId::RTC_TRANSCRIPT_KEY_V1.into(),
            context: CallTranscriptEncryptionContext {
                scope_ref: reference.scope_ref,
                call_id: reference.call_id,
                origin: reference.encryption.context.origin,
                recording_id: start_payload.recording_id.clone(),
                transcript_start_event_id: start_event_id(),
            },
            key_ref: reference.encryption.key_ref,
            nonce_prefix: reference.encryption.nonce_prefix,
            segment_bytes: reference.encryption.segment_bytes,
        },
        retention_policy_id: reference.retention_policy_id,
        retention: reference.retention,
        produced_by: reference.produced_by,
        transcript_initiator_capability_ref: reference.recording_initiator_capability_ref,
        created_at: reference.created_at,
        deletion_audit: None,
    };
    let ready = CallStatePayload {
        call_id: call_id(),
        state_transition: None,
        focus: None,
        recording_transition: None,
        transcript_transition: Some(CallTranscriptTransition {
            recording_id: CallRecordingId::new("transcript-019a7360-0000-7000-8000-000000000002")
                .unwrap(),
            from: arkret_models_collaboration::events_payloads::call::CallTranscriptTransitionFrom::Stopped,
            to: CallTranscriptState::Ready,
            expected_commit_id: Some(pending_artifact_commit_id()),
            timeout_basis: None,
            capture_metadata: Some(CallTranscriptMetadata {
                artifact: Some(transcript_artifact),
                key_ref: None,
                retention: None,
                transcript_start_event_id: None,
                transcript_stop_event_id: None,
                failure_reason_code: None,
            }),
        }),
        roster_delta: None,
        moderation_delta: None,
    };
    ready
        .validate_transcript_result_storage()
        .map_err(|code| anyhow::anyhow!("typed transcript result unexpectedly rejected: {code}"))?;

    // Mutate only the prohibited backend field on the complete valid result.
    let mut bypass = serde_json::to_value(&ready)?;
    bypass["transcript_transition"]["capture_metadata"]["transcript_artifact_url"] =
        json!("https://backend.example/transcript.vtt");
    if serde_json::from_value::<CallStatePayload>(bypass).is_ok() {
        bail!("transcript_result must reject backend-hosted artifact URLs");
    }

    let failed = json!({
        "call_id": call_id().to_string(),
        "transcript_transition": {
            "recording_id": "transcript-019a7360-0000-7000-8000-000000000002",
            "from": "stopped",
            "to": "failed",
            "expected_commit_id": pending_artifact_commit_id(),
            "capture_metadata": {
                "transcript_start_event_id": start_event_id(),
                "transcript_stop_event_id": stop_event_id(),
                "failure_reason_code": "storage_failed"
            }
        }
    });
    let failed_payload: CallStatePayload = serde_json::from_value(failed.clone())
        .map_err(|error| anyhow::anyhow!("registered transcript failure rejected: {error}"))?;
    failed_payload
        .validate_transcript_result_storage()
        .map_err(|code| anyhow::anyhow!("registered transcript failure invalid: {code}"))?;
    let mut unknown_failure = failed;
    unknown_failure["transcript_transition"]["capture_metadata"]["failure_reason_code"] =
        json!("vendor_timeout");
    if serde_json::from_value::<CallStatePayload>(unknown_failure).is_ok() {
        bail!("unregistered transcript failure reason must be schema_violation");
    }

    for terminal_from in ["ready", "failed"] {
        let mut from_terminal = serde_json::to_value(&ready)?;
        from_terminal["transcript_transition"]["from"] = json!(terminal_from);
        if cotest_test_support::wire::validate_spec_json_value(
            "schemas/event-payload.schema.json#/$defs/call_state_payload",
            &from_terminal,
        )
        .is_ok()
        {
            bail!(
                "transcript_transition from terminal state {terminal_from} must be schema_violation"
            );
        }
    }

    // The three labels are mutually distinct (no cross-label reuse).
    if ExporterLabelId::RTC_FRAME_KEY_V1 == ExporterLabelId::RTC_RECORDING_KEY_V1
        || ExporterLabelId::RTC_FRAME_KEY_V1 == ExporterLabelId::RTC_TRANSCRIPT_KEY_V1
        || ExporterLabelId::RTC_RECORDING_KEY_V1 == ExporterLabelId::RTC_TRANSCRIPT_KEY_V1
    {
        bail!("exporter labels must be mutually distinct");
    }
    Ok(())
}

// ─── §12.18 — moderator_kick_ban ───────────────────────────────────────────

/// An effective moderation OR-Set value. A missing `device_id` encodes an
/// actor-wide ban.
#[derive(Clone, Debug)]
struct RemovedParticipant {
    actor_id: &'static str,
    device_id: Option<&'static str>,
}

/// A moderator action requires `ak.call.moderate`.
fn moderation_authorised(has_moderate_cap: bool) -> std::result::Result<(), &'static str> {
    if has_moderate_cap {
        Ok(())
    } else {
        Err(arkret_wire::ReasonCode::CALL_MODERATION_UNAUTHORISED)
    }
}

/// Token re-issue is gated on the effective moderation OR-Set: a kicked device
/// `(actor, device)` is refused, and a banned actor (device_id omitted) is
/// refused for any device. A non-removed device of an un-banned actor passes.
fn token_reissue_allowed(
    removed: &[RemovedParticipant],
    actor_id: &str,
    device_id: &str,
) -> std::result::Result<(), &'static str> {
    for entry in removed {
        if entry.actor_id != actor_id {
            continue;
        }
        match entry.device_id {
            // Actor-wide ban: every device of this actor is refused.
            None => return Err(arkret_wire::ReasonCode::CALL_PARTICIPANT_REMOVED),
            // Device-scoped kick: only the named device is refused.
            Some(removed_device) if removed_device == device_id => {
                return Err(arkret_wire::ReasonCode::CALL_PARTICIPANT_REMOVED);
            }
            Some(_) => {}
        }
    }
    Ok(())
}

pub fn run_moderator_kick_ban_vector() -> Result<()> {
    // Step 1 — moderation without ak.call.moderate is unauthorised.
    match moderation_authorised(false) {
        Err(code) if code == arkret_wire::ReasonCode::CALL_MODERATION_UNAUTHORISED => {}
        other => {
            bail!("moderation without cap must be call_moderation_unauthorised, got {other:?}")
        }
    }
    moderation_authorised(true)
        .map_err(|code| anyhow::anyhow!("authorised moderation unexpectedly denied: {code}"))?;

    // Step 2 — kicked device is refused on re-issue, but a fresh join from the
    // same actor on a different device is NOT blocked by a device-scoped kick.
    let kicked = [RemovedParticipant {
        actor_id: "ak:did_core:web:bob.example",
        device_id: Some("ak:device:bob-1"),
    }];
    match token_reissue_allowed(&kicked, "ak:did_core:web:bob.example", "ak:device:bob-1") {
        Err(code) if code == arkret_wire::ReasonCode::CALL_PARTICIPANT_REMOVED => {}
        other => bail!("kicked device re-issue must be call_participant_removed, got {other:?}"),
    }
    token_reissue_allowed(&kicked, "ak:did_core:web:bob.example", "ak:device:bob-2")
        .map_err(|code| anyhow::anyhow!("same-actor new device must rejoin after kick: {code}"))?;

    // Step 3/4 — a banned actor (device_id omitted) is refused for any device.
    let banned = [RemovedParticipant {
        actor_id: "ak:did_core:web:bob.example",
        device_id: None,
    }];
    for device in ["ak:device:bob-1", "ak:device:bob-2"] {
        match token_reissue_allowed(&banned, "ak:did_core:web:bob.example", device) {
            Err(code) if code == arkret_wire::ReasonCode::CALL_PARTICIPANT_REMOVED => {}
            other => bail!(
                "banned actor re-issue ({device}) must be call_participant_removed, got {other:?}"
            ),
        }
    }

    // Control — an unrelated actor is not gated.
    token_reissue_allowed(
        &banned,
        "ak:did_core:web:carol.example",
        "ak:device:carol-1",
    )
    .map_err(|code| anyhow::anyhow!("unrelated actor unexpectedly gated: {code}"))?;
    Ok(())
}

// ─── §12.19 — p2p_to_sfu_upgrade ───────────────────────────────────────────

/// P2P calls MUST converge to SFU once the active leg exceeds two; mode MUST
/// NOT auto-downgrade back to p2p within the same lifecycle.
fn resolve_mode(initial_mode: &str, active_participants: usize) -> &'static str {
    if initial_mode == "p2p" && active_participants > 2 {
        "sfu"
    } else if initial_mode == "p2p" {
        "p2p"
    } else {
        "sfu"
    }
}

pub fn run_p2p_to_sfu_upgrade_vector() -> Result<()> {
    // Step 1 — third active participant forces SFU; 3 participants MUST NOT be
    // carried over P2P / mesh.
    if resolve_mode("p2p", 3) != "sfu" {
        bail!("p2p with 3 active participants must upgrade to sfu");
    }
    // Step 3 — falling back to 2 does NOT auto-downgrade an already-sfu call.
    if resolve_mode("sfu", 2) != "sfu" {
        bail!("sfu must not auto-downgrade to p2p when participants fall to 2");
    }
    // Two-party p2p stays p2p.
    if resolve_mode("p2p", 2) != "p2p" {
        bail!("two-party p2p must stay p2p");
    }
    Ok(())
}

/// Suite entry point — runs all 5 call-state media-lifecycle vectors back to
/// back. One failure stops the run with full context.
pub fn run_call_state_media_lifecycle_vector_suite() -> Result<()> {
    run_call_media_lifecycle_suite().map(|_| ())
}

/// Named-suite entrypoint. Each canonical fixture case is dispatched to the
/// exact typed SDK vector runner named by the fixture; unknown, reordered, or
/// assertion-free cases fail closed.
pub fn run_call_media_lifecycle_suite() -> Result<super::SuiteExecutionResult> {
    validate_call_state_media_lifecycle_fixture_metadata()?;
    if ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS.len() != 5 {
        bail!(
            "expected 5 call_state media-lifecycle vector ids, got {}",
            ALL_CALL_STATE_MEDIA_LIFECYCLE_VECTOR_IDS.len()
        );
    }
    let fixture = super::load_fixture_value(CALL_STATE_MEDIA_LIFECYCLE_FIXTURE_FILE)?;
    if fixture
        .pointer("/runner/entrypoint")
        .and_then(Value::as_str)
        != Some(CALL_MEDIA_LIFECYCLE_ENTRYPOINT)
    {
        bail!("call-state media-lifecycle named-suite entrypoint drifted");
    }
    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("call-state media-lifecycle fixture missing cases[]"))?;
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("media-lifecycle case missing name"))?;
        let vector_id = case
            .get("vector")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("media-lifecycle case {name} missing vector"))?;
        let runner = case
            .get("runner")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("media-lifecycle case {name} missing runner"))?;
        let (expected_vector, expected_runner, execute): (&str, &str, fn() -> Result<()>) =
            match name {
                "recording_retention_lock" => (
                    VECTOR_ID_RECORDING_RETENTION_LOCK,
                    "cotest::conformance::call_state_media_lifecycle::run_recording_retention_lock_vector",
                    run_recording_retention_lock_vector,
                ),
                "recording_result_artifact_shape" => (
                    VECTOR_ID_RECORDING_RESULT_ARTIFACT_SHAPE,
                    "cotest::conformance::call_state_media_lifecycle::run_recording_result_artifact_shape_vector",
                    run_recording_result_artifact_shape_vector,
                ),
                "transcribe_lifecycle" => (
                    VECTOR_ID_TRANSCRIBE_LIFECYCLE,
                    "cotest::conformance::call_state_media_lifecycle::run_transcribe_lifecycle_vector",
                    run_transcribe_lifecycle_vector,
                ),
                "moderator_kick_ban" => (
                    VECTOR_ID_MODERATOR_KICK_BAN,
                    "cotest::conformance::call_state_media_lifecycle::run_moderator_kick_ban_vector",
                    run_moderator_kick_ban_vector,
                ),
                "p2p_to_sfu_upgrade" => (
                    VECTOR_ID_P2P_TO_SFU_UPGRADE,
                    "cotest::conformance::call_state_media_lifecycle::run_p2p_to_sfu_upgrade_vector",
                    run_p2p_to_sfu_upgrade_vector,
                ),
                other => bail!("unknown call-state media-lifecycle case {other}"),
            };
        if vector_id != expected_vector || runner != expected_runner {
            bail!("media-lifecycle case {name} dispatch metadata drifted");
        }
        execute()?;
        let assertions = case
            .get("assertions")
            .and_then(Value::as_array)
            .map(Vec::len)
            .filter(|count| *count > 0)
            .ok_or_else(|| anyhow::anyhow!("media-lifecycle case {name} has no assertions"))?;
        results.push(super::CaseExecutionResult {
            case_id: name.to_owned(),
            assertions,
        });
    }
    Ok(super::SuiteExecutionResult {
        entrypoint: CALL_MEDIA_LIFECYCLE_ENTRYPOINT,
        fixture: CALL_STATE_MEDIA_LIFECYCLE_FIXTURE_FILE,
        cases: results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_five_call_state_media_lifecycle_vectors_run_clean() {
        let execution = run_call_media_lifecycle_suite().unwrap();
        assert_eq!(execution.cases.len(), 5);
        assert!(execution.cases.iter().all(|case| case.assertions > 0));
    }
}
