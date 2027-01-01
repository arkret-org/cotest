//! Executable WebRTC plaintext-media downgrade conformance suite.
//!
//! This drives Inkson's production `join_call_media` authorization object.
//! The same opaque authorization gates token exchange and the single
//! MLS-exporter-backed frame-key publication point; this is not a fixture
//! reference implementation.

mod scope_matrix;

use std::cell::Cell;

use anyhow::{Result, anyhow, ensure};
use arkret_crypto::sframe::MlsExporterSource;
use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_models_kernel::governance::plaintext_visibility::{
    PlaintextServiceVisibility, PlaintextVisibleService, PlaintextVisibleServiceKind,
};
use arkret_wire::PlaintextDataClassKind;
use inkson::media::rtc::{
    DesiredMedia, MediaGovernanceEvidence, MediaJoinRequest, RtcClientError, authorize_media_join,
};

use super::{
    CaseExecutionResult, SuiteExecutionResult, fixture_runner_entrypoint, load_fixture_value,
    required_field, required_str, value_array,
};

const FIXTURE: &str = "webrtc-media-plaintext-fixture.json";
pub const WEBRTC_MEDIA_PLAINTEXT_ENTRYPOINT: &str = "ak.suite.webrtc.media_plaintext_downgrade.v1";
const REALM_ID: &str = "ak:realm:AVxu7KCm9qmiOqakDKBXUia9rbZ3NBurP875XbqG1rbs";
const CALL_ID: &str = "ak:call:AYf05kF8z4cSo8r6qmqXgu4KPuv2YtKBlsE00FOmblaz";
const CALL_EPOCH: u64 = 7;
const PARTICIPANT_ID: &str = "ak:rtc_participant:00000000-0000-7000-8000-000000000001";

struct CountingExporter {
    calls: Cell<usize>,
}

impl CountingExporter {
    fn new() -> Self {
        Self {
            calls: Cell::new(0),
        }
    }

    fn calls(&self) -> usize {
        self.calls.get()
    }
}

impl MlsExporterSource for CountingExporter {
    fn verify_call_epoch(
        &self,
        parent: &arkret_wire::ScopeRef,
        call: &arkret_wire::CallId,
        epoch: u64,
    ) -> arkret_crypto::Result<()> {
        if matches!(parent, arkret_wire::ScopeRef::Realm { realm_id } if realm_id.as_str() == REALM_ID)
            && call.as_str() == CALL_ID
            && epoch == CALL_EPOCH
        {
            Ok(())
        } else {
            Err(arkret_crypto::Error::Protocol(
                "media exporter scope differs from the fixture Call epoch".into(),
            ))
        }
    }

    fn export_secret(
        &self,
        _label: &str,
        _context: &[u8],
        length: usize,
    ) -> arkret_crypto::Result<zeroize::Zeroizing<Vec<u8>>> {
        self.calls.set(self.calls.get() + 1);
        Ok(zeroize::Zeroizing::new(vec![0xa5; length]))
    }
}

pub fn run_webrtc_media_plaintext_suite() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(
        fixture_runner_entrypoint(&fixture)? == WEBRTC_MEDIA_PLAINTEXT_ENTRYPOINT,
        "WebRTC plaintext-media entrypoint drifted"
    );
    let cases = value_array(required_field(&fixture, "cases")?, "cases")?;
    ensure!(
        cases.len() == 6,
        "WebRTC plaintext-media suite must have six cases"
    );

    let exporter = CountingExporter::new();
    let mut results = Vec::with_capacity(cases.len());

    assert_case_contract(
        &cases[0],
        "realm_policy_has_not_authorized_media_decryption",
        "reject",
        Some("media_plaintext_service_not_authorised"),
    )?;
    let missing_policy = media_join_request(false, true, true)?;
    assert_rejection(
        &missing_policy,
        &exporter,
        RtcClientError::MediaPlaintextServiceNotAuthorised,
    )?;
    results.push(case_result(&cases[0], 3)?);

    assert_case_contract(
        &cases[1],
        "sfu_service_did_absent_from_plaintext_visible_services",
        "reject",
        Some("media_plaintext_service_not_authorised"),
    )?;
    let missing_allowlist = media_join_request(true, false, true)?;
    assert_rejection(
        &missing_allowlist,
        &exporter,
        RtcClientError::MediaPlaintextServiceNotAuthorised,
    )?;
    results.push(case_result(&cases[1], 3)?);

    assert_case_contract(
        &cases[2],
        "the_required_plaintext_warning_was_not_shown",
        "reject",
        Some("media_plaintext_warning_required"),
    )?;
    let missing_warning = media_join_request(true, true, false)?;
    assert_rejection(
        &missing_warning,
        &exporter,
        RtcClientError::MediaPlaintextWarningRequired,
    )?;
    results.push(case_result(&cases[2], 3)?);

    assert_case_contract(
        &cases[3],
        "no_media_key_is_published_on_any_of_the_three_refusals",
        "accept",
        None,
    )?;
    ensure!(
        exporter.calls() == 0,
        "a refused join reached the media-key exporter"
    );
    results.push(case_result(&cases[3], 3)?);

    assert_case_contract(
        &cases[4],
        "a_fully_authorized_join_publishes_the_media_key",
        "accept",
        None,
    )?;
    publish_key(&exporter)?;
    ensure!(
        exporter.calls() == 1,
        "authorized join did not publish exactly one media key"
    );
    results.push(case_result(&cases[4], 3)?);

    assert_case_contract(
        &cases[5],
        "independent_parent_and_call_mls_bootstrap_media_and_capture_matrix",
        "accept",
        None,
    )?;
    let assertions = scope_matrix::execute(&fixture, &cases[5])?;
    results.push(case_result(&cases[5], assertions)?);

    let execution = SuiteExecutionResult {
        entrypoint: WEBRTC_MEDIA_PLAINTEXT_ENTRYPOINT,
        fixture: FIXTURE,
        cases: results,
    };
    execution.assert_complete_against(&fixture)?;
    Ok(execution)
}

fn publish_key(exporter: &CountingExporter) -> Result<()> {
    let authorized = media_join_request(true, true, true)?;
    let permit = authorize_media_join(&authorized).map_err(|error| anyhow!(error.as_wire()))?;
    let key = permit
        .publish_frame_key(
            exporter,
            PARTICIPANT_ID,
            &arkret_wire::DeviceId::new("ak:device:01904100-0000-7000-8000-000000000047")?,
        )
        .map_err(|error| anyhow!(error.as_wire()))?;
    ensure!(
        key.len() == 32,
        "authorized media frame key is not 32 bytes"
    );
    Ok(())
}

fn assert_rejection(
    request: &MediaJoinRequest,
    exporter: &CountingExporter,
    expected: RtcClientError,
) -> Result<()> {
    let calls_before = exporter.calls();
    let actual = match authorize_media_join(request) {
        Ok(_) => anyhow::bail!("decrypting media join unexpectedly passed its governance gate"),
        Err(error) => error,
    };
    ensure!(
        actual == expected,
        "wrong media join refusal: {}",
        actual.as_wire()
    );
    ensure!(
        exporter.calls() == calls_before,
        "refused media join published a frame key"
    );
    Ok(())
}

fn media_join_request(
    policy_authorized: bool,
    service_allowlisted: bool,
    warning_acknowledged: bool,
) -> Result<MediaJoinRequest> {
    let realm_id = arkret_wire::RealmId::new(REALM_ID.to_owned())?;
    let call_scope = arkret_wire::ScopeRef::call(
        arkret_wire::ScopeRef::Realm { realm_id },
        arkret_wire::CallId::new(CALL_ID.to_owned())?,
    )?;
    let governance_binding = MlsGovernanceBindingPayload::new(
        call_scope,
        Some(arkret_wire::EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x42; 32],
        )),
        CALL_EPOCH - 1,
        CALL_EPOCH,
        3,
    )?;
    let policy_bundle_payload = Some(serde_json::json!({
        "policy_revision": 3,
        "media_service_decryption_allowed": policy_authorized
    }));
    let media_service_id = arkret_wire::DidCoreId::new("ak:did_core:web:media.example".to_owned())?;
    let plaintext_visible_services = service_allowlisted.then(|| {
        vec![PlaintextVisibleService::new(
            media_service_id,
            PlaintextVisibleServiceKind::MediaService,
            vec![PlaintextDataClassKind::MediaPlaintext],
            vec!["video_transcoding".to_owned()],
            PlaintextServiceVisibility::PrivatePlaintext,
        )]
    });
    Ok(MediaJoinRequest {
        account_id: arkret_wire::AccountId::new(
            arkret_wire::DidCoreId::new("ak:did_core:web:alice.example").unwrap(),
            arkret_wire::DidCoreId::new("ak:did_core:web:station.example").unwrap(),
        ),
        join_context: Some(arkret_models_collaboration::call_invitation::CallMediaJoinContext::Voluntary(
            arkret_models_collaboration::call_invitation::CallVoluntaryJoinContext {
                kind:
                    arkret_models_collaboration::call_invitation::CallVoluntaryJoinKind::Voluntary,
                created_at: arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
                expires_at: arkret_canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30),
                ),
                nonce: arkret_canonical::base64url_encode([71u8; 32]),
                proof: Some(arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof {
                    verification_method: arkret_wire::DidUrl::new("did:web:alice.example#device").unwrap(),
                    signature: "unused_by_plaintext_policy_gate".to_owned(),
                }),
            },
        )),
        realm_id: REALM_ID.to_owned(),
        call_id: CALL_ID.to_owned(),
        actor_id: "ak:did_core:web:alice.example".to_owned(),
        device_id: "ak:device:01904100-0000-7000-8000-000000000005".to_owned(),
        focus_handle: "fra-1".to_owned(),
        epoch_id: CALL_EPOCH,
        desired_media: DesiredMedia::audio_video(),
        media_service_ids: vec!["ak:did_core:web:media.example".to_owned()],
        verified_media_bindings: Vec::new(),
        governance_evidence: Some(MediaGovernanceEvidence {
            is_sidecar: false,
            governance_binding,
            media_service_payload: serde_json::json!({
                "service_id": "ak:did_core:web:media.example",
                "foci": [{
                    "focus_handle": "fra-1",
                    "focus_kind": "livekit",
                    "token_endpoint": "https://media.example/_arkret/self/calls/media-tokens/issue",
                    "connect_url": "wss://media.example/livekit"
                }]
            }),
            policy_bundle_payload,
            plaintext_visible_services,
            media_plaintext_ui_confirmed: warning_acknowledged,
        }),
        media_service_decryption_requested: true,
    })
}

fn assert_case_contract(
    case: &serde_json::Value,
    name: &str,
    decision: &str,
    reason: Option<&str>,
) -> Result<()> {
    ensure!(
        required_str(case, "case_id")? == name,
        "fixture case order drifted"
    );
    ensure!(
        required_str(case, "decision")? == decision,
        "{name}: fixture decision drifted"
    );
    ensure!(
        case.get("reason").and_then(serde_json::Value::as_str) == reason,
        "{name}: fixture reason drifted"
    );
    Ok(())
}

fn case_result(case: &serde_json::Value, assertions: usize) -> Result<CaseExecutionResult> {
    Ok(CaseExecutionResult {
        case_id: required_str(case, "case_id")?.to_owned(),
        assertions,
    })
}
