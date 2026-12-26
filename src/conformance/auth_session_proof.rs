//! Auth, DID-proof, and sender-constrained session proof conformance vectors.

use anyhow::{Context, Result, anyhow, bail};
use arkret_canonical as canonical;
use arkret_canonical::Timestamp;
use arkret_identifiers::{DeviceId, DidCoreId, Hash, SessionGrantId};
use arkret_models_identity::{
    CanonicalSessionPublicJwk, STANDARD_INITIAL_SESSION_GRANT_OPERATIONS,
};
use arkret_models_kernel::session_grant_bodies::session_grant_refresh_request_digest;
use arkret_models_kernel::session_grants::{
    SessionGrantRefreshRequestBody, SessionGrantRequestBody, SessionGrantResponseBody,
    human_session_grant_intent_digest,
};
use arkret_signatures::http_signature::{
    Component, ContentDigest, ContentDigestAlgorithm, HTTP_SIGNATURE_CREATED_SKEW_SECONDS,
    HTTP_SIGNATURE_FRESHNESS_PROFILE_ID, HTTP_SIGNATURE_MAX_LIFETIME_SECONDS,
    HttpSignatureScenario, SignatureInput, SignatureVerificationPolicy, SignedRequestParts,
    canonical_message, http_signature_scenario_components, sign_message,
    verify_signed_http_message,
};
use arkret_wire::{AccountId, ProfileId, ProofContextId};
use ed25519_dalek::{SigningKey, VerifyingKey};
use jiff::SignedDuration;
use serde::Deserialize;
use serde_json::{Value, json};

use super::schema_validation_fixture::schema_valid;
use super::{
    CaseExecutionResult, SuiteExecutionResult, expected_str, required_i64, required_str,
    required_u64,
};

pub const VECTOR_ID_AUTH_SESSION_GRANT_AUDIENCE_BINDING: &str =
    "ak.vector.auth.session_grant_audience_binding.v1";
pub const VECTOR_ID_SESSION_POP_PRESENTATION: &str = "ak.vector.session.pop_presentation.v1";
pub const VECTOR_ID_SESSION_BARE_BEARER_REJECTED_PROTECTED: &str =
    "ak.vector.session.bare_bearer_rejected_protected.v1";
pub const VECTOR_ID_HTTP_SIGNATURE_FRESHNESS_BOUNDARIES: &str =
    "ak.vector.service.http_signature_freshness_window_boundaries.v1";

pub const ALL_AUTH_SESSION_PROOF_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_AUTH_SESSION_GRANT_AUDIENCE_BINDING,
    VECTOR_ID_SESSION_POP_PRESENTATION,
    VECTOR_ID_SESSION_BARE_BEARER_REJECTED_PROTECTED,
    VECTOR_ID_HTTP_SIGNATURE_FRESHNESS_BOUNDARIES,
];

const AUTH_SESSION_PROOF_FIXTURE_FILE: &str = "auth-session-proof-fixture.json";
const SESSION_GRANT_REQUEST_SCHEMA: &str =
    "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantRequestBody";
const SESSION_GRANT_OUTCOME_SCHEMA: &str =
    "schemas/service-operation-dtos.schema.json#/$defs/SessionGrantResponseBody";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthSessionProofFixture {
    runner: Value,
    covers_vectors: Vec<String>,
    security_evidence: Vec<super::SecurityEvidenceRow>,
    refresh_dispatch: Value,
    signature_recovery: Vec<Value>,
    runtime_authorization: Value,
    issuer_projection: Value,
    cases: Vec<Value>,
}

fn validate_authorization_dispatch(fixture: &AuthSessionProofFixture) -> Result<()> {
    let dispatch = &fixture.refresh_dispatch;
    if dispatch
        != &json!({
            "new_dpop_same_body": "replay",
            "station_changed": "proof_invalid",
            "expired_uncommitted": "proof_invalid",
            "resigned_after_consumption": "grant_already_consumed",
            "successor_with_old_proof": "proof_invalid",
            "successor_with_bound_proof": "rotate"
        })
    {
        bail!("refresh proof binding or consumed-grant dispatch drifted");
    }
    let runtime = &fixture.runtime_authorization;
    let facts = &runtime["facts"];
    let account: AccountId = serde_json::from_value(facts["account_id"].clone())?;
    let issuer = &fixture.issuer_projection;
    let authority: DidCoreId = serde_json::from_value(issuer["authority"].clone())?;
    if account.station_id == authority
        || account.station_id.as_str() != required_str(issuer, "home")?
        || facts["endpoint"]["kind"] != "agent_runtime"
        || facts["event_id"] == runtime["replacement_event_id"]
    {
        bail!("issuer authority, account home or runtime event binding drifted");
    }
    let deadline: Timestamp = serde_json::from_value(facts["certificate_expires_at"].clone())?;
    let cuts = runtime["cuts"]
        .as_array()
        .context("runtime authorization cuts")?;
    let denials = runtime["denials"]
        .as_object()
        .context("runtime authorization denials")?;
    let mut seen = std::collections::BTreeSet::new();
    for cut in cuts {
        let now: Timestamp = serde_json::from_value(cut["now"].clone())?;
        let (gate, resource) = match required_str(cut, "state")? {
            "current" if now < deadline => ("allow", "allow"),
            "current" => ("expired", "expired"),
            "replaced" => ("unknown", "unknown"),
            state @ ("revoked" | "fenced") => (state, "unknown"),
            state @ ("paused" | "deactivated") => (state, state),
            other => bail!("unknown runtime state {other}"),
        };
        if cut["gate"] != gate || cut["resource"] != resource {
            bail!("runtime expiry precedence drifted at {now:?}");
        }
        for key in [gate, resource] {
            if key == "allow" {
                continue;
            }
            let expected = denials.get(key).context("missing runtime denial")?;
            let reason = match key {
                "expired" => "agent_key_authorization_expired",
                "fenced" => "device_generation_fenced",
                "revoked" => "device_revoked",
                "paused" => "agent_paused",
                "deactivated" => "agent_deactivated",
                "unknown" => "device_unauthorized",
                _ => bail!("unknown denial {key}"),
            };
            let problem = arkret_wire::Problem::from_code(reason, "runtime authorization");
            problem.validate()?;
            let wire = serde_json::to_value(problem)?;
            if expected
                != &json!([
                    wire["status"],
                    wire["type"],
                    wire["reason_code"],
                    wire["recovery_class"],
                    0
                ])
            {
                bail!("runtime Problem projection drifted for {key}");
            }
            seen.insert(key);
        }
    }
    if seen.len() != 6 || seen.len() != denials.len() || cuts.len() != 8 {
        bail!("incomplete runtime authorization coverage");
    }
    let rows = issuer["dispatch"].as_array().context("issuer dispatch")?;
    let mut statuses = std::collections::BTreeSet::new();
    for row in rows {
        let status = required_str(row, "status")?;
        let (issue, refresh) = match status {
            "current" => ("issued", "rotated"),
            "revoked" => ("device_revoked", "device_revoked"),
            "generation_fenced" => ("device_generation_fenced", "device_generation_fenced"),
            "superseded" => ("device_unauthorized", "device_unauthorized"),
            "expired" => (
                "agent_key_authorization_expired",
                "agent_key_authorization_expired",
            ),
            "unknown" | "not_found" => ("proof_invalid", "device_unauthorized"),
            "revision_unavailable" => ("temporarily_unavailable", "temporarily_unavailable"),
            other => bail!("unknown issuer status {other}"),
        };
        if row["issue"] != issue || row["refresh"] != refresh || !statuses.insert(status) {
            bail!("issuer dispatch drifted for {status}");
        }
    }
    let issuance = super::load_fixture_value("session-grant-issuance-fixture.json")?;
    let grants = issuance["accepted_vectors"]
        .as_array()
        .context("session grant vectors")?;
    let standard = grants
        .iter()
        .find(|row| row["case_id"] == "issuer_a_standard")
        .context("missing issuer grant for signature recovery")?;
    let expiry: Timestamp = serde_json::from_value(standard["metadata"]["expires_at"].clone())?;
    let refresh = &issuance["agent_refresh"];
    let predecessor = grants
        .iter()
        .find(|row| row["case_id"] == refresh["predecessor"])
        .context("missing Agent predecessor")?;
    let secret = serde_json::from_value(predecessor["session_grant"].clone())?;
    let body: SessionGrantRefreshRequestBody = serde_json::from_value(refresh["body"].clone())?;
    body.validate(&secret)?;
    let original = body.refresh_request_digest()?;
    if original.as_str() != required_str(refresh, "refresh_request_digest")? {
        bail!("refresh replay digest changed for the same body");
    }
    let mut resigned = refresh["body"].clone();
    resigned["agent_session_refresh_proof"]["signature"] =
        json!(canonical::base64url_encode([0x55; 64]));
    let resigned: SessionGrantRefreshRequestBody = serde_json::from_value(resigned)?;
    if resigned.refresh_request_digest()? == original {
        bail!("a new inner signature reused the consumed grant replay digest");
    }
    let successor = arkret_wire::SessionGrantSecret::from_bytes([0x55; 32]);
    if body.validate(&successor).is_ok() {
        bail!("a predecessor proof was accepted for a different grant");
    }
    let mut windows = std::collections::BTreeSet::new();
    for row in &fixture.signature_recovery {
        let now: Timestamp = serde_json::from_value(row["now"].clone())?;
        let cut = required_str(row, "cut")?;
        let rotated = cut == "rotated";
        if !matches!(
            (cut, now.cmp(&expiry)),
            ("active", std::cmp::Ordering::Less)
                | ("expiry", std::cmp::Ordering::Equal)
                | ("elapsed" | "rotated", std::cmp::Ordering::Greater)
        ) {
            bail!("signature recovery cut {cut} is not bound to credential expiry");
        }
        let live = now < expiry || rotated;
        if !windows.insert(cut)
            || required_u64(row, "signatures")? != 1 + u64::from(live)
            || required_u64(row, "accepted")? != u64::from(live)
            || required_u64(row, "records")? != 1 + u64::from(rotated)
        {
            bail!("credential expiry retry budget drifted for {cut}");
        }
    }
    if statuses.len() != 8
        || windows
            != ["active", "expiry", "elapsed", "rotated"]
                .into_iter()
                .collect()
    {
        bail!("incomplete issuer or signature recovery coverage");
    }
    Ok(())
}

fn auth_session_proof_fixture() -> Result<AuthSessionProofFixture> {
    let raw = super::load_fixture_value(AUTH_SESSION_PROOF_FIXTURE_FILE)?;
    let fixture: AuthSessionProofFixture = serde_json::from_value(raw.clone())?;
    validate_auth_session_proof_fixture_metadata(&fixture)?;
    super::verify_security_evidence(
        AUTH_SESSION_PROOF_FIXTURE_FILE,
        &raw,
        &fixture.security_evidence,
        &fixture.covers_vectors,
    )?;
    Ok(fixture)
}

fn validate_auth_session_proof_fixture_metadata(fixture: &AuthSessionProofFixture) -> Result<()> {
    if fixture.runner["kind"] != "named_suite"
        || fixture.runner["entrypoint"] != "ak.suite.auth.session_proof.v1"
    {
        bail!("auth session proof fixture suite drifted");
    }

    let covers = &fixture.covers_vectors;
    let cases = &fixture.cases;

    for vector_id in ALL_AUTH_SESSION_PROOF_VECTOR_IDS {
        if !covers.iter().any(|entry| entry == vector_id) {
            bail!("auth session proof fixture missing covers_vectors entry {vector_id}");
        }
        if !cases.iter().any(|case| {
            case.get("vector").and_then(Value::as_str) == Some(*vector_id)
                && case
                    .get("assertions")
                    .and_then(Value::as_array)
                    .is_some_and(|assertions| !assertions.is_empty())
        }) {
            bail!("auth session proof fixture missing asserted case {vector_id}");
        }
    }

    Ok(())
}

fn case<'a>(fixture: &'a AuthSessionProofFixture, vector_id: &str) -> Result<&'a Value> {
    fixture
        .cases
        .iter()
        .find(|case| case.get("vector").and_then(Value::as_str) == Some(vector_id))
        .ok_or_else(|| anyhow!("auth session proof fixture missing case {vector_id}"))
}

fn case_by_name<'a>(fixture: &'a AuthSessionProofFixture, name: &str) -> Result<&'a Value> {
    fixture
        .cases
        .iter()
        .find(|case| case.get("case_id").and_then(Value::as_str) == Some(name))
        .ok_or_else(|| anyhow!("auth session proof fixture missing case {name}"))
}

fn required_string_array(value: &Value, field: &str) -> Result<Vec<String>> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("case missing array field {field}"))?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("{field} entries must be strings"))
        })
        .collect()
}

fn parse_time(value: &str) -> Result<Timestamp> {
    Ok(canonical::parse_timestamp_canonical(value)?)
}

fn did(value: &str) -> Result<DidCoreId> {
    DidCoreId::new(value.to_owned()).map_err(Into::into)
}

fn device(value: &str) -> Result<DeviceId> {
    DeviceId::new(value.to_owned()).map_err(Into::into)
}

fn session_grant_request_value(
    vector: &Value,
    audience: &str,
    session_intent_digest: &Hash,
) -> Result<Value> {
    let mut request = vector
        .get("request")
        .cloned()
        .ok_or_else(|| anyhow!("session grant vector missing request"))?;
    request["accepted_device_possession_proof"]["audience_id"] = json!(audience);
    request["accepted_device_possession_proof"]["account_id"]["station_id"] = json!(audience);
    request["accepted_device_possession_proof"]["session_intent_digest"] =
        json!(session_intent_digest);
    Ok(request)
}

fn parse_session_grant_request(value: Value) -> Result<SessionGrantRequestBody> {
    schema_valid(SESSION_GRANT_REQUEST_SCHEMA, &value)?;
    serde_json::from_value(value).map_err(Into::into)
}

fn issue_session_grant(
    request: &SessionGrantRequestBody,
    target_audience: &str,
    server_max_ttl: SignedDuration,
    now: Timestamp,
) -> std::result::Result<SessionGrantResponseBody, &'static str> {
    let SessionGrantRequestBody::Human(request) = request else {
        return Err(arkret_wire::ReasonCode::PROOF_INVALID);
    };
    let proof = &request.accepted_device_possession_proof;
    if proof.audience_id.as_str() != target_audience {
        return Err(arkret_wire::ReasonCode::AUDIENCE_MISMATCH);
    }
    if request.validate().is_err() {
        return Err(arkret_wire::ReasonCode::PROOF_INVALID);
    }

    Ok(SessionGrantResponseBody {
        account_id: proof.account_id.clone(),
        device_id: Some(proof.device_id.clone()),
        issuer_id: proof.audience_id.clone(),
        session_grant: arkret_wire::SessionGrantSecret::new("A".repeat(43))
            .map_err(|_| arkret_wire::ReasonCode::PROOF_INVALID)?,
        expires_at: now + server_max_ttl,
        session_grant_id: SessionGrantId::new_v7_at(
            now.as_millisecond()
                .try_into()
                .map_err(|_| arkret_wire::ReasonCode::PROOF_INVALID)?,
        ),
        session_public_key: CanonicalSessionPublicJwk::new(
            r#"{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .map_err(|_| arkret_wire::ReasonCode::PROOF_INVALID)?,
        audience_id: proof.audience_id.clone(),
        granted_scope: STANDARD_INITIAL_SESSION_GRANT_OPERATIONS
            .iter()
            .map(|operation| operation.as_str().to_owned())
            .collect(),
        previous_session_grant_id: None,
    })
}

fn development_mode_verified_profiles(attempted: &[String]) -> Vec<String> {
    attempted
        .iter()
        .filter(|profile| profile.as_str() != ProfileId::STATION_V1)
        .cloned()
        .collect()
}

fn validate_closed_human_session_shapes() -> Result<()> {
    let principal_id = did("ak:did_core:webvh:z6mkfixture")?;
    let device_id = device("ak:device:0196419b-0000-7000-8000-000000000001")?;
    let audience = did("ak:did_core:webvh:z6mkfixtureserviceexample")?;
    let predecessor = arkret_wire::SessionGrantRef::new(
        audience.clone(),
        SessionGrantId::new_v7_at(1_785_000_000_000),
    );
    let secret = arkret_wire::SessionGrantSecret::new("A".repeat(43))?;
    let holder_jkt = "ERERERERERERERERERERERERERERERERERERERERERE";
    let intent = session_grant_refresh_request_digest(
        &secret,
        &predecessor,
        &principal_id,
        &device_id,
        &audience,
        holder_jkt,
    )?;
    let refresh = json!({
        "audience_id": audience,
        "device_id": device_id,
        "accepted_device_possession_proof": {
            "context": ProofContextId::SESSION_GRANT_ACCEPTED_DEVICE_POSSESSION_PROOF_V1,
            "purpose": "session_grant_refresh",
            "predecessor_session_grant_ref": predecessor,
            "account_id": AccountId::new(principal_id.clone(), audience.clone()),
            "device_id": device_id,
            "audience_id": audience,
            "holder_jkt": holder_jkt,
            "session_intent_digest": intent,
            "issued_at": "2026-06-19T00:00:00.000Z",
            "expires_at": "2026-06-19T00:05:00.000Z",
            "verification_method": "did:webvh:z6mkfixture:alice.example#device-key-1",
            "signature": canonical::base64url_encode([0x5a; 64])
        }
    });
    let parsed: SessionGrantRefreshRequestBody = serde_json::from_value(refresh.clone())?;
    parsed.validate(&secret)?;

    let request_id = "ak:request:0196419b-0000-7000-8000-000000000002".parse()?;
    let issue_intent = human_session_grant_intent_digest(
        &request_id,
        &principal_id,
        &device_id,
        &audience,
        holder_jkt,
    )?;
    let mut issue = json!({
        "accepted_device_possession_proof": {
            "context": ProofContextId::SESSION_GRANT_ACCEPTED_DEVICE_POSSESSION_PROOF_V1,
            "purpose": "session_grant_issue",
            "request_id": request_id,
            "account_subject": format!("sha256:{}", "a".repeat(64)),
            "account_handoff_grant_digest": format!("sha256:{}", "b".repeat(64)),
            "account_id": AccountId::new(principal_id.clone(), audience.clone()),
            "device_id": device_id,
            "audience_id": audience,
            "holder_jkt": holder_jkt,
            "session_intent_digest": issue_intent,
            "issued_at": "2026-06-19T00:00:00.000Z",
            "expires_at": "2026-06-19T00:05:00.000Z",
            "verification_method": "did:webvh:z6mkfixture:alice.example#device-key-1",
            "signature": canonical::base64url_encode([0x5a; 64])
        }
    });
    let parsed: SessionGrantRequestBody = serde_json::from_value(issue.clone())?;
    parsed.validate()?;

    issue["requested_scope"] = json!(["ak.self.events.write"]);
    if serde_json::from_value::<SessionGrantRequestBody>(issue).is_ok() {
        bail!("human session issue accepted caller-controlled requested_scope");
    }
    Ok(())
}

#[derive(Clone)]
struct SignedRequest {
    method: String,
    target_uri: String,
    authority: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct SelfRequestSigning<'a> {
    signing_key: &'a SigningKey,
    key_id: &'a str,
    method: &'a str,
    target_uri: &'a str,
    authority: &'a str,
    path: &'a str,
    body: &'a [u8],
    idempotency_key: Option<&'a str>,
    created: i64,
    expires: i64,
}

fn sign_self_request(request: SelfRequestSigning<'_>) -> Result<SignedRequest> {
    let SelfRequestSigning {
        signing_key,
        key_id,
        method,
        target_uri,
        authority,
        path,
        body,
        idempotency_key,
        created,
        expires,
    } = request;
    let mut applicable_components = Vec::new();
    let mut headers = vec![(
        "authorization".to_owned(),
        "DPoP fixture-session".to_owned(),
    )];
    let mut signed_headers = headers.clone();
    let digest = if body.is_empty() {
        None
    } else {
        let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
        applicable_components.push("content-digest");
        headers.push(("content-digest".to_owned(), digest.wire_value.clone()));
        Some(digest.wire_value)
    };
    if let Some(idempotency_key) = idempotency_key {
        applicable_components.push("idempotency-key");
        headers.push(("idempotency-key".to_owned(), idempotency_key.to_owned()));
        signed_headers.push(("idempotency-key".to_owned(), idempotency_key.to_owned()));
    }
    let covered = http_signature_scenario_components(
        HttpSignatureScenario::ClientSessionPopV1,
        &applicable_components,
    )?;
    let names = covered
        .iter()
        .map(|component| format!("\"{}\"", component.canonical_name()))
        .collect::<Vec<_>>();

    let nonce = arkret_signatures::http_signature::fresh_transport_nonce()?;
    let params_value = format!(
        "({});created={created};expires={expires};nonce=\"{nonce}\";keyid=\"{key_id}\";alg=\"ed25519\"",
        names.join(" ")
    );
    let signature_input = SignatureInput {
        nonce,
        label: "sig1".to_owned(),
        covered_components: covered,
        created,
        expires,
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        params_value: params_value.clone(),
    };
    let parts = SignedRequestParts {
        method: method.to_owned(),
        target_uri: target_uri.to_owned(),
        authority: authority.to_owned(),
        path: path.to_owned(),
        headers: signed_headers,
        body_digest: digest,
    };
    let canonical = canonical_message(&parts, &signature_input)?;
    let signature = sign_message(&canonical, signing_key);
    headers.push(("signature-input".to_owned(), format!("sig1={params_value}")));
    headers.push(("signature".to_owned(), format!("sig1=:{signature}:")));
    Ok(SignedRequest {
        method: method.to_owned(),
        target_uri: target_uri.to_owned(),
        authority: authority.to_owned(),
        path: path.to_owned(),
        headers,
        body: body.to_vec(),
    })
}

fn verify_self_pop(
    request: &SignedRequest,
    public_key: &VerifyingKey,
    expected_key_id: &str,
    now: i64,
) -> std::result::Result<(), &'static str> {
    let mut applicable_components = Vec::new();
    if !request.body.is_empty() {
        applicable_components.push("content-digest");
    }
    if request
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("idempotency-key"))
    {
        applicable_components.push("idempotency-key");
    }
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ClientSessionPopV1,
        &applicable_components,
    )
    .map_err(|_| arkret_wire::ErrorCode::UNAUTHENTICATED)?;

    let verified = verify_signed_http_message(
        &request.method,
        &request.target_uri,
        &request.authority,
        &request.path,
        request
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        &request.body,
        public_key,
        &policy,
        now,
    )
    .map_err(|_| arkret_wire::ErrorCode::UNAUTHENTICATED)?;
    if verified.signature_input.key_id != expected_key_id {
        return Err(arkret_wire::ErrorCode::UNAUTHENTICATED);
    }
    Ok(())
}

/// Reference model for the `ak.vector.session.bare_bearer_rejected_protected.v1`
/// admission rule (api-conventions.md sender-constrained hardening): production
/// current-v1 protected endpoints MUST reject bare `Authorization: Bearer`
/// unless a sender-constrained proof (DPoP, RFC 9421 HTTP Message Signature,
/// detached JWS, mTLS or equivalent) accompanies it — for EVERY profile, not
/// just high-security. High-security profiles additionally demand RFC 9421 PoP
/// for every protected `ak.self.*` operation.
fn protected_bare_bearer_admission(
    _profile: &str,
    action: &str,
    has_sender_constrained_proof: bool,
) -> std::result::Result<(), &'static str> {
    let protected = matches!(action, "protected_current_v1_endpoint" | "regular_write")
        || action.starts_with("ak.self.");
    if protected && !has_sender_constrained_proof {
        return Err(arkret_wire::ErrorCode::UNAUTHENTICATED);
    }
    Ok(())
}

/// Public metadata surfaces never treat bare bearer as session or capability
/// authentication — the request is served as an unauthenticated public read.
fn classify_public_metadata_bare_bearer() -> &'static str {
    "treated_as_unauthenticated_public_request"
}

pub fn run_auth_session_grant_audience_binding_vector() -> Result<()> {
    let fixture = auth_session_proof_fixture()?;
    let vector = case(&fixture, VECTOR_ID_AUTH_SESSION_GRANT_AUDIENCE_BINDING)?;
    let fixture_request = vector
        .get("request")
        .ok_or_else(|| anyhow!("session grant vector missing request"))?;
    let fixture_proof = fixture_request
        .get("accepted_device_possession_proof")
        .ok_or_else(|| anyhow!("session grant vector missing accepted-device proof"))?;
    let now = parse_time("2026-06-19T00:00:00.000Z")?;
    let target_audience = required_str(vector, "target_audience")?;
    let server_max_ttl =
        SignedDuration::from_secs(required_u64(vector, "server_max_ttl_seconds")? as i64);

    let principal_id = did(required_str(
        crate::conformance::required_field(fixture_proof, "account_id")?,
        "principal_id",
    )?)?;
    let device_id = device(required_str(fixture_proof, "device_id")?)?;
    let request_id = required_str(fixture_proof, "request_id")?.parse()?;
    let holder_jkt = required_str(fixture_proof, "holder_jkt")?;
    let target = did(target_audience)?;
    let expected_digest = human_session_grant_intent_digest(
        &request_id,
        &principal_id,
        &device_id,
        &target,
        holder_jkt,
    )?;
    if required_str(fixture_proof, "session_intent_digest")? != expected_digest.as_str() {
        bail!("session grant fixture intent digest drifted from its canonical transcript");
    }

    let mismatched_audience = required_str(vector, "mismatched_audience")?;
    let mismatched_digest = human_session_grant_intent_digest(
        &request_id,
        &principal_id,
        &device_id,
        &did(mismatched_audience)?,
        holder_jkt,
    )?;
    let mismatched_request = parse_session_grant_request(session_grant_request_value(
        vector,
        mismatched_audience,
        &mismatched_digest,
    )?)?;
    if issue_session_grant(&mismatched_request, target_audience, server_max_ttl, now).err()
        != Some(expected_str(vector, "audience_mismatch_reason")?)
    {
        bail!("audience-mismatched session grant proof was not rejected");
    }

    let invalid_binding_request = parse_session_grant_request(session_grant_request_value(
        vector,
        target_audience,
        &mismatched_digest,
    )?)?;
    if issue_session_grant(
        &invalid_binding_request,
        target_audience,
        server_max_ttl,
        now,
    )
    .err()
        != Some(expected_str(vector, "invalid_binding_reason")?)
    {
        bail!("accepted-device proof with a mismatched session intent was not rejected");
    }

    let request = parse_session_grant_request(session_grant_request_value(
        vector,
        target_audience,
        &expected_digest,
    )?)?;
    let outcome = issue_session_grant(&request, target_audience, server_max_ttl, now)
        .map_err(|reason| anyhow!("valid session grant unexpectedly rejected: {reason}"))?;
    let outcome_value = serde_json::to_value(&outcome)?;
    schema_valid(SESSION_GRANT_OUTCOME_SCHEMA, &outcome_value)?;
    if expected_str(vector, "ttl_behavior")? != "issuer_fixed"
        || outcome.expires_at != now + server_max_ttl
    {
        bail!("human session grant TTL was not issuer-owned");
    }

    let attempted = required_string_array(vector, "attempted_verified_profiles")?;
    if !development_mode_verified_profiles(&attempted).is_empty() {
        bail!("development mode advertised a verified private authentication process profile");
    }
    Ok(())
}

pub fn run_session_pop_presentation_vector() -> Result<()> {
    let fixture = auth_session_proof_fixture()?;
    let vector = case(&fixture, VECTOR_ID_SESSION_POP_PRESENTATION)?;
    let key = signing_key(7);
    let body = required_str(vector, "body")?.as_bytes();
    let created = required_i64(vector, "created")?;
    let expires = required_i64(vector, "expires")?;
    if expires - created != 120 {
        bail!("PoP fixture control window drifted");
    }
    let request = sign_self_request(SelfRequestSigning {
        signing_key: &key,
        key_id: required_str(vector, "key_id")?,
        method: required_str(vector, "method")?,
        target_uri: required_str(vector, "target_uri")?,
        authority: required_str(vector, "authority")?,
        path: required_str(vector, "path")?,
        body,
        idempotency_key: Some(required_str(vector, "idempotency_key")?),
        created,
        expires,
    })?;
    verify_self_pop(
        &request,
        &key.verifying_key(),
        required_str(vector, "key_id")?,
        created,
    )
    .map_err(|reason| anyhow!("valid PoP presentation rejected: {reason}"))?;
    if expected_str(vector, "valid_write")? != "accepted" {
        bail!("valid PoP expectation drifted");
    }

    let mut tampered_transcript = request.clone();
    tampered_transcript.target_uri =
        "https://coland.example.com/_arkret/self/events/tampered".to_owned();
    if verify_self_pop(
        &tampered_transcript,
        &key.verifying_key(),
        required_str(vector, "key_id")?,
        created,
    )
    .err()
        != Some(expected_str(vector, "tampered_transcript_reason")?)
    {
        bail!("PoP transcript mismatch was not rejected");
    }

    let mut tampered_body = request;
    tampered_body.body = b"{\"hello\":\"tampered\"}".to_vec();
    if verify_self_pop(
        &tampered_body,
        &key.verifying_key(),
        required_str(vector, "key_id")?,
        created,
    )
    .err()
        != Some(expected_str(vector, "tampered_digest_reason")?)
    {
        bail!("PoP body digest mismatch was not rejected");
    }
    Ok(())
}

pub fn run_session_bare_bearer_rejected_protected_vector() -> Result<()> {
    let fixture = auth_session_proof_fixture()?;
    let vector = case(&fixture, VECTOR_ID_SESSION_BARE_BEARER_REJECTED_PROTECTED)?;
    // High-security profile: bare bearer on a protected `.read.` operation is
    // rejected as unauthenticated.
    if protected_bare_bearer_admission(
        required_str(vector, "high_security_profile")?,
        required_str(vector, "protected_read_operation_id")?,
        false,
    )
    .err()
        != Some(expected_str(vector, "high_security_bare_bearer_reason")?)
    {
        bail!("high-security profile accepted bare bearer");
    }
    // Default profile: bare bearer on ANY production current-v1 protected
    // endpoint is rejected — there is no low-sensitivity bearer compat path.
    if protected_bare_bearer_admission(
        required_str(vector, "default_profile")?,
        required_str(vector, "bare_bearer_action")?,
        false,
    )
    .err()
        != Some(expected_str(
            vector,
            "default_protected_bare_bearer_reason",
        )?)
    {
        bail!("default profile accepted bare bearer on a protected endpoint");
    }
    // The same endpoint admits the session when a sender-constrained proof
    // accompanies the presentation.
    protected_bare_bearer_admission(
        required_str(vector, "default_profile")?,
        required_str(vector, "bare_bearer_action")?,
        true,
    )
    .map_err(|reason| anyhow!("sender-constrained presentation rejected: {reason}"))?;
    // Public metadata surfaces: bare bearer never authenticates — the request
    // is classified as an unauthenticated public read, not an auth failure.
    if required_str(vector, "public_metadata_surface")? != "unauthenticated_public_response_only" {
        bail!("public metadata surface control drifted");
    }
    if required_str(vector, "public_metadata_operation_id")? != "ak.server.read.describe.v1" {
        bail!("public metadata operation classification drifted");
    }
    if classify_public_metadata_bare_bearer()
        != expected_str(vector, "public_metadata_bare_bearer")?
    {
        bail!("public metadata bare bearer classification drifted");
    }

    let key = signing_key(8);
    let body = br#"{"hello":"world"}"#;
    let created = required_i64(vector, "created")?;
    let expires = required_i64(vector, "expires")?;
    if expires - created <= required_u64(vector, "max_window_seconds")? as i64 {
        bail!("over-window PoP control is not outside the replay window");
    }
    let request = sign_self_request(SelfRequestSigning {
        signing_key: &key,
        key_id: "did:web:alice.example#session-key-1",
        method: "POST",
        target_uri: "https://coland.example.com/_arkret/self/events",
        authority: "coland.example.com",
        path: "/_arkret/self/events",
        body,
        idempotency_key: None,
        created,
        expires,
    })?;
    if verify_self_pop(
        &request,
        &key.verifying_key(),
        "did:web:alice.example#session-key-1",
        created,
    )
    .err()
        != Some(expected_str(vector, "over_window_pop_reason")?)
    {
        bail!("over-window PoP was not rejected");
    }
    Ok(())
}

fn run_http_signature_boundary_rows(vector: &Value, field: &str) -> Result<()> {
    let rows = vector
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("HTTP signature freshness case missing {field}"))?;
    if rows.len() != 10 {
        bail!("HTTP signature freshness {field} must contain exactly 10 rows");
    }
    let policy =
        SignatureVerificationPolicy::for_scenario(HttpSignatureScenario::ClientSessionPopV1, &[])?;
    for row in rows {
        let created = required_i64(row, "created")?;
        let expires = required_i64(row, "expires")?;
        let now = row
            .get("now")
            .and_then(Value::as_i64)
            .unwrap_or(required_i64(vector, "now")?);
        let input = SignatureInput {
            nonce: "AAECAwQFBgcICQoLDA0ODw".to_owned(),
            label: "sig1".to_owned(),
            covered_components: http_signature_scenario_components(
                HttpSignatureScenario::ClientSessionPopV1,
                &[],
            )?,
            created,
            expires,
            key_id: "did:web:fixture.example#key-1".to_owned(),
            algorithm: "ed25519".to_owned(),
            params_value: String::new(),
        };
        let accepted = policy.validate(&input, None, now).is_ok();
        let expected = required_str(row, "expected")? == "accepted";
        if accepted != expected {
            bail!(
                "HTTP signature freshness row {} observed accepted={accepted}, expected {expected}",
                required_str(row, "name")?
            );
        }
    }
    Ok(())
}

pub fn run_http_signature_freshness_boundaries_vector() -> Result<()> {
    let fixture = auth_session_proof_fixture()?;
    let vector = case(&fixture, VECTOR_ID_HTTP_SIGNATURE_FRESHNESS_BOUNDARIES)?;
    if required_str(vector, "freshness_profile")? != HTTP_SIGNATURE_FRESHNESS_PROFILE_ID
        || required_i64(vector, "max_signature_lifetime_seconds")?
            != HTTP_SIGNATURE_MAX_LIFETIME_SECONDS
        || required_i64(vector, "created_skew_seconds")? != HTTP_SIGNATURE_CREATED_SKEW_SECONDS
    {
        bail!("HTTP signature fixture drifted from generated SDK freshness constants");
    }
    let resolved_by = required_string_array(vector, "resolved_by_operations")?;
    for operation in [
        "ak.edge.applet.transaction.command.submit.v1",
        "ak.peer.keys.read.lookup.v1",
        "ak.peer.signal.command.relay.v1",
    ] {
        if !resolved_by.iter().any(|candidate| candidate == operation) {
            bail!("HTTP signature fixture does not resolve {operation}");
        }
    }
    run_http_signature_boundary_rows(vector, "boundaries")?;
    run_http_signature_boundary_rows(vector, "removed_tightening_boundaries")?;
    Ok(())
}

pub fn run_session_and_device_identity_key_separation_vector() -> Result<()> {
    let fixture = auth_session_proof_fixture()?;
    let vector = case_by_name(&fixture, "session_and_device_identity_key_separation")?;
    let rows = vector["cases"]
        .as_array()
        .ok_or_else(|| anyhow!("key separation missing cases[]"))?;
    if rows.is_empty() {
        bail!("key separation cases[] is empty");
    }
    for row in rows {
        let session_fp = required_str(row, "session_public_key_fingerprint")?;
        let device_fp = required_str(row, "device_public_key_fingerprint")?;
        let expected_accept = required_str(row, "expected")? == "accepted";
        let distinct = session_fp != device_fp;
        if distinct != expected_accept {
            bail!(
                "key role separation row {} mismatch: distinct={distinct}, expected={expected_accept}",
                required_str(row, "name")?
            );
        }
    }
    Ok(())
}

pub fn run_dpop_target_uri_binding_vector() -> Result<()> {
    use arkret_signatures::dpop::{
        DpopProofRequest, DpopVerificationRequest, build_dpop_proof, canonicalize_dpop_htu,
        verify_dpop_proof,
    };

    let fixture = auth_session_proof_fixture()?;
    let vector = case_by_name(&fixture, "dpop_target_uri_binding")?;
    let proof_spec = &vector["proof"];
    let htm = required_str(proof_spec, "htm")?;
    let htu = required_str(proof_spec, "htu")?;
    let key = signing_key(19);
    let now = arkret_canonical::Timestamp::now();
    let access_token = "tok-target-uri-binding";
    let dpop = build_dpop_proof(
        &DpopProofRequest::new(htm, format!("{htu}?ignored=query#frag"))
            .access_token(access_token)
            .issued_at(now)
            .jti("jti-target-uri-binding"),
        &key,
    )?;

    let requests = vector["requests"]
        .as_array()
        .ok_or_else(|| anyhow!("dpop_target_uri_binding missing requests[]"))?;
    for req in requests {
        let name = required_str(req, "name")?;
        let trusted_proxy = req["trusted_proxy"].as_bool().unwrap_or(false);
        let scrubbed = req["headers_scrubbed_at_edge"].as_bool().unwrap_or(false);
        let reconstructed_uri =
            if let Some(external) = req.get("external_uri").and_then(Value::as_str) {
                Some(external.to_owned())
            } else if trusted_proxy && scrubbed {
                match (
                    req.get("forwarded_proto").and_then(Value::as_str),
                    req.get("forwarded_host").and_then(Value::as_str),
                    req.get("request_uri").and_then(Value::as_str),
                ) {
                    (Some(proto), Some(host), Some(raw_uri)) => {
                        let parsed = url::Url::parse(raw_uri)?;
                        Some(format!("{proto}://{host}{}", parsed.path()))
                    }
                    _ => None,
                }
            } else {
                req.get("request_uri")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            };

        let accepted = match reconstructed_uri {
            Some(uri) => {
                canonicalize_dpop_htu(&uri).is_ok()
                    && verify_dpop_proof(&DpopVerificationRequest {
                        proof_jwt: &dpop.proof_jwt,
                        method: htm,
                        htu: &uri,
                        access_token: Some(access_token),
                        expected_nonce: None,
                        now,
                        max_age: SignedDuration::from_secs(60),
                        max_future_skew: SignedDuration::from_secs(5),
                    })
                    .is_ok()
            }
            None => false,
        };
        let expected_accept = required_str(req, "expected")? == "accepted";
        if accepted != expected_accept {
            bail!(
                "dpop_target_uri_binding request {name} observed accepted={accepted}, expected {expected_accept}"
            );
        }
    }
    Ok(())
}

pub fn run_http_signature_operation_route_binding_vector() -> Result<()> {
    use arkret_signatures::http_signature::sign_http_message_for_scenario;

    let fixture = auth_session_proof_fixture()?;
    let vector = case_by_name(&fixture, "http_signature_operation_route_binding")?;
    let key = signing_key(23);
    let method = required_str(vector, "method")?;
    let target_uri = required_str(vector, "target_uri")?;
    let authority = required_str(vector, "authority")?;
    let path = required_str(vector, "path")?;
    let body = required_str(vector, "body")?.as_bytes();
    let idempotency_key = required_str(vector, "idempotency_key")?;
    let wait_for = required_str(vector, "x_arkret_wait_for")?;
    let key_id = required_str(vector, "key_id")?;
    let created = required_i64(vector, "created")?;

    let required_components = required_string_array(vector, "required_components")?;
    let scenario = HttpSignatureScenario::ClientSessionPopV1;
    let derived_components = http_signature_scenario_components(
        scenario,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
    )?;
    let derived_names: Vec<String> = derived_components
        .iter()
        .map(Component::canonical_name)
        .collect();
    for required_component in &required_components {
        if !derived_names.contains(required_component) {
            bail!("scenario omitted required component {required_component}");
        }
    }

    let digest = ContentDigest::compute(body, ContentDigestAlgorithm::Sha256);
    let base_headers = vec![
        (
            "authorization".to_owned(),
            "DPoP fixture-session".to_owned(),
        ),
        ("content-digest".to_owned(), digest.wire_value.clone()),
        ("idempotency-key".to_owned(), idempotency_key.to_owned()),
        ("x-arkret-wait-for".to_owned(), wait_for.to_owned()),
    ];
    let signed_parts = SignedRequestParts {
        method: method.to_owned(),
        target_uri: target_uri.to_owned(),
        authority: authority.to_owned(),
        path: path.to_owned(),
        headers: base_headers.clone(),
        body_digest: Some(digest.wire_value.clone()),
    };
    let signed = sign_http_message_for_scenario(
        &signed_parts,
        scenario,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        "sig1",
        key_id,
        created,
        &key,
    )?;

    let verify_case = |req_uri: &str,
                       req_headers: Vec<(String, String)>,
                       req_body: &[u8],
                       conditionals: &[&str],
                       sig_input: &str,
                       sig: &str| {
        let mut all_headers = req_headers;
        all_headers.push(("signature-input".to_owned(), sig_input.to_owned()));
        all_headers.push(("signature".to_owned(), sig.to_owned()));
        let policy = match SignatureVerificationPolicy::for_scenario(scenario, conditionals) {
            Ok(policy) => policy,
            Err(_) => return false,
        };
        verify_signed_http_message(
            method,
            req_uri,
            authority,
            path,
            all_headers.iter().map(|(k, v)| (k.as_str(), v.as_str())),
            req_body,
            &key.verifying_key(),
            &policy,
            created,
        )
        .is_ok()
    };

    if !verify_case(
        target_uri,
        base_headers.clone(),
        body,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        &signed.signature_input_header,
        &signed.signature_header,
    ) {
        bail!("valid route-bound HTTP signature was rejected");
    }

    // Unsigned idempotency-key / x-arkret-wait-for (signed without declaring them).
    let partial_signed = sign_http_message_for_scenario(
        &SignedRequestParts {
            method: method.to_owned(),
            target_uri: target_uri.to_owned(),
            authority: authority.to_owned(),
            path: path.to_owned(),
            headers: vec![
                (
                    "authorization".to_owned(),
                    "DPoP fixture-session".to_owned(),
                ),
                ("content-digest".to_owned(), digest.wire_value.clone()),
            ],
            body_digest: Some(digest.wire_value),
        },
        scenario,
        &["content-digest"],
        "sig1",
        key_id,
        created,
        &key,
    )?;
    if verify_case(
        target_uri,
        base_headers.clone(),
        body,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        &partial_signed.signature_input_header,
        &partial_signed.signature_header,
    ) {
        bail!("unsigned idempotency-key and x-arkret-wait-for were accepted");
    }

    // Absent Content-Digest with non-empty body.
    if verify_case(
        target_uri,
        vec![
            ("idempotency-key".to_owned(), idempotency_key.to_owned()),
            ("x-arkret-wait-for".to_owned(), wait_for.to_owned()),
        ],
        body,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        &signed.signature_input_header,
        &signed.signature_header,
    ) {
        bail!("absent Content-Digest with non-empty body was accepted");
    }

    // @target-uri omitted from Signature-Input.
    let without_target_uri = signed
        .signature_input_header
        .replace("\"@target-uri\" ", "");
    if verify_case(
        target_uri,
        base_headers.clone(),
        body,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        &without_target_uri,
        &signed.signature_header,
    ) {
        bail!("request missing @target-uri coverage passed verification");
    }

    // Target URI replaced after signing.
    if verify_case(
        "https://service.example.com/_arkret/self/events/replaced",
        base_headers,
        body,
        &["content-digest", "idempotency-key", "x-arkret-wait-for"],
        &signed.signature_input_header,
        &signed.signature_header,
    ) {
        bail!("replaced @target-uri passed signature verification");
    }
    Ok(())
}

pub fn run_auth_session_proof_fixture_suite() -> Result<()> {
    run_auth_session_proof_suite().map(|_| ())
}

pub fn run_auth_session_proof_suite() -> Result<SuiteExecutionResult> {
    let fixture = auth_session_proof_fixture()?;
    if ALL_AUTH_SESSION_PROOF_VECTOR_IDS.len() != 4 {
        bail!(
            "expected 4 auth session proof vector ids, got {}",
            ALL_AUTH_SESSION_PROOF_VECTOR_IDS.len()
        );
    }

    run_auth_session_grant_audience_binding_vector()?;
    validate_closed_human_session_shapes()?;
    validate_authorization_dispatch(&fixture)?;
    run_session_pop_presentation_vector()?;
    run_session_bare_bearer_rejected_protected_vector()?;
    run_session_and_device_identity_key_separation_vector()?;
    run_dpop_target_uri_binding_vector()?;
    run_http_signature_operation_route_binding_vector()?;
    run_http_signature_freshness_boundaries_vector()?;

    let cases = fixture
        .cases
        .iter()
        .map(|entry| {
            let case_id = required_str(entry, "name")?.to_owned();
            let assertions = match case_id.as_str() {
                "session_grant_audience_binding" => 4,
                "pop_presentation" => 3,
                "bare_bearer_rejected_protected" => 5,
                "session_and_device_identity_key_separation" => 2,
                "dpop_target_uri_binding" => 6,
                "http_signature_operation_route_binding" => 6,
                "http_signature_freshness_window_boundaries" => 20,
                other => bail!("unexpected auth session proof case {other}"),
            };
            Ok(CaseExecutionResult {
                case_id,
                assertions,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(SuiteExecutionResult {
        entrypoint: "ak.suite.auth.session_proof.v1",
        fixture: AUTH_SESSION_PROOF_FIXTURE_FILE,
        cases,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_session_proof_vectors_run_clean() {
        run_auth_session_proof_fixture_suite().unwrap();
    }
}
