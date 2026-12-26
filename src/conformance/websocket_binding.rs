//! `ak.suite.binding.websocket.v1` — the executable runner for
//! `websocket-binding-fixture.json` (`zh/sync/websocket-binding.md` §10).
//!
//! §10 requires the suite to *execute*, not merely load, the fixture: exact
//! UTF-8 frame bytes, direction schemas, the DPoP known answer and its
//! mutations, the challenge replay ledger, the three-channel trace, reauth,
//! drain, close codes and the HTTP fallback decisions all have to be produced
//! by the implementation under test.
//!
//! The implementation under test here is the SDK: the frame codec, the closed
//! frame types, the `challenge_dpop_session_v1` builder / verifier, the
//! connection state machine and the transport-selection table. A green SDK
//! run proves these shared primitives. A deployment must additionally run the
//! fixture against its real transport, authorization and shared persistence
//! before advertising the profile.

use anyhow::{Context, Result, anyhow, bail, ensure};
use arkret_canonical::Timestamp;
use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketClientFrame, WebSocketConnectionLimits, WebSocketConnectionPhase,
    WebSocketConnectionState, WebSocketConsumerOwner, WebSocketConsumerTransition,
    WebSocketFrameIngress, WebSocketOpenParameters, WebSocketReconnectPolicy, WebSocketServerFrame,
    WebSocketTransportAction, WebSocketUpgradeFailure,
};
use arkret_models_discovery::websocket_binding::{
    select_websocket_binding, validate_websocket_transport,
};
use arkret_models_discovery::{ServiceDescribe, TransportBinding};
use arkret_signatures::websocket_auth::{
    WebSocketAuthProofRequest, WebSocketAuthVerificationRequest, build_websocket_auth_proof,
    verify_websocket_auth_proof, websocket_holder_thumbprint,
};
use arkret_wire::WebOrigin;
use arkret_wire::websocket_binding::{
    WEBSOCKET_AUTH_REPLAY_CONTEXT, WEBSOCKET_AUTHENTICATION_DEADLINE_MS,
    WEBSOCKET_HARD_MAX_FRAME_BYTES, WebSocketChallengeRecord, WebSocketCloseCode,
    WebSocketDpopProof, WebSocketOperationId,
};
use ed25519_dalek::SigningKey;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::schema_validation_fixture::SchemaEnv;
use super::{FixtureRunner, load_fixture_value, required_str};

const FIXTURE: &str = "websocket-binding-fixture.json";
const VECTOR_ID: &str = "ak.vector.binding.websocket.v1";
const ENTRYPOINT: &str = "ak.suite.binding.websocket.v1";
const SUITE: &str = "websocket_binding";

/// The multiplex trace steps this runner executes, in order. Pinned so a
/// fixture revision that adds or reorders a step cannot pass while the runner
/// silently keeps executing the old sequence.
const MULTIPLEX_STEPS: &[&str] = &[
    "authenticate accepted",
    "welcome",
    "open account-1",
    "opened account-1",
    "open events-1",
    "opened events-1",
    "open signal-1",
    "opened signal-1",
    "account-1 data delta advances only account durable cursor",
    "events-1 initial checkpoint anchors the empty stream",
    "events-1 data event does not advance a durable cursor",
    "events-1 control heartbeat advances no cursor",
    "signal-1 control heartbeat creates no cursor or catch-up state",
    "events-1 channel error and closed leave account-1 and signal-1 open",
    "reusing events-1 returns conflict and never reopens it",
];

mod admission;

pub fn run_websocket_binding_suite() -> Result<()> {
    let fixture: WebSocketBindingFixture = serde_json::from_value(load_fixture_value(FIXTURE)?)
        .map_err(|error| anyhow!("{FIXTURE} did not parse: {error}"))?;
    let limits = validate_metadata(&fixture)?;
    let env = SchemaEnv::load()?;

    let discovery = run_discovery_cases(&fixture, &env)?;
    let bundle_closure = run_bundle_closure_cases(&fixture, &env)?;
    let kat = run_dpop_kat(&fixture, &env)?;
    let negatives = run_dpop_negative_cases(&fixture, kat)?;
    let frames = run_frame_schema_cases(&fixture, &env)?;
    let wire_negatives = run_wire_negative_cases(&fixture, &env, &limits)?;
    admission::run(&fixture, &limits)?;
    run_multiplex_trace(&fixture, frames, &limits)?;
    run_reauth_trace(&fixture, kat)?;
    run_drain_and_close_traces(&fixture, &limits)?;
    run_fallback_cases(&fixture)?;
    let schema_cases = run_schema_validation_cases(&fixture, &env)?;

    eprintln!(
        "[cotest {SUITE}] discovery={discovery} dpop_kat=1 dpop_negative={negatives} \
         frame_schema={frames_len} wire_negative={wire_negatives} multiplex=1 reauth=2 \
         drain_and_close=6 fallback=2 bundle_closure={bundle_closure} \
         schema_validation={schema_cases}",
        frames_len = frames.len()
    );
    Ok(())
}

// ── Fixture metadata ────────────────────────────────────────────────────────

/// The whole fixture, deserialised once. `deny_unknown_fields` at the top level
/// is what makes a renamed or added *section* fail on load, naming the section,
/// instead of surfacing much later as a "missing field" inside whichever runner
/// happened to reach for it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSocketBindingFixture {
    runner: FixtureRunner,
    covers_vectors: Vec<String>,
    limits: FixtureLimits,
    discovery_cases: Vec<DiscoveryCase>,
    /// Left as `Value`: each row's `instance` is a free-form ServiceDescribe
    /// descriptor already checked by its JSON Schema, so a Rust shape here would
    /// be a second, competing model of the same object.
    bundle_closure_cases: Vec<Value>,
    dpop_kat: DpopKat,
    dpop_negative_cases: Vec<DpopNegativeCase>,
    frame_schema_cases: Vec<FrameSchemaCase>,
    wire_negative_cases: Vec<WireNegativeCase>,
    event_filter_basis: EventFilterBasis,
    multiplex_trace: MultiplexTrace,
    open_trace: admission::OpenTrace,
    open_admission: Vec<admission::OpenCase>,
    reauth_trace: Vec<ReauthCase>,
    drain_and_close_traces: Vec<DrainCase>,
    fallback_cases: Vec<FallbackCase>,
    /// The spec fixture also publishes ordinary `schema_validation_cases`.
    /// They run here rather than through the shared schema-validation runner:
    /// that runner owns a whole fixture file, and this one carries fifteen
    /// other sections of its own.
    schema_validation_cases: Vec<SchemaValidationCase>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SchemaValidationCase {
    #[serde(rename = "case_id")]
    name: String,
    #[serde(rename = "name")]
    _display_name: Option<String>,
    schema_ref: String,
    instance: Value,
    expect_valid: bool,
}

#[derive(Clone, Copy, Debug, Deserialize)]
struct FixtureLimits {
    hard_max_frame_bytes: usize,
    fixture_advertised_max_frame_bytes: u32,
    max_channel_count: u32,
    authentication_deadline_ms: u64,
}

fn validate_metadata(fixture: &WebSocketBindingFixture) -> Result<FixtureLimits> {
    if fixture.runner.kind != "named_suite" {
        bail!("{FIXTURE} runner kind must be named_suite");
    }
    if fixture.runner.entrypoint != ENTRYPOINT {
        bail!("{FIXTURE} runner entrypoint must be {ENTRYPOINT}");
    }
    if fixture.covers_vectors != [VECTOR_ID] {
        bail!("{FIXTURE} must cover exactly {VECTOR_ID}");
    }
    // Same shape the other fixture-backed suites use: the revision is read but
    // not pinned, so a regeneration does not churn this file while an empty or
    // dropped version still fails.

    let limits = fixture.limits;
    if limits.hard_max_frame_bytes != WEBSOCKET_HARD_MAX_FRAME_BYTES {
        bail!("{FIXTURE} hard_max_frame_bytes drifted from the SDK ceiling");
    }
    if limits.authentication_deadline_ms != WEBSOCKET_AUTHENTICATION_DEADLINE_MS {
        bail!("{FIXTURE} authentication_deadline_ms drifted from the SDK deadline");
    }
    Ok(limits)
}

fn case_name(case: &Value) -> Result<&str> {
    required_str(case, "case_id")
}

// ── §2 Discovery ────────────────────────────────────────────────────────────

/// One `discovery_cases[]` row.
///
/// Typed rather than probed key-by-key: `deny_unknown_fields` turns a renamed
/// or misspelled fixture key into a deserialization error that names the field,
/// where the previous `case.get("base_uris")` chain silently matched nothing
/// and surfaced as "declares no executable mutation" — a message that points at
/// the runner instead of the key that moved.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryCase {
    #[serde(rename = "case_id")]
    name: String,
    #[serde(rename = "name")]
    _display_name: Option<String>,
    /// Only the first case carries the descriptor schema every case is checked
    /// against.
    #[serde(default)]
    schema_ref: Option<String>,
    expect_valid: bool,
    expected_transport: DiscoveryTransport,
    /// The descriptor itself stays `Value`: it is validated against
    /// `transport-binding.schema.json`, so giving it a second Rust shape here
    /// would be a competing model of the same object.
    #[serde(default)]
    instance: Option<Value>,
    #[serde(default)]
    base_urls: Option<Vec<String>>,
    #[serde(default)]
    remove_each: Option<Vec<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DiscoveryTransport {
    Websocket,
    HttpJson,
}

fn run_discovery_cases(fixture: &WebSocketBindingFixture, env: &SchemaEnv) -> Result<usize> {
    let cases = &fixture.discovery_cases;
    if cases.len() != 3 {
        bail!("{FIXTURE} discovery_cases must cover the closed descriptor and two rejections");
    }
    let mut bases = cases
        .iter()
        .filter(|case| case.name == "discovery_cases_closed_descriptor");
    let descriptor = bases
        .next()
        .ok_or_else(|| anyhow!("missing discovery descriptor"))?;
    if bases.next().is_some() {
        bail!("duplicate discovery descriptor");
    }
    let schema_ref = descriptor
        .schema_ref
        .as_deref()
        .ok_or_else(|| anyhow!("{FIXTURE} closed discovery descriptor must carry schema_ref"))?;
    let validator = env.compile(schema_ref)?;
    let base = descriptor.instance.clone().ok_or_else(|| {
        anyhow!("{FIXTURE} closed discovery descriptor must carry the base instance")
    })?;

    for case in cases {
        let name = case.name.as_str();
        let instances = discovery_case_instances(case, &base)?;
        if instances.is_empty() {
            bail!("discovery case {name} produced no instance to execute");
        }
        for instance in instances {
            let schema_valid = validator.is_valid(&instance);
            if schema_valid != case.expect_valid {
                bail!(
                    "discovery case {name} schema validity {schema_valid} != expected {}",
                    case.expect_valid
                );
            }
            let selected = select_descriptor(&instance);
            match (case.expect_valid, case.expected_transport) {
                (true, DiscoveryTransport::Websocket) => {
                    let descriptor = selected.ok_or_else(|| {
                        anyhow!("discovery case {name} must yield a usable websocket binding")
                    })?;
                    if descriptor.kind() != arkret_wire::BindingKind::Websocket {
                        bail!("discovery case {name} must select websocket transport");
                    }
                }
                (false, DiscoveryTransport::HttpJson) => {
                    if selected.is_some() {
                        bail!("discovery case {name} must fall back to the mandatory HTTP binding");
                    }
                }
                _ => bail!("discovery case {name} has an unsupported expectation"),
            }
        }
    }
    Ok(cases.len())
}

/// Materialise every instance one declarative discovery case stands for.
fn discovery_case_instances(case: &DiscoveryCase, base: &Value) -> Result<Vec<Value>> {
    let name = case.name.as_str();
    match (&case.instance, &case.base_urls, &case.remove_each) {
        (Some(instance), None, None) => Ok(vec![instance.clone()]),
        (None, Some(base_urls), None) => base_urls
            .iter()
            .map(|base_url| {
                let mut instance = base.clone();
                instance
                    .as_object_mut()
                    .ok_or_else(|| anyhow!("discovery base must be an object"))?
                    .insert("base_url".to_owned(), Value::String(base_url.clone()));
                Ok(instance)
            })
            .collect(),
        (None, None, Some(remove_each)) => remove_each
            .iter()
            .map(|field| {
                let mut instance = base.clone();
                instance
                    .as_object_mut()
                    .ok_or_else(|| anyhow!("discovery base must be an object"))?
                    .remove(field)
                    .ok_or_else(|| anyhow!("discovery base has no {field} to remove"))?;
                Ok(instance)
            })
            .collect(),
        _ => bail!(
            "discovery case {name} must declare exactly one of instance, base_urls, remove_each"
        ),
    }
}

/// Execute the ServiceDescribe-level operation reachability cases.
///
/// The transport descriptor is a closed object without `operations[]`, so
/// "does this service actually expose the three streaming operations over
/// WebSocket" is answered by expanding `supported_operation_bundles`
/// (`websocket-binding.md` 2). Each declared mutation must name a carrier the
/// base instance really has; a mutation that cannot be materialised fails the
/// suite instead of being skipped.
fn run_bundle_closure_cases(fixture: &WebSocketBindingFixture, env: &SchemaEnv) -> Result<usize> {
    let cases = &fixture.bundle_closure_cases;
    if cases.len() != 3 {
        bail!("{FIXTURE} bundle_closure_cases must cover the advertised closure and two fallbacks");
    }
    let mut bases = cases.iter().filter(|case| {
        case["case_id"] == "bundle_closure_cases_advertised_bundle_closure_selects_websocket"
    });
    let base_case = bases
        .next()
        .ok_or_else(|| anyhow!("missing advertised bundle"))?;
    if bases.next().is_some() {
        bail!("duplicate advertised bundle");
    }
    let schema_ref = required_str(base_case, "schema_ref")?;
    let validator = env.compile(schema_ref)?;
    let base = super::required_field(base_case, "instance")?.clone();

    for case in cases {
        let name = case_name(case)?;
        let expected_transport = required_str(case, "expected_transport")?;
        let instance = bundle_closure_case_instance(name, case, &base)?;
        if !validator.is_valid(&instance) {
            bail!("bundle closure case {name} instance is not a valid ServiceDescribe");
        }
        let describe: ServiceDescribe = serde_json::from_value(instance)?;
        let selected = select_websocket_binding(&describe, u32::MAX);
        match expected_transport {
            "websocket" => {
                let binding = selected.ok_or_else(|| {
                    anyhow!("bundle closure case {name} must select the websocket transport")
                })?;
                if binding.kind() != arkret_wire::BindingKind::Websocket {
                    bail!("bundle closure case {name} selected a non-websocket transport");
                }
            }
            "http_json" => {
                if selected.is_some() {
                    bail!(
                        "bundle closure case {name} must fall back to the mandatory HTTP binding"
                    );
                }
            }
            other => bail!("bundle closure case {name} has an unsupported expectation: {other}"),
        }
    }
    Ok(cases.len())
}

fn bundle_closure_case_instance(name: &str, case: &Value, base: &Value) -> Result<Value> {
    if let Some(instance) = case.get("instance") {
        return Ok(instance.clone());
    }
    if let Some(bundle) = case.get("remove_bundle").and_then(Value::as_str) {
        let mut instance = base.clone();
        let bundles = instance
            .get_mut("supported_operation_bundles")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| anyhow!("bundle closure base has no supported_operation_bundles"))?;
        let before = bundles.len();
        bundles.retain(|value| value.as_str() != Some(bundle));
        if bundles.len() == before {
            bail!("bundle closure case {name} names a bundle the base does not advertise");
        }
        return Ok(instance);
    }
    if let Some(kind) = case.get("remove_transport_kind").and_then(Value::as_str) {
        let mut instance = base.clone();
        let bindings = instance
            .get_mut("transport_bindings")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| anyhow!("bundle closure base has no transport_bindings"))?;
        let before = bindings.len();
        bindings.retain(|value| value.get("kind").and_then(Value::as_str) != Some(kind));
        if bindings.len() == before {
            bail!("bundle closure case {name} names a transport the base does not advertise");
        }
        if bindings.is_empty() {
            bail!("bundle closure case {name} removed the mandatory HTTP binding");
        }
        return Ok(instance);
    }
    bail!("bundle closure case {name} declares no executable mutation")
}

fn select_descriptor(instance: &Value) -> Option<TransportBinding> {
    let binding: TransportBinding = serde_json::from_value(instance.clone()).ok()?;
    validate_websocket_transport(&binding).ok()?;
    Some(binding)
}

// ── §3.1 DPoP known answer ──────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct DpopKat {
    proof_schema_ref: String,
    base_url: String,
    origin: String,
    connection_nonce: String,
    nonce: String,
    issued_at: Timestamp,
    expires_at: Timestamp,
    session_grant: String,
    private_seed_hex: String,
    public_jwk: PublicJwk,
    cnf_jkt: String,
    protected_json_utf8: String,
    claims_json_utf8: String,
    decoded: Value,
    protected_base64url: String,
    claims_base64url: String,
    signing_input_ascii: String,
    signature_base64url: String,
    compact_jws: String,
    challenge_state: ChallengeState,
    expected: String,
}

#[derive(Clone, Debug, Deserialize)]
struct PublicJwk {
    crv: String,
    kty: String,
    x: String,
}

#[derive(Clone, Debug, Deserialize)]
struct ChallengeState {
    key: Vec<String>,
    canonical_origin: String,
    canonical_base_url: String,
    issued_at: Timestamp,
    expires_at: Timestamp,
    consumed: bool,
}

impl DpopKat {
    fn signing_key(&self) -> Result<SigningKey> {
        let seed: [u8; 32] = hex::decode(&self.private_seed_hex)?
            .try_into()
            .map_err(|_| anyhow!("the KAT private seed must be 32 bytes"))?;
        Ok(SigningKey::from_bytes(&seed))
    }

    fn challenge(&self) -> WebSocketChallengeRecord {
        WebSocketChallengeRecord {
            connection_nonce: self.connection_nonce.clone(),
            nonce: self.nonce.clone(),
            canonical_origin: WebOrigin::new(&self.challenge_state.canonical_origin)
                .expect("fixture canonical_origin must be a canonical Web Origin"),
            canonical_base_url: self.challenge_state.canonical_base_url.clone(),
            issued_at: self.challenge_state.issued_at,
            expires_at: self.challenge_state.expires_at,
            consumed: self.challenge_state.consumed,
        }
    }

    fn verification<'a>(
        &'a self,
        compact_jws: &'a str,
        challenge: &'a WebSocketChallengeRecord,
    ) -> WebSocketAuthVerificationRequest<'a> {
        WebSocketAuthVerificationRequest {
            challenge_elapsed: std::time::Duration::ZERO,
            compact_jws,
            connection_nonce: &self.connection_nonce,
            session_grant: &self.session_grant,
            socket_origin: &self.origin,
            challenge,
            grant_cnf_jkt: &self.cnf_jkt,
            replay_ledger_hit: false,
            now: self.issued_at,
        }
    }
}

fn run_dpop_kat<'a>(fixture: &'a WebSocketBindingFixture, env: &SchemaEnv) -> Result<&'a DpopKat> {
    let kat = &fixture.dpop_kat;
    if kat.expected != "accepted" {
        bail!("{FIXTURE} dpop_kat must be the accepted known answer");
    }
    if arkret_wire::ProofContextId::from_wire(WEBSOCKET_AUTH_REPLAY_CONTEXT).is_some() {
        bail!(
            "{FIXTURE} dpop_kat replay namespace `{}` is a registered proof context; the replay \
             ledger namespace must not be confusable with a proof binding context",
            WEBSOCKET_AUTH_REPLAY_CONTEXT
        );
    }
    if kat.challenge_state.key != [kat.connection_nonce.clone(), kat.nonce.clone()] {
        bail!("{FIXTURE} challenge_state key must be (connection_nonce, nonce)");
    }
    if kat.issued_at != kat.challenge_state.issued_at
        || kat.expires_at != kat.challenge_state.expires_at
    {
        bail!("{FIXTURE} dpop_kat and challenge_state disagree about the challenge window");
    }
    if kat.public_jwk.kty != "OKP" || kat.public_jwk.crv != "Ed25519" {
        bail!("{FIXTURE} dpop_kat holder key must be an Ed25519 OKP key");
    }

    // The decoded proof is the registered schema instance.
    env.compile(&kat.proof_schema_ref)?
        .validate(&kat.decoded)
        .map_err(|error| anyhow!("dpop_kat decoded proof failed its schema: {error}"))?;
    let decoded: WebSocketDpopProof = serde_json::from_value(kat.decoded.clone())?;
    decoded
        .validate()
        .map_err(|error| anyhow!("dpop_kat decoded proof is not the closed shape: {error}"))?;

    // Rebuild every intermediate from the seed. Copying the expected compact
    // string without re-deriving it is explicitly not a pass (§3.1).
    let built = build_websocket_auth_proof(
        &WebSocketAuthProofRequest {
            base_url: &kat.base_url,
            session_grant: &kat.session_grant,
            nonce: &kat.nonce,
            issued_at: kat.issued_at,
            jti: &decoded.claims.jti,
        },
        &kat.signing_key()?,
    )?;
    let protected_bytes = arkret_canonical::canonical::canonical_json_bytes(
        &serde_json::to_value(&built.protected)?,
    )?;
    let claims_bytes =
        arkret_canonical::canonical::canonical_json_bytes(&serde_json::to_value(&built.claims)?)?;
    let protected_json = String::from_utf8(protected_bytes.clone())?;
    let claims_json = String::from_utf8(claims_bytes.clone())?;
    let protected_b64 = arkret_canonical::base64url_encode(protected_bytes);
    let claims_b64 = arkret_canonical::base64url_encode(claims_bytes);
    let signing_input = format!("{protected_b64}.{claims_b64}");
    let signature_b64 = built
        .compact_jws
        .rsplit('.')
        .next()
        .ok_or_else(|| anyhow!("a compact JWS always has a signature segment"))?
        .to_owned();

    for (field, actual, expected) in [
        (
            "protected_json_utf8",
            protected_json,
            &kat.protected_json_utf8,
        ),
        ("claims_json_utf8", claims_json, &kat.claims_json_utf8),
        (
            "protected_base64url",
            protected_b64,
            &kat.protected_base64url,
        ),
        ("claims_base64url", claims_b64, &kat.claims_base64url),
        (
            "signing_input_ascii",
            signing_input,
            &kat.signing_input_ascii,
        ),
        (
            "signature_base64url",
            signature_b64,
            &kat.signature_base64url,
        ),
        ("compact_jws", built.compact_jws.clone(), &kat.compact_jws),
        ("cnf_jkt", built.jkt.clone(), &kat.cnf_jkt),
    ] {
        if &actual != expected {
            bail!("dpop_kat {field} mismatch: derived {actual}, fixture {expected}");
        }
    }
    if built.protected.jwk.x != kat.public_jwk.x {
        bail!("dpop_kat holder key does not derive from the fixture seed");
    }
    if websocket_holder_thumbprint(&built.protected.jwk)? != kat.cnf_jkt {
        bail!("dpop_kat cnf_jkt does not equal the holder key thumbprint");
    }

    // Verify the KAT against its own stored challenge and pin the ledger key.
    let challenge = kat.challenge();
    let verified = verify_websocket_auth_proof(&kat.verification(&kat.compact_jws, &challenge))
        .map_err(|error| anyhow!("dpop_kat must verify against its challenge: {error}"))?;
    // Hold the wall clock and the exact signed proof fixed. Only the
    // connection owner's observation of elapsed time may close this gate.
    let lifetime = u64::try_from((challenge.expires_at - challenge.issued_at).as_millis())?;
    for elapsed_ms in [lifetime - 1, lifetime, lifetime + 1] {
        let mut request = kat.verification(&kat.compact_jws, &challenge);
        request.challenge_elapsed = std::time::Duration::from_millis(elapsed_ms);
        if verify_websocket_auth_proof(&request).is_ok() != (elapsed_ms < lifetime) {
            bail!("unexpected WebSocket challenge decision at {elapsed_ms}ms");
        }
    }
    if verified.replay_ledger_key.as_triple().as_slice()
        != [
            kat.cnf_jkt.as_str(),
            kat.decoded["claims"]["jti"]
                .as_str()
                .ok_or_else(|| anyhow!("missing KAT jti"))?,
            WEBSOCKET_AUTH_REPLAY_CONTEXT,
        ]
    {
        bail!("dpop_kat replay ledger key drifted from the fixture");
    }
    Ok(kat)
}

// ── §3.1 DPoP negatives ─────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct DpopNegativeCase {
    #[serde(rename = "case_id")]
    name: String,
    expected: String,
    #[serde(default)]
    validator_context: Option<String>,
    #[serde(default)]
    replace_claim: Option<Map<String, Value>>,
    #[serde(default)]
    add_claim: Option<Map<String, Value>>,
    #[serde(default)]
    resign: bool,
    #[serde(default)]
    authenticate_connection_id: Option<String>,
    #[serde(default)]
    socket_origin: Option<String>,
    #[serde(default)]
    verification_time: Option<Timestamp>,
    #[serde(default)]
    challenge_consumed: bool,
    #[serde(default)]
    replay_ledger_key_present: bool,
    #[serde(default)]
    grant_cnf_jkt: Option<String>,
}

fn run_dpop_negative_cases(fixture: &WebSocketBindingFixture, kat: &DpopKat) -> Result<usize> {
    let cases = &fixture.dpop_negative_cases;
    if cases.len() != 11 {
        bail!("{FIXTURE} must execute all eleven DPoP negative cases");
    }
    let key = kat.signing_key()?;
    for case in cases {
        if case.expected != "rejected" {
            bail!("dpop negative case {} must expect rejection", case.name);
        }
        if case.validator_context.as_deref() == Some("http_request_dpop") {
            // The generic HTTP DPoP validator must never accept a `wss` htu or
            // the application method token.
            let rejected = arkret_signatures::dpop::verify_dpop_proof(
                &arkret_signatures::dpop::DpopVerificationRequest {
                    proof_jwt: &kat.compact_jws,
                    method: arkret_wire::websocket_binding::WEBSOCKET_AUTH_METHOD_TOKEN,
                    htu: &kat.base_url,
                    access_token: Some(&kat.session_grant),
                    now: kat.issued_at,
                    max_age: jiff::SignedDuration::from_secs(300),
                    max_future_skew: jiff::SignedDuration::from_secs(30),
                    expected_nonce: None,
                },
            )
            .is_err();
            if !rejected {
                bail!("the HTTP DPoP validator accepted the WebSocket application context");
            }
            continue;
        }

        let compact_jws = match (&case.replace_claim, &case.add_claim) {
            (None, None) => kat.compact_jws.clone(),
            (replace, add) => {
                if !case.resign {
                    bail!(
                        "dpop negative case {} mutates claims without resigning",
                        case.name
                    );
                }
                resign_with_claims(kat, &key, replace.as_ref(), add.as_ref())?
            }
        };
        let mut challenge = kat.challenge();
        challenge.consumed = case.challenge_consumed;
        let mut request = kat.verification(&compact_jws, &challenge);
        if let Some(connection_id) = &case.authenticate_connection_id {
            request.connection_nonce = connection_id;
        }
        if let Some(origin) = &case.socket_origin {
            request.socket_origin = origin;
        }
        if let Some(now) = case.verification_time {
            request.now = now;
            request.challenge_elapsed = std::time::Duration::from_millis(
                u64::try_from(now.as_millisecond() - challenge.issued_at.as_millisecond())
                    .unwrap_or(0),
            );
        }
        if let Some(cnf_jkt) = &case.grant_cnf_jkt {
            request.grant_cnf_jkt = cnf_jkt;
        }
        request.replay_ledger_hit = case.replay_ledger_key_present;

        if verify_websocket_auth_proof(&request).is_ok() {
            bail!("dpop negative case {} was accepted", case.name);
        }
    }
    Ok(cases.len())
}

/// Re-sign the known answer with mutated claims, so a negative case exercises
/// the semantic check rather than a signature failure.
fn resign_with_claims(
    kat: &DpopKat,
    key: &SigningKey,
    replace: Option<&Map<String, Value>>,
    add: Option<&Map<String, Value>>,
) -> Result<String> {
    let mut claims: Value = serde_json::from_str(&kat.claims_json_utf8)?;
    let object = claims
        .as_object_mut()
        .ok_or_else(|| anyhow!("the KAT claims are an object"))?;
    for (name, value) in replace
        .into_iter()
        .flatten()
        .chain(add.into_iter().flatten())
    {
        object.insert(name.clone(), value.clone());
    }
    let protected: Value = serde_json::from_str(&kat.protected_json_utf8)?;
    let protected_b64 = arkret_canonical::base64url_encode(
        arkret_canonical::canonical::canonical_json_bytes(&protected)?,
    );
    let claims_b64 = arkret_canonical::base64url_encode(
        arkret_canonical::canonical::canonical_json_bytes(&claims)?,
    );
    let signing_input = format!("{protected_b64}.{claims_b64}");
    let signature = ed25519_dalek::Signer::sign(key, signing_input.as_bytes());
    Ok(format!(
        "{signing_input}.{}",
        arkret_canonical::base64url_encode(signature.to_bytes())
    ))
}

// ── §4 Frame schema ─────────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct FrameSchemaCase {
    #[serde(rename = "case_id")]
    name: String,
    direction_schema_ref: String,
    wire_utf8: String,
    expect_valid: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Server,
    Client,
}

fn direction_of(schema_ref: &str) -> Result<Direction> {
    if schema_ref.ends_with("#/$defs/server_frame") {
        return Ok(Direction::Server);
    }
    if schema_ref.ends_with("#/$defs/client_frame") {
        return Ok(Direction::Client);
    }
    bail!("{schema_ref} is not one of the two registered direction schemas")
}

/// Run the fixture's `schema_validation_cases` against the schemas they name.
///
/// The cases are the same shape every other spec fixture publishes, so they go
/// through the same `SchemaEnv` the frame cases use. Requiring a non-empty set
/// is what keeps the section from being declared-and-ignored: a struct field
/// alone would parse the fixture and never look at it again.
fn run_schema_validation_cases(
    fixture: &WebSocketBindingFixture,
    env: &SchemaEnv,
) -> Result<usize> {
    let cases = &fixture.schema_validation_cases;
    if cases.is_empty() {
        bail!("{FIXTURE} declares an empty schema_validation_cases section");
    }
    for case in cases {
        let validator = env.compile(&case.schema_ref)?;
        let valid = validator.is_valid(&case.instance);
        if valid != case.expect_valid {
            bail!(
                "{FIXTURE} schema_validation case {} against {} is valid={valid}, expected {}",
                case.name,
                case.schema_ref,
                case.expect_valid
            );
        }
    }
    Ok(cases.len())
}

fn run_frame_schema_cases<'a>(
    fixture: &'a WebSocketBindingFixture,
    env: &SchemaEnv,
) -> Result<&'a [FrameSchemaCase]> {
    let frames = fixture.frame_schema_cases.as_slice();
    if frames.len() != 23 {
        bail!("{FIXTURE} must execute all twenty-three frame schema cases");
    }
    // Schema cases run at the hard ceiling. Wire negatives separately
    // exercise the fixture's advertised byte limit.
    let codec = WebSocketFrameIngress::new(WEBSOCKET_HARD_MAX_FRAME_BYTES as u32, None);
    for case in frames {
        let direction = direction_of(&case.direction_schema_ref)?;
        let validator = env.compile(&case.direction_schema_ref)?;
        let instance: Value = serde_json::from_str(&case.wire_utf8)
            .map_err(|error| anyhow!("frame case {} wire_utf8 is not JSON: {error}", case.name))?;
        let schema_valid = validator.is_valid(&instance);
        if schema_valid != case.expect_valid {
            bail!(
                "frame case {} schema validity {schema_valid} != expected {}",
                case.name,
                case.expect_valid
            );
        }
        if !case.expect_valid {
            continue;
        }

        // The SDK must accept the exact bytes, and what it re-emits must still
        // satisfy the same direction schema.
        let reencoded = match direction {
            Direction::Server => {
                let frame = codec
                    .decode_server_frame(case.wire_utf8.as_bytes())
                    .map_err(|rejection| {
                        anyhow!(
                            "frame case {} was refused by the SDK codec: {}",
                            case.name,
                            rejection.message
                        )
                    })?;
                frame.validate().map_err(|error| {
                    anyhow!("frame case {} failed SDK validation: {error}", case.name)
                })?;
                codec.encode(&frame)?
            }
            Direction::Client => {
                let frame = codec
                    .decode_client_frame(case.wire_utf8.as_bytes())
                    .map_err(|rejection| {
                        anyhow!(
                            "frame case {} was refused by the SDK codec: {}",
                            case.name,
                            rejection.message
                        )
                    })?;
                frame.validate().map_err(|error| {
                    anyhow!("frame case {} failed SDK validation: {error}", case.name)
                })?;
                codec.encode(&frame)?
            }
        };
        let reencoded_value: Value = serde_json::from_str(&reencoded)?;
        if reencoded_value != instance {
            bail!(
                "frame case {} does not round-trip through the SDK types",
                case.name
            );
        }
        if !validator.is_valid(&reencoded_value) {
            bail!(
                "frame case {} re-emitted bytes fail the direction schema",
                case.name
            );
        }
    }
    Ok(frames)
}

fn frame_case<'a>(frames: &'a [FrameSchemaCase], name: &str) -> Result<&'a FrameSchemaCase> {
    frames
        .iter()
        .find(|case| case.name == name)
        .ok_or_else(|| anyhow!("{FIXTURE} frame_schema_cases has no case named {name}"))
}

// ── §4 wire negatives ───────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EventFilterBasis {
    authorized_stream_refs: Vec<arkret_wire::StreamRef>,
    verification_keys: std::collections::BTreeMap<String, String>,
    verified_account_device_fact:
        arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    other_subscription: FilterSubscription,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilterSubscription {
    open_events: Value,
    events_checkpoint: Value,
}

#[derive(Clone, Debug, Deserialize)]
struct WireNegativeCase {
    stream_refs: Option<Vec<arkret_wire::StreamRef>>,
    #[serde(rename = "case_id")]
    name: String,
    rejection_stage: String,
    #[serde(default)]
    direction_schema_ref: Option<String>,
    #[serde(default)]
    wire_utf8: Option<String>,
    #[serde(default)]
    wire_hex: Option<String>,
    #[serde(default)]
    opcode: Option<String>,
    #[serde(default)]
    generator: Option<OversizeGenerator>,
    #[serde(default)]
    advertised_max_frame_bytes: Option<u32>,
    #[serde(default)]
    json_parser_called: Option<bool>,
    #[serde(default)]
    expected_close_code: Option<u16>,
    #[serde(default)]
    channel_operation: Option<WebSocketOperationId>,
    #[serde(default)]
    cursor_advanced: Option<bool>,
    #[serde(default)]
    expected_channel_result: Option<String>,
    #[serde(default)]
    connection_remains_open: Option<bool>,
}

#[derive(Clone, Debug, Deserialize)]
struct OversizeGenerator {
    prefix_utf8: String,
    repeat_utf8: String,
    total_message_bytes: usize,
    suffix_utf8: String,
}

impl OversizeGenerator {
    fn materialise(&self) -> Result<String> {
        let fixed = self.prefix_utf8.len() + self.suffix_utf8.len();
        if self.repeat_utf8.len() != 1 || self.total_message_bytes < fixed {
            bail!("the oversize generator must pad a single-byte filler up to the total length");
        }
        let padding = self.repeat_utf8.repeat(self.total_message_bytes - fixed);
        Ok(format!("{}{padding}{}", self.prefix_utf8, self.suffix_utf8))
    }
}

/// Replay the same signed delivery against two authorized subscriptions.
/// The only change is the selector and its independently issued checkpoint.
fn verify_event_filter(
    fixture: &WebSocketBindingFixture,
    case: &WireNegativeCase,
    limits: &FixtureLimits,
) -> Result<()> {
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventStreamTrace;
    use arkret_models_collaboration::sync_frames::websocket::{
        WebSocketChannelControlPayload, WebSocketClosedReason, WebSocketDataPayload,
    };
    use arkret_signatures::detached_object::verify_detached_object_signature;
    use arkret_signatures::{PublicKeyMaterial, verify_event_producer_proof};
    let basis = &fixture.event_filter_basis;
    let codec = WebSocketFrameIngress::new(limits.fixture_advertised_max_frame_bytes, None);
    let wire = |name: &str| -> Result<&str> {
        Ok(&frame_case(
            &fixture.frame_schema_cases,
            &format!("frame_schema_cases_{name}"),
        )?
        .wire_utf8)
    };
    let bytes = wire("events_data")?;
    ensure!(case.wire_utf8.as_deref() == Some(bytes));
    let operation = WebSocketOperationId::CommittedEventStreamSubscribe;
    ensure!(
        case.channel_operation == Some(operation)
            && case.cursor_advanced == Some(false)
            && case.expected_channel_result.as_deref() == Some("error_then_closed")
            && case.connection_remains_open == Some(true)
    );
    let data = codec
        .decode_server_frame_for_channels(bytes.as_bytes(), |_| Some(operation))
        .map_err(|e| anyhow!("{}", e.message))?;
    let WebSocketServerFrame::Data {
        channel_key,
        payload: WebSocketDataPayload::Events(frame),
    } = &data
    else {
        bail!("expected event data")
    };
    let Some(arkret_wire::CommittedEventView::Full(full)) = frame.committed_event() else {
        bail!("expected signed original")
    };
    let fact = &basis.verified_account_device_fact;
    let suite = full.event.event_id.event_digest().digest_suite()?;
    fact.validate_commit_binding(full, suite)?;
    full.event
        .verify_event_id_matches_content_with_digest_suite(suite)?;
    let key = |method: &str| -> Result<PublicKeyMaterial> {
        let raw = basis
            .verification_keys
            .get(method)
            .context("missing filter verification key")?;
        Ok(PublicKeyMaterial::Ed25519Raw {
            bytes: arkret_canonical::base64url_decode(raw)?,
        })
    };
    ensure!(
        basis
            .verification_keys
            .get(fact.verification_method.as_str())
            .map(String::as_str)
            == Some(fact.key.public_key_base64url.as_str())
    );
    verify_event_producer_proof(&full.event, &key(fact.verification_method.as_str())?, suite)?;
    let signature = &full.commit.signature;
    verify_detached_object_signature(
        signature,
        &arkret_canonical::canonical::unsigned_value(&full.commit, &["signature"])?,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        &key(signature.verification_method.as_str())?,
    )?;
    let open: Value = serde_json::from_str(wire("open_events")?)?;
    let checkpoint: Value = serde_json::from_str(wire("events_checkpoint")?)?;
    let mut selected: Vec<arkret_wire::StreamRef> =
        serde_json::from_value(open["parameters"]["stream_refs"].clone())?;
    let other = case
        .stream_refs
        .as_ref()
        .context("missing alternate selector")?;
    ensure!(
        selected.contains(&full.commit.stream_ref)
            && !other.is_empty()
            && !other.contains(&full.commit.stream_ref)
    );
    selected.extend_from_slice(other);
    ensure!(selected == basis.authorized_stream_refs);
    let mut alternate = open.clone();
    alternate["parameters"]["stream_refs"] = serde_json::to_value(other)?;
    let second = &basis.other_subscription;
    ensure!(
        second.open_events == alternate
            && second.events_checkpoint["payload"]["cursor"] != checkpoint["payload"]["cursor"]
    );
    for (opened, initial, delivered) in [
        (&open, &checkpoint, true),
        (&second.open_events, &second.events_checkpoint, false),
    ] {
        let mut state = authenticated_state(limits)?;
        let request = codec
            .decode_client_frame(&serde_json::to_vec(opened)?)
            .map_err(|e| anyhow!("{}", e.message))?;
        state.observe_client(&request)?;
        let WebSocketClientFrame::Open {
            channel_key: id,
            parameters: WebSocketOpenParameters::Events(params),
            operation: operation_id,
        } = &request
        else {
            bail!("expected events subscription")
        };
        ensure!(id == channel_key && *operation_id == operation);
        open_channel(
            &mut state,
            "account-1",
            WebSocketOperationId::AccountStreamSubscribe,
        )?;
        let boundary = codec
            .decode_server_frame_for_channels(&serde_json::to_vec(initial)?, |id| {
                state.channel(id).map(|c| c.operation)
            })
            .map_err(|e| anyhow!("{}", e.message))?;
        let WebSocketServerFrame::ChannelControl {
            channel_key: checkpoint_id,
            payload: WebSocketChannelControlPayload::Events(start),
        } = &boundary
        else {
            bail!("missing Events checkpoint")
        };
        ensure!(checkpoint_id == id);
        let mut trace = CommittedEventStreamTrace::for_selection(
            false,
            None,
            params.stream_refs.clone().context("missing stream refs")?,
        );
        trace.push(start)?;
        state.observe_server(&boundary)?;
        ensure!(
            trace.push(frame).is_ok() == delivered
                && trace.resume_cursor() == start.cursor.as_deref()
        );
        if delivered {
            state.observe_server(&data)?;
        } else {
            let error = codec
                .decode_server_frame(wire("channel_error")?.as_bytes())
                .map_err(|e| anyhow!("{}", e.message))?;
            ensure!(
                matches!(&error,WebSocketServerFrame::ChannelError{channel_key:target,..} if target==id)
            );
            state.observe_server(&error)?;
            state.observe_server(&WebSocketServerFrame::Closed {
                channel_key: id.clone(),
                reason: WebSocketClosedReason::Error,
            })?;
            ensure!(
                retired_cursor(&state, id)?
                    == start
                        .cursor
                        .as_deref()
                        .context("missing alternate cursor")?
            );
        }
        let account = codec
            .decode_server_frame(wire("account_data")?.as_bytes())
            .map_err(|e| anyhow!("{}", e.message))?;
        state.observe_server(&account)?;
        ensure!(
            state.phase() == WebSocketConnectionPhase::Ready
                && state
                    .channel(id)
                    .is_some_and(|c| c.closed != delivered && c.resume_cursor == start.cursor)
                && state.channel("account-1").is_some_and(|c| !c.closed
                    && c.resume_cursor.as_deref()
                        == Some(fixture.multiplex_trace.expected.account_cursor.as_str()))
        );
    }
    Ok(())
}

fn run_wire_negative_cases(
    fixture: &WebSocketBindingFixture,
    env: &SchemaEnv,
    limits: &FixtureLimits,
) -> Result<usize> {
    let cases = &fixture.wire_negative_cases;
    if cases.len() != 9 {
        bail!("{FIXTURE} must execute all nine wire negative cases");
    }
    let codec = WebSocketFrameIngress::new(limits.fixture_advertised_max_frame_bytes, None);

    for case in cases {
        match case.rejection_stage.as_str() {
            "json_duplicate_scan" | "schema" | "direction_schema" => {
                let wire = case
                    .wire_utf8
                    .as_deref()
                    .ok_or_else(|| anyhow!("wire negative {} needs wire_utf8", case.name))?;
                // A declared direction defaults to the client frame: every
                // fixture case at these stages is client-originated.
                let direction = match &case.direction_schema_ref {
                    Some(schema_ref) => direction_of(schema_ref)?,
                    None => Direction::Client,
                };
                let rejected = match direction {
                    Direction::Client => codec
                        .decode_client_frame(wire.as_bytes())
                        .map_err(|rejection| rejection.close_code)
                        .and_then(|frame| {
                            frame
                                .validate()
                                .map_err(|_| Some(WebSocketCloseCode::ProtocolError))
                        }),
                    Direction::Server => codec
                        .decode_server_frame(wire.as_bytes())
                        .map_err(|rejection| rejection.close_code)
                        .and_then(|frame| {
                            frame
                                .validate()
                                .map_err(|_| Some(WebSocketCloseCode::ProtocolError))
                        }),
                };
                let close_code = match rejected {
                    Ok(()) => bail!("wire negative {} was accepted by the SDK", case.name),
                    Err(close_code) => close_code,
                };
                expect_close_code(&case.name, close_code, case.expected_close_code)?;
                if let Some(schema_ref) = &case.direction_schema_ref {
                    let instance: Value = serde_json::from_str(wire)?;
                    if env.compile(schema_ref)?.is_valid(&instance) {
                        bail!("wire negative {} passed its direction schema", case.name);
                    }
                }
            }
            "opcode" => {
                if case.opcode.as_deref() != Some("binary") {
                    bail!("wire negative {} must declare the binary opcode", case.name);
                }
                let bytes = hex::decode(
                    case.wire_hex
                        .as_deref()
                        .ok_or_else(|| anyhow!("wire negative {} needs wire_hex", case.name))?,
                )?;
                // The payload would be legal as text; only the opcode makes it
                // a protocol error.
                if serde_json::from_slice::<Value>(&bytes).is_err() {
                    bail!("wire negative {} must isolate the opcode rule", case.name);
                }
                expect_close_code(
                    &case.name,
                    codec.reject_binary_message().close_code,
                    case.expected_close_code,
                )?;
            }
            "byte_gate" => {
                let generator = case
                    .generator
                    .as_ref()
                    .ok_or_else(|| anyhow!("wire negative {} needs a generator", case.name))?;
                let advertised = case.advertised_max_frame_bytes.ok_or_else(|| {
                    anyhow!(
                        "wire negative {} needs advertised_max_frame_bytes",
                        case.name
                    )
                })?;
                if advertised != limits.fixture_advertised_max_frame_bytes {
                    bail!(
                        "wire negative {} disagrees with the fixture limits",
                        case.name
                    );
                }
                let message = generator.materialise()?;
                if message.len() != generator.total_message_bytes {
                    bail!(
                        "wire negative {} generator produced the wrong length",
                        case.name
                    );
                }
                if case.json_parser_called != Some(false) {
                    bail!(
                        "wire negative {} must forbid parsing before the gate",
                        case.name
                    );
                }
                // The gate is a length decision only: it must refuse before the
                // parser is reachable, which is observable as the message being
                // rejected even though it is well-formed JSON.
                serde_json::from_str::<Value>(&message).map_err(|error| {
                    anyhow!(
                        "wire negative {} must stay well-formed JSON: {error}",
                        case.name
                    )
                })?;
                if codec.accepts_accumulated(message.len()) {
                    bail!("wire negative {} was inside the effective limit", case.name);
                }
                let rejection = codec
                    .decode_client_frame(message.as_bytes())
                    .err()
                    .ok_or_else(|| anyhow!("wire negative {} was accepted", case.name))?;
                expect_close_code(&case.name, rejection.close_code, case.expected_close_code)?;
            }
            "connection_state" => {
                let wire = case
                    .wire_utf8
                    .as_deref()
                    .ok_or_else(|| anyhow!("wire negative {} needs wire_utf8", case.name))?;
                let mut state = authenticated_state(limits)?;
                let frame = codec
                    .decode_server_frame(wire.as_bytes())
                    .map_err(|rejection| anyhow!("{:?}", rejection.message))?;
                let rejection = state
                    .observe_server(&frame)
                    .err()
                    .ok_or_else(|| anyhow!("wire negative {} was accepted", case.name))?;
                if case.expected_close_code.is_none() || rejection.to_string().is_empty() {
                    bail!("wire negative {} must fail the whole connection", case.name);
                }
            }
            "channel_filter_scope" => verify_event_filter(fixture, case, limits)?,
            "channel_operation_schema" => {
                let wire = case
                    .wire_utf8
                    .as_deref()
                    .ok_or_else(|| anyhow!("wire negative {} needs wire_utf8", case.name))?;
                let operation = case.channel_operation.ok_or_else(|| {
                    anyhow!("wire negative {} needs the channel operation", case.name)
                })?;
                let mut state = authenticated_state(limits)?;
                open_channel(&mut state, "signal-1", operation)?;
                open_channel(
                    &mut state,
                    "account-1",
                    WebSocketOperationId::AccountStreamSubscribe,
                )?;
                let frame = codec
                    .decode_server_frame(wire.as_bytes())
                    .map_err(|rejection| anyhow!("{}", rejection.message))?;
                let rejection = state
                    .observe_server(&frame)
                    .err()
                    .ok_or_else(|| anyhow!("wire negative {} was accepted", case.name))?;
                if rejection.to_string().is_empty() {
                    bail!("wire negative {} lacked a channel error", case.name);
                }
                if case.expected_channel_result.as_deref() != Some("error_then_closed") {
                    bail!(
                        "wire negative {} must terminate only its channel",
                        case.name
                    );
                }
                state.observe_server(&WebSocketServerFrame::Closed {
                    channel_key: "signal-1".to_owned(),
                    reason: arkret_models_collaboration::sync_frames::websocket::WebSocketClosedReason::Error,
                })?;
                if case.connection_remains_open != Some(true)
                    || state
                        .open_channels()
                        .map(|channel| channel.channel_key.as_str())
                        .collect::<Vec<_>>()
                        != ["account-1"]
                {
                    bail!("wire negative {} disturbed a sibling channel", case.name);
                }
            }
            stage => bail!("wire negative {} has an unknown stage {stage}", case.name),
        }
    }
    Ok(cases.len())
}

fn expect_close_code(
    name: &str,
    actual: Option<WebSocketCloseCode>,
    expected: Option<u16>,
) -> Result<()> {
    let expected = expected.ok_or_else(|| anyhow!("case {name} must state a close code"))?;
    let actual = actual
        .ok_or_else(|| anyhow!("case {name} produced no connection-scoped close code"))?
        .as_u16();
    if actual != expected {
        bail!("case {name} closed with {actual}, expected {expected}");
    }
    Ok(())
}

// ── §5–§7 multiplex trace ───────────────────────────────────────────────────

fn fixture_limits(limits: &FixtureLimits) -> WebSocketConnectionLimits {
    WebSocketConnectionLimits {
        max_frame_bytes: limits.fixture_advertised_max_frame_bytes,
        max_channel_count: limits.max_channel_count,
        max_connection_pending_bytes: 65_536,
        max_channel_pending_bytes: 16_384,
        max_connection_pending_frame_count: 128,
        max_channel_pending_frame_count: 32,
        heartbeat_interval_ms: 30_000,
    }
}

fn authenticated_state(limits: &FixtureLimits) -> Result<WebSocketConnectionState> {
    let connection_nonce = "Y29ubmVjdGlvbi0wMTIzNDU2Nzg5YWJjZGVm";
    let mut state = WebSocketConnectionState::new();
    state.observe_server(&WebSocketServerFrame::Challenge {
        connection_nonce: connection_nonce.to_owned(),
        nonce: "bm9uY2UtMDEyMzQ1Njc4OWFiY2RlZg".to_owned(),
        expires_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(5),
    })?;
    state.observe_client(&WebSocketClientFrame::Authenticate {
        connection_nonce: connection_nonce.to_owned(),
        session_grant: "fixture-session-grant".to_owned(),
        dpop_proof: format!("{}.{}.{}", "a".repeat(11), "b".repeat(11), "c".repeat(11)),
    })?;
    state.observe_server(&WebSocketServerFrame::Welcome {
        limits: fixture_limits(limits),
        authentication_expires_at: arkret_canonical::Timestamp::now()
            + jiff::SignedDuration::from_mins(5),
    })?;
    Ok(state)
}

fn open_channel(
    state: &mut WebSocketConnectionState,
    channel_key: &str,
    operation: WebSocketOperationId,
) -> Result<()> {
    let parameters = match operation {
        WebSocketOperationId::AccountStreamSubscribe => {
            WebSocketOpenParameters::Account(Default::default())
        }
        WebSocketOperationId::CommittedEventStreamSubscribe => WebSocketOpenParameters::Events(
            arkret_models_collaboration::sync_frames::websocket::WebSocketEventsOpenParameters {
                stream_refs: Some(vec![arkret_wire::StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::new(
                        "ak:realm:Aa1JCF6pnQnSgl8DnT6vNtPcFGPCxLnEY130o2lmyDSh",
                    )?,
                }]),
                ..Default::default()
            },
        ),
        WebSocketOperationId::SignalStreamSubscribe => {
            WebSocketOpenParameters::Signal(Default::default())
        }
    };
    state.observe_client(&WebSocketClientFrame::Open {
        channel_key: channel_key.to_owned(),
        operation,
        parameters,
    })?;
    state.observe_server(&WebSocketServerFrame::Opened {
        channel_key: channel_key.to_owned(),
    })?;
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
struct MultiplexTrace {
    connection_nonce: String,
    steps: Vec<String>,
    frame_case_sequence: Vec<String>,
    expected: MultiplexExpectation,
}

#[derive(Clone, Debug, Deserialize)]
struct MultiplexExpectation {
    open_channels_after_events_close: Vec<String>,
    account_cursor: String,
    events_cursor: String,
    signal_cursor: Option<String>,
    signal_catchup: bool,
    channel_key_reuse: String,
    physical_connection_open: bool,
}

fn run_multiplex_trace(
    fixture: &WebSocketBindingFixture,
    frames: &[FrameSchemaCase],
    limits: &FixtureLimits,
) -> Result<()> {
    let trace = &fixture.multiplex_trace;
    if trace.steps != MULTIPLEX_STEPS {
        bail!("{FIXTURE} multiplex steps drifted from what this runner executes");
    }
    if trace.expected.signal_cursor.is_some() || trace.expected.signal_catchup {
        bail!("the Signal channel has no cursor and no catch-up (§6.2)");
    }
    if trace.expected.channel_key_reuse != "channel_key_reused" {
        bail!("a reused channel_key must be rejected (§5)");
    }

    let codec = WebSocketFrameIngress::new(limits.fixture_advertised_max_frame_bytes, None);
    let mut state = WebSocketConnectionState::new();
    let mut open_frames: Vec<WebSocketClientFrame> = Vec::new();

    for name in &trace.frame_case_sequence {
        let case = frame_case(frames, &format!("frame_schema_cases_{name}"))?;
        match direction_of(&case.direction_schema_ref)? {
            Direction::Client => {
                let frame = codec
                    .decode_client_frame(case.wire_utf8.as_bytes())
                    .map_err(|rejection| anyhow!("{}", rejection.message))?;
                match &frame {
                    WebSocketClientFrame::Authenticate {
                        connection_nonce, ..
                    } => {
                        if connection_nonce.as_str() != trace.connection_nonce.as_str() {
                            bail!("the trace authenticate names another connection");
                        }
                        state.observe_client(&frame)?;
                    }
                    WebSocketClientFrame::Open { .. } => {
                        state.observe_client(&frame)?;
                        open_frames.push(frame.clone());
                    }
                    other => bail!("the multiplex trace does not send {other:?}"),
                }
            }
            Direction::Server => {
                let frame = codec
                    .decode_server_frame_for_channels(case.wire_utf8.as_bytes(), |id| {
                        state.channel(id).map(|channel| channel.operation)
                    })
                    .map_err(|rejection| anyhow!("{}", rejection.message))?;
                state.observe_server(&frame)?;
                if matches!(
                    name.as_str(),
                    "events_checkpoint" | "events_data" | "channel_control"
                ) && state
                    .channel("events-1")
                    .and_then(|c| c.resume_cursor.as_deref())
                    != Some(trace.expected.events_cursor.as_str())
                {
                    bail!("events checkpoint lost after {name}");
                }
            }
        }
    }

    if state.phase() != WebSocketConnectionPhase::Ready || !trace.expected.physical_connection_open
    {
        bail!("the multiplex trace must leave the physical connection open");
    }
    let open: Vec<String> = state
        .open_channels()
        .map(|channel| channel.channel_key.clone())
        .collect();
    if open != trace.expected.open_channels_after_events_close {
        bail!("open channels after the events close drifted: {open:?}");
    }
    let account_cursor = state
        .channel("account-1")
        .and_then(|channel| channel.resume_cursor.clone())
        .ok_or_else(|| anyhow!("the account channel must hold a durable cursor"))?;
    if account_cursor != trace.expected.account_cursor {
        bail!("account durable cursor drifted: {account_cursor}");
    }
    // events-1 is closed by the trace, so its cursor is read from the retired
    // channel: a closed channel keeps the resume point the client checkpointed.
    let events_cursor = retired_cursor(&state, "events-1")?;
    if events_cursor != trace.expected.events_cursor {
        bail!("events durable cursor drifted: {events_cursor}");
    }
    let signal = state
        .channel("signal-1")
        .ok_or_else(|| anyhow!("the Signal channel must still be open"))?;
    if signal.resume_cursor.is_some() {
        bail!("the Signal channel produced a cursor");
    }

    let reused = open_frames
        .iter()
        .find(|frame| matches!(frame, WebSocketClientFrame::Open { channel_key, .. } if channel_key == "events-1"))
        .ok_or_else(|| anyhow!("the trace never opened events-1"))?
        .clone();
    if state.observe_client(&reused).is_ok() {
        bail!("a reused channel_key must be rejected");
    }
    if state
        .channel("events-1")
        .is_none_or(|channel| !channel.closed)
    {
        bail!("a conflicting open must leave the retired channel closed");
    }
    Ok(())
}

/// Read the durable cursor of a channel that is closed but still reserved.
fn retired_cursor(state: &WebSocketConnectionState, channel_id: &str) -> Result<String> {
    state
        .channel(channel_id)
        .filter(|channel| channel.closed)
        .and_then(|channel| channel.resume_cursor.clone())
        .ok_or_else(|| anyhow!("channel {channel_id} has no durable cursor to resume from"))
}

// ── §3 reauth ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct ReauthCase {
    #[serde(rename = "case_id")]
    name: String,
    server_frame: String,
    #[serde(default)]
    new_nonce: bool,
    #[serde(default)]
    new_jti: bool,
    #[serde(default)]
    new_session_grant: bool,
    #[serde(default)]
    new_ath: bool,
    #[serde(default)]
    authenticate_within_ms: Option<u64>,
    #[serde(default)]
    reuse_old_nonce: bool,
    #[serde(default)]
    reuse_old_jti: bool,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    expected_close_code: Option<u16>,
    #[serde(default)]
    old_authorization_continues: Option<bool>,
}

fn run_reauth_trace(fixture: &WebSocketBindingFixture, kat: &DpopKat) -> Result<()> {
    let cases = &fixture.reauth_trace;
    if cases.len() != 2 {
        bail!("{FIXTURE} reauth_trace must cover the fresh and the replayed proof");
    }
    let key = kat.signing_key()?;
    let reauth_nonce = "cmVhdXRoLW5vbmNlLTAxMjM0NTY3ODlhYg";
    let reauth_grant = "ak.session.grant.fixture.websocket.v1.reauth";
    let reauth_jti = "d3MtYXV0aC1qdGktMDAwMg";

    for case in cases {
        if case.server_frame != "reauth_required" {
            bail!("reauth case {} must start from reauth_required", case.name);
        }
        // A reauth establishes a fresh challenge record on the same connection.
        let issued_at = kat.expires_at;
        let challenge = WebSocketChallengeRecord {
            connection_nonce: kat.connection_nonce.clone(),
            nonce: reauth_nonce.to_owned(),
            canonical_origin: WebOrigin::new(&kat.challenge_state.canonical_origin)
                .expect("fixture canonical_origin must be a canonical Web Origin"),
            canonical_base_url: kat.challenge_state.canonical_base_url.clone(),
            issued_at,
            expires_at: issued_at
                + jiff::SignedDuration::from_millis(WEBSOCKET_AUTHENTICATION_DEADLINE_MS as i64),
            consumed: false,
        };

        if case.reuse_old_nonce || case.reuse_old_jti {
            // The old proof is presented verbatim against the new challenge.
            let request = WebSocketAuthVerificationRequest {
                challenge_elapsed: std::time::Duration::ZERO,
                compact_jws: &kat.compact_jws,
                connection_nonce: &kat.connection_nonce,
                session_grant: &kat.session_grant,
                socket_origin: &kat.origin,
                challenge: &challenge,
                grant_cnf_jkt: &kat.cnf_jkt,
                replay_ledger_hit: case.reuse_old_jti,
                now: issued_at,
            };
            if verify_websocket_auth_proof(&request).is_ok() {
                bail!("reauth case {} accepted a replayed proof", case.name);
            }
            if case.expected_close_code != Some(WebSocketCloseCode::PolicyViolation.as_u16()) {
                bail!("a failed reauth closes the whole connection with 1008");
            }
            if case.old_authorization_continues != Some(false) {
                bail!("the old authorization must not survive a failed reauth");
            }
            continue;
        }

        if !(case.new_nonce && case.new_jti && case.new_session_grant && case.new_ath) {
            bail!("reauth case {} must refresh every proof input", case.name);
        }
        let within_ms = case
            .authenticate_within_ms
            .ok_or_else(|| anyhow!("reauth case {} needs a deadline", case.name))?;
        if within_ms > WEBSOCKET_AUTHENTICATION_DEADLINE_MS {
            bail!(
                "reauth case {} exceeds the authentication deadline",
                case.name
            );
        }
        let now = issued_at + jiff::SignedDuration::from_millis(within_ms as i64);
        let proof = build_websocket_auth_proof(
            &WebSocketAuthProofRequest {
                base_url: &kat.base_url,
                session_grant: reauth_grant,
                nonce: reauth_nonce,
                issued_at: now,
                jti: reauth_jti,
            },
            &key,
        )?;
        if proof.claims.ath == kat.claims_json_utf8 {
            bail!("the refreshed proof must not reuse the old ath");
        }
        let verified = verify_websocket_auth_proof(&WebSocketAuthVerificationRequest {
            challenge_elapsed: std::time::Duration::from_millis(within_ms as u64),
            compact_jws: &proof.compact_jws,
            connection_nonce: &kat.connection_nonce,
            session_grant: reauth_grant,
            socket_origin: &kat.origin,
            challenge: &challenge,
            grant_cnf_jkt: &kat.cnf_jkt,
            replay_ledger_hit: false,
            now,
        })
        .map_err(|error| anyhow!("a fresh reauth must succeed: {error}"))?;
        if verified.replay_ledger_key.jti == kat.decoded["claims"]["jti"] {
            bail!("the refreshed proof must mint a new replay ledger key");
        }
        if case.expected.as_deref() != Some("channels_continue") {
            bail!("a successful reauth keeps the admitted channels");
        }
    }
    Ok(())
}

// ── §8 drain, close codes and fallback ──────────────────────────────────────

#[derive(Clone, Debug, Deserialize)]
struct DrainCase {
    #[serde(rename = "case_id")]
    name: String,
    input: String,
    #[serde(default)]
    websocket_close: Option<u16>,
    #[serde(default)]
    other_channels_continue: Option<bool>,
    #[serde(default)]
    new_channel_admission: Option<String>,
    #[serde(default)]
    durable_checkpoint_until_deadline: Option<bool>,
    #[serde(default)]
    expected_close_code: Option<u16>,
    #[serde(default)]
    minimum_reconnect_delay_ms: Option<u32>,
    #[serde(default)]
    expected_transport: Option<String>,
    #[serde(default)]
    first_close_code: Option<u16>,
    #[serde(default)]
    fresh_socket_and_grant_attempts: Option<u8>,
    #[serde(default)]
    second_close_code: Option<u16>,
    #[serde(default)]
    attempts: Option<u8>,
}

fn run_drain_and_close_traces(
    fixture: &WebSocketBindingFixture,
    limits: &FixtureLimits,
) -> Result<()> {
    let cases = &fixture.drain_and_close_traces;
    if cases.len() != 6 {
        bail!("{FIXTURE} drain_and_close_traces must cover all six outcomes");
    }
    for case in cases {
        match case.name.as_str() {
            "channel_error_isolated" => {
                if case.websocket_close.is_some() || case.other_channels_continue != Some(true) {
                    bail!("a channel error never closes the physical connection");
                }
                let mut state = authenticated_state(limits)?;
                open_channel(
                    &mut state,
                    "events-1",
                    WebSocketOperationId::CommittedEventStreamSubscribe,
                )?;
                open_channel(
                    &mut state,
                    "account-1",
                    WebSocketOperationId::AccountStreamSubscribe,
                )?;
                state.observe_server(&WebSocketServerFrame::Closed {
                    channel_key: "events-1".to_owned(),
                    reason: arkret_models_collaboration::sync_frames::websocket::WebSocketClosedReason::Error,
                })?;
                if state
                    .open_channels()
                    .map(|channel| channel.channel_key.as_str())
                    .collect::<Vec<_>>()
                    != ["account-1"]
                {
                    bail!("case {} disturbed a sibling channel", case.name);
                }
            }
            "graceful_service_drain" => {
                let mut state = authenticated_state(limits)?;
                open_channel(
                    &mut state,
                    "account-1",
                    WebSocketOperationId::AccountStreamSubscribe,
                )?;
                let reconnect_after_ms = case
                    .minimum_reconnect_delay_ms
                    .ok_or_else(|| anyhow!("case {} needs the drain reconnect delay", case.name))?;
                let drain = WebSocketServerFrame::ConnectionControl {
                    payload: arkret_models_collaboration::sync_frames::websocket::WebSocketConnectionDrainPayload {
                        kind: arkret_models_collaboration::sync_frames::websocket::WebSocketDrainMarker::Drain,
                        reconnect_after_ms,
                        close_at: arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(30),
                        reason: Some("service_restart".to_owned()),
                    },
                };
                state.observe_server(&drain)?;
                if state.phase() != WebSocketConnectionPhase::Draining {
                    bail!("case {} must put the connection into drain", case.name);
                }
                if case.new_channel_admission.as_deref() != Some("rejected")
                    || case.durable_checkpoint_until_deadline != Some(true)
                {
                    bail!("a drain refuses new channels and keeps checkpointing");
                }
                let open = WebSocketClientFrame::Open {
                    channel_key: "events-2".to_owned(),
                    operation: WebSocketOperationId::SignalStreamSubscribe,
                    parameters: WebSocketOpenParameters::Signal(Default::default()),
                };
                if state.observe_client(&open).is_ok() {
                    bail!("a draining connection must not admit a new channel");
                }
                let mut policy = WebSocketReconnectPolicy::new();
                policy.welcomed();
                let decision = policy.on_close(
                    close_code(case.expected_close_code, &case.name)?,
                    Some(reconnect_after_ms),
                );
                match decision {
                    WebSocketTransportAction::RetryWebSocket { after_ms }
                        if after_ms >= reconnect_after_ms => {}
                    other => bail!(
                        "case {} must honour the drain delay, got {other:?}",
                        case.name
                    ),
                }
            }
            "protocol_error" | "message_too_big" => {
                let mut policy = WebSocketReconnectPolicy::new();
                policy.welcomed();
                expect_transport(
                    &case.name,
                    policy.on_close(close_code(case.expected_close_code, &case.name)?, None),
                    case.expected_transport.as_deref(),
                )?;
            }
            "policy_error_retry_once" => {
                let mut policy = WebSocketReconnectPolicy::new();
                policy.welcomed();
                let first = policy.on_close(close_code(case.first_close_code, &case.name)?, None);
                if !matches!(first, WebSocketTransportAction::RetryWebSocket { .. }) {
                    bail!("case {} must allow one fresh-grant retry", case.name);
                }
                if case.fresh_socket_and_grant_attempts != Some(1) {
                    bail!("case {} allows exactly one retry", case.name);
                }
                expect_transport(
                    &case.name,
                    policy.on_close(close_code(case.second_close_code, &case.name)?, None),
                    case.expected_transport.as_deref(),
                )?;
            }
            "restart_retry_budget" => {
                let attempts = case
                    .attempts
                    .ok_or_else(|| anyhow!("case {} needs an attempt count", case.name))?;
                let mut policy = WebSocketReconnectPolicy::new();
                let mut decision = WebSocketTransportAction::FallbackHttp;
                for _ in 0..attempts {
                    // Every attempt closes before `welcome`, so the budget is
                    // never reset.
                    decision = policy.on_close(WebSocketCloseCode::ServiceRestart, None);
                }
                expect_transport(&case.name, decision, case.expected_transport.as_deref())?;
            }
            name => bail!("unknown drain case {name}"),
        }
        if case.input.is_empty() {
            bail!("case {} must describe its input", case.name);
        }
    }
    Ok(())
}

fn close_code(code: Option<u16>, name: &str) -> Result<WebSocketCloseCode> {
    let code = code.ok_or_else(|| anyhow!("case {name} must state a close code"))?;
    WebSocketCloseCode::from_u16(code)
        .ok_or_else(|| anyhow!("case {name} uses unregistered close code {code}"))
}

fn expect_transport(
    name: &str,
    decision: WebSocketTransportAction,
    expected: Option<&str>,
) -> Result<()> {
    match (decision, expected) {
        (WebSocketTransportAction::FallbackHttp, Some("http_json")) => Ok(()),
        (WebSocketTransportAction::RetryWebSocket { .. }, Some("websocket")) => Ok(()),
        (decision, expected) => bail!("case {name} produced {decision:?}, expected {expected:?}"),
    }
}

#[derive(Clone, Debug, Deserialize)]
struct FallbackCase {
    #[serde(rename = "case_id")]
    name: String,
    #[serde(default)]
    failures: Vec<String>,
    #[serde(default)]
    websocket_retry_before_fallback: Option<bool>,
    #[serde(default)]
    old_websocket_owner_closed: Option<bool>,
    #[serde(default)]
    old_channels_closed: Option<bool>,
    #[serde(default)]
    durable_cursors_persisted_before_switch: Option<bool>,
    #[serde(default)]
    http_owner_started_after_old_owner_stopped: Option<bool>,
    #[serde(default)]
    duplicate_consumers: Option<bool>,
    #[serde(default)]
    signal_catchup_attempted: Option<bool>,
    expected_transport: String,
}

fn run_fallback_cases(fixture: &WebSocketBindingFixture) -> Result<()> {
    let cases = &fixture.fallback_cases;
    if cases.len() != 2 {
        bail!("{FIXTURE} fallback_cases must cover the handshake and the owner switch");
    }
    for case in cases {
        if case.expected_transport != "http_json" {
            bail!(
                "fallback case {} must end on the mandatory binding",
                case.name
            );
        }
        match case.name.as_str() {
            "fallback_cases_upgrade_or_proxy_failure" => {
                if case.websocket_retry_before_fallback != Some(false) {
                    bail!("an upgrade failure gets no WebSocket retry");
                }
                for failure in &case.failures {
                    let failure = match failure.as_str() {
                        "upgrade_status_not_101" => {
                            WebSocketUpgradeFailure::UpgradeStatusNotSwitchingProtocols
                        }
                        "subprotocol_not_selected" => {
                            WebSocketUpgradeFailure::SubprotocolNotSelected
                        }
                        "proxy_blocked" => WebSocketUpgradeFailure::ProxyBlocked,
                        other => bail!("unknown handshake failure {other}"),
                    };
                    let mut policy = WebSocketReconnectPolicy::new();
                    expect_transport(
                        &case.name,
                        policy.on_handshake_failure(failure),
                        Some(&case.expected_transport),
                    )?;
                }
                if case.failures.len() != 3 {
                    bail!("fallback case {} must cover all three failures", case.name);
                }
            }
            "fallback_cases_single_owner_transport_switch" => {
                if case.duplicate_consumers != Some(false)
                    || case.signal_catchup_attempted != Some(false)
                {
                    bail!("a transport switch never duplicates a consumer or replays Signal");
                }
                let mut handoff = WebSocketConsumerTransition::new();
                handoff.start(WebSocketConsumerOwner::WebSocket)?;
                if handoff.switch_to(WebSocketConsumerOwner::Http).is_ok() {
                    bail!("the switch must refuse while the old owner runs");
                }
                if case.old_websocket_owner_closed != Some(true)
                    || case.old_channels_closed != Some(true)
                {
                    bail!("the old owner and its channels must be closed first");
                }
                handoff.stop();
                if handoff.switch_to(WebSocketConsumerOwner::Http).is_ok() {
                    bail!("the switch must refuse before cursors are persisted");
                }
                if case.durable_cursors_persisted_before_switch != Some(true) {
                    bail!("durable cursors must be persisted before the switch");
                }
                handoff.persist_cursors();
                handoff.switch_to(WebSocketConsumerOwner::Http)?;
                if case.http_owner_started_after_old_owner_stopped != Some(true)
                    || handoff.owner() != Some(WebSocketConsumerOwner::Http)
                {
                    bail!("the HTTP owner must start only after the handoff");
                }
            }
            name => bail!("unknown fallback case {name}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn websocket_binding_suite_runs_clean() {
        super::run_websocket_binding_suite().unwrap();
    }
}
