//! A2 — schema-validation-fixture runner.
//!
//! Loads every schema-validation-shaped fixture registered below from
//! `arkret/spec/v1/artifacts/fixtures/` and runs each positive/negative
//! case against the schema referenced by
//! `schema_ref`. `schema_ref` syntax (mirrors the Python lint
//! `check_fixture_schema_validation_cases`):
//!
//! ```text
//! schemas/<name>.schema.json                         -- whole schema
//! schemas/<name>.schema.json#/$defs/<subschema>      -- sub-schema fragment
//! openapi/arkret-service-api.openapi.yaml#/components/schemas/<Name>
//!                                                   -- OpenAPI component
//! ```
//!
//! Positive cases (`expect_valid: true`) MUST pass schema validation;
//! negative cases (`expect_valid: false`) MUST fail. Any drift is a hard
//! cotest failure.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;

use anyhow::{Context, Result, anyhow, bail};
use jsonschema::{Registry, Resource};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{fixture_path, spec_artifacts_root, validate_fixture_runner};

/// Canonical fixture filename.
pub const SCHEMA_VALIDATION_FIXTURE: &str = "schema-validation-fixture.json";

/// Key-backup schema-validation fixture (25 cases against the key-backup /
/// recovery schema family).
pub const KEY_BACKUP_FIXTURE: &str = "key-backup-fixture.json";

/// Realm-organization schema-validation fixture (14 cases against
/// `event-payload.schema.json#/$defs/realm_organization_payload`).
pub const REALM_ORGANIZATION_FIXTURE: &str = "realm-organization-fixture.json";

pub const SDK_CONFORMANCE_CLAIM_FIXTURE: &str = "sdk-conformance-claim-fixture.json";

pub const KEY_TRANSPARENCY_FIXTURE: &str = "key-transparency-fixture.json";

pub const CALENDAR_RSVP_FIXTURE: &str = "calendar-rsvp-fixture.json";

pub const CALENDAR_NOTIFICATION_FIXTURE: &str = "calendar-notification-fixture.json";

pub const EVENT_PAYLOAD_VALUE_CLOSURE_FIXTURE: &str = "event-payload-value-closure-fixture.json";

pub const PUSH_NOTIFY_OUTCOME_FIXTURE: &str = "push-notify-outcome-fixture.json";

pub const SCHEMA_DEFINITION_VALIDATOR_KAT: &str = "schema-definition-validator-kat.json";

/// The fixture path and its declared runner contract identify each input.
const SCHEMA_VALIDATION_FIXTURE_FILES: &[(&str, &str, Option<&str>)] = &[
    (
        "protocol-simplification-fixture.json",
        "named_suite",
        Some("ak.suite.protocol_simplification.v1"),
    ),
    (
        SCHEMA_VALIDATION_FIXTURE,
        "json_schema_validation_cases",
        None,
    ),
    (KEY_BACKUP_FIXTURE, "json_schema_validation_cases", None),
    (
        "current-signer-contact-endpoint-fixture.json",
        "json_schema_validation_cases",
        None,
    ),
    (
        "exact-current-state-read-fixture.json",
        "json_schema_validation_cases",
        None,
    ),
    (
        "sidecar-view-state-schema-fixture.json",
        "json_schema_validation_cases",
        None,
    ),
    (
        REALM_ORGANIZATION_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        SDK_CONFORMANCE_CLAIM_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        KEY_TRANSPARENCY_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        CALENDAR_RSVP_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        CALENDAR_NOTIFICATION_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        EVENT_PAYLOAD_VALUE_CLOSURE_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
    (
        PUSH_NOTIFY_OUTCOME_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    ),
];

const SCHEMA_DIR: &str = "schemas";
const SCHEMA_ID_PREFIX: &str = "https://arkret.org/v1/";
const OPENAPI_FILE: &str = "openapi/arkret-service-api.openapi.yaml";

#[derive(Clone, Debug, Deserialize)]
pub struct SchemaValidationFixture {
    #[serde(default)]
    pub description: String,
    pub schema_validation_cases: Vec<SchemaValidationCase>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SchemaValidationCase {
    #[serde(rename = "case_id")]
    pub name: String,
    pub schema_ref: String,
    #[serde(default = "default_true")]
    pub expect_valid: bool,
    #[serde(default)]
    pub semantic_outcome: Option<String>,
    #[serde(default)]
    pub expected_reason_code: Option<String>,
    pub instance: Value,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SchemaSemanticCase {
    #[serde(rename = "case_id")]
    pub name: String,
    pub semantic_rule: String,
    pub semantic_outcome: String,
    #[serde(default)]
    pub expected_reason_code: Option<String>,
    pub instance: Value,
}

#[derive(Clone, Debug, Deserialize)]
struct SchemaSemanticCasesFixture {
    #[serde(default)]
    semantic_cases: Vec<SchemaSemanticCase>,
}

#[derive(Clone, Debug, Deserialize)]
struct SchemaDefinitionValidatorKat {
    runner: SchemaDefinitionValidatorKatRunner,
    validator_profile_id: String,
    cases: Vec<SchemaDefinitionValidatorCase>,
}

#[derive(Clone, Debug, Deserialize)]
struct SchemaDefinitionValidatorKatRunner {
    kind: String,
}

#[derive(Clone, Debug, Deserialize)]
struct SchemaDefinitionValidatorCase {
    #[serde(rename = "case_id")]
    name: String,
    payload: Value,
    expected_valid: bool,
    #[serde(default)]
    expected_failure_code: Option<String>,
}

fn default_true() -> bool {
    true
}

// ── Shared schema-assertion helpers ─────────────────────────────────────────
//
// Suites that validate an ad-hoc value against a spec schema (rather than
// running a whole schema-validation fixture) share these three wrappers so
// there is one place that loads [`SchemaEnv`] and formats the validator's
// error list.

/// Compile one `schema_ref` against the spec schema registry.
pub(crate) fn schema_validator(schema_ref: &str) -> Result<jsonschema::Validator> {
    SchemaEnv::load()?.compile(schema_ref)
}

/// Assert `value` satisfies `schema_ref`, reporting every validator error.
pub(crate) fn schema_valid(schema_ref: &str, value: &Value) -> Result<()> {
    let validator = schema_validator(schema_ref)?;
    if !validator.is_valid(value) {
        let errors = validator
            .iter_errors(value)
            .map(|error| error.to_string())
            .collect::<Vec<_>>()
            .join("; ");
        bail!("value failed schema {schema_ref}: {errors}");
    }
    Ok(())
}

/// Assert `value` is rejected by `schema_ref` (negative vectors).
pub(crate) fn schema_invalid(schema_ref: &str, value: &Value) -> Result<()> {
    if schema_validator(schema_ref)?.is_valid(value) {
        bail!("value unexpectedly passed schema {schema_ref}");
    }
    Ok(())
}

/// Non-failing form of [`schema_invalid`] for suites that branch on the
/// outcome instead of asserting it.
pub(crate) fn schema_rejects(schema_ref: &str, value: &Value) -> Result<bool> {
    Ok(!schema_validator(schema_ref)?.is_valid(value))
}

/// Public entry point: load every fixture in
/// [`SCHEMA_VALIDATION_FIXTURE_FILES`] and run all of their cases.
pub fn run_schema_validation_fixture_suite() -> Result<()> {
    for (file_name, kind, entrypoint) in SCHEMA_VALIDATION_FIXTURE_FILES {
        run_schema_validation_fixture_file(file_name, kind, *entrypoint)
            .with_context(|| format!("schema-validation fixture {file_name}"))?;
    }
    run_schema_definition_validator_kat()
}

pub fn run_schema_definition_validator_kat() -> Result<()> {
    let path = fixture_path(SCHEMA_DEFINITION_VALIDATOR_KAT);
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read schema-definition validator KAT {}", path.display()))?;
    let kat: SchemaDefinitionValidatorKat = serde_json::from_str(&raw)
        .with_context(|| format!("parse schema-definition validator KAT {}", path.display()))?;
    if kat.runner.kind != "json_schema_and_semantic_cases" {
        bail!(
            "schema-definition KAT runner drifted: expected json_schema_and_semantic_cases, got {}",
            kat.runner.kind
        );
    }
    if kat.validator_profile_id != arkret_schema::JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE {
        bail!(
            "schema-definition KAT profile drifted: expected {}, got {}",
            arkret_schema::JSON_SCHEMA_2020_12_DEFINITION_VALIDATOR_PROFILE,
            kat.validator_profile_id
        );
    }
    let event_kind = arkret_wire::EventKind::SchemaDefine;
    let catalog = arkret_schema_conformance::event_payload_validator_catalog()?;
    for case in kat.cases {
        let result = catalog
            .validate_payload(event_kind.as_str(), &case.payload)
            .and_then(|()| arkret_schema::validate_schema_definition_payload(&case.payload));
        if case.expected_valid != result.is_ok() {
            bail!(
                "schema-definition KAT {} drifted: expected_valid={}, observed={}",
                case.name,
                case.expected_valid,
                if result.is_ok() { "valid" } else { "invalid" }
            );
        }
        if !case.expected_valid && case.expected_failure_code.as_deref() != Some("schema_violation")
        {
            bail!(
                "schema-definition KAT {} must bind rejection to schema_violation",
                case.name
            );
        }
    }
    Ok(())
}

pub fn run_event_payload_value_closure_fixture() -> Result<()> {
    run_schema_validation_fixture_file(
        EVENT_PAYLOAD_VALUE_CLOSURE_FIXTURE,
        "json_schema_and_semantic_cases",
        None,
    )
}

pub fn run_schema_validation_fixture_file(
    file_name: &str,
    kind: &str,
    entrypoint: Option<&str>,
) -> Result<()> {
    let path = fixture_path(file_name);
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read schema-validation fixture {}", path.display()))?;
    let mut value: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parse schema-validation fixture {}", path.display()))?;
    validate_fixture_runner(&value, kind, entrypoint)?;
    resolve_derived_case_instances(&mut value)?;
    let fixture: SchemaValidationFixture = serde_json::from_value(value.clone())
        .with_context(|| format!("decode schema-validation fixture {}", path.display()))?;

    if file_name == EVENT_PAYLOAD_VALUE_CLOSURE_FIXTURE {
        validate_event_payload_value_closure_coverage(&fixture.schema_validation_cases)?;
    }
    run_cases(&fixture.schema_validation_cases)?;
    if file_name == SDK_CONFORMANCE_CLAIM_FIXTURE {
        run_sdk_claim_semantic_cases(&value["runner"], &fixture.schema_validation_cases)?;
    }
    if file_name == KEY_TRANSPARENCY_FIXTURE {
        run_key_transparency_semantic_cases(&value, &fixture.schema_validation_cases)?;
    }
    if file_name == EVENT_PAYLOAD_VALUE_CLOSURE_FIXTURE {
        let semantic_fixture: SchemaSemanticCasesFixture = serde_json::from_value(value)
            .with_context(|| format!("decode semantic-rule cases from {file_name}"))?;
        run_schema_semantic_cases(&semantic_fixture.semantic_cases)?;
    }
    Ok(())
}

fn run_key_transparency_semantic_cases(
    fixture: &Value,
    cases: &[SchemaValidationCase],
) -> Result<()> {
    use arkret_canonical::base64url_decode;
    use arkret_models_crypto::key_transparency::KeyTransparencyEvidence;
    use ed25519_dalek::{Signature, VerifyingKey};

    for case in cases.iter().filter(|case| case.expect_valid) {
        let evidence: KeyTransparencyEvidence = serde_json::from_value(case.instance.clone())?;
        let transcript = evidence.log_head_signing_bytes()?;
        for witness in &evidence.witness_signatures {
            let public_key = fixture["witness_public_keys"][witness.witness_id.as_str()]
                .as_str()
                .context("missing configured witness key for the fixture")?;
            let raw_key: [u8; 32] = base64url_decode(public_key)?
                .try_into()
                .map_err(|_| anyhow!("fixture contains an invalid Ed25519 public key length"))?;
            let key = VerifyingKey::from_bytes(&raw_key)?;
            let signature = Signature::from_slice(&base64url_decode(&witness.signature)?)?;
            key.verify_strict(&transcript, &signature)
                .with_context(|| format!("verify {} witness signature", case.name))?;
        }

        let inclusion = evidence.verify_inclusion(&evidence.subject, &evidence.key_material_digest);
        match (case.semantic_outcome.as_deref(), inclusion) {
            (Some("accept"), Ok(())) | (Some("reject"), Err(_)) => {}
            (expected, observed) => {
                bail!(
                    "{} inclusion expected {expected:?}, observed {observed:?}",
                    case.name
                );
            }
        }
    }
    Ok(())
}

/// Resolve only explicit dependencies. Fixture order carries no execution meaning.
pub(super) fn dependency_order(cases: &[Value]) -> Result<Vec<&Value>> {
    let mut pending = std::collections::BTreeMap::new();
    for case in cases {
        let name = case["case_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing schema case identity")?;
        if pending.insert(name, case).is_some() {
            bail!("duplicate schema case {name}");
        }
    }
    let mut ready = std::collections::BTreeSet::new();
    let mut ordered = Vec::with_capacity(cases.len());
    while !pending.is_empty() {
        let count = pending.len();
        pending.retain(|&name, case| {
            if case.get("instance").is_some()
                || case["instance_from"]
                    .as_str()
                    .is_some_and(|base| ready.contains(base))
            {
                ready.insert(name);
                ordered.push(*case);
                false
            } else {
                true
            }
        });
        if pending.len() == count {
            bail!(
                "missing or cyclic schema dependencies: {:?}",
                pending.keys()
            );
        }
    }
    Ok(ordered)
}

pub(crate) fn resolve_derived_case_instances(fixture: &mut Value) -> Result<()> {
    let cases = fixture
        .get_mut("schema_validation_cases")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| anyhow!("schema-validation fixture missing schema_validation_cases[]"))?;
    let mut named_instances = HashMap::<String, Value>::new();

    *cases = dependency_order(cases)?.into_iter().cloned().collect();
    for case in cases {
        let case_object = case
            .as_object_mut()
            .ok_or_else(|| anyhow!("schema_validation_cases entry must be an object"))?;
        let name = case_object
            .get("case_id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("schema_validation_cases entry missing case_id"))?
            .to_owned();
        let instance = if let Some(instance) = case_object.get("instance") {
            instance.clone()
        } else {
            let source_name = case_object
                .get("instance_from")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("{name} missing instance or instance_from"))?;
            let mut instance = named_instances.get(source_name).cloned().ok_or_else(|| {
                anyhow!("{name}.instance_from must name a resolved case: {source_name}")
            })?;
            let mutations = case_object
                .get("mutations")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow!("{name}.mutations must be an array"))?;
            for mutation in mutations {
                apply_case_mutation(&name, &mut instance, mutation)?;
            }
            case_object.insert("instance".to_owned(), instance.clone());
            instance
        };
        named_instances.insert(name, instance);
    }
    Ok(())
}

fn apply_case_mutation(case_name: &str, instance: &mut Value, mutation: &Value) -> Result<()> {
    let mutation = mutation
        .as_object()
        .ok_or_else(|| anyhow!("{case_name}.mutations entry must be an object"))?;
    let operation = mutation
        .get("op")
        .and_then(Value::as_str)
        .filter(|operation| matches!(*operation, "add" | "replace" | "remove"))
        .ok_or_else(|| anyhow!("{case_name}.mutations supports add/replace/remove"))?;
    let path = mutation
        .get("path")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("{case_name}.mutation path must be a string"))?;
    let tokens = path
        .trim_start_matches('/')
        .split('/')
        .filter(|token| !token.is_empty())
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect::<Vec<_>>();
    let (leaf, parents) = tokens
        .split_last()
        .ok_or_else(|| anyhow!("{case_name}.mutation path does not resolve: {path}"))?;
    let mut target = instance;
    for token in parents {
        target = target
            .as_object_mut()
            .and_then(|object| object.get_mut(token))
            .ok_or_else(|| anyhow!("{case_name}.mutation path does not resolve: {path}"))?;
    }
    let object = target
        .as_object_mut()
        .ok_or_else(|| anyhow!("{case_name}.mutation path does not resolve: {path}"))?;
    if matches!(operation, "replace" | "remove") && !object.contains_key(leaf) {
        bail!("{case_name}.mutation target does not exist: {path}");
    }
    if operation == "remove" {
        object.remove(leaf);
    } else {
        object.insert(
            leaf.clone(),
            mutation.get("value").cloned().unwrap_or(Value::Null),
        );
    }
    Ok(())
}

fn validate_event_payload_value_closure_coverage(cases: &[SchemaValidationCase]) -> Result<()> {
    const CLOSED_FAMILIES: &[&str] = &["policy_set_state_payload", "policy_action_state_payload"];
    for family in CLOSED_FAMILIES {
        let family_cases = cases
            .iter()
            .filter(|case| case.schema_ref.ends_with(&format!("/$defs/{family}")))
            .collect::<Vec<_>>();
        if family_cases.iter().any(|case| {
            !case.expect_valid && case.expected_reason_code.as_deref() != Some("schema_violation")
        }) {
            bail!("{family} negative cases must bind failure to schema_violation");
        }
        if !family_cases.iter().any(|case| case.expect_valid)
            || !family_cases
                .iter()
                .any(|case| !case.expect_valid && case.name.contains("missing_value"))
            || !family_cases.iter().any(|case| {
                !case.expect_valid
                    && (case.name.contains("unknown") || case.name.contains("former"))
            })
            || !family_cases
                .iter()
                .any(|case| !case.expect_valid && case.name.contains("body_mismatch"))
        {
            bail!(
                "event payload value closure fixture lacks positive/missing/unknown/body-mismatch coverage for {family}"
            );
        }
    }
    Ok(())
}

fn run_schema_semantic_cases(cases: &[SchemaSemanticCase]) -> Result<()> {
    for case in cases {
        let accepted = match case.semantic_rule.as_str() {
            // The subject/value identity equality is a semantic admission rule,
            // so the case runs the SDK's typed decode plus its payload
            // validator, the same path Station admission and reducers use.
            "policy_set_subject_matches_value_identity" => {
                arkret_event_draft::validate_event_payload(
                    &arkret_wire::EventKind::PolicySet,
                    &case.instance,
                )
                .is_ok()
            }
            rule => bail!("{} has unknown semantic_rule {rule}", case.name),
        };
        let expected_accept = match case.semantic_outcome.as_str() {
            "accept" => true,
            "reject" => {
                if case.expected_reason_code.as_deref() != Some("schema_violation") {
                    bail!(
                        "{} reject case must require schema_violation, got {:?}",
                        case.name,
                        case.expected_reason_code
                    );
                }
                false
            }
            outcome => bail!("{} has unknown semantic_outcome {outcome}", case.name),
        };
        if accepted != expected_accept {
            bail!(
                "{} semantic outcome drifted: expected {}, observed {}",
                case.name,
                case.semantic_outcome,
                if accepted { "accept" } else { "reject" }
            );
        }
    }
    Ok(())
}

fn run_sdk_claim_semantic_cases(runner: &Value, cases: &[SchemaValidationCase]) -> Result<()> {
    let revision = super::required_str(runner, "specification_revision")?;
    let artifact_digest = super::required_str(runner, "sdk_artifact_digest")?;
    let artifacts = spec_artifacts_root();
    let profiles: Value = serde_json::from_slice(
        &fs::read(artifacts.join("profiles/conformance-profiles.json"))
            .context("read SDK conformance profile contract")?,
    )
    .context("parse SDK conformance profile contract")?;
    let registry: Value = serde_json::from_slice(
        &fs::read(artifacts.join("registry/vector-registry.json"))
            .context("read vector registry")?,
    )
    .context("parse vector registry")?;
    let active_vectors = registry["vectors"]
        .as_array()
        .ok_or_else(|| anyhow!("vector registry missing vectors[]"))?
        .iter()
        .filter(|row| row["status"] == "active")
        .map(|row| {
            row["vector_id"]
                .as_str()
                .ok_or_else(|| anyhow!("active vector row missing vector_id"))
        })
        .collect::<Result<Vec<_>>>()?;
    let contract = arkret_schema::sdk_conformance::SdkConformanceContract::from_value(
        &profiles["sdk_conformance_contract"],
        active_vectors,
    )
    .context("parse canonical SDK conformance contract")?;
    if contract.digest() != super::required_str(runner, "contract_digest")? {
        bail!("packaged SDK contract digest differs from the fixture's pinned source");
    }

    for case in cases {
        // Schema-negative cases have already been executed by `run_cases` and
        // intentionally cannot be decoded into the typed production model.
        if !case.expect_valid {
            continue;
        }
        let claim: arkret_schema::sdk_conformance::SdkConformanceClaim =
            serde_json::from_value(case.instance.clone())
                .with_context(|| format!("decode typed SDK claim case {}", case.name))?;
        let result = claim.validate_against_contract(
            &contract,
            artifact_digest,
            revision,
            |_, proof, signing_bytes| {
                let Some(multibase) = proof
                    .verification_method
                    .as_str()
                    .split('#')
                    .next()
                    .and_then(|did| did.strip_prefix("did:key:"))
                else {
                    return false;
                };
                arkret_signatures::verify_detached_ed25519_signature(
                    &arkret_signatures::PublicKeyMaterial::Ed25519Multibase {
                        value: multibase.to_owned(),
                    },
                    signing_bytes,
                    &proof.signature,
                )
            },
        );
        match case.semantic_outcome.as_deref() {
            Some("accept_after_digest_revision_and_signature_verification") if result.is_ok() => {}
            Some("reject")
                if case.expected_reason_code.as_deref() == Some("signature_invalid")
                    && matches!(
                        result,
                        Err(
                            arkret_schema::sdk_conformance::SdkConformanceClaimError::SignatureInvalid
                        )
                    ) => {}
            Some("reject_contract_binding")
                if case.expected_reason_code.as_deref()
                    == Some("governance_binding_mismatch")
                    && matches!(
                        result,
                        Err(
                            arkret_schema::sdk_conformance::SdkConformanceClaimError::BindingMismatch(ref field)
                        ) if field == "contract_digest"
                    ) => {}
            Some("reject_specification_revision")
                if case.expected_reason_code.as_deref() == Some("governance_binding_mismatch")
                    && matches!(
                        result,
                        Err(
                            arkret_schema::sdk_conformance::SdkConformanceClaimError::BindingMismatch(ref field)
                        ) if field == "specification_revision"
                    ) => {}
            expected => bail!(
                "{} semantic outcome drifted: expected {:?}/{:?}, observed {result:?}",
                case.name,
                expected,
                case.expected_reason_code
            ),
        }
    }
    Ok(())
}

/// Run the supplied cases. Public for tests.
pub fn run_cases(cases: &[SchemaValidationCase]) -> Result<()> {
    if cases.is_empty() {
        bail!("schema-validation-fixture has zero cases");
    }
    let env = SchemaEnv::load()?;
    let mut positives = 0usize;
    let mut negatives = 0usize;
    for case in cases {
        let validator = env.compile(&case.schema_ref)?;
        let is_valid = validator.is_valid(&case.instance);
        if case.expect_valid && !is_valid {
            // Pull the first error for diagnostics.
            let detail = validator
                .iter_errors(&case.instance)
                .next()
                .map(|e| format!("{e}"))
                .unwrap_or_else(|| "<no error reported>".to_string());
            bail!(
                "schema_validation_cases[{}]: positive case rejected by `{}`: {detail}",
                case.name,
                case.schema_ref,
            );
        }
        if !case.expect_valid && is_valid {
            bail!(
                "schema_validation_cases[{}]: negative case accepted by `{}` (expected failure)",
                case.name,
                case.schema_ref,
            );
        }
        if case.expect_valid {
            positives += 1;
        } else {
            negatives += 1;
        }
    }
    eprintln!(
        "[cotest schema_validation_fixture] cases={} positive={positives} negative={negatives}",
        cases.len()
    );
    Ok(())
}

/// Lazy schema/registry environment that caches:
/// * the parsed JSON-Schema source documents
/// * the openapi YAML doc (parsed once)
///
/// `jsonschema::Registry` borrows the supplied resources and is
/// builder-only — we cannot stash a prepared Registry into a field and
/// then hand out validators that outlive a builder borrow. Compiling a
/// validator is the cheap path here (≤34 schemas, no network IO), so we
/// rebuild the registry inline per `compile()` call. The resulting
/// `Validator` is owned and outlives the borrowed registry.
pub(crate) struct SchemaEnv {
    resources: Vec<(String, Value)>,
    schemas_by_file: HashMap<String, Value>,
    openapi: Option<Value>,
}

impl SchemaEnv {
    pub(crate) fn load() -> Result<Self> {
        let artifacts_root = spec_artifacts_root();
        let schemas_dir = artifacts_root.join(SCHEMA_DIR);
        let mut resources: Vec<(String, Value)> = Vec::new();
        let mut schemas_by_file: HashMap<String, Value> = HashMap::new();
        for entry in fs::read_dir(&schemas_dir)
            .with_context(|| format!("read schemas dir {}", schemas_dir.display()))?
        {
            let path = entry?.path();
            if path.extension() != Some(OsStr::new("json")) {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            let value: Value = serde_json::from_str(&raw)
                .map_err(|err| anyhow!("schema file {} invalid JSON: {err}", path.display()))?;
            let id = value
                .get("$id")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("schema file {} missing $id", path.display()))?
                .to_owned();
            let rel = format!(
                "{SCHEMA_DIR}/{}",
                path.file_name()
                    .and_then(OsStr::to_str)
                    .ok_or_else(|| anyhow!("schema filename invalid"))?
            );
            schemas_by_file.insert(rel, value.clone());
            resources.push((id, value));
        }

        let openapi_path = artifacts_root.join(OPENAPI_FILE);
        let openapi = if openapi_path.is_file() {
            let raw = fs::read_to_string(&openapi_path)
                .with_context(|| format!("read openapi {}", openapi_path.display()))?;
            Some(serde_saphyr::from_str::<Value>(&raw)?)
        } else {
            None
        };

        Ok(Self {
            resources,
            schemas_by_file,
            openapi,
        })
    }

    pub(crate) fn compile(&self, schema_ref: &str) -> Result<jsonschema::Validator> {
        let (schema_value, base_url) = self.resolve_schema_ref(schema_ref)?;
        let mut builder = Registry::new();
        for (id, value) in &self.resources {
            builder = builder
                .add(id.as_str(), Resource::from_contents(value.clone()))
                .map_err(|err| anyhow!("registry add {id} failed: {err}"))?;
        }
        let registry = builder
            .prepare()
            .map_err(|err| anyhow!("registry prepare failed: {err}"))?;
        let mut opts = jsonschema::options()
            .with_registry(&registry)
            .should_validate_formats(true);
        if let Some(base) = base_url {
            opts = opts.with_base_uri(base);
        }
        opts.build(&schema_value)
            .map_err(|err| anyhow!("compile schema_ref `{schema_ref}` failed: {err}"))
    }

    /// Resolve a `schema_ref` to a JSON Schema value + optional base URI.
    ///
    /// Returns the schema value (already seeded with `$schema` and `$defs`
    /// when appropriate) and a base URI for ref resolution.
    fn resolve_schema_ref(&self, schema_ref: &str) -> Result<(Value, Option<String>)> {
        // Three shapes the fixture uses:
        //  (a) `schemas/<file>.schema.json`
        //  (b) `schemas/<file>.schema.json#/$defs/<name>`
        //  (c) `openapi/arkret-service-api.openapi.yaml#/components/schemas/<Name>`
        if let Some(rest) = schema_ref.strip_prefix("schemas/") {
            let (file_path, fragment) = split_fragment(rest);
            let key = format!("{SCHEMA_DIR}/{file_path}");
            let parent = self
                .schemas_by_file
                .get(&key)
                .ok_or_else(|| anyhow!("schema_ref points at unknown file `{schema_ref}`"))?;
            let base_url = parent.get("$id").and_then(Value::as_str).map(str::to_owned);
            if let Some(fragment) = fragment {
                // A `$defs` entry MUST NOT be lifted out of its document. Each
                // one is written against its own file: `shared_history_event`
                // is `allOf: [{"$ref": "#"}, …]`, and `#` means *this
                // document's root*. Compiling the extracted object as a
                // standalone schema re-points `#` at the extracted object
                // itself, so the entire envelope half of the contract -- every
                // root `required` and every root
                // `additionalProperties: false` -- silently stops being
                // applied, and a negative case that depends on it is accepted
                // for a reason that has nothing to do with the rule it names.
                //
                // Naming the fragment by URI instead keeps the document
                // identity, so `#` still resolves to the file root through the
                // registry.
                let pointer = fragment.trim_start_matches('/');
                let id = base_url.ok_or_else(|| {
                    anyhow!("schema file behind `{schema_ref}` has no $id to reference")
                })?;
                if parent.pointer(&format!("/{pointer}")).is_none() {
                    bail!("schema_ref fragment not found in {schema_ref}: /{pointer}");
                }
                return Ok((
                    json!({
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "$ref": format!("{id}#/{pointer}"),
                    }),
                    None,
                ));
            }

            let mut schema = parent.clone();
            if let Value::Object(map) = &mut schema {
                map.entry("$schema")
                    .or_insert(json!("https://json-schema.org/draft/2020-12/schema"));
            }
            return Ok((schema, base_url));
        }
        if let Some(rest) = schema_ref.strip_prefix("openapi/") {
            // We only support OpenAPI refs that target
            // `#/components/schemas/<Name>` — the only form this fixture
            // uses today. If a new form lands, surface a clear error.
            let openapi = self.openapi.as_ref().ok_or_else(|| {
                anyhow!("openapi document not loaded; cannot resolve `{schema_ref}`")
            })?;
            let (file_path, fragment) = split_fragment(rest);
            if file_path != "arkret-service-api.openapi.yaml" {
                bail!("schema_ref points at unknown openapi file: {file_path}");
            }
            let fragment =
                fragment.ok_or_else(|| anyhow!("openapi schema_ref missing component fragment"))?;
            let pointer = format!("/{}", fragment.trim_start_matches('/'));
            let component = openapi
                .pointer(&pointer)
                .ok_or_else(|| anyhow!("openapi component not found: {pointer}"))?;
            // Inline shared component schemas referenced by this component
            // so we don't need a separate openapi-aware registry.
            let inlined = inline_openapi_refs(component, openapi)?;
            let base_url = Some(format!(
                "{SCHEMA_ID_PREFIX}openapi/arkret-service-api.openapi.yaml"
            ));
            let mut schema = inlined;
            if let Value::Object(map) = &mut schema {
                map.entry("$schema")
                    .or_insert(json!("https://json-schema.org/draft/2020-12/schema"));
            }
            return Ok((schema, base_url));
        }
        bail!("unsupported schema_ref shape: {schema_ref}")
    }
}

fn split_fragment(input: &str) -> (&str, Option<&str>) {
    match input.find('#') {
        Some(idx) => (&input[..idx], Some(&input[idx + 1..])),
        None => (input, None),
    }
}

/// Inline every `{ "$ref": "#/components/schemas/Name" }` reference found
/// inside `value` against `openapi`. The substitution is shallow-deep —
/// we recursively walk arrays/objects but stop expanding after a single
/// substitution cycle to avoid infinite recursion on self-referential
/// components.
fn inline_openapi_refs(value: &Value, openapi: &Value) -> Result<Value> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    inline_openapi_refs_inner(value, openapi, &mut seen, 0)
}

fn inline_openapi_refs_inner(
    value: &Value,
    openapi: &Value,
    seen: &mut std::collections::HashSet<String>,
    depth: usize,
) -> Result<Value> {
    if depth > 16 {
        // Hard ceiling — should never happen for our fixture but protects
        // against pathological future openapi authoring.
        return Ok(value.clone());
    }
    match value {
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str)
                && let Some(component_name) = reference.strip_prefix("#/components/schemas/")
            {
                if seen.contains(component_name) {
                    // Cycle: leave the reference as-is and let
                    // jsonschema handle it (or fail). For our fixture
                    // there are no cycles, so this path is unused.
                    return Ok(value.clone());
                }
                let pointer = format!("/components/schemas/{component_name}");
                let resolved = openapi
                    .pointer(&pointer)
                    .ok_or_else(|| anyhow!("openapi $ref target missing: {reference}"))?;
                seen.insert(component_name.to_string());
                let expanded = inline_openapi_refs_inner(resolved, openapi, seen, depth + 1)?;
                seen.remove(component_name);
                return Ok(expanded);
            }
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(
                    k.clone(),
                    inline_openapi_refs_inner(v, openapi, seen, depth + 1)?,
                );
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(inline_openapi_refs_inner(item, openapi, seen, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_fixture_runs() {
        run_schema_validation_fixture_suite()
            .expect("schema-validation-fixture cases should all match expectations");
    }
}

#[cfg(test)]
mod schema_preflight {
    use super::*;

    #[test]
    fn named_preflight_schema_dependency_order() -> Result<()> {
        let mut rows =
            json!([{"case_id":"derived","instance_from":"base"}, {"case_id":"base","instance":{}}]);
        let cases = rows.as_array_mut().unwrap();
        assert_eq!(dependency_order(cases)?[0]["case_id"], "base");
        cases.reverse();
        assert_eq!(dependency_order(cases)?[0]["case_id"], "base");
        cases[0] = json!({"case_id":"base","instance_from":"derived"});
        assert!(dependency_order(cases).is_err());
        cases.pop();
        assert!(dependency_order(cases).is_err());
        cases.push(cases[0].clone());
        assert!(dependency_order(cases).is_err());
        Ok(())
    }

    #[test]
    fn named_preflight_schema_only_fixtures() -> Result<()> {
        let mut count = 0;
        for &(file, kind, entry) in SCHEMA_VALIDATION_FIXTURE_FILES {
            if kind == "json_schema_validation_cases" {
                run_schema_validation_fixture_file(file, kind, entry)?;
                count += 1;
            }
        }
        assert_eq!(count, 5);
        Ok(())
    }
}
