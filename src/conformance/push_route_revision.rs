//! Production SDK runner for the device push-route revision-CAS fixture.

use anyhow::{Context, Result, bail};
use arkret_models_identity::device_push_route::{
    DevicePushRoutePayload, ServerRevisionCasDecision, decide_server_revision_cas,
};
pub use cotest_push_registration_handoff_runner::{
    PUSH_REGISTRATION_HANDOFF_VECTOR_ID, PushRegistrationHandoffExecution,
    run_push_registration_handoff_lifecycle_vector,
    run_push_registration_handoff_lifecycle_with_database_url,
};
use serde::Deserialize;
use serde_json::Value;

use super::load_artifact_json;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PushNotifyOutcomeFixture {
    covers_vectors: Vec<Value>,

    spec_anchor: String,
    source_refs: Vec<Value>,
    description: String,
    runner: Value,
    request_context: Value,
    registration_intents: Vec<RegistrationIntent>,
    device_route_cases: Vec<Value>,
    /// Free-form instances validated by their referenced JSON Schemas.
    schema_validation_cases: Vec<Value>,
    /// Trusted public push-gateway registration handoff lifecycle.
    #[serde(rename = "registration_handoff_lifecycle_cases")]
    _registration_handoff_lifecycle_cases: Vec<Value>,
    device_push_route_revision_cases: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationIntent {
    operation: String,
    body: Value,
    registration_intent_digest: String,
}

fn verify_registration_intents(intents: &[RegistrationIntent]) -> Result<()> {
    use arkret_push::{PushRegisterDeviceIntent, PushUnregisterDeviceIntent};
    use arkret_wire::ServiceOperationId::{
        EdgePushDeviceRegistrationCommandRegisterV1 as Register,
        EdgePushDeviceRegistrationCommandUnregisterV1 as Unregister,
    };

    let mut seen = std::collections::HashSet::new();
    for intent in intents {
        let op = intent.operation.as_str();
        anyhow::ensure!(seen.insert(op), "duplicate push intent for {op}");
        let digest = if op == Register.as_str() {
            serde_json::from_value::<PushRegisterDeviceIntent>(intent.body.clone())?
                .registration_intent_digest()?
        } else if op == Unregister.as_str() {
            serde_json::from_value::<PushUnregisterDeviceIntent>(intent.body.clone())?
                .registration_intent_digest()?
        } else {
            bail!("unexpected push intent operation {op}");
        };
        anyhow::ensure!(
            digest.as_str() == intent.registration_intent_digest,
            "push registration intent digest mismatch for {op}"
        );
    }
    anyhow::ensure!(seen.len() == 2, "expected both push registration intents");
    Ok(())
}

fn derive_fixture_push_target(derivation: &Value) -> Result<String> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    let secret = hex::decode(
        derivation["test_secret_hex"]
            .as_str()
            .context("missing test_secret_hex")?,
    )?;
    anyhow::ensure!(secret.len() == 32, "test secret must have 32 octets");
    let canonical = arkret_canonical::canonical_json_bytes(&derivation["context"])?;
    anyhow::ensure!(
        derivation["expected_canonical_input"].as_str()
            == Some(std::str::from_utf8(&canonical)?),
        "canonical HMAC input mismatch"
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&secret)?;
    mac.update(&canonical);
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(format!("ak:pseudonym:push:{}", URL_SAFE_NO_PAD.encode(tag)))
}

fn verify_device_routes(cases: &[Value], targets: &Value) -> Result<()> {
    use std::collections::HashSet;

    use arkret_push::{PushNotifyRequestBody, PushNotifyResponseBody};

    let mut devices = HashSet::new();
    let mut handles = HashSet::new();
    let mut keys = HashSet::new();
    let mut addresses = HashSet::new();
    anyhow::ensure!(cases.len() == 2, "expected two independent push routes");
    for case in cases {
        let (name, status) = match case["case_id"].as_str() {
            Some("device_route_cases_first_target_bound") => ("base", "accepted"),
            Some("device_route_cases_alternate_target_bound") => ("other_device", "duplicate"),
            _ => bail!("unexpected device route case"),
        };
        let derivation = case["derivation"]
            .as_str()
            .and_then(|path| path.strip_prefix("push-target-boundary-fixture.json#/derivations/"))
            .and_then(|index| index.parse::<usize>().ok())
            .and_then(|index| targets["derivations"].get(index))
            .context("invalid push target reference")?;
        let target = derivation["expected_push_target_id"]
            .as_str()
            .context("missing target")?;
        let derived_target = derive_fixture_push_target(derivation)?;
        anyhow::ensure!(
            target == derived_target,
            "known-answer target drifted from actual HMAC derivation for {name}"
        );
        let device = derivation["context"]["device_id"]
            .as_str()
            .context("missing device")?;
        let active = &case["active_registration"];
        let handle = active["push_registration_handle"]
            .as_str()
            .context("missing handle")?;
        let key = case["idempotency_key"]
            .as_str()
            .context("missing notification key")?;
        anyhow::ensure!(
            derivation["name"] == name
                && active["push_target_id"] == derived_target
                && case["request"]["push_target_id"] == derived_target
                && case["first_response"]["push_target_id"] == derived_target
                && case["exact_retry_response"]["push_target_id"] == derived_target
                && case["request"]["devices"]
                    == serde_json::json!([{"push_registration_handle":handle}])
                && !key.is_empty()
                && keys.insert(key)
                && devices.insert(device)
                && handles.insert(handle)
                && addresses.insert(target),
            "push notification is not bound to its independent {name} device route"
        );
        let request: PushNotifyRequestBody = serde_json::from_value(case["request"].clone())?;
        let first: PushNotifyResponseBody = serde_json::from_value(case["first_response"].clone())?;
        let retry: PushNotifyResponseBody =
            serde_json::from_value(case["exact_retry_response"].clone())?;
        first
            .validate_for_request(&request)
            .map_err(anyhow::Error::msg)?;
        retry
            .validate_for_request(&request)
            .map_err(anyhow::Error::msg)?;
        anyhow::ensure!(
            case["first_response"]["outcomes"][0]["gateway_status"] == status
                && case["first_response"] == case["exact_retry_response"]
                && case["additional_takeovers"] == 0,
            "push retry changed the original {name} takeover"
        );
    }
    Ok(())
}

pub fn run_push_route_revision_suite() -> Result<()> {
    let fixture: PushNotifyOutcomeFixture = serde_json::from_value(load_artifact_json(
        "fixtures/push-notify-outcome-fixture.json",
    )?)?;
    if fixture.runner["kind"] != "json_schema_and_semantic_cases"
        || fixture.covers_vectors.is_empty()
        || fixture.spec_anchor.trim().is_empty()
        || fixture.source_refs.is_empty()
        || fixture.description.trim().is_empty()
        || fixture.request_context.is_null()
    {
        bail!("push notification fixture metadata drifted");
    }
    verify_registration_intents(&fixture.registration_intents)?;
    verify_device_routes(
        &fixture.device_route_cases,
        &load_artifact_json("fixtures/push-target-boundary-fixture.json")?,
    )?;
    verify_closed_sdk_payloads(&fixture)?;
    let cases = &fixture.device_push_route_revision_cases;

    let lifecycle = cases
        .iter()
        .find(|case| case["case_id"] == "device_push_route_revision_cases_create_rotate_revoke")
        .context("push fixture omits create_rotate_revoke")?;
    let mut current_revision = None;
    let mut current_value = None;
    let mut accepted = 0_u64;
    for write in lifecycle["writes"]
        .as_array()
        .context("writes is not an array")?
    {
        let expected = write["expected_server_revision"]
            .as_str()
            .and_then(|v| v.parse::<u64>().ok())
            .context("write omits expected_server_revision")?;
        match decide_server_revision_cas(current_revision, expected) {
            ServerRevisionCasDecision::Accepted { next_revision } => {
                current_revision = Some(next_revision);
                current_value = Some(write);
                accepted += 1;
            }
            other => bail!("conformant push-route lifecycle write was rejected: {other:?}"),
        }
    }
    let final_value = current_value.context("push-route lifecycle produced no state")?;
    if accepted
        != lifecycle["expected"]["accepted_writes"]
            .as_u64()
            .unwrap_or_default()
        || current_revision != lifecycle["expected"]["final_revision"].as_u64()
        || final_value["shape"] != lifecycle["expected"]["final_state"]
    {
        bail!("push-route create/rotate/revoke revision fixture drifted");
    }

    let conflict = cases
        .iter()
        .find(|case| {
            case["case_id"]
                == "device_push_route_revision_cases_stale_sibling_and_replay_fail_closed"
        })
        .context("push fixture omits stale_sibling_and_replay_fail_closed")?;
    let initial_revision = conflict["initial_revision"].as_u64().unwrap_or_default();
    let mut current_revision = Some(initial_revision);
    for write in conflict["writes"]
        .as_array()
        .context("writes is not an array")?
    {
        let expected_revision = write["expected_server_revision"]
            .as_str()
            .and_then(|v| v.parse::<u64>().ok())
            .context("conflict write omits expected_server_revision")?;
        let outcome = decide_server_revision_cas(current_revision, expected_revision);
        match (write["expected"].as_str(), outcome) {
            (Some("accepted"), ServerRevisionCasDecision::Accepted { next_revision }) => {
                current_revision = Some(next_revision)
            }
            (Some("cas_conflict"), ServerRevisionCasDecision::Conflict) => {}
            (expected, observed) => {
                bail!("push-route conflict case expected {expected:?}, got {observed:?}");
            }
        }
    }
    if current_revision != conflict["expected"]["final_revision"].as_u64()
        || conflict["expected"]["rejected_write_side_effects"].as_u64() != Some(0)
    {
        bail!("push-route sibling/replay conflict fixture drifted");
    }

    let gc = cases
        .iter()
        .find(|case| {
            case["case_id"]
                == "device_push_route_revision_cases_privacy_gc_keeps_revision_high_water"
        })
        .context("push fixture omits privacy_gc_keeps_revision_high_water")?;
    let revision = arkret_canonical::serde_helpers::nonnegative_int64_decimal::deserialize(
        &gc["initial"]["revision"],
    )?;
    let stale_expected = gc["stale_write_expected_revision"]
        .as_u64()
        .unwrap_or_default();
    if !matches!(
        decide_server_revision_cas(Some(revision), stale_expected),
        ServerRevisionCasDecision::Conflict
    ) || Some(revision) != gc["expected"]["final_revision"].as_u64()
    {
        bail!("push-route privacy GC lost its revision high-water mark");
    }
    Ok(())
}

fn verify_closed_sdk_payloads(fixture: &PushNotifyOutcomeFixture) -> Result<()> {
    for case in fixture.schema_validation_cases.iter().filter(|case| {
        case["case_id"]
            .as_str()
            .is_some_and(|name| name.starts_with("device_push_route_"))
    }) {
        let accepted =
            serde_json::from_value::<DevicePushRoutePayload>(case["instance"].clone()).is_ok();
        if accepted != case["expect_valid"].as_bool().unwrap_or(false) {
            bail!(
                "SDK device push-route DTO disagrees with schema case {}",
                case["case_id"]
            );
        }
    }
    Ok(())
}

#[test]
fn registration_intents_bind_both_operations_and_exact_request_bodies() -> Result<()> {
    let fixture = load_artifact_json("fixtures/push-notify-outcome-fixture.json")?;
    let mut intents: Vec<RegistrationIntent> =
        serde_json::from_value(fixture["registration_intents"].clone())?;
    verify_registration_intents(&intents)?;
    assert!(verify_registration_intents(&intents[..1]).is_err());
    intents.reverse();
    verify_registration_intents(&intents)?;
    for i in 0..intents.len() {
        let other = intents[1 - i].registration_intent_digest.clone();
        let original = std::mem::replace(&mut intents[i].registration_intent_digest, other);
        assert!(verify_registration_intents(&intents).is_err());
        intents[i].registration_intent_digest = original;
    }
    let other = intents[1].operation.clone();
    intents[0].operation = other;
    assert!(verify_registration_intents(&intents).is_err());
    Ok(())
}

#[test]
fn device_route_rejects_rebinding_and_changed_retries() -> Result<()> {
    let fixture = load_artifact_json("fixtures/push-notify-outcome-fixture.json")?;
    let targets = load_artifact_json("fixtures/push-target-boundary-fixture.json")?;
    let cases = fixture["device_route_cases"]
        .as_array()
        .context("missing device routes")?;
    verify_device_routes(cases, &targets)?;
    for field in [
        "derivation",
        "active_registration",
        "request",
        "first_response",
        "exact_retry_response",
    ] {
        let mut crossed = cases.clone();
        crossed[0][field] = cases[1][field].clone();
        assert!(verify_device_routes(&crossed, &targets).is_err(), "{field}");
    }
    for stage in [
        "active_registration",
        "request",
        "first_response",
        "exact_retry_response",
    ] {
        let mut replaced = cases.clone();
        replaced[0][stage]["push_target_id"] = cases[1][stage]["push_target_id"].clone();
        assert!(
            verify_device_routes(&replaced, &targets).is_err(),
            "target replacement on {stage}"
        );
    }
    let mut wrong_handle = cases.clone();
    wrong_handle[0]["request"]["devices"][0]["push_registration_handle"] =
        cases[1]["active_registration"]["push_registration_handle"].clone();
    assert!(verify_device_routes(&wrong_handle, &targets).is_err());

    let mut changed_retry = cases.clone();
    changed_retry[0]["exact_retry_response"]["outcomes"][0]["gateway_status"] =
        serde_json::json!("duplicate");
    assert!(verify_device_routes(&changed_retry, &targets).is_err());

    let mut extra_takeover = cases.clone();
    extra_takeover[0]["additional_takeovers"] = serde_json::json!(1);
    assert!(verify_device_routes(&extra_takeover, &targets).is_err());

    let mut drifted_secret = targets.clone();
    drifted_secret["derivations"][0]["test_secret_hex"] = serde_json::json!("00".repeat(32));
    assert!(verify_device_routes(cases, &drifted_secret).is_err());
    Ok(())
}
