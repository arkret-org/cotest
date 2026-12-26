//! Validate service claims and verify that an unregistered Event has no effects.

use anyhow::{Context, Result, ensure};
use arkret_wire::forbidden_wire::{
    forbidden_wire_violation, validate_event_payload_forbidden_fields,
};
use arkret_wire::{RealmId, StreamRef};
use ed25519_dalek::Signer as _;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{TestActorClient, expect_json, expect_response, message_create_text_payload};

fn artifact(relative: &str) -> Result<Value> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../arkret/spec/v1/artifacts")
        .join(relative);
    let bytes = std::fs::read(&path).with_context(|| format!("read {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parse {}", path.display()))
}

fn profile_claims<'a>(value: &'a Value, path: &mut Vec<String>, claims: &mut Vec<&'a str>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                // Operator limitations do not assert support or verification.
                // Still inspect every other field and all affirmative claims.
                if key == "profile"
                    && path.as_slice() == ["x_coland", "profile_status", "unsupported_profiles"]
                    && object.get("status").and_then(Value::as_str) == Some("unsupported")
                    && child
                        .as_str()
                        .is_some_and(|id| id.starts_with("org.arkret.coland."))
                {
                    continue;
                }
                path.push(key.clone());
                if (key == "profile"
                    || key == "id"
                        && path
                            .iter()
                            .any(|part| part.to_lowercase().contains("profile")))
                    && let Some(id) = child.as_str()
                {
                    claims.push(id);
                }
                profile_claims(child, path, claims);
                path.pop();
            }
        }
        Value::Array(values) => {
            for child in values {
                profile_claims(child, path, claims);
            }
        }
        _ => {}
    }
}

#[test]
fn unsupported_vendor_descriptors_do_not_mask_profile_claims() {
    let vendor = "org.arkret.coland.profile.example.v1";
    let describe = json!({
        "x_coland": {"profile_status": {"unsupported_profiles": [
            {"profile": vendor, "status": "unsupported"},
            {"profile": "ak.profile.unknown.v1", "status": "unsupported"},
            {"profile": vendor, "status": "supported"}
        ]}},
        "verified_profiles": [{"profile": vendor, "status": "unsupported"}]
    });
    let mut claims = Vec::new();
    profile_claims(&describe, &mut Vec::new(), &mut claims);
    claims.sort_unstable();
    assert_eq!(claims, ["ak.profile.unknown.v1", vendor, vendor]);
}

async fn scan(
    client: &TestActorClient,
    realm: &RealmId,
) -> Result<arkret_wire::StreamScanResponseBody> {
    let outcome = client
        .sdk()
        .scan_commit_stream_tail(
            StreamRef::Realm {
                realm_id: realm.clone(),
            },
            None,
            1000,
        )
        .await?;
    ensure!(!outcome.truncated, "registry probe unexpectedly truncated");
    Ok(outcome)
}

pub async fn registry_drift_with_client(client: &TestActorClient) -> Result<()> {
    let profiles = artifact("profiles/conformance-profiles.json")?;
    let operations = artifact("registry/operation-registry.json")?;
    let kinds = artifact("registry/event-kind-registry.json")?;
    let describe = serde_json::to_value(
        client
            .sdk()
            .describe_for_role(arkret_wire::ServiceKind::Station)
            .await?,
    )?;
    let roles = profiles["profile_roles"]
        .as_object()
        .context("canonical profile roles")?;
    ensure!(!roles.is_empty(), "empty profile catalog");
    let mut claims = vec![];
    for field in ["supported_profiles", "verified_profiles"] {
        for entry in describe[field]
            .as_array()
            .context("describe profile claims")?
        {
            if let Some(id) = entry
                .as_str()
                .or_else(|| entry["id"].as_str())
                .or_else(|| entry["profile"].as_str())
            {
                claims.push(id);
            }
        }
    }
    profile_claims(&describe, &mut vec![], &mut claims);
    for id in claims {
        ensure!(roles.contains_key(id), "unregistered profile {id}");
    }
    let bundles = operations["operation_bundles"]
        .as_array()
        .context("operation bundles")?;
    let canonical = operations["operations"]
        .as_array()
        .context("canonical operations")?;
    let claimed = describe["supported_operation_bundles"]
        .as_array()
        .context("describe must expose operation bundles")?;
    ensure!(
        !canonical.is_empty() && !claimed.is_empty(),
        "empty operation catalog/claim"
    );
    let mut claimed_count = 0;
    for id in claimed {
        let bundle = bundles
            .iter()
            .find(|row| row["operation_bundle_id"] == *id)
            .context("unregistered operation bundle")?;
        for member in bundle["members"].as_array().context("bundle members")? {
            ensure!(
                canonical
                    .iter()
                    .any(|row| row["operation"] == member["operation"]),
                "unregistered claimed operation"
            );
            claimed_count += 1;
        }
    }
    ensure!(claimed_count > 0, "empty expanded operation claim");

    let realm = client.create_realm("registry probe").await?;
    let strand = client.default_strand_id(&realm)?;
    let event = client
        .author_event(
            &realm,
            "ak.message.create",
            message_create_text_payload(&strand, "registry probe")?,
        )
        .await?;
    let submission = crate::publication::initial_submission(event.clone(), "")?;
    let receipt = expect_json(
        client.post("/_arkret/self/events").json(&submission),
        StatusCode::OK,
    )
    .await?;
    let event_value = serde_json::to_value(&event)?;
    ensure!(
        event_value["producer_proof"].get("kind").is_none()
            && event_value["producer_proof"]["signature"].is_string()
            && event_value["producer_proof"].get("jws").is_none()
            && event_value["producer_proof"]["verification_method"]
                == format!("{}#{}", client.actor, client.device_id),
        "ordinary device producer proof mismatch"
    );
    validate_event_payload_forbidden_fields(
        &arkret_wire::EventKind::MessageCreate,
        &event_value["payload"],
    )?;
    let realm = RealmId::new(realm)?;
    let before = scan(client, &realm).await?;
    let candidate = "ak.example.unregistered";
    ensure!(
        !kinds["event_kinds"]
            .as_array()
            .context("Event kind catalog")?
            .iter()
            .any(|row| row["event_kind"] == candidate),
        "test kind must be outside the active catalog"
    );
    // Recompute the digest and sign so admission evaluates the submitted kind.
    let mut unsigned = event.digest_payload()?;
    unsigned["kind"] = json!(candidate);
    let suite = event.event_id.event_digest().digest_suite()?;
    let bytes = arkret_canonical::canonical_json_bytes(&unsigned)?;
    let digest = arkret_wire::Hash::new(arkret_canonical::digest(suite, &bytes))?;
    let event_id = arkret_wire::EventId::from_event_digest(&digest)?;
    let principal = client
        .principal
        .as_ref()
        .context("negative probe needs its actual accepted device")?;
    let mut proof = event
        .producer_proof
        .clone()
        .context("negative producer proof")?;
    let binding = proof.canonical_binding_bytes(&digest, &event.actor_id)?;
    proof.signature = Some(arkret_canonical::base64url_encode(
        principal.device_signing_key.sign(&binding).to_bytes(),
    ));
    arkret_signatures::proof::verify_ed25519_event_proof_with_digest_suite(
        &proof,
        &bytes,
        &event.actor_id,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: principal
                .device_signing_key
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
        suite,
    )?;
    let proof = serde_json::to_value(proof)?;
    let rejected = arkret_test_kit::wire_negative_from_sdk(&submission, |value| {
        value["event"]["kind"] = json!(candidate);
        value["event"]["event_id"] = json!(event_id);
        value["event"]["producer_proof"] = proof;
    })?;
    let refused = expect_response(
        client.post("/_arkret/self/events").json(&rejected),
        StatusCode::UNPROCESSABLE_ENTITY,
    )
    .await?;
    let problem = refused.json()?;
    let code = problem["type"]
        .as_str()
        .context("HTTP Problem type")?
        .rsplit('/')
        .next()
        .unwrap();
    ensure!(
        code == "schema_violation",
        "unregistered Event kind returned another error"
    );
    ensure!(
        scan(client, &realm).await? == before,
        "unregistered Event kind changed the accepted stream"
    );

    // /health is the operator's liveness probe. The forbidden-wire registry
    // selects only registered structured Arkret bodies for http_response.
    let health = expect_json(client.get("/health"), StatusCode::OK).await?;
    ensure!(
        health["ok"] == true && health["service"] == "coland",
        "station liveness probe is not healthy"
    );
    let mut surfaces = vec![
        ("server.describe", describe),
        (
            "directory.describe",
            serde_json::to_value(client.sdk().directory_describe().await?)?,
        ),
        ("events.submit.receipt", receipt),
        ("events.reject.problem", problem),
        ("streams.scan", serde_json::to_value(before)?),
    ];
    for (name, path) in [
        ("account.data.list", "/_arkret/self/account-data"),
        ("account.viewer", "/_arkret/self/account/viewer"),
    ] {
        surfaces.push((name, expect_json(client.get(path), StatusCode::OK).await?));
    }
    for (name, value) in &surfaces {
        ensure!(
            forbidden_wire_violation("http_response", "*", value).is_none(),
            "response root violates the HTTP contract on {name}"
        );
    }
    println!(
        "{}",
        json!({"phase":"registry_drift", "surfaces":surfaces.len(),
        "claimed_operations":claimed_count, "unregistered_kind_zero_writes":true})
    );
    Ok(())
}

pub async fn registry_drift_runs_against_station() -> Result<()> {
    let server = super::identity_test_support::spawn_with_harness_account_authority(
        "registry-api-migration",
        &[],
    )
    .await?;
    let did = super::identity_test_support::actor_did_for_service_did(
        server.service_did(),
        "registry-api-owner",
    )?;
    let client = server
        .standard_client(&did, "ak:device:01904100-0000-7000-8000-00000000e602")
        .await?;
    registry_drift_with_client(&client).await
}

pub async fn canonical_registry_drift_api_migration() -> Result<()> {
    let fixture = super::_helpers::canonical_api::fixture("registry").await?;
    registry_drift_with_client(&fixture.client).await
}
