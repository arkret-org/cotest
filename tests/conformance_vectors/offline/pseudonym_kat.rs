//! Execute the public HMAC vectors independently of deployment secrets.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use arkret_canonical::{Timestamp, canonical_json_bytes, format_timestamp_canonical};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;

fn fixture(file: &str) -> Result<Value> {
    let path = cotest::conformance::spec_artifacts_root()
        .join("fixtures")
        .join(file);
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn tag(secret: &Value, input: &[u8]) -> Result<[u8; 32]> {
    let key = hex::decode(secret.as_str().context("missing test secret")?)?;
    ensure!(key.len() == 32);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)?;
    mac.update(input);
    Ok(mac.finalize().into_bytes().into())
}

#[test]
fn push_target_binds_account_device_route_and_salt_epoch() -> Result<()> {
    let doc = fixture("push-target-boundary-fixture.json")?;
    let rows = doc["derivations"]
        .as_array()
        .context("missing derivations")?;
    let mut targets = BTreeSet::new();
    ensure!(rows.len() == 9);
    for row in rows {
        let input = canonical_json_bytes(&row["context"])?;
        ensure!(row["expected_canonical_input"] == std::str::from_utf8(&input)?);
        let mac = tag(&row["test_secret_hex"], &input)?;
        let target = format!("ak:pseudonym:push:{}", URL_SAFE_NO_PAD.encode(mac));
        ensure!(
            row["expected_push_target_id"] == target,
            "{}",
            row["case_id"]
        );
        targets.insert(target);
    }
    ensure!(targets.len() == rows.len() - 1);
    Ok(())
}

#[test]
fn ice_issuance_binds_fresh_nonce_and_authenticates_expiring_username() -> Result<()> {
    let doc = fixture("ice-credential-lifecycle-fixture.json")?;
    let rows = doc["issuances"].as_array().context("missing issuances")?;
    let mut nonces = BTreeSet::new();
    let mut tags = BTreeSet::new();
    ensure!(rows.len() == 12);
    for row in rows {
        let body = &row["request_body"];
        let nonce = row["test_nonce_hex"].as_str().context("missing nonce")?;
        let raw = hex::decode(nonce)?;
        ensure!(raw.len() >= 16 && nonces.insert(raw));
        let issued = row["issued_at_unix"]
            .as_i64()
            .context("missing issuance time")?;
        let ttl = row["ttl_ms"].as_i64().context("missing lifetime")?;
        let bucket = Timestamp::from_second(issued.div_euclid(300) * 300)?;
        let input = canonical_json_bytes(&json!({
            "scope_ref": body["scope_ref"], "call_id": body["call_id"],
            "actor_id": body["actor_id"], "endpoint": body["endpoint"],
            "media_service_id": row["media_service_id"],
            "ice_bucket": format_timestamp_canonical(bucket), "nonce": nonce
        }))?;
        let mac = tag(&doc["test_pseudonym_secret_hex"], &input)?;
        let pseudonym = URL_SAFE_NO_PAD.encode(&mac[..16]);
        let username = format!("{}:ak_pseudonym_call_{pseudonym}", issued + ttl / 1000);
        ensure!(tags.insert(pseudonym));
        ensure!(row["expected_username"] == username, "{}", row["case_id"]);
        let credential = STANDARD.encode(tag(&doc["test_turn_secret_hex"], username.as_bytes())?);
        ensure!(
            row["expected_credential"] == credential,
            "{}",
            row["case_id"]
        );
    }
    Ok(())
}
