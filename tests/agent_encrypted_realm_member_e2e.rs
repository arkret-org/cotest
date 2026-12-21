//! G2 encrypted Realm Agent-member MLS primitive conformance.
//!
//! Existing cotest/browser MLS coverage proves the human-member path: encrypted
//! Realm creation, member invite, KeyPackage-backed Welcome delivery, and
//! cross-member decrypt. Agent provisioning coverage proves agent DPoP submit
//! and stream access after ordinary Realm membership. This file pins the
//! local crypto/store bridge between those two surfaces, including canonical
//! KeyPackage writes, Welcome handling, and restart recovery. It intentionally
//! does not claim live Station, Account Authority, device-message, or
//! HTTP conformance; those require a separately Agent runtime harness.

use anyhow::{Context, Result, bail};
use arkret::{
    Hash, KeyPackageConsumeReceipt, RecipientMlsDurableReceipt, late_device_join_steps,
    sign_keypackages_consume_request, verify_keypackage_signing_input,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use serde_json::Value;

const KEYPACKAGE_TRANSCRIPT_FIXTURE: &str = "fixtures/keypackage-write-transcript-fixture.json";

#[test]
fn keypackage_write_transcripts_match_the_embedded_spec_fixture() -> Result<()> {
    let fixture = arkret_schema_conformance::spec_json_artifact(KEYPACKAGE_TRANSCRIPT_FIXTURE)?;
    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .context("KeyPackage transcript fixture missing cases[]")?;
    let named = |name: &str| {
        cases
            .iter()
            .find(|case| case["case_id"] == name)
            .with_context(|| format!("missing case {name}"))
    };
    assert_eq!(
        named("upload_batch_required_fields")?["signer_role"],
        "human_device"
    );
    let agent_case = named("upload_batch_agent_runtime")?;
    assert_eq!(agent_case["signer_role"], "agent_runtime");
    let receipt_case = named("consume_receipt_single_source_coordinates")?;
    for case in cases {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .context("KeyPackage transcript case missing name")?;
        if matches!(
            name,
            "upload_batch_required_fields" | "upload_batch_agent_runtime" | "revoke_with_reason"
        ) {
            let mut request = case["unsigned_request"].clone();
            assert!(
                case.get("signature").is_none() && case.get("signing_input_base64url").is_none()
            );
            if name == "revoke_with_reason" {
                let parsed: arkret_models_crypto::KeyPackagesRevokeRequestBody =
                    serde_json::from_value(request.clone())?;
                assert_eq!(serde_json::to_value(parsed)?, request);
                request["signature"] = serde_json::json!({});
                assert!(
                    serde_json::from_value::<arkret_models_crypto::KeyPackagesRevokeRequestBody>(
                        request
                    )
                    .is_err()
                );
            } else {
                let parsed: arkret_models_crypto::KeyPackagesUploadRequestBody =
                    serde_json::from_value(request.clone())?;
                assert_eq!(serde_json::to_value(parsed)?, request);
                request["endpoint_signature"] = serde_json::json!({});
                assert!(
                    serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadRequestBody>(
                        request
                    )
                    .is_err()
                );
            }
            continue;
        }
        let test_key = fixture
            .get(if name == "upload_batch_agent_runtime" {
                "agent_upload_test_key"
            } else {
                "test_key"
            })
            .context("KeyPackage transcript fixture missing test_key")?;
        let kid = test_key
            .get("kid")
            .and_then(Value::as_str)
            .context("KeyPackage transcript fixture missing test_key.kid")?;
        let seed = decode_32(test_key, "private_key_seed")?;
        let public_key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(public_key),
            test_key
                .get("public_key")
                .and_then(Value::as_str)
                .context("KeyPackage transcript fixture missing test_key.public_key")?
        );

        let expected_input = URL_SAFE_NO_PAD.decode(
            case.get("signing_input_base64url")
                .and_then(Value::as_str)
                .context("KeyPackage transcript case missing signing input")?,
        )?;
        let (actual_input, signature) = match name {
            "consume_single_claim" => {
                let unsigned: RecipientMlsDurableReceipt = serde_json::from_value(
                    receipt_case["signed_receipt"]["recipient_durable_receipt"].clone(),
                )?;
                (
                    unsigned.canonical_signing_bytes()?,
                    sign_keypackages_consume_request(&unsigned, kid, &seed)?,
                )
            }
            "consume_receipt_single_source_coordinates" => {
                let receipt: KeyPackageConsumeReceipt = serde_json::from_value(
                    case.get("signed_receipt")
                        .cloned()
                        .context("consume receipt case missing signed_receipt")?,
                )?;
                receipt.validate_shape().map_err(anyhow::Error::msg)?;
                (receipt.canonical_signing_bytes()?, receipt.signature)
            }
            other => bail!("unexpected KeyPackage transcript case {other}"),
        };

        if actual_input != expected_input {
            bail!(
                "case {name} signing input drifted: actual_base64url={}, actual_signature={}",
                URL_SAFE_NO_PAD.encode(&actual_input),
                signature.signature
            );
        }
        assert_eq!(
            signature.signature.as_str(),
            case.get("signature")
                .and_then(Value::as_str)
                .context("KeyPackage transcript case missing signature")?,
            "case {name}"
        );
        if name == "consume_receipt_single_source_coordinates" {
            let station = &fixture["station_test_key"];
            verify_keypackage_signing_input(
                &decode_32(station, "public_key")?,
                station["kid"].as_str().unwrap(),
                &actual_input,
                &signature,
            )?;
            assert!(
                verify_keypackage_signing_input(&public_key, kid, &actual_input, &signature)
                    .is_err()
            );
        } else {
            verify_keypackage_signing_input(&public_key, kid, &actual_input, &signature)?;
            let wrong_domain = [b"ak.keypackage-upload-v1\n".as_slice(), &actual_input].concat();
            assert!(
                verify_keypackage_signing_input(&public_key, kid, &wrong_domain, &signature)
                    .is_err()
            );
        }
    }

    Ok(())
}

#[test]
fn agent_welcome_is_not_consumed_by_human_device_recovery() -> Result<()> {
    let agent_id =
        arkret::DidCoreId::new("ak:did_core:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH")?;
    let endpoint = arkret::MlsEndpointIdentity::agent_runtime(
        agent_id,
        arkret::DidUrl::new("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#runtime-1")
            .map_err(anyhow::Error::msg)?,
        arkret::EventId::new("ak:event:AZ405CdsF4uWwxBhArLvqgzVvWHWYcB3QJ6845E-2ET3")?,
    )?;
    let welcome = arkret_models_crypto::MlsWelcomeEnvelope {
        group_id: arkret_wire::MlsGroupId::new("QjKOSorlqs3IquY7OikTUTy_Z0mMiL0X2mK4jAOT4R4")
            .map_err(anyhow::Error::msg)?,
        epoch: 1,
        recipient: endpoint,
        welcome: "AA".to_owned(),
        welcome_hash: Hash::new(format!("sha256:{}", "a".repeat(64)))?,
        ratchet_tree: None,
    };
    assert!(
        late_device_join_steps(&welcome).is_err(),
        "human-device recovery must fail closed for an Agent endpoint"
    );
    Ok(())
}

fn decode_32(value: &Value, field: &str) -> Result<[u8; 32]> {
    URL_SAFE_NO_PAD
        .decode(
            value
                .get(field)
                .and_then(Value::as_str)
                .with_context(|| format!("fixture missing {field}"))?,
        )?
        .try_into()
        .map_err(|bytes: Vec<u8>| anyhow::anyhow!("{field} must be 32 bytes, got {}", bytes.len()))
}
