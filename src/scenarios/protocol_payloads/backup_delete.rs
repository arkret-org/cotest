//! Terminal `POST /_arkret/self/keys/backups/erase`.
//!
//! §7.8.1 made this a high-risk authority: the service issues a durable
//! single-use challenge, and the client signs the canonical delete-intent
//! transcript with a recovery-unlock key, a device quorum or a trusted recovery
//! service. The scenario drives the real two-call flow and verifies that the
//! ordinary single-device branch is rejected by the closed wire contract.

use anyhow::{Result, anyhow};
use arkret_models_crypto::{
    KeysBackupsDeleteChallenge, KeysBackupsIssueDeleteChallengeRequestBody,
};
use arkret_wire::{AuditReasonText, PayloadProof, PayloadProofPurpose, RequestId};
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::StatusCode;

use super::key_backups::BACKUP_ID;
use crate::harness::{ArkretServer, expect_api_error, expect_json};
use crate::scenarios::identity_test_support::test_principal_root_signing_authority;

pub async fn run(server: &ArkretServer, token: &str, actor_id: &str) -> Result<()> {
    let request_id = RequestId::new("ak:request:01964137-0000-7000-8000-000000000020")
        .map_err(|error| anyhow!("delete request_id: {error}"))?;
    let reason = AuditReasonText::new("user_requested")
        .map_err(|error| anyhow!("delete reason: {error}"))?;

    // 1. The service mints the challenge. Every freshness value in the transcript is server-side,
    //    so nothing here may be caller-chosen.
    let challenge = expect_json(
        server
            .http()
            .post(server.url(&format!(
                "/_arkret/self/keys/backups/{BACKUP_ID}/delete-challenges"
            )))
            .bearer_auth(token)
            .json(&KeysBackupsIssueDeleteChallengeRequestBody {
                request_id: request_id.clone(),
            }),
        StatusCode::OK,
    )
    .await?;
    let challenge: KeysBackupsDeleteChallenge = serde_json::from_value(challenge)?;
    anyhow::ensure!(
        challenge.backup_id.as_str() == BACKUP_ID,
        "unexpected backup deletion target"
    );

    // 2. A valid signature from one ordinary endpoint still does not carry the recovery authority
    //    required to delete an active-series tail.
    let (verification_method, root_key_seed) = test_principal_root_signing_authority(actor_id)?;
    let transcript = challenge.delete_intent_transcript(Some(reason.as_str()));
    let (digest, binding_bytes) = challenge
        .delete_proof_binding_bytes(&transcript, &verification_method, challenge.issued_at)
        .map_err(|error| anyhow!("delete-intent binding bytes: {error}"))?;
    let sig = arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&root_key_seed)
            .sign(&binding_bytes)
            .to_bytes(),
    );
    let proof = PayloadProof {
        verification_method,
        payload_digest: Some(digest),
        created_at: challenge.issued_at,
        domain: None,
        audience: None,
        proof_purpose: Some(PayloadProofPurpose::IssuerAttestation),
        signature: Some(sig),
    };

    let request = arkret_models_crypto::KeysBackupsEraseRequestBody::Package {
        request_id,
        backup_id: challenge.backup_id,
        challenge_token: challenge.challenge_token,
        reason: Some(reason),
        proof: arkret_models_crypto::HighRiskAuthorityProof::DidRoot(
            arkret_models_crypto::HighRiskDidRootProofBody {
                kind: arkret_models_crypto::DidRootProofKind::DidRoot,
                proof,
            },
        ),
    };
    let body = arkret_test_kit::wire_negative_from_sdk(&request, |body| {
        body["proof"]["kind"] = serde_json::json!("current_device");
    })?;
    expect_api_error(
        server
            .http()
            .post(server.url("/_arkret/self/keys/backups/erase"))
            .bearer_auth(token)
            .header("Idempotency-Key", "protocol-payloads-key-backup-delete")
            .json(&body),
        StatusCode::BAD_REQUEST,
        "param_invalid",
    )
    .await?;

    let backup_list = expect_json(
        server
            .http()
            .get(server.url("/_arkret/self/keys/backups"))
            .bearer_auth(token),
        StatusCode::OK,
    )
    .await?;
    assert!(
        backup_list["backups"]
            .as_array()
            .is_some_and(|backups| backups
                .iter()
                .any(|backup| backup["backup_id"] == BACKUP_ID)),
        "denied delete must leave the backup intact: {backup_list}"
    );
    Ok(())
}
