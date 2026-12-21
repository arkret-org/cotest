//! Phase 3 — key-backup surfaces: PUT / list / operations / unlock.
//!
//! Stores Alice's MLS-history backup, enumerates the collection, walks the
//! advertised key-backup operations, and exercises the unlock-proof gate.
//!
//! Surface split (G3 namespace audit):
//! - `PUT/DELETE /_arkret/self/keys/backups/*`, `GET /_arkret/self/keys/backups`, and `POST
//!   /_arkret/self/keys/backups/{id}/unlock` — protocol face.
//! - `GET /_arkret/describe` — advertises the key-backup operation ids.
//!
//! Full-ciphertext reads are gated by spec `identity/key-management.md`
//! §7.7.1: every `POST /_arkret/self/keys/backups/{id}/unlock` MUST carry a
//! body `{proof: ak.schema.key_backup_unlock_proof.v1}` bound to the envelope;
//! a bearer token without that body proof MUST be refused.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, anyhow};
use arkret_canonical::Timestamp;
use arkret_canonical::multibase::ed25519_pubkey_to_did_key_multibase;
use arkret_identifiers::{
    BackupId, BackupSeriesId, DeviceId, Did, DidCoreId, project_did_to_core_id,
};
use arkret_models_crypto::{
    AccountKeyBackupUnlockProof, BackupKind, KeyBackup, KeyBackupAead, KeyBackupAeadName,
    KeyBackupDomainSeparation, KeyBackupEncryption, KeyBackupRecipientMethod, KeyBackupRetention,
    KeyBackupSignatureAlgorithm, KeyBackupSignatureProof, KeyBackupUnlockAuthority,
    KeyBackupUnlockSignatureProof, KeysBackupsIssueUnlockChallengeRequestBody, KeysBackupsPage,
    KeysBackupsUnlockChallenge, KeysBackupsUnlockRequestBody, SecretStorageContentIndex,
    SecretStorageItemKind,
};
use arkret_wire::{AccountId, Base64UrlString, DidUrl, Hash};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::StatusCode;

use crate::harness::{ArkretServer, ProvisionedTestPrincipal, TestActorClient, expect_json};

pub const BACKUP_ID: &str = "ak:backup:01964137-0000-7000-8000-000000000000";

/// Must match the device id minted by the typed bootstrap in
/// [`super::events_keys_device_blob_push_surfaces_work`]: the
/// unlock proof binds `requesting_device_id` to the authenticated session
/// device.
const DEVICE_ID: &str = "ak:device:01904100-0000-7000-8000-0000000000a1";
const SERIES_ID: &str = "ak:backup_series:01964137-0000-7000-8000-000000000000";
/// A different device id used only to exercise the unlock session binding.
const ENVELOPE_DEVICE_ID: &str = "ak:device:01964137-0000-7000-8000-000000000000";
const CIPHERTEXT_DIGEST: &str =
    "sha256:305531dcc50ebca31cf1d5b31e9fc76ed51f66b3b6dd5a030c6539ae6532f979";

/// A separate Ed25519 key for the rejected unlock proof.
fn device_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

pub async fn run(
    server: &ArkretServer,
    token: &str,
    actor_id: &str,
    principal: &ProvisionedTestPrincipal,
) -> Result<()> {
    let stored = put_backup(server, token, actor_id, principal).await?;
    list_backups(server, token, &stored).await?;
    describe_backup_operations(server).await?;
    unlock_backup_requires_body_proof(server, token, actor_id).await?;
    current_device_unlock_rejects_wrong_device_before_signature_trust(server, token, actor_id)
        .await?;
    Ok(())
}

pub(super) async fn put_backup(
    server: &ArkretServer,
    token: &str,
    actor_id: &str,
    principal: &ProvisionedTestPrincipal,
) -> Result<KeyBackup> {
    let envelope = signed_backup_envelope(
        actor_id,
        server.service_id(),
        principal,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )?;
    let backup_put = expect_json(
        server
            .http()
            .put(server.url(&format!("/_arkret/self/keys/backups/{BACKUP_ID}")))
            .bearer_auth(token)
            .header("Idempotency-Key", "protocol-payloads-key-backup-put")
            .json(&envelope.upload_for_path(&envelope.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(backup_put["status"], "accepted");
    assert_eq!(backup_put["backup_id"], BACKUP_ID);
    Ok(envelope)
}

pub(super) async fn reject_backup_before_authorization(
    server: &ArkretServer,
    client: &TestActorClient,
    actor_id: &str,
) -> Result<()> {
    let principal = client
        .principal
        .as_ref()
        .context("accepted device principal")?;
    // The original fixture date predates the founding device authorization.
    let before = ts("2026-04-26T00:00:00.000Z")?;
    let envelope = signed_backup_envelope(actor_id, server.service_id(), principal, before)?;
    crate::harness::expect_api_error(
        server
            .http()
            .put(server.url(&format!("/_arkret/self/keys/backups/{BACKUP_ID}")))
            .bearer_auth(client.expect_dev_bearer())
            .header(
                "Idempotency-Key",
                "protocol-payloads-key-backup-before-authorization",
            )
            .json(&envelope.upload_for_path(&envelope.backup_id)?),
        StatusCode::FORBIDDEN,
        "device_unauthorized",
    )
    .await?;
    Ok(())
}

/// Build the `ak.schema.key_backup.v1` envelope including the §7.4.1
/// `signature_proof` device-signature block. The device authorization Event is the
/// trust anchor for this signature.
fn signed_backup_envelope(
    actor_id: &str,
    station_id: &DidCoreId,
    principal: &ProvisionedTestPrincipal,
    created_at: Timestamp,
) -> Result<KeyBackup> {
    let signing_key = &principal.device_signing_key;
    let verification_method = format!(
        "{}#{}",
        principal.did.as_str(),
        principal.device_id.as_str()
    );
    let mut envelope = KeyBackup {
        authorization_binding: None,

        backup_id: backup_id(BACKUP_ID)?,
        actor_id: arkret_wire::ActorId::account(arkret_wire::AccountId::new(
            did(actor_id)?,
            station_id.clone(),
        )),
        device_id: Some(principal.device_id.clone()),
        backup_kind: BackupKind::SecretStorage,
        secret_storage_mixed: None,
        backup_version: "kb_1".to_owned(),
        created_at,
        updated_at: None,
        expires_at: None,
        encryption: KeyBackupEncryption {
            recipient_method: KeyBackupRecipientMethod::SecretStorageKey,
            recipient_key_ref: Some("mls_group_secrets_backup_key".to_owned()),
            kdf: None,
            aead: KeyBackupAead {
                name: KeyBackupAeadName::Xchacha20Poly1305,
                aead_profile: Some("ak.aead.xchacha20_poly1305.v1".to_owned()),
                nonce_salt: None,
                nonce: Some(
                    Base64UrlString::new(arkret_canonical::base64url_encode([1; 24]))
                        .map_err(|error| anyhow!(error))?,
                ),
                enc: None,
                extra: Default::default(),
            },
            key_commitment: None,
            hpke_suite: None,
            extra: Default::default(),
        },
        domain_separation: KeyBackupDomainSeparation::default(),
        contents: vec![SecretStorageContentIndex {
            key_ref: None,
            root_context: None,
            root_ref: None,

            item_kind: SecretStorageItemKind::MlsGroupSecretsBackupKey,
            secret_id: Some("mls_group_secrets_backup_key".to_owned()),
            capture_segment: None,
        }],
        ciphertext: Base64UrlString::new("Y2lwaGVydGV4dA").map_err(|error| anyhow!(error))?,
        ciphertext_digest: Hash::new(CIPHERTEXT_DIGEST)?,
        plaintext_commitment: None,
        signature_proof: KeyBackupSignatureProof {
            agent_authorization_event_ref: None,

            device_id: Some(principal.device_id.clone()),
            verification_method: DidUrl::new(verification_method)
                .map_err(|error| anyhow!(error))?,
            signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
            signature: Base64UrlString::new("AA").map_err(|error| anyhow!(error))?,
            device_authorize_event_id: Some(principal.founding_authorize_event_id.clone()),
        },
        retention: Some(KeyBackupRetention {
            deletion_eligible_at: Some(ts("2020-01-01T00:00:00.000Z")?),
            legal_hold: Some(false),
            extra: BTreeMap::new(),
        }),
        series_id: backup_series_id(SERIES_ID)?,
        series_sequence: 0,
        supersedes_id: None,
        supersedes_digest: None,
        source_commit_ref: None,
        recovery_policy_ref: None,
        extra: Default::default(),
    };
    let signature = signing_key.sign(&envelope.signing_payload_bytes()?);
    envelope.signature_proof.signature =
        Base64UrlString::new(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
            .map_err(|error| anyhow!(error))?;
    Ok(envelope)
}

/// `backup_metadata` members (keys-operations.schema.json, closed).
const BACKUP_METADATA_MEMBERS: &[&str] = &[
    "backup_id",
    "actor_id",
    "device_id",
    "backup_kind",
    "backup_version",
    "series_id",
    "series_sequence",
    "supersedes_id",
    "supersedes_digest",
    "expires_at",
    "created_at",
    "updated_at",
    "ciphertext_digest",
    "encryption",
    "contents",
    "retention",
];

/// A non-empty list is the closed `KeysBackupsPage` over HTTP 200: the stored
/// envelope appears as its `backup_metadata` projection and decodes as the SDK
/// DTO, including the signed public contents index and excluding envelope-only members.
pub(super) async fn list_backups(
    server: &ArkretServer,
    token: &str,
    stored: &KeyBackup,
) -> Result<()> {
    let body = expect_json(
        server
            .http()
            .get(server.url("/_arkret/self/keys/backups"))
            .bearer_auth(token),
        StatusCode::OK,
    )
    .await?;
    let rows = body["backups"]
        .as_array()
        .context("list carries backups[]")?;
    let row = rows
        .iter()
        .find(|row| row["backup_id"] == BACKUP_ID)
        .with_context(|| format!("stored backup is listed: {body}"))?;
    for member in row.as_object().context("list row is an object")?.keys() {
        anyhow::ensure!(
            BACKUP_METADATA_MEMBERS.contains(&member.as_str()),
            "list row carries non-metadata member {member}: {row}"
        );
    }
    anyhow::ensure!(
        row["encryption"]
            == serde_json::json!({
                "recipient_kind": "secret_storage_key",
                "recipient_key_ref": "mls_group_secrets_backup_key"
            }),
        "list row encryption is not the recipient summary: {row}"
    );
    let listing: KeysBackupsPage = serde_json::from_value(body.clone())
        .with_context(|| format!("list decodes as the SDK KeysBackupsPage: {body}"))?;
    let summary = listing
        .backups
        .iter()
        .find(|summary| summary.backup_id.as_str() == BACKUP_ID)
        .context("decoded list names the stored backup")?;
    anyhow::ensure!(summary.backup_kind == BackupKind::SecretStorage);
    anyhow::ensure!(summary.series_id.as_str() == SERIES_ID && summary.series_sequence == 0);
    anyhow::ensure!(summary.backup_version.as_str() == "kb_1");
    anyhow::ensure!(summary.ciphertext_digest.as_str() == CIPHERTEXT_DIGEST);
    anyhow::ensure!(summary.created_at == stored.created_at);
    anyhow::ensure!(summary.contents == stored.contents);
    anyhow::ensure!(summary.supersedes_id.is_none() && summary.supersedes_digest.is_none());
    anyhow::ensure!(
        summary.encryption.recipient_method == KeyBackupRecipientMethod::SecretStorageKey
    );
    anyhow::ensure!(
        summary
            .retention
            .as_ref()
            .is_some_and(
                |retention| retention.get("legal_hold_active") == Some(&false.into())
                    && retention.get("deletion_eligible_at")
                        == Some(&serde_json::json!("2020-01-01T00:00:00.000Z"))
            ),
        "retention is listed verbatim: {row}"
    );
    anyhow::ensure!(listing.next_cursor.is_none() && !listing.has_more);
    Ok(())
}

async fn describe_backup_operations(server: &ArkretServer) -> Result<()> {
    let description = expect_json(
        server
            .http()
            .get(server.url("/_arkret/describe?service_kind=station")),
        StatusCode::OK,
    )
    .await?;
    let description: arkret_models_discovery::ServiceDescribe =
        serde_json::from_value(description)?;
    for operation_id in [
        "ak.self.keys.backup.resource.replace.v1",
        "ak.self.keys.backup.read.list.v1",
        "ak.self.keys.backup.command.unlock.v1",
        "ak.self.keys.backup.unlock_challenge.command.issue.v1",
        "ak.self.keys.backup.command.erase.v1",
    ] {
        assert!(
            description.supports_operation(
                arkret_wire::ServiceOperationId::from_wire(operation_id)
                    .expect("backup operation must be registered")
            ),
            "describe did not advertise {operation_id}: {description:?}"
        );
    }
    Ok(())
}

/// Spec §7.7.1 / §7.8 — a bearer token alone MUST NOT release the full
/// ciphertext: unlock is refused without a body proof.
async fn unlock_backup_requires_body_proof(
    server: &ArkretServer,
    token: &str,
    actor_id: &str,
) -> Result<()> {
    let baseline =
        KeysBackupsUnlockRequestBody::account(unlock_proof(server, token, actor_id).await?);
    crate::harness::expect_api_error(
        server
            .http()
            .post(server.url(&format!("/_arkret/self/keys/backups/{BACKUP_ID}/unlock")))
            .bearer_auth(token)
            .json(&arkret_test_kit::wire_negative_from_sdk(
                &baseline,
                |value| {
                    value
                        .as_object_mut()
                        .expect("SDK body is an object")
                        .remove("proof");
                },
            )?),
        StatusCode::UNPROCESSABLE_ENTITY,
        "schema_violation",
    )
    .await?;
    Ok(())
}

async fn current_device_unlock_rejects_wrong_device_before_signature_trust(
    server: &ArkretServer,
    token: &str,
    actor_id: &str,
) -> Result<()> {
    // Device binding is the first authorization gate. Change the challenge's
    // bound device id to another device while preserving its other fields.
    let mut proof = unlock_proof(server, token, actor_id).await?;
    proof.requesting_device_id = device_id(ENVELOPE_DEVICE_ID)?;
    crate::harness::expect_api_error(
        server
            .http()
            .post(server.url(&format!("/_arkret/self/keys/backups/{BACKUP_ID}/unlock")))
            .bearer_auth(token)
            .json(&KeysBackupsUnlockRequestBody::account(proof)),
        StatusCode::FORBIDDEN,
        "capability_denied",
    )
    .await?;
    Ok(())
}

/// Build a `ak.schema.key_backup_unlock_proof.v1` body value: a canonical
/// JSON transcript bound to the stored envelope, signed by an Ed25519 device
/// key whose `verification_method` resolves via `did:key`.
///
/// Ordinary device proofs use the exact Station-issued challenge and never
/// claim a synthetic recovery session or a second proof digest.
async fn unlock_proof(
    server: &ArkretServer,
    token: &str,
    actor_id: &str,
) -> Result<AccountKeyBackupUnlockProof> {
    let request = KeysBackupsIssueUnlockChallengeRequestBody {
        content_history: None,

        request_id: arkret_wire::RequestId::new("ak:request:01964137-0000-7000-8000-000000000019")
            .map_err(|error| anyhow!(error))?,
    };
    let challenge: KeysBackupsUnlockChallenge = serde_json::from_value(
        expect_json(
            server
                .http()
                .post(server.url(&format!(
                    "/_arkret/self/keys/backups/{BACKUP_ID}/unlock-challenges"
                )))
                .bearer_auth(token)
                .json(&request),
            StatusCode::OK,
        )
        .await?,
    )?;
    anyhow::ensure!(
        challenge.account_id == AccountId::new(did(actor_id)?, server.service_id().clone()),
        "unlock challenge account mismatch"
    );
    anyhow::ensure!(
        challenge.requesting_device_id.as_str() == DEVICE_ID
            && challenge.backup_id.as_str() == BACKUP_ID,
        "unlock challenge target mismatch"
    );
    let signing_key = device_signing_key();
    let multibase = ed25519_pubkey_to_did_key_multibase(signing_key.verifying_key().as_bytes());
    let verification_method = format!("did:key:{multibase}#{multibase}");
    let mut proof = AccountKeyBackupUnlockProof {
        content_history: None,

        schema: AccountKeyBackupUnlockProof::SCHEMA.to_owned(),
        authority: KeyBackupUnlockAuthority::CurrentDevice {
            challenge_token: challenge.challenge_token,
        },
        account_id: challenge.account_id,
        requesting_device_id: challenge.requesting_device_id,
        backup_id: challenge.backup_id,
        backup_kind: BackupKind::SecretStorage,
        series_id: challenge.series_id,
        ciphertext_digest: challenge.ciphertext_digest,
        challenge: challenge.challenge,
        service_id: challenge.service_id,
        audience: challenge.audience,
        issued_at: challenge.issued_at,
        expires_at: challenge.expires_at,
        signature_proof: KeyBackupUnlockSignatureProof {
            verification_method: DidUrl::new(verification_method)
                .map_err(|error| anyhow!(error))?,
            signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
            signature: Base64UrlString::new("A".repeat(86)).map_err(|error| anyhow!(error))?,
        },
    };
    let signature = signing_key.sign(&proof.signing_payload_bytes()?);
    proof.signature_proof.signature =
        Base64UrlString::new(URL_SAFE_NO_PAD.encode(signature.to_bytes()))
            .map_err(|error| anyhow!(error))?;
    Ok(proof)
}

fn ts(value: &str) -> Result<Timestamp> {
    arkret_canonical::parse_timestamp_canonical(value)
        .with_context(|| format!("invalid timestamp {value}"))
}

fn did(value: &str) -> Result<DidCoreId> {
    Ok(project_did_to_core_id(&Did::new(value.to_owned())?)?)
}

fn device_id(value: &str) -> Result<DeviceId> {
    Ok(DeviceId::new(value.to_owned())?)
}

fn backup_id(value: &str) -> Result<BackupId> {
    Ok(BackupId::new(value.to_owned())?)
}

fn backup_series_id(value: &str) -> Result<BackupSeriesId> {
    Ok(BackupSeriesId::new(value.to_owned())?)
}
