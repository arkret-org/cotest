//! A complete SecurityRotation of one Account over live HTTP against a fresh
//! Coland binary and PostgreSQL: the Station's durable worker drives
//! `revoke â†’ upload_new_material â†’ switch_authoritative_pointer â†’
//! erase_old_material`, and the authorizing device then completes the
//! rotation with an authenticated AA approval.
//!
//! Device A founds the PCR through the ordinary signed genesis. Devices B and
//! C are approved by A: each A-signed `accepted_device` authorization, with
//! the target device's own possession signature, is admitted by the owning
//! Station's accepted-device unit over the Account Authority private
//! admission channel. The Account Authority's pairing ledger in front of that
//! channel is not part of this scenario. C stores its backup through the self
//! PUT. A selects the first series
//! through the self Event surface, and creates every rotation through
//! `ak.self.security_transaction.command.create.v1`.

use anyhow::{Context, Result, ensure};
use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    BackupActiveSeriesPointer, BackupKind, BackupObjectRef, BackupRotationBinding,
    BackupRotationKind, BackupRotationPlan, KeyBackup, KeyBackupAead, KeyBackupAeadName,
    KeyBackupDomainSeparation, KeyBackupEncryption, KeyBackupRecipientMethod,
    KeyBackupSignatureAlgorithm, KeyBackupSignatureProof, KeysBackupsPage, PreparedEventUnit,
    SecretStorageContentIndex, SecretStorageItemKind, SecurityRotationRevokeCommandDecision,
    SecurityRotationTransaction, SecurityRotationTransactionCreateRequestBody,
    SecurityTransactionContinueRequestBody, SecurityTransactionCreateRequestBody,
    SecurityTransactionTerminalOutcome,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
};
use arkret_models_kernel::events_payloads::key_backup::{
    ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
};
use arkret_models_kernel::events_payloads::signature::SignatureMaterial;
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, BackupId,
    BackupSeriesId, Base64UrlString, DeviceId, DidCoreId, DidUrl, Event, EventId, Hash,
    NonEmptyString, StreamCommit, StreamCommitId, TransactionId,
};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::StatusCode;
use serde::Serialize;

use crate::harness::{
    ArkretServer, ProvisionedTestPrincipal, TestActorClient, event_envelope_for_device,
    event_signing_identity_for_device, expect_json,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::coauth_bootstrap::spawn_ephemeral_postgres_for;
use crate::scenarios::bridge_contracts::session_grant::{
    mock_recovery_session_grant, mock_session_grant,
};
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, actor_did_for_service_did,
    spawn_with_harness_account_authority_at,
};

const SERVER_NAME: &str = "security-rotation-two-devices";
pub(crate) const DEVICE_A: &str = "ak:device:01904100-0000-7000-8000-0000000000a1";
const DEVICE_B: &str = "ak:device:01904100-0000-7000-8000-0000000000b2";
pub(crate) const DEVICE_C: &str = "ak:device:01904100-0000-7000-8000-0000000000c3";
const DEVICE_B_SEED: [u8; 32] = [0xb2; 32];
pub(crate) const DEVICE_C_SEED: [u8; 32] = [0xc3; 32];
const FORGED_SEED: [u8; 32] = [0x66; 32];
const SERIES_ONE: &str = "ak:backup_series:01904100-0000-7000-8000-0000000000e1";
const OLD_BACKUP: &str = "ak:backup:01904100-0000-7000-8000-0000000000e2";
const OLD_SUCCESSOR: &str = "ak:backup:01904100-0000-7000-8000-0000000000e3";
const INACTIVE_SERIES: &str = "ak:backup_series:01904100-0000-7000-8000-0000000000e4";
const INACTIVE_BACKUP: &str = "ak:backup:01904100-0000-7000-8000-0000000000e5";

/// A's signing identity: the device key signs Events, envelopes and records.
pub(crate) struct RotationAuthor {
    http: arkret_http_client::Client,
    fixture_approval_http: Option<arkret_http_client::Client>,
    actor: String,
    station: DidCoreId,
    account: AccountId,
    principal: ProvisionedTestPrincipal,
    seed: [u8; 32],
    method: DidUrl,
}

impl RotationAuthor {
    pub(crate) fn from_client(client: &TestActorClient) -> Result<Self> {
        let principal = client
            .principal
            .as_ref()
            .context("Device signing custody")?
            .clone();
        let account = AccountId::new(principal.core_id.clone(), client.service_id().parse()?);
        let seed = principal.device_signing_key.to_bytes();
        Ok(Self {
            http: client.sdk(),
            fixture_approval_http: None,
            actor: principal.did.to_string(),
            station: account.station_id.clone(),
            account,
            method: DidUrl::new(format!("{}#{}", principal.did, principal.device_id))
                .map_err(anyhow::Error::msg)?,
            principal,
            seed,
        })
    }
    pub(crate) async fn prepare_for_client(
        client: &TestActorClient,
        owned_authority: &str,
    ) -> Result<(Self, KeyBackup, StreamCommitId)> {
        let mut signer = Self::from_client(client)?;
        let aa: url::Url = owned_authority.parse()?;
        ensure!(
            aa.host_str() == signer.http.base_url().host_str()
                && aa.scheme() == signer.http.base_url().scheme()
        );
        signer.fixture_approval_http = Some(
            signer
                .http
                .clone()
                .with_additional_loopback_discovery_port(aa.port().context("owned issuer port")?)?
                .with_base_url(aa)?,
        );
        let seed = signer.seed;
        let old = signer.backup(
            OLD_BACKUP,
            &BackupSeriesId::new(SERIES_ONE)?,
            b"old-ciphertext",
            seed,
        )?;
        let stored = expect_json(
            client
                .put(&format!("/_arkret/self/keys/backups/{OLD_BACKUP}"))
                .header("Idempotency-Key", "rotation-old-backup")
                .json(&old.upload_for_path(&old.backup_id)?),
            StatusCode::OK,
        )
        .await?;
        ensure!(stored["status"] == "accepted", "old backup PUT: {stored}");
        let installed = listing(client).await?;
        let pointer = signer.pointer(
            &BackupSeriesId::new(SERIES_ONE)?,
            1,
            Vec::new(),
            &installed.active_series.authority_commit_id,
        )?;
        let commit = super::human_device_producer_live::submit_and_expect_commit(
            client,
            &signer.account,
            signer.principal.device_id.as_str(),
            &pointer,
        )
        .await?;
        Ok((signer, old, commit.commit_id))
    }
    async fn approval_client(&self) -> Result<arkret_http_client::Client> {
        let description = self
            .http
            .describe_for_role(arkret_wire::ServiceKind::Station)
            .await?;
        let authority = description
            .authentication_metadata
            .account_authority
            .context("Station lacks Account Authority")?;
        let origin: url::Url = authority.origin.as_str().parse()?;
        if let Some(client) = &self.fixture_approval_http {
            ensure!(
                client.base_url() == &origin,
                "Station declared a different Account Authority than the owned fixture"
            );
            return Ok(client.clone());
        }
        Ok(self.http.with_base_url(origin)?)
    }

    pub(crate) async fn continuation(
        &self,
        current: &SecurityRotationTransaction,
    ) -> Result<SecurityTransactionContinueRequestBody> {
        let target = current.approval_request(
            1,
            arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(10),
            ),
        )?;
        let aa_rotation_approval = self
            .approval_client()
            .await?
            .issue_security_rotation_approval(&target)
            .await?;
        let request = SecurityTransactionContinueRequestBody {
            aa_rotation_approval,
        };
        Ok(request)
    }

    /// One `secret_storage` envelope of `series`, signed with `seed` under
    /// the author's device method and current authorization.
    fn backup(
        &self,
        backup_id: &str,
        series: &BackupSeriesId,
        ciphertext: &[u8],
        seed: [u8; 32],
    ) -> Result<KeyBackup> {
        let mut envelope = KeyBackup {
            authorization_binding: None,

            backup_id: BackupId::new(backup_id.to_owned())?,
            actor_id: ActorId::account(self.account.clone()),
            device_id: Some(self.principal.device_id.clone()),
            backup_kind: BackupKind::SecretStorage,
            secret_storage_mixed: None,
            backup_version: "kb_1".to_owned(),
            created_at: arkret::canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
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
                        Base64UrlString::new(arkret_canonical::base64url_encode(
                            &arkret_canonical::sha256_bytes_from_slices(&[
                                backup_id.as_bytes(),
                                ciphertext,
                            ])[..24],
                        ))
                        .map_err(anyhow::Error::msg)?,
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
            ciphertext: Base64UrlString::new(arkret_canonical::base64url_encode(ciphertext))
                .map_err(anyhow::Error::msg)?,
            ciphertext_digest: Hash::new(arkret_canonical::sha256_digest(ciphertext))?,
            plaintext_commitment: None,
            signature_proof: KeyBackupSignatureProof {
                agent_authorization_event_ref: None,

                device_id: Some(self.principal.device_id.clone()),
                verification_method: self.method.clone(),
                signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
                signature: Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
                device_authorize_event_id: Some(self.principal.founding_authorize_event_id.clone()),
            },
            retention: None,
            series_id: series.clone(),
            series_sequence: 0,
            supersedes_id: None,
            supersedes_digest: None,
            source_commit_ref: None,
            recovery_policy_ref: None,
            extra: Default::default(),
        };
        let signature = SigningKey::from_bytes(&seed).sign(&envelope.signing_payload_bytes()?);
        envelope.signature_proof.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
                .map_err(anyhow::Error::msg)?;
        Ok(envelope)
    }

    /// The next envelope of `previous`'s series, chained by its id and the
    /// digest of its signed payload and signed with `seed`.
    fn successor(
        &self,
        backup_id: &str,
        previous: &KeyBackup,
        ciphertext: &[u8],
        seed: [u8; 32],
    ) -> Result<KeyBackup> {
        let mut envelope = self.backup(backup_id, &previous.series_id, ciphertext, seed)?;
        envelope.series_sequence = previous.series_sequence + 1;
        envelope.supersedes_id = Some(previous.backup_id.clone());
        envelope.supersedes_digest = Some(Hash::new(arkret_canonical::sha256_digest(
            previous.signing_payload_bytes()?,
        ))?);
        let signature = SigningKey::from_bytes(&seed).sign(&envelope.signing_payload_bytes()?);
        envelope.signature_proof.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
                .map_err(anyhow::Error::msg)?;
        Ok(envelope)
    }

    /// A's `ak.key_backup.active_series` Event selecting `series`.
    pub(crate) fn pointer(
        &self,
        series: &BackupSeriesId,
        version: u64,
        previous: Vec<BackupSeriesId>,
        source: &StreamCommitId,
    ) -> Result<Event> {
        let unsigned = UnsignedKeyBackupActiveSeries::new(
            ActorId::account(self.account.clone()),
            BackupKind::SecretStorage,
            series.clone(),
            version,
            previous,
            source.clone(),
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
            self.method.clone(),
            ControllerBackupTrustAnchor {
                authorize_event_id: self.principal.founding_authorize_event_id.clone(),
                generation_ref: 1,
            },
        )?;
        let signature = SigningKey::from_bytes(&self.seed)
            .sign(&unsigned.signing_payload_bytes()?)
            .to_bytes();
        let record = unsigned.attach_signature(
            Base64UrlString::new(arkret_canonical::base64url_encode(signature))
                .map_err(anyhow::Error::msg)?,
        )?;
        Ok(event_envelope_for_device(
            &self.actor,
            self.principal.device_id.as_str(),
            &self.station,
            self.principal.pcr_realm_id.as_str(),
            arkret_wire::EventKind::KeyBackupActiveSeries.as_str(),
            serde_json::to_value(record)?,
        ))
    }

    /// A's `ak.policy.set` publishing a recovery policy whose only method is
    /// a `device_quorum` of `min_device_count` over `members`, signed with `seed`
    /// under `method` and the Event signed by A.
    #[allow(clippy::too_many_arguments)]
    fn recovery_policy(
        &self,
        policy_id: &str,
        version: u64,
        supersedes: Option<&str>,
        min_device_count: u32,
        members: &[&str],
        method: &DidUrl,
        seed: [u8; 32],
    ) -> Result<Event> {
        let mut policy: arkret_models_crypto::RecoveryPolicy = serde_json::from_value(
            serde_json::json!({
                "schema": "ak.schema.recovery_policy.v1",
                "policy_id": policy_id,
                "account_id": self.account,
                "policy_revision": version,
                "supersedes_id": supersedes,
                "trust_domain": "ak:trust_domain:cotest.example",
                "issued_at": arkret_canonical::format_timestamp_canonical(
                    arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())
                ),
                "signature_proof": {
                    "verification_method": method,
                    "signature_algorithm": "Ed25519",
                    "signature": "AA"
                },
                "methods": [{"kind": "device_quorum", "min_device_count": min_device_count, "member_ids": members}]
            }),
        )?;
        let transcript = arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)?;
        policy.signature_proof.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&seed).sign(&transcript).to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?;
        Ok(event_envelope_for_device(
            &self.actor,
            self.principal.device_id.as_str(),
            &self.station,
            self.principal.pcr_realm_id.as_str(),
            arkret_wire::EventKind::PolicySet.as_str(),
            serde_json::json!({"policy_id": policy_id, "value": policy}),
        ))
    }

    fn publish_initial(&self, policy: &arkret_models_crypto::RecoveryPolicy) -> Event {
        event_envelope_for_device(
            &self.actor,
            self.principal.device_id.as_str(),
            &self.station,
            self.principal.pcr_realm_id.as_str(),
            arkret_wire::EventKind::PolicySet.as_str(),
            serde_json::json!({"policy_id": policy.policy_id, "value":policy}),
        )
    }

    /// A's rotation revoking `target`: one replacement envelope of a fresh
    /// series signed with `backup_seed`, and pointer version 2 over
    /// `SERIES_ONE` anchored at `source`. `revoke_seed` signs the revoke.
    pub(crate) async fn rotation(
        &self,
        suffix: &str,
        target: &str,
        revoke_seed: [u8; 32],
        backup_seed: [u8; 32],
        old: &KeyBackup,
        source: &StreamCommitId,
    ) -> Result<(SecurityTransactionCreateRequestBody, BackupRotationBinding)> {
        self.rotation_until(
            suffix,
            target,
            revoke_seed,
            backup_seed,
            std::slice::from_ref(old),
            source,
            jiff::SignedDuration::from_hours(1),
        )
        .await
    }

    /// [`Self::rotation`] over every envelope in `old`, whose transaction
    /// expires `lifetime` after now.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn rotation_until(
        &self,
        suffix: &str,
        target: &str,
        revoke_seed: [u8; 32],
        backup_seed: [u8; 32],
        old: &[KeyBackup],
        source: &StreamCommitId,
        lifetime: jiff::SignedDuration,
    ) -> Result<(SecurityTransactionCreateRequestBody, BackupRotationBinding)> {
        let now =
            arkret::canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let revoke = crate::harness::event_envelope_with_signing_identity(
            &self.actor,
            self.principal.pcr_realm_id.as_str(),
            arkret_wire::EventKind::DeviceRevoke.as_str(),
            serde_json::json!({
                "device_id": target,
                "revoked_by": self.principal.device_id,
                "revoked_at": arkret_canonical::format_timestamp_canonical(now),
                "reason": "security_rotation",
            }),
            revoke_seed,
            &self.method,
            Some(&self.station),
        );
        let series = BackupSeriesId::new(format!(
            "ak:backup_series:01904100-0000-7000-8000-{suffix}00000001"
        ))?;
        let replacement = self.backup(
            &format!("ak:backup:01904100-0000-7000-8000-{suffix}00000002"),
            &series,
            format!("rotated-{suffix}").as_bytes(),
            backup_seed,
        )?;
        let pointer = self.pointer(&series, 2, vec![BackupSeriesId::new(SERIES_ONE)?], source)?;
        let binding = BackupRotationBinding {
            backup_kind: BackupRotationKind::SecretStorage,
            previous_series_id: BackupSeriesId::new(SERIES_ONE)?,
            new_series_id: series,
            new_backups: vec![BackupObjectRef {
                backup_id: replacement.backup_id.clone(),
                ciphertext_digest: replacement.ciphertext_digest.clone(),
            }],
            active_series_event_id: pointer.event_id.clone(),
            old_backups: old
                .iter()
                .map(|old| BackupObjectRef {
                    backup_id: old.backup_id.clone(),
                    ciphertext_digest: old.ciphertext_digest.clone(),
                })
                .collect(),
        };
        let unit = |event: Event| {
            PreparedEventUnit::new(
                arkret_canonical::DigestSuite::Sha256,
                arkret_wire::EventAdmissionSubmission::new(event),
            )
        };
        let draft = SecurityRotationTransactionCreateRequestBody::from_prepared_rotations(
            TransactionId::new(format!(
                "ak:transaction:01904100-0000-7000-8000-{suffix}00000000"
            ))?,
            self.account.clone(),
            self.principal.device_id.clone(),
            now + lifetime,
            unit(revoke)?,
            hash("rotated-secret")?,
            vec![BackupRotationPlan {
                binding: binding.clone(),
                new_backup_envelopes: vec![replacement],
                active_series_unit: unit(pointer)?,
            }],
        )?;
        let target = draft.approval_request(1)?;
        let approval = self
            .approval_client()
            .await?
            .issue_security_rotation_approval(&target)
            .await?;
        let request = SecurityTransactionCreateRequestBody::SecurityRotation(
            draft.with_aa_rotation_approval(approval)?,
        );
        request.validate()?;
        Ok((request, binding))
    }
}

/// The live two-device fixture every rotation scenario starts from: A founds
/// the PCR, B and C are devices A approved, each with its own session, and
/// C stores the first envelope and A selects `SERIES_ONE` (pointer version 1).
struct LiveRotation {
    server: ArkretServer,
    _coauth: MockCoauthIntrospectionServer,
    database: crate::scenarios::_helpers::coauth_bootstrap::EphemeralPg,
    client_a: TestActorClient,
    client_b: TestActorClient,
    client_c: TestActorClient,
    events_a: TestActorClient,
    signer: RotationAuthor,
    seed_a: [u8; 32],
    old: KeyBackup,
    commit: StreamCommit,
    selected: KeysBackupsPage,
}

async fn live_rotation(server_name: &str, extra_env: &[(&str, &str)]) -> Result<LiveRotation> {
    Ok(
        live_rotation_with_initial_policy(server_name, extra_env, None)
            .await?
            .0,
    )
}

enum InitialPolicy<'a> {
    Core(&'a arkret_crypto::identity_root::IdentityRecoveryKeyMaterial),
    Quorum,
    Unlock {
        id: &'static str,
        fragment: &'static str,
        seed: [u8; 32],
    },
}

async fn live_rotation_with_initial_policy(
    server_name: &str,
    extra_env: &[(&str, &str)],
    recovery: Option<InitialPolicy<'_>>,
) -> Result<(LiveRotation, Option<arkret_models_crypto::RecoveryPolicy>)> {
    let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?.context(
        "the rotation scenario needs PostgreSQL; set COTEST_COLAND_DATABASE_URL or make Docker available",
    )?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let env = rotation_station_env(&coauth);
    let env = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .chain(extra_env.iter().copied())
        .collect::<Vec<_>>();
    let server =
        spawn_with_harness_account_authority_at(server_name, &database.connect_url, &env).await?;
    let initial_policy = if let Some(material) = recovery {
        use crate::scenarios::identity_test_support::{
            ActorBootstrapRegistration, bootstrap_registered_actor_with_policy,
            founding_device_signing_key,
        };
        let actor = actor_did_for_service_did(server.service_did(), "rotation-alice")?;
        let did = arkret_wire::Did::new(actor.clone())?;
        let account = AccountId::new(
            arkret_wire::project_did_to_core_id(&did)?,
            server.service_id().clone(),
        );
        let method = DidUrl::new(format!("{actor}#{DEVICE_A}")).map_err(anyhow::Error::msg)?;
        let mut policy: arkret_models_crypto::RecoveryPolicy = match material {
            InitialPolicy::Core(material) => {
                arkret_crypto::identity_root::initial_recovery_policy_draft(
                    &did,
                    &account,
                    "ak:trust_domain:cotest.example".parse()?,
                    material,
                    &format!("{actor}#{DEVICE_A}"),
                    "ak:policy:01904100-0000-7000-8000-000000000045".parse()?,
                    "2026-05-02T00:00:00.000Z".parse()?,
                )?
            }
            InitialPolicy::Quorum => serde_json::from_value(serde_json::json!({
                "schema":"ak.schema.recovery_policy.v1",
                "policy_id":"ak:policy:01904100-0000-7000-8000-0000000000f1",
                "account_id":account, "policy_revision":1, "supersedes_id":null,
                "trust_domain":"ak:trust_domain:cotest.example",
                "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now())),
                "signature_proof":{"verification_method":method,"signature_algorithm":"Ed25519","signature":"AA"},
                "methods":[{"kind":"device_quorum","min_device_count":2,"member_ids":[DEVICE_A,DEVICE_B,DEVICE_C]}]
            }))?,
            InitialPolicy::Unlock {
                id: policy_id,
                fragment,
                seed: recovery_seed,
            } => {
                let recovery_method =
                    DidUrl::new(format!("{actor}#{fragment}")).map_err(anyhow::Error::msg)?;
                let now = arkret::canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                );
                let backup_key = arkret_crypto::hpke::generate_x25519_keypair()?;
                let backup_multibase =
                    arkret_crypto::identity_root::x25519_public_multikey(backup_key.public_key());
                let recovery_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                    SigningKey::from_bytes(&recovery_seed)
                        .verifying_key()
                        .as_bytes(),
                );
                let policy: arkret_models_crypto::RecoveryPolicy =
                    serde_json::from_value(serde_json::json!({
                        "schema": "ak.schema.recovery_policy.v1",
                        "policy_id": policy_id,
                        "account_id": account,
                        "policy_revision": 1,
                        "supersedes_id": null,
                        "trust_domain": "ak:trust_domain:cotest.example",
                        "issued_at": arkret_canonical::format_timestamp_canonical(now),
                        "signature_proof": {
                            "verification_method": method,
                            "signature_algorithm": "Ed25519",
                            "signature": "AA"
                        },
                        "methods": [{
                            "kind": "recovery_unlock",
                            "keys": [{
                                "verification_method": recovery_method,
                                "public_key_multibase": recovery_multibase,
                                "signature_algorithm": "Ed25519",
                                "not_before": arkret_canonical::format_timestamp_canonical(
                                    now - jiff::SignedDuration::from_hours(1)
                                ),
                                "expires_at": arkret_canonical::format_timestamp_canonical(
                                    now + jiff::SignedDuration::from_hours(1)
                                ),
                                "backup_hpke": {
                                    "key_agreement_ref": format!("{}#recovery-backup-hpke", actor),
                                    "key_agreement_algorithm": "X25519",
                                    "public_key_multibase": backup_multibase,
                                    "hpke_suites": ["ak.hpke_x25519_aead_chacha20poly1305.v1"],
                                    "use": "backup_hpke",
                                    "not_before": arkret_canonical::format_timestamp_canonical(
                                        now - jiff::SignedDuration::from_hours(1)
                                    ),
                                    "expires_at": arkret_canonical::format_timestamp_canonical(
                                        now + jiff::SignedDuration::from_hours(1)
                                    )
                                }
                            }]
                        }]
                    }))?;
                policy
            }
        };
        let seed = founding_device_signing_key(&actor, DEVICE_A);
        policy.signature_proof.signature =
            Base64UrlString::new(arkret_canonical::base64url_encode(
                seed.sign(
                    &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&policy)?,
                )
                .to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?;
        bootstrap_registered_actor_with_policy(
            &server,
            &actor,
            DEVICE_A,
            ActorBootstrapRegistration::DevLogin,
            Some(&policy),
        )
        .await?;
        Some(policy)
    } else {
        None
    };
    let RotationFixture {
        client_a,
        client_b,
        client_c,
        events_a,
        principal: _,
        signer,
        seed_a,
        old,
        commit,
        selected,
    } = rotation_fixture(&server, &coauth, "rotation-alice").await?;
    Ok((
        LiveRotation {
            server,
            _coauth: coauth,
            database,
            client_a,
            client_b,
            client_c,
            events_a,
            signer,
            seed_a,
            old,
            commit,
            selected,
        },
        initial_policy,
    ))
}

/// The two accepted devices B and C next to A's founding device, on
/// an already running Station whose Account Authority is `coauth`, with A's
/// old envelope stored and `SERIES_ONE` selected.
pub(crate) struct RotationFixture {
    pub(crate) client_a: TestActorClient,
    pub(crate) client_b: TestActorClient,
    pub(crate) client_c: TestActorClient,
    pub(crate) events_a: TestActorClient,
    pub(crate) principal: ProvisionedTestPrincipal,
    pub(crate) signer: RotationAuthor,
    pub(crate) seed_a: [u8; 32],
    pub(crate) old: KeyBackup,
    pub(crate) commit: StreamCommit,
    pub(crate) selected: KeysBackupsPage,
}

/// The environment a Station needs so that `rotation_fixture` can run on it:
/// `coauth` is its Account Authority and session-grant introspection.
pub fn rotation_station_env(coauth: &MockCoauthIntrospectionServer) -> Vec<(String, String)> {
    vec![
        ("COLAND_ACCOUNT_AUTHORITY_URL".to_owned(), coauth.origin()),
        (
            "COLAND_DID_RESOLVER_ALLOW_METHODS".to_owned(),
            "web,webvh,key,uuid".to_owned(),
        ),
    ]
}

pub(crate) async fn rotation_fixture(
    server: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    actor_label: &str,
) -> Result<RotationFixture> {
    let actor = actor_did_for_service_did(server.service_did(), actor_label)?;
    let client_a = server.demo_client(&actor, DEVICE_A).await?;
    let principal = client_a
        .principal
        .as_ref()
        .context("device A carries its provisioned principal")?
        .clone();
    let account = AccountId::new(principal.core_id.clone(), server.service_id().clone());
    coauth.bind_fresh_policy_source(
        account.clone(),
        principal.pcr_realm_id.clone(),
        server.service_did(),
    )?;

    // B and C are accepted devices A approves under the current generation.
    let session_for = async |device: &str, seed: [u8; 32]| -> Result<TestActorClient> {
        let authorize =
            admit_accepted_device(server, &actor, &principal, &account, device, seed).await?;
        let key = SigningKey::from_bytes(&seed);
        crate::harness::register_event_signing_identity(
            &actor,
            seed,
            format!("{actor}#{device}"),
            server.service_id().clone(),
        );
        let grant = mock_session_grant(
            principal.core_id.as_str(),
            device,
            server.service_id().as_str(),
        );
        coauth.bind_founding_device_grant(
            &grant,
            principal.core_id.as_str(),
            device,
            authorize.as_str(),
            &key.verifying_key(),
        )?;
        server.client_with_founding_device_grant(
            &ProvisionedTestPrincipal {
                device_id: DeviceId::new(device.to_owned())?,
                device_signing_key: key,
                device_hpke_private_key: None,
                founding_authorize_event_id: authorize,
                ..principal.clone()
            },
            grant,
        )
    };
    let client_b = session_for(DEVICE_B, DEVICE_B_SEED).await?;
    let client_c = session_for(DEVICE_C, DEVICE_C_SEED).await?;
    let grant_a = mock_session_grant(
        principal.core_id.as_str(),
        DEVICE_A,
        server.service_id().as_str(),
    );
    coauth.bind_founding_device_grant(
        &grant_a,
        principal.core_id.as_str(),
        DEVICE_A,
        principal.founding_authorize_event_id.as_str(),
        &principal.device_signing_key.verifying_key(),
    )?;
    // The Station SDK client intentionally pins the Station's own loopback
    // port. For this owned fixture only, authenticate to the separately scoped
    // Account Authority using the same admitted Device and a fresh DPoP proof.
    let aa_url: url::Url = coauth.origin().parse()?;
    let aa_port = aa_url
        .port()
        .context("owned Account Authority has no port")?;
    ensure!(aa_url.scheme() == "http" && aa_url.host_str() == Some("127.0.0.1"));
    let signing_key = principal.device_signing_key.clone();
    let fixture_approval_http = arkret_http_client::Client::builder(aa_url)
        .allow_insecure_localhost()
        .loopback_service_discovery("127.0.0.1", aa_port)?
        .auth(arkret_http_client::Auth::Dpop(
            arkret_http_client::DpopAuth::with_dpop_token(grant_a.clone(), move |request| {
                garth::session::dpop::build_http_dpop_proof(request, &signing_key)
                    .map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
            }),
        ))
        .build()?;
    let events_a = server.client_with_founding_device_grant(&principal, grant_a)?;
    let (seed_a, method_a) = event_signing_identity_for_device(&actor, DEVICE_A);
    ensure!(
        SigningKey::from_bytes(&seed_a).verifying_key()
            == principal.device_signing_key.verifying_key(),
        "the Event signer is the founding device key"
    );
    let signer = RotationAuthor {
        http: events_a.sdk(),
        fixture_approval_http: Some(fixture_approval_http),
        actor: actor.clone(),
        station: DidCoreId::new(server.service_id().as_str().to_owned())?,
        account: account.clone(),
        principal: principal.clone(),
        seed: seed_a,
        method: method_a,
    };

    // A authorized C. C signs its backup using the key in that accepted authorization.
    let writer = RotationAuthor::from_client(&client_c)?;
    let old = writer.backup(
        OLD_BACKUP,
        &BackupSeriesId::new(SERIES_ONE)?,
        b"old-ciphertext",
        writer.seed,
    )?;
    let stored = expect_json(
        client_c
            .put(&format!("/_arkret/self/keys/backups/{OLD_BACKUP}"))
            .header("Idempotency-Key", "rotation-old-backup")
            .json(&old.upload_for_path(&old.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "old backup PUT: {stored}");
    let installed = listing(&client_a).await?;
    let pointer_one = signer.pointer(
        &BackupSeriesId::new(SERIES_ONE)?,
        1,
        Vec::new(),
        &installed.active_series.authority_commit_id,
    )?;
    let AuthoritySubmitResponseBody::Accepted { status, commit } = serde_json::from_value(
        expect_json(
            events_a
                .post("/_arkret/self/events")
                .json(&crate::publication::initial_submission(pointer_one, "")?),
            StatusCode::OK,
        )
        .await?,
    )?
    else {
        anyhow::bail!("the first pointer was not accepted");
    };
    ensure!(status == AuthorityCommitStatus::Committed);
    let selected = listing(&client_a).await?;
    ensure!(
        selected.active_series.authority_commit_id == commit.commit_id
            && pointer_is(&selected, SERIES_ONE, 1),
        "the first pointer is not listed at its Commit: {:?}",
        selected.active_series
    );
    ensure!(listing(&client_b).await?.active_series == selected.active_series);

    Ok(RotationFixture {
        client_a,
        client_b,
        client_c,
        events_a,
        principal,
        signer,
        seed_a,
        old,
        commit,
        selected,
    })
}

pub async fn security_rotation_runs_worker_steps_to_local_commit() -> Result<()> {
    let LiveRotation {
        server,
        _coauth,
        database,
        client_a,
        client_b,
        client_c,
        events_a,
        signer,
        seed_a,
        old,
        commit,
        selected,
    } = live_rotation(SERVER_NAME, &[]).await?;

    // B unlocks the original stored by C. An envelope outside the active series is stale.
    let method_b =
        DidUrl::new(format!("{}#{DEVICE_B}", signer.actor)).map_err(anyhow::Error::msg)?;
    let released_b = unlock(
        &client_b,
        OLD_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000001",
        &method_b,
        DEVICE_B_SEED,
    )
    .await?;
    ensure!(
        released_b.status() == StatusCode::OK,
        "the accepted device B could not unlock: {} {}",
        released_b.status(),
        released_b.text().await.unwrap_or_default()
    );
    let inactive = signer.backup(
        INACTIVE_BACKUP,
        &BackupSeriesId::new(INACTIVE_SERIES)?,
        b"inactive-series",
        seed_a,
    )?;
    let stored = expect_json(
        client_a
            .put(&format!("/_arkret/self/keys/backups/{INACTIVE_BACKUP}"))
            .header("Idempotency-Key", "rotation-inactive-backup")
            .json(&inactive.upload_for_path(&inactive.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "inactive PUT: {stored}");
    let stale = unlock(
        &client_a,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000002",
        &signer.method,
        seed_a,
    )
    .await?;
    let stale_status = stale.status();
    let stale_body: serde_json::Value = stale.json().await?;
    ensure!(
        stale_status == StatusCode::CONFLICT
            && stale_body["type"] == "https://arkret.org/problems/failed_precondition"
            && stale_body["reason_code"] == "backup_revision_stale",
        "an envelope outside the active series was released: {stale_status} {stale_body}"
    );

    // 1. A revoke not signed by A's current key aborts with no proposal, Commit or effect on its
    //    target.
    let (forged, _) = signer
        .rotation(
            "f001",
            DEVICE_B,
            FORGED_SEED,
            seed_a,
            &old,
            &commit.commit_id,
        )
        .await?;
    let aborted = create(&client_a, &forged).await?;
    ensure!(
        aborted.revoke_proposal.is_none()
            && aborted.revoke_command_outcome.is_none()
            && aborted.accepted_steps.is_empty()
            && aborted_with(&aborted, "proof_invalid"),
        "a forged revoke was not aborted before any effect: {aborted:?}"
    );
    ensure!(listing(&client_a).await?.active_series == selected.active_series);
    ensure!(listing(&client_b).await?.active_series == selected.active_series);

    // 2. Replacement material not signed by A: the worker accepts the revoke of C, the upload unit
    //    refuses the envelope, and the rotation stops with its revoke kept and no backup, pointer
    //    or step written.
    let (bad_material, bad_binding) = signer
        .rotation(
            "f002",
            DEVICE_C,
            seed_a,
            FORGED_SEED,
            &old,
            &commit.commit_id,
        )
        .await?;
    let stopped = create(&client_a, &bad_material).await?;
    ensure!(
        stopped.accepted_steps.len() == 1
            && stopped.revoke_command_outcome.as_ref().is_some_and(
                |outcome| outcome.outcome == SecurityRotationRevokeCommandDecision::Accepted
            )
            && stopped.terminal_outcome.is_none(),
        "a forged replacement was not refused after the accepted revoke: {stopped:?}"
    );
    let after_refusal = listing(&client_a).await?;
    ensure!(
        pointer_is(&after_refusal, SERIES_ONE, 1)
            && stopped
                .revoke_command_outcome
                .as_ref()
                .is_some_and(|outcome| after_refusal.active_series.authority_commit_id
                    == outcome.covering_commit_id),
        "a refused upload moved the pointer: {:?}",
        after_refusal.active_series
    );
    ensure!(
        !lists(
            &after_refusal,
            bad_binding.new_backups[0].backup_id.as_str()
        ),
        "a refused upload stored its replacement envelope"
    );
    ensure!(
        refused(&client_c).await?,
        "the accepted revoke of C did not stop its session"
    );
    let released = unlock(
        &client_a,
        OLD_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000003",
        &signer.method,
        seed_a,
    )
    .await?;
    ensure!(
        released.status() == StatusCode::OK,
        "A could not unlock the accepted envelope after its writer was revoked: {} {}",
        released.status(),
        released.text().await.unwrap_or_default()
    );
    ensure!(
        released.json::<KeyBackup>().await? == old,
        "unlock released another envelope"
    );
    let writer = RotationAuthor::from_client(&client_c)?;
    let fresh = writer.backup(
        &format!("ak:backup:{}", uuid::Uuid::now_v7()),
        &BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7()))?,
        b"revoked-writer",
        writer.seed,
    )?;
    let refused_put = crate::harness::send_recorded(
        client_c
            .put(&format!("/_arkret/self/keys/backups/{}", fresh.backup_id))
            .header("Idempotency-Key", "rotation-revoked-writer")
            .json(&fresh.upload_for_path(&fresh.backup_id)?),
    )
    .await?;
    let problem: arkret_wire::Problem = serde_json::from_value(refused_put.json()?)?;
    ensure!(
        refused_put.status == StatusCode::UNAUTHORIZED
            && problem.error_code() == Some(arkret_wire::ErrorCode::AuthExpired),
        "revoked writer PUT did not reach current device authentication: {}",
        refused_put.context()
    );
    ensure!(!lists(&listing(&client_a).await?, fresh.backup_id.as_str()));
    // The stopped rotation's reserved pointer cannot switch outside it.
    let SecurityTransactionCreateRequestBody::SecurityRotation(bad_rotation) = &bad_material else {
        unreachable!("rotation request")
    };
    let reserved = events_a
        .post("/_arkret/self/events")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &bad_rotation.prepared_plan.backup_rotations[0]
                .active_series_unit
                .request,
        )?)
        .send()
        .await?;
    let reserved_status = reserved.status();
    let reserved_body = reserved.text().await.unwrap_or_default();
    ensure!(
        !reserved_status.is_success() && reserved_body.contains("reserved by a SecurityRotation"),
        "a reserved pointer switched outside its rotation: {reserved_status} {reserved_body}"
    );
    ensure!(listing(&client_a).await?.active_series == after_refusal.active_series);

    // 3. The genuine rotation revokes B; the worker uploads the replacement, switches the pointer
    //    and erases the old series in the same create.
    let (request, binding) = signer
        .rotation(
            "f003",
            DEVICE_B,
            seed_a,
            seed_a,
            &old,
            &after_refusal.active_series.authority_commit_id,
        )
        .await?;
    let erased = create(&client_a, &request).await?;
    let outcome = erased
        .revoke_command_outcome
        .clone()
        .context("the worker did not decide the revoke proposal")?;
    ensure!(
        outcome.outcome == SecurityRotationRevokeCommandDecision::Accepted
            && erased.accepted_steps.len() == 4
            && matches!(
                &erased.terminal_outcome,
                Some(SecurityTransactionTerminalOutcome::Completed { .. })
            ),
        "the worker did not complete all four durable steps: {erased:?}"
    );
    let SecurityTransactionCreateRequestBody::SecurityRotation(rotation) = &request else {
        unreachable!("rotation request")
    };
    let after_erase = listing(&client_a).await?;
    ensure!(
        after_erase.active_series.authority_commit_id
            != after_refusal.active_series.authority_commit_id
            && pointer_is(&after_erase, binding.new_series_id.as_str(), 2),
        "the switch Commit is not the listed pointer basis: {:?}",
        after_erase.active_series
    );
    ensure!(
        !lists(&after_erase, OLD_BACKUP)
            && lists(&after_erase, binding.new_backups[0].backup_id.as_str()),
        "the worker erased the wrong envelopes"
    );
    // The replacement envelope of the switched series is released to A.
    let rotated = unlock(
        &client_a,
        binding.new_backups[0].backup_id.as_str(),
        "ak:request:01964137-0000-7000-8000-000000000004",
        &signer.method,
        seed_a,
    )
    .await?;
    ensure!(
        rotated.status() == StatusCode::OK,
        "A could not unlock the switched series: {} {}",
        rotated.status(),
        rotated.text().await.unwrap_or_default()
    );
    ensure!(
        refused(&client_b).await?,
        "the revoked device still authenticates"
    );

    // 4. The worker owns erase; no public self HTTP binding remains.
    let foreign = canonical_post(
        &client_a,
        "/_arkret/self/keys/backup-series/erase",
        &serde_json::json!({}),
    )?
    .send()
    .await?;
    let foreign_status = foreign.status();
    let foreign_body = foreign.text().await.unwrap_or_default();
    ensure!(
        foreign_status == StatusCode::NOT_FOUND && foreign_body.contains("unrecognized_endpoint"),
        "the retired erase route was still reachable: {foreign_status} {foreign_body}"
    );
    let unchanged = listing(&client_a).await?;
    ensure!(
        unchanged.active_series == after_erase.active_series
            && !lists(&unchanged, OLD_BACKUP)
            && lists(&unchanged, binding.new_backups[0].backup_id.as_str()),
        "a retired erase request changed the backup listing"
    );

    // Only an expired irreversible prefix can be renewed. A completed
    // transaction rejects a reused creation grant, even with a genuine signature.
    let continue_path = format!(
        "/_arkret/self/security-transactions/{}/continue",
        erased.transaction_id
    );
    let invalid = SecurityTransactionContinueRequestBody {
        aa_rotation_approval: rotation
            .aa_rotation_approval
            .clone()
            .context("missing AA approval")?,
    };
    let rejected = canonical_post(&client_a, &continue_path, &invalid)?
        .send()
        .await?;
    ensure!(
        rejected.status().is_client_error(),
        "a creation grant renewed a terminal resource"
    );
    let completed = erased.clone();
    completed.validate_structural()?;
    let fetched: SecurityRotationTransaction = serde_json::from_value(
        expect_json(
            client_a.get(&format!(
                "/_arkret/self/security-transactions/{}",
                erased.transaction_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        fetched == completed,
        "the durable resource is not the completed rotation"
    );
    // An exact create replay reads the durable resource and writes nothing.
    ensure!(
        create(&client_a, &request).await? == fetched,
        "an exact create replay changed the resource"
    );
    let unchanged = listing(&client_a).await?;
    ensure!(
        unchanged.active_series == after_erase.active_series
            && !lists(&unchanged, OLD_BACKUP)
            && lists(&unchanged, binding.new_backups[0].backup_id.as_str()),
        "a refused or replayed request changed the backup listing"
    );
    drop(server);
    drop(database);
    Ok(())
}

/// A revoke proposal whose decision never lands before expiry ends
/// `rejected` (decision 0102): the target device is refused while the
/// proposal is pending and authenticates again once the rotation expired with
/// its rejected result. The development failpoint defers every revoke
/// decision on this dedicated server, standing in for a worker that crashed
/// between the proposal and its terminal write.
pub async fn security_rotation_rejected_revoke_restores_the_target_device() -> Result<()> {
    let LiveRotation {
        server,
        _coauth,
        database,
        client_a,
        client_b,
        signer,
        old,
        selected,
        ..
    } = live_rotation(
        "security-rotation-rejected-revoke",
        &[(
            "COLAND_FAILPOINTS",
            "security_rotation_revoke_terminal=fail_after_durable_steps:0",
        )],
    )
    .await?;
    ensure!(
        !refused(&client_b).await?,
        "B does not authenticate before the rotation"
    );

    let (request, _) = signer
        .rotation_until(
            "f004",
            DEVICE_B,
            signer.seed,
            signer.seed,
            std::slice::from_ref(&old),
            &selected.active_series.authority_commit_id,
            jiff::SignedDuration::from_secs(3),
        )
        .await?;
    let pending = create(&client_a, &request).await?;
    ensure!(
        pending.revoke_proposal.is_some()
            && pending.revoke_command_outcome.is_none()
            && pending.accepted_steps.is_empty()
            && pending.terminal_outcome.is_none(),
        "the revoke proposal is not pending: {pending:?}"
    );
    ensure!(
        refused(&client_b).await?,
        "a device with a pending revoke proposal still authenticates"
    );

    // The worker sweeps every few seconds; after expiry it must write the
    // rejected result with the expired terminal, exactly once.
    let path = format!(
        "/_arkret/self/security-transactions/{}",
        pending.transaction_id
    );
    let mut expired = None;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let current: SecurityRotationTransaction =
            serde_json::from_value(expect_json(client_a.get(&path), StatusCode::OK).await?)?;
        if current.terminal_outcome.is_some() {
            expired = Some(current);
            break;
        }
    }
    let expired = expired.context("the expired rotation was never terminated by the worker")?;
    ensure!(
        matches!(
            expired.terminal_outcome,
            Some(SecurityTransactionTerminalOutcome::Expired { .. })
        ) && expired.accepted_steps.is_empty()
            && expired
                .revoke_command_outcome
                .as_ref()
                .is_some_and(|outcome| outcome.outcome
                    == SecurityRotationRevokeCommandDecision::Rejected
                    && Some(&outcome.proposal_event_id)
                        == pending
                            .revoke_proposal
                            .as_ref()
                            .map(|proposal| &proposal.proposal_event_id)),
        "the expired rotation did not record its rejected revoke: {expired:?}"
    );

    // The rejected proposal has no effect: B authenticates and lists again,
    // and A's pointer and envelopes are untouched. Only the PCR head moved,
    // to the Commit that covers the immutable proposal Event.
    ensure!(
        !refused(&client_b).await?,
        "the target of a rejected revoke is still refused"
    );
    let after = listing(&client_b).await?;
    ensure!(
        pointer_is(&after, SERIES_ONE, 1)
            && lists(&after, OLD_BACKUP)
            && Some(&after.active_series.authority_commit_id)
                == pending
                    .revoke_proposal
                    .as_ref()
                    .map(|proposal| &proposal.covering_commit_id),
        "a rejected rotation moved the pointer or envelopes: {:?}",
        after.active_series
    );
    drop(server);
    drop(database);
    Ok(())
}

/// A storage failure in the middle of `erase_old_material` leaves the
/// rotation resumable (security-transactions.md §3): the first worker attempt
/// erases one of the two planned old envelopes and records the other as
/// `failed_retryable`, the step stays unaccepted, and a later sweep resumes
/// the same durable request, erases the rest and accepts the step. The
/// development failpoint arms only the first erase attempt of a transaction.
pub async fn security_rotation_erase_resumes_after_a_partial_failure() -> Result<()> {
    let LiveRotation {
        server,
        _coauth,
        database,
        client_a,
        client_b,
        signer,
        seed_a,
        old,
        selected,
        ..
    } = live_rotation(
        "security-rotation-erase-resume",
        &[(
            "COLAND_FAILPOINTS",
            "backup_series_erase_durable_step=fail_after_durable_steps:1",
        )],
    )
    .await?;

    // A second envelope of SERIES_ONE, so the erase has two durable steps.
    let second = signer.successor(OLD_SUCCESSOR, &old, b"old-successor", seed_a)?;
    let stored = expect_json(
        client_a
            .put(&format!("/_arkret/self/keys/backups/{OLD_SUCCESSOR}"))
            .header("Idempotency-Key", "rotation-old-successor")
            .json(&second.upload_for_path(&second.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "successor PUT: {stored}");
    let olds = [old, second];
    let (request, binding) = signer
        .rotation_until(
            "f005",
            DEVICE_B,
            seed_a,
            seed_a,
            &olds,
            &selected.active_series.authority_commit_id,
            jiff::SignedDuration::from_hours(1),
        )
        .await?;
    let partial = create(&client_a, &request).await?;
    ensure!(
        partial.accepted_steps.len() == 3 && partial.terminal_outcome.is_none(),
        "a partial erase must leave the step unaccepted and the rotation live: {partial:?}"
    );
    let after_partial = listing(&client_a).await?;
    let still_listed = olds
        .iter()
        .filter(|old| lists(&after_partial, old.backup_id.as_str()))
        .count();
    ensure!(
        still_listed == 1
            && pointer_is(&after_partial, binding.new_series_id.as_str(), 2)
            && lists(&after_partial, binding.new_backups[0].backup_id.as_str()),
        "the first erase attempt did not stop after exactly one durable step: {:?}",
        after_partial.backups
    );

    // The worker resumes the same durable request on a later sweep.
    let path = format!(
        "/_arkret/self/security-transactions/{}",
        partial.transaction_id
    );
    let mut resumed = None;
    for _ in 0..40 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let current: SecurityRotationTransaction =
            serde_json::from_value(expect_json(client_a.get(&path), StatusCode::OK).await?)?;
        if current.accepted_steps.len() == 4 || current.terminal_outcome.is_some() {
            resumed = Some(current);
            break;
        }
    }
    let resumed = resumed.context("the worker never resumed the partial erase")?;
    ensure!(
        resumed.accepted_steps.len() == 4
            && resumed.accepted_steps[..3] == partial.accepted_steps[..]
            && matches!(
                &resumed.terminal_outcome,
                Some(SecurityTransactionTerminalOutcome::Completed { .. })
            ),
        "the resumed erase did not accept exactly the erase step: {resumed:?}"
    );
    let after_resume = listing(&client_a).await?;
    ensure!(
        olds.iter()
            .all(|old| !lists(&after_resume, old.backup_id.as_str()))
            && lists(&after_resume, binding.new_backups[0].backup_id.as_str())
            && after_resume.active_series.secret_storage
                == after_partial.active_series.secret_storage,
        "the resumed erase left planned envelopes or moved the pointer: {:?}",
        after_resume.backups
    );
    ensure!(
        refused(&client_b).await?,
        "the revoked device still authenticates"
    );
    drop(server);
    drop(database);
    Ok(())
}

/// What happens between the first, partial erase attempt and the worker's
/// resume (security-transactions.md §3; decision 0108 §0931).
enum BetweenAttempts {
    /// A accepts an unrelated PCR Commit: the frozen basis is still current.
    UnrelatedPcrCommit,
    /// A moves the `secret_storage` pointer: the resume must stop.
    SecretStoragePointerChanged,
}

/// Leave a SecurityRotation with exactly one of its two old envelopes erased
/// and the erase step unaccepted, apply `between`, then wait for the worker's
/// next sweep. The worker interval is long enough that the between-attempt
/// write lands before any resume.
async fn erase_resume_across(between: BetweenAttempts, name: &str) -> Result<()> {
    let (
        LiveRotation {
            server,
            _coauth,
            database,
            client_a,
            events_a,
            signer,
            seed_a,
            old,
            selected,
            ..
        },
        initial,
    ) = live_rotation_with_initial_policy(
        name,
        &[
            (
                "COLAND_FAILPOINTS",
                "backup_series_erase_durable_step=fail_after_durable_steps:1",
            ),
            ("COLAND_SECURITY_ROTATION_WORKER_INTERVAL_SECONDS", "30"),
        ],
        Some(InitialPolicy::Quorum),
    )
    .await?;
    let second = signer.successor(OLD_SUCCESSOR, &old, b"old-successor", seed_a)?;
    let stored = expect_json(
        client_a
            .put(&format!("/_arkret/self/keys/backups/{OLD_SUCCESSOR}"))
            .header("Idempotency-Key", "rotation-old-successor")
            .json(&second.upload_for_path(&second.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "successor PUT: {stored}");
    let olds = [old, second];
    let (request, binding) = signer
        .rotation_until(
            "f006",
            DEVICE_B,
            seed_a,
            seed_a,
            &olds,
            &selected.active_series.authority_commit_id,
            jiff::SignedDuration::from_hours(1),
        )
        .await?;
    let partial = create(&client_a, &request).await?;
    ensure!(
        partial.accepted_steps.len() == 3 && partial.terminal_outcome.is_none(),
        "a partial erase must leave the step unaccepted and the rotation live: {partial:?}"
    );
    let after_partial = listing(&client_a).await?;
    let survivor = olds
        .iter()
        .find(|old| lists(&after_partial, old.backup_id.as_str()))
        .context("the first erase attempt erased every planned envelope")?
        .backup_id
        .clone();
    ensure!(
        olds.iter()
            .filter(|old| lists(&after_partial, old.backup_id.as_str()))
            .count()
            == 1
            && pointer_is(&after_partial, binding.new_series_id.as_str(), 2),
        "the first erase attempt did not stop after exactly one durable step"
    );

    let path = format!(
        "/_arkret/self/security-transactions/{}",
        partial.transaction_id
    );
    match between {
        BetweenAttempts::UnrelatedPcrCommit => {
            // A recovery policy publication is an ordinary PCR Commit that
            // touches neither the pointer nor the device generation.
            let policy = signer.publish_initial(&initial.context("missing bootstrap policy")?);
            let published = publish_recovery_policy(&events_a, &policy).await?;
            ensure!(
                published.status() == StatusCode::OK,
                "the unrelated PCR Commit was not accepted: {} {}",
                published.status(),
                published.text().await.unwrap_or_default()
            );
            let moved = listing(&client_a).await?;
            ensure!(
                moved.active_series.authority_commit_id
                    != after_partial.active_series.authority_commit_id
                    && moved.active_series.secret_storage
                        == after_partial.active_series.secret_storage,
                "the PCR head did not move past the frozen cut with the pointer unchanged"
            );
        }
        BetweenAttempts::SecretStoragePointerChanged => {
            let pointer = signer.pointer(
                &BackupSeriesId::new(INACTIVE_SERIES)?,
                3,
                vec![binding.new_series_id.clone()],
                &after_partial.active_series.authority_commit_id,
            )?;
            let AuthoritySubmitResponseBody::Accepted { status, .. } = serde_json::from_value(
                expect_json(
                    events_a
                        .post("/_arkret/self/events")
                        .json(&crate::publication::initial_submission(pointer, "")?),
                    StatusCode::OK,
                )
                .await?,
            )?
            else {
                anyhow::bail!("the pointer change was not accepted");
            };
            ensure!(status == AuthorityCommitStatus::Committed);
            ensure!(
                pointer_is(&listing(&client_a).await?, INACTIVE_SERIES, 3),
                "the pointer did not move before the resume"
            );
        }
    }
    let unchanged: SecurityRotationTransaction =
        serde_json::from_value(expect_json(client_a.get(&path), StatusCode::OK).await?)?;
    ensure!(
        unchanged.accepted_steps.len() == 3 && unchanged.terminal_outcome.is_none(),
        "the worker resumed before the between-attempt write: {unchanged:?}"
    );

    let mut settled = None;
    for _ in 0..90 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let current: SecurityRotationTransaction =
            serde_json::from_value(expect_json(client_a.get(&path), StatusCode::OK).await?)?;
        let done = current.accepted_steps.len() == 4 || current.terminal_outcome.is_some();
        // A stale pointer must leave the irreversible prefix intact across a full worker interval.
        if matches!(between, BetweenAttempts::SecretStoragePointerChanged) {
            ensure!(
                current.accepted_steps == partial.accepted_steps
                    && current.revoke_command_outcome == partial.revoke_command_outcome
                    && current.terminal_outcome.is_none()
            );
        }
        settled = Some(current);
        if done {
            break;
        }
    }
    let settled = settled.context("missing post-sweep transaction")?;
    let after = listing(&client_a).await?;
    match between {
        BetweenAttempts::UnrelatedPcrCommit => {
            ensure!(
                settled.accepted_steps.len() == 4
                    && matches!(
                        &settled.terminal_outcome,
                        Some(SecurityTransactionTerminalOutcome::Completed { .. })
                    ),
                "an unrelated PCR Commit stopped the resume: {settled:?}"
            );
            ensure!(
                olds.iter()
                    .all(|old| !lists(&after, old.backup_id.as_str())),
                "the resumed erase left a planned envelope"
            );
        }
        BetweenAttempts::SecretStoragePointerChanged => {
            ensure!(
                settled.accepted_steps.len() == 3 && settled.terminal_outcome.is_none(),
                "a changed pointer did not stop the resume: {settled:?}"
            );
            ensure!(
                lists(&after, survivor.as_str()),
                "the stopped resume still erased the remaining envelope"
            );
        }
    }
    drop(server);
    drop(database);
    Ok(())
}

/// decision 0108 §0931: an unrelated PCR Commit between attempts does not
/// stale the frozen old-backup manifest; the worker resumes and erases the
/// rest with the first request bytes.
pub async fn security_rotation_erase_resumes_after_an_unrelated_pcr_commit() -> Result<()> {
    erase_resume_across(
        BetweenAttempts::UnrelatedPcrCommit,
        "security-rotation-erase-unrelated-commit",
    )
    .await
}

/// decision 0108 §0931: a `secret_storage` pointer change between attempts
/// stops the resume before any further erasure.
pub async fn security_rotation_erase_resume_stops_after_a_pointer_change() -> Result<()> {
    erase_resume_across(
        BetweenAttempts::SecretStoragePointerChanged,
        "security-rotation-erase-pointer-change",
    )
    .await
}

/// Ordinary current-device unlock of `backup_id` (key-management.md
/// §7.7.1, §7.8.2): take the Station's single-use challenge for this
/// device, sign the closed unlock proof with `seed` under `method`, and
/// submit it. Returns the raw unlock response.
async fn unlock(
    client: &TestActorClient,
    backup_id: &str,
    request_id: &str,
    method: &DidUrl,
    seed: [u8; 32],
) -> Result<reqwest::Response> {
    use arkret_models_crypto::{
        AccountKeyBackupUnlockProof, KeyBackupUnlockAuthority, KeyBackupUnlockSignatureProof,
        KeysBackupsIssueUnlockChallengeRequestBody, KeysBackupsUnlockChallenge,
        KeysBackupsUnlockRequestBody,
    };

    let challenge: KeysBackupsUnlockChallenge = serde_json::from_value(
        expect_json(
            client
                .post(&format!(
                    "/_arkret/self/keys/backups/{backup_id}/unlock-challenges"
                ))
                .json(&KeysBackupsIssueUnlockChallengeRequestBody {
                    content_history: None,

                    request_id: arkret_wire::RequestId::new(request_id)
                        .map_err(anyhow::Error::msg)?,
                }),
            StatusCode::OK,
        )
        .await?,
    )?;
    challenge.validate_at(arkret_canonical::Timestamp::now())?;
    let mut proof = AccountKeyBackupUnlockProof {
        content_history: None,

        schema: AccountKeyBackupUnlockProof::SCHEMA.to_owned(),
        authority: KeyBackupUnlockAuthority::CurrentDevice {
            challenge_token: challenge.challenge_token.clone(),
        },
        account_id: challenge.account_id.clone(),
        requesting_device_id: challenge.requesting_device_id.clone(),
        backup_id: challenge.backup_id.clone(),
        backup_kind: BackupKind::SecretStorage,
        series_id: challenge.series_id.clone(),
        ciphertext_digest: challenge.ciphertext_digest.clone(),
        challenge: challenge.challenge.clone(),
        service_id: challenge.service_id.clone(),
        audience: challenge.audience.clone(),
        issued_at: challenge.issued_at,
        expires_at: challenge.expires_at,
        signature_proof: KeyBackupUnlockSignatureProof {
            verification_method: method.clone(),
            signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
            signature: Base64UrlString::new("A".repeat(86)).map_err(anyhow::Error::msg)?,
        },
    };
    let signature = SigningKey::from_bytes(&seed).sign(&proof.signing_payload_bytes()?);
    proof.signature_proof.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
            .map_err(anyhow::Error::msg)?;
    proof.validate_for_challenge(&challenge)?;
    Ok(canonical_post(
        client,
        &format!("/_arkret/self/keys/backups/{backup_id}/unlock"),
        &KeysBackupsUnlockRequestBody::account(proof),
    )?
    .send()
    .await?)
}

/// Submit the recovery-session branch of the production unlock operation.
/// Unlike [`unlock`], this uses the exact frozen recovery-session challenge
/// and signer selected by the published recovery policy.
async fn recovery_session_unlock(
    client: &TestActorClient,
    backup: &KeyBackup,
    session: &arkret_models_crypto::RecoverySession,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<reqwest::Response> {
    use arkret_models_crypto::{
        AccountKeyBackupUnlockProof, KeyBackupUnlockAuthority, KeyBackupUnlockSignatureProof,
        KeysBackupsUnlockRequestBody,
    };

    let mut proof = AccountKeyBackupUnlockProof {
        content_history: None,

        schema: AccountKeyBackupUnlockProof::SCHEMA.to_owned(),
        authority: KeyBackupUnlockAuthority::RecoverySession {
            recovery_session_id: session.recovery_session_id.clone(),
        },
        account_id: session.account_id.clone(),
        requesting_device_id: session.requesting_device_id.clone(),
        backup_id: backup.backup_id.clone(),
        backup_kind: backup.backup_kind,
        series_id: backup.series_id.clone(),
        ciphertext_digest: backup.ciphertext_digest.clone(),
        challenge: session.challenge.clone(),
        service_id: session.account_id.station_id.clone(),
        audience: NonEmptyString::new(
            reqwest::Url::parse(&client.url("/"))?
                .origin()
                .ascii_serialization(),
        )
        .map_err(anyhow::Error::msg)?,
        issued_at: session.created_at,
        expires_at: session.expires_at,
        signature_proof: KeyBackupUnlockSignatureProof {
            verification_method: recovery_method.clone(),
            signature_algorithm: KeyBackupSignatureAlgorithm::Ed25519,
            signature: Base64UrlString::new("A".repeat(86)).map_err(anyhow::Error::msg)?,
        },
    };
    let signature = SigningKey::from_bytes(&recovery_seed).sign(&proof.signing_payload_bytes()?);
    proof.signature_proof.signature =
        Base64UrlString::new(arkret_canonical::base64url_encode(signature.to_bytes()))
            .map_err(anyhow::Error::msg)?;
    canonical_post(
        client,
        &format!("/_arkret/self/keys/backups/{}/unlock", backup.backup_id),
        &KeysBackupsUnlockRequestBody::account(proof),
    )?
    .send()
    .await
    .map_err(Into::into)
}

/// A POST whose body is the exact RFC 8785 bytes the operation requires.
fn canonical_post(
    client: &TestActorClient,
    path: &str,
    body: &impl Serialize,
) -> Result<reqwest::RequestBuilder> {
    Ok(client
        .post(path)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?))
}

/// Exercise the production SDK gate and HTTP ingress over real durable rotation units.
/// The Account Authority introspection is a fixture; Station admission and PostgreSQL are real.
pub async fn security_rotation_refuses_ineligible_approval_sidecars_before_writes() -> Result<()> {
    let fixture = live_rotation("rotation-ineligible-approval", &[]).await?;
    let (request, _) = fixture
        .signer
        .rotation(
            "a105",
            DEVICE_B,
            fixture.seed_a,
            fixture.seed_a,
            &fixture.old,
            &fixture.commit.commit_id,
        )
        .await?;
    let producer = arkret::ProducerVerificationContext {
        actor: ActorId::account(fixture.signer.account.clone()),
        verification_method: fixture.signer.method.clone(),
        public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: SigningKey::from_bytes(&fixture.seed_a)
                .verifying_key()
                .to_bytes()
                .to_vec(),
        },
        digest_suite: arkret_canonical::DigestSuite::Sha256,
    };
    let verified = arkret::VerifiedSubmission::verify(request.clone(), |_| Ok(producer.clone()))?;
    ensure!(
        verified.wire() == &request,
        "SDK changed the original deferred request"
    );
    for active_series in [false, true] {
        let mut with_evidence = request.clone();
        let SecurityTransactionCreateRequestBody::SecurityRotation(rotation) = &mut with_evidence
        else {
            unreachable!()
        };
        let unit = if active_series {
            &mut rotation.prepared_plan.backup_rotations[0].active_series_unit
        } else {
            &mut rotation.prepared_plan.revoke_unit
        };
        let event = &unit.request.event;
        let approver = arkret::signatures::Ed25519DetachedJwsSigner::from_seed(
            fixture.seed_a,
            fixture.signer.method.as_str(),
        );
        let mut approval = arkret::ApprovalSignature {
            input: arkret::ApprovalSignatureInput {
                approval_context: arkret::ApprovalContext::RealmGovernance {},
                approval_target: arkret::ApprovalTarget::Event {
                    event_id: event.event_id.clone(),
                },
                request_canonical_digest: Hash::new(arkret_canonical::canonical_sha256(event)?)?,
                operation: "ak.self.events.command.submit.v1".to_owned(),
                action: arkret::CapabilityActionId::MessageCreate,
                realm_id: event.require_realm_id()?.clone(),
                initiating_actor_id: event.actor_id.clone(),
                approver_did: arkret_wire::Did::new(fixture.signer.actor.clone())?,
                approved_at: arkret_canonical::normalize_timestamp_canonical(
                    arkret_canonical::Timestamp::now(),
                ),
                nonce: format!("ineligible-native-approval-{active_series}-f371fe654ea14285"),
            },
            proof: arkret::ApprovalSignatureProof {
                verification_method: fixture.signer.method.clone(),
                signature: String::new(),
            },
        };
        approval.proof.signature = approver.sign_raw_base64url(
            &arkret::signatures::approval_signature::approval_signature_signing_bytes(&approval)?,
        );
        arkret::signatures::approval_signature::verify_event_approval_signature(
            &approval,
            event,
            "ak.self.events.command.submit.v1",
            arkret::CapabilityActionId::MessageCreate,
            approval.input.approved_at,
            &producer.public_key,
        )?;
        unit.request.approval_signatures = Some(vec![approval]);
        *unit =
            PreparedEventUnit::new(arkret_canonical::DigestSuite::Sha256, unit.request.clone())?;
        ensure!(
            arkret::VerifiedSubmission::verify(with_evidence.clone(), |_| Ok(producer.clone()))
                .is_err(),
            "SDK accepted approval evidence in an ineligible native unit"
        );
        let response = canonical_post(
            &fixture.client_a,
            "/_arkret/self/security-transactions",
            &with_evidence,
        )?
        .send()
        .await?;
        let status = response.status();
        let body: serde_json::Value = response.json().await?;
        ensure!(
            status.is_client_error(),
            "ineligible sidecar reached native execution: {status} {body}"
        );
        let database_url = fixture.database.connect_url.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
            let count: i64 = database
                .query_one("SELECT count(*) FROM security_transactions", &[])?
                .get(0);
            ensure!(
                count == 0,
                "ineligible approval wrote a durable transaction"
            );
            Ok(())
        })
        .await??;
        ensure!(listing(&fixture.client_a).await?.active_series == fixture.selected.active_series);
        ensure!(listing(&fixture.client_b).await?.active_series == fixture.selected.active_series);
    }
    let accepted = fixture
        .client_a
        .sdk()
        .create_security_transaction(&verified)
        .await?;
    let arkret_models_crypto::SecurityTransaction::SecurityRotation(accepted) = accepted else {
        anyhow::bail!("Rotation create returned a Recovery result");
    };
    ensure!(
        !accepted.accepted_steps.is_empty(),
        "valid verified producer did not execute a worker step"
    );
    Ok(())
}

pub(crate) async fn create(
    client: &TestActorClient,
    request: &SecurityTransactionCreateRequestBody,
) -> Result<SecurityRotationTransaction> {
    let response: arkret_models_crypto::SecurityRotationCreateResponseBody =
        serde_json::from_value(
            expect_json(
                client
                    .post("/_arkret/self/security-transactions")
                    .json(request),
                StatusCode::OK,
            )
            .await?,
        )?;
    Ok(response.into_transaction_for(request)?)
}

fn aborted_with(transaction: &SecurityRotationTransaction, reason: &str) -> bool {
    matches!(
        &transaction.terminal_outcome,
        Some(SecurityTransactionTerminalOutcome::Aborted { reason_code, .. })
            if reason_code.as_deref() == Some(reason)
    )
}

fn pointer_is(list: &KeysBackupsPage, series: &str, revision: u64) -> bool {
    matches!(
        &list.active_series.secret_storage,
        BackupActiveSeriesPointer::Active { active_series_id, series_pointer_revision, .. }
            if active_series_id.as_str() == series && *series_pointer_revision == revision
    )
}

fn lists(list: &KeysBackupsPage, backup_id: &str) -> bool {
    list.backups
        .iter()
        .any(|row| row.backup_id.as_str() == backup_id)
}

pub(crate) async fn refused(client: &TestActorClient) -> Result<bool> {
    Ok(client
        .get("/_arkret/self/keys/backups")
        .send()
        .await?
        .status()
        == StatusCode::UNAUTHORIZED)
}

async fn listing(client: &TestActorClient) -> Result<KeysBackupsPage> {
    let body = expect_json(client.get("/_arkret/self/keys/backups"), StatusCode::OK).await?;
    Ok(serde_json::from_value(body)?)
}

fn hash(label: &str) -> Result<Hash> {
    Ok(Hash::new(arkret_canonical::sha256_digest(
        label.as_bytes(),
    ))?)
}

/// An accepted-device authorization payload with a real possession proof.
fn device_authorization(
    account: &AccountId,
    issuer_seed: [u8; 32],
    device: &str,
    seed: [u8; 32],
    at: Timestamp,
) -> Result<DeviceAuthorizePayload> {
    let key = SigningKey::from_bytes(&seed);
    let public =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key.verifying_key().to_bytes());
    let mut hpke = vec![0xec, 0x01];
    hpke.extend([seed[0].wrapping_add(1); 32]);
    use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
    use arkret_signatures::endpoint_auth::sign_endpoint_input;
    let issuer = SigningKey::from_bytes(&issuer_seed);
    let proposal = EndpointCapabilityProposal {
        account_id: account.clone(),
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: DeviceId::new(DEVICE_A.to_owned())?,
        endpoint_subject: arkret_wire::EndpointSubject::HumanDevice {
            device_id: DeviceId::new(device.to_owned())?,
            signing_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                key.verifying_key().to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
            hpke_key: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                &hpke[2..],
            ))
            .map_err(anyhow::Error::msg)?,
            algorithms: vec!["ak.hpke_x25519_aead_chacha20poly1305.v1".into()],
        },
        candidate_issued_at: at,
        not_before: at,
        expires_at: at + jiff::SignedDuration::from_hours((30) * 24),
    };
    let proof = proposal
        .clone()
        .with_candidate_pop(sign_endpoint_input(&proposal.signing_input()?, &seed)?)?;
    let sig = sign_endpoint_input(&proof.issuer_signing_input(&proposal, at)?, &issuer_seed)?;
    let cert = proof.finish(
        &proposal,
        at,
        &arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            issuer.verifying_key().to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
        sig,
    )?;
    let mut payload = DeviceAuthorizePayload {
        account_generation_certificate: None,
        endpoint_capability_certificate: Some(cert),
        expected_control_commit_id: None,
        expected_device_commit_id: None,
        device_id: DeviceId::new(device.to_owned())?,
        device_public_key_did: arkret_wire::DidKey::new(format!("did:key:{public}"))
            .map_err(anyhow::Error::msg)?,
        hpke_key: NonEmptyString::new(arkret_canonical::encode_multibase_base58btc(hpke))
            .map_err(anyhow::Error::msg)?,
        algorithms: vec![
            NonEmptyString::new("ak.hpke_x25519_aead_chacha20poly1305.v1")
                .map_err(anyhow::Error::msg)?,
        ],
        device_key_algorithm: NonEmptyString::new("Ed25519").map_err(anyhow::Error::msg)?,
        authorized_by: DeviceOrPrincipalRef::DeviceId(DeviceId::new(DEVICE_A.to_owned())?),
        scopes: None,
        not_before: at,
        expires_at: Some(proposal.expires_at),
        authorization_binding_kind: DeviceAuthorizationBindingKind::AcceptedDevice,
        authorized_device_generation: 1,
        device_signature: SignatureMaterial::NonEmptyString(
            NonEmptyString::new("unsigned").map_err(anyhow::Error::msg)?,
        ),
        recovery_session_id: None,
        pairing_proof_context: Some(arkret_models_kernel::device_pairing::PairingProofContext {
            gate_audience_uri: "https://account.example".into(),
            client_nonce: arkret_models_kernel::device_pairing::DevicePairingNonce::new(
                arkret_canonical::base64url_encode(&seed[..16]),
            )?,
            issued_at: at,
        }),
        pairing_challenge_transcript_digest: Some(hash("pairing")?),
        applet_id: None,
    };
    let bytes = payload.device_possession_signature_input(account)?;
    payload.device_signature = SignatureMaterial::NonEmptyString(
        NonEmptyString::new(arkret_canonical::base64url_encode(
            key.sign(&bytes).to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
    );
    Ok(payload)
}

/// Admit `device` as an `accepted_device` of A's current generation through
/// the owning Station's registered accepted-device unit, over the Account
/// Authority private admission channel the pairing ledger relays through
/// (device-lifecycle.md §2.1.1 clause 6, §5.4). A signs the complete Event;
/// the target device signs its possession object. Returns the accepted
/// authorization Event id.
async fn admit_accepted_device(
    server: &ArkretServer,
    actor: &str,
    principal: &ProvisionedTestPrincipal,
    account: &AccountId,
    device: &str,
    seed: [u8; 32],
) -> Result<EventId> {
    let station = DidCoreId::new(server.service_id().as_str().to_owned())?;
    let payload = device_authorization(
        account,
        event_signing_identity_for_device(actor, DEVICE_A).0,
        device,
        seed,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )?;
    let event = event_envelope_for_device(
        actor,
        DEVICE_A,
        &station,
        principal.pcr_realm_id.as_str(),
        arkret_wire::EventKind::DeviceAuthorize.as_str(),
        serde_json::to_value(&payload)?,
    );
    let AuthoritySubmitResponseBody::Accepted { status, commit } = serde_json::from_value(
        expect_json(
            server
                .http()
                .post(server.url("/_coland/account-authority/events/admit"))
                .bearer_auth(HARNESS_INTERNAL_AUTHORITY_SECRET)
                .header("idempotency-key", event.event_id.as_str())
                .json(&arkret_wire::EventAdmissionSubmission::new(event.clone())),
            StatusCode::OK,
        )
        .await?,
    )?
    else {
        anyhow::bail!("the accepted-device authorization of {device} was not accepted");
    };
    ensure!(
        status == AuthorityCommitStatus::Committed
            && commit.event_ref == event.event_id
            && commit.realm_id() == Some(&principal.pcr_realm_id),
        "the accepted-device authorization of {device} was not committed on A's PCR: {commit:?}"
    );
    Ok(event.event_id)
}

/// Publish a recovery policy through the formal publication operation.
pub(crate) async fn publish_recovery_policy(
    client: &TestActorClient,
    event: &Event,
) -> Result<reqwest::Response> {
    let submission = cotest_test_support::native_content::approved_recovery_policy_submission(
        &client.sdk(),
        event.clone(),
    )
    .await?;
    submit_approved_recovery_policy(client, &submission).await
}

pub(crate) async fn submit_approved_recovery_policy(
    client: &TestActorClient,
    submission: &arkret_wire::EventAdmissionSubmission,
) -> Result<reqwest::Response> {
    Ok(canonical_post(client, "/_arkret/self/events", submission)?
        .send()
        .await?)
}

/// One `device_quorum` delete of `backup_id` signed by `signers`, over a fresh
/// single-use challenge issued to `client`.
async fn quorum_delete(
    client: &TestActorClient,
    actor: &str,
    backup_id: &str,
    request_id: &str,
    signers: &[(&str, [u8; 32])],
) -> Result<reqwest::Response> {
    use arkret_models_crypto::{
        HighRiskAuthorityProof, HighRiskDeviceQuorumSignature, KeysBackupsDeleteChallenge,
        KeysBackupsDeleteRequestBody, KeysBackupsIssueDeleteChallengeRequestBody,
    };
    use arkret_wire::{AuditReasonText, PayloadProof, PayloadProofPurpose};

    let request_id = arkret_wire::RequestId::new(request_id).map_err(anyhow::Error::msg)?;
    let reason = AuditReasonText::new("user_requested").map_err(anyhow::Error::msg)?;
    let challenge: KeysBackupsDeleteChallenge = serde_json::from_value(
        expect_json(
            client
                .post(&format!(
                    "/_arkret/self/keys/backups/{backup_id}/delete-challenges"
                ))
                .json(&KeysBackupsIssueDeleteChallengeRequestBody {
                    request_id: request_id.clone(),
                }),
            StatusCode::OK,
        )
        .await?,
    )?;
    let transcript = challenge.delete_intent_transcript_for_device_quorum(Some(reason.as_str()), 2);
    let signatures = signers
        .iter()
        .map(|(device, seed)| -> Result<HighRiskDeviceQuorumSignature> {
            let verification_method =
                DidUrl::new(format!("{actor}#{device}")).map_err(anyhow::Error::msg)?;
            let (digest, binding_bytes) = challenge.delete_proof_binding_bytes(
                &transcript,
                &verification_method,
                challenge.issued_at,
            )?;
            let sig = arkret_canonical::base64url_encode(
                SigningKey::from_bytes(seed).sign(&binding_bytes).to_bytes(),
            );
            Ok(HighRiskDeviceQuorumSignature {
                device_id: DeviceId::new((*device).to_owned())?,
                proof: PayloadProof {
                    verification_method,
                    payload_digest: Some(digest),
                    created_at: challenge.issued_at,
                    domain: None,
                    audience: None,
                    proof_purpose: Some(PayloadProofPurpose::IssuerAttestation),
                    signature: Some(sig),
                    jws: None,
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let body = KeysBackupsDeleteRequestBody {
        request_id,
        challenge_token: challenge.challenge_token,
        proof: HighRiskAuthorityProof::DeviceQuorum(
            arkret_models_crypto::HighRiskDeviceQuorumProofBody {
                kind: arkret_models_crypto::DeviceQuorumProofKind::DeviceQuorum,
                min_device_count: 2,
                signatures,
            },
        ),
        reason: Some(reason),
    };
    Ok(client
        .post(&format!("/_arkret/self/keys/backups/{backup_id}/erase"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(&body)?)
        .send()
        .await?)
}

/// §7.8.1 `device_quorum` delete end to end: the founding device publishes a
/// recovery policy whose quorum is two of A, B and C; a delete signed by one
/// member is refused and leaves the envelope, and a delete signed by B and C
/// removes it.
pub async fn key_backup_device_quorum_delete_removes_an_envelope() -> Result<()> {
    let (
        LiveRotation {
            server: _server,
            _coauth,
            database: _database,
            client_a,
            client_b,
            events_a,
            signer,
            seed_a,
            old,
            ..
        },
        initial,
    ) = live_rotation_with_initial_policy(
        "key-backup-device-quorum-delete",
        &[],
        Some(InitialPolicy::Quorum),
    )
    .await?;
    let initial = initial.context("missing initial policy")?;

    // B may not sign the genesis policy; only the founding device may.
    let genesis = "ak:policy:01904100-0000-7000-8000-0000000000f1";
    let members = [DEVICE_A, DEVICE_B, DEVICE_C];
    let method_b =
        DidUrl::new(format!("{}#{DEVICE_B}", signer.actor)).map_err(anyhow::Error::msg)?;
    let by_b = signer.recovery_policy(genesis, 1, None, 2, &members, &method_b, DEVICE_B_SEED)?;
    let refused_b = publish_recovery_policy(&events_a, &by_b).await?;
    ensure!(
        refused_b.status().is_client_error(),
        "a genesis policy signed by B was accepted: {}",
        refused_b.status()
    );

    // A publishes v1; an exact retry returns the same acceptance.
    let v1 = signer.publish_initial(&initial);
    let submission = cotest_test_support::native_content::approved_recovery_policy_submission(
        &events_a.sdk(),
        v1.clone(),
    )
    .await?;
    let first = submit_approved_recovery_policy(&events_a, &submission).await?;
    ensure!(
        first.status() == StatusCode::OK,
        "recovery policy publication failed: {} {}",
        first.status(),
        first.text().await.unwrap_or_default()
    );
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit: first, .. } =
        first.json().await?
    else {
        anyhow::bail!("policy Event did not return a signed Commit")
    };
    ensure!(first.event_ref == v1.event_id);
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit: replay, .. } =
        submit_approved_recovery_policy(&events_a, &submission)
            .await?
            .json()
            .await?
    else {
        anyhow::bail!("policy Event replay did not return its Commit")
    };
    ensure!(
        replay == first,
        "an exact retry accepted the policy at another Commit"
    );
    let active: arkret_models_crypto::RecoveryPolicyStatusView = serde_json::from_value(
        expect_json(
            client_b.get("/_arkret/self/recovery-policy"),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        active
            .active_policy
            .as_ref()
            .is_some_and(|policy| policy.policy_id.as_str() == genesis),
        "the accepted policy is not the active one"
    );

    // Active-series tail envelope deleted by quorum.
    let target = signer.successor(INACTIVE_BACKUP, &old, b"quorum-delete", seed_a)?;
    let stored = expect_json(
        client_a
            .put(&format!("/_arkret/self/keys/backups/{INACTIVE_BACKUP}"))
            .header("Idempotency-Key", "quorum-delete-target")
            .json(&target.upload_for_path(&target.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "target PUT: {stored}");

    let alone = quorum_delete(
        &client_a,
        &signer.actor,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000005",
        &[(DEVICE_B, DEVICE_B_SEED)],
    )
    .await?;
    ensure!(
        matches!(alone.status(), StatusCode::FORBIDDEN | StatusCode::CONFLICT),
        "a single quorum signature deleted the envelope: {} {}",
        alone.status(),
        alone.text().await.unwrap_or_default()
    );
    ensure!(lists(&listing(&client_a).await?, INACTIVE_BACKUP));

    let deleted = quorum_delete(
        &client_a,
        &signer.actor,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000006",
        &[(DEVICE_B, DEVICE_B_SEED), (DEVICE_C, DEVICE_C_SEED)],
    )
    .await?;
    ensure!(
        deleted.status() == StatusCode::NO_CONTENT,
        "the B+C quorum could not delete: {} {}",
        deleted.status(),
        deleted.text().await.unwrap_or_default()
    );
    ensure!(
        deleted.bytes().await?.is_empty(),
        "backup delete returned an unregistered response body"
    );
    ensure!(
        !lists(&listing(&client_a).await?, INACTIVE_BACKUP),
        "the deleted envelope is still listed"
    );
    Ok(())
}

fn recovery_grant_coordinates(
    client: &TestActorClient,
    principal: &ProvisionedTestPrincipal,
    station: &DidCoreId,
) -> Result<(arkret_wire::SessionGrantRef, Base64UrlString)> {
    let coordinates =
        crate::scenarios::bridge_contracts::session_grant::mock_session_grant_coordinates(
            client.session().credential(),
        )?;
    ensure!(
        coordinates.account_id == AccountId::new(principal.core_id.clone(), station.clone())
            && coordinates.device_id.as_ref() == Some(&principal.device_id),
        "fixture issuer coordinates differ from exact recovery credential"
    );
    let jwk = arkret_signatures::JsonWebKey::from_ed25519_verifying_key(
        &principal.device_signing_key.verifying_key(),
    );
    let cnf_jkt = Base64UrlString::new(arkret_signatures::dpop::dpop_jwk_thumbprint(&jwk)?)
        .map_err(anyhow::Error::msg)?;
    Ok((coordinates.grant_ref, cnf_jkt))
}

async fn create_verified_recovery_unlock_session(
    client: &TestActorClient,
    signer: &RotationAuthor,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
    requesting_device_seed: [u8; 32],
) -> Result<arkret_models_crypto::RecoverySession> {
    let coordinates = recovery_grant_coordinates(client, &signer.principal, &signer.station)?;
    create_verified_recovery_unlock_session_bound(
        client,
        signer,
        recovery_method,
        recovery_seed,
        requesting_device_seed,
        coordinates,
        "ak:trust_domain:cotest.example".parse()?,
    )
    .await
}

pub(crate) async fn create_verified_recovery_unlock_session_bound(
    client: &TestActorClient,
    signer: &RotationAuthor,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
    requesting_device_seed: [u8; 32],
    coordinates: (arkret_wire::SessionGrantRef, Base64UrlString),
    trust_domain: arkret_wire::TrustDomainId,
) -> Result<arkret_models_crypto::RecoverySession> {
    use arkret_models_crypto::{
        GenericRecoveryTranscript, RECOVERY_DEVICE_POSSESSION_DOMAIN,
        RECOVERY_PROOF_TRANSCRIPT_SCHEMA, RecoveryDevicePossessionTranscript, RecoverySession,
        RecoverySessionCreateRequestBody, RecoverySessionProof,
        RecoverySessionProofSubmitRequestBody, RecoverySignatureAlgorithm,
        RecoveryTranscriptProofBody, RecoveryUnlockProofBody, RecoveryUnlockProofBodyWithSignature,
        RecoveryUnlockProofKind,
    };
    use arkret_wire::{DidKey, RequestId};

    let (grant_ref, cnf_jkt) = coordinates;
    let request_id = RequestId::new(arkret_identifiers::new_prefixed_uuid7("ak:request:"))?;
    let requesting_device_key = SigningKey::from_bytes(&requesting_device_seed);
    let device_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        requesting_device_key.verifying_key().as_bytes(),
    );
    let requesting_device_public_key_did =
        DidKey::new(format!("did:key:{device_multibase}")).map_err(anyhow::Error::msg)?;
    let possession = RecoveryDevicePossessionTranscript {
        schema: RECOVERY_DEVICE_POSSESSION_DOMAIN.to_owned(),
        request_id: request_id.clone(),
        session_grant_ref: grant_ref,
        session_grant_cnf_jkt: cnf_jkt,
        account_id: signer.account.clone(),
        requesting_device_id: signer.principal.device_id.clone(),
        requesting_device_public_key_did: requesting_device_public_key_did.clone(),
        trust_domain,
        expected_recovery_policy_ref: None,
    };
    let possession_signature = requesting_device_key.sign(&possession.signing_bytes()?);
    let create = RecoverySessionCreateRequestBody {
        request_id,
        account_id: signer.account.clone(),
        requesting_device_id: signer.principal.device_id.clone(),
        requesting_device_public_key_did,
        requesting_device_signature: Base64UrlString::new(arkret_canonical::base64url_encode(
            possession_signature.to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?,
        trust_domain: possession.trust_domain,
        recovery_proof: None,
        expected_recovery_policy_ref: None,
    };
    let session: RecoverySession = serde_json::from_value(
        expect_json(
            canonical_post(client, "/_arkret/self/recovery-sessions", &create)?,
            StatusCode::CREATED,
        )
        .await?,
    )?;
    let proof_body = RecoveryUnlockProofBody {
        kind: RecoveryUnlockProofKind::RecoveryUnlock,
        challenge: session.challenge.clone(),
        verification_method: recovery_method.clone(),
        signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
    };
    let transcript = GenericRecoveryTranscript {
        schema: RECOVERY_PROOF_TRANSCRIPT_SCHEMA.to_owned(),
        kind: arkret_models_crypto::RecoveryProofKind::RecoveryUnlock,
        request_id: session.request_id.clone(),
        session_grant_ref: session.session_grant_ref.clone(),
        session_grant_cnf_jkt: session.session_grant_cnf_jkt.clone(),
        account_id: session.account_id.clone(),
        requesting_device_id: session.requesting_device_id.clone(),
        requesting_device_public_key_did: session.requesting_device_public_key_did.clone(),
        trust_domain: session.trust_domain.clone(),
        policy_id: session.policy_id.clone(),
        policy_revision: session.policy_revision,
        recovery_session_id: session.recovery_session_id.clone(),
        identity_model: session.identity_model,
        device_generation: session.current_device_generation,
        publication_authority_context_digest: session.publication_authority_context_digest.clone(),
        challenge: session.challenge.clone(),
        expires_at: session.expires_at,
        created_at: session.created_at,
        proof_body: RecoveryTranscriptProofBody::RecoveryUnlock(proof_body),
    };
    transcript.validate_shape()?;
    let signature = SigningKey::from_bytes(&recovery_seed)
        .sign(&arkret_canonical::canonical_json_bytes(&transcript)?);
    let submit = RecoverySessionProofSubmitRequestBody {
        proof: RecoverySessionProof::RecoveryUnlock(RecoveryUnlockProofBodyWithSignature {
            kind: RecoveryUnlockProofKind::RecoveryUnlock,
            challenge: session.challenge.clone(),
            verification_method: recovery_method.clone(),
            signature_algorithm: RecoverySignatureAlgorithm::Ed25519,
            signature: Base64UrlString::new(arkret_canonical::base64url_encode(
                signature.to_bytes(),
            ))
            .map_err(anyhow::Error::msg)?,
        }),
    };
    let outcome: arkret_models_crypto::RecoverySessionProofSubmitResponseBody =
        serde_json::from_value(
            expect_json(
                canonical_post(
                    client,
                    &format!(
                        "/_arkret/self/recovery-sessions/{}/proofs",
                        session.recovery_session_id
                    ),
                    &submit,
                )?,
                StatusCode::OK,
            )
            .await?,
        )?;
    ensure!(
        outcome.proof_summary.kind == arkret_models_crypto::RecoveryProofKind::RecoveryUnlock
            && outcome.proof_summary.proof_digest.as_str()
                == arkret_canonical::canonical_sha256(&transcript)?,
        "the recovery session did not record the recovery_unlock proof"
    );
    let verified: RecoverySession = serde_json::from_value(
        expect_json(
            client.get(&format!(
                "/_arkret/self/recovery-sessions/{}",
                session.recovery_session_id
            )),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        verified.state == arkret_models_crypto::RecoverySessionState::Verified
            && serde_json::to_value(&verified.proof_summary)?
                == serde_json::to_value(&outcome.proof_summary)?,
        "recovery proof response differs from its actual verified resource"
    );
    let mut original = serde_json::to_value(&session)?;
    let mut current = serde_json::to_value(&verified)?;
    for value in [&mut original, &mut current] {
        let object = value
            .as_object_mut()
            .context("recovery resource is not an object")?;
        object.remove("state");
        object.remove("proof_summary");
        object.remove("updated_at");
    }
    ensure!(
        verified.updated_at >= session.updated_at,
        "recovery verification moved its update clock backwards"
    );
    ensure!(
        original == current,
        "proof verification changed the session's frozen authority or request coordinates"
    );
    Ok(verified)
}

async fn recovery_unlock_delete(
    client: &TestActorClient,
    backup_id: &str,
    request_id: &str,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<(reqwest::Response, String)> {
    let body = prepare_recovery_unlock_delete(
        client,
        backup_id,
        request_id,
        recovery_method,
        recovery_seed,
    )
    .await?;
    send_prepared_recovery_unlock_delete(client, backup_id, &body).await
}

async fn prepare_recovery_unlock_delete(
    client: &TestActorClient,
    backup_id: &str,
    request_id: &str,
    recovery_method: &DidUrl,
    recovery_seed: [u8; 32],
) -> Result<arkret_models_crypto::KeysBackupsDeleteRequestBody> {
    use arkret_models_crypto::{
        HighRiskAuthorityProof, KeysBackupsDeleteChallenge, KeysBackupsDeleteRequestBody,
        KeysBackupsIssueDeleteChallengeRequestBody,
    };
    use arkret_wire::{AuditReasonText, PayloadProof, PayloadProofPurpose};

    let request_id = arkret_wire::RequestId::new(request_id).map_err(anyhow::Error::msg)?;
    let reason = AuditReasonText::new("user_requested").map_err(anyhow::Error::msg)?;
    let challenge: KeysBackupsDeleteChallenge = serde_json::from_value(
        expect_json(
            client
                .post(&format!(
                    "/_arkret/self/keys/backups/{backup_id}/delete-challenges"
                ))
                .json(&KeysBackupsIssueDeleteChallengeRequestBody {
                    request_id: request_id.clone(),
                }),
            StatusCode::OK,
        )
        .await?,
    )?;
    let replay = expect_json(
        client
            .post(&format!(
                "/_arkret/self/keys/backups/{backup_id}/delete-challenges"
            ))
            .json(&KeysBackupsIssueDeleteChallengeRequestBody {
                request_id: request_id.clone(),
            }),
        StatusCode::OK,
    )
    .await?;
    ensure!(
        replay == serde_json::to_value(&challenge)?,
        "a valid challenge was replaced on retry"
    );
    let transcript = challenge.delete_intent_transcript_for_recovery_unlock(Some(reason.as_str()));
    let (digest, binding_bytes) =
        challenge.delete_proof_binding_bytes(&transcript, recovery_method, challenge.issued_at)?;
    let sig = arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&recovery_seed)
            .sign(&binding_bytes)
            .to_bytes(),
    );
    let proof = PayloadProof {
        verification_method: recovery_method.clone(),
        payload_digest: Some(digest),
        created_at: challenge.issued_at,
        domain: None,
        audience: None,
        proof_purpose: Some(PayloadProofPurpose::IssuerAttestation),
        signature: Some(sig),
        jws: None,
    };
    Ok(KeysBackupsDeleteRequestBody {
        request_id,
        challenge_token: challenge.challenge_token,
        proof: HighRiskAuthorityProof::RecoveryUnlock(
            arkret_models_crypto::HighRiskRecoveryUnlockProofBody {
                kind: arkret_models_crypto::RecoveryUnlockProofKind::RecoveryUnlock,
                proof,
            },
        ),
        reason: Some(reason),
    })
}

async fn send_prepared_recovery_unlock_delete(
    client: &TestActorClient,
    backup_id: &str,
    body: &arkret_models_crypto::KeysBackupsDeleteRequestBody,
) -> Result<(reqwest::Response, String)> {
    use arkret_models_crypto::KeysBackupsIssueDeleteChallengeRequestBody;

    let challenge_token = body.challenge_token.to_string();
    let response = client
        .post(&format!("/_arkret/self/keys/backups/{backup_id}/erase"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(&body)?)
        .send()
        .await?;
    if response.status() == StatusCode::NO_CONTENT {
        let issue_retry = client
            .post(&format!(
                "/_arkret/self/keys/backups/{backup_id}/delete-challenges"
            ))
            .json(&KeysBackupsIssueDeleteChallengeRequestBody {
                request_id: body.request_id.clone(),
            })
            .send()
            .await?;
        ensure!(
            issue_retry.status() == StatusCode::CONFLICT,
            "consumed challenge identity reopened"
        );
        let delete_retry = client
            .post(&format!("/_arkret/self/keys/backups/{backup_id}/erase"))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(arkret_canonical::canonical_json_bytes(&body)?)
            .send()
            .await?;
        ensure!(
            delete_retry.status() == StatusCode::NO_CONTENT,
            "original delete result unavailable"
        );
    }
    Ok((response, challenge_token))
}

async fn assert_recovery_delete_rows(
    database_url: &str,
    backup_id: &str,
    challenge_token: &str,
    backup_exists: bool,
    challenge_consumed: bool,
) -> Result<()> {
    let database_url = database_url.to_owned();
    let backup_id = backup_id.to_owned();
    let challenge_token = challenge_token.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
        let actual_backup: bool = database
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM key_backups WHERE payload->>'backup_id'=$1)",
                &[&backup_id],
            )?
            .get(0);
        let actual_consumed: bool = database
            .query_one(
                "SELECT consumed_at IS NOT NULL FROM key_backup_delete_challenges WHERE challenge_token=$1",
                &[&challenge_token],
            )?
            .get(0);
        ensure!(
            actual_backup == backup_exists && actual_consumed == challenge_consumed,
            "delete state drifted: backup_exists={actual_backup}, challenge_consumed={actual_consumed}"
        );
        Ok(())
    })
    .await??;
    Ok(())
}

#[allow(dead_code)]
async fn set_recovery_session_expiry(
    database_url: &str,
    session_id: &arkret_wire::RecoverySessionId,
    expires_at: Timestamp,
) -> Result<()> {
    let database_url = database_url.to_owned();
    let session_uuid = session_id
        .as_str()
        .strip_prefix("ak:recovery_session:")
        .context("recovery session id prefix")?
        .to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
        ensure!(
            database.execute(
                "UPDATE recovery_sessions SET expires_at=$2::text::timestamptz, updated_at=LEAST(updated_at,$2::text::timestamptz) WHERE id::text=$1",
                &[&session_uuid, &expires_at.format_rfc3339(true)],
            )? == 1,
            "recovery session expiry update missed its row"
        );
        Ok(())
    })
    .await??;
    Ok(())
}

async fn assert_recovery_unlock_was_not_consumed(
    database_url: &str,
    session_id: &arkret_wire::RecoverySessionId,
    backup_id: &str,
) -> Result<()> {
    let database_url = database_url.to_owned();
    let session_id = session_id.as_str().to_owned();
    let backup_id = backup_id.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
        let row = database.query_one(
            "SELECT e.consumed_at IS NULL, e.request_digest IS NULL, e.holder IS NULL, \
                    EXISTS(SELECT 1 FROM key_backups WHERE payload->>'backup_id'=$2) \
             FROM key_backup_unlock_entries e \
             WHERE e.authority_id=$1 AND e.backup_id=$2",
            &[&session_id, &backup_id],
        )?;
        ensure!(
            row.get::<_, bool>(0)
                && row.get::<_, bool>(1)
                && row.get::<_, bool>(2)
                && row.get::<_, bool>(3),
            "rejected test-material unlock consumed authority or released the envelope"
        );
        Ok(())
    })
    .await??;
    Ok(())
}

/// The public conformance Ed25519 key has a valid signature and may be used by
/// the isolated fixture runner, but the production key-backup unlock route
/// must reject it after exact session/envelope binding and before consumption.
pub async fn key_backup_unlock_rejects_published_test_signing_material_live() -> Result<()> {
    let formal_test_seed = std::array::from_fn(|index| index as u8);
    let (
        LiveRotation {
            server,
            _coauth: coauth,
            database,
            events_a,
            signer,
            old,
            ..
        },
        initial,
    ) = live_rotation_with_initial_policy(
        "key-backup-test-signing-material",
        &[],
        Some(InitialPolicy::Unlock {
            id: "ak:policy:01904100-0000-7000-8000-0000000000f7",
            fragment: "runtime-recovery-key",
            seed: formal_test_seed,
        }),
    )
    .await?;
    let initial = initial.context("missing initial policy")?;
    let recovery_method = DidUrl::new(format!("{}#runtime-recovery-key", signer.actor))
        .map_err(anyhow::Error::msg)?;
    let policy = signer.publish_initial(&initial);
    let published = publish_recovery_policy(&events_a, &policy).await?;
    ensure!(
        published.status() == StatusCode::OK,
        "recovery policy setup failed: {} {}",
        published.status(),
        published.text().await.unwrap_or_default()
    );

    let recovery_grant = mock_recovery_session_grant(
        signer.principal.core_id.as_str(),
        signer.principal.device_id.as_str(),
        signer.station.as_str(),
    );
    coauth.bind_recovery_session_grant(
        &recovery_grant,
        signer.principal.core_id.as_str(),
        signer.principal.device_id.as_str(),
        &signer.principal.device_signing_key.verifying_key(),
    )?;
    let recovery_client =
        server.client_with_founding_device_grant(&signer.principal, recovery_grant)?;
    let session = create_verified_recovery_unlock_session(
        &recovery_client,
        &signer,
        &recovery_method,
        formal_test_seed,
        formal_test_seed,
    )
    .await?;

    let formal_multibase = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&formal_test_seed)
            .verifying_key()
            .as_bytes(),
    );
    let frozen_replacement_method =
        DidUrl::new(format!("did:key:{formal_multibase}#{formal_multibase}"))
            .map_err(anyhow::Error::msg)?;

    let response = recovery_session_unlock(
        &recovery_client,
        &old,
        &session,
        &frozen_replacement_method,
        formal_test_seed,
    )
    .await?;
    ensure!(
        response.status() == StatusCode::FORBIDDEN,
        "published test material reached ciphertext release: {}",
        response.status()
    );
    let refusal: serde_json::Value = response.json().await?;
    ensure!(
        refusal["type"] == "https://arkret.org/problems/capability_denied"
            && refusal["reason_code"] == "test_signing_material_denied",
        "wrong production refusal for published test material: {refusal}"
    );
    assert_recovery_unlock_was_not_consumed(
        &database.connect_url,
        &session.recovery_session_id,
        old.backup_id.as_str(),
    )
    .await
}

/// Only the registered recovery key and a fresh challenge authorize deletion.
/// Refusals leave the envelope and each unused challenge untouched.
pub async fn key_backup_recovery_unlock_delete_binds_online_proof_without_session_dependency()
-> Result<()> {
    const RECOVERY_SEED: [u8; 32] = [0xd7; 32];
    let (
        LiveRotation {
            server,
            _coauth: coauth,
            database,
            client_a,
            events_a,
            signer,
            seed_a,
            old,
            ..
        },
        initial,
    ) = live_rotation_with_initial_policy(
        "key-backup-recovery-unlock-delete",
        &[],
        Some(InitialPolicy::Unlock {
            id: "ak:policy:01904100-0000-7000-8000-0000000000d7",
            fragment: "offline-recovery-key",
            seed: RECOVERY_SEED,
        }),
    )
    .await?;
    let initial = initial.context("missing initial policy")?;
    let recovery_method = DidUrl::new(format!("{}#offline-recovery-key", signer.actor))
        .map_err(anyhow::Error::msg)?;
    let policy = signer.publish_initial(&initial);
    let published = publish_recovery_policy(&events_a, &policy).await?;
    ensure!(
        published.status() == StatusCode::OK,
        "recovery_unlock policy publication failed: {} {}",
        published.status(),
        published.text().await.unwrap_or_default()
    );

    let recovery_grant = mock_recovery_session_grant(
        signer.principal.core_id.as_str(),
        signer.principal.device_id.as_str(),
        signer.station.as_str(),
    );
    coauth.bind_recovery_session_grant(
        &recovery_grant,
        signer.principal.core_id.as_str(),
        signer.principal.device_id.as_str(),
        &signer.principal.device_signing_key.verifying_key(),
    )?;
    let recovery_client =
        server.client_with_founding_device_grant(&signer.principal, recovery_grant)?;
    let session = create_verified_recovery_unlock_session(
        &recovery_client,
        &signer,
        &recovery_method,
        RECOVERY_SEED,
        signer.seed,
    )
    .await?;

    let target = signer.successor(INACTIVE_BACKUP, &old, b"recovery-unlock-delete", seed_a)?;
    let stored = expect_json(
        client_a
            .put(&format!("/_arkret/self/keys/backups/{INACTIVE_BACKUP}"))
            .header("Idempotency-Key", "recovery-unlock-delete-target")
            .json(&target.upload_for_path(&target.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    ensure!(stored["status"] == "accepted", "target PUT: {stored}");

    let unregistered = DidUrl::new(format!("{}#unregistered-recovery-key", signer.actor))
        .map_err(anyhow::Error::msg)?;
    let (wrong, wrong_challenge) = recovery_unlock_delete(
        &client_a,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000010",
        &unregistered,
        RECOVERY_SEED,
    )
    .await?;
    let status = wrong.status();
    let refusal: serde_json::Value = wrong.json().await?;
    ensure!(
        status == StatusCode::CONFLICT
            && refusal["type"] == "https://arkret.org/problems/failed_precondition",
        "unexpected refusal for unregistered recovery_unlock delete key: {status} {refusal}"
    );
    assert_recovery_delete_rows(
        &database.connect_url,
        INACTIVE_BACKUP,
        &wrong_challenge,
        true,
        false,
    )
    .await?;

    let (wrong, wrong_challenge) = recovery_unlock_delete(
        &client_a,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000007",
        &recovery_method,
        [0x42; 32],
    )
    .await?;
    ensure!(
        wrong.status().is_client_error(),
        "an unauthorized recovery_unlock key reached delete: {} {}",
        wrong.status(),
        wrong.text().await.unwrap_or_default()
    );
    assert_recovery_delete_rows(
        &database.connect_url,
        INACTIVE_BACKUP,
        &wrong_challenge,
        true,
        false,
    )
    .await?;

    let expired_body = prepare_recovery_unlock_delete(
        &client_a,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000008",
        &recovery_method,
        RECOVERY_SEED,
    )
    .await?;
    let expired_challenge_token = expired_body.challenge_token.to_string();
    let db_url = database.connect_url.clone();
    let expired_at = (arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1))
        .format_rfc3339(true);
    let cid = expired_challenge_token.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&db_url, postgres::NoTls)?;
        ensure!(
            db.execute(
                "UPDATE key_backup_delete_challenges SET expires_at=$2::text::timestamptz WHERE challenge_token=$1",
                &[&cid, &expired_at],
            )? == 1,
            "delete challenge expiry update missed its row"
        );
        Ok(())
    })
    .await??;
    let (expired, expired_challenge) =
        send_prepared_recovery_unlock_delete(&client_a, INACTIVE_BACKUP, &expired_body).await?;
    ensure!(
        expired.status().is_client_error(),
        "an expired delete challenge reached delete: {} {}",
        expired.status(),
        expired.text().await.unwrap_or_default()
    );
    assert_recovery_delete_rows(
        &database.connect_url,
        INACTIVE_BACKUP,
        &expired_challenge,
        true,
        false,
    )
    .await?;

    set_recovery_session_expiry(
        &database.connect_url,
        &session.recovery_session_id,
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1),
    )
    .await?;
    // An expired recovery session cannot fence an authenticated online device.
    let (deleted, deleted_challenge) = recovery_unlock_delete(
        &client_a,
        INACTIVE_BACKUP,
        "ak:request:01964137-0000-7000-8000-000000000009",
        &recovery_method,
        RECOVERY_SEED,
    )
    .await?;
    ensure!(
        deleted.status() == StatusCode::NO_CONTENT,
        "verified recovery_unlock delete failed: {} {}",
        deleted.status(),
        deleted.text().await.unwrap_or_default()
    );
    assert_recovery_delete_rows(
        &database.connect_url,
        INACTIVE_BACKUP,
        &deleted_challenge,
        false,
        true,
    )
    .await?;
    Ok(())
}

mod core_key_recovery;
pub use core_key_recovery::account_core_recovery_two_devices_concurrent;
