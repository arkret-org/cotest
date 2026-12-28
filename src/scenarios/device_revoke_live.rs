//! AA-approved device revocation and independently authorized backup erasure.
//! Device A founds the PCR through the ordinary signed genesis. Devices B and
//! C are approved by A: each A-signed `accepted_device` authorization, with
//! the target device's own possession signature, is admitted by the owning
//! Station's accepted-device unit over the Account Authority private
//! admission channel. The Account Authority's pairing ledger in front of that
//! channel is not part of this scenario. C stores its backup through the self
//! PUT. A selects the first series.

use anyhow::{Context, Result, ensure};
use arkret_canonical::Timestamp;
use arkret_models_crypto::{
    BackupActiveSeriesPointer, BackupKind, KeyBackup, KeyBackupAead, KeyBackupAeadName,
    KeyBackupDomainSeparation, KeyBackupEncryption, KeyBackupRecipientMethod,
    KeyBackupSignatureAlgorithm, KeyBackupSignatureProof, KeysBackupsPage,
    SecretStorageContentIndex, SecretStorageItemKind,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizationBindingKind, DeviceAuthorizePayload, DeviceOrPrincipalRef,
};
use arkret_models_kernel::events_payloads::key_backup::{
    ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
};
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, BackupId,
    BackupSeriesId, Base64UrlString, DeviceId, DidCoreId, DidUrl, Event, EventId, Hash,
    NonEmptyString, StreamCommit, StreamCommitId,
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

const SERVER_NAME: &str = "device-revoke-fixture";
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
pub(crate) struct DeviceAuthor {
    http: arkret_http_client::Client,
    fixture_approval_http: Option<arkret_http_client::Client>,
    actor: String,
    station: DidCoreId,
    account: AccountId,
    principal: ProvisionedTestPrincipal,
    seed: [u8; 32],
    method: DidUrl,
}

impl DeviceAuthor {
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
    pub(crate) fn with_approval_client(mut self, issuer: arkret_http_client::Client) -> Self {
        self.fixture_approval_http = Some(issuer);
        self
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
                secret_key: Some("mls_group_secrets_backup_key".to_owned()),
                capture_segment: None,
            }],
            ciphertext: Base64UrlString::new(arkret_canonical::base64url_encode(ciphertext))
                .map_err(anyhow::Error::msg)?,
            ciphertext_digest: Hash::new(arkret_canonical::sha256_digest(ciphertext))?,
            plaintext_commitment: None,
            signature_proof: KeyBackupSignatureProof {
                extensions: Default::default(),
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
        expected: Option<&StreamCommitId>,
        source: &StreamCommitId,
    ) -> Result<Event> {
        let unsigned = UnsignedKeyBackupActiveSeries::new(
            ActorId::account(self.account.clone()),
            BackupKind::SecretStorage,
            series.clone(),
            expected.cloned(),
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

    pub(crate) fn revoke_intent(
        &self,
        target: &str,
    ) -> (Event, arkret_wire::DeviceRevokeApprovalRequestBody) {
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
                "reason": "device_lost",
            }),
            self.seed,
            &self.method,
            Some(&self.station),
        );

        let target = arkret_wire::DeviceRevokeApprovalRequestBody {
            account_id: self.account.clone(),
            authorizing_device_id: self.principal.device_id.clone(),
            device_generation: 1,
            revoke_event_id: revoke.event_id.clone(),
        };
        (revoke, target)
    }

    pub(crate) async fn revoke(
        &self,
        target: &str,
    ) -> Result<arkret_wire::EventAdmissionSubmission> {
        let (revoke, target) = self.revoke_intent(target);
        let approval = self
            .approval_client()
            .await?
            .issue_device_revoke_approval(&target)
            .await?;
        let mut submission = arkret_wire::EventAdmissionSubmission::new(revoke);
        submission.device_revoke_approval = Some(Box::new(approval));
        Ok(submission)
    }
}
/// The live two-device fixture every device scenario starts from: A founds
/// the PCR, B and C are devices A approved, each with its own session, and
/// C stores the first envelope and A selects `SERIES_ONE` (pointer version 1).
struct LiveDevices {
    server: ArkretServer,
    _coauth: MockCoauthIntrospectionServer,
    database: crate::scenarios::_helpers::coauth_bootstrap::EphemeralPg,
    client_a: TestActorClient,
    client_b: TestActorClient,
    client_c: TestActorClient,
    events_a: TestActorClient,
    signer: DeviceAuthor,
    seed_a: [u8; 32],
    old: KeyBackup,
    commit: StreamCommit,
}

async fn live_devices(server_name: &str, extra_env: &[(&str, &str)]) -> Result<LiveDevices> {
    Ok(
        live_devices_with_initial_policy(server_name, extra_env, None)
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

async fn live_devices_with_initial_policy(
    server_name: &str,
    extra_env: &[(&str, &str)],
    recovery: Option<InitialPolicy<'_>>,
) -> Result<(LiveDevices, Option<arkret_models_crypto::RecoveryPolicy>)> {
    let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?.context(
        "the device scenario needs PostgreSQL; set COTEST_COLAND_DATABASE_URL or make Docker available",
    )?;
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let env = device_station_env(&coauth);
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
        let actor = actor_did_for_service_did(server.service_did(), "device-alice")?;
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
    let DeviceFixture {
        client_a,
        client_b,
        client_c,
        events_a,
        principal: _,
        signer,
        seed_a,
        old,
        commit,
    } = device_fixture(&server, &coauth, "device-alice").await?;
    Ok((
        LiveDevices {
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
        },
        initial_policy,
    ))
}

/// The two accepted devices B and C next to A's founding device, on
/// an already running Station whose Account Authority is `coauth`, with A's
/// old envelope stored and `SERIES_ONE` selected.
pub(crate) struct DeviceFixture {
    pub(crate) client_a: TestActorClient,
    pub(crate) client_b: TestActorClient,
    pub(crate) client_c: TestActorClient,
    pub(crate) events_a: TestActorClient,
    pub(crate) principal: ProvisionedTestPrincipal,
    pub(crate) signer: DeviceAuthor,
    pub(crate) seed_a: [u8; 32],
    pub(crate) old: KeyBackup,
    pub(crate) commit: StreamCommit,
}

/// The environment a Station needs so that `device_fixture` can run on it:
/// `coauth` is its Account Authority and session-grant introspection.
pub fn device_station_env(coauth: &MockCoauthIntrospectionServer) -> Vec<(String, String)> {
    vec![
        ("COLAND_ACCOUNT_AUTHORITY_URL".to_owned(), coauth.origin()),
        (
            "COLAND_DID_RESOLVER_ALLOW_METHODS".to_owned(),
            "web,webvh,key,uuid".to_owned(),
        ),
    ]
}

pub(crate) async fn device_fixture(
    server: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    actor_label: &str,
) -> Result<DeviceFixture> {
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
    let signer = DeviceAuthor {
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
    let writer = DeviceAuthor::from_client(&client_c)?;
    let old = writer.backup(
        OLD_BACKUP,
        &BackupSeriesId::new(SERIES_ONE)?,
        b"old-ciphertext",
        writer.seed,
    )?;
    let stored = expect_json(
        client_c
            .put(&format!("/_arkret/self/keys/backups/{OLD_BACKUP}"))
            .header("Idempotency-Key", "initial-backup")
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
        None,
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

    Ok(DeviceFixture {
        client_a,
        client_b,
        client_c,
        events_a,
        principal,
        signer,
        seed_a,
        old,
        commit,
    })
}

pub(crate) async fn create(
    client: &TestActorClient,
    request: &arkret_wire::EventAdmissionSubmission,
) -> Result<StreamCommit> {
    let response: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            canonical_post(client, "/_arkret/self/events", request)?,
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = response else {
        anyhow::bail!("revoke refused")
    };
    ensure!(commit.event_ref == request.event.event_id);
    Ok(commit)
}

pub async fn revoke_requires_matching_approval() -> Result<()> {
    let f = live_devices("mismatched-approval", &[]).await?;
    let mut request = f.signer.revoke(DEVICE_C).await?;
    let other = f.signer.revoke(DEVICE_B).await?;
    for proof in [None, other.device_revoke_approval] {
        request.device_revoke_approval = proof;
        ensure!(
            canonical_post(&f.client_a, "/_arkret/self/events", &request)?
                .send()
                .await?
                .status()
                .is_client_error()
        );
        ensure!(!refused(&f.client_c).await?);
    }
    Ok(())
}

pub async fn revoke_immediately_fences_and_replays() -> Result<()> {
    let f = live_devices("revoke-fence", &[]).await?;
    let request = f.signer.revoke(DEVICE_C).await?;
    let commit = create(&f.client_a, &request).await?;
    ensure!(refused(&f.client_c).await?);
    ensure!(create(&f.client_a, &request).await? == commit);
    let current = listing(&f.client_b).await?;
    ensure!(pointer_is(&current, SERIES_ONE, 1) && lists(&current, OLD_BACKUP));
    Ok(())
}

pub async fn erase_requires_successful_series_switch() -> Result<()> {
    use arkret_models_crypto::KeysBackupsEraseRequestBody;
    let f = live_devices("series-erase", &[]).await?;
    let request = f.signer.revoke(DEVICE_C).await?;
    let revoked = create(&f.client_a, &request).await?;
    ensure!(refused(&f.client_c).await?);
    let state = listing(&f.client_a).await?.active_series;
    ensure!(state.authority_commit_id == revoked.commit_id);
    let BackupActiveSeriesPointer::Active {
        current_commit_id, ..
    } = state.secret_storage
    else {
        anyhow::bail!("missing active backup pointer after revoke")
    };
    ensure!(current_commit_id == f.commit.commit_id && current_commit_id != revoked.commit_id);
    let old = BackupSeriesId::new(SERIES_ONE)?;
    let erase = KeysBackupsEraseRequestBody::SupersededSeries {
        request_id: arkret_wire::RequestId::new(arkret_identifiers::new_prefixed_uuid7(
            "ak:request:",
        ))?,
        superseded_series_id: old.clone(),
        reason: None,
    };
    let client = &f.client_a;
    let path = "/_arkret/self/keys/backups/erase";
    ensure!(
        canonical_post(client, path, &erase)?
            .send()
            .await?
            .status()
            .is_client_error()
    );
    let series = BackupSeriesId::new(INACTIVE_SERIES)?;
    let replacement = f
        .signer
        .backup(INACTIVE_BACKUP, &series, b"replacement", f.seed_a)?;
    expect_json(
        client
            .put(&format!("/_arkret/self/keys/backups/{INACTIVE_BACKUP}"))
            .header("Idempotency-Key", "replacement-backup")
            .json(&replacement.upload_for_path(&replacement.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    let pointer = f.signer.pointer(
        &series,
        2,
        vec![old.clone()],
        Some(&current_commit_id),
        &revoked.commit_id,
    )?;
    let submitted = crate::publication::initial_submission(pointer, "")?;
    let accepted = expect_json(
        canonical_post(&f.events_a, "/_arkret/self/events", &submitted)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(accepted["status"] == "committed");
    let before_erase = listing(&f.client_b).await?.active_series;
    let BackupActiveSeriesPointer::Active {
        retained_superseded_series_ids,
        superseded_retention_revision: 1,
        current_commit_id: switch_commit,
        ..
    } = &before_erase.secret_storage
    else {
        anyhow::bail!("missing supersession cut")
    };
    ensure!(retained_superseded_series_ids == std::slice::from_ref(&old));
    let third = BackupSeriesId::new("ak:backup_series:01904100-0000-7000-8000-0000000000e6")?;
    let packet = f.signer.backup(
        "ak:backup:01904100-0000-7000-8000-0000000000e7",
        &third,
        b"third",
        f.seed_a,
    )?;
    expect_json(
        client
            .put(&format!(
                "/_arkret/self/keys/backups/{}",
                packet.backup_id.as_str()
            ))
            .header("Idempotency-Key", "third-series")
            .json(&packet.upload_for_path(&packet.backup_id)?),
        StatusCode::OK,
    )
    .await?;
    let next_submission = |ids| -> Result<_> {
        let event = f.signer.pointer(
            &third,
            3,
            ids,
            Some(switch_commit),
            &before_erase.authority_commit_id,
        )?;
        Ok(crate::publication::initial_submission(event, "")?)
    };
    let omitted = next_submission(vec![series.clone()])?;
    let stale = next_submission(vec![old.clone(), series.clone()])?;
    let refused = expect_json(
        canonical_post(&f.events_a, "/_arkret/self/events", &omitted)?,
        StatusCode::CONFLICT,
    )
    .await?;
    ensure!(refused["reason_code"] == "backup_revision_stale");
    ensure!(listing(client).await?.active_series == before_erase);
    client.sdk().erase_key_backup(&erase).await?;
    client.sdk().erase_key_backup(&erase).await?;
    let after_erase = listing(client).await?.active_series;
    ensure!(
        matches!(&after_erase.secret_storage,BackupActiveSeriesPointer::Active {
        retained_superseded_series_ids,superseded_retention_revision:2,current_commit_id,..}
        if retained_superseded_series_ids.is_empty() && current_commit_id == switch_commit)
    );
    let replay = expect_json(
        canonical_post(&f.events_a, "/_arkret/self/events", &submitted)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(replay["status"] == "duplicate" && replay["commit"] == accepted["commit"]);
    let refused = expect_json(
        canonical_post(&f.events_a, "/_arkret/self/events", &stale)?,
        StatusCode::CONFLICT,
    )
    .await?;
    ensure!(refused["reason_code"] == "backup_revision_stale");
    ensure!(listing(client).await?.active_series == after_erase);
    let request_id = arkret_identifiers::new_prefixed_uuid7("ak:request:");
    let response = unlock(
        client,
        INACTIVE_BACKUP,
        &request_id,
        &f.signer.method,
        f.seed_a,
    )
    .await?;
    ensure!(
        response.status() == StatusCode::OK,
        "cleanup must leave the replacement readable"
    );
    let current = listing(client).await?;
    ensure!(
        pointer_is(&current, INACTIVE_SERIES, 2)
            && !lists(&current, OLD_BACKUP)
            && lists(&current, INACTIVE_BACKUP)
    );
    let corrected = next_submission(
        after_erase
            .secret_storage
            .previous_series_for(&third)
            .context("cannot sign inventory")?,
    )?;
    let winner = expect_json(
        canonical_post(&f.events_a, "/_arkret/self/events", &corrected)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(winner["status"] == "committed");
    ensure!(
        matches!(&listing(client).await?.active_series.secret_storage,BackupActiveSeriesPointer::Active {
        active_series_id,retained_superseded_series_ids,superseded_retention_revision:3,..}
        if active_series_id==&third && retained_superseded_series_ids == std::slice::from_ref(&series))
    );
    Ok(())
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
        device_signature: Some(arkret_wire::Ed25519Signature::new("A".repeat(86))?),
        recovery_session_id: None,
        pairing_proof_context: Some(arkret_models_kernel::device_pairing::PairingProofContext {
            gate_audience_uri: "https://account.example".into(),
            client_nonce: arkret_models_kernel::device_pairing::DevicePairingNonce::new(
                arkret_canonical::base64url_encode(&seed[..16]),
            )?,
            issued_at: at,
        }),
        pairing_challenge_transcript_digest: Some(hash("pairing")?),
    };
    let bytes = payload.device_possession_signature_input(account)?;
    payload.device_signature = Some(arkret_wire::Ed25519Signature::new(
        arkret_canonical::base64url_encode(key.sign(&bytes).to_bytes()),
    )?);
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
        KeysBackupsEraseRequestBody, KeysBackupsIssueDeleteChallengeRequestBody,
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
                },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let body = KeysBackupsEraseRequestBody::Package {
        backup_id: BackupId::new(backup_id)?,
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
        .post("/_arkret/self/keys/backups/erase")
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
        LiveDevices {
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
    ) = live_devices_with_initial_policy(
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
    signer: &DeviceAuthor,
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
    signer: &DeviceAuthor,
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
    let initial = expect_json(
        canonical_post(client, "/_arkret/self/recovery-sessions", &create)?,
        StatusCode::OK,
    )
    .await?;
    let session: RecoverySession = serde_json::from_value(initial.clone())?;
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
    let replay = expect_json(
        canonical_post(client, "/_arkret/self/recovery-sessions", &create)?,
        StatusCode::OK,
    )
    .await?;
    ensure!(
        replay == initial,
        "recovery creation replay did not return the frozen initial snapshot"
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
) -> Result<arkret_models_crypto::KeysBackupsEraseRequestBody> {
    use arkret_models_crypto::{
        HighRiskAuthorityProof, KeysBackupsDeleteChallenge, KeysBackupsEraseRequestBody,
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
    };
    Ok(KeysBackupsEraseRequestBody::Package {
        backup_id: BackupId::new(backup_id)?,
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
    body: &arkret_models_crypto::KeysBackupsEraseRequestBody,
) -> Result<(reqwest::Response, String)> {
    use arkret_models_crypto::KeysBackupsIssueDeleteChallengeRequestBody;

    let arkret_models_crypto::KeysBackupsEraseRequestBody::Package {
        challenge_token,
        request_id,
        ..
    } = body
    else {
        anyhow::bail!("need package")
    };
    let challenge_token = challenge_token.to_string();
    let response = client
        .post("/_arkret/self/keys/backups/erase")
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
                request_id: request_id.clone(),
            })
            .send()
            .await?;
        ensure!(
            issue_retry.status() == StatusCode::CONFLICT,
            "consumed challenge identity reopened"
        );
        let delete_retry = client
            .post("/_arkret/self/keys/backups/erase")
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
        LiveDevices {
            server,
            _coauth: coauth,
            database,
            events_a,
            signer,
            old,
            ..
        },
        initial,
    ) = live_devices_with_initial_policy(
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
        &signer.principal.pcr_realm_id,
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
        LiveDevices {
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
    ) = live_devices_with_initial_policy(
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
        &signer.principal.pcr_realm_id,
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
    let arkret_models_crypto::KeysBackupsEraseRequestBody::Package {
        challenge_token, ..
    } = &expired_body
    else {
        anyhow::bail!("need package")
    };
    let expired_challenge_token = challenge_token.to_string();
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
pub(crate) use core_key_recovery::core_packet;
