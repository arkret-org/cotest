//! SDK-produced private admission originals for API-level MLS fixtures.
use std::io::{Read, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use arkret_keystore::{EncryptedFileKeyStore, KeyStore as _};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{
    Base64UrlString, Event, EventAdmissionSubmission, Hash, KeyOperationSignature,
    KeypackageClaimId, MlsGroupValue, MlsJoinAdmissionReceipt, MlsJoinCommitment,
    MlsJoinReservation, MlsJoinSigner, MlsJoinTimeoutCompensation, NonEmptyString, StreamCommitId,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn seed(value: &str) -> Result<[u8; 32]> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected a 32-byte fixture signing seed"))
}

fn signature(
    seed: &[u8; 32],
    method: &arkret_wire::DidUrl,
    bytes: &[u8],
) -> Result<KeyOperationSignature> {
    Ok(
        arkret_signatures::keypackages::sign_keypackage_signing_input(
            seed,
            method.as_str(),
            bytes,
        )?,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReservationInput {
    event: Event,
    group: MlsGroupValue,
    #[serde(with = "arkret_canonical::serde_helpers::uint64_decimal")]
    governance_generation: u64,
    admission_id: String,
    target: MlsJoinSigner,
    committer: MlsJoinSigner,
    signing_seed_b64url: String,
}

pub fn reservation(input: Value) -> Result<Value> {
    let input: ReservationInput = serde_json::from_value(input)?;
    let now = arkret_canonical::Timestamp::now();
    let issuer = input
        .committer
        .actor_id
        .as_account_id()
        .context("committer must be an Account")?
        .station_id
        .clone();
    let placeholder = KeyOperationSignature {
        kid: NonEmptyString::new(input.target.verification_method.as_str())
            .map_err(anyhow::Error::msg)?,
        signature_algorithm: None,
        signature: Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
    };
    let mut value = MlsJoinReservation {
        admission_id: input.admission_id,
        join_event_ref: input.event.event_id.clone(),
        join_event_envelope_digest: Hash::new(arkret_canonical::canonical_sha256(&input.event)?)
            .map_err(anyhow::Error::msg)?,
        realm_id: input.event.require_realm_id()?,
        effective_scope: input.event.scope_ref.clone(),
        governance_generation: input.governance_generation,
        base_group_state_ref: input.group.current_mls_commit_event_ref,
        previous_epoch: input.group.epoch,
        key_access_revision: input.group.current_key_access_revision,
        cipher_suite: input.group.cipher_suite,
        target: input.target,
        successor: input.committer.clone(),
        committer: input.committer,
        issuer_station_id: issuer,
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
        signature: placeholder,
        post_join_claim_max_count: Some(1),
    };
    value.signature = signature(
        &seed(&input.signing_seed_b64url)?,
        &value.target.verification_method,
        &value.signing_bytes()?,
    )?;
    value.verify_member_event(&input.event)?;
    Ok(serde_json::to_value(value)?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitmentInput {
    reservation: MlsJoinReservation,
    signing_seed_b64url: String,
}

pub fn commitment(input: Value) -> Result<Value> {
    let input: CommitmentInput = serde_json::from_value(input)?;
    let placeholder = KeyOperationSignature {
        kid: NonEmptyString::new(input.reservation.committer.verification_method.as_str())
            .map_err(anyhow::Error::msg)?,
        signature_algorithm: None,
        signature: Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
    };
    let mut value = MlsJoinCommitment {
        signature: placeholder,
        reservation_digest: Hash::new(arkret_canonical::canonical_sha256(&input.reservation)?)?,
        claim_attestation: None,
    };
    value.signature = signature(
        &seed(&input.signing_seed_b64url)?,
        &input.reservation.committer.verification_method,
        &value.signing_bytes()?,
    )?;
    Ok(serde_json::to_value(value)?)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JoinCompensationImportAck {
    pub admission_id: String,
    pub claim_id: KeypackageClaimId,
    pub signed_original_digest: Hash,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DelegationInput {
    event: Event,
    receipt: MlsJoinAdmissionReceipt,
    issuer: AuthenticatedServiceResolution,
    signing_seed_b64url: String,
    custody_directory: PathBuf,
}

pub fn delegation(input: Value) -> Result<Value> {
    let input: DelegationInput = serde_json::from_value(input)?;
    arkret::verify_mls_join_receipt_signature(&input.receipt, &input.issuer)?;
    let now = arkret_canonical::Timestamp::now();
    let r = &input.receipt.reservation;
    r.verify_member_event(&input.event)?;
    ensure!(
        input.event.actor_id == r.target.actor_id,
        "fixture only accepts the target's own membership"
    );
    let verification_method = input
        .event
        .producer_proof
        .as_ref()
        .context("membership has no original producer")?
        .verification_method
        .clone();
    let join_commit_id =
        StreamCommitId::from_digest(arkret_canonical::sha256_bytes(r.admission_id.as_bytes()));
    let keypackage_ref = Hash::new(arkret_canonical::canonical_sha256(&json!([
        "keypackage",
        &r.admission_id
    ]))?)
    .map_err(anyhow::Error::msg)?;
    let claim_id = KeypackageClaimId::new(format!("ak:keypackage_claim:{}", r.admission_id))
        .map_err(anyhow::Error::msg)?;
    let remove_proposal_or_commit_digest =
        Hash::new(arkret_canonical::canonical_sha256(&json!([
            "remove",
            &r.admission_id
        ]))?)
        .map_err(anyhow::Error::msg)?;
    let mut compensation = MlsJoinTimeoutCompensation {
        realm_id: input.event.require_realm_id()?,
        join_commit_id,
        allocated_leaf_index: 1,
        keypackage_ref,
        claim_id: claim_id.clone(),
        remove_proposal_or_commit_digest,
        expires_at: r.expires_at,
        verification_method,
        signature: Base64UrlString::new(arkret_canonical::base64url_encode([0u8; 64]))
            .map_err(anyhow::Error::msg)?,
    };
    let signer = SigningKey::from_bytes(&seed(&input.signing_seed_b64url)?);
    let sig_bytes = signer.sign(&compensation.signing_bytes()?).to_bytes();
    compensation.signature = Base64UrlString::new(arkret_canonical::base64url_encode(sig_bytes))
        .map_err(anyhow::Error::msg)?;
    let signed_original_digest = Hash::new(arkret_canonical::canonical_sha256(&compensation)?)
        .map_err(anyhow::Error::msg)?;
    let admission_id = r.admission_id.clone();
    let mut submission = EventAdmissionSubmission::new(input.event);
    submission.mls_join_admission_receipt = Some(Box::new(input.receipt));
    submission.mls_join_timeout_compensation = Some(Box::new(compensation));
    let public = signer.verifying_key().to_bytes();
    arkret::verify_mls_join_delegation_author(&submission, &public, now)?;
    std::fs::create_dir_all(&input.custody_directory)?;
    let master_path = input.custody_directory.join("master-key.v1");
    let mut master = [0u8; 32];
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&master_path) {
        Ok(mut file) => {
            getrandom::fill(&mut master)?;
            file.write_all(&master)?;
            file.sync_all()?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(
                std::fs::metadata(&master_path)?.len() == 32,
                "invalid executor master key length"
            );
            std::fs::File::open(&master_path)?.read_exact(&mut master)?;
        }
        Err(error) => return Err(error.into()),
    }
    let store = EncryptedFileKeyStore::new(
        input.custody_directory.join("executor.v1"),
        "cotest.mls.join.v1",
        master,
    )?;
    let delivery = json!({
        "submission": &submission,
        "author_public_key_base64url": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public),
    });
    store.store(
        &format!("mls-join-compensation:{admission_id}"),
        &serde_json::to_vec(&delivery)?,
    )?;
    let ack = JoinCompensationImportAck {
        admission_id,
        claim_id,
        signed_original_digest,
    };
    Ok(json!({
        "delivery": delivery,
        "executor_ack": ack,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmInput {
    submission: EventAdmissionSubmission,
    station_ack: JoinCompensationImportAck,
    executor_ack: JoinCompensationImportAck,
}

pub fn confirm(input: Value) -> Result<Value> {
    let input: ConfirmInput = serde_json::from_value(input)?;
    input.submission.validate()?;
    let receipt = input
        .submission
        .mls_join_admission_receipt
        .as_deref()
        .context("missing join admission receipt")?;
    let compensation = input
        .submission
        .mls_join_timeout_compensation
        .as_deref()
        .context("missing join timeout compensation")?;
    let digest =
        Hash::new(arkret_canonical::canonical_sha256(compensation)?).map_err(anyhow::Error::msg)?;
    ensure!(
        input.station_ack == input.executor_ack
            && input.station_ack.admission_id == receipt.reservation.admission_id
            && input.station_ack.claim_id == compensation.claim_id
            && input.station_ack.signed_original_digest == digest,
        "station and executor timeout compensation acknowledgements do not match submission"
    );
    Ok(serde_json::to_value(input.submission)?)
}
