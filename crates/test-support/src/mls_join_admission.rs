//! SDK-produced private admission originals for API-level MLS fixtures.

use anyhow::{Context, Result, ensure};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{
    Base64UrlString, Event, EventAdmissionSubmission, Hash, KeyOperationSignature, MlsGroupValue,
    MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation, MlsJoinSigner, NonEmptyString,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use serde::Deserialize;
use serde_json::Value;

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
        timeout_authorization: Some(
            arkret_wire::MlsTimeoutAuthorization::LeaveIfNoAdmittedAddAndNoActiveLeaf,
        ),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipInput {
    event: Event,
    receipt: MlsJoinAdmissionReceipt,
    issuer: AuthenticatedServiceResolution,
    signing_seed_b64url: String,
}

pub fn membership(input: Value) -> Result<Value> {
    let input: MembershipInput = serde_json::from_value(input)?;
    arkret::verify_mls_join_receipt_signature(&input.receipt, &input.issuer)?;
    let r = &input.receipt.reservation;
    r.verify_member_event(&input.event)?;
    ensure!(
        input.event.actor_id == r.target.actor_id,
        "expected target membership"
    );
    let signer = SigningKey::from_bytes(&seed(&input.signing_seed_b64url)?);
    let mut submission = EventAdmissionSubmission::new(input.event);
    submission.mls_join_admission_receipt = Some(Box::new(input.receipt));
    arkret_identity::mls_join_delegation::verify_reserved_membership_author(
        &submission,
        &signer.verifying_key().to_bytes(),
        arkret_canonical::Timestamp::now(),
    )?;
    Ok(serde_json::to_value(submission)?)
}
