//! SDK-produced private admission originals for API-level MLS fixtures.

use anyhow::{Context, Result, ensure};
use arkret_models_identity::AuthenticatedServiceResolution;
use arkret_wire::{
    Base64UrlString, Event, EventAdmissionSubmission, Hash, KeyOperationSignature, MlsGroupValue,
    MlsJoinAdmissionReceipt, MlsJoinCommitment, MlsJoinReservation, MlsJoinSigner, NonEmptyString,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use garth::mls::timeout_compensation::EscrowDelivery;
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

/// The issuer signs the receipt, while the target's home Station signs the claim.
/// Derive the proposed index from the pending tree, never the pre-Add group.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostJoinEscrow {
    pub event: Event,
    pub receipt: MlsJoinAdmissionReceipt,
    pub issuer: AuthenticatedServiceResolution,
    pub home: AuthenticatedServiceResolution,
    pub join_commit_id: arkret_wire::StreamCommitId,
    pub outcome: arkret_models_crypto::KeyPackagesClaimResponseBody,
    pub material: arkret_wire::MlsGroupStateMaterial,
}

impl PostJoinEscrow {
    pub fn sign(self, signer: &SigningKey) -> Result<EscrowDelivery> {
        let now = arkret_canonical::Timestamp::now();
        let mut submission = EventAdmissionSubmission::new(self.event);
        submission.mls_join_admission_receipt = Some(Box::new(self.receipt));
        let receipt = submission
            .mls_join_admission_receipt
            .as_deref()
            .context("missing receipt")?;
        let author = signer.verifying_key().to_bytes();
        arkret::verify_mls_join_receipt_signature(receipt, &self.issuer)?;
        arkret_identity::mls_join_delegation::verify_reserved_membership_author(
            &submission,
            &author,
            now,
        )?;
        self.outcome.validate_shape()?;
        arkret_identity::keypackage_claim_receipt::verify_peer_keypackage_claim_receipt_signature(
            &self.outcome.claim_receipt,
            &self.home,
        )?;
        let [record] = self.outcome.claims.as_slice() else {
            anyhow::bail!("expected a single signed allocation")
        };
        let claim = &record.claim_attestation;
        let leaf = garth::mls::timeout_compensation::candidate_leaf(
            claim,
            &arkret_canonical::base64url_decode(&self.material.group_info_base64url)?,
            &arkret_canonical::base64url_decode(&self.material.ratchet_tree_base64url)?,
            receipt
                .reservation
                .previous_epoch
                .checked_add(1)
                .context("MLS epoch overflow")?,
        )?;
        let method = submission
            .event
            .producer_proof
            .as_ref()
            .context("missing author proof")?
            .verification_method
            .clone();
        let mut value = garth::mls::timeout_compensation::prepare(
            receipt,
            &self.join_commit_id,
            claim,
            &self.home,
            leaf,
            method,
            now,
        )?;
        value.signature = Base64UrlString::new(arkret_canonical::base64url_encode(
            signer.sign(&value.signing_bytes()?).to_bytes(),
        ))
        .map_err(anyhow::Error::msg)?;
        submission.mls_join_timeout_compensation = Some(Box::new(value));
        arkret_identity::mls_join_delegation::verify_mls_join_delegation_author(
            &submission,
            &author,
            now,
        )?;
        Ok(EscrowDelivery {
            submission,
            claim_attestation: claim.clone(),
        })
    }
}

pub fn escrow(input: Value) -> Result<Value> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        candidate: PostJoinEscrow,
        signing_seed_b64url: String,
    }
    let input: Input = serde_json::from_value(input)?;
    let signer = SigningKey::from_bytes(&seed(&input.signing_seed_b64url)?);
    Ok(serde_json::to_value(input.candidate.sign(&signer)?)?)
}
