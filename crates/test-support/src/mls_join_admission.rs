//! SDK-produced private admission originals for API-level MLS fixtures.

use anyhow::{Result, ensure};
use arkret_wire::{
    Base64UrlString, Event, EventAdmissionSubmission, Hash, KeyOperationSignature,
    MlsJoinKeypackageGrant, MlsJoinSigner, NonEmptyString,
};
use base64::Engine as _;
use ed25519_dalek::SigningKey;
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
struct GrantInput {
    event: Event,
    admission_id: String,
    target: MlsJoinSigner,
    signing_seed_b64url: String,
}

pub fn grant(input: Value) -> Result<Value> {
    let input: GrantInput = serde_json::from_value(input)?;
    let now = arkret_canonical::Timestamp::now();
    let placeholder = KeyOperationSignature {
        kid: NonEmptyString::new(input.target.verification_method.as_str())
            .map_err(anyhow::Error::msg)?,
        signature_algorithm: None,
        signature: Base64UrlString::new("AA").map_err(anyhow::Error::msg)?,
    };
    let mut value = MlsJoinKeypackageGrant {
        admission_id: input.admission_id,
        join_event_ref: input.event.event_id.clone(),
        join_event_envelope_digest: Hash::new(arkret_canonical::canonical_sha256(&input.event)?)
            .map_err(anyhow::Error::msg)?,
        realm_id: input.event.require_realm_id()?,
        effective_scope: input.event.scope_ref.clone(),
        target: input.target,
        issued_at: now,
        expires_at: now + jiff::SignedDuration::from_mins(5),
        signature: placeholder,
        post_join_claim_max_count: 1,
        timeout_authorization:
            arkret_wire::MlsTimeoutAuthorization::LeaveIfNoAdmittedAddAndNoActiveLeaf,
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
struct MembershipInput {
    event: Event,
    grant: MlsJoinKeypackageGrant,
    signing_seed_b64url: String,
}

pub fn membership(input: Value) -> Result<Value> {
    let input: MembershipInput = serde_json::from_value(input)?;
    let r = &input.grant;
    r.verify_member_event(&input.event)?;
    ensure!(
        input.event.actor_id == r.target.actor_id,
        "expected target membership"
    );
    let signer = SigningKey::from_bytes(&seed(&input.signing_seed_b64url)?);
    let mut submission = EventAdmissionSubmission::new(input.event);
    submission.mls_join_keypackage_grant = Some(Box::new(input.grant));
    arkret_identity::mls_join_delegation::verify_membership_grant_author(
        &submission,
        &signer.verifying_key().to_bytes(),
        arkret_canonical::Timestamp::now(),
    )?;
    Ok(serde_json::to_value(submission)?)
}
