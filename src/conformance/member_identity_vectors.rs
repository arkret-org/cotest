//! `ak.member.identity.update` conformance vectors
//! (VECT-MID-1..7) + VECT-COT-8.
//!
//! Source artefacts:
//!   * `artifacts/schemas/member-identity.schema.json`
//!   * `artifacts/schemas/event-payload.schema.json#/$defs/member_identity_update_payload`
//!   * `artifacts/schemas/account-subscribe-frame.schema.json`
//!
//! R3.2 wire-breaking changes pinned here:
//!   * `MemberIdentity` no longer carries `primary_handle` / `handles[]`; handle lifecycle is
//!     governed solely by `ak.schema.handle_claim.v1`. A payload that re-introduces those fields
//!     MUST schema-reject (VECT-COT-8 — reason `member_identity_handle_field_forbidden`).
//!   * The carrier cache digest is locally derived with [`IdentityPayloadCarrier::carrier_sha256`]
//!     and is not echoed on wire.
//!   * The guard binds the current revision even after clearing the value.
use anyhow::{Result, anyhow, bail};
use arkret_canonical::Timestamp;
use arkret_identifiers::{DidCoreId, Hash, RealmId};
use arkret_models_identity::{
    DisplayProfile, IdentityPayloadCarrier, MemberIdentity, MemberIdentityProof,
    MemberIdentitySegment, MemberIdentityUpdatePayload,
};
use arkret_wire::{AccountId, ActorId};
use serde_json::{Value, json};

pub const VECTOR_ID_MID_UPDATE_INITIAL: &str = "ak.cotest_vector.member_identity.update_initial.v1";
pub const VECTOR_ID_MID_UPDATE_REPLACEMENT: &str =
    "ak.cotest_vector.member_identity.update_replacement.v1";
pub const VECTOR_ID_MID_RETIRED_FIELDS: &str = "ak.cotest_vector.member_identity.retired_fields.v1";
pub const VECTOR_ID_MID_EXPECTED_COMMIT_ID_MISMATCH: &str =
    "ak.cotest_vector.member_identity.expected_commit_id_mismatch.v1";
pub const VECTOR_ID_MID_PROOF_INVALID: &str = "ak.cotest_vector.member_identity.proof_invalid.v1";
pub const VECTOR_ID_MID_UNKNOWN_SEGMENT_REJECTED: &str =
    "ak.cotest_vector.member_identity.unknown_segment_rejected.v1";
pub const VECTOR_ID_MID_CROSS_SUBJECT_REJECTED: &str =
    "ak.cotest_vector.member_identity.cross_subject_rejected.v1";
/// VECT-COT-8 — MemberIdentity payload carrying retired handle fields.
pub const VECTOR_ID_MID_HANDLE_FIELD_FORBIDDEN: &str =
    "ak.cotest_vector.member_identity.handle_field_forbidden.v1";

/// Wire reason code a receiver MUST surface for VECT-COT-8.
const REASON_MEMBER_IDENTITY_HANDLE_FIELD_FORBIDDEN: &str =
    "member_identity_handle_field_forbidden";

pub const ALL_MEMBER_IDENTITY_VECTOR_IDS: &[&str] = &[
    VECTOR_ID_MID_UPDATE_INITIAL,
    VECTOR_ID_MID_UPDATE_REPLACEMENT,
    VECTOR_ID_MID_RETIRED_FIELDS,
    VECTOR_ID_MID_EXPECTED_COMMIT_ID_MISMATCH,
    VECTOR_ID_MID_PROOF_INVALID,
    VECTOR_ID_MID_UNKNOWN_SEGMENT_REJECTED,
    VECTOR_ID_MID_CROSS_SUBJECT_REJECTED,
    VECTOR_ID_MID_HANDLE_FIELD_FORBIDDEN,
];

// ── Fixture helpers ─────────────────────────────────────────────────────────

const STABLE_REALM_ID: &str = "ak:realm:Abeq9pC3fxOERl1X0ivHa5cJCBy41KfYu5LKvGfPFq5K";
const ALICE_ACTOR_DID: &str = "ak:did_core:web:alice.acme.example";
const ALICE_SUBJECT_DID: &str = "ak:did_core:web:alice.principal.example";
const STATION_ID: &str = "ak:did_core:web:station.acme.example";

fn fake_realm() -> Result<RealmId> {
    RealmId::new(STABLE_REALM_ID).map_err(|e| anyhow!("invalid stable realm id: {e}"))
}

fn account_actor(principal_id: &str) -> Result<ActorId> {
    Ok(ActorId::account(AccountId::new(
        DidCoreId::new(principal_id)?,
        DidCoreId::new(STATION_ID)?,
    )))
}

fn fake_actor() -> Result<ActorId> {
    account_actor(ALICE_ACTOR_DID)
}

fn fake_subject() -> Result<ActorId> {
    account_actor(ALICE_SUBJECT_DID)
}

/// Pinned `asserted_at` so vector digests are stable across runs.
fn pinned_asserted_at() -> Timestamp {
    arkret_canonical::Timestamp::from_utc_calendar(2026, 5, 27, 0, 0, 0)
        .expect("pinned timestamp is valid")
}

fn sample_proof(signature: &str) -> Result<MemberIdentityProof> {
    Ok(MemberIdentityProof {
        verification_method: crate::fixture_did_url("did:web:alice.acme.example#key-1"),
        signature: signature.to_owned(),
    })
}

/// Build a R3.2 MemberIdentity. It discloses only `subject_id` +
/// `display_profile`; handle lifecycle has been fully removed from this
/// object (no `primary_handle` / `handles[]`).
fn build_member_identity(display_name: &str, signature: &str) -> Result<MemberIdentity> {
    let identity = MemberIdentity::new(
        fake_realm()?,
        fake_actor()?,
        fake_subject()?,
        DisplayProfile {
            display_name: display_name.to_owned(),
            avatar_blob_ref: None,
        },
        pinned_asserted_at(),
        sample_proof(signature)?,
    );
    Ok(identity)
}

// ── VECT-MID-1 ──────────────────────────────────────────────────────────────

/// VECT-MID-1 — first `ak.member.identity.update` event for an actor in a
/// Realm: empty `replaces[]`, plaintext `identity_payload`,
/// the carrier digest remains locally derivable without a duplicate wire field.
pub fn run_member_identity_update_initial_vector() -> Result<()> {
    let identity = build_member_identity("Alice Initial", "AAAA")?;
    let carrier = IdentityPayloadCarrier::MemberIdentity {
        member_identity: identity,
    };
    let carrier_digest = carrier
        .carrier_sha256()
        .map_err(|e| anyhow!("carrier_sha256: {e}"))?;

    Hash::new(carrier_digest.clone()).map_err(|e| anyhow!("carrier digest as Hash: {e}"))?;

    let payload = MemberIdentityUpdatePayload {
        member_id: fake_actor()?,
        segment: MemberIdentitySegment::MemberIdentity,
        identity_payload: carrier,
        expected_commit_id: None,
    };

    payload.validate_for_tuple(
        &fake_realm()?,
        &fake_actor()?,
        MemberIdentitySegment::MemberIdentity,
    )?;
    if !carrier_digest.starts_with("sha256:") {
        bail!("VECT-MID-1: carrier digest must be sha256-prefixed");
    }
    Ok(())
}

// ── VECT-MID-2 ──────────────────────────────────────────────────────────────

fn current_payload() -> Result<MemberIdentityUpdatePayload> {
    Ok(MemberIdentityUpdatePayload {
        member_id: fake_actor()?,
        segment: MemberIdentitySegment::MemberIdentity,
        identity_payload: IdentityPayloadCarrier::MemberIdentity {
            member_identity: build_member_identity("Current", "AAAA")?,
        },
        expected_commit_id: Some(arkret_wire::StreamCommitId::from_digest([1; 32])),
    })
}

pub fn run_member_identity_update_replacement_vector() -> Result<()> {
    let payload = current_payload()?;
    let wire = serde_json::to_value(&payload)?;
    anyhow::ensure!(wire.get("assertions").is_none() && wire.get("replaces").is_none());
    anyhow::ensure!(serde_json::from_value::<MemberIdentityUpdatePayload>(wire)? == payload);
    Ok(())
}

pub fn run_member_identity_retired_fields_vector() -> Result<()> {
    for field in ["replaces", "assertions"] {
        let mut wire = serde_json::to_value(current_payload()?)?;
        wire[field] = json!([]);
        anyhow::ensure!(serde_json::from_value::<MemberIdentityUpdatePayload>(wire).is_err());
    }
    Ok(())
}

pub fn run_member_identity_expected_commit_id_mismatch_vector() -> Result<()> {
    let identity = build_member_identity("Alice Concurrent", "AAAA")?;
    let carrier = IdentityPayloadCarrier::MemberIdentity {
        member_identity: identity,
    };
    let stale = arkret_wire::StreamCommitId::from_digest([1; 32]);
    let payload = MemberIdentityUpdatePayload {
        member_id: fake_actor()?,
        segment: MemberIdentitySegment::MemberIdentity,
        identity_payload: carrier,
        expected_commit_id: Some(stale.clone()),
    };
    let mut value = serde_json::to_value(&payload)?;
    let decoded: MemberIdentityUpdatePayload = serde_json::from_value(value.clone())?;
    anyhow::ensure!(
        decoded.expected_commit_id == Some(stale),
        "commit guard failed to round trip"
    );
    value["expected_commit_id"] = serde_json::Value::Null;
    anyhow::ensure!(
        serde_json::from_value::<MemberIdentityUpdatePayload>(value.clone())?
            .expected_commit_id
            .is_none(),
        "null denotes never written"
    );
    value.as_object_mut().unwrap().remove("expected_commit_id");
    anyhow::ensure!(
        serde_json::from_value::<MemberIdentityUpdatePayload>(value).is_err(),
        "missing guard accepted"
    );
    Ok(())
}

// ── VECT-MID-5 ──────────────────────────────────────────────────────────────

/// VECT-MID-5 — an invalid signature must never verify a display identity.
pub fn run_member_identity_proof_invalid_vector() -> Result<()> {
    use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
    let signer = SigningKey::from_bytes(&[7; 32]);
    let mut identity = build_member_identity("Alice", "AAAA")?;
    let original = identity.canonical_payload_bytes()?;
    let signature = signer.sign(&original);
    identity.proof.signature = arkret_canonical::base64url_encode(signature.to_bytes());
    if identity.canonical_payload_bytes()? != original {
        bail!("VECT-MID-5: proof must be excluded from the canonical signature input");
    }
    signer.verifying_key().verify(&original, &signature)?;
    identity.display_profile.display_name = "Alice Tampered".to_owned();
    let bytes = identity.canonical_payload_bytes()?;
    let signature = Signature::from_slice(&arkret_canonical::base64url_decode(
        &identity.proof.signature,
    )?)?;
    if signer.verifying_key().verify(&bytes, &signature).is_ok() {
        bail!("VECT-MID-5: modified identity verified against the original signature");
    }
    // Wire-level error-code constant the verifier MUST surface.
    if arkret_wire::ReasonCode::MEMBER_IDENTITY_PROOF_INVALID != "member_identity_proof_invalid" {
        bail!(
            "VECT-MID-5: error-code constant drifted; got \
             `member_identity_proof_invalid`"
        );
    }
    Ok(())
}

// ── VECT-MID-6 ──────────────────────────────────────────────────────────────

/// VECT-MID-6 — payload with `segment="display_profile"` (not in the v1
/// enum) is rejected at deserialisation.
pub fn run_member_identity_unknown_segment_rejected_vector() -> Result<()> {
    let identity = build_member_identity("Alice", "AAAA")?;
    let carrier = IdentityPayloadCarrier::MemberIdentity {
        member_identity: identity,
    };
    let payload = MemberIdentityUpdatePayload {
        member_id: fake_actor()?,
        segment: MemberIdentitySegment::MemberIdentity,
        identity_payload: carrier,
        expected_commit_id: None,
    };
    let mut value =
        serde_json::to_value(&payload).map_err(|e| anyhow!("serialise payload: {e}"))?;
    value["segment"] = json!("display_profile");
    let parsed: std::result::Result<MemberIdentityUpdatePayload, _> = serde_json::from_value(value);
    match parsed {
        Err(e) => {
            let msg = format!("{e}");
            // serde reports `unknown variant` for non-enumerated values.
            if !msg.contains("variant") && !msg.contains("display_profile") {
                bail!(
                    "VECT-MID-6: deserialisation rejected unknown segment with \
                     an unexpected error message `{msg}` — expected an enum \
                     unknown-variant rejection"
                );
            }
        }
        Ok(_) => bail!(
            "VECT-MID-6: a payload with segment=`display_profile` was accepted; \
             only the v1 `member_identity` segment is allowed"
        ),
    }
    if arkret_wire::ReasonCode::MEMBER_IDENTITY_UNKNOWN_SEGMENT != "member_identity_unknown_segment"
    {
        bail!(
            "VECT-MID-6: error-code constant drifted; got \
             `member_identity_unknown_segment`"
        );
    }
    Ok(())
}

// ── VECT-MID-7 ──────────────────────────────────────────────────────────────

pub fn run_member_identity_cross_subject_rejected_vector() -> Result<()> {
    let payload = current_payload()?;
    anyhow::ensure!(
        payload
            .validate_for_tuple(
                &fake_realm()?,
                &fake_subject()?,
                MemberIdentitySegment::MemberIdentity
            )
            .is_err()
    );
    Ok(())
}

pub fn run_member_identity_handle_field_forbidden_vector() -> Result<()> {
    // Start from a valid R3.2 MemberIdentity, then inject the retired
    // fields back onto the wire object.
    let identity = build_member_identity("Alice Handle Reject", "AAAA")?;
    let mut wire =
        serde_json::to_value(&identity).map_err(|e| anyhow!("serialise identity: {e}"))?;
    let obj = wire
        .as_object_mut()
        .ok_or_else(|| anyhow!("VECT-COT-8: MemberIdentity must serialise as an object"))?;

    // Sanity: a clean R3.2 object MUST NOT already carry handle fields.
    if obj.contains_key("primary_handle") || obj.contains_key("handles") {
        bail!("VECT-COT-8: clean MemberIdentity unexpectedly carries handle fields");
    }

    // Each retired field, injected on its own, MUST be rejected by the
    // typed struct's `deny_unknown_fields`.
    for forbidden in ["primary_handle", "handles"] {
        let mut tampered = obj.clone();
        let injected = match forbidden {
            "primary_handle" => json!("alice:acme.example"),
            _ => json!([{ "handle": "alice:acme.example", "verified": true }]),
        };
        tampered.insert(forbidden.to_owned(), injected);
        let parsed: std::result::Result<MemberIdentity, _> =
            serde_json::from_value(Value::Object(tampered));
        match parsed {
            Ok(_) => bail!(
                "VECT-COT-8: a MemberIdentity carrying retired `{forbidden}` was \
                 accepted; reason `{REASON_MEMBER_IDENTITY_HANDLE_FIELD_FORBIDDEN}` MUST fire"
            ),
            Err(e) => {
                let msg = format!("{e}");
                if !msg.contains("unknown field") && !msg.contains(forbidden) {
                    bail!(
                        "VECT-COT-8: `{forbidden}` rejection produced an unexpected \
                         error `{msg}` — expected an unknown-field rejection"
                    );
                }
            }
        }
    }

    // Both fields together MUST also reject.
    let mut both = obj.clone();
    both.insert("primary_handle".to_owned(), json!("alice:acme.example"));
    both.insert(
        "handles".to_owned(),
        json!([{ "handle": "alice:acme.example", "verified": true }]),
    );
    if serde_json::from_value::<MemberIdentity>(Value::Object(both)).is_ok() {
        bail!("VECT-COT-8: MemberIdentity carrying both retired handle fields was accepted");
    }
    Ok(())
}

// ── Suite entry-point ──────────────────────────────────────────────────────

/// Run the eight `ak.vector.member_identity.*` vectors (VECT-MID-1..7 +
/// VECT-COT-8).
pub fn run_member_identity_vector_suite() -> Result<()> {
    if ALL_MEMBER_IDENTITY_VECTOR_IDS.len() != 8 {
        bail!(
            "expected 8 member-identity vector ids, got {}",
            ALL_MEMBER_IDENTITY_VECTOR_IDS.len()
        );
    }
    run_member_identity_update_initial_vector()?;
    run_member_identity_update_replacement_vector()?;
    run_member_identity_retired_fields_vector()?;
    run_member_identity_expected_commit_id_mismatch_vector()?;
    run_member_identity_proof_invalid_vector()?;
    run_member_identity_unknown_segment_rejected_vector()?;
    run_member_identity_cross_subject_rejected_vector()?;
    run_member_identity_handle_field_forbidden_vector()?;
    Ok(())
}

/// Helper for live-integration tests — returns a Value MemberIdentity
/// fixture suitable for serialising into a coland `ak.member.identity.update`
/// event payload.
pub fn sample_member_identity_value(display_name: &str) -> Result<Value> {
    let identity = build_member_identity(display_name, "AAAA")?;
    serde_json::to_value(&identity).map_err(|e| anyhow!("serialise MemberIdentity: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_identity_vector_suite_runs_clean() {
        run_member_identity_vector_suite().unwrap();
    }
}
