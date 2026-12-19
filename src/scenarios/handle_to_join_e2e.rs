//! Exact-account Handle → Join conformance.
//!
//! A handle resolves to an `AccountId`, and Realm membership carries that same
//! account as an `ActorId`. The Station coordinate is part of identity and is
//! also the routing source of truth; no delivery-binding policy or handover
//! object participates in either step.

use anyhow::{Context, Result, ensure};
use arkret_canonical::Timestamp;
use arkret_models_identity::HandleClaim;
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use arkret_wire::{AccountId, ActorId, DidCoreId, RealmId};
use jiff::SignedDuration;

const PRINCIPAL_ID: &str = "ak:did_core:web:alice.acme.example";
const STATION_A: &str = "ak:did_core:web:station-a.acme.example";
const STATION_B: &str = "ak:did_core:web:station-b.acme.example";
const ISSUER_ID: &str = "ak:did_core:web:directory.acme.example";
const TARGET_REALM_ID: &str = "ak:realm:Aepgr15HbtERKfqPAh9SrfWBdihSvX_c94JvujvBS2f-";
const HANDLE: &str = "alice:acme.example";

pub async fn handle_to_join_e2e_run() -> Result<()> {
    let now = timestamp("2026-08-31T00:00:00.000Z")?;
    let account_a = account(STATION_A)?;
    let account_b = account(STATION_B)?;
    let claim = verified_claim(account_a.clone(), now)?;
    let trusted_verifiers = [DidCoreId::new(ISSUER_ID)?];

    claim
        .validate_remote_resolution(
            Some(TARGET_REALM_ID),
            Some(&account_a),
            &trusted_verifiers,
            now,
        )
        .context("exact Station account must resolve")?;
    ensure!(
        claim
            .validate_remote_resolution(
                Some(TARGET_REALM_ID),
                Some(&account_b),
                &trusted_verifiers,
                now,
            )
            .is_err(),
        "same principal at another Station must not resolve as the same account"
    );

    let payload = MembershipPayload::join(
        RealmId::new(TARGET_REALM_ID)?,
        ActorId::account(account_a.clone()),
        "resolved exact account",
    )
    .to_value()?;
    ensure!(
        payload["member_actor_id"]
            == serde_json::json!({"kind": "account", "account_id": account_a}),
        "membership must carry the complete account actor"
    );
    ensure!(
        payload.get("delivery_status").is_none() && payload.get("delivery_binding").is_none(),
        "membership routing must not be duplicated in delivery-binding fields"
    );

    let actor: ActorId = serde_json::from_value(payload["member_actor_id"].clone())?;
    ensure!(
        actor
            .fixed_route_service_id()
            .is_some_and(|station| station.as_str() == STATION_A)
    );
    ensure!(actor.signing_principal_id().unwrap().as_str() == PRINCIPAL_ID);
    Ok(())
}

fn account(station_id: &str) -> Result<AccountId> {
    Ok(AccountId::new(
        DidCoreId::new(PRINCIPAL_ID)?,
        DidCoreId::new(station_id)?,
    ))
}

fn verified_claim(subject_account_id: AccountId, now: Timestamp) -> Result<HandleClaim> {
    Ok(crate::fixture_verified_handle_claim(
        HANDLE,
        subject_account_id,
        DidCoreId::new(ISSUER_ID)?,
        Some(TARGET_REALM_ID.to_owned()),
        now - SignedDuration::from_mins(1),
        Some(now + SignedDuration::from_hours(1)),
    )?)
}

fn timestamp(value: &str) -> Result<Timestamp> {
    Ok(value.parse::<arkret_canonical::Timestamp>()?)
}
