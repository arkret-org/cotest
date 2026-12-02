//! Consent peers identify an Account by its principal and Station.

use anyhow::{Result, ensure};
use arkret_models_collaboration::events_payloads::consent::ConsentPeer;
use arkret_wire::{AccountId, ActorId, DidCoreId};
use ed25519_dalek::SigningKey;
const STATION_ID: &str = "ak:did_core:web:station.example";

#[test]
fn consent_peer_identity_is_isolated_by_station() -> Result<()> {
    let key = SigningKey::from_bytes(&[0x51; 32])
        .verifying_key()
        .to_bytes();
    let principal_id = DidCoreId::new(format!(
        "ak:did_core:key:{}",
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key)
    ))?;
    let account = ConsentPeer::Actor {
        actor_id: ActorId::account(AccountId::new(
            principal_id.clone(),
            DidCoreId::new(STATION_ID)?,
        )),
    };
    let other_station = ConsentPeer::Actor {
        actor_id: ActorId::account(AccountId::new(
            principal_id,
            DidCoreId::new("ak:did_core:web:other-station.example")?,
        )),
    };
    ensure!(
        account != other_station,
        "Consent collapsed distinct Accounts onto a principal"
    );
    ensure!(serde_json::from_value::<ConsentPeer>(serde_json::to_value(&account)?)? == account);
    Ok(())
}
