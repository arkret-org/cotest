//! Prove and retain the origin's exact replacement census before rekey.
use anyhow::{Result, ensure};
use arkret_models_crypto::{
    ContentRecoveryInventory, ContentRecoveryInventoryEntry, ContentRecoveryScopeCleanupRequestBody,
};

use crate::harness::{CanonicalJsonBody as _, TestActorClient};

pub(crate) async fn reconcile_participating_scope(
    client: &TestActorClient,
    inventory: &ContentRecoveryInventory,
    entry: &ContentRecoveryInventoryEntry,
) -> Result<()> {
    let mut nonce = [0_u8; 32];
    getrandom::fill(&mut nonce).map_err(anyhow::Error::msg)?;
    let request = ContentRecoveryScopeCleanupRequestBody {
        authorization_event_ref: inventory.replacement.authorization_event_ref.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)?,
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: arkret_canonical::base64url_encode(nonce),
    };
    let response = client
        .post(arkret_wire::PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP)
        .canonical_json(&request)?
        .send()
        .await?;
    let status = response.status();
    let problem: arkret_wire::Problem = response.json().await?;
    // A still-eligible participant follows rekey. The accepted replacement
    // census and fences survive this deterministic narrow retirement refusal.
    ensure!(
        status == reqwest::StatusCode::CONFLICT
            && problem.code() == arkret_wire::ErrorCode::FAILED_PRECONDITION,
        "participating scope did not retain its signed replacement relation: {status} {} {:?}",
        problem.code(),
        problem.detail
    );
    let repeated = client
        .post(arkret_wire::PATH_SELF_MLS_RECOVERY_SCOPE_CLEANUP)
        .canonical_json(&request)?
        .send()
        .await?;
    ensure!(
        repeated.status() == status
            && repeated.json::<arkret_wire::Problem>().await?.code() == problem.code(),
        "exact scope reconciliation changed its outcome"
    );
    Ok(())
}
