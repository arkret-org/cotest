//! Deterministic contracts for exact-account membership, message content and
//! blind wakeups. These checks use SDK types without starting a service.

use anyhow::{Context, Result, ensure};
use arkret_models_collaboration::events_payloads::{
    CONTENT_KIND_TEXT, ContentBlock, MessageCreatePayload,
};
use arkret_push::blind_payload_sanitizer::{sanitize_blind_payload, sanitize_blind_payload_strict};
use arkret_wire::StrandId;
use serde_json::{Value, json};

const STRAND_ID: &str = "ak:strand:AT3ARBdH1FM6GjXK9ulTx-YMvQOXys39dlUzZV6KyID9";
const PUSH_TARGET_ID: &str = "ak:pseudonym:push:kosc9iQ4gVct1OB-b6X364WIFIsJFVbVzn7BMBs1sm8";

/// Gating: none. Pure SDK/type contract surface over the handle-to-membership
/// chain; no binaries, no database, no network.
/// Issue: T3.5 (Handle → Join)
/// Tier: contract
#[tokio::test]
async fn handle_to_join_e2e() -> Result<()> {
    cotest::scenarios::handle_to_join_e2e::handle_to_join_e2e_run().await
}

#[test]
fn strand_message_content_round_trips() -> Result<()> {
    let message = MessageCreatePayload::with_content(
        StrandId::new(STRAND_ID)?,
        "discussion",
        ContentBlock::text("hello from exact Station account"),
    )
    .to_value()?;
    ensure!(
        message["content"]["kind"] == CONTENT_KIND_TEXT,
        "message content must be an ak.content.text block, got {}",
        message["content"]["kind"]
    );
    ensure!(
        message["content"]["body"] == "hello from exact Station account",
        "message content body must round-trip verbatim, got {}",
        message["content"]["body"]
    );
    ensure!(
        message["track_name"] == "discussion",
        "message must keep its track name, got {}",
        message["track_name"]
    );

    Ok(())
}

#[test]
fn blind_wakeup_rejects_stable_identifiers() -> Result<()> {
    // The strict blind wakeup requires the pairwise target and coarse wakeup kind.
    let blind = json!({
        "push_target_id": PUSH_TARGET_ID,
        "wakeup_kind": "message"
    });
    sanitize_blind_payload(&blind).context("blind wakeup payload")?;
    sanitize_blind_payload_strict(&blind).context("strict blind wakeup payload")?;

    for forbidden in ["realm_id", "space_id", "strand_id", "event_id", "actor_id"] {
        let mut leaked = blind.clone();
        leaked[forbidden] = Value::String("stable-protocol-identifier".to_owned());
        ensure!(
            sanitize_blind_payload(&leaked).is_err(),
            "blind push must reject {forbidden}"
        );
    }
    Ok(())
}
