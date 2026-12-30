//! Suspend only the receiver's signed feedback in its disposable outbox.
//! The real worker chooses the inventory, signs it and sends the original.
use arkret_models_kernel::account_status::AccountStatusRecord;
use arkret_models_kernel::governance::erasure::ErasureReceiptPackage;

use super::*;

#[derive(PartialEq)]
pub(super) struct Delivery {
    pub(super) key: String,
    pub(super) package: ErasureReceiptPackage,
    id: String,
    pub(super) bytes: String,
}

pub(super) fn database(target: &Deployment) -> Result<String> {
    Ok(target
        .station
        .owned_database_url()
        .context("receiver database")?
        .to_owned())
}

pub(super) async fn defer_delivery(target: &Deployment) -> Result<()> {
    let url = database(target)?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        postgres::Client::connect(&url, postgres::NoTls)?.batch_execute(
            "CREATE FUNCTION defer_account_feedback() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               IF NEW.endpoint = '/_arkret/peer/erasure-receipts'
                  AND NEW.payload_json::jsonb#>>'{trigger,kind}' = 'account_status_record'
               THEN
                 -- Only the old process encounters the exclusive test lock.
                 -- A backend may outlive its killed client. Never let that
                 -- backend finish an autocommit INSERT after the lock opens.
                 IF NOT pg_try_advisory_xact_lock_shared(2206, 1228) THEN
                   PERFORM pg_advisory_xact_lock_shared(2206, 1228);
                   RAISE EXCEPTION 'interrupted account feedback insert';
                 END IF;
                 NEW.next_attempt_at = 4102444800000;
               END IF;
               RETURN NEW;
             END $$;
             CREATE TRIGGER defer_account_feedback BEFORE INSERT ON federation_outbox
             FOR EACH ROW EXECUTE FUNCTION defer_account_feedback()",
        )?;
        Ok(())
    })
    .await?
}

pub(super) async fn wait_for_delivery(
    target: &Deployment,
    terminal: &AccountStatusRecord,
    delivered: bool,
) -> Result<Delivery> {
    wait_for_boundary(target, terminal, delivered, None).await
}

pub(super) async fn wait_for_boundary(
    target: &Deployment,
    terminal: &AccountStatusRecord,
    delivered: bool,
    boundary: Option<arkret_models_kernel::governance::erasure::ErasureStorageBoundary>,
) -> Result<Delivery> {
    let scope = boundary.map(|b| b.as_str());
    let url = database(target)?;
    let trigger = terminal.account_status_record_id.to_string();
    let origin = terminal.account_authority_id.to_string();
    let issuer = target.station.service_id().clone();
    tokio::task::spawn_blocking(move || -> Result<Delivery> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        let mut status = None;
        loop {
            if let Some(row) = db.query_opt(
                "SELECT id, idempotency_key, payload_json, state, peer_id, attempts,
                    next_attempt_at, last_http_status, last_error_code FROM federation_outbox
                 WHERE endpoint='/_arkret/peer/erasure-receipts'
                   AND payload_json::jsonb#>>'{trigger,account_status_record_id}'=$1
                   AND ($2::text IS NULL OR payload_json::jsonb#>>'{scope,storage_boundary}'=$2)",
                &[&trigger, &scope],
            )? {
                let state: String = row.get(3);
                let peer: String = row.get(4);
                ensure!(peer == origin, "feedback misdirected");
                if !delivered || state == "delivered" {
                    if !delivered {
                        ensure!(
                            matches!(state.as_str(), "pending" | "pending_route")
                                && row.get::<_, i32>(5) == 0
                                && row.get::<_, i64>(6) == 4102444800000,
                            "feedback escaped the controlled delay"
                        );
                    }
                    let bytes: String = row.get(2);
                    let package: ErasureReceiptPackage = serde_json::from_str(&bytes)?;
                    package.validate_bindings()?;
                    ensure!(package.receipt.issuer_id == issuer);
                    return Ok(Delivery {
                        id: row.get(0),
                        key: row.get(1),
                        package,
                        bytes,
                    });
                }
                status = Some((
                    state,
                    row.get::<_, Option<i32>>(7),
                    row.get::<_, Option<String>>(8),
                ));
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "feedback did not reach requested state: {status:?}"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })
    .await?
}

pub(super) async fn resume_delivery(target: &Deployment, held: &Delivery) -> Result<()> {
    let url = database(target)?;
    let id = held.id.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let mut tx = db.transaction()?;
        tx.batch_execute(
            "DROP TRIGGER IF EXISTS defer_account_feedback ON federation_outbox;
                          DROP FUNCTION IF EXISTS defer_account_feedback()",
        )?;
        ensure!(
            tx.execute(
                "UPDATE federation_outbox SET next_attempt_at=created_at
                            WHERE id=$1 AND attempts=0 AND next_attempt_at=4102444800000",
                &[&id]
            )? == 1
        );
        tx.commit()?;
        Ok(())
    })
    .await?
}

/// These two disposable Stations have exactly one erasure trigger. Inspect
/// every receipt destination, including extra rows with a different key or
/// payload. Retry state may change, but the row identity and bytes may not.
async fn outbound(
    station: &Deployment,
    peer: &Deployment,
    package: &ErasureReceiptPackage,
) -> Result<Value> {
    let url = database(station)?;
    let destination = peer.station.service_id().to_string();
    let expected = arkret_canonical::canonical_json_string(package)?;
    let key = format!("ak:outbox:erasure-receipt:{}", package.receipt.receipt_id);
    ensure!(&package.receipt.issuer_id == station.station.service_id());
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        // The source worker persists its completion just before enqueue.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            let row = db.query_opt(
                "SELECT id,peer_id,idempotency_key,payload_json FROM federation_outbox
                 WHERE endpoint='/_arkret/peer/erasure-receipts'",
                &[],
            )?;
            if let Some(row) = row {
                let id: String = row.get(0);
                let peer: String = row.get(1);
                let stored_key: String = row.get(2);
                let bytes: String = row.get(3);
                ensure!(
                    !id.is_empty() && peer == destination && stored_key == key && bytes == expected,
                    "receipt outbox substituted the issuer, destination, key or original"
                );
                return Ok(json!({"id":id,"peer_id":peer,"idempotency_key":stored_key,
                    "payload":serde_json::from_str::<Value>(&bytes)?}));
            }
            ensure!(
                std::time::Instant::now() < deadline,
                "missing receipt outbox original"
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    })
    .await?
}

pub(super) async fn routes(
    source: &Deployment,
    target: &Deployment,
    primary: &ErasureReceiptPackage,
    reply: &Delivery,
) -> Result<Value> {
    let origin = outbound(source, target, primary).await?;
    let receiver = outbound(target, source, &reply.package).await?;
    ensure!(receiver["id"] == reply.id && receiver["idempotency_key"] == reply.key);
    Ok(json!({"origin":origin,"receiver":receiver}))
}

pub(super) async fn origin_rows(source: &Deployment, reply: &Delivery) -> Result<Value> {
    let receipt = &reply.package.receipt;
    originals::receiver(&source.station, &receipt.issuer_id, &receipt.receipt_id).await
}

/// Re-submit the receiver's unmodified signed package to the origin using
/// its original outbox key. A new RFC 9421 signature is required per attempt.
pub(super) async fn replay(
    source: &Deployment,
    target: &Deployment,
    reply: &Delivery,
) -> Result<Value> {
    let before = origin_rows(source, reply).await?;
    let receipt = &reply.package.receipt;
    let accepted = json!({"status":"accepted","receipt_id":receipt.receipt_id});
    let lookup = format!(
        "erasure-receipt:lookup:{}:{}",
        receipt.issuer_id, receipt.receipt_id
    );
    let rows = before.as_array().context("origin feedback custody")?;
    ensure!(
        rows.len() == 2
            && rows.iter().any(
                |r| r["operation"] == "ak.peer.erasure_receipt.command.submit.v1"
                    && r["idempotency_key"] == reply.key
                    && r["response_body"] == accepted
            )
            && rows
                .iter()
                .any(|r| r["operation"] == "coland://internal/idempotency"
                    && r["idempotency_key"] == lookup
                    && r["response_body"]["acceptance"] == accepted
                    && r["response_body"]["package"] == json!(reply.package)),
        "origin did not retain the exact worker feedback and acknowledgement"
    );
    let mut first = None;
    for _ in 0..2 {
        let (bytes, outcome) = transport::post(
            &source.station,
            &target.station,
            "/_arkret/peer/erasure-receipts",
            &reply.package,
            &reply.key,
        )
        .await?;
        ensure!(
            outcome == accepted && first.as_ref().is_none_or(|original| original == &bytes),
            "feedback replay changed its accepted acknowledgement"
        );
        first = Some(bytes);
        ensure!(
            origin_rows(source, reply).await? == before,
            "feedback replay rewrote origin custody"
        );
    }
    Ok(before)
}
