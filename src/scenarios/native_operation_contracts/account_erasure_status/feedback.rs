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
    bytes: String,
}

fn database(target: &Deployment) -> Result<String> {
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
               THEN NEW.next_attempt_at = 4102444800000;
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
                   AND payload_json::jsonb#>>'{trigger,account_status_record_id}'=$1",
                &[&trigger],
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
            "DROP TRIGGER defer_account_feedback ON federation_outbox;
                          DROP FUNCTION defer_account_feedback()",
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
