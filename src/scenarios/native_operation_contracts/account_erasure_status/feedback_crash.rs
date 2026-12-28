//! Exercise the durable completion -> enqueue gap with the real receiver.
//! No receipt, worker phase or outbox row is supplied by the harness.
use std::time::{Duration, Instant};

use arkret_models_kernel::account_status::AccountStatusRecord;
use arkret_models_kernel::governance::erasure::{
    ErasureReceiptPackage, ErasureStorageBoundary, account_erasure_receipt_id,
};

use super::*;

pub(super) struct Gate {
    pid: i32,
    release: std::sync::mpsc::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}

impl Gate {
    pub(super) async fn arm(target: &Deployment) -> Result<Self> {
        let url = feedback::database(target)?;
        let (ready, acquired) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let task = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            // Session lock in this disposable database, with no open
            // transaction, business row locks or pooled connection.
            let row = db.query_one(
                "SELECT pg_backend_pid(), pg_try_advisory_lock(2206, 1228)",
                &[],
            )?;
            ensure!(
                row.get::<_, bool>(1),
                "feedback crash gate already occupied"
            );
            ready
                .send(row.get::<_, i32>(0))
                .map_err(|_| anyhow::anyhow!("feedback observer cancelled"))?;
            // The sole Sender is owned by Gate. Dropping it on any error or
            // cancellation disconnects this wait and closes the PG session.
            released
                .recv_timeout(Duration::from_secs(240))
                .context("feedback crash gate not released in time")?;
            ensure!(
                db.query_one("SELECT pg_advisory_unlock(2206, 1228)", &[])?
                    .get::<_, bool>(0)
            );
            Ok(())
        });
        let pid = match acquired.await {
            Ok(pid) => pid,
            Err(error) => {
                task.await??;
                anyhow::bail!("feedback lock initialization failed: {error}");
            }
        };
        Ok(Self { pid, release, task })
    }

    pub(super) async fn restart_at_insert(
        self,
        target: &mut Deployment,
        terminal: &AccountStatusRecord,
        resolution: &arkret_models_identity::AuthenticatedServiceResolution,
    ) -> Result<Checkpoint> {
        let process = target.station.native_process_identity()?;
        let before = observe_cut(target, terminal, Phase::Blocked(self.pid)).await?;
        // The outbox transaction is waiting inside BEFORE INSERT. Kill only
        // the owned process, preserving the same database and signing keys.
        target.station.stop_external_process().await?;
        self.release
            .send(())
            .map_err(|_| anyhow::anyhow!("feedback gate expired"))?;
        self.task.await??;
        let stopped = observe_cut(target, terminal, Phase::Stopped).await?;
        ensure!(
            before == stopped,
            "receipt custody changed at process death"
        );
        let package: ErasureReceiptPackage =
            serde_json::from_value(before["completion"]["response_body"]["package"].clone())?;
        transport::verify_package(&package, resolution)?;
        ensure!(
            before["issued"]["request_hash"] == package.computed_receipt_digest()?.as_str(),
            "local receipt lookup does not match the signed original"
        );
        target.station.start_external_process().await?;
        let restarted = target.station.native_process_identity()?;
        ensure!(
            process["pid"] != restarted["pid"]
                && process["origin"] == restarted["origin"]
                && process["sha256"] == restarted["sha256"],
            "receiver did not restart with the same executable and origin"
        );
        Ok(Checkpoint {
            before,
            package,
            process,
            restarted,
        })
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Blocked(i32),
    Stopped,
    Restarted,
}

/// Observe the exact feedback writer and all independently committed phases
/// in one SQL statement. The receiver has just one erasure trigger.
async fn observe_cut(
    target: &Deployment,
    terminal: &AccountStatusRecord,
    phase: Phase,
) -> Result<Value> {
    let url = feedback::database(target)?;
    let receiver = target.station.service_id();
    let actor = json!(arkret_wire::ActorId::service(receiver.clone()));
    let receipt = account_erasure_receipt_id(
        receiver,
        &terminal.account_status_record_id,
        ErasureStorageBoundary::AccountPrivateStore,
    );
    let lookup = format!("erasure-receipt:lookup:{receiver}:{receipt}");
    let trigger = terminal.account_status_record_id.to_string();
    let completion = format!("{trigger}:account_private_store:completed");
    let fanout = format!("{trigger}:account_private_store:fanout_enqueued");
    let account = json!(terminal.account_id);
    let authority = json!(terminal.account_authority_id);
    // Drop the receiver to stop polling even if the enclosing test is cancelled.
    let (observer, lifetime) = tokio::sync::oneshot::channel::<()>();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        db.batch_execute("SET statement_timeout = '5s'")?;
        let deadline = Instant::now() + Duration::from_secs(90);
        let holder = match phase { Phase::Blocked(pid) => pid, _ => 0 };
        loop {
            ensure!(!observer.is_closed(), "feedback observer cancelled");
            let row = db.query_opt(
                "SELECT to_jsonb(c), to_jsonb(l), f.response_body,
                    (SELECT count(*) FROM federation_outbox WHERE endpoint='/_arkret/peer/erasure-receipts'),
                    EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND NOT granted
                        AND classid=2206 AND objid=1228 AND objsubid=2
                        AND $5::int=ANY(pg_blocking_pids(pid)))
                 FROM idempotency_keys c
                 JOIN idempotency_keys l ON l.authenticated_actor=c.authenticated_actor AND l.operation=c.operation
                     AND l.idempotency_key=$3
                 LEFT JOIN idempotency_keys f ON f.authenticated_actor=c.authenticated_actor AND f.operation=c.operation
                     AND f.idempotency_key=$4
                 WHERE c.authenticated_actor=$1 AND c.operation='coland://internal/idempotency'
                    AND c.idempotency_key=$2",
                &[&actor, &completion, &lookup, &fanout, &holder],
            )?;
            if let Some(row) = row {
                let done: Value = row.get(0);
                let issued: Value = row.get(1);
                let enqueued: Option<Value> = row.get(2);
                let count: i64 = row.get(3);
                let waiting: bool = row.get(4);
                let body = &done["response_body"];
                let package = &body["package"];
                ensure!(done["response_status"] == 200 && issued["response_status"] == 200
                    && body["state"] == "completed" && body["account_id"] == account
                    && body["principal_id"] == account["principal_id"]
                    && body["storage_boundary"] == "account_private_store"
                    && body["receiver_id"] == actor["service_id"]
                    && body["account_authority_id"] == authority
                    && body["triggering_status_record_id"] == trigger
                    && package["trigger"]["account_status_record_id"] == trigger
                    && package["receipt_id"] == receipt
                    && package["scope"]["storage_boundary"] == body["storage_boundary"]
                    && package["outcome"] == "completed"
                    && package["issuer_id"] == actor["service_id"]
                    && package["subject"]["subject_ref"] == account["principal_id"]
                    && issued["response_body"]["package"] == *package
                    && issued["response_body"]["acceptance"]["status"] == "accepted"
                    && issued["response_body"]["acceptance"]["receipt_id"] == receipt
                    && issued["response_body"]["authorized_requester_id"] == authority,
                    "physical completion and issuer custody differ");
                let ready = match phase {
                    Phase::Blocked(_) | Phase::Stopped => {
                        ensure!(count == 0 && enqueued.is_none(), "feedback escaped the crash gate");
                        matches!(phase, Phase::Stopped) || waiting
                    }
                    Phase::Restarted => {
                        ensure!(count == 1, "receiver did not create exactly one feedback row");
                        if let Some(enqueued) = enqueued {
                            let mut expected = body.clone();
                            expected["state"] = json!("fanout_enqueued");
                            ensure!(enqueued == expected, "restarted worker changed its signed completion");
                            true
                        } else { false }
                    }
                };
                if ready {
                    return Ok(json!({"completion":done,"issued":issued}));
                }
            }
            ensure!(!matches!(phase,Phase::Stopped) && Instant::now() < deadline,
                "missing durable completion, blocked feedback writer or restart phase");
            std::thread::sleep(Duration::from_millis(50));
        }
    }).await?;
    drop(lifetime);
    result
}

pub(super) struct Checkpoint {
    before: Value,
    package: ErasureReceiptPackage,
    process: Value,
    restarted: Value,
}

impl Checkpoint {
    pub(super) async fn verify(
        self,
        target: &Deployment,
        terminal: &AccountStatusRecord,
        held: &feedback::Delivery,
    ) -> Result<Value> {
        let after = observe_cut(target, terminal, Phase::Restarted).await?;
        let original = arkret_canonical::canonical_json_string(&self.package)?;
        ensure!(
            self.before == after
                && held.package == self.package
                && held.bytes == original
                && held.key
                    == format!(
                        "ak:outbox:erasure-receipt:{}",
                        self.package.receipt.receipt_id
                    ),
            "feedback restart changed the completion, lookup, canonical bytes or delivery key"
        );
        println!(
            "[erasure-feedback] killed_before_enqueue=1 unchanged_signed_completion=1 recovered_outbox_rows=1"
        );
        Ok(json!({"before":self.process, "restarted":self.restarted,
            "completion":self.before["completion"]["response_body"],
            "custody_digest":arkret_canonical::canonical_sha256(&self.before)?,
            "recovered_custody_digest":arkret_canonical::canonical_sha256(&after)?,
            "payload_digest":arkret_canonical::sha256_digest(original.as_bytes()),
            "idempotency_key":held.key}))
    }
}
