//! In-process fixture construction and observations of private PostgreSQL state.
//! These checks supplement process evidence. They cannot prove HTTP authorization,
//! handoff delivery or a successful user operation. Scenarios must exercise the
//! actual running Station independently before claiming protocol conformance.
use std::sync::Arc;

use anyhow::{Result, ensure};
use arkret_models_identity::AccountDeviceSignerEvidence;
use arkret_models_kernel::authority_commit::PrivateHandoffManifest;
use coland_services::authority_commit::AuthorityCommitApplication;
use coland_services::persistence::PersistenceHandle;
use coland_storage::AuditStore as _;
use coland_storage_postgres::{
    Db, PgAuditStore, PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPersistenceStore,
    PgRetentionTombstoneStore, PoolTuning,
};
use serde_json::Value;

pub(crate) async fn actor_audit(url: &str, actor: &str) -> Result<Vec<Value>> {
    let db = Db::connect(url, PoolTuning::default()).await?;
    Ok(PgAuditStore { pool: db.pool }.list_for_actor(actor).await?)
}

/// Private archive transfer is an operator fixture, separate from the
/// Station's live authority and event admission ports.
#[async_trait::async_trait]
pub(crate) trait PrivateArchive {
    async fn export_management_private_state(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> coland_storage::PersistenceResult<(PrivateHandoffManifest, Vec<u8>)>;
    async fn import_management_private_state(
        &self,
        manifest: &PrivateHandoffManifest,
        bytes: &[u8],
    ) -> coland_storage::PersistenceResult<()>;
    async fn export_pcr_private_state(
        &self,
        holder: &arkret_wire::AccountId,
    ) -> coland_storage::PersistenceResult<(PrivateHandoffManifest, Vec<u8>)>;
}

#[async_trait::async_trait]
impl PrivateArchive for PgAuthorityCommitStore {
    async fn export_management_private_state(
        &self,
        realm: &arkret_wire::RealmId,
    ) -> coland_storage::PersistenceResult<(PrivateHandoffManifest, Vec<u8>)> {
        PgAuthorityCommitStore::export_management_private_state(self, realm).await
    }
    async fn import_management_private_state(
        &self,
        manifest: &PrivateHandoffManifest,
        bytes: &[u8],
    ) -> coland_storage::PersistenceResult<()> {
        PgAuthorityCommitStore::import_management_private_state(self, manifest, bytes).await
    }
    async fn export_pcr_private_state(
        &self,
        holder: &arkret_wire::AccountId,
    ) -> coland_storage::PersistenceResult<(PrivateHandoffManifest, Vec<u8>)> {
        PgAuthorityCommitStore::export_pcr_private_state(self, holder).await
    }
}

pub(crate) async fn authority(
    url: &str,
) -> Result<impl coland_storage::AuthorityCommitStore + PrivateArchive + 'static> {
    let db = Db::connect(url, PoolTuning::default()).await?;
    Ok(PgAuthorityCommitStore { pool: db.pool })
}

pub(crate) async fn retention(
    url: &str,
) -> Result<impl coland_storage::RetentionTombstoneStore + 'static> {
    let db = Db::connect(
        url,
        PoolTuning {
            delivery_acquire_timeout_ms: None,
            delivery_max_concurrent: None,
            max_size: Some(1),
            acquire_timeout_seconds: Some(10),
        },
    )
    .await?;
    Ok(PgRetentionTombstoneStore { pool: db.pool })
}

pub(crate) async fn seed_writer(
    url: &str,
) -> Result<(
    AuthorityCommitApplication,
    impl coland_storage::EventCommitUnitOfWork + 'static,
)> {
    let db = Db::connect(url, PoolTuning::default()).await?;
    let pool = db.pool;
    let application = AuthorityCommitApplication::new(
        PersistenceHandle::new(Arc::new(PgPersistenceStore::new(pool.clone()))),
        0,
    );
    Ok((application, PgEventCommitUnitOfWork::new(pool)))
}
pub(crate) async fn import_private_database(source: &str, destination: &str) -> Result<()> {
    let source = source.to_owned();
    let destination = destination.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut own=postgres::Client::connect(&destination,postgres::NoTls)?;
        let mut rows=Vec::new();
        for table in ["device_inventory_station","devices","service_identity","webvh_documents","webvh_log_events"] {
            rows.push((table,own.query(&format!("SELECT to_jsonb(r) FROM {table} r"),&[])?.into_iter().map(|r|r.get::<_,serde_json::Value>(0)).collect::<Vec<_>>()));
        }
        drop(own);
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("private-handoff.dump");
        // The incoming Station retains its own Tus volume and marker across
        // Realm handoff. Never replace the binding with the outgoing mount.
        let dump = std::process::Command::new(
            std::env::var_os("COTEST_PG_DUMP").unwrap_or_else(|| "pg_dump".into()),
        )
        .args([
            "--clean", "--if-exists", "--no-owner", "--no-privileges",
            "--exclude-table=public.tus_staging_volume", "--file",
        ])
        .arg(&path)
        .arg(&source)
        .output()?;
        ensure!(dump.status.success(),"private pg_dump: {}",String::from_utf8_lossy(&dump.stderr));
        let restore=std::process::Command::new(std::env::var_os("COTEST_PSQL").unwrap_or_else(|| "psql".into())).args(["--single-transaction","--set=ON_ERROR_STOP=1","--file"]).arg(&path).arg(&destination).output()?;
        temp.close()?;
        ensure!(restore.status.success(),"private psql import: {}",String::from_utf8_lossy(&restore.stderr));
        let mut own=postgres::Client::connect(&destination,postgres::NoTls)?;
        let mut txn=own.transaction()?;
        txn.execute("DELETE FROM service_identity",&[])?;
        txn.execute("DELETE FROM devices",&[])?;
        txn.execute("DELETE FROM device_inventory_station",&[])?;
        for (table,records) in rows {
            for record in records {
                txn.execute(&format!("INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table},$1) ON CONFLICT DO NOTHING"),&[&record])?;
            }
        }
        txn.commit()?;
        Ok(())
    }).await?
}
pub(crate) async fn require_stored_receipt(url: String, request_hash: String) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut client = postgres::Client::connect(&url, postgres::NoTls)?;
        let count: i64 = client.query_one("SELECT count(*) FROM idempotency_keys WHERE operation='ak.peer.events.command.submit.v1' AND request_hash=$1 AND response_body->'outcome'->>'status'='stored'", &[&request_hash])?.get(0);
        ensure!(count == 1, "matching original Stored receipt must still exist");
        Ok(())
    }).await??;
    Ok(())
}
pub(crate) async fn stored_witness(
    database: &str,
    id: String,
) -> Result<AccountDeviceSignerEvidence> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let value: Value = db.query_one(
            "SELECT successor_device_evidence_json FROM canonical_events WHERE envelope->>'event_id'=$1 AND state='committed'", &[&id],
        )?.get(0);
        Ok(serde_json::from_value(value)?)
    }).await?
}
pub(crate) async fn stored_endpoint_bundle(
    database: &str,
    id: &arkret_wire::EndpointBundleRef,
) -> Result<arkret_wire::EndpointAuthBundleEntry> {
    let database = database.to_owned();
    let id = id.as_str().to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let value: Value = db
            .query_one(
                "SELECT original FROM endpoint_authority_bundles WHERE endpoint_bundle_ref=$1 \
                 UNION SELECT original FROM endpoint_remote_bundles WHERE endpoint_bundle_ref=$1",
                &[&id],
            )?
            .get(0);
        Ok(serde_json::from_value(value)?)
    })
    .await?
}
