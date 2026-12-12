//! Private operational restore for the ordinary MLS Realm in the handoff scenario.
use std::path::Path;

use anyhow::{Context, Result, ensure};
use postgres::{Client, IsolationLevel, NoTls, Transaction};

use super::{ArkretServer, StreamCommit};

const REALM: &str = "current_setting('cotest.handoff_realm')";
const ORIGINALS: &str = "SELECT c.commit_id FROM stream_commits c WHERE c.realm_id=@realm AND c.stream_ref->>'kind'='realm'";
/// Both harness-owned databases belong to the participants in the signed transfer.
/// The ordinary member replica, device inventory and personal Realms have separate custody.
pub(super) async fn install(
    old: &ArkretServer,
    new: &ArkretServer,
    change: &StreamCommit,
) -> Result<()> {
    let source = old
        .owned_database_url()
        .context("outgoing database")?
        .to_owned();
    let destination = new
        .owned_database_url()
        .context("incoming database")?
        .to_owned();
    let source_blobs = old
        .owned_object_store_root()
        .context("outgoing blob store")?;
    let destination_blobs = new
        .owned_object_store_root()
        .context("incoming blob store")?;
    let realm = change.stream_ref.require_realm_id()?.to_string();
    let cut = change.commit_id.to_string();
    let outgoing = old.service_id().to_string();
    let incoming = new.service_id().to_string();
    tokio::task::spawn_blocking(move || {
        let mut source = Client::connect(&source, NoTls)?;
        let mut destination = Client::connect(&destination, NoTls)?;
        let mut src = source.build_transaction().read_only(true)
            .isolation_level(IsolationLevel::RepeatableRead).start()?;
        let mut dst = destination.transaction()?;
        for tx in [&mut src, &mut dst] {
            tx.query_one("SELECT set_config('cotest.handoff_realm',$1,true)", &[&realm])?;
        }
        let authorized: bool = src.query_one("SELECT EXISTS(SELECT 1 FROM stream_commits c
            JOIN canonical_events e ON e.pk=c.event_pk JOIN ordinary_realm_bootstrap_units b ON b.realm_id=c.realm_id
            JOIN realm_authorities a ON a.realm_id=c.realm_id AND a.generation=c.governance_generation
            WHERE c.realm_id=$1 AND c.commit_id=$2 AND a.service_id=$3 AND current_device_inventory_station()=$3
              AND e.state='committed' AND e.kind='ak.realm.governance_station.change'
              AND e.envelope#>>'{payload,new_governance_station_id}'=$4
              AND NOT EXISTS(SELECT 1 FROM stream_commits n WHERE n.stream_key=c.stream_key AND n.stream_position>c.stream_position))",
            &[&realm,&cut,&outgoing,&incoming])?.get(0);
        let destination_matches: bool = dst.query_one("SELECT current_device_inventory_station() IS NOT DISTINCT FROM $1::text", &[&incoming])?.get(0);
        ensure!(authorized && destination_matches, "frozen ordinary Realm transfer participants or source head differ");
        copy_public_material(&mut src, &mut dst, &source_blobs, &destination_blobs)?;
        copy_table(&mut src, &mut dst, "canonical_realms", "SELECT * FROM canonical_realms WHERE wire_id=@realm", false)?;
        copy_table(&mut src, &mut dst, "canonical_events", "SELECT e.* FROM canonical_events e JOIN stream_commits c ON c.event_pk=e.pk WHERE c.realm_id=@realm AND c.stream_ref->>'kind'='realm' AND e.state='committed'", false)?;
        copy_table(&mut src, &mut dst, "stream_commits", "SELECT * FROM stream_commits WHERE realm_id=@realm AND stream_ref->>'kind'='realm'", false)?;
        for table in ["agent_producer_signer_keys", "forwarded_producer_device_evidence"] {
            copy_table(&mut src, &mut dst, table, &format!("SELECT * FROM {table} WHERE commit_id IN ({ORIGINALS})"), false)?;
        }
        // Transfer only the verification material of the original Account Device signers.
        let evidence = format!("SELECT a.commit_id,e.evidence_ref,e.authorization_commit_id,e.evidence_json
            FROM account_device_committed_evidence a JOIN account_device_signer_evidence e USING(evidence_ref)
            WHERE a.commit_id IN ({ORIGINALS})
            UNION SELECT * FROM realm_account_device_evidence WHERE commit_id IN ({ORIGINALS})");
        copy_table(&mut src, &mut dst, "realm_account_device_evidence", &evidence, false)?;
        copy_table(&mut src, &mut dst, "ordinary_realm_bootstrap_units", "SELECT * FROM ordinary_realm_bootstrap_units WHERE realm_id=@realm", false)?;
        for table in [
            "realm_authorities", "realm_meta", "realm_bootstrap_current_states",
            "realm_authority_root_current_states", "realm_policy_bundle_current_states",
            "realm_set_default_strand_current_states", "strand_current_states",
            "capability_grant_current_states", "member_state_current_states",
        ] {
            copy_table(&mut src, &mut dst, table, &format!("SELECT * FROM {table} WHERE realm_id=@realm"), true)?;
        }
        copy_table(&mut src, &mut dst, "mls_group_current_states", "SELECT * FROM mls_group_current_states WHERE realm_id=@realm AND scope_key::jsonb=jsonb_build_object('kind','realm','realm_id',@realm)", true)?;
        src.commit()?;
        dst.commit()?;
        Ok(())
    }).await?
}

fn copy_public_material(
    src: &mut Transaction<'_>,
    dst: &mut Transaction<'_>,
    source: &Path,
    destination: &Path,
) -> Result<()> {
    // A Genesis may reference a local upload made before its Realm was known.
    // The committed publication grants custody of the two public byte strings.
    let query = format!(
        "SELECT (e.envelope->'actor_id')::text,c.committed_at::text,refs.id,
            b.sha256,b.storage_key,b.size_bytes
        FROM stream_commits c JOIN canonical_events e ON e.pk=c.event_pk
        CROSS JOIN LATERAL (VALUES (e.envelope#>>'{{payload,group_info_ref}}'),
                                   (e.envelope#>>'{{payload,ratchet_tree_ref}}')) refs(id)
        LEFT JOIN blobs b ON b.id=refs.id AND NOT b.redacted AND b.storage_backend='local'
        WHERE c.realm_id={REALM} AND c.stream_ref->>'kind'='realm' AND e.state='committed'
          AND e.kind IN ('ak.mls.genesis','ak.mls.commit') ORDER BY c.stream_position,refs.id"
    );
    for row in src.query(&query, &[])? {
        let actor: arkret_wire::ActorId = serde_json::from_str(row.get(0))?;
        let at: String = row.get(1);
        let id: String = row
            .try_get(2)
            .context("signed MLS publication lacks a Blob reference")?;
        let digest: String = row
            .try_get(3)
            .context("a signed MLS Blob is absent or redacted")?;
        let key: String = row.get(4);
        let size: i64 = row.get(5);
        ensure!(
            digest.len() == 64
                && digest.bytes().all(|b| b.is_ascii_hexdigit())
                && key == format!("sha256/{digest}"),
            "invalid native MLS blob address"
        );
        let source_path = source.join(&key);
        let limit = arkret_models_collaboration::mls_group_state_material::MLS_GROUP_STATE_MATERIAL_MAX_RESPONSE_BYTES;
        ensure!(
            (0..=i64::from(limit)).contains(&size)
                && source_path.metadata()?.len() == u64::try_from(size)?,
            "published MLS Blob exceeds its declared size or material budget"
        );
        let bytes = std::fs::read(source_path)?;
        ensure!(
            arkret_canonical::sha256_hex(&bytes) == digest,
            "outgoing MLS material digest mismatch"
        );
        let reference = arkret_wire::BlobRef::new(id.clone()).map_err(anyhow::Error::msg)?;
        let address =
            arkret_models_collaboration::mls_group_state_material::material_digest_from_ref(
                &reference,
            )?;
        arkret_canonical::canonical::verify_digest(&bytes, address.as_str())?;
        ensure!(
            i64::try_from(bytes.len())? == size,
            "incorrect published MLS Blob size"
        );
        let path = destination.join(&key);
        if path.exists() {
            ensure!(
                std::fs::read(path)? == bytes,
                "incoming MLS material digest mismatch"
            );
        } else {
            let parent = path.parent().context("incoming blob directory")?;
            std::fs::create_dir_all(parent)?;
            let mut file = tempfile::NamedTempFile::new_in(parent)?;
            std::io::Write::write_all(&mut file, &bytes)?;
            file.as_file().sync_all()?;
            file.persist_noclobber(path)?;
        }
        // Use the same Realm-bound metadata as a carried MLS publication. The
        // original upload's filename, ACL and unrelated account data stay local.
        dst.execute(&format!("INSERT INTO blobs
            (id,sha256,media_type,uploaded_by,realm_id,size_bytes,storage_backend,storage_key,created_at)
            VALUES ($1,$2,'application/octet-stream',$3,{REALM},$4,'local',$5,$6::text::timestamptz)
            ON CONFLICT(id) DO NOTHING"), &[&id,&digest,&actor.signing_principal_id().as_str(),&size,&key,&at])?;
        let readable: bool = dst.query_one("SELECT EXISTS(SELECT FROM blobs WHERE id=$1
            AND NOT redacted AND sha256=$2 AND size_bytes=$3 AND storage_backend='local' AND storage_key=$4)",
            &[&id,&digest,&size,&key])?.get(0);
        ensure!(readable, "incoming store has conflicting MLS Blob metadata");
    }
    Ok(())
}

// COPY preserves SQL NULL, JSON null, bytea and exact timestamps. Surrogate keys are local.
fn copy_table(
    src: &mut Transaction<'_>,
    dst: &mut Transaction<'_>,
    table: &str,
    select: &str,
    current: bool,
) -> Result<()> {
    let stage = "pg_temp.handoff_stage";
    dst.batch_execute(&format!(
        "CREATE TEMP TABLE handoff_stage ON COMMIT DROP AS SELECT * FROM {table} WITH NO DATA"
    ))?;
    let export = format!(
        "COPY ({}) TO STDOUT (FORMAT binary)",
        select.replace("@realm", REALM)
    );
    let mut out = src
        .copy_out(&export)
        .with_context(|| format!("read {table}"))?;
    let mut input = dst.copy_in(&format!("COPY {stage} FROM STDIN (FORMAT binary)"))?;
    std::io::copy(&mut out, &mut input)?;
    input.finish()?;
    let rows = dst.query(
        "SELECT quote_ident(a.attname),a.attnum=ANY(i.indkey) FROM pg_attribute a
        JOIN pg_index i ON i.indrelid=a.attrelid AND i.indisprimary
        WHERE a.attrelid=to_regclass($1) AND a.attnum>0 AND NOT a.attisdropped
        AND a.attidentity='' AND a.attgenerated='' ORDER BY a.attnum",
        &[&table],
    )?;
    let columns: Vec<String> = rows.iter().map(|r| r.get(0)).collect();
    ensure!(!columns.is_empty(), "missing columns for {table}");
    let conflict = match table {
        "canonical_events" => {
            dst.batch_execute(&format!("UPDATE {stage} s SET realm_pk=(SELECT pk FROM canonical_realms WHERE wire_id=s.realm_id)"))?;
            "ON CONFLICT(id) DO UPDATE SET state=EXCLUDED.state,committed_at=EXCLUDED.committed_at,rejection_reason=NULL
                WHERE canonical_events.state='queued' AND canonical_events.canonical_bytes=EXCLUDED.canonical_bytes".to_owned()
        }
        "stream_commits" => {
            dst.batch_execute(&format!("UPDATE {stage} s SET event_pk=(SELECT e.pk FROM canonical_events e
                WHERE e.realm_id=s.realm_id AND e.envelope->>'event_id'=s.commit_json->>'event_ref')"))?;
            let missing: bool = dst
                .query_one(
                    &format!("SELECT EXISTS(SELECT FROM {stage} WHERE event_pk IS NULL)"),
                    &[],
                )?
                .get(0);
            ensure!(!missing, "shared frozen Commit has no incoming Event");
            "ON CONFLICT(commit_id) DO UPDATE SET event_pk=EXCLUDED.event_pk WHERE stream_commits.event_pk IS NULL AND stream_commits.commit_json=EXCLUDED.commit_json".to_owned()
        }
        _ if current => {
            let keys: Vec<&str> = rows
                .iter()
                .zip(&columns)
                .filter(|(r, _)| r.get::<_, bool>(1))
                .map(|(_, name)| name.as_str())
                .collect();
            let values: Vec<String> = columns
                .iter()
                .filter(|name| !keys.contains(&name.as_str()))
                .map(|name| format!("{name}=EXCLUDED.{name}"))
                .collect();
            format!(
                "ON CONFLICT ({}) DO UPDATE SET {}",
                keys.join(","),
                values.join(",")
            )
        }
        _ => "ON CONFLICT DO NOTHING".to_owned(),
    };
    let projection = columns.join(",");
    dst.batch_execute(&format!("INSERT INTO {table} ({projection}) SELECT {projection} FROM {stage} {conflict}; DROP TABLE {stage}"))
        .with_context(||format!("install {table}"))?;
    Ok(())
}
