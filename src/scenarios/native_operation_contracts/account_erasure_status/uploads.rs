//! Inspect only this test Station's real tus files and its private upload ledger.
use reqwest::StatusCode;

use super::*;

const PENDING: &[u8] = b"first upload fragment";
const FINISHED: &[u8] = b"completed upload";

// A conflicting multipart body is staged in object storage before the
// metadata transaction rejects the change of transport branch.
const CONFLICT: &[u8] = b"\x89PNG\r\n\x1a\nnot an authorized avatar";

pub(super) struct Uploads {
    pending: String,
    done: String,
    before: Value,
}

async fn create(
    source: &Deployment,
    key: &str,
    bytes: &'static [u8],
    complete: bool,
) -> Result<String> {
    let declared = bytes.len() + usize::from(!complete);
    let reply = source
        .controller
        .post("/_arkret/self/blob/resumable")
        .header("Idempotency-Key", key)
        .header("Tus-Resumable", "1.0.0")
        .header("Upload-Length", declared.to_string())
        .header("Upload-Metadata", "encryption bnVsbA==")
        .header("Content-Type", "application/offset+octet-stream")
        .body(bytes)
        .send()
        .await?;
    ensure!(
        reply.status() == StatusCode::CREATED,
        "tus creation returned {}",
        reply.status()
    );
    let headers = reply.headers();
    ensure!(headers["upload-offset"].to_str()?.parse::<usize>()? == bytes.len());
    ensure!(headers.contains_key("arkret-blob-result") == complete);
    let location = reqwest::Url::parse(headers["location"].to_str()?)?;
    let id = location
        .path()
        .strip_prefix("/_arkret/self/blob/resumable/")
        .context("unexpected upload location")?;
    ensure!(id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()));
    Ok(id.to_owned())
}

pub(super) async fn prepare(source: &Deployment) -> Result<Uploads> {
    let key = uuid::Uuid::now_v7().to_string();
    let pending = create(source, &key, PENDING, false).await?;
    ensure!(
        create(source, &key, PENDING, false).await? == pending,
        "tus replay moved the resource"
    );
    let done = create(source, &uuid::Uuid::now_v7().to_string(), FINISHED, true).await?;
    ensure!(pending != done);

    let conflict = source
        .controller
        .post("/_arkret/self/blobs/upload")
        .header("Idempotency-Key", &key)
        .multipart(crate::scenarios::delivery_media::blob_upload_form(
            CONFLICT,
            "image/png",
        )?)
        .send()
        .await?;
    ensure!(
        conflict.status() == StatusCode::CONFLICT,
        "tus key accepted a different branch: {}",
        conflict.status()
    );
    let object = source
        .station
        .owned_blob_root()
        .context("owned storage")?
        .join("objects/sha256")
        .join(arkret_canonical::sha256_hex(CONFLICT));
    ensure!(
        std::fs::read(object)? == CONFLICT,
        "missing orphan test bytes"
    );
    let reference = arkret_wire::BlobRef::from_bytes(CONFLICT);
    let hidden = source
        .controller
        .get(&format!(
            "/_arkret/self/blobs/{reference}?purpose=profile_avatar"
        ))
        .send()
        .await?;
    ensure!(
        hidden.status() == StatusCode::NOT_FOUND,
        "an uncommitted object became an avatar: {}",
        hidden.status()
    );
    for key in [
        "accept-ranges",
        "content-range",
        "content-disposition",
        "digest",
    ] {
        ensure!(
            !hidden.headers().contains_key(key),
            "hidden object exposed {key}"
        );
    }
    let before = inspect(source, &pending, &done, false).await?;
    Ok(Uploads {
        pending,
        done,
        before,
    })
}

impl Uploads {
    pub(super) async fn erased(self, source: &Deployment) -> Result<Value> {
        let after = inspect(source, &self.pending, &self.done, true).await?;
        println!(
            "[erasure-uploads] exact_retry=1 cross_branch_conflict=1 orphan_avatar_hidden=1 reservations_erased=1 completions_erased=1 staged_files_erased=4"
        );
        Ok(json!({"before":self.before,"after":after}))
    }
}

async fn inspect(source: &Deployment, pending: &str, done: &str, erased: bool) -> Result<Value> {
    let actor = arkret_wire::ActorId::account(source.account.clone());
    let dir = source
        .station
        .owned_blob_root()
        .context("owned storage")?
        .join("resumable-uploads")
        .join(arkret_canonical::sha256_hex(
            actor.canonical_key()?.as_bytes(),
        ));
    let mut files = 0;
    for (id, body) in [(pending, PENDING), (done, FINISHED)] {
        let meta = dir.join(format!("{id}.json"));
        let part = dir.join(format!("{id}.bin"));
        if erased {
            ensure!(
                !meta.try_exists()? && !part.try_exists()?,
                "erasure retained a staged upload"
            );
        } else {
            let doc: Value = serde_json::from_slice(&std::fs::read(meta)?)?;
            ensure!(
                doc["created_by"] == json!(actor)
                    && doc["upload_id"] == id
                    && std::fs::read(part)? == body,
                "wrong staged owner or bytes"
            );
            files += 2;
        }
    }
    let (pending, done) = (pending.to_owned(), done.to_owned());
    let url = source
        .station
        .owned_database_url()
        .context("owned upload database")?
        .to_owned();
    let actor = actor.to_string();
    let row=tokio::task::spawn_blocking(move || ->Result<Value>{
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let orphan=arkret_wire::BlobRef::from_bytes(CONFLICT).to_string();
        Ok(db.query_one("SELECT jsonb_build_object(
            'keys',(SELECT count(*) FROM blob_creation_keys WHERE actor_id=$1 AND key_hash IN ($2,$3)),
            'pending',(SELECT count(*) FROM resumable_blob_reservations WHERE upload_id=$2 AND reserved_bytes=$4),
            'completed',(SELECT count(*) FROM resumable_blob_completions WHERE upload_id=$3 AND outcome->>'blob_ref'=$5),
            'reservations',(SELECT count(*) FROM resumable_blob_reservations WHERE upload_id IN ($2,$3)),
            'receipts',(SELECT count(*) FROM resumable_blob_completions WHERE upload_id IN ($2,$3)),
            'orphan_metadata',(SELECT count(*) FROM blobs WHERE id=$6))",
            &[&actor,&pending,&done,&((PENDING.len()+1) as i64),&arkret_wire::BlobRef::from_bytes(FINISHED).to_string(),&orphan])?.get(0))
    }).await??;
    let n = i32::from(!erased);
    ensure!(
        row == json!({"keys":2*n,"pending":n,"completed":n,"reservations":n,"receipts":n,"orphan_metadata":0}),
        "unexpected upload state: {row}"
    );
    Ok(json!({"files":files,"ledger":row}))
}
