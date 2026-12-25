//! Phase 8 — `/_arkret/self/blob/{upload,get}`.
//!
//! Confirms that a sha-mismatch upload is rejected with the operation's
//! registered `blob_digest_mismatch` (`422`), then runs the
//! happy-path upload + range GET. The returned `blob_ref` is consumed by the
//! range GET in the same phase, so no state escapes.

use anyhow::Result;
use reqwest::StatusCode;

use crate::harness::{ArkretServer, expect_api_error, expect_json, expect_text};

pub async fn run(server: &ArkretServer, token: &str) -> Result<()> {
    sha_mismatch_is_rejected(server, token).await?;
    upload_then_range_get(server, token).await?;
    Ok(())
}

async fn sha_mismatch_is_rejected(server: &ArkretServer, token: &str) -> Result<()> {
    // operations-error-mapping: `ak.self.blob.command.upload.v1` names
    // `blob_digest_mismatch`, whose registry status is 422.
    expect_api_error(
        server
            .http()
            .post(server.url("/_arkret/self/blobs/upload"))
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .bearer_auth(token)
            .multipart(
                crate::scenarios::delivery_media::blob_upload_form(
                    b"encrypted-bytes",
                    "text/plain",
                )?
                .text(
                    "content_digest",
                    "sha256:deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                ),
            ),
        StatusCode::UNPROCESSABLE_ENTITY,
        "blob_digest_mismatch",
    )
    .await?;
    Ok(())
}

async fn upload_then_range_get(server: &ArkretServer, token: &str) -> Result<()> {
    let blob = expect_json(
        server
            .http()
            .post(server.url("/_arkret/self/blobs/upload"))
            .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
            .bearer_auth(token)
            .multipart(crate::scenarios::delivery_media::blob_upload_form(
                b"encrypted-bytes",
                "text/plain",
            )?),
        StatusCode::OK,
    )
    .await?;
    assert_eq!(blob["size_bytes"], 15);
    assert_eq!(
        blob["blob_ref"].as_str().unwrap(),
        arkret_wire::BlobRef::from_bytes(b"encrypted-bytes").as_str()
    );

    let range = expect_text(
        server
            .http()
            .get(server.url(&format!(
                "/_arkret/self/blobs/{}?purpose=message.attachment",
                blob["blob_ref"].as_str().unwrap()
            )))
            .bearer_auth(token)
            .header("range", "bytes=0-8"),
        StatusCode::PARTIAL_CONTENT,
    )
    .await?;
    assert_eq!(range, "encrypted");
    Ok(())
}
