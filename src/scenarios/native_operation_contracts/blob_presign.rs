//! Real classified blob, accepted policy and usable read-only native bearer URL.
use arkret_models_collaboration::objects::blob::{
    BlobPresignRequestBody, BlobPresignResponseBody, BlobUploadResponseBody,
};
use arkret_models_kernel::governance::erasure::{ErasureReceipt, ErasureReceiptProof};
use arkret_models_kernel::governance::realm_lifecycle::RealmAssetPrivacyPolicyPayload;
use arkret_wire::{ErrorCode, EventKind, RealmId};

use super::*;
use crate::harness::{expect_api_error, expect_json, send_recorded};
const SCOPE: [&str; 1] = ["ak.self.blob.command.presign.v1"];
const VECTORS: [&str; 2] = [
    "ak.vector.blob.presign_revocation_at_delivery.v1",
    "ak.vector.blob.direct_download.v1",
];

async fn policy(
    actor: &crate::harness::TestActorClient,
    realm: &RealmId,
    allowed: bool,
) -> Result<arkret_wire::CommittedEventFullView> {
    apply_download_policy(actor, realm, allowed, false).await
}

async fn apply_download_policy(
    actor: &crate::harness::TestActorClient,
    realm: &RealmId,
    allowed: bool,
    routing: bool,
) -> Result<arkret_wire::CommittedEventFullView> {
    let payload: RealmAssetPrivacyPolicyPayload = serde_json::from_value(
        json!({"value":{"direct_download_allowed":allowed,"routing_unlinkability_required":routing,"client_digest_check_required":true}}),
    )?;
    let event = actor
        .author_realm_setting(
            realm.as_str(),
            "asset_privacy_policy",
            (serde_json::to_value(payload)?)["value"].clone(),
        )
        .await?;
    let account = event
        .actor_id
        .as_account_id()
        .context("native policy owner Account")?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        actor,
        account,
        &actor.device_id,
        &event,
    )
    .await?;
    crate::scenarios::mls_lifecycle_live::accepted_full_view(actor, &event.event_id).await
}
async fn originals(database: &str, blob: &str) -> Result<Value> {
    let database = database.to_owned();
    let blob = blob.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let record: Value = db
            .query_one("SELECT to_jsonb(b) FROM blobs b WHERE id=$1", &[&blob])?
            .get(0);
        Ok(json!({"blob":record}))
    })
    .await?
}

async fn deny_presigned_download(http: &reqwest::Client, url: &reqwest::Url) -> Result<()> {
    for (method, range) in [
        (reqwest::Method::GET, None),
        (reqwest::Method::HEAD, None),
        (reqwest::Method::GET, Some("bytes=0-3")),
    ] {
        let head = method == reqwest::Method::HEAD;
        let request = http.request(method, url.clone());
        let response = if let Some(range) = range {
            request.header(reqwest::header::RANGE, range).send().await?
        } else {
            request.send().await?
        };
        ensure!(
            response.status() == reqwest::StatusCode::NOT_FOUND,
            "revoked or unconfirmed presign returned {}",
            response.status()
        );
        for header in [
            "content-disposition",
            "content-range",
            "accept-ranges",
            "digest",
            "etag",
            "location",
        ] {
            ensure!(
                !response.headers().contains_key(header),
                "Blob denial disclosed {header}"
            );
        }
        if head {
            ensure!(
                response.bytes().await?.is_empty(),
                "Blob HEAD denial had a body"
            );
        } else {
            let problem: Value = response.json().await?;
            ensure!(
                problem["type"] == "https://arkret.org/problems/not_found",
                "Blob denial was not a missing-resource Problem"
            );
        }
    }
    Ok(())
}

async fn allow_presigned_download(
    http: &reqwest::Client,
    url: &reqwest::Url,
    content: &[u8],
) -> Result<()> {
    let get = http.get(url.clone()).send().await?;
    ensure!(get.status() == reqwest::StatusCode::OK);
    ensure!(!get.headers().contains_key(reqwest::header::LOCATION));
    ensure!(get.bytes().await?.as_ref() == content);

    let head = http.head(url.clone()).send().await?;
    ensure!(head.status() == reqwest::StatusCode::OK);
    ensure!(!head.headers().contains_key(reqwest::header::LOCATION));
    ensure!(head.bytes().await?.is_empty());

    let range = http
        .get(url.clone())
        .header(reqwest::header::RANGE, "bytes=0-3")
        .send()
        .await?;
    ensure!(range.status() == reqwest::StatusCode::PARTIAL_CONTENT);
    ensure!(!range.headers().contains_key(reqwest::header::LOCATION));
    ensure!(range.bytes().await?.as_ref() == &content[..4]);
    Ok(())
}

async fn verify_mint_rejection(
    response: crate::harness::RecordedResponse,
    allowed: &[ErrorCode],
) -> Result<()> {
    let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
    problem.validate()?;
    ensure!(
        allowed.iter().any(|code| {
            code.as_str() == problem.code()
                && code.http_status() == response.status.as_u16()
                && problem.status == response.status.as_u16()
        }),
        "presign unexpectedly returned {} with {}",
        response.status,
        problem.code()
    );
    Ok(())
}

async fn set_hold(database: &str, blob: &str, hold: bool) -> Result<()> {
    let database = database.to_owned();
    let blob = blob.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        ensure!(
            db.execute(
                "UPDATE blobs SET legal_hold=$2 WHERE id=$1",
                &[&blob, &hold]
            )? == 1
        );
        Ok(())
    })
    .await?
}

async fn hold_before_delivery(
    database: &str,
    blob: &str,
    http: &reqwest::Client,
    url: &reqwest::Url,
) -> Result<()> {
    let db_url = database.to_owned();
    let reference = blob.to_owned();
    let (ready, locked) = tokio::sync::oneshot::channel::<()>();
    let (release, proceed) = std::sync::mpsc::channel::<()>();
    let writer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&db_url, postgres::NoTls)?;
        let mut transaction = db.transaction()?;
        transaction.batch_execute("LOCK TABLE blobs IN ACCESS EXCLUSIVE MODE")?;
        ready
            .send(())
            .map_err(|_| anyhow::anyhow!("hold probe cancelled"))?;
        proceed.recv_timeout(std::time::Duration::from_secs(10))?;
        ensure!(
            transaction.execute(
                "UPDATE blobs SET legal_hold=true WHERE id=$1",
                &[&reference]
            )? == 1
        );
        transaction.commit()?;
        Ok(())
    });
    locked.await?;
    let request = http
        .get(url.clone())
        .header(reqwest::header::RANGE, "bytes=0-3");
    let read = tokio::spawn(async move { request.send().await });
    let db_url = database.to_owned();
    let blocked = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut observer = postgres::Client::connect(&db_url, postgres::NoTls)?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let waiting: bool = observer.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity \
                 WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%FROM blobs WHERE id%')", &[])?.get(0);
            if waiting { return Ok(()); }
            ensure!(std::time::Instant::now() < deadline, "Range request did not reach its blocked Blob lookup");
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }).await?;
    release
        .send(())
        .map_err(|_| anyhow::anyhow!("hold writer lost its transaction"))?;
    writer.await??;
    blocked?;
    let response = read.await??;
    ensure!(
        response.status() == reqwest::StatusCode::NOT_FOUND,
        "in-flight Range crossed effective hold"
    );
    ensure!(
        !response
            .headers()
            .contains_key(reqwest::header::CONTENT_RANGE)
    );
    Ok(())
}

async fn remove_moderation_projection(
    database: &str,
    realm: &RealmId,
    blob: &arkret_wire::BlobRef,
) -> Result<Value> {
    let database = database.to_owned();
    let realm = realm.to_string();
    let blob = blob.to_string();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        let row = db.query_one("DELETE FROM moderation_state_current_states m WHERE realm_id=$1 AND target_ref=$2 RETURNING to_jsonb(m)", &[&realm,&blob])?;
        Ok(row.get(0))
    }).await?
}

async fn restore_moderation_projection(database: &str, row: Value) -> Result<()> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        ensure!(db.execute("INSERT INTO moderation_state_current_states SELECT (jsonb_populate_record(NULL::moderation_state_current_states,$1)).*", &[&row])? == 1);
        Ok(())
    }).await?
}

pub(super) async fn observed_grant(
    database: &str,
    url: &reqwest::Url,
    blob: &arkret_wire::BlobRef,
) -> Result<(coland_storage::BlobPresignGrant, Vec<u8>)> {
    let path = url.path().replace("%3A", ":").replace("%3a", ":");
    ensure!(
        path == format!("/_arkret/self/blobs/{blob}"),
        "wrong Blob path"
    );
    let pairs = url.query_pairs().collect::<Vec<_>>();
    ensure!(pairs.len() == 2 && pairs.iter().any(|(k, v)| k == "purpose" && v == "download"));
    let encoded = &pairs
        .iter()
        .find(|(k, _)| k == "presign")
        .context("missing bearer")?
        .1;
    let bytes = arkret_canonical::base64url_decode(encoded.as_ref())?;
    ensure!(bytes.len() == 32 && arkret_canonical::base64url_encode(&bytes) == *encoded);
    let digest = arkret_canonical::sha256_bytes(&bytes).to_vec();
    let db = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut conn = postgres::Client::connect(&db, postgres::NoTls)?;
        let row = conn.query_one(
            "SELECT authorization_record FROM blob_presign_grants WHERE token_digest=$1",
            &[&digest],
        )?;
        Ok((serde_json::from_value(row.try_get(0)?)?, digest))
    })
    .await?
}

async fn revoke_nonce(database: &str, payload: &coland_storage::BlobPresignGrant) -> Result<()> {
    let database = database.to_owned();
    let issuer = payload.issuer_id.to_string();
    let nonce = payload.nonce.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        ensure!(
            db.execute(
                "INSERT INTO blob_presign_revocations (issuer_id,nonce) VALUES ($1,$2)",
                &[&issuer, &nonce]
            )? == 1
        );
        Ok(())
    })
    .await?
}

async fn commit_blob_governance(
    deployment: &crate::harness::deployment::ActualAgentDeployment,
    realm: &RealmId,
    kind: EventKind,
    payload: Value,
) -> Result<arkret_wire::CommittedEventFullView> {
    let controller = &deployment.controller;
    let event = controller
        .author_event(realm.as_str(), kind.as_str(), payload)
        .await?;
    crate::scenarios::human_device_producer_live::submit_and_expect_commit(
        controller,
        &deployment.account,
        &controller.device_id,
        &event,
    )
    .await?;
    crate::scenarios::mls_lifecycle_live::accepted_full_view(controller, &event.event_id).await
}

async fn seed_verified_receipt(
    station: &crate::harness::ArkretServer,
    database: &str,
    reference: &arkret_wire::BlobRef,
    realm: &RealmId,
    trigger: &arkret_wire::EventId,
    outcome: &str,
    storage_boundary: &str,
) -> Result<()> {
    let id = arkret_identifiers::new_prefixed_uuid7("ak:receipt:");
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let subject = json!({"kind":"blob","subject_ref":reference});
    let scope = json!({"storage_boundary":storage_boundary,"realm_id":realm});
    let trigger = json!({"kind":"event","event_id":trigger});
    let erased_classes = match (outcome, storage_boundary) {
        ("blocked_by_legal_hold", _) => json!([]),
        (_, "blob_store") => json!(["blob_bytes"]),
        _ => json!(["projection_rows"]),
    };
    let mut draft = json!({
        "schema":ErasureReceipt::SCHEMA,"receipt_id":id,"issuer_id":station.service_id(),
        "trigger":trigger,"subject":subject,"scope":scope,"completed_at":now,
        "applicable_storage_boundaries":[storage_boundary],
        "outcome":outcome,"erased_classes":erased_classes,"proofs":[]
    });
    if outcome == "blocked_by_legal_hold" {
        draft["legal_hold_ref"] = json!(arkret_identifiers::new_prefixed_uuid7("ak:policy:"));
    }
    let mut receipt: ErasureReceipt = serde_json::from_value(draft)?;
    let key = station.federation_signing_key()?;
    let input = receipt.canonical_proof_input()?;
    receipt.proofs.push(ErasureReceiptProof {
        verification_method: arkret_wire::DidUrl::new(format!(
            "{}#station-signing",
            station.service_did()
        ))
        .map_err(anyhow::Error::msg)?,
        signature: arkret_signatures::sign_native_ed25519(&key, &input),
    });
    receipt.validate_minimal()?;
    arkret_signatures::verify_ed25519_raw_transcript_signature(
        &input,
        &receipt.proofs[0].signature,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        },
    )?;
    let database = database.to_owned();
    let actor = arkret_wire::ActorId::service(station.service_id().clone());
    let actor_key = actor.canonical_key()?;
    let actor_value = serde_json::to_value(&actor)?;
    let lookup = format!("erasure-receipt:lookup:{}:{id}", receipt.issuer_id);
    let body = json!({"package":receipt,"acceptance":{"status":"accepted","receipt_id":id}});
    let digest = arkret_models_kernel::governance::erasure::ErasureReceiptPackage { receipt }
        .computed_receipt_digest()?
        .to_string();
    // Fault fixture: retain live object bytes while installing the durable,
    // locally verified issuer record. Only the delivery decision can withhold them.
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        ensure!(db.execute("INSERT INTO idempotency_keys \
            (actor_key, authenticated_actor, operation, idempotency_key, request_hash, response_status, response_body, expires_at, created_at) \
            VALUES ($1,$2,'coland://internal/idempotency',$3,$4,200,$5,now()+interval '1 day',now())",
            &[&actor_key,&actor_value,&lookup,&digest,&body])? == 1);
        Ok(())
    }).await?
}

async fn temporarily_hide_nonce_index(database: &str, hidden: bool) -> Result<()> {
    let database = database.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database, postgres::NoTls)?;
        db.batch_execute(if hidden {
            "ALTER TABLE blob_presign_revocations RENAME TO fixture_hidden_presign_revocations"
        } else {
            "ALTER TABLE fixture_hidden_presign_revocations RENAME TO blob_presign_revocations"
        })?;
        Ok(())
    })
    .await?
}

pub(super) async fn run() -> Result<()> {
    let (result,observations)=observe(async {
        let deployment=crate::harness::deployment::actual_agent_deployment("native-blob-presign").await?;
        let realm:RealmId=crate::scenarios::human_device_producer_live::create_realm_with_join_rule(&deployment.controller,"Native bearer object","closed",&[&deployment.station]).await?.parse()?;
        let realm_genesis=crate::scenarios::mls_lifecycle_live::accepted_full_view(&deployment.controller,&arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256,realm.digest_bytes())).await?;
        let allowed=policy(&deployment.controller,&realm,true).await?;
        let content=arkret_canonical::canonical_json_bytes(&json!({"message":"Actual native presigned object","realm_id":realm,"request_id":arkret_identifiers::new_prefixed_uuid7("ak:request:")}))?;
        let upload_value=expect_json(deployment.controller.post("/_arkret/self/blobs/upload").header("Idempotency-Key",uuid::Uuid::now_v7().to_string()).multipart(crate::scenarios::delivery_media::blob_upload_form(&content,"application/json")?.text("scope_ref",serde_json::json!({"kind":"realm","realm_id":realm}).to_string())),reqwest::StatusCode::OK).await?;
        let uploaded:BlobUploadResponseBody=serde_json::from_value(upload_value.clone())?;
        ensure!(uploaded.size_bytes==content.len() as u64 && uploaded.blob_ref==arkret_wire::BlobRef::from_bytes(&content),"blob receipt does not bind the actual uploaded bytes");
        let request=BlobPresignRequestBody {blob_ref:uploaded.blob_ref.clone(),scope_ref:Some(arkret_wire::ScopeRef::realm(realm.clone())),max_age_ms:Some(90_000),purpose:Some("download".into())};
        let before=arkret_canonical::Timestamp::now();
        let value=expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::OK).await?;
        let issued:BlobPresignResponseBody=serde_json::from_value(value.clone())?;
        let after=arkret_canonical::Timestamp::now();
        let url:reqwest::Url=issued.url.parse()?;ensure!(url.origin()==deployment.station.base_url().origin(),"presign handed off to an unowned origin or wrong operation");
        let pairs=url.query_pairs().into_owned().collect::<std::collections::BTreeMap<_,_>>();
        let database=deployment.station.owned_database_url().context("native blob storage absent")?;
        let (grant,digest)=observed_grant(database,&url,&uploaded.blob_ref).await?;
        let payload=&grant;
        ensure!(payload.blob_ref==uploaded.blob_ref && payload.scope_ref==request.scope_ref && payload.issuer_id==*deployment.station.service_id() && payload.purpose=="download" && payload.access_scope.method==["GET","HEAD"] && payload.access_scope.byte_range.is_none() && payload.issued_at>=before-jiff::SignedDuration::from_secs(1) && payload.issued_at<=after && payload.expires_at==issued.expires_at && payload.expires_at-payload.issued_at==jiff::SignedDuration::from_secs(90) && arkret_canonical::base64url_decode(&payload.nonce)?.len()>=16,"native envelope lost its actual object, authority, freshness or read-only scope");
        let get=deployment.station.http().get(issued.url.clone()).send().await?;ensure!(get.status()==reqwest::StatusCode::OK,"native bearer URL was unusable: {}",get.status());let fetched=get.bytes().await?;ensure!(fetched.as_ref()==content,"native URL did not return the actual accepted blob");
        let repeated=deployment.station.http().get(issued.url.clone()).send().await?.error_for_status()?.bytes().await?;ensure!(repeated.as_ref()==content,"ordinary media URL was consumed as a single-use nonce");
        let head=deployment.station.http().head(issued.url.clone()).send().await?.error_for_status()?;let head_length=head.headers().get("content-length").context("HEAD length absent")?.to_str()?.parse::<usize>()?;ensure!(head_length==content.len() && head.bytes().await?.is_empty(),"HEAD did not preserve the exact object metadata");

        let http=deployment.station.http();
        let ranged=http.get(url.clone()).header(reqwest::header::RANGE,"bytes=0-3").send().await?;
        ensure!(ranged.status()==reqwest::StatusCode::PARTIAL_CONTENT);
        ensure!(ranged.headers()[reqwest::header::CONTENT_RANGE].to_str()?==format!("bytes 0-3/{}",content.len()));
        ensure!(ranged.bytes().await?.as_ref()==&content[..4]);
        let head_with_range=http.head(url.clone()).header(reqwest::header::RANGE,"bytes=0-3").send().await?;
        ensure!(head_with_range.status()==reqwest::StatusCode::OK && !head_with_range.headers().contains_key(reqwest::header::CONTENT_RANGE));
        ensure!(head_with_range.headers()[reqwest::header::CONTENT_LENGTH].to_str()?.parse::<usize>()?==content.len());
        ensure!(head_with_range.bytes().await?.is_empty());
        let mut duplicate=url.clone();
        duplicate.query_pairs_mut().append_pair("presign", &pairs["presign"]);
        deny_presigned_download(&http,&duplicate).await?;
        let mut unknown = url.clone();
        unknown.query_pairs_mut().clear().append_pair("purpose","download").append_pair("presign", &arkret_canonical::base64url_encode([0_u8;32]));
        deny_presigned_download(&http,&unknown).await?;
        // Future clock tolerance never extends expiry. Keep the original
        // grant unchanged for the independent hold and revocation checks.
        let expiring: BlobPresignResponseBody = serde_json::from_value(expect_json(
            deployment.controller.post("/_arkret/self/blobs/presign").json(&request),
            reqwest::StatusCode::OK,
        ).await?)?;
        let expiry_url: reqwest::Url = expiring.url.parse()?;
        let (_, expiry_digest) = observed_grant(database, &expiry_url, &uploaded.blob_ref).await?;
        ensure!(expiry_digest != digest);
        allow_presigned_download(&http, &expiry_url, &content).await?;
        let db = database.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut conn = postgres::Client::connect(&db, postgres::NoTls)?;
            let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
            let times = json!({
                "issued_at": now - jiff::SignedDuration::from_secs(61),
                "expires_at": now - jiff::SignedDuration::from_secs(1),
            });
            ensure!(conn.execute("UPDATE blob_presign_grants SET authorization_record=authorization_record || $2::jsonb WHERE token_digest=$1", &[&expiry_digest, &times])? == 1);
            Ok(())
        }).await??;
        deny_presigned_download(&http, &expiry_url).await?;
        allow_presigned_download(&http,&url,&content).await?;
        hold_before_delivery(database, uploaded.blob_ref.as_str(), &http, &url).await?;
        deny_presigned_download(&http, &url).await?;
        let hold_mint=send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&request)).await?;
        verify_mint_rejection(hold_mint,&[ErrorCode::NotFound,ErrorCode::FailedPrecondition]).await?;
        set_hold(database, uploaded.blob_ref.as_str(), false).await?;
        ensure!(http.get(url.clone()).send().await?.error_for_status()?.bytes().await?.as_ref()==content);
        revoke_nonce(database,payload).await?;
        deny_presigned_download(&http, &url).await?;
        let moderated:BlobPresignResponseBody=serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::OK).await?)?;
        let moderated_url:reqwest::Url=moderated.url.parse()?;
        let issuer=deployment.account.principal_id.as_str();
        let decision=commit_blob_governance(&deployment,&realm,EventKind::ModerationDecision,json!({
            "target_ref":uploaded.blob_ref,
            "decision":"hard_deny",
            "issuer_id":issuer,
            "request_canonical_digest":arkret_canonical::sha256_digest(&content),
        })).await?;
        deny_presigned_download(&http,&moderated_url).await?;
        expect_api_error(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::NOT_FOUND,"not_found").await?;
        let current=remove_moderation_projection(database,&realm,&uploaded.blob_ref).await?;
        let stale=deny_presigned_download(&http,&moderated_url).await;
        let stale_mint=send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&request)).await;
        restore_moderation_projection(database,current).await?;
        stale?;
        verify_mint_rejection(stale_mint?, &[ErrorCode::TemporarilyUnavailable]).await?;
        let lifted=commit_blob_governance(&deployment,&realm,EventKind::ModerationDecisionLift,json!({
            "target_ref":uploaded.blob_ref,
            "decision_event_id":decision.event.event_id,
            "expected_commit_id":decision.commit.commit_id,
        })).await?;
        allow_presigned_download(&http,&moderated_url,&content).await?;
        println!("[blob-moderation] hard_deny_mint=404 missing_projection_mint=503 lifted_original_read=200");
        let other_content=[content.as_slice(),b"\n"].concat();
        let to_redact:BlobUploadResponseBody=serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/upload").header("Idempotency-Key",uuid::Uuid::now_v7().to_string()).multipart(crate::scenarios::delivery_media::blob_upload_form(&other_content,"application/json")?.text("scope_ref",serde_json::json!({"kind":"realm","realm_id":realm}).to_string())),reqwest::StatusCode::OK).await?)?;
        let to_redact_request=BlobPresignRequestBody{blob_ref:to_redact.blob_ref.clone(),..request.clone()};
        let to_redact_url:BlobPresignResponseBody=serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&to_redact_request),reqwest::StatusCode::OK).await?)?;
        let redaction=commit_blob_governance(&deployment,&realm,EventKind::Redaction,json!({"target_ref":to_redact.blob_ref})).await?;
        deny_presigned_download(&http,&to_redact_url.url.parse()?).await?;
        let redaction_mint=send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&to_redact_request)).await?;
        ensure!(redaction_mint.json()?["reason_code"] == arkret_wire::ReasonCode::BLOB_REDACTED);
        verify_mint_rejection(redaction_mint,&[ErrorCode::NotFound]).await?;
        let policy_issued:BlobPresignResponseBody=serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::OK).await?)?;
        let policy_url:reqwest::Url=policy_issued.url.parse()?;
        temporarily_hide_nonce_index(database,true).await?;
        let unavailable=deny_presigned_download(&http,&policy_url).await;
        let unavailable_mint=send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&request)).await;
        temporarily_hide_nonce_index(database,false).await?;
        unavailable?;
        let unavailable_mint = unavailable_mint?;
        ensure!(unavailable_mint.json()?["reason_code"] == arkret_wire::ReasonCode::SERVICE_UNAVAILABLE);
        verify_mint_rejection(unavailable_mint,&[ErrorCode::TemporarilyUnavailable]).await?;
        let tightened=policy(&deployment.controller,&realm,false).await?;
        deny_presigned_download(&http,&policy_url).await?;
        let denied=deployment.station.http().get(policy_issued.url).send().await?;let denied_status=denied.status();let denied_body:Value=denied.json().await?;ensure!(denied_status==reqwest::StatusCode::NOT_FOUND,"issued URL survived accepted policy tightening");
        let mut missing_url = url.clone();
        missing_url.set_path("/_arkret/self/blobs/ak:blob:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        let mut head_errors = Vec::new();
        for target in [url, missing_url] {
            let response = deployment.station.http().head(target).send().await?;
            ensure!(response.status() == reqwest::StatusCode::NOT_FOUND,
                "HEAD disclosed a hidden or missing object: {}", response.status());
            for header in ["content-type", "content-disposition", "content-range", "accept-ranges", "digest", "etag", "location"] {
                ensure!(!response.headers().contains_key(header), "HEAD 404 leaked {header}");
            }
            if let Some(length) = response.headers().get("content-length") {
                ensure!(length.to_str()? == "0", "HEAD 404 disclosed the object length");
            }
            head_errors.push(response.status().as_u16());
            ensure!(response.bytes().await?.is_empty(), "HEAD 404 returned a body");
        }
        let forbidden = send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&request)).await?;
        ensure!(forbidden.json()?["reason_code"] == arkret_wire::ReasonCode::DIRECT_DOWNLOAD_DISALLOWED_PRESIGN_FORBIDDEN);
        verify_mint_rejection(forbidden, &[ErrorCode::CapabilityDenied]).await?;
        policy(&deployment.controller,&realm,true).await?;
        let fresh: BlobPresignResponseBody = serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::OK).await?)?;
        let fresh_url: reqwest::Url = fresh.url.parse()?;
        allow_presigned_download(&http, &fresh_url, &content).await?;
        apply_download_policy(&deployment.controller, &realm, false, true).await?;
        deny_presigned_download(&http, &fresh_url).await?;
        let forbidden = send_recorded(deployment.controller.post("/_arkret/self/blobs/presign").json(&request)).await?;
        ensure!(forbidden.json()?["reason_code"] == arkret_wire::ReasonCode::ROUTING_UNLINKABILITY_PRESIGN_FORBIDDEN);
        verify_mint_rejection(forbidden, &[ErrorCode::CapabilityDenied]).await?;
        let durable=originals(database,uploaded.blob_ref.as_str()).await?;
        policy(&deployment.controller,&realm,true).await?;
        let erasure_issued:BlobPresignResponseBody=serde_json::from_value(expect_json(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::OK).await?)?;
        let erasure_url:reqwest::Url=erasure_issued.url.parse()?;
        for (outcome,boundary) in [("partially_completed","blob_store"),("completed","projection_store")] {
            seed_verified_receipt(&deployment.station,database,&uploaded.blob_ref,&realm,&redaction.event.event_id,outcome,boundary).await?;
            allow_presigned_download(&http,&erasure_url,&content).await?;
        }
        seed_verified_receipt(&deployment.station,database,&to_redact.blob_ref,&realm,&redaction.event.event_id,"completed","blob_store").await?;
        allow_presigned_download(&http,&erasure_url,&content).await?;
        seed_verified_receipt(&deployment.station,database,&uploaded.blob_ref,&realm,&redaction.event.event_id,"blocked_by_legal_hold","blob_store").await?;
        set_hold(database,uploaded.blob_ref.as_str(),true).await?;
        deny_presigned_download(&http,&erasure_url).await?;
        set_hold(database,uploaded.blob_ref.as_str(),false).await?;
        allow_presigned_download(&http,&erasure_url,&content).await?;
        seed_verified_receipt(&deployment.station,database,&uploaded.blob_ref,&realm,&redaction.event.event_id,"completed","blob_store").await?;
        deny_presigned_download(&http,&erasure_url).await?;
        let erased=expect_api_error(deployment.controller.post("/_arkret/self/blobs/presign").json(&request),reqwest::StatusCode::NOT_FOUND,"not_found").await?;
        ensure!(erased.diagnostic_code() == arkret_wire::ReasonCode::BLOB_REDACTED);
        Ok::<_,anyhow::Error>(json!({"realm_id":realm,"realm_genesis":realm_genesis,"allowed":allowed,"tightened":tightened,"moderation_decision":decision,"moderation_lift":lifted,"redaction":redaction,"upload":uploaded,"content_base64url":arkret_canonical::base64url_encode(&content),"content_digest":arkret_canonical::sha256_digest(&content),"request":request,"issued":issued,"authorization_record":grant,"token_sha256":arkret_canonical::base64url_encode(&digest),"fetched_base64url":arkret_canonical::base64url_encode(&fetched),"repeated_base64url":arkret_canonical::base64url_encode(&repeated),"head_length":head_length,"head_errors":head_errors,"denied_status":denied_status.as_u16(),"denied":denied_body,"originals":durable,"processes":[deployment.coauth.server.native_process_identity()?,deployment.station.native_process_identity()?]}))
    }).await;
    retain_attempt("blob-presign", &observations)?;
    let mut artifact = result?;
    validate_exchange_schemas(&observations, &SCOPE)?;
    let uploaded: BlobUploadResponseBody = serde_json::from_value(artifact["upload"].clone())?;
    let bytes = arkret_canonical::base64url_decode(
        artifact["content_base64url"]
            .as_str()
            .context("uploaded content")?,
    )?;
    ensure!(
        uploaded.blob_ref == arkret_wire::BlobRef::from_bytes(&bytes)
            && uploaded.size_bytes == bytes.len() as u64
            && artifact["content_base64url"] == artifact["fetched_base64url"]
            && artifact["content_base64url"] == artifact["repeated_base64url"]
            && artifact["originals"]["blob"]["size_bytes"] == uploaded.size_bytes,
        "native upload does not match the durable object and both authenticated reads"
    );
    let views = [
        "realm_genesis",
        "allowed",
        "moderation_decision",
        "moderation_lift",
        "redaction",
        "tightened",
    ]
    .into_iter()
    .map(|name| serde_json::from_value(artifact[name].clone()))
    .collect::<std::result::Result<Vec<arkret_wire::CommittedEventFullView>, _>>()?;
    verify_native_station_commits(&observations, &views)?;
    for view in &views {
        ensure!(
            view.commit.governance_generation == 0
                && view.commit.authority_ref
                    == arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                        views[0].event.event_id.clone()
                    ),
            "blob policy changed its accepted Realm governor"
        );
    }
    artifact["case"] = json!("blob_presign");
    artifact["vectors"] = json!(VECTORS);
    artifact["scope"] = json!(SCOPE);
    artifact["observations"] = serde_json::to_value(observations)?;
    if let Some(directory) = std::env::var_os("COTEST_NATIVE_OPERATION_EVIDENCE_DIR") {
        std::fs::write(
            std::path::PathBuf::from(directory).join("blob-presign.json"),
            serde_json::to_vec_pretty(&artifact)?,
        )?;
    }
    for operation in SCOPE {
        println!("native operation contract passed: {operation}");
    }
    Ok(())
}
