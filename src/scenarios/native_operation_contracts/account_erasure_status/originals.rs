//! Read-only original facts from independently owned AA and Station stores.

use super::*;

pub(super) async fn issuer(
    source: &Deployment,
    request: &arkret_models_identity::AccountRequestErasureRequestBody,
    grant: &arkret_models_kernel::session_grants::SessionGrantResponseBody,
) -> Result<Value> {
    let url = source.coauth.pg.connect_url.clone();
    let account = json!(source.account);
    let issuer = source.station.service_id().as_str().to_owned();
    let request = request.request_id.to_string();
    let grant_digest = arkret_canonical::sha256_bytes(grant.session_grant.as_str().as_bytes());
    let grant_id = grant.session_grant_id.as_str().to_owned();
    tokio::task::spawn_blocking(move ||->Result<Value> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let mut tx=db.build_transaction().isolation_level(postgres::IsolationLevel::RepeatableRead).read_only(true).start()?;
        let original=tx.query_one("SELECT to_jsonb(r)-'canonical_outcome',canonical_outcome,user_id::text FROM user_erasure_requests r WHERE request_id=$1",&[&request])?;
        let handle_count:i64=tx.query_one("SELECT COUNT(*) FROM erasure_page_handles WHERE request_id=$1",&[&request])?.get(0);
        let stored:Vec<u8>=original.get(1);
        // The AA alone opens this record, which also contains its ticket key.
        // Compare protected bytes across reads. The holder endpoints prove
        // the application, including after recovery with a new read grant.
        let sealed = std::str::from_utf8(&stored)?;
        ensure!(sealed.starts_with("sg1:") && sealed.len() > 4, "unprotected erasure outcome");
        let user:String=original.get(2);
        let records=tx.query("SELECT to_jsonb(r) FROM account_status_records r WHERE record->'account_id'=$1 ORDER BY status_sequence",&[&account])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        let jobs=tx.query("SELECT to_jsonb(j) FROM queue_jobs j WHERE payload->'body'->'record'->'account_id'=$1 ORDER BY created_at,id",&[&account])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        // Prove freshness only for the grant used on the actual POST. Never
        // disclose the credential, other logins or password record identifiers.
        let authentication_source:Value=tx.query_one(
            "SELECT jsonb_build_object('session_grant_id','ak:session_grant:'||g.grant_id::text,
             'user_session_id',s.id,'user_id',s.user_id) FROM oauth_session_grants g
             JOIN user_sessions s ON s.id=g.user_session_id
             WHERE g.credential_digest=$1 AND 'ak:session_grant:'||g.grant_id::text=$2
               AND s.user_id::text=$3 AND g.issuer_id=$4",
            &[&grant_digest.as_slice(),&grant_id,&user,&issuer])?.get(0);
        let authentications=tx.query(
            "SELECT jsonb_build_object('user_session_id',a.user_session_id,'created_at',a.created_at)
             FROM user_session_authentications a JOIN oauth_session_grants g ON g.user_session_id=a.user_session_id
             WHERE g.credential_digest=$1 ORDER BY a.created_at,a.id",
            &[&grant_digest.as_slice()])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        let intents=tx.query("SELECT to_jsonb(r)-'canonical_outcome' FROM user_erasure_requests r WHERE user_id::text=$1 ORDER BY recorded_at,request_id",&[&user])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        let binding=tx.query("SELECT to_jsonb(b) FROM principal_did_bindings b WHERE user_id::text=$1 AND account_id=$2 ORDER BY binding_revision",&[&user,&account])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>();
        let seal=tx.query_opt("SELECT d.affected_peer_snapshot FROM account_status_delivery_receipts d
            JOIN user_erasure_requests r ON d.record_id=r.account_status_record_id
            WHERE r.request_id=$1 AND d.destination_id=$2 AND d.affected_peer_snapshot IS NOT NULL",
            &[&request,&issuer])?.map(|row|row.get::<_,Value>(0));
        tx.commit()?;
        Ok(json!({"page_handle_count":handle_count,"home_seal":seal,"issuer_id":issuer,"intent":original.get::<_,Value>(0),
            "sealed_outcome":sealed,"records":records,"jobs":jobs,"authentications":authentications,"authentication_source":authentication_source,"intents":intents,"bindings":binding}))
    }).await?
}

pub(super) async fn station(source: &Deployment) -> Result<Value> {
    let url = source
        .station
        .owned_database_url()
        .context("native Station private boundary")?
        .to_owned();
    let actor = arkret_wire::ActorId::account(source.account.clone());
    let actor_key = actor.to_string();
    let actor = json!(actor);
    let account = json!(source.account);
    let pcr = source
        .controller
        .principal
        .as_ref()
        .context("accepted PCR")?
        .pcr_realm_id
        .to_string();
    tokio::task::spawn_blocking(move ||->Result<Value> {
        let mut db=postgres::Client::connect(&url,postgres::NoTls)?;
        let mut tx=db.build_transaction().isolation_level(postgres::IsolationLevel::RepeatableRead).read_only(true).start()?;
        let mut result=serde_json::Map::new();
        for (name,sql) in [
            ("data","SELECT to_jsonb(r) FROM account_datas r WHERE actor_id=$1 ORDER BY account_data_key"),
            ("data_changes","SELECT to_jsonb(r) FROM account_data_changes r WHERE actor_id=$1 ORDER BY revision"),
            ("global_versions","SELECT to_jsonb(r) FROM account_global_versions r WHERE actor_key=$1 ORDER BY channel,item_key,revision"),
        ] {
            result.insert(name.into(),json!(tx.query(sql,&[&actor_key])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()));
        }
        result.insert("backups".into(),json!(tx.query("SELECT to_jsonb(r) FROM key_backups r WHERE payload->'actor_id'=$1 ORDER BY id",&[&actor])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()));
        result.insert("private_events".into(),json!(tx.query("SELECT to_jsonb(r) FROM actor_private_events r WHERE envelope->'actor_id'=$1 ORDER BY event_id",&[&actor])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()));
        result.insert("routes".into(),json!(tx.query("SELECT to_jsonb(r) FROM device_push_routes r WHERE route_value->'account_id'=$1 ORDER BY device_id,push_route",&[&account])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()));
        let events:Vec<Value>=tx.query("SELECT to_jsonb(e) FROM canonical_events e WHERE realm_id=$1 ORDER BY pk",&[&pcr])?.into_iter().map(|row|row.get(0)).collect();
        let commits:Vec<Value>=tx.query("SELECT to_jsonb(c) FROM stream_commits c WHERE realm_id=$1 ORDER BY stream_position,commit_id",&[&pcr])?.into_iter().map(|row|row.get(0)).collect();
        result.insert("canonical_pcr".into(),json!({"events":events,"commits":commits}));
        result.insert("completions".into(),json!(tx.query("SELECT response_body FROM idempotency_keys WHERE response_body->'account_id'=$1 AND response_body->>'state'='completed' ORDER BY idempotency_key",&[&account])?.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()));
        let seal = tx.query_opt("SELECT home_seal FROM erasure_home_seals
            WHERE principal_id=($1::jsonb->>'principal_id') AND station_id=($1::jsonb->>'station_id')",
            &[&account])?.map(|row|row.get::<_,Value>(0));
        result.insert("home_seal".into(),json!(seal));
        result.insert("replica".into(),json!(tx.query("SELECT record,receipt FROM account_status_replica_records WHERE account_id=$1 ORDER BY status_sequence",&[&account])?.into_iter().map(|row|json!({"record":row.get::<_,Value>(0),"receipt":row.get::<_,Value>(1)})).collect::<Vec<_>>()));
        tx.commit()?;
        Ok(Value::Object(result))
    }).await?
}

pub(super) async fn receiver(
    station: &crate::harness::ArkretServer,
    issuer: &arkret_wire::DidCoreId,
    receipt_id: &str,
) -> Result<Value> {
    let url = station
        .owned_database_url()
        .context("native receipt receiver store")?
        .to_owned();
    let key = format!("erasure-receipt:lookup:{issuer}:{receipt_id}");
    let actor = json!(arkret_wire::ActorId::service(issuer.clone()));
    let receiver = json!(arkret_wire::ActorId::service(station.service_id().clone()));
    let id = receipt_id.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let rows = db.query(
            "SELECT to_jsonb(r) FROM idempotency_keys r
             WHERE (operation='ak.peer.erasure_receipt.command.submit.v1'
               AND authenticated_actor=$1 AND response_body->>'receipt_id'=$2)
             OR (operation='coland://internal/idempotency' AND authenticated_actor=$3 AND idempotency_key=$4)
             ORDER BY operation,idempotency_key",
            &[&actor,&id,&receiver,&key],
        )?;
        Ok(json!(rows.into_iter().map(|row|row.get::<_,Value>(0)).collect::<Vec<_>>()))
    }).await?
}
