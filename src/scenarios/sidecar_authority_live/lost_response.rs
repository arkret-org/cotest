//! One-shot loopback relay. Finish the Station request, then close the downstream
//! socket without delivering even the HTTP status. Only the test sees the reply.
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use http_body_util::{BodyExt as _, Empty, Limited};
use hyper_util::rt::TokioIo;
use reqwest::{RequestBuilder, StatusCode};
use salvo::hyper::body::{Bytes, Incoming};
use salvo::hyper::server::conn::http1;
use salvo::hyper::service::service_fn;
use salvo::hyper::{Request, Response};
use tokio::net::TcpListener;

pub(super) async fn interrupt(command: RequestBuilder) -> Result<(StatusCode, Vec<u8>)> {
    let (upstream, request) = command.build_split();
    let request = request?;
    let url = request.url();
    ensure!(request.method() == reqwest::Method::POST && url.query().is_none());
    let body = request
        .body()
        .and_then(|v| v.as_bytes())
        .context("frozen non-streaming command required")?;
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await?;
    let local = format!("http://{}{}", listener.local_addr()?, url.path());
    let downstream = reqwest::Client::builder().no_proxy().http1_only().build()?;
    let sent = downstream
        .post(local)
        .headers(request.headers().clone())
        .body(body.to_vec())
        .send();
    let relay = async {
        let (socket, _) = listener.accept().await?;
        let captured = OnceLock::new();
        let service = service_fn(|incoming: Request<Incoming>| {
            let captured = &captured;
            let upstream = &upstream;
            let request = &request;
            async move {
                ensure!(
                    incoming.method() == request.method() && incoming.uri().path() == url.path()
                );
                let (parts, stream) = incoming.into_parts();
                let bytes = Limited::new(stream, body.len())
                    .collect()
                    .await
                    .map_err(|_| anyhow::anyhow!("invalid frozen request"))?
                    .to_bytes();
                ensure!(bytes.as_ref() == body);
                // Keep the signed target and the harness TLS configuration. The
                // loopback Host is hop-local and must never reach the Station.
                let mut forwarded = request.try_clone().context("frozen request")?;
                for (key, value) in request.headers() {
                    ensure!(
                        parts.headers.get(key) == Some(value),
                        "changed command header"
                    );
                }
                *forwarded.body_mut() = Some(bytes.into());
                let response = upstream.execute(forwarded).await?;
                let status = response.status();
                ensure!(
                    status.is_success(),
                    "upstream refused the command: {status}"
                );
                let reply = response.bytes().await?.to_vec();
                ensure!(captured.set((status, reply)).is_ok());
                Err::<Response<Empty<Bytes>>, anyhow::Error>(anyhow::anyhow!(
                    "drop committed response"
                ))
            }
        });
        let closed = http1::Builder::new()
            .serve_connection(TokioIo::new(socket), service)
            .await;
        match captured.into_inner() {
            Some(reply) => Ok::<_, anyhow::Error>(reply),
            None => {
                closed.context("interrupted before upstream completion")?;
                anyhow::bail!("missing upstream receipt")
            }
        }
    };
    let (sent, reply) =
        tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(sent, relay) }).await?;
    let reply = reply?;
    let failure = sent.expect_err("committed response reached the caller");
    ensure!(
        failure.is_request() && !failure.is_connect() && !failure.is_timeout(),
        "expected a response disconnect"
    );
    Ok(reply)
}

pub(super) async fn verify_finality(
    url: &str,
    accepted: &arkret_wire::CommittedEventFullView,
    expected_state: &'static str,
) -> Result<()> {
    let url = url.to_owned();
    let realm = accepted
        .commit
        .stream_ref
        .realm_id()
        .context("private Realm")?
        .to_string();
    let add = accepted.event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
        let row = db.query_one(
            "SELECT count(*), count(*) FILTER (WHERE d.state=$3 AND p.state='consumed'
                 AND b.consume_receipt IS NOT NULL AND b.consume_receipt=p.consume_receipt),
                 EXISTS(SELECT 1 FROM realm_authorities WHERE realm_id=$2)
             FROM keypackage_claim_welcome_bindings b
             JOIN peer_keypackage_claims p USING (source_id,claim_request_token)
             JOIN mls_welcome_deliveries d ON d.welcome_id=b.welcome_id AND d.keypackage_claim_ref=b.claim_id
             WHERE b.commit_event_ref=$1",
            &[&add, &realm, &expected_state],
        )?;
        ensure!(row.get::<_,i64>(0) == 1 && row.get::<_,i64>(1) == 1, "expected one consumed allocation and one {expected_state} Welcome");
        eprintln!("private Welcome: consume replay exact, one {expected_state} row, realm authority={}",row.get::<_,bool>(2));
        Ok(())
    }).await?
}
