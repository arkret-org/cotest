use super::*;

// The test owns this disposable database. Hold one Realm authority row until both
// writers have built candidates on the same head. Never change Station data.
pub(super) async fn race_ready(
    database: &str,
    member: &Member,
    realm: &RealmId,
    inbox: &std::path::Path,
    event: &Event,
    host: &str,
) -> Result<arkret_wire::StreamCommit> {
    let (start_tx, start_rx) = tokio::sync::oneshot::channel();
    let (next_tx, next_rx) = tokio::sync::oneshot::channel();
    let database = database.to_owned();
    let realm_id = realm.to_string();
    let host_id = host.to_owned();
    let guard = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut pg = postgres::Client::connect(&database, postgres::NoTls)?;
        let count = "SELECT count(*) FROM federation_signature_nonces WHERE source_service_id=$1";
        let before: i64 = pg.query_one(count, &[&host_id])?.get(0);
        let mut lock = pg.transaction()?;
        lock.batch_execute(
            "SET LOCAL lock_timeout='3s'; SET LOCAL idle_in_transaction_session_timeout='20s'",
        )?;
        lock.query_one(
            "SELECT realm_id FROM realm_authorities WHERE realm_id=$1 FOR UPDATE",
            &[&realm_id],
        )?;
        start_tx
            .send(())
            .map_err(|_| anyhow::anyhow!("writer closed"))?;
        for (minimum, signal) in [(1, Some(next_tx)), (2, None)] {
            let until = std::time::Instant::now() + std::time::Duration::from_secs(8);
            let mut queued_since = None;
            loop {
                lock.simple_query("SELECT pg_stat_clear_snapshot()")?;
                // Other background jobs also lock Realm rows. Count only this
                // lock chain and wait for the authenticated host submission.
                let waiting: i64 = lock
                    .query_one(
                        "WITH RECURSIVE blocked(pid) AS (
                        SELECT pg_backend_pid()
                        UNION
                        SELECT a.pid FROM pg_stat_activity a JOIN blocked b
                        ON b.pid=ANY(pg_blocking_pids(a.pid))
                        WHERE a.datname=current_database() AND a.wait_event_type='Lock'
                        AND a.state='active' AND a.query ILIKE '%realm_authorities%FOR UPDATE%'
                    ) SELECT count(*)-1 FROM blocked",
                        &[],
                    )?
                    .get(0);
                let authenticated = minimum == 1
                    || lock.query_one(count, &[&host_id])?.get::<_, i64>(0) == before + 1;
                if waiting >= minimum && authenticated {
                    // The authorization cut and the final write can issue
                    // different SELECTs. Require a sustained queue, independent
                    // of the selected columns and of transient background work.
                    if queued_since
                        .get_or_insert_with(std::time::Instant::now)
                        .elapsed()
                        >= std::time::Duration::from_millis(300)
                    {
                        break;
                    }
                } else {
                    queued_since = None;
                }
                ensure!(
                    std::time::Instant::now() < until,
                    "writer {minimum} did not queue on authority"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            if let Some(tx) = signal {
                tx.send(()).map_err(|_| anyhow::anyhow!("Ready closed"))?;
            }
        }
        eprintln!("Two actual Realm authority writers queued, releasing row lock");
        lock.rollback()?;
        Ok((before, database, host_id))
    });
    let owner = async {
        start_rx.await?;
        owner_event(
            member,
            realm,
            EventKind::CallCreate,
            json!({"initial_state":"ringing"}),
        )
        .await
    };
    let ready = async {
        next_rx.await?;
        forward_expected(inbox, event, true, None, true)
            .await?
            .context("retry not accepted")
    };
    let (locked, winner, accepted) = tokio::join!(guard, owner, ready);
    let (before, db, source) = locked??;
    let winner = winner?;
    let accepted = accepted?;
    ensure!(
        winner.commit.stream_ref == accepted.stream_ref
            && winner.commit.stream_position + 1 == accepted.stream_position
            && accepted.event_ref == event.event_id
    );
    let after = tokio::task::spawn_blocking(move || -> Result<i64> {
        let mut pg = postgres::Client::connect(&db, postgres::NoTls)?;
        Ok(pg
            .query_one(
                "SELECT count(*) FROM federation_signature_nonces WHERE source_service_id=$1",
                &[&source],
            )?
            .get(0))
    })
    .await??;
    ensure!(
        after == before + 2,
        "expected two fresh host nonces, got {}",
        after - before
    );
    eprintln!(
        "Stream race verified, winner position {}, Ready position {}, two fresh nonces",
        winner.commit.stream_position, accepted.stream_position
    );
    Ok(accepted)
}

pub(super) async fn forward(
    inbox: &std::path::Path,
    event: &Event,
    expect_accept: bool,
) -> Result<Option<arkret_wire::StreamCommit>> {
    forward_expected(inbox, event, expect_accept, None, false).await
}

pub(super) async fn forward_expected(
    inbox: &std::path::Path,
    event: &Event,
    expect_accept: bool,
    expired: Option<(&str, &arkret_wire::StreamCommit)>,
    require_retry: bool,
) -> Result<Option<arkret_wire::StreamCommit>> {
    use arkret_models_collaboration::authority_commit::PeerAuthoritySubmitResponseBody;
    let input = inbox.join("ready.json");
    let output = inbox.join("result.json");
    let staging = inbox.join("ready.tmp");
    std::fs::write(&staging, arkret_canonical::canonical_json_bytes(event)?)?;
    std::fs::rename(staging, &input)?;
    for _ in 0..900 {
        if output.is_file() {
            let result: Value = serde_json::from_slice(&std::fs::read(&output)?)?;
            std::fs::remove_file(&input)?;
            std::fs::remove_file(&output)?;
            ensure!(
                result["event_id"] == json!(event.event_id),
                "host did not forward: {result}"
            );
            let status = result["status"].as_u64().context("missing status")?;
            if require_retry {
                let attempts = result["transient_attempts"]
                    .as_array()
                    .with_context(|| format!("missing transient attempts, final HTTP {status}"))?;
                ensure!(
                    attempts.len() == 1 && status == 200,
                    "expected one retry, got {attempts:?} then {status}"
                );
                let first = &attempts[0];
                ensure!(
                    first["status"] == 503
                        && first["code"] == "temporarily_unavailable"
                        && first["stream_head_advanced"] == true
                        && first["delay_ms"].as_u64().is_some_and(|m| m >= 100)
                );
                ensure!(first["body_sha256"].as_str().is_some_and(|v| v.len() == 64));
                eprintln!(
                    "Ready stream head advanced 503, original request SHA256 {}, delay {} ms, subsequent HTTP 200",
                    first["body_sha256"], first["delay_ms"]
                );
            }
            let answer = result["response"].clone();
            if let Some((database, stop)) = expired {
                let problem: arkret_wire::Problem = serde_json::from_value(answer.clone())?;
                let detail = problem.detail.as_str();
                eprintln!(
                    "Late first Ready HTTP {status} {detail}, previous attempts {}",
                    result["transient_attempts"]
                );
                ensure!(status == 409 && problem.status == 409);
                if detail != "Capture finalization window closed" {
                    ensure!(
                        (problem.code() == arkret_wire::ErrorCode::FAILED_PRECONDITION
                            && problem
                                .extensions
                                .get("reason_code")
                                .and_then(Value::as_str)
                                == Some(
                                    arkret_wire::ReasonCode::RECORDING_STATE_TRANSITION_INVALID
                                ))
                            || matches!(
                                detail,
                                "Capture result revision changed"
                                    | "capture result no longer pending"
                            ),
                        "unexpected late Ready error {detail}"
                    );
                    // The deadline worker can win the race. A stale revision is
                    // evidence only with the governing timeout for this exact Stop.
                    let database = database.to_owned();
                    let stop = stop.clone();
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut pg=postgres::Client::connect(&database,postgres::NoTls)?;
                        let row=pg.query_one("SELECT c.commit_json,e.envelope FROM stream_commits c
                            JOIN canonical_events e ON e.pk=c.event_pk WHERE e.state='committed'
                            AND e.envelope->'payload'->'recording_transition'->'timeout_basis'->>'stopped_state_commit_id'=$1",
                            &[&stop.commit_id.to_string()])?;
                        let close:arkret_wire::StreamCommit=serde_json::from_value(row.get(0))?;
                        let terminal:Event=serde_json::from_value(row.get(1))?;
                        ensure!(close.event_ref==terminal.event_id && close.stream_ref==stop.stream_ref
                            && close.committed_at>=stop.committed_at+jiff::SignedDuration::from_secs(120)
                            && terminal.kind==EventKind::CallState
                            && terminal.payload["recording_transition"]["to"]=="failed");
                        eprintln!("Verified governing timeout for the same Stop at position {}",close.stream_position);
                        Ok(())
                    }).await??;
                }
            }
            if let Ok(PeerAuthoritySubmitResponseBody::AuthorityForward(outcome)) =
                serde_json::from_value(answer.clone())
            {
                outcome.response_body.validate_shape()?;
                let arkret_models_kernel::authority_commit::ForwardedAuthorityResponseBody::Ordinary(reply)=outcome.response_body else {anyhow::bail!("wrong Ready outcome family")};
                match reply {
                    arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } => {
                        ensure!(expect_accept && status == 200);
                        return Ok(Some(commit));
                    }
                    arkret_wire::AuthoritySubmitResponseBody::Rejected { reason_code, .. } => {
                        eprintln!("Ready rejected {reason_code}");
                        ensure!(!expect_accept);
                        return Ok(None);
                    }
                }
            }
            eprintln!(
                "Station response {status} code={} detail={}",
                answer["code"], answer["detail"]
            );
            ensure!(
                !expect_accept && matches!(status, 403 | 409),
                "unexpected Ready response {status}"
            );
            return Ok(None);
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    anyhow::bail!("host did not finish forwarding")
}

pub(super) async fn audit(database: &str, event: &Event, accepted: bool) -> Result<()> {
    let database = database.to_owned();
    let id = event.event_id.to_string();
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut pg=postgres::Client::connect(&database,postgres::NoTls)?;
        let row=pg.query_one("SELECT (SELECT count(*) FROM stream_commits c JOIN canonical_events e ON c.event_pk=e.pk WHERE e.envelope->>'event_id'=$1 AND e.state='committed'),(SELECT count(*) FROM capture_blob_commits WHERE charged_bytes=size_bytes AND size_bytes>0),(SELECT count(*) FROM capture_blob_attempts WHERE reserved_bytes<>0)",&[&id])?;
        ensure!((row.get::<_,i64>(0),row.get::<_,i64>(1),row.get::<_,i64>(2))==(i64::from(accepted),1,0),"unexpected Ready count or quota");
        Ok(())
    }).await?
}

pub(super) async fn station_lease(
    inbox: &std::path::Path,
    start: &CommittedEventFullView,
    source: &arkret_wire::DidCoreId,
) -> Result<Value> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
    let challenge = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let job = json!({"start":start.event.event_id,"cut":start.commit.commit_id,"service":source,
        "focus":"recording-focus","port":listener.local_addr()?.port(),"challenge":challenge});
    let file = inbox.join("lease.tmp");
    std::fs::write(&file, serde_json::to_vec(&job)?)?;
    std::fs::rename(file, inbox.join("lease.json"))?;
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        let (mut stream, _) = listener.accept().await?;
        stream.write_all(challenge.as_bytes()).await?;
        let mut response = zeroize::Zeroizing::new(Vec::new());
        stream.take(8192).read_to_end(&mut response).await?;
        Ok(serde_json::from_slice(&response)?)
    })
    .await
    .context("recording issuer timed out")?
}

/// Observe the same signed deadline as the independently running services.
/// Tokio virtual time alone cannot advance the Station or PostgreSQL clock.
pub(super) async fn await_finalization_deadline(
    stopped: arkret_canonical::Timestamp,
) -> Result<()> {
    let deadline = stopped + jiff::SignedDuration::from_secs(120);
    let started = std::time::Instant::now();
    let budget = std::time::Duration::from_secs(130);
    loop {
        let now = arkret_canonical::Timestamp::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = std::time::Duration::try_from(deadline - now)?;
        ensure!(
            remaining <= budget.saturating_sub(started.elapsed()),
            "Station deadline beyond the permitted clock skew"
        );
        tokio::time::sleep(remaining).await;
    }
}
