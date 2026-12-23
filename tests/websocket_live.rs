use anyhow::Result;
use serial_test::serial;

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn production_websocket_discovery_and_upgrade() -> Result<()> {
    cotest::scenarios::websocket_live::run_production_discovery().await
}

#[tokio::test(flavor = "multi_thread")]
#[serial]
async fn real_tls_authentication_three_rails_resume_and_reauth() -> Result<()> {
    cotest::scenarios::websocket_live::run_transport_and_three_rails().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a native Station, Coauth, run-scoped TLS and PostgreSQL"]
async fn issuer_backed_connection_deadline() -> Result<()> {
    use std::time::{Duration, Instant};

    use arkret_models_collaboration::sync_frames::websocket::WebSocketServerFrame;
    use arkret_wire::websocket_binding::{
        WEBSOCKET_AUTHENTICATION_DEADLINE_MS, WEBSOCKET_SUBPROTOCOL,
    };
    use cotest::scenarios::websocket_live as ws;
    let deployment =
        cotest::harness::deployment::actual_agent_deployment("clock-websocket").await?;
    let station = &deployment.station;
    let origin = station.base_url().origin().ascii_serialization();
    let deadline = Duration::from_millis(WEBSOCKET_AUTHENTICATION_DEADLINE_MS as u64);
    let opened = Instant::now();
    let mut socket = ws::connect(station, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    let challenge = ws::next(&mut socket).await?;
    let received = Instant::now();
    let frame = ws::auth(
        &deployment.controller,
        &ws::socket_url(station)?,
        &challenge,
        &ws::fresh_jti(),
    )?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    ws::send(&mut socket, &frame).await?;
    anyhow::ensure!(matches!(
        ws::next(&mut socket).await?,
        WebSocketServerFrame::Welcome { .. }
    ));
    eprintln!("native challenge accepted after {:?}", received.elapsed());
    let opened_elapsed = opened.elapsed();
    anyhow::ensure!(opened_elapsed < deadline);
    let mut idle = ws::connect(station, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    let start = Instant::now();
    anyhow::ensure!(matches!(
        ws::next(&mut idle).await?,
        WebSocketServerFrame::Challenge { .. }
    ));
    ws::closed(&mut idle, 1008).await?;
    let elapsed = start.elapsed();
    eprintln!("unanswered native challenge closed 1008 after {elapsed:?}");
    anyhow::ensure!(elapsed.abs_diff(deadline) < Duration::from_millis(500));
    let (_fresh, _) = ws::authenticated(station, &deployment.controller).await?;
    Ok(())
}
