//! Real TLS transport, accepted device, issuer ledger and shared PostgreSQL gates.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use arkret_models_collaboration::sync_frames::websocket::*;
use arkret_signatures::websocket_auth::{WebSocketAuthProofRequest, build_websocket_auth_proof};
use arkret_wire::websocket_binding::{
    WEBSOCKET_SUBPROTOCOL, WebSocketChannelErrorCode as ChannelCode, WebSocketOperationId,
};
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

use crate::harness::{ArkretServer, ClientSession, TestActorClient};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::device_revoke_live::device_station_env;
use crate::scenarios::human_device_producer_live::{database, standard_client};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;

pub struct Socket {
    stream: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    pub operations: std::collections::BTreeMap<String, WebSocketOperationId>,
}
impl std::ops::Deref for Socket {
    type Target = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
    fn deref(&self) -> &Self::Target {
        &self.stream
    }
}
impl std::ops::DerefMut for Socket {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.stream
    }
}
pub const WAIT: Duration = Duration::from_secs(40);

pub fn socket_url(server: &ArkretServer) -> Result<String> {
    let mut url = server.base_url().join("/_arkret/ws")?;
    url.set_scheme("wss")
        .map_err(|_| anyhow::anyhow!("WSS scheme"))?;
    Ok(url.to_string())
}

struct HandshakeTask<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for HandshakeTask<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn connect(
    server: &ArkretServer,
    origin: Option<&str>,
    protocol: &str,
) -> Result<Socket> {
    let ca = std::fs::read(server.tls_ca_path().context("real TLS fixture CA")?)?;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(&ca) {
        roots.add(certificate?)?;
    }
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut request = socket_url(server)?.into_client_request()?;
    if let Some(origin) = origin {
        request.headers_mut().insert("Origin", origin.parse()?);
    }
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", protocol.parse()?);
    // Keep the owned TLS handshake outside the large scenario poll stack.
    // Dropping the caller still cancels the handshake instead of detaching it.
    let mut handshake = HandshakeTask(tokio::spawn(async move {
        tokio_tungstenite::connect_async_tls_with_config(
            request,
            None,
            true,
            Some(Connector::Rustls(Arc::new(tls))),
        )
        .await
    }));
    let (socket, response) = (&mut handshake.0).await??;
    ensure!(
        response.status() == 101
            && response
                .headers()
                .get("sec-websocket-protocol")
                .is_some_and(|selected| selected == WEBSOCKET_SUBPROTOCOL),
        "exact selected subprotocol"
    );
    Ok(Socket {
        stream: socket,
        operations: Default::default(),
    })
}

pub async fn send(socket: &mut Socket, frame: &WebSocketClientFrame) -> Result<()> {
    frame.validate()?;
    socket
        .stream
        .send(Message::Text(
            String::from_utf8(arkret_canonical::canonical_json_bytes(frame)?)?.into(),
        ))
        .await?;
    if let WebSocketClientFrame::Open {
        channel_key,
        operation,
        ..
    } = frame
    {
        socket.operations.insert(channel_key.clone(), *operation);
    }
    Ok(())
}

pub async fn next(socket: &mut Socket) -> Result<WebSocketServerFrame> {
    loop {
        let message = tokio::time::timeout(WAIT, socket.next())
            .await?
            .context("live connection remains open")??;
        match message {
            Message::Text(text) => {
                let frame = WebSocketFrameIngress::new(262_144, None)
                    .decode_server_frame_for_channels(text.as_bytes(), |id| {
                        socket.operations.get(id).copied()
                    })
                    .map_err(|error| {
                        anyhow::anyhow!("server direction/schema: {}", error.message)
                    })?;
                if let WebSocketServerFrame::Ping { ping_nonce, .. } = frame {
                    send(socket, &WebSocketClientFrame::Pong { ping_nonce }).await?;
                } else {
                    match &frame {
                        WebSocketServerFrame::Opened { channel_key } => {
                            let operation = socket
                                .operations
                                .get(channel_key)
                                .context("opened unrequested channel")?;
                            eprintln!(
                                "[websocket-live] opened channel={channel_key} operation={operation}"
                            );
                        }
                        WebSocketServerFrame::ChannelError {
                            channel_key, error, ..
                        } => eprintln!(
                            "[websocket-live] channel_error channel={channel_key} code={}",
                            error.code
                        ),
                        WebSocketServerFrame::ChannelControl {
                            channel_key,
                            payload: WebSocketChannelControlPayload::Account(control),
                            ..
                        } => eprintln!(
                            "[websocket-live] control channel={channel_key} kind={:?} cursor_present={}",
                            control.kind,
                            control.cursor.is_some()
                        ),
                        WebSocketServerFrame::ChannelControl {
                            channel_key,
                            payload: WebSocketChannelControlPayload::Events(control),
                            ..
                        } => eprintln!(
                            "[websocket-live] control channel={channel_key} kind={:?} cursor_present={}",
                            control.kind,
                            control.cursor.is_some()
                        ),
                        _ => {}
                    }
                    return Ok(frame);
                }
            }
            Message::Ping(bytes) => socket.send(Message::Pong(bytes)).await?,
            Message::Pong(_) => {}
            Message::Close(close) => {
                bail!("unexpected physical close: {:?}", close.map(|c| c.code))
            }
            _ => bail!("server sent a non-text application frame"),
        }
    }
}

pub async fn until(
    socket: &mut Socket,
    predicate: impl Fn(&WebSocketServerFrame) -> bool,
) -> Result<WebSocketServerFrame> {
    tokio::time::timeout(WAIT, async {
        loop {
            let frame = next(socket).await?;
            if predicate(&frame) {
                return Ok(frame);
            }
            if let WebSocketServerFrame::Closed { channel_key, .. } = &frame {
                bail!("unexpected closed frame on {channel_key}");
            }
            if let WebSocketServerFrame::ChannelError {
                channel_key, error, ..
            } = frame
            {
                bail!("unexpected channel error {channel_key}: {}", error.code);
            }
        }
    })
    .await?
}

pub fn auth(
    client: &TestActorClient,
    url: &str,
    challenge: &WebSocketServerFrame,
    jti: &str,
) -> Result<WebSocketClientFrame> {
    let (connection_nonce, nonce) = match challenge {
        WebSocketServerFrame::Challenge {
            connection_nonce,
            nonce,
            ..
        } => (connection_nonce, nonce),
        _ => bail!("authentication requires the initial socket challenge"),
    };
    authenticate_nonce(client, url, connection_nonce, nonce, jti)
}

fn authenticate_nonce(
    client: &TestActorClient,
    url: &str,
    connection_nonce: &str,
    nonce: &str,
    jti: &str,
) -> Result<WebSocketClientFrame> {
    let ClientSession::Canonical { grant, signing_key } = client.session() else {
        bail!("standard device grant");
    };
    let proof = build_websocket_auth_proof(
        &WebSocketAuthProofRequest {
            base_url: url,
            session_grant: grant,
            nonce,
            issued_at: arkret_canonical::Timestamp::now(),
            jti,
        },
        signing_key,
    )?;
    Ok(WebSocketClientFrame::Authenticate {
        connection_nonce: connection_nonce.to_owned(),
        session_grant: grant.clone(),
        dpop_proof: proof.compact_jws,
    })
}

pub async fn authenticated(
    server: &ArkretServer,
    client: &TestActorClient,
) -> Result<(Socket, WebSocketClientFrame)> {
    authenticated_with_jti(server, client, &fresh_jti()).await
}

pub async fn authenticated_with_jti(
    server: &ArkretServer,
    client: &TestActorClient,
    jti: &str,
) -> Result<(Socket, WebSocketClientFrame)> {
    let origin = server.base_url().origin().ascii_serialization();
    let mut socket = connect(server, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    let challenge = next(&mut socket)
        .await
        .context("initial socket challenge")?;
    let frame = auth(client, &socket_url(server)?, &challenge, jti)?;
    send(&mut socket, &frame).await?;
    ensure!(
        matches!(
            next(&mut socket)
                .await
                .context("proof and current grant admission")?,
            WebSocketServerFrame::Welcome { .. }
        ),
        "authenticated welcome"
    );
    Ok((socket, frame))
}

pub fn fresh_jti() -> String {
    format!(
        "{}{}",
        crate::scenarios::mls_lifecycle_live::fresh_uuid_v7(),
        crate::scenarios::mls_lifecycle_live::fresh_uuid_v7()
    )
}

pub async fn closed(socket: &mut Socket, expected: u16) -> Result<()> {
    tokio::time::timeout(Duration::from_secs(12), async {
        while let Some(message) = socket.next().await {
            match message? {
                Message::Close(Some(frame)) => {
                    ensure!(
                        u16::from(frame.code) == expected,
                        "physical close {} != {expected}",
                        u16::from(frame.code)
                    );
                    return Ok(());
                }
                Message::Text(text) => {
                    WebSocketFrameIngress::new(262_144, None)
                        .decode_server_frame(text.as_bytes())
                        .map_err(|e| anyhow::anyhow!(e.message))?;
                }
                Message::Ping(bytes) => socket.send(Message::Pong(bytes)).await?,
                _ => {}
            }
        }
        bail!("connection ended without its normative close code")
    })
    .await?
}

pub async fn finish(socket: &mut Socket) -> Result<()> {
    socket
        .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
            code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal,
            reason: "".into(),
        }))
        .await?;
    closed(socket, 1000)
        .await
        .context("peer-initiated normal close reply")
}

pub fn events(realm: &str, after: Option<String>) -> Result<WebSocketOpenParameters> {
    Ok(WebSocketOpenParameters::Events(
        WebSocketEventsOpenParameters {
            include_authority_signatures: Some(true),
            stream_refs: Some(vec![arkret_wire::StreamRef::Realm {
                realm_id: arkret_wire::RealmId::new(realm)?,
            }]),
            actor_ids: None,
            catchup: after.as_ref().map(|_| true),
            after,
        },
    ))
}

pub async fn open(
    socket: &mut Socket,
    id: &str,
    parameters: WebSocketOpenParameters,
    operation: WebSocketOperationId,
) -> Result<()> {
    send(
        socket,
        &WebSocketClientFrame::Open {
            channel_key: id.to_owned(),
            operation,
            parameters,
        },
    )
    .await?;
    until(
        socket,
        |frame| matches!(frame,WebSocketServerFrame::Opened {channel_key} if channel_key==id),
    )
    .await
    .with_context(|| format!("open {id}"))?;
    ensure!(
        socket.operations.get(id) == Some(&operation),
        "opened channel replaced the requested operation"
    );
    Ok(())
}

pub fn cursor(frame: &WebSocketServerFrame, id: &str) -> Option<String> {
    match frame {
        WebSocketServerFrame::Data {
            channel_key,
            payload: WebSocketDataPayload::Account(frame),
        } if channel_key == id => frame.cursor.clone(),
        WebSocketServerFrame::ChannelControl {
            channel_key,
            payload: WebSocketChannelControlPayload::Account(frame),
            ..
        } if channel_key == id => frame.cursor.clone(),
        WebSocketServerFrame::Data {
            channel_key,
            payload: WebSocketDataPayload::Events(frame),
        } if channel_key == id => frame.cursor.clone(),
        WebSocketServerFrame::ChannelControl {
            channel_key,
            payload: WebSocketChannelControlPayload::Events(frame),
            ..
        } if channel_key == id => frame.cursor.clone(),
        _ => None,
    }
}

/// Consume a real Signal while the two durable rails share the same socket.
pub struct LiveSignalReader(Socket);

impl LiveSignalReader {
    pub async fn connect_signal(server: &ArkretServer, client: &TestActorClient) -> Result<Self> {
        let (mut socket, _) = authenticated(server, client).await?;
        open(
            &mut socket,
            "signal-1",
            WebSocketOpenParameters::Signal(Default::default()),
            WebSocketOperationId::SignalStreamSubscribe,
        )
        .await?;
        let mut reader = Self(socket);
        tokio::time::timeout(WAIT, async {
            match reader
                .next_frame()
                .await?
                .context("actual Signal channel remains open")?
            {
                arkret_models_collaboration::SignalStreamFrame::Heartbeat => {
                    Ok::<(), anyhow::Error>(())
                }
                other => bail!("Signal channel was not ready before publication: {other:?}"),
            }
        })
        .await??;
        Ok(reader)
    }

    pub async fn connect(
        server: &ArkretServer,
        client: &TestActorClient,
        realm: &str,
    ) -> Result<Self> {
        let (mut socket, _) = authenticated(server, client).await?;
        open(
            &mut socket,
            "account-1",
            WebSocketOpenParameters::Account(Default::default()),
            WebSocketOperationId::AccountStreamSubscribe,
        )
        .await?;
        until(&mut socket, |frame| cursor(frame, "account-1").is_some()).await?;
        open(
            &mut socket,
            "events-1",
            events(realm, None)?,
            WebSocketOperationId::CommittedEventStreamSubscribe,
        )
        .await?;
        until(&mut socket, |frame| cursor(frame, "events-1").is_some()).await?;
        open(
            &mut socket,
            "signal-1",
            WebSocketOpenParameters::Signal(Default::default()),
            WebSocketOperationId::SignalStreamSubscribe,
        )
        .await?;
        Ok(Self(socket))
    }

    /// Settle the separate durable rail before measuring Signal effects.
    pub(crate) async fn wait_for_committed_event(
        &mut self,
        expected: &arkret_wire::CommittedEventFullView,
    ) -> Result<()> {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFramePayload;
        // The committed reader's ordinary idle response waits up to 30s.
        // Wait for an actual frame through that poll, rather than sleeping.
        tokio::time::timeout(Duration::from_secs(35), async {
            loop {
                match next(&mut self.0).await? {
                    WebSocketServerFrame::Data {
                        channel_key,
                        payload: WebSocketDataPayload::Events(frame),
                    } if channel_key == "events-1" => {
                        if let Some(CommittedEventSubscribeFramePayload::CommittedEvent(view)) =
                            frame.payload
                            && view.commit().commit_id == expected.commit.commit_id
                        {
                            ensure!(
                                *view == arkret_wire::CommittedEventView::Full(expected.clone())
                            );
                            return Ok(());
                        }
                    }
                    WebSocketServerFrame::ChannelControl {
                        channel_key,
                        payload: WebSocketChannelControlPayload::Events(frame),
                        ..
                    } if channel_key == "events-1" && frame.is_terminal() => {
                        bail!(
                            "durable Events rail ended before exact transition: {:?}",
                            frame.kind
                        )
                    }
                    WebSocketServerFrame::Data {
                        payload: WebSocketDataPayload::Signal(frame),
                        ..
                    } if matches!(
                        *frame,
                        arkret_models_collaboration::SignalStreamFrame::Signal { .. }
                    ) =>
                    {
                        bail!("unexpected Signal while settling the durable Events rail")
                    }
                    WebSocketServerFrame::ChannelError { error, .. } => {
                        bail!("shared socket channel error: {}", error.code)
                    }
                    WebSocketServerFrame::Closed { .. } => bail!("shared socket closed"),
                    _ => {}
                }
            }
        })
        .await
        .context("exact accepted transition on the shared Events rail")?
    }

    pub async fn next_frame(
        &mut self,
    ) -> Result<Option<arkret_models_collaboration::SignalStreamFrame>> {
        loop {
            match next(&mut self.0).await? {
                WebSocketServerFrame::Data {
                    channel_key,
                    payload: WebSocketDataPayload::Signal(frame),
                } if channel_key == "signal-1" => return Ok(Some(*frame)),
                WebSocketServerFrame::ChannelControl {
                    channel_key,
                    payload: WebSocketChannelControlPayload::Heartbeat(_),
                    ..
                } if channel_key == "signal-1" => {
                    return Ok(Some(
                        arkret_models_collaboration::SignalStreamFrame::Heartbeat,
                    ));
                }
                WebSocketServerFrame::ChannelControl {
                    channel_key,
                    payload: WebSocketChannelControlPayload::Signal(frame),
                    ..
                } if channel_key == "signal-1" => return Ok(Some(*frame)),
                WebSocketServerFrame::ChannelError { error, .. } => {
                    bail!("shared Signal socket channel error: {}", error.code)
                }
                WebSocketServerFrame::Closed { .. } => bail!("shared Signal socket channel closed"),
                _ => {}
            }
        }
    }

    pub(crate) async fn finish(&mut self) -> Result<()> {
        finish(&mut self.0).await
    }
}

/// This does not replace the deterministic SDK known-answer fixture. It tests
/// the implementation's real Upgrade, pump, readers and durable auth store.
pub async fn run_transport_and_three_rails() -> Result<()> {
    crate::conformance::run_websocket_binding_suite()?;
    let Some(database) = database("websocket-live")? else {
        return Ok(());
    };
    let issuer = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let env = device_station_env(&issuer);
    let refs = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let server =
        ArkretServer::spawn_with_database_url("websocket-live", &database.connect_url, &refs)
            .await?;
    advertised_websocket(&server).await?;
    let (alice, _) = standard_client(
        &server,
        &issuer,
        "socket-alice",
        "ak:device:01904100-0000-7000-8000-000000002801",
    )
    .await?;
    let (bob, _) = standard_client(
        &server,
        &issuer,
        "socket-bob",
        "ak:device:01904100-0000-7000-8000-000000002802",
    )
    .await?;
    let realm = alice.create_realm("Socket authority tail").await?;
    let origin = server.base_url().origin().ascii_serialization();
    for (selected_origin, protocol) in [
        (None, WEBSOCKET_SUBPROTOCOL),
        (Some("https://unregistered.invalid"), WEBSOCKET_SUBPROTOCOL),
        (Some(origin.as_str()), "invalid.protocol"),
    ] {
        ensure!(
            connect(&server, selected_origin, protocol).await.is_err(),
            "Upgrade trust boundary rejects"
        );
    }
    let mut unauth = connect(&server, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    ensure!(matches!(
        next(&mut unauth).await?,
        WebSocketServerFrame::Challenge { .. }
    ));
    closed(&mut unauth, 1008).await?;

    let used_jti = fresh_jti();
    let (mut socket, proof) = authenticated_with_jti(&server, &alice, &used_jti).await?;
    let mut replay = connect(&server, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    next(&mut replay).await?;
    send(&mut replay, &proof).await?;
    closed(&mut replay, 1008).await?;
    let mut ledger_replay = connect(&server, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    let fresh_challenge = next(&mut ledger_replay).await?;
    // A valid proof for the new nonce still cannot reuse a consumed JTI.
    send(
        &mut ledger_replay,
        &auth(&alice, &socket_url(&server)?, &fresh_challenge, &used_jti)?,
    )
    .await?;
    closed(&mut ledger_replay, 1008)
        .await
        .context("shared replay ledger rejects fresh-nonce JTI reuse")?;
    eprintln!("[websocket-live] authentication and shared replay passed");
    let account = WebSocketOperationId::AccountStreamSubscribe;
    let committed = WebSocketOperationId::CommittedEventStreamSubscribe;
    let signal = WebSocketOperationId::SignalStreamSubscribe;
    open(
        &mut socket,
        "account-1",
        WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            include_authority_signatures: Some(true),
            ..Default::default()
        }),
        account,
    )
    .await?;
    let account_baseline = until(&mut socket, |frame| cursor(frame, "account-1").is_some())
        .await
        .context("account baseline cursor")?;
    let account_cursor = cursor(&account_baseline, "account-1").unwrap();
    open(&mut socket, "events-1", events(&realm, None)?, committed).await?;
    let events_baseline = until(&mut socket, |frame| cursor(frame, "events-1").is_some())
        .await
        .context("events baseline cursor")?;
    let events_cursor = cursor(&events_baseline, "events-1").unwrap();
    ensure!(
        account_cursor != events_cursor,
        "independent opaque cursor families"
    );
    open(
        &mut socket,
        "signal-1",
        WebSocketOpenParameters::Signal(Default::default()),
        signal,
    )
    .await?;
    // A refused logical channel must leave all three admitted rails alive.
    for index in 0..13 {
        open(
            &mut socket,
            &format!("capacity-{index}"),
            events(&realm, None)?,
            committed,
        )
        .await?;
    }
    send(
        &mut socket,
        &WebSocketClientFrame::Open {
            channel_key: "over-capacity".to_owned(),
            operation: committed,
            parameters: events(&realm, None)?,
        },
    )
    .await?;
    until(&mut socket, |frame| {
        matches!(frame,WebSocketServerFrame::ChannelError {channel_key,error,..}
        if channel_key=="over-capacity" && error.code==ChannelCode::Base(arkret_wire::ErrorCode::RateLimited))
    })
    .await?;
    // Reuse outranks both capacity and the absent selector. Neither the
    // existing subscription nor the failed key may be opened or closed.
    for key in ["events-1", "over-capacity"] {
        socket
            .send(Message::Text(
                serde_json::json!({"kind":"open","channel_key":key})
                    .to_string()
                    .into(),
            ))
            .await?;
        until(&mut socket, |frame| matches!(frame, WebSocketServerFrame::ChannelError {channel_key,error} if channel_key==key && error.code==ChannelCode::ChannelKeyReused)).await?;
    }
    for index in 0..13 {
        let id = format!("capacity-{index}");
        send(
            &mut socket,
            &WebSocketClientFrame::Close {
                channel_key: id.clone(),
                reason: WebSocketCloseReason::ClientRequest,
            },
        )
        .await?;
        until(
            &mut socket,
            |frame| matches!(frame,WebSocketServerFrame::Closed {channel_key,..} if channel_key==&id),
        )
        .await?;
    }
    send(
        &mut socket,
        &WebSocketClientFrame::Open {
            channel_key: "bad-cursor".to_owned(),
            operation: committed,
            parameters: events(&realm, Some("ak:cursor:AAAAAAAAAAAAAAAAAAAAAA".to_owned()))?,
        },
    )
    .await?;
    until(&mut socket, |frame| {
        matches!(frame,WebSocketServerFrame::ChannelError {channel_key,error,..}
        if channel_key=="bad-cursor" && error.code==ChannelCode::CursorInvalid)
    })
    .await?;
    eprintln!(
        "[websocket-live] channel_limit_16=1 refused_17th_isolated=1 invalid_cursor_isolated=1"
    );
    socket
        .send(Message::Text(
            r#"{"kind":"open","channel_key":"missing-selector","parameters":{"invalid":true}}"#
                .into(),
        ))
        .await?;
    until(&mut socket,|frame|matches!(frame,WebSocketServerFrame::ChannelError {channel_key,error,..} if channel_key=="missing-selector" && error.code==ChannelCode::OperationSelectorRequired)).await?;
    send(
        &mut socket,
        &WebSocketClientFrame::Close {
            channel_key: "events-1".to_owned(),
            reason: WebSocketCloseReason::ClientRequest,
        },
    )
    .await?;
    until(&mut socket,|frame|matches!(frame,WebSocketServerFrame::Closed {channel_key,..} if channel_key=="events-1")).await?;
    send(
        &mut socket,
        &WebSocketClientFrame::Open {
            channel_key: "events-1".to_owned(),
            operation: committed,
            parameters: events(&realm, Some(events_cursor.clone()))?,
        },
    )
    .await?;
    until(&mut socket,|frame|matches!(frame,WebSocketServerFrame::ChannelError {channel_key,error,..} if channel_key=="events-1" && error.code==ChannelCode::ChannelKeyReused)).await?;
    open(
        &mut socket,
        "events-2",
        events(&realm, Some(events_cursor.clone()))?,
        committed,
    )
    .await?;
    until(&mut socket,|frame|matches!(frame,WebSocketServerFrame::ChannelControl {channel_key,payload:WebSocketChannelControlPayload::Events(frame),..} if channel_key=="events-2" && frame.kind==arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind::CatchupComplete)).await?;
    let add_member = alice.add_member(&realm, &bob);
    tokio::pin!(add_member);
    let mut tail = None;
    loop {
        tokio::select! {
            result = &mut add_member => { result.context("accept member while serving socket heartbeats")?; break; }
            frame = next(&mut socket) => {
                let frame = frame.context("live socket during member admission")?;
                if matches!(&frame,WebSocketServerFrame::Data {channel_key,payload:WebSocketDataPayload::Events(_)} if channel_key=="events-2") {
                    tail = Some(frame);
                }
            }
        }
    }
    let data = if let Some(frame) = tail {
        frame
    } else {
        until(&mut socket,|frame|matches!(frame,WebSocketServerFrame::Data {channel_key,payload:WebSocketDataPayload::Events(_)} if channel_key=="events-2")).await.context("committed tail after member admission")?
    };
    ensure!(
        cursor(&data, "events-2").is_none(),
        "data must not advance a checkpoint"
    );
    if let WebSocketServerFrame::Data {
        payload: WebSocketDataPayload::Events(frame),
        ..
    } = &data
    {
        ensure!(
            frame
                .committed_event()
                .context("formal committed view")?
                .commit()
                .require_realm_id()
                .expect("Realm commit")
                .clone()
                .as_str()
                == realm
        );
    }
    // Lose the connection after delivery, before persisting the cursor. No
    // WebSocket close handshake or timing race is involved.
    drop(socket);
    let (mut replay, _) = authenticated(&server, &alice).await?;
    open(
        &mut replay,
        "redelivery",
        events(&realm, Some(events_cursor.clone()))?,
        committed,
    )
    .await?;
    let WebSocketServerFrame::Data {
        payload: WebSocketDataPayload::Events(original),
        ..
    } = &data
    else {
        bail!("expected committed delivery")
    };
    let expected = original
        .committed_event()
        .context("original event")?
        .commit()
        .event_ref
        .clone();
    // Membership admission can emit an invite and its acceptance. The
    // interrupted socket may have seen just the first of those commits.
    let (tail_cursor, position) = tokio::time::timeout(WAIT, async {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
            CommittedEventStreamTrace, CommittedEventSubscribeFrameKind as Kind,
        };
        let mut trace = CommittedEventStreamTrace::for_selection(
            true,
            Some(events_cursor.clone()),
            vec![
                original
                    .committed_event()
                    .context("original event")?
                    .commit()
                    .stream_ref
                    .clone(),
            ],
        )
        .with_authority_signatures(true);
        let mut observed = 0;
        let mut last_position = None;
        loop {
            match next(&mut replay).await? {
                WebSocketServerFrame::Data {
                    channel_key,
                    payload: WebSocketDataPayload::Events(frame),
                } if channel_key == "redelivery" => {
                    trace.push(&frame)?;
                    let commit = frame.committed_event().context("replayed event")?.commit();
                    if commit.event_ref == expected {
                        observed += 1;
                    }
                    last_position = Some(commit.stream_position);
                }
                WebSocketServerFrame::ChannelControl {
                    channel_key,
                    payload: WebSocketChannelControlPayload::Events(frame),
                } if channel_key == "redelivery" => {
                    trace.push(&frame)?;
                    ensure!(
                        frame.anchored_stream_commits.is_none(),
                        "full replay must omit anchors"
                    );
                    if frame.kind == Kind::CatchupComplete {
                        break;
                    }
                }
                WebSocketServerFrame::ChannelError { error, .. } => {
                    bail!("replay failed: {}", error.code)
                }
                _ => {}
            }
        }
        trace.finish()?;
        ensure!(
            observed == 1,
            "interrupted delivery was not replayed exactly once in catchup"
        );
        Ok::<_, anyhow::Error>((
            trace
                .resume_cursor()
                .context("replayed data lacks checkpoint")?
                .to_owned(),
            last_position.context("missing replayed position")?,
        ))
    })
    .await??;
    ensure!(tail_cursor != events_cursor, "replay did not advance");
    finish(&mut replay).await?;
    drop(replay);
    let strand = alice.default_strand_id(&realm)?;
    let prefix = alice
        .send_message(&realm, &strand, "segment prefix")
        .await?;
    let terminal = alice.send_message(&realm, &strand, "segment tail").await?;
    let request = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: arkret_wire::RealmId::new(&realm)?,
        },
        direction: arkret_wire::StreamScanDirection::After(Some(position)),
        limit: 2,
    };
    let originals = alice.sdk().scan_commit_stream(&request).await?;
    ensure!(originals.committed_events.len() == 2);
    for (event, row) in [&prefix, &terminal]
        .into_iter()
        .zip(&originals.committed_events)
    {
        ensure!(
            row.commit().event_ref == crate::harness::submitted_event_id(event)?,
            "scan after replay position {position} returned an unexpected commit at {}",
            row.commit().stream_position
        );
    }
    let page = alice
        .post("/_arkret/self/streams/scan")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(&request)?)
        .send()
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;
    let mut expected_page = serde_json::to_value(&originals)?;
    expected_page["committed_events"][0]["commit"]
        .as_object_mut()
        .context("segment prefix")?
        .remove("signature")
        .context("original signature")?;
    ensure!(
        page["committed_events"] == expected_page["committed_events"],
        "scan must sign the exact segment tail"
    );
    let (mut projected, _) = authenticated(&server, &alice).await?;
    let mut parameters = events(&realm, Some(tail_cursor.clone()))?;
    if let WebSocketOpenParameters::Events(p) = &mut parameters {
        p.include_authority_signatures = None;
    }
    open(&mut projected, "projected", parameters, committed).await?;
    tokio::time::timeout(WAIT, async {
        use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
            CommittedEventStreamTrace, CommittedEventSubscribeFrameKind as Kind, SelfReadCommit,
        };
        let mut trace = CommittedEventStreamTrace::for_selection(
            true,
            Some(tail_cursor.clone()),
            vec![request.stream_ref.clone()],
        );
        let mut observed = 0usize;
        let mut anchored = false;
        loop {
            match next(&mut projected).await? {
                WebSocketServerFrame::Data {
                    payload: WebSocketDataPayload::Events(frame),
                    ..
                } => {
                    trace.push(&frame)?;
                    let core = frame
                        .read_projection(false)?
                        .context("expected unsigned projection")?
                        .commit();
                    let original = originals
                        .committed_events
                        .get(observed)
                        .context("extra delivery")?
                        .commit();
                    ensure!(
                        core == &SelfReadCommit::from(original),
                        "projected commit {} at {} differs from scan {} at {}",
                        core.commit_id,
                        core.stream_position,
                        original.commit_id,
                        original.stream_position
                    );
                    observed += 1;
                }
                WebSocketServerFrame::ChannelControl {
                    payload: WebSocketChannelControlPayload::Events(frame),
                    ..
                } => {
                    trace.push(&frame)?;
                    if let Some(anchors) = &frame.anchored_stream_commits {
                        ensure!(!anchored && observed == 2 && anchors.len() == 1);
                        let tail = originals.committed_events[1].commit();
                        ensure!(&anchors[0].bind(&SelfReadCommit::from(tail))? == tail);
                        anchored = true;
                    }
                    if frame.kind == Kind::CatchupComplete {
                        break;
                    }
                }
                WebSocketServerFrame::ChannelError { error, .. } => {
                    bail!("projection failed: {}", error.code)
                }
                _ => {}
            }
        }
        trace.finish()?;
        ensure!(anchored, "projection lacked the original segment tail");
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    eprintln!("[websocket-live] self_scan_tail=1 checkpoint_anchor=1 projected_events=2");
    finish(&mut projected).await?;
    drop(projected);
    let (mut resumed, _) = authenticated(&server, &alice).await?;
    open(
        &mut resumed,
        "account-resume",
        WebSocketOpenParameters::Account(WebSocketAccountOpenParameters {
            after: Some(account_cursor),
            include_authority_signatures: Some(true),
            catchup: Some(true),
            ..Default::default()
        }),
        account,
    )
    .await?;
    until(&mut resumed, |frame| {
        cursor(frame, "account-resume").is_some()
    })
    .await?;
    open(
        &mut resumed,
        "events-resume",
        events(&realm, Some(tail_cursor))?,
        committed,
    )
    .await?;
    until(&mut resumed,|frame|matches!(frame,WebSocketServerFrame::ChannelControl {channel_key,payload:WebSocketChannelControlPayload::Events(frame),..} if channel_key=="events-resume" && frame.kind==arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind::CatchupComplete)).await?;
    open(
        &mut resumed,
        "signal-resume",
        WebSocketOpenParameters::Signal(Default::default()),
        signal,
    )
    .await?;
    finish(&mut resumed).await?;
    drop(resumed);
    eprintln!("[websocket-live] three rails and independent durable resume passed");

    let (mut malformed, _) = authenticated(&server, &alice).await?;
    malformed
        .send(Message::Text(
            r#"{"kind":"pong","kind":"pong","ping_nonce":"duplicate"}"#.into(),
        ))
        .await?;
    closed(&mut malformed, 1002)
        .await
        .context("duplicate member close 1002")?;
    let (mut binary, _) = authenticated(&server, &alice).await?;
    binary.send(Message::Binary(vec![1, 2, 3].into())).await?;
    closed(&mut binary, 1002)
        .await
        .context("binary frame close 1002")?;
    let (mut oversized, _) = authenticated(&server, &alice).await?;
    oversized
        .send(Message::Text("x".repeat(262_145).into()))
        .await?;
    closed(&mut oversized, 1009)
        .await
        .context("advertised limit close 1009")?;
    eprintln!("[websocket-live] malformed, binary and oversized frames passed");

    let short_principal = alice
        .principal
        .as_ref()
        .context("accepted founding device")?;
    let short_grant = crate::scenarios::bridge_contracts::session_grant::mock_session_grant(
        short_principal.core_id.as_str(),
        short_principal.device_id.as_str(),
        server.service_id().as_str(),
    );
    issuer.bind_founding_device_grant_until(
        &short_grant,
        short_principal.core_id.as_str(),
        short_principal.device_id.as_str(),
        short_principal.founding_authorize_event_id.as_str(),
        &short_principal.device_signing_key.verifying_key(),
        arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(15),
    )?;
    let short_client = server.client_with_founding_device_grant(short_principal, short_grant)?;
    let (mut refresh, initial) = authenticated(&server, &short_client).await?;
    open(
        &mut refresh,
        "reauth-signal",
        WebSocketOpenParameters::Signal(Default::default()),
        signal,
    )
    .await?;
    let challenge = until(&mut refresh, |frame| {
        matches!(frame, WebSocketServerFrame::ReauthRequired { .. })
    })
    .await?;
    let principal = alice
        .principal
        .as_ref()
        .context("accepted founding device")?;
    let new_grant = crate::scenarios::bridge_contracts::session_grant::unissued_session_grant(
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        server.service_id().as_str(),
    );
    issuer.bind_founding_device_grant(
        &new_grant,
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        principal.founding_authorize_event_id.as_str(),
        &principal.device_signing_key.verifying_key(),
    )?;
    let refreshed = server.client_with_founding_device_grant(principal, new_grant.clone())?;
    let WebSocketClientFrame::Authenticate {
        connection_nonce, ..
    } = initial
    else {
        bail!("missing initial connection binding")
    };
    let WebSocketServerFrame::ReauthRequired { nonce, .. } = challenge else {
        bail!("missing reauthentication nonce")
    };
    send(
        &mut refresh,
        &authenticate_nonce(
            &refreshed,
            &socket_url(&server)?,
            &connection_nonce,
            &nonce,
            &fresh_jti(),
        )?,
    )
    .await?;
    ensure!(
        matches!(
            next(&mut refresh).await?,
            WebSocketServerFrame::Welcome { .. }
        ),
        "same holder fresh grant reauth accepted"
    );
    issuer.revoke_grant(&new_grant)?;
    closed(&mut refresh, 1008).await?;
    eprintln!(
        "[websocket-live] TLS Upgrade negatives=3 auth_timeout=1 proof_replay=1 three_rails=1 selector_precedence=1 channel_isolation=1 durable_resume=2 binary_duplicate_oversize=3 reauth=1 current_grant_revoke=1"
    );
    Ok(())
}

pub async fn realm_head(
    client: &TestActorClient,
    realm: &str,
) -> Result<arkret_wire::CommitStreamHead> {
    let mut authority_nonce = [0u8; 32];
    getrandom::fill(&mut authority_nonce).map_err(anyhow::Error::msg)?;
    Ok(client
        .sdk()
        .realm_authority_bundle(&arkret_wire::RealmAuthorityBundleRequestBody {
            realm_id: arkret_wire::RealmId::new(realm)?,
            nonce: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                authority_nonce,
            ))
            .map_err(anyhow::Error::msg)?,
        })
        .await?
        .current_assertion
        .realm_stream_head)
}

pub async fn advertised_websocket(
    server: &ArkretServer,
) -> Result<arkret_models_discovery::ServiceDescribe> {
    let description = server
        .sdk()?
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await?;
    description.validate()?;
    ensure!(
        description
            .supported_profiles
            .iter()
            .any(|profile| profile.as_str() == arkret_wire::ProfileId::BINDING_WEBSOCKET_V1)
    );
    ensure!(
        arkret_models_discovery::websocket_binding::websocket_operations_reachable(&description)
    );
    let Some(arkret_models_discovery::TransportBinding::Websocket {
        base_url,
        max_frame_bytes,
        max_channel_count,
    }) =
        arkret_models_discovery::websocket_binding::select_websocket_binding(&description, 262_144)
    else {
        bail!("complete canonical WS discovery required")
    };
    ensure!(
        base_url == &socket_url(server)? && *max_frame_bytes == 262_144 && *max_channel_count == 16
    );
    for operation in arkret_wire::WebSocketOperationId::ALL {
        let operation = arkret_wire::ServiceOperationId::from_wire(operation.as_str())
            .context("registered operation")?;
        ensure!(
            description.supports_operation_binding(operation, arkret_wire::BindingKind::HttpJson)
        );
    }
    Ok(description)
}

pub async fn run_production_discovery() -> Result<()> {
    let Some(database) = database("websocket-production")? else {
        return Ok(());
    };
    let issuer = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let mut env = device_station_env(&issuer);
    env.push(("COLAND_DEVELOPMENT_MODE".to_owned(), "false".to_owned()));
    let refs = env
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect::<Vec<_>>();
    let server =
        ArkretServer::spawn_with_database_url("websocket-production", &database.connect_url, &refs)
            .await?;
    let description = advertised_websocket(&server).await?;
    ensure!(!description.development_mode);
    ensure!(
        !description
            .supported_profiles
            .iter()
            .any(|profile| profile.as_str() == "ak.profile.conformance_harness.v1")
    );
    let origin = server.base_url().origin().ascii_serialization();
    let mut socket = connect(&server, Some(&origin), WEBSOCKET_SUBPROTOCOL).await?;
    ensure!(matches!(
        next(&mut socket).await?,
        WebSocketServerFrame::Challenge { .. }
    ));
    socket.close(None).await?;
    eprintln!(
        "[websocket-live] production_mode=1 complete_discovery=1 canonical_tls_upgrade_challenge=1 harness_profile_absent=1 http_fallback_reachable=3"
    );
    Ok(())
}
