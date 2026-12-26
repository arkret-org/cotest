//! Execute admission ordering separately from connection-level frame rejection.
use std::collections::{BTreeMap, BTreeSet};

use arkret_models_collaboration::sync_frames::websocket::{
    WebSocketClientIngress, WebSocketOpenEnvelope,
};
use arkret_wire::ErrorCode;
use arkret_wire::websocket_binding::WebSocketChannelErrorCode as Code;

use super::*;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpenTrace {
    max_channel_count: usize,
    steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    connection: String,
    command: String,
    channel_key: String,
    result: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OpenCase {
    name: String,
    conditions: Conditions,
    result: Code,
    mutated_input: Value,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct Conditions {
    reused: bool,
    drain: bool,
    full: bool,
    advertised: Option<bool>,
    signal_open: bool,
    cursor_kind: Option<String>,
    cursor_remaining_ms: Option<i64>,
    chain_matches: Option<bool>,
    authorized: Option<bool>,
}

fn envelope(codec: &WebSocketFrameIngress, value: &Value) -> Result<WebSocketOpenEnvelope> {
    match codec
        .decode_server_ingress(&serde_json::to_vec(value)?)
        .map_err(|e| anyhow!("open rejected at connection level: {}", e.message))?
    {
        WebSocketClientIngress::Open(open) => Ok(open),
        _ => bail!("expected an open envelope"),
    }
}

#[derive(Default)]
struct Connection {
    used: BTreeSet<String>,
    pending: BTreeSet<String>,
    opened: BTreeSet<String>,
}

pub(super) fn run(fixture: &WebSocketBindingFixture, limits: &FixtureLimits) -> Result<()> {
    let codec = WebSocketFrameIngress::new(limits.fixture_advertised_max_frame_bytes, None);
    let trace = &fixture.open_trace;
    let event_open: Value = serde_json::from_str(
        &frame_case(
            &fixture.frame_schema_cases,
            "frame_schema_cases_open_events",
        )?
        .wire_utf8,
    )?;
    let mut connections = BTreeMap::<&str, Connection>::new();
    ensure!(trace.steps.len() == 16 && trace.max_channel_count == 2);
    for step in &trace.steps {
        let conn = connections.entry(&step.connection).or_default();
        let key = &step.channel_key;
        let actual = match step.command.as_str() {
            "open" => {
                let mut value = event_open.clone();
                value["channel_key"] = Value::String(key.clone());
                let open = envelope(&codec, &value)?;
                let full = conn.pending.len() + conn.opened.len() >= trace.max_channel_count;
                match open.admit(&mut conn.used, false, |_| true, |_| full) {
                    Ok(_) => {
                        ensure!(conn.pending.insert(key.clone()));
                        "pending"
                    }
                    Err(code) => code.as_str(),
                }
            }
            "complete" if conn.pending.remove(key) && conn.opened.insert(key.clone()) => "opened",
            "close" if conn.opened.remove(key) => "closed",
            other => bail!("invalid trace transition {other} for {key}"),
        };
        ensure!(
            actual == step.result,
            "open trace {key}: {actual} != {}",
            step.result
        );
    }
    ensure!(connections.len() == 2);
    let mut names = BTreeSet::new();
    for case in &fixture.open_admission {
        ensure!(names.insert(&case.name));
        let open = envelope(&codec, &case.mutated_input)?;
        let key = open.channel_key.clone();
        let c = &case.conditions;
        let mut used = BTreeSet::new();
        if c.reused {
            used.insert(key.clone());
        }
        let actual = open
            .admit(
                &mut used,
                c.drain,
                |_| c.advertised != Some(false),
                |op| c.full || (c.signal_open && op == WebSocketOperationId::SignalStreamSubscribe),
            )
            .and_then(|(_, params)| {
                // The fixture supplies the cursor store and authority outcomes.
                if let WebSocketOpenParameters::Account(ref p) = params
                    && p.after.is_some()
                {
                    if c.cursor_kind
                        .as_deref()
                        .is_some_and(|kind| kind != "account")
                    {
                        return Err(Code::CursorInvalid);
                    }
                    if c.cursor_remaining_ms.is_some_and(|ms| ms <= 0) {
                        return Err(Code::CursorExpired);
                    }
                    if c.chain_matches == Some(false) {
                        return Err(Code::CursorIntegrityInvalid);
                    }
                }
                if c.authorized == Some(false) {
                    return Err(ErrorCode::CapabilityDenied.into());
                }
                Ok(())
            });
        ensure!(
            actual == Err(case.result) && used.contains(&key),
            "open admission {}: {actual:?}, expected {}",
            case.name,
            case.result
        );
    }
    ensure!(names.len() == 15);
    Ok(())
}
