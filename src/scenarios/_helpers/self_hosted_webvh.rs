//! Method-only HTTPS host for controller-signed WebVH originals.
//! No registration, account, authorization or signing endpoint is installed.

use std::sync::{Arc, RwLock};

use anyhow::{Context as _, Result, ensure};
use arkret_wire::Did;
use salvo::conn::rustls::{Keycert, RustlsConfig};
use salvo::conn::{Listener, TcpListener};
use salvo::prelude::*;
use serde_json::Value;

use crate::harness::{ArkretServer, reserve_port};

#[derive(Clone, Default)]
struct Files(Arc<RwLock<std::collections::BTreeMap<String, Vec<u8>>>>);

#[handler]
impl Files {
    async fn handle(&self, req: &mut Request, res: &mut Response) {
        let path = req.uri().path();
        let bytes = self.0.read().expect("method files").get(path).cloned();
        let Some(bytes) = bytes else {
            res.status_code(StatusCode::NOT_FOUND);
            return;
        };
        let mime = if path.ends_with(".jsonl") {
            "application/jsonl"
        } else {
            "application/json"
        };
        res.headers_mut()
            .insert("content-type", mime.parse().unwrap());
        if res.write_body(bytes).is_err() {
            res.status_code(StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
}

pub(crate) struct MethodHost {
    pub base: url::Url,
    files: Files,
    identity: (std::path::PathBuf, std::path::PathBuf),
    listener: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for MethodHost {
    fn drop(&mut self) {
        if let Some(task) = self.listener.take() {
            task.abort();
        }
    }
}

impl MethodHost {
    pub async fn start(station: &ArkretServer) -> Result<Self> {
        let mut port = reserve_port()?;
        let base = format!("https://127.0.0.1:{}/", port.port()).parse()?;
        let mut host = Self {
            base,
            files: Files::default(),
            identity: station.native_test_tls_identity_paths()?,
            listener: None,
        };
        port.release();
        host.resume().await?;
        Ok(host)
    }

    pub async fn stop(&mut self) {
        if let Some(task) = self.listener.take() {
            task.abort();
            let _ = task.await;
        }
    }

    pub async fn resume(&mut self) -> Result<()> {
        ensure!(self.listener.is_none(), "host already running");
        let acceptor = TcpListener::new(format!(
            "127.0.0.1:{}",
            self.base.port().context("test port")?
        ))
        .rustls(RustlsConfig::new(
            Keycert::new()
                .cert_from_path(&self.identity.0)?
                .key_from_path(&self.identity.1)?,
        ))
        .try_bind()
        .await?;
        let router = Router::with_path("{**rest}").get(self.files.clone());
        self.listener = Some(tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        }));
        Ok(())
    }

    /// The controller supplies a complete history. Reject every edit of a
    /// published prefix and only serve locators actually present in the chain.
    pub fn publish(&self, entries: &[Value]) -> Result<()> {
        let current = entries.last().context("empty history")?;
        let did = Did::new(current["state"]["id"].as_str().context("method subject")?)?;
        arkret_identity::verify_did_webvh_v1_log_and_witness_records(&did, entries, &[])?;
        self.write_history(entries, current)
    }

    /// Organization inception also binds an operational control key. The
    /// Human-only identity-anchor profile forbids that key.
    pub fn publish_organization(&self, did: &Did, inception: &Value) -> Result<()> {
        let entries = std::slice::from_ref(inception);
        arkret_identity::verify_did_webvh_v1_chain_and_witness_records(did, entries, &[])?;
        self.write_history(entries, inception)
    }

    fn write_history(&self, entries: &[Value], current: &Value) -> Result<()> {
        let mut log = Vec::new();
        let mut paths = Vec::new();
        for entry in entries {
            log.extend(arkret_canonical::canonical_json_bytes(entry)?);
            log.push(b'\n');
            let name = Did::new(entry["state"]["id"].as_str().context("method subject")?)?;
            let url = url::Url::parse(&arkret_identity::DidWebvhResolver::log_url(&name)?)?;
            if url.origin() == self.base.origin() {
                paths.push(url.path().to_owned());
            }
        }
        ensure!(!paths.is_empty(), "history names no local locator");
        let document = arkret_canonical::canonical_json_bytes(&current["state"])?;
        let mut files = self.files.0.write().expect("method files");
        for path in &paths {
            if let Some(previous) = files.get(path) {
                ensure!(log.starts_with(previous), "self-hosted history would fork");
            }
        }
        for path in paths {
            files.insert(path.trim_end_matches('l').to_string(), document.clone());
            files.insert(path, log.clone());
        }
        Ok(())
    }

    pub async fn read(&self, station: &ArkretServer, did: &Did) -> Result<Vec<Value>> {
        let url = url::Url::parse(&arkret_identity::DidWebvhResolver::log_url(did)?)?;
        ensure!(url.origin() == self.base.origin(), "wrong method origin");
        let bytes = station
            .http()
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        arkret_identity::verify_did_webvh_v1_chain_and_witness_bytes(did, &bytes, None)?;
        std::str::from_utf8(&bytes)?
            .lines()
            .map(|line| Ok(serde_json::from_str(line)?))
            .collect()
    }
}
