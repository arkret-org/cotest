//! HTTP-only Service method faults around a retained, independently running SUT.
use std::collections::BTreeMap;

use anyhow::ensure;
use arkret_keystore::{EncryptedFileKeyStore, KeyBytes, KeyStore};
use arkret_models_identity::{AuthenticatedServiceResolution, ResolutionMethodHistoryEvidence};
use cotest_test_support::operation_observation::{
    NativeOperationObservations, observe, record_response,
};
use salvo::conn::rustls::{Keycert, RustlsConfig};
use salvo::conn::{Listener, TcpListener as HttpListener};
use salvo::prelude::*;

use super::*;

#[derive(Clone, Default)]
pub struct ServiceRouteControl(Arc<Mutex<FaultState>>);

#[derive(Default)]
struct FaultState {
    method_only: bool,
    replies: BTreeMap<String, (u16, Vec<u8>)>,
    allowed_body_digests: BTreeMap<String, String>,
    requests: BTreeMap<String, usize>,
    upstream: Option<Url>,
    forwarded: BTreeMap<(String, String), usize>,
    operation_observations: NativeOperationObservations,
}

impl ServiceRouteControl {
    pub fn reply(&self, path: &str, status: u16, bytes: Vec<u8>) {
        let mut state = self.0.lock().unwrap();
        state.allowed_body_digests.remove(path);
        state.replies.insert(path.into(), (status, bytes));
    }
    pub fn clear(&self) {
        let mut state = self.0.lock().unwrap();
        state.replies.clear();
        state.allowed_body_digests.clear();
    }

    /// Keep the network fault for retries, forwarding only one exact test body.
    /// A locally generated fault still receives no production execution credit.
    pub(crate) fn allow_body_during_fault(&self, path: &str, digest: String) {
        self.0
            .lock()
            .unwrap()
            .allowed_body_digests
            .insert(path.into(), digest);
    }
    pub fn requests(&self, path: &str) -> usize {
        self.0
            .lock()
            .unwrap()
            .requests
            .get(path)
            .copied()
            .unwrap_or(0)
    }
}

pub struct ServiceRouteRelay {
    control: ServiceRouteControl,
    task: tokio::task::JoinHandle<()>,
    public_base: Url,
    service_id: arkret_wire::DidCoreId,
    trust_domain: arkret_wire::TrustDomainId,
}
impl ServiceRouteRelay {
    pub fn control(&self) -> ServiceRouteControl {
        self.control.clone()
    }

    /// Actual forwarded peer bytes only. A locally supplied fault response
    /// returns before recording and cannot certify a production operation.
    pub fn operation_observations(&self) -> NativeOperationObservations {
        self.control
            .0
            .lock()
            .unwrap()
            .operation_observations
            .clone()
    }

    pub fn select_backend(&self, server: &ArkretServer) -> Result<()> {
        ensure!(
            server.service_id == self.service_id && server.trust_domain == self.trust_domain,
            "route relay backend belongs to another Station"
        );
        let config = server
            .external_restart
            .as_ref()
            .context("owned relay backend")?;
        self.control.0.lock().unwrap().upstream =
            Some(Url::parse(&format!("https://{}/", config.bind))?);
        Ok(())
    }

    pub fn forwarded_requests(&self, server: &ArkretServer, path: &str) -> Result<usize> {
        let config = server
            .external_restart
            .as_ref()
            .context("owned relay backend")?;
        let upstream = Url::parse(&format!("https://{}/", config.bind))?;
        Ok(self
            .control
            .0
            .lock()
            .unwrap()
            .forwarded
            .get(&(upstream.to_string(), path.to_owned()))
            .copied()
            .unwrap_or(0))
    }
}
impl Drop for ServiceRouteRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct Relay {
    upstream: Url,
    public_base: Url,
    http: HttpClient,
    control: ServiceRouteControl,
}
impl Relay {
    async fn forward(&self, req: &mut Request, res: &mut Response) -> Result<()> {
        let path = req.uri().path().to_owned();
        let account_stream = path == "/_arkret/self/account/subscribe";
        let (mut replacement, upstream, allowed_digest) = {
            let mut state = self.control.0.lock().unwrap();
            *state.requests.entry(path.clone()).or_default() += 1;
            let replacement = state.replies.get(&path).cloned().or_else(|| {
                (state.method_only && !path.starts_with("/webvh/")).then(|| {
                    (
                        503,
                        b"retired service endpoint; method hosting only".to_vec(),
                    )
                })
            });
            (
                replacement,
                state
                    .upstream
                    .clone()
                    .unwrap_or_else(|| self.upstream.clone()),
                state.allowed_body_digests.get(&path).cloned(),
            )
        };
        if let Some(digest) = allowed_digest {
            let body = req.payload_with_max_size(16 * 1024 * 1024).await?;
            if arkret_canonical::sha256_digest(body) == digest {
                replacement = None;
            }
        }
        if let Some((status, bytes)) = replacement {
            res.status_code(salvo::http::StatusCode::from_u16(status)?);
            res.headers_mut().insert(
                "content-type",
                if path.ends_with(".jsonl") {
                    "application/jsonl; charset=utf-8"
                } else if path.ends_with("/did.json") {
                    "application/did+json; charset=utf-8"
                } else {
                    "application/json"
                }
                .parse()?,
            );
            res.write_body(bytes)?;
            return Ok(());
        }
        let target = upstream.join(
            req.uri()
                .path_and_query()
                .context("route relay path")?
                .as_str(),
        )?;
        let body = req.payload_with_max_size(16 * 1024 * 1024).await?.to_vec();
        let recorded = if arkret_wire::ServiceOperationId::from_http_request(
            req.method().as_str(),
            req.uri().path(),
        )
        .map(arkret_wire::ServiceOperationId::as_str)
        .is_some_and(|operation| {
            matches!(
                operation,
                "ak.peer.realm_authority.command.handoff.v1"
                    | "ak.peer.mls.recovery_scope.command.reconcile.v1"
                    | arkret_wire::ServiceOperationId::PEER_APPLET_CONFIGURATION_COMMAND_SUBMIT_V1
                    | arkret_wire::ServiceOperationId::PEER_CONSENT_READ_CURRENT_V1
                    | arkret_wire::ServiceOperationId::PEER_CONSENT_COMMAND_REQUEST_V1
                    | arkret_wire::ServiceOperationId::PEER_CONSENT_COMMAND_PROXY_V1
                    | arkret_wire::ServiceOperationId::PEER_CONSENT_EFFECT_COMMAND_PUBLISH_V1
            )
        }) {
            let public = self.public_base.join(
                req.uri()
                    .path_and_query()
                    .context("observed peer path")?
                    .as_str(),
            )?;
            let mut original = reqwest::Request::new(req.method().clone(), public);
            *original.headers_mut() = req.headers().clone();
            *original.body_mut() = Some(body.clone().into());
            Some(original)
        } else {
            None
        };
        let mut headers = req.headers().clone();
        let authority = req
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
            .context("route relay ingress authority")?;
        headers.insert("host", authority.parse()?);
        headers.insert("x-forwarded-host", authority.parse()?);
        headers.remove("connection");
        headers.remove("transfer-encoding");
        let response = self
            .http
            .request(req.method().clone(), target)
            .headers(headers)
            .body(body)
            .send()
            .await?;
        *self
            .control
            .0
            .lock()
            .unwrap()
            .forwarded
            .entry((upstream.to_string(), path))
            .or_default() += 1;
        let upstream_status = response.status();
        res.status_code(upstream_status);
        let mut headers = response.headers().clone();
        headers.remove("content-length");
        headers.remove("transfer-encoding");
        headers.remove("connection");
        *res.headers_mut() = headers;
        if account_stream {
            res.stream(response.bytes_stream());
        } else {
            let bytes = response.bytes().await?;
            if upstream_status.is_success()
                && let Some(original) = recorded
            {
                let (recorded, observations) = observe(async {
                    record_response(Some(&original), upstream_status.as_u16(), &bytes)
                })
                .await;
                recorded?;
                ensure!(
                    observations.accepted_identity_material.is_empty()
                        && observations.issuer_bindings.is_empty(),
                    "relay observation cannot substitute issuer authority"
                );
                self.control
                    .0
                    .lock()
                    .unwrap()
                    .operation_observations
                    .exchanges
                    .extend(observations.exchanges);
            }
            res.write_body(bytes)?;
        }
        Ok(())
    }
}
#[handler]
impl Relay {
    async fn handle(&self, req: &mut Request, res: &mut Response) {
        if let Err(error) = self.forward(req, res).await {
            res.status_code(salvo::http::StatusCode::BAD_GATEWAY);
            res.render(error.to_string());
        }
    }
}

async fn listen(
    tls: &HarnessTls,
    public: &Url,
    upstream: Url,
    service_id: arkret_wire::DidCoreId,
    trust_domain: arkret_wire::TrustDomainId,
) -> Result<ServiceRouteRelay> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let acceptor = HttpListener::new(format!(
        "127.0.0.1:{}",
        public.port().context("route relay port")?
    ))
    .rustls(RustlsConfig::new(
        Keycert::new()
            .cert_from_path(&tls.cert_path)?
            .key_from_path(&tls.key_path)?,
    ))
    .try_bind()
    .await?;
    let control = ServiceRouteControl::default();
    let relay = Relay {
        upstream,
        public_base: public.clone(),
        // Preserve the original Host over the private hop. HTTP/2 derives
        // :authority from the backend URL, which names the relay's private
        // port rather than the WebVH method host.
        http: tls.http_client_builder()?.http1_only().build()?,
        control: control.clone(),
    };
    let router = Router::new()
        .goal(relay.clone())
        .push(Router::with_path("{**rest}").goal(relay));
    Ok(ServiceRouteRelay {
        control,
        public_base: public.clone(),
        service_id,
        trust_domain,
        task: tokio::spawn(async move {
            Server::new(acceptor).serve(router).await;
        }),
    })
}

impl ArkretServer {
    pub async fn install_service_route_relay(&mut self) -> Result<ServiceRouteRelay> {
        ensure!(
            self.external_restart.is_some(),
            "route relay requires an owned process"
        );
        let tls = self._tls.clone().context("route relay requires run TLS")?;
        let mut private = reserve_port()?;
        let bind = format!("127.0.0.1:{}", private.port());
        self.stop_external_process().await?;
        let relay = listen(
            &tls,
            &self.base_url,
            Url::parse(&format!("https://{bind}/"))?,
            self.service_id.clone(),
            self.trust_domain.clone(),
        )
        .await?;
        self.external_restart.as_mut().unwrap().bind = bind;
        private.release();
        self._port_reservations.push(private);
        self.start_external_process().await?;
        Ok(relay)
    }

    /// Start one more owned process of this exact durable Station. Its blob
    /// directory/log/ports have independent lifetimes; its authority database,
    /// encrypted keystore, AA wiring and public origin remain the original's.
    /// The original server must outlive this sibling's use of its owned DB.
    pub(crate) async fn spawn_service_route_sibling(
        &self,
        relay: &ServiceRouteRelay,
        label: &str,
    ) -> Result<Self> {
        ensure!(
            self.service_id == relay.service_id
                && self.trust_domain == relay.trust_domain
                && self.base_url == relay.public_base,
            "sibling requires the original Station's installed public relay"
        );
        ensure!(
            self.owned_database_url().is_some(),
            "sibling requires the original scenario-owned PostgreSQL database"
        );
        let config = self.external_restart.as_ref().context("owned Station")?;
        let tls = self._tls.clone().context("owned Station TLS")?;
        let env = self.shared_service_route_environment()?;
        let borrowed = env
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect::<Vec<_>>();
        let mut sibling = Self::spawn_external_binary_with_ports_env_and_tls(
            label,
            &config.bin_path,
            reserve_port()?,
            reserve_port()?,
            &borrowed,
            tls,
            false,
        )
        .await?;
        ensure!(
            sibling.service_id == self.service_id
                && sibling.service_did == self.service_did
                && sibling.trust_domain == self.trust_domain,
            "shared durable inputs did not load the same Station"
        );
        sibling.base_url = relay.public_base.clone();
        sibling.session_grant_issuer = self.session_grant_issuer.clone();
        ensure!(
            sibling.service_route_configuration_digest()?
                == self.service_route_configuration_digest()?,
            "sibling effective authority configuration differs"
        );
        Ok(sibling)
    }

    /// Normalize the actual retained authority inputs, never returning secrets
    /// to a scenario or artifact. The hash binds the shared storage paths
    /// and executable while excluding process-local ports and logs.
    pub(crate) fn service_route_configuration_digest(&self) -> Result<String> {
        let config = self.external_restart.as_ref().context("owned Station")?;
        arkret_canonical::canonical_sha256(&serde_json::json!({
            "service_id":self.service_id,"service_did":self.service_did,
            "public_origin":self.base_url,"trust_domain":self.trust_domain,
            "executable_sha256":arkret_canonical::sha256_digest(fs::read(&config.bin_path)?),
            "environment":self.shared_service_route_environment()?,
        }))
        .map_err(Into::into)
    }

    fn shared_service_route_environment(&self) -> Result<BTreeMap<String, String>> {
        let config = self.external_restart.as_ref().context("owned Station")?;
        let mut env = config.extra_env.iter().cloned().collect::<BTreeMap<_, _>>();
        env.remove("COLAND_METRICS_BIND");
        let blob = self.blob_root.as_ref().context("owned Station storage")?;
        // Both processes share one database. Its Tus staging volume binding
        // and object paths must survive the handoff to the sibling process.
        for (key, child) in [
            ("COLAND_RESUMABLE_UPLOAD_DIR", "resumable-uploads"),
            ("COLAND_OBJECT_STORAGE_LOCAL_ROOT", "objects"),
        ] {
            env.entry(key.into())
                .or_insert_with(|| blob.join(child).to_string_lossy().into_owned());
        }
        env.insert(
            "DATABASE_URL".into(),
            self.configured_database_url()
                .context("durable Station DB")?
                .into(),
        );
        env.insert("COLAND_PUBLIC_BASE_URL".into(), self.base_url.to_string());
        env.insert("COLAND_TRUST_DOMAIN".into(), self.trust_domain.to_string());
        env.entry("COLAND_STATION_SIGNING_KEY".into())
            .or_insert_with(|| config.station_signing_key.clone());
        if !env.contains_key("COLAND_KEYSTORE_BACKEND") {
            env.insert("COLAND_KEYSTORE_BACKEND".into(), "encrypted_file".into());
            env.insert(
                "COLAND_KEYSTORE_PATH".into(),
                self.blob_root
                    .as_ref()
                    .context("original durable keystore directory")?
                    .join("keystore.v1")
                    .to_string_lossy()
                    .into_owned(),
            );
            env.insert(
                "COLAND_KEYSTORE_MASTER_KEY".into(),
                DURABLE_TEST_KEYSTORE_MASTER_KEY.into(),
            );
        }
        ensure!(
            env.get("COLAND_KEYSTORE_BACKEND").map(String::as_str) == Some("encrypted_file")
                && env.contains_key("COLAND_KEYSTORE_PATH")
                && env.contains_key("COLAND_KEYSTORE_MASTER_KEY"),
            "shared-process fixture requires the actual encrypted-file keystore inputs"
        );
        Ok(env)
    }

    /// Put another process of the same durable Station behind its public origin.
    pub async fn join_service_route_relay(&mut self, relay: &ServiceRouteRelay) -> Result<()> {
        ensure!(
            self.service_id == relay.service_id && self.trust_domain == relay.trust_domain,
            "shared frontend requires the same durable Station"
        );
        self.stop_external_process().await?;
        self.base_url = relay.public_base.clone();
        self.external_restart
            .as_mut()
            .context("owned relay backend")?
            .extra_env
            .retain(|(key, _)| key != "COLAND_PUBLIC_BASE_URL");
        // Readiness and identity checks must hit this newly started process.
        relay.select_backend(self)?;
        self.start_external_process().await
    }

    /// Keep the original method host and explicitly sign an endpoint successor
    /// through the real CLI before retiring the old service API.
    pub async fn move_service_endpoint(
        &mut self,
        old: &ServiceRouteControl,
    ) -> Result<ServiceRouteRelay> {
        self.move_service_endpoint_with_reports(old)
            .await
            .map(|(relay, ..)| relay)
    }

    /// Same native migration, retaining its actual two CLI reports for proofs.
    pub(crate) async fn move_service_endpoint_with_reports(
        &mut self,
        old: &ServiceRouteControl,
    ) -> Result<(ServiceRouteRelay, Value, Value)> {
        let tls = self
            ._tls
            .clone()
            .context("endpoint move requires run TLS")?;
        let bind = self
            .external_restart
            .as_ref()
            .context("endpoint move requires an owned process")?
            .bind
            .clone();
        let mut port = reserve_port()?;
        let public = Url::parse(&format!("https://127.0.0.1:{}/", port.port()))?;
        self.stop_external_process().await?;
        let preflight = self
            .migrate_public_base_with_hosting(&public, true, true)
            .await?;
        let applied = self
            .migrate_public_base_with_hosting(&public, false, true)
            .await?;
        self.external_restart.as_mut().unwrap().bind = bind.clone();
        port.release();
        let relay = listen(
            &tls,
            &public,
            Url::parse(&format!("https://{bind}/"))?,
            self.service_id.clone(),
            self.trust_domain.clone(),
        )
        .await?;
        self._port_reservations.push(port);
        old.0.lock().unwrap().method_only = true;
        self.base_url = public;
        self.start_external_process().await?;
        let metadata = arkret_identity::DidWebvhResolver::log_url(&self.service_did)?;
        let response = self.http_client.get(&metadata).send().await?;
        ensure!(
            response.status().is_success(),
            "retained method host {metadata} returned {}",
            response.status()
        );
        Ok((relay, preflight, applied))
    }

    pub fn rebind_actor_client(&self, previous: &TestActorClient) -> Result<TestActorClient> {
        ensure!(
            previous.service_id == self.service_id.as_str(),
            "endpoint move changed Account Station"
        );
        let mut client = self.actor_client(
            &previous.actor,
            &previous.device_id,
            previous.session.clone(),
            previous.principal.clone(),
        )?;
        client.controlled_realms = previous.controlled_realms.clone();
        client.default_strands = previous.default_strands.clone();
        client.held_grants = previous.held_grants.clone();
        Ok(client)
    }

    /// Read only this owned fixture's next precommitted control key. Never log
    /// or return its bytes; all faults are published solely through HTTP.
    pub async fn service_route_signer(
        &self,
        database_url: &str,
        resolution: &AuthenticatedServiceResolution,
    ) -> Result<ServiceRouteSigner> {
        ensure!(
            self.external_restart.is_some(),
            "route signer requires an owned fixture"
        );
        let database_url = database_url.to_owned();
        let identity = tokio::task::spawn_blocking(
            move || -> Result<arkret_identity::service_identity::StoredDidCoreIdentity> {
                let mut db = postgres::Client::connect(&database_url, postgres::NoTls)?;
                Ok(serde_json::from_value(
                    db.query_one("SELECT identity FROM service_identity", &[])?
                        .get(0),
                )?)
            },
        )
        .await??;
        ensure!(
            identity.identity.service_id == self.service_id
                && identity.identity.did == resolution.normalized_did_document.id
        );
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &resolution.method_history_evidence
        else {
            anyhow::bail!("fixture is not WebVH")
        };
        ensure!(
            log_entries.last().context("native head")?["versionId"] == identity.identity.version_id
        );
        let (prefix, generation) = identity
            .identity
            .control_key_ref
            .as_str()
            .rsplit_once(':')
            .context("fixture control key generation")?;
        let next = format!(
            "{prefix}:{}",
            generation
                .parse::<u64>()?
                .checked_add(1)
                .context("control generation overflow")?
        );
        let master: [u8; 32] = BASE64_STANDARD
            .decode(DURABLE_TEST_KEYSTORE_MASTER_KEY)?
            .try_into()
            .map_err(|_| anyhow!("fixture master key length"))?;
        // The actual SUT uses this namespace for its durable identity vault.
        let store = EncryptedFileKeyStore::new(
            self.blob_root
                .as_ref()
                .context("fixture blob root")?
                .join("keystore.v1"),
            "coland.service-identity",
            master,
        )?;
        Ok(ServiceRouteSigner {
            did: self.service_did.clone(),
            service_id: self.service_id.clone(),
            entries: log_entries.clone(),
            seed: store.load(&next)?,
        })
    }
}

pub struct ServiceRouteSigner {
    did: Did,
    service_id: DidCoreId,
    entries: Vec<Value>,
    seed: KeyBytes,
}
impl ServiceRouteSigner {
    pub async fn successor(&self, state: Value) -> Result<Vec<Value>> {
        let head = self.entries.last().context("native predecessor")?;
        let earliest = head["versionTime"]
            .as_str()
            .context("native time")?
            .parse::<arkret_canonical::Timestamp>()?
            + jiff::SignedDuration::from_secs(1);
        let now = arkret_canonical::Timestamp::from_parts(
            arkret_canonical::Timestamp::now().as_second(),
            0,
        )
        .context("wall time")?;
        let at = earliest.max(now);
        while arkret_canonical::Timestamp::now() < at {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let following = arkret_canonical::multibase::ed25519_pubkey_to_did_key_multibase(
            &ed25519_dalek::SigningKey::from_bytes(&[0xb7; 32])
                .verifying_key()
                .to_bytes(),
        );
        let entry = arkret_signatures::webvh::prepare_service_rotation(
            &arkret_signatures::webvh::ServiceRotationInput {
                did: self.did.as_str(),
                previous_entries: &self.entries,
                state: &state,
                current_update_seed: self
                    .seed
                    .as_slice()
                    .try_into()
                    .context("fixture update seed length")?,
                next_update_public_key_multibase: &following,
                version_created_at: at,
            },
        )?;
        Ok(self
            .entries
            .iter()
            .cloned()
            .chain(std::iter::once(entry.log_entry))
            .collect())
    }

    pub fn resolution(&self, entries: Vec<Value>) -> Result<AuthenticatedServiceResolution> {
        let document =
            serde_json::from_value(entries.last().context("native terminal")?["state"].clone())?;
        Ok(
            arkret_identity::build_authenticated_webvh_service_resolution(
                self.service_id.clone(),
                "station".into(),
                document,
                entries,
                vec![],
                arkret_canonical::Timestamp::now(),
            )?,
        )
    }
}
