use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use std::{fs, mem};

mod client_setup;
mod custody_provision;
mod federation;
mod issuer_sessions;
mod launch;
mod native_push_gateway;
mod organization_hosting;
mod public_assets;
mod public_base;
mod restart;
mod scan_gap_relay;
mod service_route_relay;
mod topology;
use anyhow::{Context, Result, anyhow};
use arkret::{Did, DidCoreId, TrustDomainId};
use arkret_http_client::{Auth, Client as SdkClient};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
pub use public_base::HistoricalOriginHost;
use reqwest::{Client as HttpClient, StatusCode};
pub use scan_gap_relay::{ScanGapControl, ScanGapRelay};
use serde_json::Value;
pub use service_route_relay::{ServiceRouteControl, ServiceRouteRelay, ServiceRouteSigner};
use sha2::{Digest as _, Sha256};
use url::Url;

use super::assertions::expect_json;
use super::canonical_device_id;
use super::client::TestActorClient;
use super::principal::ProvisionedTestPrincipal;
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::coauth_bootstrap::{EphemeralPg, spawn_ephemeral_postgres_for};
use crate::scenarios::identity_test_support::{
    ActorBootstrapRegistration, HARNESS_ACCOUNT_AUTHORITY_ORIGIN,
    HARNESS_INTERNAL_AUTHORITY_SECRET, bootstrap_registered_actor,
    harness_account_authority_public_key_multibase,
};

const EMBEDDED_WEBVH_REGISTRATION_BEARER: &str = "cotest-embedded-webvh-registration";
const DURABLE_TEST_KEYSTORE_MASTER_KEY: &str = "d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3d3c=";
const HARNESS_HTTP_TIMEOUT: Duration = Duration::from_secs(45);
const HARNESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What [`ArkretServer::canonical_client`] needs from its caller.
///
/// Packed rather than passed as seven strings, where a swapped pair would type
/// check and fail somewhere deep in the chain. Every field is supplied by the
/// caller: this harness never discovers or defaults a deployment endpoint,
/// because a defaulted one is how a test ends up provisioning against the wrong
/// Station and reporting it as a protocol failure.
pub struct CanonicalClientRequest<'a> {
    /// The HTTP client the chain runs on. It must trust the run-scoped CA and
    /// keep a cookie jar: Coauth's account session lives in a cookie and the
    /// gate handoff authorizes against it.
    pub http: &'a reqwest::Client,
    pub endpoints: &'a cotest_test_support::provisioning::DeploymentEndpoints,
    pub oidc_client_id: &'a str,
    /// Bare localpart; the email is derived from it.
    pub handle: &'a str,
    pub password: &'a str,
    pub device_id: &'a str,
    pub display_name: &'a str,
}

impl ArkretServer {
    /// Identify the actual owned executable; an attached or mock endpoint is insufficient.
    pub(crate) fn native_process_identity(&self) -> Result<Value> {
        let SutHandle::Local(child) = &self.handle else {
            anyhow::bail!("native contract requires an owned Station process");
        };
        let config = self
            .external_restart
            .as_ref()
            .context("owned Station executable metadata absent")?;
        Ok(serde_json::json!({
            "pid":child.id(), "origin":self.base_url.as_str(),
            "executable":config.bin_path,
            "sha256":arkret_canonical::sha256_digest(std::fs::read(&config.bin_path)?),
        }))
    }
}

pub struct ArkretServer {
    handle: SutHandle,
    http_client: HttpClient,
    external_restart: Option<ExternalRestartConfig>,
    base_url: Url,
    service_id: DidCoreId,
    service_did: Did,
    trust_domain: TrustDomainId,
    account_authority_origin: String,
    blob_root: Option<PathBuf>,
    log_path: Option<PathBuf>,
    /// `host:port` this coland's Prometheus listener was bound to, when the
    /// harness owns the bind (DID-P1-C02 reads
    /// `coland_did_resolve_total{source="network"}` and
    /// `coland_signature_verify_total` from it). `None` for the docker path,
    /// which publishes only the HTTP port.
    metrics_bind: Option<String>,
    _port_reservations: Vec<ReservedPort>,
    /// Owns the isolated PostgreSQL instance provisioned by the default
    /// harness spawn path. Coland runtime persistence is PostgreSQL-only; the
    /// harness must therefore keep the database alive for exactly as long as
    /// the child process rather than falling back to a test-only memory store.
    _database: Option<EphemeralPg>,
    /// Keeps the process-only TLS authority and certificate files alive for
    /// exactly as long as at least one server from the run still needs them.
    _tls: Option<Arc<HarnessTls>>,
    /// The harness Account Authority's issuer ledger, when this process was
    /// wired to it. A self Event needs the authenticated Standard SessionGrant
    /// of the exact Account (`account-lifecycle.md` step 8), which only an
    /// introspectable issuer record can back; see
    /// [`ArkretServer::standard_grant_client`].
    session_grant_issuer: Option<Arc<MockCoauthIntrospectionServer>>,
}

struct HarnessTls {
    _directory: tempfile::TempDir,
    ca_path: PathBuf,
    cert_path: PathBuf,
    key_path: PathBuf,
    ca_pem: Vec<u8>,
}

impl HarnessTls {
    /// Trust a CA this process did not generate.
    ///
    /// The certificate and key paths are the harness's own and stay unused: an
    /// attached Station already has its serving certificate, and the fields
    /// exist for the spawn path that has to hand them to a child.
    fn attached(ca_pem_path: &Path) -> Result<Self> {
        let ca_pem = std::fs::read(ca_pem_path)
            .with_context(|| format!("read the run-scoped CA {}", ca_pem_path.display()))?;
        let directory =
            tempfile::tempdir().context("create a scratch directory for attached TLS")?;
        Ok(Self {
            ca_path: ca_pem_path.to_path_buf(),
            cert_path: directory.path().join("attached-unused.crt"),
            key_path: directory.path().join("attached-unused.key"),
            _directory: directory,
            ca_pem,
        })
    }

    fn new() -> Result<Self> {
        // Native consumers construct their own production transports. Supply
        // the same explicit run PKI to those transports before starting any
        // test threads, rather than mutating process trust during a scenario.
        let cert = std::env::var_os("COLAND_TLS_CERT_PATH");
        let key = std::env::var_os("COLAND_TLS_KEY_PATH");
        if cert.is_some() || key.is_some() {
            let cert = PathBuf::from(cert.context("native TLS override lacks certificate")?);
            let key = PathBuf::from(key.context("native TLS override lacks private key")?);
            let ca = PathBuf::from(
                std::env::var_os("COTEST_RUN_SCOPED_CA_PEM")
                    .context("native TLS override lacks run-scoped CA")?,
            );
            let roots = PathBuf::from(
                std::env::var_os("SSL_CERT_FILE")
                    .context("native TLS override lacks production transport roots")?,
            );
            anyhow::ensure!(
                fs::canonicalize(&ca)? == fs::canonicalize(&roots)?,
                "native TLS override and production transports use different roots"
            );
            fs::read(&cert).context("read native TLS override certificate")?;
            fs::read(&key).context("read native TLS override private key")?;
            let mut tls = Self::attached(&ca)?;
            tls.cert_path = cert;
            tls.key_path = key;
            return Ok(tls);
        }
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };

        let directory = tempfile::tempdir().context("create Cotest TLS authority directory")?;
        let ca_path = directory.path().join("ca.pem");
        let cert_path = directory.path().join("server-chain.pem");
        let key_path = directory.path().join("server-key.pem");

        let mut ca_params = CertificateParams::new(Vec::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .key_usages
            .extend([KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign]);
        let ca_key = KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let issuer = Issuer::new(ca_params, ca_key);

        // Keep the SAN deliberately limited to the exact URL used by the
        // harness. `localhost` must fail hostname verification even though it
        // reaches the same loopback listener.
        let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_owned()])?;
        server_params
            .key_usages
            .push(KeyUsagePurpose::DigitalSignature);
        server_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let server_key = KeyPair::generate()?;
        let server_cert = server_params.signed_by(&server_key, &issuer)?;

        let ca_pem = ca_cert.pem().into_bytes();
        let mut server_chain = server_cert.pem();
        server_chain.push_str(std::str::from_utf8(&ca_pem)?);
        fs::write(&ca_path, &ca_pem).context("write Cotest TLS CA")?;
        fs::write(&cert_path, server_chain).context("write Cotest TLS certificate chain")?;
        fs::write(&key_path, server_key.serialize_pem()).context("write Cotest TLS private key")?;

        Ok(Self {
            _directory: directory,
            ca_path,
            cert_path,
            key_path,
            ca_pem,
        })
    }

    fn http_client(&self) -> Result<HttpClient> {
        let certificates =
            reqwest::Certificate::from_pem_bundle(&self.ca_pem).context("parse Cotest TLS CA")?;
        HttpClient::builder()
            // This is a run-scoped test PKI, so validate it with rustls/webpki
            // directly instead of routing the extra root through the platform
            // verifier.  On Windows the latter delegates the chain signature
            // check to CryptoAPI and rejects rcgen's ephemeral CA even though
            // the same DER validates under webpki.  Keeping this root-only
            // store also makes the negative trust-boundary checks exact.
            .tls_backend_rustls()
            .tls_certs_only(certificates)
            .connect_timeout(HARNESS_CONNECT_TIMEOUT)
            .timeout(HARNESS_HTTP_TIMEOUT)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build Cotest TLS client")
    }

    fn apply_to_command(&self, command: &mut Command) {
        command
            .env("COLAND_TLS_CERT_PATH", &self.cert_path)
            .env("COLAND_TLS_KEY_PATH", &self.key_path)
            .env("SSL_CERT_FILE", &self.ca_path);
    }
}

#[derive(Clone)]
struct ExternalRestartConfig {
    bin_path: PathBuf,
    bind: String,
    metrics_bind: String,
    station_signing_key: String,
    name: String,
    extra_env: Vec<(String, String)>,
}

pub struct TestServerGroup {
    servers: Vec<ArkretServer>,
    docker_network: Option<String>,
}

enum SutHandle {
    Local(Child),
    Docker {
        container_name: String,
    },
    /// A deployment this process did not start and must not stop.
    ///
    /// The runner owns it and tears it down when the lane ends; a test that
    /// killed it would take the rest of the run with it. Every shutdown path
    /// checks for this variant rather than trusting callers to remember.
    Attached,
    Terminated,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum SutRuntimeMode {
    Process,
    Docker,
}

pub(crate) fn test_service_signing_key(name: &str) -> (String, [u8; 32]) {
    let digest = Sha256::digest(format!("cotest:station-signing:{name}").as_bytes());
    let mut seed = [0_u8; 32];
    seed.copy_from_slice(&digest);
    (BASE64_STANDARD.encode(seed), seed)
}

/// Source trust domain of the harness Account Authority on its registered
/// channel. It is the Authority's own domain, never this Station's.
const HARNESS_ACCOUNT_AUTHORITY_TRUST_DOMAIN: &str =
    "ak:trust_domain:account-authority.cotest.local";

/// Every cotest SUT is configured the way a split Account Authority deployment is
/// (`coland/DEPLOYMENT.md`): the Authority endpoint, its delegated assertion
/// key, and the registered deployment-internal channel (shared per-edge secret
/// plus the Authority's own trust domain). The canonical actor bootstrap acts as
/// that Authority and admits PCR genesis over the channel, so it must be
/// registered no matter which spawn path produced the process. Callers that
/// wire a real Account Authority (joint stack, durable federation lives) keep
/// their own values; the channel pair is only supplied when the caller sets
/// neither half, so a caller's own secret is never paired with the harness
/// trust domain.
fn harness_account_authority_env(has: impl Fn(&str) -> bool) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if !has("COLAND_INTERNAL_AUTHORITY_SHARED_SECRET")
        && !has("COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN")
    {
        env.push((
            "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET".to_owned(),
            HARNESS_INTERNAL_AUTHORITY_SECRET.to_owned(),
        ));
        env.push((
            "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN".to_owned(),
            HARNESS_ACCOUNT_AUTHORITY_TRUST_DOMAIN.to_owned(),
        ));
    }
    if !has("COLAND_ACCOUNT_AUTHORITY_URL") {
        env.push((
            "COLAND_ACCOUNT_AUTHORITY_URL".to_owned(),
            HARNESS_ACCOUNT_AUTHORITY_ORIGIN.to_owned(),
        ));
    }
    if !has("COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE") {
        env.push((
            "COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE".to_owned(),
            harness_account_authority_public_key_multibase(),
        ));
    }
    env
}

impl ArkretServer {
    pub async fn spawn(name: &str) -> Result<Self> {
        Self::spawn_with_env(name, &[]).await
    }

    /// Point at a Station this process did not start.
    ///
    /// Every other constructor spawns, which is why a Rust scenario could not
    /// use the deployment `run-joint-e2e.ps1` already owns: `-KeepServices`
    /// does not outlive a background runner, so there was no way to hand a
    /// running Station to `cargo test`. This closes that, and it is the
    /// counterpart of the TypeScript side's attached deployment — same rule,
    /// the worker never stops what it did not start.
    ///
    /// The identity comes from the Station's own `/_arkret/describe`, never
    /// from configuration. The station signing seed cannot: it is the deployment
    /// operator's, and a scenario that needs to author authority-signed Commits must
    /// be told which key the runner configured. `run-joint-e2e.ps1` exports it
    /// as `COTEST_COLAND_STATION_SIGNING_KEY`.
    pub async fn attach(
        base_url: &str,
        _station_signing_key_b64: &str,
        ca_pem_path: Option<&Path>,
    ) -> Result<Self> {
        let base_url = Url::parse(base_url)
            .with_context(|| format!("parse the attached Station base URL {base_url}"))?;
        let tls = match ca_pem_path {
            Some(path) => Some(Arc::new(HarnessTls::attached(path)?)),
            None => None,
        };
        let (service_id, service_did, trust_domain) =
            fetch_service_identity(&base_url, tls.as_deref()).await?;
        Ok(Self {
            handle: SutHandle::Attached,
            http_client: probe_http_client(tls.as_deref())?,
            external_restart: None,
            base_url,
            service_id,
            service_did,
            trust_domain,
            account_authority_origin: HARNESS_ACCOUNT_AUTHORITY_ORIGIN.to_owned(),
            blob_root: None,
            log_path: None,
            metrics_bind: None,
            _port_reservations: Vec::new(),
            _database: None,
            _tls: tls,
            session_grant_issuer: None,
        })
    }

    pub async fn spawn_with_env(name: &str, extra_env: &[(&str, &str)]) -> Result<Self> {
        let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?
            .context(
                "Coland Cotest runtime requires PostgreSQL; set COTEST_COLAND_DATABASE_URL or make Docker available for an isolated test database",
            )?;
        let mut server =
            Self::spawn_with_database_url(name, &database.connect_url, extra_env).await?;
        server._database = Some(database);
        Ok(server)
    }

    pub async fn spawn_with_database_url(
        name: &str,
        database_url: &str,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let issuer = Self::harness_session_grant_issuer(extra_env).await?;
        let issuer_origin = issuer.as_ref().map(|issuer| issuer.origin());
        let mut env = Vec::with_capacity(extra_env.len() + 2);
        env.push(("DATABASE_URL", database_url));
        if let Some(origin) = issuer_origin.as_deref() {
            env.push(("COLAND_ACCOUNT_AUTHORITY_URL", origin));
        }
        env.extend_from_slice(extra_env);
        let mut server = Self::spawn_with_network_and_env(name, None, &env).await?;
        server.session_grant_issuer = issuer;
        Ok(server)
    }

    pub fn base_url(&self) -> Url {
        self.base_url.clone()
    }

    /// Explicit trust anchor for subprocesses that call this harness-owned
    /// HTTPS server. It is absent for ordinary production-style HTTP handles.
    pub(crate) fn tls_ca_path(&self) -> Option<&Path> {
        self._tls.as_ref().map(|tls| tls.ca_path.as_path())
    }

    /// Run-scoped transport credentials for an independent native test endpoint.
    /// These files contain no Station or Applet protocol signing material.
    pub(crate) fn native_test_tls_identity_paths(&self) -> Result<(PathBuf, PathBuf)> {
        let tls = self
            ._tls
            .as_ref()
            .context("native test endpoint requires the owned HTTPS harness")?;
        anyhow::ensure!(
            tls.cert_path.is_file() && tls.key_path.is_file(),
            "native test endpoint requires actual run-scoped TLS identity files"
        );
        Ok((tls.cert_path.clone(), tls.key_path.clone()))
    }

    pub fn service_id(&self) -> &DidCoreId {
        &self.service_id
    }

    /// The managed database behind this native SUT, for acceptance footprints.
    pub fn owned_database_url(&self) -> Option<&str> {
        self._database
            .as_ref()
            .map(|database| database.connect_url.as_str())
    }

    /// The actual process database, including a scenario-owned isolated database
    /// supplied to the child at startup. Attached deployments expose no fallback.
    pub fn configured_database_url(&self) -> Option<&str> {
        self.external_restart
            .as_ref()
            .and_then(|config| {
                config
                    .extra_env
                    .iter()
                    .rev()
                    .find(|(key, _)| key == "DATABASE_URL")
                    .map(|(_, value)| value.as_str())
            })
            .or_else(|| self.owned_database_url())
    }

    pub fn service_did(&self) -> &Did {
        &self.service_did
    }

    pub fn trust_domain(&self) -> &TrustDomainId {
        &self.trust_domain
    }

    pub(crate) fn account_authority_origin(&self) -> &str {
        &self.account_authority_origin
    }

    /// `http://host:port` of this coland's Prometheus listener, when the
    /// harness owns the bind.
    ///
    /// `None` means the metrics endpoint is unreachable for this spawn mode
    /// (docker publishes only the HTTP port). A DID-P1-C02 scenario must skip
    /// on `None` rather than treat an unreadable counter as a passing zero.
    pub fn metrics_base_url(&self) -> Option<String> {
        self.metrics_bind
            .as_deref()
            .map(|bind| format!("http://{bind}"))
    }

    /// Client for this coland's DID-boundary counters
    /// (`coland_did_resolve_total{source="network"}` →
    /// `authority_network_call_count`, `coland_signature_verify_total` →
    /// `signature_verify_count`). `Ok(None)` when the metrics listener is not
    /// reachable for this spawn mode.
    pub fn did_boundary_metrics(
        &self,
    ) -> Result<Option<crate::scenarios::_helpers::service_metrics::ServiceMetricsClient>> {
        use crate::scenarios::_helpers::service_metrics::{MeteredService, ServiceMetricsClient};
        let Some(base_url) = self.metrics_base_url() else {
            return Ok(None);
        };
        ServiceMetricsClient::new(MeteredService::Coland, base_url).map(Some)
    }

    pub fn http(&self) -> HttpClient {
        self.http_client.clone()
    }

    /// The Ed25519 key this harness configured as the Station signing and
    /// federation signing key. Only a Station the harness spawned has one.
    pub fn federation_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let config = self
            .external_restart
            .as_ref()
            .context("only a harness-spawned Station has a known federation key")?;
        let seed: [u8; 32] = BASE64_STANDARD
            .decode(&config.station_signing_key)?
            .try_into()
            .map_err(|_| anyhow!("the harness station signing seed is not 32 bytes"))?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// Build a request for Coland's deployment-local account projection fixture.
    /// Canonical Account Authority registration is not owned by a Station; live Cotest setup
    /// materializes its result through `/_coland`.
    pub fn account_registration_request(&self) -> reqwest::RequestBuilder {
        self.http()
            .post(self.url("/_coland/self/account/register"))
            .bearer_auth(EMBEDDED_WEBVH_REGISTRATION_BEARER)
    }

    pub(crate) fn sdk_builder_for(
        &self,
        endpoint: Url,
    ) -> Result<arkret_http_client::ClientBuilder> {
        let local_tls = endpoint.scheme() == "https"
            && matches!(
                endpoint.host_str(),
                Some("127.0.0.1" | "localhost" | "[::1]")
            );
        let builder = SdkClient::builder(endpoint)
            .timeout(HARNESS_HTTP_TIMEOUT)
            .connect_timeout(HARNESS_CONNECT_TIMEOUT);
        let builder = if local_tls {
            builder.allow_insecure_localhost()
        } else {
            builder
        };
        Ok(match self._tls.as_ref() {
            Some(tls) => {
                builder.tls_certs_only(reqwest::Certificate::from_pem_bundle(&tls.ca_pem)?)
            }
            None => builder.allow_insecure_localhost(),
        })
    }

    fn scoped_sdk_builder(&self) -> Result<arkret_http_client::ClientBuilder> {
        let endpoint = self.base_url();
        let mut builder = self.sdk_builder_for(endpoint.clone())?;
        // Only this harness-owned TLS endpoint authorizes local method reads.
        // Keep the exact namespace and port; do not derive trust from a DID.
        if self._tls.is_some() {
            let host = endpoint.host_str().unwrap_or_default();
            if let Some(namespace) = ["127.0.0.1", "localhost"].into_iter().find(|namespace| {
                host == *namespace
                    || (*namespace != "127.0.0.1" && host.ends_with(&format!(".{namespace}")))
            }) {
                builder = builder.loopback_service_discovery(
                    namespace,
                    endpoint
                        .port_or_known_default()
                        .context("owned TLS Station has no port")?,
                )?;
            }
        }
        Ok(builder)
    }

    pub fn sdk(&self) -> Result<SdkClient> {
        Ok(self.scoped_sdk_builder()?.build()?)
    }

    pub fn url(&self, path: &str) -> String {
        self.base_url
            .join(path.trim_start_matches('/'))
            .expect("valid test path")
            .to_string()
    }

    pub async fn assert_tls_trust_boundaries(&self) -> Result<()> {
        let Some(_) = &self._tls else {
            return Err(anyhow!(
                "TLS trust assertion requires the HTTPS process harness"
            ));
        };
        let health_url = self.base_url.join("health")?;
        let untrusted = HttpClient::builder()
            .tls_certs_only(std::iter::empty::<reqwest::Certificate>())
            .connect_timeout(HARNESS_CONNECT_TIMEOUT)
            .timeout(HARNESS_CONNECT_TIMEOUT)
            .no_proxy()
            .build()?;
        anyhow::ensure!(
            untrusted.get(health_url).send().await.is_err(),
            "Cotest HTTPS endpoint unexpectedly trusted without its run-scoped CA"
        );

        let mut wrong_hostname = self.base_url.clone();
        wrong_hostname
            .set_host(Some("localhost"))
            .map_err(|_| anyhow!("failed to construct wrong-hostname TLS probe"))?;
        let wrong_hostname_url = wrong_hostname.join("health")?;
        anyhow::ensure!(
            self.http().get(wrong_hostname_url).send().await.is_err(),
            "Cotest HTTPS certificate unexpectedly accepted the localhost hostname"
        );

        self.http()
            .get(self.base_url.join("health")?)
            .send()
            .await?
            .error_for_status()
            .context("Cotest HTTPS endpoint rejected its run-scoped CA and IP SAN")?;
        Ok(())
    }

    pub async fn kill_immediately(&mut self) -> Result<()> {
        let handle = mem::replace(&mut self.handle, SutHandle::Terminated);
        match handle {
            SutHandle::Local(mut child) => {
                let _ = child.kill();
                child.wait().context("wait for killed coland child")?;
            }
            SutHandle::Docker { container_name } => {
                if let Ok(logs) = docker_logs(&container_name) {
                    let _ = append_service_log(self.log_path.as_deref(), &logs);
                }
                docker_remove_container(&container_name)
                    .with_context(|| format!("remove killed docker SUT {container_name}"))?;
            }
            // Refused rather than ignored. A scenario asking to kill a Station
            // the runner owns has mistaken which deployment it is holding, and
            // silently doing nothing would let it go on asserting against a
            // server it believes is dead.
            SutHandle::Attached => {
                anyhow::bail!(
                    "refusing to kill an attached Station at {}: this process did not start it",
                    self.base_url
                );
            }
            SutHandle::Terminated => {}
        }
        if let Some(blob_root) = self.blob_root.take() {
            let _ = fs::remove_dir_all(blob_root);
        }
        Ok(())
    }

    pub async fn diagnostic_operation_query(&self, operation_id: &str) -> Result<Value> {
        let mut url = self.base_url.join("api/v1/conformance/chaos/operation")?;
        url.query_pairs_mut()
            .append_pair("operation_id", operation_id);
        expect_json(self.http().get(url), StatusCode::OK).await
    }
}

impl Drop for ArkretServer {
    fn drop(&mut self) {
        match &mut self.handle {
            SutHandle::Local(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            SutHandle::Docker { container_name } => {
                if let Ok(logs) = docker_logs(container_name) {
                    let _ = append_service_log(self.log_path.as_deref(), &logs);
                }
                let _ = docker_remove_container(container_name);
            }
            // Owned by the runner; dropping our handle must not touch it.
            SutHandle::Attached => {}
            SutHandle::Terminated => {}
        }
        if let Some(blob_root) = &self.blob_root {
            let _ = fs::remove_dir_all(blob_root);
        }
    }
}

fn sut_runtime_mode() -> SutRuntimeMode {
    match std::env::var("COTEST_SUT_MODE") {
        Ok(value) if value.eq_ignore_ascii_case("docker") => SutRuntimeMode::Docker,
        _ => SutRuntimeMode::Process,
    }
}

fn sut_image() -> String {
    std::env::var("COTEST_SUT_IMAGE").unwrap_or_else(|_| "cotest-coland:latest".to_owned())
}

fn sut_container_port() -> u16 {
    std::env::var("COTEST_SUT_CONTAINER_PORT")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(8008)
}

fn service_log_root() -> Option<PathBuf> {
    std::env::var_os("COTEST_SERVICE_LOG_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("COTEST_ARTIFACT_DIR")
                .map(PathBuf::from)
                .map(|path| path.join("services"))
        })
}

fn service_log_path(name: &str) -> Result<Option<PathBuf>> {
    let Some(root) = service_log_root() else {
        return Ok(None);
    };
    fs::create_dir_all(&root)?;
    Ok(Some(
        root.join(format!("{}.log", sanitize_runtime_name(name))),
    ))
}

fn service_log_stdio(path: Option<&Path>) -> Result<(Stdio, Stdio)> {
    let Some(path) = path else {
        return Ok((Stdio::null(), Stdio::null()));
    };
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let stderr = file.try_clone()?;
    Ok((Stdio::from(file), Stdio::from(stderr)))
}

fn initialize_service_log(path: Option<&Path>, name: &str, runtime: &str) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let header = format!("[cotest] service={name} runtime={runtime}\n");
    fs::write(path, header)?;
    Ok(())
}

fn append_service_log(path: Option<&Path>, content: &str) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if !content.trim().is_empty() {
        use std::io::Write as _;
        writeln!(file, "{content}")?;
    }
    Ok(())
}

fn sanitize_runtime_name(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

fn run_command(command: &mut Command, context: &str) -> Result<String> {
    let output = command.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(anyhow!(
            "{context}: status {} stdout: {} stderr: {}",
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn docker_create_network(network_name: &str) -> Result<()> {
    let mut command = Command::new("docker");
    command.arg("network").arg("create").arg(network_name);
    run_command(
        &mut command,
        &format!("failed to create docker network {network_name}"),
    )?;
    Ok(())
}

fn docker_remove_network(network_name: &str) -> Result<()> {
    let mut command = Command::new("docker");
    command.arg("network").arg("rm").arg(network_name);
    let output = command.output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such network") {
        return Ok(());
    }
    Err(anyhow!(
        "failed to remove docker network {network_name}: {}",
        stderr.trim()
    ))
}

fn docker_remove_container(container_name: &str) -> Result<()> {
    let mut command = Command::new("docker");
    command.arg("rm").arg("--force").arg(container_name);
    let output = command.output()?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("No such container") {
        return Ok(());
    }
    Err(anyhow!(
        "failed to remove docker container {container_name}: {}",
        stderr.trim()
    ))
}

fn docker_logs(container_name: &str) -> Result<String> {
    let mut command = Command::new("docker");
    command.arg("logs").arg(container_name);
    let output = command.output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(anyhow!(
            "failed to read logs for {container_name}: status {} stdout: {} stderr: {}",
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = if stderr.trim().is_empty() {
        stdout.trim().to_owned()
    } else if stdout.trim().is_empty() {
        stderr.trim().to_owned()
    } else {
        format!("{}\n{}", stdout.trim(), stderr.trim())
    };
    Ok(combined)
}

/// A loopback port reservation held for the lifetime of the service that will
/// bind it.
///
/// The reservation keeps the originally-bound [`TcpListener`] alive in
/// `listener` until [`ReservedPort::release`] is called immediately before the
/// child process binds the port. Holding the socket open prevents the OS from
/// handing the same ephemeral port to another `bind("127.0.0.1:0")` caller
/// (the classic reserve→spawn TOCTOU window), shrinking the unguarded gap to the
/// few instructions between `release()` and the child's own `bind()`.
pub(crate) struct ReservedPort {
    port: u16,
    path: PathBuf,
    listener: Option<TcpListener>,
}

impl ReservedPort {
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// Drop the guard listener so the child process can bind the port. MUST be
    /// called right before spawning the child that will bind `port`; the
    /// file-lock + in-process set still prevent this manager from re-selecting
    /// the same number.
    pub(crate) fn release(&mut self) {
        self.listener = None;
    }
}

impl Drop for ReservedPort {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Reserve an ephemeral loopback port. The returned guard coordinates with
/// other cotest binaries through a temp-file reservation and must be held until
/// the service using the port has shut down.
pub(crate) fn reserve_port() -> Result<ReservedPort> {
    static RESERVED_PORTS: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
    let reservation_dir = port_reservation_dir()?;
    cleanup_stale_port_reservations(&reservation_dir);

    let reserved = RESERVED_PORTS.get_or_init(|| Mutex::new(BTreeSet::new()));
    let mut reserved = reserved
        .lock()
        .map_err(|_| anyhow!("port reservation set is poisoned"))?;

    for _ in 0..128 {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        if reserved.contains(&port) {
            continue;
        }
        let path = reservation_dir.join(format!("port-{port}.lock"));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                writeln!(file, "pid={}", std::process::id())?;
                writeln!(file, "port={port}")?;
                reserved.insert(port);
                return Ok(ReservedPort {
                    port,
                    path,
                    listener: Some(listener),
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to create port reservation {}", path.display())
                });
            }
        }
    }

    Err(anyhow!(
        "failed to reserve a unique loopback port after 128 attempts"
    ))
}

fn port_reservation_dir() -> Result<PathBuf> {
    let dir = std::env::temp_dir().join("cotest-port-reservations-v1");
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn cleanup_stale_port_reservations(dir: &Path) {
    let stale_after = Duration::from_secs(6 * 60 * 60);
    let now = SystemTime::now();
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let Some(port) = file_name
            .strip_prefix("port-")
            .and_then(|value| value.strip_suffix(".lock"))
            .and_then(|value| value.parse::<u16>().ok())
        else {
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let is_stale = metadata
            .modified()
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age > stale_after);
        if is_stale && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            let _ = fs::remove_file(path);
        }
    }
}

async fn wait_until_healthy(base_url: Url) -> Result<()> {
    wait_until_healthy_inner(base_url, None, None, None).await
}

async fn wait_until_process_healthy(
    base_url: Url,
    child: &mut Child,
    log_path: Option<&Path>,
    tls: Option<&HarnessTls>,
) -> Result<()> {
    wait_until_healthy_inner(base_url, Some(child), log_path, tls).await
}

async fn wait_until_healthy_inner(
    base_url: Url,
    mut child: Option<&mut Child>,
    log_path: Option<&Path>,
    tls: Option<&HarnessTls>,
) -> Result<()> {
    let client = probe_http_client(tls)?;
    let health_url = base_url.join("health")?;
    let mut last_error = None;
    let attempts = std::env::var("COTEST_SUT_HEALTH_ATTEMPTS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(480);

    for _ in 0..attempts {
        if let Some(status) = child
            .as_deref_mut()
            .map(Child::try_wait)
            .transpose()
            .context("inspect Coland child status during startup")?
            .flatten()
        {
            let log = log_path
                .and_then(|path| fs::read_to_string(path).ok())
                .unwrap_or_default();
            let detail = log.trim();
            if detail.is_empty() {
                return Err(anyhow!(
                    "Coland exited before becoming healthy with status {status}"
                ));
            }
            return Err(anyhow!(
                "Coland exited before becoming healthy with status {status}; service log:\n{detail}"
            ));
        }
        match client.get(health_url.clone()).send().await {
            Ok(response) if response.status().is_success() => return Ok(()),
            Ok(response) => {
                let status = response.status();
                let body = response.text().await.unwrap_or_default();
                let body = body.trim();
                last_error = Some(if body.is_empty() {
                    anyhow!("health status {status}")
                } else {
                    anyhow!("health status {status}: {body}")
                });
            }
            Err(error) => last_error = Some(error.into()),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    Err(last_error.unwrap_or_else(|| anyhow!("server did not become healthy")))
}

fn test_trust_domain(name: &str) -> String {
    format!(
        "ak:trust_domain:{}.cotest.local",
        sanitize_runtime_name(name)
    )
}

async fn fetch_service_identity(
    base_url: &Url,
    tls: Option<&HarnessTls>,
) -> Result<(DidCoreId, Did, TrustDomainId)> {
    let url = base_url.join("/_arkret/describe?service_kind=station")?;
    let response = probe_http_client(tls)?
        .get(url.clone())
        .send()
        .await
        .with_context(|| format!("fetch service describe from {url}"))?
        .error_for_status()
        .with_context(|| format!("service describe failed at {url}"))?;
    let description: arkret::ServiceDescribe = response
        .json()
        .await
        .with_context(|| format!("service describe at {url} returned an invalid response"))?;
    description
        .validate()
        .with_context(|| format!("service describe at {url} failed validation"))?;
    let service_id = description.service_id;
    let service_did = description.service_resolution.did;
    anyhow::ensure!(
        arkret::project_did_to_core_id(&service_did)? == service_id,
        "service describe at {url} returned a mismatched service_id/did"
    );
    let trust_domain = description.trust_domain;
    Ok((service_id, service_did, trust_domain))
}

fn probe_http_client(tls: Option<&HarnessTls>) -> Result<HttpClient> {
    if let Some(tls) = tls {
        tls.http_client()
    } else {
        HttpClient::builder()
            .connect_timeout(HARNESS_CONNECT_TIMEOUT)
            .timeout(HARNESS_HTTP_TIMEOUT)
            .build()
            .context("build bounded Cotest health-probe client")
    }
}
