use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};
use std::{fs, mem};

mod custody_provision;
mod native_push_gateway;
mod organization_hosting;
mod public_assets;
mod public_base;
mod scan_gap_relay;
mod service_route_relay;
use anyhow::{Context, Result, anyhow};
use arkret::{Did, DidCoreId, TrustDomainId};
use arkret_http_client::{Auth, Client as SdkClient};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
pub use public_base::HistoricalOriginHost;
use reqwest::{Client as HttpClient, IntoUrl, Method, RequestBuilder, StatusCode};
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

#[derive(Clone)]
pub struct OperationSelectingHttpClient {
    inner: HttpClient,
}

impl OperationSelectingHttpClient {
    fn request_with_selector<U>(&self, method: Method, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        let builder = self.inner.request(method.clone(), url);
        let operation = builder
            .try_clone()
            .and_then(|candidate| candidate.build().ok())
            .and_then(|request| {
                arkret_wire::ServiceOperationId::from_http_request(
                    method.as_str(),
                    request.url().path(),
                )
            });
        match operation {
            Some(operation) => {
                builder.header(arkret_http_client::HEADER_OPERATION, operation.as_str())
            }
            None => builder,
        }
    }

    pub fn request<U>(&self, method: Method, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(method, url)
    }

    pub fn delete<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::DELETE, url)
    }

    pub fn get<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::GET, url)
    }

    pub fn head<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::HEAD, url)
    }

    pub fn patch<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::PATCH, url)
    }

    pub fn post<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::POST, url)
    }

    pub fn put<U>(&self, url: U) -> RequestBuilder
    where
        U: IntoUrl,
    {
        self.request_with_selector(Method::PUT, url)
    }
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

impl std::ops::Deref for OperationSelectingHttpClient {
    type Target = HttpClient;

    fn deref(&self) -> &Self::Target {
        &self.inner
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
    notary_signing_key: String,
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
    let digest = Sha256::digest(format!("cotest:notary:{name}").as_bytes());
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
    /// from configuration. The notary signing seed cannot: it is the deployment
    /// operator's, and a scenario that needs to author authority-signed Commits must
    /// be told which key the runner configured. `run-joint-e2e.ps1` exports it
    /// as `COTEST_COLAND_NOTARY_SIGNING_KEY`.
    pub async fn attach(
        base_url: &str,
        _notary_signing_key_b64: &str,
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

    /// Stand up the harness Account Authority's issuer ledger for a process
    /// Station whose caller did not wire an Account Authority of its own.
    ///
    /// The ledger answers the deployment-internal SessionGrant introspection
    /// on the same registered channel (`harness_account_authority_env`) the
    /// canonical actor bootstrap already uses, so a scenario principal can
    /// present a Standard grant. A container cannot reach this in-process
    /// listener, and a caller that names any part of the Authority keeps it.
    async fn harness_session_grant_issuer(
        extra_env: &[(&str, &str)],
    ) -> Result<Option<Arc<MockCoauthIntrospectionServer>>> {
        let caller_owns_authority = extra_env.iter().any(|(key, _)| {
            matches!(
                *key,
                "COLAND_ACCOUNT_AUTHORITY_URL"
                    | "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET"
                    | "COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN"
            )
        });
        if caller_owns_authority || sut_runtime_mode() != SutRuntimeMode::Process {
            return Ok(None);
        }
        Ok(Some(Arc::new(
            MockCoauthIntrospectionServer::spawn_with_internal_secret(
                HARNESS_INTERNAL_AUTHORITY_SECRET,
            )
            .await?,
        )))
    }

    /// Bind the founding device of `client`'s provisioned principal to one
    /// exact issuer-ledger grant and return a DPoP client presenting it.
    ///
    /// The development bearer `demo_client` / `register_client` return is a
    /// local Station session and carries no SessionGrant, so a scenario that
    /// authors a self Event presents this client instead.
    pub fn standard_grant_client(&self, client: &TestActorClient) -> Result<TestActorClient> {
        let issuer = self.session_grant_issuer.as_ref().context(
            "this Station has no harness issuer ledger; it was spawned with its own Account Authority",
        )?;
        let principal = client
            .principal
            .as_ref()
            .context("a Standard grant needs the client's provisioned principal")?;
        let grant = crate::scenarios::bridge_contracts::session_grant::mock_session_grant(
            principal.core_id.as_str(),
            principal.device_id.as_str(),
            self.service_id.as_str(),
        );
        issuer.bind_founding_device_grant(
            &grant,
            principal.core_id.as_str(),
            principal.device_id.as_str(),
            principal.founding_authorize_event_id.as_str(),
            &principal.device_signing_key.verifying_key(),
        )?;
        self.client_with_founding_device_grant(principal, grant)
    }

    /// The public Account Authority origin for a process Station backed by
    /// the harness issuer ledger.
    pub fn harness_account_authority_origin(&self) -> Option<String> {
        self.session_grant_issuer
            .as_ref()
            .map(|issuer| issuer.origin())
    }

    /// Read the complete issuer-scoped reference from the exact fixture ledger.
    /// Opaque secrets contain no locally decodable metadata.
    pub(crate) fn harness_session_grant_ref(
        &self,
        client: &TestActorClient,
    ) -> Result<arkret_wire::SessionGrantRef> {
        Ok(self
            .session_grant_issuer
            .as_ref()
            .context("harness issuer ledger is unavailable")?
            .own_station_session_state(client.session().credential(), &self.service_id)?
            .grant_ref
            .clone())
    }

    /// Bind an externally configured fixture issuer to the native host through
    /// credential-free discovery and the issuer's exact live record.
    pub async fn bind_native_host_session(
        &self,
        client: TestActorClient,
        issuer: &MockCoauthIntrospectionServer,
    ) -> Result<TestActorClient> {
        super::native_session::bind_standard_host(
            client,
            issuer,
            &self.service_id,
            &self.trust_domain,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await
    }

    pub(crate) async fn bind_issued_device_session(
        &self,
        client: TestActorClient,
        state: garth::SessionGrantState,
        issuer_origin: &str,
    ) -> Result<TestActorClient> {
        super::heap_future(|| {
            super::native_session::bind_registered_host(
                client,
                state,
                &self.service_id,
                &self.trust_domain,
                issuer_origin,
                self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
            )
        })
        .await
    }

    /// Reauthenticate a long-running fixture with a distinct mock-ledger grant.
    /// This preserves actor bookkeeping and the accepted Device; it is not
    /// evidence of a production Account Authority refresh transaction.
    pub async fn reissue_mock_native_host_session(
        &self,
        client: &TestActorClient,
        issuer: &MockCoauthIntrospectionServer,
    ) -> Result<TestActorClient> {
        anyhow::ensure!(
            client.service_id == self.service_id.as_str(),
            "mock session reissue belongs to another Station"
        );
        let principal = client
            .principal
            .as_ref()
            .context("mock session reissue requires an accepted Device")?;
        let crate::harness::ClientSession::Canonical { grant, .. } = &client.session else {
            anyhow::bail!("mock session reissue requires a canonical predecessor");
        };
        let predecessor = issuer.own_station_session_state(grant, &self.service_id)?;
        let grant = crate::scenarios::bridge_contracts::session_grant::mock_session_grant(
            principal.core_id.as_str(),
            principal.device_id.as_str(),
            self.service_id.as_str(),
        );
        anyhow::ensure!(
            grant != client.session.credential(),
            "mock reissue reused a credential"
        );
        issuer.bind_founding_device_grant(
            &grant,
            principal.core_id.as_str(),
            principal.device_id.as_str(),
            principal.founding_authorize_event_id.as_str(),
            &principal.device_signing_key.verifying_key(),
        )?;
        anyhow::ensure!(
            issuer.own_station_session_state(client.session.credential(), &self.service_id)?
                == predecessor,
            "mock reissue changed the predecessor grant or its expiry"
        );
        let fresh = self
            .bind_native_host_session(
                self.client_with_founding_device_grant(principal, grant)?,
                issuer,
            )
            .await?;
        let fresh_state =
            issuer.own_station_session_state(fresh.session.credential(), &self.service_id)?;
        anyhow::ensure!(
            fresh_state.grant_ref != predecessor.grant_ref
                && fresh_state.account_id == predecessor.account_id
                && fresh_state.device_id == predecessor.device_id
                && fresh_state.audience_id == predecessor.audience_id
                && fresh_state.granted_scope == predecessor.granted_scope
                && fresh_state.session_public_key == predecessor.session_public_key
                && fresh_state.dpop_jkt == predecessor.dpop_jkt,
            "mock reauthentication changed the accepted holder or its authority"
        );
        let mut retained = client.clone();
        retained.session = fresh.session;
        retained.sdk = fresh.sdk;
        retained.native_session_invalidator = fresh.native_session_invalidator;
        Ok(retained)
    }

    /// [`Self::demo_client`] presenting its founding device's Standard grant.
    pub async fn standard_client(&self, actor: &str, device_id: &str) -> Result<TestActorClient> {
        let client = self.demo_client(actor, device_id).await?;
        let client = self.standard_grant_client(&client)?;
        super::native_session::bind_standard_host(
            client,
            self.session_grant_issuer
                .as_ref()
                .context("missing harness issuer")?
                .as_ref(),
            &self.service_id,
            &self.trust_domain,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await
    }

    /// [`Self::register_client`] presenting its founding device's Standard grant.
    pub async fn standard_register_client(
        &self,
        did: &str,
        handle: &str,
        device_id: &str,
    ) -> Result<TestActorClient> {
        let client = self.register_client(did, handle, device_id).await?;
        let client = self.standard_grant_client(&client)?;
        super::native_session::bind_standard_host(
            client,
            self.session_grant_issuer
                .as_ref()
                .context("missing harness issuer")?
                .as_ref(),
            &self.service_id,
            &self.trust_domain,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await
    }

    /// [`Self::register_client_with_localpart`] presenting its founding
    /// device's Standard grant.
    pub async fn standard_register_client_with_localpart(
        &self,
        did: &str,
        display_handle: &str,
        localpart: &str,
        device_id: &str,
    ) -> Result<TestActorClient> {
        let client = self
            .register_client_with_localpart(did, display_handle, localpart, device_id)
            .await?;
        let client = self.standard_grant_client(&client)?;
        super::native_session::bind_standard_host(
            client,
            self.session_grant_issuer
                .as_ref()
                .context("missing harness issuer")?
                .as_ref(),
            &self.service_id,
            &self.trust_domain,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await
    }

    async fn spawn_with_network_and_env(
        name: &str,
        docker_network: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        match sut_runtime_mode() {
            SutRuntimeMode::Process => Self::spawn_process(name, extra_env).await,
            SutRuntimeMode::Docker => Self::spawn_docker(name, docker_network, extra_env).await,
        }
    }

    /// Spawn a pre-built Coland binary directly and inject `extra_env` into
    /// the child process. The binary receives `--bind <addr>` and shares the
    /// same environment path used by federation scenarios.
    async fn spawn_external_binary_with_env(
        name: &str,
        bin_path: &Path,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let port = reserve_port()?;
        let metrics_port = reserve_port()?;
        Self::spawn_external_binary_with_ports_and_env(
            name,
            bin_path,
            port,
            metrics_port,
            extra_env,
        )
        .await
    }

    /// Spawn a pre-built coland binary on already-reserved ports. Splitting the
    /// port reservation out of [`spawn_external_binary_with_env`] lets the
    /// multi-node federation path compute every node's `did:webvh` + base URL up
    /// front so each node can be started with the others wired in via
    /// `COLAND_FEDERATION_PEERS`.
    pub(crate) async fn spawn_external_binary_with_ports_and_env(
        name: &str,
        bin_path: &Path,
        port: ReservedPort,
        metrics_port: ReservedPort,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        Self::spawn_external_binary_with_ports_env_and_tls(
            name,
            bin_path,
            port,
            metrics_port,
            extra_env,
            Arc::new(HarnessTls::new()?),
            true,
        )
        .await
    }

    async fn spawn_external_binary_with_ports_env_and_tls(
        name: &str,
        bin_path: &Path,
        mut port: ReservedPort,
        mut metrics_port: ReservedPort,
        extra_env: &[(&str, &str)],
        tls: Arc<HarnessTls>,
        first_store_owner: bool,
    ) -> Result<Self> {
        let bind = format!("127.0.0.1:{}", port.port());
        let metrics_bind = format!("127.0.0.1:{}", metrics_port.port());
        let metrics_bind_for_handle = metrics_bind.clone();
        let base_url = Url::parse(&format!("https://127.0.0.1:{}/", port.port()))?;
        let (notary_signing_key, _) = test_service_signing_key(name);
        let blob_root = std::env::temp_dir().join(format!("cotest-{name}-{}-blobs", port.port()));
        let _ = fs::remove_dir_all(&blob_root);
        fs::create_dir_all(&blob_root)?;
        // Always retain process output for restart diagnostics. When the caller
        // does not request a persistent artifact directory, keep the log in the
        // run-scoped blob root so Drop removes it with the rest of the fixture.
        let log_path = service_log_path(name)?.or_else(|| Some(blob_root.join("service.log")));
        initialize_service_log(log_path.as_deref(), name, "external_binary")?;
        let (stdout, stderr) = service_log_stdio(log_path.as_deref())?;

        let mut command = Command::new(bin_path);
        command
            .arg("--bind")
            .arg(&bind)
            .env_remove("DATABASE_URL")
            .env("COLAND_PUBLIC_BASE_URL", base_url.as_str())
            .env("COLAND_NOTARY_SIGNING_KEY", &notary_signing_key)
            .env("COLAND_METRICS_BIND", &metrics_bind)
            .env("COLAND_DEVELOPMENT_MODE", "1")
            .env("COLAND_FIRST_PROVISIONING", "1")
            .env("COLAND_SEED_DEMO_DATA", "1")
            .env("COLAND_TRUST_DOMAIN", test_trust_domain(name))
            .env(
                "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER",
                EMBEDDED_WEBVH_REGISTRATION_BEARER,
            )
            .env(
                "COLAND_OBJECT_STORAGE_LOCAL_ROOT",
                blob_root.join("objects"),
            )
            .stdout(stdout)
            .stderr(stderr);
        tls.apply_to_command(&mut command);
        // `COLAND_KEYSTORE_PATH` / `_MASTER_KEY` only mean anything to the
        // `encrypted_file` backend, so injecting them under a caller-chosen
        // backend hands coland a contradictory keystore config that it rejects
        // at startup. A caller that names a backend owns the whole trio.
        let durable_keystore_needed = extra_env.iter().any(|(key, _)| {
            matches!(
                *key,
                "DATABASE_URL" | "COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER"
            )
        });
        let keystore_backend_chosen = extra_env
            .iter()
            .any(|(key, _)| *key == "COLAND_KEYSTORE_BACKEND");
        if durable_keystore_needed && !keystore_backend_chosen {
            command
                .env("COLAND_KEYSTORE_BACKEND", "encrypted_file")
                .env("COLAND_KEYSTORE_PATH", blob_root.join("keystore.v1"))
                .env(
                    "COLAND_KEYSTORE_MASTER_KEY",
                    DURABLE_TEST_KEYSTORE_MASTER_KEY,
                );
        }
        for (key, value) in
            harness_account_authority_env(|key| extra_env.iter().any(|(k, _)| *k == key))
        {
            command.env(key, value);
        }
        for &(key, value) in extra_env {
            command.env(key, value);
        }
        if first_store_owner && (durable_keystore_needed || keystore_backend_chosen) {
            custody_provision::provision_first_owned_store(
                &command,
                bin_path,
                log_path.as_deref(),
            )?;
        }
        // Release the guard listeners at the last possible moment so the child
        // can bind the ports it was handed (the file-lock keeps this manager
        // from re-selecting them).
        port.release();
        metrics_port.release();
        let mut child = command.spawn().with_context(|| {
            format!(
                "failed to start external coland binary at {}",
                bin_path.display()
            )
        })?;

        if let Err(error) = wait_until_process_healthy(
            base_url.clone(),
            &mut child,
            log_path.as_deref(),
            Some(&tls),
        )
        .await
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
        let (service_id, service_did, trust_domain) =
            match fetch_service_identity(&base_url, Some(&tls)).await {
                Ok(identity) => identity,
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(error);
                }
            };

        Ok(Self {
            handle: SutHandle::Local(child),
            http_client: probe_http_client(Some(&tls))?,
            external_restart: Some(ExternalRestartConfig {
                bin_path: bin_path.to_owned(),
                bind,
                metrics_bind,
                notary_signing_key,
                name: name.to_owned(),
                extra_env: extra_env
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
            }),
            base_url,
            service_id,
            service_did,
            trust_domain,
            account_authority_origin: extra_env
                .iter()
                .find(|(key, _)| *key == "COLAND_ACCOUNT_AUTHORITY_URL")
                .map_or(HARNESS_ACCOUNT_AUTHORITY_ORIGIN, |(_, value)| *value)
                .to_owned(),
            blob_root: Some(blob_root),
            log_path,
            metrics_bind: Some(metrics_bind_for_handle),
            _port_reservations: vec![port, metrics_port],
            _database: None,
            _tls: Some(tls),
            session_grant_issuer: None,
        })
    }

    async fn spawn_process(name: &str, extra_env: &[(&str, &str)]) -> Result<Self> {
        // Process mode requires a pre-built binary supplied explicitly or
        // found in the sibling checkout. Test execution never compiles a SUT.
        use crate::scenarios::_helpers::external_binary::{COLAND_SPEC, locate_external_binary};
        if let Some(bin_path) = locate_external_binary(&COLAND_SPEC) {
            return Self::spawn_external_binary_with_env(name, &bin_path, extra_env).await;
        }
        Err(anyhow!(
            "process-mode Coland requires a pre-built binary; set COLAND_BIN or build the sibling coland target first"
        ))
    }

    async fn spawn_docker(
        name: &str,
        docker_network: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let mut host_port = reserve_port()?;
        let container_port = sut_container_port();
        let alias = sanitize_runtime_name(name);
        let base_url = Url::parse(&format!("http://127.0.0.1:{}/", host_port.port()))?;
        let (notary_signing_key, _) = test_service_signing_key(name);
        let public_base_url = if docker_network.is_some() {
            format!("http://{alias}:{container_port}/")
        } else {
            base_url.as_str().to_owned()
        };
        let image = sut_image();
        let container_name = format!(
            "cotest-{}-{}-{}",
            alias,
            std::process::id(),
            host_port.port()
        );
        let log_path = service_log_path(name)?;
        initialize_service_log(log_path.as_deref(), name, "docker")?;

        let mut command = Command::new("docker");
        command
            .arg("run")
            .arg("--detach")
            .arg("--rm")
            .arg("--name")
            .arg(&container_name)
            .arg("--publish")
            .arg(format!("127.0.0.1:{}:{container_port}", host_port.port()));
        if let Some(network_name) = docker_network {
            command
                .arg("--network")
                .arg(network_name)
                .arg("--network-alias")
                .arg(&alias)
                .arg("--hostname")
                .arg(&alias);
        }
        command
            .arg("--env")
            .arg(format!("COLAND_BIND=0.0.0.0:{container_port}"))
            .arg("--env")
            .arg(format!("COLAND_PUBLIC_BASE_URL={public_base_url}"))
            .arg("--env")
            .arg(format!("COLAND_NOTARY_SIGNING_KEY={}", notary_signing_key))
            .arg("--env")
            .arg("COLAND_DEVELOPMENT_MODE=1")
            .arg("--env")
            .arg("COLAND_FIRST_PROVISIONING=1")
            .arg("--env")
            .arg("COLAND_SEED_DEMO_DATA=1")
            .arg("--env")
            .arg(format!("COLAND_TRUST_DOMAIN={}", test_trust_domain(name)))
            .arg("--env")
            .arg(format!(
                "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER={EMBEDDED_WEBVH_REGISTRATION_BEARER}"
            ))
            .arg("--env")
            .arg("COLAND_OBJECT_STORAGE_LOCAL_ROOT=/tmp/coland-blobs");
        for (key, value) in
            harness_account_authority_env(|key| extra_env.iter().any(|(k, _)| *k == key))
        {
            command.arg("--env").arg(format!("{key}={value}"));
        }
        for &(key, value) in extra_env {
            command.arg("--env").arg(format!("{key}={value}"));
        }
        command.arg(&image);

        // Release the guard listener right before docker publishes the port.
        host_port.release();
        run_command(
            &mut command,
            &format!("failed to start docker SUT from image {image}"),
        )?;

        if let Err(error) = wait_until_healthy(base_url.clone()).await {
            let logs = docker_logs(&container_name).unwrap_or_default();
            let _ = append_service_log(log_path.as_deref(), &logs);
            let _ = docker_remove_container(&container_name);
            let log_suffix = if logs.trim().is_empty() {
                String::new()
            } else {
                format!("; container logs:\n{logs}")
            };
            return Err(anyhow!("{error}{log_suffix}"));
        }
        let (service_id, service_did, trust_domain) =
            match fetch_service_identity(&base_url, None).await {
                Ok(identity) => identity,
                Err(error) => {
                    let logs = docker_logs(&container_name).unwrap_or_default();
                    let _ = append_service_log(log_path.as_deref(), &logs);
                    let _ = docker_remove_container(&container_name);
                    return Err(error);
                }
            };

        Ok(Self {
            handle: SutHandle::Docker { container_name },
            http_client: probe_http_client(None)?,
            external_restart: None,
            base_url,
            service_id,
            service_did,
            trust_domain,
            account_authority_origin: extra_env
                .iter()
                .find(|(key, _)| *key == "COLAND_ACCOUNT_AUTHORITY_URL")
                .map_or(HARNESS_ACCOUNT_AUTHORITY_ORIGIN, |(_, value)| *value)
                .to_owned(),
            blob_root: None,
            log_path,
            // The container publishes only the HTTP port, so the metrics
            // listener is unreachable from the host.
            metrics_bind: None,
            _port_reservations: vec![host_port],
            _database: None,
            _tls: None,
            session_grant_issuer: None,
        })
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

    /// The native object store retained across restarts of this owned Station.
    pub(crate) fn owned_object_store_root(&self) -> Option<PathBuf> {
        self.blob_root.as_ref().map(|root| root.join("objects"))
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

    pub fn http(&self) -> OperationSelectingHttpClient {
        OperationSelectingHttpClient {
            inner: self.http_client.clone(),
        }
    }

    /// The Ed25519 key this harness configured as the Station's notary and
    /// federation signing key. Only a Station the harness spawned has one.
    pub fn federation_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let config = self
            .external_restart
            .as_ref()
            .context("only a harness-spawned Station has a known federation key")?;
        let seed: [u8; 32] = BASE64_STANDARD
            .decode(&config.notary_signing_key)?
            .try_into()
            .map_err(|_| anyhow!("the harness notary seed is not 32 bytes"))?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// Re-anchor a fixture after its explicit owned-Station key rotation.
    /// Neither the method nor the key comes from a Consent response.
    pub fn reanchor_consent_current_client(
        &self,
        client: &TestActorClient,
        expected_public_key: [u8; 32],
    ) -> Result<TestActorClient> {
        anyhow::ensure!(
            client.service_id == self.service_id.as_str(),
            "Consent authority rotation belongs to another Station"
        );
        let (old_method, old_key) = client
            .consent_current_authority
            .as_ref()
            .context("Consent authority rotation requires its original configured anchor")?;
        let method =
            arkret_wire::DidUrl::new(format!("{}#federation-fanout-key", self.service_did))
                .map_err(anyhow::Error::msg)?;
        let public_key = self.federation_signing_key()?.verifying_key().to_bytes();
        anyhow::ensure!(
            old_method == &method && public_key == expected_public_key && old_key != &public_key,
            "Consent authority rotation differs from the explicit harness configuration"
        );
        let mut anchored = client.clone();
        anchored.consent_current_authority = Some((method, public_key));
        Ok(anchored)
    }

    /// POST `body` to this Station's peer `path` as a request `source` signs
    /// with its own federation key under the service-to-service RFC 9421
    /// profile (`federation.md` §3.2), naming `destination` as the
    /// Destination-Service-ID. A scenario uses it to put exact or deliberately
    /// broken peer bodies in front of the receiver's own checks.
    pub async fn signed_peer_post(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
    ) -> Result<(StatusCode, Vec<u8>)> {
        self.signed_peer_post_with_idempotency_key(source, path, body, destination, None)
            .await
    }

    /// [`Self::signed_peer_post`] carrying the command's `Idempotency-Key`,
    /// covered by the transport signature like every signed peer header.
    pub async fn signed_peer_post_with_idempotency_key(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<(StatusCode, Vec<u8>)> {
        let request = self.signed_peer_post_request_with_idempotency_key(
            source,
            path,
            body,
            destination,
            idempotency_key,
        )?;
        let response = self
            .http_client
            .execute(request)
            .await
            .with_context(|| format!("signed peer POST {path}"))?;
        let status = response.status();
        Ok((status, response.bytes().await?.to_vec()))
    }

    /// Construct the exact signed peer request without sending it. A live
    /// replay test can clone and resend the identical RFC 9421 transcript
    /// after the source service's accepted DID key state changes.
    pub fn signed_peer_post_request_with_idempotency_key(
        &self,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<reqwest::Request> {
        self.signed_peer_request("POST", source, path, body, destination, idempotency_key)
    }

    pub fn signed_peer_get_request(
        &self,
        source: &ArkretServer,
        path: &str,
        destination: &DidCoreId,
    ) -> Result<reqwest::Request> {
        self.signed_peer_request("GET", source, path, &[], destination, None)
    }

    fn signed_peer_request(
        &self,
        method: &str,
        source: &ArkretServer,
        path: &str,
        body: &[u8],
        destination: &DidCoreId,
        idempotency_key: Option<&str>,
    ) -> Result<reqwest::Request> {
        use arkret_signatures::http_signature::{
            Component, ContentDigest, ContentDigestAlgorithm, SignedRequestParts,
            canonical_message, format_signature_input_component_list, parse_signature_input,
            sign_message,
        };
        let target = self.url(path);
        let authority = match (self.base_url.host_str(), self.base_url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => return Err(anyhow!("the Station base URL has no host")),
        };
        let content_digest =
            ContentDigest::compute(body, ContentDigestAlgorithm::Sha256).wire_value;
        let mut headers = vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("content-digest".to_owned(), content_digest.clone()),
            (
                "source-service-id".to_owned(),
                source.service_id().to_string(),
            ),
            ("destination-service-id".to_owned(), destination.to_string()),
            (
                "source-trust-domain".to_owned(),
                source.trust_domain().to_string(),
            ),
            (
                "destination-trust-domain".to_owned(),
                self.trust_domain().to_string(),
            ),
        ];
        let mut covered = vec![
            Component::Method,
            Component::TargetUri,
            Component::Authority,
            Component::Header("content-digest".to_owned()),
            Component::Header("source-service-id".to_owned()),
            Component::Header("destination-service-id".to_owned()),
            Component::Header("source-trust-domain".to_owned()),
            Component::Header("destination-trust-domain".to_owned()),
        ];
        if let Some(operation) = arkret_wire::ServiceOperationId::from_http_request(method, path) {
            headers.push(("arkret-operation".to_owned(), operation.as_str().to_owned()));
            covered.push(Component::Header("arkret-operation".to_owned()));
        }
        if let Some(key) = idempotency_key {
            headers.push(("idempotency-key".to_owned(), key.to_owned()));
            covered.push(Component::Header("idempotency-key".to_owned()));
        }
        let created = Utc::now().timestamp();
        let keyid = format!("{}#federation-fanout-key", source.service_did());
        let signature_input = format!(
            "{};created={created};expires={};keyid=\"{keyid}\";alg=\"ed25519\"",
            format_signature_input_component_list("sig1", &covered)
                .map_err(|error| anyhow!("{error}"))?,
            created
                + if path == "/_arkret/peer/signal" {
                    5
                } else {
                    300
                },
        );
        let parsed = parse_signature_input(&signature_input).map_err(|error| anyhow!("{error}"))?;
        let base = canonical_message(
            &SignedRequestParts {
                method: method.to_owned(),
                target_uri: target.clone(),
                authority,
                path: String::new(),
                headers: headers.clone(),
                body_digest: Some(content_digest),
            },
            &parsed,
        )
        .map_err(|error| anyhow!("{error}"))?;
        let signature = sign_message(&base, &source.federation_signing_key()?);
        let mut request = self
            .http_client
            .request(reqwest::Method::from_bytes(method.as_bytes())?, &target)
            .body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request
            .header("signature-input", signature_input)
            .header("signature", format!("sig1=:{signature}:"))
            .build()
            .with_context(|| format!("build signed peer {method} {path}"))
    }

    /// Build a request for Coland's deployment-local account projection fixture.
    /// Canonical Account Authority registration is not owned by a Station; live Cotest setup
    /// materializes its result through `/_coland`.
    pub fn account_registration_request(&self) -> reqwest::RequestBuilder {
        self.http()
            .post(self.url("/_coland/self/account/register"))
            .bearer_auth(EMBEDDED_WEBVH_REGISTRATION_BEARER)
    }

    /// Stop an externally spawned Coland while retaining every restart input.
    pub async fn stop_external_process(&mut self) -> Result<()> {
        if self.external_restart.is_none() {
            return Err(anyhow!(
                "Coland stop requires the pre-built external-binary harness"
            ));
        }
        let handle = mem::replace(&mut self.handle, SutHandle::Terminated);
        let SutHandle::Local(mut child) = handle else {
            self.handle = handle;
            return Err(anyhow!("Coland stop is only supported in process mode"));
        };
        let _ = child.kill();
        child.wait().context("wait for stopped Coland child")?;
        Ok(())
    }

    /// Start a previously stopped external Coland from the exact retained
    /// ports, durable database, service identity inputs, blob root, and peer
    /// wiring.
    pub async fn start_external_process(&mut self) -> Result<()> {
        let Some(config) = self.external_restart.clone() else {
            return Err(anyhow!(
                "Coland start requires the pre-built external-binary harness"
            ));
        };
        if !matches!(&self.handle, SutHandle::Terminated) {
            return Err(anyhow!("Coland start requires a stopped process"));
        }
        append_service_log(
            self.log_path.as_deref(),
            &format!("[cotest] starting retained service={}", config.name),
        )?;

        let (stdout, stderr) = service_log_stdio(self.log_path.as_deref())?;
        let blob_root = self
            .blob_root
            .as_ref()
            .context("external Coland restart lost its blob root")?;
        let mut command = Command::new(&config.bin_path);
        command
            .arg("--bind")
            .arg(&config.bind)
            .env_remove("DATABASE_URL")
            .env("COLAND_PUBLIC_BASE_URL", self.base_url.as_str())
            .env("COLAND_NOTARY_SIGNING_KEY", &config.notary_signing_key)
            .env("COLAND_METRICS_BIND", &config.metrics_bind)
            .env("COLAND_DEVELOPMENT_MODE", "1")
            .env("COLAND_FIRST_PROVISIONING", "1")
            .env("COLAND_SEED_DEMO_DATA", "1")
            .env("COLAND_TRUST_DOMAIN", self.trust_domain.as_str())
            .env(
                "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER",
                EMBEDDED_WEBVH_REGISTRATION_BEARER,
            )
            .env(
                "COLAND_OBJECT_STORAGE_LOCAL_ROOT",
                blob_root.join("objects"),
            )
            .stdout(stdout)
            .stderr(stderr);
        if let Some(tls) = &self._tls {
            tls.apply_to_command(&mut command);
        }
        // Same rule as the initial spawn: a caller-chosen backend owns the whole
        // keystore trio, so the `encrypted_file`-only path and master key are
        // never mixed into it.
        let durable_keystore_needed = config.extra_env.iter().any(|(key, _)| {
            matches!(
                key.as_str(),
                "DATABASE_URL" | "COLAND_EXTERNAL_WEBVH_REGISTRATION_BEARER"
            )
        });
        let keystore_backend_chosen = config
            .extra_env
            .iter()
            .any(|(key, _)| key == "COLAND_KEYSTORE_BACKEND");
        if durable_keystore_needed && !keystore_backend_chosen {
            command
                .env("COLAND_KEYSTORE_BACKEND", "encrypted_file")
                .env("COLAND_KEYSTORE_PATH", blob_root.join("keystore.v1"))
                .env(
                    "COLAND_KEYSTORE_MASTER_KEY",
                    DURABLE_TEST_KEYSTORE_MASTER_KEY,
                );
        }
        for (key, value) in
            harness_account_authority_env(|key| config.extra_env.iter().any(|(k, _)| k == key))
        {
            command.env(key, value);
        }
        for (key, value) in &config.extra_env {
            command.env(key, value);
        }
        let mut restarted = command.spawn().with_context(|| {
            format!(
                "failed to restart external Coland binary at {}",
                config.bin_path.display()
            )
        })?;
        if let Err(error) = wait_until_process_healthy(
            self.base_url.clone(),
            &mut restarted,
            self.log_path.as_deref(),
            self._tls.as_deref(),
        )
        .await
        {
            let _ = restarted.kill();
            let _ = restarted.wait();
            return Err(error);
        }
        let (service_id, service_did, trust_domain) =
            fetch_service_identity(&self.base_url, self._tls.as_deref()).await?;
        if service_id != self.service_id
            || service_did != self.service_did
            || trust_domain != self.trust_domain
        {
            let _ = restarted.kill();
            let _ = restarted.wait();
            return Err(anyhow!(
                "restarted Coland changed durable identity: {} / {}",
                service_id,
                trust_domain
            ));
        }
        self.handle = SutHandle::Local(restarted);
        Ok(())
    }

    /// Kill and restart an externally spawned Coland process without changing
    /// its ports, durable database, service identity inputs, blob root, or
    /// upstream participant wiring.
    #[cfg(test)]
    pub(crate) async fn upgrade_external_process(
        &mut self,
        binary: PathBuf,
        version_environment: &[(&str, String)],
    ) -> Result<()> {
        let binary = binary
            .canonicalize()
            .context("replacement Coland executable")?;
        self.stop_external_process().await?;
        let config = self
            .external_restart
            .as_mut()
            .context("retained Coland config")?;
        config.bin_path = binary;
        let prior_len = config.extra_env.len();
        config.extra_env.extend(
            version_environment
                .iter()
                .map(|(key, value)| (key.to_string(), value.clone())),
        );
        let result = self.start_external_process().await;
        if let Some(config) = self.external_restart.as_mut() {
            config.extra_env.truncate(prior_len);
        }
        result
    }

    pub async fn restart_external_process(&mut self) -> Result<()> {
        self.stop_external_process().await?;
        self.start_external_process().await
    }

    /// Apply the normal deployment administrator allowlist to this owned process.
    pub(crate) async fn restart_with_registry_administrators(
        &mut self,
        principals: &[DidCoreId],
    ) -> Result<()> {
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_ADMIN_PRINCIPAL_IDS");
        config.extra_env.push((
            "COLAND_ADMIN_PRINCIPAL_IDS".to_owned(),
            principals
                .iter()
                .map(DidCoreId::as_str)
                .collect::<Vec<_>>()
                .join(","),
        ));
        self.restart_external_process().await
    }

    /// Attach a timing observer to this local conformance process's history handoff.
    pub(crate) fn observe_agent_history_handoff(
        &mut self,
        observer: std::net::SocketAddr,
    ) -> Result<()> {
        anyhow::ensure!(observer.ip().is_loopback());
        self.external_restart
            .as_mut()
            .context("owned external Station")?
            .extra_env
            .push(("COTEST_AGENT_HISTORY_HANDOFF".into(), observer.to_string()));
        Ok(())
    }

    /// Change only normal deployment peer discovery, retaining custody and data.
    pub async fn restart_with_federation_peers(&mut self, endpoints: &[String]) -> Result<()> {
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_FEDERATION_PEERS");
        config
            .extra_env
            .push(("COLAND_FEDERATION_PEERS".to_owned(), endpoints.join(",")));
        self.restart_external_process().await
    }

    /// Enable normal durable federation delivery to these discovery peers.
    pub async fn restart_with_federation_mesh(&mut self, endpoints: &[String]) -> Result<()> {
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_FEDERATION_OUTBOUND");
        config
            .extra_env
            .push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "1".to_owned()));
        self.restart_with_federation_peers(endpoints).await
    }

    /// Change the deployment mode of this owned process while retaining its
    /// database, identity, keys and ports. Fixture bootstrap may precede the
    /// switch; subsequent observations run against the requested real mode.
    pub async fn restart_external_process_with_development_mode(
        &mut self,
        development: bool,
    ) -> Result<()> {
        self.stop_external_process().await?;
        let config = self
            .external_restart
            .as_mut()
            .context("mode switching requires the owned external-binary harness")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_DEVELOPMENT_MODE");
        config.extra_env.push((
            "COLAND_DEVELOPMENT_MODE".to_owned(),
            development.to_string(),
        ));
        self.start_external_process().await
    }

    /// Restart an owned Coland process with a new explicit service assertion
    /// seed while retaining its database, KeyStore, DID, endpoints, and peers.
    pub async fn restart_external_process_with_notary_signing_key(
        &mut self,
        signing_key_base64: &str,
    ) -> Result<()> {
        self.stop_external_process().await?;
        let config = self
            .external_restart
            .as_mut()
            .context("Coland signer rotation requires the external-binary harness")?;
        config.notary_signing_key = signing_key_base64.to_owned();
        self.start_external_process().await
    }

    fn scoped_sdk_builder(&self) -> Result<arkret_http_client::ClientBuilder> {
        let endpoint = self.base_url();
        let mut builder = SdkClient::builder(endpoint.clone());
        // Only this harness-owned TLS endpoint authorizes local method reads.
        // Keep the exact namespace and port; do not derive trust from a DID.
        if self._tls.is_some() {
            let host = endpoint.host_str().unwrap_or_default();
            if let Some(namespace) =
                ["127.0.0.1", "localhost", "arkret_local"]
                    .into_iter()
                    .find(|namespace| {
                        host == *namespace
                            || (*namespace != "127.0.0.1"
                                && host.ends_with(&format!(".{namespace}")))
                    })
            {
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
        let builder = self.scoped_sdk_builder()?;
        Ok(if self._tls.is_some() {
            builder.http_client(self.http_client.clone()).build()?
        } else {
            builder
                .allow_insecure_localhost()
                .timeout(HARNESS_HTTP_TIMEOUT)
                .connect_timeout(HARNESS_CONNECT_TIMEOUT)
                .build()?
        })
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

    /// An actor with a real PCR genesis and a **development session**.
    ///
    /// What is canonical here is the §5.1 PCR genesis unit, installed
    /// atomically so the founding device holds an accepted
    /// `ak.device.authorize`. What is not is how the session is obtained:
    /// `dev_login`, the deployment-private endpoint — no account
    /// authorization, no OAuth handoff, no identity binding, no DPoP.
    ///
    /// The distinction matters because this is the entry point 52 scenarios
    /// call. A scenario asserting anything about *how* a principal or a session
    /// comes to exist is not testing that here; the canonical chain lives in
    /// `cotest_test_support::provisioning`. This doc comment used to open with
    /// "Canonical actor provisioning", which read as a claim about the whole
    /// thing.
    pub async fn demo_client(&self, actor: &str, device_id: &str) -> Result<TestActorClient> {
        let (principal, token) = bootstrap_registered_actor(
            self,
            actor,
            device_id,
            ActorBootstrapRegistration::DevLogin,
        )
        .await?;
        let client = self.actor_client(
            actor,
            principal.device_id.as_str(),
            crate::harness::ClientSession::DevBearer(token),
            Some(principal.clone()),
        )?;
        client.track_controlled_realm(&principal.pcr_realm_id);
        Ok(client)
    }

    pub async fn register_client(
        &self,
        did: &str,
        handle: &str,
        device_id: &str,
    ) -> Result<TestActorClient> {
        let (principal, token) = bootstrap_registered_actor(
            self,
            did,
            device_id,
            ActorBootstrapRegistration::Account { handle },
        )
        .await?;
        let client = self.actor_client(
            did,
            principal.device_id.as_str(),
            crate::harness::ClientSession::DevBearer(token),
            Some(principal.clone()),
        )?;
        client.track_controlled_realm(&principal.pcr_realm_id);
        Ok(client)
    }

    /// A client carrying a bearer the caller already holds.
    ///
    /// Development seam by construction: a canonical grant is not a bearer.
    /// Negative fixtures that present a bad or foreign token use this.
    pub fn client_with_token(
        &self,
        actor: &str,
        device_id: &str,
        token: String,
    ) -> Result<TestActorClient> {
        self.actor_client(
            actor,
            &canonical_device_id(device_id),
            crate::harness::ClientSession::DevBearer(token),
            None,
        )
    }

    /// Present an issuer-ledger-bound grant for an already founded test device.
    /// The caller must configure the Account Authority introspection endpoint
    /// and register this exact grant there before using the client.
    pub fn client_with_founding_device_grant(
        &self,
        principal: &ProvisionedTestPrincipal,
        grant: String,
    ) -> Result<TestActorClient> {
        let client = self.actor_client(
            principal.did.as_str(),
            principal.device_id.as_str(),
            crate::harness::ClientSession::Canonical {
                grant,
                signing_key: Arc::new(principal.device_signing_key.clone()),
            },
            Some(principal.clone()),
        )?;
        client.track_controlled_realm(&principal.pcr_realm_id);
        Ok(client)
    }

    /// The client of an Agent runtime presenting its Agent SessionGrant, with
    /// the runtime key as the DPoP holder. An Agent has no device; `fragment`
    /// only labels the client.
    pub fn client_with_agent_runtime_grant(
        &self,
        agent_did: &str,
        fragment: &str,
        grant: String,
        runtime_key: ed25519_dalek::SigningKey,
    ) -> Result<TestActorClient> {
        self.actor_client(
            agent_did,
            fragment,
            crate::harness::ClientSession::Canonical {
                grant,
                signing_key: Arc::new(runtime_key),
            },
            None,
        )
    }

    pub async fn client_with_issued_agent_session(
        &self,
        agent_did: &str,
        fragment: &str,
        runtime_key: ed25519_dalek::SigningKey,
        issuer_origin: &str,
        request: arkret_models_collaboration::session_grants::AgentSessionGrantRequestBody,
        outcome: arkret_models_collaboration::session_grants::SessionGrantResponseBody,
    ) -> Result<TestActorClient> {
        let mut client = self.client_with_agent_runtime_grant(
            agent_did,
            fragment,
            outcome.session_grant.as_str().to_owned(),
            runtime_key,
        )?;
        let binding = super::native_session::discover_host_binding(
            &client,
            &self.service_id,
            &self.trust_domain,
            issuer_origin,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await?;
        let (http, engine) = cotest_test_support::session::bind_issued_agent_host_source(
            client.sdk.clone(),
            request,
            outcome,
            binding,
        )?;
        client.sdk = http;
        client.native_session_invalidator =
            Some(super::native_session::LocalSessionInvalidator { engine });
        Ok(client)
    }

    /// A client whose principal was founded through the canonical chain.
    ///
    /// This is the entry point the dev-seam ones are measured against. The
    /// account is registered at Coauth, authorized through OAuth, handed off,
    /// and founds its PCR genesis and verified binding — the same code
    /// `cotest-provision` runs for the TypeScript suite, so the two cannot
    /// drift on what founding a principal means.
    ///
    /// Needs a Coauth deployment; `endpoints` and `oidc_client_id` come from
    /// the runner's topology, never from a default. The session it returns is
    /// [`ClientSession::Canonical`](crate::harness::ClientSession::Canonical):
    /// every request carries a DPoP proof, and scenarios that reach for a
    /// bearer will find `None` rather than a credential that 401s.
    pub async fn canonical_client(
        &self,
        request: CanonicalClientRequest<'_>,
    ) -> Result<TestActorClient> {
        self.canonical_client_with_recovery_words(request)
            .await
            .map(|(client, _)| client)
    }

    /// Return registration words to the offline Human tester separately from
    /// every session and endpoint. A replacement receives only these words.
    pub(crate) async fn canonical_client_with_recovery_words(
        &self,
        request: CanonicalClientRequest<'_>,
    ) -> Result<(TestActorClient, zeroize::Zeroizing<String>)> {
        use cotest_test_support::provisioning;

        let CanonicalClientRequest {
            http,
            endpoints,
            oidc_client_id,
            handle,
            password,
            device_id,
            display_name,
        } = request;

        let account = provisioning::UnboundAccount {
            handle: handle.to_owned(),
            email: format!("{handle}@example.test"),
            password: password.to_owned(),
            display_name: display_name.to_owned(),
        };
        provisioning::provision_unbound_account(http, endpoints, &account)
            .await
            .context("register and authenticate the Coauth account")?;

        let facts = provisioning::describe_station(http, endpoints)
            .await
            .context("describe the Station under test")?;
        let authorization = provisioning::authorize_with_current_account(
            http,
            &endpoints.coauth_base_url,
            oidc_client_id,
        )
        .await
        .context("complete the authorization-code flow")?;
        let device_key = provisioning::FoundingDeviceKey::generate(handle)?;
        let handoff = provisioning::create_account_handoff(
            http,
            &endpoints.coauth_base_url,
            &facts.service_id,
            &authorization,
            device_key,
        )
        .await
        .context("exchange the authorization for an account handoff")?;

        let device_id = canonical_device_id(device_id);
        let founded = provisioning::found_principal(
            http,
            provisioning::FoundPrincipalRequest {
                coauth_base: &endpoints.coauth_base_url,
                station_base: &endpoints.coland_base_url,
                trust_domain: &facts.trust_domain,
                audience_id: &facts.service_id,
                device_id: &device_id,
                display_name,
            },
            &handoff,
        )
        .await
        .context("found the principal through the canonical chain")?;

        // The Station this client will talk to has to be the one that bound the
        // principal. A grant for another Station is well formed and refused on
        // first use, which reads as a broken scenario rather than a wrong
        // deployment.
        let account_id = founded.account_id();
        if account_id.station_id.as_str() != self.service_id.as_str() {
            anyhow::bail!(
                "canonical provisioning bound {} to Station {}, not {}",
                account_id.principal_id.as_str(),
                account_id.station_id.as_str(),
                self.service_id.as_str()
            );
        }

        // Without this the client cannot author an Event. `demo_client` and
        // `register_client` register their signer inside
        // `bootstrap_registered_actor`; the canonical path had no equivalent,
        // so every client it built could read and never write — which is why
        // the Garth lane and the `TestClient` interface were read-only.
        let event_seed = founded
            .event_signing_seed_b64url()
            .context("the founded principal carried no Event signing seed")?;
        let event_seed: [u8; 32] = URL_SAFE_NO_PAD
            .decode(event_seed)
            .context("decode the founded principal's Event signing seed")?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Event signing seed is not 32 bytes"))?;
        // Keyed by the resolvable DID, not the projected `ak:did_core:` id.
        // `event_signing_identity_for_device` rebuilds the verification method
        // as `{actor}#{device}` and parses it as a DID URL, so an actor that is
        // a projection cannot be looked up at all — the canonical client used
        // to report one, which only surfaced the first time something tried to
        // author an Event.
        crate::harness::register_event_signing_identity(
            &founded.did,
            event_seed,
            founded.event_verification_method.clone(),
            self.service_id.clone(),
        );

        let session = crate::harness::ClientSession::Canonical {
            grant: founded.session_grant().session_grant.as_str().to_owned(),
            signing_key: std::sync::Arc::new(handoff.device_key.signing_key()),
        };
        // The actor is the resolvable DID for the same reason: every other
        // constructor hands `TestActorClient` a `did:`, and the harness
        // projects to `ak:did_core:` where a business object needs it.
        let creation = founded
            .accepted_request
            .identity_creation
            .as_ref()
            .context("accepted canonical registration has no identity creation unit")?;
        let founding_authorization = creation
            .pcr_genesis_unit
            .events
            .get(1)
            .context("accepted canonical registration has no founding Device authorization")?;
        let root_material =
            arkret::identity_root::derive_identity_recovery_key_material_from_bip39(
                &founded.recovery_key,
                "",
                0,
            )
            .context("restore the actual registered principal custody")?;
        let arkret_models_identity::PrincipalRegistrationAnchor::WebvhRegistration {
            registration_did_operation,
            ..
        } = &creation.principal_registration_anchor;
        let principal = ProvisionedTestPrincipal {
            did: Did::new(founded.did.clone())?,
            core_id: founded.account_id().principal_id.clone(),
            device_id: arkret_wire::DeviceId::new(founded.device_id.clone())
                .map_err(anyhow::Error::msg)?,
            device_signing_key: ed25519_dalek::SigningKey::from_bytes(&event_seed),
            device_hpke_private_key: Some(zeroize::Zeroizing::new(
                founded.device_hpke_private_key()?,
            )),
            root_key_seed: root_material.root_seed,
            native_root_rotation: Some(super::principal::NativeRootRotationCustody {
                next_root_seed: zeroize::Zeroizing::new(root_material.next_root_seed),
                registration: (**registration_did_operation).clone(),
            }),
            pcr_realm_id: creation.pcr_genesis_unit.create().realm_id.clone(),
            founding_authorize_event_id: founding_authorization.event_id.clone(),
        };
        let control_realm = principal.pcr_realm_id.clone();
        let native_session = garth::SessionGrantState::from_initial_registration_outcome(
            &creation.initial_session,
            founded.session_grant().clone(),
            chrono::Utc::now(),
        )?;
        let client = self.actor_client(&founded.did, &device_id, session, Some(principal))?;
        client.track_controlled_realm(&control_realm);
        let client = self
            .bind_issued_device_session(client, native_session, &endpoints.coauth_base_url)
            .await?;
        Ok((
            client,
            zeroize::Zeroizing::new(founded.recovery_key.clone()),
        ))
    }

    /// Register account-first, then publish a primary localpart through the
    /// service-authenticated account-localpart lifecycle.
    pub async fn register_client_with_localpart(
        &self,
        did: &str,
        display_handle: &str,
        localpart: &str,
        device_id: &str,
    ) -> Result<TestActorClient> {
        let (principal, token) = bootstrap_registered_actor(
            self,
            did,
            device_id,
            ActorBootstrapRegistration::AccountWithLocalpart {
                handle: display_handle,
                localpart,
            },
        )
        .await?;
        let client = self.actor_client(
            did,
            principal.device_id.as_str(),
            crate::harness::ClientSession::DevBearer(token),
            Some(principal.clone()),
        )?;
        client.track_controlled_realm(&principal.pcr_realm_id);
        Ok(client)
    }

    pub(crate) fn account_localpart_request(&self, did: &str) -> Result<reqwest::RequestBuilder> {
        let account_id = arkret::project_did_to_core_id(&Did::new(did.to_owned())?)?;
        let mut url = self.base_url();
        url.path_segments_mut()
            .map_err(|_| anyhow!("SUT base URL cannot carry path segments"))?
            .extend(["_coland", "accounts", account_id.as_str(), "localparts"]);
        Ok(self
            .http()
            .post(url)
            .bearer_auth(EMBEDDED_WEBVH_REGISTRATION_BEARER))
    }

    pub(crate) fn actor_client(
        &self,
        actor: &str,
        device_id: &str,
        session: crate::harness::ClientSession,
        principal: Option<ProvisionedTestPrincipal>,
    ) -> Result<TestActorClient> {
        // The SDK client authenticates the same way the raw request path does.
        // Two different credentials on one client is the shape that produces a
        // scenario passing through one surface and 401-ing on the other.
        let auth = match &session {
            crate::harness::ClientSession::DevBearer(token) => Auth::Bearer(token.clone()),
            crate::harness::ClientSession::Canonical { grant, signing_key } => {
                let signing_key = signing_key.clone();
                Auth::Dpop(arkret_http_client::DpopAuth::with_dpop_token(
                    grant.clone(),
                    move |request| {
                        garth::session::dpop::build_http_dpop_proof(request, &signing_key).map_err(
                            |error| {
                                arkret_http_client::Error::Protocol(format!(
                                    "build DPoP proof: {error}"
                                ))
                            },
                        )
                    },
                ))
            }
        };
        let builder = self.scoped_sdk_builder()?.auth(auth);
        let sdk = if self._tls.is_some() {
            // The owned Coauth fixture binds HTTP on loopback even when the Station uses TLS.
            builder
                .allow_insecure_localhost()
                .http_client(self.http_client.clone())
                .build()?
        } else {
            builder
                .allow_insecure_localhost()
                .timeout(HARNESS_HTTP_TIMEOUT)
                .connect_timeout(HARNESS_CONNECT_TIMEOUT)
                .build()?
        };
        Ok(TestActorClient {
            http: self.http(),
            sdk,
            base_url: self.base_url(),
            service_id: self.service_id.to_string(),
            actor: actor.to_owned(),
            device_id: device_id.to_owned(),
            session,
            native_session_invalidator: None,
            principal,
            consent_current_authority: self
                .external_restart
                .as_ref()
                .map(|_| -> Result<_> {
                    Ok((
                        arkret_wire::DidUrl::new(format!(
                            "{}#federation-fanout-key",
                            self.service_did
                        ))
                        .map_err(anyhow::Error::msg)?,
                        self.federation_signing_key()?.verifying_key().to_bytes(),
                    ))
                })
                .transpose()?,
            controlled_realms: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeSet::new(),
            )),
            default_strands: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeMap::new(),
            )),
            held_grants: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeMap::new(),
            )),
        })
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

impl TestServerGroup {
    pub async fn single(name: &str) -> Result<Self> {
        Ok(Self {
            servers: vec![ArkretServer::spawn(name).await?],
            docker_network: None,
        })
    }

    /// Spawn a mutually wired pre-built Coland mesh while giving every node
    /// its own environment. Durable cross-service scenarios use this to bind
    /// each process to a distinct PostgreSQL database without weakening the
    /// normal role-scoped Describe federation bootstrap.
    pub async fn try_multi_external_with_node_envs(
        name: &str,
        node_envs: &[Vec<(String, String)>],
    ) -> Result<Option<Self>> {
        use crate::scenarios::_helpers::external_binary::{COLAND_SPEC, locate_external_binary};

        let Some(bin_path) = locate_external_binary(&COLAND_SPEC) else {
            return Ok(None);
        };
        let servers =
            Self::spawn_external_federated_with_node_envs(name, node_envs, &bin_path).await?;
        Ok(Some(Self {
            servers,
            docker_network: None,
        }))
    }

    /// Spawn `count` pre-built coland binaries with each node wired to every
    /// other through endpoint-only `COLAND_FEDERATION_PEERS` entries. Ports
    /// are reserved up front and each node resolves the peer service DID from
    /// standard describe after startup. Without the resulting mutual mesh, an inbound
    /// `/_arkret/peer/events` submission can never resolve the source peer's
    /// ServiceDescribe, so the federation profile gate falls back to
    /// `federation_minimal` and rejects core kinds like `ak.message.create`.
    ///
    /// The outbound dispatcher is disabled (`COLAND_FEDERATION_OUTBOUND=0`)
    /// because federation scenarios drive cross-server delivery with explicit
    /// `/_arkret/peer/events` POSTs; leaving the background dispatcher on would
    /// race those deterministic submissions with unsolicited broadcasts.
    async fn spawn_external_federated(
        name: &str,
        count: usize,
        bin_path: &Path,
    ) -> Result<Vec<ArkretServer>> {
        let mut databases = Vec::with_capacity(count);
        let mut node_envs = Vec::with_capacity(count);
        for _ in 0..count {
            let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?
                .context(
                    "federated Coland Cotest runtime requires one isolated PostgreSQL database per node",
                )?;
            node_envs.push(vec![(
                "DATABASE_URL".to_owned(),
                database.connect_url.clone(),
            )]);
            databases.push(database);
        }
        let mut servers =
            Self::spawn_external_federated_with_node_envs(name, &node_envs, bin_path).await?;
        for (server, database) in servers.iter_mut().zip(databases) {
            server._database = Some(database);
        }
        Ok(servers)
    }

    async fn spawn_external_federated_with_node_envs(
        name: &str,
        node_envs: &[Vec<(String, String)>],
        bin_path: &Path,
    ) -> Result<Vec<ArkretServer>> {
        let count = node_envs.len();
        if count == 0 {
            return Err(anyhow!("federated Coland group requires at least one node"));
        }
        let shared_trust_domain = test_trust_domain(name);
        let tls = Arc::new(HarnessTls::new()?);
        struct Pending {
            name: String,
            port: ReservedPort,
            metrics: ReservedPort,
            url: String,
        }

        let mut pending = Vec::with_capacity(count);
        for index in 0..count {
            let node_name = format!("{name}-{index}");
            let port = reserve_port()?;
            let metrics = reserve_port()?;
            let url = format!("https://127.0.0.1:{}", port.port());
            pending.push(Pending {
                name: node_name,
                port,
                metrics,
                url,
            });
        }

        let peer_lists: Vec<String> = (0..count)
            .map(|index| {
                pending
                    .iter()
                    .enumerate()
                    .filter(|(other, _)| *other != index)
                    .map(|(_, peer)| peer.url.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect();

        let mut servers = Vec::with_capacity(count);
        for (index, node) in pending.into_iter().enumerate() {
            let mut owned_env = node_envs[index].clone();
            owned_env.retain(|(key, _)| {
                !matches!(
                    key.as_str(),
                    "COLAND_FEDERATION_PEERS" | "COLAND_TRUST_DOMAIN"
                )
            });
            if !owned_env
                .iter()
                .any(|(key, _)| key == "COLAND_FEDERATION_OUTBOUND")
            {
                owned_env.push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "0".to_owned()));
            }
            owned_env.push((
                "COLAND_FEDERATION_PEERS".to_owned(),
                peer_lists[index].clone(),
            ));
            owned_env.push((
                "COLAND_TRUST_DOMAIN".to_owned(),
                shared_trust_domain.clone(),
            ));
            let extra_env = owned_env
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>();
            match ArkretServer::spawn_external_binary_with_ports_env_and_tls(
                &node.name,
                bin_path,
                node.port,
                node.metrics,
                &extra_env,
                tls.clone(),
                true,
            )
            .await
            {
                Ok(server) => servers.push(server),
                Err(error) => {
                    drop(servers);
                    return Err(error);
                }
            }
        }
        Ok(servers)
    }

    pub async fn multi(name: &str, count: usize) -> Result<Self> {
        // In process mode, spawn the pre-built Coland binaries as a
        // mutually-wired federation mesh so inbound
        // `/_arkret/peer/events` submissions can resolve each peer's
        // ServiceDescribe (see `spawn_external_federated`). Docker mode uses
        // the container path below.
        if sut_runtime_mode() == SutRuntimeMode::Process {
            use crate::scenarios::_helpers::external_binary::{
                COLAND_SPEC, locate_external_binary,
            };
            if let Some(bin_path) = locate_external_binary(&COLAND_SPEC) {
                let servers = Self::spawn_external_federated(name, count, &bin_path).await?;
                return Ok(Self {
                    servers,
                    docker_network: None,
                });
            }
        }

        let docker_network = if sut_runtime_mode() == SutRuntimeMode::Docker {
            let network_name = format!(
                "cotest-{}-{}-{}",
                sanitize_runtime_name(name),
                std::process::id(),
                Utc::now().timestamp_millis()
            );
            docker_create_network(&network_name)?;
            Some(network_name)
        } else {
            None
        };
        let mut servers = Vec::with_capacity(count);
        let shared_trust_domain = test_trust_domain(name);
        for index in 0..count {
            match ArkretServer::spawn_with_network_and_env(
                &format!("{name}-{index}"),
                docker_network.as_deref(),
                &[("COLAND_TRUST_DOMAIN", shared_trust_domain.as_str())],
            )
            .await
            {
                Ok(server) => servers.push(server),
                Err(error) => {
                    drop(servers);
                    if let Some(network_name) = &docker_network {
                        let _ = docker_remove_network(network_name);
                    }
                    return Err(error);
                }
            }
        }
        Ok(Self {
            servers,
            docker_network,
        })
    }

    pub fn server(&self, index: usize) -> &ArkretServer {
        &self.servers[index]
    }

    pub fn server_mut(&mut self, index: usize) -> &mut ArkretServer {
        &mut self.servers[index]
    }

    pub fn server_pair_mut(
        &mut self,
        first: usize,
        second: usize,
    ) -> (&mut ArkretServer, &mut ArkretServer) {
        assert!(first < second);
        let (before, after) = self.servers.split_at_mut(second);
        (&mut before[first], &mut after[0])
    }

    pub fn len(&self) -> usize {
        self.servers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.servers.is_empty()
    }
}

impl Drop for TestServerGroup {
    fn drop(&mut self) {
        self.servers.clear();
        if let Some(network_name) = self.docker_network.take() {
            let _ = docker_remove_network(&network_name);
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
    let url = base_url.join("/_arkret/describe")?;
    let response = probe_http_client(tls)?
        .get(url.clone())
        .header("arkret-operation", "ak.server.read.describe.v1")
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
