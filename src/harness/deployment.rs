//! Normal product onboarding against owned Coauth and HTTPS Station processes.

use std::io::{Seek, SeekFrom, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use cotest_test_support::provisioning::{DeploymentEndpoints, MockEmailInbox};
use serde_json::json;

use crate::harness::external_binary::{SpawnedExternalProcess, workspace_root};
use crate::harness::{ArkretServer, CanonicalClientRequest, ClientSession, reserve_port};
use crate::scenarios::_helpers::coauth_bootstrap::{
    JOINT_TRUST_DOMAIN, prepare_coauth_with_db_required,
};

pub(crate) const REAL_INTERNAL_SECRET: &str = "cotest-real-agent-session";
pub(crate) const CONTROLLER_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002301";

pub struct ActualAgentDeployment {
    pub(crate) http: reqwest::Client,
    pub(crate) oidc_client_id: String,
    pub station: ArkretServer,
    pub(crate) coauth: crate::scenarios::_helpers::coauth_bootstrap::SpawnedCoauth,
    pub controller: crate::harness::TestActorClient,
    pub(crate) controller_recovery_words: zeroize::Zeroizing<String>,
    pub account: arkret_wire::AccountId,
    pub(crate) endpoints: DeploymentEndpoints,
    pub(crate) method_hosts:
        std::sync::Mutex<Vec<crate::scenarios::_helpers::self_hosted_webvh::MethodHost>>,
    _email: SpawnedExternalProcess,
}

pub fn actual_agent_deployment(
    label: &str,
) -> impl std::future::Future<Output = Result<ActualAgentDeployment>> + '_ {
    crate::harness::heap_future(|| actual_agent_deployment_configured(label, false, None, &[]))
}

/// The terminal lifecycle driver configures a real issuer policy before its
/// ordinary fresh browser onboarding. No authentication fact is backdated.
pub fn actual_account_erasure_deployment(
    label: &str,
) -> impl std::future::Future<Output = Result<ActualAgentDeployment>> + '_ {
    crate::harness::heap_future(|| actual_agent_deployment_configured(label, true, None, &[]))
}

const DEFAULT_ERASURE_WINDOW_MS: std::num::NonZeroU64 = std::num::NonZeroU64::new(100).unwrap();

/// Use the issuer's real entry limit to exercise a continuation on a small cut.
pub(crate) fn paged_account_erasure_deployment(
    label: &str,
    page_items: std::num::NonZeroUsize,
) -> impl std::future::Future<Output = Result<ActualAgentDeployment>> + '_ {
    paged_account_erasure_deployment_with_window(label, page_items, DEFAULT_ERASURE_WINDOW_MS)
}

/// Give the native issuer time to serve an actual pre-deadline status read.
pub(crate) fn paged_account_erasure_deployment_with_window(
    label: &str,
    page_items: std::num::NonZeroUsize,
    window_ms: std::num::NonZeroU64,
) -> impl std::future::Future<Output = Result<ActualAgentDeployment>> + '_ {
    crate::harness::heap_future(|| {
        deploy_agent(label, true, None, &[], None, Some((page_items, window_ms)))
    })
}

pub(crate) async fn actual_agent_deployment_configured(
    label: &str,
    erasure_policy: bool,
    registration_burst: Option<u32>,
    extra_station_environment: &[(String, String)],
) -> Result<ActualAgentDeployment> {
    actual_agent_deployment_at(
        label,
        erasure_policy,
        registration_burst,
        extra_station_environment,
        None,
    )
    .await
}

pub(crate) async fn actual_agent_deployment_at(
    label: &str,
    erasure_policy: bool,
    registration_burst: Option<u32>,
    extra_station_environment: &[(String, String)],
    historical_created_at: Option<arkret_canonical::Timestamp>,
) -> Result<ActualAgentDeployment> {
    deploy_agent(
        label,
        erasure_policy,
        registration_burst,
        extra_station_environment,
        historical_created_at,
        None,
    )
    .await
}

async fn deploy_agent(
    label: &str,
    erasure_policy: bool,
    registration_burst: Option<u32>,
    extra_station_environment: &[(String, String)],
    historical_created_at: Option<arkret_canonical::Timestamp>,
    erasure_status_policy: Option<(std::num::NonZeroUsize, std::num::NonZeroU64)>,
) -> Result<ActualAgentDeployment> {
    let mut port = reserve_port()?;
    let email_base = format!("http://127.0.0.1:{}", port.port());
    port.release();
    let child = Command::new("node")
        .arg(
            workspace_root()
                .context("workspace root is unavailable")?
                .join("cotest/e2e/mocks/mock-email.mjs"),
        )
        .env("MOCK_EMAIL_PORT", port.port().to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("start the owned email delivery inbox")?;
    let _email =
        SpawnedExternalProcess::from_child(email_base.clone(), "node".into(), child, vec![port]);
    let prepared = prepare_coauth_with_db_required()?.with_run_scoped_tls();
    let pending_station = reserve_port()?;
    let pending_endpoint = format!("https://127.0.0.1:{}", pending_station.port());
    let secret = REAL_INTERNAL_SECRET;
    let mut coauth = prepared
        .spawn_for_station(&pending_endpoint, secret, None)
        .await?;
    // Obtain the generated issuer's actual public key before founding a Station.
    // The temporary endpoint serves no business; all business remains gated on trust.
    let ca = std::env::var("COTEST_RUN_SCOPED_CA_PEM")?;
    let cold_http = reqwest::Client::builder()
        .tls_backend_rustls()
        .tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?)
        .timeout(Duration::from_secs(10))
        .build()?;
    let discovery: serde_json::Value = cold_http
        .get(format!(
            "{}/.well-known/openid-configuration",
            coauth.base_url()
        ))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let jwks: serde_json::Value = cold_http
        .get(
            discovery["jwks_uri"]
                .as_str()
                .context("Coauth omitted jwks_uri")?,
        )
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let key = jwks["keys"]
        .as_array()
        .context("Coauth keyset is missing")?
        .iter()
        .find(|key| key["kid"] == "coauth-account-authority-v1")
        .context("Coauth issuer key is missing")?;
    ensure!(
        key["kty"] == "OKP" && key["crv"] == "Ed25519",
        "Coauth issuer key is not Ed25519"
    );
    use base64::Engine as _;
    let key_bytes: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(key["x"].as_str().context("Coauth issuer key omitted x")?)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Coauth issuer public key is not 32 bytes"))?;
    let public_key = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&key_bytes);
    let mut environment: Vec<(&str, &str)> = vec![
        ("COLAND_SEED_DEMO_DATA", "false"),
        ("COLAND_TRUST_DOMAIN", JOINT_TRUST_DOMAIN),
        ("COLAND_ACCOUNT_AUTHORITY_URL", coauth.base_url()),
        ("COLAND_ACCOUNT_AUTHORITY_PUBLIC_KEY_MULTIBASE", &public_key),
        ("COLAND_INTERNAL_AUTHORITY_SHARED_SECRET", secret),
        ("COLAND_ACCOUNT_AUTHORITY_TRUST_DOMAIN", JOINT_TRUST_DOMAIN),
    ];
    environment.extend(
        extra_station_environment
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str())),
    );
    let station = ArkretServer::spawn_with_env(label, &environment).await?;
    coauth.configure_station(&station, secret)?;
    let client_id = "01GFWR28C4KNE04WG3HKXB7C9R";
    coauth.config.as_file_mut().seek(SeekFrom::Start(0))?;
    let mut config: serde_json::Value = serde_saphyr::from_reader(coauth.config.as_file_mut())?;
    if let Some(burst) = registration_burst {
        // Every browser in a multi-account process fixture connects over loopback.
        config["rate_limiting"]["registration"] = json!({"burst":burst,"per_second":3.0/3600.0});
        config["rate_limiting"]["login"]["per_ip"] = json!({"burst":burst,"per_second":3.0/60.0});
        config["rate_limiting"]["email_authentication"]["per_ip"] =
            json!({"burst":burst,"per_second":1.0/60.0});
    }
    if erasure_policy {
        ensure!(
            config
                .get("arkret")
                .is_some_and(serde_json::Value::is_object),
            "actual Coauth Arkret policy configuration is missing"
        );
        config["arkret"]["erasure_request_max_auth_age"] = json!(300);
        let window = erasure_status_policy.map_or(DEFAULT_ERASURE_WINDOW_MS, |(_, window)| window);
        config["arkret"]["erasure_propagation_window_ms"] = json!(window);
        if let Some((items, _)) = erasure_status_policy {
            config["arkret"]["erasure_status_page_items"] = json!(items);
        }
    }
    config["clients"] = serde_json::to_value(json!([{
        "client_id": client_id,
        "client_auth_method": "none",
        "redirect_uris": ["http://127.0.0.1/auth/callback"]
    }]))?;
    config["account"] = serde_json::to_value(json!({
        "password_registration_enabled": true,
        "password_registration_contact_required": true,
        "registration_email_delivery_bypass_allowed": false
    }))?;
    config["email"] = serde_json::to_value(json!({
        "from": "Cotest <noreply@example.test>",
        "provider": {
            "type": "http_webhook",
            "url": format!("{email_base}/mock/email/verification/send"),
            "headers": {"X-Cotest-Mock": "mock-email"}
        }
    }))?;
    let file = coauth.config.as_file_mut();
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    serde_saphyr::to_io_writer(&mut *file, &config)?;
    file.flush()?;
    let synced = Command::new(&coauth.server.bin_path)
        .args(["config", "sync", "--config"])
        .arg(coauth.config.path())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .context("synchronize the normal OAuth client deployment configuration")?;
    ensure!(synced.success(), "Coauth config sync failed: {synced}");
    coauth.restart_same_config().await?;
    let mut builder = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45));
    if let Some(ca) = station.tls_ca_path() {
        // Match the harness's explicit run PKI without platform-verifier
        // signature differences; hostname and chain verification stay enabled.
        builder = builder
            .tls_backend_rustls()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?);
    }
    let http = builder.build()?;
    coauth
        .wait_for_owning_station(Duration::from_secs(60))
        .await?;
    let endpoints = DeploymentEndpoints {
        coauth_base_url: coauth.base_url().to_owned(),
        coland_base_url: station.base_url().to_string(),
        mock_email: Some(MockEmailInbox {
            base_url: email_base,
        }),
    };
    let onboarding = CanonicalClientRequest {
        http: &http,
        endpoints: &endpoints,
        oidc_client_id: client_id,
        handle: "alice",
        password: "1amTester!",
        device_id: CONTROLLER_DEVICE,
        display_name: "Live Agent controller",
    };
    let (controller, controller_recovery_words) = crate::harness::heap_future(|| {
        station.canonical_client_with_recovery_words_at(onboarding, historical_created_at)
    })
    .await
    .context("normal Coauth controller onboarding")?;
    ensure!(
        matches!(controller.session(), ClientSession::Canonical { .. }),
        "controller has no normal issuer grant"
    );
    let principal = controller
        .principal
        .as_ref()
        .context("canonical founding custody was not restored")?;
    let response = controller
        .get("/_arkret/self/account/viewer")
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "normal Station grant validation failed: {}",
        response.status()
    );
    let viewer: arkret_models_kernel::account_operations::AccountView = response.json().await?;
    ensure!(
        viewer.principal_id == principal.core_id,
        "viewer names another controller"
    );
    let account =
        arkret_wire::AccountId::new(principal.core_id.clone(), station.service_id().clone());
    wait_for_onboarding_activity(&coauth.pg.connect_url).await?;
    let issuer_binding =
        crate::scenarios::_helpers::native_issuer_binding::capture(&coauth, &station).await?;
    cotest_test_support::operation_observation::record_issuer_binding_observation(issuer_binding);
    Ok(ActualAgentDeployment {
        http,
        oidc_client_id: client_id.to_owned(),
        station,
        coauth,
        controller,
        controller_recovery_words,
        account,
        endpoints,
        method_hosts: Default::default(),
        _email,
    })
}

pub async fn additional_controller(
    deployment: &ActualAgentDeployment,
    handle: &str,
    device_id: &str,
) -> Result<crate::harness::TestActorClient> {
    let mut builder = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(45));
    if let Some(ca) = deployment.station.tls_ca_path() {
        builder = builder
            .tls_backend_rustls()
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(&std::fs::read(ca)?)?);
    }
    let http = builder.build()?;
    let controller = deployment
        .station
        .canonical_client(CanonicalClientRequest {
            http: &http,
            endpoints: &deployment.endpoints,
            oidc_client_id: "01GFWR28C4KNE04WG3HKXB7C9R",
            handle,
            password: "1amTester!",
            device_id,
            display_name: "Second actual Sidecar controller",
        })
        .await?;
    let principal = controller
        .principal
        .as_ref()
        .context("normal second controller custody")?;
    ensure!(principal.core_id != deployment.account.principal_id);
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    loop {
        let url = deployment.coauth.pg.connect_url.clone();
        let id = principal.core_id.to_string();
        let (sessions, durable): (i64, i64) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT count(*), count(*) FILTER (WHERE s.last_active_at>=h.issued_at) \
                FROM oauth_sessions s JOIN principal_did_owners p ON p.user_id=s.user_id \
                JOIN LATERAL (SELECT max(issued_at) AS issued_at FROM account_handoff_grants \
                    WHERE local_account_id=s.user_id) h ON h.issued_at IS NOT NULL \
                WHERE p.principal_id=$1 AND s.finished_at IS NULL",
                &[&id],
            )?;
            Ok((row.get(0), row.get(1)))
        })
        .await??;
        ensure!(
            sessions == 1,
            "normal second controller must have one exact bound OAuth session"
        );
        if durable == sessions {
            break;
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "second controller activity not durably flushed"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!(
        "[agent-second-controller] normal_onboarding=1 distinct_principal=1 exact_prior_activity_flushed=1"
    );
    Ok(controller)
}

async fn wait_for_onboarding_activity(database_url: &str) -> Result<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(90);
    loop {
        let url = database_url.to_owned();
        let (sessions, durable): (i64, i64) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut db = postgres::Client::connect(&url, postgres::NoTls)?;
            let row = db.query_one(
                "SELECT count(*), count(*) FILTER (WHERE s.last_active_at >= h.issued_at) \
                 FROM oauth_sessions s JOIN LATERAL \
                 (SELECT max(issued_at) AS issued_at FROM account_handoff_grants \
                  WHERE local_account_id=s.user_id) h ON h.issued_at IS NOT NULL \
                 WHERE s.finished_at IS NULL",
                &[],
            )?;
            Ok((row.get(0), row.get(1)))
        })
        .await??;
        ensure!(
            sessions == 1,
            "normal controller onboarding must have one bound OAuth session"
        );
        if durable == sessions {
            println!(
                "[agent-issuer-baseline] prior_handoff_activity_durably_flushed=1 complete_session_fields_retained=1 no_database_mutation=1"
            );
            return Ok(());
        }
        ensure!(
            std::time::Instant::now() < deadline,
            "normal handoff activity did not reach the configured flush"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
