use super::*;

impl ArkretServer {
    pub(super) async fn spawn_with_network_and_env(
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
    pub(super) async fn spawn_external_binary_with_env(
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

    pub(super) async fn spawn_external_binary_with_ports_env_and_tls(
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
        let (station_signing_key, _) = test_service_signing_key(name);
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
            .env("COLAND_STATION_SIGNING_KEY", &station_signing_key)
            .env("COLAND_METRICS_BIND", &metrics_bind)
            .env("COLAND_DEVELOPMENT_MODE", "true")
            .env("COLAND_FIRST_PROVISIONING", "true")
            .env("COLAND_SEED_DEMO_DATA", "true")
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
                station_signing_key,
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

    pub(super) async fn spawn_process(name: &str, extra_env: &[(&str, &str)]) -> Result<Self> {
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

    pub(super) async fn spawn_docker(
        name: &str,
        docker_network: Option<&str>,
        extra_env: &[(&str, &str)],
    ) -> Result<Self> {
        let mut host_port = reserve_port()?;
        let container_port = sut_container_port();
        let alias = sanitize_runtime_name(name);
        let base_url = Url::parse(&format!("http://127.0.0.1:{}/", host_port.port()))?;
        let (station_signing_key, _) = test_service_signing_key(name);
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
            .arg(format!(
                "COLAND_STATION_SIGNING_KEY={}",
                station_signing_key
            ))
            .arg("--env")
            .arg("COLAND_DEVELOPMENT_MODE=true")
            .arg("--env")
            .arg("COLAND_FIRST_PROVISIONING=true")
            .arg("--env")
            .arg("COLAND_SEED_DEMO_DATA=true")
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
}
