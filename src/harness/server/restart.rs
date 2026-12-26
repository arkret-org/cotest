use super::*;

impl ArkretServer {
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
            .env("COLAND_STATION_SIGNING_KEY", &config.station_signing_key)
            .env("COLAND_METRICS_BIND", &config.metrics_bind)
            .env("COLAND_DEVELOPMENT_MODE", "true")
            .env("COLAND_MLS_LAST_RESORT_ENABLED", "true")
            .env("COLAND_FIRST_PROVISIONING", "true")
            .env("COLAND_SEED_DEMO_DATA", "true")
            .env("COLAND_TRUST_DOMAIN", self.trust_domain.as_str())
            .env(
                "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER",
                EMBEDDED_WEBVH_REGISTRATION_BEARER,
            )
            .env(
                "COLAND_RESUMABLE_UPLOAD_DIR",
                blob_root.join("resumable-uploads"),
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
        let restarted = command.spawn().with_context(|| {
            format!(
                "failed to restart external Coland binary at {}",
                config.bin_path.display()
            )
        })?;
        let mut restarted = crate::harness::external_binary::OwnedChild(restarted);
        wait_until_process_healthy(
            self.base_url.clone(),
            &mut restarted,
            self.log_path.as_deref(),
            self._tls.as_deref(),
        )
        .await?;
        let (service_id, service_did, trust_domain) =
            fetch_service_identity(&self.base_url, self._tls.as_deref()).await?;
        if service_id != self.service_id
            || service_did != self.service_did
            || trust_domain != self.trust_domain
        {
            return Err(anyhow!(
                "restarted Coland changed durable identity: {} / {}",
                service_id,
                trust_domain
            ));
        }
        self.handle = SutHandle::Local(restarted);
        Ok(())
    }

    pub async fn restart_external_process(&mut self) -> Result<()> {
        self.stop_external_process().await?;
        self.start_external_process().await
    }

    /// Configure explicit service managers and their discovery endpoints.
    /// The registry still verifies current DID state and trust domains.
    pub(crate) async fn restart_with_registry_administrators(
        &mut self,
        services: &[&ArkretServer],
    ) -> Result<()> {
        let peers = services
            .iter()
            .map(|service| {
                format!(
                    "{}|{}|{}",
                    service.base_url(),
                    service.service_id(),
                    service.trust_domain()
                )
            })
            .collect::<Vec<_>>();
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_ADMIN_PRINCIPAL_IDS");
        config.extra_env.push((
            "COLAND_ADMIN_PRINCIPAL_IDS".to_owned(),
            services
                .iter()
                .map(|service| service.service_id().as_str())
                .collect::<Vec<_>>()
                .join(","),
        ));
        self.restart_with_federation_peers(&peers).await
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
            .push(("COLAND_FEDERATION_OUTBOUND".to_owned(), "true".to_owned()));
        self.restart_with_federation_peers(endpoints).await
    }

    pub(crate) async fn restart_with_internal_authority_shared_secret(
        &mut self,
        secret: &str,
    ) -> Result<()> {
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET");
        config.extra_env.push((
            "COLAND_INTERNAL_AUTHORITY_SHARED_SECRET".to_owned(),
            secret.to_owned(),
        ));
        self.restart_external_process().await
    }

    pub(crate) async fn restart_with_account_authority_url(&mut self, url: &str) -> Result<()> {
        let config = self
            .external_restart
            .as_mut()
            .context("owned external Station")?;
        config
            .extra_env
            .retain(|(key, _)| key != "COLAND_ACCOUNT_AUTHORITY_URL");
        config
            .extra_env
            .push(("COLAND_ACCOUNT_AUTHORITY_URL".to_owned(), url.to_owned()));
        self.account_authority_origin = url.to_owned();
        self.restart_external_process().await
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
    pub async fn restart_external_process_with_station_signing_key(
        &mut self,
        signing_key_base64: &str,
    ) -> Result<()> {
        self.stop_external_process().await?;
        let config = self
            .external_restart
            .as_mut()
            .context("Coland signer rotation requires the external-binary harness")?;
        config.station_signing_key = signing_key_base64.to_owned();
        self.start_external_process().await
    }
}
