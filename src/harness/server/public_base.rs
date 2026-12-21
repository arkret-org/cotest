//! Exercise the production migration command with retained process custody.
use anyhow::ensure;

use super::*;

impl ArkretServer {
    /// Run H's private operator import, without sending author material through
    /// the public membership submission route. An exact retry must return J.
    pub async fn escrow_join(
        &self,
        original: &arkret_wire::EventAdmissionSubmission,
        join: &arkret_wire::StreamCommit,
    ) -> Result<()> {
        original.validate()?;
        let claim = original
            .post_join_claim_attestation
            .as_deref()
            .context("missing post-join claim")?;
        ensure!(
            &claim.source_station_id == self.service_id()
                && claim.target_membership_commit_id.as_ref() == Some(&join.commit_id)
                && original.event.event_id == join.event_ref,
            "wrong private escrow source or membership"
        );
        let file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(file.as_file(), original)?;
        for _ in 0..2 {
            let mut cmd = self.retained_operator_command()?;
            cmd.args(["mls-join", "escrow"]).arg(file.path());
            let output = tokio::task::spawn_blocking(move || cmd.output()).await??;
            ensure!(
                output.status.success(),
                "H failed to escrow original: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .next()
                    .unwrap_or_default()
            );
            let stored: arkret_wire::StreamCommit = serde_json::from_str(
                std::str::from_utf8(&output.stdout)?
                    .lines()
                    .last()
                    .context("missing escrow result")?,
            )?;
            ensure!(&stored == join, "escrow changed original commit");
        }
        Ok(())
    }

    pub(crate) async fn join_terminal_receipt(
        &self,
        realm: &arkret_wire::RealmId,
        admission: &str,
        join: &arkret_wire::StreamCommitId,
    ) -> Result<Option<arkret_wire::MlsJoinClaimTerminalReceipt>> {
        let file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(
            file.as_file(),
            &serde_json::json!({
                "realm_id": realm, "admission_id": admission, "join_commit_ref":join,
            }),
        )?;
        let mut cmd = self.retained_operator_command()?;
        cmd.args(["mls-join", "certify-terminal"]).arg(file.path());
        let output = tokio::task::spawn_blocking(move || {
            let result = cmd.output();
            drop(file);
            result
        })
        .await??;
        if !output.status.success() {
            let error = String::from_utf8_lossy(&output.stderr);
            ensure!(
                error.contains("reservation can still be fulfilled")
                    || error.contains("fulfilment is pending"),
                "G terminal check stopped before the eligibility decision: {}: {}",
                output.status,
                error.trim()
            );
            return Ok(None);
        }
        let bytes = std::str::from_utf8(&output.stdout)?;
        Ok(Some(serde_json::from_str(
            bytes.lines().last().context("missing G terminal receipt")?,
        )?))
    }

    /// The claiming Station must resolve the governor itself and settle the
    /// same package exactly once, even when the first reply is lost.
    pub(crate) async fn settle_join_terminal(
        &self,
        admission_id: &str,
        terminal: &arkret_wire::MlsJoinClaimTerminalReceipt,
    ) -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        serde_json::to_writer(
            file.as_file(),
            &serde_json::json!({ "admission_id": admission_id, "terminal": terminal }),
        )?;
        for _ in 0..2 {
            let mut cmd = self.retained_operator_command()?;
            cmd.args(["mls-join", "settle-terminal"]).arg(file.path());
            let output = tokio::task::spawn_blocking(move || cmd.output()).await??;
            ensure!(
                output.status.success(),
                "C failed to settle the governor receipt: {}",
                output.status
            );
            let returned: arkret_wire::MlsJoinClaimTerminalReceipt = serde_json::from_str(
                std::str::from_utf8(&output.stdout)?
                    .lines()
                    .last()
                    .context("missing settlement result")?,
            )?;
            ensure!(
                &returned == terminal,
                "C returned a different terminal receipt"
            );
        }
        Ok(())
    }

    pub fn reserve_public_base_target(&mut self) -> Result<Url> {
        let mut port = reserve_port()?;
        let url = Url::parse(&format!("https://127.0.0.1:{}/", port.port()))?;
        port.release();
        self._port_reservations.push(port);
        Ok(url)
    }

    pub(super) fn retained_operator_command(&self) -> Result<Command> {
        let config = self
            .external_restart
            .as_ref()
            .context("owned external Station")?;
        let blob = self.blob_root.as_ref().context("retained blob custody")?;
        let mut command = Command::new(&config.bin_path);
        command
            .env_remove("DATABASE_URL")
            .env("COLAND_PUBLIC_BASE_URL", self.base_url.as_str())
            .env("COLAND_STATION_SIGNING_KEY", &config.station_signing_key)
            .env("COLAND_TRUST_DOMAIN", self.trust_domain.as_str())
            .env("COLAND_DEVELOPMENT_MODE", "true")
            .env("COLAND_MLS_LAST_RESORT_ENABLED", "true")
            .env("COLAND_OBJECT_STORAGE_LOCAL_ROOT", blob.join("objects"))
            .env(
                "COLAND_EMBEDDED_WEBVH_REGISTRATION_BEARER",
                EMBEDDED_WEBVH_REGISTRATION_BEARER,
            );
        if !config
            .extra_env
            .iter()
            .any(|(key, _)| key == "COLAND_KEYSTORE_BACKEND")
        {
            command
                .env("COLAND_KEYSTORE_BACKEND", "encrypted_file")
                .env("COLAND_KEYSTORE_PATH", blob.join("keystore.v1"))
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
        Ok(command)
    }

    pub async fn migrate_public_base(&mut self, target: &Url, preflight: bool) -> Result<Value> {
        self.migrate_public_base_with_hosting(target, preflight, false)
            .await
    }

    pub(crate) async fn migrate_public_base_with_hosting(
        &mut self,
        target: &Url,
        preflight: bool,
        preserve_did_host: bool,
    ) -> Result<Value> {
        ensure!(
            matches!(self.handle, SutHandle::Terminated),
            "migration requires the business process stopped"
        );
        let mut command = self.retained_operator_command()?;
        command.args([
            "service-identity",
            "migrate-base",
            "--from",
            self.base_url.as_str(),
            "--to",
            target.as_str(),
        ]);
        if preflight {
            command.arg("--preflight");
        }
        if preserve_did_host {
            command.arg("--preserve-did-host");
        }
        let output = tokio::task::spawn_blocking(move || command.output()).await??;
        ensure!(
            output.status.success(),
            "migration CLI failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value =
            serde_json::from_slice(&output.stdout).context("migration CLI public report")?;
        append_service_log(
            self.log_path.as_deref(),
            &format!(
                "[cotest] migration public report: {}",
                String::from_utf8_lossy(&output.stdout)
            ),
        )?;
        ensure!(
            report["service_id"].as_str() == Some(self.service_id.as_str()),
            "migration changed core"
        );
        if !preflight {
            self.service_did = report["did"].as_str().context("target DID")?.parse()?;
            self.base_url = target.clone();
            self.external_restart.as_mut().context("restart")?.bind =
                format!("127.0.0.1:{}", target.port().context("explicit port")?);
        }
        Ok(report)
    }

    pub async fn reconnect_after_public_base_migration(
        &self,
        client: &TestActorClient,
        issuer: &MockCoauthIntrospectionServer,
    ) -> Result<TestActorClient> {
        ensure!(
            client.service_id == self.service_id.as_str(),
            "Account Station changed"
        );
        let fresh = self.client_with_founding_device_grant(
            client.principal.as_ref().context("accepted principal")?,
            client.session().credential().to_owned(),
        )?;
        let fresh = super::super::native_session::bind_standard_host(
            fresh,
            issuer,
            &self.service_id,
            &self.trust_domain,
            self._tls.as_ref().map(|tls| tls.ca_pem.as_slice()),
        )
        .await?;
        let mut retained = client.clone();
        retained.base_url = self.base_url.clone();
        retained.http = self.http_client.clone();
        retained.sdk = fresh.sdk;
        retained.session = fresh.session;
        Ok(retained)
    }
}

/// Keeps only this harness-owned historical host process alive.
pub struct HistoricalOriginHost(Child);
impl Drop for HistoricalOriginHost {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
impl ArkretServer {
    pub async fn serve_historical_public_base(
        &mut self,
        origin: &Url,
        historical_did: &Did,
    ) -> Result<HistoricalOriginHost> {
        let mut metrics = reserve_port()?;
        let mut command = self.retained_operator_command()?;
        command
            .arg("--bind")
            .arg(format!(
                "127.0.0.1:{}",
                origin.port().context("historical origin port")?
            ))
            // The historical listener serves the same current identity and
            // issuer configuration; its bind address is only transport.
            .env("COLAND_PUBLIC_BASE_URL", self.base_url.as_str())
            .env(
                "COLAND_METRICS_BIND",
                format!("127.0.0.1:{}", metrics.port()),
            );
        if let Some(tls) = &self._tls {
            tls.apply_to_command(&mut command);
        }
        let (stdout, stderr) = service_log_stdio(self.log_path.as_deref())?;
        command.stdout(stdout).stderr(stderr);
        metrics.release();
        let mut child = command.spawn()?;
        let raw_url = arkret_identity::DidWebvhResolver::log_url(historical_did)?;
        let mut ready = false;
        for _ in 0..300 {
            if child.try_wait()?.is_some() {
                break;
            }
            if self
                .http_client
                .get(&raw_url)
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("historical origin failed to serve retained history");
        }
        self._port_reservations.push(metrics);
        Ok(HistoricalOriginHost(child))
    }
}
