use super::*;

impl ArkretServer {
    /// Stand up the harness Account Authority's issuer ledger for a process
    /// Station whose caller did not wire an Account Authority of its own.
    ///
    /// The ledger answers the deployment-internal SessionGrant introspection
    /// on the same registered channel (`harness_account_authority_env`) the
    /// canonical actor bootstrap already uses, so a scenario principal can
    /// present a Standard grant. A container cannot reach this in-process
    /// listener, and a caller that names any part of the Authority keeps it.
    pub(super) async fn harness_session_grant_issuer(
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
        crate::harness::native_session::bind_standard_host(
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
        crate::harness::heap_future(|| {
            crate::harness::native_session::bind_registered_host(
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
        crate::harness::native_session::bind_standard_host(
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
        crate::harness::native_session::bind_standard_host(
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
        crate::harness::native_session::bind_standard_host(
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
}
