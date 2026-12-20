use base64::Engine as _;

use super::*;

impl ArkretServer {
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
        request: arkret_models_kernel::session_grants::AgentSessionGrantRequestBody,
        outcome: arkret_models_kernel::session_grants::SessionGrantResponseBody,
    ) -> Result<TestActorClient> {
        let mut client = self.client_with_agent_runtime_grant(
            agent_did,
            fragment,
            outcome.session_grant.as_str().to_owned(),
            runtime_key,
        )?;
        let binding = crate::harness::native_session::discover_host_binding(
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
            Some(crate::harness::native_session::LocalSessionInvalidator { engine });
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
        self.canonical_client_with_recovery_words_at(request, None)
            .await
    }

    pub(crate) async fn canonical_client_with_recovery_words_at(
        &self,
        request: CanonicalClientRequest<'_>,
        historical_created_at: Option<arkret_canonical::Timestamp>,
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
        let prepared = provisioning::prepare_principal_registration_at(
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
            historical_created_at,
        )
        .await
        .context("prepare the signed canonical registration")?;
        let founded =
            provisioning::submit_prepared_principal_registration(http, &prepared, &handoff)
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
            native_root_rotation: Some(crate::harness::principal::NativeRootRotationCustody {
                recovery_words: zeroize::Zeroizing::new(founded.recovery_key.clone()),
                founding_policy: cotest_test_support::wire::registered_policy(
                    founding_authorization,
                    &Did::new(founded.did.clone())?,
                    &facts.trust_domain,
                    &root_material,
                    &event_seed,
                )?,
                next_root_seed: zeroize::Zeroizing::new(root_material.next_root_seed),
                registration: (**registration_did_operation).clone(),
            }),
            pcr_realm_id: creation
                .pcr_genesis_unit
                .create()
                .require_realm_id()
                .expect("Realm event")
                .clone(),
            founding_authorize_event_id: founding_authorization.event_id.clone(),
        };
        let control_realm = principal.pcr_realm_id.clone();
        let native_session = garth::SessionGrantState::from_initial_registration_outcome(
            &creation.initial_session,
            founded.session_grant().clone(),
            arkret_canonical::Timestamp::now(),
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
        // The owned Coauth fixture binds HTTP on loopback even for a TLS Station.
        let sdk = self
            .scoped_sdk_builder()?
            .auth(auth)
            .allow_insecure_localhost()
            .build()?;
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
            endpoint_pins: std::sync::Arc::new(garth::MemorySecureKeyStore::new()),
            held_grants: std::sync::Arc::new(std::sync::Mutex::new(
                std::collections::BTreeMap::new(),
            )),
        })
    }
}
