//! The standard Arkret gate operations of the canonical chain.
//!
//! Steps 3, 5 and 7 of `docs/canonical-provisioning-operations.md`, plus the
//! OAuth authorization that step 3 consumes. Everything here is a registered
//! operation with an operation id, in contrast to the Coauth product API in
//! `super::coauth_account`.
//!
//! Protocol material is not built here. The handoff body, the challenge request
//! and the register body come from [`crate::wire`] — the same functions the
//! TypeScript suite reaches through the `cotest-wire` CLI — so the two sides
//! cannot drift on what a registration looks like.

use anyhow::{Context, Result, bail, ensure};
use arkret_models_kernel::account_operations::{
    AccountRegisterRequestBody, AccountRegisterResponseBody,
};
use arkret_models_kernel::session_grants::SessionGrantResponseBody;
use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::http::json_object;

/// A completed OAuth authorization, ready to be exchanged for a handoff.
#[derive(Clone, Debug)]
pub struct OidcAuthorization {
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub state: String,
    pub nonce: String,
    pub authorization_code: String,
    pub code_verifier: String,
}

/// The redirect target registered for the joint deployment's OAuth client.
///
/// `patch-coauth-config.py` registers this pair alongside any Inkson origin, so
/// it is available whether or not a browser lane is running — which is what
/// lets a headless provisioning path complete the authorization at all.
const LOOPBACK_REDIRECT_URI: &str = "http://127.0.0.1/auth/callback";

/// Run the authorization-code flow against Coauth as the logged-in account.
///
/// The client **must not follow redirects**: the authorize response is a 302
/// into the approval page, and its `Location` carries the grant id this flow
/// needs. A client that follows it silently loses the one value the step exists
/// to produce.
pub async fn authorize_with_current_account(
    http: &reqwest::Client,
    coauth_base: &str,
    client_id: &str,
) -> Result<OidcAuthorization> {
    authorize_with_callback(http, coauth_base, client_id, |_, _| Ok(())).await
}

/// Require the native browser to deliver this exact Coauth redirect before
/// releasing the authorization code to the local Device custodian.
pub async fn authorize_with_callback(
    http: &reqwest::Client,
    coauth_base: &str,
    client_id: &str,
    callback_received: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<OidcAuthorization> {
    let base = coauth_base.trim_end_matches('/');
    let discovery =
        super::http::get_plain_json(http, &format!("{base}/.well-known/openid-configuration"))
            .await
            .context("read Coauth OIDC discovery")?;
    let discovery = json_object(&discovery, "OIDC discovery")?;
    let issuer = discovery
        .get("issuer")
        .and_then(Value::as_str)
        .context("OIDC discovery omitted issuer")?
        .to_owned();
    let authorization_endpoint = discovery
        .get("authorization_endpoint")
        .and_then(Value::as_str)
        .context("OIDC discovery omitted authorization_endpoint")?;

    let state = random_b64url("state")?;
    let nonce = random_b64url("nonce")?;
    let code_verifier = random_b64url("verifier")?;
    let code_challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(Sha256::digest(code_verifier.as_bytes()));

    let mut authorize =
        url::Url::parse(authorization_endpoint).context("parse authorization_endpoint")?;
    authorize
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", LOOPBACK_REDIRECT_URI)
        .append_pair("scope", "openid")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge_method", "S256")
        .append_pair("code_challenge", &code_challenge);

    let redirect = approve_local_authorization(http, base, &authorize, None).await?;
    let redirect = redirect.as_str();
    let callback = url::Url::parse(redirect).context("parse OAuth callback URL")?;

    let mut returned_state = None;
    let mut authorization_code = None;
    for (key, value) in callback.query_pairs() {
        match key.as_ref() {
            "state" => returned_state = Some(value.into_owned()),
            "code" => authorization_code = Some(value.into_owned()),
            _ => {}
        }
    }
    // The state check is the whole point of sending one; a callback that comes
    // back with someone else's state is the failure this flow must not accept.
    if returned_state.as_deref() != Some(state.as_str()) {
        bail!("Coauth OAuth callback state did not match the request");
    }

    callback_received(redirect, &state)?;
    Ok(OidcAuthorization {
        issuer,
        client_id: client_id.to_owned(),
        redirect_uri: LOOPBACK_REDIRECT_URI.to_owned(),
        state,
        nonce,
        authorization_code: authorization_code
            .context("OAuth callback omitted the authorization code")?,
        code_verifier,
    })
}

/// Real protocol requests use OS entropy even in an isolated test deployment.
fn random_b64url(label: &str) -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).with_context(|| format!("obtain {label} OS entropy"))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// The founding device's DPoP key, and the seed the wire oracle needs to sign
/// with it.
///
/// Generated from the OS CSPRNG and retained with the original host checkpoint.
#[derive(Clone, Debug)]
pub struct FoundingDeviceKey {
    pub seed_b64url: String,
    signing_key: ed25519_dalek::SigningKey,
}

impl FoundingDeviceKey {
    pub fn generate(label: &str) -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed)
            .with_context(|| format!("obtain {label} device key OS entropy"))?;
        Ok(Self {
            seed_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed),
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }

    /// The canonical JSON of this key's public JWK.
    ///
    /// `{"crv","kty","x"}` in canonical order — the same value the TypeScript
    /// helper passes as `session_public_key`. The initial session grant binds to
    /// this key, so it has to be the one whose proofs the Station will see next.
    pub fn canonical_public_jwk(&self) -> Result<String> {
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.signing_key.verifying_key().to_bytes());
        let jwk = json!({ "crv": "Ed25519", "kty": "OKP", "x": x });
        let canonical = crate::wire::canonical_json(json!({ "value": jwk }))
            .context("canonicalize the founding device public JWK")?;
        canonical
            .get("canonical")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .context("canonical-json returned no canonical form")
    }

    /// The founding device's signing key.
    ///
    /// In-process only, and deliberately not reachable through the bridge: a
    /// caller that holds this key can act as the principal. The Rust harness
    /// needs it to build a client that signs its own DPoP proofs; the
    /// TypeScript suite asks the bridge to act instead.
    /// Restore the exact run-owned key; generating a replacement would break holder binding.
    pub fn restore(seed_b64url: &str) -> Result<Self> {
        let bytes = arkret_canonical::base64url_decode(seed_b64url)?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("stored session key seed has the wrong length"))?;
        Ok(Self {
            seed_b64url: seed_b64url.to_owned(),
            signing_key: ed25519_dalek::SigningKey::from_bytes(&seed),
        })
    }

    pub fn signing_key(&self) -> ed25519_dalek::SigningKey {
        self.signing_key.clone()
    }

    fn handoff_dpop_header(&self, url: &str, body: &Value) -> Result<String> {
        let digest =
            arkret_identifiers::Hash::new(arkret_canonical::canonical::canonical_sha256(body)?)?;
        let request =
            arkret_http_client::DpopProofRequest::new("POST", url).canonical_request_digest(digest);
        garth::session::dpop::build_http_dpop_proof(request, &self.signing_key)
            .map_err(|error| anyhow::anyhow!("build DPoP proof for POST {url}: {error}"))
    }
}

const CREATE_HANDOFF_OPERATION_ID: &str =
    "ak.gate.account.authentication_handoff.exchange.create.v1";

/// An account handoff, accepted by the Account Authority.
#[derive(Clone, Debug)]
pub struct AccountHandoff {
    pub request_id: String,
    pub account_subject: arkret_identifiers::Hash,
    pub account_handoff_grant: String,
    pub expires_at: String,
    /// The identity-creation binding. A fresh account must come back
    /// `identity_creation_active` with a lease; anything else means this
    /// account cannot found a principal and the caller must not proceed.
    pub binding: Value,
    pub device_key: FoundingDeviceKey,
}

/// Exchange an authorization for an account handoff grant.
///
/// Step 3, `ak.gate.account.authentication_handoff.exchange.create.v1`. The request body and
/// the outcome validation both come from [`crate::wire`] — which routes through
/// Garth's `oidc_account_handoff_request` — so this function only carries the
/// HTTP and the checks that depend on what the caller asked for.
pub async fn create_account_handoff(
    http: &reqwest::Client,
    coauth_base: &str,
    audience_id: &str,
    authorization: &OidcAuthorization,
    device_key: FoundingDeviceKey,
) -> Result<AccountHandoff> {
    let handoff =
        exchange_account_handoff(http, coauth_base, audience_id, authorization, device_key).await?;
    let binding: arkret_models_identity::account::AccountHandoffBinding =
        serde_json::from_value(handoff.binding.clone())?;
    ensure!(
        matches!(
            binding,
            arkret_models_identity::account::AccountHandoffBinding::IdentityCreationActive { .. }
        ),
        "a fresh account must receive an active identity-creation lease"
    );
    Ok(handoff)
}

/// Exchange an already-bound account without weakening the fresh-account gate.
pub async fn create_returning_account_handoff(
    http: &reqwest::Client,
    coauth_base: &str,
    audience_id: &str,
    authorization: &OidcAuthorization,
    device_key: FoundingDeviceKey,
    expected_principal: &arkret_identifiers::DidCoreId,
    expected_did: &arkret_identifiers::Did,
) -> Result<AccountHandoff> {
    let handoff =
        exchange_account_handoff(http, coauth_base, audience_id, authorization, device_key).await?;
    let binding: arkret_models_identity::account::AccountHandoffBinding =
        serde_json::from_value(handoff.binding.clone())?;
    ensure!(
        matches!(binding, arkret_models_identity::account::AccountHandoffBinding::Bound { principal_id, did, .. } if &principal_id == expected_principal && &did == expected_did),
        "returning handoff is not bound to the accepted principal"
    );
    Ok(handoff)
}

async fn exchange_account_handoff(
    http: &reqwest::Client,
    coauth_base: &str,
    audience_id: &str,
    authorization: &OidcAuthorization,
    device_key: FoundingDeviceKey,
) -> Result<AccountHandoff> {
    let request_id = arkret_identifiers::new_prefixed_uuid7("ak:request:");
    let body = crate::wire::account_handoff_request(json!({
        "request_id": request_id,
        "audience_id": audience_id,
        "oidc_issuer_uri": authorization.issuer,
        "client_id": authorization.client_id,
        "redirect_uri": authorization.redirect_uri,
        "state": authorization.state,
        "nonce": authorization.nonce,
        "authorization_code": authorization.authorization_code,
        "code_verifier": authorization.code_verifier,
    }))
    .context("build the account handoff request body")?;

    let url = format!(
        "{}/_arkret/gate/account/authentication-handoffs",
        coauth_base.trim_end_matches('/')
    );
    let request = http
        .post(&url)
        .header("DPoP", device_key.handoff_dpop_header(&url, &body)?)
        .json(&body);
    let observed_request = crate::operation_observation::freeze_request(&request)?;
    let response = request
        .send()
        .await
        .with_context(|| format!("POST {url}"))?;
    let status = response.status();
    let text = response.text().await.context("read handoff response")?;
    if !status.is_success() {
        bail!("{url} returned {status}: {text}");
    }
    let outcome: Value = serde_json::from_str(&text)
        .with_context(|| "parse the canonical handoff outcome".to_owned())?;

    // Validated through the same oracle the TypeScript side uses, so a change
    // in what a valid outcome looks like reaches both at once.
    let validated = crate::wire::account_handoff_response_body(outcome)
        .context("validate the account handoff outcome")?;
    let validated = json_object(&validated, "account handoff outcome")?;
    if validated.get("request_id").and_then(Value::as_str) != Some(request_id.as_str()) {
        bail!("account handoff outcome answered a different request");
    }
    let binding = validated
        .get("binding")
        .cloned()
        .context("account handoff outcome carried no binding")?;

    crate::operation_observation::record_json_exchange(
        CREATE_HANDOFF_OPERATION_ID,
        observed_request.as_ref(),
        status.as_u16(),
        &text,
    )?;

    if crate::operation_observation::observes_live_handoff_recovery() {
        let replay = crate::operation_observation::send_json_exchange(
            CREATE_HANDOFF_OPERATION_ID,
            http.post(&url)
                .header("DPoP", device_key.handoff_dpop_header(&url, &body)?)
                .json(&body),
        )
        .await?;
        ensure!(
            replay == serde_json::from_str::<Value>(&text)?,
            "active handoff replay returned a different original"
        );
    }

    Ok(AccountHandoff {
        request_id,
        account_subject: serde_json::from_value(
            validated
                .get("account_subject")
                .cloned()
                .context("handoff outcome omitted account subject")?,
        )?,
        account_handoff_grant: validated
            .get("account_handoff_grant")
            .and_then(Value::as_str)
            .context("handoff outcome omitted the grant")?
            .to_owned(),
        expires_at: validated
            .get("expires_at")
            .and_then(Value::as_str)
            .context("handoff outcome omitted expires_at")?
            .to_owned(),
        binding,
        device_key,
    })
}

/// A principal, founded through the canonical chain.
///
/// The register response is parsed into the SDK's own `AccountRegisterResponseBody`
/// rather than kept as a `Value`. Two reasons. A caller reaching into
/// `issued_session["account_id"]["station_id"]` writes that path again
/// on each side of the bridge, and the copies get to drift. And the SDK type is
/// `deny_unknown_fields`, so a Station answering with a shape the model does
/// not declare fails here, loudly, instead of being read past — which is the
/// difference between a suite that checks conformance and one that checks that
/// two implementations happen to agree.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct FoundedPrincipal {
    /// The exact SDK request whose accepted receipts must survive host recovery.
    pub accepted_request: AccountRegisterRequestBody,
    /// The register outcome, in the model's own type.
    pub outcome: AccountRegisterResponseBody,
    /// The resolvable DID the chain minted, from the registration checkpoint.
    pub did: String,
    /// The founding device, as asked for. The grant is checked to agree.
    pub device_id: String,
    /// `<did>#<device_id>`: the verification method Events signed by this
    /// principal's founding device resolve through. Public by construction —
    /// the seed behind it is not, and stays in [`Self::checkpoint`]'s owner.
    pub event_verification_method: String,
    /// The 24-word recovery mnemonic. Held by the caller, never logged.
    pub recovery_key: String,
    /// The full registration checkpoint.
    ///
    /// **Carries `device_signing_seed_b64url`.** In-process callers may use it;
    /// it must not be handed across the bridge, which is why `cotest-provision`
    /// answers with named fields rather than this value.
    pub checkpoint: Value,
}

impl FoundedPrincipal {
    /// Revalidate disk-restored custody and accepted authority before opening a runtime store.
    pub async fn validate_restored(
        &self,
        coauth: &str,
        station: &str,
        trust_domain: &str,
        session_key: &FoundingDeviceKey,
    ) -> Result<()> {
        garth::validate_identity_creation_outcome(&self.outcome, &self.accepted_request)?;
        let grant = &self.outcome.issued_session;
        ensure!(
            self.did == self.outcome.binding_receipt.did.as_str()
                && grant.account_id.principal_id == self.outcome.binding_receipt.principal_id
                && grant.audience_id == grant.account_id.station_id
                && grant.device_id.as_ref().map(|id| id.as_str()) == Some(self.device_id.as_str())
                && self.event_verification_method == format!("{}#{}", self.did, self.device_id)
                && serde_json::to_value(&grant.session_public_key)?
                    == json!(session_key.canonical_public_jwk()?)
                && grant.expires_at > arkret_canonical::Timestamp::now(),
            "stored Account, Device, signer or session holder binding differs from accepted material"
        );
        let registration = self
            .accepted_request
            .identity_creation
            .as_ref()
            .context("stored registration request absent")?;
        let device: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(
                &registration.pcr_genesis_unit.events[1].payload,
            )?)?;
        let event_key = FoundingDeviceKey::restore(
            self.event_signing_seed_b64url()
                .context("stored Event key absent")?,
        )?;
        self.device_hpke_private_key()
            .context("restore accepted founding Device HPKE custody")?;
        let multikey = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
            &event_key.signing_key().verifying_key().to_bytes(),
        );
        ensure!(
            device.device_id.as_str() == self.device_id
                && device.device_public_key_did.as_str() == format!("did:key:{multikey}")
                && registration
                    .pcr_genesis_unit
                    .create()
                    .actor_id
                    .as_account_id()
                    == Some(&grant.account_id)
                && registration
                    .pcr_genesis_unit
                    .create()
                    .payload
                    .get("object")
                    .and_then(|object| object.get("trust_domain"))
                    .and_then(Value::as_str)
                    == Some(trust_domain),
            "stored Device private key or trust domain differs from the accepted founding PCR"
        );
        verify_accepted_identity_material(coauth, station, &self.accepted_request, &self.outcome)
            .await
    }

    /// The initial DPoP-bound session grant.
    ///
    /// Required by the accepted registration response contract.
    pub fn session_grant(&self) -> &SessionGrantResponseBody {
        &self.outcome.issued_session
    }

    /// The closed `AccountId`: this principal at this Station.
    pub fn account_id(&self) -> &arkret_wire::AccountId {
        &self.session_grant().account_id
    }

    /// The signing seed for the founding device's Event signer.
    ///
    /// Key material. In-process only — see the note on [`Self::checkpoint`].
    pub fn event_signing_seed_b64url(&self) -> Option<&str> {
        self.checkpoint
            .get("device_signing_seed_b64url")
            .and_then(Value::as_str)
    }

    /// Restore only client-held HPKE custody bound to the accepted Device key.
    /// This private material is never included in the provisioning bridge DTO.
    pub fn device_hpke_private_key(&self) -> Result<Vec<u8>> {
        let registration = self
            .accepted_request
            .identity_creation
            .as_ref()
            .context("stored registration request absent")?;
        let device: arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload =
            serde_json::from_value(serde_json::to_value(
                &registration.pcr_genesis_unit.events[1].payload,
            )?)?;
        restore_device_hpke_custody(&self.checkpoint, &device.hpke_key)
    }
}

fn restore_device_hpke_custody(
    checkpoint: &Value,
    accepted_hpke_key: &arkret_wire::NonEmptyString,
) -> Result<Vec<u8>> {
    let encoded = checkpoint
        .get("device_hpke_private_key_b64url")
        .and_then(Value::as_str)
        .context("stored Device HPKE private key absent")?;
    let private_key = arkret_canonical::base64url_decode(encoded)
        .context("invalid stored Device HPKE private key encoding")?;
    let public_key = arkret::crypto::hpke::x25519_public_key(&private_key)
        .context("invalid stored Device HPKE private key")?;
    ensure!(
        crate::wire::device_hpke_multibase(&public_key)? == *accepted_hpke_key,
        "stored Device HPKE custody differs from the accepted founding authorization"
    );
    Ok(private_key)
}

const GATE_REGISTER_OPERATION_ID: &str = "ak.gate.account.command.register.v1";

/// The outcome of a session-grant-authorized read.
///
/// Status and body, not `Result`: a caller checking that the Station refuses a
/// grant it should refuse needs the rejection, and turning it into an error
/// would make the negative case indistinguishable from a broken deployment.
#[derive(Clone, Debug)]
pub struct SessionGrantRead {
    pub status: u16,
    pub body: Value,
}

/// Read the founded principal's own account, as the Station sees it.
///
/// This is the smallest honest proof that a founding actually worked: the
/// grant the register step returned is presented against the Station, bound to
/// the same device key the grant was issued to, and the Station answers with
/// the account it recorded. A chain that produced an unusable grant would pass
/// every assertion about its receipts and fail here.
///
/// `account/viewer` rather than `account/describe`: the latter answers with the
/// *service* description and does not resolve a session at all, so it would
/// have returned 200 for a grant the Station would never honour.
///
/// The endpoint is named here rather than taken as a parameter on purpose. A
/// caller that could pass its own URL and operation id would be carrying
/// protocol knowledge on the other side of the bridge, which is what having
/// one implementation of the chain is meant to prevent.
pub async fn read_self_account_viewer(
    http: &reqwest::Client,
    station_base: &str,
    session_grant: &str,
    device_key: &FoundingDeviceKey,
) -> Result<SessionGrantRead> {
    let url = format!(
        "{}/_arkret/self/account/viewer",
        station_base.trim_end_matches('/')
    );
    // The proof is bound to the grant through `access_token`; the Station
    // checks that binding, so a proof minted without it is refused even though
    // it is validly signed by the right key.
    let request = arkret_http_client::DpopProofRequest::new("GET", &url)
        .access_token(session_grant.to_owned());
    let proof = garth::session::dpop::build_http_dpop_proof(request, &device_key.signing_key)
        .map_err(|error| anyhow::anyhow!("build DPoP proof for GET {url}: {error}"))?;
    let response = http
        .get(&url)
        .header("Authorization", format!("DPoP {session_grant}"))
        .header("DPoP", proof)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    let status = response.status().as_u16();
    let text = response.text().await.context("read response body")?;
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Ok(SessionGrantRead { status, body })
}

/// Found a principal: steps 4 through 7.
///
/// The protocol material — DID operation, PCR genesis unit, recovery key,
/// register body — is built by [`crate::wire`], the same functions the
/// TypeScript suite reaches through `cotest-wire`. What this adds is the two
/// HTTP calls between them and the DPoP the handoff grant requires.
///
/// Returns the recovery key alongside the receipts: a caller that cannot
/// recover the principal it just founded has not really founded one.
///
/// The inputs are packed into [`FoundPrincipalRequest`] rather than passed as
/// six positional strings, where a swapped pair would type-check and fail
/// somewhere deep in the chain.
pub struct FoundPrincipalRequest<'a> {
    pub coauth_base: &'a str,
    pub station_base: &'a str,
    /// From the Station's own description, not from configuration.
    pub trust_domain: &'a str,
    /// The Station service id the initial grant binds to.
    pub audience_id: &'a str,
    pub device_id: &'a str,
    pub display_name: &'a str,
}

/// Private host checkpoint containing the original request and local key custody.
/// Protocol carriers inside this record are the SDK's existing types.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedPrincipalRegistration {
    pub coauth_base: String,
    pub station_base: String,
    pub trust_domain: String,
    pub audience_id: String,
    pub device_id: String,
    pub checkpoint: Value,
    pub recovery_key: String,
    pub register_body: AccountRegisterRequestBody,
}

pub async fn found_principal(
    http: &reqwest::Client,
    request: FoundPrincipalRequest<'_>,
    handoff: &AccountHandoff,
) -> Result<FoundedPrincipal> {
    let prepared = prepare_principal_registration(http, request, handoff).await?;
    submit_prepared_principal_registration(http, &prepared, handoff).await
}

/// Prepare once. The host commits this checkpoint before the first register POST.
pub async fn prepare_principal_registration(
    _http: &reqwest::Client,
    request: FoundPrincipalRequest<'_>,
    handoff: &AccountHandoff,
) -> Result<PreparedPrincipalRegistration> {
    prepare_principal_registration_at(_http, request, handoff, None).await
}

/// Author the signed identity fixture at an explicitly supplied test time;
/// the actual Coauth handoff, Station acceptance and result remain live.
pub async fn prepare_principal_registration_at(
    _http: &reqwest::Client,
    request: FoundPrincipalRequest<'_>,
    handoff: &AccountHandoff,
    historical_created_at: Option<arkret_canonical::Timestamp>,
) -> Result<PreparedPrincipalRegistration> {
    let FoundPrincipalRequest {
        coauth_base,
        station_base,
        trust_domain,
        audience_id,
        device_id,
        display_name,
    } = request;
    let coauth = coauth_base.trim_end_matches('/');
    let lease = handoff
        .binding
        .get("identity_creation_lease")
        .cloned()
        .context("handoff binding carried no identity-creation lease")?;

    // Step 4: every piece of protocol material, in one call, in Rust.
    let fixture = crate::wire::principal_registration_fixture(json!({
        "station_url": station_base.trim_end_matches('/'),
        "gate_account_base_url": format!("{coauth}/_arkret/gate/account"),
        "handoff_request_id": handoff.request_id,
        "identity_creation_lease": lease,
        "device_id": device_id,
        "trust_domain": trust_domain,
        "historical_created_at": historical_created_at.map(arkret_canonical::format_timestamp_canonical),
        "initial_session": {
            "session_public_key": handoff.device_key.canonical_public_jwk()?,
            "audience_id": audience_id,
        },
    }))
    .context("build the principal registration fixture")?;
    let fixture = json_object(&fixture, "principal registration fixture")?;
    let recovery_key = fixture
        .get("recovery_key")
        .and_then(Value::as_str)
        .context("registration fixture omitted the recovery key")?
        .to_owned();
    let checkpoint = fixture
        .get("checkpoint")
        .context("registration fixture omitted the checkpoint")?;

    // Bind the handoff lease directly to the frozen genesis material.
    let register_body = crate::wire::identity_creation_register_request(json!({
        "lease":fixture["lease"],
        "anchor":fixture["principal_registration_anchor"],
        "account_subject": handoff.account_subject,
        "origin": reqwest::Url::parse(coauth)?.origin().ascii_serialization(),
        "trust_domain": trust_domain,
        "pcr_genesis_unit": checkpoint
            .get("pcr_genesis_unit")
            .context("checkpoint omitted the PCR genesis unit")?,
        "initial_session": checkpoint
            .get("initial_session")
            .context("checkpoint omitted the initial session")?,
        "recovery_key": recovery_key,
        "display_name": display_name,
    }))
    .context("build the identity-creation register request")?;

    Ok(PreparedPrincipalRegistration {
        coauth_base: coauth.to_owned(),
        station_base: station_base.to_owned(),
        trust_domain: trust_domain.to_owned(),
        audience_id: audience_id.to_owned(),
        device_id: device_id.to_owned(),
        checkpoint: checkpoint.clone(),
        recovery_key,
        register_body: serde_json::from_value(register_body)?,
    })
}

/// Submit or replay the exact frozen register request; never regenerate proofs.
pub async fn submit_prepared_principal_registration(
    http: &reqwest::Client,
    prepared: &PreparedPrincipalRegistration,
    handoff: &AccountHandoff,
) -> Result<FoundedPrincipal> {
    let coauth = prepared.coauth_base.as_str();
    let station_base = prepared.station_base.as_str();
    let audience_id = prepared.audience_id.as_str();
    let device_id = prepared.device_id.as_str();
    let checkpoint = &prepared.checkpoint;
    let recovery_key = prepared.recovery_key.clone();
    let register_body = serde_json::to_value(&prepared.register_body)?;
    ensure!(
        prepared
            .register_body
            .identity_creation
            .as_ref()
            .context("frozen creation request absent")?
            .initial_session
            .session_public_key
            .as_str()
            == handoff.device_key.canonical_public_jwk()?,
        "frozen registration holder key differs from durable handoff"
    );
    // Step 7.
    let registered = handoff
        .post_authorized(
            http,
            &format!("{coauth}/_arkret/gate/account/register"),
            GATE_REGISTER_OPERATION_ID,
            &register_body,
        )
        .await
        .context("register the principal identity")?;
    // Parsed into the model's type, not read field by field. The Station's
    // answer either is an `AccountRegisterResponseBody` or it is not, and finding
    // out here beats finding out in whichever assertion happens to touch the
    // missing field first.
    let outcome: AccountRegisterResponseBody = serde_json::from_value(registered.clone())
        .context("parse the identity-creation register outcome")?;
    let accepted_request: AccountRegisterRequestBody = serde_json::from_value(register_body)
        .context("parse the canonical frozen identity-creation request")?;
    garth::validate_identity_creation_outcome(&outcome, &accepted_request)
        .context("bind registration outcome to its canonical request")?;
    let grant = &outcome.issued_session;
    ensure!(
        grant.account_id.principal_id == outcome.binding_receipt.principal_id
            && grant.account_id.station_id.as_str() == audience_id
            && grant.audience_id.as_str() == audience_id
            && grant.device_id.as_ref().map(|id| id.as_str()) == Some(device_id)
            && serde_json::to_value(&grant.session_public_key)?
                == json!(handoff.device_key.canonical_public_jwk()?)
            && grant.expires_at > arkret_canonical::Timestamp::now(),
        "initial grant does not match the accepted Account, Station, Device and session key"
    );

    verify_accepted_identity_material(coauth, station_base, &accepted_request, &outcome)
        .await
        .context("verify canonical registration authority receipts before retaining identity")?;

    let did = checkpoint
        .get("did")
        .and_then(Value::as_str)
        .context("checkpoint omitted the DID")?
        .to_owned();
    Ok(FoundedPrincipal {
        accepted_request,
        event_verification_method: format!("{did}#{device_id}"),
        did,
        device_id: device_id.to_owned(),
        recovery_key,
        checkpoint: checkpoint.clone(),
        outcome,
    })
}

/// Founding commit signatures use complete method-native history at their issuance
/// coordinate. No grant or current DID document substitutes for that history.
async fn verify_accepted_identity_material(
    coauth: &str,
    station: &str,
    request: &AccountRegisterRequestBody,
    outcome: &AccountRegisterResponseBody,
) -> Result<()> {
    fn scoped_builder(base: &str, ca_pem: &[u8]) -> Result<arkret_http_client::ClientBuilder> {
        let url = url::Url::parse(base)?;
        let mut builder = arkret_http_client::Client::builder(url.clone())
            .tls_certs_only(reqwest::Certificate::from_pem_bundle(ca_pem)?);
        if let Some(host) = url.host_str() {
            for namespace in ["localhost", "127.0.0.1"] {
                if host == namespace || host.ends_with(&format!(".{namespace}")) {
                    builder = builder.loopback_service_discovery(
                        namespace,
                        url.port_or_known_default()
                            .context("deployment HTTPS port absent")?,
                    )?;
                    break;
                }
            }
        }
        Ok(builder)
    }
    struct CompleteHistory(arkret_models_identity::IdentityLogListResponseBody);
    impl arkret_identity::AuthorityDidHistoryResolver for CompleteHistory {
        fn resolve_complete_history(
            &self,
            did: &arkret_wire::Did,
        ) -> std::result::Result<
            arkret_models_identity::IdentityLogListResponseBody,
            arkret_identity::AuthorityHistoryUnavailable,
        > {
            if did != &self.0.did {
                return Err(arkret_identity::AuthorityHistoryUnavailable {
                    message: "authority DID mismatch".into(),
                });
            }
            Ok(self.0.clone())
        }
    }
    let receipt = &outcome.binding_receipt;
    receipt.validate_shape()?;
    let registration = request
        .identity_creation
        .as_ref()
        .context("identity creation request absent")?;
    let grant = &outcome.issued_session;
    let commits = &outcome.pcr_genesis_commits;
    let founding_station_did = arkret_identity::verification_method_did(
        commits[0].signature.verification_method.as_str(),
    )?;
    let authority_did = founding_station_did.clone();
    let authority_log = arkret_identity::DidWebvhResolver::log_url(&authority_did)?;
    // This canonical deployment's Account Authority is the owning Station;
    // Coauth serves the gate at its own origin while the Station hosts the
    // authority DID and assertionMethod. Bind both to the original frozen
    // holder proof and accepted PCR, never to an arbitrary response DID.
    ensure!(
        receipt.account_authority_id == grant.account_id.station_id
            && receipt.account_authority_id == registration.initial_session.audience_id
            && receipt.account_authority_id == registration.control_proof.audience_id
            && arkret_wire::project_did_to_core_id(&authority_did)? == receipt.account_authority_id
            && registration.control_proof.origin.as_str()
                == url::Url::parse(coauth)?.origin().ascii_serialization()
            && url::Url::parse(&authority_log)?.origin() == url::Url::parse(station)?.origin(),
        "binding receipt authority must match the frozen owning Station and gate source"
    );
    // Account Authority is an authority role, not a service-kind registry entry.
    // Fetch only its method-native files from the original Station HTTPS origin;
    // this transport has no account cookies, bearer grant, or DPoP credentials.
    let ca_path = std::env::var("COTEST_RUN_SCOPED_CA_PEM")
        .context("canonical receipt verification requires the run-scoped CA")?;
    let ca_pem = std::fs::read(ca_path)?;
    let discovery = reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_pem(&ca_pem)?)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        // The run-scoped Station may close the previous discovery connection
        // between the log and witness reads. Never reuse a stale idle socket.
        .pool_max_idle_per_host(0)
        .gzip(false)
        .build()?;
    async fn fetch_native_file(
        http: &reqwest::Client,
        url: &str,
        optional: bool,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>> {
        // Retry only a dropped connection before receiving the GET response.
        // The registration POST, response body and receipt checks are never retried.
        fn disconnected(mut source: &(dyn std::error::Error + 'static)) -> bool {
            loop {
                if let Some(io) = source.downcast_ref::<std::io::Error>() {
                    return matches!(
                        io.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    );
                }
                let Some(inner) = source.source() else {
                    return false;
                };
                source = inner;
            }
        }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let get = || {
            http.get(url)
                .header("Accept-Encoding", "identity")
                .timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .send()
        };
        let mut response = match get().await {
            Err(error) if disconnected(&error) && std::time::Instant::now() < deadline => {
                get().await?
            }
            result => result?,
        };
        if optional && response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            response.url().as_str() == url && response.status().is_success(),
            "native authority history fetch failed or changed its source"
        );
        ensure!(
            response
                .headers()
                .get("Content-Encoding")
                .is_none_or(|value| value.as_bytes() == b"identity"),
            "native authority history must use identity encoding"
        );
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len().saturating_add(chunk.len()) <= max_bytes,
                "native authority history exceeds the SDK byte bound"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(Some(body))
    }
    // The native resolver accepts a complete WebVH log of up to 32 document sizes.
    // The optional witness file retains the single-document budget.
    let document_bytes = arkret_identity::DID_WEB_MAX_DOCUMENT_BYTES;
    let log_bytes = fetch_native_file(&discovery, &authority_log, false, document_bytes * 32)
        .await?
        .context("complete authority native history absent")?;
    let witnesses = if arkret_identity::verify_did_webvh_v1_chain_bytes(&authority_did, &log_bytes)?
        .requires_witnesses()?
    {
        let witness_url = arkret_identity::DidWebvhResolver::witness_url(&authority_did)?;
        fetch_native_file(&discovery, &witness_url, true, document_bytes).await?
    } else {
        None
    };
    let log = arkret_identity::verify_did_webvh_v1_chain_and_witness_bytes(
        &authority_did,
        &log_bytes,
        witnesses.as_deref(),
    )?;
    let log_entries = log.log.raw_entries;
    let history = CompleteHistory(arkret_models_identity::IdentityLogListResponseBody {
        did: authority_did.clone(),
        method: arkret_models_identity::DidMethodUri::Webvh,
        native_history: Some(true),
        entries: log_entries,
        next_cursor: None,
        has_more: false,
    });
    ensure!(
        receipt.account_subject == registration.control_proof.account_subject
            && receipt.principal_id == registration.control_proof.principal_id
            && receipt.registration_anchor_digest
                == registration.control_proof.registration_anchor_digest
            && receipt.control_key_digest == registration.control_proof.control_key_digest
            && receipt.did_version_id == registration.control_proof.did_version_id
            && receipt.did == registration.control_proof.did,
        "registration metadata differs from the signed identity-creation proof"
    );

    for (event, commit) in registration.pcr_genesis_unit.events.iter().zip(commits) {
        ensure!(
            commit.event_ref == event.event_id && commit.stream_ref == event.stream_ref()?,
            "PCR receipt must bind the exact frozen founding Event and Realm"
        );
    }
    ensure!(
        grant.device_id.as_ref() == Some(&registration.initial_session.device_id)
            && grant.audience_id == registration.initial_session.audience_id
            && grant.session_public_key == registration.initial_session.session_public_key,
        "initial grant must bind the frozen SDK initial-session intent"
    );
    // A disk-restored locator cannot authorize sending the retained grant.
    // Resolve the original Commit signer's native route without credentials first.
    let station_did = arkret_identity::verification_method_did(
        commits[0].signature.verification_method.as_str(),
    )?;
    let station_resolution = scoped_builder(station, &ca_pem)?
        .build()?
        .resolve_service_from_did(&station_did, arkret_wire::ServiceKind::Station)
        .await?;
    let route = station_resolution.projection()?;
    ensure!(
        route.service_id == grant.account_id.station_id
            && url::Url::parse(&route.base_url)?
                == url::Url::parse(&format!("{}/", station.trim_end_matches('/')))?,
        "retained Station locator differs from its authenticated native route"
    );
    // Immutable Human acceptance is verified from the frozen ordered unit and
    // the owning Station's original native history. It never needs a public
    // PCR bundle or a portable current-governor assertion. Current-device
    // authorization remains a separate native check at each later effect.
    let unit = &registration.pcr_genesis_unit;
    arkret_identity::verify_pcr_genesis_events(
        unit,
        &registration.principal_registration_anchor,
        &arkret_wire::ActorId::account(grant.account_id.clone()),
    )?;
    ensure!(
        commits[0].stream_position == 0 && commits[0].previous_commit_ref.is_none(),
        "Human acceptance does not start at the original stream zero"
    );
    commits[1].validate_successor_of(&commits[0])?;
    for commit in commits {
        commit.validate_content_address()?;
        ensure!(
            commit.governance_generation == 0
                && commit.stream_ref
                    == (arkret_wire::StreamRef::Realm {
                        realm_id: unit.create().require_realm_id()?
                    })
                && commit.authority_ref
                    == arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                        unit.create().event_id.clone()
                    )
                && commit.producer_signer_fact_digest.is_none()
                && arkret_identity::verification_method_did(
                    commit.signature.verification_method.as_str()
                )? == station_did,
            "Human founding acceptance is not bound to its original Station and tenure"
        );
        let point = arkret_signatures::webvh::validate_webvh_history_at(
            &station_did,
            &history.0.entries,
            commit.signature.created_at,
        )?;
        let document: arkret_identity::W3cDidDocument = serde_json::from_value(point.document)?;
        arkret_identity::validate_verification_method_relationship(
            &document,
            &commit.signature.verification_method,
            &station_did,
            arkret_identity::DidVerificationRelationship::AssertionMethod,
        )?;
        let key = arkret_identity::public_key_material_from_document(
            &document,
            &commit.signature.verification_method,
        )?;
        arkret_signatures::detached_object::verify_detached_object_signature(
            &commit.signature,
            &arkret_canonical::canonical::unsigned_value(commit, &["signature"])?,
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &key,
        )?;
    }
    crate::operation_observation::record_verified_identity_material(|| {
        json!({
            "register_request":request,
            "register_response":outcome,
            "account_authority_history":history.0,
            "station_resolution":station_resolution,
            "native_history_base64url":arkret_canonical::base64url_encode(&log_bytes),
            "native_witness_base64url":witnesses.as_deref().map(arkret_canonical::base64url_encode),
        })
    });
    Ok(())
}

impl AccountHandoff {
    /// POST a gate operation authorized by this handoff grant.
    ///
    /// `Authorization: DPoP <grant>` plus a proof over this exact method and
    /// URL, bound to the grant. Both halves are required; a proof without the
    /// token, or a token without a matching proof, is refused.
    async fn post_authorized(
        &self,
        http: &reqwest::Client,
        url: &str,
        operation_id: &str,
        body: &Value,
    ) -> Result<Value> {
        let request = arkret_http_client::DpopProofRequest::new("POST", url)
            .access_token(self.account_handoff_grant.clone());
        let proof =
            garth::session::dpop::build_http_dpop_proof(request, &self.device_key.signing_key)
                .map_err(|error| anyhow::anyhow!("build DPoP proof for POST {url}: {error}"))?;
        let request = http
            .post(url)
            .header(
                "Authorization",
                format!("DPoP {}", self.account_handoff_grant),
            )
            .header("DPoP", proof)
            .json(body);
        let observed_request = crate::operation_observation::freeze_request(&request)?;
        let response = request
            .send()
            .await
            .with_context(|| format!("POST {url}"))?;
        let status = response.status();
        let text = response.text().await.context("read response body")?;
        if !status.is_success() {
            bail!("{url} returned {status}: {text}");
        }
        crate::operation_observation::record_json_exchange(
            operation_id,
            observed_request.as_ref(),
            status.as_u16(),
            &text,
        )?;
        serde_json::from_str(&text).with_context(|| format!("parse response of {url}: {text}"))
    }
}

#[cfg(test)]
mod hpke_custody_tests {
    use arkret::crypto::hpke;
    use ed25519_dalek::Signer as _;

    use super::*;

    #[test]
    fn generated_holder_custody_reopens_the_exact_key_and_rejects_another_holder() {
        let holder = FoundingDeviceKey::generate("durable holder").unwrap();
        let restored = FoundingDeviceKey::restore(&holder.seed_b64url).unwrap();
        assert_eq!(
            holder.canonical_public_jwk().unwrap(),
            restored.canonical_public_jwk().unwrap()
        );
        let proof = holder.signing_key().sign(b"same exact restored holder");
        restored
            .signing_key()
            .verifying_key()
            .verify_strict(b"same exact restored holder", &proof)
            .unwrap();
        let other = FoundingDeviceKey::generate("another holder").unwrap();
        assert!(
            other
                .signing_key()
                .verifying_key()
                .verify_strict(b"same exact restored holder", &proof)
                .is_err()
        );
        assert!(FoundingDeviceKey::restore("not a stored seed=").is_err());
    }

    fn checkpoint(key: &hpke::X25519HpkeKeyPair) -> Value {
        json!({
            "device_hpke_private_key_b64url": arkret_canonical::base64url_encode(key.private_key())
        })
    }

    #[test]
    fn accepted_device_hpke_custody_reopens_a_real_ciphertext() {
        let key = hpke::generate_x25519_keypair().unwrap();
        let accepted = crate::wire::device_hpke_multibase(key.public_key()).unwrap();
        let sealed = hpke::seal_x25519_chacha20poly1305(
            key.public_key(),
            b"private candidate",
            b"custody probe",
            b"device",
        )
        .unwrap();
        let restored = restore_device_hpke_custody(&checkpoint(&key), &accepted).unwrap();
        assert_eq!(
            hpke::open_x25519_chacha20poly1305(&restored, &sealed, b"custody probe", b"device",)
                .unwrap(),
            b"private candidate"
        );
    }

    #[test]
    fn another_devices_private_key_cannot_restore_accepted_custody() {
        let accepted = hpke::generate_x25519_keypair().unwrap();
        let other = hpke::generate_x25519_keypair().unwrap();
        let public_key = crate::wire::device_hpke_multibase(accepted.public_key()).unwrap();
        assert!(restore_device_hpke_custody(&checkpoint(&other), &public_key).is_err());
    }

    #[test]
    fn missing_or_malformed_private_custody_has_no_placeholder_fallback() {
        let key = hpke::generate_x25519_keypair().unwrap();
        let public_key = crate::wire::device_hpke_multibase(key.public_key()).unwrap();
        for value in [
            json!({}),
            json!({"device_hpke_private_key_b64url":"invalid="}),
        ] {
            assert!(restore_device_hpke_custody(&value, &public_key).is_err());
        }
    }
}

/// Submit the local test account's decision on an authorization request
/// generated by the desktop client. Never exchange the code in this helper.
pub async fn approve_local_authorization(
    http: &reqwest::Client,
    base: &str,
    authorize: &url::Url,
    login: Option<(&str, &str)>,
) -> Result<String> {
    let base = base.trim_end_matches('/');
    let origin = url::Url::parse(base)?;
    anyhow::ensure!(
        authorize.origin() == origin.origin()
            && (authorize.scheme() == "https"
                || (authorize.scheme() == "http"
                    && matches!(
                        authorize.host_str(),
                        Some("127.0.0.1" | "localhost" | "[::1]")
                    ))),
        "authorize must use the configured local issuer origin"
    );
    let response = http
        .get(authorize.as_str())
        .send()
        .await
        .context("GET Coauth authorize")?;
    let status = response.status();
    if !status.is_redirection() {
        let body = response.text().await.unwrap_or_default();
        bail!(
            "Coauth authorize did not enter approval ({status}): {body}. \
             A 200 here usually means the HTTP client is following redirects."
        );
    }
    let location = response
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .context("Coauth authorize redirect carried no Location")?
        .to_owned();
    let approval = url::Url::parse(&location)
        .or_else(|_| url::Url::parse(base).and_then(|b| b.join(&location)))
        .context("parse approval location")?;
    anyhow::ensure!(approval.origin() == origin.origin());
    let grant_id = if let Some((handle, password)) = login {
        anyhow::ensure!(approval.path() == "/login");
        let fields: Vec<_> = approval
            .query_pairs()
            .filter(|(k, _)| k != "ui_locales")
            .collect();
        anyhow::ensure!(
            fields.len() == 2
                && fields
                    .iter()
                    .any(|(k, v)| k == "kind" && v == "continue_authorization_grant")
        );
        let id = fields
            .iter()
            .find(|(k, _)| k == "id")
            .context("missing grant id")?
            .1
            .to_string();
        super::coauth_account::login(http, base, handle, password)
            .await
            .map_err(|_| anyhow::anyhow!("local account login"))?;
        id
    } else {
        approval
            .path()
            .strip_prefix("/oauth/approval/")
            .context("expected approval")?
            .to_owned()
    };
    anyhow::ensure!(grant_id.len() == 26 && grant_id.bytes().all(|b| b.is_ascii_alphanumeric()));

    let consent_url = format!("{base}/_coauth/self/oauth/authorization-grants/{grant_id}/decision");
    let consent: Value = http
        .get(&consent_url)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let csrf = consent
        .get("csrf_token")
        .and_then(Value::as_str)
        .context("OAuth consent omitted its CSRF binding")?;
    let approved: Value = http
        .post(&consent_url)
        .header(
            reqwest::header::ORIGIN,
            url::Url::parse(base)?.origin().ascii_serialization(),
        )
        .json(&json!({ "action": "approve", "csrf_token": csrf }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .context("approve the OAuth authorization grant")?;
    let approved = json_object(&approved, "OAuth approval")?;
    if approved.get("status").and_then(Value::as_str) != Some("success") {
        bail!("Coauth OAuth approval did not succeed: {approved:?}");
    }
    let redirect = approved
        .get("redirect_url")
        .and_then(Value::as_str)
        .context("OAuth approval returned no callback URL")?;
    let callback = url::Url::parse(redirect)?;
    anyhow::ensure!(
        callback
            .as_str()
            .starts_with("http://127.0.0.1/auth/callback?")
    );
    Ok(redirect.to_owned())
}
