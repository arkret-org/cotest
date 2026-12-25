use anyhow::{Context, Result, anyhow};
use arkret::ContactIntroductionEvidence;
use arkret::contact_operations::{
    ContactAcceptRequestBody, ContactOperationRequestBody, ContactPeer, ContactPrestateRequestBody,
    ContactPrestateResponseBody, ContactRequestResponseBody, ContactRespondResponseBody,
    ContactRound, ContactScope, ContactView,
};
use arkret_http_client::Client as SdkClient;
use arkret_identifiers::{Did, DidCoreId, EventId, Hash, RealmId, project_did_to_core_id};
use arkret_models_collaboration::events_payloads::StrandCreatePayload;
use arkret_models_collaboration::events_payloads::agent::AgentParticipationSetPayload;
use arkret_models_collaboration::objects::profiles::StrandTrack;
use arkret_models_collaboration::objects::strand::Strand;
use arkret_models_kernel::events_payloads::capability::CapabilityRevokePayload;
use arkret_models_kernel::governance::agent_participation::AgentParticipationResponseBody;
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_wire::{AccountId, ActorId, AuthorizationRef, Event, SemanticRef};
use reqwest::StatusCode;
use serde_json::{Value, json};
use url::Url;

use super::assertions::{account_subscribe_delta_from_text, expect_json, expect_response};
use super::event_builder::{
    event_envelope_for_device, event_signing_identity_for_device,
    realm_bootstrap_event_batch_for_device,
};
use super::{
    member_transition_payload, message_create_text_payload, next_typed_id,
    realm_create_payload_for_station, refresh_typed_event_proof_with_signing_seed,
};

mod event_submit_retry;

#[derive(Clone)]
pub struct TestActorClient {
    pub(super) http: reqwest::Client,
    pub(super) sdk: SdkClient,
    pub(super) base_url: Url,
    pub(super) service_id: String,
    pub actor: String,
    pub device_id: String,
    /// How this client authenticates.
    ///
    /// Private on purpose. It used to be a `pub token: String`, and scenarios
    /// that needed a request shape the builders below do not produce reached
    /// for `bearer_auth(&client.token)`. That is correct for a development
    /// session and silently wrong for a canonical one, whose grant is only
    /// valid with a per-request proof. Go through [`Self::authorize`].
    pub(super) session: super::ClientSession,
    pub(super) native_session_invalidator: Option<super::native_session::LocalSessionInvalidator>,
    /// Realms this actor created, i.e. the ones whose authority-root cell it
    /// controls. `capabilities.md` section 3.2: v1 genesis issues no self-grant,
    /// so the controller authorizes its own Events by naming that cell in
    /// `authorization_ref` instead of a grant id. Clones share the set because
    /// scenarios clone the client freely and the controller does not change.
    pub(super) controlled_realms:
        std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<String>>>,
    /// The typed §5.1 provisioning behind this session when the client came
    /// from the canonical actor bootstrap (`demo_client` / `register_client`).
    /// `None` only for explicitly opted-out negative fixtures and raw
    /// token-carrier clients.
    pub principal: Option<super::ProvisionedTestPrincipal>,
    /// Public authority material captured from the harness-owned Station
    /// configuration, never from a Consent read response.
    pub(super) consent_current_authority: Option<(arkret_wire::DidUrl, [u8; 32])>,
    /// Exact accepted default-Strand coordinates for Realms created by this
    /// harness actor. Realm and Strand ids are independent Event-derived
    /// identities, so callers must consume this carrier rather than retype.
    pub(super) default_strands:
        std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
    /// Grants issued to this actor, keyed by Realm. Membership derives read
    /// access only (`capabilities.md` line 700); every write action still needs
    /// a covering grant, which an ordinary Event names in
    /// `semantic_refs[role=authorized_by]`.
    pub(super) held_grants: HeldGrants,
    pub(super) endpoint_pins: std::sync::Arc<garth::MemorySecureKeyStore>,
}

/// Grants held per Realm: Realm id -> [(grant id, covered actions)].
type HeldGrants = std::sync::Arc<
    std::sync::Mutex<std::collections::BTreeMap<String, Vec<(String, Vec<String>)>>>,
>;

impl TestActorClient {
    pub async fn verified_mls_device(
        &self,
        account: &arkret_wire::AccountId,
        device: &arkret_wire::DeviceId,
        authorization: &arkret_wire::EventId,
    ) -> anyhow::Result<arkret_wire::EndpointAuthBundleEntry> {
        use arkret_models_crypto::{KeysQueryRequestBody, QueryAccountDeviceSelector};
        let directory = self
            .sdk
            .keys_query(&KeysQueryRequestBody {
                device_key_selectors: vec![QueryAccountDeviceSelector {
                    account_id: account.clone(),
                    device_ids: vec![device.clone()],
                }],
                timeout_ms: None,
            })
            .await?;
        let row = directory
            .device_keys
            .iter()
            .find(|g| &g.account_id == account)
            .and_then(|g| g.device_keys.get(device))
            .ok_or_else(|| anyhow::anyhow!("MLS device missing from directory"))?;
        let projection = &row.device_projection;
        anyhow::ensure!(
            &projection.device_authorize_event_id == authorization,
            "MLS device directory changed the expected authorization"
        );
        Ok(garth::endpoint_auth::verified_directory_device(
            self.endpoint_pins.as_ref(),
            account,
            device,
            &directory,
            arkret_canonical::Timestamp::now(),
        )
        .await?)
    }

    pub fn sdk(&self) -> SdkClient {
        self.sdk.clone()
    }

    /// End only this captured fixture host source, never its issuer record.
    /// Publish the replacement actor first; already captured SDK results must
    /// fail their original session fence rather than follow the new client.
    pub fn invalidate_local_native_session(&self) -> Result<()> {
        self.native_session_invalidator
            .as_ref()
            .context("fixture client has no local native session source")?
            .invalidate();
        Ok(())
    }

    /// Read only the remaining lifetime of the exact live fixture issuer
    /// record. A changed, revoked or replaced source is never a fresh lease.
    pub fn checked_native_session_remaining(&self) -> Result<std::time::Duration> {
        let source = self
            .sdk
            .own_station_result_client()?
            .context("fixture client has no bound native session")?;
        source.check_session()?;
        let remaining = self
            .native_session_invalidator
            .as_ref()
            .context("fixture client has no local native session source")?
            .remaining_for(&source)?;
        source.check_session()?;
        Ok(remaining)
    }

    pub fn verify_publication<T: arkret::PublicationRequest>(
        &self,
        request: T,
    ) -> Result<arkret::VerifiedSubmission<T>> {
        let (seed, verification_method) =
            event_signing_identity_for_device(&self.actor, &self.device_id);
        let producer = arkret::ProducerVerificationContext {
            actor: ActorId::account(AccountId::new(
                project_did_to_core_id(&Did::new(self.actor.clone())?)?,
                DidCoreId::new(self.service_id.clone())?,
            )),
            verification_method,
            public_key: arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
            digest_suite: arkret_canonical::DigestSuite::Sha256,
        };
        Ok(arkret::VerifiedSubmission::verify(request, |_| {
            Ok(producer.clone())
        })?)
    }

    fn contact_account(&self) -> Result<AccountId> {
        Ok(AccountId::new(
            project_did_to_core_id(&Did::new(self.actor.clone())?)?,
            DidCoreId::new(self.service_id.clone())?,
        ))
    }

    pub async fn contact_prestate(&self, peer: ContactPeer) -> Result<ContactPrestateResponseBody> {
        let query = ContactPrestateRequestBody {
            trust_domain: self
                .sdk
                .describe_for_role(arkret_wire::ServiceKind::Station)
                .await?
                .trust_domain,
            peer,
        };
        let state = self.sdk.contact_prestate(&query).await?;
        state.validate_for_request(&query)?;
        if let Some(head) = &state.own_direction_head {
            if let Some(active) = &state.active_relationship {
                anyhow::ensure!(
                    head.first_contact_round_digest.as_ref()
                        == Some(&active.first_contact_round_digest)
                        && head.current_contact_round_digest.as_ref()
                            == Some(&active.current_contact_round_digest),
                    "Contact active direction changed"
                );
            }
            if let Some(closed) = &state.closed_fact {
                anyhow::ensure!(
                    closed.first_contact_round_digest == head.first_contact_round_digest,
                    "Contact terminal direction changed"
                );
            }
        }
        Ok(state)
    }

    fn sign_contact(&self, kind: &str, payload: impl serde::Serialize) -> Result<Event> {
        let pcr = &self
            .principal
            .as_ref()
            .ok_or_else(|| anyhow!("Contact requires a provisioned principal"))?
            .pcr_realm_id;
        Ok(event_envelope_for_device(
            &self.actor,
            &self.device_id,
            &DidCoreId::new(self.service_id.clone())?,
            pcr.as_str(),
            kind,
            serde_json::to_value(payload)?,
        ))
    }

    pub fn signed_contact_request(
        &self,
        state: ContactPrestateResponseBody,
        introduction: ContactIntroductionEvidence,
    ) -> Result<ContactOperationRequestBody> {
        anyhow::ensure!(
            state.active_relationship.is_none() && state.inbound_pending_request.is_none(),
            "request conflicts with an active relationship or incoming Contact"
        );
        let head = state.own_direction_head;
        let payload = arkret::ContactRequestedPayload {
            trust_domain_id: state.trust_domain,
            peer: state.peer,
            initial_contact_round_digest: head
                .as_ref()
                .and_then(|h| h.first_contact_round_digest.clone()),
            revision: head.as_ref().map_or(1, |h| h.revision + 1),
            predecessor_event_ref: head.map(|h| h.head_event_id),
            granted_to_peer_scopes: vec![ContactScope::DirectMessage],
            message: None,
            introduction_evidence_digest: Hash::new(
                arkret_canonical::domain_prefixed_canonical_sha256(
                    "ak.contact.introduction_evidence.v1",
                    &introduction,
                )?,
            )?,
        };
        Ok(ContactOperationRequestBody {
            signed_event: self
                .sign_contact(arkret_wire::event_kind_str::CONTACT_REQUESTED, payload)?,
            introduction_evidence: Some(introduction),
        })
    }

    pub async fn request_contact(&self, target: &str) -> Result<(Event, Hash)> {
        self.request_contact_with_peer(
            ContactPeer::Human {
                account_id: AccountId::new(
                    project_did_to_core_id(&Did::new(target.to_owned())?)?,
                    DidCoreId::new(self.service_id.clone())?,
                ),
            },
            ContactIntroductionEvidence::ExplicitAddress,
        )
        .await
    }

    pub async fn request_contact_with_peer(
        &self,
        peer: ContactPeer,
        introduction: ContactIntroductionEvidence,
    ) -> Result<(Event, Hash)> {
        let state = self.contact_prestate(peer).await?;
        let request = self.signed_contact_request(state, introduction)?;
        let signed_event = request.signed_event.clone();
        let frozen = self.verify_publication(request)?;
        let accepted = self.sdk.contacts_request(&frozen).await?;
        let replay = self.sdk.contacts_request(&frozen).await?;
        anyhow::ensure!(
            serde_json::to_value(&accepted)? == serde_json::to_value(&replay)?,
            "frozen Contact retry returned another outcome"
        );
        match accepted {
            ContactRequestResponseBody::Accepted {
                acceptance_receipt_digest,
            } => Ok((signed_event, acceptance_receipt_digest)),
            other => Err(anyhow!("Contact request was not accepted: {other:?}")),
        }
    }

    pub(crate) async fn contact_accept_payload(
        &self,
        holder: AccountId,
        row: ContactView,
    ) -> Result<arkret::ContactAcceptedPayload> {
        let state = self.contact_prestate(row.peer).await?;
        let incoming = state
            .inbound_pending_request
            .ok_or_else(|| anyhow!("missing incoming request"))?;
        anyhow::ensure!(
            Some(&incoming.request_event_id) == row.request_event_ref.as_ref()
                && state.active_relationship.is_none(),
            "incoming Contact changed"
        );
        let mut pair = [ActorId::account(holder), state.peer.contact_actor_id()];
        if arkret_canonical::canonical_json_bytes(&pair[0])?
            > arkret_canonical::canonical_json_bytes(&pair[1])?
        {
            pair.swap(0, 1);
        }
        let round = ContactRound::Normal {
            sorted_pair_member_ids: pair,
            request_event_ref: incoming.request_event_id.clone(),
            request_acceptance_receipt_digest: incoming.acceptance_receipt_digest.clone(),
        };
        round.validate_canonical_order()?;
        let head = state.own_direction_head;
        Ok(arkret::ContactAcceptedPayload {
            trust_domain_id: state.trust_domain,
            peer: state.peer,
            initial_contact_round_digest: head
                .as_ref()
                .and_then(|h| h.first_contact_round_digest.clone()),
            revision: head.as_ref().map_or(1, |h| h.revision + 1),
            predecessor_event_ref: head.map(|h| h.head_event_id),
            contact_round_digest: round.compute_id()?,
            request_event_ref: incoming.request_event_id,
            request_acceptance_receipt_digest: incoming.acceptance_receipt_digest,
            granted_to_peer_scopes: vec![ContactScope::DirectMessage],
        })
    }

    pub async fn accept_contact(&self, requester: &TestActorClient) -> Result<()> {
        let requester = ActorId::account(requester.contact_account()?);
        let row = self
            .sdk
            .contacts_list()
            .await?
            .contacts
            .into_iter()
            .find(|r| {
                r.state == arkret::ContactState::PendingIncoming
                    && r.peer.contact_actor_id() == requester
            })
            .ok_or_else(|| anyhow!("no pending incoming Contact"))?;
        let payload = self
            .contact_accept_payload(self.contact_account()?, row)
            .await?;
        let signed_event =
            self.sign_contact(arkret_wire::event_kind_str::CONTACT_ACCEPTED, &payload)?;
        let event_id = signed_event.event_id.clone();
        let response = self
            .sdk
            .contacts_respond(&self.verify_publication(ContactAcceptRequestBody { signed_event })?)
            .await?;
        anyhow::ensure!(
            matches!(&response,ContactRespondResponseBody::Accepted {acceptance_receipt_digest,head_event_id,revision} if head_event_id==&event_id && *revision==payload.revision && acceptance_receipt_digest!=&payload.request_acceptance_receipt_digest),
            "Contact response changed its signed direction: {response:?}"
        );
        Ok(())
    }

    pub(crate) async fn contact_mutation(&self, intent: Value, kind: &str) -> Result<Event> {
        use arkret::contact_operations::{ContactScopeUpdatePayload, ContactScopeUpdateSchema};
        use arkret_wire::event_kind_str::*;
        let peer = serde_json::from_value(intent["peer"].clone())?;
        let state = self.contact_prestate(peer).await?;
        let trust_domain_id = state.trust_domain;
        let peer = state.peer;
        let head = state.own_direction_head;
        let revision = head.as_ref().map_or(1, |h| h.revision + 1);
        if kind == CONTACT_REJECTED {
            let incoming = state
                .inbound_pending_request
                .ok_or_else(|| anyhow!("missing incoming Contact"))?;
            anyhow::ensure!(
                intent["request_event_id"] == serde_json::to_value(&incoming.request_event_id)?
                    && state.active_relationship.is_none(),
                "Contact request changed"
            );
            return self.sign_contact(
                kind,
                arkret::ContactRejectedPayload {
                    trust_domain_id,
                    peer,
                    revision,
                    initial_contact_round_digest: head
                        .as_ref()
                        .and_then(|h| h.first_contact_round_digest.clone()),
                    predecessor_event_ref: head.map(|h| h.head_event_id),
                    request_event_ref: incoming.request_event_id,
                    request_acceptance_receipt_digest: incoming.acceptance_receipt_digest,
                    reason: None,
                },
            );
        }
        let predecessor_event_ref = head
            .ok_or_else(|| anyhow!("missing Contact predecessor"))?
            .head_event_id;
        let active = state
            .active_relationship
            .ok_or_else(|| anyhow!("inactive Contact"))?;
        let initial_contact_round_digest = active.first_contact_round_digest;
        let contact_round_digest = active.current_contact_round_digest;
        anyhow::ensure!(
            intent["contact_round_digest"] == serde_json::to_value(&contact_round_digest)?
                && intent["revision"] == revision
                && intent["predecessor_event_id"] == serde_json::to_value(&predecessor_event_ref)?,
            "Contact cursor changed"
        );
        match kind {
            CONTACT_SCOPE_UPDATE => self.sign_contact(
                kind,
                ContactScopeUpdatePayload {
                    schema: ContactScopeUpdateSchema::V1,
                    trust_domain_id,
                    peer,
                    revision,
                    initial_contact_round_digest,
                    contact_round_digest,
                    predecessor_event_ref,
                    granted_to_peer_scopes: serde_json::from_value(
                        intent["granted_to_peer_scopes"].clone(),
                    )?,
                },
            ),
            CONTACT_TOMBSTONE => self.sign_contact(
                kind,
                arkret::ContactTombstonedPayload {
                    trust_domain_id,
                    peer,
                    revision,
                    initial_contact_round_digest,
                    contact_round_digest,
                    predecessor_event_ref,
                    reason: None,
                },
            ),
            _ => Err(anyhow!("unsupported Contact command {kind}")),
        }
    }

    /// Read the committed Realm stream from its retained floor to its head.
    /// Callers that still inspect the retired Seal JSON shape must migrate to
    /// the `committed_events[]` and `StreamCommit` fields returned here.
    pub async fn stream_committed_tail(&self, realm_id: &str) -> Result<Value> {
        let realm_id = RealmId::new(realm_id.to_owned())?;
        let outcome = self
            .sdk
            .scan_commit_stream_to_head(arkret_wire::StreamRef::Realm { realm_id }, None, 1000)
            .await?;
        Ok(serde_json::to_value(outcome)?)
    }
    /// Record a grant this actor now holds in `realm_id`, so its later Events
    /// name it as their covering authority.
    pub fn remember_grant(&self, realm_id: &str, grant_id: &str, actions: &[&str]) {
        self.held_grants
            .lock()
            .expect("cotest held-grant map is not poisoned")
            .entry(realm_id.to_owned())
            .or_default()
            .push((
                grant_id.to_owned(),
                actions.iter().map(|action| (*action).to_owned()).collect(),
            ));
    }

    /// The grant ids this actor holds in `realm_id` whose actions cover `kind`.
    ///
    /// Coverage is the registry's own `target_event_kinds`, so the harness
    /// never has to spell an action-to-kind table of its own.
    pub fn covering_grants_for(&self, realm_id: &str, kind: &str) -> Vec<String> {
        self.held_grants
            .lock()
            .expect("cotest held-grant map is not poisoned")
            .get(realm_id)
            .map(|grants| {
                grants
                    .iter()
                    .filter(|(_, actions)| {
                        actions
                            .iter()
                            .any(|action| action_covers_kind(action, kind))
                    })
                    .map(|(grant_id, _)| grant_id.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Issue a Realm grant and record it on the subject's own client.
    pub async fn grant_realm_actions_to_client(
        &self,
        realm_id: &str,
        subject: &TestActorClient,
        actions: &[&str],
    ) -> Result<String> {
        let subject_account = AccountId::new(
            project_did_to_core_id(&Did::new(subject.actor.clone())?)?,
            DidCoreId::new(subject.service_id().to_owned())?,
        );
        let (grant_id, _response) = self
            .grant_realm_actions_with_constraints_to_account(
                realm_id,
                &subject_account,
                actions,
                Vec::new(),
            )
            .await?;
        let grant_id_typed = arkret_identifiers::GrantId::new(grant_id.clone())?;
        let grant_event_id = EventId::from_token_bytes(grant_id_typed.token_bytes())?;
        self.await_event_commit(realm_id, &grant_event_id).await?;
        subject.remember_grant(realm_id, &grant_id, actions);
        Ok(grant_id)
    }

    /// Wait for exact signed commit inclusion of one Event in this Realm.
    pub async fn await_event_commit(&self, realm_id: &str, event_id: &EventId) -> Result<String> {
        let expected_realm = RealmId::new(realm_id.to_owned())?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        loop {
            if let Ok(item) = self.sdk.committed_event_get(event_id).await {
                item.validate_shape()?;
                if item
                    .commit()
                    .require_realm_id()
                    .expect("Realm commit")
                    .clone()
                    == expected_realm
                {
                    return Ok(item.commit().commit_id.to_string());
                }
                return Err(anyhow!("Event {event_id} committed in another Realm"));
            }
            if std::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "Event {event_id} has no accepted StreamCommit in {realm_id}"
                ));
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    /// `ak.self.committed_event.read.get.v1`: the exact committed Event and
    /// its StreamCommit as this caller may read them.
    pub async fn get_committed_event(&self, event_id: &EventId) -> Result<Value> {
        let item = self.sdk.committed_event_get(event_id).await?;
        item.validate_shape()?;
        Ok(serde_json::to_value(item)?)
    }

    pub fn controls_realm_authority_root(&self, realm_id: &str) -> bool {
        self.controlled_realms
            .lock()
            .expect("cotest controlled-Realm set is not poisoned")
            .contains(realm_id)
    }

    pub(crate) fn track_controlled_realm(&self, realm_id: &RealmId) {
        self.controlled_realms
            .lock()
            .expect("cotest controlled-Realm set is not poisoned")
            .insert(realm_id.to_string());
    }

    pub fn default_strand_id(&self, realm_id: &str) -> Result<String> {
        self.default_strands
            .lock()
            .expect("cotest default-Strand map is not poisoned")
            .get(realm_id)
            .cloned()
            .ok_or_else(|| anyhow!("accepted default Strand is unavailable for Realm {realm_id}"))
    }

    pub fn service_id(&self) -> &str {
        &self.service_id
    }

    pub fn url(&self, path: &str) -> String {
        self.base_url
            .join(path.trim_start_matches('/'))
            .expect("valid test path")
            .to_string()
    }

    /// This client's session.
    ///
    /// Read it to assert on the credential or to branch on the kind. To send a
    /// request, use [`Self::authorize`] or the builders below.
    pub fn session(&self) -> &super::ClientSession {
        &self.session
    }

    /// The development bearer, when this client has one.
    ///
    /// `None` for a canonical session. A caller that needs a bearer and finds
    /// `None` is not missing a field — it is holding a principal whose
    /// credential cannot be presented that way.
    pub fn dev_bearer(&self) -> Option<&str> {
        self.session.dev_bearer()
    }

    /// The development bearer, or a panic naming why there is not one.
    ///
    /// For scenarios that hand a bearer to a helper or smuggle one into a query
    /// string — shapes [] cannot serve because they are not a
    /// request yet. A canonical session reaching here is a scenario asking for
    /// a credential its principal does not have, and failing loudly beats
    /// sending a grant as a bearer and reading the 401 as a protocol result.
    /// The development bearer, or a panic naming why there is not one.
    ///
    /// For scenarios that hand a bearer to a helper or smuggle one into a query
    /// string — shapes [`Self::authorize`] cannot serve, because those are not
    /// a request yet. A canonical session reaching here is a scenario asking
    /// for a credential its principal does not have; failing loudly beats
    /// sending a grant as a bearer and reading the 401 back as a protocol
    /// result.
    pub fn expect_dev_bearer(&self) -> &str {
        self.dev_bearer().unwrap_or_else(|| {
            panic!(
                "actor {} holds a canonical session, which has no bearer; build the request and \
                 pass it to `authorize` instead",
                self.actor
            )
        })
    }

    /// Attach this client's credentials to a request the caller built.
    ///
    /// The builders below cover the ordinary shapes; this is for the ones they
    /// do not produce. It is the only supported way to authorize a hand-built
    /// request, because a canonical session needs a proof over that request's
    /// own method and URL, which only this can mint.
    pub fn authorize(&self, builder: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        self.session
            .authorize(builder)
            .expect("authorize a harness request")
    }

    pub fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.authorize(self.http.get(self.url(path)))
    }

    pub fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.authorize(self.http.post(self.url(path)))
    }

    pub fn put(&self, path: &str) -> reqwest::RequestBuilder {
        self.authorize(self.http.put(self.url(path)))
    }

    pub fn delete(&self, path: &str) -> reqwest::RequestBuilder {
        self.authorize(self.http.delete(self.url(path)))
    }

    pub async fn create_realm(&self, title: &str) -> Result<String> {
        let created = self
            .create_realm_with(json!({
                "title": title,
                "summary": title,
                "public": false,
                "plaintext_visible_services": [self.service_id.clone()]
            }))
            .await?;
        created["realm_id"]
            .as_str()
            .map(ToOwned::to_owned)
            .ok_or_else(|| anyhow!("create realm response did not include realm_id: {created}"))
    }

    pub async fn create_realm_with(&self, body: Value) -> Result<Value> {
        let bootstrap = self.create_realm_bootstrap_with(body).await?;
        let realm_id = arkret_identifiers::RealmId::new(
            bootstrap["realm_id"]
                .as_str()
                .ok_or_else(|| anyhow!("Realm bootstrap response missing realm_id: {bootstrap}"))?
                .to_owned(),
        )?;
        let event_response = bootstrap["event_response"].clone();
        let strand_id = self.create_default_strand(realm_id.as_str()).await?;
        Ok(json!({
            "realm_id": realm_id,
            "default_strand_id": strand_id,
            "event_response": event_response,
        }))
    }

    pub async fn create_strand(&self, realm_id: &str, title: &str) -> Result<String> {
        let realm_id = arkret_identifiers::RealmId::new(realm_id.to_owned())?;
        let actor_did = arkret_identifiers::Did::new(self.actor.clone())?;
        let actor_id = ActorId::account(AccountId::new(
            arkret_identifiers::project_did_to_core_id(&actor_did)?,
            DidCoreId::new(self.service_id.clone())?,
        ));
        let mut strand = Strand::new_create(realm_id.clone(), title, actor_id);
        // The create payload cannot carry the reducer-derived stage axis.
        strand.stage = None;
        strand.tracks.clear();
        strand
            .tracks
            .insert("discussion".to_owned(), StrandTrack::discussion_primary());
        let mut strand_event = self
            .author_event(
                realm_id.as_str(),
                arkret_wire::event_kind_str::STRAND_CREATE,
                serde_json::to_value(StrandCreatePayload {
                    initial_placement: None,
                    object: strand,
                })?,
            )
            .await?;
        // Carry the envelope's own canonical rendering: chrono's default
        // `Serialize` drops the fixed milliseconds on a whole second, which
        // the canonical timestamp contract refuses.
        let event_created_at = serde_json::to_value(&strand_event)?["created_at"].clone();
        // The authored Strand's creation time is the signed Event time. Set it
        // after the envelope clock is chosen, then rederive the Event id/proof.
        strand_event
            .payload
            .get_mut("object")
            .and_then(Value::as_object_mut)
            .context("Strand create payload object")?
            .insert("created_at".to_owned(), event_created_at);
        let (signing_seed, _) = event_signing_identity_for_device(&self.actor, &self.device_id);
        refresh_typed_event_proof_with_signing_seed(&mut strand_event, signing_seed)?;
        let created = expect_json(
            self.post("/_arkret/self/events")
                .json(&crate::publication::initial_submission(strand_event, "")?),
            StatusCode::OK,
        )
        .await?;
        let strand_event_id = super::submitted_event_id(&created)?;
        let strand_id = arkret_identifiers::StrandId::from_event_id(&strand_event_id);
        Ok(strand_id.to_string())
    }

    pub async fn create_default_strand(&self, realm_id: &str) -> Result<String> {
        let realm_id = arkret_identifiers::RealmId::new(realm_id.to_owned())?;
        let strand_id = arkret_identifiers::StrandId::new(
            self.create_strand(realm_id.as_str(), "Discussion").await?,
        )?;
        self.submit_realm_setting(
            realm_id.as_str(),
            "default_strand_id",
            serde_json::to_value(&strand_id)?,
        )
        .await?;
        self.default_strands
            .lock()
            .expect("cotest default-Strand map is not poisoned")
            .insert(realm_id.to_string(), strand_id.to_string());
        Ok(strand_id.to_string())
    }

    /// Submit only the Realm bootstrap control batch.
    ///
    /// Durable convergence scenarios use this entry point so they can wait
    /// for the bootstrap Commit before authoring their first ordinary Event, without
    /// racing the convenience helper's default Discussion Strand.
    pub async fn create_realm_bootstrap_with(&self, body: Value) -> Result<Value> {
        let draft = realm_create_payload_for_station(&self.service_id, &body)?;
        let (realm_id, events) = realm_bootstrap_event_batch_for_device(
            &self.actor,
            &self.device_id,
            &DidCoreId::new(self.service_id.clone())?,
            draft,
        )?;
        self.controlled_realms
            .lock()
            .expect("cotest controlled-Realm set is not poisoned")
            .insert(realm_id.clone());
        let request = super::event_builder::ordinary_realm_bootstrap_submission(events)?;
        let event_response = expect_json(
            super::bind_realm_bootstrap(self.post("/_arkret/self/events"), &request)?,
            StatusCode::OK,
        )
        .await?;
        let typed_outcome: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
            serde_json::from_value(event_response.clone())
                .context("Realm bootstrap response is not the closed SDK outcome")?;
        typed_outcome.validate_for_request(&arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(request.clone()))?;
        let realm_id = arkret_identifiers::RealmId::new(realm_id.clone())?;
        Ok(json!({
            "realm_id": realm_id,
            "event_response": event_response,
            "submission": request,
        }))
    }

    /// Submit one ordinary Realm bootstrap unit and return the raw response,
    /// for scenarios that assert a refusal instead of an accepted unit.
    pub async fn post_realm_bootstrap(&self, body: Value) -> Result<reqwest::Response> {
        let draft = realm_create_payload_for_station(&self.service_id, &body)?;
        let (_, events) = realm_bootstrap_event_batch_for_device(
            &self.actor,
            &self.device_id,
            &DidCoreId::new(self.service_id.clone())?,
            draft,
        )?;
        let request = super::event_builder::ordinary_realm_bootstrap_submission(events)?;
        Ok(
            super::bind_realm_bootstrap(self.post("/_arkret/self/events"), &request)?
                .send()
                .await?,
        )
    }

    /// Bring `member` into the Realm the way `realm-membership.md` admits a
    /// Station-local account: this client commits a directed
    /// `ak.invite.create`, and the invitee's own `ak.invite.accept` is its
    /// join. Only the target itself may enter a Realm, so no administrator
    /// `ak.member.state{join}` exists for this. Returns the accept's outcome.
    ///
    /// Both clients author self Events and therefore present a Standard
    /// SessionGrant. Joining grants no writing; grant actions separately.
    pub async fn add_member(&self, realm_id: &str, member: &TestActorClient) -> Result<Value> {
        let created = self
            .submit_event(
                realm_id,
                "ak.invite.create",
                super::event_builder::invite_create_payload(
                    &member.actor,
                    member.service_id(),
                    format!("sha256:{}", "c".repeat(64)),
                    arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_hours((7) * 24),
                )?,
            )
            .await
            .context("commit the directed invite")?;
        let invite_id = arkret_wire::InviteId::from_event_id(&super::submitted_event_id(&created)?);
        if self.service_id() != member.service_id() {
            use arkret_models_kernel::governance::realm_join_intake::{
                AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind,
                RealmJoinIntent, RealmJoinTarget, SelfRealmJoinPrepareRequestBody,
            };
            member
                .sdk
                .self_realm_join_prepare(&SelfRealmJoinPrepareRequestBody {
                    link_proof: None,
                    request_id: next_typed_id("request").parse()?,
                    target: RealmJoinTarget {
                        realm_id: realm_id.parse()?,
                        invite_id: Some(invite_id.clone()),
                        authority_locator_hints: vec![RealmJoinCandidate {
                            service_kind: RealmJoinCandidateServiceKind::Station,
                            service_id: self.service_id.parse()?,
                            endpoint_url: None,
                            source: AuthorityLocatorSource::Invite,
                        }],

                        realm_invite_link_id: None,
                    },
                    intent: RealmJoinIntent::InviteAccept {
                        invite_id: invite_id.clone(),
                    },
                })
                .await?;
        }
        let accept = serde_json::to_value(
            arkret_models_kernel::governance::membership_invite::InviteAcceptPayload::directed(
                invite_id,
                arkret_models_kernel::governance::membership_invite::InviteExpectedState::Pending,
            ),
        )?;
        member
            .submit_event(realm_id, "ak.invite.accept", accept)
            .await
            .context("the invitee accepts its directed invite")
    }

    /// Remove one member through the current signed `ak.member.state{leave}`
    /// carrier. This deliberately exercises owner Event authority; no helper
    /// grant or server-authored compatibility write is inserted.
    pub async fn remove_member(&self, realm_id: &str, member: &TestActorClient) -> Result<Value> {
        self.submit_event(
            realm_id,
            "ak.member.state",
            member_transition_payload(
                realm_id,
                &member.actor,
                MembershipPayloadState::Leave,
                Some("removed_by_realm_owner"),
            )?,
        )
        .await
    }

    /// Name the authority this Event is authored under.
    ///
    /// A grant this actor holds wins when one covers the kind; the Realm
    /// controller otherwise names the authority-root cell. Naming both would be
    /// wrong: the root path deliberately skips the per-cell grant search, so an
    /// Event carrying it is judged only by whether `ak.realm.owner` covers the
    /// kind at all.
    fn stamp_authority(
        &self,
        event: &mut Event,
        realm_id: &str,
        kind: &str,
        is_ordinary_event: bool,
    ) {
        let covering = self.covering_grants_for(realm_id, kind);
        if !covering.is_empty() {
            if is_ordinary_event {
                event.semantic_refs = covering
                    .into_iter()
                    .map(|grant_id| {
                        SemanticRef::new(grant_id, arkret_wire::SEMANTIC_REF_ROLE_AUTHORIZED_BY)
                    })
                    .collect();
            }
            return;
        }
        if self.controls_realm_authority_root(realm_id) {
            let genesis_event_id = RealmId::new(realm_id.to_owned())
                .expect("controlled Realm has a typed id")
                .event_id();
            event.authorization_ref = Some(AuthorizationRef::from(genesis_event_id));
        }
    }

    /// Make sure this actor can author `kind` in `realm_id`.
    ///
    /// `ak.realm.owner` is not a superset of every action. The closed genesis
    /// unit lets the controller write the facet cells, but outside genesis
    /// `ak.member.state` is governed by `ak.realm.admin` — which nothing issues
    /// on its own, because v1 genesis issues no grant at all. The controller
    /// therefore grants itself the narrowest registered action that covers the
    /// kind, which is exactly what the authority-root ref exists to authorize.
    fn ensure_authority_for_kind<'a>(
        &'a self,
        realm_id: &'a str,
        kind: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if !self.controls_realm_authority_root(realm_id)
                || !self.covering_grants_for(realm_id, kind).is_empty()
                || owner_may_author_kind(kind)
            {
                return Ok(());
            }
            let Some(action) = self_grant_action_for_kind(kind) else {
                return Ok(());
            };
            let (grant_id, _) = self
                .grant_realm_actions_to(realm_id, &self.actor, &[action])
                .await?;
            self.remember_grant(realm_id, &grant_id, &[action]);
            Ok(())
        })
    }

    pub async fn grant_realm_actions_to(
        &self,
        realm_id: &str,
        subject: &str,
        actions: &[&str],
    ) -> Result<(String, Value)> {
        self.grant_realm_actions_with_constraints_to(realm_id, subject, actions, Vec::new())
            .await
    }

    pub async fn grant_realm_actions_with_constraints_to(
        &self,
        realm_id: &str,
        subject: &str,
        actions: &[&str],
        constraints: Vec<arkret_models_kernel::governance::grant_constraint::GrantConstraint>,
    ) -> Result<(String, Value)> {
        let subject = AccountId::new(
            project_did_to_core_id(&Did::new(subject.to_owned())?)?,
            DidCoreId::new(self.service_id.clone())?,
        );
        self.grant_realm_actions_with_constraints_to_account(
            realm_id,
            &subject,
            actions,
            constraints,
        )
        .await
    }

    async fn grant_realm_actions_with_constraints_to_account(
        &self,
        realm_id: &str,
        subject: &AccountId,
        actions: &[&str],
        constraints: Vec<arkret_models_kernel::governance::grant_constraint::GrantConstraint>,
    ) -> Result<(String, Value)> {
        let issued_at = arkret_canonical::Timestamp::now();
        let grant = arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody {
            schema: "ak.schema.capability.v1".to_owned(),
            realm_id: Some(arkret_identifiers::RealmId::new(realm_id.to_owned())?),
            issuer_id: ActorId::account(AccountId::new(
                project_did_to_core_id(&Did::new(self.actor.clone())?)?,
                DidCoreId::new(self.service_id.clone())?,
            )),
            subject: arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
                ActorId::account(subject.clone()),
            ),
            actions: actions.iter().map(|action| (*action).to_owned()).collect(),
            resources: vec![serde_json::from_value(json!({
                "kind": "realm",
                "realm_id": realm_id
            }))?],
            constraints: constraints.into(),
            issuer_authority_refs: vec![arkret::IssuerAuthorityRef::RealmRoot {
                realm_id: arkret_identifiers::RealmId::new(realm_id.to_owned())?,
                authority_event_ref: arkret_identifiers::RealmId::new(realm_id.to_owned())?
                    .event_id(),
                authority_generation: 0,
            }],
            issued_at,
        };
        let payload =
            arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload { grant };
        let event = self
            .author_event(
                realm_id,
                arkret_wire::event_kind_str::CAPABILITY_GRANT,
                serde_json::to_value(payload)?,
            )
            .await?;
        let grant_id = arkret_identifiers::GrantId::from_event_id(&event.event_id);
        let response = self.submit_authored_event(&event).await?;
        Ok((grant_id.to_string(), response))
    }

    /// Revoke an exact accepted grant through the current Event carrier.
    pub async fn revoke_realm_grant(&self, realm_id: &str, grant_id: &str) -> Result<Value> {
        let grant_id = arkret_identifiers::GrantId::new(grant_id.to_owned())?;
        let grant_event_id = EventId::from_token_bytes(grant_id.token_bytes())?;
        let accepted = self.sdk.committed_event_get(&grant_event_id).await?;
        let commit = accepted.commit();
        self.submit_event(
            realm_id,
            arkret_wire::event_kind_str::CAPABILITY_REVOKE,
            serde_json::to_value(CapabilityRevokePayload {
                grant_id,
                expected_commit_id: commit.commit_id.clone(),
                reason: Some("revoked_by_realm_owner".to_owned()),
            })?,
        )
        .await
    }

    pub async fn send_message(&self, realm_id: &str, strand_id: &str, body: &str) -> Result<Value> {
        self.submit_event(
            realm_id,
            "ak.message.create",
            message_create_text_payload(strand_id, body)?,
        )
        .await
    }

    /// Read a verified revision and sign a full replacement without retrying a stale write.
    pub async fn settings_update_payload(&self, realm_id: &str, changes: Value) -> Result<Value> {
        let snapshot =
            crate::scenarios::strand_watch_live::signed_snapshot(self, &realm_id.parse()?).await?;
        let mut rows = snapshot
            .current_state_entries
            .into_iter()
            .filter_map(|row| match row {
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::RealmSettings,
                    revision,
                    value,
                } => Some((revision, value)),
                _ => None,
            });
        let (revision, mut settings) = rows
            .next()
            .ok_or_else(|| anyhow::anyhow!("missing settings revision"))?;
        anyhow::ensure!(rows.next().is_none(), "duplicate Realm settings");
        for (field, value) in changes
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("expected changed settings fields"))?
        {
            *settings
                .get_mut(field)
                .ok_or_else(|| anyhow::anyhow!("unrecognized settings field {field}"))? =
                value.clone();
        }
        Ok(serde_json::json!({"expected_commit_id":revision.commit_id,"settings":settings}))
    }

    pub async fn author_realm_setting(
        &self,
        realm_id: &str,
        field: &str,
        value: Value,
    ) -> Result<Event> {
        let payload = self
            .settings_update_payload(realm_id, serde_json::json!({(field):value}))
            .await?;
        self.author_event(
            realm_id,
            arkret_wire::EventKind::RealmSettingsUpdate.as_str(),
            payload,
        )
        .await
    }

    pub async fn submit_realm_setting(
        &self,
        realm_id: &str,
        field: &str,
        value: Value,
    ) -> Result<Value> {
        let event = self.author_realm_setting(realm_id, field, value).await?;
        self.submit_authored_event(&event).await
    }

    pub async fn submit_event(&self, realm_id: &str, kind: &str, payload: Value) -> Result<Value> {
        let event = self.author_event(realm_id, kind, payload).await?;
        self.submit_authored_event(&event).await
    }

    /// Sign the exact operation intent with the current PCR device.
    pub async fn signed_push_registration(
        &self,
        intent: arkret_push::PushRegisterDeviceIntent,
        gateway: &arkret_wire::DidCoreId,
        revision: u64,
    ) -> Result<arkret_push::PushRegisterDeviceRequestBody> {
        let principal = self
            .principal
            .as_ref()
            .context("push registration requires admitted PCR")?;
        let account = arkret_wire::AccountId::new(
            principal.core_id.clone(),
            arkret_wire::DidCoreId::new(self.service_id.clone())?,
        );
        let route = intent.push_route(gateway)?;
        let digest = intent.registration_intent_digest()?;
        let event=self.author_event(principal.pcr_realm_id.as_str(),"ak.device.push_route",serde_json::json!({
            "account_id":account,"device_id":self.device_id,"push_route":route,
            "push_gateway_id":gateway,"expected_server_revision":(revision).to_string(),
            "registration_intent_digest":digest,
            "encryption_key":arkret_canonical::base64url_encode(arkret::crypto::hpke::x25519_public_key(&[67;32])?),
            "capabilities":["blind_wakeup"],
        })).await?;
        let body = intent.with_event(event);
        body.expected_response_revision()?;
        Ok(body)
    }

    pub async fn signed_push_revocation(
        &self,
        intent: arkret_push::PushUnregisterDeviceIntent,
        route: &str,
        revision: u64,
    ) -> Result<arkret_push::PushUnregisterDeviceRequestBody> {
        let principal = self
            .principal
            .as_ref()
            .context("push revocation requires admitted PCR")?;
        let account = arkret_wire::AccountId::new(
            principal.core_id.clone(),
            arkret_wire::DidCoreId::new(self.service_id.clone())?,
        );
        let digest = intent.registration_intent_digest()?;
        let event = self
            .author_event(
                principal.pcr_realm_id.as_str(),
                "ak.device.push_route",
                serde_json::json!({
                    "account_id":account,"device_id":self.device_id,"push_route":route,
                    "expected_server_revision":(revision).to_string(),"revoked":true,
                    "registration_intent_digest":digest,
                }),
            )
            .await?;
        let body = intent.with_event(event);
        body.validate()?;
        Ok(body)
    }

    /// Authors and submits an Event carrying explicit semantic causal edges.
    ///
    /// Author the signed producer Event. Commit order and admission authority
    /// are resolved by the governing Station when it signs the StreamCommit.
    pub async fn author_event(&self, realm_id: &str, kind: &str, payload: Value) -> Result<Event> {
        self.ensure_authority_for_kind(realm_id, kind).await?;
        let mut event = event_envelope_for_device(
            &self.actor,
            &self.device_id,
            &DidCoreId::new(self.service_id.clone())?,
            realm_id,
            kind,
            payload,
        );
        self.stamp_authority(&mut event, realm_id, kind, true);
        let (signing_seed, _) = event_signing_identity_for_device(&self.actor, &self.device_id);
        refresh_typed_event_proof_with_signing_seed(&mut event, signing_seed)?;
        Ok(event)
    }

    /// Sign both originals locally. The signed create determines the stream.
    pub async fn sidecar_unit(
        &self,
        realm: &arkret_wire::RealmId,
        key: &str,
    ) -> Result<arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry> {
        Ok(self.sidecar_unit_with_group(realm, key).await?.0)
    }

    pub async fn sidecar_unit_with_group(
        &self,
        realm: &arkret_wire::RealmId,
        key: &str,
    ) -> Result<(
        arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry,
        arkret::ArkretMlsGroup,
    )> {
        use arkret_wire::EventKind;

        use crate::scenarios::mls_lifecycle_live::{ACTIVE_SUITE, Member};
        let station = DidCoreId::new(self.service_id.clone())?;
        let create_event = event_envelope_for_device(
            &self.actor,
            &self.device_id,
            &station,
            realm.as_str(),
            EventKind::RealmCreate.as_str(),
            json!({"object":{
                "schema":"ak.schema.realm_genesis.v1","purpose":"sidecar",
                "genesis_salt":arkret::GenesisSalt::generate()?,
                "trust_domain":"ak:trust_domain:cotest.example","security_class":"standard",
                "governance_station_id":self.service_id,
                "initial_join_rule":"closed","initial_history_access":"since_join",
                "initial_discoverability":"invite_only",
                "source_realm_id":realm,
                "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1"
            }}),
        );
        let realm_id = arkret_wire::RealmId::from_event_id(&create_event.event_id);
        let at = super::event_builder::harness_event_created_at();
        let main = arkret_models_collaboration::sidecar_operations::main_strand(
            realm_id.clone(),
            create_event.actor_id.clone(),
            at,
        );
        let event = arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::StrandCreate.as_str(),
            arkret_wire::ScopeRef::Realm { realm_id },
            create_event.actor_id.clone(),
            json!({"object":main}),
            at,
        )?;
        let (seed, method) = event_signing_identity_for_device(&self.actor, &self.device_id);
        let signer = arkret_test_kit::seeded_signer_for_seed(
            seed,
            arkret_wire::Did::new(self.actor.clone())?,
            method,
        );
        let main_strand_event = arkret_test_kit::sign_verifiable_event(
            event,
            &signer,
            arkret_canonical::DigestSuite::Sha256,
        )?
        .expect_verifiable();
        let account = create_event
            .actor_id
            .as_account_id()
            .context("missing controller")?
            .clone();
        let member = Member::from_client(self.clone(), account)?;
        let scope = main_strand_event.scope_ref.clone();
        let binding = arkret::MlsGovernanceBindingPayload::realm(
            scope.require_realm_id()?.clone(),
            None,
            0,
            0,
            0,
        )?;
        let mut group = member
            .mls_identity()
            .await?
            .create_group_with_governance_binding(&scope, &binding)?;
        let leaf = crate::scenarios::cross_station_mls_welcome::genesis_creator_leaf_authority(
            &mut group, &member,
        )?;
        let (info, tree) = group.public_group_state_bytes()?;
        let mut event=self.author_event(realm.as_str(),EventKind::MlsGenesis.as_str(),json!({
            "cipher_suite":ACTIVE_SUITE,"group_info_ref":arkret_wire::BlobRef::from_bytes(&info),
            "ratchet_tree_ref":arkret_wire::BlobRef::from_bytes(&tree),
            "governance_binding":binding,"creator_leaf_authority":leaf
        })).await?;
        event.scope_ref = scope;
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut event,
            member.key.to_bytes(),
        )?;
        let genesis =
            arkret_models_collaboration::sidecar_operations::SidecarMlsGenesisSubmission {
                event,
                mls_group_state_material: arkret_wire::MlsGroupStateMaterial::from_bytes(
                    &info, &tree,
                ),
            };
        let request = arkret_models_collaboration::sidecar_operations::SidecarEnsureJournalEntry {
            idempotency_key: arkret_wire::IdempotencyKey::new(key.to_owned())
                .map_err(anyhow::Error::msg)?,
            body: arkret_models_collaboration::sidecar_operations::SidecarEnsureHttpBody {
                create_event: Some(create_event),
                mls_genesis_submission: Some(genesis),
                main_strand_event: Some(main_strand_event),
                ..Default::default()
            },
        };
        request.validate_shape()?;
        Ok((request, group))
    }

    /// Sign a private selection with the controller device and read its accepted revision at H.
    pub async fn set_agent_participation(
        &self,
        payload: &AgentParticipationSetPayload,
    ) -> Result<AgentParticipationResponseBody> {
        payload.validate()?;
        let event = event_envelope_for_device(
            &self.actor,
            &self.device_id,
            &DidCoreId::new(self.service_id.clone())?,
            payload.target_scope.realm_id().as_str(),
            arkret_wire::EventKind::AgentParticipationSet.as_str(),
            serde_json::to_value(payload)?,
        );
        let event_id = event.event_id.clone();
        let request =
            self.verify_publication(arkret_wire::ActorPrivateEventSubmitRequestBody::new(event))?;
        let sdk = self.sdk();
        let arkret_wire::ActorPrivateEventSubmitResponseBody::AgentParticipationSet {
            accepted_event_id,
            revision,
        } = sdk.submit_actor_private_event(&request).await?
        else {
            anyhow::bail!("unexpected participation outcome");
        };
        anyhow::ensure!(
            accepted_event_id == event_id && revision == payload.expected_server_revision + 1
        );
        let current = sdk
            .agent_participation_get(payload.agent_id.as_str())
            .await?;
        anyhow::ensure!(
            current.agent_id == payload.agent_id
                && current.participation_entries.iter().any(|entry| {
                    entry.target_scope == payload.target_scope
                        && entry.selection == payload.selection
                        && entry.version == revision
                }),
            "participation readback differs from the controller's signed selection"
        );
        Ok(current)
    }

    /// Author and submit one actor-private `ak.read_cursor.advance`.
    ///
    /// `read-receipts.md` §6.6 keeps this Event off the shared Realm timeline:
    /// the device authors and signs the complete cursor, submits it through
    /// `ak.self.actor_private_events.command.submit.v1`
    /// (`POST /_arkret/self/actor-private-events`, service-http-binding.md), and the
    /// service forwards those exact bytes without rebuilding or re-signing
    /// them. Submitting through the shared Realm surface instead would test a
    /// path the cursor is defined not to take.
    ///
    /// The cursor object carries no `updated_at` (`read-receipts.md` §6.1): it
    /// is never updated in place, so the time of this update is the envelope
    /// `created_at` and MUST NOT be restated in the payload.
    pub async fn advance_read_cursor(&self, realm_id: &str, payload: Value) -> Result<Value> {
        let event = self
            .author_event(realm_id, "ak.read_cursor.advance", payload)
            .await?;
        let outcome = expect_json(
            self.post("/_arkret/self/actor-private-events")
                .json(&arkret_wire::ActorPrivateEventSubmitRequestBody::new(event)),
            StatusCode::OK,
        )
        .await?;
        Ok(outcome["marker"].clone())
    }

    /// Read the actor-private read cursors this holder can see in `realm_id`.
    ///
    /// This is the read-back surface `read-receipts.md` §6.6 names, and the
    /// only one that may carry a cursor.
    pub async fn read_cursors(&self, realm_id: &str) -> Result<Value> {
        expect_json(
            self.get("/_arkret/self/read-cursors")
                .query(&[("realm_id", realm_id)]),
            StatusCode::OK,
        )
        .await
    }

    pub fn account_catchup(
        &self,
        after: Option<&str>,
        realm: Option<&str>,
    ) -> Result<reqwest::RequestBuilder> {
        use arkret_models_collaboration::sync_frames::account_subscribe::{
            AccountFilter, AccountSubscribeParameters,
        };

        use crate::harness::CanonicalJsonBody;
        let filter = match realm {
            Some(id) => Some(AccountFilter {
                realm_ids: Some(vec![RealmId::new(id.to_owned())?]),
                ..Default::default()
            }),
            None => None,
        };
        let body = AccountSubscribeParameters {
            after: after.map(str::to_owned),
            catchup: Some(true),
            filter,
            include_authority_signatures: Some(true),
            ..Default::default()
        };
        body.validate()?;
        self.post("/_arkret/self/account/subscribe")
            .header("accept", "application/x-ndjson")
            .canonical_json(&body)
    }

    pub async fn sync(&self) -> Result<Value> {
        let response = expect_response(self.account_catchup(None, None)?, StatusCode::OK).await?;
        account_subscribe_delta_from_text(&response.text())
    }
}

/// Whether `action` is registered as covering `kind`.
///
/// Single direction of truth: the authorizing actions for a kind are exactly
/// the ones whose `target_event_kinds` list it. The per-event
/// `admission_capabilities` list is retired from the registry.
fn action_covers_kind(action: &str, kind: &str) -> bool {
    arkret_schema::capability_action(action)
        .is_some_and(|descriptor| descriptor.target_event_kinds.contains(&kind))
}

/// Whether the Realm owner aggregate authorizes authoring `kind` directly.
fn owner_may_author_kind(kind: &str) -> bool {
    arkret_policy::authz::owner_may_author_event_kind(kind).unwrap_or(false)
}

/// The action this harness self-grants so the Realm controller can author
/// `kind`, when `ak.realm.owner` does not cover it directly.
///
/// Smallest coverage set first, so a self-grant never quietly hands the
/// creator an aggregate admin action when a narrow one would do.
fn self_grant_action_for_kind(kind: &str) -> Option<&'static str> {
    arkret_schema::REGISTERED_CAPABILITY_ACTIONS
        .iter()
        .filter(|descriptor| descriptor.target_event_kinds.contains(&kind))
        .filter(|descriptor| {
            arkret_policy::authz::owner_may_grant(descriptor.action.as_str()).unwrap_or(false)
        })
        .min_by_key(|descriptor| descriptor.target_event_kinds.len())
        .map(|descriptor| descriptor.action.as_str())
}
