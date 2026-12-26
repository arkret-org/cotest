//! Live MLS KeyPackage lifecycle on one governing Station
//! (`ak.suite.crypto.keypackage_lifecycle.v1`, encryption-and-audit §2,
//! device-lifecycle §9).
//!
//! Alice founds a public Realm, Bob joins it by his own `ak.member.state`,
//! then the whole same-Station lifecycle runs against the real Coland over
//! its registered surfaces:
//!
//! * Bob publishes KeyPackages whose LeafNode carries the complete ActorId under his device key; an
//!   entry naming a suite other than the one its bytes declare is refused with `param_invalid` and
//!   the batch stores nothing.
//! * Alice's self claim linearizes the `published -> claimed` CAS with its ledger: the exact replay
//!   returns the byte-identical outcome, the same `claim_request_token` with another canonical
//!   digest is `duplicate_conflict` and claims nothing, and a genuinely new attempt under a new id
//!   still finds Bob's other package.
//! * Alice activates the scope with `ak.mls.genesis`, then adds Bob with one inline Add
//!   `ak.mls.commit` whose Welcome names the claim; Bob reads the Welcome from his own recipient
//!   queue, joins from it against the accepted Commit and decrypts Alice's next message. Plaintext
//!   into the activated scope is `mls_activation_required`.
//! * Bob reads the claim through `ak.self.keys.keypackage_claim.read.resolve.v1` and gets the
//!   original outcome bytes; Alice and an unknown claim id both get `keypackage_unknown`.
//! * After the durable group state and the ACK, Bob consumes the claim against the Welcome binding
//!   the Station recorded when it queued the Welcome: a receipt naming another `welcome_digest` or
//!   `mls_epoch` yields `keypackage_welcome_binding_mismatch` before consumption and
//!   `keypackage_already_consumed` afterwards. Exact retries replay the original bytes.
//! * After a Station restart the claim ledger replays byte-identically and the ACKed Welcome is not
//!   delivered again.
//!
//! Cross-Station Welcome delivery needs a second Station and is not exercised here.

use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use arkret::{
    ArkretMlsGroup, ArkretMlsIdentity, ArkretMlsSigner, MlsCommitPayload, MlsEndpointIdentity,
    MlsGovernanceBindingPayload, MlsKeyPackageRecord,
};
use arkret_models_crypto::{
    KeyPackagesClaimQueryRequestBody, KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody,
    KeyPackagesUploadResponseBody, mls_key_package_record_upload_entry,
};
use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
use arkret_models_kernel::device_messages::{
    DeviceMessagesAcknowledgementRequestBody, DeviceMessagesGetResponseBody, RecipientDelivery,
};
use arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority;
use arkret_models_kernel::governance::membership_invite::MembershipPayloadState;
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, CommittedEventFullView,
    CommittedEventView, DeviceId, DidUrl, EndpointId, Event, EventId, EventKind,
    MlsCommitSubmission, MlsWelcomeDelivery, RealmId, ScopeRef,
};
use base64::Engine as _;
use ed25519_dalek::{Signer as _, SigningKey};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::deployment::{ActualAgentDeployment, actual_agent_deployment_configured};
use crate::harness::{
    ArkretServer, CanonicalJsonBody as _, TestActorClient, TestServerGroup, expect_json,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::_helpers::native_account::NativeAccountProvisioner;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, membership_payload, standard_client, station_env,
    submit_and_expect_commit,
};
use crate::scenarios::identity_test_support::HARNESS_INTERNAL_AUTHORITY_SECRET;

const GROUP: &str = "mls-keypackage-lifecycle";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002201";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002202";
pub const ACTIVE_SUITE: &str = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
const RESERVED_SUITE: &str = "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519";
pub const CONTENT_CAPABILITY: &str = "ak.content.v1";

/// One Account with its standard-grant client and the founding device key
/// every signature of this scenario is made with.
pub struct Member {
    pub client: TestActorClient,
    pub account: AccountId,
    pub actor: ActorId,
    pub device: DeviceId,
    pub method: DidUrl,
    pub key: SigningKey,
    pub authorize_event_id: EventId,
}

impl Member {
    pub async fn provision(
        station: &ArkretServer,
        coauth: &MockCoauthIntrospectionServer,
        label: &str,
        device: &str,
    ) -> Result<Self> {
        let (client, account) = standard_client(station, coauth, label, device).await?;
        Self::from_client(client, account)
    }

    pub(crate) async fn provision_native(
        station: &ArkretServer,
        provisioner: &NativeAccountProvisioner,
        label: &str,
        device: &str,
    ) -> Result<Self> {
        let (client, account) = provisioner.provision(station, label, device).await?;
        Self::from_client(client, account)
    }

    pub(crate) fn from_client(client: TestActorClient, account: AccountId) -> Result<Self> {
        let principal = client
            .principal
            .clone()
            .context("the standard client carries its provisioned principal")?;
        let method = DidUrl::new(format!(
            "{}#{}",
            principal.did.as_str(),
            principal.device_id.as_str()
        ))
        .map_err(anyhow::Error::msg)?;
        Ok(Self {
            actor: ActorId::account(account.clone()),
            account,
            device: principal.device_id.clone(),
            method,
            key: principal.device_signing_key.clone(),
            authorize_event_id: principal.founding_authorize_event_id.clone(),
            client,
        })
    }

    pub fn with_client(&self, client: TestActorClient) -> Self {
        Self {
            client,
            account: self.account.clone(),
            actor: self.actor.clone(),
            device: self.device.clone(),
            method: self.method.clone(),
            key: self.key.clone(),
            authorize_event_id: self.authorize_event_id.clone(),
        }
    }

    /// The MLS endpoint of the founding device: its LeafNode key is the
    /// authorized device key and its BasicCredential the complete ActorId.
    pub async fn mls_identity(&self) -> Result<ArkretMlsIdentity> {
        let bundle = self
            .client
            .verified_mls_device(&self.account, &self.device, &self.authorize_event_id)
            .await?;
        Ok(self.receipt_signer()?.with_endpoint_auth_bundle(bundle)?)
    }

    /// Offline receipt signing never creates a new KeyPackage or leaf.
    pub(crate) fn receipt_signer(&self) -> Result<ArkretMlsIdentity> {
        Ok(ArkretMlsIdentity::new_human_device(
            self.actor.clone(),
            self.device.clone(),
            ArkretMlsSigner::from_ed25519_signing_key(self.key.clone()),
        )?)
    }
}

/// Optional client observation over the actual server lifecycle; the harness never depends on its
/// UI consumer.
#[expect(
    clippy::too_many_arguments,
    reason = "Client observation binds the complete accepted MLS and receipt context"
)]
#[async_trait::async_trait(?Send)]
pub trait MlsClientObserver {
    async fn observe_ordinary_call_invite(
        &self,
        sender: &Member,
        holder: &Member,
        station: &crate::harness::ArkretServer,
        realm: &arkret_wire::RealmId,
        accepted_group: &arkret_wire::EventId,
        sender_group: &mut arkret::ArkretMlsGroup,
        holder_group: &arkret::ArkretMlsGroup,
        observe_receipt: bool,
    ) -> Result<()>;

    async fn after_station_restart(&self, _holder: &Member) -> Result<()> {
        Ok(())
    }

    fn media_token_ttl_seconds(&self) -> Option<u64> {
        None
    }

    fn verify_invite_delivery_race(&self) -> bool {
        false
    }

    fn verify_service_signer_rotation(&self) -> bool {
        false
    }
}

#[async_trait::async_trait(?Send)]
pub trait MlsGenesisObserver {
    async fn before(
        &self,
        member: &Member,
        event: &mut Event,
        material: &arkret_wire::MlsGroupStateMaterial,
        database_url: &str,
    ) -> Result<()>;
    async fn after(&self, member: &Member, event: &Event, database_url: &str) -> Result<()>;
    async fn after_restart(&self, member: &Member) -> Result<()>;
}

/// Real accounts and an already accepted MLS group for an external native client.
pub struct PrivateJoinFixture<'a> {
    pub station: &'a ArkretServer,
    pub committer: &'a Member,
    pub target: &'a Member,
    pub executor: &'a Member,
    pub realm: &'a RealmId,
    pub group_event: &'a EventId,
    pub group: &'a ArkretMlsGroup,
}

#[async_trait::async_trait(?Send)]
pub trait PrivateJoinClient {
    async fn join(&self, fixture: PrivateJoinFixture<'_>) -> Result<()>;
}

pub async fn run_private_join_client(client: &dyn PrivateJoinClient) -> Result<()> {
    run_lifecycle(None, false, None, None, false, Some(client)).await
}

pub async fn run_with_genesis_observer(observer: &dyn MlsGenesisObserver) -> Result<()> {
    run_lifecycle(None, false, Some(observer), None, false, None).await
}

pub async fn run_same_station_mls_keypackage_lifecycle_live() -> Result<()> {
    run_with_blocklist_observer(None, false).await
}

pub async fn run_with_blocklist_observer(
    observer: Option<&dyn MlsClientObserver>,
    observe_receipt: bool,
) -> Result<()> {
    run_lifecycle(observer, observe_receipt, None, None, false, None).await
}

/// Same-Station group used by the client's blocklist projections.
pub async fn run_blocklist_projection(
    observer: &dyn MlsClientObserver,
    observe_receipt: bool,
) -> Result<()> {
    let deployment =
        crate::harness::deployment::actual_agent_deployment("blocklist-mls-projection").await?;
    let station = &deployment.station;
    let sender = Member::from_client(deployment.controller.clone(), deployment.account.clone())?;
    let provisioner = NativeAccountProvisioner::new(&deployment);
    let holder =
        Member::provision_native(station, &provisioner, "blocklist-holder", BOB_DEVICE).await?;
    let realm = RealmId::new(
        create_realm_with_join_rule(&sender.client, "Blocklist MLS", "public", &[station]).await?,
    )?;
    let membership = join_before_genesis(&holder, &realm).await?;
    let (mut sender_group, mut holder_group, originals) = crate::harness::heap_future(|| {
        super::native_operation_contracts::mls_pair(
            station,
            station,
            &sender,
            &holder,
            &realm,
            &membership,
        )
    })
    .await?;
    originals.acknowledge_and_consume(&holder).await?;
    verify_first_message_after_add(
        &sender,
        &realm,
        &originals.committed.event.event_id,
        &mut sender_group,
        &mut holder_group,
    )
    .await?;
    observer
        .observe_ordinary_call_invite(
            &sender,
            &holder,
            station,
            &realm,
            &originals.committed.event.event_id,
            &mut sender_group,
            &holder_group,
            observe_receipt,
        )
        .await
}

async fn verify_first_message_after_add(
    sender: &Member,
    realm: &RealmId,
    commit: &EventId,
    sender_group: &mut ArkretMlsGroup,
    holder_group: &mut ArkretMlsGroup,
) -> Result<()> {
    let content = arkret::ContentBlock::text("after Add");
    let strand = sender.client.default_strand_id(realm.as_str())?;
    let original = sender
        .client
        .author_event(
            realm.as_str(),
            EventKind::MessageCreate.as_str(),
            json!({"strand_id": strand, "track_name": "discussion", "content": content}),
        )
        .await?;
    let (_, encrypted) = crate::harness::content::seal_device_message(
        &sender.client,
        sender_group,
        commit,
        original,
    )
    .await?;
    ensure!(
        holder_group.decrypt_payload(&encrypted)?
            == arkret_canonical::canonical_json_bytes(&content)?,
        "Bob could not decrypt Alice's content at the accepted epoch"
    );
    Ok(())
}

pub async fn run_with_api_migration(case: super::api_mls_migrations::MlsApiCase) -> Result<()> {
    run_lifecycle(None, false, None, Some(case), false, None).await
}

/// Real PostgreSQL/HTTP recovery across original command expiry and a cold restart.
pub async fn run_expired_claim_recovery_live() -> Result<()> {
    run_lifecycle(None, false, None, None, true, None).await
}

// The API migration owns a real issuer; older observers retain their existing fixture.
enum LifecycleStations {
    Legacy(TestServerGroup),
    Native(Box<ActualAgentDeployment>),
}

impl LifecycleStations {
    fn server(&self, index: usize) -> &ArkretServer {
        match self {
            Self::Legacy(group) => group.server(index),
            Self::Native(deployment) => {
                assert_eq!(index, 0);
                &deployment.station
            }
        }
    }

    fn server_mut(&mut self, index: usize) -> &mut ArkretServer {
        match self {
            Self::Legacy(group) => group.server_mut(index),
            Self::Native(deployment) => {
                assert_eq!(index, 0);
                &mut deployment.station
            }
        }
    }
}

async fn join_before_genesis(
    member: &Member,
    realm: &RealmId,
) -> Result<arkret_wire::StreamCommit> {
    let join = member
        .client
        .author_event(
            realm.as_str(),
            EventKind::MemberState.as_str(),
            membership_payload(
                realm.as_str(),
                member.account.clone(),
                MembershipPayloadState::Join,
                "MLS lifecycle member",
            )?,
        )
        .await?;
    submit_and_expect_commit(
        &member.client,
        &member.account,
        member.device.as_str(),
        &join,
    )
    .await
}

async fn run_lifecycle(
    observer: Option<&dyn MlsClientObserver>,
    observe_receipt: bool,
    genesis_observer: Option<&dyn MlsGenesisObserver>,
    api_case: Option<super::api_mls_migrations::MlsApiCase>,
    recovery_matrix: bool,
    private_join: Option<&dyn PrivateJoinClient>,
) -> Result<()> {
    let invite_probe = observer
        .is_some_and(|observer| observer.verify_invite_delivery_race())
        .then(|| std::env::temp_dir().join(format!("cotest-invite-{}.pause", fresh_uuid_v7())));
    let mut station_options = Vec::new();
    if let Some(ttl) = observer.and_then(|observer| observer.media_token_ttl_seconds()) {
        station_options.push(("COLAND_MEDIA_TOKEN_TTL_SECONDS".to_owned(), ttl.to_string()));
    }
    if let Some(path) = &invite_probe {
        station_options.push((
            "COLAND_CONFORMANCE_INVITE_DELIVERY_PAUSE_FILE".to_owned(),
            path.to_string_lossy().into_owned(),
        ));
    }
    // Stop the Station before releasing its issuer and database leases, including
    // on early assertion failure (bindings are dropped in reverse order).
    use super::api_mls_migrations::MlsApiCase;
    let native_label = match api_case {
        Some(MlsApiCase::MarkerPrivacy) => Some("api-mls-marker-privacy"),
        Some(MlsApiCase::Discussion) => Some("api-mls-discussion"),
        Some(MlsApiCase::ReceiptSignals) => Some("api-mls-receipt-signals"),
        None if private_join.is_some() => Some("native-private-join"),
        None if !station_options.is_empty() => Some("native-call-consent"),
        None if observer.is_none()
            && genesis_observer.is_none()
            && std::env::var_os("COAUTH_BIN").is_some()
            && std::env::var_os("COTEST_COLAND_DATABASE_URL").is_some() =>
        {
            Some("mls-claim-lifecycle")
        }
        None => None,
    };
    let (_database, coauth, native, mut group) = if let Some(label) = native_label {
        let deployment = crate::harness::heap_future(|| {
            actual_agent_deployment_configured(label, false, None, &station_options)
        })
        .await?;
        let provisioner = NativeAccountProvisioner::new(&deployment);
        (
            None,
            None,
            Some(provisioner),
            LifecycleStations::Native(Box::new(deployment)),
        )
    } else {
        let Some(database) = database(GROUP)? else {
            if observer.is_some()
                || genesis_observer.is_some()
                || api_case.is_some()
                || recovery_matrix
            {
                bail!("live MLS evidence requires an isolated PostgreSQL database");
            }
            return Ok(());
        };
        let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
            HARNESS_INTERNAL_AUTHORITY_SECRET,
        )
        .await?;
        let mut environment = station_env(&database.connect_url, &coauth);
        environment.extend(station_options);
        let Some(group) =
            TestServerGroup::try_multi_external_with_node_envs(GROUP, &[environment]).await?
        else {
            if observer.is_some()
                || genesis_observer.is_some()
                || api_case.is_some()
                || recovery_matrix
            {
                bail!("live MLS evidence requires a prebuilt real Coland binary");
            }
            return skip_or_fail(GROUP, "prebuilt Coland unavailable");
        };
        (
            Some(database),
            Some(coauth),
            None,
            LifecycleStations::Legacy(group),
        )
    };
    let database_url = group
        .server(0)
        .configured_database_url()
        .context("MLS lifecycle requires its owned PostgreSQL database")?
        .to_owned();
    let station = group.server(0);
    let (alice, bob) = if let Some(native) = &native {
        let LifecycleStations::Native(deployment) = &group else {
            bail!("native MLS provisioner requires its owned deployment");
        };
        (
            Member::from_client(deployment.controller.clone(), deployment.account.clone())?,
            Member::provision_native(station, native, "mls-bob", BOB_DEVICE).await?,
        )
    } else {
        let coauth = coauth.as_ref().context("legacy issuer absent")?;
        (
            Member::provision(station, coauth, "mls-alice", ALICE_DEVICE).await?,
            Member::provision(station, coauth, "mls-bob", BOB_DEVICE).await?,
        )
    };
    let realm_id = RealmId::new(
        create_realm_with_join_rule(&alice.client, "MLS lifecycle", "public", &[station]).await?,
    )?;
    let strand_id = alice.client.default_strand_id(realm_id.as_str())?;
    let bob_join = join_before_genesis(&bob, &realm_id).await?;
    let recovery_targets = if recovery_matrix {
        let label = "mls-revoked";
        let device = "ak:device:01904100-0000-7000-8000-000000002203";
        let member = if let Some(native) = &native {
            Member::provision_native(station, native, label, device).await?
        } else {
            Member::provision(
                station,
                coauth.as_ref().context("legacy issuer absent")?,
                label,
                device,
            )
            .await?
        };
        let join = join_before_genesis(&member, &realm_id).await?;
        let deployment = match &group {
            LifecycleStations::Native(native) => Some(native.as_ref()),
            LifecycleStations::Legacy(_) => None,
        };
        let agent = crate::harness::heap_future(|| {
            super::agent_runtime_live::AgentRuntimeSession::for_keypackage_upload(
                station,
                deployment,
                coauth.as_ref(),
                &bob,
            )
        })
        .await?;
        let mut membership =
            arkret_models_kernel::governance::membership_invite::MembershipPayload::join(
                realm_id.clone(),
                ActorId::account(agent.agent_account.clone()),
                "KeyPackage recovery recipient",
            );
        membership.agent_controller_binding = Some(arkret_models_kernel::governance::agent_membership_cascade::AgentControllerMembershipBinding {
            controller_account_id: bob.account.clone(),
            controller_membership_generation_ref: bob_join.event_ref.clone(),
            controller_terminal_event_ref: None,
        });
        let event = bob
            .client
            .author_event(
                realm_id.as_str(),
                EventKind::MemberState.as_str(),
                membership.to_value()?,
            )
            .await?;
        submit_and_expect_commit(&bob.client, &bob.account, bob.device.as_str(), &event).await?;
        Some(((member, join), agent))
    } else {
        None
    };

    // Publish: two KeyPackages under the active suite, one whose outer label
    // names a suite its bytes do not declare.
    let bob_identity = bob.mls_identity().await?;
    let first = bob_identity.key_package_record()?;
    let second = bob_identity.key_package_record()?;
    let valid_upload = bob_identity.signed_key_packages_upload_request(
        &[first.clone(), second.clone()],
        bob.method.as_str(),
    )?;
    let valid_upload =
        assert_closed_upload_boundary(&bob.client, &valid_upload, &bob.key, &database_url).await?;
    for (label, account, signing_key) in [
        (
            "wrong_leaf_station",
            AccountId::new(
                bob.account.principal_id.clone(),
                arkret_wire::DidCoreId::new("ak:did_core:web:another-station.example")?,
            ),
            bob.key.clone(),
        ),
        (
            "unauthorized_leaf_key",
            bob.account.clone(),
            SigningKey::from_bytes(&[97; 32]),
        ),
    ] {
        let bundle = arkret_test_kit::endpoint_auth::codec_only_anchor(
            account.clone(),
            bob.device.clone(),
            signing_key.to_bytes(),
        )?;
        let identity = ArkretMlsIdentity::new_human_device(
            ActorId::account(account),
            bob.device.clone(),
            ArkretMlsSigner::from_ed25519_signing_key(signing_key),
        )?
        .with_test_codec_bundle(bundle)?;
        let before = upload_durable_cut(&database_url).await?;
        let mut unsigned = valid_upload.clone();
        unsigned.keypackages = vec![
            mls_key_package_record_upload_entry(&identity.key_package_record()?)
                .map_err(anyhow::Error::msg)?,
        ];
        let response = expect_json(
            bob.client
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&unsigned)?),
            StatusCode::FORBIDDEN,
        )
        .await?;
        ensure!(
            response["type"] == "https://arkret.org/problems/capability_denied",
            "{label}: {response}"
        );
        ensure!(
            upload_durable_cut(&database_url).await? == before,
            "{label} wrote durable state"
        );
    }
    let before = upload_durable_cut(&database_url).await?;
    for cause in ["suite", "capabilities", "digest"] {
        let mut unsigned = valid_upload.clone();
        let entry = &mut unsigned.keypackages[1];
        match cause {
            "suite" => entry.cipher_suites = vec![RESERVED_SUITE.to_owned()],
            "capabilities" => {
                ensure!(entry.capabilities != ["ak.content.v1"]);
                entry.capabilities = vec!["ak.content.v1".to_owned()];
            }
            _ => entry.keypackage_ref = format!("sha256:{}", "a".repeat(64)),
        }
        let response = expect_json(
            bob.client
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&unsigned)?),
            StatusCode::BAD_REQUEST,
        )
        .await?;
        ensure!(
            response.to_string().contains("param_invalid"),
            "{cause}: {response}"
        );
        ensure!(
            upload_durable_cut(&database_url).await? == before,
            "{cause} changed inventory"
        );
    }
    let upload = valid_upload;
    let uploaded: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            bob.client
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&upload)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        uploaded.accepted_count == 2,
        "the two active-suite KeyPackages were not both published: {uploaded:?}"
    );
    let published = [
        first.keypackage_ref.to_string(),
        second.keypackage_ref.to_string(),
    ];
    ensure!(
        uploaded.keypackage_refs.len() == published.len()
            && published
                .iter()
                .all(|key| uploaded.keypackage_refs.contains(key)),
        "unexpected accepted references: {uploaded:?}"
    );

    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    // Genesis: Alice activates the Realm scope with herself as its only leaf.
    let alice_identity = alice.mls_identity().await?;
    let genesis_binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut alice_group =
        alice_identity.create_group_with_governance_binding(&scope, &genesis_binding)?;
    alice_group.install_local_creator_binding(
        alice.actor.clone(),
        Some(alice.authorize_event_id.clone()),
    )?;
    let verified = alice_group.verified_leaf_bindings()?;
    let [creator] = verified.as_slice() else {
        bail!("Genesis requires Alice's sole verified MLS leaf");
    };
    ensure!(
        creator.leaf_index == 0 && creator.actor_id == alice.actor,
        "Genesis creator leaf does not belong to Alice"
    );
    let endpoint = match &creator.endpoint {
        MlsEndpointIdentity::HumanDevice { device_id, .. } => {
            ensure!(*device_id == alice.device);
            EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        _ => bail!("Genesis creator leaf is not Alice's device"),
    };
    let creator_leaf_authority = MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: creator.signature_key.clone(),
        endpoint,
        authorization_event_ref: creator
            .device_authorize_event_id
            .clone()
            .context("Alice's MLS creator leaf lacks accepted DeviceAuthorize Event")?,
    };
    creator_leaf_authority.validate()?;
    let (group_info, tree) = alice_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let mut genesis = alice
        .client
        .author_event(
            realm_id.as_str(),
            EventKind::MlsGenesis.as_str(),
            canonical(json!({
                "cipher_suite": ACTIVE_SUITE,
                "group_info_ref": group_info_ref,
                "ratchet_tree_ref": tree_ref,
                "governance_binding": genesis_binding,
                "creator_leaf_authority": creator_leaf_authority,
            }))?,
        )
        .await?;
    if let Some(probe) = genesis_observer {
        probe
            .before(&alice, &mut genesis, &genesis_public, &database_url)
            .await?;
    }
    crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
        &alice.client,
        &alice.account,
        alice.device.as_str(),
        &genesis,
        &genesis_public,
    )
    .await?;
    if let Some(probe) = genesis_observer {
        probe.after(&alice, &genesis, &database_url).await?;
    }
    crate::scenarios::message_mls_cross_station_live::install_bindings(&mut alice_group, &[&alice])
        .await?;

    // Plaintext into the activated scope is refused by the shared send gate.
    let before_refusal = activation_durable_cut(&database_url, &realm_id).await?;
    let plaintext = alice
        .client
        .author_event(
            realm_id.as_str(),
            EventKind::MessageCreate.as_str(),
            crate::harness::message_create_text_payload(&strand_id, "plaintext after Genesis")?,
        )
        .await?;
    let refused = post_json(
        &alice.client,
        &crate::publication::initial_submission(plaintext, "")?,
    )
    .await?;
    ensure!(
        refused.0 == StatusCode::CONFLICT
            && refused.1["reason_code"].as_str() == Some("mls_activation_required"),
        "plaintext after Genesis was not mls_activation_required: {:?}",
        refused
    );
    ensure!(
        activation_durable_cut(&database_url, &realm_id).await? == before_refusal,
        "plaintext after Realm Genesis changed accepted durable state"
    );
    assert_second_genesis_refused(&alice, &genesis, &genesis_public, &database_url).await?;

    let base = super::agent_runtime_live::current_group(&alice.client, &scope).await?;
    ensure!(base.genesis_event_ref == genesis.event_id);
    let (claimed, first_bytes, first_request) = super::cross_station_mls_welcome::claim_first_leaf(
        &alice, station, station, &bob, &base, &bob_join,
    )
    .await?;
    ensure!(
        claimed.claims.len() == 1 && published.contains(&claimed.claims[0].keypackage_ref),
        "the claim did not select exactly one published KeyPackage: {claimed:?}"
    );
    let claim = claimed.claims[0].clone();
    ensure!(
        claim.actor_id == bob.actor
            && claim.endpoint.device_id() == Some(&bob.device)
            && claim.authorization_event_id == bob.authorize_event_id
            && claim.endpoint.agent_verification_method().is_none(),
        "the claim record does not carry the exact device-branch owner: {claim:?}"
    );

    let (status, replay_bytes) = post_claim(&alice.client, &first_request).await?;
    ensure!(
        status == StatusCode::OK && json_equal(&replay_bytes, &first_bytes)?,
        "the exact claim replay did not return the stored outcome: {status} {}",
        String::from_utf8_lossy(&replay_bytes)
    );

    // Claim read (device-lifecycle §9 `claims/query`): only the claimed
    // endpoint reads the original outcome; the requester sees the same
    // `keypackage_unknown` as for an unknown id.
    let query = KeyPackagesClaimQueryRequestBody {
        claim_id: arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
    };
    let (status, read_bytes) = post_bytes_at(
        &bob.client,
        "/_arkret/self/keys/keypackage-claims/resolve",
        &query,
    )
    .await?;
    ensure!(
        status == StatusCode::OK && json_equal(&read_bytes, &first_bytes)?,
        "the claimed endpoint did not read the original claim outcome: {status}"
    );
    for (reader, body) in [
        (&alice, query.clone()),
        (
            &bob,
            KeyPackagesClaimQueryRequestBody {
                claim_id: arkret_wire::KeypackageClaimId::new(
                    "ak:keypackage_claim:01904100-0000-7000-8000-00000000c1a1".to_owned(),
                )?,
            },
        ),
    ] {
        let (status, refused) = post_bytes_at(
            &reader.client,
            "/_arkret/self/keys/keypackage-claims/resolve",
            &body,
        )
        .await?;
        ensure!(
            status == StatusCode::NOT_FOUND
                && claim_problem(status, &refused)? == arkret_wire::ReasonCode::KEYPACKAGE_UNKNOWN,
            "a claim read outside the claimed endpoint was not keypackage_unknown: {status}"
        );
    }

    let mut conflicting = first_request.clone();
    conflicting.expires_at -= jiff::SignedDuration::from_secs(1);
    sign_device_claim(&alice, &mut conflicting)?;
    let (status, conflict_bytes) = post_claim(&alice.client, &conflicting).await?;
    ensure!(
        status == StatusCode::CONFLICT && problem_type(&conflict_bytes)? == "duplicate_conflict",
        "reusing claim_request_token with another digest was not duplicate_conflict: {status} {}",
        String::from_utf8_lossy(&conflict_bytes)
    );
    // A different request ID cannot spend this member's first-leaf slot again.
    let inventory = upload_durable_cut(&database_url).await?;
    let mut fresh = first_request.clone();
    fresh.claim_request_token =
        arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode([0x32; 16]))
            .map_err(anyhow::Error::msg)?;
    sign_device_claim(&alice, &mut fresh)?;
    let (status, fresh_bytes) = post_claim(&alice.client, &fresh).await?;
    ensure!(
        status == StatusCode::BAD_REQUEST
            && claim_problem(status, &fresh_bytes)? == arkret_wire::ReasonCode::CLAIM_FAILED,
        "another claim for the occupied first-leaf slot returned {status} {}",
        String::from_utf8_lossy(&fresh_bytes)
    );
    ensure!(
        upload_durable_cut(&database_url).await?["mls_key_packages"]
            == inventory["mls_key_packages"]
    );

    // Add Bob: one inline Add Commit carrying the Welcome that names the claim.
    let add_binding =
        MlsGovernanceBindingPayload::new(scope.clone(), Some(genesis.event_id.clone()), 0, 1, 0)?;
    let claimed_record = claimed_keypackage_record(&claim, &bob)?;
    let add = alice_group.add_member_with_governance_binding(&claimed_record, &add_binding)?;
    let (commit_payload, material) =
        crate::scenarios::mls_lifecycle_live::commit_payload_with_public_material(
            &alice_group,
            genesis.event_id.clone(),
            0,
            &add.commit,
            add_binding,
        )?;
    let commit_event = alice
        .client
        .author_event(
            realm_id.as_str(),
            EventKind::MlsCommit.as_str(),
            canonical(serde_json::to_value(&commit_payload)?)?,
        )
        .await?;
    let welcome = signed_welcome(&alice, &commit_event, &bob, &add.welcome)?;
    let submission = SelfAuthoritySubmitRequestBody::MlsCommit(MlsCommitSubmission {
        mls_group_state_material: Some(material.clone()),
        approval_signatures: None,

        recovery_source: None,

        commit_event: commit_event.clone(),
        welcomes: vec![welcome.clone()],
        idempotency_key: arkret_wire::UuidV7::new(fresh_uuid_v7().parse()?)?,
    });
    submission.validate()?;
    let (status, outcome) = post_mls_with_exact_retry(&alice.client, &submission).await?;
    ensure!(
        status == StatusCode::OK,
        "the Add Commit with its Welcome was not admitted: {status} {outcome}"
    );
    let outcome: AuthoritySubmitResponseBody = serde_json::from_value(outcome)?;
    ensure!(
        matches!(
            &outcome,
            AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Committed | AuthorityCommitStatus::Duplicate,
                commit,
            } if commit.event_ref == commit_event.event_id
        ),
        "the Add Commit was not committed: {outcome:?}"
    );
    let accepted_commit = accepted_full_view(&alice.client, &commit_event.event_id).await?;
    let base = arkret_wire::MlsGroupValue {
        effective_scope: scope.clone(),
        genesis_event_ref: genesis.event_id.clone(),
        cipher_suite: arkret_wire::NonEmptyString::new(
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
        )
        .unwrap(),
        current_mls_commit_event_ref: genesis.event_id.clone(),
        epoch: 0,
        current_key_access_revision: 0,
        covered_key_access_revision: 0,
        public_tree_ref: arkret_wire::BlobRef::new(tree_ref.clone())?,
    };
    ensure!(
        alice_group.install_accepted_commit(&accepted_commit, &base)? == 1,
        "Alice did not install her accepted Add Commit"
    );

    // Bob reads the Welcome from his own recipient queue and joins from it.
    let (queued, acknowledgement_token) = recipient_welcomes(&bob.client).await?;
    ensure!(
        queued == vec![welcome.clone()],
        "Bob's recipient queue does not hold exactly the admitted Welcome: {queued:?}"
    );
    let mut bob_group = ArkretMlsGroup::join_from_verified_welcome_delivery(
        bob_identity,
        &welcome,
        &accepted_commit,
    )?;
    ensure!(bob_group.epoch() == 1, "Bob did not join at epoch 1");
    crate::scenarios::message_mls_cross_station_live::install_bindings(
        &mut alice_group,
        &[&alice, &bob],
    )
    .await?;
    crate::scenarios::message_mls_cross_station_live::install_bindings(
        &mut bob_group,
        &[&alice, &bob],
    )
    .await?;

    bob.client
        .post("/_arkret/self/device-messages/ack")
        .canonical_json(&DeviceMessagesAcknowledgementRequestBody {
            acknowledged_indices: vec![0],
            acknowledgement_token,
        })?
        .send()
        .await?
        .error_for_status()?;

    // Consume after the durable group state and the ACK (the
    // Station compares the receipt with the claim's Welcome binding, never
    // the queue row). A binding mismatch must never consume the claim.
    let bob_signer = bob.mls_identity().await?;
    let consume = |welcome_digest: arkret_wire::Hash, mls_epoch: u64| -> Result<_> {
        let receipt = arkret_models_crypto::RecipientMlsDurableReceipt {
            claim_id: arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,

            domain: arkret_wire::NonEmptyString::new(
                arkret_wire::DomainSeparationId::MLS_RECIPIENT_DURABLE_RECEIPT_V1.to_owned(),
            )
            .map_err(anyhow::Error::msg)?,
            claim_request_token: first_request.claim_request_token.clone(),
            keypackage_ref: arkret_wire::NonEmptyString::new(claim.keypackage_ref.clone())
                .map_err(anyhow::Error::msg)?,
            recipient_actor_id: arkret_wire::ActorId::account(bob.account.clone()),
            recipient_endpoint: arkret_wire::EndpointId::Device {
                device_id: bob.device.clone(),
            },
            authorization_event_id: claim.authorization_event_id.clone(),
            recipient_id: station.service_id().clone(),
            effective_scope: arkret_wire::ScopeRef::realm(realm_id.clone()),
            mls_epoch,
            welcome_ref: welcome.welcome_id.clone(),
            welcome_digest,
            durable_at: arkret_canonical::Timestamp::now(),
            signature: arkret_models_crypto::KeyOperationSignature {
                kid: arkret_wire::NonEmptyString::new(bob.method.to_string())
                    .map_err(anyhow::Error::msg)?,
                signature_algorithm: None,
                signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                    .map_err(anyhow::Error::msg)?,
            },
        };
        let receipt = bob_signer.sign_recipient_mls_durable_receipt(receipt)?;
        Ok(bob_signer.signed_key_packages_consume_request(
            arkret_wire::KeypackageClaimId::new(claim.claim_id.clone())?,
            receipt,
        )?)
    };
    let digest = welcome.durable_receipt_digest()?;
    for (name, tampered) in [
        (
            "welcome_digest",
            consume(
                arkret_wire::Hash::new(format!("sha256:{}", "7".repeat(64)))?,
                1,
            )?,
        ),
        ("mls_epoch", consume(digest.clone(), 2)?),
    ] {
        let (status, refusal) = post_json_at(
            &bob.client,
            "/_arkret/self/keys/keypackages/consume",
            &tampered,
        )
        .await?;
        let problem: arkret_wire::Problem = serde_json::from_value(refusal)?;
        ensure!(
            status == StatusCode::CONFLICT
                && problem.status == 409
                && problem.code() == "failed_precondition"
                && problem.diagnostic_code()
                    == arkret_wire::ReasonCode::KEYPACKAGE_WELCOME_BINDING_MISMATCH,
            "tampered {name} did not produce the registered Welcome mismatch: {status} {}",
            problem.diagnostic_code()
        );
    }
    let changed = consume(digest.clone(), 2)?;
    let exact = consume(digest, 1)?;
    let (status, consumed) = post_bytes_at(
        &bob.client,
        "/_arkret/self/keys/keypackages/consume",
        &exact,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "the exact consume was not admitted: {status} {}",
        String::from_utf8_lossy(&consumed)
    );
    let outcome: arkret_models_crypto::KeyPackagesConsumeResponseBody =
        serde_json::from_slice(&consumed)?;
    let receipt = outcome
        .consume_receipt
        .reconstruct(exact.clone())
        .map_err(anyhow::Error::msg)?;
    ensure!(
        receipt.recipient_durable_receipt.claim_id.as_str() == claim.claim_id,
        "the consume receipt names another claim"
    );
    let (status, refusal) = post_bytes_at(
        &bob.client,
        "/_arkret/self/keys/keypackages/consume",
        &changed,
    )
    .await?;
    let problem: arkret_wire::Problem = serde_json::from_slice(&refusal)?;
    ensure!(
        status == StatusCode::CONFLICT
            && problem.status == 409
            && problem.code() == "duplicate_conflict"
            && problem.diagnostic_code() == arkret_wire::ReasonCode::KEYPACKAGE_ALREADY_CONSUMED,
        "changed receipt after consume did not preserve the original winner"
    );
    let (status, replayed) = post_bytes_at(
        &bob.client,
        "/_arkret/self/keys/keypackages/consume",
        &exact,
    )
    .await?;
    ensure!(
        status == StatusCode::OK && replayed == consumed,
        "the exact consume replay did not return the first receipt: {status}"
    );

    verify_first_message_after_add(
        &alice,
        &realm_id,
        &commit_event.event_id,
        &mut alice_group,
        &mut bob_group,
    )
    .await?;

    let api_restart_probe = if let Some(case) = api_case {
        Box::pin(super::api_mls_migrations::exercise(
            case,
            &alice,
            &bob,
            station,
            native
                .as_ref()
                .context("API migration requires the actual issuer")?,
            &realm_id,
            &strand_id,
            &commit_event.event_id,
            &mut alice_group,
            &mut bob_group,
        ))
        .await?
    } else {
        None
    };

    if let Some(client) = private_join {
        let provisioner = native
            .as_ref()
            .context("private join requires a native issuer")?;
        let target = Member::provision_native(
            station,
            provisioner,
            "private-join-target",
            "ak:device:01904100-0000-7000-8000-000000002207",
        )
        .await?;
        return client
            .join(PrivateJoinFixture {
                station,
                committer: &alice,
                target: &target,
                executor: &bob,
                realm: &realm_id,
                group_event: &commit_event.event_id,
                group: &alice_group,
            })
            .await;
    }

    if observer
        .and_then(|observer| observer.media_token_ttl_seconds())
        .is_some()
    {
        crate::scenarios::mimi_facade_live::verify_consent_identifier_exclusions(
            &bob,
            &alice.actor,
            station,
        )
        .await?;
    }
    if let Some(path) = &invite_probe {
        crate::scenarios::invite_service_fanout_live::verify_consent_delivery_race(
            &alice, &bob, &realm_id, path,
        )
        .await?;
    }
    if let Some(observer) = observer {
        observer
            .observe_ordinary_call_invite(
                &alice,
                &bob,
                station,
                &realm_id,
                &commit_event.event_id,
                &mut alice_group,
                &bob_group,
                observe_receipt,
            )
            .await?;
    }

    if let Some(probe) = genesis_observer {
        // The Call has its own group and creator authority on the same
        // parent stream. Re-read both winning originals after this restart.
        crate::harness::heap_future(|| {
            super::call_recording_live::observe_call_genesis(
                &alice,
                &realm_id,
                probe,
                &database_url,
            )
        })
        .await?;
    }

    // Restart: the claim ledger replays byte-identically and the ACKed
    // Welcome is gone.
    group.server_mut(0).restart_external_process().await?;
    if let Some(probe) = &api_restart_probe {
        probe.verify(&alice, &bob).await?;
    }
    if let Some(observer) = observer {
        observer.after_station_restart(&bob).await?;
        if observer.verify_service_signer_rotation() {
            let (seed, _) =
                crate::harness::test_service_signing_key("consent-accepted-roster-rotation");
            group
                .server_mut(0)
                .restart_external_process_with_station_signing_key(&seed)
                .await?;
            observer.after_station_restart(&bob).await?;
        }
    }
    if let Some(probe) = genesis_observer {
        probe.after_restart(&alice).await?;
    }
    let (status, restarted_replay) = post_claim(&alice.client, &first_request).await?;
    ensure!(
        status == StatusCode::OK && json_equal(&restarted_replay, &first_bytes)?,
        "the claim ledger did not replay its stored outcome after restart: {status} {}",
        String::from_utf8_lossy(&restarted_replay)
    );
    let (after_restart, _) = recipient_welcomes(&bob.client).await?;
    ensure!(
        after_restart.is_empty(),
        "the ACKed Welcome was delivered again after restart: {after_restart:?}"
    );
    if let Some((revoked_target, last_resort_target)) = &recovery_targets {
        expired_claim_recovery_matrix(
            &mut group,
            &alice,
            &bob,
            &realm_id,
            &base,
            &bob_join,
            &commit_event.event_id,
            revoked_target,
            last_resort_target,
            &first_request,
            &first_bytes,
            &database_url,
        )
        .await?;
    }
    Ok(())
}

/// Exercise the registered HTTP parser and signature verifier with otherwise
/// valid, authorized material before installing any KeyPackage in the pool.
pub(crate) async fn assert_closed_upload_boundary(
    client: &crate::harness::TestActorClient,
    upload: &arkret_models_crypto::KeyPackagesUploadRequestBody,
    key: &SigningKey,
    database_url: &str,
) -> Result<arkret_models_crypto::KeyPackagesUploadRequestBody> {
    let original = serde_json::to_value(upload)?;
    let before = upload_durable_cut(database_url).await?;
    let mut negatives = Vec::new();
    for field in [
        "endpoint",
        "device_id",
        "agent_verification_method",
        "agent_key_authorize_event_id",
        "expires_at",
        "strand_id",
        "mls_group_id",
    ] {
        let mut candidate = original.clone();
        candidate[field] = Value::Null;
        negatives.push((format!("null_{field}"), candidate));
    }
    let mut mixed = original.clone();
    mixed["device_id"] = json!(BOB_DEVICE);
    mixed["agent_verification_method"] =
        json!("did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH#runtime");
    mixed["agent_key_authorize_event_id"] =
        json!("ak:event:ARELvWOpF6BRrks3DlbQy-9XIE6aAQQumDQp7fA4ApeM");
    negatives.push(("mixed_authority".to_owned(), mixed));
    let mut no_endpoint = original.clone();
    no_endpoint.as_object_mut().unwrap().remove("endpoint");
    negatives.push(("missing_endpoint".to_owned(), no_endpoint));
    for algorithm in [Value::Null, json!("EdDSA")] {
        let mut candidate = original.clone();
        candidate["endpoint_signature"]["signature_algorithm"] = algorithm;
        negatives.push(("invalid_signature_algorithm".to_owned(), candidate));
    }
    let mut candidate = original.clone();
    candidate["endpoint_signature"]["signature_algorithm"] = json!("Ed25519");
    negatives.push(("redundant_signature_algorithm".to_owned(), candidate));
    let mut candidate = original.clone();
    candidate["principal_id"] = json!(upload.actor_id.signing_principal_id().unwrap());
    negatives.push(("redundant_upload_principal".to_owned(), candidate));
    let mut candidate = original.clone();
    let mut raw = arkret_canonical::base64url_decode(upload.keypackages[0].keypackage.as_str())?;
    let leaf = arkret::mls::author_leaf_from_key_package_bytes(&raw, 0)?;
    ensure!(leaf.signature_key.as_slice() == key.verifying_key().as_bytes());
    *raw.last_mut().context("empty signed KeyPackage")? ^= 1;
    candidate["keypackages"][0]["keypackage"] = json!(arkret_canonical::base64url_encode(&raw));
    candidate["keypackages"][0]["keypackage_ref"] = json!(arkret_canonical::sha256_digest(&raw));
    negatives.push((
        "invalid_rfc_signature_with_recomputed_hash".into(),
        candidate,
    ));
    let mut mismatched = original.clone();
    mismatched["endpoint_auth_bundles"][0]["endpoint_bundle_ref"] =
        json!("ak:endpoint_bundle:AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    negatives.push(("mismatched_endpoint_authorization".into(), mismatched));
    let mut duplicate = original.clone();
    let first = duplicate["endpoint_auth_bundles"][0].clone();
    duplicate["endpoint_auth_bundles"]
        .as_array_mut()
        .unwrap()
        .push(first);
    negatives.push(("duplicate_endpoint_authorization".into(), duplicate));
    let mut wrong_station = upload.clone();
    wrong_station.actor_id = ActorId::account(AccountId::new(
        upload.actor_id.signing_principal_id().unwrap().clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:another-station.example")?,
    ));
    negatives.push((
        "wrong_station".to_owned(),
        serde_json::to_value(wrong_station)?,
    ));
    for (name, candidate) in negatives {
        let response = client
            .post("/_arkret/self/keys/keypackages/upload")
            .header("content-type", "application/json")
            .body(arkret_canonical::canonical_json_bytes(&candidate)?)
            .send()
            .await?;
        let status = response.status();
        let detail = response.text().await?;
        ensure!(
            matches!(
                status,
                StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
            ),
            "{name} was not refused at upload admission: {status} {detail}"
        );
        ensure!(
            upload_durable_cut(database_url).await? == before,
            "{name} wrote durable state"
        );
    }
    // The owning Station resolves the current bundle from its own directory.
    // Signed KeyPackages must retain their exact bundle references even when
    // the optional transport dictionary is omitted.
    let mut cached = upload.clone();
    cached.endpoint_auth_bundles.clear();
    Ok(cached)
}

#[allow(clippy::too_many_arguments)]
async fn expired_claim_recovery_matrix(
    group: &mut LifecycleStations,
    requester: &Member,
    target: &Member,
    realm: &RealmId,
    base: &arkret_wire::MlsGroupValue,
    target_join: &arkret_wire::StreamCommit,
    accepted_add: &EventId,
    revoked_endpoint: &(Member, arkret_wire::StreamCommit),
    last_resort_agent: &super::agent_runtime_live::AgentRuntimeSession,
    consumed_request: &KeyPackagesClaimRequestBody,
    consumed_bytes: &[u8],
    database_url: &str,
) -> Result<()> {
    use super::cross_station_mls_welcome::{authorize_leaf_request, publish_package};
    let (revoked_member, revoked_join) = revoked_endpoint;
    let mls_group = consumed_request.mls_group_id.as_str();
    for member in [target, revoked_member] {
        let identity = member.mls_identity().await?;
        let package = identity.key_package_record()?;
        publish_package(member, &identity, package).await?;
    }
    let signed_request = |member, join, id, lifetime, replaced_leaf| -> Result<_> {
        let mut request = claim_request(
            requester,
            group.server(0),
            member,
            realm,
            mls_group,
            id,
            lifetime,
        )?;
        authorize_leaf_request(&mut request, requester, member, base, join, replaced_leaf)?;
        Ok(request)
    };
    let expired_request = signed_request(
        target,
        target_join,
        [0x71; 16],
        jiff::SignedDuration::from_secs(3),
        Some(arkret_wire::MlsReplacedLeaf {
            commit_event_ref: accepted_add.clone(),
            consumed_proposal_ordinal: Some(0),
        }),
    )?;
    let revoked_request = signed_request(
        revoked_member,
        revoked_join,
        [0x72; 16],
        jiff::SignedDuration::from_mins(4),
        None,
    )?;
    let (status, expired_bytes) = post_claim(&requester.client, &expired_request).await?;
    ensure!(
        status == StatusCode::OK,
        "initial short claim: {status} {}",
        String::from_utf8_lossy(&expired_bytes)
    );
    let (status, revoked_bytes) = post_claim(&requester.client, &revoked_request).await?;
    ensure!(
        status == StatusCode::OK,
        "initial revoked claim: {status} {}",
        String::from_utf8_lossy(&revoked_bytes)
    );
    let revoked: KeyPackagesClaimResponseBody = serde_json::from_slice(&revoked_bytes)?;
    let unsigned = arkret_models_crypto::KeyPackagesRevokeRequestBody {
        keypackage_refs: vec![revoked.claims[0].keypackage_ref.clone()],
        endpoint: arkret_wire::EndpointId::Device {
            device_id: revoked_member.device.clone(),
        },
        agent_key_authorize_event_id: None,
        reason: None,
    };
    let (status, bytes) = post_bytes_at(
        &revoked_member.client,
        "/_arkret/self/keys/keypackages/revoke",
        &unsigned,
    )
    .await?;
    ensure!(
        status == StatusCode::CONFLICT
            && serde_json::from_slice::<Value>(&bytes)?["type"]
                == "https://arkret.org/problems/failed_precondition",
        "publisher cannot revoke an outstanding single-use claim: {status} {}",
        String::from_utf8_lossy(&bytes)
    );

    // A Human first-leaf or replacement grant permits only a single-use package.
    // The independently joined Agent has an authorized reusable package.
    let identity = ArkretMlsIdentity::new_agent(
        ActorId::account(last_resort_agent.agent_account.clone()),
        last_resort_agent.verification_method.clone(),
        last_resort_agent.key_authorization.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(last_resort_agent.runtime_key.clone()),
    )?
    .with_endpoint_auth_bundle(last_resort_agent.endpoint_bundle.clone())?;
    let package = identity.last_resort_key_package_record()?;
    let upload = identity.signed_key_packages_upload_request(
        std::slice::from_ref(&package),
        last_resort_agent.verification_method.as_str(),
    )?;
    let uploaded: KeyPackagesUploadResponseBody = serde_json::from_value(
        expect_json(
            last_resort_agent
                .runtime
                .post("/_arkret/self/keys/keypackages/upload")
                .header("content-type", "application/json")
                .body(arkret_canonical::canonical_json_bytes(&upload)?),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        uploaded.accepted_count == 1,
        "Agent reusable package upload: {uploaded:?}"
    );
    let mut last_resort_request = claim_request(
        requester,
        group.server(0),
        target,
        realm,
        mls_group,
        [0x74; 16],
        jiff::SignedDuration::from_secs(3),
    )?;
    last_resort_request.target_account_id = None;
    last_resort_request.target_device_ids.clear();
    last_resort_request.target_agent_account_id = Some(last_resort_agent.agent_account.clone());
    last_resort_request.target_agent_verification_method =
        Some(last_resort_agent.verification_method.clone());
    last_resort_request.target_agent_key_authorize_event_id =
        Some(last_resort_agent.key_authorization.clone());
    last_resort_request.last_resort_allowed = Some(true);
    sign_device_claim(requester, &mut last_resort_request)?;
    let (status, last_resort_bytes) = post_claim(&requester.client, &last_resort_request).await?;
    ensure!(
        status == StatusCode::OK,
        "real last-resort claim: {status} {}",
        String::from_utf8_lossy(&last_resort_bytes)
    );
    let last_resort: KeyPackagesClaimResponseBody = serde_json::from_slice(&last_resort_bytes)?;
    ensure!(
        last_resort.claims.len() == 1
            && last_resort.claims[0].last_resort == Some(true)
            && last_resort.claims[0].keypackage_ref == package.keypackage_ref.as_str(),
        "last-resort claim selected ordinary inventory"
    );

    let unused = identity.key_package_record()?;
    let upload_single = identity.signed_key_packages_upload_request(
        std::slice::from_ref(&unused),
        last_resort_agent.verification_method.as_str(),
    )?;
    let (status, bytes) = post_bytes_at(
        &last_resort_agent.runtime,
        "/_arkret/self/keys/keypackages/upload",
        &upload_single,
    )
    .await?;
    ensure!(
        status == StatusCode::OK,
        "Agent single-use upload failed: {status} {}",
        String::from_utf8_lossy(&bytes)
    );
    let single_receipt: KeyPackagesUploadResponseBody = serde_json::from_slice(&bytes)?;
    single_receipt
        .validate_for_request(&upload_single)
        .map_err(anyhow::Error::msg)?;

    let path = "/_arkret/self/keys/keypackages/revoke";
    let single = arkret_models_crypto::KeyPackagesRevokeRequestBody {
        keypackage_refs: vec![unused.keypackage_ref.to_string()],
        endpoint: upload.endpoint.clone(),
        agent_key_authorize_event_id: upload.agent_key_authorize_event_id.clone(),
        reason: None,
    };
    let mut stale = single.clone();
    stale.agent_key_authorize_event_id = Some(last_resort_agent.delegation.clone());
    let mut mixed = single.clone();
    mixed.keypackage_refs.extend(unsigned_refs(&revoked));
    let mut wrong_method = single.clone();
    wrong_method.endpoint = arkret_wire::EndpointId::AgentRuntime {
        verification_method: arkret_wire::DidUrl::new(format!(
            "{}#another-runtime",
            last_resort_agent.agent_did
        ))
        .map_err(anyhow::Error::msg)?,
    };
    let before = upload_durable_cut(database_url).await?;
    for rejected in [&stale, &wrong_method, &mixed] {
        let (status, bytes) = post_bytes_at(&last_resort_agent.runtime, path, rejected).await?;
        ensure!(
            status == StatusCode::FORBIDDEN
                && serde_json::from_slice::<Value>(&bytes)?["type"]
                    == "https://arkret.org/problems/capability_denied",
            "Agent revoke did not reject a mismatched authority or mixed batch: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
    }
    let after = upload_durable_cut(database_url).await?;
    for key in ["mls_key_packages", "mls_keypackage_revocations"] {
        ensure!(before[key] == after[key], "refused revoke mutated {key}");
    }

    let reusable = arkret_models_crypto::KeyPackagesRevokeRequestBody {
        keypackage_refs: unsigned_refs(&last_resort),
        ..single.clone()
    };
    for revoke in [&single, &reusable] {
        let before = upload_durable_cut(database_url).await?;
        let receipts = before["mls_keypackage_revocations"]
            .as_array()
            .context("revoke receipts")?
            .len();
        let mut original = None;
        for _ in 0..2 {
            let (status, bytes) = post_bytes_at(&last_resort_agent.runtime, path, revoke).await?;
            ensure!(
                status == StatusCode::OK,
                "Agent revoke failed: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            let receipt: arkret_models_crypto::KeyPackagesRevokeResponseBody =
                serde_json::from_slice(&bytes)?;
            ensure!(
                receipt.revoked_keypackage_digests == revoke.keypackage_refs
                    && receipt.failures.is_empty(),
                "Agent revoke receipt does not cover the original package"
            );
            if let Some(previous) = original.replace(bytes.clone()) {
                ensure!(
                    previous == bytes,
                    "Agent revoke replay differs from the original response"
                );
            }
            let after = upload_durable_cut(database_url).await?;
            ensure!(
                after["mls_keypackage_revocations"]
                    .as_array()
                    .context("revoke receipts")?
                    .len()
                    == receipts + 1,
                "Agent revoke did not persist exactly one receipt"
            );
            ensure!(
                after["mls_key_packages"]
                    .as_array()
                    .context("KeyPackage inventory")?
                    .iter()
                    .any(|row| row["keypackage_ref"] == revoke.keypackage_refs[0]
                        && row["claimed_by_mls_group_id"] == "revoked"),
                "Agent revoke did not close publication to new claims"
            );
        }
    }

    // Wait for real signed deadlines; no mutation of signed bytes, ledger TTL,
    // database clocks or authorization expiry is used to simulate recovery.
    let deadline = consumed_request
        .expires_at
        .max(revoked_request.expires_at)
        .max(last_resort_request.expires_at)
        + jiff::SignedDuration::from_millis(100);
    eprintln!("[keypackage-recovery] phase=await_original_expiry deadline={deadline}");
    while arkret_canonical::Timestamp::now() < deadline {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let cases = [
        ("consumed", "consumed", consumed_request, consumed_bytes),
        (
            "expired_last_resort",
            "expired",
            &last_resort_request,
            last_resort_bytes.as_slice(),
        ),
        (
            "expired_single_use_without_finality",
            "claimed",
            &expired_request,
            expired_bytes.as_slice(),
        ),
        (
            "publisher_revoke_refused",
            "claimed",
            &revoked_request,
            revoked_bytes.as_slice(),
        ),
    ];
    for cold in [false, true] {
        if cold {
            group.server_mut(0).restart_external_process().await?;
        }
        for (label, expected_state, request, original) in cases {
            let (status, bytes) = post_claim(&requester.client, request).await?;
            ensure!(
                status == StatusCode::OK && json_equal(&bytes, original)?,
                "{expected_state} expired exact recovery cold={cold}: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            let before = upload_durable_cut(database_url).await?;
            let row = before["peer_keypackage_claims"]
                .as_array()
                .context("ledger snapshot")?
                .iter()
                .find(|row| row["claim_request_token"] == request.claim_request_token.as_str())
                .context("original durable ledger")?;
            ensure!(
                row["state"] == expected_state,
                "recovery changed terminal state: {row}"
            );
            if label == "expired_single_use_without_finality" {
                ensure!(
                    row["terminal_receipt"].is_null()
                        && request.expires_at <= arkret_canonical::Timestamp::now()
                );
            }
            ensure!(
                row["outcome"] == serde_json::from_slice::<Value>(original)?,
                "stored outcome changed"
            );
            let (status, bytes) = post_claim(&requester.client, request).await?;
            ensure!(
                status == StatusCode::OK && json_equal(&bytes, original)?,
                "second recovery: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            ensure!(
                upload_durable_cut(database_url).await? == before,
                "{expected_state} recovery wrote durable state"
            );
            eprintln!(
                "[keypackage-recovery] case={label} state={expected_state} cold={cold} exact_outcome=true zero_writes=true"
            );
        }
        let mut negatives = Vec::new();
        let request = claim_request(
            requester,
            group.server(0),
            target,
            realm,
            mls_group,
            [0x7a; 16],
            jiff::SignedDuration::from_mins(6),
        )?;
        negatives.push(("over_five_minute_window", request, "schema_violation"));
        let unknown_realm = RealmId::from_event_id(&EventId::from_digest(
            arkret_canonical::DigestSuite::Sha256,
            [0x7b; 32],
        ));
        let unknown_group = ScopeRef::Realm {
            realm_id: unknown_realm.clone(),
        }
        .canonical_mls_group_id()?;
        let request = claim_request(
            requester,
            group.server(0),
            target,
            &unknown_realm,
            unknown_group.as_str(),
            [0x7c; 16],
            jiff::SignedDuration::from_mins(4),
        )?;
        negatives.push((
            "new_request_without_current_membership",
            request,
            "claim_failed",
        ));
        let mut request = consumed_request.clone();
        request.claim_request_token = arkret_wire::Base64UrlString::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x79; 16]),
        )
        .map_err(anyhow::Error::msg)?;
        resign_claim(requester, &mut request)?;
        negatives.push(("unknown_expired", request, "schema_violation"));
        let mut request = consumed_request.clone();
        request.expires_at -= jiff::SignedDuration::from_secs(1);
        resign_claim(requester, &mut request)?;
        negatives.push(("different_digest", request, "duplicate_conflict"));
        let mut request = consumed_request.clone();
        request.service_binding.source_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:foreign.example")?;
        resign_claim(requester, &mut request)?;
        negatives.push(("wrong_source", request, "schema_violation"));
        let mut request = consumed_request.clone();
        request.requester_account_id.as_mut().unwrap().station_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:foreign.example")?;
        resign_claim(requester, &mut request)?;
        negatives.push(("wrong_account", request, "capability_denied"));
        let mut request = consumed_request.clone();
        if let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device {
            requester_device_id,
            ..
        } = &mut request.requester_authorization
        {
            *requester_device_id = target.device.clone();
        }
        resign_claim(requester, &mut request)?;
        // The changed device no longer matches the signed leaf allocation.
        negatives.push((
            "device_differs_from_leaf_grant",
            request,
            "schema_violation",
        ));
        for (label, request, expected_problem) in negatives {
            let before = upload_durable_cut(database_url).await?;
            let (status, bytes) = post_claim(&requester.client, &request).await?;
            ensure!(
                !status.is_success() && claim_problem(status, &bytes)? == expected_problem,
                "{label} cold={cold}: {status} {}",
                String::from_utf8_lossy(&bytes)
            );
            ensure!(
                upload_durable_cut(database_url).await? == before,
                "{label} wrote durable state"
            );
            eprintln!(
                "[keypackage-recovery] case={label} cold={cold} status={status} problem={}",
                String::from_utf8_lossy(&bytes)
            );
        }
        let before = upload_durable_cut(database_url).await?;
        let (status, bytes) = post_claim(&target.client, consumed_request).await?;
        ensure!(
            !status.is_success() && problem_type(&bytes)? == "capability_denied",
            "wrong session: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        ensure!(
            upload_durable_cut(database_url).await? == before,
            "wrong session wrote durable state"
        );

        // A missing durable ledger must fail closed, never fall back to another
        // claim. This fault is confined to this isolated test database.
        execute_recovery_sql(
            database_url,
            "ALTER TABLE peer_keypackage_claims RENAME TO unavailable_claim_ledger",
        )
        .await?;
        let unavailable = post_claim(&requester.client, consumed_request).await;
        execute_recovery_sql(
            database_url,
            "ALTER TABLE unavailable_claim_ledger RENAME TO peer_keypackage_claims",
        )
        .await?;
        let (status, bytes) = unavailable?;
        ensure!(
            status.is_server_error(),
            "ledger unavailable: {status} {}",
            String::from_utf8_lossy(&bytes)
        );
        ensure!(
            upload_durable_cut(database_url).await? == before,
            "ledger failure wrote durable state"
        );
        eprintln!(
            "[keypackage-recovery] case=ledger_unavailable cold={cold} status={status} problem={}",
            String::from_utf8_lossy(&bytes)
        );
    }
    Ok(())
}

fn unsigned_refs(outcome: &KeyPackagesClaimResponseBody) -> Vec<String> {
    outcome
        .claims
        .iter()
        .map(|claim| claim.keypackage_ref.clone())
        .collect()
}

pub(crate) fn resign_claim(
    requester: &Member,
    body: &mut KeyPackagesClaimRequestBody,
) -> Result<()> {
    let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &body.unsigned_request(),
        &body.service_binding,
        &body.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut body.requester_authorization
    else {
        bail!("device fixture required");
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(requester.key.sign(&bytes).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    Ok(())
}

async fn execute_recovery_sql(database_url: &str, sql: &str) -> Result<()> {
    let database_url = database_url.to_owned();
    let sql = sql.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        postgres::Client::connect(&database_url, postgres::NoTls)?.batch_execute(&sql)?;
        Ok(())
    })
    .await?
}

pub(crate) async fn upload_durable_cut(database_url: &str) -> Result<Value> {
    let database_url = database_url.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut database = postgres::Client::connect(&database_url, postgres::NoTls)?;
        Ok(database.query_one("SELECT jsonb_build_object('mls_keypackage_revocations', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM mls_keypackage_revocations t), 'mls_key_packages', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM mls_key_packages t), 'peer_keypackage_claims', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM peer_keypackage_claims t), 'keypackage_claim_welcome_bindings', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM keypackage_claim_welcome_bindings t), 'mls_welcome_deliveries', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM mls_welcome_deliveries t), 'device_messages', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM device_messages t), 'device_message_ack_tokens', (SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)), '[]'::jsonb) FROM device_message_ack_tokens t))", &[])?.get(0))
    }).await?
}

/// A self claim for one of `target`'s device KeyPackages, signed by the
/// requester's device over the exact request and service binding.
fn claim_request(
    requester: &Member,
    station: &ArkretServer,
    target: &Member,
    realm_id: &RealmId,
    mls_group_id: &str,
    claim_request_token: [u8; 16],
    lifetime: jiff::SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    claim_request_between(
        requester,
        station,
        station,
        target,
        realm_id,
        mls_group_id,
        claim_request_token,
        lifetime,
    )
}

/// A self claim at the requester's `source` Station for one of `target`'s
/// device KeyPackages held by `destination`, the target's own Station.
#[allow(clippy::too_many_arguments)]
pub fn claim_request_between(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    target: &Member,
    realm_id: &RealmId,
    mls_group_id: &str,
    claim_request_token: [u8; 16],
    lifetime: jiff::SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    claim_request_to(
        requester,
        source,
        destination,
        (&target.account, &target.device),
        realm_id,
        mls_group_id,
        claim_request_token,
        lifetime,
    )
}

/// [`claim_request_between`] for an exact `(AccountId, device)` target that
/// need not be a provisioned member.
#[allow(clippy::too_many_arguments)]
pub fn claim_request_to(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    (target_account, target_device): (&AccountId, &DeviceId),
    realm_id: &RealmId,
    mls_group_id: &str,
    claim_request_token: [u8; 16],
    lifetime: jiff::SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    claim_request_to_in_scope(
        requester,
        source,
        destination,
        (target_account, target_device),
        &ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        mls_group_id,
        claim_request_token,
        lifetime,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn claim_request_between_scoped(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    target: &Member,
    scope: &ScopeRef,
    claim_request_token: [u8; 16],
    lifetime: jiff::SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    claim_request_to_in_scope(
        requester,
        source,
        destination,
        (&target.account, &target.device),
        scope,
        &scope.canonical_mls_group_id()?,
        claim_request_token,
        lifetime,
    )
}

#[allow(clippy::too_many_arguments)]
fn claim_request_to_in_scope(
    requester: &Member,
    source: &ArkretServer,
    destination: &ArkretServer,
    (target_account, target_device): (&AccountId, &DeviceId),
    scope: &ScopeRef,
    mls_group_id: &str,
    claim_request_token: [u8; 16],
    lifetime: jiff::SignedDuration,
) -> Result<KeyPackagesClaimRequestBody> {
    let signed_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut body: KeyPackagesClaimRequestBody = serde_json::from_value(json!({
        "claim_request_token": base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(claim_request_token),
        "target_account_id": target_account,
        "target_device_ids": [target_device],
        "requester_account_id": requester.account,
        "intended_scope": scope,
        "mls_group_id": mls_group_id,
        "claim_kind": "realm_membership",
        "required_capabilities": [CONTENT_CAPABILITY],
        "expires_at": arkret_canonical::format_timestamp_canonical(signed_at + lifetime),
        "service_binding": {
            "source_id": source.service_id(),
            "destination_id": destination.service_id(),
        },
        "requester_authorization": {
            "kind": "device",
            "verification_method": requester.method,
            "requester_device_id": requester.device,
            "device_authorize_event_id": requester.authorize_event_id,
            "signed_at": arkret_canonical::format_timestamp_canonical(signed_at),
            "signature": {
                "verification_method": requester.method,
                "signature": "AA",
            },
        },
    }))?;
    sign_device_claim(requester, &mut body)?;
    Ok(body)
}

pub(crate) fn sign_device_claim(
    requester: &Member,
    body: &mut KeyPackagesClaimRequestBody,
) -> Result<()> {
    let bytes = arkret_models_crypto::keypackage_claim_authorization_signing_bytes(
        &body.unsigned_request(),
        &body.service_binding,
        &body.requester_authorization,
    )?;
    let arkret_models_crypto::PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut body.requester_authorization
    else {
        unreachable!("the scenario builds the device branch");
    };
    signature.signature = arkret_wire::Base64UrlString::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(requester.key.sign(&bytes).to_bytes()),
    )
    .map_err(anyhow::Error::msg)?;
    Ok(())
}

/// POST one claim with `Idempotency-Key = claim_request_token` and return the
/// raw response body.
pub async fn post_claim(
    client: &TestActorClient,
    body: &KeyPackagesClaimRequestBody,
) -> Result<(StatusCode, Vec<u8>)> {
    let response = client
        .post("/_arkret/self/keys/keypackages/claim")
        .header("idempotency-key", body.claim_request_token.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?)
        .send()
        .await?;
    let status = response.status();
    Ok((status, response.bytes().await?.to_vec()))
}

pub async fn post_bytes_at(
    client: &TestActorClient,
    path: &str,
    body: &impl serde::Serialize,
) -> Result<(StatusCode, Vec<u8>)> {
    let response = client
        .post(path)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?)
        .send()
        .await?;
    let status = response.status();
    Ok((status, response.bytes().await?.to_vec()))
}

async fn activation_durable_cut(database_url: &str, realm: &RealmId) -> Result<Value> {
    let database_url = database_url.to_owned();
    let realm = realm.as_str().to_owned();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let mut db = postgres::Client::connect(&database_url, postgres::NoTls)?;
        Ok(db
            .query_one(
                "SELECT jsonb_build_object(\
            'events',(SELECT count(*) FROM canonical_events WHERE realm_id=$1),\
            'commits',(SELECT count(*) FROM stream_commits WHERE realm_id=$1),\
            'groups',COALESCE((SELECT jsonb_agg(to_jsonb(g) ORDER BY scope_key) \
                FROM mls_group_current_states g WHERE realm_id=$1),'[]'::jsonb))",
                &[&realm],
            )?
            .get(0))
    })
    .await?
}

async fn assert_second_genesis_refused(
    member: &Member,
    genesis: &Event,
    material: &arkret_wire::MlsGroupStateMaterial,
    database_url: &str,
) -> Result<()> {
    let before = activation_durable_cut(
        database_url,
        &genesis.require_realm_id().expect("Realm event"),
    )
    .await?;
    let payload = serde_json::to_value(&genesis.payload)?;
    ensure!(
        payload.get("created_at").is_none(),
        "Genesis clock belongs to the Event"
    );
    let mut repeated = member
        .client
        .author_event(
            genesis.require_realm_id().expect("Realm event").as_str(),
            EventKind::MlsGenesis.as_str(),
            canonical(payload)?,
        )
        .await?;
    repeated.scope_ref = genesis.scope_ref.clone();
    crate::harness::refresh_typed_event_proof(&mut repeated)?;
    ensure!(
        repeated.event_id != genesis.event_id,
        "the second Genesis must be a distinct signed Event"
    );
    let refused = post_json(
        &member.client,
        &arkret_wire::EventAdmissionSubmission::with_genesis_material(repeated, material.clone()),
    )
    .await?;
    ensure!(
        refused.0 == StatusCode::CONFLICT
            && refused.1["reason_code"] == "mls_activation_irreversible",
        "a second scope Genesis was not refused as irreversible: {refused:?}"
    );
    ensure!(
        activation_durable_cut(
            database_url,
            &genesis.require_realm_id().expect("Realm event")
        )
        .await?
            == before,
        "a second Genesis changed accepted Events, Commits or group current"
    );
    Ok(())
}

pub async fn post_json(
    client: &TestActorClient,
    body: &impl serde::Serialize,
) -> Result<(StatusCode, Value)> {
    post_json_at(client, "/_arkret/self/events", body).await
}

/// Send the registered flat HTTP carrier and the frozen Idempotency-Key.
/// The internal submission type also retains retry identity, which must never
/// be serialized into the HTTP body.
pub(crate) fn self_submission_request(
    client: &TestActorClient,
    submission: &SelfAuthoritySubmitRequestBody,
) -> Result<reqwest::RequestBuilder> {
    let mut request = client
        .post("/_arkret/self/events")
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(
            &submission.http_body(),
        )?);
    if let Some(key) = submission.http_idempotency_key() {
        request = request.header("Idempotency-Key", key.as_uuid().to_string());
    }
    Ok(request)
}

pub(crate) async fn post_self_submission(
    client: &TestActorClient,
    submission: &SelfAuthoritySubmitRequestBody,
) -> Result<(StatusCode, Value)> {
    let response = self_submission_request(client, submission)?.send().await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    Ok((
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    ))
}

/// A moving stream head is retryable, preserving the exact MLS candidate,
/// producer proof, Welcomes and retry identity (authority-commit-log section 2).
pub(super) async fn post_mls_with_exact_retry(
    client: &TestActorClient,
    submission: &SelfAuthoritySubmitRequestBody,
) -> Result<(StatusCode, Value)> {
    let key = submission
        .http_idempotency_key()
        .context("MLS commit requires a stable Idempotency-Key")?;
    let frozen = arkret_canonical::canonical_json_bytes(&submission.http_body())?;
    for attempt in 0..4 {
        let response = client
            .post("/_arkret/self/events")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", key.as_uuid().to_string())
            .body(frozen.clone())
            .send()
            .await?;
        let status = response.status();
        let bytes = response.bytes().await?;
        let outcome: Value = serde_json::from_slice(&bytes)?;
        if attempt < 3
            && status == StatusCode::SERVICE_UNAVAILABLE
            && outcome["type"]
                .as_str()
                .is_some_and(|kind| kind.ends_with("/temporarily_unavailable"))
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        return Ok((status, outcome));
    }
    unreachable!("the final exact retry always returns its response")
}

pub async fn post_json_at(
    client: &TestActorClient,
    path: &str,
    body: &impl serde::Serialize,
) -> Result<(StatusCode, Value)> {
    let response = client
        .post(path)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(arkret_canonical::canonical_json_bytes(body)?)
        .send()
        .await?;
    let status = response.status();
    let bytes = response.bytes().await?;
    Ok((
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned())),
    ))
}

pub fn claim_problem(status: StatusCode, bytes: &[u8]) -> Result<String> {
    let problem: arkret_wire::Problem = serde_json::from_slice(bytes)?;
    ensure!(
        problem.status == status.as_u16(),
        "claim Problem and HTTP status disagree"
    );
    Ok(problem.diagnostic_code().to_owned())
}

pub fn problem_type(bytes: &[u8]) -> Result<String> {
    let body: Value = serde_json::from_slice(bytes)?;
    Ok(body["type"]
        .as_str()
        .and_then(|value| value.rsplit('/').next())
        .unwrap_or_default()
        .to_owned())
}

pub fn json_equal(left: &[u8], right: &[u8]) -> Result<bool> {
    Ok(serde_json::from_slice::<Value>(left)? == serde_json::from_slice::<Value>(right)?)
}

pub fn canonical(value: Value) -> Result<Value> {
    Ok(serde_json::from_slice(
        &arkret_canonical::canonical_json_bytes(&value)?,
    )?)
}

/// Freeze the exact pending public bytes and bind their addresses into the signed payload.
pub fn commit_payload_with_public_material(
    group: &ArkretMlsGroup,
    base_group_state_ref: EventId,
    covered_key_access_revision: u64,
    commit: &arkret_models_crypto::MlsCommitEnvelope,
    binding: MlsGovernanceBindingPayload,
) -> Result<(MlsCommitPayload, arkret_wire::MlsGroupStateMaterial)> {
    let (info, tree) = group.pending_public_group_state_bytes(commit, &binding)?;
    let payload = MlsCommitPayload::new(
        base_group_state_ref,
        covered_key_access_revision,
        commit,
        binding,
        arkret_wire::BlobRef::from_bytes(&info),
        arkret_wire::BlobRef::from_bytes(&tree),
    )?;
    Ok((
        payload,
        arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree),
    ))
}

/// The claimed KeyPackage as the adder installs it from the claim record.
pub fn claimed_keypackage_record(
    claim: &arkret_models_crypto::KeyPackageClaimRecord,
    owner: &Member,
) -> Result<MlsKeyPackageRecord> {
    let record = arkret::mls_key_package_record_from_claim(claim)?;
    ensure!(
        record.actor_id == owner.actor
            && record.endpoint
                == arkret_models_crypto::MlsEndpointIdentity::human_device(
                    owner.account.principal_id.clone(),
                    owner.device.clone()
                ),
        "claimed endpoint differs from the intended full AccountId"
    );
    Ok(record)
}

/// Seal the Welcome for `recipient` under the method that signed the Commit.
pub fn signed_welcome(
    producer: &Member,
    commit_event: &Event,
    recipient: &Member,
    draft: &arkret::MlsWelcomeDraft,
) -> Result<MlsWelcomeDelivery> {
    let method = commit_event
        .producer_proof
        .as_ref()
        .context("the Commit Event carries its producer proof")?
        .verification_method
        .clone();
    ensure!(
        method == producer.method,
        "the Commit was not signed by the producer device method"
    );
    let mut delivery = MlsWelcomeDelivery {
        welcome_id: arkret_wire::MlsWelcomeDeliveryId::new_v7_at(now_ms()),
        effective_scope: commit_event.scope_ref.clone(),
        commit_event_ref: commit_event.event_id.clone(),
        recipient_actor_id: recipient.actor.clone(),
        recipient_endpoint: EndpointId::Device {
            device_id: recipient.device.clone(),
        },
        keypackage_claim_ref: draft.keypackage_claim_ref.clone(),
        ciphertext_base64url: draft.ciphertext_base64url.clone(),
        producer_proof: arkret_wire::DetachedObjectSignature {
            verification_method: method.clone(),
            created_at: arkret_canonical::Timestamp::now(),
            signature: arkret_wire::Base64UrlString::new("AA".to_owned())
                .map_err(anyhow::Error::msg)?,
        },
    };
    let mut unsigned = serde_json::to_value(&delivery)?;
    unsigned
        .as_object_mut()
        .context("a Welcome delivery is a JSON object")?
        .remove("producer_proof");
    delivery.producer_proof = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::MlsWelcomeDelivery,
        method,
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
        &producer.key,
    )?;
    delivery.validate_shape()?;
    Ok(delivery)
}

/// The accepted Commit Event with its StreamCommit, as the Station serves it.
pub async fn accepted_full_view(
    client: &TestActorClient,
    event_id: &EventId,
) -> Result<CommittedEventFullView> {
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        match client.sdk().committed_event_get(event_id).await {
            Ok(CommittedEventView::Full(view)) => {
                view.validate_shape()?;
                return Ok(view);
            }
            Ok(CommittedEventView::Withheld(_)) => {
                bail!("the accepted Commit {event_id} is withheld from its reader")
            }
            Err(error) if std::time::Instant::now() >= deadline => {
                bail!("the accepted Commit {event_id} is not readable: {error}")
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(250)).await,
        }
    }
}

/// Every Welcome in the caller's recipient queue and the ACK token of the
/// page.
pub async fn recipient_welcomes(
    client: &TestActorClient,
) -> Result<(Vec<MlsWelcomeDelivery>, String)> {
    let polled = expect_json(client.get("/_arkret/self/device-messages"), StatusCode::OK).await?;
    let outcome: DeviceMessagesGetResponseBody = serde_json::from_value(polled.clone())
        .with_context(|| format!("recipient queue page is not closed SDK wire data: {polled}"))?;
    let welcomes = outcome
        .deliveries
        .iter()
        .filter_map(|delivery| match delivery {
            RecipientDelivery::MlsWelcome { mls_welcome } => Some(mls_welcome.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let token = match (&outcome.acknowledgement_token, welcomes.is_empty()) {
        (Some(token), _) => token.clone(),
        (None, true) => String::new(),
        (None, false) => bail!("a non-empty recipient page omitted its acknowledgement_token"),
    };
    Ok((welcomes, token))
}

fn now_ms() -> u64 {
    u64::try_from(arkret_canonical::Timestamp::now().as_millisecond()).unwrap_or_default()
}

/// A fresh RFC 9562 UUIDv7 in its hyphenated text form.
pub fn fresh_uuid_v7() -> String {
    arkret_wire::MlsWelcomeDeliveryId::new_v7_at(now_ms())
        .as_str()
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}
