//! A Station Y member activates MLS in a Station X Realm: the forwarded
//! `ak.mls.genesis` carries its two public Blobs
//! (`zh/crypto-media/encryption-and-audit.md` §5.1.2, `zh/sync/federation.md`
//! §4.1, `ak.vector.federation.authority_forward_mls_material.v1`).
//!
//! Against two live Colands with separate PostgreSQL databases:
//!
//! 1. Alice on X creates an invite-only Realm; Bob, whose Account lives on Y, accepts her directed
//!    Invite through Y and is granted `ak.mls.genesis`.
//! 2. Bob's Genesis missing inline material is refused by Y with `schema_violation`; X never
//!    commits it. Y answers Bob's read of the later grant from its own typed current, while Alice's
//!    Invite before his join and every read by Eve, a Y Account outside the Realm, are not found.
//! 3. Bob submits his Genesis with the epoch-0 GroupInfo and ratchet tree inline. Eve's separate
//!    Realm-bound media upload is refused. Y forwards Bob's Genesis with
//!    `mls_group_state_material`, X verifies the content addresses and the RFC 9420 public state,
//!    commits it under its own signature and replicates the Commit back to Y.
//! 4. X serves the exact two Blobs through `ak.peer.mls.group_state_material.read.resolve.v1` to Y;
//!    Bob also reads through `ak.self.mls.group_state_material.read.resolve.v1` across Stations,
//!    Alice reads through her governing Station, and Eve is refused. The byte-identical Genesis
//!    submitted again returns the original Commit.

use anyhow::{Context, Result, anyhow, ensure};
use arkret::{
    ArkretMlsIdentity, ArkretMlsSigner, MlsEndpointIdentity, MlsGovernanceBindingPayload,
};
use arkret_models_kernel::events_payloads::mls::MlsGenesisCreatorLeafAuthority;
use arkret_models_kernel::governance::membership_invite::{
    InviteAcceptPayload, InviteExpectedState,
};
use arkret_models_kernel::governance::realm_join_intake::RealmJoinIntent;
use arkret_models_kernel::mls_group_state_material::{
    MlsGroupStateMaterialRequestBody, MlsGroupStateMaterialResponseBody,
    MlsMemberGroupStateMaterialReadRequestBody,
};
use arkret_wire::{
    ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, EndpointId, EventId, EventKind,
    InviteId, RealmId, ScopeRef,
};
use jiff::SignedDuration as ChronoDuration;
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{
    CanonicalJsonBody, TestActorClient, TestServerGroup, invite_create_payload, submitted_event_id,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::delivery_media::blob_upload_form;
use crate::scenarios::human_device_producer_live::{
    create_realm_with_join_rule, database, ensure_commit_signed_by, ensure_never_committed,
    ensure_same_commit, grant_realm_actions, prepare_join, standard_client, station_env,
    submit_and_expect_commit, wait_for_committed,
};
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, create_human_actor_profile,
};

const GROUP: &str = "cross-station-mls-genesis";
const ALICE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002501";
const BOB_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002502";
const EVE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002503";
const ACTIVE_SUITE: &str = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519";
const GROUP_STATE_MATERIAL: &str = "/_arkret/peer/mls/group-state-material/resolve";
const SELF_GROUP_STATE_MATERIAL: &str = "/_arkret/self/mls/group-state-material/resolve";

fn canonical(value: Value) -> Result<Value> {
    Ok(serde_json::from_slice(
        &arkret_canonical::canonical_json_bytes(&value)?,
    )?)
}

fn blob_ref(bytes: &[u8]) -> String {
    format!("ak:blob:{}", arkret_canonical::sha256_digest(bytes))
}

/// Submit `event` through the member's own Station and return the raw
/// answer.
async fn submit_raw(
    client: &TestActorClient,
    event: &arkret_wire::Event,
    material: Option<&arkret_wire::MlsGroupStateMaterial>,
) -> Result<(StatusCode, Value)> {
    let mut submission = crate::publication::initial_submission(event.clone(), "")?;
    submission.mls_group_state_material = material.cloned();
    let response = client
        .post("/_arkret/self/events")
        .canonical_json(&submission)?
        .send()
        .await?;
    let status = response.status();
    let body = response.json::<Value>().await.unwrap_or(Value::Null);
    Ok((status, body))
}

/// Exercise the independent Realm-bound media upload permission.
async fn realm_bound_upload(
    client: &TestActorClient,
    realm_id: &RealmId,
    bytes: &[u8],
) -> Result<(StatusCode, Value)> {
    let response = client
        .post("/_arkret/self/blobs/upload")
        .header("Idempotency-Key", uuid::Uuid::now_v7().to_string())
        .multipart(blob_upload_form(bytes, "application/octet-stream")?.text(
            "scope_ref",
            serde_json::json!({"kind":"realm","realm_id":realm_id}).to_string(),
        ))
        .send()
        .await?;
    let status = response.status();
    Ok((status, response.json().await?))
}

/// `client`'s Station answers a read of `event_id` as not found.
async fn ensure_not_found(client: &TestActorClient, event_id: &EventId) -> Result<()> {
    let response = client
        .get(&format!(
            "/_arkret/self/committed-events/{}",
            event_id.as_str()
        ))
        .send()
        .await?;
    ensure!(
        response.status() == StatusCode::NOT_FOUND,
        "a read of {event_id} outside the caller's interval was {}",
        response.status()
    );
    Ok(())
}

/// The Genesis payload naming `group_info_ref` and `ratchet_tree_ref`.
fn genesis_payload(
    group_info_ref: &str,
    ratchet_tree_ref: &str,
    binding: &MlsGovernanceBindingPayload,
    creator_leaf_authority: &MlsGenesisCreatorLeafAuthority,
) -> Result<Value> {
    canonical(json!({
        "cipher_suite": ACTIVE_SUITE,
        "group_info_ref": group_info_ref,
        "ratchet_tree_ref": ratchet_tree_ref,
        "governance_binding": binding,
        "creator_leaf_authority": creator_leaf_authority,
    }))
}

pub async fn cross_station_mls_genesis_run() -> Result<()> {
    let Some(governance_database) = database(GROUP)? else {
        return Ok(());
    };
    let Some(member_database) = database(GROUP)? else {
        return Ok(());
    };
    ensure!(
        governance_database.connect_url != member_database.connect_url,
        "the governance and member Stations must use separate databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        GROUP,
        &[
            station_env(&governance_database.connect_url, &coauth),
            station_env(&member_database.connect_url, &coauth),
        ],
    )
    .await?
    else {
        return skip_or_fail(GROUP, "prebuilt Coland unavailable");
    };
    let governance = group.server(0);
    let member_station = group.server(1);

    // (1) Bob on Y joins Alice's invite-only Realm on X and may activate MLS.
    let (alice, alice_account) =
        standard_client(governance, &coauth, "xgenesis-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) =
        standard_client(member_station, &coauth, "xgenesis-bob", BOB_DEVICE).await?;
    create_human_actor_profile(&bob, "Bob Genesis").await?;
    let realm = create_realm_with_join_rule(
        &alice,
        "Cross-Station Genesis",
        "invite",
        &[governance, member_station],
    )
    .await?;
    let realm_id = RealmId::new(realm.clone())?;
    let created = alice
        .submit_event(
            &realm,
            EventKind::InviteCreate.as_str(),
            invite_create_payload(
                &bob.actor,
                bob.service_id(),
                format!("sha256:{}", "e".repeat(64)),
                arkret_canonical::Timestamp::now() + ChronoDuration::from_hours(24 * 7),
            )?,
        )
        .await
        .context("commit the directed Invite to Bob's Station Y Account")?;
    let invite_id = InviteId::from_event_id(&submitted_event_id(&created)?);
    prepare_join(
        &bob,
        &realm,
        governance,
        "ak:request:019b0000-0000-7000-8000-000000002503",
        RealmJoinIntent::InviteAccept {
            invite_id: invite_id.clone(),
        },
    )
    .await?;
    let accept = bob
        .author_event(
            &realm,
            EventKind::InviteAccept.as_str(),
            serde_json::to_value(InviteAcceptPayload::directed(
                invite_id,
                InviteExpectedState::Pending,
            ))?,
        )
        .await?;
    let accept_commit = submit_and_expect_commit(&bob, &bob_account, BOB_DEVICE, &accept).await?;
    ensure_same_commit(
        &accept_commit,
        &wait_for_committed(&bob, &accept.event_id).await?,
    )?;
    let grant_commit = grant_realm_actions(
        &alice,
        governance,
        &realm,
        &bob_account,
        &[arkret_wire::CapabilityActionId::MLS_GENESIS],
    )
    .await?;
    eprintln!(
        "cross_station_mls_genesis: indefinite remote MLS grant committed as {}",
        grant_commit.event_ref
    );
    // Y answers Bob's read of Alice's later grant from its own typed current;
    // Alice's Invite before his join and every read by Eve, who is not a
    // member, stay not found.
    ensure_same_commit(
        &grant_commit,
        &wait_for_committed(&bob, &grant_commit.event_ref).await?,
    )?;
    let invite_event = submitted_event_id(&created)?;
    let (eve, eve_account) =
        standard_client(member_station, &coauth, "xgenesis-eve", EVE_DEVICE).await?;
    for (reader, event_id) in [
        (&bob, &invite_event),
        (&eve, &invite_event),
        (&eve, &grant_commit.event_ref),
    ] {
        ensure_not_found(reader, event_id).await?;
    }

    // Bob's epoch-0 group with his own device leaf only.
    let principal = bob
        .principal
        .clone()
        .context("Bob's client carries its provisioned principal")?;
    let identity = ArkretMlsIdentity::new_human_device(
        ActorId::account(bob_account.clone()),
        principal.device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(principal.device_signing_key.clone()),
    )?
    .with_endpoint_auth_bundle(
        bob.verified_mls_device(
            &bob_account,
            &principal.device_id,
            &principal.founding_authorize_event_id,
        )
        .await?,
    )?;
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let mut mls_group = identity.create_group_with_governance_binding(&scope, &binding)?;
    mls_group.install_local_creator_binding(
        ActorId::account(bob_account.clone()),
        Some(principal.founding_authorize_event_id.clone()),
    )?;
    let bindings = mls_group.verified_leaf_bindings()?;
    let [creator] = bindings.as_slice() else {
        return Err(anyhow!(
            "Genesis requires exactly one verified creator leaf"
        ));
    };
    ensure!(
        creator.leaf_index == 0 && creator.actor_id == ActorId::account(bob_account.clone()),
        "Genesis creator leaf does not belong to Bob",
    );
    let endpoint = match &creator.endpoint {
        MlsEndpointIdentity::HumanDevice { device_id, .. } => {
            ensure!(*device_id == principal.device_id);
            EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        _ => {
            return Err(anyhow!(
                "Genesis creator leaf must use Bob's device endpoint"
            ));
        }
    };
    let creator_leaf_authority = MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: creator.signature_key.clone(),
        endpoint,
        authorization_event_ref: creator
            .device_authorize_event_id
            .clone()
            .context("verified Genesis creator leaf lacks DeviceAuthorize Event")?,
    };
    creator_leaf_authority.validate()?;
    let (group_info, tree) = mls_group.public_group_state_bytes()?;

    // (2) A Genesis missing its inline publication stops at Y.
    let missing_material = bob
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            genesis_payload(
                &blob_ref(&group_info),
                &blob_ref(&tree),
                &binding,
                &creator_leaf_authority,
            )?,
        )
        .await?;
    let (status, body) = submit_raw(&bob, &missing_material, None).await?;
    ensure!(
        status.as_u16() == arkret_wire::ErrorCode::SchemaViolation.http_status()
            && body["type"]
                .as_str()
                .is_some_and(|kind| kind.ends_with("/schema_violation"))
            && body.get("reason_code").is_none(),
        "a Genesis missing inline material was not a schema violation: {status} {body}"
    );
    ensure_never_committed(
        &alice,
        &missing_material.event_id,
        std::time::Duration::from_secs(2),
    )
    .await?;

    // (3) Eve cannot upload into the Realm. Bob submits both byte strings inline.
    let (status, refused) = realm_bound_upload(&eve, &realm_id, &group_info).await?;
    ensure!(
        status == StatusCode::FORBIDDEN
            && refused["type"]
                .as_str()
                .is_some_and(|kind| kind.ends_with("/capability_denied")),
        "a non-member's Realm-bound upload on Y was not capability_denied: {status} {refused}"
    );
    let group_info_ref = blob_ref(&group_info);
    let tree_ref = blob_ref(&tree);
    let genesis = bob
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            genesis_payload(
                &group_info_ref,
                &tree_ref,
                &binding,
                &creator_leaf_authority,
            )?,
        )
        .await?;
    let public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let genesis_commit =
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &bob,
            &bob_account,
            BOB_DEVICE,
            &genesis,
            &public,
        )
        .await?;
    ensure_commit_signed_by(&genesis_commit, governance)?;
    ensure_same_commit(
        &genesis_commit,
        &wait_for_committed(&alice, &genesis.event_id).await?,
    )?;
    ensure_same_commit(
        &genesis_commit,
        &wait_for_committed(&bob, &genesis.event_id).await?,
    )?;

    // (4) X serves the carried Blobs byte for byte to the member Station,
    //     whose replication right covers the Genesis Commit.
    let request = MlsGroupStateMaterialRequestBody {
        effective_scope: scope.clone(),
        epoch: 0,
        group_state_event_id: genesis.event_id.clone(),
        caller_actor_id: None,
        target_commit_event_ref: None,
        target_epoch: None,
        group_info_ref: arkret_wire::BlobRef::new(group_info_ref.clone())?,
        ratchet_tree_ref: arkret_wire::BlobRef::new(tree_ref.clone())?,
        max_response_bytes: None,
    };
    let (status, served) = governance
        .signed_peer_post(
            member_station,
            GROUP_STATE_MATERIAL,
            &arkret_canonical::canonical_json_bytes(&request)?,
            governance.service_id(),
        )
        .await?;
    ensure!(
        status == StatusCode::OK,
        "X did not serve the Genesis material: {status} {}",
        String::from_utf8_lossy(&served)
    );
    let served: MlsGroupStateMaterialResponseBody = serde_json::from_slice(&served)?;
    let validated = served.validate_for_request(&request)?;
    ensure!(
        validated.group_info_bytes == group_info && validated.ratchet_tree_bytes == tree,
        "X served other bytes than the forwarded Genesis carried"
    );

    // A joined member reads through their own Account Station. Y first
    // authorizes Bob at its replicated current and target cut, then X checks
    // the same caller-bearing request and serves the exact accepted bytes.
    let member_request = MlsMemberGroupStateMaterialReadRequestBody {
        effective_scope: scope.clone(),
        epoch: 0,
        group_state_event_id: genesis.event_id.clone(),
        caller_actor_id: ActorId::account(bob_account.clone()),
        target_commit_event_ref: genesis.event_id.clone(),
        target_epoch: 0,
        group_info_ref: arkret_wire::BlobRef::new(group_info_ref.clone())?,
        ratchet_tree_ref: arkret_wire::BlobRef::new(tree_ref.clone())?,
        max_response_bytes: None,
    };
    for (reader, actor) in [(&bob, &bob_account), (&alice, &alice_account)] {
        let mut exact = member_request.clone();
        exact.caller_actor_id = ActorId::account(actor.clone());
        let response = reader
            .post(SELF_GROUP_STATE_MATERIAL)
            .canonical_json(&exact)?
            .send()
            .await?;
        let status = response.status();
        let body = response.bytes().await?;
        ensure!(
            status == StatusCode::OK,
            "joined member self material read failed: {status} {}",
            String::from_utf8_lossy(&body),
        );
        let outcome: MlsGroupStateMaterialResponseBody = serde_json::from_slice(&body)?;
        let validated = outcome.validate_for_request(&exact.as_peer_request())?;
        ensure!(
            validated.group_info_bytes == group_info && validated.ratchet_tree_bytes == tree,
            "self material read did not return the accepted Genesis bytes",
        );
    }
    let response = alice
        .post(SELF_GROUP_STATE_MATERIAL)
        .canonical_json(&member_request)?
        .send()
        .await?;
    let status = response.status();
    ensure!(
        status == StatusCode::NOT_FOUND,
        "a member session asserted as another Actor was not opaque 404: {status} {}",
        response.text().await?,
    );
    let mut outsider = member_request.clone();
    outsider.caller_actor_id = ActorId::account(eve_account);
    let response = eve
        .post(SELF_GROUP_STATE_MATERIAL)
        .canonical_json(&outsider)?
        .send()
        .await?;
    let status = response.status();
    ensure!(
        status == StatusCode::NOT_FOUND,
        "outsider self material read was not opaque 404: {} {}",
        status,
        response.text().await?,
    );

    // The byte-identical Genesis again returns its original Commit.
    let (status, replay) = submit_raw(&bob, &genesis, Some(&public)).await?;
    ensure!(
        status == StatusCode::OK,
        "the exact Genesis replay was refused: {status} {replay}"
    );
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(replay)?;
    ensure!(
        matches!(
            &replay,
            AuthoritySubmitResponseBody::Accepted {
                status: AuthorityCommitStatus::Duplicate,
                commit,
            } if *commit == genesis_commit
        ),
        "the exact Genesis replay did not return its original Commit: {replay:?}"
    );
    let changed = arkret_wire::MlsGroupStateMaterial::from_bytes(b"changed", &tree);
    let (status, refusal) = submit_raw(&bob, &genesis, Some(&changed)).await?;
    ensure!(
        status.as_u16() == arkret_wire::ErrorCode::DuplicateConflict.http_status()
            && refusal["type"]
                .as_str()
                .is_some_and(|ty| ty.ends_with("/duplicate_conflict")),
        "changed Genesis material returned {status} {refusal}"
    );
    drop(coauth);
    Ok(())
}

/// A Realm-root Genesis supplies a member read without granting a high-risk
/// action to a cross-Station subject. Bob is joined before the target Genesis
/// Commit, so both his Account Station and governance can verify that cut.
pub async fn cross_station_member_group_state_material_run() -> Result<()> {
    const MEMBER_GROUP: &str = "cross-station-member-mls-material";
    let Some(governance_database) = database(MEMBER_GROUP)? else {
        return Ok(());
    };
    let Some(member_database) = database(MEMBER_GROUP)? else {
        return Ok(());
    };
    ensure!(governance_database.connect_url != member_database.connect_url);
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        MEMBER_GROUP,
        &[
            station_env(&governance_database.connect_url, &coauth),
            station_env(&member_database.connect_url, &coauth),
        ],
    )
    .await?
    else {
        return skip_or_fail(MEMBER_GROUP, "prebuilt Coland unavailable");
    };
    let x = group.server(0);
    let y = group.server(1);
    let (alice, alice_account) =
        standard_client(x, &coauth, "xmaterial-alice", ALICE_DEVICE).await?;
    let (bob, bob_account) = standard_client(y, &coauth, "xmaterial-bob", BOB_DEVICE).await?;
    let (eve, eve_account) = standard_client(y, &coauth, "xmaterial-eve", EVE_DEVICE).await?;
    let realm =
        create_realm_with_join_rule(&alice, "Cross-Station Member Material", "invite", &[x, y])
            .await?;
    let realm_id = RealmId::new(realm.clone())?;
    let created = alice
        .submit_event(
            &realm,
            EventKind::InviteCreate.as_str(),
            invite_create_payload(
                &bob.actor,
                bob.service_id(),
                format!("sha256:{}", "e".repeat(64)),
                arkret_canonical::Timestamp::now() + ChronoDuration::from_hours(24 * 7),
            )?,
        )
        .await?;
    let invite_id = InviteId::from_event_id(&submitted_event_id(&created)?);
    prepare_join(
        &bob,
        &realm,
        x,
        "ak:request:019b0000-0000-7000-8000-000000002513",
        RealmJoinIntent::InviteAccept {
            invite_id: invite_id.clone(),
        },
    )
    .await?;
    let accept = bob
        .author_event(
            &realm,
            EventKind::InviteAccept.as_str(),
            serde_json::to_value(InviteAcceptPayload::directed(
                invite_id,
                InviteExpectedState::Pending,
            ))?,
        )
        .await?;
    let accept_commit = submit_and_expect_commit(&bob, &bob_account, BOB_DEVICE, &accept).await?;
    ensure_same_commit(
        &accept_commit,
        &wait_for_committed(&bob, &accept.event_id).await?,
    )?;

    let principal = alice
        .principal
        .clone()
        .context("Alice's client carries its accepted device authorization")?;
    let scope = ScopeRef::Realm {
        realm_id: realm_id.clone(),
    };
    let binding = MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)?;
    let identity = ArkretMlsIdentity::new_human_device(
        ActorId::account(alice_account.clone()),
        principal.device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(principal.device_signing_key.clone()),
    )?
    .with_endpoint_auth_bundle(
        alice
            .verified_mls_device(
                &alice_account,
                &principal.device_id,
                &principal.founding_authorize_event_id,
            )
            .await?,
    )?;
    let mut mls_group = identity.create_group_with_governance_binding(&scope, &binding)?;
    mls_group.install_local_creator_binding(
        ActorId::account(alice_account.clone()),
        Some(principal.founding_authorize_event_id.clone()),
    )?;
    let bindings = mls_group.verified_leaf_bindings()?;
    let [creator] = bindings.as_slice() else {
        return Err(anyhow!("Genesis requires Alice's sole verified MLS leaf"));
    };
    ensure!(creator.leaf_index == 0 && creator.actor_id == ActorId::account(alice_account.clone()));
    let endpoint = match &creator.endpoint {
        MlsEndpointIdentity::HumanDevice { device_id, .. } => {
            ensure!(*device_id == principal.device_id);
            EndpointId::Device {
                device_id: device_id.clone(),
            }
        }
        _ => return Err(anyhow!("Alice's Genesis creator leaf is not her device")),
    };
    let creator_leaf_authority = MlsGenesisCreatorLeafAuthority {
        leaf_signature_key_base64url: creator.signature_key.clone(),
        endpoint,
        authorization_event_ref: creator
            .device_authorize_event_id
            .clone()
            .context("Alice's MLS leaf lacks accepted DeviceAuthorize Event")?,
    };
    creator_leaf_authority.validate()?;
    let (group_info, tree) = mls_group.public_group_state_bytes()?;
    let genesis_public = arkret_wire::MlsGroupStateMaterial::from_bytes(&group_info, &tree);
    let group_info_ref = arkret_wire::BlobRef::from_bytes(&group_info).to_string();
    let tree_ref = arkret_wire::BlobRef::from_bytes(&tree).to_string();
    let genesis = alice
        .author_event(
            &realm,
            EventKind::MlsGenesis.as_str(),
            genesis_payload(
                &group_info_ref,
                &tree_ref,
                &binding,
                &creator_leaf_authority,
            )?,
        )
        .await?;
    let genesis_commit =
        crate::scenarios::human_device_producer_live::submit_genesis_and_expect_commit(
            &alice,
            &alice_account,
            ALICE_DEVICE,
            &genesis,
            &genesis_public,
        )
        .await?;
    ensure_commit_signed_by(&genesis_commit, x)?;
    ensure_same_commit(
        &genesis_commit,
        &wait_for_committed(&bob, &genesis.event_id).await?,
    )?;

    let request = MlsMemberGroupStateMaterialReadRequestBody {
        effective_scope: scope.clone(),
        epoch: 0,
        group_state_event_id: genesis.event_id.clone(),
        caller_actor_id: ActorId::account(bob_account.clone()),
        target_commit_event_ref: genesis.event_id.clone(),
        target_epoch: 0,
        group_info_ref: arkret_wire::BlobRef::new(group_info_ref)?,
        ratchet_tree_ref: arkret_wire::BlobRef::new(tree_ref)?,
        max_response_bytes: None,
    };
    for (reader, account) in [(&bob, &bob_account), (&alice, &alice_account)] {
        let mut exact = request.clone();
        exact.caller_actor_id = ActorId::account(account.clone());
        let response = reader
            .post(SELF_GROUP_STATE_MATERIAL)
            .canonical_json(&exact)?
            .send()
            .await?;
        let status = response.status();
        let body = response.bytes().await?;
        ensure!(
            status == StatusCode::OK,
            "joined member MLS material read failed: {status} {}",
            String::from_utf8_lossy(&body),
        );
        let outcome: MlsGroupStateMaterialResponseBody = serde_json::from_slice(&body)?;
        let validated = outcome.validate_for_request(&exact.as_peer_request())?;
        ensure!(validated.group_info_bytes == group_info && validated.ratchet_tree_bytes == tree);
    }
    let response = alice
        .post(SELF_GROUP_STATE_MATERIAL)
        .canonical_json(&request)?
        .send()
        .await?;
    ensure!(response.status() == StatusCode::NOT_FOUND);
    let mut outsider = request;
    outsider.caller_actor_id = ActorId::account(eve_account);
    let response = eve
        .post(SELF_GROUP_STATE_MATERIAL)
        .canonical_json(&outsider)?
        .send()
        .await?;
    ensure!(response.status() == StatusCode::NOT_FOUND);
    drop(coauth);
    Ok(())
}
