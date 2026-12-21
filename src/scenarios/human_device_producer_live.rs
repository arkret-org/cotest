//! Live checks of the single human-device producer rule
//! (`device-lifecycle.md` §8.2.2, decision 0107) on a Realm with a second
//! member.
//!
//! * Same Station: Carol enters Alice's public Realm by her own `ak.member.state{join}`; Alice's
//!   human device then signs a Control Event (removing Carol) and a Data Event through the one
//!   producer proof path. The governing Station resolves every signer from its own PCR and no
//!   submission carries device evidence.
//! * Cross Station: the Account lives on Station A and the Realm is governed by Station B. Alice
//!   prepares her join on A (the verified current authority becomes A's forwarding target), signs
//!   her own `join` and submits it to A, which forwards it to B through `authority_forward` with
//!   freshly signed `producer_device_evidence`; B commits it and replicates the committed join back
//!   to A. With a Message grant from the Realm controller, Alice's forwarded Data Event is
//!   committed by B and replicated to A. A ciphertext Message into the Realm, which has no accepted
//!   MLS group, is refused by B's shared send gate with its registered identity and relayed by A.
//!   After A revokes one of Alice's devices, an Event signed by that device is refused by A with
//!   `device_revoked` and B never commits it; Alice finally leaves by a forwarded Control Event.
//!
//! Both Stations use standard DPoP SessionGrants from one Account Authority,
//! and the cross-Station leg revokes a device through the live
//! SecurityRotation path, so Station A carries the same two accepted devices B
//! and C, admitted through its accepted-device unit, as
//! `security_rotation_live`.

use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use arkret_models_crypto::{
    EncryptedEnvelope, EncryptedEnvelopeEncryptionContext, SecurityRotationRevokeCommandDecision,
    SecurityRotationTransaction, SecurityTransaction,
};
use arkret_models_kernel::governance::membership_invite::{
    MembershipPayload, MembershipPayloadState,
};
use arkret_models_kernel::governance::realm_join_intake::{
    AuthorityLocatorSource, RealmJoinCandidate, RealmJoinCandidateServiceKind, RealmJoinIntent,
    RealmJoinTarget, SelfRealmJoinPrepareRequestBody, SelfRealmJoinPrepareResponseBody,
};
use arkret_wire::{
    AccountId, ActorId, AuthorityCommitStatus, AuthoritySubmitResponseBody, CommittedEventView,
    DidCoreId, DidUrl, ErrorCode, Event, EventId, EventKind, RealmId, RequestId, StreamCommit,
    StreamRef,
};
use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::harness::{
    ArkretServer, TestActorClient, TestServerGroup, event_envelope_with_signing_identity,
    expect_api_error, expect_json, message_create_text_payload,
};
use crate::scenarios::_helpers::bridge::MockCoauthIntrospectionServer;
use crate::scenarios::_helpers::coauth_bootstrap::{EphemeralPg, spawn_ephemeral_postgres_for};
use crate::scenarios::_helpers::live_gate::skip_or_fail;
use crate::scenarios::bridge_contracts::session_grant::mock_session_grant;
use crate::scenarios::identity_test_support::{
    HARNESS_INTERNAL_AUTHORITY_SECRET, actor_did_for_service_did,
};
use crate::scenarios::security_rotation_live::{
    DEVICE_A, DEVICE_C, DEVICE_C_SEED, RotationFixture, create, refused, rotation_fixture,
    rotation_station_env,
};

const SAME_STATION_GROUP: &str = "human-producer-same-station";
const FORWARD_GROUP: &str = "authority-forward-producer";
const SAME_STATION_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002101";
const GOVERNANCE_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002102";
const SECOND_MEMBER_DEVICE: &str = "ak:device:01904100-0000-7000-8000-000000002103";
const EVIDENCE_MEMBER: &str = "producer_device_evidence";

mod call_device_release;

/// A self-submitting client on `server` whose session is a standard DPoP
/// SessionGrant for its founding device, and the complete Account it acts as.
pub async fn standard_client(
    server: &ArkretServer,
    coauth: &MockCoauthIntrospectionServer,
    label: &str,
    device: &str,
) -> Result<(TestActorClient, AccountId)> {
    let actor = actor_did_for_service_did(server.service_did(), label)?;
    let demo = server.demo_client(&actor, device).await?;
    let principal = demo
        .principal
        .as_ref()
        .context("the client carries its provisioned principal")?;
    let grant = mock_session_grant(
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        server.service_id().as_str(),
    );
    coauth.bind_founding_device_grant(
        &grant,
        principal.core_id.as_str(),
        principal.device_id.as_str(),
        principal.founding_authorize_event_id.as_str(),
        &principal.device_signing_key.verifying_key(),
    )?;
    let account = AccountId::new(principal.core_id.clone(), server.service_id().clone());
    coauth.bind_fresh_policy_source(
        account.clone(),
        principal.pcr_realm_id.clone(),
        server.service_did(),
    )?;
    Ok((
        server
            .bind_native_host_session(
                server.client_with_founding_device_grant(principal, grant)?,
                coauth,
            )
            .await?,
        account,
    ))
}

pub fn station_env(
    database_url: &str,
    coauth: &MockCoauthIntrospectionServer,
) -> Vec<(String, String)> {
    let mut env = vec![
        ("DATABASE_URL".to_owned(), database_url.to_owned()),
        ("COLAND_FEDERATION_OUTBOUND".to_owned(), "true".to_owned()),
    ];
    env.extend(rotation_station_env(coauth));
    env
}

/// One Station governs a public Realm its own Account created. Carol enters
/// by her own join; Alice's single device then signs a Control Event and a
/// Data Event, both committed from the Station's local PCR.
pub async fn run_same_station_human_control_event_live() -> Result<()> {
    let Some(database) = database(SAME_STATION_GROUP)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        SAME_STATION_GROUP,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(SAME_STATION_GROUP, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (alice, alice_account) =
        standard_client(station, &coauth, "producer-alice", SAME_STATION_DEVICE).await?;
    let (carol, carol_account) =
        standard_client(station, &coauth, "producer-carol", SECOND_MEMBER_DEVICE).await?;
    let realm_id = create_public_realm(&alice, "Human device producer", &[station]).await?;
    let strand_id = alice.default_strand_id(&realm_id)?;

    // Carol's own Control Event is her entry into the public Realm.
    let carol_join = carol
        .author_event(
            &realm_id,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm_id,
                carol_account.clone(),
                MembershipPayloadState::Join,
                "same-Station second member",
            )?,
        )
        .await?;
    let join_commit =
        submit_and_expect_commit(&carol, &carol_account, SECOND_MEMBER_DEVICE, &carol_join).await?;
    ensure_commit_signed_by(&join_commit, station)?;

    // Alice's device signs a Control Event on another member ...
    let control = alice
        .author_event(
            &realm_id,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm_id,
                carol_account.clone(),
                MembershipPayloadState::Leave,
                "same-Station human Control Event",
            )?,
        )
        .await?;
    let control_commit =
        submit_and_expect_commit(&alice, &alice_account, SAME_STATION_DEVICE, &control).await?;
    ensure_commit_signed_by(&control_commit, station)?;

    // ... and a Data Event, under the same producer rule.
    let data = alice
        .author_event(
            &realm_id,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(&strand_id, "same producer rule")?,
        )
        .await?;
    let data_commit =
        submit_message_with_lost_response_and_native_reopen(&alice, &alice_account, &data).await?;
    ensure_commit_signed_by(&data_commit, station)?;
    ensure!(
        join_commit.stream_position < control_commit.stream_position
            && control_commit.stream_position < data_commit.stream_position,
        "the join, Control and Data Events were not committed in submission order"
    );
    drop(coauth);
    Ok(())
}

/// The Account lives on Station A and the Realm is governed by Station B.
pub async fn run_cross_station_authority_forward_live() -> Result<()> {
    run_cross_station_authority_forward_with_watch(false).await
}

pub async fn run_watch_device_replacement_live() -> Result<()> {
    run_cross_station_authority_forward_with_watch(true).await
}

async fn run_cross_station_authority_forward_with_watch(watch: bool) -> Result<()> {
    let Some(account_database) = database(FORWARD_GROUP)? else {
        return Ok(());
    };
    let Some(governance_database) = database(FORWARD_GROUP)? else {
        return Ok(());
    };
    ensure!(
        account_database.connect_url != governance_database.connect_url,
        "the account and governance Stations must use separate databases"
    );
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let media_probe = tempfile::tempdir()?;
    let media_pause = media_probe.path().join("media-token-release.pause");
    let mut account_env = station_env(&account_database.connect_url, &coauth);
    if !watch {
        account_env.push((
            "COLAND_CONFORMANCE_MEDIA_TOKEN_RELEASE_PAUSE_FILE".into(),
            media_pause.to_string_lossy().into_owned(),
        ));
    }
    let Some(mut group) = TestServerGroup::try_multi_external_with_node_envs(
        FORWARD_GROUP,
        &[
            account_env,
            station_env(&governance_database.connect_url, &coauth),
        ],
    )
    .await?
    else {
        return skip_or_fail(FORWARD_GROUP, "prebuilt Coland unavailable");
    };
    let relay = if watch {
        Some(group.server_mut(1).install_scan_gap_relay().await?)
    } else {
        None
    };
    let account_station = group.server(0);
    let governance_station = group.server(1);

    // Alice on A: founding device A plus accepted devices B and C.
    let RotationFixture {
        client_a,
        client_b,
        client_c,
        events_a,
        principal,
        signer,
        seed_a,
        old,
        selected,
        ..
    } = rotation_fixture(account_station, &coauth, "forward-alice").await?;
    let alice_account = AccountId::new(
        principal.core_id.clone(),
        account_station.service_id().clone(),
    );

    // Bob on B creates a public Realm whose plaintext Message bodies both
    // Stations may hold.
    let (bob, _) = standard_client(
        governance_station,
        &coauth,
        "forward-bob",
        GOVERNANCE_DEVICE,
    )
    .await?;
    let realm_id = create_public_realm(
        &bob,
        "Authority forward",
        &[governance_station, account_station],
    )
    .await?;
    let strand_id = bob.default_strand_id(&realm_id)?;

    // 1. Alice prepares on A: the verified current authority is the only place her Station will
    //    forward to.
    prepare_join(
        &events_a,
        &realm_id,
        governance_station,
        "ak:request:019b0000-0000-7000-8000-000000002104",
        RealmJoinIntent::MemberJoin,
    )
    .await?;

    // 2. Alice's own join Control Event, submitted to A and forwarded to B.
    let join = events_a
        .author_event(
            &realm_id,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm_id,
                alice_account.clone(),
                MembershipPayloadState::Join,
                "cross-Station member",
            )?,
        )
        .await?;
    let join_commit = submit_and_expect_commit(&events_a, &alice_account, DEVICE_A, &join).await?;
    ensure_commit_signed_by(&join_commit, governance_station)?;
    ensure_same_commit(
        &join_commit,
        &wait_for_committed(&bob, &join.event_id).await?,
    )?;
    // B replicates the committed join to A, which opens A's held Realm stream.
    ensure_same_commit(
        &join_commit,
        &wait_for_committed(&events_a, &join.event_id).await?,
    )?;

    // 3. Joining grants no writing: the controller grants Alice Messages.
    grant_message_create(&bob, governance_station, &realm_id, &alice_account).await?;

    // 4. Data Event by device A, submitted to A and forwarded to B, then replicated back to A.
    let data = events_a
        .author_event(
            &realm_id,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(&strand_id, "forwarded human Data Event")?,
        )
        .await?;
    let data_commit = submit_and_expect_commit(&events_a, &alice_account, DEVICE_A, &data).await?;
    ensure_commit_signed_by(&data_commit, governance_station)?;
    ensure_same_commit(
        &data_commit,
        &wait_for_committed(&bob, &data.event_id).await?,
    )?;
    ensure_same_commit(
        &data_commit,
        &wait_for_committed(&events_a, &data.event_id).await?,
    )?;

    // 5. A ciphertext Message into a Realm scope with no accepted MLS group is refused as
    //    `failed_precondition` before any new commit can be accepted.
    let ciphertext = events_a
        .author_event(
            &realm_id,
            EventKind::MessageCreate.as_str(),
            ciphertext_message_payload(&strand_id, &join.event_id)?,
        )
        .await?;
    let refusal = expect_api_error(
        events_a
            .post("/_arkret/self/events")
            .json(&crate::publication::initial_submission(
                ciphertext.clone(),
                "",
            )?),
        StatusCode::CONFLICT,
        ErrorCode::FailedPrecondition.as_str(),
    )
    .await
    .context("the forwarded ciphertext Message was not refused by the send gate")?;
    ensure!(
        !refusal.extensions.contains_key("reason_code"),
        "the send gate refusal carries a reason: {refusal:?}"
    );
    ensure_never_committed(&bob, &ciphertext.event_id, Duration::from_secs(2)).await?;

    if watch {
        use crate::harness::CanonicalJsonBody;
        let client_c = account_station
            .bind_native_host_session(client_c.clone(), &coauth)
            .await?;
        let client_b = account_station
            .bind_native_host_session(client_b.clone(), &coauth)
            .await?;
        use arkret_models_applet::exact_current_state::{
            ExactCurrentState, ExactCurrentStateReadResponseBody,
        };
        use arkret_models_collaboration::events_payloads::strand::StrandWatchSetPayload;
        use arkret_wire::StrandWatchLevel;

        use crate::scenarios::strand_watch_live::WatchTarget;
        grant_realm_actions(
            &bob,
            governance_station,
            &realm_id,
            &alice_account,
            &["ak.strand.watch.set"],
        )
        .await?;
        let payload = StrandWatchSetPayload::set(strand_id.parse()?, StrandWatchLevel::All, None);
        let watched = events_a
            .author_event(
                &realm_id,
                EventKind::StrandWatchSet.as_str(),
                serde_json::to_value(payload)?,
            )
            .await?;
        submit_and_expect_commit(&events_a, &alice_account, DEVICE_A, &watched).await?;
        let request = WatchTarget {
            realm_id: realm_id.parse()?,
            strand_id: strand_id.parse()?,
            watcher_actor_id: ActorId::account(alice_account.clone()),
        };
        let control = relay.as_ref().context("Watch reply relay")?.control();
        control.hold_next_watch_reply();
        let pending_client = client_c.clone();
        let pending_request = request.request();
        let mut pending = tokio::spawn(async move {
            Ok::<_, anyhow::Error>(
                pending_client
                    .post("/_arkret/self/current-state/exact")
                    .canonical_json(&pending_request)?
                    .send()
                    .await?,
            )
        });
        tokio::select! {
            held=control.wait_for_held_watch_reply()=>held?,
            early=&mut pending=>{
                let response=early??;let status=response.status();let body=response.text().await?;
                bail!("Device Watch request ended before the relay held it: {status} {body}");
            }
        }
        let (rotation, _) = signer
            .rotation(
                "fa01",
                DEVICE_C,
                seed_a,
                seed_a,
                &old,
                &selected.active_series.authority_commit_id,
            )
            .await?;
        let transaction = create(&client_a, &rotation).await?;
        wait_for_accepted_revoke(&client_a, &transaction).await?;
        control.release_watch_reply();
        let response = pending.await??;
        let status = response.status();
        let body = response.text().await?;
        ensure!(
            !status.is_success() && !body.contains("watcher_actor_id"),
            "revoked Device received the late current: {status} {body}"
        );
        let replacement: ExactCurrentStateReadResponseBody = serde_json::from_value(
            expect_json(
                client_b
                    .post("/_arkret/self/current-state/exact")
                    .canonical_json(&request.request())?,
                StatusCode::OK,
            )
            .await?,
        )?;
        ensure!(
            matches!(
                replacement,
                ExactCurrentStateReadResponseBody::Present {
                    current_state: ExactCurrentState::StrandWatch(_),
                    ..
                }
            ),
            "replacement device lost the Account Watch"
        );
        let mut cleared = client_b
            .author_event(
                &realm_id,
                EventKind::StrandWatchSet.as_str(),
                serde_json::to_value(StrandWatchSetPayload::clear(request.strand_id)
                    .with_expected_value(arkret_models_collaboration::strand_watch_operations::StrandWatchValue::Set(
                        arkret_models_collaboration::events_payloads::strand::StrandWatchExpectedValue {level:StrandWatchLevel::All,level_public:None})))?,
            )
            .await?;
        crate::harness::refresh_typed_event_proof_with_signing_seed(
            &mut cleared,
            client_b
                .principal
                .as_ref()
                .context("accepted replacement device")?
                .device_signing_key
                .to_bytes(),
        )?;
        submit_and_expect_commit(&client_b, &alice_account, &client_b.device_id, &cleared).await?;
        println!(
            "[watch-device-replacement] independent_native_stations=1 real_security_rotation_revoke=1 old_device_late_result_refused=1 accepted_replacement_device_reads_and_clears_same_account=1"
        );
    }

    // 6. Control Event by device A: Alice leaves the B-governed Realm.
    let leave = events_a
        .author_event(
            &realm_id,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm_id,
                alice_account.clone(),
                MembershipPayloadState::Leave,
                "cross-Station human Control Event",
            )?,
        )
        .await?;
    let leave_commit =
        submit_and_expect_commit(&events_a, &alice_account, DEVICE_A, &leave).await?;
    ensure_commit_signed_by(&leave_commit, governance_station)?;
    ensure_same_commit(
        &leave_commit,
        &wait_for_committed(&bob, &leave.event_id).await?,
    )?;
    if !watch {
        // 7. A revokes device C through the live SecurityRotation path.
        let (rotation, _) = signer
            .rotation(
                "fa01",
                DEVICE_C,
                seed_a,
                seed_a,
                &old,
                &selected.active_series.authority_commit_id,
            )
            .await?;
        Box::pin(call_device_release::run(
            account_station,
            &events_a,
            &client_c,
            &alice_account,
            &media_pause,
            async {
                let created = create(&client_a, &rotation).await?;
                wait_for_accepted_revoke(&client_a, &created).await
            },
        ))
        .await?;
    }
    ensure!(
        refused(&client_c).await?,
        "the revoked device C still authenticates at its account Station"
    );

    // 8. An Event device C signed is refused by A's live gate with device_revoked, and B never
    //    commits it.
    let station_a_id = DidCoreId::new(account_station.service_id().as_str().to_owned())?;
    let revoked_method =
        DidUrl::new(format!("{}#{DEVICE_C}", principal.did)).map_err(|error| anyhow!("{error}"))?;
    let revoked_event = event_envelope_with_signing_identity(
        principal.did.as_str(),
        &realm_id,
        EventKind::MessageCreate.as_str(),
        message_create_text_payload(&strand_id, "signed by a revoked device")?,
        DEVICE_C_SEED,
        &revoked_method,
        Some(&station_a_id),
    );
    ensure_human_producer(&revoked_event, &alice_account, DEVICE_C)?;
    let refusal = expect_api_error(
        events_a
            .post("/_arkret/self/events")
            .json(&crate::publication::initial_submission(
                revoked_event.clone(),
                "",
            )?),
        StatusCode::CONFLICT,
        ErrorCode::DeviceRevoked.as_str(),
    )
    .await
    .context("the account Station did not refuse the revoked device's Event with device_revoked")?;
    let _ = refusal;
    ensure_never_committed(&bob, &revoked_event.event_id, Duration::from_secs(10)).await?;
    ensure_absent_from_stream(&bob, &realm_id, &revoked_event.event_id).await?;

    drop(coauth);
    Ok(())
}

/// A public Realm created by `creator`, whose plaintext Message bodies every
/// Station in `plaintext_stations` may hold.
async fn create_public_realm(
    creator: &TestActorClient,
    title: &str,
    plaintext_stations: &[&ArkretServer],
) -> Result<String> {
    create_realm_with_join_rule(creator, title, "public", plaintext_stations).await
}

/// A Realm created by `creator` under `join_rule`, whose plaintext Message
/// bodies every Station in `plaintext_stations` may hold.
pub async fn create_realm_with_join_rule(
    creator: &TestActorClient,
    title: &str,
    join_rule: &str,
    plaintext_stations: &[&ArkretServer],
) -> Result<String> {
    let created = creator
        .create_realm_with(json!({
            "title": title,
            "summary": title,
            "public": false,
            "join_rule": join_rule,
            "plaintext_visible_services": plaintext_stations
                .iter()
                .map(|station| station.service_id().to_string())
                .collect::<Vec<_>>(),
        }))
        .await?;
    created["realm_id"]
        .as_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| anyhow!("create Realm response did not include realm_id: {created}"))
}

/// `ak.self.realm_join.command.prepare.v1` on the applicant's own Station,
/// naming the governance Station only as an untrusted locator.
pub async fn prepare_join(
    client: &TestActorClient,
    realm_id: &str,
    governance: &ArkretServer,
    request_id: &str,
    intent: RealmJoinIntent,
) -> Result<()> {
    let invite_id = match &intent {
        RealmJoinIntent::InviteAccept { invite_id } => Some(invite_id.clone()),
        RealmJoinIntent::InviteLinkAccept { .. }
        | RealmJoinIntent::MemberJoin
        | RealmJoinIntent::Knock => None,
    };
    let body = SelfRealmJoinPrepareRequestBody {
        request_id: RequestId::new(request_id.to_owned())?,
        target: RealmJoinTarget {
            realm_id: RealmId::new(realm_id.to_owned())?,
            invite_id,
            authority_locator_hints: vec![RealmJoinCandidate {
                service_kind: RealmJoinCandidateServiceKind::Station,
                service_id: governance.service_id().clone(),
                endpoint_url: None,
                source: AuthorityLocatorSource::Directory,
            }],

            realm_invite_link_id: match &intent {
                RealmJoinIntent::InviteLinkAccept {
                    realm_invite_link_id,
                    ..
                } => Some(realm_invite_link_id.clone()),
                _ => None,
            },
        },
        intent,
    };
    body.validate()?;
    let outcome: SelfRealmJoinPrepareResponseBody = serde_json::from_value(
        expect_json(
            client.post("/_arkret/self/realm-joins/prepare").json(&body),
            StatusCode::OK,
        )
        .await?,
    )?;
    ensure!(
        outcome
            .authority_bundle
            .current_assertion
            .current_service_id
            == *governance.service_id(),
        "the prepared join does not name the governance Station"
    );
    Ok(())
}

/// The Realm controller grants `member` the Realm-wide Message action.
pub async fn grant_message_create(
    controller: &TestActorClient,
    controller_station: &ArkretServer,
    realm_id: &str,
    member: &AccountId,
) -> Result<()> {
    grant_realm_actions(
        controller,
        controller_station,
        realm_id,
        member,
        &[arkret_wire::CapabilityActionId::MESSAGE_CREATE],
    )
    .await?;
    Ok(())
}

/// The Realm controller grants `member` the Realm-wide `actions`; returns the
/// grant's Commit.
pub async fn grant_realm_actions(
    controller: &TestActorClient,
    controller_station: &ArkretServer,
    realm_id: &str,
    member: &AccountId,
    actions: &[&str],
) -> Result<StreamCommit> {
    let realm = RealmId::new(realm_id.to_owned())?;
    let controller_account = AccountId::new(
        controller
            .principal
            .as_ref()
            .context("the controller carries its provisioned principal")?
            .core_id
            .clone(),
        controller_station.service_id().clone(),
    );
    let issuer = ActorId::account(controller_account.clone());
    let grant = arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody {
        schema: "ak.schema.capability.v1".to_owned(),
        realm_id: Some(realm.clone()),
        issuer_id: issuer,
        subject: arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
            ActorId::account(member.clone()),
        ),
        actions: actions.iter().map(|action| (*action).to_owned()).collect(),
        resources: vec![serde_json::from_value(json!({
            "kind": "realm",
            "realm_id": realm_id
        }))?],
        constraints: Default::default(),
        issuer_authority_refs: vec![arkret::IssuerAuthorityRef::RealmRoot {
            realm_id: realm.clone(),
            authority_event_ref: realm.event_id(),
            authority_generation: 0,
        }],
        issued_at: arkret_canonical::Timestamp::now(),
    };
    let payload =
        arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload { grant };
    let event = controller
        .author_event(
            realm_id,
            EventKind::CapabilityGrant.as_str(),
            serde_json::to_value(payload)?,
        )
        .await?;
    submit_and_expect_commit(
        controller,
        &controller_account,
        &controller.device_id,
        &event,
    )
    .await
}

/// A discussion Message carrying only an RFC 9420 ciphertext envelope.
fn ciphertext_message_payload(strand_id: &str, group_state_ref: &EventId) -> Result<Value> {
    let reference = group_state_ref.clone();
    let fixture =
        arkret_schema_conformance::spec_json_artifact("fixtures/content-history-fixture.json")?;
    // Negative admission fixture: no native MLS state or root publication is asserted.
    let mut envelope: EncryptedEnvelope =
        serde_json::from_value(fixture["kat"]["envelope"].clone())?;
    let EncryptedEnvelopeEncryptionContext::EpochContent {
        epoch,
        group_state_ref,
        ..
    } = &mut envelope.encryption_context;
    *epoch = 0;
    *group_state_ref = reference;
    let payload = json!({
        "strand_id": strand_id,
        "track_name": "discussion",
        "encrypted_content": envelope,
    });
    // The envelope serializes in struct order; the submitted payload must be
    // canonical JSON.
    Ok(serde_json::from_slice(
        &arkret_canonical::canonical_json_bytes(&payload)?,
    )?)
}

pub fn database(scenario: &str) -> Result<Option<EphemeralPg>> {
    let database = spawn_ephemeral_postgres_for("COTEST_COLAND_DATABASE_URL")?;
    if database.is_none() {
        skip_or_fail(scenario, "PostgreSQL unavailable")?;
    }
    Ok(database)
}

pub fn membership_payload(
    realm_id: &str,
    member: AccountId,
    membership: MembershipPayloadState,
    reason: &str,
) -> Result<Value> {
    let realm_id = RealmId::new(realm_id.to_owned())?;
    let member = ActorId::account(member);
    let payload = if membership == MembershipPayloadState::Join {
        MembershipPayload::join(realm_id, member, reason).to_value()?
    } else {
        MembershipPayload::transition(membership, member, reason)
            .with_realm_id(realm_id)
            .to_value()?
    };
    arkret_schema_conformance::event_payload_validator_catalog()?
        .validate_payload(EventKind::MemberState.as_str(), &payload)?;
    Ok(payload)
}

fn ensure_human_producer(event: &Event, account: &AccountId, device: &str) -> Result<()> {
    let producer = event
        .account_device_producer()?
        .context("the harness Event is not signed by a human Account device")?;
    ensure!(
        &producer.account_id == account && producer.device_id.as_str() == device,
        "the Event's actual signer is not {device} of the expected Account"
    );
    Ok(())
}

/// Submit through the self surface and require the committed outcome. The
/// self submission is the bare Event: it never carries device evidence, whether
/// the Realm is governed here or forwarded elsewhere.
pub async fn submit_and_expect_commit(
    client: &TestActorClient,
    account: &AccountId,
    device: &str,
    event: &Event,
) -> Result<StreamCommit> {
    submit_original(
        client,
        account,
        device,
        crate::publication::initial_submission(event.clone(), "")?,
    )
    .await
}

pub async fn submit_genesis_and_expect_commit(
    client: &TestActorClient,
    account: &AccountId,
    device: &str,
    event: &Event,
    material: &arkret_wire::MlsGroupStateMaterial,
) -> Result<StreamCommit> {
    let submission = arkret_wire::EventAdmissionSubmission::with_genesis_material(
        event.clone(),
        material.clone(),
    );
    submit_original(client, account, device, submission).await
}

async fn submit_original(
    client: &TestActorClient,
    account: &AccountId,
    device: &str,
    submission: arkret_wire::EventAdmissionSubmission,
) -> Result<StreamCommit> {
    let event = &submission.event;
    ensure_human_producer(event, account, device)?;
    ensure!(
        serde_json::to_value(&submission)?
            .get(EVIDENCE_MEMBER)
            .is_none(),
        "a self submission carries producer device evidence"
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let outcome: AuthoritySubmitResponseBody = loop {
        let response =
            crate::harness::send_recorded(client.post("/_arkret/self/events").json(&submission))
                .await?;
        if response.status == StatusCode::OK {
            break serde_json::from_value(response.json()?)?;
        }
        let problem: arkret_wire::Problem = serde_json::from_value(response.json()?)?;
        ensure!(
            response.status == StatusCode::SERVICE_UNAVAILABLE
                && problem.error_code() == Some(ErrorCode::TemporarilyUnavailable)
                && Instant::now() < deadline,
            "exact native Event submission could not recover: {}",
            response.context()
        );
        // The Station may lose a stream-head race. Recover only this frozen
        // signed Event; authoring a replacement could duplicate its effect.
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    // Exact retry may recover the original Commit as `duplicate`. Bind both
    // closed accepted statuses to the same frozen Event, Realm and scope stream.
    outcome.validate_for_request(&arkret_wire::AuthoritySubmitRequestBody::Event(
        submission.clone(),
    ))?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = outcome else {
        bail!("{} was not accepted: {outcome:?}", event.kind.as_str());
    };
    ensure!(
        commit.event_ref == event.event_id,
        "{} was not committed as submitted",
        event.kind.as_str()
    );
    commit.validate_shape()?;
    Ok(commit)
}

/// Freeze once through the production client seam, discard a successful
/// authority response, reopen the native outbound store and replay exact bytes.
/// This covers plaintext transport recovery; MLS private-state recovery has its
/// own joint acceptance and must not be inferred from this leg.
async fn submit_message_with_lost_response_and_native_reopen(
    client: &TestActorClient,
    account: &AccountId,
    event: &Event,
) -> Result<StreamCommit> {
    let principal = client
        .principal
        .as_ref()
        .context("accepted founding device")?;
    let method = event
        .producer_proof
        .as_ref()
        .context("device proof")?
        .verification_method
        .as_str()
        .to_owned();
    let mut unsigned = event.clone();
    unsigned.producer_proof = None;
    let authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        unsigned,
        arkret_canonical::DigestSuite::Sha256,
    )?;
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(
        principal.device_signing_key.clone(),
        method,
    );
    let frozen = garth::MessageAuthoringSession::from_authored_event(authored)?
        .sign(&signer, arkret_signatures::SignEventOptions::new())?;
    submit_frozen_message_with_lost_response_and_native_reopen(client, account, frozen).await
}

async fn submit_frozen_message_with_lost_response_and_native_reopen(
    client: &TestActorClient,
    account: &AccountId,
    mut frozen: garth::FrozenMessageSubmission,
) -> Result<StreamCommit> {
    use garth::OutboundQueueStore;
    let event = frozen.request().submission.event.clone();
    ensure_human_producer(
        &frozen.request().submission.event,
        account,
        &client.device_id,
    )?;
    let event_id = frozen.request().submission.event.event_id.clone();
    let exact = frozen.canonical_submission_bytes().to_vec();
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("outbound.json");
    let engine = garth::OutboundEngine::new(garth::FileStore::open(&path)?, garth::SystemClock);
    engine
        .enqueue(frozen.clone().into_queued_submission())
        .await?;
    frozen.mark_forwarding();
    ensure!(frozen.state() == garth::MessageSubmissionState::Forwarding);
    let original: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            client
                .post("/_arkret/self/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(exact.clone()),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        status,
        commit: original_commit,
    } = original
    else {
        bail!("the initial frozen message was refused: {original:?}");
    };
    ensure!(status == AuthorityCommitStatus::Committed);
    // The client crashes before recording the result; no terminal state is stored.
    drop(engine);
    drop(frozen);
    let reopened = garth::FileStore::open(&path)?;
    let snapshot = reopened
        .mutate_outbound(|queue| Ok(queue.snapshot()))
        .await?;
    ensure!(snapshot.items.len() == 1);
    let pending = &snapshot.items[0];
    ensure!(pending.status == garth::SendQueueStatus::Queued);
    ensure!(
        arkret_canonical::canonical_json_bytes(pending.request())? == exact,
        "native reopen rewrote the signed request"
    );
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            client
                .post("/_arkret/self/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(exact),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted { commit, .. } = &replay else {
        bail!("the frozen replay was refused: {replay:?}");
    };
    ensure!(
        *commit == original_commit,
        "exact replay allocated another StreamCommit"
    );
    let arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(submission) =
        pending.request()
    else {
        bail!("the queue lost its ordinary message branch")
    };
    let mut restored =
        garth::FrozenMessageSubmission::from_signed_request(garth::FrozenMessageRequest {
            submission: submission.clone(),
        })?;
    ensure!(restored.state() == garth::MessageSubmissionState::Queued);
    ensure!(restored.apply_outcome(replay)?.is_none());
    ensure!(restored.state() == garth::MessageSubmissionState::Committed);
    let realm_id = event.require_realm_id()?.clone();
    let observed = client
        .sdk()
        .scan_commit_stream_to_head(StreamRef::Realm { realm_id }, None, 1000)
        .await?;
    ensure!(
        observed
            .committed_events
            .iter()
            .filter(|view| view.commit().event_ref == event_id)
            .count()
            == 1,
        "lost-response replay duplicated the canonical message"
    );
    Ok(original_commit)
}

/// The StreamCommit is the governance Station's own signature.
pub fn ensure_commit_signed_by(commit: &StreamCommit, governance: &ArkretServer) -> Result<()> {
    let signer = commit
        .signature
        .verification_method
        .as_str()
        .split_once('#')
        .map(|(did, _)| did)
        .context("StreamCommit signature method has no fragment")?;
    ensure!(
        signer == governance.service_did().as_str(),
        "StreamCommit for {} was signed by {signer}, not the governance Station",
        commit.event_ref
    );
    Ok(())
}

pub fn ensure_same_commit(submitted: &StreamCommit, observed: &CommittedEventView) -> Result<()> {
    ensure!(
        observed.commit() == submitted,
        "the governance Station holds a different StreamCommit for {}",
        submitted.event_ref
    );
    Ok(())
}

fn committed_event_read_failure_diagnostic(error: &arkret_http_client::Error) -> Value {
    let status = match error {
        arkret_http_client::Error::Api { status, .. } => Some(*status),
        _ => None,
    };
    json!({
        "stage": "committed_event_read_deadline",
        "status": status,
        "error_code": error.error_code().map(ErrorCode::as_str),
    })
}

pub(crate) async fn wait_for_member_snapshot(
    client: &TestActorClient,
    realm: &arkret_wire::RealmId,
) -> Result<arkret_wire::RealmStateSnapshot> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);
    loop {
        match client
            .sdk()
            .realm_state_snapshot_head(&arkret_wire::StreamRef::Realm {
                realm_id: (realm).clone(),
            })
            .await
        {
            Ok(snapshot) => return Ok(snapshot),
            Err(arkret_http_client::Error::Api {
                status: 503, error, ..
            }) if error.error_code()
                == Some(arkret_wire::ErrorCode::RealmStateSnapshotUnavailable)
                && tokio::time::Instant::now() < deadline =>
            {
                // A member read schedules native convergence when its durable
                // cut trails the governor. Retry only this registered current
                // read; an exact historical refusal is never replaced/retried.
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

/// Install the member's complete signed snapshot at the exact governing stream head.
pub async fn wait_for_signed_member_cut(
    member: &TestActorClient,
    owner: &TestActorClient,
    governor: &arkret_wire::DidCoreId,
    realm: &str,
    commit: &arkret_wire::StreamCommit,
) -> Result<()> {
    let realm = arkret_wire::RealmId::new(realm)?;
    let snapshot = wait_for_member_snapshot(member, &realm).await?;
    snapshot.require_full_recovery()?;
    crate::scenarios::strand_watch_live::verify_governing_snapshot(owner, governor, &snapshot)
        .await?;
    ensure!(
        &snapshot.realm_id == &realm
            && snapshot
                .visible_stream_heads
                .iter()
                .any(|head| head.stream_ref == commit.stream_ref
                    && head.stream_position == commit.stream_position
                    && head.commit_id == commit.commit_id),
        "the member's signed snapshot does not cover the requested governance Commit"
    );
    Ok(())
}

pub async fn wait_for_committed(
    client: &TestActorClient,
    event_id: &EventId,
) -> Result<CommittedEventView> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match client.sdk().committed_event_get(event_id).await {
            Ok(view) => {
                view.validate_shape()?;
                ensure!(view.commit().event_ref == *event_id);
                return Ok(view);
            }
            Err(error) => {
                if Instant::now() >= deadline {
                    eprintln!(
                        "[committed-event-read-diagnostic] {}",
                        committed_event_read_failure_diagnostic(&error)
                    );
                    bail!("committed Event {event_id} did not reach the Station");
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

pub async fn ensure_never_committed(
    client: &TestActorClient,
    event_id: &EventId,
    window: Duration,
) -> Result<()> {
    let deadline = Instant::now() + window;
    while Instant::now() < deadline {
        ensure!(
            client.sdk().committed_event_get(event_id).await.is_err(),
            "the governance Station committed {event_id} after the account Station refused it"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Ok(())
}

async fn ensure_absent_from_stream(
    client: &TestActorClient,
    realm_id: &str,
    event_id: &EventId,
) -> Result<()> {
    let realm_id = RealmId::new(realm_id.to_owned())?;
    let outcome = client
        .sdk()
        .scan_commit_stream_to_head(StreamRef::Realm { realm_id }, None, 1000)
        .await?;
    ensure!(
        outcome
            .committed_events
            .iter()
            .all(|item| item.commit().event_ref != *event_id),
        "the governance Realm stream contains the refused Event {event_id}"
    );
    Ok(())
}

pub(crate) async fn wait_for_accepted_revoke(
    client: &TestActorClient,
    created: &SecurityRotationTransaction,
) -> Result<()> {
    let path = format!(
        "/_arkret/self/security-transactions/{}",
        created.transaction_id
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut current = created.clone();
    loop {
        if let Some(outcome) = &current.revoke_command_outcome {
            ensure!(
                outcome.outcome == SecurityRotationRevokeCommandDecision::Accepted,
                "the device revoke was not accepted: {current:?}"
            );
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("the device revoke was never decided: {current:?}");
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let next: SecurityTransaction =
            serde_json::from_value(expect_json(client.get(&path), StatusCode::OK).await?)?;
        let SecurityTransaction::SecurityRotation(next) = next else {
            bail!("the rotation resource changed transaction kind");
        };
        next.validate_structural()?;
        ensure!(
            next.transaction_id == created.transaction_id,
            "the rotation resource changed its exact transaction"
        );
        current = next;
    }
}

/// Local authoring, exact frozen submission recovery and durable Account cursor replay.
pub async fn run_local_message_and_account_cursor_recovery_live() -> Result<()> {
    let label = "local-message-cursor-recovery";
    let Some(database) = database(label)? else {
        return Ok(());
    };
    let coauth = MockCoauthIntrospectionServer::spawn_with_internal_secret(
        HARNESS_INTERNAL_AUTHORITY_SECRET,
    )
    .await?;
    let Some(group) = TestServerGroup::try_multi_external_with_node_envs(
        label,
        &[station_env(&database.connect_url, &coauth)],
    )
    .await?
    else {
        return skip_or_fail(label, "prebuilt Coland unavailable");
    };
    let station = group.server(0);
    let (alice, account) = standard_client(
        station,
        &coauth,
        "local-recovery-alice",
        SAME_STATION_DEVICE,
    )
    .await?;
    let realm = create_public_realm(
        &alice,
        "Local authoring and durable cursor recovery",
        &[station],
    )
    .await?;
    let strand = alice.default_strand_id(&realm)?;
    let realm_id = RealmId::new(realm.clone())?;
    let snapshot = crate::scenarios::strand_watch_live::signed_snapshot(&alice, &realm_id).await?;
    let accepted_strand = snapshot
        .current_state_entries
        .iter()
        .find_map(|row| match row {
            arkret_wire::CurrentState::Value {
                selector: arkret_wire::CurrentSelector::Strand { strand_id },
                value,
                ..
            } if strand_id.as_str() == strand => Some(value.clone()),
            _ => None,
        })
        .context("accepted signed current has no target Strand")?;
    let accepted_strand: arkret_models_collaboration::objects::strand::Strand =
        serde_json::from_value(accepted_strand)?;
    ensure!(
        accepted_strand.realm_id == realm_id,
        "default target is not the accepted Realm-scoped Strand"
    );
    let directory = tempfile::tempdir()?;
    let cursor_path = directory.path().join("account.json");
    let before = run_durable_account_round(&alice, &account, &realm, &cursor_path, None).await?;
    let event = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(&strand, "frozen local recovery")?,
        )
        .await?;
    let frozen =
        garth::FrozenMessageSubmission::from_signed_request(garth::FrozenMessageRequest {
            submission: arkret_wire::EventAdmissionSubmission::new(event.clone()),
        })?;
    let commit = submit_frozen_message_with_lost_response_and_native_reopen(
        &alice,
        &account,
        frozen.clone(),
    )
    .await?;
    let after = run_durable_account_round(
        &alice,
        &account,
        &realm,
        &cursor_path,
        Some((&event.event_id, &commit)),
    )
    .await?;
    ensure!(
        after.cursor != before.cursor,
        "committed message did not advance durable Account cursor"
    );
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            alice
                .post("/_arkret/self/events")
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(frozen.canonical_submission_bytes().to_vec()),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        commit: replayed, ..
    } = replay
    else {
        bail!("exact local submission retry was not accepted");
    };
    ensure!(replayed == commit, "exact replay allocated a second Commit");
    let fresh_event = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            message_create_text_payload(&strand, "a separate local intent")?,
        )
        .await?;
    let fresh_commit =
        submit_message_with_lost_response_and_native_reopen(&alice, &account, &fresh_event).await?;
    ensure!(
        fresh_commit.stream_position == commit.stream_position + 1,
        "local authoring or exact retry wrote a hidden Commit"
    );
    ensure_commit_signed_by(&commit, station)?;
    ensure_commit_signed_by(&fresh_commit, station)?;
    Ok(())
}

async fn run_durable_account_round(
    client: &TestActorClient,
    account: &AccountId,
    realm: &str,
    path: &std::path::Path,
    expected: Option<(&EventId, &StreamCommit)>,
) -> Result<garth::AccountCursorCheckpoint> {
    use arkret_models_collaboration::sync_frames::account_subscribe::{
        AccountSubscribeBatch, AccountSubscribeParameters,
    };
    use garth::{
        AccountBatchProjector, AccountSubscription, CursorScope, CursorStore, FileStore,
        NativeExecutor,
    };
    struct Projector {
        control: garth::SubscriptionControl,
        expected: Option<(EventId, StreamCommit)>,
        observed: std::sync::atomic::AtomicBool,
    }
    impl AccountBatchProjector for Projector {
        async fn project(&self, batch: &AccountSubscribeBatch) -> garth::Result<()> {
            if let Some((event_id, commit)) = &self.expected {
                let found = batch
                    .frames
                    .iter()
                    .filter_map(|frame| frame.realms_page.as_ref())
                    .flat_map(|realms| realms.entries.values())
                    .filter_map(|entry| entry.committed_events.as_ref())
                    .flatten()
                    .find(|view| &view.commit().event_ref == event_id);
                let Some(view) = found else {
                    return Err(garth::Error::Protocol(
                        "resumed Account batch omitted queued committed message".to_owned(),
                    ));
                };
                view.validate_shape()?;
                if view.commit() != commit || view.reducer_input().is_none() {
                    return Err(garth::Error::Protocol(
                        "Account readback does not bind exact Event and StreamCommit".to_owned(),
                    ));
                }
                self.observed
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            self.control.cancel();
            Ok(())
        }
    }
    let store = FileStore::open(path)?;
    let runner = AccountSubscription::new(NativeExecutor, store.clone());
    let projector = Projector {
        control: runner.control(),
        expected: expected.map(|(event, commit)| (event.clone(), commit.clone())),
        observed: std::sync::atomic::AtomicBool::new(false),
    };
    let request: AccountSubscribeParameters = serde_json::from_value(
        json!({"filter":{"realm_ids":[realm],"max_window_event_count":100}}),
    )?;
    let device = arkret_wire::DeviceId::new(client.device_id.clone())?;
    tokio::time::timeout(
        Duration::from_secs(45),
        runner.run(
            &client.sdk(),
            &projector,
            None,
            ActorId::account(account.clone()),
            device.clone(),
            request,
        ),
    )
    .await
    .context("durable Account subscription timed out")??;
    ensure!(expected.is_none() || projector.observed.load(std::sync::atomic::Ordering::SeqCst));
    let scope = CursorScope::Account {
        service_id: None,
        actor_id: ActorId::account(account.clone()),
        device_id: device,
    };
    let checkpoint = store
        .load_account_checkpoint(scope.clone())
        .await?
        .context("Garth persisted no Account checkpoint")?;
    drop(runner);
    drop(store);
    let reopened = FileStore::open(path)?
        .load_account_checkpoint(scope)
        .await?
        .context("native cursor reopen lost checkpoint")?;
    ensure!(reopened == checkpoint, "durable cursor changed on reopen");
    Ok(reopened)
}

/// Plaintext poll admission and revision history on the real authority stream.
pub async fn run_plaintext_poll_revision_live() -> Result<()> {
    use crate::harness::deployment::{actual_agent_deployment_configured, additional_controller};

    let deployment =
        actual_agent_deployment_configured("plaintext-poll-revision", false, Some(10), &[]).await?;
    let station = &deployment.station;
    let alice = deployment.controller.clone();
    let account = deployment.account.clone();
    let alice_device = alice.device_id.as_str();
    let realm = create_public_realm(&alice, "Durable poll revisions", &[station]).await?;
    let bob = additional_controller(&deployment, "poll-revision-bob", SECOND_MEMBER_DEVICE).await?;
    let bob_account = AccountId::new(
        bob.principal
            .as_ref()
            .context("poll participant principal")?
            .core_id
            .clone(),
        station.service_id().clone(),
    );
    let join = bob
        .author_event(
            &realm,
            EventKind::MemberState.as_str(),
            membership_payload(
                &realm,
                bob_account.clone(),
                MembershipPayloadState::Join,
                "second poll participant",
            )?,
        )
        .await?;
    submit_and_expect_commit(&bob, &bob_account, SECOND_MEMBER_DEVICE, &join).await?;
    grant_realm_actions(
        &alice,
        station,
        &realm,
        &bob_account,
        &[EventKind::PollClose.as_str()],
    )
    .await?;
    let strand = alice.default_strand_id(&realm)?;
    let definition = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            json!({
                "strand_id":strand, "track_name":"discussion",
                "content":{"kind":"ak.content.poll","body":"Choose one",
                    "poll":{"kind":"disclosed","max_selection_count":1,
                        "answers":[{"id":"a","text":{"kind":"ak.content.text","body":"A"}},
                            {"id":"b","text":{"kind":"ak.content.text","body":"B"}}]}},
            }),
        )
        .await?;
    let original_commit =
        submit_and_expect_commit(&alice, &account, alice_device, &definition).await?;
    let poll_ref = arkret_wire::MessageId::from_event_id(&definition.event_id);
    let response_payload = |selections: Value, heads: Value| {
        let content =
            arkret_models_collaboration::events_payloads::message::ContentBlock::from_value(
                json!({
                    "kind":"ak.content.poll.response", "body":"vote",
                    "poll_response":{"poll_message_id":poll_ref,"selections":selections},
                }),
            )
            .expect("registered poll response content");
        let payload = arkret_models_collaboration::events_payloads::message::MessageCreatePayload::with_content(
            arkret_wire::StrandId::new(strand.clone()).expect("accepted discussion Strand"),
            "discussion", content,
        ).with_poll_response_heads(serde_json::from_value(heads).expect("typed response heads"))
            .expect("valid response-head carrier");
        serde_json::to_value(payload).expect("serialize closed MessageCreatePayload")
    };
    let first = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            response_payload(json!(["a"]), json!([])),
        )
        .await?;
    let first_commit = submit_and_expect_commit(&alice, &account, alice_device, &first).await?;
    let replacement = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            response_payload(
                json!(["b"]),
                json!([{"poll_event_id":definition.event_id,"response_event_id":first.event_id}]),
            ),
        )
        .await?;
    let replacement_commit =
        submit_and_expect_commit(&alice, &account, alice_device, &replacement).await?;
    let replay_request = arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(replacement.clone()),
    );
    let replay: AuthoritySubmitResponseBody = serde_json::from_value(
        expect_json(
            alice.post("/_arkret/self/events").json(&replay_request),
            StatusCode::OK,
        )
        .await?,
    )?;
    let AuthoritySubmitResponseBody::Accepted {
        status,
        commit: replay_commit,
    } = replay
    else {
        bail!("poll exact replay was not accepted: {replay:?}");
    };
    ensure!(
        status == AuthorityCommitStatus::Duplicate,
        "poll replay was not classified as an exact duplicate"
    );
    ensure!(
        replay_commit == replacement_commit,
        "poll exact replay allocated a second vote"
    );
    let mut refused_ids = Vec::new();
    for (label, payload) in [
        (
            "unknown answer",
            response_payload(json!(["missing"]), json!([])),
        ),
        (
            "too many answers",
            response_payload(json!(["a", "b"]), json!([])),
        ),
        (
            "nonresponse predecessor",
            response_payload(
                json!(["a"]),
                json!([{
                    "poll_event_id":definition.event_id,"response_event_id":definition.event_id,
                }]),
            ),
        ),
        (
            "nonpoll target",
            response_payload(
                json!(["a"]),
                json!([{
                    "poll_event_id":first.event_id,"response_event_id":first.event_id,
                }]),
            ),
        ),
    ] {
        let refused = alice
            .author_event(&realm, EventKind::MessageCreate.as_str(), payload)
            .await?;
        let body = arkret_wire::AuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(refused.clone()),
        );
        expect_api_error(
            alice.post("/_arkret/self/events").json(&body),
            StatusCode::CONFLICT,
            "failed_precondition",
        )
        .await
        .with_context(|| format!("poll admission accepted {label}"))?;
        ensure_absent_from_stream(&alice, &realm, &refused.event_id).await?;
        refused_ids.push(refused.event_id.to_string());
    }
    // Replacement declarations are audit statements, not a CAS requirement:
    // omitting heads does not prevent a later accepted response becoming current.
    let last = alice
        .author_event(
            &realm,
            EventKind::MessageCreate.as_str(),
            response_payload(json!(["a"]), json!([])),
        )
        .await?;
    let last_commit = submit_and_expect_commit(&alice, &account, alice_device, &last).await?;
    ensure!(first_commit.stream_position == original_commit.stream_position + 1);
    ensure!(replacement_commit.stream_position == first_commit.stream_position + 1);
    ensure!(
        last_commit.stream_position == replacement_commit.stream_position + 1,
        "refused polls or exact replay mutated the authority stream"
    );
    let close_payload = json!({"strand_id": strand, "poll_message_id": poll_ref});
    let refused_close = bob
        .author_event(&realm, EventKind::PollClose.as_str(), close_payload.clone())
        .await?;
    let close_request = arkret_wire::AuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(refused_close.clone()),
    );
    let problem = expect_api_error(
        bob.post("/_arkret/self/events").json(&close_request),
        StatusCode::FORBIDDEN,
        "capability_denied",
    )
    .await?;
    ensure!(
        problem
            .extensions
            .get("reason_code")
            .and_then(Value::as_str)
            == Some("poll_close_not_creator"),
        "the non-creator close did not reach the poll creator check"
    );
    ensure_absent_from_stream(&alice, &realm, &refused_close.event_id).await?;
    refused_ids.push(refused_close.event_id.to_string());
    let close = alice
        .author_event(&realm, EventKind::PollClose.as_str(), close_payload)
        .await?;
    let close_commit = submit_and_expect_commit(&alice, &account, alice_device, &close).await?;
    ensure!(
        close_commit.stream_position == last_commit.stream_position + 1,
        "the refused close advanced the authority stream"
    );
    let stream_ref = StreamRef::Realm {
        realm_id: RealmId::new(realm.clone())?,
    };
    use sha2::Digest as _;
    let nonce = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        sha2::Sha256::digest(format!(
            "poll:{realm}:{}",
            arkret_canonical::Timestamp::now().as_nanosecond()
        ))
        .as_slice(),
    ))
    .map_err(anyhow::Error::msg)?;
    let request = arkret_wire::RealmAuthorityBundleRequestBody {
        realm_id: RealmId::new(realm.clone())?,
        nonce: nonce.clone(),
    };
    let http = alice.sdk();
    let authority = garth::AuthorityClient::new(http.clone());
    let bundle = authority.resolve_authority(&request).await?;
    let freshness =
        arkret_identity::RealmAuthorityFreshness::new(arkret_canonical::Timestamp::now(), nonce);
    let keys = garth::fetch_historical_station_key_directory(&http, &bundle, None, None).await?;
    let mut replica = garth::RealmReplica::new(request.realm_id.clone());
    replica.install_verified_authority(&request, bundle.clone(), &freshness, &keys)?;
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: stream_ref.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 1000,
    };
    let page = authority.scan(&scan).await?;
    ensure!(
        !page.truncated,
        "small poll fixture must fit a complete verified prefix"
    );
    let page_keys =
        garth::fetch_historical_station_key_directory(&http, &bundle, Some(&page), None).await?;
    let page = replica.apply_verified_scan(&scan, page, &freshness, &page_keys)?;
    ensure!(
        replica
            .verified_head(&stream_ref)
            .is_some_and(|head| head.commit_id == close_commit.commit_id)
    );
    let responses = [&first, &replacement, &last];
    let response_refs = page
        .rows()
        .iter()
        .filter_map(|view| {
            responses
                .iter()
                .find(|event| event.event_id == view.commit().event_ref)
                .map(|_| (view.commit().event_ref.clone(), view))
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    ensure!(
        response_refs.len() == 3,
        "accepted poll response history was lost"
    );
    let partition = arkret_models_collaboration::poll::PollPartition {
        realm_id: RealmId::new(realm.clone())?,
        stream_ref,
        poll_ref,
        poll_event_ref: definition.event_id.clone(),
        actor_id: ActorId::account(account),
    };
    let answers = ["a".to_owned(), "b".to_owned()].into_iter().collect();
    let mut set = arkret_models_collaboration::poll::PollResponseSet::default();
    // Reverse application order proves arrival order is not winner authority.
    for event in responses.into_iter().rev() {
        let view = response_refs[&event.event_id];
        ensure!(view.reducer_input() == Some(event));
        let commit = view.commit();
        ensure_commit_signed_by(commit, station)?;
        let accepted_ref = arkret_wire::CommittedEventRef {
            event_id: event.event_id.clone(),
            commit_id: commit.commit_id.clone(),
            stream_ref: commit.stream_ref.clone(),
            stream_position: commit.stream_position,
        };
        let selections: Vec<String> = serde_json::from_value(
            event.payload["content"]["poll_response"]["selections"].clone(),
        )?;
        let heads = serde_json::from_value(
            event
                .payload
                .get("poll_response_heads")
                .cloned()
                .unwrap_or_else(|| json!([])),
        )?;
        let response = arkret_models_collaboration::poll::VerifiedPollVote::new(
            partition.clone(),
            accepted_ref,
            &selections,
            &answers,
            1,
            heads,
            |id| {
                response_refs.get(id).map(|view| {
                    let commit = view.commit();
                    (
                        partition.clone(),
                        arkret_wire::CommittedEventRef {
                            event_id: id.clone(),
                            commit_id: commit.commit_id.clone(),
                            stream_ref: commit.stream_ref.clone(),
                            stream_position: commit.stream_position,
                        },
                    )
                })
            },
        )?;
        set.insert(response)?;
    }
    let database_url = station
        .owned_database_url()
        .context("native Poll database")?
        .to_owned();
    let poll_event_id = definition.event_id.to_string();
    let last_event_id = last.event_id.to_string();
    let last_commit_id = last_commit.commit_id.to_string();
    let last_position = i64::try_from(last_commit.stream_position)?;
    tokio::task::spawn_blocking(move || -> Result<()> {
        let mut db = postgres::Client::connect(&database_url, postgres::NoTls)?;
        // Inspect accepted storage without manufacturing protocol state.
        let count: i64 = db.query_one(
            "SELECT count(*) FROM poll_response_inputs p JOIN canonical_events original ON original.pk=p.poll_event_pk WHERE original.envelope->>'event_id'=$1",
            &[&poll_event_id],
        )?.get(0);
        ensure!(count == 3, "durable poll reducer did not retain every accepted response");
        let rows = db.query(
            "SELECT v.response_event_id,v.commit_id,v.stream_position,v.selections::text FROM poll_state_current_votes v JOIN canonical_events original ON original.pk=v.poll_event_pk WHERE original.envelope->>'event_id'=$1",
            &[&poll_event_id],
        )?;
        ensure!(rows.len() == 1, "poll partition has more than one current vote");
        ensure!(rows[0].get::<_,String>(0) == last_event_id);
        ensure!(rows[0].get::<_,String>(1) == last_commit_id);
        ensure!(rows[0].get::<_,i64>(2) == last_position);
        ensure!(serde_json::from_str::<Value>(&rows[0].get::<_,String>(3))? == json!(["a"]));
        for event_id in refused_ids {
            let count: i64 = db.query_one(
                "SELECT count(*) FROM canonical_events WHERE envelope->>'event_id'=$1", &[&event_id],
            )?.get(0);
            ensure!(count == 0, "refused poll wrote a canonical Event");
        }
        Ok(())
    }).await??;
    let projection = set.project(true);
    let current = &projection[&partition];
    ensure!(!current.provisional);
    ensure!(
        current
            .winner
            .as_ref()
            .is_some_and(|winner| winner.event_id == last.event_id)
    );
    ensure!(current.selections == ["a".to_owned()].into_iter().collect());
    Ok(())
}

/// Read only the original target's historical source, never current admission.
pub async fn original_human_signer_fact(
    client: &TestActorClient,
    event: &Event,
    commit: &StreamCommit,
) -> Result<arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact> {
    Ok(original_human_signer_source(client, event, commit).await?.0)
}
pub async fn original_human_signer_source(
    client: &TestActorClient,
    event: &Event,
    commit: &StreamCommit,
) -> Result<(
    arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact,
    arkret_wire::EndpointAuthBundleEntry,
)> {
    use arkret_models_identity::{
        HistoricalSignerKeyQuerySender, SignerKeyQuerySelector, SignerKeyResolution,
        SignerKeysQueryRequestBody,
    };
    use arkret_models_kernel::authority_commit::AccountDeviceHistoricalSignerFact;
    ensure!(
        commit.producer_signer_fact_digest.is_some(),
        "new ordinary Human acceptance must bind its original signer fact"
    );
    let producer = event
        .account_device_producer()?
        .context("original Human producer")?;
    let proof = event
        .producer_proof
        .as_ref()
        .context("original producer proof")?;
    let recipient = client
        .principal
        .as_ref()
        .context("historical fact reader requires its authenticated principal")?;
    let recipient_account = AccountId::new(
        recipient.core_id.clone(),
        DidCoreId::new(client.service_id().to_owned())?,
    );
    let request = SignerKeysQueryRequestBody {
        known_endpoint_bundle_ids: Vec::new(),
        request_id: RequestId::new(format!(
            "ak:request:{}",
            crate::scenarios::mls_lifecycle_live::fresh_uuid_v7()
        ))?,
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: event.require_realm_id()?.clone(),
        },
        recipient_account_id: Some(recipient_account),
        recipient_actor_id: None,
        queries: vec![SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::AccountDevice {
                actor: event.actual_signer().clone(),
                device_id: producer.device_id.clone(),
                verification_method: proof.verification_method.clone(),
                committed_event_ref: arkret::HistoricalTargetRef {
                    event_id: event.event_id.clone(),
                    commit_id: commit.commit_id.clone(),
                    stream_position: commit.stream_position,
                },
            },
        }],
    };
    let outcome = client.sdk().signer_keys_query(&request).await?;
    outcome.validate_for_request(&request)?;
    let [
        SignerKeyResolution::HistoricalResolved {
            endpoint_bundle_id,
            selector,
            key,
            accepted_at,
        },
    ] = outcome.resolutions.as_slice()
    else {
        bail!("original target's historical Human signer fact is unavailable");
    };
    ensure!(
        selector == &request.queries[0],
        "historical selector changed"
    );
    // This independent verifier starts without retained endpoints. Require
    // the complete human authorization chain at the original acceptance cut.
    garth::endpoint_auth::historical_signer(
        &outcome.resolutions[0],
        &outcome.endpoint_auth_bundles,
        commit.committed_at,
        &arkret_wire::EndpointAuthPins::default(),
    )?;
    let fact = AccountDeviceHistoricalSignerFact {
        endpoint_bundle_id: endpoint_bundle_id.clone(),
        event_id: event.event_id.clone(),
        actor: event.actual_signer().clone(),
        device_id: producer.device_id,
        verification_method: proof.verification_method.clone(),
        key: key.clone(),
        accepted_at: *accepted_at,
    };
    let suite = event.event_id.digest_suite_code().digest_suite();
    fact.validate_commit_binding(
        &arkret_wire::CommittedEventFullView {
            event: event.clone(),
            commit: commit.clone(),
        },
        suite,
    )?;
    let bytes = arkret_signatures::EventProofBuilder::new().envelope_bytes(event)?;
    let public_key = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(fact.key.public_key_base64url.as_str())?,
    };
    arkret_signatures::verify_ed25519_event_proof_with_digest_suite(
        proof,
        &bytes,
        &event.actor_id,
        &public_key,
        suite,
    )?;
    let [bundle] = outcome.endpoint_auth_bundles.as_slice() else {
        bail!("historical signer must deliver one user anchor")
    };
    ensure!(bundle.endpoint_bundle_id == fact.endpoint_bundle_id);
    Ok((fact, bundle.clone()))
}

#[cfg(test)]
mod committed_event_read_diagnostic_tests {
    use super::*;

    #[test]
    fn committed_event_read_diagnostics_use_only_last_typed_scalars() {
        const PRIVATE: &str = "PRIVATE_token_SQL_https://secret.invalid/path";
        for (error, status, code) in [
            (
                arkret_http_client::Error::Api {
                    status: 503,
                    error: Box::new(arkret_wire::Problem::new(
                        ErrorCode::TemporarilyUnavailable.as_str(),
                        503,
                        PRIVATE,
                    )),
                    retry_after: None,
                },
                Some(503_u16),
                Some("temporarily_unavailable"),
            ),
            (
                arkret_http_client::Error::Api {
                    status: 409,
                    error: Box::new(arkret_wire::Problem::new(PRIVATE, 409, PRIVATE)),
                    retry_after: None,
                },
                Some(409_u16),
                Some("internal_error"),
            ),
            (
                arkret_http_client::Error::Http(PRIVATE.to_owned()),
                None,
                None,
            ),
        ] {
            let diagnostic = committed_event_read_failure_diagnostic(&error);
            assert_eq!(
                diagnostic,
                json!({
                    "stage": "committed_event_read_deadline",
                    "status": status,
                    "error_code": code,
                })
            );
            assert!(!diagnostic.to_string().contains(PRIVATE));
        }
    }
}
