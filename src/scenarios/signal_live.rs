//! Real accepted-device, MLS, self ingress, peer relay and recipient delivery.

use anyhow::{Context, Result, ensure};
use arkret::ArkretMlsGroup;
use arkret::mls::SignalSenderAuthority;
use arkret_models_collaboration::SignalStreamFrame;
use arkret_models_collaboration::signal_operations::{
    SignalBatchItemOutcome, SignalBatchSubmitRequestBody, SignalBatchSubmitResponseBody,
};
use arkret_models_collaboration::signal_plaintext::TypingPlaintext;
use arkret_wire::{
    EventId, RealmId, ScopeRef, SignalAeadBinding, SignalClass, SignalEnvelope, SignalKeyRef,
    SignalProof, StreamCommitId,
};
use jiff::SignedDuration;
use serde_json::json;

use crate::scenarios::mls_lifecycle_live::{ACTIVE_SUITE, Member};

pub(crate) mod emission;
pub(crate) mod native_device;
pub(crate) mod same_actor;

pub async fn run() -> Result<()> {
    crate::harness::heap_future(|| {
        crate::scenarios::message_mls_cross_station_live::run_with_signal(true)
    })
    .await
}

pub async fn run_same_actor() -> Result<()> {
    crate::harness::heap_future(super::message_mls_cross_station_live::run_same_actor_signal).await
}

pub async fn run_ban() -> Result<()> {
    crate::harness::heap_future(|| {
        super::message_mls_cross_station_live::run_with_signal_boundary(
            true,
            emission::Boundary::Ban,
        )
    })
    .await
}

pub async fn run_terminal() -> Result<()> {
    crate::harness::heap_future(|| {
        super::message_mls_cross_station_live::run_with_signal_boundary(
            true,
            emission::Boundary::Tombstone,
        )
    })
    .await
}

pub async fn run_remaining_member_leave() -> Result<()> {
    super::message_mls_cross_station_live::run_with_signal_boundary(
        true,
        emission::Boundary::LeaveWithRemainingMember,
    )
    .await
}

pub async fn run_remaining_member_ban() -> Result<()> {
    super::message_mls_cross_station_live::run_with_signal_boundary(
        true,
        emission::Boundary::BanWithRemainingMember,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "Signal fixture binds the complete authenticated sender and recipient scope"
)]
fn envelope(
    sender: &Member,
    group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    head: &StreamCommitId,
    class: SignalClass,
    sequence: u64,
) -> Result<SignalEnvelope> {
    scoped_envelope(
        sender,
        group,
        realm,
        strand,
        state,
        head,
        class,
        sequence,
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Signal fixture binds the complete authenticated sender and recipient scope"
)]
fn scoped_envelope(
    sender: &Member,
    group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    head: &StreamCommitId,
    class: SignalClass,
    sequence: u64,
    scope: ScopeRef,
) -> Result<SignalEnvelope> {
    scoped_envelope_with_payload(
        sender, group, realm, strand, state, head, class, sequence, scope, None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn scoped_envelope_with_payload(
    sender: &Member,
    group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    head: &StreamCommitId,
    class: SignalClass,
    sequence: u64,
    scope: ScopeRef,
    product_payload: Option<Vec<u8>>,
) -> Result<SignalEnvelope> {
    if let Some(parent) = scope.realm_id() {
        ensure!(parent == realm, "Signal must use the sending Realm");
    }
    let key_ref = SignalKeyRef {
        group_state_ref: state.to_string(),
    };
    let sent_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let expires_at = sent_at + SignedDuration::from_secs(30);
    let binding = SignalAeadBinding {
        scope_ref: &scope,
        sender_actor_id: &sender.actor,
        sender_endpoint: &arkret_wire::EndpointId::Device {
            device_id: sender.device.clone(),
        },
        authority_commit_id: head,

        signal_class: class,
        sent_at,
        expires_at,
        scheme: arkret_wire::SIGNAL_AEAD_SCHEME,
        key_ref: &key_ref,
        purpose: arkret_wire::SIGNAL_AEAD_PURPOSE,
        aead_profile: ACTIVE_SUITE,
        epoch: group.epoch(),
    };
    let plaintext = if let Some(payload) = product_payload {
        payload
    } else if class == SignalClass::Moderation {
        use arkret_models_collaboration::call_signal::*;
        CallSignalPlaintext::new(
            sequence,
            arkret_wire::CallId::from_event_id(state),
            sequence,
            CallSignalData::Moderation(CallModerationSignalData {
                action: CallModerationAction::EndForAll,
                target_actor_id: None,
                target_endpoint: None,
                reason: None,
            }),
        )?
        .canonical_plaintext()?
    } else {
        arkret_canonical::canonical_json_bytes(&TypingPlaintext::new(
            sequence,
            arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
                strand_id: arkret_wire::StrandId::new(strand)?,
            },
            true,
        )?)?
    };
    let encrypted = group.encrypt_signal_payload(&binding, &plaintext)?;
    // Persist the real full-width allocator before any request can be sent.
    let checkpoint = tempfile::NamedTempFile::new()?;
    std::fs::write(
        checkpoint.path(),
        serde_json::to_vec(&group.export_state_record()?)?,
    )?;
    checkpoint.as_file().sync_all()?;
    let restored = ArkretMlsGroup::restore_from_state_record(&serde_json::from_slice(
        &std::fs::read(checkpoint.path())?,
    )?)?;
    ensure!(restored.signal_nonce_counter() == group.signal_nonce_counter());
    let mut envelope = SignalEnvelope {
        scope_ref: scope,
        sender_actor_id: sender.actor.clone(),
        sender_endpoint: arkret_wire::EndpointId::Device {
            device_id: sender.device.clone(),
        },
        authority_commit_id: head.clone(),

        signal_class: class,
        sent_at,
        expires_at,
        encrypted_payload: encrypted.encrypted_payload,
        proof: SignalProof {
            verification_method: sender.method.clone(),
            domain: None,
            audience: None,
            signature: None,
        },
    };
    crate::harness::attach_signal_proof(&mut envelope, &sender.key);
    envelope.validate_structural()?;
    Ok(envelope)
}

// The atomic allocator measures inserts even when TTL collection removes
// retained rows during a live observation. Rollback cannot advance it.
async fn counts(url: &str, realm: &RealmId) -> Result<[i64; 3]> {
    let url = url.to_owned();
    let realm = realm.to_string();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut connection=postgres::Client::connect(&url,postgres::NoTls)?;
        let row=connection.query_one("SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1),(SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1),COALESCE((SELECT next_position FROM signal_relay_position WHERE realm_id=$1),0)",&[&realm])?;
        Ok([row.get(0),row.get(1),row.get(2)])
    }).await?
}

pub(crate) async fn expect_signal_rejection(
    client: &crate::harness::TestActorClient,
    signal: &SignalEnvelope,
    expected_reason: &str,
) -> Result<()> {
    let batch = SignalBatchSubmitRequestBody {
        signals: vec![signal.clone()],
    };
    let response: SignalBatchSubmitResponseBody = serde_json::from_value(
        crate::harness::expect_json(
            client.post("/_arkret/self/signals").json(&batch),
            reqwest::StatusCode::OK,
        )
        .await?,
    )?;
    response.validate_for(&batch)?;
    let [
        SignalBatchItemOutcome::Rejected {
            accepted: false,
            scope_ref,
            envelope_digest,
            error_code,
            reason_code,
        },
    ] = response.outcomes.as_slice()
    else {
        anyhow::bail!(
            "expected one rejected Signal outcome: {:?}",
            response.outcomes
        );
    };
    ensure!(
        scope_ref == &signal.scope_ref && envelope_digest == &signal.envelope_digest()?,
        "Signal rejection did not identify the exact submitted envelope"
    );
    ensure!(
        reason_code.reason_code().as_str() == expected_reason
            && error_code == reason_code.error_code().as_str(),
        "expected Signal rejection {expected_reason}, got {error_code} / {reason_code:?}"
    );
    Ok(())
}

async fn deny(
    sender: &Member,
    signal: &SignalEnvelope,
    realm: &RealmId,
    urls: &[&str],
) -> Result<()> {
    let mut before = Vec::new();
    for url in urls {
        before.push(counts(url, realm).await?);
    }
    expect_signal_rejection(
        &sender.client,
        signal,
        arkret_wire::ReasonCode::SIGNAL_CLASS_DENIED,
    )
    .await?;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    for (index, url) in urls.iter().enumerate() {
        let after = counts(url, realm).await?;
        let latest_kind = if after != before[index] {
            let url = url.to_string();
            let realm = realm.to_string();
            tokio::task::spawn_blocking(move || -> Result<String> {
                let mut connection = postgres::Client::connect(&url, postgres::NoTls)?;
                let row = connection.query_one(
                    "SELECT kind FROM canonical_events WHERE realm_id=$1 ORDER BY pk DESC LIMIT 1",
                    &[&realm],
                )?;
                Ok(row.get(0))
            })
            .await??
        } else {
            String::new()
        };
        ensure!(
            after == before[index],
            "denied Signal observation station={index} counters(events,commits,relay_allocations) before={:?} after={after:?} latest_kind={latest_kind}",
            before[index]
        );
    }
    Ok(())
}

async fn deny_peer(
    signal: &SignalEnvelope,
    source: &crate::harness::ArkretServer,
    destination: &crate::harness::ArkretServer,
    urls: &[&str],
) -> Result<()> {
    let mut before = Vec::new();
    for url in urls {
        before.push(
            counts(
                url,
                &signal
                    .scope_ref
                    .require_realm_id()
                    .expect("Realm signal")
                    .clone(),
            )
            .await?,
        );
    }
    let request = arkret_wire::SignalRelayRequestBody {
        realm_id: signal
            .scope_ref
            .require_realm_id()
            .expect("Realm signal")
            .clone()
            .clone(),
        signals: vec![signal.clone()],
    };
    request.validate()?;
    let (status, bytes) = destination
        .signed_peer_post(
            source,
            "/_arkret/peer/signals/relay",
            &arkret_canonical::canonical_json_bytes(&request)?,
            destination.service_id(),
        )
        .await?;
    ensure!(
        status == reqwest::StatusCode::NO_CONTENT && bytes.is_empty(),
        "peer Signal must return HTTP 204 without an entity body"
    );
    for (index, url) in urls.iter().enumerate() {
        let after = counts(
            url,
            &signal
                .scope_ref
                .require_realm_id()
                .expect("Realm signal")
                .clone(),
        )
        .await?;
        ensure!(
            after == before[index],
            "opaque peer drop observation station={index} before={:?} after={after:?}",
            before[index]
        );
    }
    Ok(())
}

pub(crate) async fn wait_for_replica_cut(
    url: &str,
    commit: &arkret_wire::StreamCommit,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let url = url.to_owned();
        let commit = commit.clone();
        let ready = tokio::task::spawn_blocking(move || -> Result<bool> {
            let mut connection = postgres::Client::connect(&url, postgres::NoTls)?;
            let stream = serde_json::to_value(&commit.stream_ref)?;
            let row = connection.query_opt("SELECT head_commit_id,head_stream_position FROM replica_authorization_cuts WHERE realm_id=$1 AND source_stream_ref=$2",
                &[&commit.require_realm_id()?.as_str(), &stream])?;
            Ok(row.is_some_and(|row| {
                let position = row.get::<_,i64>(1) as u64;
                position > commit.stream_position || (position == commit.stream_position && row.get::<_,String>(0) == commit.commit_id.as_str())
            }))
        }).await??;
        if ready {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "member Station installs the verified complete authorization cut"
        );
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

pub(crate) async fn scoped_event(
    member: &Member,
    scope: &ScopeRef,
    kind: arkret_wire::EventKind,
    payload: serde_json::Value,
) -> Result<arkret_wire::Event> {
    let mut event = member
        .client
        .author_event(scope.require_realm_id()?.as_str(), kind.as_str(), payload)
        .await?;
    event.scope_ref = scope.clone();
    crate::harness::refresh_typed_event_proof(&mut event)?;
    Ok(event)
}

struct SignalDelivery<'a> {
    realm: &'a RealmId,
    strand: &'a str,
    state: &'a EventId,
    head: &'a StreamCommitId,
    scope: ScopeRef,
    class: SignalClass,
    sequence: u64,
}

async fn deliver(
    sender: &Member,
    receiver: &Member,
    sender_group: &mut ArkretMlsGroup,
    receiver_group: &ArkretMlsGroup,
    signal: SignalDelivery<'_>,
    websocket_server: Option<&crate::harness::ArkretServer>,
    product_case: Option<(Vec<u8>, bool)>,
) -> Result<()> {
    let SignalDelivery {
        realm,
        strand,
        state,
        head,
        scope,
        class,
        sequence,
    } = signal;
    let mut stream = if websocket_server.is_some() {
        None
    } else {
        Some(
            receiver
                .client
                .sdk()
                .signal_subscribe_frames()
                .await
                .context("recipient authenticated live rail before sending")?,
        )
    };
    let mut websocket = if let Some(websocket_server) = websocket_server {
        Some(
            super::websocket_live::LiveSignalReader::connect(
                websocket_server,
                &receiver.client,
                realm.as_str(),
            )
            .await?,
        )
    } else {
        None
    };
    ensure!(matches!(
        if let Some(stream) = &mut stream {
            stream.next_frame().await?
        } else {
            websocket.as_mut().unwrap().next_frame().await?
        },
        Some(SignalStreamFrame::Heartbeat)
    ));
    let signal = scoped_envelope_with_payload(
        sender,
        sender_group,
        realm,
        strand,
        state,
        head,
        class,
        sequence,
        scope,
        product_case.as_ref().map(|(payload, _)| payload.clone()),
    )?;
    let outcome = sender
        .client
        .sdk()
        .signal_send(&signal)
        .await
        .context("real source Signal self ingress")?;
    ensure!(outcome.accepted && outcome.envelope_digest == signal.envelope_digest()?);
    let received = tokio::time::timeout(std::time::Duration::from_secs(25), async {
        loop {
            match (if let Some(stream) = &mut stream {
                stream.next_frame().await?
            } else {
                websocket.as_mut().unwrap().next_frame().await?
            })
            .context("Signal live rail remains open")?
            {
                SignalStreamFrame::Signal {
                    envelope,
                    delivery_authority,
                } if envelope.envelope_digest()? == signal.envelope_digest()? => {
                    break Ok::<_, anyhow::Error>((envelope, delivery_authority));
                }
                SignalStreamFrame::Heartbeat => {}
                _ => anyhow::bail!("unexpected live Signal control or envelope"),
            }
        }
    })
    .await
    .context("real two-station Signal delivery deadline")??;
    received
        .1
        .validate_for_recipient(&received.0, &receiver.account)?;
    ensure!(
        arkret_canonical::canonical_json_bytes(&received.0)?
            == arkret_canonical::canonical_json_bytes(&signal)?,
        "relay preserves the entire canonical envelope"
    );
    ensure!(
        received.0 == signal,
        "canonical envelope round-trip preserves typed values"
    );
    ensure!(
        received.1.key.actor == sender.actor
            && received.1.key.authorization_ref == sender.authorize_event_id
    );
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: arkret_canonical::base64url_decode(received.1.key.public_key_base64url.as_str())?,
    };
    let mut replay = arkret::AeadNonceReplayTracker::default();
    let plaintext = receiver_group.open_signal_envelope(
        &received.0,
        SignalSenderAuthority::AccountDevice {
            public_key: &public,
            device_authorize_event_id: &received.1.key.authorization_ref,
        },
        state.as_str(),
        head,
        &mut replay,
    )?;
    let payload = arkret_models_collaboration::signal_plaintext::open_signal_plaintext(&plaintext)?;
    ensure!(payload.signal_class() == class && payload.payload_sequence() == sequence);
    if let Some((_, expected)) = product_case {
        let material = received
            .1
            .product_authority
            .as_deref()
            .context("complete per-frame product material")?;
        material.validate_for_envelope(&received.0)?;
        let arkret_models_collaboration::SignalProductAuthority::Realm(material) = material else {
            anyhow::bail!("ordinary signal needs Realm product evidence")
        };
        let domain = garth::SignalSequenceDomain {
            sender_actor_id: sender.actor.clone(),
            endpoint: garth::SignalSequenceEndpoint::AccountDevice {
                device_id: sender.device.clone(),
            },
            scope_ref: received.0.scope_ref.clone(),
        };
        match &payload {
            arkret::SignalPlaintext::Typing(typing) => {
                let allowed = arkret_policy::signal_authorization::typing_allowed(
                    material,
                    &domain.sender_actor_id,
                    &domain.scope_ref,
                    match &typing.target_ref{arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand{strand_id}=>strand_id,_=>anyhow::bail!("expected a Realm typing target")},
                    arkret_policy::signal_authorization::SignalPolicyTimes{sent_at:received.0.sent_at,now:arkret_canonical::Timestamp::now()},
                );
                ensure!(
                    allowed == expected,
                    "Typing original/current product gate differs"
                );
                eprintln!(
                    "[signal-typing] actual_two_station=1 proof_mls_aead=1 original_and_current_material=1 broadcast_allowed={allowed} indicator_count={}",
                    usize::from(allowed)
                );
            }
            arkret::SignalPlaintext::MessageStream(frame) => {
                let mut projection = garth::MessageStreamProjection::new();
                let result = projection.apply(
            &domain,
            frame,
            &|domain: &garth::SignalSequenceDomain, frame: &arkret_models_collaboration::signal_message_stream::MessageStreamFrame| {
                arkret_policy::signal_authorization::message_stream_allowed(
                    material,
                    &domain.sender_actor_id,
                    &domain.scope_ref,
                    match frame.target_ref(){arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand{strand_id}=>strand_id,_=>return false},
                    arkret_policy::signal_authorization::SignalPolicyTimes{sent_at:received.0.sent_at,now:arkret_canonical::Timestamp::now()},
                )
            },
            arkret_canonical::Timestamp::now(),
        );
                ensure!(
                    result.is_ok() == expected,
                    "MessageStream dual-action product gate must match accepted original/current sources: {result:?}"
                );
                ensure!(
                    projection.previews().count() == usize::from(expected),
                    "denied product has no body side effect"
                );
                eprintln!(
                    "[signal-message-stream] actual_two_station=1 proof_mls_aead=1 original_and_current_material=1 dual_action_allowed={expected} preview_count={}",
                    projection.previews().count()
                );
            }
            _ => anyhow::bail!("unexpected Signal product profile"),
        }
    }
    if let Some(websocket) = &mut websocket {
        websocket.finish().await?;
    }
    eprintln!(
        "[signal-live] transport={} accepted_self=1 accepted_peer=1 decrypted_recipient=1 durable_rails_shared={}",
        if websocket_server.is_some() {
            "websocket"
        } else {
            "http"
        },
        websocket_server.is_some()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn exercise_two_station_signal(
    alice: &Member,
    bob: &Member,
    alice_group: &mut ArkretMlsGroup,
    bob_group: &mut ArkretMlsGroup,
    realm: &RealmId,
    strand: &str,
    state: &EventId,
    head: &StreamCommitId,
    old_head: &StreamCommitId,
    initial_message_grant: &arkret_wire::StreamCommit,
    x: &crate::harness::ArkretServer,
    y: &crate::harness::ArkretServer,
    x_url: &str,
    y_url: &str,
    pause_file: &std::path::Path,
    boundary: emission::Boundary,
) -> Result<()> {
    crate::harness::heap_future(|| async move {
        let bootstrap = super::mls_lifecycle_live::accepted_full_view(&bob.client, state).await?;
        ensure!(bootstrap.commit.commit_id == *head);
        wait_for_replica_cut(y_url, &bootstrap.commit).await?;
        let before = [counts(x_url, realm).await?, counts(y_url, realm).await?];
        for reverse in [false, true] {
            let (sender, receiver, sender_group, receiver_group) = if reverse {
                (bob, alice, &mut *bob_group, &*alice_group)
            } else {
                (alice, bob, &mut *alice_group, &*bob_group)
            };
            deliver(
                sender,
                receiver,
                sender_group,
                receiver_group,
                SignalDelivery {
                    realm,
                    strand,
                    state,
                    head,
                    scope: ScopeRef::Realm { realm_id: realm.clone() },
                    class: SignalClass::Session,
                    sequence: 1,
                },
                reverse.then_some(x),
                None,
            )
            .await?;
        }
        for (index, url) in [x_url, y_url].iter().enumerate() {
            let after = counts(url, realm).await?;
            ensure!(
                after[0..2] == before[index][0..2] && after[2] == before[index][2] + 2,
                "Signal is transient and relays exactly once at each Station"
            );
        }
        let product_frame = |sequence| -> Result<Vec<u8>> {
            let frame = arkret::MessageStreamKeyframe::new(
                sequence,
                arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand{strand_id:strand.parse()?},
                arkret::MessageId::from_event_id(state),
                0,
                arkret::MessageStreamId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64),
                0,
                arkret::MessageStreamFormat::Plain,
                "authorized transient body",
                false,
            )?;
            Ok(arkret_canonical::canonical_json_bytes(&frame)?)
        };
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 8,
            },
            None,
            Some((product_frame(8)?, false)),
        )
        .await?;
        let initial_revoke: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .revoke_realm_grant(
                    realm.as_str(),
                    arkret_wire::GrantId::from_event_id(&initial_message_grant.event_ref).as_str(),
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: initial_revoked,
            ..
        } = initial_revoke
        else {
            anyhow::bail!("initial MessageCreate grant revoke must be accepted");
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &initial_revoked.event_ref).await?;
        wait_for_replica_cut(y_url, &initial_revoked).await?;
        let send_grant = super::human_device_producer_live::grant_realm_actions(
            &alice.client,
            x,
            realm.as_str(),
            &bob.account,
            &[arkret_wire::CapabilityActionId::MESSAGE_STREAM_SEND],
        )
        .await?;
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &send_grant.event_ref).await?;
        wait_for_replica_cut(y_url, &send_grant).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &send_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 9,
            },
            None,
            Some((product_frame(9)?, false)),
        )
        .await?;
        let dual_grant = super::human_device_producer_live::grant_realm_actions(
            &alice.client,
            x,
            realm.as_str(),
            &bob.account,
            &[
                arkret_wire::CapabilityActionId::MESSAGE_STREAM_SEND,
                arkret_wire::CapabilityActionId::MESSAGE_CREATE,
            ],
        )
        .await?;
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &dual_grant.event_ref).await?;
        wait_for_replica_cut(y_url, &dual_grant).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &dual_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 10,
            },
            Some(x),
            Some((product_frame(10)?, true)),
        )
        .await?;
        let revoke_product: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .revoke_realm_grant(
                    realm.as_str(),
                    arkret_wire::GrantId::from_event_id(&dual_grant.event_ref).as_str(),
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: product_revoked,
            ..
        } = revoke_product
        else {
            anyhow::bail!("MessageStream revoke must be accepted");
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &product_revoked.event_ref).await?;
        wait_for_replica_cut(y_url, &product_revoked).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &dual_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 11,
            },
            None,
            Some((product_frame(11)?, false)),
        )
        .await?;
        let typing_frame = |sequence: u64| -> Result<Vec<u8>> {
            Ok(arkret_canonical::canonical_json_bytes(&json!({
                "kind":"ak.typing", "payload_sequence":(sequence).to_string(), "strand_id":strand, "typing":true
            }))?)
        };
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &product_revoked.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 12,
            },
            None,
            Some((typing_frame(12)?, false)),
        )
        .await?;
        let typing_grant = super::human_device_producer_live::grant_realm_actions(
            &alice.client,
            x,
            realm.as_str(),
            &bob.account,
            &[arkret_wire::CapabilityActionId::TYPING_BROADCAST],
        )
        .await?;
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &typing_grant.event_ref).await?;
        wait_for_replica_cut(y_url, &typing_grant).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &typing_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 13,
            },
            Some(x),
            Some((typing_frame(13)?, true)),
        )
        .await?;
        let policy_id = arkret_wire::PolicyId::new_v7_at(arkret_canonical::Timestamp::now().as_millisecond() as u64);
        let mut policy: arkret_models_kernel::governance::operation_wire::Policy =
            serde_json::from_value(json!({
                "id":policy_id, "schema":"ak.schema.policy.v1", "realm_id":realm,
                "policy_kind":"access", "rules":[{"rule_key":"typing","kind":"action","effect":"deny","actions":[arkret_wire::CapabilityActionId::TYPING_BROADCAST]}],
                "default_effect":"allow", "created_by":alice.actor,
                "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
            }))?;
        policy.validate()?;
        let set_policy = |policy: &arkret_models_kernel::governance::operation_wire::Policy| -> Result<
            arkret_models_kernel::governance::operation_wire::PolicySetStatePayload,
        > {
            Ok(serde_json::from_value(
                json!({"policy_id":policy_id,"value":policy}),
            )?)
        };
        let outcome: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .submit_event(
                    realm.as_str(),
                    arkret_wire::EventKind::PolicySet.as_str(),
                    serde_json::to_value(set_policy(&policy)?)?,
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: policy_denied,
            ..
        } = outcome
        else {
            anyhow::bail!("Typing Policy deny must be accepted");
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &policy_denied.event_ref).await?;
        wait_for_replica_cut(y_url, &policy_denied).await?;
        // The original cut had the grant and no deny; the current Policy must win.
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &typing_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 14,
            },
            None,
            Some((typing_frame(14)?, false)),
        )
        .await?;
        policy.rules[0].effect = arkret_wire::PolicyEffect::Allow;
        let outcome: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .submit_event(
                    realm.as_str(),
                    arkret_wire::EventKind::PolicySet.as_str(),
                    serde_json::to_value(set_policy(&policy)?)?,
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: policy_allowed,
            ..
        } = outcome
        else {
            anyhow::bail!("Typing Policy allow must be accepted");
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &policy_allowed.event_ref).await?;
        wait_for_replica_cut(y_url, &policy_allowed).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &policy_allowed.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 15,
            },
            Some(x),
            Some((typing_frame(15)?, true)),
        )
        .await?;
        let typing_revoke: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .revoke_realm_grant(
                    realm.as_str(),
                    arkret_wire::GrantId::from_event_id(&typing_grant.event_ref).as_str(),
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: typing_revoked,
            ..
        } = typing_revoke
        else {
            anyhow::bail!("Typing revoke must be accepted");
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &typing_revoked.event_ref).await?;
        wait_for_replica_cut(y_url, &typing_revoked).await?;
        // Keep the original grant-bearing basis; current revocation must win.
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &policy_allowed.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Session,
                sequence: 16,
            },
            None,
            Some((typing_frame(16)?, false)),
        )
        .await?;
        let old = envelope(
            bob,
            bob_group,
            realm,
            strand,
            state,
            old_head,
            SignalClass::Session,
            2,
        )?;
        deny(bob, &old, realm, &[x_url, y_url])
            .await
            .context("old cut did not contain sender membership")?;
        deny_peer(&old, y, x, &[x_url, y_url]).await?;
        let moderation = envelope(
            bob,
            bob_group,
            realm,
            strand,
            state,
            head,
            SignalClass::Moderation,
            3,
        )?;
        deny(bob, &moderation, realm, &[x_url, y_url])
            .await
            .context("moderation has no accepted capability")?;
        let moderation_grant = super::human_device_producer_live::grant_realm_actions(
            &alice.client,
            x,
            realm.as_str(),
            &bob.account,
            &["ak.call.moderate"],
        )
        .await?;
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &moderation_grant.event_ref).await?;
        wait_for_replica_cut(y_url, &moderation_grant).await?;
        let old_moderation = envelope(
            bob,
            bob_group,
            realm,
            strand,
            state,
            head,
            SignalClass::Moderation,
            4,
        )?;
        deny(bob, &old_moderation, realm, &[x_url, y_url]).await?;
        deliver(
            bob,
            alice,
            bob_group,
            alice_group,
            SignalDelivery {
                realm,
                strand,
                state,
                head: &moderation_grant.commit_id,
                scope: ScopeRef::Realm { realm_id: realm.clone() },
                class: SignalClass::Moderation,
                sequence: 17,
            },
            Some(x),
            None,
        )
        .await?;
        let revoke: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(
            alice
                .client
                .revoke_realm_grant(
                    realm.as_str(),
                    arkret_wire::GrantId::from_event_id(&moderation_grant.event_ref).as_str(),
                )
                .await?,
        )?;
        let arkret_wire::AuthoritySubmitResponseBody::Accepted {
            commit: revoked, ..
        } = revoke
        else {
            anyhow::bail!("moderation revoke must be accepted")
        };
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &revoked.event_ref).await?;
        wait_for_replica_cut(y_url, &revoked).await?;
        let revoked_signal = envelope(
            bob,
            bob_group,
            realm,
            strand,
            state,
            &moderation_grant.commit_id,
            SignalClass::Moderation,
            6,
        )?;
        deny(bob, &revoked_signal, realm, &[x_url, y_url]).await?;
        deny_peer(&revoked_signal, y, x, &[x_url, y_url]).await?;
        // Select the currently held Realm basis for the next submission.
        let fresh_head = super::websocket_live::realm_head(&alice.client, realm.as_str()).await?;
        let fresh_tail = alice
            .client
            .sdk()
            .scan_commit_stream_tail(
                fresh_head.stream_ref.clone(),
                fresh_head.stream_position.checked_sub(1),
                1,
            )
            .await?;
        let fresh_basis = fresh_tail
            .committed_events
            .last()
            .context("fresh accepted Realm basis")?
            .commit()
            .clone();
        ensure!(fresh_basis.commit_id == fresh_head.commit_id);
        super::mls_lifecycle_live::accepted_full_view(&bob.client, &fresh_basis.event_ref).await?;
        wait_for_replica_cut(y_url, &fresh_basis).await?;

        let fresh = envelope(
            bob,
            bob_group,
            realm,
            strand,
            state,
            &fresh_basis.commit_id,
            SignalClass::Session,
            18,
        )?;
        emission::exercise(
            alice,
            bob,
            alice_group,
            bob_group,
            realm,
            strand,
            state,
            &fresh_basis.commit_id,
            x,
            y,
            &[x_url, y_url],
            pause_file,
            boundary,
        )
        .await?;

        deny(bob, &fresh, realm, &[x_url, y_url])
            .await
            .context("current membership or terminal fence denies an older otherwise valid cut")?;
        eprintln!(
            "[signal-live] actual TLS Stations=2 directions=2 realm_session_deliveries=2 granted_moderation_deliveries=1 recipient_proof_mls_aead_plaintext=5 old_cut_denied=1 moderation_denied=1 current_membership_or_terminal_denied=1 denied_relay_event_commit_writes=0"
        );
        Ok(())
    })
    .await
}
