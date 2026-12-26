//! Recipient admission at the current Garth Signal boundary.
//!
//! The decryptor supplies validated plaintext bytes through the public trait;
//! this suite exercises proof, delivery authority, profile and sequence checks.
//! MLS exporter encryption/decryption is covered by the MLS crate itself.

use arkret_models_collaboration::SignalDeliveryAuthority;
use arkret_models_collaboration::signal_plaintext::{
    PresencePlaintext, PresenceState, seal_signal_plaintext,
};
use arkret_wire::{
    AccountId, ActorId, Base64UrlString, DidCoreId, DidUrl, EventId, SignalEnvelope,
    StationSigningKey,
};
use ed25519_dalek::SigningKey;
use garth::signal::{SignalDecryptor, SignalReceiveOutcome, SignalReceiver};

use super::signal_federation::envelope;

const ALICE_SEED: [u8; 32] = [0x37; 32];
const BOB_SEED: [u8; 32] = [0x38; 32];

struct ProfileDecryptor {
    bytes: Vec<u8>,
}

impl ProfileDecryptor {
    fn presence(signal: &SignalEnvelope, sequence: u64) -> Self {
        let profile = PresencePlaintext::new(
            sequence,
            signal.sender_actor_id.clone(),
            PresenceState::Online,
            30_000,
        )
        .unwrap();
        Self {
            bytes: seal_signal_plaintext(&profile).unwrap(),
        }
    }
}

impl SignalDecryptor for ProfileDecryptor {
    async fn decrypt(
        &self,
        _envelope: &SignalEnvelope,
        _sender_key: &arkret_wire::StationSigningKey,
    ) -> garth::Result<Vec<u8>> {
        Ok(self.bytes.clone())
    }
}

fn delivery_authority(
    signal: &SignalEnvelope,
    seed: [u8; 32],
    authorization: EventId,
    recipient: AccountId,
) -> SignalDeliveryAuthority {
    let authority = SignalDeliveryAuthority {
        call_invitation: None,
        key: StationSigningKey {
            actor: signal.sender_actor_id.clone(),
            verification_method: signal.proof.verification_method.clone(),
            public_key_base64url: Base64UrlString::new(arkret_canonical::base64url_encode(
                SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
            ))
            .unwrap(),
            authorization_ref: authorization,
        },
        product_authority: None,
    };
    authority
        .validate_for_recipient(signal, &recipient)
        .unwrap();
    authority
}

fn recipient_account() -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:bob.example").unwrap(),
        DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
    )
}

#[tokio::test]
async fn signal_recipient_rejects_forged_proof_without_poisoning_sequence() {
    let mut valid = envelope().unwrap();
    let authority = delivery_authority(
        &valid,
        ALICE_SEED,
        crate::fixture_event_id("signal-alice-current-device-authorize"),
        recipient_account(),
    );
    let mut forged = valid.clone();
    crate::harness::attach_signal_proof(&mut forged, &SigningKey::from_bytes(&BOB_SEED));
    let decryptor = ProfileDecryptor::presence(&valid, 1);
    let mut receiver = SignalReceiver::new();
    assert!(
        receiver
            .receive(&forged, &authority, &decryptor, forged.sent_at)
            .await
            .is_err()
    );
    assert!(matches!(
        receiver
            .receive(&valid, &authority, &decryptor, valid.sent_at)
            .await
            .unwrap(),
        SignalReceiveOutcome::Accepted { .. }
    ));
    assert_eq!(
        receiver
            .receive(&valid, &authority, &decryptor, valid.sent_at)
            .await
            .unwrap(),
        SignalReceiveOutcome::StaleSequence
    );
    valid.sender_actor_id = ActorId::account(AccountId::new(
        valid
            .sender_actor_id
            .signing_principal_id()
            .unwrap()
            .clone(),
        DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
    ));
    crate::harness::attach_signal_proof(&mut valid, &SigningKey::from_bytes(&ALICE_SEED));
    assert!(
        receiver
            .receive(&valid, &authority, &decryptor, valid.sent_at)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn signal_recipient_requires_exact_delivery_authority_and_profile_binding() {
    let signal = envelope().unwrap();
    let authority = delivery_authority(
        &signal,
        ALICE_SEED,
        crate::fixture_event_id("signal-alice-current-device-authorize"),
        recipient_account(),
    );
    let valid = ProfileDecryptor::presence(&signal, 0);
    let mut wrong_actor = signal.clone();
    wrong_actor.sender_actor_id = ActorId::account(AccountId::new(
        signal
            .sender_actor_id
            .signing_principal_id()
            .unwrap()
            .clone(),
        DidCoreId::new("ak:did_core:web:station-b.example").unwrap(),
    ));
    crate::harness::attach_signal_proof(&mut wrong_actor, &SigningKey::from_bytes(&ALICE_SEED));
    assert!(
        SignalReceiver::new()
            .receive(&wrong_actor, &authority, &valid, wrong_actor.sent_at)
            .await
            .is_err()
    );
    let wrong_key = delivery_authority(
        &signal,
        BOB_SEED,
        crate::fixture_event_id("signal-bob-current-device-authorize"),
        recipient_account(),
    );
    assert!(
        SignalReceiver::new()
            .receive(&signal, &wrong_key, &valid, signal.sent_at)
            .await
            .is_err()
    );
    let wrong_profile = ProfileDecryptor::presence(&wrong_actor, 0);
    assert!(
        SignalReceiver::new()
            .receive(&signal, &authority, &wrong_profile, signal.sent_at)
            .await
            .is_err()
    );
    assert_eq!(
        SignalReceiver::new()
            .receive(&signal, &authority, &valid, signal.expires_at)
            .await
            .unwrap(),
        SignalReceiveOutcome::Expired
    );
}

#[tokio::test]
async fn signal_recipient_accepts_agent_without_synthetic_device() {
    let mut signal = envelope().unwrap();
    signal.proof.verification_method = DidUrl::new("did:web:alice.example#agent-runtime").unwrap();
    signal.sender_endpoint = arkret_wire::EndpointId::AgentRuntime {
        verification_method: signal.proof.verification_method.clone(),
    };
    crate::harness::attach_signal_proof(&mut signal, &SigningKey::from_bytes(&ALICE_SEED));
    let authority = delivery_authority(
        &signal,
        ALICE_SEED,
        crate::fixture_event_id("signal-alice-current-agent-authorize"),
        recipient_account(),
    );
    let decryptor = ProfileDecryptor::presence(&signal, 0);
    let outcome = SignalReceiver::new()
        .receive(&signal, &authority, &decryptor, signal.sent_at)
        .await
        .unwrap();
    assert!(matches!(outcome, SignalReceiveOutcome::Accepted { .. }));
}

/// Exercise the actual HTTP client's retry policy with a consumed request and
/// either a lost response or a retryable status.
#[tokio::test]
async fn signal_peer_client_requires_registered_empty_http_204() {
    use std::io::{Read, Write};
    for (status, body, valid) in [
        ("204 No Content", "", true),
        ("200 OK", "", false),
        ("200 OK", "{}", false),
        ("200 OK", "null", false),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0; 4096];
            loop {
                let count = socket.read(&mut chunk).unwrap();
                assert!(count > 0);
                raw.extend_from_slice(&chunk[..count]);
                if let Some(boundary) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&raw[..boundary]).to_ascii_lowercase();
                    let length: usize = head
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .unwrap()
                        .trim()
                        .parse()
                        .unwrap();
                    if raw.len() >= boundary + 4 + length {
                        break;
                    }
                }
            }
            socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            raw
        });
        let signal = envelope().unwrap();
        let request = arkret_wire::SignalRelayRequestBody {
            realm_id: signal
                .scope_ref
                .require_realm_id()
                .expect("Realm signal")
                .clone(),
            signals: vec![signal],
        };
        let client = arkret_http_client::Client::builder(
            url::Url::parse(&format!("http://{address}/")).unwrap(),
        )
        .allow_insecure_localhost()
        .build()
        .unwrap();
        let result = client.relay_signals(&request).await;
        assert_eq!(result.is_ok(), valid, "HTTP {status} {body:?}: {result:?}");
        let raw = server.join().unwrap();
        let head = String::from_utf8_lossy(&raw).to_ascii_lowercase();
        assert!(head.starts_with("post /_arkret/peer/signals/relay http/1.1"));
        assert!(!head.contains("arkret-operation:"));
        assert!(!head.contains("idempotency-key:"));
    }
}

/// A lost response or retryable status cannot create a second Signal attempt.
#[tokio::test]
async fn signal_peer_uncertain_http_outcome_is_not_retried() {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    for response_lost in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (finished, mut stop) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            loop {
                let (mut stream, _) = tokio::select! {
                    accepted = listener.accept() => accepted.unwrap(),
                    _ = &mut stop => return requests,
                };
                let mut raw = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let read =
                        tokio::time::timeout(Duration::from_secs(3), stream.read(&mut chunk))
                            .await
                            .unwrap()
                            .unwrap();
                    assert_ne!(read, 0, "incomplete HTTP request");
                    raw.extend_from_slice(&chunk[..read]);
                    if let Some(end) = raw.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&raw[..end]);
                        let body_len = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        if raw.len() >= end + 4 + body_len {
                            break;
                        }
                    }
                }
                requests.push(raw);
                if !response_lost {
                    stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
                }
            }
        });
        let signal = envelope().unwrap();
        let request = arkret_wire::SignalRelayRequestBody {
            realm_id: signal
                .scope_ref
                .require_realm_id()
                .expect("Realm signal")
                .clone(),
            signals: vec![signal],
        };
        let client = arkret_http_client::Client::builder(
            url::Url::parse(&format!("http://{address}/")).unwrap(),
        )
        .allow_insecure_localhost()
        .timeout(Duration::from_secs(2))
        .retry(arkret_http_client::RetryConfig {
            base_delay: Duration::from_millis(1),
            max_delay: Duration::from_millis(1),
            ..arkret_http_client::RetryConfig::standard(2).with_jitter(false)
        })
        .build()
        .unwrap();
        let result: arkret_http_client::Result<()> = client.relay_signals(&request).await;
        assert!(result.is_err());
        finished.send(()).unwrap();
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1, "response_lost={response_lost}");
        let raw = String::from_utf8_lossy(&requests[0]);
        assert!(!raw.to_ascii_lowercase().contains("idempotency-key:"));
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            serde_json::from_str::<arkret_wire::SignalRelayRequestBody>(body).unwrap(),
            request
        );
    }
}

#[tokio::test]
async fn signal_recipient_preserves_the_authenticated_realm_authority_basis() {
    let mut signal = envelope().unwrap();
    signal.authority_commit_id = arkret_wire::StreamCommitId::from_digest([0x43; 32]);
    crate::harness::attach_signal_proof(&mut signal, &SigningKey::from_bytes(&ALICE_SEED));
    let authority = delivery_authority(
        &signal,
        ALICE_SEED,
        crate::fixture_event_id("signal-alice-current-device-authorize"),
        recipient_account(),
    );
    let decryptor = ProfileDecryptor::presence(&signal, 1);
    let mut receiver = SignalReceiver::new();
    let mut tampered = signal.clone();
    tampered.authority_commit_id = arkret_wire::StreamCommitId::from_digest([0x44; 32]);
    assert!(
        receiver
            .receive(&tampered, &authority, &decryptor, signal.sent_at)
            .await
            .is_err()
    );
    let SignalReceiveOutcome::Accepted {
        authority_commit_id,
        domain,
        ..
    } = receiver
        .receive(&signal, &authority, &decryptor, signal.sent_at)
        .await
        .unwrap()
    else {
        panic!("authenticated Realm Signal was not accepted");
    };
    assert_eq!(authority_commit_id, signal.authority_commit_id);
    assert_eq!(domain.scope_ref, signal.scope_ref);
    assert_eq!(domain.sender_actor_id, signal.sender_actor_id);
}

#[tokio::test]
async fn signal_recipient_profile_expiry_cannot_poison_high_water() {
    let signal = envelope().unwrap();
    let authority = delivery_authority(
        &signal,
        ALICE_SEED,
        crate::fixture_event_id("signal-alice-current-device-authorize"),
        recipient_account(),
    );
    let expired = ProfileDecryptor {
        bytes: seal_signal_plaintext(
            &PresencePlaintext::new(
                1024,
                signal.sender_actor_id.clone(),
                PresenceState::Online,
                1_000,
            )
            .unwrap(),
        )
        .unwrap(),
    };
    let now = signal.sent_at + jiff::SignedDuration::from_secs(2);
    let mut receiver = SignalReceiver::new();
    assert_eq!(
        receiver
            .receive(&signal, &authority, &expired, now)
            .await
            .unwrap(),
        SignalReceiveOutcome::Expired
    );
    assert!(matches!(
        receiver
            .receive(
                &signal,
                &authority,
                &ProfileDecryptor::presence(&signal, 7),
                now
            )
            .await
            .unwrap(),
        SignalReceiveOutcome::Accepted { .. }
    ));
}

#[tokio::test]
async fn signal_recipient_consumes_formal_dual_action_fixture_without_body_on_refusal()
-> anyhow::Result<()> {
    use arkret_models_collaboration::SignalProductAuthority;
    use arkret_models_collaboration::signal_message_stream::{
        MessageStreamFormat, MessageStreamFrame, MessageStreamKeyframe,
    };
    use arkret_models_kernel::governance::grant_constraint::{
        CapabilityGrant, GrantConstraint, GrantConstraintEffect, GrantConstraintKind,
    };
    use arkret_wire::{
        CapabilityActionId, CommitStreamHead, GrantId, MessageId, MessageStreamId, StrandId,
        StreamRef,
    };
    let fixture = super::load_fixture_value("signal-message-stream-fixture.json")?;
    let matrix = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "recipient_dual_action_authority_matrix")
        .unwrap();
    let signal = envelope()?;
    let strand: StrandId = "ak:strand:AZ6GqZWWvnQ2KFwbBD-MenomzWNz-31MUAuKzBXIP0zv".parse()?;
    let original_event = crate::fixture_event_id("signal-product-grant");
    let grant: CapabilityGrant = serde_json::from_value(serde_json::json!({
        "id":GrantId::from_event_id(&original_event), "schema":"ak.schema.capability.v1", "realm_id":signal.scope_ref.require_realm_id().expect("Realm signal").clone(),
        "issuer_actor_id":signal.sender_actor_id, "subject":signal.sender_actor_id,
        "actions":[CapabilityActionId::MESSAGE_STREAM_SEND,CapabilityActionId::MESSAGE_CREATE],
        "resources":[{"kind":"strand","realm_id":signal.scope_ref.require_realm_id().expect("Realm signal").clone(),"strand_id":strand}],
        "status":"active", "issued_at":"2026-07-01T00:00:00.000Z",
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":signal.scope_ref.require_realm_id().expect("Realm signal").clone(),"authority_event_id":crate::fixture_event_id("signal-product-root"),"authority_generation":"0"}],
        "authority_root_ref":{"kind":"realm_root","realm_id":signal.scope_ref.require_realm_id().expect("Realm signal").clone(),"authority_event_id":crate::fixture_event_id("signal-product-root"),"authority_generation":"0"}, "authority_depth":1
    }))?;
    let head = CommitStreamHead {
        stream_ref: StreamRef::Realm {
            realm_id: signal
                .scope_ref
                .require_realm_id()
                .expect("Realm signal")
                .clone(),
        },
        commit_id: signal.authority_commit_id.clone(),
        stream_position: 1,
    };
    let material = arkret_models_collaboration::signal_delivery::RealmSignalProductAuthority {
        current_realm_head: head,
        current_matches_historical: None,
        grants: vec![grant.clone()],
        current_grants: Some(vec![grant]),
        historical_product_policies: vec![],
        current_product_policies: Some(vec![]),
        owner_actions: vec![],
        profile_actions: vec![],
        agent: None,
        applet: None,
    };
    for mutation in matrix["input"]["generator"]["mutations"]
        .as_array()
        .unwrap()
    {
        let mutation = mutation.as_str().unwrap();
        let expected = matrix["expected"][mutation].as_str().unwrap();
        let mut product = material.clone();
        let mut target = strand.clone();
        match mutation {
            "none" => {}
            "missing_send" => product.grants[0]
                .actions
                .retain(|a| a != CapabilityActionId::MESSAGE_STREAM_SEND),
            "missing_create" => product.grants[0]
                .actions
                .retain(|a| a != CapabilityActionId::MESSAGE_CREATE),
            "revoked_source" => product.current_grants.as_mut().unwrap().clear(),
            "replacement_grant" => {
                product.current_grants.as_mut().unwrap()[0].id =
                    GrantId::from_event_id(&crate::fixture_event_id("replacement-product-grant"))
            }
            "wrong_strand" => {
                target = "ak:strand:Aa-h0nYxlvhQk1U9H0yQTY4hZEVTz0be75pj6U70n7qy".parse()?
            }
            "same_principal_other_station" => {
                let mut account = signal.sender_actor_id.as_account_id().unwrap().clone();
                account.station_id = "ak:did_core:web:station-b.example".parse()?;
                product.grants[0].subject =
                    arkret_models_kernel::governance::grant_constraint::CapabilitySubject::Actor(
                        ActorId::account(account),
                    );
            }
            "wrong_basis" => {
                // A Realm product inherits its historical basis from the signed
                // envelope. The separately carried current cut must be for that same Realm.
                product.current_realm_head.stream_ref = StreamRef::Realm {
                    realm_id: arkret_wire::RealmId::from_event_id(&crate::fixture_event_id(
                        "other-signal-product-realm",
                    )),
                };
            }
            "explicit_null" => {
                let mut value = serde_json::to_value(&product)?;
                value["agent"] = serde_json::Value::Null;
                assert!(serde_json::from_value::<SignalProductAuthority>(value).is_err());
                continue;
            }
            "historical_unknown_deny" | "current_unknown_review" => {
                let historical = mutation == "historical_unknown_deny";
                let mut constraint = GrantConstraint::new(
                    GrantConstraintKind::ScopeLimitation,
                    if historical {
                        GrantConstraintEffect::Deny
                    } else {
                        GrantConstraintEffect::RequireReview
                    },
                );
                constraint.allowed_session_chain_handles =
                    vec!["unavailable-private-session".into()];
                if historical {
                    product.grants[0]
                        .constraints
                        .make_present()
                        .push(constraint)
                } else {
                    product.current_grants.as_mut().unwrap()[0]
                        .constraints
                        .make_present()
                        .push(constraint)
                }
            }
            _ => anyhow::bail!("unimplemented formal product mutation {mutation}"),
        }
        let frame = MessageStreamFrame::Keyframe(MessageStreamKeyframe::new(
            1,
            arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand {
                strand_id: target,
            },
            MessageId::from_event_id(&crate::fixture_event_id("product-final-message")),
            0,
            MessageStreamId::new_v7_at(1_790_000_000_000),
            0,
            MessageStreamFormat::Plain,
            "transient body",
            false,
        )?);
        let decryptor = ProfileDecryptor {
            bytes: arkret_canonical::canonical_json_bytes(&frame)?,
        };
        let mut authority = delivery_authority(
            &signal,
            ALICE_SEED,
            crate::fixture_event_id("signal-alice-current-device-authorize"),
            recipient_account(),
        );
        authority.product_authority =
            Some(Box::new(SignalProductAuthority::Realm(Box::new(product))));
        let mut receiver = SignalReceiver::new();
        let outcome = receiver
            .receive(&signal, &authority, &decryptor, signal.sent_at)
            .await;
        if expected == "reject_before_high_water" {
            assert!(outcome.is_err(), "{mutation}");
            authority.product_authority = Some(Box::new(SignalProductAuthority::Realm(Box::new(
                material.clone(),
            ))));
            assert!(matches!(
                receiver
                    .receive(&signal, &authority, &decryptor, signal.sent_at)
                    .await?,
                SignalReceiveOutcome::Accepted { .. }
            ));
            continue;
        }
        let SignalReceiveOutcome::Accepted {
            domain,
            plaintext,
            product_authority: Some(material),
            ..
        } = outcome?
        else {
            anyhow::bail!("valid producer frame was not admitted for {mutation}");
        };
        let SignalProductAuthority::Realm(material) = material.as_ref() else {
            anyhow::bail!("ordinary signal needs Realm authority")
        };
        let mut projection = garth::MessageStreamProjection::new();
        let result = projection.apply_plaintext(
            &domain,
            &plaintext,
            &|domain: &garth::SignalSequenceDomain, frame: &arkret_models_collaboration::signal_message_stream::MessageStreamFrame| {
                arkret_policy::signal_authorization::message_stream_allowed(
                    &material,
                    &domain.sender_actor_id,
                    &domain.scope_ref,
                    match frame.target_ref(){arkret_models_collaboration::signal_message_stream::SignalTargetRef::Strand{strand_id}=>strand_id,_=>return false},
                    arkret_policy::signal_authorization::SignalPolicyTimes{sent_at:signal.sent_at,now:signal.sent_at},
                )
            },
            signal.sent_at,
        );
        assert_eq!(
            result.is_ok(),
            expected == "show_preview",
            "{mutation}: {result:?}"
        );
        assert_eq!(
            projection.previews().count(),
            usize::from(expected == "show_preview"),
            "{mutation}"
        );
    }
    Ok(())
}
