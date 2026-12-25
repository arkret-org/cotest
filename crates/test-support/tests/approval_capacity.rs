//! Detached signatures exercise the carrier and its exact byte budget.
//! Current authorization and quorum membership remain Station checks.
use anyhow::Result;
use arkret_signatures::approval_signature::approval_signature_signing_bytes;
use arkret_wire::{
    ApprovalSignature, EventAdmissionSubmission, EventId, RealmId, ScopeRef, SpaceId,
    StreamCommitId,
};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;

#[test]
fn independent_wip_and_management_layers_fit_the_event_carrier() -> Result<()> {
    let id = |n| EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [n; 32]);
    let realm = RealmId::from_event_id(&id(1));
    let list = SpaceId::from_event_id(&id(2));
    let commit = |n: u8| StreamCommitId::from_digest(arkret_canonical::sha256_bytes([n; 32]));
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    for count in [17u8, 64, 65] {
        let (kind, action, payload) = if count == 17 {
            (
                "ak.strand.move",
                "ak.strand.move",
                json!({"board_space_id":SpaceId::from_event_id(&id(5)),"strand_id":arkret_wire::StrandId::from_event_id(&id(3)),"target_space_id":list,"rank":"a0"}),
            )
        } else {
            (
                "ak.member.state",
                "ak.agent.join",
                json!({"membership":"join","member_actor_id":{"kind":"account","account_id":{"principal_id":"ak:did_core:web:owner.example","station_id":"ak:did_core:web:station.example"}}}),
            )
        };
        let at: arkret_canonical::Timestamp = "2026-12-24T08:00:00.000Z".parse()?;
        let event = arkret_wire::test_support::raw_event_at(
            kind,
            scope.clone(),
            "ak:did_core:web:owner.example".parse()?,
            "ak:did_core:web:station.example".parse()?,
            payload,
            at,
        )?;
        let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
            event,
            arkret_canonical::DigestSuite::Sha256,
        )?;
        let signer = arkret_signatures::Ed25519PayloadSigner::new(
            SigningKey::from_bytes(&[101u8; 32]),
            "did:web:owner.example".parse()?,
            arkret_wire::DidUrl::new("did:web:owner.example#device").unwrap(),
        );
        arkret_signatures::sign_event(
            &mut authored,
            &signer,
            arkret_signatures::SignEventOptions::new().with_created_at(at),
        )?;
        let event = authored.into_event();
        let digest = arkret_canonical::canonical_sha256(&event)?;
        let mut votes = Vec::new();
        for i in 0..count {
            let context = match i {
                0..8 => {
                    json!({"context_kind":"grant","grant_id":arkret_wire::GrantId::from_event_id(&id(4))})
                }
                8..16 => json!({"context_kind":"realm_governance"}),
                _ if count == 17 => {
                    json!({"context_kind":"list_wip","list_space_id":list,"list_policy_revision":{"commit_id":commit(8),"stream_position":9}})
                }
                _ => {
                    json!({"context_kind":"management","management_operation":"join","effective_scope":scope,"expected_commit_id":commit(i/8),"issued_at":"2026-12-24T08:00:00.000Z","expires_at":"2026-12-24T08:10:00.000Z"})
                }
            };
            // Same DID signs two independently bound management votes.
            let signer_id = if count == 64 && i == 24 { 16 } else { i };
            let did = format!("did:web:admin{signer_id}.example");
            let mut vote: ApprovalSignature = serde_json::from_value(json!({
                "input":{"approval_context":context,"approval_target":{"target_kind":"event","event_id":event.event_id},
                    "request_canonical_digest":digest,"operation":"ak.self.events.command.submit.v1",
                    "action":action,"realm_id":realm,"initiating_actor_id":event.actor_id,"approver_did":did,
                    "approved_at":"2026-12-24T08:01:00.000Z","nonce":format!("{count:02}{i:032}")},
                "proof":{"verification_method":format!("{did}#key"),"signature":"A".repeat(86)}
            }))?;
            let key = SigningKey::from_bytes(&[signer_id + 1; 32]);
            let bytes = approval_signature_signing_bytes(&vote)?;
            let signature = key.sign(&bytes);
            vote.proof.signature = arkret_canonical::base64url_encode(signature.to_bytes());
            vote.validate()?;
            key.verifying_key()
                .verify_strict(&approval_signature_signing_bytes(&vote)?, &signature)?;
            if count == 64 && i == 24 {
                let mut swapped = vote.clone();
                let arkret_wire::ApprovalContext::Management {
                    expected_commit_id, ..
                } = &mut swapped.input.approval_context
                else {
                    unreachable!()
                };
                *expected_commit_id = commit(2);
                assert!(
                    key.verifying_key()
                        .verify_strict(&approval_signature_signing_bytes(&swapped)?, &signature)
                        .is_err()
                );
            }
            if count == 17 && i == 16 {
                vote.input.validate_list_wip_binding(
                    &event,
                    "ak.self.events.command.submit.v1",
                    &list,
                    &arkret_wire::CurrentRevision {
                        commit_id: commit(8),
                        stream_position: 9,
                    },
                )?;
            }
            votes.push(vote);
        }
        let mut submission = EventAdmissionSubmission::new(event);
        submission.approval_signatures = Some(votes);
        let bytes = arkret_canonical::canonical_json_bytes(&submission)?;
        assert!(bytes.len() < 8_388_608);
        let decoded = serde_json::from_slice::<EventAdmissionSubmission>(&bytes);
        if count == 65 {
            assert!(decoded.is_err());
        } else {
            let accepted = decoded?;
            accepted.validate_initial_admission()?;
            assert_eq!(
                accepted.approval_signatures.unwrap().len(),
                usize::from(count)
            );
            assert_eq!(arkret_canonical::canonical_sha256(&accepted.event)?, digest);
        }
    }
    Ok(())
}

#[test]
fn management_review_union_on_create_and_replace() -> Result<()> {
    use arkret_models_kernel::governance::operation_wire::PolicySetStatePayload;
    let realm = RealmId::from_event_id(&EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        [1; 32],
    ));
    let actor = |i| json!({"kind":"account","account_id":{"principal_id":format!("ak:did_core:web:p{i}.example"),"station_id":"ak:did_core:web:station.example"}});
    let roster = |start| json!({"approver_actor_ids":(start..start+8).map(actor).collect::<Vec<_>>(),"min_approver_count":8,"max_age_ms":1000});
    let id = "ak:policy:0198ff00-0000-7000-8000-000000000001";
    for family in ["agent", "applet"] {
        let ops = format!("{family}_operations");
        let target = format!("{family}_target");
        let rule = |name, start| {
            json!({"rule_key":name,"effect":"require_review","kind":family,
            (ops.clone()):["join"],(target.clone()):{"kind":"all"},"review_requirement":roster(start)})
        };
        for expected in [
            None,
            Some(StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                [42; 32],
            ))),
        ] {
            let mut payload = json!({"policy_id":id,"expected_commit_id":expected,
                "value":{"id":id,"schema":"ak.schema.policy.v1","realm_id":realm,"policy_kind":family,
                "rules":[rule("first",0),rule("second",8)],"default_effect":"require_review",
                "default_operations":["join"],"default_review_requirement":roster(16),
                "created_by":actor(25),"created_at":"2026-12-24T08:00:00.000Z"}});
            let valid = |value: &serde_json::Value| -> Result<bool> {
                Ok(
                    serde_json::from_value::<PolicySetStatePayload>(value.clone())?
                        .validate()
                        .is_ok(),
                )
            };
            payload["value"]["rules"][1]["priority"] = json!(0);
            assert!(!valid(&payload)?);
            payload["value"]["rules"][1]["priority"] = json!(1);
            assert!(valid(&payload)?);
            payload["value"]["rules"][1]["priority"] = json!(0);
            payload["value"]["rules"][1][&ops] = json!(["publish"]);
            assert!(valid(&payload)?);
            payload["value"]["rules"][1][&ops] = json!(["publish", "join"]);
            assert!(!valid(&payload)?);
            payload["value"]["rules"][1]["review_requirement"] = roster(0);
            assert!(valid(&payload)?);
            for non_account in [
                json!({"kind":"service","service_id":"ak:did_core:web:p0.example"}),
                json!({"kind":"realm","realm_actor_id":{"realm_id":realm,"bot_id":"ak:bot:AQ4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4ODg4O"}}),
                json!({"kind":"ghost","realm_ghost_id":{"realm_id":realm,"ghost_id":"ak:ghost:AQwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"}}),
            ] {
                for ids in [json!([non_account]), json!([actor(1), non_account])] {
                    for pointer in [
                        "/value/rules/1/review_requirement",
                        "/value/default_review_requirement",
                    ] {
                        let mut invalid = payload.clone();
                        let review = invalid.pointer_mut(pointer).unwrap();
                        review["approver_actor_ids"] = ids.clone();
                        review["min_approver_count"] = json!(1);
                        assert!(!valid(&invalid)?, "{family} {pointer} {ids}");
                    }
                }
            }
            payload["value"]["rules"][1]["review_requirement"]["approver_actor_ids"][0]["account_id"]
                ["station_id"] = json!("ak:did_core:web:other.example");
            assert!(!valid(&payload)?);
        }
    }
    Ok(())
}

#[test]
fn independent_management_policy_account_selection() -> Result<()> {
    use arkret_models_kernel::governance::operation_wire::ManagementReviewRequirement;
    let principal = "ak:did_core:web:reviewer.example".parse()?;
    let rule = |station: &str| -> Result<ManagementReviewRequirement> {
        Ok(serde_json::from_value(json!({
            "approver_actor_ids":[{"kind":"account","account_id":{"principal_id":principal,
                "station_id":format!("ak:did_core:web:{station}.example")}}],
            "min_approver_count":1,"max_age_ms":1000
        }))?)
    };
    let first = rule("first")?;
    let second = rule("second")?;
    for policy in [&first, &second] {
        let selected = ManagementReviewRequirement::selected_approver([policy], &principal)?;
        assert_eq!(selected, &policy.approver_actor_ids[0]);
    }
    assert!(ManagementReviewRequirement::selected_approver([&first, &second], &principal).is_err());
    assert!(ManagementReviewRequirement::selected_approver([&first, &first], &principal).is_ok());
    Ok(())
}

// This isolates the private replay/current bijection after signer and chain verification.
#[test]
fn private_management_history_requires_all_terminal_rows() -> Result<()> {
    use arkret_models_kernel::authority_commit::validate_management_policy_cut;
    use arkret_wire::{
        CommittedEventFullView, CurrentRevision, CurrentSelector, CurrentState, StreamCommit,
    };
    let genesis = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [26; 32]);
    let realm = RealmId::from_event_id(&genesis);
    let mut originals: Vec<CommittedEventFullView> = Vec::new();
    let mut rows = Vec::new();
    let at: arkret_canonical::Timestamp = "2026-12-24T08:00:00.000Z".parse()?;
    for n in 1..=12u8 {
        let id = (n - 1) % 6 + 1;
        let policy_id =
            arkret_wire::PolicyId::new(format!("ak:policy:0198ff00-0000-7000-8000-{id:012}"))?;
        let value = json!({"schema":"ak.schema.policy.v1","id":policy_id,"realm_id":realm,"policy_kind":"applet",
            "rules":[{"rule_key":"apply","kind":"applet","effect":if n<=6 {"deny"} else {"allow"},
                "applet_target":{"kind":"all"},"applet_operations":["join"]}],
            "default_effect":"allow","created_by":{"kind":"account","account_id":{
                "principal_id":"ak:did_core:web:owner.example","station_id":"ak:did_core:web:station.example"}},
            "created_at":"2026-12-24T08:00:00.000Z"});
        let previous = (n > 6).then(|| originals[usize::from(id - 1)].commit.commit_id.clone());
        let event = arkret_wire::test_support::raw_event_at(
            "ak.policy.set",
            ScopeRef::realm(realm.clone()),
            "ak:did_core:web:owner.example".parse()?,
            "ak:did_core:web:station.example".parse()?,
            json!({"policy_id":policy_id,"expected_commit_id":previous,"value":value}),
            at,
        )?;
        let commit_id = StreamCommitId::from_digest([n; 32]);
        let stream_position = u64::from(n);
        let commit = StreamCommit {
            event_ref: event.event_id.clone(),
            commit_id: commit_id.clone(),
            stream_ref: event.stream_ref()?,
            stream_position,
            previous_commit_ref: originals.last().map(|x| x.commit.commit_id.clone()),
            governance_generation: 0,
            authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                genesis.clone(),
            ),
            committed_at: at,
            producer_signer_fact_digest: None,
            signature: arkret_wire::DetachedObjectSignature {
                verification_method: arkret_wire::DidUrl::new("did:web:station.example#authority")
                    .unwrap(),
                created_at: at,
                signature: arkret_wire::Base64UrlString::new("c2lnbmF0dXJl").unwrap(),
            },
        };
        originals.push(CommittedEventFullView { event, commit });
        let row = CurrentState::Value {
            selector: CurrentSelector::Policy { policy_id },
            revision: CurrentRevision {
                commit_id,
                stream_position,
            },
            value,
        };
        if n <= 6 {
            rows.push(row);
        } else {
            rows[usize::from(id - 1)] = row;
        }
        validate_management_policy_cut(&realm, &originals, &rows)?;
    }
    assert!(validate_management_policy_cut(&realm, &originals, &rows[..5]).is_err());
    assert!(validate_management_policy_cut(&realm, &originals[..11], &rows).is_err());
    assert!(validate_management_policy_cut(&realm, &originals, &[]).is_err());
    rows.push(rows[0].clone());
    assert!(validate_management_policy_cut(&realm, &originals, &rows).is_err());
    Ok(())
}
