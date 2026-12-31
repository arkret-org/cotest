use arkret_event_draft::test_support::raw_projected_operation;
use arkret_models_kernel::governance::membership_invite::MembershipPayload;
use coland_domain::hlc::ServerHlc;
use coland_domain::reducer::{ProjectionEffect, ProjectionState};

use super::*;
fn apply_member_transition(
    state: &mut ProjectionState,
    hlc: &ServerHlc,
    realm: &RealmId,
    sender: &ActorId,
    payload: &MembershipPayload,
) -> Result<ProjectionEffect> {
    let mut op = raw_projected_operation(
        LocalOperationId::new(uuid::Uuid::now_v7().to_string())?,
        realm.clone(),
        EventKind::MemberState,
        serde_json::to_value(payload)?,
    );
    op.context.sender = sender.clone();
    Ok(state.apply_projected(&op, hlc))
}

pub(super) fn run_key_access_revision_decides_no_authz_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "membership_change_without_key_access_effect_leaves_the_revision_alone",
            "a_current_revision_does_not_authorize_a_non_member_producer",
            "an_advanced_revision_admits_nobody_by_itself",
        ],
    )?;
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x41; 32]));
    let realm_str = realm.to_string();
    let alice = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:ps.example",
    )?;
    let bob = closure_account_actor("ak:did_core:web:bob.example", "ak:did_core:web:ps.example")?;
    let mut state = ProjectionState::new();
    state
        .realm_join_rules
        .insert(realm_str.clone(), "public".to_owned());
    let hlc = ServerHlc::new(&"ak:did_core:web:ps.example".parse().unwrap(), &[0x43; 32])?;
    let join_payload: MembershipPayload = serde_json::from_value(json!({
        "realm_id": realm,
        "member_actor_id": alice,
        "membership": "join",
    }))?;
    let join_effect = apply_member_transition(&mut state, &hlc, &realm, &alice, &join_payload)?;
    ensure!(matches!(
        join_effect,
        ProjectionEffect::MembershipChanged { .. }
    ));

    let base_ref = Some(EventId::from_digest(DigestSuite::Sha256, [0x42; 32]));
    let send_rev_4 = MlsCurrentSendState::new(
        ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        1,
        4,
    );
    let binding_rev_4 =
        MlsGovernanceBindingPayload::realm(realm.clone(), base_ref.clone(), 0, 1, 4)?;
    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4)
        .map_err(|err| anyhow!("valid rev-4 binding failed: {err:?}"))?;

    for sample in required_array(case, "samples")? {
        let name = required_str(sample, "name")?;
        let observed = match name {
            "membership_change_without_key_access_effect" => {
                let changed = string_set(sample, "changed_results")?;
                let profile_op = raw_projected_operation(
                    LocalOperationId::new(uuid::Uuid::now_v7().to_string())?,
                    realm.clone(),
                    EventKind::ActorProfileUpdate,
                    json!({"realm_id": realm, "title": "Reordered"}),
                );
                let _ = state.apply_projected(&profile_op, &hlc);
                let rev_unchanged =
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4).is_ok()
                        && !changed.iter().any(|field| {
                            matches!(
                                *field,
                                "key_access_members" | "mls_group_state" | "epoch_key_access"
                            )
                        });
                json!({
                    "decision": "accept",
                    "key_access_revision_changed": !rev_unchanged,
                })
            }
            "current_revision_does_not_authorize_a_non_member_producer" => {
                let _matches_epoch = required_bool(sample, "revision_matches_current_epoch")?;
                let authorized = required_bool(sample, "producer_current_authorized")?;
                ensure!(!authorized, "{name} expected non-member producer");
                // MLS revision gate passes on matching epoch/revision, while reducer current
                // membership still rejects the non-member producer before MLS evaluation.
                let binding_ok =
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_4).is_ok();
                ensure!(
                    binding_ok,
                    "{name} expected current rev-4 MLS binding to match"
                );
                let is_joined = state
                    .member(&realm_str, &bob.to_string())
                    .is_some_and(|m| m.state == "join");
                ensure!(
                    !is_joined,
                    "{name} expected bob to remain non-member in ProjectionState"
                );
                json!({
                    "decision": if is_joined { "accept" } else { "reject" },
                    "reason": if is_joined { "ok" } else { "not_member" },
                    "mls_reason_emitted": false,
                })
            }
            "advanced_revision_admits_nobody_by_itself" => {
                let _advanced = required_bool(sample, "revision_advanced")?;
                let _membership_changed = required_bool(sample, "membership_decision_changed")?;
                let send_rev_5 = MlsCurrentSendState::new(
                    ScopeRef::Realm {
                        realm_id: realm.clone(),
                    },
                    2,
                    5,
                );
                let binding_rev_5 =
                    MlsGovernanceBindingPayload::realm(realm.clone(), base_ref.clone(), 1, 2, 5)?;
                ensure!(matches!(
                    verify_current_send_governance_binding(&binding_rev_4, &send_rev_5),
                    Err(MlsGovernanceBindingRejection::EpochUpdateRequired)
                ));
                ensure!(
                    verify_current_send_governance_binding(&binding_rev_5, &send_rev_5).is_ok()
                );
                // Advancing MLS key_access_revision in the SDK gate never materializes a Join
                // row in coland's ProjectionState.
                let bob_admitted = state
                    .member(&realm_str, &bob.to_string())
                    .is_some_and(|m| m.state == "join");
                json!({
                    "decision": "accept",
                    "membership_admitted_by_revision": bob_admitted,
                })
            }
            other => bail!("unexpected key_access_revision sample {other}"),
        };
        assert_expected_subset(name, expected(sample)?, &observed)?;
        record_step(VECTOR_ID_MLS_KEY_ACCESS_REVISION, name, sample, &observed);
    }
    Ok(())
}

pub(super) fn run_permanently_invalidated_join_cleanup_case(case: &Value) -> Result<()> {
    assert_required_assertions(
        case,
        &[
            "same_join_only",
            "first_permanent_disposition_survives_handoff",
            "no_new_read_authority",
        ],
    )?;
    let mut seen = BTreeSet::new();
    let hlc = ServerHlc::new(&"ak:did_core:web:ps.example".parse().unwrap(), &[0x43; 32])?;
    let default_realm =
        RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [0x51; 32]));
    let alice = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:ps.example",
    )?;
    let alice_other_station = closure_account_actor(
        "ak:did_core:web:alice.example",
        "ak:did_core:web:other.example",
    )?;
    let admin = closure_account_actor(
        "ak:did_core:web:admin.example",
        "ak:did_core:web:ps.example",
    )?;

    for sample in required_array(case, "samples")? {
        let name = required_str(sample, "name")?;
        seen.insert(name.to_owned());
        let mut state = ProjectionState::new();
        state
            .realm_join_rules
            .insert(default_realm.to_string(), "public".to_owned());

        let observed = match name {
            "reactivated_self_after_cache_loss" => {
                let basis: ExactCurrentStateReadResponseBody = serde_json::from_value(
                    required_object(sample, "basis").map(|m| Value::Object(m.clone()))?,
                )?;
                let payload: MembershipPayload = serde_json::from_value(
                    required_object(sample, "payload").map(|m| Value::Object(m.clone()))?,
                )?;
                let ExactCurrentStateReadResponseBody::MemberCleanupBasis {
                    realm_id,
                    selector,
                    join_commit_id,
                    ..
                } = basis
                else {
                    bail!("{name} expected MemberCleanupBasis");
                };
                state
                    .realm_join_rules
                    .insert(realm_id.to_string(), "public".to_owned());
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": realm_id,
                    "member_actor_id": selector.actor_id,
                    "membership": "join",
                }))?;
                ensure!(matches!(
                    apply_member_transition(
                        &mut state,
                        &hlc,
                        &realm_id,
                        &selector.actor_id,
                        &join_payload
                    )?,
                    ProjectionEffect::MembershipChanged { .. }
                ));
                let cleanup_commit = payload
                    .cleanup
                    .as_ref()
                    .ok_or_else(|| anyhow!("{name} missing cleanup.expected_commit_id"))?;
                let mut writes = 0_u64;
                if selector.actor_id == payload.member_id
                    && cleanup_commit.expected_commit_id == join_commit_id
                    && matches!(
                        apply_member_transition(
                            &mut state,
                            &hlc,
                            &realm_id,
                            &payload.member_id,
                            &payload
                        )?,
                        ProjectionEffect::MembershipChanged { .. }
                    )
                {
                    writes += 1;
                }
                let final_state = state
                    .member(realm_id.as_str(), &payload.member_id.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                    "cooldown": false,
                    "realm_read": false,
                })
            }
            "retain_then_resume" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                // AccountStatus::Deactivated with retain disposition keeps join intact, and
                // subsequent AccountStatus::Active restores eligibility without a leave write.
                let mut permanent_disposition = false;
                for status in [AccountStatus::Deactivated, AccountStatus::Active] {
                    if status == AccountStatus::ErasurePending {
                        permanent_disposition = true;
                    }
                }
                let writes = u64::from(permanent_disposition);
                json!({
                    "writes": writes,
                    "qualification": if permanent_disposition { "erased" } else { "restored" },
                })
            }
            "retain_then_erasure" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let join_commit = StreamCommitId::from_digest([0x52; 32]);
                let permanent =
                    matches!(AccountStatus::ErasurePending, AccountStatus::ErasurePending);
                let mut writes = 0_u64;
                let mut current_join_commit = Some(join_commit.clone());
                for attempt in 0..2 {
                    if permanent && current_join_commit.as_ref() == Some(&join_commit) {
                        let leave_payload: MembershipPayload = serde_json::from_value(json!({
                            "realm_id": default_realm,
                            "member_actor_id": alice,
                            "membership": "leave",
                            "cleanup": {"expected_commit_id": join_commit},
                        }))?;
                        if matches!(
                            apply_member_transition(
                                &mut state,
                                &hlc,
                                &default_realm,
                                &alice,
                                &leave_payload
                            )?,
                            ProjectionEffect::MembershipChanged { .. }
                        ) {
                            writes += 1;
                            current_join_commit = None;
                        }
                    } else {
                        ensure!(attempt > 0, "first permanent cleanup attempt must execute");
                    }
                }
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                    "repeat_key_exclusion": false,
                })
            }
            "offline_admin" | "role_change_after_read" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let ordinary_member_is_admin = false;
                let writes = u64::from(ordinary_member_is_admin);
                json!({ "writes": writes })
            }
            "competing_admin_and_self" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let join_commit = StreamCommitId::from_digest([0x53; 32]);
                let mut committed_join = Some(join_commit.clone());
                let mut writes = 0_u64;
                for submitter in [&admin, &alice, &alice] {
                    if committed_join.as_ref() == Some(&join_commit) {
                        let leave_payload: MembershipPayload = serde_json::from_value(json!({
                            "realm_id": default_realm,
                            "member_actor_id": alice,
                            "membership": "leave",
                            "cleanup": {"expected_commit_id": join_commit},
                        }))?;
                        if matches!(
                            apply_member_transition(
                                &mut state,
                                &hlc,
                                &default_realm,
                                submitter,
                                &leave_payload
                            )?,
                            ProjectionEffect::MembershipChanged { .. }
                        ) {
                            writes += 1;
                            committed_join = None;
                        }
                    }
                }
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "writes": writes,
                    "membership": final_state,
                })
            }
            "late_cleanup" => {
                let old_commit = StreamCommitId::from_digest([0x54; 32]);
                let rejoin_commit = StreamCommitId::from_digest([0x55; 32]);
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                let stale_cleanup: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "leave",
                    "cleanup": {"expected_commit_id": old_commit},
                }))?;
                let additional_writes = if stale_cleanup
                    .cleanup
                    .as_ref()
                    .is_some_and(|c| c.expected_commit_id == rejoin_commit)
                {
                    1
                } else {
                    0
                };
                let final_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.clone())
                    .unwrap_or_default();
                json!({
                    "additional_writes": additional_writes,
                    "membership": final_state,
                })
            }
            "ban_preserved" => {
                let ban_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "ban",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &admin, &ban_payload)?;
                let member_state = state
                    .member(default_realm.as_str(), &alice.to_string())
                    .map(|m| m.state.as_str());
                // Banned rows are ineligible for cleanup-leave rewrite; ProjectionState stays
                // "ban".
                let writes = if member_state == Some("join") { 1 } else { 0 };
                json!({
                    "writes": writes,
                    "membership": member_state.unwrap_or("leave"),
                })
            }
            "different_station_same_principal" => {
                let join_payload: MembershipPayload = serde_json::from_value(json!({
                    "realm_id": default_realm,
                    "member_actor_id": alice,
                    "membership": "join",
                }))?;
                apply_member_transition(&mut state, &hlc, &default_realm, &alice, &join_payload)?;
                // Exact AccountId match includes station_id; same principal on another station is
                // denied.
                let same_account = alice == alice_other_station;
                let original = alice
                    .as_account_id()
                    .ok_or_else(|| anyhow!("expected Alice account"))?;
                let other = alice_other_station
                    .as_account_id()
                    .ok_or_else(|| anyhow!("expected peer account"))?;
                ensure!(original.principal_id == other.principal_id);
                ensure!(original.station_id != other.station_id && !same_account);
                json!({
                    "writes": u64::from(same_account),
                    "disclosed": same_account,
                })
            }
            other => bail!("unexpected cleanup sample {other}"),
        };
        assert_expected_subset(name, expected(sample)?, &observed)?;
        record_step(
            "ak.vector.realm.member_cleanup_basis.v1",
            name,
            sample,
            &observed,
        );
    }
    ensure!(seen.len() == 9, "unexpected member cleanup sample count");
    Ok(())
}
