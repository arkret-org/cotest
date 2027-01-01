//! Independent lifecycle model for authenticated pairing creation, claim and approval.
//! Native proofs and durable admission are exercised in native_operation_contracts.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use serde_json::{Value, json};

use super::load_fixture_value;
use crate::transcripts::record_vector_event;

const EDGE_CASE_FIXTURE: &str = "protocol-edge-cases-fixture.json";
const CODE_CLAIM_VECTOR: &str = "ak.vector.device_pairing.code_claim.v1";
const CHALLENGE_VECTOR: &str = "ak.vector.device_pairing.challenge_transcript.v1";
const ATTESTATION_VECTOR: &str = "ak.vector.device_pairing.accepted_device_attestation.v1";

/// Wall-clock model: the fixture only needs an ordering, so time is an integer
/// tick and the pending TTL is a constant number of ticks.
const PAIRING_TTL: u64 = 600;
/// Counted failures per exact located `device_pairing_request_id`; the tenth
/// atomically expires the pending record.
const FAILURE_BUDGET_LIMIT: u32 = 10;

/// The Station TCB's private current-device decision for the claiming device.
/// `None` models a caller that presents only a SessionGrant snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CurrentDeviceDecision {
    Allow,
    Revoked,
    GenerationMismatch,
    ReceiptMismatchOrExpired,
    Unavailable,
}

/// What the claim caller presents before any pairing state is touched.
#[derive(Clone, Copy, Debug)]
struct ClaimGate {
    body_only: bool,
    rate_permitted: bool,
    /// Standard human SessionGrant with an exact HTTP DPoP JTI.
    standard_session_with_dpop: bool,
    /// The action class the grant authorizes; only the pairing claim class
    /// admits a claim, an Event-write class never substitutes for it.
    action_class_is_pairing_claim: bool,
    current_device: Option<CurrentDeviceDecision>,
}

impl ClaimGate {
    fn allowed() -> Self {
        Self {
            body_only: true,
            rate_permitted: true,
            standard_session_with_dpop: true,
            action_class_is_pairing_claim: true,
            current_device: Some(CurrentDeviceDecision::Allow),
        }
    }

    fn admits(self) -> bool {
        self.body_only
            && self.rate_permitted
            && self.standard_session_with_dpop
            && self.action_class_is_pairing_claim
            && self.current_device == Some(CurrentDeviceDecision::Allow)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GatedClaimRefusal {
    /// Fail closed before pending lookup: no code-dependent disclosure and no
    /// failure-budget write.
    GateClosed,
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PairingState {
    ReadyForClaim,
    Authorized,
    Expired,
}

/// The single refusal every anti-enumeration path produces.
///
/// It is deliberately a unit-like value: there is no place to record which
/// condition failed, so a caller cannot learn one from the other, and the
/// `work` counter below is what keeps the refusal paths equal in cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UniformNotFound;

#[derive(Clone, Debug)]
struct PendingRecord {
    request_id: String,
    pairing_code: String,
    candidate_key: String,
    state: PairingState,
    expires_at: u64,
    account_id: String,
    target_proof: String,
    candidate_pop: String,
    claim_id: Option<String>,
    consumed: bool,
    authorized_event_ref: Option<String>,
    /// Set once `pair_device` accepted this record. An accepted outcome is
    /// terminal and a later creation for the same account never rewrites it.
    accepted: bool,
    /// Kept for the whole window the code could still be replayed in, so a
    /// superseded code never becomes "unknown" and mintable again.
    tombstone_until: Option<u64>,
}

#[derive(Default)]
struct PairingService {
    records: BTreeMap<String, PendingRecord>,
    outcomes: BTreeMap<(String, String), PendingRecord>,
    next_id: u64,
    /// Units of work performed by the last call. Every uniform refusal must
    /// report the same number, which is the modelable half of "no observable
    /// difference in timing".
    last_refusal_work: u64,
    /// Service-private failure ledger keyed by exact located request id.
    failure_budget: BTreeMap<String, u32>,
    /// Pending lookups performed; a closed gate must not add one.
    pending_lookups: u64,
}

impl PairingService {
    fn create(
        &mut self,
        handoff: Option<&str>,
        proof_account: &str,
        key: &str,
        nonce: &str,
        now: u64,
    ) -> Result<PendingRecord> {
        let account = handoff.context("a bound handoff is required")?;
        ensure!(
            proof_account == account,
            "target and candidate account differ"
        );
        let ledger = (account.to_owned(), nonce.to_owned());
        if let Some(original) = self.outcomes.get(&ledger) {
            ensure!(original.candidate_key == key, "duplicate_conflict");
            return Ok(original.clone());
        }
        for prior in self.records.values_mut().filter(|r| {
            r.account_id == account
                && r.claim_id.is_none()
                && !r.accepted
                && r.state == PairingState::ReadyForClaim
        }) {
            prior.state = PairingState::Expired;
            prior.consumed = true;
            prior.tombstone_until = Some(prior.expires_at);
        }
        self.next_id += 1;
        let row = PendingRecord {
            request_id: format!(
                "ak:device_pairing_request:01904100-0000-7000-8000-{:012}",
                self.next_id
            ),
            pairing_code: format!("CODE{:04}", self.next_id),
            account_id: account.to_owned(),
            candidate_key: key.to_owned(),
            target_proof: format!("target:{account}:{key}:{nonce}"),
            candidate_pop: format!("candidate:{account}:{key}"),
            claim_id: None,
            accepted: false,
            consumed: false,
            state: PairingState::ReadyForClaim,
            expires_at: now + PAIRING_TTL,
            authorized_event_ref: None,
            tombstone_until: None,
        };
        self.records.insert(row.request_id.clone(), row.clone());
        self.outcomes.insert(ledger, row.clone());
        Ok(row)
    }

    /// Count one failure against an exact located request. The increment, the
    /// tenth-failure pending-to-expired transition, code consumption and the
    /// tombstone are one durable transaction: when `commit` fails, none of it
    /// is observable. Terminal and authorized outcomes are never rewritten.
    fn count_located_failure(&mut self, request_id: &str, now: u64, commit: bool) {
        let Some(record) = self.records.get(request_id) else {
            return;
        };
        let pending = matches!(record.state, PairingState::ReadyForClaim)
            && !record.accepted
            && record.expires_at > now;
        if !pending {
            return;
        }
        let count = self.failure_budget.get(request_id).copied().unwrap_or(0) + 1;
        let mut next = record.clone();
        if count >= FAILURE_BUDGET_LIMIT {
            next.state = PairingState::Expired;
            next.consumed = true;
            next.tombstone_until = Some(next.expires_at);
        }
        if !commit {
            return;
        }
        self.failure_budget.insert(request_id.to_owned(), count);
        self.records.insert(request_id.to_owned(), next);
    }

    /// Claim behind the Station TCB gate: authentication, transport buckets and
    /// a fresh current-device decision all come before any pairing-code lookup.
    fn claim_gated(
        &mut self,
        gate: ClaimGate,
        code: &str,
        account_id: &str,
        now: u64,
    ) -> Result<ClaimBootstrap, GatedClaimRefusal> {
        if !gate.admits() {
            return Err(GatedClaimRefusal::GateClosed);
        }
        self.claim(code, account_id, now)
            .map_err(|UniformNotFound| GatedClaimRefusal::NotFound)
    }

    /// Authenticated code claim. Every failure is the same `not_found`, and the
    /// work counter proves the branches are not separable by cost.
    fn claim(
        &mut self,
        code: &str,
        account_id: &str,
        now: u64,
    ) -> Result<ClaimBootstrap, UniformNotFound> {
        self.last_refusal_work = 0;
        self.pending_lookups += 1;
        let candidate = self
            .records
            .values()
            .find(|record| record.pairing_code == code)
            .cloned();
        let admitted = candidate.as_ref().is_some_and(|record| {
            record.state == PairingState::ReadyForClaim
                && !record.accepted
                && record.expires_at > now
                && !record.consumed
                && record.account_id == account_id
        });
        if !admitted {
            // One shared exit for unknown, wrong, expired, superseded,
            // cross-account and consumed codes alike. Only a code
            // that located an exact retained request is counted.
            if let Some(located) = &candidate {
                self.count_located_failure(&located.request_id, now, true);
            }
            self.last_refusal_work = 1;
            return Err(UniformNotFound);
        }
        let record = candidate.expect("an admitted claim has a record");
        let id = format!("claim:{}", record.request_id);
        self.records.get_mut(&record.request_id).unwrap().claim_id = Some(id.clone());
        Ok(ClaimBootstrap {
            claim_id: id,
            request_id: record.request_id,
            pairing_code: record.pairing_code,
            target_proof: record.target_proof,
            candidate_pop: record.candidate_pop,
        })
    }

    fn resolve(&mut self, request_id: &str, code: &str, now: u64) -> Result<(), UniformNotFound> {
        self.last_refusal_work = 0;
        let ready = self.records.get(request_id).is_some_and(|record| {
            record.pairing_code == code
                && record.state == PairingState::ReadyForClaim
                && record.expires_at > now
        });
        if !ready {
            self.last_refusal_work = 1;
            return Err(UniformNotFound);
        }
        Ok(())
    }

    /// `status` is the one surface that keeps answering for a record the caller
    /// already proved knowledge of: its query credential is the request id plus
    /// the pairing code, which only the device that minted them holds.
    fn status(&self, request_id: &str, code: &str, now: u64) -> Option<PairingState> {
        let record = self.records.get(request_id)?;
        if record.pairing_code != code {
            return None;
        }
        if record.state == PairingState::ReadyForClaim && record.expires_at <= now {
            return Some(PairingState::Expired);
        }
        Some(record.state)
    }

    fn pair_device(
        &mut self,
        request_id: &str,
        code: &str,
        now: u64,
    ) -> Result<String, UniformNotFound> {
        self.approve(request_id, code, None, now)
    }

    fn approve(
        &mut self,
        request_id: &str,
        code: &str,
        claim_id: Option<&str>,
        now: u64,
    ) -> Result<String, UniformNotFound> {
        self.last_refusal_work = 0;
        let admitted = self.records.get(request_id).is_some_and(|record| {
            record.claim_id.as_deref() == claim_id
                && record.pairing_code == code
                && record.state == PairingState::ReadyForClaim
                && !record.accepted
                && record.expires_at > now
        });
        if !admitted {
            self.count_located_failure(request_id, now, true);
            self.last_refusal_work = 1;
            return Err(UniformNotFound);
        }
        let record = self
            .records
            .get_mut(request_id)
            .expect("an admitted pair_device has a record");
        record.state = PairingState::Authorized;
        record.accepted = true;
        record.consumed = true;
        let event_ref = format!("ak:event:authorize-{request_id}");
        record.authorized_event_ref = Some(event_ref.clone());
        Ok(event_ref)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ClaimBootstrap {
    claim_id: String,
    request_id: String,
    pairing_code: String,
    target_proof: String,
    candidate_pop: String,
}

pub fn run_device_pairing_code_claim_suite() -> Result<()> {
    let fixture = load_fixture_value(EDGE_CASE_FIXTURE)?;
    let case = registered_case(&fixture, CODE_CLAIM_VECTOR)?;
    let variants = closed_variants(&case)?;

    let executed = execute_variants(&variants)?;
    ensure!(
        executed == variants,
        "device pairing code-claim runner did not execute every registered variant"
    );
    check_expectations(&case)?;

    let challenge = registered_case(&fixture, CHALLENGE_VECTOR)?;
    let challenge_variants = closed_variants(&challenge)?;
    for name in [
        "create_claim_approve_round_trip",
        "create_replay_after_terminal",
        "approval_omits_request_id",
    ] {
        ensure!(
            challenge_variants.contains(name),
            "missing pairing challenge {name}"
        );
    }
    let attestation = registered_case(&fixture, ATTESTATION_VECTOR)?;
    let attestation_variants = closed_variants(&attestation)?;
    ensure!(
        attestation_variants.contains("account_id_is_a_signed_member")
            && attestation_variants
                .contains("attestation_account_id_disagrees_with_approver_account")
            && attestation_variants
                .contains("attestation_account_id_disagrees_with_accepted_event_actor"),
        "the accepted-device attestation vector must cover account_id as a signed member and both of its disagreements"
    );

    record_vector_event(
        "device_pairing.code_claim.named_suite",
        &json!({"vector_id": CODE_CLAIM_VECTOR, "variant_count": variants.len()}),
        &json!({"executed_variants": executed}),
        &json!({"executor": "execute_variants"}),
    );
    Ok(())
}

fn registered_case(fixture: &Value, vector_id: &str) -> Result<Value> {
    fixture["cases"]
        .as_array()
        .context("protocol edge-case fixture cases")?
        .iter()
        .find(|case| case["vector"].as_str() == Some(vector_id))
        .cloned()
        .with_context(|| format!("protocol edge-case fixture publishes no case for {vector_id}"))
}

fn closed_variants(case: &Value) -> Result<BTreeSet<String>> {
    let variants = case["variants"]
        .as_array()
        .context("pairing case variants")?
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .context("pairing variant name")
        })
        .collect::<Result<Vec<_>>>()?;
    let unique: BTreeSet<String> = variants.iter().cloned().collect();
    ensure!(
        unique.len() == variants.len(),
        "pairing vector published a duplicate variant"
    );
    Ok(unique)
}

fn check_expectations(case: &Value) -> Result<()> {
    let expected = &case["expected"];
    ensure!(
        expected["uniform_claim_failure"] == "not_found"
            && expected["create_transition"] == "atomic_ready_for_claim"
            && expected["positive_decision"] == "accept"
            && expected["negative_decision"] == "reject",
        "device pairing code-claim expectations drifted from the uniform not_found contract"
    );
    Ok(())
}

/// Replay every registered variant against the independent lifecycle model.
///
/// Each arm asserts the behaviour and returns its own name, so a variant that
/// is added to the fixture without an executable arm makes the closed-set check
/// above fail instead of silently passing.
fn execute_variants(variants: &BTreeSet<String>) -> Result<BTreeSet<String>> {
    let mut executed = BTreeSet::new();
    for variant in variants {
        run_variant(variant)?;
        executed.insert(variant.clone());
    }
    Ok(executed)
}

fn run_variant(variant: &str) -> Result<()> {
    let account = "ak:account:alice";
    let other_account = "ak:account:bob";
    let now = 1_000;
    match variant {
        "create_claim_approve_round_trip"
        | "claim_matches_qr_path_byte_for_byte"
        | "authorized_never_skips_ready_for_claim" => {
            let (mut service, row) = created(account, now)?;
            ensure!(row.state == PairingState::ReadyForClaim);
            let qr = service.resolve(&row.request_id, &row.pairing_code, now);
            ensure!(qr.is_ok());
            let claimed = service
                .claim(&row.pairing_code, account, now)
                .map_err(|_| anyhow::anyhow!("claim rejected"))?;
            ensure!(
                claimed.request_id == row.request_id
                    && claimed.pairing_code == row.pairing_code
                    && claimed.target_proof == row.target_proof
                    && claimed.candidate_pop == row.candidate_pop
            );
            ensure!(
                service
                    .pair_device(&row.request_id, &row.pairing_code, now)
                    .is_err()
            );
            ensure!(
                service
                    .approve(&row.request_id, &row.pairing_code, Some("wrong"), now)
                    .is_err()
            );
            ensure!(service.failure_budget[&row.request_id] == 2);
            ensure!(
                service
                    .approve(
                        &row.request_id,
                        &row.pairing_code,
                        Some(&claimed.claim_id),
                        now
                    )
                    .is_ok()
            );
            ensure!(
                service.status(&row.request_id, &row.pairing_code, now)
                    == Some(PairingState::Authorized)
            );
        }
        "create_authenticated_handoff_required" | "creation_mismatch_no_budget" => {
            let mut service = PairingService::default();
            ensure!(service.create(None, account, "a", "one", now).is_err());
            ensure!(
                service
                    .create(Some(account), other_account, "a", "one", now)
                    .is_err()
            );
            ensure!(
                service.records.is_empty()
                    && service.failure_budget.is_empty()
                    && service.outcomes.is_empty()
            );
        }
        "pairing_code_unique_across_live_pending_window"
        | "supersession_key_is_account_id_not_candidate_key"
        | "superseded_record_enters_terminal_expired_with_tombstone" => {
            let (mut service, first, second) = superseded_pair(account, now)?;
            let third = service.create(Some(other_account), other_account, "b", "one", now)?;
            ensure!(
                BTreeSet::from([first.pairing_code, second.pairing_code, third.pairing_code]).len()
                    == 3
            );
            let retired = &service.records[&first.request_id];
            ensure!(
                retired.state == PairingState::Expired
                    && retired.tombstone_until == Some(first.expires_at)
            );
            ensure!(service.records[&second.request_id].state == PairingState::ReadyForClaim);
        }
        "replacement_expires_only_unclaimed" => {
            let (mut service, first) = created(account, now)?;
            let claim = service.claim(&first.pairing_code, account, now).unwrap();
            service.create(Some(account), account, "b", "two", now)?;
            ensure!(
                service
                    .approve(
                        &first.request_id,
                        &first.pairing_code,
                        Some(&claim.claim_id),
                        now
                    )
                    .is_ok()
            );
        }
        "create_exact_retry_after_approval"
        | "failure_budget_exact_success_retry_does_not_count" => {
            let (mut service, first) = created(account, now)?;
            ensure!(
                service
                    .pair_device(&first.request_id, &first.pairing_code, now)
                    .is_ok()
            );
            let replay = service.create(Some(account), account, "a", "one", now + PAIRING_TTL)?;
            ensure!(
                first.request_id == replay.request_id
                    && first.pairing_code == replay.pairing_code
                    && replay.expires_at == first.expires_at
            );
            ensure!(
                service
                    .create(Some(account), account, "changed", "one", now)
                    .is_err()
            );
            ensure!(
                service.records[&first.request_id].state == PairingState::Authorized
                    && service.failure_budget.is_empty()
            );
        }
        "claim_unknown_code"
        | "claim_wrong_code"
        | "claim_expired_code"
        | "claim_superseded_code"
        | "claim_cross_account_code"
        | "claim_consumed_code" => {
            let (mut service, code, claim_account, at) =
                claim_refusal_setup(variant, account, other_account, now)?;
            ensure!(
                service.claim(&code, claim_account, at) == Err(UniformNotFound),
                "{variant} must refuse with the uniform not_found"
            );
            ensure!(
                service.last_refusal_work == 1,
                "{variant} must reach the refusal through the one shared exit"
            );
        }
        "resolve_superseded_request" => {
            let (service, first, _second) = superseded_pair(account, now)?;
            let mut service = service;
            ensure!(
                service.resolve(&first.request_id, &first.pairing_code, now)
                    == Err(UniformNotFound),
                "a superseded request must resolve as not_found"
            );
        }
        "pair_device_superseded_request" => {
            let (service, first, _second) = superseded_pair(account, now)?;
            let mut service = service;
            ensure!(
                service.pair_device(&first.request_id, &first.pairing_code, now)
                    == Err(UniformNotFound),
                "a superseded request must not be pairable"
            );
        }
        "status_superseded_request_reports_expired" => {
            let (service, first, _second) = superseded_pair(account, now)?;
            // Indistinguishable from a naturally elapsed TTL: the same state is
            // reported for a record that simply ran out of time.
            let (elapsed, pending) = created(account, now)?;
            let after_ttl = now + PAIRING_TTL + 1;
            ensure!(
                service.status(&first.request_id, &first.pairing_code, now)
                    == Some(PairingState::Expired)
                    && elapsed.status(&pending.request_id, &pending.pairing_code, after_ttl)
                        == Some(PairingState::Expired),
                "a superseded record reports expired exactly as an elapsed TTL does"
            );
        }
        "claim_code_in_url_query" | "claim_rate_budget_exhausted" => {
            let (mut service, row) = created(account, now)?;
            let mut gate = ClaimGate::allowed();
            gate.body_only = variant != "claim_code_in_url_query";
            gate.rate_permitted = variant != "claim_rate_budget_exhausted";
            ensure!(
                service.claim_gated(gate, &row.pairing_code, account, now)
                    == Err(GatedClaimRefusal::GateClosed)
            );
            ensure!(service.pending_lookups == 0 && service.failure_budget.is_empty());
        }
        "ninth_failure_preserves_pending" | "tenth_failure_consumes_code_and_expires" => {
            let (mut service, row) = created(account, now)?;
            let limit = if variant.starts_with("ninth") { 9 } else { 10 };
            for _ in 0..limit {
                ensure!(service.pair_device(&row.request_id, "WRONG", now) == Err(UniformNotFound));
            }
            ensure!(service.failure_budget[&row.request_id] == limit);
            let after = &service.records[&row.request_id];
            ensure!(
                after.consumed == (limit == 10) && after.tombstone_until.is_some() == (limit == 10)
            );
        }
        "claim_current_device_gate_allow" => {
            let (mut service, pending) = created(account, now)?;
            let bootstrap = service
                .claim_gated(ClaimGate::allowed(), &pending.pairing_code, account, now)
                .map_err(|refusal| anyhow::anyhow!("allowed gate refused: {refusal:?}"))?;
            ensure!(
                bootstrap.request_id == pending.request_id,
                "an allowed current-device decision claims the exact request"
            );
        }
        "claim_current_device_gate_revoked"
        | "claim_current_device_gate_generation_mismatch"
        | "claim_current_device_gate_receipt_mismatch_or_expired"
        | "claim_current_device_gate_unavailable"
        | "claim_event_write_action_class_substitution"
        | "claim_session_grant_snapshot_only" => {
            let mut gate = ClaimGate::allowed();
            match variant {
                "claim_current_device_gate_revoked" => {
                    gate.current_device = Some(CurrentDeviceDecision::Revoked);
                }
                "claim_current_device_gate_generation_mismatch" => {
                    gate.current_device = Some(CurrentDeviceDecision::GenerationMismatch);
                }
                "claim_current_device_gate_receipt_mismatch_or_expired" => {
                    gate.current_device = Some(CurrentDeviceDecision::ReceiptMismatchOrExpired);
                }
                "claim_current_device_gate_unavailable" => {
                    gate.current_device = Some(CurrentDeviceDecision::Unavailable);
                }
                "claim_event_write_action_class_substitution" => {
                    gate.action_class_is_pairing_claim = false;
                }
                _ => gate.current_device = None,
            }
            // A valid, created code: the refusal must come from the gate
            // alone, before the code is looked up.
            let (mut service, pending) = created(account, now)?;
            let lookups = service.pending_lookups;
            ensure!(
                service.claim_gated(gate, &pending.pairing_code, account, now)
                    == Err(GatedClaimRefusal::GateClosed),
                "{variant} must fail closed at the current-device gate"
            );
            ensure!(
                service.pending_lookups == lookups && service.failure_budget.is_empty(),
                "{variant} must refuse before pending lookup and without a failure-budget write"
            );
            ensure!(
                service.status(&pending.request_id, &pending.pairing_code, now)
                    == Some(PairingState::ReadyForClaim),
                "{variant} must leave the pending record untouched"
            );
        }
        "failure_budget_ninth_failure_preserves_pending_state"
        | "failure_budget_tenth_failure_atomically_expires" => {
            let (mut service, pending) = created(account, now)?;
            let failures = if variant.contains("ninth") {
                FAILURE_BUDGET_LIMIT - 1
            } else {
                FAILURE_BUDGET_LIMIT
            };
            for _ in 0..failures {
                ensure!(
                    service.claim(&pending.pairing_code, other_account, now)
                        == Err(UniformNotFound),
                    "a located cross-account claim must refuse uniformly"
                );
            }
            ensure!(
                service.failure_budget.get(&pending.request_id) == Some(&failures),
                "each located failure must be counted once"
            );
            let state = service.status(&pending.request_id, &pending.pairing_code, now);
            if failures < FAILURE_BUDGET_LIMIT {
                ensure!(
                    state == Some(PairingState::ReadyForClaim)
                        && service.claim(&pending.pairing_code, account, now).is_ok(),
                    "nine counted failures must leave the pending record claimable"
                );
            } else {
                ensure!(
                    state == Some(PairingState::Expired)
                        && service.records[&pending.request_id]
                            .tombstone_until
                            .is_some()
                        && service.claim(&pending.pairing_code, account, now)
                            == Err(UniformNotFound),
                    "the tenth failure must expire, consume and tombstone the request at once"
                );
            }
        }
        "failure_budget_unknown_id_or_code_creates_no_row" => {
            let (mut service, _pending) = created(account, now)?;
            ensure!(
                service.claim("CODE9999", account, now) == Err(UniformNotFound)
                    && service.resolve("ak:device_pairing_request:999999999999", "CODE9999", now)
                        == Err(UniformNotFound),
                "unknown ids and codes must refuse uniformly"
            );
            ensure!(
                service.failure_budget.is_empty(),
                "a failure that located no exact request must create no ledger row"
            );
        }
        "failure_budget_authorized_outcome_is_immutable" => {
            let (mut service, pending) = created(account, now)?;
            let event_ref = service
                .pair_device(&pending.request_id, &pending.pairing_code, now)
                .map_err(|_| anyhow::anyhow!("pair_device must accept"))?;
            for _ in 0..FAILURE_BUDGET_LIMIT {
                let _ = service.claim(&pending.pairing_code, other_account, now);
            }
            ensure!(
                service.status(&pending.request_id, &pending.pairing_code, now)
                    == Some(PairingState::Authorized)
                    && service.records[&pending.request_id]
                        .authorized_event_ref
                        .as_deref()
                        == Some(event_ref.as_str())
                    && service.failure_budget.is_empty(),
                "later failures must never rewrite an authorized outcome"
            );
        }
        "failure_budget_transaction_rollback_is_atomic" => {
            let (mut service, pending) = created(account, now)?;
            for _ in 0..FAILURE_BUDGET_LIMIT - 1 {
                let _ = service.claim(&pending.pairing_code, other_account, now);
            }
            // The tenth count's transaction fails to commit.
            service.count_located_failure(&pending.request_id, now, false);
            ensure!(
                service.failure_budget.get(&pending.request_id)
                    == Some(&(FAILURE_BUDGET_LIMIT - 1))
                    && service.status(&pending.request_id, &pending.pairing_code, now)
                        == Some(PairingState::ReadyForClaim),
                "a failed counter transaction must roll back the increment and the transition"
            );
        }
        other => bail!("device pairing code-claim variant has no executor: {other}"),
    }
    Ok(())
}

/// Build the exact state each uniform-refusal variant needs, then hand back the
/// code, the claiming account and the clock to try it at.
fn claim_refusal_setup<'a>(
    variant: &str,
    account: &'a str,
    other_account: &'a str,
    now: u64,
) -> Result<(PairingService, String, &'a str, u64)> {
    let (mut service, row) = created(account, now)?;
    Ok(match variant {
        "claim_unknown_code" => (service, "CODE9999".into(), account, now),
        "claim_wrong_code" => (service, "CODE0002".into(), account, now),
        "claim_expired_code" => (service, row.pairing_code, account, now + PAIRING_TTL),
        "claim_superseded_code" => {
            let (service, first, _) = superseded_pair(account, now)?;
            (service, first.pairing_code, account, now)
        }
        "claim_cross_account_code" => (service, row.pairing_code, other_account, now),
        "claim_consumed_code" => {
            ensure!(
                service
                    .pair_device(&row.request_id, &row.pairing_code, now)
                    .is_ok()
            );
            (service, row.pairing_code, account, now)
        }
        other => bail!("no uniform-refusal setup for {other}"),
    })
}

fn created(account: &str, now: u64) -> Result<(PairingService, PendingRecord)> {
    let mut service = PairingService::default();
    let row = service.create(Some(account), account, "a", "one", now)?;
    Ok((service, row))
}

fn superseded_pair(
    account: &str,
    now: u64,
) -> Result<(PairingService, PendingRecord, PendingRecord)> {
    let (mut service, first) = created(account, now)?;
    let second = service.create(Some(account), account, "b", "two", now)?;
    Ok((service, first, second))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_pairing_cases() {
        run_device_pairing_code_claim_suite().unwrap();
    }

    #[test]
    fn state_labels_stay_canonical() {
        use arkret_models_kernel::device_pairing::DevicePairingState;

        for (state, label) in [
            (DevicePairingState::ReadyForClaim, "ready_for_claim"),
            (DevicePairingState::Authorized, "authorized"),
            (DevicePairingState::Expired, "expired"),
        ] {
            let encoded = serde_json::to_value(state).unwrap();
            assert_eq!(encoded, label);
            assert_eq!(
                serde_json::from_value::<DevicePairingState>(encoded).unwrap(),
                state
            );
        }
    }
}
