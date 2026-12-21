//! Executable conformance runner for the closed MLS governance binding.

use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use arkret_mls::{
    MlsCurrentSendState, MlsGovernanceBindingPublicState, MlsGovernanceBindingRejection,
    VerifiedMlsGovernanceBinding, verify_current_send_governance_binding,
    verify_governance_binding_against_public_state_and_payload,
    verify_governance_binding_transition, verify_historical_governance_binding,
    verify_mls_genesis_binding_proposal,
};
use arkret_models_crypto::MlsGovernanceBindingPayload;
use arkret_models_kernel::events_payloads::mls::MlsGenesisBindingProposalCarrier;
use arkret_wire::{ErrorCode, EventId, ScopeRef, WireError};
use serde_json::Value;

pub const MLS_GOVERNANCE_BINDING_ENTRYPOINT: &str = "ak.suite.mls.governance_binding_closure.v1";
pub const FIXTURE: &str = "mls-governance-binding-closure-fixture.json";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseExecutionResult {
    pub case_id: String,
    pub assertions: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlsGovernanceBindingExecution {
    pub entrypoint: &'static str,
    pub fixture: &'static str,
    pub cases: Vec<CaseExecutionResult>,
}

#[derive(Default)]
struct EffectSink {
    verified: Vec<VerifiedMlsGovernanceBinding>,
}

impl EffectSink {
    fn accept(
        &mut self,
        result: std::result::Result<VerifiedMlsGovernanceBinding, MlsGovernanceBindingRejection>,
    ) -> Result<()> {
        let before = self.verified.len();
        self.verified.push(result.map_err(|rejection| {
            anyhow::anyhow!(
                "production gate rejected accepted case: {}",
                rejection.code()
            )
        })?);
        ensure!(
            self.verified.len() == before + 1,
            "accepted case wrote no effect"
        );
        Ok(())
    }

    fn reject(
        &mut self,
        result: std::result::Result<VerifiedMlsGovernanceBinding, MlsGovernanceBindingRejection>,
        expected_reason: &str,
    ) -> Result<()> {
        let before = self.verified.len();
        let rejection = match result {
            Ok(effect) => {
                anyhow::bail!("rejected case produced {:?} effect", effect.verified_use())
            }
            Err(rejection) => rejection,
        };
        ensure!(rejection.code() == expected_reason);
        ensure!(
            self.verified.len() == before,
            "rejected case wrote an effect"
        );
        Ok(())
    }

    fn reject_schema<T>(&self, result: std::result::Result<T, WireError>) -> Result<()> {
        let before = self.verified.len();
        let error = match result {
            Ok(_) => anyhow::bail!("schema-invalid case decoded"),
            Err(error) => error,
        };
        ensure!(error.error_code() == Some(ErrorCode::SchemaViolation));
        ensure!(
            self.verified.len() == before,
            "schema rejection wrote an effect"
        );
        Ok(())
    }
}

fn spec_artifacts_root() -> PathBuf {
    if let Some(root) = std::env::var_os("COTEST_SPEC_ARTIFACTS_ROOT") {
        return PathBuf::from(root);
    }
    if let Some(root) = std::env::var_os("COTEST_SPEC_ROOT") {
        let root = PathBuf::from(root);
        for candidate in [root.clone(), root.join("spec").join("v1").join("artifacts")] {
            if candidate.join("fixtures").is_dir() {
                return candidate;
            }
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("arkret")
        .join("spec")
        .join("v1")
        .join("artifacts")
}

fn load_fixture() -> Result<Value> {
    let path = spec_artifacts_root().join("fixtures").join(FIXTURE);
    serde_json::from_slice(&std::fs::read(&path)?)
        .with_context(|| format!("parse fixture {}", path.display()))
}

fn as_binding(value: &Value) -> Result<MlsGovernanceBindingPayload> {
    serde_json::from_value(value.clone()).context("decode typed MLS governance binding")
}

fn reason(sample: &Value) -> Option<&str> {
    sample["expected"]["reason"].as_str()
}

fn case_result(name: &str, assertions: usize) -> CaseExecutionResult {
    CaseExecutionResult {
        case_id: name.to_owned(),
        assertions,
    }
}

/// Negatives that pin the Sidecar-only members to the Sidecar scope.
const SIDECAR_SCOPE_REJECTIONS: [&str; 3] = [
    "sidecar_member_missing",
    "non_sidecar_carries_sidecar_member",
    "authority_stream_head_forbidden",
];

fn string_list(value: &Value) -> Result<Vec<&str>> {
    value
        .as_array()
        .context("string list missing")?
        .iter()
        .map(|item| item.as_str().context("string list item"))
        .collect()
}

/// Five shared members plus one Sidecar-only member, in RFC 8949 section
/// 4.2.1 order, with each accepted sample carrying exactly its scope's set.
fn check_member_sets(case: &Value) -> Result<usize> {
    let order = string_list(&case["canonical_member_order"])?;
    let sidecar_only = string_list(&case["sidecar_only_members"])?
        .into_iter()
        .collect::<BTreeSet<_>>();
    let all = order.iter().copied().collect::<BTreeSet<_>>();
    ensure!(
        order.len() == 6 && all.len() == 6,
        "binding must have six registered members"
    );
    ensure!(
        sidecar_only == BTreeSet::from(["participant_authority_digest"]),
        "Sidecar-only members drifted"
    );
    let mut deterministic = order.clone();
    deterministic.sort_by(|left, right| {
        left.len()
            .cmp(&right.len())
            .then_with(|| left.as_bytes().cmp(right.as_bytes()))
    });
    ensure!(
        deterministic == order,
        "member order is not RFC 8949 deterministic order"
    );
    let shared = all
        .difference(&sidecar_only)
        .copied()
        .collect::<BTreeSet<_>>();
    let mut sidecar_samples = 0;
    for sample in case["accepted"].as_array().context("accepted[] missing")? {
        let members = sample["binding"]
            .as_object()
            .context("accepted binding object")?
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let is_sidecar = sample["variant_id"] == "sidecar_scope_commit"
            && sample["binding"]["effective_scope"]["kind"] == "realm";
        sidecar_samples += usize::from(is_sidecar);
        ensure!(
            members
                == if is_sidecar {
                    all.clone()
                } else {
                    shared.clone()
                },
            "accepted sample {} carries the wrong member set",
            sample["variant_id"]
        );
    }
    ensure!(
        sidecar_samples == 1,
        "exactly one six-member Sidecar KAT is registered"
    );
    let rejections = case["rejection_samples"]
        .as_array()
        .context("rejection_samples[] missing")?
        .iter()
        .filter_map(|sample| sample["variant_id"].as_str())
        .collect::<BTreeSet<_>>();
    for name in SIDECAR_SCOPE_REJECTIONS {
        ensure!(
            rejections.contains(name),
            "Sidecar scope negative {name} is missing"
        );
    }
    Ok(5)
}

/// Resource limits constrain the deterministic decoder rather than a roster.
fn check_decoder_limits(case: &Value) -> Result<usize> {
    ensure!(case["resource_limits"]["maximum_input_bytes"] == 16_384);
    ensure!(case["resource_limits"]["maximum_nesting_depth"] == 8);
    ensure!(case["resource_limits"]["maximum_collection_items"] == 64);
    ensure!(
        case["rejection_samples"]
            .as_array()
            .context("rejection_samples[] missing")?
            .iter()
            .any(|sample| sample["variant_id"] == "resource_limit_exceeded"),
        "decoder resource rejection is missing"
    );
    Ok(4)
}

fn run_wire_encoding(case: &Value) -> Result<CaseExecutionResult> {
    let mut effects = EffectSink::default();
    let mut assertions = check_member_sets(case)? + check_decoder_limits(case)?;
    ensure!(
        case["accepted"]
            .as_array()
            .context("accepted[] missing")?
            .len()
            == 3
    );
    ensure!(
        case["rejection_samples"]
            .as_array()
            .context("rejection_samples[] missing")?
            .len()
            == 15
    );
    assertions += 2;
    let private_scope: ScopeRef = serde_json::from_value(
        case["accepted"]
            .as_array()
            .context("accepted[] missing")?
            .iter()
            .find(|row| row["name"] == "sidecar_scope_commit")
            .context("private scope missing")?["binding"]["effective_scope"]
            .clone(),
    )?;
    for sample in case["accepted"].as_array().context("accepted[] missing")? {
        let encoded = hex::decode(sample["encoded_map_hex"].as_str().context("hex missing")?)?;
        let decoded = MlsGovernanceBindingPayload::from_deterministic_cbor(&encoded)?;
        ensure!(decoded == as_binding(&sample["binding"])?);
        decoded.validate_for_scope(
            decoded.effective_scope(),
            decoded.effective_scope() == &private_scope,
        )?;
        ensure!(decoded.to_deterministic_cbor()? == encoded);
        effects.accept(verify_governance_binding_transition(
            &decoded,
            decoded.key_access_revision(),
        ))?;
        assertions += 4;
    }
    for sample in case["rejection_samples"]
        .as_array()
        .context("rejection_samples[] missing")?
    {
        let encoded = hex::decode(sample["encoded_map_hex"].as_str().context("hex missing")?)?;
        let decoded = MlsGovernanceBindingPayload::from_deterministic_cbor(&encoded);
        match sample["name"].as_str() {
            Some("sidecar_member_missing") => {
                effects.reject_schema(decoded?.validate_for_scope(&private_scope, true))?
            }
            Some("non_sidecar_carries_sidecar_member") => {
                let ordinary = decoded?;
                ensure!(ordinary.effective_scope() != &private_scope);
                effects.reject_schema(
                    ordinary.validate_for_scope(ordinary.effective_scope(), false),
                )?;
            }
            _ => effects.reject_schema(decoded)?,
        }
        ensure!(reason(sample) == Some("schema_violation"));
        assertions += 3;
    }
    Ok(case_result(case["case_id"].as_str().unwrap(), assertions))
}

fn run_transition(case: &Value) -> Result<CaseExecutionResult> {
    let mut effects = EffectSink::default();
    let mut assertions = 0;
    for sample in case["samples"].as_array().context("samples[] missing")? {
        let binding = as_binding(&sample["binding"])?;
        let current_revision = sample["station_public_state"]["current_key_access_revision"]
            .as_u64()
            .unwrap_or_else(|| binding.key_access_revision());
        let result = verify_governance_binding_transition(&binding, current_revision);
        match reason(sample) {
            Some(expected) => effects.reject(result, expected)?,
            None => effects.accept(result)?,
        }
        assertions += 2;
    }
    Ok(case_result(case["case_id"].as_str().unwrap(), assertions))
}

fn run_public_state_and_payload(case: &Value) -> Result<CaseExecutionResult> {
    let mut effects = EffectSink::default();
    let event_payload_binding = as_binding(&case["event_payload_binding"])?;
    let scope: ScopeRef =
        serde_json::from_value(case["station_public_state"]["effective_scope"].clone())?;
    let base: EventId =
        serde_json::from_value(case["station_public_state"]["base_group_state_event_id"].clone())?;
    let public_state = MlsGovernanceBindingPublicState::new(
        scope,
        Some(base),
        event_payload_binding.previous_epoch(),
        case["station_public_state"]["current_key_access_revision"]
            .as_u64()
            .context("current revision missing")?,
    );
    let mut assertions = 0;
    for sample in case["samples"].as_array().context("samples[] missing")? {
        let binding = as_binding(&sample["binding"])?;
        let result = verify_governance_binding_against_public_state_and_payload(
            &binding,
            &public_state,
            &event_payload_binding,
        );
        match reason(sample) {
            Some(expected) => effects.reject(result, expected)?,
            None => effects.accept(result)?,
        }
        assertions += 2;
    }
    Ok(case_result(case["case_id"].as_str().unwrap(), assertions))
}

fn run_historical_replay(case: &Value) -> Result<CaseExecutionResult> {
    let mut effects = EffectSink::default();
    let historical = as_binding(&case["historical_accepted_binding"])?;
    effects.accept(verify_historical_governance_binding(
        &historical,
        &historical,
    ))?;
    let current = MlsCurrentSendState::new(
        historical.effective_scope().clone(),
        historical.next_epoch(),
        case["current_public_state"]["current_key_access_revision"]
            .as_u64()
            .context("current revision missing")?,
    );
    effects.reject(
        verify_current_send_governance_binding(&historical, &current),
        case["expected"]["current_send_reason"]
            .as_str()
            .context("current send reason missing")?,
    )?;
    ensure!(case["expected"]["historical_replay_decision"] == "accept");
    ensure!(case["expected"]["current_send_decision"] == "reject");
    Ok(case_result(case["case_id"].as_str().unwrap(), 6))
}

fn run_proposal(case: &Value) -> Result<CaseExecutionResult> {
    let mut effects = EffectSink::default();
    let accepted = serde_json::to_vec(&case["accepted_carrier"])?;
    let carrier = MlsGenesisBindingProposalCarrier::from_json_slice(&accepted)?;
    effects.accept(verify_mls_genesis_binding_proposal(&carrier))?;
    let mut assertions = 2;
    for sample in case["rejection_samples"]
        .as_array()
        .context("rejection_samples[] missing")?
    {
        let encoded = serde_json::to_vec(&sample["carrier"])?;
        match reason(sample) {
            Some("schema_violation") => {
                effects
                    .reject_schema(MlsGenesisBindingProposalCarrier::from_json_slice(&encoded))?;
            }
            Some(expected) => {
                let carrier = MlsGenesisBindingProposalCarrier::from_json_slice(&encoded)?;
                effects.reject(verify_mls_genesis_binding_proposal(&carrier), expected)?;
            }
            None => anyhow::bail!("proposal rejection has no reason"),
        }
        ensure!(sample["expected"]["proof_emitted"] == false);
        ensure!(sample["expected"]["cache_entry_written"] == false);
        assertions += 4;
    }
    Ok(case_result(case["case_id"].as_str().unwrap(), assertions))
}

pub fn run_mls_governance_binding_suite() -> Result<MlsGovernanceBindingExecution> {
    let fixture = load_fixture()?;

    ensure!(fixture["runner"]["kind"] == "named_suite");
    ensure!(fixture["runner"]["entrypoint"] == MLS_GOVERNANCE_BINDING_ENTRYPOINT);
    let cases = fixture["cases"].as_array().context("cases[] missing")?;
    ensure!(cases.len() == 5, "canonical top-case count drifted");

    let executed = cases
        .iter()
        .map(|case| match case["case_id"].as_str().unwrap_or_default() {
            "governance_binding_wire_encoding_is_closed" => run_wire_encoding(case),
            "governance_binding_epoch_transition_is_fixed" => run_transition(case),
            "binding_matches_public_state_and_payload" => run_public_state_and_payload(case),
            "historical_replay_does_not_grant_current_send_authority" => {
                run_historical_replay(case)
            }
            "pre_genesis_proposal_uses_the_same_binding_schema" => run_proposal(case),
            other => anyhow::bail!("unmapped MLS governance-binding top case {other}"),
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(MlsGovernanceBindingExecution {
        entrypoint: MLS_GOVERNANCE_BINDING_ENTRYPOINT,
        fixture: FIXTURE,
        cases: executed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_all_five_top_cases_through_production_gates() {
        let execution = run_mls_governance_binding_suite().unwrap();
        assert_eq!(execution.cases.len(), 5);
        assert!(execution.cases.iter().all(|case| case.assertions > 0));
    }
}
