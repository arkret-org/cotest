//! `ak.suite.mls.creator_bootstrap_recovery.v1` — the creator's single durable
//! MLS Genesis bootstrap transaction.
//!
//! The local transaction begins when the sealed epoch-zero material and
//! complete signed submission are durable. Check generated transitions,
//! crash boundaries, recovery actions and timestamp admission.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail, ensure};
use arkret_wire::{
    MLS_CREATOR_BOOTSTRAP_TRANSITIONS, MlsCreatorBootstrapState, MlsCreatorBootstrapStateKind,
    MlsCreatorBootstrapTransition,
};
use serde_json::{Value, json};

use super::{load_artifact_json, load_fixture_value, value_array, value_field_str};
use crate::transcripts::record_vector_event;

const FIXTURE: &str = "mls-creator-bootstrap-recovery-fixture.json";
const REGISTRY: &str = "registry/mls-creator-bootstrap-transaction-registry.json";
const ENTRYPOINT: &str = "ak.suite.mls.creator_bootstrap_recovery.v1";
const VECTOR_ID: &str = "ak.vector.mls.creator_bootstrap_recovery.v1";

/// The record does not exist yet. The registry spells this as a `null`
/// `from_state`; the fixture spells it `absent`.
const ABSENT: &str = "absent";

const GLOBAL_ASSERTIONS: [&str; 4] = [
    "One active attempt per logical key.",
    "No network transmission before staging.",
    "Only verified exact winning commits permit completion.",
    "Never roll back local head or epoch.",
];

pub fn run_mls_creator_bootstrap_recovery_suite() -> Result<()> {
    let fixture = load_fixture_value(FIXTURE)?;
    validate_identity(&fixture)?;
    let registry = load_artifact_json(REGISTRY)?;
    let arrows = registry_arrows(&registry)?;
    check_registry_matches_sdk(&registry, &arrows)?;

    let recovery_actions = run_crash_cases(&fixture, &arrows)?;
    run_scenario_cases(&fixture)?;
    let timestamps = crate::scenarios::mls_genesis_timestamp::run_live(
        value_array(&fixture["timestamp_gate_cases"], "timestamp_gate_cases")?.clone(),
    )?;

    record_vector_event(
        "mls.creator_bootstrap_recovery.named_suite",
        &json!({"entrypoint": ENTRYPOINT, "vector_id": VECTOR_ID}),
        &json!({"arrows": arrows.len(), "recovery_actions": recovery_actions.len(),
            "live_timestamp_cases": timestamps.iter().map(|case| json!({"case_id": case.case_id, "assertions": case.assertions})).collect::<Vec<_>>()}),
        &json!({"executor": "run_crash_cases + run_scenario_cases + live HTTP/PG timestamp admission and restart"}),
    );
    Ok(())
}

fn validate_identity(fixture: &Value) -> Result<()> {
    ensure!(
        value_field_str(&fixture["runner"], "kind")? == "named_suite"
            && value_field_str(&fixture["runner"], "entrypoint")? == ENTRYPOINT
            && value_field_str(fixture, "registry_under_test")?
                == format!("spec/v1/artifacts/{REGISTRY}"),
        "MLS creator bootstrap fixture identity drifted"
    );
    let covers = value_array(&fixture["covers_vectors"], "covers_vectors")?;
    ensure!(
        covers.as_slice() == [Value::String(VECTOR_ID.to_owned())],
        "the creator bootstrap fixture must cover exactly {VECTOR_ID}"
    );
    let published = value_array(&fixture["global_assertions"], "global_assertions")?
        .iter()
        .map(|value| value.as_str().context("global assertion must be a string"))
        .collect::<Result<BTreeSet<_>>>()?;
    let expected = GLOBAL_ASSERTIONS.iter().copied().collect::<BTreeSet<_>>();
    if published != expected {
        let missing: Vec<_> = expected.difference(&published).copied().collect();
        let extra: Vec<_> = published.difference(&expected).copied().collect();
        bail!(
            "creator bootstrap global assertions drifted: missing {missing:?}, unregistered {extra:?}"
        );
    }
    Ok(())
}

/// `transition_id -> (from_state, to_state)` as the registry publishes it.
/// `from_state` is `None` for the one arrow that creates the record.
fn registry_arrows(registry: &Value) -> Result<BTreeMap<String, (Option<String>, String)>> {
    let mut arrows = BTreeMap::new();
    for transition in value_array(&registry["transitions"], "registry transitions")? {
        let id = value_field_str(transition, "transition_id")?.to_owned();
        let from = match &transition["from_state"] {
            Value::Null => None,
            Value::String(value) => Some(value.clone()),
            _ => bail!("registry transition {id} has a malformed from_state"),
        };
        let to = value_field_str(transition, "to_state")?.to_owned();
        ensure!(
            !value_field_str(transition, "commit_boundary")?.is_empty(),
            "registry transition {id} publishes no commit boundary"
        );
        ensure!(
            arrows.insert(id.clone(), (from, to)).is_none(),
            "registry publishes the arrow {id} twice"
        );
    }
    Ok(arrows)
}

/// The registry is the source of truth and the SDK tables are generated from
/// it, so any disagreement means a downstream client is compiling a stale
/// machine. Checking it here is cheap and catches exactly that.
fn check_registry_matches_sdk(
    registry: &Value,
    arrows: &BTreeMap<String, (Option<String>, String)>,
) -> Result<()> {
    let registry_states = value_array(&registry["states"], "registry states")?
        .iter()
        .map(|state| value_field_str(state, "state_id").map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    let sdk_states: Vec<String> = MlsCreatorBootstrapState::ALL
        .iter()
        .map(|state| state.as_str().to_owned())
        .collect();
    ensure!(
        registry_states == sdk_states,
        "registry states and the generated SDK table diverged: {registry_states:?} vs {sdk_states:?}"
    );

    for state in value_array(&registry["states"], "registry states")? {
        let state_id = value_field_str(state, "state_id")?;
        let typed = MlsCreatorBootstrapState::from_wire(state_id)
            .with_context(|| format!("state {state_id} is not a generated SDK state"))?;
        let kind = value_field_str(state, "kind")?;
        ensure!(
            MlsCreatorBootstrapStateKind::from_wire(kind) == Some(typed.kind()),
            "state {state_id} kind {kind} disagrees with the generated table"
        );
        let exits = value_array(&state["allowed_exits"], "allowed exits")?
            .iter()
            .map(|value| value.as_str().context("allowed exit must be a string"))
            .collect::<Result<Vec<_>>>()?;
        let sdk_exits: Vec<&str> = typed
            .allowed_exits()
            .iter()
            .map(|exit| exit.as_str())
            .collect();
        ensure!(
            exits == sdk_exits,
            "state {state_id} exits {exits:?} disagree with the generated {sdk_exits:?}"
        );
        // `rejected` terminates the attempt, not the logical record: a new
        // attempt generation resumes under the same key, so it keeps exits.
        // Only states that end the record for good have none, and a
        // progress state that lost its exits would strand every recoverer.
        let ends_the_record = matches!(
            typed.kind(),
            MlsCreatorBootstrapStateKind::TerminalSuccess
                | MlsCreatorBootstrapStateKind::TerminalFailure
        );
        ensure!(
            exits.is_empty() == ends_the_record,
            "state {state_id} is {kind} but publishes {} exits",
            exits.len()
        );
    }

    let sdk_arrows: BTreeMap<String, (Option<String>, String)> = MLS_CREATOR_BOOTSTRAP_TRANSITIONS
        .iter()
        .map(|descriptor| {
            (
                descriptor.transition.as_str().to_owned(),
                (
                    descriptor.from_state.map(|state| state.as_str().to_owned()),
                    descriptor.to_state.as_str().to_owned(),
                ),
            )
        })
        .collect();
    ensure!(
        arrows == &sdk_arrows,
        "registry arrows and the generated SDK table diverged"
    );
    ensure!(
        MlsCreatorBootstrapTransition::ALL.len() == arrows.len(),
        "the generated transition table lost an arrow"
    );
    Ok(())
}

/// Replay every crash injection and derive the state a recoverer would find.
///
/// Returns the set of recovery actions exercised at those boundaries.
fn run_crash_cases(
    fixture: &Value,
    arrows: &BTreeMap<String, (Option<String>, String)>,
) -> Result<BTreeSet<String>> {
    let cases = value_array(&fixture["crash_cases"], "crash cases")?;
    ensure!(
        cases.len() == arrows.len() * 2,
        "every registered arrow needs a pre-commit and a post-commit crash case: {} arrows, {} cases",
        arrows.len(),
        cases.len()
    );
    let mut covered: BTreeSet<(String, String)> = BTreeSet::new();
    let mut recovery_actions = BTreeSet::new();
    for case in cases {
        let name = value_field_str(case, "case_id")?;
        let transition = value_field_str(case, "transition")?;
        let injection = value_field_str(case, "injection")?;
        let (from, to) = arrows
            .get(transition)
            .with_context(|| format!("crash case {name} names unregistered arrow {transition}"))?;
        // A commit boundary is atomic: the recoverer either finds the arrow's
        // origin or its destination, never anything between them.
        let derived = match injection {
            "pre_commit" => from.clone().unwrap_or_else(|| ABSENT.to_owned()),
            "post_commit" => to.clone(),
            other => bail!("crash case {name} declares unknown injection {other}"),
        };
        let declared = value_field_str(case, "expected_state")?;
        ensure!(
            derived == declared,
            "crash case {name} declares state {declared} but {transition}/{injection} lands in {derived}"
        );
        if derived != ABSENT {
            let typed = MlsCreatorBootstrapState::from_wire(&derived)
                .with_context(|| format!("crash case {name} landed in unknown state {derived}"))?;
            // The recoverer executes one arrow, so unless the run is already
            // finished there has to be exactly one way forward to execute.
            ensure!(
                !typed.allowed_exits().is_empty()
                    || matches!(
                        typed.kind(),
                        MlsCreatorBootstrapStateKind::TerminalSuccess
                            | MlsCreatorBootstrapStateKind::TerminalFailure
                    ),
                "crash case {name} strands the recoverer in {derived}"
            );
        }
        ensure!(
            covered.insert((transition.to_owned(), injection.to_owned())),
            "crash case {name} duplicates {transition}/{injection}"
        );
        recovery_actions.insert(value_field_str(case, "expected")?.to_owned());
    }
    for arrow in arrows.keys() {
        for injection in ["pre_commit", "post_commit"] {
            ensure!(
                covered.contains(&(arrow.clone(), injection.to_owned())),
                "arrow {arrow} publishes no {injection} crash case"
            );
        }
    }
    Ok(recovery_actions)
}

fn run_scenario_cases(fixture: &Value) -> Result<()> {
    let cases = value_array(&fixture["scenario_cases"], "scenario cases")?;
    let outcomes = [
        ("lost_response", "replay_identical_request_and_key"),
        ("revoked_after_timeout", "pause_keep_staged"),
        (
            "replay_after_epoch_advance",
            "settle_preserve_newer_checkpoint",
        ),
        (
            "authenticated_zero_write",
            "reject_then_explicit_new_generation",
        ),
        ("different_winner", "persist_superseded_before_erasure"),
        ("matching_winner", "verify_original_commit_before_ready"),
        ("unknown_winner", "keep_staged"),
        (
            "checkpoint_without_receipt",
            "resume_settlement_idempotently",
        ),
        ("unsigned_success", "keep_staged"),
        ("damaged_staged_ciphertext", "quarantine"),
        ("head_conflict", "freeze_fork"),
    ];
    ensure!(
        cases.len() == outcomes.len(),
        "incomplete creator scenario coverage"
    );
    for (id, expected) in outcomes {
        let case = cases
            .iter()
            .find(|case| case["case_id"] == id)
            .with_context(|| format!("missing {id}"))?;
        ensure!(
            case["expected"] == expected,
            "incorrect recovery action for {id}"
        );
    }
    Ok(())
}
