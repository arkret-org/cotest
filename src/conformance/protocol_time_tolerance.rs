//! Executable boundary cases for the protocol time-tolerance registry.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, ensure};
use arkret_canonical::Timestamp;
use arkret_identifiers::{
    ProtocolTimeToleranceDirection as Direction, protocol_time_tolerance,
    protocol_time_tolerance_scenario,
};
use serde_json::Value;

use super::{
    CaseExecutionResult, SuiteExecutionResult, fixture_runner_entrypoint, load_artifact_json,
    load_fixture_value, required_bool, required_field, required_str, value_array,
};

const FIXTURE: &str = "protocol-time-tolerance-fixture.json";
pub const PROTOCOL_TIME_TOLERANCE_ENTRYPOINT: &str = "ak.suite.protocol.time_tolerance.v1";

pub fn run_protocol_time_tolerance_suite() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture_value(FIXTURE)?;
    ensure!(
        fixture_runner_entrypoint(&fixture)? == PROTOCOL_TIME_TOLERANCE_ENTRYPOINT,
        "protocol time-tolerance runner entrypoint drifted"
    );

    let contracts = load_artifact_json("registry/contract-registry.json")?;
    let registry = required_field(&contracts, "protocol_time_tolerance_registry")?;
    let tolerances = value_array(required_field(registry, "tolerances")?, "tolerances")?
        .iter()
        .map(|row| {
            let id = required_str(row, "tolerance_id")?.to_owned();
            let value = required_field(row, "value")?
                .as_i64()
                .ok_or_else(|| anyhow!("{id} value must be an integer"))?;
            ensure!(
                required_str(row, "unit")? == "milliseconds",
                "{id} is not measured in milliseconds"
            );
            Ok((id, value))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let scenarios = value_array(required_field(registry, "scenarios")?, "scenarios")?
        .iter()
        .map(|row| Ok((required_str(row, "scenario_id")?.to_owned(), row)))
        .collect::<Result<BTreeMap<_, _>>>()?;

    let mut results = Vec::new();
    for case in value_array(required_field(&fixture, "cases")?, "cases")? {
        let case_id = required_str(case, "case_id")?;
        let scenario_id = required_str(case, "scenario_id")?;
        let boundary = required_str(case, "boundary")?;
        let offset_ms = required_field(case, "offset_ms")?
            .as_i64()
            .ok_or_else(|| anyhow!("{case_id}: offset_ms must be an integer"))?;
        let expected = required_bool(required_field(case, "expected")?, "accepted")?;

        let scenario = scenarios
            .get(scenario_id)
            .ok_or_else(|| anyhow!("{case_id}: unknown scenario {scenario_id}"))?;
        let tolerance_id = required_str(scenario, "tolerance_id")?;
        let nominal = *tolerances
            .get(tolerance_id)
            .ok_or_else(|| anyhow!("{case_id}: unknown tolerance {tolerance_id}"))?;
        let rule = protocol_time_tolerance_scenario(scenario_id)
            .ok_or_else(|| anyhow!("{case_id}: SDK scenario absent"))?;
        ensure!(
            rule.tolerance_id == tolerance_id
                && protocol_time_tolerance(tolerance_id).is_some_and(|t| t.value_ms == nominal),
            "{case_id}: SDK tolerance drift"
        );
        // A cut uses the authorization tolerance class, but grants no time after the deadline.
        let (direction, limit) = match required_str(scenario, "direction")? {
            "not_after_cut" => (Direction::NotAfterCut, 0),
            "future_only" => (Direction::FutureOnly, nominal),
            "past_only" => (Direction::PastOnly, nominal),
            "symmetric_timestamp" => (Direction::SymmetricTimestamp, nominal),
            other => anyhow::bail!("{case_id}: unexpected boundary direction {other}"),
        };
        ensure!(
            rule.direction == direction && rule.tolerance_ms() == limit,
            "{case_id}: SDK direction or effective limit drift"
        );
        let observed = match boundary {
            "future_not_before" => rule.accepts_future_offset_ms(offset_ms),
            "past_expiry" => rule.accepts_past_expiry_offset_ms(-offset_ms),
            "past" | "future" => rule.accepts_signed_offset_ms(offset_ms),
            _ => anyhow::bail!("{case_id}: unknown boundary"),
        };
        ensure!(
            observed == expected,
            "{case_id}: registry comparison produced accepted={observed}, expected {expected}"
        );

        let boundary_row = value_array(
            required_field(scenario, "boundary_cases")?,
            "scenario.boundary_cases",
        )?
        .iter()
        .find(|row| row.get("case_id").and_then(Value::as_str) == Some(case_id))
        .ok_or_else(|| anyhow!("{case_id}: missing from registry boundary_cases"))?;
        ensure!(
            required_str(boundary_row, "boundary")? == boundary,
            "{case_id}: boundary disagrees with registry"
        );
        ensure!(
            required_bool(boundary_row, "accepted")? == expected,
            "{case_id}: expected result disagrees with registry"
        );
        let beyond = required_field(boundary_row, "beyond_limit_ms")?
            .as_i64()
            .ok_or_else(|| anyhow!("{case_id}: beyond_limit_ms must be an integer"))?;
        let signed_boundary = limit.checked_add(beyond).and_then(|delta| match boundary {
            "past" | "past_expiry" => delta.checked_neg(),
            _ => Some(delta),
        });
        ensure!(
            signed_boundary == Some(offset_ms),
            "{case_id}: offset disagrees with the signed boundary delta"
        );
        results.push(CaseExecutionResult {
            case_id: case_id.to_owned(),
            assertions: 6,
        });
    }

    let zero = Timestamp::from_millisecond(0)?;
    for case in value_array(required_field(&fixture, "window_cases")?, "window_cases")? {
        let case_id = required_str(case, "case_id")?;
        let rule = protocol_time_tolerance_scenario(required_str(case, "scenario_id")?)
            .ok_or_else(|| anyhow!("{case_id}: SDK scenario absent"))?;
        let value = required_field(case, "value_ms")?
            .as_i64()
            .ok_or_else(|| anyhow!("{case_id}: non-integer boundary"))?;
        let scenario = rule.scenario;
        let observed = match required_str(case, "check")? {
            "positive_lifetime" | "maximum_lifetime" => {
                scenario.accepts_lifetime(zero, Timestamp::from_millisecond(value)?)
            }
            "minimum_delta" => rule.accepts_signed_offset_ms(value),
            "now_minus_expiry" => scenario.before_expiry(Timestamp::from_millisecond(value)?, zero),
            "elapsed" if rule.elapsed == "request" => scenario
                .remaining(
                    zero,
                    Timestamp::from_millisecond(
                        rule.max_lifetime_ms
                            .ok_or_else(|| anyhow!("{case_id}: missing lifetime"))?,
                    )?,
                    zero,
                    std::time::Duration::from_millis(value.try_into()?),
                )
                .is_some(),
            "elapsed" if rule.elapsed == "challenge" => {
                rule.max_elapsed_ms.is_some_and(|limit| value < limit)
            }
            "remaining" => rule.max_remaining_ms.is_some_and(|limit| value <= limit),
            _ => anyhow::bail!("{case_id}: unknown clock check"),
        };
        ensure!(
            observed == required_bool(case, "accepted")?,
            "{case_id}: SDK returned {observed}"
        );
        results.push(CaseExecutionResult {
            case_id: case_id.to_owned(),
            assertions: 1,
        });
    }

    let execution = SuiteExecutionResult {
        entrypoint: PROTOCOL_TIME_TOLERANCE_ENTRYPOINT,
        fixture: FIXTURE,
        cases: results,
    };
    execution.assert_complete_against(&fixture)?;
    Ok(execution)
}
