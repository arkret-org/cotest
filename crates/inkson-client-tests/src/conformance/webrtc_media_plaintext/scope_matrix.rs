//! Exercise Coland's locked-cut decisions and Inkson's frame-key publication.
//! The local transaction journal observes admissions and write effects. It
//! does not stand in for a live SFU, recording service or PostgreSQL deployment.
use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use arkret_models_collaboration::events_payloads::call::CallLifecycleState;
use arkret_wire::{ErrorCode, EventId, ScopeRef};
use coland_domain::call_media::{self as gate, CallMls, ParentMls, Permission, Purpose};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde_json::{Value, json};

use super::{CountingExporter, publish_key, required_field, required_str, value_array};

fn flag(row: &Value, key: &str) -> Result<bool> {
    required_field(row, key)?
        .as_bool()
        .with_context(|| format!("invalid {key}"))
}

fn admission(row: &Value) -> Result<std::result::Result<Purpose, &'static str>> {
    let state: CallLifecycleState =
        serde_json::from_value(required_field(row, "call_state")?.clone())?;
    let never = match required_str(row, "roster_history")? {
        "never_admitted" => true,
        "nonempty" | "emptied_after_prior_join" => false,
        other => bail!("unknown roster history {other}"),
    };
    let context = required_str(row, "join_context")?;
    let refresh = match context {
        "voluntary" | "invitation" => None,
        "refresh" => {
            let active = flag(row, "active_exact_binding")?;
            Some((active, active && flag(row, "media_escalated")?))
        }
        other => bail!("unknown join context {other}"),
    };
    let first_leg = gate::first_leg(
        state,
        never,
        flag(row, "is_creator_actor")?,
        flag(row, "is_originating_endpoint")?,
        context == "voluntary",
    );
    Ok(gate::token_preconditions(state, refresh).map(|()| Purpose::Admission { first_leg }))
}

fn capture_key(row: &Value) -> Result<std::result::Result<(), &'static str>> {
    let parent = ScopeRef::Realm {
        realm_id: arkret_wire::RealmId::new(super::REALM_ID.to_owned())?,
    };
    let call = ScopeRef::call(
        parent.clone(),
        arkret_wire::CallId::new(super::CALL_ID.to_owned())?,
    )?;
    let head = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [41; 32]);
    let foreign = EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [42; 32]);
    match required_str(row, "key_ref_scope")? {
        "same_call" => Ok(gate::require_capture_key(&call, &call, &head, &head)),
        "parent_chat_or_other_call" => {
            let other =
                ScopeRef::call(parent.clone(), arkret_wire::CallId::from_event_id(&foreign))?;
            let result = gate::require_capture_key(&call, &parent, &head, &head);
            ensure!(
                result.is_err()
                    && gate::require_capture_key(&call, &other, &head, &head) == result
                    && gate::require_capture_key(&call, &call, &foreign, &head) == result,
                "foreign or obsolete capture key admitted"
            );
            Ok(result)
        }
        other => bail!("unknown capture key scope {other}"),
    }
}

fn evaluate(row: &Value, journal: &Connection) -> Result<Value> {
    let phase = required_str(row, "phase")?;
    if phase == "first_leg_roster_join" {
        return roster(row);
    }
    let parent = match required_str(row, "parent_mls")? {
        "never_activated_plaintext_allowed" => ParentMls::NeverActivatedPlaintextAllowed,
        "covered" => ParentMls::Covered,
        "lagging" => ParentMls::Lagging,
        "indeterminate" => ParentMls::Indeterminate,
        other => bail!("unknown parent coverage {other}"),
    };
    let call = match required_str(row, "call_mls")? {
        "uncreated" => CallMls::Uncreated,
        "covered" => CallMls::Covered,
        "lagging" => CallMls::Lagging,
        "indeterminate" => CallMls::Indeterminate,
        other => bail!("unknown Call coverage {other}"),
    };
    let purpose = match phase {
        "issue_token" => admission(row)?,
        "release_media" if flag(row, "active_leg_and_lease")? => Ok(Purpose::Release),
        "service_capture_start" if flag(row, "active_roster_and_lease")? => {
            capture_key(row)?.map(|()| Purpose::Capture)
        }
        "release_media" | "service_capture_start" => Err(ErrorCode::FAILED_PRECONDITION),
        other => bail!("unknown phase {other}"),
    };
    let exporter = CountingExporter::new();
    let before = journal.total_changes();
    let result = if !flag(row, "authorization_valid_at_cut")? {
        Err(ErrorCode::CAPABILITY_DENIED)
    } else {
        purpose.and_then(|p| gate::check_parent(parent).and_then(|()| gate::check_call(call, p)))
    };
    let mut observation = match result {
        Err(code) => json!({"decision":"reject","error_code":code}),
        Ok(permission) => {
            match purpose.map_err(anyhow::Error::msg)? {
                Purpose::Admission { .. } => (),
                Purpose::Release => {
                    ensure!(
                        permission == Permission::Covered,
                        "bootstrap attempted media release"
                    );
                    publish_key(&exporter)?;
                }
                Purpose::Capture => {
                    ensure!(
                        permission == Permission::Covered,
                        "bootstrap attempted recording"
                    );
                    journal.execute(
                        "INSERT INTO captures VALUES (?1)",
                        [required_str(row, "case_id")?],
                    )?;
                }
            }
            json!({"decision":"accept"})
        }
    };
    let writes = journal.total_changes() - before;
    ensure!(exporter.calls() <= 1, "duplicate frame key");
    if phase == "service_capture_start" {
        observation["writes"] = json!(writes);
    } else {
        ensure!(writes == 0, "non-capture phase wrote capture state");
        observation["media_released"] = json!(exporter.calls() != 0);
    }
    if phase == "issue_token" {
        observation["bootstrap_binding"] = json!(result == Ok(Permission::BootstrapOnly));
    }
    Ok(observation)
}

fn admit(tx: &Connection, candidate: &Value) -> Result<&'static str> {
    let id = required_str(candidate, "request_id")?;
    ensure!(!id.is_empty(), "empty roster request");
    let winner: Option<(String, String)> = tx
        .query_row("SELECT request_id, binding FROM roster", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let binding = serde_json::to_string(candidate)?;
    if winner
        .as_ref()
        .is_some_and(|(key, body)| key == id && *body == binding)
    {
        return Ok("duplicate_first_leg");
    }
    let first_leg = gate::first_leg(
        CallLifecycleState::Ringing,
        winner.is_none(),
        flag(candidate, "is_creator_actor")?,
        flag(candidate, "is_originating_endpoint")?,
        true,
    );
    if !flag(candidate, "binding_valid")?
        || gate::check_call(CallMls::Uncreated, Purpose::Admission { first_leg }).is_err()
    {
        return Ok("rejected_stale_bootstrap");
    }
    tx.execute(
        "INSERT INTO roster VALUES (0,?1,?2)",
        rusqlite::params![id, binding],
    )?;
    Ok("committed_first_leg")
}

fn roster(row: &Value) -> Result<Value> {
    let candidates = value_array(
        required_field(row, "concurrent_candidates")?,
        "concurrent candidates",
    )?;
    let [first, second, replay] = candidates.as_slice() else {
        bail!("expected two contenders and an exact replay")
    };
    ensure!(
        first == replay
            && required_str(first, "request_id")? != required_str(second, "request_id")?,
        "invalid first-leg race"
    );
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("admission.sqlite");
    let mut owner = Connection::open(&path)?;
    owner.execute_batch("CREATE TABLE roster(epoch INTEGER PRIMARY KEY, request_id TEXT NOT NULL, binding TEXT NOT NULL)")?;
    let mut contender = Connection::open(&path)?;
    contender.busy_timeout(std::time::Duration::ZERO)?;
    // Force overlap in the order specified by the fixture. Retry the losing
    // transaction from a fresh cut only after the winner has committed.
    let tx = owner.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let a = admit(&tx, first)?;
    match contender.transaction_with_behavior(TransactionBehavior::Immediate) {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy) => {}
        _ => bail!("first-leg transactions did not serialize"),
    }
    tx.commit()?;
    let tx = contender.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let b = admit(&tx, second)?;
    tx.commit()?;
    let mut reopened = Connection::open(path)?;
    let tx = reopened.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let c = admit(&tx, replay)?;
    tx.commit()?;
    ensure!(
        owner.total_changes() == 1
            && contender.total_changes() == 0
            && reopened.total_changes() == 0,
        "roster replay or competing write"
    );
    let (count, winner): (i64, String) = reopened.query_row(
        "SELECT count(*),min(request_id) FROM roster WHERE epoch=0",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(json!({"outcomes":[a,b,c],"admitted_legs":count,"epoch_zero_eligible_request_id":winner}))
}

pub(super) fn execute(fixture: &Value, summary: &Value) -> Result<usize> {
    let rows = value_array(
        required_field(fixture, "decryption_scope_matrix")?,
        "decryption_scope_matrix",
    )?;
    let mut ids = BTreeSet::new();
    let mut phases = [0usize; 4];
    let mut early = 0;
    let mut rejected_writes = 0;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("capture.sqlite");
    let journal = Connection::open(&path)?;
    journal.execute_batch("CREATE TABLE captures(request_id TEXT PRIMARY KEY)")?;
    for row in rows {
        let id = required_str(row, "case_id")?;
        ensure!(
            !id.is_empty() && id == required_str(row, "name")? && ids.insert(id),
            "invalid or repeated matrix identity {id}"
        );
        let index = match required_str(row, "phase")? {
            "issue_token" => 0,
            "first_leg_roster_join" => 1,
            "release_media" => 2,
            "service_capture_start" => 3,
            other => bail!("unsupported media phase {other}"),
        };
        phases[index] += 1;
        let actual = evaluate(row, &journal).with_context(|| format!("media matrix {id}"))?;
        if row["call_mls"] == "uncreated" && actual["media_released"] == true {
            early += 1;
        }
        if index == 3 && actual["decision"] == "reject" {
            rejected_writes += actual["writes"].as_u64().context("missing write count")?;
        }
        ensure!(
            &actual == required_field(row, "expected")?,
            "{id}: observed {actual}, expected {}",
            row["expected"]
        );
    }
    ensure!(
        phases == [14, 1, 2, 4],
        "incomplete media phases: {phases:?}"
    );
    drop(journal);
    let writes: i64 =
        Connection::open(path)?.query_row("SELECT count(*) FROM captures", [], |r| r.get(0))?;
    ensure!(
        writes == 1 && early == 0 && rejected_writes == 0,
        "media release or capture write invariant failed"
    );
    let observed = json!({"matrix_case_count":ids.len(),"pre_genesis_media_releases":early,"rejected_capture_writes":rejected_writes});
    ensure!(
        &observed == required_field(summary, "expected")?,
        "media matrix summary differs: {observed}"
    );
    Ok(ids.len() + 3)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_duplicate_and_unknown_inputs_fail_closed() -> Result<()> {
        let fixture = super::super::load_fixture_value(super::super::FIXTURE)?;
        let summary = &fixture["cases"][5];
        let mut changed = fixture.clone();
        changed["decryption_scope_matrix"][0] = fixture["decryption_scope_matrix"][1].clone();
        ensure!(execute(&changed, summary).is_err());
        changed["decryption_scope_matrix"][0] = fixture["decryption_scope_matrix"][0].clone();
        changed["decryption_scope_matrix"][0]["parent_mls"] = json!("unknown");
        ensure!(execute(&changed, summary).is_err());
        changed["decryption_scope_matrix"]
            .as_array_mut()
            .unwrap()
            .remove(0);
        ensure!(execute(&changed, summary).is_err());
        Ok(())
    }

    #[test]
    fn capture_also_rejects_lagging_call_under_covered_parent() -> Result<()> {
        let fixture = super::super::load_fixture_value(super::super::FIXTURE)?;
        let mut row = fixture["decryption_scope_matrix"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["phase"] == "service_capture_start" && row["parent_mls"] == "lagging")
            .context("missing rekey case")?
            .clone();
        row["parent_mls"] = json!("covered");
        row["call_mls"] = json!("lagging");
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE captures(request_id TEXT PRIMARY KEY)")?;
        ensure!(evaluate(&row, &db)? == row["expected"]);
        ensure!(db.total_changes() == 0);
        Ok(())
    }

    #[test]
    fn every_row_is_executed_and_compared() -> Result<()> {
        let mut fixture = super::super::load_fixture_value(super::super::FIXTURE)?;
        let summary = fixture["cases"][5].clone();
        for i in 0..21 {
            let expected = fixture["decryption_scope_matrix"][i]["expected"].take();
            let err = execute(&fixture, &summary).unwrap_err();
            ensure!(err.to_string().contains(required_str(
                &fixture["decryption_scope_matrix"][i],
                "case_id"
            )?));
            fixture["decryption_scope_matrix"][i]["expected"] = expected;
        }
        fixture["decryption_scope_matrix"][0]["is_originating_endpoint"] = json!(false);
        ensure!(execute(&fixture, &summary).is_err());
        Ok(())
    }
}
