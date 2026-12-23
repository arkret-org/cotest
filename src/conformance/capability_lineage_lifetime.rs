//! Executable conformance for capability grant lineage, lifetime bounds, and issuer paths.

use std::collections::BTreeMap;

use anyhow::{Result, anyhow, bail, ensure};
use arkret_canonical::{DigestSuite, Timestamp, canonical_json_bytes, sha256_bytes};
use arkret_models_kernel::events_payloads::capability::CapabilityGrantCreateBody;
use arkret_models_kernel::governance::grant_constraint::{
    AuthorityRootRef, CapabilityGrant, CapabilityGrantStatus, CapabilitySubject, GrantConstraint,
    GrantConstraintEffect, GrantConstraintKind, IssuerAuthorityRef,
};
use arkret_policy::grant_authority::{
    AuthorityError, GrantAdmissionContext, GrantAdmissionSource, GrantWindow,
    current_sources_with_issuer_paths, moderation_dependency, validate_grant_admission,
    window_union_covers,
};
use arkret_wire::{
    AccountId, ActorId, CapabilityActionId, EventId, GrantId, RealmId, StreamCommit,
    StreamCommitId, WireResourceSelector,
};
use jiff::SignedDuration;
use serde_json::{Map, Value, json};

use super::{CaseExecutionResult, SuiteExecutionResult, load_fixture_value, required_str};

pub const CAPABILITY_LINEAGE_LIFETIME_ENTRYPOINT: &str = "ak.suite.capability.lineage_lifetime.v1";
const FIXTURE_FILE: &str = "grant-lineage-lifetime-fixture.json";
const ADMISSION_ACTION: &str = "ak.message.mention.broadcast";

pub fn run_capability_lineage_lifetime_suite() -> Result<SuiteExecutionResult> {
    let fixture = load_fixture_value(FIXTURE_FILE)?;
    ensure!(
        fixture.pointer("/runner/kind").and_then(Value::as_str) == Some("named_suite")
            && fixture
                .pointer("/runner/entrypoint")
                .and_then(Value::as_str)
                == Some(CAPABILITY_LINEAGE_LIFETIME_ENTRYPOINT),
        "{FIXTURE_FILE} runner drifted"
    );

    let cases = fixture
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("{FIXTURE_FILE} missing cases[]"))?;
    let path_basis = fixture
        .get("path_basis")
        .ok_or_else(|| anyhow!("{FIXTURE_FILE} missing path_basis"))?;

    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let name = required_str(case, "case_id")?;
        let op = required_str(case, "operation")?;
        match op {
            "window" => run_window_case(name, case)?,
            "lineage" => run_lineage_case(name, case)?,
            "dependency" => run_dependency_case(name, case)?,
            "authority_path" => run_authority_path_case(name, case, path_basis)?,
            other => bail!("{FIXTURE_FILE} case {name} has unknown operation {other}"),
        }
        results.push(CaseExecutionResult {
            case_id: name.to_owned(),
            assertions: 1,
        });
    }

    Ok(SuiteExecutionResult {
        entrypoint: CAPABILITY_LINEAGE_LIFETIME_ENTRYPOINT,
        fixture: FIXTURE_FILE,
        cases: results,
    })
}

fn parse_window_pair(pair: &Value) -> Result<GrantWindow> {
    let arr = pair
        .as_array()
        .ok_or_else(|| anyhow!("window must be a 2-element array"))?;
    ensure!(arr.len() == 2, "window must have exactly 2 bounds");
    let to_dt = |v: &Value| -> Result<Option<Timestamp>> {
        if v.is_null() {
            Ok(None)
        } else {
            let ms = v
                .as_i64()
                .ok_or_else(|| anyhow!("window bound must be integer ms or null"))?;
            Ok(Some(
                arkret_canonical::Timestamp::from_millisecond(ms)
                    .ok()
                    .ok_or_else(|| anyhow!("invalid timestamp millis {ms}"))?,
            ))
        }
    };
    Ok(GrantWindow {
        not_before: to_dt(&arr[0])?,
        expires_at: to_dt(&arr[1])?,
    })
}

fn run_window_case(name: &str, case: &Value) -> Result<()> {
    let input = &case["input"];
    let expected_allowed = case["expected"]["allowed"]
        .as_bool()
        .ok_or_else(|| anyhow!("{name} missing expected.allowed"))?;
    let action = required_str(input, "action")?;
    let resource = required_str(input, "resource")?;
    let child = parse_window_pair(&input["child"])?;
    let finite_required = input["finite_required"]
        .as_bool()
        .ok_or_else(|| anyhow!("{name} missing finite_required"))?;
    let committed_ms = input["committed_at"]
        .as_i64()
        .ok_or_else(|| anyhow!("{name} missing committed_at"))?;
    let committed_at = arkret_canonical::Timestamp::from_millisecond(committed_ms)
        .ok()
        .ok_or_else(|| anyhow!("{name} invalid committed_at millis"))?;
    let max_lifetime_ms = input["max_lifetime_ms"]
        .as_u64()
        .ok_or_else(|| anyhow!("{name} missing max_lifetime_ms"))?;

    let mut effective_windows = Vec::new();
    let mut deadline_overflow = false;
    let sources = input["sources"]
        .as_array()
        .ok_or_else(|| anyhow!("{name} missing sources"))?;
    for source in sources {
        let contributes = source["rights"]
            .as_array()
            .ok_or_else(|| anyhow!("{name} source missing rights"))?
            .iter()
            .any(|pair| {
                pair.as_array().is_some_and(|arr| {
                    arr.len() == 2
                        && arr[0].as_str() == Some(action)
                        && arr[1].as_str() == Some(resource)
                })
            });
        if !contributes {
            continue;
        }
        let windows = source["windows"]
            .as_array()
            .ok_or_else(|| anyhow!("{name} source missing windows"))?;
        for w in windows {
            let mut gw = parse_window_pair(w)?;
            if gw.expires_at.is_none() && finite_required {
                let Some(delta) = i64::try_from(max_lifetime_ms)
                    .ok()
                    .map(SignedDuration::from_millis)
                else {
                    deadline_overflow = true;
                    continue;
                };
                match committed_at.checked_add(delta) {
                    Some(deadline) => gw.expires_at = Some(deadline),
                    None => {
                        deadline_overflow = true;
                        continue;
                    }
                }
            }
            effective_windows.push(gw);
        }
    }

    let allowed = if finite_required && child.expires_at.is_none() {
        false
    } else if deadline_overflow || effective_windows.is_empty() {
        false
    } else {
        window_union_covers(child, &effective_windows)
    };
    ensure!(
        allowed == expected_allowed,
        "{name} window check mismatch: expected {expected_allowed}, got {allowed}"
    );
    Ok(())
}

fn lineage_at(hour: i64) -> Timestamp {
    "2026-11-01T00:00:00.000Z"
        .parse::<arkret_canonical::Timestamp>()
        .unwrap()
        + SignedDuration::from_hours(hour)
}

fn lineage_realm() -> RealmId {
    RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [11; 32]))
}

fn lineage_actor() -> ActorId {
    ActorId::account(AccountId::new(
        "ak:did_core:web:alice.example".parse().unwrap(),
        "ak:did_core:web:station.example".parse().unwrap(),
    ))
}

fn lineage_root() -> AuthorityRootRef {
    AuthorityRootRef::RealmRoot {
        realm_id: lineage_realm(),
        authority_event_ref: EventId::from_digest(DigestSuite::Sha256, [12; 32]),
        authority_generation: 0,
    }
}

fn lineage_commit(seed: u8, position: u64, time: Timestamp) -> StreamCommit {
    let event = EventId::from_digest(DigestSuite::Sha256, [seed; 32]);
    let timestamp = arkret_canonical::format_timestamp_canonical(time);
    let mut value = json!({
        "stream_ref": {"kind": "realm", "realm_id": lineage_realm()},
        "stream_position": position,
        "previous_commit_id": StreamCommitId::from_digest([13; 32]),
        "event_id": event,
        "governance_generation": "0",
        "authority_ref": event,
        "committed_at": timestamp,
    });
    value["commit_id"] = json!(StreamCommitId::from_digest(sha256_bytes(
        canonical_json_bytes(&value).unwrap()
    )));
    value["signature"] = json!({
        "context": "ak.stream_commit_signature.v1",
        "signature_algorithm": "Ed25519",
        "verification_method": "did:web:station.example#authority",
        "signed_digest": format!("sha256:{}", "0".repeat(64)),
        "created_at": timestamp,
        "signature": "A".repeat(86),
    });
    serde_json::from_value(value).unwrap()
}

fn admission_constraints(depth: u64, until_hour: i64) -> Vec<GrantConstraint> {
    let mut temporal =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    temporal.expires_at = Some(lineage_at(until_hour));
    vec![
        GrantConstraint::authority_control(depth, true),
        temporal,
        serde_json::from_value(json!({
            "constraint_kind": "quota",
            "constraint_subkind": "rate",
            "effect": "allow",
            "max_operation_count": 100,
            "period_ms": 3_600_000,
            "constraint_scope": "per_actor",
        }))
        .unwrap(),
    ]
}

fn run_lineage_case(name: &str, case: &Value) -> Result<()> {
    let input = &case["input"];
    let realm = lineage_realm();
    let actor = lineage_actor();
    let root = lineage_root();
    let target: WireResourceSelector = serde_json::from_value(json!({
        "kind": "strand",
        "realm_id": realm,
        "strand_id": arkret_wire::StrandId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [14; 32])),
    }))?;

    let parents_json = input["parents"]
        .as_array()
        .ok_or_else(|| anyhow!("{name} missing parents"))?;
    let mut parent_grants = Vec::new();
    let mut parent_commits = Vec::new();
    for (idx, p) in parents_json.iter().enumerate() {
        let seed = 20 + idx as u8;
        let created_position = p["created_position"]
            .as_u64()
            .ok_or_else(|| anyhow!("{name} parent missing created_position"))?;
        let authority_depth = p["authority_depth"]
            .as_u64()
            .ok_or_else(|| anyhow!("{name} parent missing authority_depth"))?;
        let current = p["current"].as_bool().unwrap_or(true);
        let terminal = p["terminal"].as_bool().unwrap_or(false);
        let max_depth = if terminal { 0 } else { 3 };
        let status = if current {
            CapabilityGrantStatus::Active
        } else {
            CapabilityGrantStatus::Revoked
        };
        let commit = lineage_commit(seed, created_position, lineage_at(1));
        let root_source: IssuerAuthorityRef = serde_json::from_value(serde_json::to_value(&root)?)?;
        let grant: CapabilityGrant = serde_json::from_value(json!({
            "id": GrantId::from_event_id(&commit.event_ref),
            "schema": "ak.schema.capability.v1",
            "realm_id": realm,
            "issuer_actor_id": actor,
            "subject": actor,
            "actions": [ADMISSION_ACTION],
            "resources": [target],
            "constraints": admission_constraints(max_depth, 20),
            "issuer_authority_refs": [root_source],
            "authority_depth": authority_depth,
            "authority_root_ref": root,
            "issued_at": "2026-11-01T00:00:00.000Z",
            "status": status,
        }))?;
        parent_grants.push(grant);
        parent_commits.push(commit);
    }

    let child_position = input["child_position"]
        .as_u64()
        .ok_or_else(|| anyhow!("{name} missing child_position"))?;
    let accepting_commit = lineage_commit(50, child_position, lineage_at(2));
    let child = CapabilityGrantCreateBody {
        schema: "ak.schema.capability.v1".into(),
        realm_id: Some(realm),
        issuer_id: actor.clone(),
        subject: CapabilitySubject::Actor(actor),
        actions: vec![ADMISSION_ACTION.into()],
        resources: vec![target],
        constraints: admission_constraints(2, 10).into(),
        issuer_authority_refs: parent_grants
            .iter()
            .map(|p| IssuerAuthorityRef::Grant {
                grant_id: p.id.clone(),
            })
            .collect(),
        issued_at: lineage_at(2),
    };
    let sources: BTreeMap<GrantId, GrantAdmissionSource<'_>> = parent_grants
        .iter()
        .zip(&parent_commits)
        .map(|(grant, commit)| {
            (
                grant.id.clone(),
                GrantAdmissionSource {
                    current: grant,
                    creation_commit: commit,
                },
            )
        })
        .collect();
    let root_source: IssuerAuthorityRef = serde_json::from_value(serde_json::to_value(&root)?)?;
    let result = validate_grant_admission(
        &child,
        &GrantAdmissionContext {
            accepting_commit: &accepting_commit,
            current_root: &root,
            max_lifetime_ms: 86_400_000,
            shorter_lifetime: None,
            session_anchor_at: None,
            issuer_time: None,
            managed_role: None,
        },
        &sources,
        |reference| reference == &root_source,
    );

    if case["expected"].get("decision").and_then(Value::as_str) == Some("reject") {
        ensure!(
            result.is_err(),
            "{name} expected lineage rejection, got {result:?}"
        );
    } else {
        let derived = result.map_err(|err| anyhow!("{name} unexpected admission error: {err}"))?;
        let expected_depth = case["expected"]["authority_depth"]
            .as_u64()
            .ok_or_else(|| anyhow!("{name} missing expected.authority_depth"))?;
        ensure!(
            derived.authority_depth == expected_depth && derived.authority_root_ref == root,
            "{name} derived authority mismatch: {derived:?}"
        );
    }
    Ok(())
}

fn run_dependency_case(name: &str, case: &Value) -> Result<()> {
    let input = &case["input"];
    let actions: Vec<String> = input["actions"]
        .as_array()
        .ok_or_else(|| anyhow!("{name} missing actions"))?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| anyhow!("{name} action must be string"))
        })
        .collect::<Result<_>>()?;
    let subject_deps: Vec<&str> = input
        .get("subject_dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let constraint_deps: Vec<&str> = input
        .get("constraint_dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let semantics_known = input.get("known").and_then(Value::as_bool).unwrap_or(true);

    let res = moderation_dependency(&actions, &subject_deps, &constraint_deps, semantics_known);
    if case["expected"].get("decision").and_then(Value::as_str) == Some("reject") {
        ensure!(
            matches!(res, Err(AuthorityError::Unproved)),
            "{name} expected Err(AuthorityError::Unproved), got {res:?}"
        );
    } else {
        let expected_depends = case["expected"]["depends"]
            .as_bool()
            .ok_or_else(|| anyhow!("{name} missing expected.depends"))?;
        let actual = res.map_err(|err| anyhow!("{name} unexpected dependency error: {err}"))?;
        ensure!(
            actual == expected_depends,
            "{name} dependency mismatch: expected {expected_depends}, got {actual}"
        );
    }
    Ok(())
}

fn path_depth(records: &Map<String, Value>, name: &str) -> u64 {
    records
        .get(name)
        .and_then(|r| r["parents"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(|id| path_depth(records, id))
        .max()
        .unwrap_or(0)
        + 1
}

fn run_authority_path_case(name: &str, case: &Value, basis: &Value) -> Result<()> {
    let records = basis["records"]
        .as_object()
        .ok_or_else(|| anyhow!("path_basis missing records"))?;
    let realm = RealmId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [240; 32]));
    let root = AuthorityRootRef::RealmRoot {
        realm_id: realm.clone(),
        authority_event_ref: EventId::from_digest(DigestSuite::Sha256, [241; 32]),
        authority_generation: 0,
    };
    let root_source = IssuerAuthorityRef::RealmRoot {
        realm_id: realm.clone(),
        authority_event_ref: EventId::from_digest(DigestSuite::Sha256, [241; 32]),
        authority_generation: 0,
    };
    let ids: BTreeMap<&str, GrantId> = records
        .keys()
        .enumerate()
        .map(|(index, key)| {
            (
                key.as_str(),
                GrantId::from_event_id(&EventId::from_digest(
                    DigestSuite::Sha256,
                    [index as u8 + 1; 32],
                )),
            )
        })
        .collect();
    let unresolved = GrantId::from_event_id(&EventId::from_digest(DigestSuite::Sha256, [99; 32]));
    let target = WireResourceSelector::realm(realm.clone());
    let now = lineage_at(0);
    let mut global_window =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    global_window.expires_at = Some(now + SignedDuration::from_mins(120));

    let input = &case["input"];
    let mut paths = BTreeMap::new();
    let mut rows = BTreeMap::new();
    for (rec_name, record) in records {
        let actor_ref = |field: &str| -> Result<ActorId> {
            let alias = record[field]
                .as_str()
                .ok_or_else(|| anyhow!("path record {rec_name} missing {field}"))?;
            Ok(serde_json::from_value(basis["actors"][alias].clone())?)
        };
        let rule = GrantConstraint::authority_control(3, true);
        if let Some(path) = input["declarations"].get(rec_name) {
            paths.insert(
                ids[rec_name.as_str()].clone(),
                serde_json::from_value(path.clone())?,
            );
        }
        let mut actions = vec![CapabilityActionId::CALL_RECORD.to_owned()];
        if !record["rights"]
            .as_array()
            .is_some_and(|rights| rights.contains(&input["right"]))
        {
            actions = vec![CapabilityActionId::CALL_JOIN.to_owned()];
        }
        let parents_arr = record["parents"]
            .as_array()
            .ok_or_else(|| anyhow!("record {rec_name} missing parents"))?;
        let issuer_authority_refs = if parents_arr.is_empty() {
            vec![root_source.clone()]
        } else {
            parents_arr
                .iter()
                .map(|p| IssuerAuthorityRef::Grant {
                    grant_id: ids
                        .get(p.as_str().unwrap_or_default())
                        .unwrap_or(&unresolved)
                        .clone(),
                })
                .collect()
        };
        let row: CapabilityGrant = serde_json::from_value(json!({
            "id": ids[rec_name.as_str()],
            "schema": "ak.schema.capability.v1",
            "realm_id": realm,
            "issuer_actor_id": actor_ref("issuer")?,
            "subject": actor_ref("recipient")?,
            "actions": actions,
            "resources": [target],
            "constraints": [global_window, rule],
            "issuer_authority_refs": issuer_authority_refs,
            "authority_depth": path_depth(records, rec_name),
            "authority_root_ref": root,
            "issued_at": "2026-11-01T00:00:00.000Z",
            "status": "active",
        }))?;
        rows.insert(row.id.clone(), row);
    }

    let child_alias = required_str(input, "child")?;
    let terminal = &rows[&ids[child_alias]];
    let result = current_sources_with_issuer_paths(
        terminal,
        CapabilityActionId::CALL_RECORD,
        &target,
        &rows,
        now + SignedDuration::from_mins(10),
        |source| source == &root_source,
        &paths,
    );
    let outcome = match result {
        Ok(_) => "path_satisfied",
        Err(AuthorityError::Unproved | AuthorityError::UnprovedPath) => "unknown",
        Err(AuthorityError::Coverage | AuthorityError::PathMismatch) => "unsatisfied",
        Err(err) => bail!("{name} unexpected current_sources error: {err}"),
    };
    let expected_current = case["expected"]["current"]
        .as_str()
        .ok_or_else(|| anyhow!("{name} missing expected.current"))?;
    ensure!(
        outcome == expected_current,
        "{name} authority path mismatch: expected {expected_current}, got {outcome}"
    );
    Ok(())
}
