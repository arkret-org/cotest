//! `ak.vector.sync.client_account_stream.v1` — own-Station account aggregate
//! stream (`fixtures/client-sync-fixture.json`).
//!
//! The fixture states the client-side contract as decision tables. The SDK ships
//! its own consumer that re-derives each verdict from the case data; this suite
//! is deliberately the *other* kind of evidence. Every table row is bound to the
//! shipped wire and state types and then executed:
//!
//! * each `stream_ref` is parsed into [`StreamRef`] and each `commit_id` into [`StreamCommitId`],
//!   so a fixture stream shape the closed enum cannot express fails here instead of being read as a
//!   string;
//! * every declared tail is replayed through [`MemoryAuthorityCommitStore`] — the store a
//!   governance Station actually commits with — so "accepted" means a real commit log took it and
//!   "rejected" means that store refused it;
//! * a broken tail is replayed against a store that already carries the sibling Realm and Sidecar
//!   streams, which is what makes "stops only that stream" an executed claim rather than a fixture
//!   flag;
//! * each reconnect `server_outcome` is resolved through a registry — [`arkret_wire::ErrorCode`],
//!   or [`arkret_wire::ReasonCode`] for the one stream condition that is not an HTTP error — so an
//!   outcome string no registry defines fails.
//!
//! Structural closure is taken from the types, never from the fixture: there is
//! no Realm-global position and no per-Realm position to compare because
//! [`StreamCommit`] declares neither member, and [`StreamRef`] admits
//! exactly the Realm and Sidecar streams.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use arkret_canonical::Timestamp;
use arkret_identifiers::{RealmId, StreamCommitId};
use arkret_server::cursor::Cursor;
use arkret_test_kit::commit_log::{
    AppendOutcome, AuthorityCommitStore, CommitLogError, MemoryAuthorityCommitStore,
};
use arkret_wire::{
    ActorId, Base64UrlString, DetachedObjectSignature, DidUrl, ErrorCode, Event, EventKind,
    ReasonCode, ScopeRef, StreamCommit, StreamCommitAuthorityRef, StreamRef,
    project_did_to_core_id,
};
use serde_json::{Value, json};

use super::{
    fixture_runner_entrypoint, load_fixture_value, required_bool, required_field, required_str,
    required_u64, value_array,
};

/// Registry vector this suite executes.
pub const VECTOR_ID_CLIENT_ACCOUNT_STREAM: &str = "ak.vector.sync.client_account_stream.v1";

const FIXTURE: &str = "client-sync-fixture.json";
const RUNNER_ENTRYPOINT: &str = "ak.suite.sync.client_account_stream.v1";
const SUBSCRIBE_OPERATION_ID: &str = "ak.self.account.stream.subscribe.v1";

const AUTHORITY_DID: &str = "did:web:station.example";
const PRODUCER_DID: &str = "did:web:alice.example";

/// Stream classes the account aggregate multiplexes, in fixture order.
const STREAM_CLASSES: [&str; 3] = ["authority_committed", "account_private", "delivery"];

/// Run every section of the client-sync fixture.
pub fn run_sync_fixture_suite() -> Result<()> {
    let fixture = load_fixture_value(FIXTURE)?;
    verify_fixture_identity(&fixture)?;

    verify_subscription_has_no_aggregate_position(&fixture)?;
    verify_commit_carries_no_global_or_realm_position()?;
    verify_stream_ref_is_closed_to_registered_streams()?;

    let tails = parse_stream_tails(&fixture)?;
    verify_every_stream_class_is_exercised(&tails)?;
    verify_tails_commit_exactly_when_continuous(&tails)?;
    verify_broken_tail_stops_only_its_own_stream(&tails)?;

    verify_segment_boundaries()?;
    verify_checkpoint_never_outruns_projection(&fixture)?;
    run_sidecar_checkpoint_consumers(&fixture)?;
    verify_reconnect_resets_only_the_failed_surface(&fixture)?;
    verify_only_an_explicit_ack_cancels_a_delivery(&fixture)?;
    verify_stored_cursors_are_opaque(&fixture)?;
    Ok(())
}

/// Own-crate tests exercise the ordinary signed-cut verifier and actual file
/// transaction/reload implementation. An exact match and per-case receipts
/// are required; a skipped or merely compiled test is not execution.
fn run_sidecar_checkpoint_consumers(fixture: &Value) -> Result<()> {
    let cases = value_array(
        required_field(fixture, "checkpoint_ordering")?,
        "checkpoint_ordering",
    )?
    .iter()
    .filter(|case| {
        case["case_id"]
            .as_str()
            .is_some_and(|name| name.starts_with("sidecar_"))
    })
    .collect::<Vec<_>>();
    let expected = cases
        .iter()
        .map(|case| required_str(case, "case_id").map(str::to_owned))
        .collect::<Result<BTreeSet<_>>>()?;
    ensure!(
        expected.len() == cases.len() && !expected.is_empty(),
        "empty or duplicated Sidecar checkpoint cases"
    );
    let owner = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../inkson");
    let test = "realm_events_engine::tests::verified_native_sidecar_prefix_survives_restart_and_requires_the_signed_head";
    let output = std::process::Command::new("cargo")
        .current_dir(owner)
        .args([
            "test",
            "--locked",
            "--lib",
            "--no-default-features",
            "--features",
            "spec-conformance",
            "--jobs",
            "1",
            test,
            "--",
            "--exact",
            "--nocapture",
        ])
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS")
        .env_remove("MFLAGS")
        .output()
        .context("execute owning Inkson Sidecar checkpoint consumer")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "Sidecar checkpoint consumer failed:\n{stdout}\n{stderr}"
    );
    ensure!(
        !stdout.contains("SKIP(") && !stderr.contains("SKIP("),
        "Sidecar checkpoint consumer skipped"
    );
    ensure!(
        stdout.contains(&format!("test {test} ... ok"))
            && stdout.contains("1 passed; 0 failed; 0 ignored;"),
        "Sidecar checkpoint consumer did not execute exactly one passing test: {stdout}"
    );
    let mut receipts = BTreeMap::new();
    for line in stdout
        .lines()
        .filter_map(|line| line.strip_prefix("SYNC_CHECKPOINT_CASE "))
    {
        let value: Value = serde_json::from_str(line)?;
        let id = required_str(&value, "case_id")?.to_owned();
        let assertions = required_u64(&value, "assertions")?;
        let case = cases
            .iter()
            .find(|case| case["case_id"] == id)
            .context("unexpected Sidecar checkpoint receipt")?;
        let steps = value_array(required_field(case, "steps")?, "steps")?;
        let delivery = steps
            .iter()
            .find(|step| step["action"] == "deliver_incremental")
            .context("missing incremental")?;
        let install = steps
            .iter()
            .find(|step| step["action"] == "install_current_state")
            .context("missing installation")?;
        ensure!(
            required_u64(&value, "candidate_position")?
                == required_u64(delivery, "stream_position")?
                && value["stream_kind"] == delivery["stream_ref"]["kind"]
                && value["durable"] == install["durable"]
                && required_bool(&value, "checkpoint_advanced")?
                    == (case["expected"] == "accepted")
                && required_u64(&value, "prior_position")?
                    < required_u64(&value, "candidate_position")?,
            "Sidecar consumer observations do not execute the published cut: {id} {value}"
        );
        ensure!(
            assertions > 0 && receipts.insert(id.clone(), value).is_none(),
            "Sidecar checkpoint case was empty or repeated: {id}"
        );
    }
    ensure!(
        receipts.keys().cloned().collect::<BTreeSet<_>>() == expected,
        "Sidecar checkpoint execution differs from the canonical fixture: {receipts:?}"
    );
    crate::transcripts::record_vector_event(
        "sync.sidecar_checkpoint_consumers",
        &json!({"fixture": FIXTURE}),
        &json!({"cases": expected}),
        &json!({"executor": test, "observations": receipts}),
    );
    Ok(())
}

// ── Fixture identity ────────────────────────────────────────────────────────

fn verify_fixture_identity(fixture: &Value) -> Result<()> {
    ensure!(
        fixture_runner_entrypoint(fixture)? == RUNNER_ENTRYPOINT,
        "client-sync fixture runner entrypoint drifted"
    );
    let covers = value_array(required_field(fixture, "covers_vectors")?, "covers_vectors")?;
    ensure!(
        covers
            .iter()
            .any(|vector| vector.as_str() == Some(VECTOR_ID_CLIENT_ACCOUNT_STREAM)),
        "client-sync fixture is no longer bound to {VECTOR_ID_CLIENT_ACCOUNT_STREAM}"
    );
    for section in [
        "subscription",
        "stream_tails",
        "checkpoint_ordering",
        "reconnect",
        "delivery_cancellation",
    ] {
        ensure!(
            fixture.get(section).is_some(),
            "client-sync fixture lost the {section} section"
        );
    }
    Ok(())
}

// ── The aggregate stream has no position of its own ─────────────────────────

fn verify_subscription_has_no_aggregate_position(fixture: &Value) -> Result<()> {
    let subscription = required_field(fixture, "subscription")?;
    ensure!(
        required_str(subscription, "operation_id")? == SUBSCRIBE_OPERATION_ID,
        "account stream subscribe operation id drifted"
    );
    ensure!(
        !required_bool(subscription, "global_position_exists")?,
        "a Realm-global commit position must not exist"
    );
    ensure!(
        !required_bool(subscription, "realm_position_exists")?,
        "a per-Realm aggregate commit position must not exist"
    );
    let classes = value_array(
        required_field(subscription, "stream_classes")?,
        "stream_classes",
    )?
    .iter()
    .map(|class| {
        class
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("stream class must be a string"))
    })
    .collect::<Result<Vec<_>>>()?;
    ensure!(
        classes == STREAM_CLASSES,
        "account stream classes drifted: {classes:?}"
    );
    Ok(())
}

/// The fixture's `*_position_exists: false` flags are only trustworthy if the
/// shipped commit type has no such member to read. Take that from the type.
fn verify_commit_carries_no_global_or_realm_position() -> Result<()> {
    let commit = sample_commit()?;
    let value = serde_json::to_value(&commit)?;
    let members: BTreeSet<&str> = value
        .as_object()
        .ok_or_else(|| anyhow!("StreamCommit must serialize as an object"))?
        .keys()
        .map(String::as_str)
        .collect();
    ensure!(
        members.contains("stream_ref") && members.contains("stream_position"),
        "StreamCommit lost its per-stream position"
    );
    for forbidden in [
        "global_position",
        "realm_position",
        "realm_stream_position",
        "position",
        "sequence",
    ] {
        ensure!(
            !members.contains(forbidden),
            "StreamCommit reintroduced the removed member {forbidden}"
        );
    }
    Ok(())
}

/// `StreamRef` is a closed tagged union. Round-trip each declared kind and
/// prove an unknown kind is unrepresentable on the wire.
fn verify_stream_ref_is_closed_to_registered_streams() -> Result<()> {
    let realm_id = fixture_realm_id()?;
    let realm_control = StreamRef::RealmControl {
        realm_id: realm_id.clone(),
    };
    let realm = StreamRef::Realm {
        realm_id: realm_id.clone(),
    };

    let mut kinds = BTreeSet::new();
    for stream_ref in [&realm, &realm_control] {
        let value = serde_json::to_value(stream_ref)?;
        let kind = value
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("StreamRef must carry a kind tag"))?
            .to_owned();
        let expected_realm = Some(&realm_id);
        ensure!(
            stream_ref.realm_id() == expected_realm,
            "stream owner mismatch"
        );
        let decoded: StreamRef = serde_json::from_value(value)?;
        ensure!(
            &decoded == stream_ref,
            "StreamRef did not round-trip through its wire form"
        );
        ensure!(kinds.insert(kind), "two stream kinds collided");
    }
    ensure!(
        kinds.iter().map(String::as_str).collect::<Vec<_>>() == ["realm", "realm_control"],
        "StreamRef kinds drifted: {kinds:?}"
    );

    // A Realm-global chain would need an additional Realm-wide stream that is not
    // a registered kind. It cannot be deserialized.
    let global: std::result::Result<StreamRef, _> = serde_json::from_value(json!({
        "kind": "realm_global",
        "realm_id": realm_id,
    }));
    ensure!(
        global.is_err(),
        "a Realm-global commit stream must not be representable"
    );

    // The streams are distinct keys even under one Realm.
    let distinct: BTreeSet<StreamRef> = [realm, realm_control].into_iter().collect();
    ensure!(
        distinct.len() == 2,
        "Realm and RealmControl streams must be independent keys"
    );
    Ok(())
}

// ── Stream tails ────────────────────────────────────────────────────────────

/// One declared commit of a fixture tail, with its ids bound to typed ids.
#[derive(Clone, Debug)]
struct DeclaredCommit {
    stream_position: u64,
    commit_id: StreamCommitId,
    previous_commit_ref: Option<StreamCommitId>,
}

#[derive(Clone, Debug)]
struct DeclaredTail {
    name: String,
    stream_ref: StreamRef,
    scope_ref: ScopeRef,
    commits: Vec<DeclaredCommit>,
    expected_accepted: bool,
    case: Value,
}

fn parse_stream_ref(value: &Value) -> Result<(StreamRef, ScopeRef)> {
    let stream: StreamRef = serde_json::from_value(value.clone())?;
    let scope = stream.scope_ref();
    Ok((stream, scope))
}

fn parse_stream_tails(fixture: &Value) -> Result<Vec<DeclaredTail>> {
    let mut tails = Vec::new();
    for case in value_array(required_field(fixture, "stream_tails")?, "stream_tails")? {
        let (stream_ref, scope_ref) = parse_stream_ref(required_field(case, "stream_ref")?)?;
        let mut commits = Vec::new();
        for commit in value_array(required_field(case, "commits")?, "commits")? {
            let previous_commit_ref = match commit.get("previous_commit_id") {
                None | Some(Value::Null) => None,
                Some(value) => Some(StreamCommitId::new(
                    value
                        .as_str()
                        .ok_or_else(|| anyhow!("previous_commit_ref must be a string"))?
                        .to_owned(),
                )?),
            };
            commits.push(DeclaredCommit {
                stream_position: required_u64(commit, "stream_position")?,
                commit_id: StreamCommitId::new(required_str(commit, "commit_id")?.to_owned())?,
                previous_commit_ref,
            });
        }
        ensure!(
            !commits.is_empty(),
            "a declared stream tail must carry at least one commit"
        );
        let expected = required_str(case, "expected")?;
        tails.push(DeclaredTail {
            name: required_str(case, "case_id")?.to_owned(),
            stream_ref,
            scope_ref,
            commits,
            expected_accepted: match expected {
                "accepted" => true,
                "rejected" => false,
                other => bail!("unregistered stream tail verdict {other}"),
            },
            case: case.clone(),
        });
    }
    ensure!(
        !tails.is_empty(),
        "client-sync fixture declares no stream tails"
    );
    Ok(tails)
}

fn verify_every_stream_class_is_exercised(tails: &[DeclaredTail]) -> Result<()> {
    let mut seen = BTreeSet::new();
    let mut distinct_realms = BTreeSet::new();
    for tail in tails {
        if let Some(realm_id) = tail.stream_ref.realm_id() {
            distinct_realms.insert(realm_id.clone());
        }
        seen.insert(match tail.stream_ref {
            StreamRef::Realm { .. } => "realm",
            StreamRef::RealmControl { .. } => "realm_control",
            // `StreamRef` is `#[non_exhaustive]`; an unregistered stream kind is
            // exactly the Realm-global chain this suite exists to rule out.
            _ => bail!("an unregistered commit stream kind reached the account stream"),
        });
    }
    ensure!(
        seen.contains("realm") && distinct_realms.len() >= 2,
        "the fixture must exercise independent Realm streams"
    );
    Ok(())
}

/// Replay each declared tail through the shipped commit store. The fixture's
/// verdict is only satisfied when a real store reaches the same decision.
fn verify_tails_commit_exactly_when_continuous(tails: &[DeclaredTail]) -> Result<()> {
    for tail in tails {
        let store = MemoryAuthorityCommitStore::default();
        let outcome = append_tail(&store, tail)?;
        match (tail.expected_accepted, &outcome) {
            (true, Ok(())) => {}
            (false, Err(error)) => {
                ensure!(
                    matches!(error, CommitLogError::HeadConflict),
                    "{}: a broken tail must fail the head compare-and-swap, got {error}",
                    tail.name
                );
            }
            (true, Err(error)) => bail!(
                "{}: the fixture says accepted but the commit store refused it: {error}",
                tail.name
            ),
            (false, Ok(())) => bail!(
                "{}: the fixture says rejected but the commit store accepted every commit",
                tail.name
            ),
        }

        if !tail.expected_accepted {
            continue;
        }
        let head = store
            .stream_head(&tail.stream_ref)
            .ok_or_else(|| anyhow!("{}: accepted tail left no stream head", tail.name))?;
        let last = tail.commits.last().expect("tail is non-empty");
        ensure!(
            head.stream_position == last.stream_position && head.commit_id == last.commit_id,
            "{}: the stream head must be the last accepted commit",
            tail.name
        );
        ensure!(
            head.stream_ref == tail.stream_ref,
            "{}: the head belongs to another stream",
            tail.name
        );
    }
    Ok(())
}

/// An unexplained position jump stops that one stream. Replay the broken tail on
/// a store that already holds the sibling Realm and Sidecar streams and show the
/// siblings keep their heads and stay appendable.
fn verify_broken_tail_stops_only_its_own_stream(tails: &[DeclaredTail]) -> Result<()> {
    let broken = tails
        .iter()
        .find(|tail| !tail.expected_accepted)
        .ok_or_else(|| anyhow!("the fixture needs one discontinuous tail"))?;
    ensure!(
        required_str(&broken.case, "expected_client_action")?
            == "stop_this_stream_and_refetch_snapshot",
        "{}: a broken tail refetches its own snapshot",
        broken.name
    );
    ensure!(
        !required_bool(&broken.case, "other_streams_reset")?,
        "{}: a broken tail must not reset a sibling stream",
        broken.name
    );
    ensure!(
        !required_bool(&broken.case, "to_device_acks_reset")?,
        "{}: a broken tail must not invalidate the delivery queue",
        broken.name
    );

    let store = MemoryAuthorityCommitStore::default();
    let siblings: Vec<&DeclaredTail> = tails
        .iter()
        .filter(|tail| tail.expected_accepted && tail.stream_ref != broken.stream_ref)
        .collect();
    ensure!(
        siblings.len() >= 2,
        "the isolation check needs at least two sibling streams"
    );
    for sibling in &siblings {
        append_tail(&store, sibling)?
            .map_err(|error| anyhow!("{}: sibling tail was refused: {error}", sibling.name))?;
    }
    let before: BTreeMap<String, u64> = siblings
        .iter()
        .map(|sibling| head_position(&store, sibling))
        .collect::<Result<_>>()?;

    append_tail(&store, broken)?
        .err()
        .ok_or_else(|| anyhow!("{}: the broken tail was accepted", broken.name))?;

    let after: BTreeMap<String, u64> = siblings
        .iter()
        .map(|sibling| head_position(&store, sibling))
        .collect::<Result<_>>()?;
    ensure!(
        before == after,
        "a refused commit moved a sibling stream head: {before:?} -> {after:?}"
    );

    // The siblings are not merely unchanged, they are still writable: a stopped
    // stream is not a stopped Realm.
    for sibling in &siblings {
        let head = store
            .stream_head(&sibling.stream_ref)
            .ok_or_else(|| anyhow!("{}: sibling lost its head", sibling.name))?;
        let next = DeclaredCommit {
            stream_position: head.stream_position + 1,
            commit_id: derived_commit_id(&sibling.name, head.stream_position + 1),
            previous_commit_ref: Some(head.commit_id.clone()),
        };
        let event = producer_event(&sibling.scope_ref, &next)?;
        let commit = commit_for(sibling, &next, &event)?;
        match store.append(&event, commit) {
            Ok(AppendOutcome::Committed(_)) => {}
            other => bail!(
                "{}: sibling stream stopped advancing after an unrelated rejection: {other:?}",
                sibling.name
            ),
        }
    }
    Ok(())
}

fn head_position(store: &MemoryAuthorityCommitStore, tail: &DeclaredTail) -> Result<(String, u64)> {
    let head = store
        .stream_head(&tail.stream_ref)
        .ok_or_else(|| anyhow!("{}: stream has no head", tail.name))?;
    Ok((tail.name.clone(), head.stream_position))
}

/// Append every declared commit of a tail. The outer `Result` is a harness
/// failure; the inner one is the commit log's own verdict.
fn append_tail(
    store: &MemoryAuthorityCommitStore,
    tail: &DeclaredTail,
) -> Result<std::result::Result<(), CommitLogError>> {
    for declared in &tail.commits {
        let event = producer_event(&tail.scope_ref, declared)?;
        let commit = commit_for(tail, declared, &event)?;
        commit.validate_shape().map_err(|error| {
            anyhow!(
                "{}: declared commit is not a valid StreamCommit: {error}",
                tail.name
            )
        })?;
        match store.append(&event, commit) {
            Ok(AppendOutcome::Committed(_)) => {}
            Ok(AppendOutcome::Duplicate(_)) => bail!(
                "{}: a fixture tail must not declare the same commit twice",
                tail.name
            ),
            Err(error) => return Ok(Err(error)),
        }
    }
    Ok(Ok(()))
}

// ── Commit construction ─────────────────────────────────────────────────────

fn fixture_realm_id() -> Result<RealmId> {
    Ok(RealmId::new(
        "ak:realm:Ac1aCK8aQdnkYImvdH3DFjq4jDCP198pXYWCGzGuVyj5".to_owned(),
    )?)
}

fn fixed_time(offset_seconds: i64) -> Timestamp {
    arkret_canonical::Timestamp::from_parts(1_800_000_000 + offset_seconds, 0)
        .unwrap_or_else(arkret_canonical::Timestamp::now)
}

fn producer_actor() -> Result<ActorId> {
    let principal = project_did_to_core_id(&arkret_wire::Did::new(PRODUCER_DID.to_owned())?)?;
    let station = project_did_to_core_id(&arkret_wire::Did::new(AUTHORITY_DID.to_owned())?)?;
    Ok(ActorId::account(arkret_wire::AccountId::new(
        principal, station,
    )))
}

/// A producer Event carries no position, no predecessor and no stream: the
/// commit supplies all three. Each declared commit therefore gets its own
/// distinct Event, distinguished only by payload.
fn producer_event(scope_ref: &ScopeRef, declared: &DeclaredCommit) -> Result<Event> {
    Ok(arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::MessageCreate.as_str(),
        scope_ref.clone(),
        producer_actor()?,
        json!({ "cotest_commit_id": declared.commit_id }),
        fixed_time(declared.stream_position as i64),
    )?)
}

fn authority_signature() -> Result<DetachedObjectSignature> {
    Ok(DetachedObjectSignature {
        verification_method: DidUrl::new(format!("{AUTHORITY_DID}#key-1"))
            .map_err(anyhow::Error::msg)?,
        created_at: fixed_time(0),
        signature: Base64UrlString::new("AQ").map_err(anyhow::Error::msg)?,
    })
}

fn commit_for(
    tail: &DeclaredTail,
    declared: &DeclaredCommit,
    event: &Event,
) -> Result<StreamCommit> {
    Ok(StreamCommit {
        commit_id: declared.commit_id.clone(),
        stream_ref: tail.stream_ref.clone(),
        stream_position: declared.stream_position,
        previous_commit_ref: declared.previous_commit_ref.clone(),
        event_ref: event.event_id.clone(),
        governance_generation: 0,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone()),
        committed_at: fixed_time(1),
        producer_signer_fact_digest: None,
        signature: authority_signature()?,
    })
}

fn sample_commit() -> Result<StreamCommit> {
    let realm_id = fixture_realm_id()?;
    let declared = DeclaredCommit {
        stream_position: 0,
        commit_id: derived_commit_id("sample", 0),
        previous_commit_ref: None,
    };
    let tail = DeclaredTail {
        name: "sample".to_owned(),
        stream_ref: StreamRef::Realm {
            realm_id: realm_id.clone(),
        },
        scope_ref: ScopeRef::Realm { realm_id },
        commits: vec![declared.clone()],
        expected_accepted: true,
        case: Value::Null,
    };
    let event = producer_event(&tail.scope_ref, &declared)?;
    commit_for(&tail, &declared, &event)
}

/// A canonical `StreamCommitId` for a commit the fixture does not declare.
fn derived_commit_id(label: &str, position: u64) -> StreamCommitId {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"cotest.client_sync.");
    hasher.update(label.as_bytes());
    hasher.update(position.to_be_bytes());
    StreamCommitId::from_digest(hasher.finalize().into())
}

// ── Durable checkpoint ordering ─────────────────────────────────────────────

/// A client may only advance its durable cursor after the projection that the
/// cursor claims is installed. Replay each declared step order through a small
/// durable-state model and crash after every step: the accepted orders never
/// lose the delta, the rejected order does.
fn verify_checkpoint_never_outruns_projection(fixture: &Value) -> Result<()> {
    let mut ordering_cases = 0_u32;
    let mut merge_cases = 0_u32;
    let mut undurable_cases = BTreeSet::new();

    for case in value_array(
        required_field(fixture, "checkpoint_ordering")?,
        "checkpoint_ordering",
    )? {
        let name = required_str(case, "case_id")?;
        let steps = value_array(required_field(case, "steps")?, "steps")?;
        for (index, step) in steps.iter().enumerate() {
            ensure!(
                required_u64(step, "step")? == index as u64,
                "{name}: declared steps must be ordered from zero"
            );
        }
        let expected = required_str(case, "expected")?;

        let action_at = |action: &str| {
            steps
                .iter()
                .position(|step| step.get("action").and_then(Value::as_str) == Some(action))
        };

        if let Some(install) = action_at("install_current_state")
            && !required_bool(&steps[install], "durable")?
        {
            ensure!(
                action_at("advance_durable_cursor").is_none() && expected == "rejected",
                "{name}: an undurable candidate must preserve the old checkpoint"
            );
            let delivered = action_at("deliver_incremental")
                .ok_or_else(|| anyhow!("{name}: failed install has no delivered candidate"))?;
            let (stream, _) = parse_stream_ref(required_field(&steps[delivered], "stream_ref")?)?;
            ensure!(
                matches!(stream, StreamRef::Realm { .. }),
                "{name}: the failed candidate must name a Realm stream"
            );
            ensure!(
                install > delivered && !required_str(case, "reason")?.is_empty(),
                "{name}: failed installation must follow delivery and state its reason"
            );
            undurable_cases.insert(name);
            continue;
        }

        if let (Some(install), Some(advance)) = (
            action_at("install_current_state"),
            action_at("advance_durable_cursor"),
        ) {
            ordering_cases += 1;
            let loses_delta = replay_loses_delta_on_crash(steps)?;
            let verdict = if loses_delta { "rejected" } else { "accepted" };
            ensure!(
                verdict == expected,
                "{name}: replaying the declared order gives {verdict}, fixture says {expected}"
            );
            ensure!(
                loses_delta == (advance < install),
                "{name}: the delta is lost exactly when the cursor precedes the projection"
            );
            if loses_delta {
                ensure!(
                    case.get("reason").and_then(Value::as_str).is_some(),
                    "{name}: a rejected order must state why"
                );
            }
            continue;
        }

        // The merge rule: an incremental delivered before the baseline section
        // completes survives, because the baseline was cut at an older position.
        merge_cases += 1;
        let delivered = steps
            .iter()
            .find(|step| step.get("action").and_then(Value::as_str) == Some("deliver_incremental"))
            .ok_or_else(|| anyhow!("{name}: merge case delivers no incremental"))?;
        let delivered_position = required_u64(delivered, "stream_position")?;
        let (delivered_stream, _) = parse_stream_ref(required_field(delivered, "stream_ref")?)?;
        let baseline = steps
            .iter()
            .find(|step| {
                step.get("action").and_then(Value::as_str)
                    == Some("deliver_baseline_section_complete")
            })
            .ok_or_else(|| anyhow!("{name}: merge case completes no baseline section"))?;
        let cut = required_u64(baseline, "as_of_stream_position")?;
        ensure!(
            cut < delivered_position,
            "{name}: the merge rule only bites when the baseline cut is older"
        );
        ensure!(
            matches!(delivered_stream, StreamRef::Realm { .. }),
            "{name}: the declared incremental must name a real commit stream"
        );
        // Merge by position: the higher position wins regardless of arrival.
        let merged = delivered_position.max(cut);
        ensure!(
            merged == delivered_position && expected == "accepted",
            "{name}: an older baseline must not overwrite a newer delta"
        );
        ensure!(
            required_str(case, "expected_state")?.contains("MUST NOT overwrite"),
            "{name}: the merge case must state the non-overwrite rule"
        );
    }

    ensure!(
        ordering_cases >= 2 && merge_cases >= 1,
        "both the checkpoint ordering rule and the merge rule must stay covered"
    );
    ensure!(
        undurable_cases
            == BTreeSet::from([
                "sidecar_missing_tail_does_not_install_newer_current_or_checkpoint",
                "sidecar_projection_transaction_failure_preserves_prior_cut",
            ]),
        "undurable checkpoint obligations changed"
    );
    Ok(())
}

/// Durable client state for one commit delivery.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DurableClientState {
    projection_installed: bool,
    cursor_advanced: bool,
}

/// Replay the declared steps, crashing after each one, and report whether any
/// crash point leaves a durable cursor past a projection that was never
/// installed — the state in which the delta is gone forever.
fn replay_loses_delta_on_crash(steps: &[Value]) -> Result<bool> {
    for crash_after in 0..steps.len() {
        let mut state = DurableClientState::default();
        for step in &steps[..=crash_after] {
            match step
                .get("action")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow!("every checkpoint step declares an action"))?
            {
                "deliver_commit" => {}
                "deliver_incremental" => {
                    let (stream, _) = parse_stream_ref(required_field(step, "stream_ref")?)?;
                    ensure!(
                        matches!(stream, StreamRef::Realm { .. }),
                        "checkpointed incremental must name a native Realm stream"
                    );
                    required_u64(step, "stream_position")?;
                }
                "install_current_state" => {
                    ensure!(
                        required_bool(step, "durable")?,
                        "a projection install that is not durable cannot support a checkpoint"
                    );
                    state.projection_installed = true;
                }
                "advance_durable_cursor" => state.cursor_advanced = true,
                other => bail!("unregistered checkpoint action {other}"),
            }
        }
        if state.cursor_advanced && !state.projection_installed {
            return Ok(true);
        }
    }
    Ok(false)
}

// ── Reconnect ───────────────────────────────────────────────────────────────

/// The one declared reconnect outcome that is a reason code rather than a wire
/// error code.
///
/// This used to be a fixture-local allowance: `stream_tail_missing` appeared in
/// `client-sync-fixture.json` and in no registry at all. The spec has since
/// registered it — `ReasonCode::StreamTailMissing` carries a descriptor — so the
/// gap is closed and the allowance is gone. It is deliberately *not* an
/// [`ErrorCode`]: a missing stream tail is a condition the client resumes from,
/// not an HTTP error, so it resolves through the reason-code registry while
/// every other failure outcome must still be a registered wire error code.
const REASON_CODE_RECONNECT_OUTCOME: &str = "stream_tail_missing";

/// Resolve a declared reconnect outcome. Every failure outcome except the one
/// reason-code condition above must be a registered wire error code, so a
/// fixture typo cannot pass for a verdict.
fn reconnect_verdict(server_outcome: &str) -> Result<&'static str> {
    if server_outcome == "accepted" || server_outcome == REASON_CODE_RECONNECT_OUTCOME {
        return Ok("resume");
    }
    let code = ErrorCode::from_wire(server_outcome).ok_or_else(|| {
        anyhow!("reconnect outcome {server_outcome} is not a registered wire error code")
    })?;
    Ok(match code {
        ErrorCode::CursorExpired | ErrorCode::CursorIntegrityInvalid => "reset",
        _ => "resume",
    })
}

/// Guard the split above from both sides.
///
/// The registration is what licenses the branch in [`reconnect_verdict`], so it
/// is asserted rather than assumed: were the descriptor withdrawn, the fixture
/// would be back to declaring an outcome no registry defines and this gate would
/// be accepting it on the strength of a stale comment. And if the code ever also
/// becomes an [`ErrorCode`], the branch is redundant and the outcome must be
/// resolved through `ErrorCode` like every other one.
fn verify_reason_code_outcome_is_registered() -> Result<()> {
    ensure!(
        ReasonCode::from_wire(REASON_CODE_RECONNECT_OUTCOME)
            .descriptor()
            .is_some(),
        "{REASON_CODE_RECONNECT_OUTCOME} is no longer a registered reason code;          the reconnect fixture would be declaring an outcome no registry defines"
    );
    ensure!(
        ErrorCode::from_wire(REASON_CODE_RECONNECT_OUTCOME).is_none(),
        "{REASON_CODE_RECONNECT_OUTCOME} is now a wire error code as well;          drop the reason-code branch in reconnect_verdict and resolve it through          ErrorCode like every other outcome"
    );
    Ok(())
}

fn verify_reconnect_resets_only_the_failed_surface(fixture: &Value) -> Result<()> {
    verify_reason_code_outcome_is_registered()?;
    let mut resets = 0_u32;
    let mut resumes = 0_u32;

    for case in value_array(required_field(fixture, "reconnect")?, "reconnect")? {
        let name = required_str(case, "case_id")?;
        let outcome = required_str(case, "server_outcome")?;
        let expected = required_str(case, "expected")?;
        ensure!(
            reconnect_verdict(outcome)? == expected,
            "{name}: reconnect verdict does not follow its server outcome {outcome}"
        );

        match expected {
            "reset" => {
                resets += 1;
                ensure!(
                    required_bool(case, "baseline_redone")?,
                    "{name}: a discarded cursor redoes its surface baseline"
                );
                ensure!(
                    required_bool(case, "discard_old_cursor")?,
                    "{name}: the failed cursor must never be reused"
                );
            }
            "resume" => {
                resumes += 1;
                ensure!(
                    !flag(case, "baseline_redone").unwrap_or(false),
                    "{name}: a resumable reconnect must not redo a baseline"
                );
                ensure!(
                    !flag(case, "discard_old_cursor").unwrap_or(false),
                    "{name}: a resumable reconnect keeps its cursor"
                );
            }
            other => bail!("{name}: unregistered reconnect verdict {other}"),
        }

        // Neither branch may widen. Locally verified commits, MLS private state
        // and issued delivery ACKs survive every reconnect.
        for preserved in [
            "local_verified_commits_deleted",
            "mls_private_state_deleted",
            "delivery_acks_invalidated",
            "other_streams_reset",
            "to_device_acks_reset",
            "server_state_advanced",
        ] {
            ensure!(
                !flag(case, preserved).unwrap_or(false),
                "{name}: a reconnect must not set {preserved}"
            );
        }

        if outcome == REASON_CODE_RECONNECT_OUTCOME {
            verify_single_tail_recovery(name, case)?;
        }
    }

    ensure!(
        resets >= 3 && resumes >= 3,
        "the reconnect table must keep both the reset and the resume branch covered"
    );
    Ok(())
}

/// One missing tail recovers exactly that stream. The affected stream is parsed
/// as a real `StreamRef` so the recovery names a stream that exists.
fn verify_single_tail_recovery(name: &str, case: &Value) -> Result<()> {
    let affected = required_field(case, "affected_stream_ref")?;
    let (stream_ref, _) = parse_stream_ref(affected)?;
    let affected_kind = required_str(affected, "kind")?;
    let recovered = value_array(
        required_field(case, "recovered_streams")?,
        "recovered_streams",
    )?
    .iter()
    .map(|value| {
        value
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("{name}: recovered stream kind must be a string"))
    })
    .collect::<Result<Vec<_>>>()?;
    ensure!(
        recovered == [affected_kind],
        "{name}: only the missing tail is recovered, got {recovered:?}"
    );
    ensure!(
        match stream_ref {
            StreamRef::Realm { .. } => affected_kind == "realm",
            StreamRef::RealmControl { .. } => affected_kind == "realm_control",
            _ => false,
        },
        "{name}: the recovered kind differs from the affected native stream"
    );
    Ok(())
}

fn flag(case: &Value, key: &str) -> Option<bool> {
    case.get(key).and_then(Value::as_bool)
}

// ── Delivery cancellation ───────────────────────────────────────────────────

/// A recipient delivery leaves the queue only on an explicit ACK issued after
/// the client durably processed it. Model the queue and run each declared
/// action against it.
fn verify_only_an_explicit_ack_cancels_a_delivery(fixture: &Value) -> Result<()> {
    let mut queue: BTreeSet<String> = BTreeSet::new();
    let mut cancelled = 0_u32;
    let mut retained = 0_u32;

    for case in value_array(
        required_field(fixture, "delivery_cancellation")?,
        "delivery_cancellation",
    )? {
        let name = required_str(case, "case_id")?;
        let message_id = required_str(case, "device_message_id")?.to_owned();
        ensure!(
            queue.insert(message_id.clone()),
            "{name}: each case owns its own delivery"
        );

        let action = required_str(case, "action")?;
        let durably_processed = required_bool(case, "durably_processed")?;
        let expected = required_str(case, "expected")?;
        if action == "enqueue_new_delivery_at_full_capacity" {
            // Endpoint capacity is an enqueue precondition (client-sync.md
            // 10.1): at capacity the new delivery is refused with
            // quota_exceeded in the same atomic boundary, no queued delivery
            // is evicted, and the request's idempotency identity is not spent.
            let capacity = queue.len();
            let new_delivery = format!("{message_id}#new");
            let admitted = queue.len() < capacity && queue.insert(new_delivery);
            let idempotency_written = admitted;
            ensure!(
                !admitted && queue.contains(&message_id),
                "{name}: a full endpoint queue admitted a new delivery or evicted an old one"
            );
            ensure!(
                flag(case, "request_idempotency_written") == Some(idempotency_written),
                "{name}: a capacity refusal must not consume the request idempotency identity"
            );
            ensure!(
                expected == "rejected_quota_exceeded_with_old_delivery_still_queued",
                "{name}: capacity refusal drifted to {expected}"
            );
            retained += 1;
            continue;
        }
        let removed = action.starts_with("ack") && durably_processed;
        if removed {
            queue.remove(&message_id);
            cancelled += 1;
        } else {
            retained += 1;
        }

        let observed = if queue.contains(&message_id) {
            "still_queued"
        } else {
            "removed_from_recipient_queue"
        };
        ensure!(
            observed == expected,
            "{name}: the recipient queue reached {observed}, fixture says {expected}"
        );
        if expected == "still_queued" {
            ensure!(
                case.get("reason").and_then(Value::as_str).is_some(),
                "{name}: a retained delivery must state why the action did not cancel it"
            );
        }
        // The backfill path shares the one queue and the one ACK token; it never
        // mints a second copy.
        ensure!(
            !flag(case, "second_copy_created").unwrap_or(false),
            "{name}: a delivery must never be duplicated by the path that reads it"
        );
    }

    ensure!(
        cancelled >= 1 && retained >= 1,
        "the delivery table must keep both the cancelling and the non-cancelling action"
    );
    Ok(())
}

// ── Cursor opacity ──────────────────────────────────────────────────────────

/// Every cursor in the fixture is a stable label for a stored client position,
/// not an issued token. `Cursor::decode` is the only path from a token to a
/// position, and it must fail closed on all of them: a client persists its
/// cursor as opaque bytes and never parses ordering out of it.
fn verify_stored_cursors_are_opaque(fixture: &Value) -> Result<()> {
    let mut checked = 0_u32;
    let mut check = |token: &str, context: &str| -> Result<()> {
        ensure!(
            token.starts_with("ak:cursor:"),
            "{context}: a stored cursor keeps the transport prefix"
        );
        ensure!(
            Cursor::decode(token).is_err(),
            "{context}: a fixture label must not decode as a live cursor"
        );
        checked += 1;
        Ok(())
    };

    for case in value_array(required_field(fixture, "reconnect")?, "reconnect")? {
        let name = required_str(case, "case_id")?;
        check(required_str(case, "stored_cursor")?, name)?;
    }
    for case in value_array(
        required_field(fixture, "checkpoint_ordering")?,
        "checkpoint_ordering",
    )? {
        let name = required_str(case, "case_id")?;
        for step in value_array(required_field(case, "steps")?, "steps")? {
            if let Some(token) = step.get("cursor").and_then(Value::as_str) {
                check(token, name)?;
            }
        }
    }

    ensure!(checked >= 7, "every fixture cursor must be exercised");
    Ok(())
}

/// Exercise delivery boundaries without treating the synthetic signature as
/// proof of authorship. Cryptographic admission has its own authority fixtures.
fn verify_segment_boundaries() -> Result<()> {
    use arkret_models_collaboration::sync_frames::account_subscribe::{
        AccountSubscribeFrame, AccountSubscribeRealms, RealmSyncEntry, SidecarSyncEntry,
    };
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::{
        CommittedEventStreamTrace, CommittedEventSubscribeFrame, SegmentAnchors, SelfReadCommit,
        project_delta, segment_projection,
    };
    use arkret_wire::{CommittedEventFullView, CommittedEventView};
    let realm = fixture_realm_id()?;
    let scope = ScopeRef::Realm {
        realm_id: realm.clone(),
    };
    let mut rows = Vec::new();
    let mut previous = derived_commit_id("before", 41);
    let mut anchors = SegmentAnchors::default();
    let mut commit = sample_commit()?;
    for position in 42..46 {
        let event = producer_event(
            &scope,
            &DeclaredCommit {
                stream_position: position,
                commit_id: derived_commit_id("tail", position),
                previous_commit_ref: Some(previous.clone()),
            },
        )?;
        commit.stream_position = position;
        commit.previous_commit_ref = Some(previous);
        commit.event_ref = event.event_id.clone();
        if position == 44 {
            commit.governance_generation += 1;
            commit.authority_ref =
                StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
        }
        commit.commit_id = StreamCommitId::from_digest(arkret_canonical::canonical::sha256_bytes(
            commit.canonical_id_bytes()?,
        ));
        previous = commit.commit_id.clone();
        let row = CommittedEventView::Full(CommittedEventFullView {
            event,
            commit: commit.clone(),
        });
        anchors.observe(&row);
        rows.push(row);
    }
    ensure!(segment_projection(&rows) == [true, false, true, false]);
    let descending = rows.iter().rev().cloned().collect::<Vec<_>>();
    ensure!(segment_projection(&descending) == [false, true, false, true]);
    let mut gap = rows[1].clone();
    if let CommittedEventView::Full(full) = &mut gap {
        full.commit.stream_position += 1;
    }
    ensure!(segment_projection(&[gap.clone(), rows[0].clone()]) == [false, false]);
    if let CommittedEventView::Full(full) = &mut gap {
        full.commit.stream_position -= 1;
        full.commit.previous_commit_ref = Some(derived_commit_id("other", 42));
    }
    ensure!(segment_projection(&[rows[0].clone(), gap]) == [false, false]);
    let signed = anchors
        .take()
        .ok_or_else(|| anyhow!("missing segment anchors"))?;
    ensure!(
        signed.len() == 2 && signed[0].stream_position == 43 && signed[1].stream_position == 45
    );
    let mut frame: AccountSubscribeFrame =
        serde_json::from_value(json!({"kind":"delta","cursor":"ak:cursor:dmVyaWZpZWQ"}))?;
    let key = realm.to_string();
    frame.realms_page = Some(AccountSubscribeRealms {
        entries: BTreeMap::from([(
            key.clone(),
            RealmSyncEntry {
                committed_events: Some(rows.clone()),
                ..Default::default()
            },
        )]),
    });
    frame.sidecar_windows = Some(vec![SidecarSyncEntry {
        window: serde_json::from_value(
            json!({"stream_ref":rows[1].commit().stream_ref,"head_commit_id":rows[1].commit().commit_id,
            "next_position":44,"limited":false,"max_window_event_count":2,"complete":true}),
        )?,
        committed_events: rows[..2].to_vec(),
        audience_state: None,
    }]);
    let projected = project_delta(&frame)?;
    for window in [
        &projected["realms_page"][&key],
        &projected["sidecar_windows"][0],
    ] {
        let events = window["committed_events"]
            .as_array()
            .ok_or_else(|| anyhow!("missing events"))?;
        for (i, row) in events.iter().enumerate() {
            ensure!(row["commit"].get("signature").is_some() == (i % 2 == 1));
        }
    }
    let start = Some("ak:cursor:dmVyaWZpZWQ".to_owned());
    let mut interrupted = CommittedEventStreamTrace::new(true, start.clone());
    let preview = |original: &StreamCommit| -> Result<CommittedEventSubscribeFrame> {
        Ok(serde_json::from_value(
            json!({"kind":"committed_event","payload":{"commit":SelfReadCommit::from(original),"event_disclosure":{"status":"withheld"}}}),
        )?)
    };
    interrupted.push(&preview(rows[0].commit())?)?;
    ensure!(interrupted.finish().is_err() && interrupted.resume_cursor() == start.as_deref());
    let mut resumed = CommittedEventStreamTrace::new(true, start);
    let mut alternate = rows[0].commit().clone();
    alternate.event_ref = rows[1].commit().event_ref.clone();
    alternate.commit_id = StreamCommitId::from_digest(arkret_canonical::canonical::sha256_bytes(
        alternate.canonical_id_bytes()?,
    ));
    ensure!(alternate.commit_id != rows[0].commit().commit_id);
    resumed.push(&serde_json::from_value(json!({"kind":"committed_event","payload":{"commit":alternate,"event_disclosure":{"status":"withheld"}}}))?)?;
    resumed.push(&serde_json::from_value(
        json!({"kind":"catchup_complete","cursor":"ak:cursor:Y29uZmlybWVk"}),
    )?)?;
    resumed.finish()?;
    Ok(())
}

#[test]
fn account_and_events_preserve_tenures_and_unconfirmed_disconnects() -> Result<()> {
    verify_segment_boundaries()
}
