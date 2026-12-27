//! Contract checks for protocol edge cases. These checks never issue production
//! CaseRefs. The common runner has already executed and reconciled every /cases row.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use cotest_suite_evidence::resolve_evidence;
use serde_json::{Value, json};

const ERASURE: &str = "ak.vector.federation.erasure_receipt_convergence.v1";

// Each tuple identifies the exact reviewed decision and all its conjunctive inputs.
const BINDINGS: &[(&str, &str, &str, &[&str])] = &[
    (
        "AK-NC-007",
        "ak.vector.scalability.content_encoding_forbidden.v1",
        "content_encoding_rejected_before_body_read",
        &[
            "/cases/@case_id=content_encoding_forbidden_pre_body",
            "/pre_dispatch_problems/@case_id=unsupported_content_encoding/error_code",
        ],
    ),
    (
        "AK-NC-007",
        "ak.vector.scalability.http_body_preparse_limit.v1",
        "wire_body_stream_limit_enforced_before_json_parse",
        &["/cases/@case_id=http_body_preparse_stream_limit"],
    ),
    (
        "AK-NC-007",
        "ak.vector.scalability.operation_body_size_limit.v1",
        "canonical_operation_body_eight_mib_ceiling",
        &["/cases/@case_id=operation_body_canonical_limit"],
    ),
    (
        "AK-NC-007",
        "ak.vector.scalability.http_header_limits.v1",
        "single_header_aggregate_header_and_path_bounds",
        &["/cases/@case_id=http_header_and_path_bounds"],
    ),
    (
        "AK-NC-019",
        "ak.vector.patch.path_grammar_bounds.v1",
        "patch_path_snake_case_segment_and_byte_bounds",
        &["/cases/@case_id=patch_path_grammar_and_bounds"],
    ),
    (
        "AK-NC-136",
        ERASURE,
        "signed_peer_manifest_and_origin_lower_bound",
        &[
            "/erasure_propagation/home_snapshot/proof_context",
            "/erasure_propagation/home_snapshot/mutations",
            "/erasure_propagation/home_snapshot/status_gap_recovery",
        ],
    ),
    (
        "AK-NC-136",
        ERASURE,
        "empty_boundary_receipt_mutual_exclusion",
        &[
            "/erasure_propagation/empty_manifest/receipt",
            "/erasure_propagation/empty_manifest/forbidden",
        ],
    ),
    (
        "AK-NC-136",
        ERASURE,
        "multi_boundary_and_legal_hold_single_successor",
        &[
            "/erasure_propagation/multi_boundary/manifest",
            "/erasure_propagation/multi_boundary/arrival_orders",
            "/erasure_propagation/multi_boundary/states",
        ],
    ),
    (
        "AK-NC-136",
        ERASURE,
        "governance_handoff_feedback_rerouting",
        &[
            "/erasure_propagation/delivery/governance_handoff",
            "/erasure_propagation/delivery/transitions",
        ],
    ),
];

// The Python fixture case runner covers transport and Patch observations, but
// pre-dispatch and propagation evidence resides outside /cases. Run the owning
// contract tests by name rather than counting successful pointer resolution.
const CONTRACTS: &[&str] = &[
    "tools.tests.contracts.test_http_admission_and_continuation.AdmissionContracts.test_pre_dispatch_error_projection",
    "tools.tests.contracts.test_federation_and_replication_contracts.GenesisEndpointDeliveryTests.test_signed_erasure_snapshot_pages",
    "tools.tests.contracts.test_federation_and_replication_contracts.GenesisEndpointDeliveryTests.test_account_erasure_inflight_and_historical_status_gap_resolution",
    "tools.tests.contracts.test_federation_and_replication_contracts.GenesisEndpointDeliveryTests.test_signed_empty_manifest_is_private_evidence",
    "tools.tests.contracts.test_problem_dispatch.DispatchContracts.test_account_snapshot_seal_and_early_feedback",
    "tools.tests.contracts.test_problem_dispatch.DispatchContracts.test_fenced_empty_peer_feedback",
    "tools.tests.contracts.test_problem_dispatch.DispatchContracts.test_manifest_and_hold_ordering",
    "tools.tests.contracts.test_problem_dispatch.DispatchContracts.test_erasure_authority_and_propagation",
    "tools.tests.contracts.test_refresh_and_delivery.ErasureDeliveryContracts.test_delivery_faults_keep_original_and_terminal_execution",
    "tools.tests.contracts.test_refresh_and_delivery.ErasureDeliveryContracts.test_event_erasure_feedback_across_governance_handoff",
];

fn validate_bindings(doc: &Value) -> Result<()> {
    let entries = doc["security_evidence"]
        .as_array()
        .context("no edge security evidence")?;
    let vectors = doc["covers_vectors"]
        .as_array()
        .context("no edge vectors")?;
    for &(clause, vector, id, refs) in BINDINGS {
        ensure!(
            vectors.iter().filter(|v| **v == vector).count() == 1,
            "unregistered or ambiguous {vector}"
        );
        let mut rows = entries.iter().filter(|row| row["vector"] == vector);
        let row = rows.next().context("missing edge security vector")?;
        ensure!(
            rows.next().is_none() && row["clause_id"] == clause,
            "ambiguous or mismatched {vector}"
        );
        let points = row["decision_points"]
            .as_array()
            .context("missing decision points")?;
        ensure!(
            points.len() == BINDINGS.iter().filter(|b| b.1 == vector).count(),
            "unreviewed decision in {vector}"
        );
        let point = points
            .iter()
            .find(|p| p["id"] == id)
            .context("missing edge decision")?;
        let paths = point["evidence"]
            .as_array()
            .context("missing edge evidence")?;
        ensure!(
            paths.len() == refs.len() && refs.iter().all(|path| paths.iter().any(|p| p == *path)),
            "changed references for {clause}/{id}"
        );
        for path in refs {
            let evidence =
                resolve_evidence(doc, path).context("missing or ambiguous edge evidence")?;
            ensure!(!evidence.is_null(), "null evidence at {path}");
            if path.starts_with("/cases/") {
                ensure!(evidence["vector"] == vector, "wrong case vector at {path}");
            }
        }
    }
    validate_boundaries(doc)
}

fn validate_boundaries(doc: &Value) -> Result<()> {
    let inputs = |case: &str| {
        resolve_evidence(doc, &format!("/cases/@case_id={case}/given"))
            .context("missing edge sample")
    };
    let mib = 1024 * 1024;
    ensure!(
        inputs("content_encoding_forbidden_pre_body")?["content_encodings"]
            == json!([null, "gzip", "br", "identity"])
    );
    let wire = inputs("http_body_preparse_stream_limit")?;
    let limit = 16 * mib;
    ensure!(
        wire["wire_limit_bytes"] == limit
            && wire["samples"] == json!([[limit, 1024], [limit + 1, limit + 1], [limit + 1, 2]])
    );
    let operation = inputs("operation_body_canonical_limit")?;
    let limit = 8 * mib;
    ensure!(
        operation["canonical_limit_bytes"] == limit
            && operation["canonical_sizes"] == json!([limit - 1, limit, limit + 1])
    );
    let http = inputs("http_header_and_path_bounds")?;
    ensure!(
        http["single_header_limit_bytes"] == 8192 && http["aggregate_header_limit_bytes"] == 32768
    );
    ensure!(
        http["samples"]
            == json!([
                [8192, 32768, 8192],
                [8193, 16384, 512],
                [4096, 32769, 512],
                [1024, 4096, 8193]
            ])
    );
    let patch = inputs("patch_path_grammar_and_bounds")?;
    let paths = patch["paths"].as_array().context("missing patch paths")?;
    let paths = paths
        .iter()
        .map(|v| v.as_str().context("non-string Patch path"))
        .collect::<Result<Vec<_>>>()?;
    let [valid, long, deep, selector] = paths.as_slice() else {
        anyhow::bail!("incomplete Patch samples")
    };
    ensure!(valid.len() == 1024 && valid.split('.').count() == 16);
    ensure!(long.len() == 1025 && long.split('.').count() == 16);
    ensure!(deep.len() <= 1024 && deep.split('.').count() == 17 && selector.contains('['));
    let snapshot = &doc["erasure_propagation"]["home_snapshot"];
    let mutations = snapshot["mutations"]
        .as_array()
        .context("missing snapshot mutations")?;
    let reviewed = [
        "missing_page",
        "duplicate_page",
        "swapped_pages",
        "substitution",
        "mixed_manifests",
        "mixed_receipt_digests",
        "wrong_record",
        "changed_signature",
        "changed_lower_bound",
        "intermediate_only",
    ];
    ensure!(
        mutations.len() == reviewed.len()
            && reviewed
                .iter()
                .all(|name| mutations.iter().any(|v| v == *name))
    );
    Ok(())
}

pub(super) fn check(doc: &Value, spec: &Path, python: &OsStr) -> Result<()> {
    validate_bindings(doc)?;
    let output = Command::new(python)
        .args(["-B", "-m", "unittest", "-v"])
        .args(CONTRACTS)
        .env("NO_COLOR", "1")
        .current_dir(spec)
        .output()?;
    let report = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "protocol edge reference checks failed: {report}"
    );
    check_executions(&report)
}

fn check_executions(report: &str) -> Result<()> {
    let passed = report
        .lines()
        .filter_map(|line| {
            line.strip_suffix(") ... ok")?
                .split_once(" (")
                .map(|(_, name)| name)
        })
        .collect::<Vec<_>>();
    ensure!(
        passed.len() == CONTRACTS.len()
            && passed.into_iter().collect::<BTreeSet<_>>() == CONTRACTS.iter().copied().collect(),
        "missing, repeated, or skipped protocol edge contract: {report}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_preflight_protocol_edge_evidence_is_conjunctive() -> Result<()> {
        let fixture = super::super::super::load_fixture_value("protocol-edge-cases-fixture.json")?;
        validate_bindings(&fixture)?;
        for &(_, vector, id, refs) in BINDINGS {
            for path in refs {
                let mut broken = fixture.clone();
                let row = broken["security_evidence"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|e| e["vector"] == vector)
                    .unwrap();
                let point = row["decision_points"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|p| p["id"] == id)
                    .unwrap();
                point["evidence"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|p| p != *path);
                ensure!(validate_bindings(&broken).is_err(), "ignored {path}");
            }
        }
        for (id, key) in [
            ("content_encoding_forbidden_pre_body", "content_encodings"),
            ("http_body_preparse_stream_limit", "wire_limit_bytes"),
            ("operation_body_canonical_limit", "canonical_sizes"),
            ("http_header_and_path_bounds", "samples"),
            ("patch_path_grammar_and_bounds", "paths"),
        ] {
            let mut broken = fixture.clone();
            let row = broken["cases"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|r| r["case_id"] == id)
                .unwrap();
            row["given"][key] = Value::Null;
            ensure!(validate_bindings(&broken).is_err(), "missing {key}");
        }
        let mut broken = fixture;
        broken["erasure_propagation"]["home_snapshot"]["mutations"]
            .as_array_mut()
            .unwrap()
            .pop();
        ensure!(validate_bindings(&broken).is_err());
        Ok(())
    }

    #[test]
    fn named_preflight_protocol_edge_skips_never_count() -> Result<()> {
        let report = CONTRACTS
            .iter()
            .map(|id| format!("test ({id}) ... ok"))
            .collect::<Vec<_>>()
            .join("\n");
        check_executions(&report)?;
        ensure!(check_executions(&report.replacen(" ... ok", " ... skipped", 1)).is_err());
        ensure!(check_executions(&report.replace(CONTRACTS[0], CONTRACTS[1])).is_err());
        Ok(())
    }
}
