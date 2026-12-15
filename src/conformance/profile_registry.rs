//! Cotest profile gate registry.
//!
//! Loads `arkret/spec/v1/artifacts/profiles/conformance-profiles.json` at
//! runtime and produces a per-profile/per-vector-group gate report.
//!
//! Anti-false-green rule (`sovereign-deployment.md` §11, `artifacts/README.md` §1.1):
//! Static fixture existence MUST NEVER yield [`ProfileGateStatus::Certified`].
//! [`build_profile_gate_report`] reports wired suites with no execution
//! evidence as [`ProfileGateStatus::Unverified`] and missing suites/fixtures as
//! [`ProfileGateStatus::Skipped`]. Only [`execute_profile_gate_report`] (or
//! [`build_profile_gate_report_with_evidence`] given real runner outcomes) may
//! emit [`ProfileGateStatus::Certified`], and only when every required suite
//! for that vector group is wired, its fixture resolves, and its execution
//! returned `Ok(())`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Result, anyhow, bail};
use serde::Serialize;
use serde_json::Value;

use super::{
    load_artifact_json, local_fixture_path, required_str, spec_artifacts_root, string_array_field,
};

/// Status reported by the profile gate for one vector group or profile id.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileGateStatus {
    /// Every required suite is wired, its fixture resolved, and real execution
    /// evidence proved all required suites passed.
    Certified,
    /// Every required suite and fixture is wired, but no execution evidence has
    /// been supplied yet (static/offline inspection never certifies).
    Unverified,
    /// At least one required suite executed and returned an error.
    Failed,
    /// The profile is acknowledged but the harness cannot drive it in
    /// offline-only mode (`default_unsupported_behavior`).
    Unsupported,
    /// A required suite or fixture is declared in the spec but has no wired
    /// runner or fixture file yet. Treated as skipped (NOT passing).
    Skipped,
    /// A required suite is wired but explicitly marked TODO / not implemented.
    NotImplemented,
}

impl ProfileGateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ProfileGateStatus::Certified => "certified",
            ProfileGateStatus::Unverified => "unverified",
            ProfileGateStatus::Failed => "failed",
            ProfileGateStatus::Unsupported => "unsupported",
            ProfileGateStatus::Skipped => "skipped",
            ProfileGateStatus::NotImplemented => "not_implemented",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileGateEntry {
    pub profile_id: String,
    pub status: String,
    pub category: String,
    pub required_suites: Vec<String>,
    pub missing_suites: Vec<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileGateReport {
    pub schema: String,
    pub entries: Vec<ProfileGateEntry>,
}

/// Vector groups declared in `conformance-profiles.json#vector_groups` that
/// cotest MUST gate explicitly.
const REQUIRED_VECTOR_GROUPS: &[&str] = &[
    "ak.vector_group.authority_commit.v1",
    "ak.vector_group.discovery.v1",
    "ak.vector_group.error_code_registry_coverage.v1",
    "ak.vector_group.event_kind_payload_coverage.v1",
    "ak.vector_group.operation_registry_coverage.v1",
    "ak.vector_group.redaction.v1",
    "ak.vector_group.security_transaction.v1",
];

/// Implementation profiles that cotest emits explicit manifest entries for.
/// The offline harness does not drive every required event_kind/operation
/// against a live server, so they default to `unsupported` per the spec's
/// `default_unsupported_behavior` rather than being silently dropped.
const NEW_IMPLEMENTATION_PROFILES: &[&str] = &["ak.profile.directory_service.v1"];

#[derive(Clone, Copy)]
enum FixtureOrigin {
    Spec(&'static str),
    Local(&'static str),
}

impl FixtureOrigin {
    fn file_name(self) -> &'static str {
        match self {
            Self::Spec(name) | Self::Local(name) => name,
        }
    }

    fn resolve_path(self) -> PathBuf {
        match self {
            Self::Spec(name) => spec_artifacts_root().join("fixtures").join(name),
            Self::Local(name) => local_fixture_path(name),
        }
    }
}

#[derive(Clone, Copy)]
struct RegisteredSuite {
    fixture: FixtureOrigin,
    run: fn() -> Result<()>,
}

fn suite_registry() -> BTreeMap<&'static str, RegisteredSuite> {
    let mut map = BTreeMap::new();
    map.insert(
        "discovery_profile_fixture",
        RegisteredSuite {
            fixture: FixtureOrigin::Spec("discovery-profile-fixture.json"),
            run: super::run_discovery_profile_fixture_suite,
        },
    );
    map.insert(
        "event_kind_payload_coverage_fixture",
        RegisteredSuite {
            fixture: FixtureOrigin::Spec("event-kind-payload-coverage-fixture.json"),
            run: super::run_event_kind_payload_coverage_fixture_suite,
        },
    );
    map.insert(
        "security_transaction_resilience",
        RegisteredSuite {
            fixture: FixtureOrigin::Spec("security-transaction-resilience-fixture.json"),
            run: super::run_security_transaction_resilience_joint_gate,
        },
    );
    map.insert(
        "authority_commit",
        RegisteredSuite {
            fixture: FixtureOrigin::Spec("authority-commit-fixture.json"),
            run: super::run_authority_commit_suite,
        },
    );
    map.insert(
        "redaction_fixture",
        RegisteredSuite {
            fixture: FixtureOrigin::Spec("redaction-fixture.json"),
            run: super::run_redaction_fixture_suite,
        },
    );
    map.insert(
        "security_negative_profile",
        RegisteredSuite {
            fixture: FixtureOrigin::Local("security-negative-profile-fixture.json"),
            run: super::run_security_negative_profile_suite,
        },
    );
    map
}

fn fixture_fallback_suite(fixture: &str) -> Option<&'static str> {
    match fixture {
        "authority-commit-fixture.json" => Some("authority_commit"),
        "redaction-fixture.json" => Some("redaction_fixture"),
        _ => None,
    }
}

/// Inspect the profile gate without executing suites.
///
/// Because no runner execution occurred, this function MUST NEVER return
/// [`ProfileGateStatus::Certified`]: wired groups are emitted as
/// [`ProfileGateStatus::Unverified`] and unwired/missing ones as
/// [`ProfileGateStatus::Skipped`].
pub fn build_profile_gate_report() -> Result<ProfileGateReport> {
    build_profile_gate_report_with_evidence(None)
}

/// Execute every wired vector-group runner and produce an evidence-backed
/// [`ProfileGateReport`]. Only suites whose execution actually returned `Ok(())`
/// contribute toward [`ProfileGateStatus::Certified`].
pub fn execute_profile_gate_report() -> Result<ProfileGateReport> {
    let registry = suite_registry();
    let mut results = BTreeMap::new();
    for (suite_id, registered) in &registry {
        let outcome = if registered.fixture.resolve_path().is_file() {
            (registered.run)().map_err(|err| format!("{err:#}"))
        } else {
            Err(format!(
                "fixture_missing: {}",
                registered.fixture.file_name()
            ))
        };
        results.insert((*suite_id).to_owned(), outcome);
    }
    build_profile_gate_report_with_evidence(Some(&results))
}

/// Build the profile gate report using supplied suite execution results
/// (`suite_id -> Ok(()) | Err(message)`). Groups with no supplied execution
/// result for a required suite are marked [`ProfileGateStatus::Unverified`],
/// never `Certified`.
pub fn build_profile_gate_report_with_evidence(
    suite_results: Option<&BTreeMap<String, std::result::Result<(), String>>>,
) -> Result<ProfileGateReport> {
    let profiles = load_artifact_json("profiles/conformance-profiles.json")?;
    let declared_vector_groups: BTreeSet<String> = string_array_field(&profiles, "vector_groups")?
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let vector_group_requirements = profiles
        .get("vector_group_requirements")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("conformance-profiles missing vector_group_requirements"))?;
    let profile_requirements = profiles
        .get("profile_requirements")
        .and_then(Value::as_object)
        .ok_or_else(|| anyhow!("conformance-profiles missing profile_requirements"))?;

    let registry = suite_registry();
    let mut entries = Vec::new();

    for group_id in REQUIRED_VECTOR_GROUPS {
        if !declared_vector_groups.contains(*group_id) {
            bail!(
                "vector group {group_id} not declared in vector_groups[] (spec drift); \
                 cotest gate cannot validate a group that is no longer published"
            );
        }
        let requirement = vector_group_requirements
            .get(*group_id)
            .ok_or_else(|| anyhow!("vector group {group_id} missing vector_group_requirements"))?;

        let mut required_pairs: Vec<(String, Option<String>)> = Vec::new();
        if let Some(suite_items) = requirement
            .get("required_runner_suites")
            .and_then(Value::as_array)
        {
            for item in suite_items {
                let suite = required_str(item, "suite")?;
                let fixture = item
                    .get("artifact_fixture")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                required_pairs.push((suite.to_owned(), fixture));
            }
        }
        if required_pairs.is_empty() {
            for fixture in string_array_field(requirement, "required_fixtures")? {
                if let Some(suite) = fixture_fallback_suite(fixture) {
                    required_pairs.push((suite.to_owned(), Some(fixture.to_owned())));
                } else {
                    required_pairs.push((format!("fixture:{fixture}"), Some(fixture.to_owned())));
                }
            }
        }
        if required_pairs.is_empty() {
            bail!(
                "vector group {group_id} declares neither required_runner_suites nor required_fixtures"
            );
        }

        let mut required = Vec::new();
        let mut missing = Vec::new();
        let mut failed = Vec::new();
        let mut unverified = Vec::new();

        for (suite, expected_fixture) in &required_pairs {
            required.push(suite.clone());
            match registry.get(suite.as_str()) {
                Some(registered) => {
                    let path = registered.fixture.resolve_path();
                    if !path.is_file() {
                        missing.push(format!("{suite}:fixture_missing"));
                        continue;
                    }
                    if let Some(expected_name) = expected_fixture
                        && registered.fixture.file_name() != expected_name
                    {
                        missing.push(format!(
                            "{suite}:fixture_mismatch(expected={expected_name},actual={})",
                            registered.fixture.file_name()
                        ));
                        continue;
                    }
                    match suite_results.and_then(|map| map.get(suite.as_str())) {
                        Some(Ok(())) => {}
                        Some(Err(err)) => failed.push(format!("{suite}:{err}")),
                        None => unverified.push(suite.clone()),
                    }
                }
                None => missing.push(suite.clone()),
            }
        }

        let (status, reason) = if !missing.is_empty() {
            (
                ProfileGateStatus::Skipped,
                Some(format!("suite_not_implemented: {}", missing.join(","))),
            )
        } else if !failed.is_empty() {
            (
                ProfileGateStatus::Failed,
                Some(format!("suite_execution_failed: {}", failed.join("; "))),
            )
        } else if !unverified.is_empty() {
            (
                ProfileGateStatus::Unverified,
                Some(format!(
                    "execution_evidence_required: {}",
                    unverified.join(",")
                )),
            )
        } else {
            (ProfileGateStatus::Certified, None)
        };

        entries.push(ProfileGateEntry {
            profile_id: (*group_id).to_owned(),
            status: status.as_str().to_owned(),
            category: "vector_group".to_owned(),
            required_suites: required,
            missing_suites: missing,
            reason,
        });
    }

    let declared_impl_profiles: BTreeSet<String> =
        collect_declared_implementation_profiles(&profiles)?;
    for profile_id in NEW_IMPLEMENTATION_PROFILES {
        if !declared_impl_profiles.contains(*profile_id) {
            bail!(
                "implementation profile {profile_id} not declared in any implementation_profiles / \
                 deployment_profiles catalog (spec drift)"
            );
        }
        if !profile_requirements.contains_key(*profile_id) {
            bail!(
                "implementation profile {profile_id} missing profile_requirements; \
                 cotest cannot emit a manifest entry for an undeclared profile"
            );
        }
        entries.push(ProfileGateEntry {
            profile_id: (*profile_id).to_owned(),
            status: ProfileGateStatus::Unsupported.as_str().to_owned(),
            category: "implementation_profile".to_owned(),
            required_suites: Vec::new(),
            missing_suites: Vec::new(),
            reason: Some(format!(
                "profile_id={profile_id}: default_unsupported_behavior — cotest offline harness \
                 cannot drive a full live-server surface for this profile"
            )),
        });
    }
    let report = ProfileGateReport {
        schema: "ak.cotest.profile_gate_report.v1".to_owned(),
        entries,
    };
    Ok(report)
}

/// Markdown rendering of the gate report for inclusion in the certification
/// rollup. One row per profile id with status.
pub fn render_profile_gate_report_markdown(report: &ProfileGateReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(128 + report.entries.len() * 96);
    out.push_str("| profile_id | category | status | reason |\n| --- | --- | --- | --- |\n");
    for entry in &report.entries {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            entry.profile_id,
            entry.category,
            entry.status,
            entry.reason.as_deref().unwrap_or("")
        );
    }
    out
}

/// JSON rendering of the gate report.
pub fn render_profile_gate_report_json(report: &ProfileGateReport) -> Result<String> {
    serde_json::to_string_pretty(report).map_err(Into::into)
}

fn collect_declared_implementation_profiles(profiles: &Value) -> Result<BTreeSet<String>> {
    let mut declared = BTreeSet::new();
    for field in [
        "implementation_profiles",
        "deployment_profiles",
        "hardening_profiles",
        "identity_extension_profiles",
        "constraint_extension_profiles",
        "lattice_extension_profiles",
        "interop_compat_profiles",
        "encoding_extension_profiles",
        "hash_extension_profiles",
        "signature_extension_profiles",
        "mls_ciphersuite_extension_profiles",
        "kem_extension_profiles",
    ] {
        for profile in string_array_field(profiles, field)? {
            declared.insert(profile.to_owned());
        }
    }
    for field in [
        "e2ee_hardening",
        "federation_hardening",
        "privacy_hardening",
        "mimi_interop",
    ] {
        if let Some(array) = profiles.get(field).and_then(Value::as_array) {
            for entry in array {
                if let Some(profile) = entry.as_str()
                    && profile.starts_with("ak.profile.")
                {
                    declared.insert(profile.to_owned());
                }
            }
        }
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_report_never_marks_any_profile_certified() -> Result<()> {
        let report = build_profile_gate_report()?;
        assert!(!report.entries.is_empty());
        assert!(
            !report
                .entries
                .iter()
                .any(|entry| entry.status == ProfileGateStatus::Certified.as_str()),
            "static gate report must never emit Certified without execution evidence: {report:#?}"
        );
        let discovery = report
            .entries
            .iter()
            .find(|entry| entry.profile_id == "ak.vector_group.discovery.v1")
            .expect("discovery group");
        assert_eq!(discovery.status, ProfileGateStatus::Unverified.as_str());
        assert!(discovery.missing_suites.is_empty());
        Ok(())
    }

    #[test]
    fn evidence_report_marks_failed_and_certified_only_from_execution() -> Result<()> {
        let mut results = BTreeMap::new();
        results.insert(
            "discovery_profile_fixture".to_owned(),
            Err("simulated assertion failure".to_owned()),
        );
        results.insert("authority_commit".to_owned(), Ok(()));
        let report = build_profile_gate_report_with_evidence(Some(&results))?;
        let discovery = report
            .entries
            .iter()
            .find(|entry| entry.profile_id == "ak.vector_group.discovery.v1")
            .expect("discovery group");
        assert_eq!(discovery.status, ProfileGateStatus::Failed.as_str());
        let authority = report
            .entries
            .iter()
            .find(|entry| entry.profile_id == "ak.vector_group.authority_commit.v1")
            .expect("authority_commit group");
        assert_eq!(authority.status, ProfileGateStatus::Certified.as_str());
        let coverage = report
            .entries
            .iter()
            .find(|entry| entry.profile_id == "ak.vector_group.operation_registry_coverage.v1")
            .expect("operation_registry_coverage group");
        assert_eq!(coverage.status, ProfileGateStatus::Skipped.as_str());
        Ok(())
    }

    #[test]
    fn executed_gate_report_certifies_wired_passing_groups_and_keeps_unwired_skipped() -> Result<()>
    {
        let report = execute_profile_gate_report()?;
        for group_id in [
            "ak.vector_group.authority_commit.v1",
            "ak.vector_group.discovery.v1",
            "ak.vector_group.event_kind_payload_coverage.v1",
            "ak.vector_group.redaction.v1",
            "ak.vector_group.security_transaction.v1",
        ] {
            let entry = report
                .entries
                .iter()
                .find(|entry| entry.profile_id == group_id)
                .unwrap_or_else(|| panic!("missing {group_id}"));
            assert_eq!(
                entry.status,
                ProfileGateStatus::Certified.as_str(),
                "expected {group_id} certified after real execution: {entry:#?}"
            );
        }
        Ok(())
    }
}
