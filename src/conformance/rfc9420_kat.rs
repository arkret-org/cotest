//! Run the locked SDK dependency's native primitives, never a reference model.
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

use super::{CorpusExecutionResult, CorpusFileExecution, load_fixture_value, sha256_prefixed};

pub const RFC9420_KAT_ENTRYPOINT: &str = "ak.suite.mls.rfc9420_kat.v1";
const FIXTURE: &str = "mls-rfc9420-kat-fixture.json";

fn sha256_hex(path: &Path) -> Result<String> {
    Ok(sha256_prefixed(&std::fs::read(path)?)[7..].to_owned())
}

pub fn run_rfc9420_kat_suite() -> Result<CorpusExecutionResult> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("Cotest workspace")?;
    let canonical_workspace = workspace.canonicalize()?;
    let artifacts = workspace.join("cotest/artifacts");
    let canonical_artifacts = artifacts.canonicalize()?;
    let adapter = std::env::var_os("COTEST_RFC9420_ADAPTER")
        .context("RFC 9420 requires COTEST_RFC9420_ADAPTER prepared by scripts/rfc9420-kat")?;
    let adapter = std::path::PathBuf::from(adapter);
    ensure!(
        adapter.is_absolute() && adapter.canonicalize()?.starts_with(&canonical_artifacts),
        "RFC component must belong to Cotest artifacts"
    );
    let output = std::env::var_os("COTEST_ARTIFACT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| artifacts.join("rfc9420"));
    ensure!(
        output.is_absolute() && output.starts_with(&artifacts),
        "RFC evidence must belong to Cotest artifacts"
    );
    let ancestor = output
        .ancestors()
        .find(|path| path.exists())
        .context("RFC artifact parent")?;
    ensure!(
        ancestor.canonicalize()?.starts_with(&canonical_artifacts),
        "RFC evidence cannot cross a linked external directory"
    );
    std::fs::create_dir_all(&output)?;
    ensure!(
        output.is_absolute() && output.canonicalize()?.starts_with(&canonical_artifacts),
        "RFC evidence must belong to Cotest artifacts"
    );
    let run = output.join(format!("rfc9420-{}", uuid::Uuid::now_v7()));
    let fixture = load_fixture_value(FIXTURE)?;
    let native_fixture: Value = serde_json::from_slice(&std::fs::read(
        workspace
            .join("arkret-spec/spec/v1/artifacts/fixtures")
            .join(FIXTURE),
    )?)?;
    ensure!(
        fixture == native_fixture,
        "RFC registration and native consumer use different fixtures"
    );
    ensure!(
        fixture["case_selector"]
            == serde_json::json!({"cipher_suite":1,"cipher_suite_hex":"0x0001","run_all_matching_cases":true})
    );
    let python = std::env::var_os("COTEST_PYTHON_BIN").unwrap_or_else(|| "python".into());
    let command = Command::new(python)
        .arg("-B")
        .arg(workspace.join("cotest/scripts/rfc9420-kat/run-prepared.py"))
        .arg(workspace)
        .arg(&adapter)
        .arg(&run)
        .output()?;
    ensure!(
        command.status.success(),
        "native RFC 9420 consumer failed; artifacts={} stderr={}",
        run.display(),
        String::from_utf8_lossy(&command.stderr)
    );
    let manifest_path = run.join("verified-rfc9420.json");
    let manifest_bytes = std::fs::read(&manifest_path)?;
    let receipt: Value = serde_json::from_slice(&manifest_bytes)?;
    ensure!(
        receipt["scope"] == "rfc9420_mti_fixed_corpus_only"
            && receipt["entrypoint"] == RFC9420_KAT_ENTRYPOINT
            && receipt["fixture"] == FIXTURE
    );
    ensure!(
        receipt["sdk_claim_issued"] == false
            && receipt["cipher_suite"] == 1
            && receipt["misplaced_group_context_extension_refused"] == true
    );
    for (name, expected) in receipt["files"]
        .as_object()
        .context("native RFC file bindings")?
    {
        let path = Path::new(name).canonicalize()?;
        ensure!(
            path.starts_with(&canonical_workspace),
            "RFC receipt names an external file"
        );
        ensure!(
            sha256_hex(&path)? == expected.as_str().context("RFC file digest")?,
            "RFC retained evidence changed: {name}"
        );
    }
    let corpus_commit = fixture["corpus"]["commit"]
        .as_str()
        .context("RFC corpus commit")?;
    let corpus = adapter
        .parent()
        .context("corpus cache parent")?
        .join("corpus")
        .join(corpus_commit);
    let mut actual_rows: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for case in receipt["executed_cases"]
        .as_array()
        .context("RFC executed rows")?
    {
        let case = case.as_str().context("RFC row identity")?;
        let (file, index) = case.rsplit_once(':').context("RFC file/index identity")?;
        actual_rows
            .entry(file.to_owned())
            .or_default()
            .push(index.parse()?);
    }
    let mut files = Vec::new();
    for declared in fixture["corpus"]["files"]
        .as_array()
        .context("RFC declared files")?
    {
        let name = declared["path"].as_str().context("RFC corpus filename")?;
        ensure!(Path::new(name).file_name().and_then(|name| name.to_str()) == Some(name));
        let path = corpus.join(name);
        let expected_sha256 = declared["sha256"].as_str().context("RFC corpus checksum")?;
        ensure!(
            sha256_hex(&path)? == expected_sha256,
            "RFC file checksum mismatch before parse"
        );
        let rows: Vec<Value> = serde_json::from_slice(&std::fs::read(&path)?)?;
        let mut selected = Vec::new();
        for (index, row) in rows.iter().enumerate() {
            let suite = if name == "messages.json" {
                // Inventory selection only. The native consumer independently
                // decodes the complete KeyPackage using the production codec.
                let packet = hex::decode(
                    row["mls_key_package"]
                        .as_str()
                        .context("message suite source")?,
                )?;
                ensure!(packet.len() >= 8 && packet[..6] == [0, 1, 0, 5, 0, 1]);
                u16::from_be_bytes([packet[6], packet[7]]) as u64
            } else {
                row["cipher_suite"].as_u64().context("RFC suite selector")?
            };
            if suite == 1 {
                selected.push(index);
            }
        }
        let mut executed = actual_rows
            .remove(name)
            .context("RFC selected file was not executed")?;
        executed.sort_unstable();
        ensure!(receipt["corpus_files"][name]["sha256"] == expected_sha256);
        ensure!(
            receipt["corpus_files"][name]["selected_case_indices"]
                == serde_json::to_value(&selected)?
        );
        files.push(CorpusFileExecution {
            path: name.into(),
            sha256: expected_sha256.into(),
            selected_case_indices: selected,
            executed_case_indices: executed,
        });
    }
    ensure!(
        actual_rows.is_empty(),
        "RFC execution names an unregistered corpus file"
    );
    let result = CorpusExecutionResult {
        entrypoint: RFC9420_KAT_ENTRYPOINT.into(),
        fixture: FIXTURE.into(),
        covers_vectors: serde_json::from_value(receipt["covers_vectors"].clone())?,
        corpus_commit: receipt["corpus_commit"]
            .as_str()
            .context("executed corpus revision")?
            .into(),
        selector: fixture["case_selector"].clone(),
        files,
        implementation_artifact_digest: receipt["implementation_artifact_digest"]
            .as_str()
            .context("native implementation digest")?
            .into(),
        native_passed: receipt["native_passed"]
            .as_u64()
            .context("native passed")?
            .try_into()?,
        native_failed: receipt["native_failed"]
            .as_u64()
            .context("native failed")?
            .try_into()?,
        native_ignored: receipt["native_ignored"]
            .as_u64()
            .context("native ignored")?
            .try_into()?,
        evidence_digest: sha256_prefixed(&manifest_bytes),
        evidence_manifest: manifest_path,
    };
    ensure!(
        result.native_passed == 5
            && receipt["matching_case_count"].as_u64() == Some(result.executed_case_count() as u64)
    );
    result.assert_complete_against(&fixture)?;
    println!(
        "[native-rfc9420-consumer] files={} corpus_cases={} native_passed=5 native_failed=0 native_ignored=0 evidence={}",
        result.files.len(),
        result.executed_case_count(),
        result.evidence_manifest.display()
    );
    Ok(result)
}
