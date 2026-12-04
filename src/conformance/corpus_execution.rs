//! Complete execution of checksum-pinned, selector-driven external corpora.
use std::collections::BTreeSet;
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorpusFileExecution {
    pub path: String,
    pub sha256: String,
    pub selected_case_indices: Vec<usize>,
    pub executed_case_indices: Vec<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorpusExecutionResult {
    pub entrypoint: String,
    pub fixture: String,
    pub covers_vectors: Vec<String>,
    pub corpus_commit: String,
    pub selector: Value,
    pub files: Vec<CorpusFileExecution>,
    pub implementation_artifact_digest: String,
    pub native_passed: usize,
    pub native_failed: usize,
    pub native_ignored: usize,
    pub evidence_manifest: PathBuf,
    pub evidence_digest: String,
}

impl CorpusExecutionResult {
    pub fn executed_case_count(&self) -> usize {
        self.files
            .iter()
            .map(|file| file.executed_case_indices.len())
            .sum()
    }

    /// Corpus rows have file/index identities, not invented named fixture cases.
    pub fn assert_complete_against(&self, fixture: &Value) -> Result<()> {
        ensure!(
            fixture
                .pointer("/runner/entrypoint")
                .and_then(Value::as_str)
                == Some(self.entrypoint.as_str()),
            "corpus entrypoint mismatch"
        );
        ensure!(
            fixture.get("cases").is_none(),
            "a named-case fixture requires its case executor"
        );
        ensure!(
            fixture.pointer("/corpus/commit").and_then(Value::as_str)
                == Some(self.corpus_commit.as_str()),
            "corpus revision mismatch"
        );
        ensure!(
            fixture.get("case_selector") == Some(&self.selector)
                && self.selector.get("run_all_matching_cases") == Some(&Value::Bool(true)),
            "corpus selector mismatch"
        );
        let declared_vectors: Vec<String> =
            serde_json::from_value(fixture["covers_vectors"].clone())?;
        ensure!(
            !self.covers_vectors.is_empty()
                && self.covers_vectors == declared_vectors
                && self.covers_vectors.iter().collect::<BTreeSet<_>>().len()
                    == self.covers_vectors.len(),
            "corpus vector coverage mismatch"
        );
        ensure!(
            self.native_passed > 0 && self.native_failed == 0 && self.native_ignored == 0,
            "corpus native execution is incomplete"
        );
        for digest in [&self.implementation_artifact_digest, &self.evidence_digest] {
            let value = digest
                .strip_prefix("sha256:")
                .context("corpus evidence requires SHA-256 binding")?;
            ensure!(
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    && value.bytes().any(|byte| byte != b'0'),
                "invalid corpus evidence digest"
            );
        }
        let declared = fixture
            .pointer("/corpus/files")
            .and_then(Value::as_array)
            .context("corpus files")?;
        ensure!(
            !declared.is_empty() && declared.len() == self.files.len(),
            "corpus file set is incomplete"
        );
        let mut paths = BTreeSet::new();
        for (expected, actual) in declared.iter().zip(&self.files) {
            ensure!(
                expected["path"].as_str() == Some(actual.path.as_str())
                    && expected["sha256"].as_str() == Some(actual.sha256.as_str())
                    && paths.insert(&actual.path),
                "corpus file identity/digest mismatch"
            );
            ensure!(
                !actual.selected_case_indices.is_empty(),
                "corpus file has no selected cases"
            );
            ensure!(
                actual
                    .selected_case_indices
                    .windows(2)
                    .all(|pair| pair[0] < pair[1]),
                "corpus selected rows are duplicated or unordered"
            );
            ensure!(
                actual.executed_case_indices == actual.selected_case_indices,
                "corpus selected rows were omitted, duplicated or substituted"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn corpus_closure_rejects_missing_duplicate_and_substituted_rows() -> Result<()> {
        let fixture = crate::conformance::load_fixture_value("mls-rfc9420-kat-fixture.json")?;
        let result = CorpusExecutionResult {
            entrypoint: fixture["runner"]["entrypoint"].as_str().unwrap().to_owned(),
            fixture: "mls-rfc9420-kat-fixture.json".into(),
            covers_vectors: serde_json::from_value(fixture["covers_vectors"].clone())?,
            corpus_commit: fixture["corpus"]["commit"].as_str().unwrap().to_owned(),
            selector: fixture["case_selector"].clone(),
            files: fixture["corpus"]["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|file| CorpusFileExecution {
                    path: file["path"].as_str().unwrap().into(),
                    sha256: file["sha256"].as_str().unwrap().into(),
                    selected_case_indices: vec![0, 2],
                    executed_case_indices: vec![0, 2],
                })
                .collect(),
            implementation_artifact_digest: format!("sha256:{}", "ab".repeat(32)),
            native_passed: 5,
            native_failed: 0,
            native_ignored: 0,
            evidence_manifest: PathBuf::from("metadata-gate-only.json"),
            evidence_digest: format!("sha256:{}", "cd".repeat(32)),
        };
        result.assert_complete_against(&fixture)?;
        let mut bad = result.clone();
        bad.files[0].executed_case_indices.pop();
        ensure!(bad.assert_complete_against(&fixture).is_err());
        bad.files[0].executed_case_indices = vec![0, 0];
        ensure!(bad.assert_complete_against(&fixture).is_err());
        bad.files[0].executed_case_indices = vec![0, 1];
        ensure!(bad.assert_complete_against(&fixture).is_err());
        let mut bad = result.clone();
        bad.files.pop();
        ensure!(bad.assert_complete_against(&fixture).is_err());
        let mut bad = result.clone();
        bad.native_ignored = 1;
        ensure!(bad.assert_complete_against(&fixture).is_err());
        let mut bad = result.clone();
        bad.selector["cipher_suite"] = serde_json::json!(2);
        ensure!(bad.assert_complete_against(&fixture).is_err());
        let mut bad = result;
        bad.files[0].sha256 = "00".repeat(32);
        ensure!(bad.assert_complete_against(&fixture).is_err());
        println!(
            "[named-corpus-closure-preflight] missing_duplicate_substitution_digest_selector_ignored_rejected=1 runtime_credit=0"
        );
        Ok(())
    }
}
