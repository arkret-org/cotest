//! Registry coverage is reported independently of runtime assertions.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

fn strings<'a>(value: &'a Value, key: &str) -> Result<impl Iterator<Item = &'a str>> {
    let rows = value[key].as_array().context("expected string array")?;
    ensure!(
        rows.iter().all(Value::is_string),
        "{key}: non-string reference"
    );
    Ok(rows.iter().filter_map(Value::as_str))
}

#[test]
fn all_published_runner_kinds_and_active_vector_sources_resolve() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../arkret/spec/v1/artifacts");
    let load =
        |path: &str| -> Result<Value> { Ok(serde_json::from_slice(&fs::read(root.join(path))?)?) };
    let registry = load("registry/vector-registry.json")?;
    let mut kinds = BTreeMap::new();
    for item in registry["runner_kinds"]
        .as_array()
        .context("runner kinds")?
    {
        let kind = item["kind"].as_str().context("runner kind")?;
        ensure!(item["execution_status"] == "contract_published", "{kind}");
        ensure!(
            item["owner"].as_str().is_some_and(|s| !s.is_empty()),
            "{kind}"
        );
        ensure!(kinds.insert(kind, 0usize).is_none(), "duplicate {kind}");
    }
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(root.join("fixtures"))? {
        let entry = entry?;
        if entry.path().extension().is_none_or(|ext| ext != "json") {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid filename"))?;
        let path = format!("spec/v1/artifacts/fixtures/{name}");
        ensure!(files.insert(path.clone()), "{path}");
        let fixture = load(&format!("fixtures/{name}"))?;
        let kind = fixture["runner"]["kind"]
            .as_str()
            .context("fixture runner")?;
        *kinds
            .get_mut(kind)
            .with_context(|| format!("{path}: unknown {kind}"))? += 1;
    }
    let mut active = BTreeSet::new();
    for row in registry["vectors"].as_array().context("vectors")? {
        if row["status"] != "active" {
            continue;
        }
        let id = row["vector_id"].as_str().context("vector id")?;
        ensure!(active.insert(id), "duplicate {id}");
        let mut matches = 0;
        for path in
            strings(row, "source_refs")?.filter(|p| p.starts_with("spec/v1/artifacts/fixtures/"))
        {
            ensure!(files.contains(path), "{id}: missing {path}");
            matches += 1;
        }
        ensure!(matches > 0, "{id}: no fixture");
    }
    ensure!(active.len() == 396 && kinds.len() == 8 && kinds.values().all(|n| *n > 0));
    println!(
        "{}",
        json!({"fixtures": files.len(), "runner_kinds": kinds,
        "active_vectors": active.len(), "unmapped_sources": 0, "execution_credit": false})
    );
    Ok(())
}
