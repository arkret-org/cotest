//! The old pair is an oracle only. It is never decoded as a write request.
use std::collections::BTreeMap;
use std::fs;

use anyhow::{Context, Result, ensure};
use arkret_wire::StreamCommit;
use jsonschema::{Registry, Resource};
use serde_json::{Value, json};

fn guard_paths(node: &Value, pointer: &str, output: &mut Vec<String>) {
    match node {
        Value::Object(object) => {
            if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                for name in properties.keys() {
                    if name.starts_with("expected_") && name.ends_with("_commit_id") {
                        output.push(format!("{pointer}/properties/{name}"));
                    }
                }
            }
            for (key, child) in object {
                guard_paths(
                    child,
                    &format!("{pointer}/{}", key.replace('~', "~0").replace('/', "~1")),
                    output,
                );
            }
        }
        Value::Array(rows) => {
            for (index, child) in rows.iter().enumerate() {
                guard_paths(child, &format!("{pointer}/{index}"), output);
            }
        }
        _ => {}
    }
}

/// Exercise all registered scalar guard slots in the four write schemas against actual native
/// accepted Commit bodies. The functional dependency is the proof, not a second copy
/// of each domain's business predicate: verified ID -> full body -> position.
pub(super) fn assert_registered_guard_equivalence(commits: &[StreamCommit]) -> Result<()> {
    ensure!(commits.len() >= 3, "oracle needs the native A/B/A chain");
    let mut identities = BTreeMap::new();
    for commit in commits {
        commit.validate_content_address()?;
        commit.validate_shape()?;
        ensure!(
            commit.stream_ref == commits[0].stream_ref,
            "compare only one exact stream"
        );
        if let Some(position) = identities.insert(commit.commit_id.clone(), commit.stream_position)
        {
            ensure!(
                position == commit.stream_position,
                "same content identity acquired two positions"
            );
        }
    }
    let root = cotest::conformance::spec_artifacts_root().join("schemas");
    let mut documents = BTreeMap::new();
    let mut builder = Registry::new();
    for entry in fs::read_dir(&root)? {
        let path = entry?.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let document: Value = serde_json::from_str(&fs::read_to_string(&path)?)?;
        let id = document["$id"]
            .as_str()
            .context("schema has no canonical identity")?
            .to_owned();
        builder = builder
            .add(id.as_str(), Resource::from_contents(document.clone()))
            .map_err(|error| anyhow::anyhow!("schema registration: {error}"))?;
        documents.insert(
            path.file_name()
                .context("schema filename")?
                .to_string_lossy()
                .into_owned(),
            document,
        );
    }
    let registry = builder
        .prepare()
        .map_err(|error| anyhow::anyhow!("schema registry: {error}"))?;
    let mut slots = Vec::new();
    for (file, expected) in [
        ("event-payload.schema.json", 27),
        ("realm-actor.schema.json", 20),
        ("identity-resolution.schema.json", 1),
        ("applet-install-operations.schema.json", 1),
    ] {
        let mut pointers = Vec::new();
        guard_paths(&documents[file], "", &mut pointers);
        ensure!(
            pointers.len() == expected,
            "{file} write inventory drifted: {} slots",
            pointers.len()
        );
        slots.extend(pointers.into_iter().map(|pointer| (file, pointer)));
    }
    // Consent is counted once via its registered top-level expected_commit_id.
    ensure!(
        slots
            .iter()
            .any(|(file, path)| *file == "event-payload.schema.json"
                && path == "/$defs/consent_replace_payload/properties/expected_commit_id"),
        "missing Consent replacement guard"
    );
    ensure!(
        slots.len() == 49,
        "scalar write inventory drifted: {} slots",
        slots.len()
    );
    for (file, pointer) in slots {
        let document = &documents[file];
        let id = document["$id"].as_str().context("schema id")?;
        let validator = jsonschema::options()
            .with_registry(&registry)
            .build(&json!({"$ref":format!("{id}#{pointer}")}))
            .map_err(|error| anyhow::anyhow!("guard validator {file}#{pointer}: {error}"))?;
        for current in commits {
            for expected in commits {
                let scalar = json!(expected.commit_id);
                ensure!(
                    validator.is_valid(&scalar),
                    "{file}#{pointer} rejects an actual verified Commit ID"
                );
                let old_pair = json!({"commit_id":expected.commit_id,"stream_position":expected.stream_position});
                ensure!(
                    !validator.is_valid(&old_pair),
                    "{file}#{pointer} restored the retired pair wire"
                );
                let pair_result = (current.commit_id.clone(), current.stream_position)
                    == (expected.commit_id.clone(), expected.stream_position);
                let scalar_result = current.commit_id == expected.commit_id;
                ensure!(
                    pair_result == scalar_result,
                    "legal guard equivalence failed at {file}#{pointer}"
                );
            }
        }
        // Wrong coordinates are outside the legal pair domain. Their removal
        // is an intentional wire-input change, not an additional scalar permit.
        let malformed_pair = json!({"commit_id":commits[0].commit_id,"stream_position":commits[0].stream_position+1});
        ensure!(
            !validator.is_valid(&malformed_pair),
            "malformed pair reached the new write input"
        );
    }
    Ok(())
}
