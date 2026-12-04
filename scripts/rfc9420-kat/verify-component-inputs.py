"""Bind the isolated native KAT component to locked SDK production sources."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("sdk_graph", type=Path)
parser.add_argument("adapter", type=Path)
parser.add_argument("--output", type=Path)
args = parser.parse_args()
root, adapter = args.workspace.resolve(), args.adapter.resolve()
assert adapter.is_relative_to(root / "cotest/artifacts")
read = lambda path: json.loads(path.read_text(encoding="utf-8-sig"))
digest = lambda data: hashlib.sha256(data).hexdigest()
prepared = read(adapter / "prepared-inputs.json")
checkout = adapter / "source"
package = Path(prepared["isolated_package"])
relative_package = package.relative_to(checkout).as_posix()
assert digest((adapter / "locked-source.zip").read_bytes()) == prepared["source_archive_sha256"]
assert digest((package / "src/arkret_fixed_corpus.rs").read_bytes()) == prepared["helper_sha256"]
seen, checked = set(), 0
with zipfile.ZipFile(adapter / "locked-source.zip") as archive:
    for item in archive.infolist():
        if item.is_dir():
            continue
        seen.add(item.filename)
        original = archive.read(item)
        actual = (checkout / item.filename).read_bytes()
        local = item.filename.removeprefix(relative_package + "/")
        if item.filename == "Cargo.toml":
            assert digest(actual) == prepared["test_workspace_manifest_sha256"]
            assert digest(original) == prepared["original_workspace_manifest_sha256"]
        elif item.filename == "Cargo.lock":
            pass
        elif item.filename == relative_package + "/Cargo.toml":
            assert digest(original) == prepared["original_test_manifest_sha256"]
            assert digest(actual) == prepared["test_manifest_sha256"]
        elif local == "src/lib.rs":
            assert actual == original + b"\n#[cfg(test)]\nmod arkret_fixed_corpus;\n"
        elif local in prepared["append_only_test_adapters"]:
            change = prepared["append_only_test_adapters"][local]
            assert digest(original) == change["original_sha256"]
            assert actual.startswith(original) and digest(actual) == change["combined_sha256"]
            assert digest(actual[len(original):]) == change["adapter_addition_sha256"]
        elif local.startswith("test_vectors/") and local.split("/", 1)[1] in prepared["corpus_hashes"]:
            assert digest(actual) == prepared["corpus_hashes"][local.split("/", 1)[1]]
        else:
            assert actual == original, "production source changed: " + item.filename
            checked += 1
extra = {path.relative_to(checkout).as_posix() for path in checkout.rglob("*") if path.is_file()} - seen
assert extra == {relative_package + "/src/arkret_fixed_corpus.rs"} | prepared["feature_bridge_files"].keys(), extra
for name, expected in prepared["feature_bridge_files"].items():
    assert digest((checkout / name).read_bytes()) == expected
sdk, test = read(args.sdk_graph), read(adapter / "dependency-graph.json")


def identity(package):
    source = package["source"]
    if source and source.endswith("#" + prepared["revision"]):
        source = "locked-openmls-source"
    elif source is None:
        path = Path(package["manifest_path"]).resolve()
        assert path.is_relative_to(checkout)
        source = "locked-openmls-source"
    return package["name"], package["version"], source


sp, tp = [{package["id"]: package for package in graph["packages"]} for graph in [sdk, test]]
sn, tn = [{node["id"]: node for node in graph["resolve"]["nodes"]} for graph in [sdk, test]]
by_identity = {identity(package): package["id"] for package in tp.values()}
roots = [package["id"] for package in sp.values()
         if package["name"] in ["openmls", "openmls_rust_crypto", "openmls_basic_credential"]]
assert len(roots) == 3
queue, visited, feature_differences = list(roots), set(), {}


def normal_dependencies(node):
    return {edge["pkg"] for edge in node["deps"]
            if any(kind["kind"] is None for kind in edge["dep_kinds"])}


while queue:
    identifier = queue.pop()
    if identifier in visited:
        continue
    visited.add(identifier)
    key = identity(sp[identifier])
    assert key in by_identity, "SDK production dependency differs: " + repr(key)
    actual = by_identity[key]
    expected_edges = {identity(sp[child]) for child in normal_dependencies(sn[identifier])}
    actual_edges = {identity(tp[child]) for child in normal_dependencies(tn[actual])}
    assert expected_edges <= actual_edges, "SDK production dependency edges differ: " + repr(key)
    missing = set(sn[identifier]["features"]) - set(tn[actual]["features"])
    extra_features = set(tn[actual]["features"]) - set(sn[identifier]["features"])
    if identifier in roots:
        assert not missing, (key, missing)
    if missing or extra_features:
        feature_differences[str(key)] = {"sdk_only": sorted(missing), "kat_only": sorted(extra_features)}
    queue.extend(normal_dependencies(sn[identifier]))
result = {"runtime_evidence_credit": 0, "production_file_bytes_unchanged": checked,
          "sdk_normal_dependency_versions_and_sources_preserved": len(visited),
          "feature_differences": feature_differences,
          "resolved_lock_sha256": digest((checkout / "Cargo.lock").read_bytes()),
          "graph_sha256": digest((adapter / "dependency-graph.json").read_bytes()),
          "prepared_inputs_sha256": digest((adapter / "prepared-inputs.json").read_bytes()),
          "verifier_sha256": digest(Path(__file__).read_bytes())}
destination = args.output.resolve() if args.output else adapter / "verified-component-inputs.json"
assert destination.is_relative_to(adapter)
with destination.open("x", encoding="utf-8") as output:
    json.dump(result, output, indent=2)
    output.write("\n")
print(json.dumps({key: value for key, value in result.items() if key != "feature_differences"}))
