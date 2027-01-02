"""Seal the SDK and its same-build dependencies from Cargo's JSON output.

This command consumes a successful build; it never invokes Cargo or rebuilds
the SDK. The SDK023 adapter receives copied artifact bytes and explicit externs.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil


REQUIRED_FEATURES = {"client", "mls", "signer"}
EXTERNS = ("jiff", "serde", "serde_json", "ed25519_dalek")


def digest(path):
    with Path(path).open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def single(values, description):
    if len(values) != 1:
        raise ValueError(f"expected one {description}, found {len(values)}")
    return values[0]


def cargo_unit(path, artifact, package_name):
    """Read the exact Cargo unit, including cached host/target dependency edges.

    Cargo's unit metadata is internal, so unknown layouts fail closed. Never
    infer a direct extern from profile equality: package overrides and host
    feature resolution can produce several libraries with the same profile.
    """
    target = artifact["target"]["name"]
    units = set()
    for filename in [path, *map(Path, artifact["filenames"])]:
        prefix = f"lib{target}-"
        if filename.suffix not in {".rlib", ".rmeta"} or not filename.stem.startswith(prefix):
            continue
        suffix = filename.stem[len(prefix):]
        # Cargo may report an alias of the resolved artifact directory (e.g. macOS /var).
        parent = filename.parent.resolve()
        if parent.name == "deps":
            directory = parent.parent
            units.add((directory, directory / ".fingerprint" / f"{package_name}-{suffix}"))
        elif (parent.name == "out" and parent.parent.name == suffix
              and parent.parent.parent.name == package_name
              and parent.parents[2].name == "build"):
            units.add((parent.parents[3], parent.parent / "fingerprint"))
    directory, root = single(list(units), f"Cargo unit location for {target}")
    record = root / f"lib-{target}.json"
    fingerprint = root / f"lib-{target}"
    data = json.loads(record.read_text(encoding="utf-8"))
    if sorted(json.loads(data["features"])) != sorted(artifact["features"]):
        raise ValueError(f"Cargo unit features disagree with the build message: {target}")
    encoded = bytes.fromhex(fingerprint.read_text(encoding="ascii").strip())
    if len(encoded) != 8 or not isinstance(data["rustc"], int):
        raise ValueError(f"unsupported Cargo unit fingerprint: {target}")
    return {
        "directory": directory,
        "dependencies": data["deps"],
        "rustc": data["rustc"],
        "fingerprint": int.from_bytes(encoded, "little"),
        "record_sha256": digest(record),
        "fingerprint_sha256": digest(fingerprint),
    }


def capture(messages_path, metadata_path, sdk_manifest, output):
    messages = [json.loads(line) for line in Path(messages_path).read_text(encoding="utf-8").splitlines() if line.startswith("{")]
    finished = [item for item in messages if item.get("reason") == "build-finished"]
    if single(finished, "completed Cargo build").get("success") is not True:
        raise ValueError("cannot capture artifacts from a failed build")
    metadata = json.loads(Path(metadata_path).read_text(encoding="utf-8"))
    package = single([item for item in metadata["packages"] if item["name"] == "arkret" and Path(item["manifest_path"]).resolve() == Path(sdk_manifest).resolve()], "SDK package")
    nodes = {item["id"]: item for item in metadata["resolve"]["nodes"]}
    package_names = {item["id"]: item["name"] for item in metadata["packages"]}
    artifacts = {}
    for item in messages:
        if item.get("reason") != "compiler-artifact":
            continue
        for filename in item["filenames"]:
            path = Path(filename).resolve()
            if path.suffix != ".rlib" and not ("proc-macro" in item["target"]["kind"] and path.suffix in {".dll", ".so", ".dylib"}):
                continue
            if path in artifacts:
                previous = artifacts[path]
                if any(previous.get(key) != item.get(key) for key in ("package_id", "features", "profile", "manifest_path")):
                    raise ValueError(f"conflicting Cargo artifacts: {path}")
            artifacts[path] = item

    def libraries(package_id, name):
        return [(path, item) for path, item in artifacts.items() if item["package_id"] == package_id and item["target"]["name"] == name and path.suffix == ".rlib" and not item["profile"]["test"]]

    sdk_path, sdk = single(libraries(package["id"], "arkret"), "same-build arkret library")
    if Path(sdk["manifest_path"]).resolve() != Path(sdk_manifest).resolve():
        raise ValueError("SDK artifact and metadata name different manifests")
    if not REQUIRED_FEATURES.issubset(sdk["features"]):
        raise ValueError("SDK artifact omits a required actual API feature")
    externs = {"arkret": sdk_path}
    unit_selection = {}
    for name in EXTERNS:
        owner = package["id"]
        owner_path, owner_artifact = sdk_path, sdk
        # The facade uses these only in tests. Follow its production dependency
        # to the crate that actually compiles against the required extern.
        via = {"jiff": "arkret_canonical", "ed25519_dalek": "arkret_crypto"}.get(name)
        if via and not any(edge["name"] == name for edge in nodes[owner]["deps"]):
            owner = single([edge["pkg"] for edge in nodes[owner]["deps"] if edge["name"] == via],
                           f"SDK {via} dependency")
            owner_path, owner_artifact = single(libraries(owner, via), f"same-build {via} library")
        dependency = single([item["pkg"] for item in nodes[owner]["deps"] if item["name"] == name], f"SDK {name} dependency")
        choices = libraries(dependency, name)
        if len(choices) > 1:
            try:
                sdk_unit = cargo_unit(owner_path, owner_artifact, package_names[owner])
                edges = [item for item in sdk_unit["dependencies"] if len(item) == 4 and item[1] == name]
                expected = single(edges, f"SDK Cargo unit {name} edge")[3]
                if type(expected) is not int:
                    raise ValueError("unsupported Cargo dependency fingerprint")
                matches = []
                for path, item in choices:
                    unit = cargo_unit(path, item, package_names[dependency])
                    if unit["directory"] == sdk_unit["directory"] and unit["rustc"] == sdk_unit["rustc"] and unit["fingerprint"] == expected:
                        matches.append((path, item, unit))
                selected, _, unit = single(matches, f"same-build {name} SDK Cargo unit")
                unit_selection[name] = {
                    "dependency_fingerprint": f"{expected:016x}",
                    "sdk_unit_record_sha256": sdk_unit["record_sha256"],
                    "dependency_unit_record_sha256": unit["record_sha256"],
                    "dependency_unit_fingerprint_sha256": unit["fingerprint_sha256"],
                }
                externs[name] = selected
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise ValueError(f"cannot identify same-build {name} from Cargo unit metadata: {error}") from error
        else:
            externs[name] = single(choices, f"same-build {name} library")[0]

    reachable = set()
    pending = [package["id"]]
    while pending:
        current = pending.pop()
        if current not in reachable:
            reachable.add(current)
            pending.extend(item["pkg"] for item in nodes[current]["deps"])
    inputs = {path for path, item in artifacts.items() if item["package_id"] in reachable}
    if not set(externs.values()).issubset(inputs):
        raise ValueError("extern inventory leaves the same-build SDK dependency graph")

    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    directory = output / "deps"
    directory.mkdir()
    sealed = {}
    inventory = []
    for source in sorted(inputs):
        target = directory / source.name
        expected = digest(source)
        if target.exists():
            if digest(target) != expected:
                raise ValueError(f"artifact filename collision: {source.name}")
        else:
            shutil.copyfile(source, target)
        if digest(target) != expected or digest(source) != expected:
            raise ValueError(f"artifact changed during capture: {source}")
        sealed[source] = target
        inventory.append({"path": str(target), "sha256": expected})
    sdk_item = next(item for item in inventory if item["path"] == str(sealed[sdk_path]))
    sdk_item.update(features=sdk["features"], package_id=package["id"])
    native_search = []
    for item in messages:
        if item.get("reason") != "build-script-executed" or item["package_id"] not in reachable:
            continue
        for raw in item.get("linked_paths", []):
            kind, separator, path = raw.partition("=")
            if separator and kind not in {"native", "all"}:
                continue
            source_directory = Path(path if separator else raw)
            selected = set()
            for library_name in item.get("linked_libs", []):
                kind, separator, name = library_name.partition("=")
                if not separator:
                    kind, name = "dylib", library_name
                kind = kind.split(":", 1)[0]
                if kind == "framework":
                    continue
                names = [f"{name}.lib"]
                if kind == "static":
                    names += [f"lib{name}.a", f"{name}.a"]
                else:
                    names += [f"lib{name}.so", f"{name}.so", f"lib{name}.dylib", f"{name}.dylib", f"{name}.dll"]
                selected.update(source_directory / filename for filename in names if (source_directory / filename).is_file())
            if not selected:
                continue
            target_directory = output / "native" / str(len(native_search))
            target_directory.mkdir(parents=True)
            native_search.append(str(target_directory))
            for source in sorted(selected):
                target = target_directory / source.name
                expected = digest(source)
                shutil.copyfile(source, target)
                if digest(target) != expected or digest(source) != expected:
                    raise ValueError(f"native artifact changed during capture: {source}")
                inventory.append({"path": str(target), "sha256": expected})
    result = {
        "sdk": sdk_item,
        "dependencies": [item for item in inventory if item is not sdk_item],
        "externs": {name: str(sealed[path]) for name, path in externs.items()},
        "dependency_search": [str(directory)],
        "native_search": native_search,
        "cargo_messages_sha256": digest(messages_path),
        "cargo_metadata_sha256": digest(metadata_path),
        "cargo_unit_selection": unit_selection,
    }
    manifest = output / "artifact.json"
    manifest.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo-messages", required=True)
    parser.add_argument("--cargo-metadata", required=True)
    parser.add_argument("--sdk-manifest", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    print(capture(args.cargo_messages, args.cargo_metadata, args.sdk_manifest, args.output))


if __name__ == "__main__":
    main()
