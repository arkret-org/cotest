"""Prepare exact native-suite artifacts before Cargo holds the test workspace lock."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys


def capture(command, output):
    with output.open("w", encoding="utf-8") as stream:
        subprocess.run(command, check=True, stdout=stream)


def prepare(repo, output, *, sdk, binding, gateway=False, savfox_manifest=None):
    repo = repo.resolve()
    output.mkdir(parents=True, exist_ok=True)
    environment = {}
    if sdk and not os.environ.get("COTEST_SDK_ARTIFACT_MANIFEST"):
        metadata = output / "sdk-metadata.json"
        messages = output / "sdk-build.jsonl"
        # Capture the same package graph used by the suite. SDK023 itself must
        # only consume these sealed artifacts, never build a replacement SDK.
        capture(["cargo", "metadata", "--manifest-path", str(repo / "Cargo.toml"),
                 "--locked", "--format-version", "1"], metadata)
        capture(["cargo", "build", "--manifest-path", str(repo / "Cargo.toml"),
                 "--locked", "-p", "cotest", "-p", "cotest-inkson-client-tests", "--lib",
                 "--message-format=json-render-diagnostics"], messages)
        from capture_sdk_artifact import capture as seal
        sealed = output / "sdk-artifact"
        seal(messages, metadata, repo.parent / "arkret-rust-sdk/crates/sdk/Cargo.toml", sealed)
        environment["COTEST_SDK_ARTIFACT_MANIFEST"] = str(sealed / "artifact.json")
    manifest = (savfox_manifest or repo.parent.parent / "savfox-ai/savfox/Cargo.toml").resolve()
    targets = []
    if binding and not os.environ.get("COTEST_SAVFOX_BINDING_WORKER"):
        targets.append(("COTEST_SAVFOX_BINDING_WORKER", "binding", "arkret_binding_worker", "example",
                        ["-p", "savfox-channels", "--no-default-features", "--features", "arkret"]))
    if gateway and not os.environ.get("COTEST_SAVFOX_GATEWAY"):
        targets.append(("COTEST_SAVFOX_GATEWAY", "gateway", "savfox", "bin",
                        ["-p", "savfox-cli", "--features", "savfox-gateway-server/arkret"]))
    if gateway and not os.environ.get("COTEST_SAVFOX_MLS_GATEWAY_HOST"):
        targets.append(("COTEST_SAVFOX_MLS_GATEWAY_HOST", "mls-gateway-host", "arkret_gateway_conformance", "example",
                        ["-p", "savfox-gateway-server", "--features", "arkret-conformance"]))
    for variable, label, name, kind, arguments in targets:
        metadata = output / f"{label}-metadata.json"
        messages = output / f"{label}-build.jsonl"
        capture(["cargo", "metadata", "--manifest-path", str(manifest), "--locked",
                 "--no-deps", "--format-version", "1"], metadata)
        capture(["cargo", "build", "--manifest-path", str(manifest), "--locked",
                 *arguments, f"--{kind}", name, "--message-format=json-render-diagnostics"], messages)
        target = Path(json.loads(metadata.read_text())["target_directory"]).resolve()
        artifacts = [json.loads(line) for line in messages.read_text().splitlines() if line.startswith("{")]
        binaries = {item["executable"] for item in artifacts
                    if item.get("reason") == "compiler-artifact" and item["target"]["name"] == name
                    and kind in item["target"]["kind"] and item.get("executable")}
        if len(binaries) != 1:
            raise ValueError(f"expected exactly one native {name} executable")
        binary = Path(binaries.pop()).resolve()
        if not binary.is_relative_to(target) or not binary.is_file():
            raise ValueError(f"{name} is absent or outside its Cargo target directory")
        environment[variable] = str(binary)
    for name in ("COTEST_SDK_ARTIFACT_MANIFEST", "COTEST_SAVFOX_BINDING_WORKER",
                 "COTEST_SAVFOX_GATEWAY", "COTEST_SAVFOX_MLS_GATEWAY_HOST"):
        value = environment.get(name, os.environ.get(name))
        if value and not Path(value).is_file():
            raise ValueError(f"{name} must name an existing artifact")
    (output / "environment.json").write_text(json.dumps(environment, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sdk", action="store_true")
    parser.add_argument("--binding", action="store_true")
    parser.add_argument("--gateway", action="store_true")
    parser.add_argument("--savfox-manifest", type=Path)
    args = parser.parse_args()
    prepare(args.repo, args.output, sdk=args.sdk, binding=args.binding,
            gateway=args.gateway, savfox_manifest=args.savfox_manifest)


if __name__ == "__main__":
    main()
