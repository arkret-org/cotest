#!/usr/bin/env python3
"""Run every live API test against the joint deployment, without skips."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from check_api_test_selection import validate_repository
from native_api_evidence import passed_case, selection, stem


ROOT = Path(__file__).resolve().parents[1]


def command_for(entry: dict, root: Path = ROOT) -> list[str]:
    command = ["cargo", "test", "--locked", "--color", "never", "--manifest-path", str(root / "Cargo.toml"),
            "-p", "cotest", "--test", entry["target"], "--", "--ignored", "--exact", entry["symbol"], "--nocapture"]
    if entry.get("environment", "canonical") == "isolated_station":
        command = [sys.executable, str(root / "scripts/run-native-rust-tests.py"), *command]
    return command


def binary_digest(binary):
    with binary.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def prebuild(entries, environment):
    targets = sorted({entry["target"] for entry in entries})
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=ROOT, env=environment))
    target_dir = Path(metadata["target_directory"]).resolve()
    package, = [pkg for pkg in metadata["packages"] if Path(pkg["manifest_path"]).resolve() == ROOT / "Cargo.toml"]
    command = ["cargo", "test", "--locked", "-p", "cotest", "--no-run", "--message-format=json"]
    for target in targets:
        command.extend(["--test", target])
    binaries, libraries = {}, []
    finished = False
    with subprocess.Popen(command, cwd=ROOT, env=environment, stdout=subprocess.PIPE, text=True,
                          encoding="utf8") as process:
        for line in process.stdout:
            message = json.loads(line)
            if finished:
                raise RuntimeError("unexpected Cargo messages after build")
            reason = message["reason"]
            if reason == "build-finished":
                finished = message["success"] is True
            elif reason == "compiler-message":
                print(message["message"]["rendered"], file=sys.stderr)
            elif reason == "build-script-executed":
                for link in message["linked_paths"]:
                    path = Path(link.split("=", 1)[-1]).resolve()
                    if path.is_relative_to(target_dir):
                        libraries.append(str(path))
            elif (reason == "compiler-artifact" and message["package_id"] == package["id"]
                  and message["target"]["kind"] == ["test"] and message["profile"]["test"]):
                name = message["target"]["name"]
                binary = Path(message["executable"])
                if (name not in targets or name in binaries or binary.resolve() != binary
                        or not binary.is_relative_to(target_dir) or not binary.is_file()
                        or Path(message["target"]["src_path"]).resolve() != ROOT / "tests" / f"{name}.rs"):
                    raise RuntimeError("unexpected native test artifact")
                binaries[name] = (binary, binary_digest(binary))
    if process.returncode or not finished or sorted(binaries) != targets:
        raise RuntimeError("incomplete native API build")
    libraries.append(subprocess.check_output(["rustc", "--print", "target-libdir"], cwd=ROOT,
                                              env=environment, text=True).strip())
    return binaries, libraries


def prebuilt_command(entry, binary, libraries, environment):
    key = "PATH" if os.name == "nt" else "DYLD_FALLBACK_LIBRARY_PATH" if sys.platform == "darwin" else "LD_LIBRARY_PATH"
    dirs = [*libraries, str(binary.parent), str(binary.parent.parent)]
    if environment.get(key):
        dirs.append(environment[key])
    elif sys.platform == "darwin":
        dirs.extend([str(Path.home() / "lib"), "/usr/local/lib", "/usr/lib"])
    environment[key] = os.pathsep.join(dict.fromkeys(dirs))
    environment["CARGO_MANIFEST_DIR"] = str(ROOT)
    command = [str(binary), "--ignored", "--exact", entry["symbol"], "--nocapture"]
    if entry.get("environment") == "isolated_station":
        wrapper = [sys.executable, "-B", str(ROOT / "scripts/run-native-rust-tests.py")]
        command = [*wrapper, "--", *wrapper, "--native-child", *command]
    return command


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--keep-going", action="store_true", help="Run remaining cases after a failure")
    parser.add_argument("--prebuild", action="store_true", help="Build exact targets once, then launch each frozen binary")
    args = parser.parse_args()
    args.output_dir = args.output_dir.resolve()
    validate_repository(ROOT.parent)
    selection_sha256, entries = selection()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment["COTEST_REQUIRE_LIVE_SERVICES"] = "1"
    if any(entry.get("environment") == "isolated_station" for entry in entries) and not environment.get("COLAND_BIN"):
        metadata = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked",
                                   "--manifest-path", str(ROOT.parent / "coland/Cargo.toml")],
                                  check=True, capture_output=True, text=True, encoding="utf-8")
        binary = Path(json.loads(metadata.stdout)["target_directory"]) / "debug" / ("coland.exe" if os.name == "nt" else "coland")
        if not binary.is_file():
            raise RuntimeError(f"native API tests require the prebuilt real Station: {binary}")
        environment["COLAND_BIN"] = str(binary)
    started = time.monotonic()
    binaries, libraries = prebuild(entries, environment) if args.prebuild else ({}, [])
    ready = time.monotonic()
    results = []
    for entry in entries:
        child = environment.copy()
        digest = None
        if args.prebuild:
            binary, digest = binaries[entry["target"]]
            if binary_digest(binary) != digest:
                raise RuntimeError("native API binary changed since prebuild")
            command = prebuilt_command(entry, binary, libraries, child)
        else:
            command = command_for(entry)
        base = args.output_dir / stem(entry)
        ledger = base.with_suffix(".libtest")
        if os.path.lexists(ledger):
            raise RuntimeError("native API tests require fresh ledgers")
        command.extend(["--logfile", str(ledger)])
        launch = time.monotonic()
        with base.with_suffix(".log").open("x", encoding="utf-8") as log, subprocess.Popen(
                command, cwd=ROOT, env=child, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, encoding="utf-8", errors="replace") as process:
            spawned = time.monotonic()
            for line in process.stdout:
                log.write(line)
                print(line, end="", flush=True)
        ended = time.monotonic()
        code = process.returncode
        passed = code == 0 and passed_case(args.output_dir, entry)
        results.append({**entry, "command": command, "exit_code": code, "passed": passed,
                        "binary_sha256": digest, "queued_seconds": launch - ready,
                        "launch_seconds": spawned - launch, "duration_seconds": ended - launch})
        if not passed and not args.keep_going:
            break
    report = {"scheduled": len(entries), "executed": len(results), "results": results,
              "selection_sha256": selection_sha256, "prebuilt": args.prebuild,
              "prebuild_seconds": ready - started if args.prebuild else 0,
              "duration_seconds": time.monotonic() - started,
              "passed": len(results) == len(entries) and all(row["passed"] for row in results)}
    (args.output_dir / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
