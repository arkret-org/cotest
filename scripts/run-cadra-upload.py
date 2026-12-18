"""Start the native Cadra, Coland and Coauth process check on isolated databases."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import urlsplit
import uuid


def target(workspace: Path) -> Path:
    raw = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=workspace
    )
    return Path(json.loads(raw)["target_directory"]).resolve(strict=True)


def build(workspace: Path, args: list[str], name: str) -> Path:
    command = ["cargo", *args, "--locked", "--message-format=json-render-diagnostics"]
    output = subprocess.check_output(command, cwd=workspace)
    paths = set()
    for line in output.splitlines():
        record = json.loads(line)
        if record.get("executable") and record["target"]["name"] == name:
            paths.add(Path(record["executable"]).resolve(strict=True))
    if len(paths) != 1:
        raise RuntimeError(f"ambiguous Cargo executable for {name}")
    path = paths.pop()
    if not path.is_relative_to(target(workspace)):
        raise RuntimeError(f"{name} outside its own Cargo target")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    root = parser.parse_args().workspace.resolve(strict=True)
    cotest = root / "cotest"
    if Path(__file__).resolve().parent.parent != cotest:
        parser.error("workspace must contain this Cotest checkout")
    for tool in ("cargo", "node", "openssl"):
        if not shutil.which(tool):
            parser.error(f"{tool} is required")
    env = os.environ.copy()
    for service in ("COLAND", "COAUTH"):
        name = f"COTEST_{service}_DATABASE_URL"
        url = urlsplit(env.get(name, ""))
        if (url.scheme not in ("postgres", "postgresql") or url.query or url.fragment
                or url.hostname not in ("127.0.0.1", "localhost", "::1")):
            parser.error(f"{name} must be a local PostgreSQL provisioning URL")
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    run = cotest / "artifacts" / "2215" / stamp
    run.mkdir(parents=True, exist_ok=False)
    print(f"Run directory: {run}", flush=True)
    binaries = {}
    for service in ("coauth", "coland"):
        path = build(root / service, ["build", "--bin", service], service)
        binaries[service.upper() + "_BIN"] = path
    binaries["CADRA_TEST_BINARY"] = build(
        root / "cadra", ["test", "--lib", "--no-run"], "cadra"
    )
    binaries["COTEST_DRIVER"] = build(
        cotest, ["test", "--test", "cadra_station", "--no-run"], "cadra_station"
    )
    for key, path in binaries.items():
        with path.open("rb") as handle:
            print(key, hashlib.file_digest(handle, "sha256").hexdigest(), flush=True)
        env[key] = str(path)
    env.update(COTEST_ARTIFACT_DIR=str(run), COTEST_SERVICE_LOG_DIR=str(run / "services"),
               COTEST_SUT_MODE="process", ARKRET_SPEC_ARTIFACTS=str(root / "arkret/spec/v1/artifacts"))
    (run / "services").mkdir()
    command = [sys.executable, "-B", "scripts/run-native-rust-tests.py", "--",
               "cargo", "test", "--locked", "--test", "cadra_station", "--",
               "--exact", "independent_cadra_station", "--ignored", "--nocapture"]
    with (run / "station.log").open("xb") as log:
        result = subprocess.run(command, cwd=cotest, env=env, stdout=log,
                                stderr=subprocess.STDOUT, check=False)
    if result.returncode:
        return result.returncode
    if b"test result: ok. 1 passed" not in (run / "station.log").read_bytes():
        raise RuntimeError("live Station test did not execute")
    print("Station transport and policy checks passed. No recording acceptance claimed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
