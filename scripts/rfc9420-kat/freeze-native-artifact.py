"""Preserve the exact newly built native RFC 9420 test executable."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("adapter", type=Path)
args = parser.parse_args()
root, adapter = args.workspace.resolve(), args.adapter.resolve()
assert adapter.is_relative_to(root / "cotest/artifacts")
read = lambda path: json.loads(path.read_text(encoding="utf-8-sig"))
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
metadata = read(adapter / "build-metadata.json")
target = Path(metadata["target_directory"]).resolve()
if os.name == "nt":
    assert target.drive.upper() == "D:"
messages_path = adapter / "build-messages.ndjson"
messages = [json.loads(line) for line in messages_path.read_text(encoding="utf-8-sig").splitlines()]
assert messages[-1]["reason"] == "build-finished" and messages[-1]["success"]
artifacts = [message for message in messages if message["reason"] == "compiler-artifact"
             and message.get("executable") and message["target"]["name"] == "openmls"
             and message["profile"]["test"] is True and message["target"]["kind"] == ["lib"]]
assert len(artifacts) == 1
artifact = artifacts[0]
source = Path(artifact["executable"]).resolve()
assert source.is_relative_to(target) and source.is_file()
destination = adapter / ("binaries/openmls-rfc9420-kat" + source.suffix)
destination.parent.mkdir(exist_ok=False)
with source.open("rb") as original, destination.open("xb") as retained:
    shutil.copyfileobj(original, retained)
shutil.copymode(source, destination)
assert digest(source) == digest(destination)
inputs = read(adapter / "verified-component-inputs-after-build.json")
assert inputs["resolved_lock_sha256"] == digest(adapter / "source/Cargo.lock")
assert inputs["graph_sha256"] == digest(adapter / "dependency-graph.json")
record = {"runtime_evidence_credit": 0, "source_path": str(source), "path": str(destination),
          "sha256": digest(destination), "bytes": destination.stat().st_size,
          "package_id": artifact["package_id"], "native_tests_executed": False,
          "files": {str(path): digest(path) for path in [messages_path, Path(__file__).resolve(),
                    adapter / "verified-component-inputs-after-build.json", adapter / "build-metadata.json",
                    adapter / "toolchain.txt", adapter / "dependency-graph.json", adapter / "prepared-inputs.json"]}}
with (adapter / "native-artifact.json").open("x", encoding="utf-8") as output:
    json.dump(record, output, indent=2)
    output.write("\n")
print(json.dumps({"preserved_native_binaries": 1, "sha256": record["sha256"], "runtime_evidence_credit": 0}))
