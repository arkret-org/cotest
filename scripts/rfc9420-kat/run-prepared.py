"""Execute a frozen native KAT binary and reconcile every selected corpus row."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("adapter", type=Path)
parser.add_argument("run", type=Path)
args = parser.parse_args()
root, adapter, run = args.workspace.resolve(), args.adapter.resolve(), args.run.resolve()
assert adapter.is_relative_to(root / "cotest/artifacts")
assert run.is_relative_to(root / "cotest/artifacts")
assert not run.exists()
read = lambda path: json.loads(path.read_text(encoding="utf-8-sig"))
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
prepared = read(adapter / "prepared-inputs.json")
native = read(adapter / "native-artifact.json")
sources = read(adapter / "tested-component-source.json")
fixture_path = root / "arkret-spec/spec/v1/artifacts/fixtures/mls-rfc9420-kat-fixture.json"
fixture = read(fixture_path)
assert digest(fixture_path) == prepared["fixture_sha256"]
assert digest(root / "arkret-rust-sdk/Cargo.lock") == prepared["sdk_seed_lock_sha256"]
assert fixture["case_selector"] == {"cipher_suite": 1, "cipher_suite_hex": "0x0001", "run_all_matching_cases": True}
assert fixture["corpus"]["commit"] == prepared["corpus_commit"]
binary = Path(native["path"]).resolve()
assert binary.is_relative_to(adapter) and digest(binary) == native["sha256"]
assert Path(sources["archive"]).resolve().is_relative_to(adapter)
assert digest(Path(sources["archive"])) == sources["archive_sha256"]
for record in [native, sources]:
    for path, expected in record["files"].items():
        assert Path(path).resolve().is_relative_to(root)
        assert digest(Path(path)) == expected, "retained input changed: " + path
corpus = adapter.parent / "corpus" / prepared["corpus_commit"]
expected_cases, files = set(), {}
for item in fixture["corpus"]["files"]:
    name = item["path"]
    assert Path(name).name == name
    path = corpus / name
    assert digest(path) == item["sha256"] == prepared["corpus_hashes"][name]
    values = read(path)
    selected = []
    for index, value in enumerate(values):
        if name == "messages.json":
            key_package = bytes.fromhex(value["mls_key_package"])
            assert key_package[:6] == bytes.fromhex("000100050001")
            suite = int.from_bytes(key_package[6:8], "big")
        else:
            suite = value["cipher_suite"]
            assert type(suite) is int
        if suite == 1:
            selected.append(index)
            expected_cases.add(f"{name}:{index}")
    assert selected, "no selected cases: " + name
    files[name] = {"sha256": item["sha256"], "selected_case_indices": selected}
expected_tests = {
    "ciphersuite::tests_and_kats::kat_crypto_basics::arkret_fixed_corpus_crypto_basics",
    "schedule::tests_and_kats::kats::key_schedule::arkret_fixed_corpus_key_schedule",
    "group::tests_and_kats::kats::messages::arkret_fixed_corpus_messages",
    "group::mls_group::tests_and_kats::kats::welcome::arkret_fixed_corpus_welcome",
    "treesync::tests_and_kats::kats::kat_treekem::arkret_fixed_corpus_treekem",
}
run.mkdir()
tools = run / "verification-tools"
tools.mkdir()
runner_snapshot = tools / "run-prepared.py"
runner_snapshot.write_bytes(Path(__file__).read_bytes())
reports = run / "libtest"
reports.mkdir()
(run / "services").mkdir()
snapshot = root / "cotest/scripts/record-security-source-inputs.py"
subprocess.run([sys.executable, "-B", str(snapshot), str(root), str(run / "source-before.json")], check=True)
environment = os.environ.copy()
environment["ARKRET_RFC9420_CORPUS"] = str(corpus)
environment["COTEST_NATIVE_LIBTEST_REPORT_ROOT"] = str(reports)
environment["COTEST_SERVICE_LOG_DIR"] = str(run / "services")
environment["COTEST_AGENT_PROVISION_JOINT_DIR"] = str(run / "agent-provision")
command = [sys.executable, "-B", str(root / "cotest/scripts/run-native-rust-tests.py"),
           "--native-child", str(binary), "arkret_fixed_corpus_", "--nocapture", "--test-threads=1"]
try:
    with (run / "native.log").open("xb") as output:
        result = subprocess.run(command, cwd=root / "cotest", env=environment,
                                stdout=output, stderr=subprocess.STDOUT, check=False)
finally:
    subprocess.run([sys.executable, "-B", str(snapshot), str(root), str(run / "source-after.json")], check=True)
records = [read(path) for path in sorted(reports.glob("*.json"))]
execution = {"command": command, "exit_code": result.returncode, "invocations": records,
             "implementation_sha256": native["sha256"], "runner_sha256": digest(runner_snapshot)}
with (run / "native-execution.json").open("x", encoding="utf-8") as output:
    json.dump(execution, output, indent=2)
    output.write("\n")
assert read(run / "source-before.json") == read(run / "source-after.json")
assert result.returncode == 0 and len(records) == 1, "native KAT failed; inspect " + str(run / "native.log")
assert digest(Path(__file__).resolve()) == digest(runner_snapshot)
record = records[0]
assert record["exit_code"] == 0 and Path(record["binary"]).resolve() == binary
assert len(record["tests"]) == len(expected_tests) == 5
assert {test["name"] for test in record["tests"]} == expected_tests
assert all(test["status"] == "passed" for test in record["tests"])
log = (run / "native.log").read_text(encoding="utf-8-sig")
assert log.count("[arkret-rfc9420-semantic-guard] misplaced_group_context_extension_refused=1 wire_codec_only=1") == 1
prefix = "[arkret-rfc9420-case] "
executed = [line.split(prefix, 1)[1].strip() for line in log.splitlines() if prefix in line]
assert len(executed) == len(set(executed)) == len(expected_cases)
assert set(executed) == expected_cases
prefix = "[arkret-rfc9420-input] "
observed_files = {}
for line in log.splitlines():
    if prefix not in line:
        continue
    match = re.fullmatch(r"(\S+) matching=(\d+) sha256=([0-9a-f]{64}) unsupported_field_rejected=1", line.split(prefix, 1)[1])
    assert match and match[1] not in observed_files
    observed_files[match[1]] = (int(match[2]), match[3])
assert observed_files == {name: (len(item["selected_case_indices"]), item["sha256"]) for name, item in files.items()}
assert digest(binary) == native["sha256"]
before = read(run / "source-before.json")
evidence_files = [fixture_path, binary, Path(sources["archive"]), Path(__file__).resolve(), runner_snapshot,
                  adapter / "native-artifact.json", adapter / "prepared-inputs.json",
                  adapter / "tested-component-source.json", adapter / "verified-component-inputs-at-freeze.json",
                  run / "native.log", run / "native-execution.json", run / "source-before.json", run / "source-after.json",
                  snapshot, root / "cotest/scripts/run-native-rust-tests.py", *reports.iterdir()]
evidence_files += [corpus / name for name in files]
manifest = {"scope": "rfc9420_mti_fixed_corpus_only", "entrypoint": fixture["runner"]["entrypoint"],
            "fixture": fixture_path.name, "covers_vectors": fixture["covers_vectors"],
            "specification_revision": before["arkret-spec"]["head"], "sdk_revision": before["arkret-rust-sdk"]["head"],
            "corpus_commit": prepared["corpus_commit"], "cipher_suite": 1, "corpus_files": files,
            "executed_cases": sorted(executed), "matching_case_count": len(expected_cases),
            "implementation_artifact_digest": "sha256:" + native["sha256"],
            "misplaced_group_context_extension_refused": True,
            "native_passed": 5, "native_failed": 0, "native_ignored": 0, "sdk_claim_issued": False,
            "files": {str(path): digest(path) for path in evidence_files}}
with (run / "verified-rfc9420.json").open("x", encoding="utf-8") as output:
    json.dump(manifest, output, indent=2)
    output.write("\n")
print(json.dumps({"corpus_files": len(files), "matching_cases": len(expected_cases), "native_passed": 5,
                  "sdk_claim_issued": False, "manifest_sha256": digest(run / "verified-rfc9420.json")}))
