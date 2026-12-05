"""Preserve the complete isolated test sources after verifying the build cut."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("sdk_graph", type=Path)
parser.add_argument("adapter", type=Path)
args = parser.parse_args()
root, adapter = args.workspace.resolve(), args.adapter.resolve()
assert adapter.is_relative_to(root / "cotest/artifacts")
read = lambda path: json.loads(path.read_text(encoding="utf-8-sig"))
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
observer = Path(__file__).with_name("verify-component-inputs.py")
verification = adapter / "verified-component-inputs-at-freeze.json"
subprocess.run([sys.executable, "-B", str(observer), str(root), str(args.sdk_graph.resolve()),
                str(adapter), "--output", str(verification)], check=True)
assert read(verification) == read(adapter / "verified-component-inputs-after-build.json")
archive_path = adapter / "tested-component-source.zip"
checkout = adapter / "source"
files = {}
with zipfile.ZipFile(archive_path, "x", compression=zipfile.ZIP_DEFLATED) as archive:
    for path in sorted(checkout.rglob("*")):
        if not path.is_file():
            continue
        assert not path.is_symlink() and path.resolve().is_relative_to(checkout)
        name = path.relative_to(checkout).as_posix()
        data = path.read_bytes()
        files[name] = hashlib.sha256(data).hexdigest()
        archive.writestr(name, data)
recipes = adapter / "verification-tools"
recipes.mkdir(exist_ok=False)
for name in ["prepare-adapter.py", "verify-component-inputs.py", "freeze-native-artifact.py", "archive-native-source.py"]:
    (recipes / name).write_bytes(Path(__file__).with_name(name).read_bytes())
record = {"runtime_evidence_credit": 0, "native_tests_executed": False,
          "archive": str(archive_path), "archive_sha256": digest(archive_path), "source_files": files,
          "files": {str(path): digest(path) for path in [verification, adapter / "native-artifact.json",
                    adapter / "prepared-inputs.json", *recipes.iterdir()]}}
with (adapter / "tested-component-source.json").open("x", encoding="utf-8") as output:
    json.dump(record, output, indent=2)
    output.write("\n")
print(json.dumps({"source_files_preserved": len(files), "archive_sha256": record["archive_sha256"],
                  "runtime_evidence_credit": 0}))
