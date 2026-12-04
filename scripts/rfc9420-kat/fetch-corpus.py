"""Acquire only immutable, checksum-pinned corpus files declared by the Spec."""
import argparse
import hashlib
import json
from pathlib import Path
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("workspace", type=Path)
parser.add_argument("cache", type=Path)
args = parser.parse_args()
root, cache = args.workspace.resolve(), args.cache.resolve()
assert cache.is_relative_to(root / "cotest/artifacts")
fixture = json.loads((root / "arkret-spec/spec/v1/artifacts/fixtures/mls-rfc9420-kat-fixture.json").read_bytes())
corpus = fixture["corpus"]
commit = corpus["commit"]
assert len(commit) == 40 and all(character in "0123456789abcdef" for character in commit)
assert corpus["raw_base_url"] == "https://raw.githubusercontent.com/mlswg/mls-implementations/" + commit + "/test-vectors"
directory = cache / commit
directory.mkdir(parents=True, exist_ok=True)
for item in corpus["files"]:
    name, expected = item["path"], item["sha256"]
    assert Path(name).name == name
    path = directory / name
    if path.exists():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(corpus["raw_base_url"] + "/" + name, timeout=60) as response:
            data = response.read()
        assert hashlib.sha256(data).hexdigest() == expected, "download checksum mismatch: " + name
        with path.open("xb") as output:
            output.write(data)
    assert hashlib.sha256(data).hexdigest() == expected, "immutable cache checksum mismatch: " + name
print(json.dumps({"corpus": str(directory), "verified_files": len(corpus["files"]), "runtime_evidence_credit": 0}))
