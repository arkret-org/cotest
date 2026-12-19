"""Check workspace target roots in batches within Windows command-line limits."""

import json
from pathlib import Path
import subprocess
import sys


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=root,
    ))
    roots = sorted({
        str(Path(target["src_path"]).relative_to(root))
        for package in metadata["packages"]
        for target in package["targets"]
        if target["src_path"].endswith(".rs")
    })
    failed = False
    for start in range(0, len(roots), 32):
        result = subprocess.run(
            ["rustfmt", "+nightly", "--edition", "2024", "--check", *roots[start:start + 32]],
            cwd=root,
        )
        failed |= result.returncode != 0
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
