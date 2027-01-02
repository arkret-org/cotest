"""Exercise Savfox's Arkret adapters with the current sibling worktrees.

Run from the normal Cargo environment. Only the disposable copy resolves the
three Arkret sources as absolute local paths. The original lock and all other
source selections (including the browser UI) stay untouched.
"""

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]


def metadata(repo: Path) -> dict:
    return json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=repo
    ))


def local_manifest(text: str, packages: dict[str, Path]) -> str:
    # These two patches unify the Git dependency graph. Local Garth and
    # Bridges already depend on the same sibling SDK through path entries.
    text = re.sub(
        r'^\[patch\."https://github\.com/arkret-org/(?:garth|bridges)(?:\.git)?"\]\s*'
        r'(?:[^\[\n][^\n]*\n|\n)*',
        "", text, flags=re.MULTILINE,
    )

    def resolve(match: re.Match) -> str:
        name = match["name"]
        if name not in packages:
            raise ValueError(f"unknown Arkret package in Savfox manifest: {name}")
        path = packages[name]
        if match.groupdict().get("path") and (ROOT / match["path"]).resolve() != path.resolve():
            raise ValueError(f"Savfox sibling path does not match {name}")
        return match["prefix"] + "path = " + json.dumps(path.as_posix(), ensure_ascii=False)

    # The temporary directory has no sibling workspace. Rebase only verified
    # Arkret paths and preserve Savfox's internal workspace-relative imports.
    text = re.sub(
        r'^(?P<prefix>(?P<name>[\w-]+)\s*=\s*\{[^\n]*?)'
        r'path\s*=\s*"\.\./\.\./arkret-org/(?P<path>[^"]+)"',
        resolve, text, flags=re.MULTILINE,
    )
    if "../../arkret-org/" in text:
        raise ValueError("unexpected Arkret sibling path in Savfox manifest")
    text = re.sub(
        r'^(?P<prefix>(?P<name>[\w-]+)\s*=\s*\{[^\n]*?)'
        r'git\s*=\s*"https://github\.com/arkret-org/(?:arkret-rust-sdk|garth|bridges)(?:\.git)?",'
        r'\s*(?:rev\s*=\s*"[a-f0-9]+"|branch\s*=\s*"main")',
        resolve, text, flags=re.MULTILINE,
    )
    if "https://github.com/arkret-org/" in text:
        raise ValueError("unexpected Arkret Git dependency in Savfox manifest")
    return text


def run(savfox: Path, offline: bool) -> None:
    target = metadata(savfox)["target_directory"]
    packages = {
        item["name"]: Path(item["manifest_path"]).parent
        for repo in ("arkret-rust-sdk", "garth", "bridges")
        for item in metadata(ROOT / repo)["packages"]
    }
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=savfox,
    ).decode().split("\0")
    with tempfile.TemporaryDirectory(prefix="savfox-") as folder:
        stage = Path(folder)
        for name in paths:
            source = savfox / name
            if source.is_file():
                dest = stage / name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, dest)
        manifest = stage / "Cargo.toml"
        manifest.write_text(local_manifest(manifest.read_text("utf-8"), packages), "utf-8")
        for package in ("savfox-channels", "savfox-server"):
            command = [
                "cargo", "test", "--target-dir", target, "-p", package,
                "--lib", "--no-default-features", "--features", "arkret",
            ]
            if offline:
                command.append("--offline")
            subprocess.run([*command, "arkret"], cwd=stage, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--savfox", type=Path, default=ROOT.parent / "savfox-ai" / "savfox")
    args = parser.parse_args()
    run(args.savfox.resolve(), args.offline)
