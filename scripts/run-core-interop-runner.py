#!/usr/bin/env python3
"""Build and execute arkret-reference-validator for Tier 0 Core Interop certification.

Queries `cargo metadata --format-version 1 --no-deps` in `arkret-rust-sdk` dynamically
to resolve the workspace `target_directory` (verifying it resides on the D: drive on
Windows and never hardcoding `{repo}/target`), executes `run-core-interop` (and optional
multi-implementation `merge-evidence` + `verify-evidence`), and stores all raw transcripts
and intermediate logs strictly under `cotest/artifacts/0742/<run-id>/`.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path


COTEST_ROOT = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = COTEST_ROOT.parent
DEFAULT_SDK_ROOT = WORKSPACE_ROOT / "arkret-rust-sdk"
DEFAULT_ARKRET_ROOT = WORKSPACE_ROOT / "arkret"
DEFAULT_SPEC_ARTIFACTS = DEFAULT_ARKRET_ROOT / "spec" / "v1" / "artifacts"


def query_cargo_target_directory(manifest_path: Path) -> Path:
    cmd = [
        "cargo",
        "metadata",
        "--manifest-path",
        str(manifest_path),
        "--format-version",
        "1",
        "--no-deps",
    ]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    metadata = json.loads(proc.stdout)
    raw_target = metadata.get("target_directory")
    if not isinstance(raw_target, str) or not raw_target.strip():
        raise RuntimeError(f"cargo metadata for {manifest_path} omitted target_directory")
    target_dir = Path(raw_target).resolve()
    if os.name == "nt":
        drive = target_dir.drive.upper()
        if drive != "D:":
            raise RuntimeError(
                f"Windows D-drive cache policy violated: target_directory resolved to {target_dir} (expected D:)"
            )
    return target_dir


def resolve_git_head_sha(repo_dir: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    sha = proc.stdout.strip().lower()
    if len(sha) != 40 or set(sha) == {"0"}:
        raise RuntimeError(f"invalid 40-char Git HEAD SHA from {repo_dir}: {sha!r}")
    return sha


def compute_sha256_digest(file_path: Path) -> str:
    digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
    return f"sha256:{digest}"


def ensure_validator_binary(sdk_manifest: Path, profile: str, jobs: int, log_dir: Path) -> Path:
    target_dir = query_cargo_target_directory(sdk_manifest)
    exe_name = (
        "arkret-reference-validator.exe"
        if os.name == "nt"
        else "arkret-reference-validator"
    )
    profile_dir = "release" if profile == "release" else "debug"
    bin_path = target_dir / profile_dir / exe_name

    build_cmd = [
        "cargo",
        "build",
        "--manifest-path",
        str(sdk_manifest),
        "-p",
        "arkret-reference-validator",
        "--bin",
        "arkret-reference-validator",
        "-j",
        str(jobs),
    ]
    if profile == "release":
        build_cmd.append("--release")

    env = dict(os.environ)
    env.setdefault("CARGO_INCREMENTAL", "0")
    proc = subprocess.run(
        build_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    (log_dir / "build-reference-validator.log").write_text(
        (proc.stdout or "") + "\n" + (proc.stderr or ""),
        encoding="utf-8",
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"failed to build arkret-reference-validator (exit {proc.returncode}); "
            f"see {log_dir / 'build-reference-validator.log'}"
        )
    if not bin_path.is_file():
        raise FileNotFoundError(f"built validator binary not found at {bin_path}")
    return bin_path


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Execute arkret-reference-validator Tier 0 Core Interop suites and emit evidence."
    )
    parser.add_argument("--station-url", required=True, help="Target Station base URL")
    parser.add_argument("--implementation-id", required=True, help="SUT implementation identifier")
    parser.add_argument(
        "--implementation-version",
        default="0.3.0",
        help="SUT implementation version string",
    )
    parser.add_argument(
        "--artifact-digest",
        help="SUT sha256:<64hex> digest (computed from --artifact-file when omitted)",
    )
    parser.add_argument(
        "--artifact-file",
        type=Path,
        help="Path to SUT binary used to compute --artifact-digest",
    )
    parser.add_argument(
        "--dpop-session-file",
        type=Path,
        help="Path to closed DPoP session credential JSON file",
    )
    parser.add_argument(
        "--tls-ca-pem",
        type=Path,
        help="Optional run-scoped TLS CA PEM bundle for HTTPS Station connections",
    )
    parser.add_argument(
        "--allow-insecure-localhost",
        action="store_true",
        help="Permit loopback HTTP targets in local development",
    )
    parser.add_argument(
        "--spec-artifacts",
        type=Path,
        default=DEFAULT_SPEC_ARTIFACTS,
        help="Path to arkret/spec/v1/artifacts",
    )
    parser.add_argument(
        "--sdk-manifest",
        type=Path,
        default=DEFAULT_SDK_ROOT / "Cargo.toml",
        help="Path to arkret-rust-sdk/Cargo.toml",
    )
    parser.add_argument(
        "--validator-bin",
        type=Path,
        help="Optional prebuilt arkret-reference-validator binary path",
    )
    parser.add_argument(
        "--profile",
        choices=("debug", "release"),
        default="debug",
        help="Cargo build profile when compiling arkret-reference-validator",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Cargo parallel build jobs (-j)",
    )
    parser.add_argument(
        "--run-id",
        help="Artifact run subdirectory under cotest/artifacts/0742/<run-id>/",
    )
    parser.add_argument(
        "--peer-report",
        type=Path,
        action="append",
        default=[],
        help="Additional single-implementation report JSON(s) to merge into core-interop-evidence.json",
    )
    parser.add_argument(
        "--specification-revision",
        help="40-char lowercase hex Git SHA of arkret spec (defaults to git rev-parse HEAD in arkret)",
    )
    parser.add_argument("--signing-key-file", type=Path, help="Optional Ed25519 seed file for evidence proof")
    parser.add_argument("--issuer-did", help="Optional issuer DidCoreId when signing evidence")
    parser.add_argument("--verification-method", help="Optional issuer DidUrl when signing evidence")
    parser.add_argument("--public-key", help="Optional Ed25519 public key for verify-evidence")
    parser.add_argument(
        "--evidence-output",
        type=Path,
        help="Optional output path for merged core-interop-evidence.json (defaults into run artifact dir)",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    run_id = args.run_id or dt.datetime.now(dt.timezone.utc).strftime("run-%Y%m%dT%H%M%SZ")
    run_dir = (COTEST_ROOT / "artifacts" / "0742" / run_id).resolve()
    transcript_dir = run_dir / "transcripts"
    transcript_dir.mkdir(parents=True, exist_ok=True)

    # Always verify Cargo target directory resolution on D: drive.
    _ = query_cargo_target_directory(args.sdk_manifest.resolve())
    _ = query_cargo_target_directory((COTEST_ROOT / "Cargo.toml").resolve())

    if args.validator_bin is not None:
        validator_bin = args.validator_bin.resolve()
        if not validator_bin.is_file():
            raise FileNotFoundError(f"--validator-bin does not exist: {validator_bin}")
    else:
        validator_bin = ensure_validator_binary(
            args.sdk_manifest.resolve(),
            args.profile,
            args.jobs,
            run_dir,
        )

    artifact_digest = args.artifact_digest
    if not artifact_digest:
        if args.artifact_file is None:
            raise ValueError("either --artifact-digest or --artifact-file is required")
        artifact_digest = compute_sha256_digest(args.artifact_file.resolve())

    spec_artifacts = args.spec_artifacts.resolve()
    spec_rev = args.specification_revision or resolve_git_head_sha(spec_artifacts.parents[2])
    single_report_path = run_dir / f"{args.implementation_id}-tier0-report.json"

    run_cmd = [
        str(validator_bin),
        "run-core-interop",
        "--station-url",
        args.station_url,
        "--spec-artifacts",
        str(spec_artifacts),
        "--implementation-id",
        args.implementation_id,
        "--implementation-version",
        args.implementation_version,
        "--artifact-digest",
        artifact_digest,
        "--specification-revision",
        spec_rev,
        "--transcript-dir",
        str(transcript_dir),
        "--output",
        str(single_report_path),
    ]
    if args.dpop_session_file is not None:
        run_cmd.extend(["--dpop-session-file", str(args.dpop_session_file.resolve())])
    if args.tls_ca_pem is not None:
        run_cmd.extend(["--tls-ca-pem", str(args.tls_ca_pem.resolve())])
    if args.allow_insecure_localhost:
        run_cmd.append("--allow-insecure-localhost")

    run_proc = subprocess.run(
        run_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    (run_dir / f"{args.implementation_id}-runner.log").write_text(
        (run_proc.stdout or "") + "\n" + (run_proc.stderr or ""),
        encoding="utf-8",
    )

    if not args.peer_report:
        sys.stdout.write(run_proc.stdout or "")
        if run_proc.returncode != 0:
            sys.stderr.write(run_proc.stderr or "")
        return run_proc.returncode

    evidence_out = (
        args.evidence_output.resolve()
        if args.evidence_output is not None
        else (run_dir / "core-interop-evidence.json")
    )
    runner_digest = compute_sha256_digest(validator_bin)
    merge_cmd = [
        str(validator_bin),
        "merge-evidence",
        "--spec-artifacts",
        str(spec_artifacts),
        "--specification-revision",
        spec_rev,
        "--runner-artifact-digest",
        runner_digest,
        "--output",
        str(evidence_out),
        str(single_report_path),
        *[str(p.resolve()) for p in args.peer_report],
    ]
    if args.signing_key_file is not None:
        if not args.issuer_did or not args.verification_method:
            raise ValueError("--signing-key-file requires --issuer-did and --verification-method")
        merge_cmd.extend(
            [
                "--signing-key-file",
                str(args.signing_key_file.resolve()),
                "--issuer-did",
                args.issuer_did,
                "--verification-method",
                args.verification_method,
            ]
        )

    merge_proc = subprocess.run(
        merge_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    (run_dir / "merge-evidence.log").write_text(
        (merge_proc.stdout or "") + "\n" + (merge_proc.stderr or ""),
        encoding="utf-8",
    )
    if merge_proc.returncode != 0:
        sys.stderr.write(merge_proc.stderr or merge_proc.stdout or "")
        return merge_proc.returncode

    verify_cmd = [
        str(validator_bin),
        "verify-evidence",
        "--spec-artifacts",
        str(spec_artifacts),
    ]
    if args.signing_key_file is not None:
        verify_cmd.append("--require-signature")
    if args.public_key:
        verify_cmd.extend(["--public-key", args.public_key])
    verify_cmd.append(str(evidence_out))

    verify_proc = subprocess.run(
        verify_cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    (run_dir / "verify-evidence.log").write_text(
        (verify_proc.stdout or "") + "\n" + (verify_proc.stderr or ""),
        encoding="utf-8",
    )
    sys.stdout.write(verify_proc.stdout or "")
    if verify_proc.returncode != 0:
        sys.stderr.write(verify_proc.stderr or "")
        return verify_proc.returncode

    return 0 if run_proc.returncode == 0 else run_proc.returncode


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
