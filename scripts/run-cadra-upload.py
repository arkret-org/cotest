"""Start the native Cadra, Coland and Coauth process check on isolated databases."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from urllib.parse import urlsplit
import uuid


def target(workspace: Path) -> Path:
    raw = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=workspace
    )
    path = Path(json.loads(raw)["target_directory"])
    if os.name == "nt":
        if path.drive.upper() != "D:" or path.resolve() != path:
            raise RuntimeError("expected a local, non-redirected D: Cargo target")
        for part in (path, *path.parents):
            try:
                attributes = part.lstat().st_file_attributes
            except FileNotFoundError:
                continue  # Cargo may not have created the target directory yet.
            if attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise RuntimeError("redirected Cargo target directory")
    return path.resolve()


def build(workspace: Path, args: list[str], name: str) -> Path:
    output_root = target(workspace)
    jobs = [] if os.environ.get("CARGO_BUILD_JOBS") else ["-j", "1"]
    command = ["cargo", *args, *jobs, "--locked", "--message-format=json-render-diagnostics"]
    output = subprocess.check_output(command, cwd=workspace)
    paths = set()
    for line in output.splitlines():
        record = json.loads(line)
        if record.get("executable") and record["target"]["name"] == name:
            paths.add(Path(record["executable"]).resolve(strict=True))
    if len(paths) != 1:
        raise RuntimeError(f"ambiguous Cargo executable for {name}")
    path = paths.pop()
    if not path.is_relative_to(output_root):
        raise RuntimeError(f"{name} outside its own Cargo target")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", type=Path, required=True)
    parser.add_argument("--browser-publisher", action="store_true",
                        help="publish selected and decoy audio from Chromium on the local RTC host")
    parser.add_argument("--guest-reboot", action="store_true",
                        help="use a disposable KVM guest for the local Linux worker and power-cut recovery")
    parser.add_argument("--local-systemd", type=Path, metavar="LINUX_WORKER",
                        help="run publish as a temporary WSL dynamic user with a locally built Linux Cadra")
    parser.add_argument("--transcript-only", action="store_true", help="Windows offline speech and independent transcript delivery")
    parser.add_argument("--publish-only", action="store_true",
                        help="only check signed publication, recovery and playback revocation")
    parser.add_argument("--resume-only", action="store_true",
                        help="verify live Stop reauthorization and refusal after interruption without a desktop")
    parser.add_argument("--interactive", action="store_true", help="wait for Inkson login and playback clicks")
    parser.add_argument("--checkpoint-host", action="store_true",
                        help="retain a private WSL guest checkpoint for a later Windows reboot")
    parser.add_argument("--head-race", action="store_true",
                        help="queue two real Realm writers and require a transient Ready retry")
    parser.add_argument("--workspace-login", action="store_true",
                        help="use the normal native login page and the Realm history panel")
    args = parser.parse_args()
    if args.resume_only and any((args.publish_only, args.transcript_only, args.local_systemd,
                                 args.interactive, args.workspace_login, args.head_race,
                                 args.browser_publisher)):
        parser.error("--resume-only runs native RTC and cannot select desktop, WSL or other phases")
    if args.workspace_login and (args.interactive or os.name != "nt"):
        parser.error("--workspace-login requires Windows without --interactive")
    if args.checkpoint_host and not args.guest_reboot:
        parser.error("--checkpoint-host requires --guest-reboot")
    root = args.workspace.resolve(strict=True)
    cotest = root / "cotest"
    if Path(__file__).resolve().parent.parent != cotest:
        parser.error("workspace must contain this Cotest checkout")
    for tool in ("cargo", "node", "openssl", "ffmpeg"):
        if not shutil.which(tool):
            parser.error(f"{tool} is required")
    env = os.environ.copy()
    env.pop("COTEST_BROWSER_PUBLISHER", None)
    if args.browser_publisher:
        if os.name == "nt" or args.transcript_only:
            parser.error("browser publishing requires a local POSIX RTC runtime")
        env["COTEST_BROWSER_PUBLISHER"] = str((cotest / "e2e/scripts/livekit-publisher.mjs").resolve(strict=True))
    for key in ("COTEST_CADRA_UNIT", "COTEST_CADRA_JOB", "COTEST_CADRA_LINUX"):
        env.pop(key, None)
    env.pop("COTEST_HEAD_RACE", None)
    if args.head_race:
        env["COTEST_HEAD_RACE"] = "1"
    env.pop("COTEST_WORKSPACE_LOGIN", None)
    if args.workspace_login:
        env["COTEST_WORKSPACE_LOGIN"] = "1"
    env.pop("COTEST_INKSON_INTERACTIVE", None)
    if args.interactive:
        if os.name != "nt":
            parser.error("interactive Inkson requires Windows")
        env["COTEST_INKSON_INTERACTIVE"] = "1"
    if args.guest_reboot and not args.local_systemd:
        parser.error("--guest-reboot needs --local-systemd LINUX_WORKER")
    if args.local_systemd and os.name != "nt":
        parser.error("--local-systemd requires WSL")
    use_wsl = os.name == "nt" and not args.resume_only
    if not env.get("COTEST_MEDIA_SERVER"):
        parser.error("set COTEST_MEDIA_SERVER to the LiveKit Server executable")
    if use_wsl and not env.get("COTEST_MEDIA_DISTRO"):
        parser.error("set COTEST_MEDIA_DISTRO for the WSL RTC runtime")
    if args.resume_only:
        env.pop("COTEST_MEDIA_DISTRO", None)
        env.setdefault("COTEST_MEDIA_PYTHON", sys.executable)
        for key in ("COTEST_MEDIA_SERVER", "COTEST_MEDIA_PYTHON"):
            path = Path(env[key])
            if not path.is_absolute() or not path.is_file():
                parser.error(f"{key} must name an absolute local executable")
    for service in ("COLAND", "COAUTH"):
        name = f"COTEST_{service}_DATABASE_URL"
        url = urlsplit(env.get(name, ""))
        if (url.scheme not in ("postgres", "postgresql") or url.query or url.fragment
                or url.hostname not in ("127.0.0.1", "localhost", "::1")):
            parser.error(f"{name} must be a local PostgreSQL provisioning URL")
    binaries = {}
    for service in ("coauth", "coland"):
        path = build(root / service, ["build", "--bin", service], service)
        binaries[service.upper() + "_BIN"] = path
    cli = build(root / "coland", ["build", "--bin", "coland-keystore-snapshot"],
                "coland-keystore-snapshot")
    if cli.parent != binaries["COLAND_BIN"].parent:
        raise RuntimeError("Coland and its custody CLI must be siblings")
    binaries["CUSTODY_CLI"] = cli
    binaries["CADRA_WORKER"] = build(root / "cadra", ["build", "--bin", "cadra"], "cadra")
    binaries["CADRA_TEST_BINARY"] = build(
        root / "cadra", ["test", "--lib", "--no-run"], "cadra"
    )
    binaries["COTEST_DRIVER"] = build(
        cotest, ["test", "--test", "cadra_station", "--no-run"], "cadra_station"
    )
    if use_wsl:
        binaries["INKSON_MAIN_WINDOW"] = build(
            root / "inkson", ["build", "--features", "desktop,spec-conformance", "--bin", "inkson"], "inkson"
        )
        env["INKSON_ASSET_DIR"] = str((root / "inkson/assets").resolve(strict=True))
    if args.local_systemd:
        worker = args.local_systemd.resolve(strict=True)
        unit = (root / "cadra/tests/host" / ("local_vm.py" if args.guest_reboot else "local_unit.py")).resolve(strict=True)
        def mounted(path):
            return "/mnt/" + path.drive[0].lower() + path.as_posix()[2:]
        env.update(COTEST_CADRA_JOB=uuid.uuid4().hex[:20],
                   COTEST_CADRA_UNIT=mounted(unit), COTEST_CADRA_LINUX=mounted(worker))
        with worker.open("rb") as handle:
            print("CADRA_LINUX", hashlib.file_digest(handle, "sha256").hexdigest(), flush=True)
    for key, path in binaries.items():
        with path.open("rb") as handle:
            print(key, hashlib.file_digest(handle, "sha256").hexdigest(), flush=True)
        env[key] = str(path)
    env.update(COTEST_SUT_MODE="process", ARKRET_SPEC_ARTIFACTS=str(root / "arkret/spec/v1/artifacts"))
    command = [sys.executable, "-B", "scripts/run-native-rust-tests.py", "--",
               sys.executable, "-B", "scripts/run-native-rust-tests.py", "--native-child",
               str(binaries["COTEST_DRIVER"]),
               "--exact", "independent_cadra_station", "--ignored", "--nocapture"]
    # Allocate the evidence directory only when the built services are ready.
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:8]
    run = cotest / "artifacts" / "2215" / stamp
    run.mkdir(parents=True, exist_ok=False)
    print(f"Run directory: {run}", flush=True)
    deployment = run / "service"
    subprocess.run([sys.executable, "-I", "-B", root / "cadra/deploy/install.py",
                    "--worker", binaries["CADRA_WORKER"], "--destination", deployment], check=True)
    recorder = (root / "cadra/recorder" if os.name == "nt" else deployment) / "livekit_audio.py"
    control = root / "coland/scripts/recording_disconnect.py"
    env["COLAND_LEASE_CONTROL"] = str(control)
    print("COLAND_LEASE_CONTROL", hashlib.sha256(control.read_bytes()).hexdigest(), flush=True)
    if os.name == "nt":
        env.update(CADRA_DEPLOYED=str(deployment / "supervisor.py"), CADRA_PYTHON=sys.executable)
    if use_wsl:
        window = root / "inkson/src/views/call/history/window.py"
        print("INKSON_WINDOW", hashlib.sha256(window.read_bytes()).hexdigest(), flush=True)
        env.update(INKSON_RECORDING_WINDOW=str(window),
                   INKSON_RECORDING_DECODER=str(Path(shutil.which("ffmpeg")).resolve(strict=True)))
        remote = "/mnt/" + control.drive[0].lower() + control.as_posix()[2:]
        digest = subprocess.check_output(
            ["wsl.exe", "-d", env["COTEST_MEDIA_DISTRO"], "--exec", "sha256sum", remote],
            text=True).split()[0]
        if digest != hashlib.sha256(control.read_bytes()).hexdigest():
            raise RuntimeError("SFU control source mismatch")
        env["COLAND_LEASE_CONTROL"] = remote
    print("CADRA_RECORDER", hashlib.sha256(recorder.read_bytes()).hexdigest(), flush=True)
    if use_wsl:
        default = "/mnt/" + recorder.drive[0].lower() + recorder.as_posix()[2:]
        runtime = env.get("COTEST_MEDIA_RECORDER", default)
        observed = subprocess.check_output(
            ["wsl.exe", "-d", env["COTEST_MEDIA_DISTRO"], "--exec", "sha256sum", runtime],
            text=True).split()[0]
        if observed != hashlib.sha256(recorder.read_bytes()).hexdigest():
            raise RuntimeError("WSL recorder differs from Cadra source")
        env["CADRA_RECORDER"] = runtime
    else:
        env["CADRA_RECORDER"] = str(recorder)
    phases = ("publish",) if args.publish_only else ("publish", "full", "rekey", "lease", "track-loss", "after", "during", "denied", "receipt-timeout", "late")
    if args.resume_only:
        phases = ("resume", "resume-denied")
    if args.transcript_only:
        if os.name != "nt" or args.publish_only:
            parser.error("transcript-only requires the Windows speech harness alone")
        phases = ("transcript",)
    for phase in phases:
        folder = run / phase
        folder.mkdir()
        (folder / "services").mkdir()
        env.update(COTEST_CAPTURE_PHASE=phase,
                   COTEST_SERVICE_LOG_DIR=str(folder / "services"),
                   COTEST_ARTIFACT_DIR=str(folder))
        logfile = folder / "station.log"
        try:
            # Give all descendants one pipe. WSL can otherwise reopen the shared
            # file at a stale offset and overwrite earlier phase diagnostics.
            with logfile.open("xb") as log, subprocess.Popen(
                command, cwd=cotest, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            ) as result:
                while chunk := result.stdout.read1(65536):
                    log.write(chunk)
                    log.flush()
            if phase == "publish" and args.checkpoint_host and not result.returncode:
                subprocess.run([sys.executable, "-I", "-B", root / "cadra/tests/host/windows_boot.py",
                                "checkpoint", env["COTEST_CADRA_JOB"], env["COTEST_MEDIA_DISTRO"]], check=True)
        finally:
            if phase == "publish" and args.local_systemd:
                subprocess.run(["wsl.exe", "-d", env["COTEST_MEDIA_DISTRO"], "-u", "root",
                                "--exec", "/usr/bin/python3", "-I", "-B", env["COTEST_CADRA_UNIT"],
                                "clear", env["COTEST_CADRA_JOB"]], check=True)
        if result.returncode:
            return result.returncode
        evidence = logfile.read_bytes()
        marker = {"resume": b"Resume produced verified Ready after fresh Stop authorization",
                  "resume-denied": b"Revoked Stop blocked frozen resume without a new Ready",
                  "full": b"Full-length selected track reached signed Ready", "track-loss": b"Lost track released no samples, reservation or Blob", "transcript": b"Authorized transcript matched recognized speech", "rekey": b"Installed new MLS epoch", "lease": b"Revoked recorder released no samples", "publish": b"Authorized recording decrypted", "after": b"Governor refused pre-signed",
                  "during": b"In-flight revocation refused", "late": b"Late first Ready refused",
                  "denied": b"Rejected upload and resume preserved one frozen intent",
                  "receipt-timeout": b"Stalled approval expired without Ready"}[phase]
        markers = [b"test result: ok. 1 passed", marker]
        if phase in ("publish", "full", "resume", "resume-denied"):
            checks = 302 if phase == "full" else 12
            markers.append(f"Verified {checks} ordered RTC permit checks".encode())
        if args.resume_only:
            markers.extend([b"Single-use Cadra worker registered",
                            b"Native LiveKit 1000 Hz selected track verified"])
            if phase == "resume":
                markers.extend([b"Killed before Ready signing",
                                b"Fresh Stop authorized frozen upload; original ciphertext and receipt unchanged",
                                b"Independent Ready producer proof verified"])
                if os.name == "nt":
                    markers.append(b"Supervisor killed before signing")
        if args.browser_publisher and phase in ("publish", "full"):
            markers.append(b"Chromium LiveKit 1000 Hz selected track verified")
        if args.browser_publisher and phase == "publish":
            markers.append(b"Decoded browser recording verified")
        if phase in ("receipt-timeout", "late"):
            markers.append(b"Expired Cadra worker reaped and intent lock reacquired")
        if phase == "late":
            markers.append(b"Stalled completion recovered exact Ready without seed")
        if phase == "track-loss":
            markers.append(b"Selected track disappeared while its frame permit was pending")
        if phase in ("rekey", "lease"):
            markers.extend([b"Governor refused renewal", b"Revoked recorder released no samples"])
        if phase == "publish":
            markers.extend([b"Single-use Cadra worker registered", b"Cadra restarted without keys",
                            b"Terminal history and decoded 48000", b"Terminal session loss denied",
                            b"Killed before Ready signing", b"Coauth revoked active session",
                            b"Exact Ready recovered after deadline"])
        if phase == "publish" and os.name == "nt":
            if args.local_systemd:
                markers.append(b"Cadra isolated service UID")
            if args.head_race:
                markers.append(b"Stream race verified")
            if args.workspace_login:
                markers.extend([b"Inkson normal login accepted", b"Workspace selected exact Ready",
                                b"Workspace decoded original audio", b"Inkson workspace monitor invalidated selection",
                                b"Workspace revocation closed playback"])
            if args.interactive:
                markers.extend([b"Inkson system browser returned exact", b"Inkson login verified fresh",
                                b"Inkson history row selected exact", b"Inkson playback click authorized"])
            markers.append(b"Inkson native main window visible")
            markers.extend([b"Supervisor killed before signing", b"Supervisor recovered identical",
                            b"Inkson window visible", b"Inkson waveOut reset"])
        if phase in ("rekey", "lease"):
            markers.append(b"SFU evicted old subscriber")
        if any(expected not in evidence for expected in markers):
            raise RuntimeError(f"{phase} live Station test did not execute")
        print(phase, hashlib.sha256(evidence).hexdigest(), flush=True)
    print("Verified phases", ", ".join(phases), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
