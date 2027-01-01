"""Run the shared Cadra recovery gate on an ephemeral GitHub-hosted machine."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SIBLINGS = {"arkret", "arkret-rust-sdk", "cadra", "coauth", "coland", "garth", "floria",
            "bridges", "inkson", "chime", "flagon"}


def local(path):
    if not path.is_absolute() or path.resolve() != path:
        raise ValueError("expected a local absolute build path")
    if os.name == "nt" and (path.drive.upper() != "D:" or any(
            part.is_junction() or part.is_symlink() for part in (path, *path.parents))):
        raise ValueError("expected non-redirected hosted D drive paths")
    return path


def prepare(temp):
    refs = json.loads(os.environ["CADRA_SOURCES"])
    if set(refs) != SIBLINGS or not all(re.fullmatch("[a-f0-9]{40}", sha) for sha in refs.values()):
        raise ValueError("incomplete sibling commit set")
    for repo, sha in sorted(refs.items()):
        dest = ROOT / repo
        dest.mkdir()
        url = f"https://github.com/arkret-org/{repo}.git"
        for args in (["init", "-q"], ["fetch", "-q", "--depth=1", "--no-tags", url, sha],
                     ["checkout", "-q", "--detach", sha]):
            subprocess.run(["git", "-c", "core.autocrlf=false", "-c", "core.longpaths=true",
                            *args], cwd=dest, check=True)
        print(repo, sha, flush=True)
    paths = {"CARGO_TARGET_DIR": local(temp / "cadra-target"),
             "CARGO_HOME": local(temp / "cadra-cargo"), "TEMP": temp, "TMP": temp}
    paths["CARGO_HOME"].mkdir()
    (paths["CARGO_HOME"] / "config.toml").write_text(
        '[profile.test.package.cotest]\ndebug = "line-tables-only"\n', encoding="ascii")
    with open(os.environ["GITHUB_ENV"], "a", encoding="utf-8") as out:
        for name, value in paths.items():
            print(f"{name}={value}", file=out)


def postgres_bin():
    folder = (Path(os.environ["ProgramFiles"]) / "PostgreSQL" if os.name == "nt"
              else Path("/usr/lib/postgresql"))
    versions = (p for p in folder.iterdir() if p.name.isdigit() and int(p.name) >= 16)
    return max(versions, key=lambda p: int(p.name)) / "bin"


def run(temp):
    for name in ("coauth", "coland", "cadra", "cotest"):
        meta = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"], cwd=ROOT / name))
        if local(Path(meta["target_directory"])) != temp / "cadra-target":
            raise ValueError("unexpected Cargo target directory")
    tools = postgres_bin()
    env = os.environ.copy()
    env["PATH"] = str(tools) + os.pathsep + env["PATH"]
    user = "cadra_test"
    password = secrets.token_hex(24)
    print("::add-mask::" + password, flush=True)
    with tempfile.TemporaryDirectory(dir=temp) as folder:
        if os.name == "nt":
            # PostgreSQL drops Administrators membership before opening the
            # password file. Grant the runner account access explicitly.
            subprocess.run(["icacls", folder, "/inheritance:r", "/grant:r",
                            os.environ["USERNAME"] + ":(OI)(CI)F"], check=True)
        cluster = Path(folder) / "data"
        pwfile = Path(folder) / "password"
        pwfile.write_bytes(password.encode("ascii") + b"\n")
        try:
            subprocess.run([tools / "initdb", "-D", cluster, "-U", user, "--encoding=UTF8",
                            "--locale=C", "--auth=scram-sha-256", f"--pwfile={pwfile}"], check=True)
        finally:
            pwfile.unlink()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        url = f"postgres://{user}:{password}@127.0.0.1:{port}/postgres"
        env.update(RUST_LIB_BACKTRACE="1", COTEST_COLAND_DATABASE_URL=url, COTEST_COAUTH_DATABASE_URL=url)
        options = f"-p {port} -h 127.0.0.1 -c max_locks_per_transaction=1024"
        if os.name != "nt":
            options += " -c unix_socket_directories=''"
        ctl = [tools / "pg_ctl", "-D", cluster, "-w"]
        subprocess.run([*ctl, "-l", Path(folder) / "server.log", "-o", options, "start"], check=True)
        try:
            subprocess.run([sys.executable, "-B", "scripts/run-cadra-upload.py", "--workspace",
                            ROOT, "--resume-only"], env=env, cwd=ROOT / "cotest", check=True)
        except subprocess.CalledProcessError:
            # Only emit fixed milestones and source coordinates from private Station logs.
            for log in (ROOT / "cotest/artifacts/2215").glob("*/resume*/station.log"):
                data = log.read_text(encoding="utf-8", errors="replace")
                for marker in ("Station capture enabled", "Single-use Cadra worker registered",
                               "Station accepted Start", "Governor issued scoped subscriber lease",
                               "RTC_SFU_NO_AVAILABLE_NODE", "RTC_PUBLISHER_CONNECT",
                               "AudioOverflow", "RTC_RECORDER_FAILURE", "RTC_SUBSCRIBER_CONNECT",
                               "Cadra closed before", "recorder disconnected", "recorder closed before PCM",
                               "revoked grant missing", "TimeoutError", "PermissionError", "ConnectionError",
                               "missing selected tone", "Native LiveKit 1000 Hz",
                               "Verified 12 ordered RTC permit checks", "LiveKit subscriber captured",
                               "Supervisor killed before signing", "Killed before Ready signing",
                               "Station accepted signed upload", "Fresh Stop authorized", "Independent Ready producer proof verified",
                               "test result: ok"):
                    if marker in data:
                        print(log.parent.name, marker)
                pattern = (r"[\w-]+\.rs:\d+:\d+|cotest::[a-zA-Z_:]*|os error \d+|HTTP [45]\d\d"
                           r'|File "<string>", line \d+|WinError \d+|Errno \d+')
                for location in dict.fromkeys(re.findall(pattern, data)):
                    print(location)
            raise
        finally:
            subprocess.run([*ctl, "-m", "fast", "stop"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "run"))
    args = parser.parse_args()
    if local(Path(os.environ["GITHUB_WORKSPACE"])) != ROOT or os.environ["CADRA_RUNNER"] != "github-hosted":
        parser.error("only supported on an ephemeral GitHub-hosted workspace")
    (prepare if args.command == "prepare" else run)(local(Path(os.environ["RUNNER_TEMP"])))
