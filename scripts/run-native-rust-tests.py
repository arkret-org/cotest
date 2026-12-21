#!/usr/bin/env python3
"""Run native tests with isolated TLS authority and per-process client trust."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import uuid


CLIENT_CONFIG_SCOPE = "COTEST_NATIVE_CLIENT_CONFIG_ROOT"
PROVISION_EVIDENCE = "COTEST_AGENT_PROVISION_JOINT_DIR"
SERVICE_LOGS = "COTEST_SERVICE_LOG_DIR"
LIBTEST_REPORT_ROOT = "COTEST_NATIVE_LIBTEST_REPORT_ROOT"
EVIDENCE_ROOT = Path(__file__).resolve().parents[1] / "artifacts" / "native-rust"
PROVISION_BINARIES = ("agent_provision_production", "agent_vectors_production")


def provision_binary(executable: str) -> str | None:
    name = Path(executable).name
    for binary in PROVISION_BINARIES:
        if re.fullmatch(re.escape(binary) + r"(?:-[0-9a-f]+)?(?:\.exe)?", name):
            return binary
    return None


def evidence_scope(command: list[str], environment: dict[str, str],
                   artifact_root: Path) -> Path | None:
    if PROVISION_EVIDENCE in environment:
        value = environment[PROVISION_EVIDENCE]
        path = Path(value)
        existing = os.path.lexists(path)
        consumes_provision = provision_binary(command[0]) is not None
        if (not value or not path.is_absolute()
                or (existing and (consumes_provision or not path.is_dir()))):
            raise RuntimeError("explicit provision evidence requires an absolute fresh directory")
    if SERVICE_LOGS in environment:
        value = environment[SERVICE_LOGS]
        path = Path(value)
        if (not value or not path.is_absolute()
                or (os.path.lexists(path) and not path.is_dir())):
            raise RuntimeError("explicit service logs require an absolute directory")
    if PROVISION_EVIDENCE in environment and SERVICE_LOGS in environment:
        return None
    base = artifact_root.absolute()
    if base.resolve() != base:
        raise RuntimeError("native evidence root cannot traverse a linked directory")
    run_id = environment.get("GITHUB_RUN_ID", "local")
    attempt = environment.get("GITHUB_RUN_ATTEMPT", "0")
    run_id = run_id if re.fullmatch(r"[0-9]+", run_id) else "local"
    attempt = attempt if re.fullmatch(r"[0-9]+", attempt) else "0"
    label = re.sub(r"[^A-Za-z0-9_.-]", "_", Path(command[0]).name)[:80].strip("._-")
    scope = base / f"{run_id}-{attempt}" / f"{label or 'native'}-{uuid.uuid4().hex}"
    scope.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if scope.parent.resolve() != scope.parent:
        raise RuntimeError("native evidence scope cannot traverse a linked directory")
    scope.mkdir(mode=0o700)
    if os.name != "nt":
        scope.chmod(0o700)
    environment.setdefault(PROVISION_EVIDENCE, str(scope / "agent-provision"))
    if SERVICE_LOGS not in environment:
        services = scope / "services"
        services.mkdir(mode=0o700)
        environment[SERVICE_LOGS] = str(services)
    return scope


def invoke_native_child(command: list[str], environment: dict[str, str],
                        artifact_root: Path) -> int:
    scope = evidence_scope(command, environment, artifact_root)
    record = {"binary": provision_binary(command[0]), "status": "started", "exit_code": None}

    def save() -> None:
        if scope is not None:
            path = scope / "native-child.json"
            path.write_text(json.dumps(record) + "\n", encoding="utf-8")
            if os.name != "nt":
                path.chmod(0o600)

    save()
    try:
        result = run_native_command(command, environment)
    except BaseException:
        record["status"] = "launch_failed"
        save()
        raise
    record.update(status="completed", exit_code=result.returncode)
    save()
    return result.returncode


def run_native_command(command: list[str], environment: dict[str, str]):
    report_root = environment.get(LIBTEST_REPORT_ROOT)
    if report_root is None:
        return subprocess.run(command, env=environment, check=False)
    root = Path(report_root)
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        raise RuntimeError("native libtest reports require an owned absolute directory")
    if any(argument == "--logfile" or argument.startswith("--logfile=") for argument in command[1:]):
        raise RuntimeError("native libtest reports cannot replace an explicit logfile")
    identifier = uuid.uuid4().hex
    ledger = root / f"{identifier}.log"
    # Stable libtest's own result file is separate from concurrent test-body
    # diagnostics. Its JSON stdout format still requires a nightly compiler.
    child_environment = environment.copy()
    child_environment.pop(LIBTEST_REPORT_ROOT)
    # Cargo also sends rustdoc's temporary executable through the target
    # runner. Rustdoc owns its arguments and reports its tests to Cargo.
    executable = Path(command[0]).resolve()
    if (executable.name in {"rust_out", "rust_out.exe"}
            and executable.parent.name.startswith("rustdoctest")
            and executable.parent.parent == Path(tempfile.gettempdir()).resolve()):
        return subprocess.run(command, env=child_environment, check=False)
    result = subprocess.run([*command, "--logfile", str(ledger)], env=child_environment, check=False)
    tests = []
    for line in ledger.read_text(encoding="utf-8").splitlines():
        ignored = re.fullmatch(r"ignored: (.*) (\S+)", line)
        if ignored is not None:
            tests.append({"name": ignored[2], "status": "ignored", "reason": ignored[1]})
            continue
        match = re.fullmatch(r"(ok|failed|ignored) (.+)", line, flags=re.IGNORECASE)
        if match is None:
            raise RuntimeError("unrecognized native libtest result record")
        tests.append({"name": match[2], "status": {"ok": "passed", "failed": "failed",
                      "ignored": "ignored"}[match[1].lower()]})
    record = {"binary": str(Path(command[0]).resolve()), "tests": tests, "exit_code": result.returncode}
    (root / f"{identifier}.json").write_text(json.dumps(record) + "\n", encoding="utf-8")
    return result


def native_child(command: list[str], *, artifact_root: Path = EVIDENCE_ROOT) -> int:
    if not command:
        raise RuntimeError("native child requires an executable")
    if "COTEST_NATIVE_WORKSPACE_PLAN" in os.environ:
        from native_workspace_execution import run_child
        return run_child(command, os.environ.copy(),
                         lambda environment: isolated_native_child(command, environment, artifact_root))
    return isolated_native_child(command, os.environ.copy(), artifact_root)


def isolated_native_child(command: list[str], environment: dict[str, str], artifact_root: Path) -> int:
    # Cargo supplies its own path to test executables even when the caller
    # selected a different launcher for nested builds.
    nested_cargo = environment.pop("COTEST_NATIVE_INHERITED_CARGO", None)
    if nested_cargo:
        environment["CARGO"] = nested_cargo
    inherited = environment.get(CLIENT_CONFIG_SCOPE)
    if inherited is not None:
        root = Path(inherited)
        if (not root.is_dir()
                or environment.get("INKSON_CONFIG_PATH") != str(root / "inkson" / "config.json")):
            raise RuntimeError("native client configuration scope is inconsistent")
        return invoke_native_child(command, environment, artifact_root)
    with tempfile.TemporaryDirectory(prefix="cotest-native-client-") as scratch:
        root = Path(scratch)
        environment = environment.copy()
        environment.setdefault("COTEST_PYTHON_BIN", sys.executable)
        environment.update({
            CLIENT_CONFIG_SCOPE: str(root),
            "INKSON_CONFIG_PATH": str(root / "inkson" / "config.json"),
        })
        return invoke_native_child(command, environment, artifact_root)


def cargo_native_runner(command: list[str], directory: Path) -> list[str]:
    if Path(command[0]).stem.lower() != "cargo":
        return command
    offset = 2 if len(command) > 1 and command[1].startswith("+") else 1
    compiler = [shutil.which("rustc") or "rustc"]
    if offset == 2:
        compiler.append(command[1])
    version = subprocess.run(
        [*compiler, "-vV"], check=True, capture_output=True, text=True,
    ).stdout
    host = next((line.removeprefix("host: ") for line in version.splitlines()
                 if line.startswith("host: ")), None)
    if not host:
        raise RuntimeError("rustc did not report its native host target")
    runner_variable = "CARGO_TARGET_" + host.upper().replace("-", "_") + "_RUNNER"
    if os.environ.get(runner_variable):
        raise RuntimeError("native tests cannot replace an existing Cargo runner")
    cargo_home = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
    roots = [*(parent / ".cargo" for parent in (Path.cwd(), *Path.cwd().parents)), cargo_home]
    configurations = []
    for root in roots:
        legacy = root / "config"
        current = root / "config.toml"
        # Cargo itself still prefers the extensionless file when both exist.
        # Refuse it rather than inspect config.toml while Cargo uses another file.
        if legacy.is_file():
            raise RuntimeError(f"rename legacy Cargo config to config.toml: {legacy}")
        if current.is_file():
            configurations.append(current)
    for index, argument in enumerate(command[offset:], start=offset):
        if argument == "--config" and index + 1 < len(command):
            value = command[index + 1]
        elif argument.startswith("--config="):
            value = argument.removeprefix("--config=")
        else:
            continue
        if "runner" in value:
            raise RuntimeError("native tests cannot replace an explicit Cargo runner")
        if Path(value).is_file():
            configurations.append(Path(value))
    for path in configurations:
        configuration = tomllib.loads(path.read_text(encoding="utf-8"))
        for target, settings in configuration.get("target", {}).items():
            if (target == host or target.startswith("cfg(")) and "runner" in settings:
                raise RuntimeError("native tests cannot replace a configured Cargo runner")
        if "include" in configuration:
            raise RuntimeError("native runner requires explicit review of included Cargo configuration")
    runner = [sys.executable, "-B", str(Path(__file__).resolve()), "--native-child"]
    configuration = directory / "native-runner.toml"
    configuration.write_text(
        f"[target.{host}]\nrunner = {json.dumps(runner)}\n", encoding="utf-8",
    )
    return [*command[:offset], "--config", str(configuration), *command[offset:]]


def openssl(executable: str, *arguments: str) -> None:
    subprocess.run(
        [executable, *arguments], check=True, stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def run(command: list[str], *, cargo_messages: Path | None = None,
        libtest_report: Path | None = None) -> int:
    if libtest_report is not None:
        if (cargo_messages is not None or not libtest_report.is_absolute()
                or libtest_report.parent.resolve() != libtest_report.parent
                or os.path.lexists(libtest_report)
                or LIBTEST_REPORT_ROOT in os.environ):
            raise RuntimeError("native libtest report requires a fresh absolute unlinked path")
        offset = 2 if len(command) > 1 and command[1].startswith("+") else 1
        if Path(command[0]).stem.lower() != "cargo" or command[offset:offset + 1] != ["test"]:
            raise RuntimeError("native libtest reports require a Cargo test invocation")
    executable = shutil.which("openssl")
    if executable is None:
        raise RuntimeError("openssl is required to create native test TLS credentials")
    with tempfile.TemporaryDirectory(prefix="cotest-native-tls-") as scratch:
        directory = Path(scratch).resolve()
        ca = directory / "ca.pem"
        ca_key = directory / "ca-key.pem"
        key = directory / "server-key.pem"
        request = directory / "server.csr"
        leaf = directory / "server.pem"
        chain = directory / "server-chain.pem"
        extensions = directory / "server.ext"
        extensions.write_text(
            "basicConstraints=critical,CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            "subjectAltName=IP:127.0.0.1\n",
            encoding="ascii",
        )
        openssl(
            executable, "req", "-x509", "-newkey", "rsa:3072", "-nodes",
            "-sha256", "-days", "2", "-subj", "/CN=Cotest native test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(ca_key), "-out", str(ca),
        )
        openssl(
            executable, "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-sha256", "-subj", "/CN=Cotest native test server",
            "-keyout", str(key), "-out", str(request),
        )
        openssl(
            executable, "x509", "-req", "-in", str(request),
            "-CA", str(ca), "-CAkey", str(ca_key), "-CAcreateserial",
            "-sha256", "-days", "2", "-extfile", str(extensions),
            "-out", str(leaf),
        )
        openssl(
            executable, "verify", "-CAfile", str(ca),
            "-purpose", "sslserver", "-verify_ip", "127.0.0.1", str(leaf),
        )
        chain.write_bytes(leaf.read_bytes() + ca.read_bytes())
        for private_key in (key, ca_key):
            private_key.chmod(0o600)
        environment = os.environ.copy()
        # The run-scoped Station certificate is valid only for loopback. A host
        # proxy must not intercept requests between the native fixture services.
        # Keep the caller's existing exclusions and proxy configuration intact.
        no_proxy = dict.fromkeys(
            entry.strip()
            for value in (environment.get("NO_PROXY", ""), environment.get("no_proxy", ""),
                          "127.0.0.1,localhost,::1")
            for entry in value.split(",") if entry.strip()
        )
        environment["NO_PROXY"] = environment["no_proxy"] = ",".join(no_proxy)
        if environment.get("CARGO") and Path(command[0]).stem.lower() == "cargo":
            environment["COTEST_NATIVE_INHERITED_CARGO"] = environment["CARGO"]
        environment.setdefault("COTEST_PYTHON_BIN", sys.executable)
        environment.update({
            "COLAND_TLS_CERT_PATH": str(chain),
            "COLAND_TLS_KEY_PATH": str(key),
            "COTEST_RUN_SCOPED_CA_PEM": str(ca),
            "SSL_CERT_FILE": str(ca),
            "INKSON_CONFIG_PATH": str(directory / "inkson" / "config.json"),
        })
        environment.pop(CLIENT_CONFIG_SCOPE, None)
        if libtest_report is not None:
            reports = directory / "libtest"
            reports.mkdir(mode=0o700)
            environment[LIBTEST_REPORT_ROOT] = str(reports)
        if "COTEST_NATIVE_WORKSPACE_PLAN" in environment:
            from native_workspace_execution import configure_environment
            configure_environment(environment)
        command = cargo_native_runner(command, directory)
        if cargo_messages is None:
            # Preserve Cargo target headers and libtest records in execution
            # order on the caller's inherited stdout, without adding a pipe.
            result = subprocess.run(
                command, env=environment, stderr=subprocess.STDOUT, check=False,
            )
            if libtest_report is not None:
                records = [json.loads(path.read_text(encoding="utf-8"))
                           for path in sorted(reports.glob("*.json"))]
                with libtest_report.open("x", encoding="utf-8") as output:
                    json.dump({"schema_version": 1, "invocations": records,
                               "cargo_exit_code": result.returncode}, output)
                if os.name != "nt":
                    libtest_report.chmod(0o600)
            return result.returncode
        if (not cargo_messages.is_absolute()
                or cargo_messages.parent.resolve() != cargo_messages.parent):
            raise RuntimeError("Cargo message output requires a fresh absolute unlinked path")
        with cargo_messages.open('x', encoding='utf-8') as output:
            result = subprocess.run(command, env=environment, stdout=output, check=False)
        if os.name != 'nt':
            cargo_messages.chmod(0o600)
        # Only Cargo writes this channel. Keep outer keystore lease diagnostics
        # on their original stdout and preserve rendered compiler errors.
        for line in cargo_messages.read_text(encoding='utf-8').splitlines():
            message = json.loads(line)
            if message.get('reason') == 'compiler-message':
                rendered = message.get('message', {}).get('rendered')
                if rendered:
                    print(rendered, file=sys.stderr, end='')
        return result.returncode


def main() -> int:
    command = sys.argv[1:]
    if command[:1] == ["--native-child"]:
        return native_child(command[1:])
    if command[:1] == ["--"]:
        command = command[1:]
    cargo_messages = None
    libtest_report = None
    if command[:1] == ["--libtest-report"]:
        if len(command) < 4:
            print("Native libtest report requires an output and Cargo command", file=sys.stderr)
            return 2
        libtest_report = Path(command[1])
        command = command[2:]
    if command[:1] == ['--cargo-messages']:
        if len(command) < 4:
            print('Cargo message capture requires an output and full no-run Cargo command', file=sys.stderr)
            return 2
        cargo_messages = Path(command[1])
        command = command[2:]
        if (Path(command[0]).stem.lower() != 'cargo' or 'test' not in command[:3]
                or '--no-run' not in command or '--message-format=json' not in command):
            print('Cargo message capture is restricted to the full no-run test build', file=sys.stderr)
            return 2
    if not command:
        print("usage: run-native-rust-tests.py [--] command [arguments ...]", file=sys.stderr)
        return 2
    try:
        if libtest_report is None:
            return run(command, cargo_messages=cargo_messages)
        return run(command, cargo_messages=cargo_messages, libtest_report=libtest_report)
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        print(f"native test TLS setup failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # Native tests start separate issuers, stations and custody CLIs. Their
    # temporary KeyStore directories must be private from creation.
    if os.name == "posix":
        os.umask(0o077)
    sys.exit(main())
