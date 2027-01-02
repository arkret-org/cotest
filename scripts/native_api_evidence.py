"""Cross-check ignored libtests against their independent ledgers and terminal output."""

import hashlib
import json
from pathlib import Path, PureWindowsPath
import re


PROVISIONING = "provisioning_live"
SELECTION = Path(__file__).resolve().parents[1] / "config/api-test-selection.json"


def selection():
    raw = SELECTION.read_bytes()
    return hashlib.sha256(raw).hexdigest(), json.loads(raw)["native_tests"]


def stem(entry):
    return f"{entry['target']}-{entry['symbol']}"


def exact_ledgers(directory, entries):
    expected = {stem(entry) + ".libtest" for entry in entries}
    return len(expected) == len(entries) and {path.name for path in directory.glob("*.libtest")} == expected


def catalog_matches(catalog, entries):
    groups = {}
    for entry in entries:
        groups.setdefault(entry["target"], []).append(entry)
    return (isinstance(catalog, dict) and PROVISIONING not in groups
            and set(catalog) == {*groups, PROVISIONING}
            and all(isinstance(details, dict) and isinstance(details.get("sha256"), str)
                    and re.fullmatch("[0-9a-f]{64}", details["sha256"]) for details in catalog.values())
            and all(catalog[target].get("selection") == group for target, group in groups.items()))


def command_matches(command, entry, prebuilt, frozen):
    # A shard can be inspected on another OS, under a different checkout root.
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) and arg for arg in command):
        return False
    if entry.get("environment") == "isolated_station":
        if prebuilt:
            if (len(command) < 9 or command[1] != "-B" or command[3] != "--"
                    or command[:3] != command[4:7] or command[7] != "--native-child"):
                return False
            wrapper, command = command[2], command[8:]
        else:
            if len(command) < 3:
                return False
            wrapper, command = command[1], command[2:]
        if PureWindowsPath(wrapper).name != "run-native-rust-tests.py":
            return False
    if prebuilt:
        name = PureWindowsPath(command[0]).name
        suffix = "" if frozen else r"(?:-[0-9a-f]+)?"
        if not re.fullmatch(re.escape(entry["target"]) + suffix + r"(?:\.exe)?", name):
            return False
        command = command[1:]
    else:
        if (len(command) < 12 or command[:6] != ["cargo", "test", "--locked", "--color", "never", "--manifest-path"]
                or PureWindowsPath(command[6]).name != "Cargo.toml"
                or command[7:12] != ["-p", "cotest", "--test", entry["target"], "--"]):
            return False
        command = command[12:]
    return (len(command) == 6 and command[:-1] == ["--ignored", "--exact", entry["symbol"], "--nocapture", "--logfile"]
            and PureWindowsPath(command[-1]).name == stem(entry) + ".libtest")


def provisioning_passed(directory, cases):
    return _passed(directory / "provisioning", cases)


def passed_case(directory, entry):
    return _passed(directory / stem(entry), [entry["symbol"]])


def _passed(base, cases):
    ledger = base.with_suffix(".libtest")
    log = base.with_suffix(".log")
    if (not isinstance(cases, list) or not cases
            or not all(isinstance(case, str) and re.fullmatch(r"[\w:]+", case) for case in cases)
            or len(set(cases)) != len(cases)
            or any(path.is_symlink() or not path.is_file() for path in (ledger, log))
            or sorted(ledger.read_text(encoding="utf8").splitlines()) != sorted(f"ok {name}" for name in cases)):
        return False
    # --nocapture may interleave diagnostics with the display line. Require
    # exact symbols from libtest itself and reject contradictory stdout.
    runs = summaries = 0
    displays = set()
    with log.open(encoding="utf8") as output:
        for line in output:
            running = re.fullmatch(r"running (\d+) tests?\s*", line)
            if running:
                runs += 1
                if runs > 1 or summaries or int(running[1]) != len(cases):
                    return False
            if line.startswith("test result:"):
                summaries += 1
                if not re.fullmatch(rf"test result: ok\. {len(cases)} passed; 0 failed; 0 ignored; 0 measured; "
                                    r"\d+ filtered out; finished in \d+(?:\.\d+)?s\s*", line):
                    return False
            record = re.fullmatch(r"test (\S+) \.\.\. (ok|FAILED|ignored(?:, .*)?)\s*", line)
            if record:
                symbol, status = record.groups()
                if symbol in displays or symbol not in cases or status != "ok":
                    return False
                displays.add(symbol)
    return runs == summaries == 1
