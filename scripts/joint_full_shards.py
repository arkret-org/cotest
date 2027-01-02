"""Plan and reconcile file-disjoint browser runs on independent three-Station stacks."""

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET

from native_api_evidence import (
    PROVISIONING, catalog_matches, command_matches, exact_ledgers, passed_case, provisioning_passed, selection,
)


E2E = Path(__file__).resolve().parents[1] / "e2e"
P0 = "federation/three-server-p0.spec.ts"
SETUP = "inkson-build-id"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def discover(command):
    result = subprocess.run([*command, "--list", "--reporter=json"], cwd=E2E,
                            stdout=subprocess.PIPE, check=True)
    report = json.loads(result.stdout)
    require(not report.get("errors"), "Playwright collection reported errors")
    files = defaultdict(list)
    setup = []

    def visit(suite, file, titles):
        for spec in suite["specs"]:
            name = " › ".join([*titles, spec["title"]])
            for test in spec["tests"]:
                project = test["projectName"]
                require(project in ("chrome", SETUP), f"unexpected project {project}")
                if project == SETUP:
                    setup.append([file, name])
                else:
                    files[file].append(name)
        for child in suite.get("suites", []):
            visit(child, file, [*titles, child["title"]])

    for suite in report["suites"]:
        visit(suite, suite["file"].replace("\\", "/"), [])
    require(len(files.get(P0, [])) >= 5 and setup, "missing mandatory P0 or browser setup")
    require(all(len(set(names)) == len(names) for names in files.values()), "duplicate case identity")
    return {file: sorted(names) for file, names in files.items()}, sorted(setup)


def junit(path):
    yield from cases_in(ET.parse(path).getroot())


def cases_in(xml):
    for suite in xml.findall("testsuite"):
        file = suite.attrib["name"].replace("\\", "/")
        for case in suite.findall("testcase"):
            yield suite.attrib["hostname"], file, case.attrib["name"], case


def seconds(value):
    value = float(value)
    require(math.isfinite(value) and value >= 0, "invalid timing sample")
    return value


def allocate(files, history, shards=2):
    require(type(shards) is int and 1 <= shards <= len(files), "need one or more business files per shard")
    samples = defaultdict(list)
    overhead = defaultdict(list)
    native = []
    ignored = 0
    shape = None
    slot_counts = set()
    for path in history:
        slots = None
        timing = None
        # A standalone XML supplies only browser timings. Completed runner
        # directories also supply non-overlapping per-machine overheads.
        if path.is_dir():
            summary = load(path / "summary.json")
            require(summary["server_count"] == 3 and summary["playwright_projects"] == "chrome"
                    and summary["run_profile"] in ("joint-full", "joint-full-shard")
                    and summary["status"] == "success" and summary["exit_code"] == 0,
                    "history requires successful three-Station Chrome joint-full runs")
            key = summary["network_shape"], summary["forbid_skipped_tests"], summary["native_api_prebuild"]
            require(shape in (None, key), "incompatible runner histories")
            shape = key
            index = summary["joint_full_shard"] or 1
            require(type(index) is int and index > 0, "invalid history shard")
            slots = summary.get("chrome_worker_slots")
            require(slots is None or (type(slots) is int and slots > 0), "invalid Chrome worker count")
            if slots == 1:
                timing = summary["phase_seconds"]
                if index == 1:
                    native.append(seconds(timing["native_api"]))
            path = path / "junit.xml"
        slot_counts.add(slots)
        require(len(slot_counts) == 1, "incompatible worker counts: separate serial, parallel and unknown histories")
        business_seconds = 0
        for project, file, name, case in junit(path):
            if project != "chrome":
                continue
            business_seconds += seconds(case.attrib.get("time", 0))
            if name not in files.get(file, ()):
                continue
            if any(case.find(tag) is not None for tag in ("skipped", "error", "failure")):
                ignored += 1
                continue
            duration = seconds(case.attrib["time"])
            samples[file, name].append(duration)
        if timing is not None:
            # Browser wall time also includes launch, setup and teardown.
            residual = max(0, seconds(timing["browser"]) - business_seconds)
            overhead[index-1].append(residual + sum(seconds(timing[k]) for k in (
                "prepare", "topology", "browser_prepare", "cleanup", "audit", "scan", "freeze")))
    known = {k: median(v) for k, v in samples.items()}
    fallback = median(known.values()) if known else 1
    weights = {}
    for file, names in files.items():
        local = [known[file, name] for name in names if (file, name) in known]
        default = median(local) if local else fallback
        weights[file] = sum(known.get((file, name), default) for name in names)
    # Missing overhead on one machine assumes equal preparation cost. Never
    # mix wall-clock seconds into an allocation based on case counts.
    common = median(t for values in overhead.values() for t in values) if overhead else 0
    fixed = [median(overhead[i]) if i in overhead else common for i in range(shards)]
    native_seconds = median(native) if native else 0
    loads = fixed.copy() if known else [0] * shards
    if known:
        loads[0] += native_seconds
    parts = [[] for _ in loads]
    empty = set(range(shards))
    for remaining, file in zip(range(len(files), 0, -1), sorted(files, key=lambda f: (-weights[f], f))):
        # Reserve the last files for otherwise empty shards, even if native work dominates.
        candidates = empty if remaining == len(empty) else range(shards)
        index = min(candidates, key=lambda i: (loads[i], len(parts[i]), i))
        parts[index].append(file)
        empty.discard(index)
        loads[index] += weights[file]
    slots = next(iter(slot_counts), None)
    unit = "cases" if not known else "seconds" if slots == 1 else "worker_seconds"
    return parts, dict(unit=unit, chrome_worker_slots=slots, history_inputs=len(history),
                       matched_cases=len(known), total_cases=sum(map(len, files.values())),
                       ignored_outcomes=ignored, overhead_seconds=fixed, native_seconds=native_seconds,
                       predicted_loads=loads)


NETWORK_SHAPES = ("full-mesh", "ordered-candidates")


def add_controls(parser):
    parser.add_argument("--network-shape", required=True, choices=NETWORK_SHAPES)
    parser.add_argument("--required-scenarios", required=True,
                        help="Comma-separated scenario keys, or --required-scenarios= for P0 only")
    parser.add_argument("--forbid-skipped-tests", required=True, choices=("true", "false"))
    parser.add_argument("--native-api-prebuild", required=True, choices=("true", "false"))


def requested_controls(args):
    scenarios = [name.strip().replace("\\", "/").removesuffix(".spec.ts")
                 for name in args.required_scenarios.split(",")] if args.required_scenarios else []
    return dict(network_shape=args.network_shape, shard_required_scenarios=sorted(set(scenarios)),
                forbid_skipped_tests=args.forbid_skipped_tests == "true",
                native_api_prebuild=args.native_api_prebuild == "true")


def controls(source, files):
    require(isinstance(source, dict), "missing shard controls")
    names = source.get("shard_required_scenarios")
    require(isinstance(names, list) and all(isinstance(name, str) and name and name + ".spec.ts" in files
                                           for name in names), "missing or unknown required scenario")
    require(source.get("network_shape") in NETWORK_SHAPES, "missing or invalid network shape")
    for key in ("forbid_skipped_tests", "native_api_prebuild"):
        require(type(source.get(key)) is bool, f"missing or invalid {key}")
    return dict(network_shape=source["network_shape"], shard_required_scenarios=sorted(set(names)),
                forbid_skipped_tests=source["forbid_skipped_tests"],
                native_api_prebuild=source["native_api_prebuild"])


def check_controls(data, actual):
    for key, value in controls(actual, data["files"]).items():
        require(value == data["controls"][key], f"shard setting differs from plan: {key}")


def plan(args):
    files, setup = discover(["node", str(E2E / "node_modules/@playwright/test/cli.js"), "test",
                             "--config", "playwright.config.ts", "--project=chrome",
                             "--grep-invert", "@platform-live|@native-public-reply"])
    settings = controls(requested_controls(args), files)
    parts, estimate = allocate(files, args.history, getattr(args, "shards", 2))
    selection_sha256, _ = selection()
    with args.output.open("x", encoding="utf8") as output:
        json.dump(dict(run_id=str(uuid.uuid4()), files=files, setup=setup, parts=parts,
                       selection_sha256=selection_sha256, estimate=estimate, controls=settings),
                  output, ensure_ascii=False, indent=2)
    print(f"{sum(map(len, files.values()))} business tests, files per shard: {list(map(len, parts))}")


def read_plan(path):
    data = load(path)
    require(data["selection_sha256"] == selection()[0], "different native API selection")
    require(len(data["files"].get(P0, [])) >= 5 and data["setup"], "missing mandatory P0 or setup")
    require(all(names and len(names) == len(set(names)) for names in data["files"].values()),
            "empty file or duplicate planned case")
    data["controls"] = controls(data.get("controls"), data["files"])
    parts = data["parts"]
    require(isinstance(parts, list) and parts and all(isinstance(p, list) and p for p in parts),
            "expected nonempty shards")
    require(Counter(file for part in parts for file in part) == Counter(data["files"].keys()), "invalid file partition")
    return data


def validate(args):
    data = read_plan(args.plan)
    check_controls(data, requested_controls(args))
    if getattr(args, "index", None) is not None:
        require(1 <= args.index <= len(data["parts"]), "shard index outside plan")
    return data


def select(args):
    data = validate(args)
    files, setup = discover(args.command)
    require(files == data["files"] and setup == data["setup"], "plan differs from full runner collection")
    print(json.dumps(data["parts"][args.index - 1]))


def verify_frozen_run(run, digest):
    evidence = run / "build-evidence"
    manifest = (evidence / "joint-inputs.json").read_bytes()
    require(hashlib.sha256(manifest).hexdigest() == digest, "different frozen input evidence")
    content = (evidence / "tests.json").read_bytes()
    require(hashlib.sha256(content).hexdigest() == json.loads(manifest)["tests_sha256"],
            "different frozen test catalog")
    catalog = json.loads(content)
    require(catalog_matches(catalog, selection()[1]), "different frozen native API selection")
    receipt = load(run / "provisioning-result.json")
    require(type(receipt.get("exit_code")) is int and receipt["exit_code"] == 0
            and receipt.get("binary_sha256") == catalog[PROVISIONING]["sha256"]
            and receipt.get("tests_sha256") == hashlib.sha256(content).hexdigest()
            and provisioning_passed(run, catalog[PROVISIONING].get("cases")), "incomplete frozen provisioning")
    return catalog


def verify_native(directory, digest, prebuilt, catalog=None):
    native = load(directory / "summary.json")
    current, entries = selection()
    require(native["prebuilt"] is prebuilt and type(prebuilt) is bool, "different native API mode")
    require(native["selection_sha256"] == current == digest and native["passed"] is True
            and type(native["scheduled"]) is int and type(native["executed"]) is int
            and native["scheduled"] == native["executed"] == len(native["results"]) == len(entries) > 0,
            "native API gate failed")
    if catalog is not None:
        require(prebuilt and catalog_matches(catalog, entries), "different frozen native API selection")
    expected = {(e["target"], e["symbol"]): e for e in entries}
    require(len(expected) == len(entries), "duplicate native API selector")
    binaries = {}
    for row in native["results"]:
        entry = expected.pop((row["target"], row["symbol"]), None)
        require(entry and row["passed"] is True and type(row["exit_code"]) is int and row["exit_code"] == 0
                and row.get("environment", "canonical") == entry.get("environment", "canonical")
                and row["operation_ids"] == entry["operation_ids"]
                and command_matches(row.get("command"), entry, prebuilt, catalog is not None)
                and passed_case(directory, entry),
                "incorrect native API result")
        binary = row["binary_sha256"]
        if prebuilt:
            require(isinstance(binary, str) and re.fullmatch("[0-9a-f]{64}", binary)
                    and binaries.setdefault(entry["target"], binary) == binary,
                    "inconsistent native API binary digest")
            if catalog is not None:
                require(catalog[entry["target"]]["sha256"] == binary, "native API binary differs from frozen test")
        else:
            require(binary is None, "unexpected native API binary digest")
    require(exact_ledgers(directory, entries), "missing or unexpected native API ledger")


def verify_xml_counts(node, cases):
    require(int(node.attrib["tests"]) == len(cases)
            and int(node.attrib["skipped"]) == sum(c.find("skipped") is not None for c in cases)
            and int(node.attrib["failures"]) == int(node.attrib["errors"]) == 0,
            "JUnit counters disagree with cases")


def report_wall_time(summaries):
    # Legacy summaries have no timestamps. Never approximate elapsed time by
    # summing worker durations or assuming simultaneous starts.
    windows = []
    for summary in summaries:
        if any(summary.get(key) is None for key in ("started_at", "finished_at", "duration_seconds")):
            print("Shard wall time unavailable: incomplete timing data.")
            return
        start, finish = (datetime.fromisoformat(summary[key].replace("Z", "+00:00"))
                         for key in ("started_at", "finished_at"))
        require(start.tzinfo and finish.tzinfo, "missing shard timezone")
        start, finish = start.astimezone(timezone.utc), finish.astimezone(timezone.utc)
        duration = (finish - start).total_seconds()
        require(duration >= 0 and abs(duration - seconds(summary["duration_seconds"])) <= 0.006,
                "inconsistent shard duration")
        windows.append((start, finish))
    starts, finishes = zip(*windows)
    span = (max(finishes) - min(starts)).total_seconds()
    spread = (max(starts) - min(starts)).total_seconds()
    print(f"Shard wall time: {span:.2f}s, start spread: {spread:.2f}s (requires synchronized clocks).")


def report_timing(estimate, elapsed, slots):
    if not estimate or len(elapsed) != len(estimate["predicted_loads"]):
        return
    actual = max(elapsed.values())
    if (estimate.get("unit") == "seconds" and estimate.get("chrome_worker_slots") == 1
            and all(slots[i] == 1 for i in elapsed)):
        predicted = max(estimate["predicted_loads"])
        print(f"Slowest shard: predicted {predicted:.2f}s, observed {actual:.2f}s, "
              f"error {actual - predicted:+.2f}s")
    else:
        print(f"Slowest shard: observed {actual:.2f}s. No comparable serial wall-time prediction.")


def verify_joint_run(run, summary):
    """Recheck runner, source, secret-scan and build evidence for one stack."""
    require(type(summary["exit_code"]) is int and summary["exit_code"] == 0 and summary["status"] == "success"
            and summary["source_stable"] is True and summary["source_coverage"] == "complete"
            and summary["secret_scan_status"] == "passed" and summary["managed_service_failure_count"] == 0
            and summary["selection_gate_failures"] == [], "joint runner gates failed")
    require(summary["test_execution"] == "executed",
            "incomplete execution evidence")
    bundle = summary.get("frozen_inputs_sha256")
    require(bundle is None or isinstance(bundle, str) and re.fullmatch("[0-9a-f]{64}", bundle),
            "invalid frozen bundle fingerprint")
    catalog = None
    if bundle is not None:
        require(summary["native_api_prebuild"] is True, "frozen execution requires prebuilt tests")
        catalog = verify_frozen_run(run, bundle)
    else:
        require(not (run / "build-evidence/joint-inputs.json").exists(), "missing frozen bundle fingerprint")
    freeze = load(run / "source-freeze.json")
    inputs = freeze["inputs"]
    require(freeze["source_stable"] is True and freeze["status"] == "passed"
            and freeze["source_coverage"] == "complete" and not freeze["unknown_repositories"]
            and type(freeze["recorded_repositories"]) is int
            and freeze["recorded_repositories"] == len(inputs) > 0
            and type(freeze["exit_code"]) is int and freeze["exit_code"] == 0,
            "inconsistent source freeze")
    scan = load(run / "secret-scan.json")
    require(scan["status"] == scan["self_test"] == "passed" and scan["counts"]["failing"] == 0
            and scan["store_coverage"]["status"] == "complete" and not scan["store_coverage"]["failed_containers"],
            "inconsistent secret scan")
    frozen = sorted((r["repository"], r["head"], r["source_sha256"], r["dirty_sha256"]) for r in inputs)
    return catalog, frozen


def merge(args):
    data = read_plan(args.plan)
    digest = hashlib.sha256(args.plan.read_bytes()).hexdigest()
    sources = None
    elapsed = {}
    slots = {}
    seen = set()
    skipped = 0
    count = len(data["parts"])
    require(len(args.runs) == count, "missing or extra shard results")
    runs = [(run, load(run / "summary.json")) for run in args.runs]
    bundles = {summary.get("frozen_inputs_sha256") for _, summary in runs}
    require(len(bundles) == 1, "different frozen bundles")
    for run, summary in runs:
        index = summary["joint_full_shard"]
        require(type(index) is int and 1 <= index <= count and index not in seen, "missing or duplicate shard")
        seen.add(index)
        catalog, frozen = verify_joint_run(run, summary)
        require(summary["run_profile"] == "joint-full-shard" and summary["shard_plan_sha256"] == digest
                and summary["server_count"] == 3 and summary["playwright_projects"] == "chrome",
                f"shard {index}: different plan or topology")
        check_controls(data, summary)
        if summary.get("duration_seconds") is not None:
            elapsed[index] = seconds(summary["duration_seconds"])
            slots[index] = summary.get("chrome_worker_slots")
        require(frozen and sources in (None, frozen), "different frozen inputs")
        sources = frozen
        expected = Counter(("chrome", file, name) for file in data["parts"][index - 1]
                           for name in data["files"][file])
        expected.update((SETUP, file, name) for file, name in data["setup"])
        actual = Counter()
        counts = dict(passed=0, failed=0, skipped=0, fixme=0)
        mandatory = {name + ".spec.ts" for name in data["controls"]["shard_required_scenarios"]}
        required = mandatory.intersection(data["parts"][index - 1])
        xml = ET.parse(run / "junit.xml").getroot()
        for project, file, name, case in cases_in(xml):
            require(case.find("failure") is None and case.find("error") is None, f"failed case: {name}")
            if project == SETUP or file == P0:
                require(case.find("skipped") is None, f"mandatory case skipped: {name}")
            if project == "chrome":
                if case.find("skipped") is not None:
                    fixme = case.find("properties/property[@name='fixme']") is not None
                    require(fixme or not summary["forbid_skipped_tests"], f"strict shard skipped: {name}")
                    counts["fixme" if fixme else "skipped"] += 1
                    skipped += 1
                else:
                    counts["passed"] += 1
                    required.discard(file)
            actual[project, file, name] += 1
        require(actual == expected, f"shard {index}: missing, duplicate or unexpected JUnit cases")
        require(not required, "required scenario has no passing test")
        verify_xml_counts(xml, xml.findall(".//testcase"))
        for suite in xml.findall("testsuite"):
            verify_xml_counts(suite, suite.findall("testcase"))
        require(summary["test_totals"] == counts and all(type(v) is int for v in summary["test_totals"].values()),
                "runner totals disagree with JUnit")
        directory = run / "native-api-migrations"
        if index == 1:
            require(type(summary["native_api_migrations_exit_code"]) is int
                    and summary["native_api_migrations_exit_code"] == 0, "native API runner failed")
            verify_native(directory, data["selection_sha256"], summary["native_api_prebuild"], catalog)
        else:
            require(summary["native_api_migrations_exit_code"] is None and not directory.exists(),
                    "unexpected duplicate native API run")
    if getattr(args, "require_all_passed", False):
        require(skipped == 0, f"full business execution required: {skipped} skipped or fixme")
    report_wall_time(summary for _, summary in runs)
    report_timing(data.get("estimate"), elapsed, slots)
    total = sum(map(len, data["files"].values()))
    print(f"{count} shards passed runner gates. Business cases: {total - skipped} passed, {skipped} skipped (including fixme).")


def main():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="action", required=True)
    create = commands.add_parser("plan", allow_abbrev=False)
    add_controls(create)
    create.add_argument("--shards", type=int, default=2)
    create.add_argument("--history", type=Path, action="append", default=[],
                        help="Repeat with comparable successful joint run directories or Chrome JUnit XML files")
    create.add_argument("--output", required=True, type=Path)
    preflight = commands.add_parser("validate", allow_abbrev=False)
    select_files = commands.add_parser("select", allow_abbrev=False)
    for command in (preflight, select_files):
        add_controls(command)
        command.add_argument("plan", type=Path)
    preflight.add_argument("--index", type=int)
    select_files.add_argument("index", type=int)
    select_files.add_argument("command", nargs=argparse.REMAINDER)
    verify = commands.add_parser("merge", allow_abbrev=False)
    verify.add_argument("--require-all-passed", action="store_true",
                        help="also reject explicit non-P0 fixme and any ordinary skip")
    verify.add_argument("plan", type=Path)
    verify.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    {"plan": plan, "select": select, "validate": validate, "merge": merge}[args.action](args)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, ET.ParseError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
