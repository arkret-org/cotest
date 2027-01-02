import hashlib
import json
import runpy
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint_full_shards import P0, SETUP, merge, allocate, select, plan, report_timing, report_wall_time
from native_api_evidence import selection, stem


runner = runpy.run_path(str(Path(__file__).resolve().parents[1] / "run-native-api-tests.py"))


def launch(entry, prebuilt=False):
    if prebuilt:
        command = runner["prebuilt_command"](entry, Path("bin") / entry["target"], [], {})
    else:
        command = runner["command_for"](entry)
    return [*command, "--logfile", f"{stem(entry)}.libtest"]


class WallTimeTests(unittest.TestCase):
    @patch("builtins.print")
    def test_staggered_starts_and_timezones(self, output):
        first = dict(started_at="2027-01-01T23:59:58.0000000Z", finished_at="2027-01-02T00:00:01Z",
                     duration_seconds=3)
        later = dict(started_at="2027-01-02T08:00:00+08:00", finished_at="2027-01-02T08:00:03+08:00",
                     duration_seconds=3)
        report_wall_time([later, first])
        output.assert_called_with("Shard wall time: 5.00s, start spread: 2.00s (requires synchronized clocks).")
        report_wall_time([first, {}])
        output.assert_called_with("Shard wall time unavailable: incomplete timing data.")

    def test_inconsistent_windows(self):
        for finish in ("2027-01-01T00:00:00", "2027-01-01T00:00:10Z", "2026-12-31T23:59:59Z"):
            with self.subTest(finish=finish), self.assertRaises(ValueError):
                report_wall_time([dict(started_at="2027-01-01T00:00:00Z", finished_at=finish, duration_seconds=0)])


class MergeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        digest, entries = selection()
        self.plan = root / "plan.json"
        files = {P0: [f"P0 {i}" for i in range(5)], "capacity.spec.ts": ["capacity"]}
        self.plan.write_text(json.dumps({"parts": [[P0], ["capacity.spec.ts"]], "files": files,
                                         "controls": dict(network_shape="full-mesh", shard_required_scenarios=[],
                                                          forbid_skipped_tests=True, native_api_prebuild=False),
                                         "selection_sha256": digest, "setup": [["../setup/build.ts", "build"]]}))
        self.runs = [root / "one", root / "two"]
        for index, (run, file) in enumerate(zip(self.runs, files), start=1):
            run.mkdir()
            summary = dict(joint_full_shard=index, run_profile="joint-full-shard",
                           shard_plan_sha256=hashlib.sha256(self.plan.read_bytes()).hexdigest(),
                           server_count=3, playwright_projects="chrome", exit_code=0, status="success",
                           source_stable=True, source_coverage="complete", secret_scan_status="passed",
                           managed_service_failure_count=0, selection_gate_failures=[], network_shape="full-mesh",
                           test_execution="executed", test_totals=dict(passed=len(files[file]), failed=0, skipped=0, fixme=0),
                           native_api_prebuild=False, native_api_migrations_exit_code=0 if index == 1 else None,
                           shard_required_scenarios=[], forbid_skipped_tests=True)
            (run / "summary.json").write_text(json.dumps(summary))
            (run / "secret-scan.json").write_text(json.dumps(dict(
                self_test="passed", status="passed", counts={"failing": 0},
                store_coverage=dict(status="complete", failed_containers=[]))))
            (run / "source-freeze.json").write_text(json.dumps({
                "status": "passed", "source_stable": True, "source_coverage": "complete", "exit_code": 0,
                "recorded_repositories": 1, "unknown_repositories": [], "inputs": [
                dict(repository="cotest", head="head", source_sha256="source", dirty_sha256="dirty")]}))
            xml = ET.Element("testsuites", tests=str(len(files[file])+1), skipped="0", errors="0", failures="0")
            for project, title, names in [("chrome", file, files[file]), (SETUP, "../setup/build.ts", ["build"])]:
                suite = ET.SubElement(xml, "testsuite", name=title, hostname=project, tests=str(len(names)), skipped="0", errors="0", failures="0")
                for name in names:
                    ET.SubElement(suite, "testcase", name=name)
            ET.ElementTree(xml).write(run / "junit.xml")
        native = self.runs[0] / "native-api-migrations"
        native.mkdir()
        results = []
        for entry in entries:
            results.append({**entry, "command": launch(entry), "passed": True, "exit_code": 0, "binary_sha256": None})
            (native / f"{stem(entry)}.log").write_text(
                "running 1 test\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n")
            (native / f"{stem(entry)}.libtest").write_text(f"ok {entry['symbol']}\n")
        self.native = native / "summary.json"
        self.native.write_text(json.dumps(dict(prebuilt=False, passed=True, scheduled=len(entries), executed=len(entries),
                                               selection_sha256=digest, results=results)))

    def verify(self, runs=None):
        merge(SimpleNamespace(plan=self.plan, runs=runs or self.runs))

    def update_plan(self, **settings):
        data = json.loads(self.plan.read_text())
        data["controls"].update(settings)
        self.plan.write_text(json.dumps(data))
        for run in self.runs:
            path = run / "summary.json"
            summary = json.loads(path.read_text())
            summary.update(settings, shard_plan_sha256=hashlib.sha256(self.plan.read_bytes()).hexdigest())
            path.write_text(json.dumps(summary))

    def test_coverage_attachment_requires_current_sources_and_exact_ledgers(self):
        import check_operation_test_coverage as coverage
        import shutil
        import subprocess
        root = self.plan.parent.resolve()
        run = root / "cotest/artifacts/joint/results"
        run.parent.mkdir(parents=True)
        shutil.copytree(self.runs[0], run)
        config = root / "cotest/config"
        config.mkdir()
        shutil.copy2(Path(__file__).resolve().parents[2] / "config/api-test-selection.json", config)
        entries = selection()[1]
        owner = dict(native_selector=entries[0], execution="not_supplied",
                     file=f"cotest/tests/{entries[0]['target']}.rs", test=entries[0]["symbol"])
        report = dict(native_selection=[dict(row) for row in entries],
                      test_roots=dict(selected=owner, other=dict(file="other", test="other", native_selector=None,
                                                            execution="not_supplied")))
        with patch.object(coverage.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "pwsh")):
            with self.assertRaises(subprocess.CalledProcessError):
                coverage.attach_native_results(report, root, run)
        self.assertEqual(owner["execution"], "not_supplied")
        with patch.object(coverage.subprocess, "run"):
            summary = json.loads((run / "summary.json").read_text())
            for invalid in (dict(joint_full_shard=0), dict(joint_full_shard=True),
                            dict(run_profile="joint-full"), dict(test_execution="skipped"),
                            dict(native_api_migrations_exit_code=False), dict(selection_gate_failures=["bad"])):
                with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                    (run / "summary.json").write_text(json.dumps(summary | invalid))
                    coverage.attach_native_results(report, root, run)
            self.assertEqual(owner["execution"], "not_supplied")
            summary.update(run_profile="joint-full", joint_full_shard=0)
            (run / "summary.json").write_text(json.dumps(summary))
            evidence = run / "build-evidence"
            evidence.mkdir()
            (evidence / "joint-inputs.json").write_text("{}")
            with self.assertRaisesRegex(ValueError, "missing frozen bundle"):
                coverage.attach_native_results(report, root, run)
            (evidence / "joint-inputs.json").unlink()
            report["native_selection"][0]["symbol"] = "different"
            with self.assertRaisesRegex(ValueError, "inventory changed"):
                coverage.attach_native_results(report, root, run)
            report["native_selection"] = selection()[1]
            owner["native_selector"] = entries[1]
            with self.assertRaisesRegex(ValueError, "attribution changed"):
                coverage.attach_native_results(report, root, run)
            owner["native_selector"] = entries[0]
            coverage.attach_native_results(report, root, run)
            self.assertEqual(owner["execution"], "passed")
            self.assertEqual(report["test_roots"]["other"]["execution"], "not_supplied")
            (run / "native-api-migrations" / f"{stem(entries[0])}.libtest").unlink()
            with self.assertRaisesRegex(ValueError, "incorrect native API result"):
                coverage.attach_native_results(report, root, run)

    def test_both_shards_cannot_relax_the_plan(self):
        for key, value in (("network_shape", "ordered-candidates"), ("forbid_skipped_tests", False),
                           ("native_api_prebuild", True), ("shard_required_scenarios", [])):
            with self.subTest(key=key):
                self.update_plan(network_shape="full-mesh", forbid_skipped_tests=True,
                                 native_api_prebuild=False, shard_required_scenarios=["capacity"])
                for run in self.runs:
                    path = run / "summary.json"
                    path.write_text(json.dumps({**json.loads(path.read_text()), key: value}))
                with self.assertRaisesRegex(ValueError, key):
                    self.verify()

    def test_selection_checks_required_settings_before_discovery(self):
        data = json.loads(self.plan.read_text())
        args = SimpleNamespace(plan=self.plan, output=self.plan.with_name("planned.json"),
                               network_shape="full-mesh", required_scenarios="capacity",
                               forbid_skipped_tests="true", native_api_prebuild="false",
                               history=[], command=["node"], index=1)
        with patch("joint_full_shards.discover", return_value=(data["files"], data["setup"])) as collect:
            plan(args)
            args.plan = args.output
            select(args)
            collect.reset_mock()
            args.required_scenarios = ""
            with self.assertRaisesRegex(ValueError, "shard_required_scenarios"):
                select(args)
            for field in data["controls"]:
                broken = json.loads(self.plan.read_text())
                del broken["controls"][field]
                args.plan.write_text(json.dumps(broken))
                with self.assertRaisesRegex(ValueError, "missing"):
                    select(args)
            collect.assert_not_called()

    def test_exact_run_count_and_bundle(self):
        with self.assertRaisesRegex(ValueError, "missing"):
            self.verify(self.runs[:1])
        path = self.runs[0] / "summary.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), frozen_inputs_sha256="a" * 64)))
        with self.assertRaisesRegex(ValueError, "different frozen bundles"):
            self.verify()

    def test_merge_replays_frozen_evidence(self):
        self.update_plan(native_api_prebuild=True)
        native = json.loads(self.native.read_text())
        native["prebuilt"] = True
        catalog = {"provisioning_live": {"cases": ["account", "grant"], "sha256": "c" * 64}}
        for row in native["results"]:
            row["binary_sha256"] = "a" * 64
            row["command"] = launch(row, prebuilt=True)
            catalog[row["target"]] = {"sha256": row["binary_sha256"],
                                       "selection": [e for e in selection()[1] if e["target"] == row["target"]]}
        self.native.write_text(json.dumps(native))
        content = json.dumps(catalog).encode()
        identity = json.dumps({"tests_sha256": hashlib.sha256(content).hexdigest()}).encode()
        for run in self.runs:
            evidence = run / "build-evidence"
            evidence.mkdir()
            (evidence / "tests.json").write_bytes(content)
            (evidence / "joint-inputs.json").write_bytes(identity)
            (run / "provisioning.libtest").write_text("ok account\nok grant\n")
            (run / "provisioning.log").write_text(
                "running 2 tests\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.01s\n")
            (run / "provisioning-result.json").write_text(json.dumps(
                dict(binary_sha256="c" * 64, tests_sha256=hashlib.sha256(content).hexdigest(), exit_code=0)))
            path = run / "summary.json"
            path.write_text(json.dumps(dict(json.loads(path.read_text()),
                                            frozen_inputs_sha256=hashlib.sha256(identity).hexdigest())))
        self.verify()
        receipt = self.runs[1] / "provisioning-result.json"
        original = receipt.read_text()
        for change in (dict(binary_sha256="b" * 64), dict(tests_sha256="d" * 64), dict(exit_code=False)):
            receipt.write_text(json.dumps(dict(json.loads(original), **change)))
            with self.assertRaisesRegex(ValueError, "incomplete frozen provisioning"):
                self.verify()
        receipt.write_text(original)
        (self.runs[1] / "provisioning.libtest").write_text("ok account\n")
        with self.assertRaisesRegex(ValueError, "incomplete frozen provisioning"):
            self.verify()
        (self.runs[1] / "build-evidence/tests.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "different frozen test catalog"):
            self.verify()
        native["results"][0]["binary_sha256"] = "b" * 64
        self.native.write_text(json.dumps(native))
        with self.assertRaisesRegex(ValueError, "binary differs"):
            self.verify()

    def test_zero_is_a_real_duration(self):
        path = self.runs[0] / "junit.xml"
        tree = ET.parse(path)
        for i, case in enumerate(tree.getroot().find("testsuite").findall("testcase")):
            case.set("time", "0.000" if not i else "10")
        tree.write(path)
        files = json.loads(self.plan.read_text())["files"]
        _, estimate = allocate(files, [path], 1)
        self.assertEqual(estimate["matched_cases"], 5)
        self.assertEqual(estimate["predicted_loads"], [50])

    def test_three_shards_and_nonprimary_native_gate(self):
        from shutil import copytree
        third = self.runs[1].with_name("three")
        copytree(self.runs[1], third)
        self.runs.append(third)
        data = json.loads(self.plan.read_text())
        data["files"]["extra.spec.ts"] = ["extra"]
        data["parts"].append(["extra.spec.ts"])
        self.plan.write_text(json.dumps(data))
        self.update_plan()
        path = third / "summary.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), joint_full_shard=3)))
        path = third / "junit.xml"
        path.write_text(path.read_text().replace("capacity", "extra"))
        self.verify(self.runs[::-1])
        with self.assertRaisesRegex(ValueError, "missing"):
            self.verify(self.runs[:2])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.verify([third, third, self.runs[0]])

    def test_partition_and_duplicate(self):
        self.verify()
        with self.assertRaisesRegex(ValueError, "duplicate shard"):
            self.verify([self.runs[0]] * 2)

    def test_native_api_must_only_run_on_the_first_shard(self):
        (self.runs[1] / "native-api-migrations").mkdir()
        with self.assertRaisesRegex(ValueError, "duplicate native API"):
            self.verify()

    def test_missing_or_extra_case(self):
        path = self.runs[1] / "junit.xml"
        tree = ET.parse(path)
        suite = tree.getroot().find("testsuite")
        suite.remove(suite.find("testcase"))
        for extra in (False, True):
            if extra:
                ET.SubElement(suite, "testcase", name="wrong")
            tree.write(path)
            with self.assertRaisesRegex(ValueError, "JUnit cases"):
                self.verify()

    def test_skipped_p0(self):
        path = self.runs[0] / "junit.xml"
        tree = ET.parse(path)
        ET.SubElement(tree.getroot().find(".//testcase"), "skipped")
        tree.write(path)
        with self.assertRaisesRegex(ValueError, "mandatory case skipped"):
            self.verify()

    def test_different_source(self):
        path = self.runs[1] / "source-freeze.json"
        path.write_text(path.read_text().replace('"head": "head"', '"head": "other"'))
        with self.assertRaisesRegex(ValueError, "different frozen inputs"):
            self.verify()


    def test_skip_policy_and_counters(self):
        part = self.runs[1]
        tree = ET.parse(part / "junit.xml")
        xml = tree.getroot()
        case = xml.find(".//testcase")
        ET.SubElement(case, "skipped")
        for node in (xml, xml.find("testsuite")):
            node.set("skipped", "1")
        tree.write(part / "junit.xml")
        path = part / "summary.json"
        summary = json.loads(path.read_text())
        summary["test_totals"].update(passed=0, skipped=1)
        path.write_text(json.dumps(summary))
        with self.assertRaisesRegex(ValueError, "strict shard skipped"):
            self.verify()
        ET.SubElement(ET.SubElement(case, "properties"), "property", name="fixme")
        tree.write(part / "junit.xml")
        with self.assertRaisesRegex(ValueError, "runner totals"):
            self.verify()
        summary["test_totals"].update(skipped=0, fixme=1)
        path.write_text(json.dumps(summary))
        self.verify()
        with self.assertRaisesRegex(ValueError, "skipped or fixme"):
            merge(SimpleNamespace(plan=self.plan, runs=self.runs, require_all_passed=True))
        case.remove(case.find("properties"))
        tree.write(part / "junit.xml")
        summary["test_totals"].update(skipped=1, fixme=0)
        path.write_text(json.dumps(summary))
        self.update_plan(forbid_skipped_tests=False)
        self.verify()
        with self.assertRaisesRegex(ValueError, "skipped or fixme"):
            merge(SimpleNamespace(plan=self.plan, runs=self.runs, require_all_passed=True))
        self.update_plan(shard_required_scenarios=["capacity"])
        with self.assertRaisesRegex(ValueError, "no passing"):
            self.verify()

    def test_inconsistent_audit(self):
        for filename, key in (("secret-scan.json", "secret scan"), ("source-freeze.json", "source freeze")):
            with self.subTest(filename):
                path = self.runs[1] / filename
                original = path.read_text()
                path.write_text(json.dumps(dict(json.loads(original), status="failed")))
                with self.assertRaisesRegex(ValueError, key):
                    self.verify()
                path.write_text(original)

    def test_unlisted_native_ledger_is_not_mergeable(self):
        (self.native.parent / "stale.libtest").write_text("ok unexpected")
        with self.assertRaisesRegex(ValueError, "unexpected native API ledger"):
            self.verify()

    def test_inconsistent_native_coverage(self):
        original = self.native.read_text()
        for mutation in ("empty", "failed", "duplicate", "changed", "code", "manifest", "mode",
                         "environment", "operations", "digest", "count", "false_exit", "command", "logfile", "target"):
            with self.subTest(mutation):
                data = json.loads(original)
                if mutation == "empty":
                    data.update(results=[], executed=1, scheduled=1)
                elif mutation == "command":
                    data["results"][0]["command"][-4] = "another"
                elif mutation == "logfile":
                    data["results"][0]["command"][-1] = "wrong.libtest"
                elif mutation == "target":
                    data["results"][0]["command"][10] = "other"
                elif mutation == "false_exit":
                    data["results"][0]["exit_code"] = False
                elif mutation == "count":
                    data["executed"] = float(data["executed"])
                elif mutation == "mode":
                    data["prebuilt"] = True
                elif mutation == "digest":
                    data["results"][0]["binary_sha256"] = "f" * 64
                elif mutation == "operations":
                    data["results"][0]["operation_ids"] = []
                elif mutation == "environment":
                    data["results"][0]["environment"] = "unexpected"
                elif mutation == "failed":
                    data["results"][0]["passed"] = False
                elif mutation == "duplicate":
                    data["results"][1] = data["results"][0]
                elif mutation == "changed":
                    data["results"][0]["symbol"] = "wrong"
                elif mutation == "code":
                    data["results"][0]["exit_code"] = 1
                else:
                    data["selection_sha256"] = "different"
                self.native.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, "native API"):
                    self.verify()
        self.native.write_text(original)
        next(self.native.parent.glob("*.libtest")).write_text("ok other")
        with self.assertRaisesRegex(ValueError, "native API"):
            self.verify()

    def test_prebuilt_requires_consistent_native_digests(self):
        self.update_plan(native_api_prebuild=True)
        data = json.loads(self.native.read_text())
        data["prebuilt"] = True
        for row in data["results"]:
            row["command"] = launch(row, prebuilt=True)
            row["binary_sha256"] = hashlib.sha256(row["target"].encode()).hexdigest()
        self.native.write_text(json.dumps(data))
        self.verify()
        data["results"][0]["binary_sha256"] = "bad"
        self.native.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "binary digest"):
            self.verify()

    def test_false_summary_counts(self):
        path = self.runs[0] / "summary.json"
        data = json.loads(path.read_text())
        data["test_totals"]["passed"] = 0
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "runner totals"):
            self.verify()

    def test_false_xml_counts(self):
        path = self.runs[0] / "junit.xml"
        xml = ET.parse(path)
        xml.getroot().set("tests", "0")
        xml.write(path)
        with self.assertRaisesRegex(ValueError, "JUnit counters"):
            self.verify()


class AllocationTests(unittest.TestCase):
    def test_worker_history_and_slowest_shard_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            files = {str(i): ["case"] for i in range(4)}
            xml = ET.Element("testsuites")
            for file in files:
                suite = ET.SubElement(xml, "testsuite", name=file, hostname="chrome")
                ET.SubElement(suite, "testcase", name="case", time="10")
            path = run / "junit.xml"
            ET.ElementTree(xml).write(path)
            summary = dict(run_profile="joint-full", joint_full_shard=None, status="success",
                           exit_code=0, server_count=3, playwright_projects="chrome", network_shape="full-mesh",
                           forbid_skipped_tests=True, native_api_prebuild=False,
                           phase_seconds=dict(browser=24, prepare=5, topology=0, native_api=7, browser_prepare=0,
                                              cleanup=0, audit=0, scan=0, freeze=0))

            def sample(slots):
                (run / "summary.json").write_text(json.dumps(dict(summary, chrome_worker_slots=slots)))
                return allocate(files, [run])[1]

            for estimate in (sample(None), sample(2), allocate(files, [path])[1]):
                self.assertEqual(estimate["unit"], "worker_seconds")
                self.assertEqual(estimate["predicted_loads"], [20, 20])
                self.assertEqual(estimate["native_seconds"], 0)
                self.assertEqual(estimate["overhead_seconds"], [0, 0])
            with self.assertRaisesRegex(ValueError, "incompatible worker"):
                allocate(files, [run, path])
            with self.assertRaisesRegex(ValueError, "invalid Chrome"):
                sample(True)
            summary["phase_seconds"].update(browser=44)
            serial = sample(1)
            self.assertEqual(serial["unit"], "seconds")
            self.assertEqual(serial["predicted_loads"], [36, 29])
            with patch("builtins.print") as output:
                report_timing(serial, {1: 32, 2: 38}, {1: 1, 2: 1})
                output.assert_called_with("Slowest shard: predicted 36.00s, observed 38.00s, error +2.00s")
                legacy = serial.copy()
                del legacy["chrome_worker_slots"]
                report_timing(legacy, {1: 32, 2: 38}, {1: 1, 2: 1})
                self.assertIn("No comparable", output.call_args.args[0])
                report_timing(serial, {1: 32, 2: 38}, {1: 1, 2: 2})
                self.assertIn("No comparable", output.call_args.args[0])

    def test_variable_partition(self):
        files = {str(n): ["case"] for n in range(11)}
        for count in (1, 2, 3, 7, 11):
            parts, estimate = allocate(files, [], count)
            self.assertEqual(len(parts), count)
            self.assertTrue(all(parts))
            self.assertCountEqual(sum(parts, []), files.keys())
            self.assertEqual(sum(estimate["predicted_loads"]), 11)
        for invalid in (0, -1, 12):
            with self.assertRaises(ValueError):
                allocate(files, [], invalid)

    def test_history(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            summary = dict(run_profile="joint-full-shard", joint_full_shard=1, status="success",
                           exit_code=0, server_count=3, playwright_projects="chrome", network_shape="full-mesh",
                           forbid_skipped_tests=True, native_api_prebuild=False,
                           chrome_worker_slots=1, phase_seconds=dict(browser=90, prepare=12, topology=0, native_api=20, browser_prepare=0,
                                              cleanup=0, audit=0, scan=0, freeze=0))
            (run / "summary.json").write_text(json.dumps(summary))
            files = {str(i): ["case"] for i in range(12)}
            xml = ET.Element("testsuites")
            for name in files:
                suite = ET.SubElement(xml, "testsuite", name=name, hostname="chrome")
                case = ET.SubElement(suite, "testcase", name="case", time="10")
                if name in ("0", "1", "2"):
                    case.set("time", "999")
                    ET.SubElement(case, ("failure", "error", "skipped")[int(name)])
            ET.ElementTree(xml).write(run / "junit.xml")
            parts, estimate = allocate(files, [run])
            self.assertEqual(list(map(len, parts)), [5, 7])
            self.assertEqual(estimate["predicted_loads"], [82, 82])
            self.assertEqual(estimate["matched_cases"], 9)
            self.assertEqual(estimate["ignored_outcomes"], 3)
            self.assertEqual(sorted(sum(parts, [])), sorted(files))
            summary["phase_seconds"]["native_api"] = 1000
            (run / "summary.json").write_text(json.dumps(summary))
            self.assertTrue(all(allocate(files, [run])[0]))
            self.assertEqual(allocate(files, [])[1]["predicted_loads"], [6, 6])
            summary["status"] = "failure"
            (run / "summary.json").write_text(json.dumps(summary))
            with self.assertRaisesRegex(ValueError, "successful"):
                allocate(files, [run])


if __name__ == "__main__":
    unittest.main()
