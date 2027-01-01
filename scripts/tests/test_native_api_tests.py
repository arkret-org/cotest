import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import tempfile

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
spec = importlib.util.spec_from_file_location("native_migrations", SCRIPTS / "run-native-api-tests.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class NativeMigrationsTests(unittest.TestCase):
    def test_prebuild_limits_windows_jobs_without_overriding_the_caller(self):
        for platform, jobs, expected in [("win32", None, "2"), ("win32", "1", "1"), ("linux", None, None)]:
            with self.subTest(platform=platform, jobs=jobs), patch.object(sys, "platform", platform), \
                    patch.object(runner.subprocess, "check_output", side_effect=OSError("stop before build")) as cargo:
                env = {"CARGO_BUILD_JOBS": jobs} if jobs else {}
                with self.assertRaisesRegex(OSError, "stop before build"):
                    runner.prebuild([{"target": "sample"}], env)
                self.assertEqual(cargo.call_args.kwargs["env"].get("CARGO_BUILD_JOBS"), expected)
                self.assertEqual(env.get("CARGO_BUILD_JOBS"), jobs)

    def test_isolated_test_uses_native_tls_without_replacing_canonical_trust(self):
        isolated = {"target": "api_mls_migrations", "symbol": "receipt", "environment": "isolated_station"}
        self.assertIn("run-native-rust-tests.py", runner.command_for(isolated)[1])
        self.assertEqual(runner.command_for({**isolated, "environment": "canonical"})[0], "cargo")

    def test_exact_live_selection_explicitly_runs_the_ignored_entrypoint(self):
        command = runner.command_for({"target": "realm_genesis_commit_stream", "symbol": "canonical_realm_genesis_api_migration"})
        self.assertEqual(command[command.index("--test") + 1], "realm_genesis_commit_stream")
        self.assertEqual(command[command.index("--") + 1:], ["--ignored", "--exact", "canonical_realm_genesis_api_migration", "--nocapture"])

    def test_only_one_naturally_passed_case_closes_live_coverage(self):
        green = "test sample ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s\n"
        entry = {"target": "test", "symbol": "sample"}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            log = path / "test-sample.log"
            ledger = path / "test-sample.libtest"
            log.write_text(green)
            self.assertFalse(runner.passed_case(path, entry))
            ledger.write_text("ok sample\n")
            self.assertTrue(runner.passed_case(path, entry))
            for text in ["", green.replace("1 passed", "0 passed"), green.replace("0 ignored", "1 ignored"),
                         green.replace("0 failed", "1 failed"), green.replace("sample", "other"), green * 2,
                         green.replace("1 passed", "0 passed") + green,
                         green.replace("0.00s", "..s"), "test sample ... FAILED\n" + green,
                         "test rival ... ignored, requires live services\n" + green,
                         "test sample ... ok\n" + green]:
                log.write_text(text)
                self.assertFalse(runner.passed_case(path, entry))
            log.write_text(green)
            for value in ("ok wrong", "ok sample\nok sample", "failed sample"):
                ledger.write_text(value)
                self.assertFalse(runner.passed_case(path, entry))

    def test_frozen_test_catalog_rejects_mutation_and_selection_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            out = root / "tests"
            source = root / "input"
            source.write_bytes(b"fixture")
            entries = [{"target": "sample"}]

            def build(group, environment, package_root):
                return {group[0]["target"]: (source, runner.binary_digest(source))}, []

            with patch.object(runner, "prebuild", side_effect=build) as compile_tests, patch.object(
                    runner.subprocess, "check_output", return_value="fixture_a: test\nfixture_b: test\n"):
                runner.prepare_tests(out, entries, {})
                self.assertEqual(compile_tests.call_count, 2)
            digest = runner.binary_digest(out / "tests.json")
            binaries, _ = runner.frozen_tests(out, entries, digest)
            self.assertEqual(set(binaries), {"sample", "provisioning_live"})
            cases = ["fixture_a", "fixture_b"]
            self.assertFalse(runner.provisioning_passed(root, cases))
            for lines in ("", "ok fixture_a", "ok fixture_a\nok fixture_a", "ok fixture_a\nfailed fixture_b"):
                (root / "provisioning.libtest").write_text(lines)
                self.assertFalse(runner.provisioning_passed(root, cases))
            (root / "provisioning.libtest").write_text("ok fixture_b\nok fixture_a\n")
            self.assertTrue(runner.provisioning_passed(root, cases))
            with patch.object(runner.subprocess, "check_output", return_value="0 tests, 0 benchmarks"):
                with self.assertRaisesRegex(RuntimeError, "missing"):
                    runner.provisioning_cases(source, [], {})
            with self.assertRaisesRegex(RuntimeError, "manifest"):
                runner.frozen_tests(out, entries, "0" * 64)
            with self.assertRaisesRegex(RuntimeError, "selection"):
                runner.frozen_tests(out, [], digest)
            binaries["sample"][0].write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "changed frozen test binary"):
                runner.frozen_tests(out, entries, digest)

    def test_prebuilt_canonical_and_isolated(self):
        binary = Path("/cargo/target/debug/deps/test")
        entry = {"target": "sample", "symbol": "case"}
        for env in ("canonical", "isolated_station"):
            with self.subTest(env):
                child = {"PATH": "bin"}
                command = runner.prebuilt_command(dict(entry, environment=env), binary, ["/lib"], child)
                self.assertEqual(command[-5:], [str(binary), "--ignored", "--exact", "case", "--nocapture"])
                self.assertEqual("--native-child" in command, env == "isolated_station")
                self.assertTrue(any("/lib" in v for v in child.values()))
