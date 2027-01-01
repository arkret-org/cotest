from __future__ import annotations

import importlib.util
import io
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "check_operation_test_coverage.py"
SPEC = importlib.util.spec_from_file_location("operation_test_coverage", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
inventory = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = inventory
SPEC.loader.exec_module(inventory)


OP_ONE = "ak.server.read.describe.v1"
OP_TWO = "ak.self.committed_event.read.scan.v1"
SDK_OPERATIONS = f"""pub enum ServiceOperationId {{
    ServerReadDescribeV1,
    SelfCommittedEventReadScanV1,
}}
impl ServiceOperationId {{
    pub const SERVER_READ_DESCRIBE_V1: &'static str = "{OP_ONE}";
    pub const SELF_COMMITTED_EVENT_READ_SCAN_V1: &'static str =
        "{OP_TWO}";
    pub const fn as_str(self) -> &'static str {{
        match self {{
            Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,
            Self::SelfCommittedEventReadScanV1 => {{
                Self::SELF_COMMITTED_EVENT_READ_SCAN_V1
            }}
        }}
    }}
}}
"""


def directory_link(link: Path, target: Path) -> None:
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        if link.lstat().st_reparse_tag != stat.IO_REPARSE_TAG_MOUNT_POINT:
            raise AssertionError("Expected an actual Windows directory junction")
    else:
        link.symlink_to(target, target_is_directory=True)


class OperationTestCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.write(
            "arkret/spec/v1/artifacts/registry/operation-registry.json",
            json.dumps(
                {
                    "operations": [
                        {"operation": OP_ONE, "http": "GET /_arkret/describe"},
                        {"operation": OP_TWO, "http": "GET /_arkret/self/events"},
                    ]
                }
            ),
        )
        self.write(
            "arkret-rust-sdk/crates/wire/src/generated/operation_ids.rs",
            SDK_OPERATIONS,
        )
        self.write(
            "coland/crates/storage/src/contract_tests.rs",
            rust_test("shared_storage_oracle", OP_ONE, "assert_eq!(value, value);")
        )
        self.write(
            "coland/crates/server/tests/http_api/negative.rs",
            rust_test("rejects_invalid_selector", OP_ONE, "assert!(result.is_err());"),
        )
        duplicate = rust_test("exact_protocol_oracle", OP_TWO, "assert_eq!(actual, expected);")
        self.write("cotest/tests/oracle_a.rs", duplicate)
        self.write("cotest/tests/oracle_b.rs", duplicate)
        self.write(
            "cotest/e2e/tests/flow.spec.ts",
            ts_test("describe product flow", OP_ONE),
        )
        self.write(
            "inkson/tests/e2e/download.spec.ts",
            ts_test("downloads product file", OP_TWO),
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, relative: str, content: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))

    def test_concurrent_workspaces_have_isolated_paths_and_registries(self) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        with tempfile.TemporaryDirectory() as other:
            root = Path(other).resolve()
            shutil.copytree(self.root, root, dirs_exist_ok=True)
            marker = root / "cotest/tests/oracle_b.rs"
            marker.unlink()
            expected = [inventory.generate(path) for path in (self.root, root)]
            self.assertNotEqual(expected[0], expected[1])
            barrier = Barrier(2)
            discover = inventory.discover_layer_sources

            def synchronized(path):
                barrier.wait(timeout=10)
                return discover(path)

            with mock.patch.object(inventory, "discover_layer_sources", synchronized):
                with ThreadPoolExecutor(max_workers=2) as workers:
                    self.assertEqual(list(workers.map(inventory.generate, (self.root, root))), expected)

    def test_ignored_workspace_ancestors_preserve_all_five_source_layers(self) -> None:
        expected = inventory.generate(self.root)
        layers = expected["generated_from"]["test_layers"]
        self.assertEqual(len(layers), 5)
        self.assertTrue(all(layer["source_file_count"] > 0 for layer in layers.values()))
        for ignored in inventory.IGNORED_DIRS:
            self.write(
                f"cotest/tests/{ignored}/phantom.rs",
                rust_test("must_stay_excluded", OP_ONE, "assert_eq!(actual, expected);"),
            )
        self.assertEqual(inventory.generate(self.root), expected)
        with tempfile.TemporaryDirectory() as parent:
            for ancestor in sorted(inventory.IGNORED_DIRS):
                with self.subTest(ancestor=ancestor):
                    nested = Path(parent) / ancestor / "workspace"
                    shutil.copytree(self.root, nested)
                    self.assertEqual(inventory.generate(nested), expected)

    def test_direct_discovery_ignores_only_paths_below_its_workspace(self) -> None:
        nested = self.root / "artifacts/tests/nested-workspace"
        self.write("artifacts/tests/nested-workspace/cotest/src/harness/helper.rs", "fn ordinary() {}")
        self.write("artifacts/tests/nested-workspace/cotest/tests/case.rs", "#[test] fn live() {}")
        self.write("artifacts/tests/nested-workspace/cotest/tests/artifacts/old.rs", "#[test] fn retired() {}")
        expected = nested / "cotest/tests/case.rs"
        layer = next(item for item in inventory.discover_layer_sources(nested) if item.name == "cotest_rust")
        self.assertEqual(layer.files, (expected,))
        self.assertEqual(inventory.broader_test_sources(nested), {expected})
        self.assertFalse(inventory.source_file(expected, self.root))
        self.assertEqual(list(inventory.source_paths(nested, ".rs", self.root)), [])

    def test_source_walk_prunes_ignored_and_directory_links_without_losing_sources(self) -> None:
        sources = self.root / "source-walk"
        for relative in ("nested/kept.rs", "nested/deeper/kept.ts", "plain.rs", ".rs", "not-source.txt"):
            self.write("source-walk/" + relative, "#[test] fn source() {}")
        for ignored in inventory.IGNORED_DIRS:
            self.write(f"source-walk/{ignored}/deep/test.rs", "#[test] fn excluded() {}")
            self.write(f"source-walk/nested/{ignored}/test.ts", "test('excluded', () => {});")
        outside = self.root / "outside-sources"
        outside.mkdir()
        (outside / "outside.rs").write_text("#[test] fn external() {}", encoding="utf-8")
        directory_link(sources / "linked-directory", outside)
        if os.name == "nt":
            # A real hardlink needs no symlink privilege. This Windows branch
            # proves hardlink handling, not file-symlink support.
            os.link(outside / "outside.rs", sources / "linked-file.rs")
            missing_directory = self.root / "missing-directory"
            missing_directory.mkdir()
            directory_link(sources / "dangling.rs", missing_directory)
            missing_directory.rmdir()
            self.assertEqual(
                (sources / "dangling.rs").lstat().st_reparse_tag,
                stat.IO_REPARSE_TAG_MOUNT_POINT,
            )
        else:
            (sources / "linked-file.rs").symlink_to(outside / "outside.rs")
            (sources / "dangling.rs").symlink_to(outside / "missing.rs")

        visited = []
        walk = os.walk
        def observed_walk(*args, **kwargs):
            self.assertFalse(kwargs["followlinks"])
            for entry in walk(*args, **kwargs):
                visited.append(Path(entry[0]))
                yield entry
        with mock.patch.object(inventory.os, "walk", side_effect=observed_walk):
            actual = {suffix: set(inventory.source_paths(sources, suffix, self.root)) for suffix in (".rs", ".ts")}
        for suffix in (".rs", ".ts"):
            # Windows rglob follows junctions, so explicitly exclude that
            # external directory from the previous-walker comparison.
            previous = {
                path for path in sources.rglob("*" + suffix)
                if inventory.source_file(path, self.root)
                and sources / "linked-directory" not in path.parents
            }
            self.assertEqual(actual[suffix], previous)
        self.assertIn(sources / "linked-file.rs", actual[".rs"])
        self.assertIn(sources / "nested/deeper/kept.ts", actual[".ts"])
        self.assertNotIn(sources / "dangling.rs", actual[".rs"])
        self.assertNotIn(sources / "linked-directory/outside.rs", actual[".rs"])
        self.assertTrue(visited)
        self.assertTrue(all(not any(part in inventory.IGNORED_DIRS for part in path.relative_to(self.root).parts) for path in visited))
        self.assertNotIn(sources / "linked-directory", visited)

    def test_source_walk_starting_directory_link_matches_previous_rglob(self) -> None:
        self.write("actual-source/nested/kept.rs", "#[test] fn kept() {}")
        self.write("actual-source/nested/uppercase.RS", "#[test] fn uppercase() {}")
        self.write("actual-source/target/ignored.rs", "#[test] fn excluded() {}")
        root_link = self.root / "root-source-link"
        directory_link(root_link, self.root / "actual-source")
        expected = {path for path in root_link.rglob("*.rs") if inventory.source_file(path, self.root)}
        actual = set(inventory.source_paths(root_link, ".rs", self.root))
        self.assertEqual(actual, expected)
        self.assertIn(root_link / "nested/kept.rs", actual)
        self.assertEqual(root_link / "nested/uppercase.RS" in actual, (root_link / "nested/uppercase.RS").match("*.rs"))

    def test_client_scenario_helpers_without_test_attribute_are_collected(self) -> None:
        self.write("cotest/crates/inkson-client-tests/src/scenarios/actual_client.rs", 'async fn live_observer() { let op = "' + OP_TWO + '"; assert!(result.is_ok()); }')
        layers = inventory.discover_layer_sources(self.root)
        cotest = next(layer for layer in layers if layer.name == "cotest_rust")
        self.assertIn(self.root / "cotest/crates/inkson-client-tests/src/scenarios/actual_client.rs", cotest.files)

    def test_harness_inline_tests_are_assigned_without_inventing_a_protocol_oracle(self) -> None:
        relative = "cotest/src/harness/client/event_submit_retry.rs"
        self.write(relative, 'const OPERATION: &str = "' + OP_TWO + '";\n'
                   '#[cfg(test)] mod tests { #[test] fn retry_hint() { assert!(true); } }\n')
        self.write("cotest/src/harness/ordinary.rs", 'const OPERATION: &str = "' + OP_TWO + '";\n')
        cotest = next(layer for layer in inventory.discover_layer_sources(self.root)
                      if layer.name == "cotest_rust")
        self.assertIn(self.root / relative, cotest.files)
        self.assertNotIn(self.root / "cotest/src/harness/ordinary.rs", cotest.files)
        result = inventory.generate(self.root)
        self.assertEqual(result["closure"]["unattributed_helper_refs"],
                         [dict(operation_id=OP_TWO, file=relative, line=1)])
        self.assertEqual(result["closure"]["unknown_test_files"], [])

    def test_test_like_files_outside_cotest_source_roots_remain_unassigned(self) -> None:
        self.write("cotest/other-tests/unassigned.rs",
                   rust_test("unknown_location", OP_TWO, "assert!(result.is_ok());"))
        with self.assertRaisesRegex(ValueError, "unknown_test_files"):
            inventory.generate(self.root)

    def test_retained_evidence_and_linked_external_sources_cannot_change_the_test_inventory(self) -> None:
        expected = inventory.generate(self.root)
        self.write(
            "cotest/artifacts/backup/files/tests/original.rs",
            rust_test("retained_original", OP_ONE, "assert!(result.is_ok());"),
        )
        self.write(
            "cotest/artifacts/backup/files/tests/retired.rs",
            rust_test("retained_retired", "ak.self.retired.command.v1", "assert!(result.is_err());"),
        )
        external = self.root / "outside-inventory"
        external.mkdir()
        (external / "external.rs").write_text(
            rust_test("external_sentinel", "ak.self.unregistered.command.v1", "assert!(result.is_err());"),
            encoding="utf-8",
        )
        directory_link(self.root / "cotest/tests/linked-external", external)
        self.assertEqual(inventory.generate(self.root), expected)

    def test_generates_full_matrix_and_exact_duplicate_oracle(self) -> None:
        result = inventory.generate(self.root)
        self.assertEqual(result["dimensions"]["operation_count"], 2)
        self.assertEqual(result["dimensions"]["matrix_cell_count"], 10)
        self.assertEqual(len(result["matrix"]), 10)
        self.assertEqual(result["closure"]["unknown_test_files"], [])
        self.assertEqual(result["closure"]["unknown_operation_literals"], [])
        self.assertEqual(result["closure"]["unassigned_responsibilities"], [])

        storage = matrix_cell(result, OP_ONE, "coland_unit")["responsibilities"]
        self.assertEqual(len(storage["storage_parity"]), 1)
        self.assertTrue(storage["storage_parity"][0]["protected_oracle"])
        negative = matrix_cell(result, OP_ONE, "coland_http")["responsibilities"]
        self.assertEqual(len(negative["security_negative"]), 1)
        product = matrix_cell(result, OP_ONE, "cotest_e2e")["responsibilities"]
        self.assertEqual(len(product["product_flow"]), 1)

        self.assertEqual(len(result["duplicate_candidates"]), 1)
        candidate = result["duplicate_candidates"][0]
        self.assertEqual(candidate["operation_id"], OP_TWO)
        self.assertEqual(candidate["responsibility"], "protocol_kat")
        self.assertEqual(
            candidate["retained_oracle"]["file"], "cotest/tests/oracle_a.rs"
        )
        self.assertEqual(
            candidate["deletion_candidates"][0]["file"],
            "cotest/tests/oracle_b.rs",
        )

    def test_fingerprints_preserve_literal_urls_whitespace_and_raw_strings(self):
        path_a = "cotest/tests/oracle_a.rs"
        path_b = "cotest/tests/oracle_b.rs"
        def case(value):
            return rust_test("read_url", OP_TWO, f"let url = {value};\n    assert!(read(url));")
        for left, right in [
            ('"https://a.example/x"', '"https://b.example/x"'),
            ('"https://a.example/x"', '"https://a.example/y"'),
            ('"a b"', '"a  b"'),
            ('r#"a  \n b"#', 'r#"a\n b"#'),
        ]:
            with self.subTest(left=left, right=right):
                self.write(path_a, case(left))
                self.write(path_b, case(right))
                self.assertEqual(inventory.generate(self.root)["duplicate_candidates"], [])
                self.assertNotEqual(inventory.evidence_fingerprints(case(left), OP_TWO)["input_sha256"],
                                    inventory.evidence_fingerprints(case(right), OP_TWO)["input_sha256"])
        text = case('"https://a.example"')
        self.write(path_a, text)
        self.write(path_b, text.replace("let url", "// comment\n    let /* test */ url"))
        self.assertEqual(len(inventory.generate(self.root)["duplicate_candidates"]), 1)

    def test_browser_url_and_regex_literals_are_not_comments(self):
        def browser(url, regex):
            return (f"test('real host', () => {{ const url = '{url}';\n"
                    f"const op = '{OP_ONE}'; const route = /{regex}/;\n"
                    "expect(send(url, op)).toMatch(route); });")
        left = browser("https://a.example/x", "[}]")
        self.write("cotest/e2e/tests/left.spec.ts", left)
        (self.root / "cotest/tests/oracle_b.rs").unlink()
        for right in (browser("https://b.example/x", "[}]"),
                      browser("https://a.example/y", "[}]"),
                      browser("https://a.example/x", "[{]")):
            with self.subTest(right=right):
                self.write("cotest/e2e/tests/right.spec.ts", right)
                self.assertEqual(inventory.generate(self.root)["duplicate_candidates"], [])
                self.assertNotEqual(inventory.evidence_fingerprints(left, OP_ONE)["input_sha256"],
                                    inventory.evidence_fingerprints(right, OP_ONE)["input_sha256"])
        self.write("cotest/e2e/tests/right.spec.ts", left.replace("const url", "/* comment */ const url"))
        self.assertEqual(len(inventory.generate(self.root)["duplicate_candidates"]), 1)

    def test_fixtures_and_environments_are_not_interchangeable(self):
        path = "cotest/tests/oracle_b.rs"
        original = (self.root / path).read_text()
        self.write(path, "fn setup() { host_b() }\n" + original)
        self.assertEqual(inventory.generate(self.root)["duplicate_candidates"], [])
        self.write(path, original)
        self.write("cotest/config/api-test-selection.json", json.dumps({"native_tests": [
            dict(target="oracle_b", symbol="exact_protocol_oracle", environment="isolated_station")
        ]}))
        self.assertEqual(inventory.generate(self.root)["duplicate_candidates"], [])

    def test_typescript_regex_does_not_close_scope_or_consume_division(self):
        sample = ('test("x", () => { const q = /}/; const t = "https://example/"; '
                  'expect(total / 2).toBe(3); });')
        scopes = inventory.typescript_test_scopes(sample)
        self.assertEqual(len(scopes), 1)
        self.assertEqual(sample[scopes[0].end:], ");")
        self.assertIn("https://example/", inventory.typescript_source(sample)[1])
        self.assertEqual(inventory.typescript_test_scopes(sample.split(" });")[0]), [])
        self.assertEqual(len(inventory.typescript_test_scopes(sample.replace("/}/", "/* } */ /}/"))), 1)

    def test_loss_of_http_duty_is_fatal_even_if_rust_reference_remains(self):
        self.write("cotest/tests/read.rs", rust_test("read", OP_ONE, "assert!(ok);"))
        output = self.root / "duties.json"
        report = inventory.generate(self.root)
        output.write_text(json.dumps(inventory.coverage_baseline(report)))
        (self.root / "coland/crates/server/tests/http_api/negative.rs").unlink()
        current = inventory.generate(self.root)
        self.assertEqual(current["closure"]["uncovered_operation_ids"], [])
        with self.assertRaisesRegex(ValueError, "missing coland_http.security_negative"):
            inventory.validate_coverage_baseline(current, output)

    def test_shared_helper_retains_every_asserted_root_and_ignored_selector(self):
        path = "cotest/tests/ledger.rs"
        self.write(path, """
fn request() { let id = ServiceOperationId::ServerReadDescribeV1; }
fn check() { assert_eq!(value, expected); }
#[test] fn first() { request(); check(); }
#[test] #[ignore] fn second() { request(); assert!(ok); }
#[test] fn no_assertion() { request(); }
""")
        self.write("cotest/config/api-test-selection.json", json.dumps({"native_tests": [
            dict(target="ledger", symbol="second", environment="isolated_station")
        ]}))
        report = inventory.generate(self.root)
        cell = matrix_cell(report, OP_ONE, "cotest_rust")
        row, = cell["responsibilities"]["protocol_kat"]
        roots = {report["test_roots"][i]["test"]: report["test_roots"][i] for i in row["test_roots"]}
        self.assertEqual(set(roots), {"first", "second"})
        self.assertEqual(roots["first"]["assertions"], [dict(file=path, scope="check", lines=[3])])
        self.assertTrue(roots["second"]["ignored"])
        self.assertEqual(roots["second"]["environment"], "isolated_station")
        self.assertEqual(roots["second"]["execution"], "not_supplied")

    def test_baseline_tolerates_comments_but_rejects_new_coverage_gaps(self) -> None:
        output = self.root / "inventory.json"
        report = inventory.generate(self.root)
        output.write_text(inventory.serialized(inventory.coverage_baseline(report)), encoding="utf-8")
        source = self.root / "cotest/tests/oracle_a.rs"
        source.write_bytes(b"// explanatory note\n" + source.read_bytes())
        inventory.validate_coverage_baseline(inventory.generate(self.root), output)
        report["closure"]["uncovered_operation_ids"].append(OP_ONE)
        with self.assertRaisesRegex(ValueError, "lost coverage"):
            inventory.validate_coverage_baseline(report, output)

    def test_baseline_rejects_selector_only_regressions_and_stale_entries(self):
        output = self.root / "inventory.json"
        report = inventory.generate(self.root)
        output.write_text(inventory.serialized(inventory.coverage_baseline(report)), encoding="utf-8")
        report["closure"]["registry_gate_only_operation_ids"].append(OP_ONE)
        with self.assertRaisesRegex(ValueError, "only registry evidence"):
            inventory.validate_coverage_baseline(report, output)
        output.write_text(inventory.serialized(inventory.coverage_baseline(report)), encoding="utf-8")
        inventory.validate_coverage_baseline(report, output)
        report["closure"]["registry_gate_only_operation_ids"].clear()
        with self.assertRaisesRegex(ValueError, "stale registry-only"):
            inventory.validate_coverage_baseline(report, output)

    def test_baseline_reports_both_differences_without_rewriting_exemptions(self) -> None:
        output = self.root / "inventory.json"
        baseline = inventory.serialized({"required_evidence": {}, "allowed_uncovered_operation_ids": [OP_TWO], "registry_gate_only_operation_ids": []})
        output.write_bytes(baseline.encode("utf-8"))
        for gaps, expected in [
            ([], [f"coverage exemptions without a current gap: {OP_TWO}"]),
            ([OP_ONE], [f"operations lost coverage or lack an approved gap: {OP_ONE}",
                        f"coverage exemptions without a current gap: {OP_TWO}"]),
        ]:
            with self.subTest(gaps=gaps), self.assertRaises(ValueError) as caught:
                inventory.validate_coverage_baseline({"matrix": [], "closure": {"uncovered_operation_ids": gaps, "registry_gate_only_operation_ids": []}}, output)
            self.assertEqual(str(caught.exception).splitlines(), expected)
            self.assertEqual(output.read_bytes(), baseline.encode("utf-8"))

    def test_sdk_associated_constants_retain_real_operation_evidence_and_source_lines(self) -> None:
        path = "coland/crates/server/tests/http_api/constants.rs"
        self.write(path, """#[tokio::test]
async fn typed_http_operations() {
    let first = arkret_wire::ServiceOperationId::SERVER_READ_DESCRIBE_V1;
    let second = ServiceOperationId::SELF_COMMITTED_EVENT_READ_SCAN_V1;
    assert_eq!(actual, expected);
}
""")
        result = inventory.generate(self.root)
        for operation, line in ((OP_ONE, 3), (OP_TWO, 4)):
            evidence = matrix_cell(result, operation, "coland_http")["responsibilities"]["http_binding"]
            row = next(item for item in evidence if item["file"] == path)
            self.assertEqual(row["scope"], "typed_http_operations")
            self.assertEqual(row["occurrence_lines"], [line])
            self.assertTrue(row["assertion_preview"])
        # Names alone in TypeScript do not refer to Rust SDK constants.
        self.assertEqual(inventory.operation_references(
            "ServiceOperationId::SERVER_READ_DESCRIBE_V1", ".ts",
            {"SERVER_READ_DESCRIBE_V1": OP_ONE},
        ), [])

    def test_route_evidence_requires_a_real_builder_in_an_asserted_test(self):
        path = "cotest/tests/route.rs"
        self.write(path, r"""
#[test] fn asserted() {
    let text = r#"client.get("/_arkret/describe")"#;
    client.get("/_arkret/self/events");
    assert!(ok);
}
#[test] fn bare() { client.get("/_arkret/describe"); }
""")
        result = inventory.generate(self.root)
        evidence = [(cell["operation_id"], row["scope"]) for cell in result["matrix"]
                    for rows in cell["responsibilities"].values() for row in rows if row["file"] == path]
        self.assertEqual(evidence, [(OP_TWO, "asserted")])

    def test_reachable_builder_returning_a_fixed_array(self):
        path = "cotest/tests/terminal.rs"
        self.write(path, r"""
fn requests() -> [RequestBuilder; 1] {
    [client.get(&format!(
        "/_arkret/self/events?include_terminal=true"
    ))]
}
#[test] fn terminal() {
    for request in requests() { assert!(request.send().is_ok()); }
}
""")
        result = inventory.generate(self.root)
        evidence = [(cell["operation_id"], row["scope"], result["test_roots"][row["test_roots"][0]]["test"])
                    for cell in result["matrix"] for rows in cell["responsibilities"].values()
                    for row in rows if row["file"] == path]
        self.assertEqual(evidence, [(OP_TWO, "requests", "terminal")])

    def test_typescript_disabled_commented_and_unasserted_tests_cannot_earn_credit(self):
        path = "cotest/e2e/tests/disabled.spec.ts"
        self.write(path, ts_test("skipped", OP_TWO).replace("test(", "test.skip(")
                   + ts_test("deferred", OP_TWO).replace("test(", "test.fixme(")
                   + "/*" + ts_test("fixture", OP_TWO) + "*/"
                   + ts_test("no check", OP_TWO).replace("expect(", "// expect(")
                   + ts_test("actual", OP_ONE).replace("expect(", f"/*{OP_TWO}*/ expect("))
        result = inventory.generate(self.root)
        evidence = [(cell["operation_id"], row["scope"]) for cell in result["matrix"]
                    for rows in cell["responsibilities"].values() for row in rows if row["file"] == path]
        self.assertEqual(evidence, [(OP_ONE, "actual")])

    def test_typescript_trailing_helper_cannot_extend_a_test(self):
        self.write("cotest/e2e/tests/trailing.spec.ts", ts_test("real test", OP_ONE) +
                   'function unused() { return "' + OP_TWO + '"; }')
        result = inventory.generate(self.root)
        self.assertEqual([row["operation_id"] for row in result["closure"]["unattributed_helper_refs"]], [OP_TWO])

    def test_sdk_constant_reference_cannot_hide_an_unassigned_test_file(self) -> None:
        self.write("coland/other-tests/unassigned.rs", """#[test]
fn typed_operation() {
    let operation = ServiceOperationId::SERVER_READ_DESCRIBE_V1;
    assert!(result.is_ok());
}
""")
        with self.assertRaisesRegex(ValueError, "unknown_test_files"):
            inventory.generate(self.root)

    def test_sdk_constant_outside_formal_registry_fails_closed(self) -> None:
        self.write(
            "arkret-rust-sdk/crates/wire/src/generated/operation_ids.rs",
            "pub const RETIRED_V1: &'static str = \"ak.self.retired.command.v1\";",
        )
        with self.assertRaisesRegex(ValueError, "outside the registry"):
            inventory.generate(self.root)

    def test_sdk_enum_aliases_merge_with_constants_without_changing_fingerprints(self) -> None:
        path = "coland/crates/server/tests/http_api/enums.rs"
        self.write(path, """#[tokio::test]
async fn typed_enum_operations() {
    let first = arkret_wire::ServiceOperationId::ServerReadDescribeV1;
    let same = ServiceOperationId::SERVER_READ_DESCRIBE_V1;
    let literal = "ak.server.read.describe.v1";
    let second = ServiceOperationId::SelfCommittedEventReadScanV1;
    assert_eq!(actual, expected);
}
""")
        result = inventory.generate(self.root)
        with mock.patch.object(
            inventory, "RUST_OPERATION_CONSTANT_REFERENCE",
            re.compile(r"\bServiceOperationId::([A-Z][A-Z0-9_]*)\b"),
        ):
            previous = inventory.generate(self.root)
        old_row = next(
            row for row in matrix_cell(previous, OP_ONE, "coland_http")["responsibilities"]["http_binding"]
            if row["file"] == path
        )
        self.assertEqual(old_row["occurrence_lines"], [4, 5])
        for operation, lines in ((OP_ONE, [3, 4, 5]), (OP_TWO, [6])):
            evidence = matrix_cell(result, operation, "coland_http")["responsibilities"]["http_binding"]
            row = next(item for item in evidence if item["file"] == path)
            self.assertEqual(row["scope_kind"], "rust_test")
            self.assertEqual(row["occurrence_lines"], lines)
            original = (self.root / path).read_text()
            scope = inventory.rust_test_scopes(original)[0]
            fingerprints = inventory.evidence_fingerprints(original[scope.start:scope.end], operation)
            for key, value in fingerprints.items():
                self.assertEqual(row[key], value)
                if operation == OP_ONE:
                    self.assertEqual(row[key], old_row[key])

    def test_sdk_enum_helper_is_not_promoted_to_a_test(self) -> None:
        path = "cotest/tests/enum_helper.rs"
        self.write(path, """fn helper() {
    let operation = ServiceOperationId::ServerReadDescribeV1;
    assert!(result.is_ok());
}
""")
        result = inventory.generate(self.root)
        self.assertEqual(result["closure"]["unattributed_helper_refs"],
                         [dict(operation_id=OP_ONE, file=path, line=2)])

    def test_only_test_reachable_helpers_with_oracles_contribute(self):
        path = "coland/crates/http/src/routes.rs"
        self.write(path, """
fn production() { let a = ServiceOperationId::ServerReadDescribeV1; }
#[cfg(test)] mod tests {
    fn unused() { let a = ServiceOperationId::ServerReadDescribeV1; }
    fn indirect() { let a = ServiceOperationId::SelfCommittedEventReadScanV1; }
    fn first() { indirect(); }
    #[test] fn actual() {
        let _sample = r#"unused(); }"#;
        // unused();
        first();
        assert!(true);
    }
}
""")
        result = inventory.generate(self.root)
        rows = [r for cell in result["matrix"] for group in cell["responsibilities"].values()
                for r in group if r["file"] == path]
        self.assertEqual([r["scope"] for r in rows], ["indirect"])
        self.assertEqual(result["test_roots"][rows[0]["test_roots"][0]]["test"], "actual")
        self.assertEqual([r["line"] for r in result["closure"]["unattributed_helper_refs"]], [2, 4])

    def test_unasserted_call_and_quoted_call_do_not_cover_helpers(self):
        path = "cotest/tests/unasserted.rs"
        self.write(path, """
fn unasserted() { let a = ServiceOperationId::ServerReadDescribeV1; }
#[test] fn no_oracle() { unasserted(); /* assert!(true); */ }
#[test] fn quoted() { assert_eq!("unasserted()", "unasserted()"); }
""")
        self.assertEqual(inventory.generate(self.root)["closure"]["unattributed_helper_refs"],
                         [dict(operation_id=OP_ONE, file=path, line=2)])

    def test_sdk_enum_reference_cannot_hide_an_unassigned_test_file(self) -> None:
        self.write("coland/other-tests/unassigned.rs", """#[test]
fn typed_operation() {
    let operation = ServiceOperationId::ServerReadDescribeV1;
    assert!(result.is_ok());
}
""")
        with self.assertRaisesRegex(ValueError, "unknown_test_files"):
            inventory.generate(self.root)

    def test_sdk_enum_as_str_and_constants_must_be_closed(self) -> None:
        mutations = {
            "unknown_target": SDK_OPERATIONS.replace(
                "Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,",
                "Self::ServerReadDescribeV1 => Self::UNREGISTERED_V1,",
            ),
            "missing_variant_arm": SDK_OPERATIONS.replace(
                "Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,", "",
            ),
            "duplicate_variant_arm": SDK_OPERATIONS.replace(
                "Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,",
                "Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1, "
                "Self::ServerReadDescribeV1 => Self::SERVER_READ_DESCRIBE_V1,",
            ),
            "undeclared_variant": SDK_OPERATIONS.replace(
                "Self::ServerReadDescribeV1 =>", "Self::UndeclaredV1 =>",
            ),
            "reused_target": SDK_OPERATIONS.replace(
                "Self::SELF_COMMITTED_EVENT_READ_SCAN_V1\n", "Self::SERVER_READ_DESCRIBE_V1\n",
            ),
        }
        for name, text in mutations.items():
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "SDK operation"):
                inventory.sdk_operation_symbols(text, {OP_ONE, OP_TWO})

    def test_main_generates_exact_utf8_inventory_on_supported_python(self) -> None:
        output = self.root / "generated-inventory.json"
        self.assertEqual(
            inventory.main(["--workspace-root", str(self.root), "--output", str(output)]),
            0,
        )
        expected = inventory.serialized(inventory.coverage_baseline(inventory.generate(self.root))).encode("utf-8")
        self.assertEqual(output.read_bytes(), expected)
        inventory.validate_coverage_baseline(inventory.generate(self.root), output)

    def test_lf_sources_with_escaped_cr_literals_generate_without_rewriting_bytes(self) -> None:
        relative = "cotest/tests/escaped.rs"
        content = rust_test("escaped_literals", OP_ONE, r'assert_eq!("\r\n", "\r\n");')
        self.write(relative, content)
        source = self.root / relative
        original = source.read_bytes()
        self.assertNotIn(b"\r", original)
        self.assertIn(br"\r\n", original)
        output = self.root / "inventory.json"
        self.assertEqual(inventory.main(["--workspace-root", str(self.root), "--output", str(output)]), 0)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(output.read_bytes(), inventory.serialized(inventory.coverage_baseline(inventory.generate(self.root))).encode("utf-8"))

    def test_non_lf_sources_fail_before_overwriting_existing_output(self) -> None:
        output = self.root / "inventory.json"
        original_output = b"retained previous inventory\n"
        for relative in (
            "coland/crates/storage/src/contract_tests.rs",
            "cotest/tests/oracle_a.rs",
            "cotest/e2e/tests/flow.spec.ts",
            "arkret-rust-sdk/crates/wire/src/generated/operation_ids.rs",
        ):
            source = self.root / relative
            original_source = source.read_bytes()
            for ending in (b"\r\n", b"\r"):
                with self.subTest(source=relative, ending=ending):
                    changed = original_source.replace(b"\n", ending)
                    source.write_bytes(changed)
                    output.write_bytes(original_output)
                    stderr = io.StringIO()
                    with mock.patch.object(sys, "stderr", stderr):
                        result = inventory.main(["--workspace-root", str(self.root), "--output", str(output)])
                    self.assertEqual(result, 1)
                    self.assertIn("LF line endings", stderr.getvalue())
                    self.assertIn(str(source), stderr.getvalue())
                    self.assertEqual(output.read_bytes(), original_output)
                    self.assertEqual(source.read_bytes(), changed)
                source.write_bytes(original_source)

    def test_inventory_is_independent_of_native_discovery_order(self) -> None:
        self.write("cotest/tests/a/b.rs", rust_test("nested_oracle", OP_ONE, "assert_eq!(actual, expected);"))
        self.write("cotest/tests/a.rs", rust_test("sibling_oracle", OP_ONE, "assert_eq!(actual, expected);"))
        expected = inventory.generate(self.root)
        discover = inventory.discover_layer_sources
        def reversed_sources(root):
            return tuple(inventory.LayerSource(layer.name, tuple(reversed(layer.files))) for layer in discover(root))
        with mock.patch.object(inventory, "discover_layer_sources", side_effect=reversed_sources):
            self.assertEqual(inventory.generate(self.root), expected)

    def test_linked_repository_roots_keep_the_same_inventory_and_source_digests(self) -> None:
        expected = inventory.generate(self.root)
        linked = self.root / "linked-workspace"
        linked.mkdir()
        for repository in ("arkret", "arkret-rust-sdk", "coland", "cotest", "inkson"):
            directory_link(linked / repository, self.root / repository)
        self.assertEqual(inventory.generate(linked), expected)

    def test_relative_source_identity_refuses_outside_paths_and_parent_traversal(self) -> None:
        with mock.patch.object(inventory, "WORKSPACE_ROOT", self.root.resolve()):
            for path in (
                self.root.parent / "outside.rs",
                self.root / "coland" / ".." / ".." / "outside.rs",
            ):
                with self.subTest(path=path), self.assertRaises(ValueError):
                    inventory.relative_path(path)

    def test_registry_negative_fixture_is_bound_to_the_literal_and_scope(self) -> None:
        scope = inventory.rust_test_scopes("#[test] fn operation_selector_is_exact_versioned_and_route_bound() {}")[0]
        path = "cotest/tests/operation_registry_gate.rs"
        classify = inventory.classify_non_registry_literal
        self.assertEqual(classify(path, scope, "ak.server.read.unknown.v1", ""), "security_negative_selector")
        self.assertIsNone(classify(path, scope, "ak.server.read.unknowm.v1", ""))
        self.assertIsNone(classify("cotest/tests/other.rs", scope, "ak.server.read.unknown.v1", ""))

    def test_negative_words_do_not_hide_misspelled_operation(self) -> None:
        self.write(
            "cotest/e2e/tests/negative.spec.ts",
            ts_test("rejects invalid selector", "ak.self.unregistered.command.execute.v1"),
        )
        with self.assertRaisesRegex(ValueError, "unknown_operation_literals"):
            inventory.generate(self.root)

    def test_unclassified_operation_shaped_literal_fails_closed(self) -> None:
        self.write(
            "cotest/e2e/tests/unknown.spec.ts",
            ts_test("uses selector", "ak.self.unregistered.command.execute.v1"),
        )
        with self.assertRaisesRegex(ValueError, "unknown_operation_literals"):
            inventory.generate(self.root)


def rust_test(name: str, operation_id: str, assertion: str) -> str:
    return f'''#[test]
fn {name}() {{
    let operation_id = "{operation_id}";
    let actual = operation_id;
    let expected = operation_id;
    {assertion}
}}
'''


def ts_test(name: str, operation_id: str) -> str:
    return f'''test("{name}", async () => {{
  const operationId = "{operation_id}";
  expect(operationId).toContain(".v1");
}});
'''


def matrix_cell(result: dict, operation_id: str, layer: str) -> dict:
    return next(
        cell
        for cell in result["matrix"]
        if cell["operation_id"] == operation_id and cell["test_layer"] == layer
    )


if __name__ == "__main__":
    unittest.main()
