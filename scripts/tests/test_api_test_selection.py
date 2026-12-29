from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "check_api_test_selection.py"
SPEC = importlib.util.spec_from_file_location("api_test_selection", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
selection = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = selection
SPEC.loader.exec_module(selection)


class ApiTestSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.write("arkret/spec/v1/artifacts/registry/operation-registry.json",
                   json.dumps({"operations": [{"operation": "ak.self.events.command.submit.v1"}]}))
        self.write("cotest/tests/native_live.rs", '#[tokio::test]\n#[ignore]\nasync fn canonical_live() {}\n')
        specialized = "cotest/e2e/tests/harness/mocks-selftest.spec.ts"
        self.write(specialized, "test('specialized API harness', async () => {});\n")
        self.write(
            "cotest/e2e/tests/browser-flow.spec.ts",
            "test('browser flow', async ({ page }) => { await page.goto('/'); });\n",
        )
        self.manifest = {
            "specialized_api_lanes": [specialized],
            "native_tests": [{"target": "native_live", "symbol": "canonical_live",
                              "operation_ids": ["ak.self.events.command.submit.v1"]}],
        }
        self.write(
            "cotest/config/api-test-selection.json",
            json.dumps(self.manifest),
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def write(self, relative: str, content: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="\n")

    def test_current_selection(self) -> None:
        selection.validate_repository(self.root)

    def test_mixed_file_cannot_hide_request_cases_or_duplicate_known_titles(self):
        path = "cotest/e2e/tests/browser-flow.spec.ts"
        source = "test('ui', async ({ page }) => {});\n"
        api = "test(// contract\n 'api', async ({ request: http, }, info) => {});\n"
        self.write(path, source + api)
        self.assertIn("new request-only case", selection.validation_errors(self.root)[0])
        self.write("cotest/config/request-only-cases.json", json.dumps({path: ["api"]}))
        selection.validate_repository(self.root)
        self.write(path, source + api + api)
        self.assertIn("new request-only case", selection.validation_errors(self.root)[0])
        self.write(path, source)
        self.assertIn("stale request-only entry", selection.validation_errors(self.root)[0])

    def test_requires_runnable_selectors_and_registered_operations(self) -> None:
        for field, value in (("symbol", "absent"), ("operation_ids", ["ak.unknown.v1"]),
                             ("environment", "other")):
            with self.subTest(field=field):
                entry = {**self.manifest["native_tests"][0], field: value}
                self.write("cotest/config/api-test-selection.json",
                           json.dumps({**self.manifest, "native_tests": [entry]}))
                self.assertTrue(selection.validation_errors(self.root))

    def test_rejects_unclassified_api_only_playwright_spec(self) -> None:
        self.write(
            "cotest/e2e/tests/unclassified.spec.ts",
            "test('API only', async () => { expect(true).toBe(true); });\n",
        )
        errors = selection.validation_errors(self.root)
        self.assertIn(
            "API-only Playwright spec is not classified: "
            "cotest/e2e/tests/unclassified.spec.ts",
            errors,
        )

    def test_rejects_a_specialized_lane_that_drives_a_browser(self) -> None:
        source = self.manifest["specialized_api_lanes"][0]
        self.write(
            source,
            # Merely declaring this fixture launches the browser before a
            # runtime client-kind branch could choose a headless path.
            "test('not API only', async ({ browser }) => { expect(true).toBe(true); });\n",
        )
        errors = selection.validation_errors(self.root)
        self.assertIn(
            "specialized API lane drives a browser — it cannot run in joint-api: "
            f"{source}",
            errors,
        )

    def test_prose_and_json_ld_do_not_count_as_browser_coverage(self) -> None:
        # The former signal matched the bare words `page`, `browser` and
        # `context`, so a comment about a result page or a JSON-LD `@context`
        # was enough to classify an API-only spec as browser coverage.
        self.write(
            "cotest/e2e/tests/prose-only.spec.ts",
            "// keep the result page stable across browser restarts\n"
            "test('api only', async ({ request }) => {\n"
            "  const ctx = await request.newContext();\n"
            "  await ctx.post('/x', { data: { '@context': ['https://w3id.org/x'] } });\n"
            "});\n",
        )
        errors = selection.validation_errors(self.root)
        self.assertIn(
            "API-only Playwright spec is not classified: cotest/e2e/tests/prose-only.spec.ts",
            errors,
        )


if __name__ == "__main__":
    unittest.main()
