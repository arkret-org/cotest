#!/usr/bin/env python3
"""Validate the API suite against current browserless specs and Rust executors."""

from __future__ import annotations

from collections import Counter
import json
import re
from pathlib import Path
from typing import Any


WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
COTEST_ROOT = WORKSPACE_ROOT / "cotest"
MANIFEST_PATH = COTEST_ROOT / "config/api-test-selection.json"
# Match browser fixture use, excluding comments, JSON-LD and API request contexts.
# A spec also reaches a browser when it calls a helper that opens one for it.
# `users.ts` has exactly one `browser.newContext()`, inside `openUser`; these are
# the exported entry points whose call graph reaches it. A spec that only calls
# them is browser coverage even though its own text drives no page, and running
# it browserless fails where `inksonBaseUrl()` refuses to invent a URL. Keep
# this list in step with `e2e/helpers/users.ts`: a new page-opening export
# belongs here.
BROWSER_ENTRY_HELPERS = (
    "directConversationCase",
    "openUser",
    "openUserPage",
    "openDpopUserPage",
    "openDpopUserPageForAccount",
    "openDpopUserPageFromSession",
)
BROWSER_SIGNAL = re.compile(
    # Declaring the fixture is enough: Playwright resolves it before the test
    # body runs, even when a runtime branch never reads it.
    r"async\s*\(\s*\{[^}]*\bbrowser\b|"
    r"async\s*\(\s*\{[^}]*\b(?:page|context|jointUsers|jointRealm)\b|"
    r"\bpage\s*\.(?:goto|reload|evaluate|waitFor\w+|context|route)\s*\(|"
    r"\bpage\b\s*=>|"
    r"\.newPage\(|"
    r"browser\.newContext\(|"
    r"\btest\.use\(|"
    r"\.(?:locator|getByRole|getByText|getByTestId|getByLabel|getByPlaceholder|"
    r"getByTitle|getByAltText|screenshot)\(|"
    r"\b(?:" + "|".join(BROWSER_ENTRY_HELPERS) + r")\s*\("
)


# This checks fixture signatures. A request-only signature is a review
# candidate even if the callback indirectly uses a browser through a helper.
REQUEST_CASE = re.compile(
    r"""(?m)^[ \t]*test(?:\.(?:only|skip|fixme))?\s*\(\s*(?://[^\n]*\n\s*)*"""
    r"""(?P<title>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60(?:\\.|[^\x60\\])*\x60)\s*,\s*"""
    r"""(?:\{[^{}]*\}\s*,\s*)?(?:async\s*)?\(\s*\{\s*request(?:\s*:\s*\w+)?\s*,?\s*\}"""
)


def request_cases(text: str) -> list[str]:
    return [m["title"][1:-1] for m in REQUEST_CASE.finditer(text)]


def _load_manifest(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("migration manifest must be an object")
    return value


def validation_errors(
    workspace_root: Path = WORKSPACE_ROOT,
    manifest_path: Path | None = None,
) -> list[str]:
    if manifest_path is None:
        manifest_path = workspace_root / "cotest" / "config/api-test-selection.json"
    manifest = _load_manifest(manifest_path)
    errors: list[str] = []
    if set(manifest) != {"native_tests", "specialized_api_lanes"}:
        return ["API selection must declare native_tests and specialized_api_lanes"]

    specialized = manifest.get("specialized_api_lanes")
    if not isinstance(specialized, list) or not all(
        isinstance(item, str) for item in specialized
    ):
        return errors + ["specialized_api_lanes must be a string array"]
    specialized_set = set(specialized)
    for path_string in sorted(specialized_set):
        path = workspace_root / path_string
        if not path.is_file():
            errors.append(f"specialized API lane is missing: {path_string}")
            continue
        if BROWSER_SIGNAL.search(path.read_text(encoding="utf-8", errors="replace")):
            errors.append(
                f"specialized API lane drives a browser — it cannot run in joint-api: {path_string}"
            )

    if not specialized or len(specialized_set) != len(specialized):
        errors.append("browserless API selection must be nonempty and unique")
    tests_root = workspace_root / "cotest" / "e2e" / "tests"
    review = workspace_root / "cotest/config/request-only-cases.json"
    known = _load_manifest(review) if review.is_file() else {}
    actual = {}
    for path in sorted(tests_root.rglob("*.spec.ts")):
        relative = path.relative_to(workspace_root).as_posix()
        text = path.read_text(encoding="utf-8", errors="replace")
        # Five P0 restart/failover probes require the runner-owned three-Station
        # topology. The joint-api project cannot provide that topology alone.
        p0 = relative == "cotest/e2e/tests/federation/three-server-p0.spec.ts"
        if not BROWSER_SIGNAL.search(text) and relative not in specialized_set and not p0:
            errors.append(f"API-only Playwright spec is not classified: {relative}")

        if relative not in specialized_set and (titles := request_cases(text)):
            actual[relative] = titles

    for path in sorted(set(actual) | set(known)):
        titles = known.get(path, [])
        if not isinstance(titles, list) or not all(isinstance(t, str) for t in titles):
            errors.append(f"invalid request-only case inventory: {path}")
            continue
        before, after = Counter(titles), Counter(actual.get(path, []))
        for title in sorted(after - before):
            errors.append(f"new request-only case must use native coverage: {path} › {title}")
        for title in sorted(before - after):
            errors.append(f"remove stale request-only entry: {path} › {title}")

    native = manifest.get("native_tests", [])
    if not isinstance(native, list) or not native:
        return errors + ["native_tests must be a nonempty array"]
    native_selectors: set[tuple[str, str]] = set()
    registry_path = workspace_root / "arkret/spec/v1/artifacts/registry/operation-registry.json"
    registry = json.loads(registry_path.read_text(encoding="utf-8")) if native and registry_path.is_file() else {}
    registered_operations = {row["operation"] for row in registry.get("operations", [])}
    if native and not registered_operations:
        errors.append("native API tests require the canonical operation registry")

    def validate_native_test(test: dict, source: str) -> None:
        target, symbol = test.get("target"), test.get("symbol")
        if not isinstance(target, str) or not isinstance(symbol, str) or not re.fullmatch(r"[a-z0-9_]+", target) or not re.fullmatch(r"[a-z0-9_]+", symbol):
            errors.append(f"invalid native API Cargo selector: {source}")
            return
        path = workspace_root / "cotest/tests" / f"{target}.rs"
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
        if not re.search(r"\basync\s+fn\s+" + re.escape(symbol) + r"\s*\(", text):
            errors.append(f"native API test is missing: {target}::{symbol}")
        if test.get("environment", "canonical") not in {"canonical", "isolated_station"}:
            errors.append(f"native API test has an invalid environment: {source}")
        operations = test.get("operation_ids")
        if not isinstance(operations, list) or not operations or not all(isinstance(value, str) and value in registered_operations for value in operations):
            errors.append(f"native API has no registered operation evidence: {source}")

    for index, test in enumerate(native):
        required = {"target", "symbol", "operation_ids"}
        if not isinstance(test, dict) or not required <= set(test) <= required | {"environment"}:
            errors.append(f"invalid native test at position {index}")
            continue
        validate_native_test(test, f"native_tests[{index}]")
        key = test["target"], test["symbol"]
        if all(isinstance(part, str) for part in key):
            if key in native_selectors:
                errors.append(f"duplicate native test: {key}")
            native_selectors.add(key)

    return errors


def validate_repository(
    workspace_root: Path = WORKSPACE_ROOT,
    manifest_path: Path | None = None,
) -> None:
    errors = validation_errors(workspace_root, manifest_path)
    if errors:
        raise ValueError("; ".join(errors))


def main() -> int:
    try:
        validate_repository()
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"API selection gate failed: {error}")
        return 1
    print(f"checked {MANIFEST_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
