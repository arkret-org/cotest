#!/usr/bin/env python3
"""Generate and check the cross-layer operation test responsibility inventory.

The current operation registry is the only operation-id source. Test sources
only contribute evidence: layer, responsibility, input, assertions and the
location of a retained oracle. Duplicate candidates require byte-equivalent
normalized test scopes as well as equal input and assertion fingerprints.
"""

from __future__ import annotations

import argparse
import ast
from bisect import bisect_right
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


COTEST_REPO = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = Path(
    os.environ.get("ARKRET_WORKSPACE_ROOT", COTEST_REPO.parent)
).resolve()
SPEC_ARTIFACTS = Path(
    os.environ.get(
        "ARKRET_SPEC_ARTIFACTS",
        WORKSPACE_ROOT / "arkret" / "spec" / "v1" / "artifacts",
    )
).resolve()
REGISTRY_PATH = SPEC_ARTIFACTS / "registry" / "operation-registry.json"
OUTPUT_PATH = COTEST_REPO / "operation-test-coverage.json"

TEST_LAYERS = (
    "coland_unit",
    "coland_http",
    "cotest_rust",
    "cotest_e2e",
    "inkson_e2e",
)
RESPONSIBILITIES = (
    "protocol_kat",
    "storage_parity",
    "http_binding",
    "product_flow",
    "fault_recovery",
    "security_negative",
)
DEFAULT_RESPONSIBILITY = {
    "coland_unit": "protocol_kat",
    "coland_http": "http_binding",
    "cotest_rust": "protocol_kat",
    "cotest_e2e": "product_flow",
    "inkson_e2e": "product_flow",
}

OPERATION_TOKEN = re.compile(
    r"ak\.(?:server|self|peer|open|find|gate|root|edge)"
    r"(?:\.[a-z0-9_]+)+\.v\d+"
)
RUST_OPERATION_CONSTANT_DEFINITION = re.compile(
    r"pub\s+const\s+([A-Z][A-Z0-9_]*)\s*:\s*&'static\s+str\s*=\s*\"([^\"]+)\"\s*;"
)
RUST_OPERATION_CONSTANT_REFERENCE = re.compile(
    r"\bServiceOperationId::([A-Z][A-Za-z0-9_]*)\b"
)
RUST_TEST_ATTRIBUTE = re.compile(
    r"#\[\s*(?:test|(?:tokio|async_std|actix_rt|sqlx)::test(?:\s*\([^]]*\))?|wasm_bindgen_test)\s*\]"
)
TS_TEST_START = re.compile(
    r"\b(?:test|it)(?:\.(?:only|skip|fixme))?\s*\(\s*"
    r"(?P<quote>['\"`])(?P<name>.*?)(?P=quote)",
)
ASSERTION_PATTERN = re.compile(
    r"(?:ensure!|assert(?:_eq|_ne|_matches)?!|matches!|expect_err|is_err\s*\(|"
    r"is_ok\s*\(|\bexpect\s*\(|\.to(?:Be|Equal|Match|Contain|Have|Throw)|"
    r"rejects\.|resolves\.|panic!)"
)
EXPLICIT_RESPONSIBILITY = re.compile(
    r"operation-coverage:\s*(" + "|".join(RESPONSIBILITIES) + r")"
)
FAULT_KEYWORDS = (
    "recovery",
    "recover_",
    "retry",
    "restart",
    "resume",
    "rollback",
    "response_loss",
    "lost_response",
    "crash",
    "failover",
    "interruption",
)
SECURITY_KEYWORDS = (
    "reject",
    "invalid",
    "unauthor",
    "forbid",
    "denied",
    "tamper",
    "replay",
    "mismatch",
    "spoof",
    "wrong_",
    "expired",
    "stale",
    "noncanonical",
    "cross_account",
    "cross_principal",
    "traversal",
    "unknown_",
)
IGNORED_DIRS = {".git", "artifacts", "node_modules", "target", "vendor"}


@dataclass(frozen=True)
class TestScope:
    name: str
    kind: str
    start: int
    end: int
    line: int


@dataclass(frozen=True)
class LayerSource:
    name: str
    files: tuple[Path, ...]


def load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_text(value: str) -> str:
    return sha256_bytes(value.encode("utf-8"))


_active_root: ContextVar[Path | None] = ContextVar("coverage_workspace", default=None)


def relative_path(path: Path) -> str:
    # Inventory identities use checkout-relative paths. Resolving a repository
    # junction here moves its sources outside this workspace and also replaces
    # file-symlink identities; source fingerprints still read the actual bytes.
    relative = path.absolute().relative_to(_active_root.get() or WORKSPACE_ROOT)
    if ".." in relative.parts:
        raise ValueError(f"source identity contains parent traversal: {path}")
    return relative.as_posix()


def read_source_bytes(path: Path) -> bytes:
    """Fingerprint the actual LF source bytes; never repair a checkout here."""
    content = path.read_bytes()
    if b"\0" in content:
        raise ValueError(f"source contains NUL bytes: {path}")
    if b"\r" in content:
        raise ValueError(f"source must use LF line endings (CRLF/CR forbidden): {path}")
    return content


def read_source_text(path: Path) -> str:
    # Keep the existing lexical treatment of non-UTF-8 bytes. Line endings are
    # checked before decoding, so universal-newline translation cannot hide CR.
    return read_source_bytes(path).decode("utf-8", errors="replace")


def ignored_source_path(path: Path, workspace_root: Path) -> bool:
    # Keep lexical identities for checkout junctions and file symlinks. Only
    # directory names inside this workspace participate in source filtering.
    relative = path.absolute().relative_to(workspace_root.absolute())
    if ".." in relative.parts:
        raise ValueError(f"source path contains parent traversal: {path}")
    return any(part in IGNORED_DIRS for part in relative.parts)


def source_file(path: Path, workspace_root: Path) -> bool:
    return path.is_file() and not ignored_source_path(path, workspace_root)


def directory_reparse_link(path: Path) -> bool:
    try:
        return path.is_symlink() or (
            os.name == "nt"
            and path.lstat().st_reparse_tag == stat.IO_REPARSE_TAG_MOUNT_POINT
        )
    except FileNotFoundError:
        return True


def source_paths(root: Path, suffix: str, workspace_root: Path) -> Iterable[Path]:
    """Walk source files while pruning the existing ignored directories."""
    if not root.is_dir() or ignored_source_path(root, workspace_root):
        return
    for directory, directories, files in os.walk(root, followlinks=False):
        parent = Path(directory)
        directories[:] = sorted(
            name for name in directories
            if name not in IGNORED_DIRS
            and not directory_reparse_link(parent / name)
        )
        for name in sorted(files):
            path = parent / name
            # is_file deliberately retains the original file-symlink behavior.
            if path.match("*" + suffix) and source_file(path, workspace_root):
                yield path


def rust_test_like(path: Path, text: str) -> bool:
    return (
        "tests" in path.parts
        or path.name in {"tests.rs", "contract_tests.rs"}
        or RUST_TEST_ATTRIBUTE.search(text) is not None
    )


def discover_layer_sources(workspace_root: Path = WORKSPACE_ROOT) -> tuple[LayerSource, ...]:
    coland = workspace_root / "coland"
    cotest = workspace_root / "cotest"
    inkson = workspace_root / "inkson"

    coland_http = {
        path
        for root in (
            coland / "crates" / "http" / "tests",
            coland / "crates" / "server" / "tests",
        )
        if root.is_dir()
        for path in source_paths(root, ".rs", workspace_root)
    }
    coland_unit: set[Path] = set()
    crates = coland / "crates"
    if crates.is_dir():
        for path in source_paths(crates, ".rs", workspace_root):
            if path in coland_http:
                continue
            text = read_source_text(path)
            if rust_test_like(path.relative_to(workspace_root), text):
                coland_unit.add(path)

    cotest_rust = {
        path
        for root in (
            cotest / "tests",
            cotest / "src" / "conformance",
            cotest / "src" / "scenarios",
            cotest / "crates" / "inkson-client-tests" / "src",
            cotest / "crates" / "inkson-client-tests" / "tests",
        )
        if root.is_dir()
        for path in source_paths(root, ".rs", workspace_root)
    }
    for inline_root in (cotest / "src", cotest / "crates", cotest / "joint"):
        if not inline_root.is_dir():
            continue
        cotest_rust.update(
            path for path in source_paths(inline_root, ".rs", workspace_root)
            if rust_test_like(path.relative_to(workspace_root), read_source_text(path))
        )
    cotest_e2e = set(source_paths(cotest / "e2e", ".ts", workspace_root))
    inkson_e2e = set(source_paths(inkson / "tests" / "e2e", ".ts", workspace_root))

    return (
        LayerSource("coland_unit", tuple(sorted(coland_unit))),
        LayerSource("coland_http", tuple(sorted(coland_http))),
        LayerSource("cotest_rust", tuple(sorted(cotest_rust))),
        LayerSource("cotest_e2e", tuple(sorted(cotest_e2e))),
        LayerSource("inkson_e2e", tuple(sorted(inkson_e2e))),
    )


def matching_brace(text: str, opening: int) -> int:
    depth = 0
    quote: str | None = None
    escaped = False
    line_comment = False
    block_comment = 0
    index = opening
    while index < len(text):
        char = text[index]
        following = text[index + 1] if index + 1 < len(text) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
            index += 1
            continue
        if block_comment:
            if char == "/" and following == "*":
                block_comment += 1
                index += 2
                continue
            if char == "*" and following == "/":
                block_comment -= 1
                index += 2
                continue
            index += 1
            continue
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            index += 1
            continue
        if char == "/" and following == "/":
            line_comment = True
            index += 2
            continue
        if char == "/" and following == "*":
            block_comment = 1
            index += 2
            continue
        if char == '"':
            quote = char
            index += 1
            continue
        # Rust lifetimes (`'a`) are not character literals. Only enter the
        # quote state for the two character-literal shapes needed here.
        if char == "'" and (
            (index + 2 < len(text) and text[index + 2] == "'")
            or (
                following == "\\"
                and index + 3 < len(text)
                and text[index + 3] == "'"
            )
        ):
            quote = char
            index += 1
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(text)


# Keep offsets stable while distinguishing syntax from strings and comments.
RUST_TOKEN = re.compile(
    r'//[^\n]*|/\*|(?:b|c)?r(?P<hashes>\#*)"[\s\S]*?"(?P=hashes)|'
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\\n])\''
)
RUST_ITEM = re.compile(
    r'(?P<attrs>(?:#\s*\[[^\]]*\]\s*)*)'
    r'(?<!\w)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?'
    r'(?P<kind>fn|mod)\s+(?P<name>\w+)(?:[^{;\[]|\[[^\]{}]*\])*\{'
)
RUST_CALL = re.compile(r'(?<![\w.:])((?:\w+::)*\w+)\s*(?:::\s*<[^;{}()]*>)?\s*\(')
RUST_ORACLE = re.compile(r'\b(?:assert(?:_\w+)?|ensure|panic|bail)!|\bexpect(?:_\w+)?\s*\(')


def rust_source(text: str, spans=None) -> tuple[str, str]:
    code = list(text)
    literals = list(text)
    offset = 0
    while match := RUST_TOKEN.search(text, offset):
        start, offset = match.span()
        if match[0] == '/*':
            depth = 1
            for token in re.finditer(r'/\*|\*/', text[offset:]):
                depth += 1 if token[0] == '/*' else -1
                if not depth:
                    offset += token.end()
                    break
            else:
                offset = len(text)
        blank = re.sub(r'[^\n]', ' ', text[start:offset])
        code[start:offset] = blank
        if match[0].startswith('/'):
            literals[start:offset] = blank
        elif spans is not None:
            spans.append((start, offset))
    return ''.join(code), ''.join(literals)


def line_starts(text: str) -> list[int]:
    return [0, *(match.end() for match in re.finditer("\n", text))]


def rust_items(code: str, test_file: bool, lines=None):
    """Only direct tests, test modules and dedicated test trees can own references."""
    lines = lines or line_starts(code)
    stack = []
    pairs = {}
    for token in re.finditer(r'[{}]', code):
        if token[0] == '{':
            stack.append(token.start())
        elif stack:
            pairs[stack.pop()] = token.end()
    modules = []
    for item in RUST_ITEM.finditer(code):
        end = pairs.get(item.end() - 1)
        if not end:
            continue
        while modules and modules[-1][0] <= item.start():
            modules.pop()
        attrs = item['attrs']
        enabled = test_file or (modules and modules[-1][2]) or re.search(
            r'#\[\s*cfg\s*\(\s*test\s*\)\s*\]', attrs)
        if item['kind'] == 'mod':
            modules.append((end, item['name'], bool(enabled)))
            continue
        test = RUST_TEST_ATTRIBUTE.search(attrs)
        if test or enabled:
            yield tuple(m[1] for m in modules), TestScope(
                item['name'], 'rust_test' if test else 'rust_helper',
                item.start(), end, bisect_right(lines, item.start()),
            )


def rust_test_scopes(text: str) -> list[TestScope]:
    return [scope for _, scope in rust_items(rust_source(text)[0], False)
            if scope.kind == 'rust_test']


def rust_test_graph(paths):
    """Resolve unambiguous direct calls, including cotest::scenarios test wrappers."""
    files = {}
    functions = {}
    ambiguous = set()
    for path in sorted(paths):
        relative = relative_path(path)
        parts = Path(relative).with_suffix('').parts
        dedicated = ('tests' in parts[:-1] or path.name in {'tests.rs', 'contract_tests.rs'}
                     or relative.startswith(('cotest/src/scenarios/', 'cotest/src/conformance/',
                                              'cotest/crates/inkson-client-tests/src/')))
        module = parts[:-1] if parts[-1] in ('mod', 'main', 'lib') else parts
        original = read_source_text(path)
        spans = []
        code, literals = rust_source(original, spans)
        scopes = []
        lines = line_starts(code)
        files[path] = (code, literals, scopes, original, lines, spans)
        imports = set(re.findall(r'(?m)^use\s+super::(\w+)\s*;', code))
        constants = {}
        if dedicated:
            for item in re.finditer(r'(?m)^(?:pub(?:\([^)]*\))?\s+)?const\s+(\w+)\s*:[^=]+=\s*[^;]+;', code):
                name = item[1]
                constants[name] = TestScope(name, 'rust_constant', item.start(), item.end(),
                                            bisect_right(lines, item.start()))
        for nested, scope in rust_items(code, dedicated, lines):
            key = (*module, *nested, scope.name)
            if key in functions:
                ambiguous.add(key)
            body = code[code.index('{', scope.start, scope.end):scope.end]
            calls = set()
            if not nested and constants:
                for name in set(re.findall(r'\b[A-Z][A-Z0-9_]*\b', body)) & constants.keys():
                    constant = (*module, name)
                    functions[constant] = (path, constants[name], set(), [])
                    calls.add(constant)
            targets = [m[1] for m in RUST_CALL.finditer(body)]
            targets.extend(re.findall(r'\bheap_future\(\s*((?:\w+::)*\w+)\s*\)', body))
            for target in targets:
                names = target.split('::')
                base = key[:-1]
                if names[0] in ('cotest', 'crate') and parts[0] == 'cotest' and len(names) > 1:
                    if names[0] == 'crate' and parts[1] != 'src':
                        continue
                    base = ('cotest', 'src')
                    names.pop(0)
                elif not nested and names[0] in imports:
                    base = base[:-1]
                elif names[0] == 'self':
                    names.pop(0)
                while names and names[0] == 'super' and base:
                    base = base[:-1]
                    names.pop(0)
                calls.add((*base, *names))
            assertions = sorted({
                bisect_right(lines, match.start())
                for match in RUST_ORACLE.finditer(code, scope.end - len(body), scope.end)
            })
            functions[key] = (path, scope, calls, assertions)
    roots = {}
    for key, (path, scope, _, _) in functions.items():
        if scope.kind != 'rust_test' or key in ambiguous:
            continue
        visited = set()
        pending = [key]
        while pending:
            node = pending.pop()
            if node in visited or node in ambiguous or node not in functions:
                continue
            visited.add(node)
            pending.extend(functions[node][2])
        assertions = []
        for node in sorted(visited):
            owner, helper, _, locations = functions[node]
            if locations:
                assertions.append(dict(file=relative_path(owner), scope=helper.name, lines=locations))
        if not assertions:
            continue
        code = files[path][0]
        header = code[scope.start:code.index('{', scope.start, scope.end)]
        root = dict(file=relative_path(path), test=scope.name, line=scope.line, offset=scope.start,
                    ignored=bool(re.search(r"#\s*\[\s*ignore\b", header)),
                    assertions=assertions)
        for node in visited:
            roots.setdefault(node, []).append(root)
    provenance = {}
    for key, (path, scope, _, _) in functions.items():
        if key in roots:
            files[path][2].append(scope)
            provenance[path, scope] = roots[key]
    return files, provenance


TS_TOKEN = re.compile(
    r"""(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|"""
    r"""\x60(?:\\.|[^\x60\\])*\x60|(?P<slash>/(?![/*]))"""
)
TS_REGEX = re.compile(r"/(?:\\[^\n]|\[(?:\\[^\n]|[^\]\\\n])*\]|[^/\\\[\n])+/[a-z]*")
REGEX_PREFIX = re.compile(r"(?:^|[=(:,!&|?;\[{}>]|(?:\breturn|\bthrow|\bcase))\s*$")


def typescript_source(text: str, spans=None) -> tuple[str, str]:
    """Use the same literal spans for braces, evidence and input fingerprints."""
    code = list(text)
    source = list(text)
    offset = 0
    can_start_regex = True
    while match := TS_TOKEN.search(text, offset):
        start = match.start()
        gap = text[offset:start].rstrip()
        if gap:
            can_start_regex = bool(REGEX_PREFIX.search(gap))
        offset = match.end()
        if match["slash"]:
            if not can_start_regex or not (regex := TS_REGEX.match(text, start)):
                can_start_regex = True  # Division is followed by an expression.
                continue
            offset = regex.end()
        blank = re.sub(r'[^\n]', ' ', text[start:offset])
        code[start:offset] = blank
        if match["comment"]:
            source[start:offset] = blank
        else:
            if spans is not None:
                spans.append((start, offset))
            can_start_regex = False
    return ''.join(code), ''.join(source)


def typescript_test_scopes(text: str, code: str | None = None) -> list[TestScope]:
    if code is None:
        code, text = typescript_source(text)
    lines = line_starts(text)
    starts = [m for m in TS_TEST_START.finditer(text) if code[m.start()] != ' ']
    scopes: list[TestScope] = []
    for index, match in enumerate(starts):
        limit = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        if re.match(r'(?:it|test)\.(?:skip|fixme)\b', code[match.start():match.end()]):
            continue
        callback = re.search(r'=>\s*\{', code[match.end():limit])
        if not callback:
            continue
        opening = match.end() + callback.end() - 1
        end = matching_brace(code, opening)
        if (end > limit or code[end - 1] != "}" or not ASSERTION_PATTERN.search(code[opening:end])):
            continue
        scopes.append(
            TestScope(
                name=match.group("name"),
                kind="typescript_test",
                start=match.start(),
                end=end,
                line=bisect_right(lines, match.start()),
            )
        )
    return scopes


def normalized_lines(source: str, spans: list[tuple[int, int]], start=0, end=None):
    """Replace literals by opaque slots before inspecting code and whitespace."""
    end = len(source) if end is None else end
    cursor = start
    parts = []
    values = []
    first = bisect_right(spans, (start, -1))
    for index in range(first, len(spans)):
        left, right = spans[index]
        if left >= end:
            break
        parts.extend((source[cursor:left], f"\0{len(values)}\0"))
        values.append(source[left:right])
        cursor = right
    parts.append(source[cursor:end])
    for row in "".join(parts).split("\n"):
        syntax = " ".join(row.split())
        if syntax:
            line = re.sub(r"\0(\d+)\0", lambda match: values[int(match[1])], syntax)
            yield line, syntax


def evidence_fingerprints(scope_text: str, operation_id: str, *, rows=None) -> dict[str, Any]:
    if rows is None:
        spans = []
        tokenize = typescript_source if TS_TEST_START.match(scope_text.lstrip()) else rust_source
        _, source = tokenize(scope_text, spans)
        rows = list(normalized_lines(source, spans))
    assertion_lines = []
    input_lines = []
    for line, syntax in rows:
        if ASSERTION_PATTERN.search(syntax):
            assertion_lines.append(line)
        elif not syntax.startswith("#[") and not re.match(r"(?:pub\s+)?(?:async\s+)?fn\s+", syntax):
            input_lines.append(line)
    if not input_lines:
        input_lines = [operation_id]
    return {
        "scope_sha256": sha256_text("\n".join(line for line, _ in rows)),
        "input_sha256": sha256_text("\n".join(input_lines)),
        "assertion_sha256": (
            sha256_text("\n".join(assertion_lines)) if assertion_lines else None
        ),
        "input_preview": input_lines[:4],
        "assertion_preview": assertion_lines[:4],
    }


def responsibility_for(layer: str, path: str, scope_name: str, scope_text: str) -> str:
    explicit = EXPLICIT_RESPONSIBILITY.search(scope_text)
    if explicit is not None:
        return explicit.group(1)
    if path.endswith("/tests/operation_registry_gate.rs"):
        return "protocol_kat"
    lowered = f"{path} {scope_name}".lower()
    if (path.endswith(("/tests/realm_search_disclosure.rs", "/storage/src/contract_tests.rs"))
            or "/storage-postgres/" in path):
        return "storage_parity"
    if any(token in lowered for token in FAULT_KEYWORDS):
        return "fault_recovery"
    if any(token in lowered for token in SECURITY_KEYWORDS):
        return "security_negative"
    return DEFAULT_RESPONSIBILITY[layer]


def classify_non_registry_literal(
    path: str, scope: TestScope, token: str, prefix: str,
) -> str | None:
    """Exclude only reviewed non-operation uses. Nearby prose is not evidence."""
    if re.search(r"""["']domain["']\s*:\s*["']$""", prefix):
        return "non_operation_domain"
    if path == "coland/crates/http/src/routing/identity/agents/pairing.rs" and (
        scope.name == "a_controller_authorized_key_has_an_independent_runtime_floor"
        and token == "ak.self.unregistered.v1"
        and prefix.endswith('unknown["agent_key_scope"]["actions"] = json!(["')
    ):
        return "security_negative_selector"
    if (path, scope.name, token) in {
        ("coland/crates/http/src/routing/identity/agents/common.rs", "unknown_scope_action_fails_closed_before_admission", "ak.self.events.read.future_unregistered.v1"),
        ("cotest/tests/operation_registry_gate.rs", "operation_selector_is_exact_versioned_and_route_bound", "ak.server.read.unknown.v1"),
    }:
        return "security_negative_selector"
    # Deliberately malformed selectors from the isolated in-memory registry.
    # These are parser inputs, never evidence for a deployed operation.
    if (
        path == "cotest/tests/operation_registry_gate.rs"
        and scope.name == "only_stream_subscriptions_with_an_event_stream_are_read_only_posts"
        and token in {"ak.self.account.command.subscribe.v1", "ak.self.account.read.command.replace.v1"}
    ):
        return "synthetic_registry_fixture"
    if (path, scope.name, token) == (
        "cotest/tests/operation_registry_gate.rs",
        "rust_cfg_test_items_are_not_treated_as_production_operations",
        "ak.server.read.health.v1",
    ):
        return "synthetic_registry_fixture"
    return None


def sdk_operation_symbols(text: str, operation_ids: set[str]) -> dict[str, str]:
    """Resolve symbols only through the generated enum/as_str/constant tables."""
    constants: dict[str, str] = {}
    for name, operation in RUST_OPERATION_CONSTANT_DEFINITION.findall(text):
        if not OPERATION_TOKEN.fullmatch(operation):
            continue
        if name in constants or operation not in operation_ids:
            raise ValueError(f"SDK operation constant is duplicated or outside the registry: {name}")
        constants[name] = operation
    if not constants or set(constants.values()) != operation_ids:
        raise ValueError("SDK generated operation constants do not close the registry")

    def unique_block(pattern: str, description: str) -> str:
        matches = list(re.finditer(pattern, text))
        if len(matches) != 1:
            raise ValueError(f"SDK generated {description} is absent or ambiguous")
        opening = matches[0].end() - 1
        return text[opening + 1 : matching_brace(text, opening) - 1]

    enum_body = unique_block(r"\bpub\s+enum\s+ServiceOperationId\s*\{", "operation enum")
    variant_pattern = re.compile(r"\s*([A-Z][A-Za-z0-9]*)\s*,")
    variants = variant_pattern.findall(enum_body)
    if variant_pattern.sub("", enum_body).strip() or len(set(variants)) != len(variants):
        raise ValueError("SDK operation enum contains an unparsed or duplicate variant")

    method = unique_block(
        r"\bpub\s+const\s+fn\s+as_str\(self\)\s*->\s*&'static\s+str\s*\{",
        "operation as_str method",
    )
    match_self = re.fullmatch(r"\s*match\s+self\s*\{(.*)\}\s*", method, re.DOTALL)
    if match_self is None:
        raise ValueError("SDK operation as_str is not a closed match on self")
    arms = match_self.group(1)
    arm_pattern = re.compile(
        r"\s*Self::([A-Z][A-Za-z0-9]*)\s*=>\s*"
        r"(?:\{\s*Self::([A-Z][A-Z0-9_]*)\s*\}\s*,?|Self::([A-Z][A-Z0-9_]*)\s*,)"
    )
    aliases: dict[str, str] = {}
    targets: list[str] = []
    for arm in arm_pattern.finditer(arms):
        variant, braced, direct = arm.groups()
        target = braced or direct
        if variant in aliases or target not in constants:
            raise ValueError(f"SDK operation as_str has a duplicate variant or unknown target: {variant}")
        aliases[variant] = constants[target]
        targets.append(target)
    if (
        arm_pattern.sub("", arms).strip()
        or set(aliases) != set(variants)
        or len(targets) != len(set(targets))
        or set(targets) != set(constants)
    ):
        raise ValueError("SDK operation enum/as_str/constants mapping is not closed")
    return {**constants, **aliases}


def operation_references(
    text: str, suffix: str, constants: dict[str, str]
) -> list[tuple[str, int, int]]:
    references = [(match.group(0), match.start(), match.end()) for match in OPERATION_TOKEN.finditer(text)]
    if suffix == ".rs":
        references.extend(
            (constants[match.group(1)], match.start(), match.end())
            for match in RUST_OPERATION_CONSTANT_REFERENCE.finditer(text)
            if match.group(1) in constants
        )
    return sorted(references, key=lambda reference: reference[1])


def evidence_from_file(
    layer: str,
    path: Path,
    operation_ids: set[str],
    constants: dict[str, str],
    graph=None,
    pending=None,
    routes=None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    if path.suffix == ".rs":
        files, provenance = graph or rust_test_graph([path])
        code, source, scopes, text, lines, spans = files[path]
    else:
        text = read_source_text(path)
        spans = []
        code, source = typescript_source(text, spans)
        scopes = typescript_test_scopes(source, code)
        lines = line_starts(text)
    path_text = relative_path(path)
    grouped: dict[tuple[str, str, int], dict[str, Any]] = {}
    classified_non_registry: list[dict[str, Any]] = []
    unknown_literals: list[dict[str, Any]] = []

    references = operation_references(source, path.suffix, {})
    if path.suffix == ".rs":
        references.extend(operation_references(code, ".rs", constants))
    if routes and path.suffix == ".rs":
        # Only direct request builders with a literal first argument. Ignore
        # snippets embedded in source-scanner fixtures and documentation.
        for request in re.finditer(
            r'\.(get|post|put|delete|patch|head)\(\s*(?:\w+\.url\(\s*)?'
            r'(?:&?format!\(\s*)?"(/_arkret/[^"\\?]+)(?:\?[^"\\]*)?"', source
        ):
            if code[request.start()] != ".":
                continue
            route = re.sub(r'\{[^{}]*\}', '{}', request[2])
            token = routes.get(f"{request[1].upper()} {route}")
            if token:
                references.append((token, *request.span(2)))
    remaining = sorted(scopes, key=lambda scope: -scope.start)
    active = []
    normalized = {}
    fixtures = {}
    for token, start, end in sorted(references, key=lambda ref: ref[1]):
        line = bisect_right(lines, start)
        while remaining and remaining[-1].start <= start:
            active.append(remaining.pop())
        while active and active[-1].end <= start:
            active.pop()
        scope = active[-1] if active else TestScope("<module_helper>", "module_helper", start, start, line)
        if token not in operation_ids:
            context_start = max(0, start - 160)
            classification = classify_non_registry_literal(path_text, scope, token, text[context_start:start])
            item = {
                "literal": token,
                "file": path_text,
                "line": line,
                "scope": scope.name,
            }
            if classification is None:
                unknown_literals.append(item)
            else:
                item["classification"] = classification
                classified_non_registry.append(item)
            continue

        if scope.kind == "module_helper":
            if pending is not None:
                pending.append(dict(operation_id=token, file=path_text, line=line))
            continue
        key = (token, scope.name, scope.start)
        current = grouped.get(key)
        if current is not None:
            current["occurrence_lines"].append(line)
            continue
        scope_text = text[scope.start:scope.end]
        if scope not in normalized:
            normalized[scope] = list(normalized_lines(source, spans, scope.start, scope.end))
        fingerprints = evidence_fingerprints(scope_text, token, rows=normalized[scope])
        responsibility = responsibility_for(layer, path_text, scope.name, scope_text)
        grouped[key] = {
            "operation_id": token,
            "test_layer": layer,
            "responsibility": responsibility,
            "file": path_text,
            "line": scope.line,
            "scope": scope.name,
            "scope_kind": scope.kind,
            "occurrence_lines": [line],
            "protected_oracle": path_text.endswith(
                "/storage/src/contract_tests.rs"
            ),
            **fingerprints,
        }
        if path.suffix == ".rs":
            grouped[key]["test_roots"] = provenance[path, scope]
        else:
            locations = sorted({bisect_right(lines, m.start())
                                for m in ASSERTION_PATTERN.finditer(code, scope.start, scope.end)})
            grouped[key]["test_roots"] = [
                dict(file=path_text, test=scope.name, line=scope.line, offset=scope.start, ignored=False,
                     assertions=[dict(file=path_text, scope=scope.name, lines=locations)])
            ]
        if scope.kind in ("rust_test", "typescript_test"):
            grouped[key]["needs_review"] = (
                (path.suffix == ".ts" and "\x24{" in scope_text)
                or (path.suffix == ".rs" and "macro_rules!" in code[scope.start:scope.end])
            )
            # Imports, fixture setup and test-local helpers can change behavior
            # even when the test body is identical. Be conservative across files.
            if scope not in fixtures:
                fixture = (str(Path(path_text).parent.as_posix()), source[:scope.start].strip(),
                           source[scope.end:].strip())
                fixtures[scope] = sha256_text(json.dumps(fixture))
            grouped[key]["fixture_sha256"] = fixtures[scope]
    return list(grouped.values()), classified_non_registry, unknown_literals


def broader_test_sources(workspace_root: Path = WORKSPACE_ROOT) -> set[Path]:
    sources: set[Path] = set()
    for repo_name in ("coland", "cotest"):
        repo = workspace_root / repo_name
        if not repo.is_dir():
            continue
        for path in source_paths(repo, ".rs", workspace_root):
            text = read_source_text(path)
            if rust_test_like(path.relative_to(workspace_root), text):
                sources.add(path)
    for root in (
        workspace_root / "cotest" / "e2e",
        workspace_root / "inkson" / "tests" / "e2e",
    ):
        if root.is_dir():
            sources.update(source_paths(root, ".ts", workspace_root))
    return sources


def duplicate_candidates(evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, ...], list[dict[str, Any]]] = {}
    for item in evidence:
        assertion = item["assertion_sha256"]
        if (item["scope_kind"] not in ("rust_test", "typescript_test") or assertion is None
                or item.get("needs_review")
                or not all(item.get(field) for field in ("test_layer", "fixture_sha256", "environment"))):
            continue
        key = (
            item["operation_id"],
            item["responsibility"],
            item["scope_sha256"],
            item["input_sha256"],
            assertion,
            item["test_layer"],
            item["fixture_sha256"],
            item["environment"],
        )
        groups.setdefault(key, []).append(item)

    result: list[dict[str, Any]] = []
    for key, items in sorted(groups.items()):
        unique_locations = {(item["file"], item["scope"], item["line"]) for item in items}
        if len(unique_locations) < 2:
            continue
        ordered = sorted(
            items,
            key=lambda item: (
                not item["protected_oracle"],
                item["file"],
                item["line"],
            ),
        )
        retained = ordered[0]
        deletable = [item for item in ordered[1:] if not item["protected_oracle"]]
        if not deletable:
            continue
        result.append(
            {
                "operation_id": key[0],
                "responsibility": key[1],
                "test_layer": key[5],
                "equivalence": {
                    "fixture_sha256": key[6],
                    "environment": key[7],
                    "scope_sha256": key[2],
                    "input_sha256": key[3],
                    "assertion_sha256": key[4],
                },
                "retained_oracle": {
                    "file": retained["file"],
                    "line": retained["line"],
                    "scope": retained["scope"],
                    "protected": retained["protected_oracle"],
                },
                "deletion_candidates": [
                    {
                        "file": item["file"],
                        "line": item["line"],
                        "scope": item["scope"],
                    }
                    for item in deletable
                ],
            }
        )
    return result


def generate(workspace_root: Path = WORKSPACE_ROOT) -> dict[str, Any]:
    root = workspace_root.resolve()
    registry_path = root / "arkret/spec/v1/artifacts/registry/operation-registry.json"
    active = _active_root.set(root)
    try:
        registry_bytes = registry_path.read_bytes()
        registry = json.loads(registry_bytes)
        operation_rows = registry.get("operations", [])
        if not operation_rows:
            raise ValueError("operation registry has no operations")
        operations = {
            row["operation"]: row
            for row in operation_rows
            if isinstance(row, dict) and isinstance(row.get("operation"), str)
        }
        if len(operations) != len(operation_rows):
            raise ValueError("operation registry contains invalid or duplicate rows")
        constants_path = root / "arkret-rust-sdk/crates/wire/src/generated/operation_ids.rs"
        constants_bytes = read_source_bytes(constants_path)
        constants = sdk_operation_symbols(constants_bytes.decode("utf-8"), set(operations))

        routes = {}
        for token, row in operations.items():
            route = re.sub(r'\{[^{}]*\}', '{}', row.get("http") or "")
            if route:
                routes[route] = token if route not in routes else None
        layer_sources = discover_layer_sources(root)
        assigned_files = {
            path.resolve(): layer.name
            for layer in layer_sources
            for path in layer.files
        }
        all_evidence: list[dict[str, Any]] = []
        classified_non_registry: list[dict[str, Any]] = []
        unknown_literals: list[dict[str, Any]] = []
        pending = []
        layer_metadata: dict[str, Any] = {}
        for layer in layer_sources:
            layer_evidence: list[dict[str, Any]] = []
            graph = rust_test_graph(p for p in layer.files if p.suffix == ".rs")
            for path in layer.files:
                evidence, classified, unknown = evidence_from_file(
                    layer.name, path, set(operations), constants, graph, pending, routes
                )
                layer_evidence.extend(evidence)
                classified_non_registry.extend(classified)
                unknown_literals.extend(unknown)
            all_evidence.extend(layer_evidence)
            layer_metadata[layer.name] = {
                "source_file_count": len(layer.files),
                "evidence_count": len(layer_evidence),
                "covered_operation_count": len(
                    {item["operation_id"] for item in layer_evidence}
                ),
            }

        unknown_test_files: list[str] = []
        for path in broader_test_sources(root):
            if path.resolve() in assigned_files:
                continue
            text = read_source_text(path)
            if any(token in operations for token, _, _ in operation_references(text, path.suffix, constants)):
                unknown_test_files.append(relative_path(path))

        unassigned = [
            {
                "file": item["file"],
                "line": item["line"],
                "operation_id": item["operation_id"],
            }
            for item in all_evidence
            if item["responsibility"] not in RESPONSIBILITIES
        ]
        if unknown_test_files or unknown_literals or unassigned:
            details = {
                "unknown_test_files": sorted(unknown_test_files),
                "unknown_operation_literals": sorted(
                    unknown_literals,
                    key=lambda item: (item["file"], item["line"], item["literal"]),
                ),
                "unassigned_responsibilities": unassigned,
            }
            raise ValueError(
                "operation coverage inventory is not closed: "
                + json.dumps(details, ensure_ascii=False)
            )

        selection_path = root / "cotest/config/api-test-selection.json"
        selected = {("cotest/tests/" + entry["target"] + ".rs", entry["symbol"]): entry
                    for entry in load_json(selection_path)["native_tests"]} if selection_path.is_file() else {}
        test_roots = {}
        evidence_by_cell: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for item in all_evidence:
            ids = []
            for owner in item["test_roots"]:
                selector = selected.get((owner["file"], owner["test"]))
                identity = f'{owner["file"]}:{owner["offset"]}'
                ids.append(identity)
                test_roots[identity] = {
                    **owner, "native_selector": selector, "execution": "not_supplied",
                    "environment": (selector.get("environment", "canonical") if selector
                                    else "ignored" if owner["ignored"] else item["test_layer"]),
                }
            item["test_roots"] = sorted(ids)
            item["environment"] = ",".join(sorted({test_roots[i]["environment"] for i in ids}))
            key = (item["operation_id"], item["test_layer"], item["responsibility"])
            public = {key: value for key, value in item.items() if key not in {
                "operation_id", "test_layer", "responsibility"
            }}
            evidence_by_cell.setdefault(key, []).append(public)

        matrix: list[dict[str, Any]] = []
        for operation_id in sorted(operations):
            operation = operations[operation_id]
            for layer in TEST_LAYERS:
                responsibilities = {
                    responsibility: sorted(
                        evidence_by_cell.get((operation_id, layer, responsibility), []),
                        key=lambda item: (item["file"], item["line"], item["scope"]),
                    )
                    for responsibility in RESPONSIBILITIES
                }
                matrix.append(
                    {
                        "operation_id": operation_id,
                        "http": operation.get("http"),
                        "test_layer": layer,
                        "responsibilities": responsibilities,
                    }
                )

        covered_operations = {item["operation_id"] for item in all_evidence}
        candidates = duplicate_candidates(all_evidence)
        return {
            "generated_from": {
                "operation_registry": relative_path(registry_path),
                "operation_constants": relative_path(constants_path),
                "test_layers": layer_metadata,
            },
            "dimensions": {
                "operation_count": len(operations),
                "test_layers": list(TEST_LAYERS),
                "responsibilities": list(RESPONSIBILITIES),
                "matrix_cell_count": len(operations) * len(TEST_LAYERS),
            },
            "closure": {
                "covered_operation_count": len(covered_operations),
                "unattributed_helper_refs": sorted(
                    pending, key=lambda row: (row["file"], row["line"], row["operation_id"])
                ),
                "registry_gate_only_operation_ids": sorted(covered_operations - {
                    row["operation_id"] for row in all_evidence
                    if not row["file"].endswith("/tests/operation_registry_gate.rs")
                }),
                "uncovered_operation_ids": sorted(set(operations) - covered_operations),
                "unknown_test_files": [],
                "unknown_operation_literals": [],
                "unassigned_responsibilities": [],
                "classified_non_registry_literals": sorted(
                    classified_non_registry,
                    key=lambda item: (item["file"], item["line"], item["literal"]),
                ),
            },
            "duplicate_policy": {
                "required_equal_fields": [
                    "operation_id",
                    "responsibility",
                    "test_layer",
                    "fixture_sha256",
                    "environment",
                    "scope_sha256",
                    "input_sha256",
                    "assertion_sha256",
                ],
                "protected_oracle": "coland/crates/storage/src/contract_tests.rs",
                "same_operation_id_alone_is_never_equivalent": True,
            },
            "test_roots": dict(sorted(test_roots.items())),
            "native_selection": [
                {**entry, "execution": "not_supplied"} for entry in selected.values()
            ],
            "duplicate_candidates": candidates,
            "matrix": matrix,
        }
    finally:
        _active_root.reset(active)


def serialized(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def coverage_baseline(report: dict[str, Any]) -> dict[str, Any]:
    required = {}
    for cell in report["matrix"]:
        for responsibility, rows in cell["responsibilities"].items():
            if any(not row["file"].endswith("/tests/operation_registry_gate.rs") for row in rows):
                key = f'{cell["test_layer"]}.{responsibility}'
                required.setdefault(key, []).append(cell["operation_id"])
    return {
        "required_evidence": dict(sorted(required.items())),
        "allowed_uncovered_operation_ids": report["closure"]["uncovered_operation_ids"],
        "registry_gate_only_operation_ids": report["closure"]["registry_gate_only_operation_ids"],
    }


def validate_coverage_baseline(report: dict[str, Any], path: Path) -> None:
    baseline = load_json(path)
    expected = coverage_baseline(report)
    if not isinstance(baseline, dict) or set(baseline) != set(expected):
        raise ValueError(f"invalid operation coverage baseline: {path}")
    errors = []
    if (not isinstance(baseline["required_evidence"], dict)
            or (expected["required_evidence"] and not baseline["required_evidence"])):
        raise ValueError(f"invalid operation coverage requirements: {path}")
    for key, approved in baseline["required_evidence"].items():
        if (key not in {f"{layer}.{responsibility}" for layer in TEST_LAYERS for responsibility in RESPONSIBILITIES}
                or not isinstance(approved, list) or not approved or not all(isinstance(row, str) for row in approved)
                or approved != sorted(set(approved))):
            raise ValueError(f"invalid operation coverage requirements: {key}")
        missing = sorted(set(approved) - set(expected["required_evidence"].get(key, [])))
        if missing:
            errors.append(f"missing {key} evidence: {', '.join(missing)}")
    for field, lost, stale in (
        ("allowed_uncovered_operation_ids",
         "operations lost coverage or lack an approved gap", "coverage exemptions without a current gap"),
        ("registry_gate_only_operation_ids",
         "operations with only registry evidence", "stale registry-only entries"),
    ):
        approved = baseline[field]
        if (not isinstance(approved, list) or not all(isinstance(item, str) for item in approved)
                or approved != sorted(set(approved))):
            raise ValueError(f"invalid operation coverage baseline: {path}")
        for message, difference in ((lost, set(expected[field]) - set(approved)),
                                    (stale, set(approved) - set(expected[field]))):
            if difference:
                errors.append(f"{message}: {', '.join(sorted(difference))}")
    if errors:
        raise ValueError("\n".join(errors))


def attach_native_results(report: dict[str, Any], root: Path, run: Path) -> None:
    """Only mark exact native selectors with rechecked joint evidence as run."""
    from joint_full_shards import load, require, verify_joint_run, verify_native

    run = run.resolve()
    require(run.is_relative_to(root / "cotest/artifacts"), "use an ignored joint results directory")
    summary = load(run / "summary.json")
    shard = summary["joint_full_shard"]
    require(type(shard) is int and (summary["run_profile"], shard) in (
                ("joint-full", 0), ("joint-full-shard", 1))
            and summary["server_count"] == 3 and summary["playwright_projects"] == "chrome"
            and type(summary["native_api_migrations_exit_code"]) is int
            and summary["native_api_migrations_exit_code"] == 0, "unverified joint results")
    catalog, _ = verify_joint_run(run, summary)
    digest = sha256_bytes((root / "cotest/config/api-test-selection.json").read_bytes())
    verify_native(run / "native-api-migrations", digest, summary["native_api_prebuild"], catalog)
    subprocess.run([
        "pwsh", "-NoProfile", "-NonInteractive", "-File",
        str(COTEST_REPO / "scripts/lib/verify-joint-sources.ps1"),
        "-WorkspaceRoot", str(root), "-RunDirectory", str(run),
    ], check=True)
    selection = load(root / "cotest/config/api-test-selection.json")["native_tests"]
    require([{k: v for k, v in entry.items() if k != "execution"} for entry in report["native_selection"]]
            == selection, "native selector inventory changed")
    selectors = {(f"cotest/tests/{item['target']}.rs", item["symbol"]): item for item in selection}
    for owner in report["test_roots"].values():
        require(owner["native_selector"] == selectors.get((owner["file"], owner["test"])),
                "native selector attribution changed")
    for entry in report["native_selection"]:
        entry["execution"] = "passed"
    for owner in report["test_roots"].values():
        if owner["native_selector"] is not None:
            owner["execution"] = "passed"
    report["native_results"] = run.relative_to(root).as_posix()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--workspace-root", type=Path, default=WORKSPACE_ROOT)
    parser.add_argument("--output", type=Path, default=OUTPUT_PATH)
    parser.add_argument("--report", type=Path, help="write the current detailed coverage report")
    parser.add_argument("--joint-results", type=Path, help="verify and attach same-source native API results")
    args = parser.parse_args(argv)
    if args.joint_results and not (args.check and args.report):
        parser.error("--joint-results requires --check and --report")
    try:
        report = generate(args.workspace_root)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"operation coverage inventory failed: {error}", file=sys.stderr)
        return 1
    if args.check:
        try:
            from check_api_test_selection import validate_repository

            validate_repository(args.workspace_root.resolve())
            validate_coverage_baseline(report, args.output)
            if args.joint_results:
                attach_native_results(report, args.workspace_root.resolve(), args.joint_results)
        except (OSError, ValueError, TypeError, KeyError, subprocess.CalledProcessError) as error:
            print(f"operation coverage check failed: {error}", file=sys.stderr)
            return 1
        print(f"checked {args.output}")
        for operation in report["closure"]["registry_gate_only_operation_ids"]:
            print(f"registry selectors only: {operation}")
    else:
        args.output.write_bytes(serialized(coverage_baseline(report)).encode("utf-8"))
        print(f"generated {args.output}")
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_bytes(serialized(report).encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
