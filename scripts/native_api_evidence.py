"""Cross-check the exact ignored libtest against its independent ledger and terminal output."""

import hashlib
import json
from pathlib import Path
import re


PROVISIONING = "provisioning_live"


def provisioning_passed(directory, cases):
    ledger = directory / "provisioning.libtest"
    if not isinstance(cases, list) or not cases or not ledger.is_file():
        return False
    if not all(isinstance(case, str) and re.fullmatch(r"[\w:]+", case) for case in cases):
        return False
    return len(set(cases)) == len(cases) and sorted(ledger.read_text(encoding="utf8").splitlines()) == sorted(
        f"ok {name}" for name in cases
    )


SELECTION = Path(__file__).resolve().parents[1] / "config/api-test-selection.json"


def selection():
    raw = SELECTION.read_bytes()
    return hashlib.sha256(raw).hexdigest(), json.loads(raw)["native_tests"]


def stem(entry):
    return f"{entry['target']}-{entry['symbol']}"


def passed_case(directory, entry):
    symbol = entry["symbol"]
    base = directory / stem(entry)
    ledger = base.with_suffix(".libtest")
    if not ledger.is_file() or ledger.read_text(encoding="utf8").splitlines() != [f"ok {symbol}"]:
        return False
    # --nocapture may interleave diagnostics with the display line. Require
    # the exact symbol from libtest itself and reject contradictory stdout.
    summaries = displays = 0
    with base.with_suffix(".log").open(encoding="utf8") as output:
        for line in output:
            if line.startswith("test result:"):
                summaries += 1
                if not re.fullmatch(r"test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; "
                                    r"\d+ filtered out; finished in \d+(?:\.\d+)?s\s*", line):
                    return False
            record = re.fullmatch(r"test (\S+) \.\.\. (ok|FAILED|ignored(?:, .*)?)\s*", line)
            if record:
                displays += 1
                if displays > 1 or record.groups() != (symbol, "ok"):
                    return False
    return summaries == 1
