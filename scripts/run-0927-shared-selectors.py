"""Preview or run the reviewed 0927 cases against one existing formal110 seal."""
import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import quote, urlsplit
import re
import subprocess
import sys
import tempfile

SCOPE = Path(__file__).with_name("0927-shared-selectors.json")
SCOPE_HASH = "fd44bd4f4712ef100ac8660bfeee4ae34ef4da45aa68970f4eeac427742a5304"
HELD = {
    "signal_terminal_live": "Original case controls delivery across a terminal change.",
    "signal_remaining_member_live": "Original case suspends delivery across a membership change.",
    "signal_live": "Original aggregate resubmits an old authority cut to peer ingress.",
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def inventory(source):
    require(sha(SCOPE) == SCOPE_HASH, "reviewed scope changed")
    groups = json.loads(SCOPE.read_text())["groups"]
    rows = []
    for group in groups:
        for case in group["cases"]:
            test = source / case["source"]
            require(re.search(r"\bfn\s+" + re.escape(case["selector"]) + r"\s*\(", test.read_text()),
                    f"missing original selector in {test}")
            rows.append(dict(case, held=HELD.get(case["target"])))
    require(len({row["selector"] for row in rows}) == len(rows) == 19, "scope cardinality changed")
    return rows


def arguments(row):
    return ["test", "--locked", "-j1", "-p", row["package"], "--test", row["target"],
            row["selector"], "--", "--exact", "--test-threads=1", "--nocapture"]


def validate_product(c, formal, args):
    root, pin = formal.validate_plan(args.plan)
    directory = args.products
    require(c.sha(args.plan / "plan.json") == args.plan_sha256, "incorrect formal plan")
    require(c.sha(directory / "seal.json") == args.seal_sha256, "incorrect formal product seal")
    seal = c.read(directory / "seal.json")
    require(seal == dict(plan_sha256=args.plan_sha256, freeze_sha256=c.sha(args.plan / "freeze.json"),
                         station_sha256=c.sha(directory / "station.json"),
                         runtime_sha256=c.sha(directory / "runtime-inputs.json")), "unbound products")
    station = c.read(directory / "station.json")
    runtime = c.read(directory / "runtime-inputs.json")
    require(station["all_sources"] == pin["pins"] and station["source"] == pin["pins"]["coland"] and
            station["messages_sha256"] == c.sha(directory / "coland-build.jsonl"), "wrong build source")
    products = station["products"]
    require(products == runtime["candidate_station"] and set(products) == {"coland", "coland-keystore-snapshot"},
            "incomplete station products")
    for name, item in products.items():
        require(Path(item["path"]) == directory / name and item["git"] == station["source"] and
                c.sha(item["path"]) == item["sha256"], "station executable changed")
    current = c.original_products()
    # The browser inspector includes machine-local observations alongside the immutable fields.
    for key, value in current.items():
        if key != "browser":
            require(runtime[key] == value, "changed runtime input " + key)
    require(set(runtime["browser"]) == set(current["browser"]), "browser service set changed")
    for role, item in current["browser"].items():
        for field in ("export", "sha256", "runtime_source_sha256", "build_stamp_sha256"):
            require(str(item[field]) == str(runtime["browser"][role][field]), "browser input changed")
    for name, digest in runtime["media"].items():
        require(c.sha(c.STAGE / "linux-media" / name) == digest, "media input changed")
    return root, pin, runtime, products


def environment(c, root, runtime, products):
    c.station_channel.ROOT = root
    env = c.station_channel.environment()
    for key in ("services", "savfox"):
        env.update({name: item["path"] for name, item in runtime[key].items()})
    env.update({name: str(item["export"]) for name, item in runtime["browser"].items()})
    media = c.STAGE / "linux-media"
    exports = dict(line.split("=", 1) for line in (media / "exports").read_text().splitlines() if line)
    env.update(COLAND_BIN=products["coland"]["path"],
               COLAND_KEYSTORE_SNAPSHOT_BIN=products["coland-keystore-snapshot"]["path"],
               COTEST_SDK_ARTIFACT_MANIFEST=runtime["sdk"]["path"],
               COTEST_NATIVE_APPLET_HOST_PRODUCT=runtime["applet"]["manifest"],
               COTEST_BROWSER_DNS_SUFFIX="localhost", CARGO_BUILD_TARGET_DIR=str(c.OUT / "nested-target"),
               COLAND_TEST_SFU_PYTHON=str(media / "probe.py"),
               COLAND_TEST_LIVEKIT_BIN=exports["COLAND_TEST_LIVEKIT_BIN"])
    c.gate.COTEST = root / "cotest"
    cargo = c.gate.nested_invocations(c.OUT, env)
    env["CARGO"] = str(c.PLAN / "nested-tools/cargo")
    return env, cargo


def exact(c, source, row, out, env, cargo):
    dest = out / quote(row["selector"], safe="")
    dest.mkdir()
    services = dest / "services"
    services.mkdir(mode=0o700)
    native = dest / "libtest.json"
    log = dest / "test.log"
    runner = source / "scripts/run-native-rust-tests.py"
    argv = [sys.executable, str(runner), "--libtest-report", str(native), cargo, *arguments(row)]
    c.save(dest / "command.json", dict(argv=argv, cwd=str(source), runner_sha256=c.sha(runner)))
    with c.full_suite.databases(source, dest, dict(env, COTEST_ARTIFACT_DIR=str(dest),
                                                   COTEST_SERVICE_LOG_DIR=str(services))) as database:
        require(urlsplit(database["SUITE_ADMIN"]).hostname == "127.0.0.1" and
                Path(database["SUITE_PG_DATA"]) == dest / "pgdata", "fixture database is not isolated")
        with log.open("xb") as output:
            run = subprocess.run(argv, cwd=source, env={k: v for k, v in database.items() if not k.startswith("SUITE_")},
                                 stdout=output, stderr=subprocess.STDOUT)
    raw = c.read(native) if native.is_file() else {}
    observed = [(re.sub(r"-[0-9a-f]{8,}(?:\.exe)?$", "", Path(inv["binary"]).name), test)
                for inv in raw.get("invocations", []) for test in inv["tests"]]
    passed = run.returncode == raw.get("cargo_exit_code") == 0 and observed == [
        (row["target"], {"name": row["selector"], "status": "passed"})]
    receipt = dest / "result.json"
    c.save(receipt, dict(passed=passed, exit=run.returncode, command_sha256=c.sha(dest / "command.json"),
                         log_sha256=c.sha(log), native_sha256=c.sha(native) if native.is_file() else None))
    return dict(status="passed" if passed else "failed", receipt_sha256=c.sha(receipt))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    preview = modes.add_parser("preview", help="verify source selectors and print commands without execution")
    preview.add_argument("--source", type=Path, required=True)
    for mode in ("verify", "run"):
        cmd = modes.add_parser(mode)
        cmd.add_argument("--plan", required=True, type=Path)
        cmd.add_argument("--products", required=True, type=Path)
        cmd.add_argument("--plan-sha256", required=True)
        cmd.add_argument("--seal-sha256", required=True)
    args = parser.parse_args()
    if args.mode == "preview":
        rows = inventory(args.source)
        print(json.dumps([dict(row, argv=None if row["held"] else ["cargo", *arguments(row)]) for row in rows], indent=2))
        return
    args.plan = args.plan.resolve(strict=True)
    args.products = args.products.resolve(strict=True)
    sys.path.insert(0, str(args.plan.parent))
    import formal110 as formal
    c = formal.c
    root, pin, runtime, products = validate_product(c, formal, args)
    rows = inventory(root / "cotest")
    label = "110-shared-selectors-" + args.plan_sha256[:12] + "-" + args.seal_sha256[:12]
    execution = ["-B", str(Path(__file__).resolve()), "run", "--plan", str(args.plan), "--products",
                 str(args.products), "--plan-sha256", args.plan_sha256, "--seal-sha256", args.seal_sha256]
    if args.mode == "verify":
        print(json.dumps(dict(label=label, repo=str(root / "cotest"), sources=list(pin["paths"].values()),
                              native=False, args=[sys.executable, *execution]), indent=2))
        return
    ticket = c.STAGE / "current-queue" / (label + ".running")
    require(ticket.is_file(), "missing serial ticket " + label)
    owner = c.read(ticket)
    require(owner["label"] == label and owner["args"] == [sys.executable, *execution], "ticket does not select this driver and seal")
    out = Path(tempfile.mkdtemp(prefix="formal-110-shared-", dir=c.OUT))
    print(out, flush=True)
    env, cargo = environment(c, root, runtime, products)
    c.save(out / "inputs.json", dict(plan_sha256=args.plan_sha256, product_seal_sha256=args.seal_sha256,
                                     sources=pin["pins"], scope_sha256=SCOPE_HASH, driver_sha256=c.sha(__file__)))
    results = {}
    for row in rows:
        results[row["selector"]] = (dict(status="unsigned", reason=row["held"]) if row["held"] else
                                    exact(c, root / "cotest", row, out, env, cargo))
    validate_product(c, formal, args)
    c.save(out / "result.json", dict(results=results, inputs_sha256=c.sha(out / "inputs.json")))
    require(all(item["status"] != "failed" for item in results.values()), "see native failure receipts")


if __name__ == "__main__":
    main()
