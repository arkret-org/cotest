"""Run the three original synchronization and relocation cases with the sealed Station."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

CASES = (
    ("client_account_stream", "client_account_stream_vector_runs_clean"),
    ("conformance_fixtures", "sync_fixture_suite_matches_reference_semantics"),
    ("webvh_relocation_live", "service_migration_preserves_business_and_refreshes_peer_route"),
)


def main():
    options = argparse.ArgumentParser(description=__doc__)
    options.add_argument("mode", choices=["verify", "run"])
    options.add_argument("--reviewed-station-cases", action="store_true")
    options.add_argument("--plan", type=Path, required=True)
    options.add_argument("--products", type=Path, required=True)
    options.add_argument("--plan-sha256", required=True)
    options.add_argument("--seal-sha256", required=True)
    args = options.parse_args()
    args.plan = args.plan.resolve(strict=True)
    args.products = args.products.resolve(strict=True)
    helper = Path(__file__).with_name("run-0927-shared-selectors.py")
    spec = importlib.util.spec_from_file_location("shared", helper)
    shared = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(shared)
    sys.path.insert(0, str(args.plan.parent))
    import formal110 as formal
    c = formal.c
    root, pin, runtime, products = shared.validate_product(c, formal, args)
    cases = CASES
    extra = []
    label = "110-supplemental-sync-relocation-" + args.seal_sha256[:12]
    if args.reviewed_station_cases:
        manifest = Path(__file__).with_name("0927-station-case-registration.json")
        registered = json.loads(manifest.read_text())
        cases = []
        for name, digest in registered.items():
            original = args.plan.parent / name
            shared.require(c.sha(original) == digest, "reviewed Station selection changed")
            cases.extend(tuple(case) for case in c.read(original)["cases"])
        shared.require(len(cases) == len(set(cases)) == 13, "reviewed Station case count")
        for target, selector in cases:
            path = root / "cotest/tests" / (target + ".rs")
            shared.require(path.is_file(), "missing registered test target " + target)
        extra = ["--reviewed-station-cases"]
        label = "110-0dzy-reviewed-station-" + args.seal_sha256[:12]
    else:
        before = formal.index(c.read(formal.ORIGINAL / "libtest.json"))
        for target, name in cases:
            shared.require(before[target, name, "failed"] == 1, "unrecognized original failure " + name)
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "run", *extra, "--plan", str(args.plan),
               "--products", str(args.products), "--plan-sha256", args.plan_sha256, "--seal-sha256", args.seal_sha256]
    entry = dict(label=label, repo=str(root / "cotest"), sources=list(pin["paths"].values()), native=False, args=command)
    if args.mode == "verify":
        print(json.dumps(entry, indent=2))
        return
    shared.require(c.read(c.STAGE / "current-queue" / (label + ".running")) == entry, "serial ownership changed")
    out = Path(tempfile.mkdtemp(prefix=label+"-", dir=c.OUT))
    print(out, flush=True)
    env, cargo = shared.environment(c, root, runtime, products)
    results = {}
    for target, selector in cases:
        row = dict(package="cotest", target=target, selector=selector)
        results[selector] = shared.exact(c, root / "cotest", row, out, env, cargo)
    shared.validate_product(c, formal, args)
    c.save(out / "result.json", dict(results=results, sources=pin["pins"], plan=args.plan_sha256,
                                     seal=args.seal_sha256, driver=c.sha(__file__), helper=c.sha(helper)))
    shared.require(all(item["status"] == "passed" for item in results.values()), "see individual native receipts")


if __name__ == "__main__":
    main()
