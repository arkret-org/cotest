# cotest

测试证据要求见 [验收标准](docs/implementation-acceptance.md)。运行 `python scripts/check_operation_test_coverage.py --check` 核对当前操作覆盖清单。

> **Spec target**: the sibling [arkret](../arkret) checkout used by
> the current run; cotest does not pin a stale README hash.

## Workspace tools

Run these from the Cotest root. The tool has its own workspace and lockfile
so building it does not compile the harness or any service.

- `cargo xtask check-protocol-types --manifest-path Cargo.toml` checks Rust request bodies and SDK event builders across workspace targets. Add `--show-unresolved` to review arguments requiring type resolution. This syntax check does not expand macros.
- `cargo xtask check-package-graph --json` resolves the locked application graph.
- `cargo xtask check-contracts --declarations-only` checks declarations without running native tests.
- `cargo xtask audit-dependencies` requires cargo-audit.
- `cargo xtask prepare-artifacts -ManifestPath Cargo.toml -PackageName cotest-test-support -BinaryName cotest-wire` runs PowerShell 7 and prints a JSON array of verified build records.
- `cargo xtask test-native` runs the root package tests with the native TLS setup. Use `cargo xtask test-native -- cargo test --locked -p cotest-test-support` to select a different suite.

Test the tool with `cargo test --locked --manifest-path xtask/Cargo.toml`.

## Evidence boundaries

- Process scenarios launch or attach to real services and drive HTTP. Identify
  the processes, their database leases and the observed response before
  claiming deployment coverage. A relay-generated status is fault evidence.
- In-process cases can call production handlers and inspect storage directly.
  They cover those paths without establishing network or restart behavior.
- Offline vectors check representation and local behavior. The
  `conformance_vectors` target includes the device, backup and Signal cases
  in `tests/conformance_vectors/offline/`. These do not establish live coverage.
- Discover current package and target names with `cargo metadata --no-deps
  --format-version 1`. The joint consumer workspace has a separate lockfile.
  The browser runner uses the Rust provisioning bridge for account creation
  and authenticates the browser in its own cookie jar.

## Pre-commit hook setup

After cloning, enable the project's pre-commit hooks:

```sh
git config core.hooksPath .githooks
```

The hook runs the same batched nightly Rust formatting check as CI
and runs Clippy for Rust changes. TypeScript changes under e2e also run
the browser suite's type checker.

The current default server under test is the sibling
`../coland/Cargo.toml` checkout.

## Realm Bot joint consumer tests

The production Savfox consumer tests belong to Cotest. They reuse Coland's
native admission and transport fixture and provide their own model provider,
reply publication, MLS epoch change, worker restart and deduplication checks.
The server and its own tests do not link the Agent runtime.

To test both Savfox adapters against the current local SDK, Garth and
Bridges, run
`python -B scripts/test_savfox_local.py`. This runs the Arkret library
tests in `savfox-channels` and `savfox-server`. The script copies
Savfox into a temporary directory, points the three Arkret sources at
the sibling checkouts and reuses the Cargo target reported by the original
checkout. It leaves the tracked Savfox manifest and lockfile unchanged.

The managed joint runner builds and starts `savfox-server` directly.
When `-SavfoxBin` points to the `savfox` CLI, it runs `savfox server`.

For a local project exercise, `scripts/run-joint-e2e.ps1 -StartSavfox
-SavfoxCodexCommand <absolute-codex-executable>` configures the addressed
gateway's default Agent as a real Codex `app-server` terminal runtime. It
uses the local Codex login, a run-owned working directory and read-only Codex
sandbox settings. This opt-in lane requires a live model reply; the ordinary
deterministic conformance probes retain their existing behavior. Tests can
inspect `COTEST_SAVFOX_TERMINAL_HOME` for runtime metadata, but must export
only safe status fields, never authentication data or terminal transcripts.

The two cases cover normal mention replies and an MLS update during a reply.
Coland retains the independent protocol-side key recovery and management
transfer cases. Run the consumer cases with the sibling Savfox checkout and
local PostgreSQL ready:

```sh
python -B scripts/run-native-rust-tests.py -- cargo +1.100.0 test --locked --manifest-path joint/realm-bot-consumer/Cargo.toml --test realm_bot_consumer -- --test-threads=1
```

Set `COLAND_TEST_DATABASE_URL` to a PostgreSQL administrator connection that
can allocate isolated test leases. The native runner supplies the shared test
TLS authority. The `Realm Bot product consumer` CI job runs the same entry.

The independent Cargo workspace and lockfile keep the external product runtime
out of the default harness build and avoid coupling its dependency versions to
the Coauth suite. A compile failure in that runtime is a joint-suite failure;
it does not prevent Coland from compiling independently.

## Operation coverage inventory

`operation-test-coverage.json` tracks uncovered operations and operations with
evidence only in registry selector tests. It also lists required evidence by
layer and responsibility. Dropping a required HTTP case fails even if a Rust
binding still mentions the same operation. The detailed report separates source
references, reachable tests and assertion locations from runtime evidence.
Duplicate candidates require manual review. No tests are deleted automatically.

Use the second command to write a static report. Add `--joint-results
artifacts/<run>/results` to recheck the source freeze, native selection, logs
and libtest ledgers for a successful local joint-full run or its first shard.
Only verified native API tests receive a passing execution status. This does
not imply that all branches ran or that the browser suite passed.

```sh
python scripts/check_operation_test_coverage.py --check
python scripts/check_operation_test_coverage.py --check --report artifacts/coverage/operations.json
```

## Realm vs Space

- **Realm:** security boundary — membership, capability, E2EE, federation.
- **Space:** navigation container — board, list, section, calendar bucket.

The harness constructs fixtures with current v1 wire names only:
`ak.realm.*` for boundary events and `ak.space.*` for container events.

## Protocol Review Closures

The current harness tracks the sibling `arkret` checkout and includes:

- **12 new security-closure vectors** (`ak.vector.*` from
  `security-closure-fixture.json`) driven through a runner contract
  `{given_state, operation}` → assertions on
  `{transcript, expected_state_transition, expected_external_response,
  expected_audit_reason}`.
- **schema-validation-fixture runner** — positive and negative cases
  exercised against `schema_ref`.
- **Round R4 literal-scanner rules** — bad DID method segments,
  string-payload `ak.self.committed_event.stream.subscribe.v1` usage, and
  `compute_audit_policy_version_digest` calls with fewer than 4 arguments.
- **Drift-validator allowlists extended** for the new capability action
  the `historical_only` diagnostic error code, the
  `ak:space:` id-kind in `object_ref`, and the new schema `$defs`
  (`EventsSubscribeFrame`, `SnapshotBootstrap`, the three
  `EventsFrontier*Response` variants,
  `FederationServiceBindingRef`, `EventsSubmit{Batch,Federation}Request`,
  `space_object_tombstone_payload` payloads).

See [docs/test-strategy.md](./docs/test-strategy.md) and
[docs/complement-map.md](./docs/complement-map.md) for the harness plan and
Complement mapping.
Server startup precedence and hermetic joint-test configuration are documented
in [docs/server-config-contract.md](./docs/server-config-contract.md).

## Quick Start

Recommended entrypoints:

```powershell
.\scripts\run-server-conformance.ps1 -Runtime process
.\scripts\run-server-conformance.ps1 -Runtime process -Profile fast-smoke
.\scripts\run-server-conformance.ps1 -Profile fast-smoke -PlanOnly
.\scripts\test-cotest-planner.ps1
.\scripts\run-server-conformance.ps1 -Runtime process -Profile multi-server
.\scripts\run-hygiene.ps1
.\scripts\demote-test.ps1 -SpecPath e2e\tests\path\spec.ts:42 -Reason "GAP-Px-yyy blocked by backing feature"
.\scripts\promote-fixme.ps1 -SpecPath e2e\tests\path\spec.ts:42 -FeatureId cotest#local-feature `
  -PassedSpecCommand "npx playwright test --config playwright.config.ts --project chromium --grep name" `
  -EvidencePath "$((Get-Content artifacts/latest/joint-e2e/run-location.json -Raw | ConvertFrom-Json).authoritative_run)/playwright-report" -NewBody $body
.\scripts\run-compose.ps1
.\scripts\build-coland-image.ps1
.\scripts\run-server-conformance.ps1 -Runtime docker -SutImage cotest-coland:latest
.\scripts\run-server-conformance.ps1 -Runtime docker -BuildImage -Profile joint
.\scripts\run-server-conformance.ps1 -Runtime process -Profile services-live
```

Native `all` and `full-nightly` runs prepare Coauth with Cedar, the stamped
Directory binary, the sealed SDK artifacts, and the actual Savfox binding worker
before selected tests execute. Browser-backed provisioning vectors prepare their
native tools through the joint runner's preflight. An explicit artifact override
must name the real executable or sealed manifest used for this run.

Select Python 3.11 or newer with `COTEST_PYTHON_BIN`. Missing Spec-tool packages
are installed from the sibling Spec's `tools/requirements.txt` into a run-owned
virtual environment. Native media selections additionally require actual
`COLAND_TEST_SFU_PYTHON` and `COLAND_TEST_LIVEKIT_BIN` executable paths; the former
must import LiveKit RTC. Missing prerequisites fail before test execution.

For the independent browser-to-Cadra recording check on macOS or Linux, install
the locked dependencies in `e2e` and its Playwright Chromium. Set
`COTEST_MEDIA_SERVER` to LiveKit Server, `COTEST_MEDIA_PYTHON` to a Python 3.12
interpreter with LiveKit RTC 1.2.0, and `COTEST_COLAND_DATABASE_URL` and
`COTEST_COAUTH_DATABASE_URL` to local PostgreSQL provisioning URLs. Run
`python3 -B scripts/run-cadra-upload.py --workspace "$PWD/.." --browser-publisher`
from Cotest. Chromium publishes 1 kHz and 440 Hz Web Audio tracks using the
vendored LiveKit client and a publish-only test ticket. The controller checks
the selected tone before sealing and after authorized playback. The full run
also exercises withdrawal, rekey, revocation and worker timeouts. This isolated
test room does not grant production recording access or exercise Inkson UI.

For native Windows and Linux recovery, use the same four environment variables
with absolute local media executable paths and run
`python -B scripts/run-cadra-upload.py --workspace .. --resume-only` from Cotest.
Use a disposable PostgreSQL cluster with `max_locks_per_transaction >= 1024`.
Install Rust, Node, OpenSSL and FFmpeg on the host. The native RTC publisher
runs without WSL or Chromium. On Windows, use the hosted workflow to block
external SFU ingress before enabling a local RFC 1918 ICE candidate with
`COTEST_MEDIA_PRIVATE_ICE=1`. Signaling stays on loopback. Each host interrupts a worker after the first
Blob receipt and before Ready signing. A current Stop must allow an identical
retry and authenticated playback. Revoking the grant before retry must yield
HTTP 403 and leave the frozen intent intact and the Blob inaccessible.
The [Cadra Station workflow](https://github.com/arkret-org/cadra/actions/workflows/cadra-resume.yml)
pins Cotest and selects one set of sibling commits for both hosts.

Without a configured conformance database, the runner starts its isolated Docker
PostgreSQL. To use an existing native test cluster, pass `-PostgresAdminUrl`,
`-PostgresDataDirectory`, and optionally `-PostgresToolsDirectory`. The runner
verifies `SHOW data_directory`, creates separate run-owned stores, and removes
children before their administrative database. Parallel storage selections need
`max_locks_per_transaction >= 1024`; the runner does not restart external clusters.
Use `-DnsSuffix localhost` when that is the selected browser topology.

- `process` mode spawns a prepared SUT binary (`COLAND_BIN`, or the Coland
  executable built by the runner); test execution never compiles the SUT itself.
  The runner asks `cargo metadata --format-version 1 --no-deps` for
  `target_directory`, supporting both shared and separate Cargo target layouts.
- `.\scripts\run-compose.ps1` runs the process-mode `compose` profile and can
  attach live `coauth`, `floria`, `codmin`, `inkson`, or `flagon` services
  through base URLs or managed service commands.
- `docker` mode is the Complement-style path and spawns the SUT with
  `docker run` while Rust tests stay host-side.
- Joint Playwright e2e can also run coland from the built image with
  `run-joint-e2e.ps1 -ColandRuntime docker`.
- `-Profile services-live` is the headless service lane: it builds the sibling
  coland, coauth and flagon binaries, provisions PostgreSQL, and runs the Rust
  scenarios that spawn those processes for real. No browser and no Inkson. It
  exports `COTEST_REQUIRE_LIVE_SERVICES=1`, so a missing binary, database or
  Docker daemon fails the run instead of soft-skipping into a green report in
  which nothing started.
- `.\scripts\build-coland-image.ps1` builds the default SUT image from
  `coland` plus the sibling `arkret-rust-sdk` checkout using the workspace
  root as Docker build context.
- Each scripted run writes `raw.log`, `transcript.ndjson`, `summary.json`,
  `summary.md`, `summary.html`, `junit.xml`, coverage/gap reports, and
  CI profile, coverage gate, secret scan, and per-service logs to
  its timestamped directory under `artifacts/runs/server-conformance/` or
  `artifacts/runs/joint-e2e/`, then publishes eligible stable mirrors under
  `artifacts/latest/`.
- `.\scripts\run-hygiene.ps1` is the local hygiene gate for dependency
  advisories/licensing (`cargo deny check`), spelling drift (`typos`), RustSec
  vulnerabilities (`cargo audit`), e2e wire/type drift, `fixme-debt.md`
  freshness, and Playwright fixme quality. It writes `raw.log`, `summary.json`,
  `summary.md`, and per-tool stdout/stderr logs to
  `artifacts/hygiene/<timestamp>/`.
- `.\scripts\demote-test.ps1` is the inverse of `promote-fixme.ps1`: it
  temporarily converts a concrete Playwright `test(...)` line into
  `test.fixme(...)` and inserts the reason comment required by the local
  fixme debt discipline.
- `.\scripts\promote-fixme.ps1` refuses to remove `.fixme` without a backing
  feature id, one local single-spec pass command, and one screenshot/HAR/trace
  artifact path. See `docs/fixme-promotion-checklist.md`.

The latest complete Arkret Server Conformance report is
`artifacts/latest/server-conformance/summary.md`.
The latest unfiltered standalone joint-e2e report is
`artifacts/latest/joint-e2e/summary.md`. Targeted runs never replace either
stable result.

The local hygiene report is `artifacts/hygiene/<timestamp>/summary.md`.

## Artifacts layout

Everything generated by test runs lives under `cotest/artifacts/`. Timestamped
run directories are authoritative; stable mirrors make important run classes
easy to find:

```
artifacts/
  runs/
    server-conformance/<timestamp>-<profile>[-selection]/ # run-server-conformance.ps1 authoritative outputs
      summary.*, junit.xml, ...
      services/
      joint-smoke/ | joint/ | ...   # embedded joint gate outputs
    joint-e2e/<timestamp>-<profile>/ # standalone run-joint-e2e.ps1 outputs
    joint-e2e-adhoc/<timestamp>/    # direct `npx playwright test`
    cargo-adhoc/                    # bare `cargo test` reports
  latest/
    README.md                       # generated index of stable channels
    server-conformance/             # latest unfiltered complete cotest run
    joint-e2e/                      # summaries and pointer to the latest non-targeted joint suite
  hygiene/<timestamp>/              # run-hygiene.ps1 (separate gate, own family)
  compose/                          # run-compose.ps1 live-stack service logs
```

Rules:

- `latest/server-conformance/` changes only after a profile with `include_all_tests: true`
  completes without `-CargoTestTarget` or `-CargoTestFilter`.
- `latest/joint-e2e/` changes after `run-server-conformance.ps1 -Profile joint` or a
  standalone suite run without `-Grep` or `-PreflightOnly`.
- Targeted cotest and joint selections remain only in their timestamped run
  directories and never modify a stable `latest/` channel. Each stable mirror
  contains `run-location.json` pointing to its authoritative run.
- Embedded joint gates place their outputs directly in
  `runs/server-conformance/<timestamp>-<profile>/<gate-name>/`; they do not replace the
  stable joint result except for the dedicated `run-server-conformance.ps1 -Profile joint`
  suite. The targeted `multi-server` and `release-gate` legs never replace it.
- Both scripts keep the newest 20 runs in their own family (`-KeepRuns`, `0`
  disables), plus any older run referenced by a stable channel.
- CI sets `COTEST_JOINT_RUN_DIR` to fixed names under `runs/` (e.g.
  `runs/integration-playwright/joint-e2e`).

## Recording manual flows into one-key replay (codegen → smoke)

If you keep hand-driving the same browser flow (register → login → create a
Realm → …) to verify a change, stop repeating it by hand. Record it **once** as
a Playwright spec, then replay it with one command and keep the screenshots/trace
as evidence. This is the highest-ROI automation step: the recorder emits
maintainable TypeScript over `getByTestId`/`getByRole`, not a brittle pixel
recording, and the resulting spec doubles as a regression gate the AI-driven
exploratory tools can never be.

### 1. Bring the stack up, then record

`playwright codegen` needs a running inkson (and the coland/coauth it talks to).
Start the stack the usual way, then point the recorder at it:

```powershell
# Terminal A — start coland + coauth + inkson and leave them running.
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -KeepAlive

# Terminal B — record. Default inkson URL is http://127.0.0.1:4527; override
# with INKSON_BASE_URL if your run prints a different one.
cd D:\Works\arkret\cotest\e2e
npx playwright codegen http://127.0.0.1:4527
```

Drive the flow by hand in the popup browser. The Inspector writes the
corresponding TypeScript live; copy it out when you are done.

> If `-KeepAlive` is not available on your branch, start the services with your
> usual local commands (or `run-compose.ps1`) and codegen against the printed
> inkson URL — codegen only needs a reachable base URL.

### 2. Save it as a spec, following the e2e conventions

Drop the recording under the matching domain in `e2e/tests/<domain>/` (e.g.
`identity/`), or under `e2e/tests/smoke/` for a fast cross-cutting happy-path.
Then refit the raw recording onto the harness conventions
(see [`e2e/scenarios/README.md`](./e2e/scenarios/README.md)):

- Replace any hardcoded handle/email with `uniqueUser("smoke-register")` so the
  spec is re-runnable and does not collide across runs (helpers in
  [`e2e/helpers/users.ts`](./e2e/helpers/users.ts)).
- Open the page via `openUserPage(browser, user)` instead of a bare
  `browser.newPage()` when you want the harness's diagnostics (console + network
  HAR) captured automatically.
- Prefer `getByTestId(...)` selectors (the recorder picks these up from inkson's
  `data-testid`s); fall back to `getByRole`. Avoid nth/CSS positional selectors.
- `test.describe.configure({ mode: "serial" })` when later steps depend on
  earlier ones.
- Capture key views with `stepShot(page, testInfo, "after-register")` at each
  meaningful phase (helper in
  [`e2e/helpers/screenshots.ts`](./e2e/helpers/screenshots.ts)); it writes a
  full-page PNG under the run's `screenshots/` and attaches it to the report.

```ts
import { expect, test } from "@playwright/test";
import { openUserPage, uniqueUser } from "../../helpers/users";
import { stepShot } from "../../helpers/screenshots";

test.describe.configure({ mode: "serial" });

test("register → create realm smoke", async ({ browser }, testInfo) => {
  const user = uniqueUser("smoke-register");
  const session = await openUserPage(browser, user);
  try {
    // …codegen-recorded steps, with literals swapped for `user.*`…
    await stepShot(session.page, testInfo, "after-register");
    // …create a Realm…
    await stepShot(session.page, testInfo, "realm-created");
  } finally {
    await session.close();
  }
});
```

### 3. Replay with one command + collect evidence

```powershell
# Whole suite (or a domain / single spec via -Grep), with services managed for you.
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -RunProfile joint-full
& "D:\Works\arkret\cotest\scripts\run-joint-e2e.ps1" -StartCoauth -Grep "smoke/"

# Or directly against an already-running stack (outputs land in a fresh
# artifacts/runs/joint-e2e-adhoc/<ts>/ directory):
cd D:\Works\arkret\cotest\e2e
npm test                 # headless
npm run test:headed      # watch it click
```

Managed `-StartCoauth` runs automatically start only the mock email service required
to complete Coauth's verified-contact registration flow. Pass `-StartMocks` only
when the selected scenarios also need the remaining optional mock services.

For a native PostgreSQL cluster, pass `-PostgresAdminUrl` (the cluster's `postgres`
database), `-PostgresDataDirectory` (the independently verified data directory),
and optionally `-PostgresToolsDirectory`. The runner checks `SHOW data_directory`
before creating a store, creates a different run-owned application database for
every managed Coland and Coauth, and dumps each store before removing only its
own database. This supports `-ServerCount 3 -DualCoauth` without Docker. The
administrative URL is never used as an application database; an explicitly
provided `-ColandDatabaseUrl` still cannot be shared across Stations.

Start with `summary.md` in `artifacts/runs/joint-e2e/<ts>-<profile>/`.
The same directory contains `environment/`, `build-evidence/`, `junit.xml`,
`failures.md`, `playwright.log` (combined console output), and
`playwright-report/index.html`. Browser attachments, step screenshots, service
logs and store dumps stay in the authoritative run. The latest channel keeps
only the summaries and `run-location.json`. Trace capture is disabled for
joint runs because traces can include credentials.

The runner removes its copied executables, served Inkson bundle, and Savfox
working directories on teardown. It retains build stamps and checksums in
`build-evidence/`. `-KeepServices` retains the working files for live debugging;
`-NativeToolsEnvironmentFile` retains the exported tools for the caller.

### 4. (Optional) pin the visual with a screenshot assertion

To also catch visual regressions, assert against a committed baseline:

```ts
await expect(session.page).toHaveScreenshot("realm-created.png");
```

First run writes the baseline; later runs diff against it. Update intentionally
with `npx playwright test --update-snapshots`.

> A recorded happy-path smoke is a normal **live** `test(...)` — it is not a
> `test.fixme` and is not subject to the promotion checklist. Only use
> `test.fixme` (with `@blocking-on` / `@user-promise` / `@expected-live-by`) when
> you are asserting a spec contract the running stack cannot yet satisfy.

## Direct Cargo Run

```powershell
$env:COTEST_SUT_MANIFEST = "..\coland\Cargo.toml"
cargo test --tests -- --nocapture
```

If `COTEST_SUT_MANIFEST` is not set, the harness falls back to the bundled
default `coland` checkout.

The flagon Directory Service bridge is optional in normal runs. Set
`FLAGON_BASE_URL=http://127.0.0.1:7781` to attach an already running Directory,
or build `../flagon` and provide `DATABASE_URL` so cotest can spawn it through
the `FLAGON_BIN`/sibling-binary convention.

## Event proof mode (Playwright harness)

The e2e helpers sign every submitted event envelope
(`e2e/helpers/coland-api.ts` `eventProof`). Two environment variables control
the proof shape:

- `COTEST_EVENT_PROOF_MODE` — `detached-jws` (default) emits the
  `cotest.detached_jws.fixture.v1` detached-JWS proof that coland verifies
  cryptographically; `dev-proof` emits the development placeholder
  proof, accepted only by coland development builds. Any other value throws.
- `COTEST_FORBID_DEV_PROOF=1` — hard-fails the run if anything selects
  `dev-proof`, so production-shaped runs cannot silently fall back to the
  placeholder (see `.github/workflows/integration.yml`
  `production_rejects_placeholder_proof_e2e`).

## Test Tiers (ARC-0002)

Every test belongs to exactly one tier; the tier decides which CI lane runs it:

- `contract` — deterministic cross-project contract/conformance checks. Default
  tier for every non-`#[ignore]` cargo test and runs in the PR lane.
- `live` — needs real service binaries, Docker, or a multi-service stack.
  Nightly lane (`integration.yml`). All Playwright e2e specs are `live` by
  construction (they target a real coland).
- `mls-data-plane` — needs real MLS group state, epoch secrets, and application
  ciphertext (CT-002 harness). Controlled-environment lane. Playwright tests in
  this tier carry the `@mls-data-plane` tag.
- `platform-live` — provider credential/webhook smoke tests. They run only from
  `controlled.yml` and carry the `@platform-live` tag.

Rust: every `#[ignore]` must carry `/// Tier: contract|live|mls-data-plane`
plus the existing `/// Issue:`/`/// Gating:` reason —
`scripts/check_ignore_comments.sh` enforces both in CI. Playwright: a missing
prerequisite must be an explicit `test.skip(cond, "reason")` / `test.fixme`
with a machine-readable reason string, never a silent pass.

CI mapping is fail-closed: `ci.yml` is the PR contract/deterministic lane,
`integration.yml` is the nightly live lane, and `controlled.yml` is manually
dispatched through a protected environment for `mls-data-plane` or
`platform-live`. Controlled runs must declare `component@version/ref` values in
`COTEST_SERVICE_VERSIONS`; `scripts/check_tier_preconditions.sh` exits with a
`PRECONDITION_*` record when an endpoint, credential, harness version, adapter
version, or component version is missing. Missing controlled prerequisites are
not converted into test skips.

The platform lane sends a captured authentic provider delivery to a deployed
bridge. The protected environment supplies the bridge URL, webhook path,
base64 body, and signature headers; secrets are never committed as fixtures.

Detail: [`docs/test-strategy.md`](docs/test-strategy.md) for the harness model
and suite map, [`docs/fixme-promotion-checklist.md`](docs/fixme-promotion-checklist.md)
for promoting a `test.fixme`, and
[`docs/seed-reproducibility.md`](docs/seed-reproducibility.md) for replaying a
fuzz finding.

The MLS lane first runs inkson's real OpenMLS vector as a wasm test inside
headless Chrome, distinguishing never-joined, removed-member, wrong-key, and
damaged-ciphertext outcomes. It then runs the paired device-revoke control-plane
sentinel against the declared coland/inkson versions, so cryptographic and
server `device_revoked` evidence are retained separately. The former Playwright
scenario that fabricated commit/tree digests was deleted rather than retained
as a second, misleading `mls-data-plane` test.

## Runtime Modes

- `process`: spawn a pre-built SUT binary from the sibling checkout manifest
  (`COLAND_BIN` overrides with an explicit immutable binary); test execution
  never compiles the SUT itself.
- `compose`: run process-mode bridge-contract tests through
  `scripts/run-compose.ps1`; spawned `coland` remains under cotest lifecycle,
  while external service URLs are passed through `COAUTH_BASE_URL`,
  `FLORIA_BASE_URL`, `CODMIN_BASE_URL`, and `INKSON_BASE_URL`.
- `docker`: spawn the SUT from `COTEST_SUT_IMAGE` with Docker while the Rust
  tests remain host-side, similar to Complement.

See [docs/runtime-workflow.md](./docs/runtime-workflow.md)
for the full startup model, Docker image contract, and result artifacts.

## Layout

- `src/harness/`: process lifecycle, test actor helpers, and shared HTTP
  assertion utilities.
- `src/conformance/`: artifact-driven offline conformance runner wired to
  `arkret/spec/v1/artifacts` schemas, registries, profiles, OpenAPI, non-HTTP
  bindings, and fixtures.
- `src/scenarios/*.rs`: executable protocol and business-domain scenarios.
- `tests/*.rs`: thin integration wrappers around scenario modules.
- `config/coverage-profiles.json`: machine-readable profile-to-suite coverage
  mapping used by the runner.
- `docs/test-strategy.md`: harness model and suite grouping.
- `docs/complement-map.md`: how Complement concepts map onto Arkret.
- `docs/runtime-workflow.md`: runtime modes, Docker image strand, runner scripts,
  and result presentation.

## Coverage Groups

- Single-server surface: service description, auth, collaboration, repo, sync,
  index, identity/authz, schema/policy, realtime signaling, delivery/media,
  permissions, payload contracts, and extension surface gaps.
- Offline conformance surface: Event Envelope, encoding, redaction,
  capability, sync, federation, privacy/security, and state-resolution fixtures
  loaded from `arkret/spec/v1/artifacts`.
- Multi-server surface: federation readiness, contract validation, and
  cross-server collaboration strands.

## Result Artifacts

The runner script writes under
`artifacts/runs/server-conformance/<timestamp>-<profile>/`:

- `raw.log` and `transcript.ndjson`
- `summary.json`, `summary.md`, and `summary.html`
- `junit.xml` and `metadata.json`
- coverage, gate, gap, CI-profile, and secret-scan JSON/Markdown reports
- `services/`

Stable mirrors are `artifacts/latest/server-conformance/` and
`artifacts/latest/joint-e2e/`.

This gives `cotest` an explicit result surface instead of relying only on
scrolling terminal output.

`-Profile fast-smoke` runs a small PR-oriented set from
`config/ci-profiles.json`; `-Profile multi-server` starts server1/server2/server3 Coland
and the numbered joint topology locally, then runs the mandatory three-server federation matrix;
`-Profile full-nightly` runs the complete suite.
Selective profiles declare both the Cargo integration-test `target` and the
test-name `filter`, so the runner builds and starts only the selected target.
Target/filter entries also use libtest `--exact`, preventing one configured
name from selecting longer tests that merely contain it as a substring.
Use `-PlanOnly` to inspect the exact Cargo arguments without compiling or
starting services, and `-ValidateProfile` to compile each selected target once
and require every configured filter to match exactly one listed test.
`scripts/run-hygiene.ps1` is run separately from scenario profiles so
dependency policy, typo checks, and advisory scans can fail fast without
starting services.
The joint call-count contract (DID-P1-C02) is read from the
services' own Prometheus counters. `run-joint-e2e.ps1` binds
`COLAND_METRICS_BIND` / `FLAGON_METRICS_BIND` to ports it owns and exports
`COTEST_COLAND_METRICS_URL` / `COTEST_FLAGON_METRICS_URL` (both also land in
`summary.json` as the run's resolver call-count trace). Two counts are derived
from them, and every scenario records both — a zero authority count proves
nothing unless signatures were actually verified:

| number | series |
| --- | --- |
| `authority_network_call_count` | `*_did_resolve_total{source="network"}` |
| `signature_verify_count` | `*_signature_verify_total` (all labels) |

`source="network"` is incremented only on the branches that issue a real
outbound request, so `binding_store` / `local_snapshot` / `sdk_cache` /
`did_key` hits — which is what "reused the accepted binding" means — never
inflate it. Helpers: `e2e/helpers/service-metrics.ts` and
`src/scenarios/_helpers/service_metrics.rs`, both offering
`expectNoAdditionalAuthorityCalls` / `expect_no_additional_authority_calls`.
Scenarios: `e2e/tests/joint/did-boundary-call-counts.spec.ts` and
`src/scenarios/did_boundary_call_counts.rs` (the latter also documents which
matrix rows are deliberately uncovered). Only coland and flagon export these
counters; coauth, inkson and bridges have no metrics endpoint, so rows that
belong to them are reported as uncovered rather than approximated.
`-FailOnCoverageRegression` compares required coverage profiles against
`-CoverageBaselinePath` or the previous
`artifacts/latest/server-conformance/coverage-matrix.json`.
Secret-shaped fields in raw logs, transcripts, and service logs fail the run
unless `-AllowSecretLeaks` is supplied. That switch permits reported log hits
only; it never bypasses a failed scanner self-test.

### Secret scan patterns (P5.1)

`scripts/lib/secret-scan.ps1` (dot-sourced by `scripts/run-server-conformance.ps1` and
`scripts/run-joint-e2e.ps1`) defines `Find-SecretLeaks`, which flags unredacted
secret-shaped content when scanning `raw.log`, `transcript.ndjson`, and
`services/*.log`. Field patterns are matched case-insensitively. Before every
scan, the runner executes the synthetic-secret regression
`scripts/tests/secret-scan.tests.ps1`; a self-test failure fails the secret gate
even when the logs themselves are clean.

#### Categories and artifact classes

A finding is not automatically a leak — it depends on what the artifact is.
Every finding carries a `category`, every scan root declares an
`artifact_class`, and the pair decides the `verdict`. Only `fail` rows gate the
run.

| category | `log_or_telemetry` | `durable_protocol_store` |
|---|---|---|
| `recovery_private_material` | fail | fail |
| `credential_exposure` | fail | `allowed_by_artifact_class` |

`recovery_private_material` — mnemonics, seeds, PRKs, private JWK members,
plaintext keybags, MLS private state — is never legitimate anywhere.
`credential_exposure` — bearer tokens, JWS, signed links — is a leak in a log,
but in a durable protocol store it is frequently the signed evidence the spec
requires the server to persist. A PostgreSQL dump legitimately contains dozens
of JWS and authorization fields; failing on those would train everyone to
ignore the gate, or push someone to allowlist the whole scan, which would also
hide a real recovery-material leak.

A bare path passed as a scan root takes the strict `log_or_telemetry` class, so
a root added without thought fails closed. An unrecognised class is a startup
error, not a silent default.

#### Post-scan artifact redaction

Playwright writes the full received value into stdout and `error-context.md`
whenever a matcher fails, so a secret-bearing response reaches the retained
artifacts without any test asking for it. The runner therefore scans first and
redacts afterwards: `secret-scan.json` keeps the file, line, pattern and
category of every finding as evidence, while `Protect-SecretBearingArtifacts`
rewrites the offending artifacts so the retained copies carry no plaintext.

Redaction follows the verdict, not the finding count — an
`allowed_by_artifact_class` store is left byte-identical, because blanking the
JWS fields in a dump destroys the record the store exists to hold. Archive
members are reported under `not_redacted` rather than silently skipped; a
secret inside a retained archive needs the archive dropped.

Tests should not rely on the redactor. `e2e/helpers/secret-safe.ts` provides
`expectStructurallyIdentical`, `publicProjection` and `secretPresence` so a
business assertion never receives a secret-bearing object in the first place.

**Positive examples (these MUST be flagged):**

```
Authorization: Bearer eyJhbGciOiJI...                       # authorization_header
"access_token":"4f0e1a8b-09e4-4f10-..."                     # json_secret_field
"push_key":"BEL5N6h..."                                     # json_secret_field
"mnemonic":"abandon ability able ..."                       # json_secret_field
"private_key":"-----BEGIN EC PRIVATE KEY-----..."            # json_secret_field + raw PEM
?access_token=4f0e1a8b-09e4-4f10-...                        # query_secret_field
?signed_link=https%3A%2F%2F...%26sig%3Dabc                  # query_secret_field
?root_seed=deadbeef...                                      # query_secret_field
{"kty":"OKP","crv":"Ed25519","d":"c3ludGhldGlj..."}         # jwk_private_member
                                                            # (a JWK's `d` member is the
                                                            # private scalar; bound to a
                                                            # `kty` member on the same
                                                            # line so it does not match
                                                            # every unrelated `d` field)
{"keybag":{"entries":1,"k":"c3ludGhldGlj..."}}              # plaintext_keybag_object
"abandon ability able about ... actual"                     # bip39_mnemonic_sequence
                                                            # (12+ consecutive words
                                                            # from the BIP-39 English
                                                            # wordlist inside quotes;
                                                            # surrounding text and
                                                            # punctuation are allowed)
"credential":"did:webvh:..."                                # did_in_token_field
```

**Negative examples (these MUST NOT trip the scanner):**

```
Authorization: Bearer [redacted]                            # post-redaction placeholder
"access_token":"[redacted]"                                 # post-redaction placeholder
"token":"<masked-by-test-harness>"                          # no `[redacted]` prefix but
                                                            # only matches the explicit
                                                            # `[redacted]` allow form;
                                                            # if you need a custom mask
                                                            # rewrite it to `[redacted]`
"token_kind":"oauth_bearer"                                 # field name does not match
"token_count":42                                            # value is not a quoted string
"token_refresh_url":"https://..."                           # field name does not match
                                                            # the closed allowlist
"public_key":"MFkwEwYHKoZIzj0..."                           # `public_key` is not in the
                                                            # secret-field allowlist
"the server logs show that retry loops kept firing ..."     # 12+ short lowercase words
                                                            # that are NOT 12 consecutive
                                                            # BIP-39 wordlist entries
```

**Redaction defaults:**

| Field shape                                          | Redaction               |
|------------------------------------------------------|-------------------------|
| `Authorization: Bearer <token>`                      | `Authorization: Bearer [redacted]` |
| JSON `"<allowed>":"<value>"`                         | `"<allowed>":"[redacted]"` |
| Query `<allowed>=<value>`                            | `<allowed>=[redacted]`  |
| Quoted string containing 12+ short-word run         | `"[redacted-mnemonic]"` |
| JSON `"d"`/`"k"` member of 16+ key-shaped chars      | `"d":"[redacted]"` |
| PEM `-----BEGIN [RSA\|EC\|OPENSSH\|ENCRYPTED ]PRIVATE KEY-----` | `[redacted-private-key]` |

The closed allowlist of secret-shaped field names is: `authorization`,
`access_token`, `token`, `push_key`, `invite_token`, `signed_link`, `jws`,
`signature`, `password`, `secret`, `secret_base64url`, `private_key`, `seed`,
`mnemonic`, `recovery_key`, `recovery_phrase`, `recovery_secret`,
`root_seed`, `root_private_key`, `hkdf_prk`, `prk`, `credential`,
`plaintext_keybag`, `keybag_secret`, `mls_secret`, `epoch_secret`,
`application_secret`, `confirmation_key`, `membership_key`, `init_secret`,
`joiner_secret`, `welcome_secret`, `private_state`. Everything from
`private_key` onward is also in the `recovery_private_material` list, which is
what makes those findings fail in every artifact class.

The `"d"`/`"k"` redaction is deliberately broader than its detector: detection
requires the JWK or keybag envelope, redaction blanks any member of that shape.
A preview that loses an unrelated `d` field costs a diagnostic; one that keeps a
private JWK scalar costs a key.

The BIP-39 detector validates candidates against the standard 2048-word English
wordlist (`scripts/lib/bip39-english.txt`); a quoted run only counts when it
contains 12 consecutive wordlist entries. Adding a new secret-shaped field
anywhere in the harness or in a service log MUST be accompanied by:

1. Adding the field name to the shared field-name variables in
   `scripts/lib/secret-scan.ps1` (detection and redaction consume the same
   variables, so one edit keeps them consistent). Private key material also goes
   into `RecoveryPrivateMaterialFieldNames`, or it will be tolerated inside a
   durable protocol store.
2. Adding a planted vector to `scripts/tests/secret-scan.tests.ps1` plus a
   positive and negative example to the table above. The self-test asserts each
   detector's category, so a new pattern without a category assertion fails.
3. Re-running `.\scripts\run-server-conformance.ps1` and confirming `secret-scan.md`
   reports `status: passed`, `self_test: passed`, with the redacted preview
   rendered as `[redacted]`.

**Failure example:**

A run that fails the gate emits
`artifacts/runs/server-conformance/<ts>-<profile>/secret-scan.md`
similar to:

```
# secret scan
- status: failed
- self_test: passed
- scanned_files: 142
- findings: 2
- failing: 1
- allowed_by_artifact_class: 1
- recovery_private_material: 0
- credential_exposure: 2
- redacted_files: 1

| File | Line | Pattern | Category | Artifact class | Verdict | Preview |
|---|---|---|---|---|---|---|
| artifacts/runs/.../raw.log | 8821 | json_secret_field | credential_exposure | log_or_telemetry | fail | `"access_token":"[redacted]"` |
| artifacts/runs/.../dump.sql | 12 | json_secret_field | credential_exposure | durable_protocol_store | allowed_by_artifact_class | `"jws":"[redacted]"` |
```

The preview is always rendered post-redaction so the report itself never
re-leaks the offending value; the file+line pointer is what the on-call engineer
chases. Note that the second row does not gate the run and its artifact is left
byte-identical — the store is supposed to hold that evidence.

For the runtime model comparison against Complement, including image creation,
Docker networking, host-side execution, and result formatting, see
[docs/complement-map.md](./docs/complement-map.md).

The suite is organized by protocol and behavior, not milestone folders.
