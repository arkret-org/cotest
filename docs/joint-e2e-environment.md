# Joint E2E test-machine environment

## Running joint-full in independent shards

Run the planner from Cotest. Choose one to as many shards as collected business
files. The default is two. Use a fresh artifact directory for each plan.

```powershell
$run = Join-Path $PWD ("artifacts/full-shards/" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $run | Out-Null
$plan = Join-Path $run "plan.json"
python -B scripts/joint_full_shards.py plan --output $plan --shards 2 --network-shape full-mesh --required-scenarios= --forbid-skipped-tests true --native-api-prebuild true
if ($LASTEXITCODE) { throw "Plan creation failed" }
```

Regenerate after changes to the runner or selection. Match the network shape,
required scenario keys, strict skip policy and native prebuild setting in every
runner. The runner checks the planned controls before deployment and collects
the full Chrome selection again before selecting its files. The shard owning
`federation/three-server-p0.spec.ts` must execute all P0 cases. Each shard runs
its own Inkson build check, source and secret audit, and managed service checks.
Only shard 1 runs the native API catalog. Retain its logs and libtest ledgers.

### Multiple machines

Copy the same plan to all machines. Use the same frozen sources, checkout layout
and Cargo configuration. On each machine add `-JointFullShardPlan $plan`,
`-JointFullShard 1` (or the assigned one-based index), and a distinct, fresh
`-JointDir` to the usual unfiltered three-Station joint-full Chrome command.
For independent builds, omit both frozen-input options. To use per-case Cargo
launches, set `--native-api-prebuild false` and `-PrebuildNativeApi:$false`
everywhere. Use one worker per stack.

### Multiple stacks on one machine

Use a dedicated native PostgreSQL test cluster with sufficient connection and
lock capacity. Use the caller's existing environment and project build settings.
On Windows ensure build outputs, temporary directories, database and browser
data reside on D: without links to another drive. Supply the admin URL, tools
directory and verified data directory through the variables below. Each runner
owns only its newly created databases. Use separate PowerShell processes.

Each managed Coland or Coauth process gets three pooled connections and one
dedicated PostgreSQL LISTEN session. The Coauth replica has its own allowance.
Optional Flagon uses two query and two audit connections. Rebuild service and
native test binaries after changing these settings.

With `-PostgresAdminUrl`, joint-full checks free ordinary connection slots
before launch, excluding reserved slots and existing clients including idle
sessions. Three Stations with dual Coauth need 28 service slots. Allow 24
more for up to three isolated Station pairs during native API tests and
eight for temporary clients such as migrations, probes and cleanup. Budget
60 slots for an unfiltered stack or shard 1 and 36 for each browser-only
shard, plus four per optional Flagon on the same cluster. This check is a
snapshot. Sum the budgets before starting multiple stacks concurrently.

```powershell
$common = @("-NoProfile", "-File", "scripts/run-joint-e2e.ps1",
    "-RunProfile", "joint-full", "-ServerCount", "3", "-DualCoauth",
    "-StartCoauth", "-StartMocks", "-StartSavfox", "-DnsSuffix", "localhost",
    "-ForbidSkippedTests", "-PostgresAdminUrl", $env:JF_PG_ADMIN,
    "-PostgresToolsDirectory", $env:JF_PG_TOOLS, "-PostgresDataDirectory", $env:JF_PG_DATA)
$prepared = Join-Path $run "prepared"
pwsh @common -PreflightOnly -FreezeJointInputs -JointDir $prepared
if ($LASTEXITCODE) { throw "Preparation failed" }
$count = (Get-Content -Raw $plan | ConvertFrom-Json).parts.Count
$parts = @(1..$count | ForEach-Object { Join-Path $run "part-$_" })
$results = 1..$count | ForEach-Object -ThrottleLimit 2 -Parallel {
    $arguments = $using:common
    $directories = $using:parts
    pwsh @arguments -FrozenJointInputs $using:prepared -JointFullShardPlan $using:plan `
        -JointFullShard $_ -JointDir $directories[($_ - 1)] | Out-Host
    $LASTEXITCODE
}
if ($results.Count -ne $count -or @($results | Where-Object { $_ -ne 0 }).Count) {
    throw "One or more shards did not complete successfully"
}
python -B scripts/joint_full_shards.py merge --require-all-passed $plan @parts
if ($LASTEXITCODE) { throw "Shard reconciliation failed" }
```

Preflight builds the exact Rust integration binaries before finalizing the
ordinary tools. It writes `native-tests/tests.json` and `joint-inputs.json`
under the prepared directory. Keep that directory and the verified workspace
build outputs unchanged. This mode uses a local build manifest, not a portable
installation. Frozen runners share a read lock against ordinary runner builds,
reserve disjoint port ranges, and require native loopback DNS. Each verifies
its own copies of native services and tools, checks the web bundles, and runs
the frozen libtest executables without compiling. Changes to sources, artifacts
or the native catalog fail the run. The merger rejects mixed frozen and
independent runs or different frozen fingerprints.

Before accepting a 128-port block the runner checks for at least 24 usable
loopback ports. Each allocation rechecks availability. At shutdown each managed
database is exported before removal. The native runner bounds both operations
and continues with other stores on failure. A missing dump fails durable-store
coverage. A removal failure also fails the run and names the affected database
in `managed-service-failures.json`.

Merge all result directories together in any order. For example, with two
machines use `python -B scripts/joint_full_shards.py merge $plan $part1 $part2`.
Use `merge --require-all-passed` for performance comparisons. This rejects
every skip, including explicit non-P0 fixme cases that the ordinary gate
reports separately. Merge reports the span from the earliest runner start to
the latest finish, including staggered starts and gaps. It excludes separate
preflight and merge commands. Compare spans only on one host or with synchronized
clocks. Older summaries without timestamps cannot establish this span.

The encrypted board, ten-Realm MLS and Savfox recovery
cases attach `scenario-stages.json` with monotonic stage durations. History
seeds record each signing batch and each sequential receipt. Realm capacity
reports isolate provisioning slot usage and per-Realm signing and receipt
times from the retained cold-start measurements.

A single shard reports `joint-full-shard`. Only the merged result establishes
full coverage. The browserless `joint-api` selection includes the chat projection
contracts for targeted runs. An ordinary full run already executes these once
through Chrome, so do not append another API project to the full invocation.

### Allocation

Repeat `--history PATH` with comparable successful three-Station runs or
standalone JUnit files. The planner balances whole files using median passing
durations, including zero-valued samples. Use histories with matching worker
counts. Serial runner directories include fixed phase costs and the native
work on shard 1. Parallel and standalone histories describe worker effort only.
Without history, the planner balances case counts.

### Build preparation

The runner defaults to `-PreparationConcurrency 0` (automatic). Before starting
an independent build it selects the highest row whose requirements all hold.
The total memory thresholds allow for hardware reservations on 24 and 32 GiB
machines. The runner logs the selected limit and resource readings.

| Concurrent builds | Total memory | Available memory | Logical CPUs |
| --- | --- | --- | --- |
| 3 | 31 GiB | 16 GiB | 8 |
| 2 | 23 GiB | 12 GiB | 4 |
| 1 | Fallback, including unavailable memory readings | Any | Any |

While waiting for capacity the runner samples memory every two seconds.
Lower limits delay new work and leave running builds alone. Use an explicit
`-PreparationConcurrency 1`, `2` or `3` to bypass automatic sizing. Builds sharing
a workspace or target always run serially. This setting leaves Cargo's internal
job count and Playwright worker count unchanged.

## Local topology

The supported production-shaped local topology uses runner-owned processes, independent PostgreSQL stores, a run-scoped CA, and Caddy on loopback. Plain HTTP is diagnostic-only and is not an acceptance topology.

If the system proxy intercepts the managed loopback names, set
`$env:COTEST_BROWSER_NO_PROXY = '1'` in the shell launching the joint run.
The test browser connects directly and checks the pinned TLS certificate.
Use this option for stacks whose browser endpoints are reachable directly.

The default `.localhost` suffix gives each Station and Coauth instance a distinct
DNS name. HTTP and WebSocket use the same Station hostname and TLS port.
If every service name and the unregistered probe already resolve exclusively
to loopback, the runner uses native DNS. Otherwise it installs exact loopback
entries for the run, verifies their resolution and removes its marker on exit.

On Windows with a manually configured proxy, the runner passes the proxy map
and its existing exemptions to Playwright's Chromium processes. It adds each
run-owned loopback name, including the unregistered probe, to those exemptions
so browser discovery reaches Caddy. With a PAC file, the PAC must route these
names to loopback directly.

Platform package auto-installation is currently implemented for Windows. On
macOS and Linux, already installed prerequisites are verified and accepted;
missing prerequisites still fail the initializer with their exact names.

## One entry and administrator initialization

The only test entry is `scripts/run-joint-e2e.ps1`. It always invokes the environment initializer before preparation or service startup:

```powershell
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-smoke -ServerCount 1 -StartCoauth
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-full -ServerCount 1 -StartCoauth
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-full -ServerCount 3 -StartCoauth
pwsh -NoProfile -File scripts/run-joint-e2e.ps1 -RunProfile joint-api -ServerCount 1 -StartCoauth
```

`joint-api` is the browserless Garth lane. It selects the closed API-only
manifest, forces the Garth client journey, and neither builds nor starts
Inkson. Passing `-ClientKind inkson` or any Inkson-specific argument with this
profile fails before preparation.

Every invocation attempts to install missing packages, local npm dependencies, and required Docker images. Browser profiles also install Playwright Chromium; `joint-api` does not need or check the browser payload. Most of these operations can succeed as a standard user. If an installation command is denied or otherwise fails, the run stops before preparation and tells the user to retry from an elevated PowerShell. Hosts ACL initialization is the only operation that is deliberately never attempted without administrator rights:

```powershell
pwsh -NoProfile -File scripts/initialize-joint-e2e-environment.ps1 -ServerCount 3 -StartCoauth -RequireDocker -TestUser "DOMAIN\developer"
```

In an elevated Windows shell, the same flow additionally initializes the exact developer account's hosts access. The hosts initializer backs up the hosts bytes and ACL, grants only that account `Modify`, proves a marked append/remove cycle, and records recovery state under `%ProgramData%\cotest\joint-e2e-hosts`.

The restore script is never called by the entry or initializer. It is an explicit manual operation from an elevated shell:

```powershell
pwsh -NoProfile -File scripts/restore-joint-e2e-hosts.ps1
```

The rollback verifies the backup SHA-256, removes only `cotest-joint-e2e:<run-id>` blocks from the current hosts content, preserves every other line, and restores the saved ACL. The runner still removes its own run-scoped hosts block in `finally`; that normal per-run cleanup is not an ACL restore. macOS and Linux currently support detection and local dependency installation, but automatic platform-package and hosts initialization are currently implemented only for Windows.

## Prerequisites

The initializer records the OS, architecture, PowerShell, `PATH`, package managers, absolute tool paths, and versions. Required tools are Node.js/npm/npx, the local Playwright package and Chromium, OpenSSL, Rust/cargo, Caddy `>=2.8,<3`, and Docker when runner-owned PostgreSQL is requested. Runner-owned databases use the reproducible `postgres:18.6-alpine` image. A local checkout/build also needs the Coland, Coauth, Inkson and cotest-wire artifacts described by the runner.

Caddy must include the standard TLS and reverse-proxy modules. The report records its absolute path, version output, SHA-256, module result, and inferred source. On Windows every invocation first runs an exact `winget search` and installs only the package ID returned by that search; it never guesses a Caddy package ID. Chocolatey and Scoop remain supported fallbacks and are recorded as community-maintained. If the package manager requires elevation, the failed command is reported and the user is told to retry elevated.

## Hosts and TLS contract

For `-ServerCount N`, the runner temporarily adds only these names to the actual platform hosts file, all at `127.0.0.1`:

- `coland-server1.localhost` through `coland-serverN.localhost`;
- `coauth-server1.localhost` through `coauth-serverN.localhost` when independent Coauth authorities are enabled;
- `unregistered.localhost` as a negative probe.

The first two groups are Caddy sites using the run-scoped certificate. `unregistered.localhost` resolves to the same loopback Caddy listener but has no site; successful application traffic on it is a failure. The gate also checks the generated CA, certificate SANs, served leaf, SPKI pin, service DID history URL, HTTP downgrade, wrong CA/SPKI, and wrong-server identity paths. The CA is passed only to the managed process tree and is never imported into a user or machine root store.

Each run holds a machine-local exclusive lock. Its marker names the exact run, and `finally` removes only that block. Initialization reports stale markers and the exact manual restore command; neither the entry nor initializer invokes restore automatically.

## Three-server budget

Three-server acceptance starts three Coland processes or containers, three independent service identity/state/object roots, three Coland PostgreSQL instances, and—when `-StartCoauth` is used—three Coauth processes and three more PostgreSQL instances. Caddy adds one listener and six virtual sites. Inkson may be shared as a static client origin because it is not a server identity.

Reserve at least 8 GiB of available RAM, 4 CPU cores, 10 GiB of free disk, 13 free loopback TCP ports plus metrics/mock ports, and capacity for six PostgreSQL containers. The preflight prints the calculated host, port, and database count before startup. `topology.json` is the authoritative machine-readable inventory of public URLs, listeners, service identities, storage, peers, process/container IDs, and the runner-owned fault-control state used by recovery tests.

## Reports and cleanup

The initializer writes under the run’s `environment/` directory, even when it blocks startup. A run that reaches report finalization writes `summary.md`, `summary.json`, `topology.json`, `junit.xml`, the Playwright HTML report and output directory, per-service logs, `scenarios.md`, TLS evidence, managed-service failures, PostgreSQL dumps, and the secret scan under one absolute run directory. Normal completion, test failure, and Ctrl+C all pass through the same cleanup block unless `-KeepServices` is explicitly selected for debugging.

Temporary native tools, the served Inkson bundle and Savfox working directories are removed during normal teardown. Build receipts remain in `build-evidence/`; `latest/joint-e2e/` keeps only summaries and a pointer to the authoritative run.
