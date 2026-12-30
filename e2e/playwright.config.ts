import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig, devices } from "@playwright/test";

import { apiOnlyTestMatch } from "./config/api-only-selection";

const e2eRoot = path.dirname(fileURLToPath(import.meta.url));

// Canonical artifacts layout: orchestrated runs write under
// `cotest/artifacts/runs/joint-e2e/`. Runners and CI pass COTEST_JOINT_RUN_DIR;
// ad-hoc `npx playwright test` invocations get a fresh
// `runs/joint-e2e-adhoc/<timestamp>` directory. The
// resolved dir is written back into the env so worker processes and the
// helpers in helpers/env.ts (screenshots, diagnostics, visual baselines) all
// agree on one directory.
function adhocRunDir(): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  const stamp =
    `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}` +
    `-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
  return path.resolve(process.cwd(), "..", "artifacts", "runs", "joint-e2e-adhoc", stamp);
}
// Disable fallback copy prompts; matcher contexts are separately discarded
// by the private-capture reporter before retained report export.
process.env.PLAYWRIGHT_NO_COPY_PROMPT = "1";

const runDir = process.env.COTEST_JOINT_RUN_DIR ?? adhocRunDir();
process.env.COTEST_JOINT_RUN_DIR = runDir;
const baseURL =
  process.env.INKSON_BASE_URL ??
  process.env.COTEST_INKSON_BASE_URL ??
  "http://127.0.0.1:4527";

// COT-08-004: shared-stack files run serially by default. Unique Accounts do
// not isolate key-management.md section 7.8's sustained per-IP unlock quota:
// concurrent recovery journeys can repeatedly consume another file's slots.
// Scenario-internal concurrency remains explicit (for example head-CAS races).
// The count remains env-tunable; raise `COTEST_PW_WORKERS` only for a stack
// provisioned and verified for the resulting authentication and unlock fan-out.
const workersEnv = process.env.COTEST_PW_WORKERS?.trim();
const workers = workersEnv
  ? workersEnv.endsWith("%")
    ? workersEnv
    : Number(workersEnv)
  : 1;
const tlsSpkiSha256 = process.env.COTEST_TLS_SPKI_SHA256?.trim();
const chromiumLaunchArgs = tlsSpkiSha256
  ? [`--ignore-certificate-errors-spki-list=${tlsSpkiSha256}`]
  : [];
if (tlsSpkiSha256 && process.env.COTEST_BROWSER_NO_PROXY === "1") {
  chromiumLaunchArgs.push("--no-proxy-server");
} else if (process.env.COTEST_CHROMIUM_MANUAL_PROXY) {
  const { server, bypass } = JSON.parse(process.env.COTEST_CHROMIUM_MANUAL_PROXY);
  chromiumLaunchArgs.push(`--proxy-server=${server}`, `--proxy-bypass-list=${bypass}`);
}

export default defineConfig({
  // The Inkson build-id gate is a setup project (see `projects` below), not a
  // `globalSetup`: as a global hook it launched Chromium for every invocation,
  // including selections that reach no browser at all.
  testDir: "./tests",
  timeout: 180_000,
  expect: {
    timeout: 20_000,
  },
  fullyParallel: false,
  workers,
  outputDir: path.join(runDir, "playwright-output"),
  reporter: [
    // The HTML reporter replaces its whole directory when it exports the final report.
    ["./reporters/private-capture.ts", { outputFolder: path.join(runDir, "diagnostics", "playwright") }],
    ["list"],
    ["junit", { outputFile: path.join(runDir, "junit.xml") }],
    ["html", { outputFolder: path.join(runDir, "playwright-report"), open: "never" }],
  ],
  use: {
    baseURL,
    launchOptions: { args: chromiumLaunchArgs },
    // A Playwright action inherits an unbounded timeout by default, so a
    // `fill` against a control that the current page state does not have waits
    // out the whole scenario budget instead of failing where the mistake is.
    // Protocol convergence still gets its own named long window through
    // `expect.poll` / `expect(...).toPass`; a single UI action never needs one.
    actionTimeout: 30_000,
    navigationTimeout: 60_000,
    // Opt-in for live Caddy `tls internal` stacks (self-signed). Applies to the
    // `request` fixture's API calls; the browser context mirrors it in openUser.
    ignoreHTTPSErrors: process.env.COTEST_IGNORE_HTTPS === "1",
    // Playwright traces persist UI fills, authorization headers, and network
    // bodies before the artifact scanner can redact them. Joint tests exercise
    // recovery and authenticated APIs, so trace persistence stays disabled
    // until Playwright provides a pre-write structured-redaction boundary.
    trace: "off",
    // Automatic captures can include an unexpected recovery dialog. Binary
    // artifact classification cannot establish that its pixels are public.
    video: "off",
    screenshot: "off",
  },
  projects: [
    {
      name: "signal-nonce",
      testMatch: "encryption/signal-nonce-allocator.spec.ts",
      use: { ...devices["Desktop Chrome"], baseURL: undefined },
    },
    {
      name: "joint-collaboration",
      dependencies: ["inkson-build-id"],
      testMatch: [
        "messaging/triad-collaboration.spec.ts",
        "kanban/cross-member-encrypted.spec.ts",
        "kanban/encrypted-board-delivery.spec.ts",
        "kanban/encrypted-board-membership.spec.ts",
        "kanban/encrypted-board-history.spec.ts",
        "kanban/encrypted-board-transport.spec.ts",
        "joint/encrypted-attachment-two-device.spec.ts",
        "workflows/community-event.spec.ts",
      ],
      use: { ...devices["Desktop Chrome"], baseURL },
    },
    {
      // Browser lanes depend on this; `joint-api` deliberately does not. Its
      // own `testDir` keeps the setup file out of every other project's
      // collection, so it never counts as business coverage.
      name: "inkson-build-id",
      testDir: "./setup",
      testMatch: /.*\.setup\.ts/,
      use: { ...devices["Desktop Chrome"], baseURL },
    },
    {
      name: "chrome",
      dependencies: ["inkson-build-id"],
      use: { ...devices["Desktop Chrome"], channel: "chrome" },
    },
    {
      name: "chromium",
      dependencies: ["inkson-build-id"],
      use: { ...devices["Desktop Chrome"] },
    },
    {
      // The specs that reach no browser, taken from `config/api-test-selection.json`
      // so this project's selection cannot drift from the gate that classifies
      // them. It runs no browser, so it declares no build-id dependency and
      // needs no Inkson bundle, service or port.
      //
      // `baseURL` is left unset on purpose: a spec that quietly grows a browser
      // or relative-URL dependency must fail here rather than reach whatever
      // happens to be serving the Inkson origin. This project is meant to be
      // run alone — the runner rejects mixing it with the overlapping browser
      // projects, which collect the same files.
      name: "joint-api",
      testMatch: apiOnlyTestMatch(e2eRoot),
      use: { baseURL: undefined },
    },
    {
      name: "joint-inkson",
      dependencies: ["inkson-build-id"],
      testDir: "./tests",
      testMatch: [
        "joint/*.spec.ts",
        "discovery/contact-request-ui.spec.ts",
        "identity/account-profile-ui.spec.ts",
        "identity/registration-contact-validation.spec.ts",
        "identity/coauth-handle-length-ui.spec.ts",
        "sync/websocket-deployment.spec.ts",
        "encryption/key-backup.spec.ts",
        "identity/device-key-lifecycle.spec.ts",
        "identity/multi-device.spec.ts",
        "identity/onboarding.spec.ts",
        "identity/oidc-login-flow.spec.ts",
        "identity/passkey-login-flow.spec.ts",
        "identity/recovery-key-to-encrypted-realm.spec.ts",
        "kanban/cross-member-encrypted.spec.ts",
        "kanban/encrypted-board-delivery.spec.ts",
        "kanban/encrypted-board-membership.spec.ts",
        "kanban/encrypted-board-history.spec.ts",
        "kanban/encrypted-board-transport.spec.ts",
      ],
      use: { ...devices["Desktop Chrome"], baseURL },
    },
  ],
});
