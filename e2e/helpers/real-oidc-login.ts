import {
  expect,
  type Page,
  type Browser,
  type APIRequestContext,
} from "@playwright/test";
import { colandBaseUrl } from "./env";
import {
  createDpopUserSessionForAccount,
  openDpopUserPageFromSession,
  type JointUserPage,
} from "./users";
import type { CoauthPasswordAccount } from "./coauth-register";

export type RealOidcAccount = { handle: string; password: string };

export async function submitCoauthPasswordCredentials(
  page: Page,
  account: RealOidcAccount,
): Promise<void> {
  const loginHandle = page.getByLabel("Username", { exact: true });
  const loginPassword = page.getByLabel("Password", { exact: true });
  const shell = page.locator("html[data-inkson-app-shell] .shell.app");

  await expect(loginHandle.or(loginPassword).or(shell)).toBeVisible({
    timeout: 60_000,
  });
  if (await shell.isVisible()) {
    return;
  }

  if (await loginHandle.isVisible()) {
    const identifier = account.handle.trim();
    expect(identifier, "real OIDC login handle must not be empty").not.toBe("");
    await loginHandle.click();
    await loginHandle.fill(identifier);
    await expect(loginHandle).toHaveValue(identifier, { timeout: 5_000 });
    const next = page.locator(".login-container").getByRole("button", { name: "Continue", exact: true });
    if (await next.isVisible()) {
      await next.click();
    }
  }

  await expect(loginPassword.or(shell)).toBeVisible({ timeout: 60_000 });
  if (await shell.isVisible()) {
    return;
  }

  await loginPassword.fill(account.password);
  await page.locator(".login-container").getByRole("button", { name: "Sign in", exact: true }).click();
}

// An OIDC callback can end on the login panel, an onboarding step, or the
// shell. Record only fixed diagnostic categories, never a URL or DOM values.
export async function expectIdentityEntry(
  page: Page,
  selector: ".choose-new-identity" | ".device-setup-required",
): Promise<void> {
  const onboarding: number[] = [];
  const observe = (response: import("@playwright/test").Response) => {
    if (new URL(response.url()).pathname === "/_arkret/gate/account/onboarding") onboarding.push(response.status());
  };
  page.on("response", observe);
  try {
    await expect(page.locator(selector).or(page.locator(".onboarding-refresh-error")).first()).toBeVisible({ timeout: 120_000 });
    await expect(page.locator(selector)).toBeVisible({ timeout: 5_000 });
  } catch (cause) {
    const guidance = page.locator(".onboarding-refresh-error .onboarding-guidance");
    if (await guidance.isVisible()) {
      await guidance.locator("button, summary, [role=button]").first().click({timeout: 2_000}).catch(() => {});
    }
    const states = await page.evaluate(() => {
      const panels = [".auth-panel", ".login-container", ".onboarding-panel",
        ".device-setup-required", ".auth-error", ".auth-status", ".shell.app",
        ".choose-new-identity", ".station-connection-review", ".registration-panel", ".onboarding-refresh-error", ".onboarding-authenticate"];
      const status = Array.from(document.querySelectorAll(".auth-panel .auth-status, .onboarding-error-detail, .onboarding-refresh-error h2"))
        .map(node => node.textContent ?? "").join(" ").toLowerCase();
      const markers = ["configure", "reconcile", "save", "load the pending", "read the account", "key", "client", "url", "network", "cors", "fetch", "response", "transport", "json",
        "browser", "expected", "unknown", "timeout", "server", "operation", "error", "secure", "setup",
        "not found", "timestamp", "clock", "secret", "token", "local", "conflict", "scope", "holder",
        "checking identity", "restoring identity", "could not be verified",
        "all set", "handoff", "authority", "grant", "credential", "store", "snapshot", "lease", "parse",
        "onboarding", "deserialize", "decode", "field", "binding", "proof", "http", "403", "401", "422", "400", "500",
        "superseded", "another", "replaced", "callback", "station", "oidc", "issuer",
        "dpop", "pending", "scaffold", "redirect", "registration", "account", "device",
        "state", "session", "stale", "handoff", "proof", "challenge", "code exchange",
        "invalid", "failed", "changed", "missing", "unavailable", "verification", "storage",
        "sign in again", "authentication", "could not", "expired", "request", "mismatch",
        "resum", "restart", "already", "persist", "policy", "recovery", "unauthorized"];
      return {
        technicalDetail: !!document.querySelector(".onboarding-error-detail"),
        callback: new URL(location.href).searchParams.has("code"),
        panels: panels.filter((s) => document.querySelector(s)),
        status: markers.filter((marker) => status.includes(marker)),
      };
    });
    throw new Error(`identity entry did not reach ${selector} ${JSON.stringify({ ...states, onboarding })}`, { cause });
  } finally {
    page.off("response", observe);
  }
}

// Drive inkson's server-login button through coauth and back to the signed-in
// app. Robust to both paths: a fresh coauth session shows credentials +
// consent; a returning coauth browser session may bounce straight back.
export async function serverLoginViaCoauth(
  page: Page,
  account: RealOidcAccount,
): Promise<void> {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    await page.getByLabel("Account server URL", { exact: true }).fill(colandBaseUrl());
    await page.locator(".auth-panel:not(.registration-panel)").getByRole("button", { name: "Sign in to this server", exact: true }).click();

    await submitCoauthPasswordCredentials(page, account);

    const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
    const consentShown = await approve
      .waitFor({ state: "visible", timeout: 20_000 })
      .then(() => true)
      .catch(() => false);
    if (consentShown) {
      await approve.click();
    }

    const shell = page.locator("html[data-inkson-app-shell] .shell.app");
    const authenticated = await expect(shell)
      .toBeVisible({ timeout: 60_000 })
      .then(() => true)
      .catch(() => false);
    if (authenticated) {
      await expect(page.locator(".auth-panel:not(.registration-panel)")).toHaveCount(0);
      return;
    }

    if (attempt === 0) {
      // Coauth can return to Inkson before a transient session-grant exchange
      // failure has restored the login panel. Reloading the local route clears
      // callback-only UI state; the second authorization ceremony remains a
      // complete, independently verified login.
      await page.goto(`${new URL(page.url()).origin}/login`, {
        waitUntil: "domcontentloaded",
      });
      await expect(page.locator(".auth-panel:not(.registration-panel)")).toBeVisible({
        timeout: 30_000,
      });
    }
  }
  const status = await page
    .locator(".auth-panel .auth-status")
    .textContent()
    .catch(() => null);
  // Read only the dedicated status element, never the page or recovery words.
  const safeStatus = status
    ?.replace(/[A-Za-z0-9_-]{32,}/g, "[redacted]")
    .slice(0, 600);
  throw new Error(
    `coauth login did not reach the authenticated shell: ${new URL(page.url()).pathname}; status=${safeStatus ?? "unavailable"}`,
  );
}

export async function hardLogoutViaAccountPage(
  jointPage: JointUserPage,
): Promise<void> {
  const page = jointPage.page;
  await page.locator(".rail-account").click();
  await page.locator(".account-page-settings").click();
  await page.locator(".settings-nav-item-account").click();
  await page.locator(".settings-session-card").getByRole("button", { name: "Sign out of this account", exact: true }).click();
  await expect(page.locator(".auth-panel:not(.registration-panel)")).toBeVisible({
    timeout: 60_000,
  });
  await expect(page.locator("html[data-inkson-app-shell] .shell.app")).toHaveCount(0);
}

// A bound account's first browser session is already a returning-device flow.
// Install only the exact signer and receipt produced by canonical registration,
// then log out before driving OIDC. Copying its public DID into a fresh browser
// cannot prove possession of its accepted device key (device-lifecycle section 3).
export async function openAcceptedDeviceForOidcLogin(
  browser: Browser,
  request: APIRequestContext,
  account: CoauthPasswordAccount,
  prefix: string,
): Promise<JointUserPage> {
  return (
    await prepareAcceptedDeviceForOidcLogin(
      browser,
      request,
      account,
      prefix,
      false,
    )
  ).page;
}

export async function openAcceptedDeviceWithRecoveryKeyForOidcLogin(
  browser: Browser,
  request: APIRequestContext,
  account: CoauthPasswordAccount,
  prefix: string,
): Promise<{ page: JointUserPage; recoveryKey: string }> {
  const prepared = await prepareAcceptedDeviceForOidcLogin(
    browser,
    request,
    account,
    prefix,
    true,
  );
  return {
    page: prepared.page,
    recoveryKey: prepared.recoveryKey ?? account.recoveryKey,
  };
}

async function prepareAcceptedDeviceForOidcLogin(
  browser: Browser,
  request: APIRequestContext,
  account: CoauthPasswordAccount,
  prefix: string,
  establishRecoveryKey: boolean,
): Promise<{ page: JointUserPage; recoveryKey?: string }> {
  const session = await createDpopUserSessionForAccount(
    request,
    prefix,
    account,
  );
  const flow = await openDpopUserPageFromSession(browser, session, {
    prepareMlsDevice: false,
    autoCompleteRecoveryKeySetup: false,
  });
  if (!flow)
    throw new Error("canonical accepted-device fixture is unavailable");
  try {
    const recoveryKey = establishRecoveryKey
      ? await flow.page.completeRecoveryKeySetupIfPrompted(30_000)
      : undefined;
    await hardLogoutViaAccountPage(flow.page);
    return { page: flow.page, recoveryKey };
  } catch (error) {
    await flow.page.close();
    throw error;
  }
}
