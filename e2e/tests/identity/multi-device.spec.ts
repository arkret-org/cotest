import { expectAcceptedAvatar } from "../../helpers/accepted-avatar";
import {
  expect,
  test,
  type Browser,
  type Page,
} from "../../helpers/arkret-test";
import { writeFileSync } from "node:fs";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import {
  registerCoauthPasswordAccount,
  type CoauthPasswordAccount,
} from "../../helpers/coauth-register";
import {
  expectIdentityEntry,
  hardLogoutViaAccountPage,
  serverLoginViaCoauth,
  submitCoauthPasswordCredentials,
} from "../../helpers/real-oidc-login";
import {
  approvePairingLinkOnAuthorizedDevice,
  assertJointStackNotRequired,
  createDpopUserSessionForAccount,
  openDpopUserPageForAccount,
  openDpopUserPageFromSession,
  openUserPage,
  selfPathHeadersForDpopSession,
  type JointUserPage,
  uniqueUser,
} from "../../helpers/users";
import { canonicalJson } from "../../helpers/coland-api";
import { stepShot } from "../../helpers/screenshots";
import { enterSecretText } from "../../helpers/secret-input";

test.use({ trace: "off", video: "off", screenshot: "off" });
test.describe.configure({ mode: "default" });

test.describe("fresh-browser device entry paths @fully-implemented", () => {
  test("a second-device login stays unauthorized until the first device explicitly approves it", async ({
    browser,
    request,
  }) => {
    test.setTimeout(420_000);
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("accepted-device login pairing");
      test.skip(true, "joint Coauth endpoint is unavailable");
      return;
    }

    const account = await registerCoauthPasswordAccount(request, coauth);
    const firstDeviceFlow = await openDpopUserPageForAccount(
      browser,
      request,
      "device-entry-first",
      account,
      {
        coauthBase: coauth,
        prepareMlsDevice: false,
      },
    );
    expect(
      firstDeviceFlow,
      "the registered account must expose its accepted founding device",
    ).toBeTruthy();
    const firstDevice = firstDeviceFlow!.page;
    const secondDevice = await openFreshLoginBrowser(
      browser,
      "device-entry-second",
    );
    const sessions: JointUserPage[] = [firstDevice, secondDevice];
    const firstDeviceResponses = collectProtocolResponses(firstDevice.page);
    const secondDeviceResponses = collectProtocolResponses(secondDevice.page);

    try {
      await loginFreshBrowserToDeviceSetup(secondDevice.page, account);

      await expect(
        secondDevice.page.locator(".device-setup-required"),
      ).toBeVisible({ timeout: 120_000 });
      const panel = secondDevice.page.locator(".device-setup-required");
      await expect(panel).toContainText("To finish signing in, approve this browser");
      const help = secondDevice.page.getByRole("button", { name: "How device authorization works", exact: true });
      const guide = secondDevice.page.locator(".onboarding-material-guide");
      for (const [name, viewport] of [
        ["desktop", { width: 1280, height: 800 }],
        ["mobile", { width: 390, height: 844 }],
      ] as const) {
        await secondDevice.page.setViewportSize(viewport);
        await expect(guide).toBeHidden();
        await stepShot(secondDevice.page, test.info(), name + "-authorize-device");
        await help.click();
        await expect(guide).toBeVisible();
        await expect(guide).toContainText("receive a notification");
        await expect(guide).toContainText("24-word Recovery Key");
        await stepShot(secondDevice.page, test.info(), name + "-authorize-device-help");
        await secondDevice.page.keyboard.press("Escape");
        await expect(guide).toBeHidden();
      }
      await secondDevice.page.setViewportSize({ width: 1280, height: 800 });
      await expect(secondDevice.page.locator(".shell.app")).toHaveCount(
        0,
      );

      await secondDevice.page
        .locator(".device-setup-pairing-start")
        .click();
      const pairingCode = secondDevice.page.locator(".device-setup-pairing-code");
      await expect(pairingCode).toBeVisible({ timeout: 30_000 });
      const code = (await pairingCode.textContent())?.trim() ?? "";
      expect(code).not.toBe("");
      const pairingLink = await secondDevice.page
        .locator(".device-setup-pairing-link")
        .inputValue();
      await approvePairingLinkOnAuthorizedDevice(
        firstDevice,
        pairingLink,
        code,
      );

      await secondDevice.page
        .locator(".device-setup-pairing-status")
        .click();
      await expect(
        secondDevice.page.locator(".device-setup-status"),
      ).toContainText("Device authorization is accepted", {
        timeout: 90_000,
      });

      expectSuccessfulOperation(
        secondDeviceResponses,
        "POST",
        "/_arkret/gate/account/device-pairings",
      );
      expectSuccessfulOperation(
        firstDeviceResponses,
        "POST",
        "/_arkret/gate/account/device-pairings/approve",
      );
      expect(
        [...firstDeviceResponses, ...secondDeviceResponses].some((hit) =>
          hit.pathname.includes("/recovery-sessions"),
        ),
        "accepted-device pairing must not silently execute root recovery",
      ).toBe(false);

      await secondDevice.page
        .getByRole("button", { name: "Sign in again after approval", exact: true })
        .click();
      await expect(secondDevice.page.locator(".auth-panel")).toBeVisible({
        timeout: 30_000,
      });
      await serverLoginViaCoauth(secondDevice.page, account);
      await expect(secondDevice.page.locator(".shell.app")).toBeVisible({
        timeout: 120_000,
      });
      await expect(
        secondDevice.page.locator(".device-setup-required"),
      ).toHaveCount(0);
      const acceptedDeviceId = await configuredDeviceId(secondDevice.page);
      expect(acceptedDeviceId).toMatch(/^ak:device:/);
      expect(acceptedDeviceId).not.toBe(account.genesisDeviceId);
      await checkSigningAuthority(secondDevice, "paired");
    } finally {
      await Promise.allSettled(sessions.map((session) => session.close()));
    }
  });

  for (const cut of ["none", "completion_grant_response_loss", "account_config_commit_failure"] as const) {
  test("a fresh browser can use the 24-word Recovery Key instead of first-device approval; " + cut, async ({
    browser,
    request,
  }) => {
    test.setTimeout(cut === "none" ? 900_000 : 600_000);
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("24-word fresh-device recovery");
      test.skip(true, "joint Coauth endpoint is unavailable");
      return;
    }

    const account = await registerCoauthPasswordAccount(request, coauth);
    const foundingSession = await createDpopUserSessionForAccount(
      request,
      "device-recovery-founding",
      account,
      { coauthBase: coauth },
    );
    expect(
      foundingSession,
      "the recovery account must have a committed PCR genesis",
    ).toBeTruthy();
    const foundingFlow = await openDpopUserPageFromSession(
      browser,
      foundingSession,
      { prepareMlsDevice: false, autoCompleteRecoveryKeySetup: false },
    );
    expect(
      foundingFlow,
      "the founding device must be available to publish the genesis recovery policy",
    ).toBeTruthy();
    const sessionsToClose: JointUserPage[] = [foundingFlow!.page];
    try {
      // Publish the accepted PCR recovery policy through the product UI.
      // Its Recovery Key is independent of the registration DID control key.
      const activeRecoveryKey =
        await foundingFlow!.page.completeRecoveryKeySetupIfPrompted(120_000);
      expect(Boolean(activeRecoveryKey), "the policy key must be saved through the product UI").toBe(true);
      const originalName = "Before device recovery";
      let publicAvatarRef: string | undefined;
      if (cut === "none") {
        await openSettingsSection(foundingFlow!.page, "account");
        await writeProfileName(foundingFlow!.page, originalName);
        publicAvatarRef = await publishRecoveryAvatar(foundingFlow!.page);
      }
      const replacement = await openFreshLoginBrowser(
        browser,
        "device-recovery-replacement",
      );
      sessionsToClose.push(replacement);
      const responses = collectProtocolResponses(replacement.page);
      // Inline recovery can verify the single factor during creation.
      const verifiedSession = replacement.page.waitForResponse(response =>
        response.request().method() === "POST" && response.status() === 200 &&
        new URL(response.url()).pathname === "/_arkret/self/recovery-sessions",
      { timeout: 300_000 }).then(async response => {
        const proof = response.request().postDataJSON().recovery_proof;
        const snapshot = await response.json();
        return { kind: proof?.kind, state: snapshot.state, summary: snapshot.proof_summary?.kind };
      });
      void verifiedSession.catch(() => undefined);
      const completionRequests: string[] = [];
      let lostCompletionResponse = false;
      let failedAccountCommit = false;
      await replacement.page.route("**/_arkret/gate/account/recovery-completion-grants/issue", async (route) => {
        completionRequests.push(route.request().postData() ?? "");
        if (cut === "completion_grant_response_loss" && !lostCompletionResponse) {
          const response = await route.fetch();
          expect(response.ok(), await response.text()).toBe(true);
          lostCompletionResponse = true;
          await route.abort("connectionfailed");
          return;
        }
        if (cut === "account_config_commit_failure" && !failedAccountCommit) {
          const response = await route.fetch();
          expect(response.ok(), await response.text()).toBe(true);
          await replacement.page.evaluate(() => {
            const original = Storage.prototype.setItem;
            Storage.prototype.setItem = function (key: string, value: string) {
              if (this === window.localStorage && key === "inkson.config.v1") {
                Storage.prototype.setItem = original;
                throw new DOMException("injected recovery account commit failure", "QuotaExceededError");
              }
              return original.call(this, key, value);
            };
          });
          failedAccountCommit = true;
          await route.fulfill({ response });
          return;
        }
        await route.continue();
      });
      await loginFreshBrowserToDeviceSetup(replacement.page, account);
      await expect(
        replacement.page.locator(".device-setup-required"),
      ).toBeVisible({ timeout: 120_000 });

      await replacement.page
        .locator(".device-setup-use-recovery-key")
        .click();
      const recoveryPanel = replacement.page.locator(".pcr-policy-device-recovery");
      await expect(recoveryPanel).toBeVisible();
      const recoveryStatus = recoveryPanel.locator(":scope > p:last-child");
      await expect(recoveryPanel).toContainText(
        "No approval from another device or administrator is required.",
      );
      await enterSecretText(replacement.page, recoveryPanel
        .getByRole("textbox", { name: "Recovery Key (24 words)", exact: true }), activeRecoveryKey!);
      const createUrl = new URL("/_arkret/self/security-transactions", colandBaseUrl()).href;
      const [creation] = await Promise.all([
        replacement.page.waitForResponse(response => response.url() === createUrl
          && response.request().method() === "POST", { timeout: 120_000 }),
        recoveryPanel.getByRole("button", { name: "Authorize this device" }).click(),
      ]);
      expect(creation.ok()).toBe(true);
      const completed = await creation.json();
      const receipt = creation.request().postDataJSON().recovery_receipt;
      expect(completed.kind).toBe("recovery");
      expect(typeof completed.transaction_id).toBe("string");
      expect(completed.transaction_id).toBe(receipt.transaction_id);
      expect(completed.completion_attestation.transaction_id).toBe(receipt.transaction_id);
      expect(completed.account_id).toEqual(receipt.account_id);
      expect(completed).not.toHaveProperty("recovery_receipt");

      if (cut !== "none") {
        await expect(recoveryStatus).toContainText(
          cut === "completion_grant_response_loss"
            ? "Recovery could not finish:"
            : "Recovered device could not be committed:", { timeout: 300_000 },
        );
        expect(cut === "completion_grant_response_loss" ? lostCompletionResponse : failedAccountCommit).toBe(true);
        await replacement.page.reload({ waitUntil: "domcontentloaded" });
        await expect(replacement.page.locator(".device-setup-required")).toBeVisible({ timeout: 120_000 });
        await replacement.page.locator(".device-setup-use-recovery-key").click();
        await enterSecretText(replacement.page, recoveryPanel.getByRole("textbox", { name: "Recovery Key (24 words)", exact: true }), activeRecoveryKey!);
        await recoveryPanel.getByRole("button", { name: "Authorize this device" }).click();
      }

      const shell = replacement.page.locator(".shell.app");
      const terminalFailure = recoveryStatus
        .filter({ hasText: "Recovery could not finish:" });
      // A losing Playwright assertion keeps running after Promise.race and
      // can trigger recovery-dialog handlers on the next settings page.
      await expect(shell.or(terminalFailure).first()).toBeVisible({timeout: 300_000});
      if (await terminalFailure.isVisible()) {
        throw new Error(`${await terminalFailure.textContent()}; observed ${JSON.stringify(responses)}`);
      }
      await expect(shell).toBeVisible();
      await expect(replacement.page.locator(".onboarding-panel")).toHaveCount(
        0,
      );
      await expect(replacement.page.locator(".auth-panel")).toHaveCount(0);

      const created = responses.filter(
        (hit) => hit.method === "POST" && hit.pathname === "/_arkret/self/recovery-sessions",
      );
      expect(created.some((hit) => hit.status === 200)).toBe(true);
      expect(created.filter((hit) => hit.status >= 200 && hit.status < 300 && hit.status !== 200)).toEqual([]);
      const verified = await verifiedSession;
      if (verified.kind) {
        expect(verified).toEqual({ kind: "recovery_unlock", state: "verified", summary: "recovery_unlock" });
      } else {
        expect(verified.state).toBe("pending");
        expectSuccessfulPathMatch(responses, "POST", /^\/_arkret\/self\/recovery-sessions\/[^/]+\/proofs$/);
      }
      const createPath = /^\/_arkret\/self\/security-transactions$/;
      expectExactlyOnePathMatch(responses, "POST", createPath);
      if (cut !== "none") {
        expect(completionRequests).toHaveLength(2);
        expect(completionRequests[1] === completionRequests[0]).toBe(true);
        expectExactlyOnePathMatch(responses, "POST", /^\/_arkret\/self\/recovery-sessions$/);
      }

      // Both re-anchor Events are admitted by the atomic create.
      const beforeCommit = responses.slice(
        0,
        responses.findIndex(
          (hit) => hit.method === "POST" && createPath.test(hit.pathname) && hit.status >= 200 && hit.status < 300,
        ),
      );
      expectNoWriteToPaths(beforeCommit, ["/_arkret/self/events"]);

      expectSuccessfulOperation(
        responses,
        "POST",
        "/_arkret/gate/account/recovery-completion-grants/issue",
      );
      expect(
        responses.some((hit) =>
          hit.pathname.includes("/_arkret/gate/account/device-pairings/approve"),
        ),
        "Recovery Key replacement must not depend on first-device approval",
      ).toBe(false);

      const replacementDeviceId = await configuredDeviceId(replacement.page);
      expect(replacementDeviceId).toMatch(/^ak:device:/);
      expect(replacementDeviceId).not.toBe(account.genesisDeviceId);

      // Re-anchor changes the durable device generation. A non-GET request
      // forces fresh grant introspection, so the superseded founding device
      // cannot survive through a resource-server cache window.
      const oldGenerationProbeUrl = `${colandBaseUrl()}/_arkret/self/identity/resolution-audits/list`;
      const checkSupersededDevice = async () => {
        const oldGenerationProbe = await request.post(oldGenerationProbeUrl, {
          headers: {
            ...selfPathHeadersForDpopSession(
              foundingSession!,
              "POST",
              oldGenerationProbeUrl,
            ),
            "content-type": "application/json",
          },
          data: canonicalJson({
            account_id: foundingSession!.accountId,
          }),
        });
        expect(
          [401, 403],
          `old-generation grant remained usable: ${await oldGenerationProbe.text()}`,
        ).toContain(oldGenerationProbe.status());
      };
      await checkSupersededDevice();

      await replacement.page.reload({ waitUntil: "domcontentloaded" });
      await expect(replacement.page.locator(".shell.app")).toBeVisible({
        timeout: 120_000,
      });
      await expect(replacement.page.locator(".auth-panel")).toHaveCount(0);
      if (cut === "none") {
        const unlockDialog = replacement.page.getByRole("dialog", { name: "Restore encryption keys", exact: true });
        await replacement.page.addLocatorHandler(unlockDialog, async () => {
          try {
            await unlockDialog.getByRole("button", { name: "Not now", exact: true }).click({timeout: 5_000});
          } catch (error) {
            if (await unlockDialog.isVisible()) throw error;
          }
        });
        // The replacement must retain every PCR original, including control
        // facts. This account has no encrypted groups to clean up.
        await openSettingsSection(replacement, "encryption");
        const history = replacement.page.locator(".settings-personal-history");
        const refresh = history.getByRole("button", {name: "Check progress again", exact: true});
        // Preparation runs on the home Station. The panel displays a single
        // observation and refreshes only when the user requests a new cut.
        await expect.poll(async () => {
          await expect(refresh).toBeEnabled({timeout: 30_000});
          const text = await history.innerText();
          if (/verified and retained \d+\/\d+ personal PCR originals/.test(text)) return true;
          await refresh.click();
          return false;
        }, {timeout: 120_000, intervals: [500, 1_000, 2_000]}).toBe(true);
        const complete = /verified and retained ([1-9]\d*)\/\1 personal PCR originals\. Security cleanup requires checking each of the 0 groups in the inventory\./;
        if (!complete.test(await history.innerText())) {
          await enterSecretText(replacement.page, history.locator('input[type="password"]'), activeRecoveryKey!);
          await history.getByRole("button", {name: "Restore history with recovery words", exact: true}).click();
        }
        await expect(history).toContainText(complete, {timeout: 120_000});
        await openSettingsSection(replacement, "account");
        const displayName = replacement.page.getByRole("textbox", { name: "Display name", exact: true });
        const currentAvatar = replacement.page.locator(".settings-avatar-preview img");
        await expect(displayName).toHaveValue(originalName, { timeout: 60_000 });
        await expectAcceptedAvatar(currentAvatar, publicAvatarRef!);
        await writeProfileName(replacement, "After device recovery");
        await replacement.page.reload({ waitUntil: "domcontentloaded" });
        await expect(displayName).toHaveValue("After device recovery", { timeout: 120_000 });
        await replacement.gotoHome();
        await hardLogoutViaAccountPage(replacement);
        await serverLoginViaCoauth(replacement.page, account);
        expect(await configuredDeviceId(replacement.page)).toBe(replacementDeviceId);
        await openSettingsSection(replacement, "account");
        await expect(displayName).toHaveValue("After device recovery", { timeout: 60_000 });
        await expectAcceptedAvatar(currentAvatar, publicAvatarRef!);
        await writeProfileName(replacement, "After recovery sign-in");
        await replacement.page.reload({ waitUntil: "domcontentloaded" });
        await expect(displayName).toHaveValue("After recovery sign-in", { timeout: 120_000 });
        await checkSigningAuthority(replacement, "recovered");
        await checkSupersededDevice();
      }
    } finally {
      await Promise.allSettled(sessionsToClose.map(session => session.close()));
    }
  });
  }
});

type ProtocolResponse = {
  method: string;
  pathname: string;
  status: number;
};

async function checkSigningAuthority(user: JointUserPage, path: "paired" | "recovered") {
  await openSettingsSection(user, "devices");
  const status = user.page.locator(".settings-devices-panel .device-signing-status");
  const generation = path === "paired" ? 1 : 2;
  await expect(status).toContainText(`Generation ${generation} · Self-custody.`, { timeout: 60_000 });
  await expect(status).toContainText("This device can approve other endpoints.");
  if (path === "paired") {
    await expect(status).toContainText(/Approved by .+\. Expires .+\./);
    await expect(status).not.toContainText("This device is the anchor");
  } else {
    await expect(status).toContainText("This device is the anchor. Its authorization has no 90-day limit.");
  }
  const warning = user.page.locator(".device-authority-warning");
  await expect(warning).toBeVisible();
  await expect(warning).toContainText("A service may hide a revocation on first contact.");
  await expect(warning).toContainText("Revoking access cannot recover information already shared.");
  await expect(warning).toContainText("Recover the account if no eligible device is online.");
}

async function openSettingsSection(user: JointUserPage, section: "account" | "encryption" | "devices") {
  await user.page.goto(`/settings/${section}`, { waitUntil: "domcontentloaded" });
  await expect(user.page).toHaveURL(url => url.pathname === `/settings/${section}`);
  await expect(user.page.locator(".settings-page")).toBeVisible({ timeout: 120_000 });
}

async function writeProfileName(user: JointUserPage, name: string) {
  await expect(user.page).toHaveURL(url => url.pathname === "/settings/account");
  const field = user.page.getByRole("textbox", { name: "Display name", exact: true });
  await expect(field).toBeEnabled({ timeout: 60_000 });
  await field.fill(name);
  const [response] = await Promise.all([
    user.page.waitForResponse(r => r.request().method() === "POST"
      && new URL(r.url()).pathname === "/_arkret/self/events"
      && /^ak\.actor_profile\.(?:create|update)$/.test(r.request().postDataJSON()?.event?.kind), { timeout: 120_000 }),
    user.page.locator(".settings-profile-save").click(),
  ]);
  const result = await response.json();
  expect(response.ok(), `profile write returned HTTP ${response.status()} (${result.code ?? "unknown"})`).toBe(true);
  const id = response.request().postDataJSON()?.event?.event_id;
  expect(id).toMatch(/^ak:event:/);
  expect(result.commit?.event_id).toBe(id);
  await expect(user.page.locator(".settings-profile-fields .write-status")).toContainText(/saved/i, {timeout: 120_000});
  return id as string;
}

async function publishRecoveryAvatar(user: JointUserPage) {
  await user.page.bringToFront();
  const avatarPath = test.info().outputPath("recovery-avatar.png");
  writeFileSync(avatarPath, Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64"));
  const chooser = user.page.waitForEvent("filechooser");
  await user.page.getByRole("button", { name: "Upload new avatar", exact: true }).click();
  // Paths use the browser's native chooser events; memory payloads dispatch
  // untrusted JavaScript events that the production file host rejects.
  await (await chooser).setFiles(avatarPath);
  const crop = user.page.getByRole("dialog", { name: "Edit avatar", exact: true })
    .getByRole("button", { name: "Upload cropped avatar", exact: true });
  await expect(crop).toBeVisible({ timeout: 30_000 });
  const [uploaded, published] = await Promise.all([
    user.page.waitForResponse(r => r.request().method() === "POST"
      && new URL(r.url()).pathname === "/_arkret/self/blobs/upload", { timeout: 120_000 }),
    user.page.waitForResponse(r => r.request().method() === "POST"
      && new URL(r.url()).pathname === "/_arkret/self/events"
      && /^ak\.actor_profile\.(?:create|update)$/.test(r.request().postDataJSON()?.event?.kind), { timeout: 120_000 }),
    crop.click(),
  ]);
  expect(published.ok()).toBe(true);
  const event = published.request().postDataJSON().event;
  expect((await published.json()).commit?.event_id).toBe(event.event_id);
  const avatar = event.payload.patch.avatar_blob_ref;
  const blob = typeof avatar === "string" ? avatar : avatar?.$op === "set" ? avatar.value : undefined;
  expect(blob).toMatch(/^ak:blob:[A-Za-z0-9_-]{44}$/);
  expect(uploaded.ok()).toBe(true);
  expect((await uploaded.json()).blob_ref).toBe(blob);
  await expectAcceptedAvatar(user.page.locator(".settings-avatar-preview img"), blob);
  return blob as string;
}

async function openFreshLoginBrowser(
  browser: Browser,
  label: string,
): Promise<JointUserPage> {
  return openUserPage(browser, uniqueUser(label), {
    neutralLoginConfig: true,
    autoCompleteRecoveryKeySetup: false,
  });
}

async function loginFreshBrowserToDeviceSetup(
  page: Page,
  account: CoauthPasswordAccount,
): Promise<void> {
  await page.goto("/login", {
    waitUntil: "domcontentloaded",
  });
  await page.locator(".auth-station-field input").fill(colandBaseUrl());
  await page.locator(".auth-primary").click();
  await submitCoauthPasswordCredentials(page, account);

  const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
  const consentShown = await approve
    .waitFor({ state: "visible", timeout: 20_000 })
    .then(() => true)
    .catch(() => false);
  if (consentShown) {
    await approve.click();
  }

  await expectIdentityEntry(page, ".device-setup-required");
  await expect(page.locator(".shell.app")).toHaveCount(0);
}

function collectProtocolResponses(page: Page): ProtocolResponse[] {
  const responses: ProtocolResponse[] = [];
  page.on("response", (response) => {
    const request = response.request();
    const url = new URL(response.url());
    if (!url.pathname.startsWith("/_arkret/")) {
      return;
    }
    responses.push({
      method: request.method(),
      pathname: url.pathname,
      status: response.status(),
    });
  });
  return responses;
}

function expectSuccessfulOperation(
  responses: ProtocolResponse[],
  method: string,
  pathname: string,
): void {
  expectSuccessfulPathMatch(
    responses,
    method,
    new RegExp(`^${escapeRegExp(pathname)}$`),
  );
}

function expectSuccessfulPathMatch(
  responses: ProtocolResponse[],
  method: string,
  pathname: RegExp,
): void {
  expect(
    responses.some(
      (hit) =>
        hit.method === method &&
        pathname.test(hit.pathname) &&
        hit.status >= 200 &&
        hit.status < 300,
    ),
    `expected successful ${method} ${pathname}; observed ${JSON.stringify(responses)}`,
  ).toBe(true);
}

function expectExactlyOnePathMatch(
  responses: ProtocolResponse[],
  method: string,
  pathname: RegExp,
): void {
  const accepted = responses.filter(
    (hit) =>
      hit.method === method &&
      pathname.test(hit.pathname) &&
      hit.status >= 200 &&
      hit.status < 300,
  );
  expect(
    accepted.length,
    `expected exactly one successful ${method} ${pathname}; observed ${JSON.stringify(responses)}`,
  ).toBe(1);
}

/**
 * Assert that no accepted write reached any of `prefixes`.
 *
 * Reads are allowed through: the point is that recovery produces no
 * authoritative Event outside its own terminal commit, not that the
 * client never looks at those surfaces.
 */
function expectNoWriteToPaths(
  responses: ProtocolResponse[],
  prefixes: string[],
): void {
  const writes = responses.filter(
    (hit) =>
      hit.method !== "GET" &&
      hit.method !== "QUERY" &&
      hit.status >= 200 &&
      hit.status < 300 &&
      prefixes.some((prefix) => hit.pathname.startsWith(prefix)),
  );
  expect(
    writes,
    `recovery wrote through a surface outside its terminal commit: ${JSON.stringify(writes)}`,
  ).toEqual([]);
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

async function configuredDeviceId(page: Page): Promise<string> {
  return page.evaluate(() => {
    const config = JSON.parse(
      window.localStorage.getItem("inkson.config.v1") ?? "{}",
    ) as { active_account?: { device_id?: string } };
    return config.active_account?.device_id ?? "";
  });
}
