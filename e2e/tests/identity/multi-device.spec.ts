import {
  expect,
  test,
  type Browser,
  type Page,
} from "../../helpers/arkret-test";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import {
  registerCoauthPasswordAccount,
  type CoauthPasswordAccount,
} from "../../helpers/coauth-register";
import {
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
import { canonicalJson, typedId } from "../../helpers/coland-api";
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
        "/_arkret/open/device-pairing/requests",
      );
      expectSuccessfulOperation(
        firstDeviceResponses,
        "POST",
        "/_arkret/gate/account/device-pair",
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
    // Publish the accepted PCR recovery policy through the product UI.
    // Its Recovery Key is independent of the registration DID control key.
    const activeRecoveryKey =
      await foundingFlow!.page.completeRecoveryKeySetupIfPrompted(120_000);
    expect(Boolean(activeRecoveryKey), "the policy key must be saved through the product UI").toBe(true);
    const originalName = "Before device recovery";
    const originalEvent = cut === "none" ? await writeProfileName(foundingFlow!.page, originalName) : undefined;

    const avatar = cut === "none" ? await publishRecoveryAvatar(foundingFlow!.page) : undefined;
    const replacement = await openFreshLoginBrowser(
      browser,
      "device-recovery-replacement",
    );
    const responses = collectProtocolResponses(replacement.page);
    const completionRequests: string[] = [];
    let lostCompletionResponse = false;
    let failedAccountCommit = false;
    await replacement.page.route("**/_arkret/gate/account/recovery-session-grants/issue", async (route) => {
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
    try {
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
      // Recovery create returns the completed transaction at the same cut (§2.2).
      expect(completed.kind).toBe("recovery");
      expect(typeof completed.transaction_id === "string"
        && completed.recovery_receipt?.transaction_id === completed.transaction_id
        && Boolean(completed.completion_attestation)).toBe(true);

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
      await Promise.race([
        expect(shell).toBeVisible({ timeout: 300_000 }),
        expect(terminalFailure)
          .toBeVisible({ timeout: 300_000 })
          .then(async () => {
            throw new Error(
              `${await terminalFailure.textContent()}; observed ${JSON.stringify(responses)}`,
            );
          }),
      ]);
      await expect(replacement.page.locator(".onboarding-panel")).toHaveCount(
        0,
      );
      await expect(replacement.page.locator(".auth-panel")).toHaveCount(0);

      expectSuccessfulOperation(
        responses,
        "POST",
        "/_arkret/root/identity/recovery-sessions",
      );
      expectSuccessfulPathMatch(
        responses,
        "POST",
        /^\/_arkret\/root\/identity\/recovery-sessions\/[^/]+\/proofs$/,
      );
      const createPath = /^\/_arkret\/self\/security-transactions$/;
      expectExactlyOnePathMatch(responses, "POST", createPath);
      // The continue operation is reserved for SecurityRotation.
      const continuePath =
        /^\/_arkret\/self\/security-transactions\/[^/]+\/continue$/;
      expect(responses.some(hit => hit.method === "POST" && continuePath.test(hit.pathname))).toBe(false);
      if (cut !== "none") {
        expect(completionRequests).toHaveLength(2);
        expect(completionRequests[1] === completionRequests[0]).toBe(true);
        expectExactlyOnePathMatch(responses, "POST", /^\/_arkret\/root\/identity\/recovery-sessions$/);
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
        "/_arkret/gate/account/recovery-session-grants/issue",
      );
      expect(
        responses.some((hit) =>
          hit.pathname.includes("/_arkret/gate/account/device-pair"),
        ),
        "Recovery Key replacement must not depend on first-device approval",
      ).toBe(false);

      const replacementDeviceId = await configuredDeviceId(replacement.page);
      expect(replacementDeviceId).toMatch(/^ak:device:/);
      expect(replacementDeviceId).not.toBe(account.genesisDeviceId);

      // Re-anchor changes the durable device generation. A non-GET request
      // forces fresh grant introspection, so the superseded founding device
      // cannot survive through a resource-server cache window.
      const oldGenerationProbeUrl = `${colandBaseUrl()}/_arkret/self/account/current-principal`;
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
            request_id: typedId("request"),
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
            await unlockDialog.getByRole("button", { name: "Not now", exact: true }).click({ timeout: 3_000 });
          } catch (error) {
            if (await unlockDialog.isVisible()) throw error;
          }
        });
        const restoredCount = await verifyHistoryAfterReload(replacement, activeRecoveryKey!, originalName, originalEvent!, avatar!);
        await replacement.gotoHome();
        await hardLogoutViaAccountPage(replacement);
        await serverLoginViaCoauth(replacement.page, account);
        expect(await configuredDeviceId(replacement.page)).toBe(replacementDeviceId);
        await openSettingsSection(replacement, "encryption");
        await expect(replacement.page.locator(".settings-personal-history")).toContainText(restoredCount, { timeout: 120_000 });
        await openSettingsSection(replacement, "account");
        const displayName = replacement.page.getByRole("textbox", { name: "Display name", exact: true });
        await expect(displayName).toHaveValue("After device recovery", { timeout: 60_000 });
        await writeProfileName(replacement, "After recovery sign-in");
        await replacement.page.reload({ waitUntil: "domcontentloaded" });
        await expect(displayName).toHaveValue("After recovery sign-in", { timeout: 120_000 });
        await checkSupersededDevice();
      }
    } finally {
      await Promise.allSettled([
        replacement.close(),
        foundingFlow!.page.close(),
      ]);
    }
  });
  }
});

type ProtocolResponse = {
  method: string;
  pathname: string;
  status: number;
};

async function openSettingsSection(user: JointUserPage, section: "account" | "encryption") {
  await user.page.goto(`/settings/${section}`, { waitUntil: "domcontentloaded" });
  await expect(user.page).toHaveURL(url => url.pathname === `/settings/${section}`);
  await expect(user.page.locator(".settings-page")).toBeVisible({ timeout: 120_000 });
}

async function writeProfileName(user: JointUserPage, name: string) {
  await openSettingsSection(user, "account");
  const field = user.page.getByRole("textbox", { name: "Display name", exact: true });
  await expect(field).toBeEnabled({ timeout: 60_000 });
  await field.fill(name);
  const [response] = await Promise.all([
    user.page.waitForResponse(r => r.request().method() === "POST"
      && new URL(r.url()).pathname === "/_arkret/self/account/profile", { timeout: 120_000 }),
    user.page.locator(".settings-profile-save").click(),
  ]);
  const result = await response.json();
  expect(response.ok(), `profile write returned HTTP ${response.status()} (${result.code ?? "unknown"})`).toBe(true);
  const id = response.request().postDataJSON()?.profile_event?.event?.event_id;
  expect(id).toMatch(/^ak:event:/);
  expect(result.commit?.event_ref).toBe(id);
  return id as string;
}

async function publishRecoveryAvatar(user: JointUserPage) {
  const chooser = user.page.waitForEvent("filechooser");
  await user.page.getByRole("button", { name: "Upload new avatar", exact: true }).click();
  await (await chooser).setFiles({
    name: "recovery-avatar.png",
    mimeType: "image/png",
    buffer: Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", "base64"),
  });
  const [published] = await Promise.all([
    user.page.waitForResponse(r => r.request().method() === "POST"
      && new URL(r.url()).pathname === "/_arkret/self/account/profile", { timeout: 120_000 }),
    user.page.getByRole("dialog", { name: "Edit avatar", exact: true })
      .getByRole("button", { name: "Upload cropped avatar", exact: true }).click(),
  ]);
  expect(published.ok()).toBe(true);
  const event = published.request().postDataJSON().profile_event.event;
  const commit = (await published.json()).commit;
  expect(commit.event_ref).toBe(event.event_id);
  expect(Number.isSafeInteger(commit.stream_position)).toBe(true);
  const blob = event.payload.patch.avatar_blob_ref;
  expect(blob).toMatch(/^ak:blob:sha256:[a-f0-9]{64}$/);
  return { event: event.event_id as string, blob: blob as string, realm: event.realm_id as string, position: commit.stream_position as number };
}

async function verifyHistoryAfterReload(user: JointUserPage, words: string, originalName: string, originalEvent: string, avatar: Awaited<ReturnType<typeof publishRecoveryAvatar>>) {
  await openSettingsSection(user, "encryption");
  const panel = user.page.locator(".settings-personal-history");
  const restore = panel.locator(".restore-personal-history");
  await expect(async () => {
    await panel.locator(".refresh-personal-history").click();
    await expect(panel).toContainText(/opened and saved \d+\/[1-9]\d* personal originals\./, { timeout: 5_000 });
  }).toPass({ timeout: 120_000, intervals: [2_000, 5_000] });
  // Cut only delivery of the exact original already accepted by the Station.
  const originalPath = (url: URL) => decodeURIComponent(url.pathname) === `/_arkret/self/committed-events/${originalEvent}`;
  let withheld = 0;
  let earlierOriginal: Buffer | undefined;
  await user.page.route(originalPath, async route => {
    if (route.request().method() !== "GET") return route.continue();
    if (!earlierOriginal) {
      const response = await route.fetch();
      expect(response.ok()).toBe(true);
      earlierOriginal = await response.body();
      await response.dispose();
    }
    withheld++;
    await route.abort("failed");
  });
  try {
    await enterSecretText(user.page, panel.locator("input[type=password]"), words);
    await restore.click();
    await expect(panel).toContainText(`Could not read personal original ${originalEvent}.`, { timeout: 120_000 });
    expect(withheld).toBeGreaterThan(0);
  } finally {
    await user.page.unroute(originalPath);
  }
  await panel.locator(".refresh-personal-history").click();
  await expect(panel).not.toContainText("Last verified progress:", { timeout: 120_000 });
  const incomplete = /opened and saved (\d+)\/([1-9]\d*) personal originals\./;
  await expect(panel).toContainText(incomplete, { timeout: 120_000 });
  const [, saved, total] = (await panel.innerText()).match(incomplete)!;
  expect(Number(saved)).toBeLessThan(Number(total));
  await expect(panel).toContainText("Group security cleanup is pending.");
  const currentPrincipal = (url: URL) => url.pathname === "/_arkret/self/account/current-principal";
  let unavailableChecks = 0;
  await user.page.route(currentPrincipal, async route => {
    unavailableChecks++;
    await route.abort("failed");
  });
  try {
    await panel.locator(".refresh-personal-history").click();
    await expect(panel).toContainText("Last verified progress:", { timeout: 120_000 });
    expect(unavailableChecks).toBeGreaterThan(0);
    await expect(panel).toContainText(`opened and saved ${saved}/${total} personal originals.`);
    await expect(panel).toContainText("Group security cleanup is pending.");
  } finally {
    await user.page.unroute(currentPrincipal);
  }
  const blobPath = (url: URL) =>
    url.pathname === "/_arkret/self/blob/get" && url.searchParams.get("blob_ref") === avatar.blob;
  await user.page.route(blobPath, route => route.abort("failed"));
  try {
    await enterSecretText(user.page, panel.locator("input[type=password]"), words);
    await restore.click();
    await expect(panel).toContainText(`Could not read Blob ${avatar.blob} for personal original ${avatar.event}.`, { timeout: 120_000 });
    await panel.locator(".refresh-personal-history").click();
    await expect(panel).not.toContainText("Last verified progress:", { timeout: 120_000 });
    await expect(panel).toContainText(incomplete, { timeout: 120_000 });
    const [, afterBlob, sameTotal] = (await panel.innerText()).match(incomplete)!;
    expect(Number(afterBlob)).toBeGreaterThan(Number(saved));
    expect(sameTotal).toBe(total);
    expect(Number(afterBlob)).toBeLessThan(Number(total));
  } finally {
    await user.page.unroute(blobPath);
  }
  // A successful transport response must still match the signed Blob address.
  let corruptReads = 0;
  await user.page.route(blobPath, async route => {
    const response = await route.fetch();
    expect(response.ok()).toBe(true);
    const bytes = await response.body();
    expect(bytes.length).toBeGreaterThan(0);
    bytes[0] ^= 1;
    corruptReads++;
    await route.fulfill({ status: 200, contentType: "application/octet-stream", body: bytes });
    await response.dispose();
  });
  try {
    await enterSecretText(user.page, panel.locator("input[type=password]"), words);
    await restore.click();
    await expect(panel).toContainText(`Could not read Blob ${avatar.blob} for personal original ${avatar.event}.`, { timeout: 120_000 });
    expect(corruptReads).toBeGreaterThan(0);
  } finally {
    await user.page.unroute(blobPath);
  }
  // Replay the earlier authentic profile and its covering Commit at the
  // later avatar Event's address. Both originals belong to the same PCR.
  const avatarOriginalPath = (url: URL) =>
    decodeURIComponent(url.pathname) === `/_arkret/self/committed-events/${avatar.event}`;
  if (!earlierOriginal) throw new Error("Missing earlier accepted profile response");
  const staleResponse = earlierOriginal;
  let staleReads = 0;
  await user.page.route(avatarOriginalPath, async route => {
    if (route.request().method() !== "GET") return route.continue();
    staleReads++;
    await route.fulfill({ status: 200, contentType: "application/json", body: staleResponse });
  });
  try {
    await enterSecretText(user.page, panel.locator("input[type=password]"), words);
    await restore.click();
    await expect(panel).toContainText(`Could not read personal original ${avatar.event}.`, { timeout: 120_000 });
    expect(staleReads).toBeGreaterThan(0);
    await panel.locator(".refresh-personal-history").click();
    await expect(panel).not.toContainText("Last verified progress:", { timeout: 120_000 });
    await expect(panel).toContainText(incomplete, { timeout: 120_000 });
    const [, afterReplay, replayTotal] = (await panel.innerText()).match(incomplete)!;
    expect(Number(afterReplay)).toBeGreaterThan(Number(saved));
    expect(Number(afterReplay)).toBeLessThan(Number(total));
    expect(replayTotal).toBe(total);
  } finally {
    await user.page.unroute(avatarOriginalPath);
  }
  // Replay the PCR as it stood immediately after the original avatar write.
  // Every retained entry keeps its real signatures. The signed replacement
  // authorization and inventory still commit to the longer, original cut.
  const scanPath = (url: URL) => url.pathname === "/_arkret/self/streams/scan";
  let reachedOldHead = 0;
  const lastCount = (await panel.innerText()).match(incomplete)![1];
  await user.page.route(scanPath, async route => {
    const request = route.request();
    if (request.method() !== "POST") return route.continue();
    const query = request.postDataJSON();
    if (query.realm_id !== avatar.realm || !("after_position" in query)) return route.continue();
    const response = await route.fetch();
    try {
      expect(response.ok()).toBe(true);
      const page = await response.json();
      const original = page.committed_events as { commit: { stream_position: number } }[];
      const prefix = original.filter(row => row.commit.stream_position <= avatar.position);
      const atHead = query.after_position === avatar.position;
      if (prefix.length === original.length && !atHead) return await route.fulfill({ response });
      if (atHead) reachedOldHead++;
      await route.fulfill({ response, json: { ...page, committed_events: prefix, truncated: false } });
    } finally {
      await response.dispose();
    }
  });
  try {
    await panel.locator(".refresh-personal-history").click();
    await expect(panel).toContainText("PCR scan ended before its native replacement cut", { timeout: 120_000 });
    await expect(panel).toContainText("Last verified progress:");
    await expect(panel).toContainText(`opened and saved ${lastCount}/${total} personal originals.`);
    await expect(panel).toContainText("Group security cleanup is pending.");
    expect(reachedOldHead).toBeGreaterThan(0);
  } finally {
    await user.page.unroute(scanPath);
  }
  await enterSecretText(user.page, panel.locator("input[type=password]"), words);
  await restore.click();
  const complete = /opened and saved ([1-9]\d*)\/\1 personal originals\./;
  await expect(panel).toContainText(complete, { timeout: 180_000 });
  const before = (await panel.innerText()).match(complete)![0];
  const cdp = await user.page.context().newCDPSession(user.page);
  try {
    await cdp.send("Network.enable");
    await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
    await user.page.reload({ waitUntil: "domcontentloaded" });
    await expect(panel).toContainText(before, { timeout: 120_000 });
    await openSettingsSection(user, "account");
    const field = user.page.getByRole("textbox", { name: "Display name", exact: true });
    await expect(field).toHaveValue(originalName, { timeout: 60_000 });
    const newName = "After device recovery";
    await writeProfileName(user, newName);
    await user.page.reload({ waitUntil: "domcontentloaded" });
    await expect(field).toHaveValue(newName, { timeout: 120_000 });
    return before;
  } finally {
    await cdp.detach();
  }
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

  await expect(page.locator(".device-setup-required")).toBeVisible({
    timeout: 120_000,
  });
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
