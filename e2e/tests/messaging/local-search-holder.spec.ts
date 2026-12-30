import { openManageAccounts } from "../../helpers/account-navigation";
// Real accepted Device roots and issuer-backed holder sessions for both readers.
import { expect, test } from "../../helpers/arkret-test";
import type { Page, PlaywrightTestArgs, PlaywrightWorkerArgs, TestInfo } from "@playwright/test";
import { createRealmViaApi, sendPlaintextMessageViaApi } from "../../helpers/api";
import { authHeaders, resolveDefaultStrandId, typedId } from "../../helpers/coland-api";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import { observeNativeSearch } from "../../helpers/native-search";
import { nativeSearchEvidence } from "../../helpers/native-search-evidence";
import { postponeSearchEncryptionPrompts, searchReminderHandler } from "../../helpers/local-search";
import { createDpopUserSession, issueUserSession, openDpopUserPageFromSession,
  pairSiblingDeviceSession, selfPathHeadersForDpopSession, type DpopUserSession } from "../../helpers/users";

// Custody words are visible only during the actual first-policy ceremony.
test.use({ trace: "off", video: "off", screenshot: "off" });

test("0540 real local search binds paired Devices and withdraws a revoked Device holder", async ({ browser, request }, testInfo) => {
  await runHolderRevocation({ browser, request }, testInfo, "Device");
});

test("0540 real local search binds paired Devices and withdraws a revoked session holder", async ({ browser, request }, testInfo) => {
  await runHolderRevocation({ browser, request }, testInfo, "session");
});

async function openHolderSearch(page: Page) {
  const input = page.locator(".global-search-panel .global-search-input");
  // The shell ignores shortcuts in dialogs. An optional reminder can arrive
  // between timeline readiness and keydown, even after its handler ran.
  await expect.poll(async () => {
    await searchReminderHandler(page, "Back up encrypted history")?.();
    if (await input.isVisible()) return true;
    if (!await page.getByRole("dialog").count()) await page.keyboard.press("Control+Shift+F");
    return input.isVisible();
  }, { timeout: 30_000, intervals: [250, 500, 1_000] }).toBe(true);
  return input;
}

async function runHolderRevocation(
  { browser, request }: Pick<PlaywrightTestArgs & PlaywrightWorkerArgs, "browser" | "request">,
  testInfo: TestInfo,
  revokedHolder: "Device" | "session",
) {
  test.setTimeout(1_200_000);
  const owner = await createDpopUserSession(request, "search-holder");
  if (!owner) throw new Error("search holder acceptance requires real Coauth sessions");
  const sessionSibling = revokedHolder === "session" ? await pairSiblingDeviceSession(request, owner) : undefined;
  const token = await issueUserSession(request, owner.user);
  const realm = await createRealmViaApi(request, token, {
    ownerId: owner.user.id, title: "Search holder sources", discoverability: "listed",
    historyAccess: "all_history_for_current_members", mlsActivated: false,
  });
  const strand = await resolveDefaultStrandId(request, token, realm);
  const body = `accepted holder search ${Date.now()}`;
  const accepted = await sendPlaintextMessageViaApi(request, token, realm, body,
    { actorId: owner.user.id, strandId: strand });
  const flows = [];
  const observations: Array<Record<string, unknown>> = [];
  const native = async (step: string, session: DpopUserSession) => {
    const observed = await observeNativeSearch(session, realm, body,
      testInfo.outputPath(`native-${session.user.deviceId.split(":").at(-1)}.json`));
    expect(observed.view.results).toHaveLength(1);
    expect(observed.view.results[0]!.event_id).toBe(accepted.event_id);
    expect(observed.view.results[0]!.content.body).toBe(body);
    observations.push({ step, observed: nativeSearchEvidence(observed) });
    return observed.view.results[0]!;
  };
  try {
    // The initial policy is committed by the founding certificate. Publish
    // with that registration's words before a sibling changes the account
    // into a multi-device recovery flow. Generating a new key here would
    // require a separate staged handoff.
    const founding = await openDpopUserPageFromSession(browser, owner, {
      prepareMlsDevice: false, autoCompleteRecoveryKeySetup: false,
    });
    if (!founding) throw new Error("founding holder browser did not initialize");
    flows.push(founding);
    if (revokedHolder === "Device") {
      const registered = owner.recoveryKey;
      expect(registered?.trim().split(/\s+/).length).toBe(24);
      const confirmed = await founding.page.completeRecoveryKeySetupIfPrompted(120_000);
      expect(confirmed === registered,
        "the founding Device must confirm the registered recovery material").toBe(true);
      await founding.page.gotoAppPanel("/settings/recovery", ".recovery-panel");
      await expect(founding.page.page.locator(".recovery-key-confirm-form")).toHaveCount(0);
      const regenerate = founding.page.page.locator(".recovery-key-regenerate");
      await expect(regenerate).toBeDisabled();
      await expect(regenerate).toHaveText(/staged handoff required/i);
      const policyUrl = `${colandBaseUrl()}/_arkret/self/recovery-policy`;
      await expect.poll(async () => {
        const response = await request.get(policyUrl, {
          headers: selfPathHeadersForDpopSession(owner, "GET", policyUrl),
        });
        return response.ok() && Boolean((await response.json()).active_policy);
      }, { timeout: 120_000 }).toBe(true);
      const backupsUrl = `${colandBaseUrl()}/_arkret/self/keys/backups?backup_kind=secret_storage`;
      await expect.poll(async () => {
        const response = await request.get(backupsUrl, {
          headers: selfPathHeadersForDpopSession(owner, "GET", backupsUrl),
        });
        if (!response.ok()) return false;
        const current = await response.json();
        const pointer = current.active_series?.secret_storage;
        return pointer?.state === "active" && Array.isArray(current.backups)
          && current.backups.some((backup: { backup_kind?: string; series_id?: string;
            encryption?: { recipient_kind?: string } }) => backup.backup_kind === "secret_storage"
            && backup.series_id === pointer.active_series_id
            && backup.encryption?.recipient_kind === "recovery_public_key");
      }, { timeout: 120_000 }).toBe(true);
      observations.push({ step: "authoritative-secret-storage-series-before-device-rotation",
        realRecoverySettingsUiCompleted: true,
        activePolicyObserved: true, authoritativePointerAndEnvelopeObserved: true });
    }
    const sibling = sessionSibling ?? await pairSiblingDeviceSession(request, owner);
    const paired = await openDpopUserPageFromSession(browser, sibling, { prepareMlsDevice: false });
    if (!paired) throw new Error("paired holder browser did not initialize");
    flows.push(paired);
    for (const flow of flows) {
      const session = flow.session;
      await postponeSearchEncryptionPrompts(flow.page.page, prompt =>
        observations.push({ step: "postpone-optional-encryption-prompt", prompt,
          device: session.user.deviceId }));
      await flow.page.gotoTimelineRealm(realm);
      await flow.page.completeRecoveryKeySetupIfPrompted(100);
      const input = await openHolderSearch(flow.page.page);
      const panel = flow.page.page.locator(".global-search-panel");
      await input.fill(body);
      await panel.locator(".global-search-submit").click();
      const row = panel.locator(".global-search-result-item");
      await expect(row).toHaveCount(1);
      await expect(row.locator(".global-search-result-event-reference")).toHaveText(accepted.event_id);
      const result = await native("accepted-device-positive", session);
      expect(result.covering_commit.commit_id).toBe(await row.locator(".global-search-result-commit-reference").innerText());
    }
    // Replace the local session through the real root picker while an actual
    // authenticated IndexedDB candidate read is pending. The issuer grant
    // stays valid: an independent native positive distinguishes root retirement
    // from a server revoke or an accidentally expired source.
    const replacingPage = flows[0]!.page.page;
    const origin = await replacingPage.evaluate(() => performance.timeOrigin);
    await replacingPage.evaluate(() => {
      const decrypt = SubtleCrypto.prototype.decrypt;
      const waiting: Array<() => void> = [];
      const barrier = { observed: 0, delivered: 0, armed: true, release: () => {
        barrier.armed = false;
        SubtleCrypto.prototype.decrypt = decrypt;
        for (const resume of waiting.splice(0)) resume();
      } };
      Object.assign(window, { holderSearchReadBarrier: barrier });
      SubtleCrypto.prototype.decrypt = function(this: SubtleCrypto, ...args: Parameters<SubtleCrypto["decrypt"]>) {
        // The current index authenticates the row key as AES-GCM additional
        // data. Hold only successfully authenticated search rows.
        const algorithm = args[0];
        const rowKey = typeof algorithm === "object" && algorithm.name === "AES-GCM"
          ? (algorithm as AesGcmParams).additionalData : undefined;
        const candidate = rowKey && new TextDecoder().decode(rowKey).includes("/search/");
        return decrypt.apply(this, args).then(value => {
          if (barrier.armed && candidate) {
            barrier.observed++;
            return new Promise<ArrayBuffer>(resolve => waiting.push(() => {
              barrier.delivered++;
              resolve(value);
            }));
          }
          return value;
        });
      };
    });
    // A current publication can already have refreshed this query and paused
    // its authenticated read. Ordinary Enter also submits when it is idle;
    // the barrier below proves a real read rather than assuming a click ran.
    await replacingPage.locator(".global-search-input").press("Enter");
    await expect.poll(() => replacingPage.evaluate(() => (window as unknown as {
      holderSearchReadBarrier: { observed: number };
    }).holderSearchReadBarrier.observed)).toBeGreaterThan(0);
    await expect(replacingPage.locator(".global-search-results-loading")).toBeVisible();
    await replacingPage.locator(".rail-account").click();
    await expect(replacingPage.locator(".account-page")).toBeVisible();
    const savedProfile = await replacingPage.evaluate(() =>
      JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}").active_account?.profile_id ?? "");
    expect(savedProfile).not.toBe("");
    await (await openManageAccounts(replacingPage)).getByRole("button", { name: "Sign in to another account", exact: true }).click();
    await expect(replacingPage.locator(".auth-panel")).toBeVisible({ timeout: 120_000 });
    await expect(replacingPage.locator(".shell.app")).toHaveCount(0);
    await replacingPage.evaluate(() => (window as unknown as {
      holderSearchReadBarrier: { release: () => void };
    }).holderSearchReadBarrier.release());
    await expect.poll(() => replacingPage.evaluate(() => {
      const b = (window as unknown as { holderSearchReadBarrier: { observed: number; delivered: number } }).holderSearchReadBarrier;
      return b.delivered === b.observed && b.delivered > 0;
    })).toBe(true);
    const retainedSource = await native("issuer-holder-remains-valid-during-local-replacement", owner);
    await expect(replacingPage.locator(".auth-panel")).toBeVisible();
    await expect(replacingPage.locator(".global-search-result-item")).toHaveCount(0);
    await replacingPage.getByRole("button", { name: "Back to previous account", exact: true }).click();
    await expect(replacingPage.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    expect(await replacingPage.evaluate(() => JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}").active_account?.profile_id)).toBe(savedProfile);
    await flows[0]!.page.completeRecoveryKeySetupIfPrompted(100);
    expect(await replacingPage.evaluate(() => performance.timeOrigin)).toBe(origin);
    const restoredInput = await openHolderSearch(replacingPage);
    await expect(replacingPage.locator(".global-search-results-empty")).toBeVisible();
    await expect(replacingPage.locator(".global-search-result-item")).toHaveCount(0);
    await restoredInput.fill(body);
    await replacingPage.locator(".global-search-submit").click();
    const freshRow = replacingPage.locator(".global-search-result-item");
    await expect(freshRow).toHaveCount(1);
    await expect(freshRow.locator(".global-search-result-event-reference")).toHaveText(retainedSource.event_id);
    await expect(freshRow.locator(".global-search-result-commit-reference")).toHaveText(retainedSource.covering_commit.commit_id);
    await expect(freshRow.locator(".global-search-result-snippet")).toHaveText(body);
    observations.push({ step: "same-document-root-session-and-pending-device-replacement",
      sameDocument: true, deliveredLateAuthenticatedRead: true,
      originalEvent: retainedSource.event_id, originalCommit: retainedSource.covering_commit.commit_id });
    if (revokedHolder === "Device") {
      // Revoke with the live controller. The committed PCR Event precedes
      // coverage cleanup and ends the sibling's authority independently.
      const ownerPage = flows[0]!.page.page;
      await ownerPage.goto(new URL("/settings/devices", ownerPage.url()).toString());
      const target = ownerPage.locator(".device-row").filter({
        has: ownerPage.getByText(sibling.user.deviceId, { exact: true }),
      });
      await expect(target).toBeVisible({ timeout: 120_000 });
      await target.locator(".device-revoke-button").click();
      const committed = ownerPage.waitForResponse(response => {
        const request = response.request();
        const event = request.method() === "POST" && new URL(request.url()).pathname === "/_arkret/self/events"
          ? request.postDataJSON()?.event : undefined;
        return event?.kind === "ak.device.revoke" && event.payload.device_id === sibling.user.deviceId;
      }, { timeout: 180_000 });
      void committed.catch(() => undefined);
      await ownerPage.locator(".device-revoke-confirm-button").click();
      await expect(ownerPage.locator(".device-list-card > .write-status"))
        .toContainText(/^Revoked .+\. (Checking backup coverage|Backup cleanup)/, { timeout: 180_000 });
      const revoke = await committed;
      expect(revoke.request().postDataJSON().device_revoke_approval).toBeTruthy();
      expect(revoke.status()).toBe(200);
      await expect(flows[1]!.page.page.locator(".global-search-result-item")).toHaveCount(0,
        { timeout: 120_000 });
      await expect(observeNativeSearch(sibling, realm, body,
        testInfo.outputPath("revoked-device-native.json"))).rejects.toThrow(/401|unauthorized|revok|not.*active|unavailable/i);
      await native("independent-holder-still-authorized", owner);
      await flows[0]!.page.gotoTimelineRealm(realm);
      const ownerInput = await openHolderSearch(ownerPage);
      await ownerInput.fill(body);
      await ownerPage.locator(".global-search-submit").click();
      await expect(ownerPage.locator(".global-search-result-snippet")).toHaveText(body);

    } else {
      const url = `${coauthBaseUrl()}/_arkret/gate/account/session-grants/revoke`;
      const revoked = await request.post(url, {
        headers: authHeaders(owner.grantJwt, "POST", url),
        data: { request_id: typedId("request") },
      });
      expect(revoked.status(), await revoked.text()).toBe(200);
      const outcome = await revoked.json();
      expect(outcome.revoked_count).toBe(1);
      expect(outcome.revoked_session_grant_ids).toEqual([owner.grantId]);
      await expect(flows[0]!.page.page.locator(".global-search-result-item")).toHaveCount(0,
        { timeout: 120_000 });
      await expect(observeNativeSearch(owner, realm, body,
        testInfo.outputPath("revoked-session-native.json"))).rejects.toThrow(/401|unauthorized|revok|grant.*invalid/i);
      await native("independent-session-remains-authorized-after-targeted-revoke", sibling);
      const siblingPage = flows[1]!.page.page;
      await siblingPage.locator(".global-search-input").fill(body);
      await siblingPage.locator(".global-search-submit").click();
      await expect(siblingPage.locator(".global-search-results-loading")).toHaveCount(0);
      await expect(siblingPage.locator(".global-search-result-item").locator(".global-search-result-event-reference"))
        .toHaveText(accepted.event_id);
      await expect(siblingPage.locator(".global-search-result-snippet")).toHaveText(body);
    }
    for (const flow of (revokedHolder === "Device" ? [flows[1]!] : [flows[0]!])) {
      await flow.page.page.reload({ waitUntil: "domcontentloaded" });
      await expect(flow.page.page.locator(".auth-panel")).toBeVisible({ timeout: 120_000 });
      await expect(flow.page.page.locator(".global-search-result-item")).toHaveCount(0);
      await expect(flow.page.page.locator(".shell.app")).toHaveCount(0, { timeout: 120_000 });
    }
  } finally {
    await testInfo.attach("real-holder-search.json", {
      body: JSON.stringify({ acceptedEvent: accepted.event_id, observations }, null, 2),
      contentType: "application/json",
    });
    for (const flow of flows) await flow.page.close();
  }
}
