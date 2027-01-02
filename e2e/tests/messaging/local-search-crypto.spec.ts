// Real accepted MLS ciphertext; a new authorized Device has no group secrets.
import { expect, test } from "../../helpers/arkret-test";
import { createRealmViaApi, listRealmEventsViaApi, sendPlaintextMessageViaApi } from "../../helpers/api";
import { grantCapabilityEventApi, resolveDefaultStrandId } from "../../helpers/coland-api";
import { observeNativeSearch } from "../../helpers/native-search";
import { nativeSearchEvidence } from "../../helpers/native-search-evidence";
import { postponeSearchEncryptionPrompts } from "../../helpers/local-search";
import { createDpopUserSession, issueUserSession, openDpopUserPageFromSession,
  pairSiblingDeviceSession } from "../../helpers/users";

test("0540 real local search never treats missing MLS keys or opaque ciphertext as verified plaintext", async ({
  browser, request,
}, testInfo) => {
  test.setTimeout(1_200_000);
  const owner = await createDpopUserSession(request, "search-crypto-owner");
  if (!owner) throw new Error("crypto search requires a real issuer-backed session");
  const first = await openDpopUserPageFromSession(browser, owner);
  if (!first) throw new Error("encrypted sender did not initialize");
  const token = await issueUserSession(request, owner.user);
  const body = `encrypted current search ${Date.now()}`;
  let encryptedRealm = "";
  let source: Record<string, any>;
  try {
    encryptedRealm = await first.page.createRealmWithDiscussion({ title: "Encrypted search source",
      discoverability: "listed", historyAccess: "since_join", mlsActivated: true });
    await first.page.sendTimelineMessage(encryptedRealm, body);
    const page = first.page.page;
    await first.page.completeRecoveryKeySetupIfPrompted(2_000);
    await page.bringToFront();
    await page.keyboard.press("Control+F");
    const panel = page.locator(".global-search-panel");
    await panel.locator(".global-search-input").fill(body);
    await panel.locator(".global-search-submit").click();
    await expect(panel.locator(".global-search-result-item")).toHaveCount(1);
    await expect(panel.locator(".global-search-result-snippet")).toHaveText(body);
    const events = await listRealmEventsViaApi(request, token, encryptedRealm);
    source = events.filter(event => event.kind === "ak.message.create").at(-1)!;
    expect(source).toBeTruthy();
    expect(source.payload.content).toBeUndefined();
    expect(source.payload.encrypted_content).toBeTruthy();
    await expect(panel.locator(".global-search-result-item").locator(".global-search-result-event-reference")).toHaveText(source.event_id);
  } finally {
    await first.page.close();
  }
  const sibling = await pairSiblingDeviceSession(request, owner);
  const publicRealm = await createRealmViaApi(request, token, {
    ownerId: owner.user.id, title: "Independent crypto search control", discoverability: "listed",
    historyAccess: "all_history_for_current_members", mlsActivated: false,
  });
  const publicStrand = await resolveDefaultStrandId(request, token, publicRealm);
  const control = `verified unencrypted control ${Date.now()}`;
  const acceptedControl = await sendPlaintextMessageViaApi(request, token, publicRealm, control,
    { actorId: owner.user.id, strandId: publicStrand });
  const second = await openDpopUserPageFromSession(browser, sibling,
    { prepareMlsDevice: false, autoCompleteRecoveryKeySetup: false });
  if (!second) throw new Error("keyless accepted Device did not initialize");
  const observations: Array<Record<string, unknown>> = [];
  try {
    const page = second.page.page;
    await postponeSearchEncryptionPrompts(page, prompt =>
      observations.push({ step: "postpone-key-recovery-without-restoring-keys", prompt }));
    const panel = page.locator(".global-search-panel");
    const check = async (step: string, selectedRealm: string, query: string, count: number) => {
      await second.page.gotoTimelineRealm(selectedRealm);
      await second.page.completeRecoveryKeySetupIfPrompted(100);
      if (!await panel.isVisible()) await page.keyboard.press("Control+F");
      await panel.locator(".global-search-input").fill(query);
      await panel.locator(".global-search-submit").click();
      const rows = panel.locator(".global-search-result-item");
      await expect(rows).toHaveCount(count);
      if (!count) await expect(panel.locator(".global-search-results-no-results")).toBeVisible();
      const native = await observeNativeSearch(sibling, selectedRealm, query,
        testInfo.outputPath("native-keyless.json"));
      expect(native.view.results).toHaveLength(count);
      if (count) {
        expect(native.view.results[0]!.event_id).toBe(acceptedControl.event_id);
        expect(native.view.results[0]!.event_id).toBe(await rows.locator(".global-search-result-event-reference").innerText());
        expect(native.view.results[0]!.content.body).toBe(control);
      }
      observations.push({ step, native: nativeSearchEvidence(native) });
    };
    await check("keyless-Device-can-read-independent-plaintext", publicRealm, control, 1);
    await check("accepted-ciphertext-does-not-release-the-body", encryptedRealm, body, 0);
    const ciphertext = source!.payload.encrypted_content.ciphertext;
    expect(typeof ciphertext).toBe("string");
    expect(ciphertext.length).toBeGreaterThan(12);
    await check("opaque-crypto-is-not-searchable-content", encryptedRealm, ciphertext.slice(0, 12), 0);
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    await check("cold-keyless-read-still-refuses-plaintext", encryptedRealm, body, 0);
    await check("cold-independent-control-still-works", publicRealm, control, 1);
  } finally {
    await testInfo.attach("real-crypto-search.json", {
      body: JSON.stringify({ encryptedEvent: source!.event_id, observations }, null, 2),
      contentType: "application/json",
    });
    await second.page.close();
  }
});

test("2223 encrypted member search matches the masked body after a field grant", async ({ browser, request }) => {
  test.setTimeout(1_200_000);
  const holder = await createDpopUserSession(request, "field-search-member");
  if (!holder) throw new Error("missing real issuer-backed member");
  const open = await openDpopUserPageFromSession(browser, holder);
  if (!open) throw new Error("member Device did not initialize");
  try {
    const realm = await open.page.createRealmWithDiscussion({ title: "Member search fields", discoverability: "listed",
      historyAccess: "since_join", mlsActivated: true });
    const original = `private member body ${Date.now()}`;
    await open.page.sendTimelineMessage(realm, original);
    const page = open.page.page;
    await open.page.completeRecoveryKeySetupIfPrompted(2_000);
    await page.bringToFront();
    await page.keyboard.press("Control+F");
    const panel = page.locator(".global-search-panel");
    const query = async (text: string) => {
      await panel.locator(".global-search-input").fill(text);
      await panel.locator(".global-search-submit").click();
    };
    await query(original);
    await expect(panel.locator(".global-search-result-snippet")).toHaveText(original);
    const token = await issueUserSession(request, holder.user);
    const source = (await listRealmEventsViaApi(request, token, realm)).filter(e => e.kind === "ak.message.create").at(-1);
    if (typeof source?.event_id !== "string" || !source.payload || typeof source.payload !== "object") {
      throw new Error("missing committed Message creation for the member search");
    }
    const eventId = source.event_id;
    expect(source.payload).toHaveProperty("encrypted_content");
    expect(source.payload).not.toHaveProperty("content");
    await grantCapabilityEventApi(request, token, {
      ownerId: holder.user.id, subjectId: holder.user.id, realmId: realm,
      actions: ["ak.object.read_content"],
      constraints: [{ constraint_kind: "field_access", effect: "allow",
        sensitive_fields: ["content.body"], sensitive_handling: "redact" }],
    });
    await expect(async () => {
      await query("redacted");
      await expect(panel.locator(".global-search-result-snippet")).toHaveText("[redacted]", { timeout: 5000 });
      await expect(panel.locator(".global-search-result-event-reference")).toHaveText(eventId);
    }).toPass({ timeout: 120_000 });
    await query(original);
    await expect(panel.locator(".global-search-results-no-results")).toBeVisible();
    await expect(panel.locator(".global-search-result-item")).toHaveCount(0);
    await open.page.gotoTimelineRealm(realm);
    await open.page.expectTimelineEventVisible("[redacted]");
    await expect(page.locator(".chat-message").filter({ hasText: original })).toHaveCount(0);
  } finally {
    await open.page.close();
  }
});
