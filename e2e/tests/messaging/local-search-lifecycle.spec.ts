// Real Station history tightening and signed Message lifecycle through both readers.
import { expect, test } from "../../helpers/arkret-test";
import { createRealmViaApi, sendPlaintextMessageViaApi } from "../../helpers/api";
import { joinRealmMemberByInviteApi, resolveDefaultStrandId, signedEventEnvelope,
  scanRealmStreamApi, currentRealmSettings, submitSignedEventApi } from "../../helpers/coland-api";
import { waitForDurableCurrentCut } from "../../helpers/durable-current-cut";
import { observeNativeSearch, type NativeSearchObservation } from "../../helpers/native-search";
import { nativeSearchEvidence } from "../../helpers/native-search-evidence";
import { allowExplicitInviteNotifications, createDpopUserSession, issueUserSession,
  openDpopUserPageFromSession } from "../../helpers/users";
import { writeFile } from "node:fs/promises";

test("0540 real local search rechecks late-join history and preserves revision sources through redaction", async ({
  browser, request,
}, testInfo) => {
  test.setTimeout(1_800_000);
  const owner = await createDpopUserSession(request, "search-history-owner");
  const reader = await createDpopUserSession(request, "search-history-reader");
  if (!owner || !reader) throw new Error("search lifecycle acceptance requires real Coauth accounts");
  const ownerToken = await issueUserSession(request, owner.user);
  const readerToken = await issueUserSession(request, reader.user);
  await allowExplicitInviteNotifications(request, reader);
  const suffix = Date.now();
  const earlyBody = `history-before-reader-${suffix}`;
  const realmId = await createRealmViaApi(request, ownerToken, {
    ownerId: owner.user.id, title: `Search history ${suffix}`, discoverability: "listed",
    historyAccess: "all_history_for_current_members", mlsActivated: false,
  });
  const strandId = await resolveDefaultStrandId(request, ownerToken, realmId);
  const send = (body: string) => sendPlaintextMessageViaApi(request, ownerToken, realmId,
    body, { actorId: owner.user.id, strandId });
  const early = await send(earlyBody);
  // The reader joins after the first Message. A creator's stream-start floor
  // cannot exercise the tightening from all_history to since_join.
  await joinRealmMemberByInviteApi(request, ownerToken, realmId,
    { id: reader.user.id, token: readerToken });
  const flow = await openDpopUserPageFromSession(browser, reader, { prepareMlsDevice: false });
  if (!flow) throw new Error("search lifecycle reader did not initialize");
  const steps: Array<Record<string, unknown>> = [];
  const remoteSearches: string[] = [];
  const page = flow.page.page;
  page.on("request", request => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/_arkret/") && url.pathname.split("/").includes("search")) {
      remoteSearches.push(`${request.method()} ${url.pathname}`);
    }
  });
  try {
    await flow.page.gotoTimelineRealm(realmId);
    const panel = page.locator(".global-search-panel");
    const row = panel.locator(".global-search-result-item");
    const waitForInstalledControl = async (eventId: string) => {
      const accepted = await scanRealmStreamApi(request, ownerToken, realmId, { limit: 1000 });
      expect(accepted.truncated).toBe(false);
      const commit = accepted.commits.find(commit => commit.event_id === eventId);
      expect(commit, "the control must have its actual accepted Realm Commit").toBeTruthy();
      await waitForDurableCurrentCut(page, {
        stream_ref: { kind: "realm", realm_id: realmId },
        stream_position: Number(commit!.stream_position),
        commit_id: String(commit!.commit_id),
      });
    };
    const paired = async (step: string, query: string, count: number) => {
      await flow.page.completeRecoveryKeySetupIfPrompted(1_000);
      if (!await panel.isVisible()) await page.keyboard.press("Control+F");
      await expect(panel).toBeVisible();
      const input = panel.locator(".global-search-input");
      await input.fill("");
      await expect(input).toHaveValue("");
      await input.fill(query);
      await expect(input).toHaveValue(query);
      await expect(panel.locator(".global-search-submit")).toBeEnabled();
      await panel.locator(".global-search-submit").click();
      await expect(row).toHaveCount(count).catch(async (error: unknown) => {
        try {
          let control: { status: "observed"; count: number; account_matches: boolean } | { status: "unavailable" };
          try {
            const native = await observeNativeSearch(reader, realmId, query,
              testInfo.outputPath("native-history-account.json"));
            control = { status: "observed", count: native.view.results.length,
              account_matches: native.account_id.principal_id === reader.accountId.principal_id
                && native.account_id.station_id === reader.accountId.station_id };
          } catch { control = { status: "unavailable" }; }
          const file = testInfo.outputPath("local-search-ui-native-boundary.json");
          await writeFile(file, JSON.stringify({ step, expected_count: count, native: control,
            browser: { count: await row.count(),
              loading: await panel.locator(".global-search-results-loading").count(),
              failed: await panel.locator(".global-search-results-error").count(),
              query_matches: await input.inputValue() === query } }));
          await testInfo.attach("local-search-ui-native-boundary", { path: file, contentType: "application/json" });
        } catch { /* A retired document cannot replace the original UI failure. */ }
        throw error;
      });
      let visible: Record<string, string | null> | null = null;
      if (count) {
        await expect(row.locator(".global-search-result-snippet")).toHaveText(query);
        visible = { event_id: await row.locator(".global-search-result-event-reference").innerText(),
          commit_id: await row.locator(".global-search-result-commit-reference").innerText() };
      } else {
        await expect(panel.locator(".global-search-results-no-results")).toBeVisible();
      }
      const native: NativeSearchObservation = await observeNativeSearch(reader, realmId, query,
        testInfo.outputPath("native-history-account.json"));
      expect(native.account_id).toEqual(reader.accountId);
      steps.push({ step, visible, native: nativeSearchEvidence(native) });
      // An expired holder can also yield an empty view. Only a live read
      // proves that an old revision or a pre-join Message was withdrawn.
      expect(Date.parse(native.recheck_at!), `${step}: native holder deadline`).toBeGreaterThan(Date.now());
      expect(native.view.results.length, `${step}: native search result count`).toBe(count);
      if (count) {
        const result = native.view.results[0]!;
        expect(result.content.body).toBe(query);
        expect(result.event_id).toBe(visible!.event_id);
        expect(result.covering_commit.commit_id).toBe(visible!.commit_id);
      }
      return { visible, result: native.view.results[0] };
    };
    const initial = await paired("all-history-before-tightening", earlyBody, 1);
    expect(initial.visible!.event_id).toBe(early.event_id);
    const originalBody = `revision-original-${suffix}`;
    const revisedBody = `revision-replacement-${suffix}`;
    const created = await send(originalBody);
    // Search reads installed local material. Keep the source demand active
    // until this exact accepted write is durable before retiring it for Search.
    await flow.page.gotoTimelineRealm(realmId);
    await waitForInstalledControl(created.event_id);
    const original = await paired("message-create", originalBody, 1);
    const messageId = created.event_id.replace(/^ak:event:/, "ak:message:");
    const revision = signedEventEnvelope({ actorId: owner.user.id, realmId,
      kind: "ak.message.revise", payload: { message_id: messageId,
        creation_context: created.creation_context,
        expected_commit_id: created.commit_id,
        content: { kind: "ak.content.text", body: revisedBody } } });
    await submitSignedEventApi(request, ownerToken, revision, { context: "search current Message revision" });
    await flow.page.gotoTimelineRealm(realmId);
    await waitForInstalledControl(String(revision.event_id));
    const revised = await paired("current-revision-has-exact-signed-carrier", revisedBody, 1);
    expect(revised.visible).toEqual(original.visible);
    expect(revised.result!.source_event_id).toBe(revision.event_id);
    expect(revised.result!.source_commit.event_id).toBe(revision.event_id);
    await paired("revision-does-not-search-the-stale-body", originalBody, 0);
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    const coldRevision = await paired("cold-current-revision", revisedBody, 1);
    expect(coldRevision.result!.source_event_id).toBe(revision.event_id);
    await row.locator(".global-search-result-link").click();
    await expect(page.locator(".message-list").getByText(revisedBody, { exact: true })).toBeVisible();
    await expect(page.locator(".message-list").getByText(originalBody, { exact: true })).toHaveCount(0);

    const redact = signedEventEnvelope({ actorId: owner.user.id, realmId,
      kind: "ak.message.redact", payload: { message_id: messageId, reason: "author_redaction" } });
    await submitSignedEventApi(request, ownerToken, redact, { context: "search Message terminal redaction" });
    const terminalControl = `redaction-control-${suffix}`;
    const terminal = await send(terminalControl);
    // Local search reads installed material. Re-enter the source to demand its
    // new accepted window after the result link and global Search navigation.
    await flow.page.gotoTimelineRealm(realmId);
    await expect(page.locator(".message-list").getByText(terminalControl, { exact: true })).toBeVisible({ timeout: 120_000 });
    await waitForInstalledControl(terminal.event_id);
    await paired("fresh-post-redaction-control", terminalControl, 1);
    await paired("redaction-hides-the-current-revision", revisedBody, 0);
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    await paired("cold-terminal-redaction", revisedBody, 0);
    await paired("cold-independent-control", terminalControl, 1);
    const history = async (from: string, to: string) => {
      const basis=await currentRealmSettings(request,ownerToken,realmId);
      expect(basis.settings.history_access).toBe(from);
      const event = signedEventEnvelope({ actorId: owner.user.id, realmId,
        kind: "ak.realm.settings.update", payload: {...basis,settings:{...basis.settings,history_access:to}} });
      await submitSignedEventApi(request, ownerToken, event, { context: "search history transition" });
      return event;
    };
    await history("all_history_for_current_members", "since_join");
    const tightControl = `history-tight-control-${suffix}`;
    const tight = await send(tightControl);
    await flow.page.gotoTimelineRealm(realmId);
    await expect(page.locator(".message-list").getByText(tightControl, { exact: true })).toBeVisible({ timeout: 120_000 });
    // Timeline disclosure may precede the complete durable Current cut.
    // Retain its source demand until that cut is installed before Search
    // navigation retires it; Search is defined over installed local material.
    await waitForInstalledControl(tight.event_id);
    await paired("fresh-post-tightening-control", tightControl, 1);
    await paired("since-join-hides-retained-prejoin-message", earlyBody, 0);
    await page.reload({ waitUntil: "domcontentloaded" });
    await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    await paired("cold-since-join-still-hides-prejoin-message", earlyBody, 0);
    await paired("cold-since-join-keeps-postjoin-control", tightControl, 1);

    expect(remoteSearches).toEqual([]);
  } finally {
    await testInfo.attach("real-history-revision-search.json", {
      body: JSON.stringify({ realmId, earlyEvent: early.event_id, steps, remoteSearches }, null, 2),
      contentType: "application/json",
    });
    await flow.page.close();
  }
});
