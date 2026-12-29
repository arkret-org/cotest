// Real account/WASM history acceptance; no injected projection or DOM fixture.
import { writeFile } from "node:fs/promises";
import { expect, test } from "../../helpers/arkret-test";
import { createSharedRealmViaApi, sendPlaintextMessageViaApi } from "../../helpers/api";
import { resolveDefaultStrandId } from "../../helpers/coland-api";
import { ensureRegistered, issueUserSession, openDpopUserPage, uniqueUser } from "../../helpers/users";
import { matchesRealmChatRoute } from "../../helpers/navigation";
import { stepShot } from "../../helpers/screenshots";
import { sampleAndAdvanceTimeline } from "../../helpers/timeline-visibility";
import { observeRequestCost } from "../../helpers/request-cost";
import { isHttpSubscriptionPath } from "../../helpers/subscription-cut";

test("AV-UI-BOUND real WASM cold history keeps 256 variable-height messages reachable", async ({
  browser, request,
}, testInfo) => {
  test.setTimeout(900_000);
  let cost!: ReturnType<typeof observeRequestCost>;
  const flow = await openDpopUserPage(browser, request, "history-owner", {
    prepareMlsDevice: false,
    beforeNavigate: async page => { cost = observeRequestCost(page); },
  });
  if (!flow) throw new Error("history acceptance requires real Coauth DPoP login");
  const peer = uniqueUser("history-peer");
  try {
    await ensureRegistered(request, peer);
    const token = await issueUserSession(request, flow.user);
    const realmId = await createSharedRealmViaApi(request, flow.user, token, peer, {
      title: `WASM history ${Date.now()}`,
      historyAccess: "all_history_for_current_members",
    });
    const strandId = await resolveDefaultStrandId(request, token, realmId);
    const count = 256;
    for (let index = 0; index < count; index++) {
      await sendPlaintextMessageViaApi(request, token, realmId,
        `history-row-${index.toString().padStart(3, "0")}\n${"Variable height content. ".repeat(1 + index % 17)}`,
        { actorId: flow.user.id, strandId });
    }

    const page = flow.page.page;
    await page.addInitScript(() => {
      const evidence = {
        longTasks: [] as number[], inputFrames: [] as number[], peakRows: 0,
        renderedRows: [] as number[],
        installedWindows: [] as Array<{ top: number; rows: number[] }>,
        omittedWindowRecords: 0,
      };
      const rendered = new Set<number>();
      let previousWindow = "";
      new PerformanceObserver(list => {
        for (const entry of list.getEntries()) evidence.longTasks.push(entry.duration);
      }).observe({ type: "longtask", buffered: true });
      new MutationObserver(() => {
        const feed = document.querySelector<HTMLElement>('.message-list');
        const mounted = feed?.querySelectorAll('.chat-message') ?? [];
        evidence.peakRows = Math.max(evidence.peakRows, mounted.length);
        const indices = Array.from(mounted).flatMap(row => {
          const match = /history-row-(\d{3})/.exec(row.textContent ?? "");
          return match ? [Number(match[1])] : [];
        });
        for (const index of indices) {
          if (!rendered.has(index)) {
            rendered.add(index);
            evidence.renderedRows.push(index);
          }
        }
        const signature = indices.join(",");
        if (signature !== previousWindow) {
          previousWindow = signature;
          // Passive DOM evidence distinguishes installed rows from a later
          // Playwright sample. It supplies no history or authority state.
          if (evidence.installedWindows.length < 1024) {
            evidence.installedWindows.push({ top: feed?.scrollTop ?? 0, rows: indices });
          } else {
            evidence.omittedWindowRecords++;
          }
        }
      }).observe(document, { childList: true, subtree: true });
      document.addEventListener("input", event => {
        if (!(event.target instanceof HTMLElement) || !event.target.matches(".chat-input")) return;
        const start = performance.now();
        requestAnimationFrame(() => evidence.inputFrames.push(performance.now() - start));
      }, true);
      Object.assign(window, { timelineHistoryEvidence: evidence });
    });
    const started = Date.now();
    cost.mark("open-history");
    // The initial signed-in document predates both the accepted history and
    // the observer. Only a full navigation runs addInitScript before rendering.
    await page.goto(`/chat/${encodeURIComponent(realmId)}`, { waitUntil: "domcontentloaded" });
    expect(await page.evaluate(() => Object.hasOwn(window, "timelineHistoryEvidence")),
      "the cold chat document installed its history observer").toBe(true);
    await expect(page).toHaveURL(url => matchesRealmChatRoute(url, realmId), { timeout: 60_000 });
    const chat = page.locator(".chat-panel");
    await expect(chat).toBeVisible({ timeout: 120_000 });
    await flow.page.dismissPassiveBlockingPrompts();
    const feed = page.locator(".message-list");
    await expect(feed).toBeVisible({ timeout: 120_000 });
    await expect(chat).toHaveAttribute("class", /(?:^|\s)initial-sync-complete(?:\s|$)/,
      { timeout: 120_000 });
    await expect(feed.getByText("history-row-255", { exact: false })).toBeVisible({ timeout: 120_000 });
    const coldVisibleMs = Date.now() - started;
    cost.mark("history-visible");
    const seen = new Set<number>();
    const positions: number[][] = [];
    await feed.evaluate(element => { element.scrollTop = 0; });
    await expect(feed.getByText("history-row-000", { exact: false })).toBeVisible({ timeout: 30_000 });
    for (let step = 0; step < count * 4 && seen.size < count; step++) {
      const sample = await sampleAndAdvanceTimeline(feed);
      if (step < 128 || step % 32 === 0) positions.push(await feed.evaluate(element => [
        element.scrollTop, element.clientHeight, element.scrollHeight,
        element.querySelector(".virtual-timeline")?.getBoundingClientRect().height ?? -1,
        element.querySelector(".chat-virtual-slice")?.getBoundingClientRect().top ?? -1,
      ]));
      expect(sample.length, "mounted history window").toBeLessThanOrEqual(120);
      for (const text of sample) {
        const match = /history-row-(\d{3})/.exec(text);
        if (match) seen.add(Number(match[1]));
      }
      if (seen.size === count) break;
      await page.evaluate(() => new Promise<void>(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    }
    const traversal = testInfo.outputPath("real-wasm-history-traversal.json");
    await writeFile(traversal, JSON.stringify({ positions, seen: [...seen].sort((a, b) => a - b),
        installed: await page.evaluate(() => {
          const record = (window as unknown as { timelineHistoryEvidence: {
            renderedRows: number[]; installedWindows: Array<{ top: number; rows: number[] }>;
            omittedWindowRecords: number;
          } }).timelineHistoryEvidence;
          return { renderedRows: record.renderedRows.slice().sort((a, b) => a - b),
            windows: record.installedWindows, omittedWindowRecords: record.omittedWindowRecords };
        }), geometry: await feed.evaluate(element => ({
        top: element.scrollTop, height: element.scrollHeight, viewport: element.clientHeight,
        mounted: Array.from(element.querySelectorAll<HTMLElement>(".chat-message")).flatMap(row => {
          const marker = /history-row-(\d{3})/.exec(row.textContent ?? "");
          return marker ? [Number(marker[1])] : [];
        }),
      })) }, null, 2));
    await testInfo.attach("real-wasm-history-traversal", {
      path: traversal, contentType: "application/json",
    });
    expect([...seen].sort((a, b) => a - b), "every accepted message is reachable through real scroll")
      .toEqual(Array.from({ length: count }, (_, index) => index));

    await flow.page.completeRecoveryKeySetupIfPrompted(5_000);
    await page.bringToFront();
    const input = page.locator(".chat-input");
    await input.fill("unsent history responsiveness check");
    await expect(input).toHaveValue("unsent history responsiveness check");
    await input.fill("");
    await expect(input).toHaveValue("");
    await feed.evaluate(element => { element.scrollTop = 0; });
    await expect(feed.getByText("history-row-000", { exact: false })).toBeVisible();
    await feed.hover();
    const beforeWheel = await feed.evaluate(element => element.scrollTop);
    await page.mouse.wheel(0, 500);
    await expect.poll(() => feed.evaluate(element => element.scrollTop)).toBeGreaterThan(beforeWheel);
    await feed.evaluate(element => { element.scrollTop = element.scrollHeight; });
    await expect(feed.getByText("history-row-255", { exact: false })).toBeVisible();
    await stepShot(page, testInfo, "real-wasm-history-latest");
    const evidence = await page.evaluate(() => {
      const record = (window as unknown as { timelineHistoryEvidence: {
        longTasks: number[]; inputFrames: number[]; peakRows: number;
      } }).timelineHistoryEvidence;
      return { ...record, viewport: { width: innerWidth, height: innerHeight },
        hardwareConcurrency: navigator.hardwareConcurrency, userAgent: navigator.userAgent };
    });
    const report = testInfo.outputPath("real-wasm-history-performance.json");
    await writeFile(report, JSON.stringify({ count, coldVisibleMs, reachableRows: seen.size, ...evidence }, null, 2));
    await testInfo.attach("real-wasm-history-performance", { path: report, contentType: "application/json" });
    expect(evidence.peakRows, "transient DOM peak also respects window cap").toBeLessThanOrEqual(120);
    expect(evidence.inputFrames.length, "real composer input paint evidence").toBeGreaterThanOrEqual(2);
    expect(Math.max(...evidence.inputFrames), "input remains responsive under retained history")
      .toBeLessThan(1000);
    const subscriptions = [
      "ak.self.account.stream.subscribe.v1",
      "ak.self.committed_event.stream.subscribe.v1",
      "ak.self.signal.stream.subscribe.v1",
    ];
    const activeOperations = async () => (await cost.snapshot()).websocket
      .filter(socket => socket.closed_ms === null)
      .flatMap(socket => socket.opened_channels
        .filter(channel => !socket.channel_frame_kinds[channel.channel_key]?.closed)
        .map(channel => channel.operation)).sort();
    await expect.poll(activeOperations, { timeout: 60_000 }).toEqual(subscriptions.sort());
    const start = cost.mark("quiet-start");
    await page.waitForTimeout(60_000);
    const end = cost.mark("quiet-end");
    const quiet = await cost.snapshot(start);
    expect(end - start).toBeGreaterThanOrEqual(59_999);
    expect(quiet.http.filter(row => isHttpSubscriptionPath(row.path))).toHaveLength(0);
    expect(await activeOperations()).toEqual(subscriptions);
    await expect(feed.getByText("history-row-255", { exact: false })).toBeVisible();
  } finally {
    try {
      const path = testInfo.outputPath("history-request-cost.json");
      await writeFile(path, JSON.stringify(await cost.snapshot()));
      await testInfo.attach("history-request-cost", { path, contentType: "application/json" });
    } finally {
      cost.dispose();
      await flow.page.close();
    }
  }
});
