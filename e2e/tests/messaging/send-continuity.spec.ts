import { expect, test } from "../../helpers/arkret-test";
import { openDpopUserPage } from "../../helpers/users";

test("encrypted send preserves mounted history and Realm navigation", async ({
  browser, request,
}, testInfo) => {
  test.setTimeout(300_000);
  const owner = await openDpopUserPage(browser, request, "send-continuity");
  if (!owner) throw new Error("A registered device is required");
  const holder = owner.page;
  const page = holder.page;
  try {
    await holder.completeRecoveryKeySetupIfPrompted();
    const key = owner.session.recoveryKey;
    if (!key) throw new Error("Missing account recovery key");
    const realm = await holder.createRealm({
      title: "Send continuity", joinRule: "invite", historyAccess: "since_join", mlsActivated: true,
    });
    await holder.completeMlsAccountRecoveryIfPrompted(key);
    await page.locator(".realm-setup-done").getByRole("link", { name: "Open Realm", exact: true }).click();
    const guide = page.locator(".realm-start");
    await expect(guide).toBeVisible();
    await expect(page.locator(".realm-content-switcher, .sidebar-chat-link, .sidebar-board-link")).toHaveCount(0);
    await expect(guide.getByRole("button", { name: "Invite members", exact: true })).toBeVisible();
    await expect(guide.getByRole("button", { name: "Create a board", exact: true })).toBeVisible();
    await guide.getByRole("button", { name: "Create a chat", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "New Chat", exact: true });
    await dialog.getByRole("textbox", { name: "Title", exact: true }).fill("Project chat");
    await dialog.locator(".create-channel-button").click();
    await expect(page.locator(".realm-content-selected-name")).toHaveText("Project chat", { timeout: 60_000 });
    const first = "continuity original";
    await holder.sendTimelineMessage(realm, first);
    const old = holder.timelineEvent(first);
    await expect(old.locator(".message-self-badge")).toBeVisible();
    await expect(page.locator(".realm-content-selected-name")).toBeVisible();
    await expect(page.locator(".sidebar-realm-content-name").first()).toBeVisible();
    const warnings: string[] = [];
    const errors: string[] = [];
    const requests: Record<string, number> = {};
    const idle: Record<string, number> = {};
    const started = Date.now();
    let phase = "second";
    const trace: { ms: number, phase: string, path: string, shape: number, scan?: string }[] = [];
    const shapes = new Map<string, number>();
    page.on("pageerror", error => errors.push(error.message));
    page.on("console", line => {
      const stage = line.text().match(/^inkson-read ([a-z-]+)$/);
      if (stage) trace.push({ ms: Date.now() - started, phase, path: stage[1], shape: -1 });
      if (/account subscription interrupted|Account verification superseded/.test(line.text())) {
        warnings.push(line.text());
      }
    });
    page.on("request", req => {
      const path = new URL(req.url()).pathname;
      if (path.startsWith("/_arkret/self/")) {
        const name = path.split("/")[3];
        const counts = phase === "idle" ? idle : requests;
        counts[name] = (counts[name] ?? 0) + 1;
        if (["realm-state-snapshots", "streams", "current-state", "events", "committed-events", "signer-keys"].includes(name)) {
          const key = req.postData() ?? path;
          if (!shapes.has(key)) shapes.set(key, shapes.size);
          const body = name === "streams" && path.endsWith("/scan") ? req.postDataJSON() : null;
          const scan = body ? JSON.stringify({ after: body.after_position, before: body.before_position, limit: body.limit }) : undefined;
          trace.push({ ms: Date.now() - started, phase, path: name, shape: shapes.get(key)!, scan });
        }
      }
    });
    const monitor = await old.evaluateHandle(row => {
      const watched = {
        row, badge: row.querySelector(".message-self-badge"),
        sidebar: document.querySelector(".sidebar-realm-content-name"),
        switcher: document.querySelector(".realm-content-selected-name"),
      };
      const detached = new Set<string>();
      const observer = new MutationObserver(() => {
        for (const [name, node] of Object.entries(watched)) {
          if (!node?.isConnected) detached.add(name);
        }
      });
      observer.observe(document.body, { childList: true, subtree: true });
      return () => {
        observer.disconnect();
        return [...detached];
      };
    });
    for (const body of ["continuity second", "continuity third"]) {
      phase = body.split(" ")[1];
      await holder.sendTimelineMessage(realm, body);
      await expect(page.locator(".chat-message").filter({ hasText: body })).toHaveCount(1);
    }
    // Cover delayed Account delivery and the first reconnect backoff window.
    phase = "settling";
    await page.waitForTimeout(10_000);
    phase = "idle";
    await page.waitForTimeout(10_000);
    const detached = await monitor.evaluate(stop => stop());
    await testInfo.attach("continuity", {
      contentType: "application/json",
      body: JSON.stringify({ detached, warnings, errors, requests, idle, trace }),
    });
    await expect(old).toBeVisible();
    expect({ detached, warnings, errors }).toEqual({ detached: [], warnings: [], errors: [] });
  } finally {
    await holder.close();
  }
});
