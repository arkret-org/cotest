import { expectAgentProvisionReceipt } from "../../helpers/agent-provision-receipt";
import { createHash } from "node:crypto";
import { test, expect } from "../../helpers/arkret-test";
import { createDpopUserSession, openUserPage } from "../../helpers/users";

test.use({ trace: "off", screenshot: "off", video: "off" });
test.setTimeout(360_000);

test("Agent creation checks recovery before generating or publishing its DID @agent-provision-recovery-prerequisite", async ({ browser, request }) => {
  const session = await createDpopUserSession(request, "agent-no-recovery", {});
  expect(session, "real Coauth session is required").toBeTruthy();
  if (!session) throw new Error("real Coauth session is required");
  const user = await openUserPage(browser, session.user, {
    grantJwt: session.grantJwt,
    dpopSeedB64url: session.dpopSeedB64url,
    eventSigningSeedB64url: session.eventSigningSeedB64url,
    grantId: session.grantId,
    accountId: session.accountId,
    principalControlRealmId: session.principalControlRealmId,
    grantAudience: session.grantAudience,
    recoveryMaterialEvidence: session.recoveryMaterialEvidence, recoveryKey: session.recoveryKey,
    autoCompleteRecoveryKeySetup: false,
  });
  const page = user.page;
  try {
    await page.addLocatorHandler(page.getByRole("button", { name: "Close without publishing", exact: true }), async () => {
      await page.getByRole("button", { name: "Close without publishing", exact: true }).click();
    });
    await page.goto("/settings", { waitUntil: "domcontentloaded" });
    await page.locator(".rail-agents:visible").click();
    await expect(page.locator(".agent-admin")).toBeVisible();
    await page.locator(".agent-admin-create-open-button").click();
    const slug = page.locator(".agent-admin-provision-agent-slug").locator("input, textarea");
    await slug.fill("recovery-required");
    await expect(page.locator(".agent-admin-provision-button")).toBeEnabled();
    const originalInput = await slug.elementHandle();
    expect(originalInput).not.toBeNull();
    const refreshed = page.waitForResponse(response => response.status() === 200
      && response.request().method() === "GET"
      && new URL(response.url()).pathname === "/_arkret/self/agents");
    await page.locator(".agent-admin-refresh-button").click();
    await (await refreshed).finished();
    await page.evaluate(() => new Promise<void>(resolve => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
    }));
    expect(await originalInput!.evaluate(input => input.isConnected),
      "directory refresh preserves the mounted creation input").toBe(true);
    await expect(slug).toHaveValue("recovery-required");
    await expect(page.locator(".agent-admin-provision-button")).toBeEnabled();
    const agentKeyCount = () => page.evaluate(async () => {
      let count = 0;
      for (const info of await indexedDB.databases()) {
        if (!info.name?.startsWith("inkson.secret.")) continue;
        const db = await new Promise<IDBDatabase>((resolve, reject) => {
          const opened = indexedDB.open(info.name!);
          opened.onsuccess = () => resolve(opened.result);
          opened.onerror = () => reject(opened.error);
        });
        try {
          const keys = await new Promise<IDBValidKey[]>((resolve, reject) => {
            const query = db.transaction("entries", "readonly").objectStore("entries").getAllKeys();
            query.onsuccess = () => resolve(query.result);
            query.onerror = () => reject(query.error);
          });
          count += keys.filter(key => String(key).startsWith("agent.did.keys.")
            || String(key).includes(".agent.did.keys.")).length;
        } finally {
          db.close();
        }
      }
      return count;
    });
    expect(await agentKeyCount()).toBe(0);
    const writes: string[] = [];
    page.on("request", request => {
      const path = new URL(request.url()).pathname;
      if (request.method() === "POST" && (path === "/_arkret/self/agents"
        || path.startsWith("/webvh/") || path.startsWith("/u/") || path.startsWith("/_coland/"))) {
        writes.push(path);
      }
    });
    // Interrupt only the policy read. The active-policy case below checks
    // the real positive result for a registered Human.
    const policyPath = "**/_arkret/self/recovery-policy";
    await page.route(policyPath, route => route.request().method() === "GET"
      ? route.abort("failed") : route.continue());
    for (let attempt = 0; attempt < 2; attempt++) {
      const checked = page.waitForEvent("requestfailed", failed => failed.method() === "GET"
        && new URL(failed.url()).pathname === "/_arkret/self/recovery-policy");
      await page.locator(".agent-admin-provision-button").click();
      await checked;
      await expect(page.locator(".agent-admin .write-status"))
        .toHaveText("Could not check your recovery policy. Refresh and try again.");
      await expect(page.locator(".agent-admin-provision-button")).toBeEnabled();
      expect(writes).toEqual([]);
      expect(await agentKeyCount()).toBe(0);
    }
    await page.unroute(policyPath);
  } finally {
    await user.close();
  }
});

test("Agent creation continues in one command with an active recovery policy @agent-provision-recovery-prerequisite", async ({ browser, request }) => {
  const session = await createDpopUserSession(request, "agent-with-recovery", {});
  if (!session) throw new Error("real Coauth session is required");
  const user = await openUserPage(browser, session.user, {
    grantJwt: session.grantJwt,
    dpopSeedB64url: session.dpopSeedB64url,
    eventSigningSeedB64url: session.eventSigningSeedB64url,
    grantId: session.grantId,
    accountId: session.accountId,
    principalControlRealmId: session.principalControlRealmId,
    grantAudience: session.grantAudience,
    recoveryMaterialEvidence: session.recoveryMaterialEvidence, recoveryKey: session.recoveryKey,
    autoCompleteRecoveryKeySetup: false,
  });
  const page = user.page;
  try {
    await user.gotoHome();
    const savedKey = await user.completeRecoveryKeySetupIfPrompted(120_000);
    expect(Boolean(savedKey), "the registered recovery material must be confirmed through the product UI").toBe(true);
    await user.gotoSettings();
    await page.locator(".rail-agents:visible").click();
    await expect(page.locator(".agent-admin")).toBeVisible();
    await page.locator(".agent-admin-create-open-button").click();
    await page.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill("recovery-ready");
    const checked = page.waitForResponse(response => response.request().method() === "GET"
      && new URL(response.url()).pathname === "/_arkret/self/recovery-policy");
    const complete = page.waitForResponse(response => response.status() === 200
      && response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/agents"
      && response.request().postDataJSON()?.genesis_event?.event !== undefined, { timeout: 180_000 });
    void complete.catch(() => undefined);
    await page.locator(".agent-admin-provision-button").click();
    const recovery = await checked;
    expect(recovery.status()).toBe(200);
    const policy = (await recovery.json()).active_policy;
    expect(policy.account_id).toEqual(session.accountId);
    // Retain only the public Agent locator.
    const receipt = await complete;
    const result = await receipt.json();
    expectAgentProvisionReceipt(receipt.request(), result);
    const agentId = result.agent_id;
    expect(agentId).toMatch(/^ak:did_core:/);
    await expect(page.locator(".agent-admin .write-status"))
      .toContainText("Station-committed Agent PCR", { timeout: 60_000 });
    const weakAgentKeys = await page.evaluate(() => Object.keys(localStorage)
      .filter(key => key.startsWith("agent.did.keys.") || key.includes(".agent.did.keys.")).length);
    expect(weakAgentKeys, "Agent DID binding keys must never enter the localStorage tier").toBe(0);
  } finally {
    await user.close();
  }
});

for (const cut of ["before-send", "after-acceptance", "repeated-loss"] as const) {
  test('Agent resumes the same durable originals after ' + cut + ' @agent-provision-durable-recovery', async ({ browser, request }) => {
    const session = await createDpopUserSession(request, `agent-crash-${cut}`, {});
    if (!session) throw new Error("real Coauth session is required");
    const user = await openUserPage(browser, session.user, {
      grantJwt: session.grantJwt, dpopSeedB64url: session.dpopSeedB64url,
      eventSigningSeedB64url: session.eventSigningSeedB64url, grantId: session.grantId,
      accountId: session.accountId, principalControlRealmId: session.principalControlRealmId,
      grantAudience: session.grantAudience, recoveryMaterialEvidence: session.recoveryMaterialEvidence, recoveryKey: session.recoveryKey,
      autoCompleteRecoveryKeySetup: false,
    });
    const page = user.page;
    const commitHashes: string[] = [];
    const keys = new Set<string>();
    const receipts = new Set<string>();
    let stopped = false;
    let observedCut = false;
    let acceptedBeforeLoss = false;
    let didCalls = 0;
    let releaseCut!: () => void;
    const cutReached = new Promise<void>(resolve => { releaseCut = resolve; });
    const digest = (bytes: string) => createHash("sha256").update(bytes).digest("hex");
    try {
      await user.gotoHome();
      expect(Boolean(await user.completeRecoveryKeySetupIfPrompted(120_000))).toBe(true);
      await user.gotoSettings();
      await page.locator(".rail-agents:visible").click();
      await page.locator(".agent-admin-create-open-button").click();
      await page.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill(`crash-${cut}`);
      const protocolRequest = (url: URL) => url.pathname.startsWith("/_arkret/");
      await page.route(protocolRequest, async route => {
        const outbound = route.request();
        const path = new URL(outbound.url()).pathname;
        if (outbound.method() !== "POST") { await route.continue(); return; }
        if (stopped) { await route.abort("failed"); return; }
        if (path.startsWith("/webvh/") || path.startsWith("/u/") || path.startsWith("/_coland/")) didCalls++;
        if (path !== "/_arkret/self/agents") { await route.continue(); return; }
        const body = outbound.postDataJSON();
        expect(body.did).toMatch(/^did:key:/);
        expect(body.genesis_event.event.producer_proof).toBeTruthy();
        const commitment = body.genesis_event.event.payload.birth_anchor_assertion.requested_scope_digest;
        expect(commitment).toMatch(/^sha256:[0-9a-f]{64}$/);
        expect(commitment).toBe(body.provision_event.event.payload.requested_scope_digest);
        expect(body.provision_event.event.producer_proof).toBeTruthy();
        expect(body).not.toHaveProperty("phase");
        const key = outbound.headers()["idempotency-key"];
        expect(key).toBeTruthy();
        keys.add(key);
        commitHashes.push(digest(outbound.postData() ?? ""));
        if (cut !== "before-send") {
          const accepted = await route.fetch({ maxRetries: 0 });
          expect(accepted.status()).toBe(200);
          receipts.add(digest(await accepted.text()));
          expectAgentProvisionReceipt(outbound, await accepted.json());
          acceptedBeforeLoss = true;
        }
        stopped = true;
        observedCut = true;
        await route.abort("failed");
        releaseCut();
      });
      try {
        await page.locator(".agent-admin-provision-button").click();
      } catch (error) {
        const slug = page.locator(".agent-admin-provision-agent-slug").locator("input, textarea");
        console.error("[agent-provision-create-state]", JSON.stringify({
          cut,
          slug: await slug.inputValue({ timeout: 1_000 }).catch(() => null),
          slugEnabled: await slug.isEnabled({ timeout: 1_000 }).catch(() => null),
          createEnabled: await page.locator(".agent-admin-provision-button").isEnabled({ timeout: 1_000 }).catch(() => null),
          observedCut,
          didCalls,
          commitRequests: commitHashes.length,
          acceptedBeforeLoss,
        }));
        throw error;
      }
      await cutReached;
      expect(acceptedBeforeLoss).toBe(cut !== "before-send");
      await expect(page.locator(".agent-admin .write-status")).toContainText("remains recoverable");
      await page.unroute(protocolRequest);
      stopped = false;
      page.on("request", outbound => {
        const path = new URL(outbound.url()).pathname;
        if (outbound.method() !== "POST") return;
        if (path.startsWith("/webvh/") || path.startsWith("/u/") || path.startsWith("/_coland/")) didCalls++;
        if (path === "/_arkret/self/agents") {
          keys.add(outbound.headers()["idempotency-key"]);
          commitHashes.push(digest(outbound.postData() ?? ""));
        }
      });
      if (cut === "repeated-loss") {
        let hit!: () => void;
        const lost = new Promise<void>(resolve => { hit = resolve; });
        await page.route("**/_arkret/self/agents", async route => {
          if (route.request().method() !== "POST") return route.continue();
          const replayed = await route.fetch({ maxRetries: 0 });
          expect(replayed.status()).toBe(200);
          receipts.add(digest(await replayed.text()));
          await route.abort("failed");
          hit();
        });
        await page.goto("/", { waitUntil: "domcontentloaded" });
        await lost;
        await page.unroute("**/_arkret/self/agents");
      }
      const complete = page.waitForResponse(response => response.status() === 200
        && response.request().method() === "POST" && new URL(response.url()).pathname === "/_arkret/self/agents"
        && response.request().postDataJSON()?.genesis_event?.event !== undefined, { timeout: 180_000 });
      void complete.catch(() => undefined);
      await page.goto("/", { waitUntil: "domcontentloaded" });
      const result = await complete;
      receipts.add(digest(await result.text()));
      expectAgentProvisionReceipt(result.request(), await result.json());
      expect(receipts.size).toBe(1);
      expect(new Set(commitHashes).size, "both signed originals are immutable").toBe(1);
      expect(keys.size, "one idempotency key across reloads").toBe(1);
      expect(didCalls, "a did:key birth anchor needs no external DID operation").toBe(0);
      expect(commitHashes.length).toBeGreaterThanOrEqual(cut === "repeated-loss" ? 3 : 2);
      expect(await page.evaluate(() => Object.keys(localStorage).filter(key => key.includes("agent.did.keys")).length)).toBe(0);
    } finally { await user.close(); }
  });
}
