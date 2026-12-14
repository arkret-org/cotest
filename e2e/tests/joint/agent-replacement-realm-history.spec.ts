import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { expect } from "@playwright/test";
import { test } from "../../helpers/joint-fixture";
import { addAgentToRealm, openSavfoxArkretChannel, pairManagedSavfoxAgent, provisionAgent } from "../../helpers/agent-sidecar-product-ui";
import { scanRealmStreamApi } from "../../helpers/coland-api";

// Only a fresh gateway seeing the old plaintext counts as a successful read.
// Both instances have independent managed homes and provider receipts.
test.use({ trace: "off", screenshot: "off", video: "off" });
test("replacement gateway reads one pre-join encrypted Realm message with the old listener offline", async ({ browser, jointUsers, request }, info) => {
  test.setTimeout(900_000);
  const oldBase = process.env.COTEST_SAVFOX_UNADDRESSED_BASE_URL;
  const newBase = process.env.COTEST_SAVFOX_BASE_URL;
  const oldToken = process.env.COTEST_SAVFOX_UNADDRESSED_TOKEN;
  const newToken = process.env.COTEST_SAVFOX_TOKEN;
  const receiptFile = process.env.COTEST_SAVFOX_MODEL_RECEIPTS;
  if (
    (process.env.COTEST_REQUIRE_SAVFOX === "1" ||
      process.env.COTEST_REQUIRE_FULL_E2E === "1") &&
    (!oldBase || !newBase || !oldToken || !newToken || !receiptFile)
  ) {
    throw new Error(
      "COTEST_REQUIRE_SAVFOX=1 / COTEST_REQUIRE_FULL_E2E=1 requires two managed Savfox gateways and receipts",
    );
  }
  test.skip(!oldBase || !newBase || !oldToken || !newToken || !receiptFile, "requires two managed Savfox gateways");
  expect(newBase).not.toEqual(oldBase);
  const context = await browser.newContext();
  const controller = jointUsers.alicePage.page;
  const oldGateway = await context.newPage();

  const realm = await jointUsers.alicePage.createRealm({
    title: "Replacement history " + randomUUID(), discoverability: "public",
    joinRule: "invite", historyAccess: "all_history_for_current_members", mlsActivated: true,
  });
  const marker = randomUUID();
  try {
    await jointUsers.alicePage.sendTimelineMessage(realm, marker);
    const scan = await scanRealmStreamApi(request, jointUsers.aliceToken, realm);
    const messages = scan.events.filter(e => e.kind === "ak.message.create");
    expect(messages).toHaveLength(1);
    const oldMessage = messages[0];
    expect(oldMessage.payload).toHaveProperty("encrypted_content");
    const sourceId = String(oldMessage.event_id);
    await openSavfoxArkretChannel(oldGateway, oldBase!, oldToken!);
    const slug = "history-" + randomUUID().slice(0, 8);
    const first = await provisionAgent(controller, slug);
    await pairManagedSavfoxAgent(controller, oldGateway, first);
    await oldGateway.getByRole("button", { name: "Stop", exact: true }).click();
    await expect.poll(async () => {
      await oldGateway.getByRole("button", { name: "Refresh", exact: true }).click();
      return (await oldGateway.locator("body").innerText()).match(/Runtime_phase:\s*(\w+)/)?.[1]?.toLowerCase();
    }, { timeout: 90_000 }).toMatch(/^(stopped|disabled|idle|offline|disconnected)$/);
    await info.attach("old-listener-offline", { body: JSON.stringify({ realm, sourceId }), contentType: "application/json" });
    await controller.goto("/agents", { waitUntil: "domcontentloaded" });
    await controller.locator(".agent-admin-row").filter({ hasText: slug }).click();
    const renewed = controller.waitForResponse(r => r.request().method() === "POST" && new URL(r.url()).pathname.endsWith("/renew-pairing"));
    await controller.locator(".agent-admin-replace-runtime-button").click();
    await controller.locator(".agent-admin-replace-runtime-confirm-button").click();
    const result = await renewed;
    expect(result.ok()).toBe(true);
    const pair = await result.json();
    expect(pair.agent_id).toBe(first.agentId);
    const newGateway = await context.newPage();
    await openSavfoxArkretChannel(newGateway, newBase!, newToken!);
    const approvalRequest = controller.waitForRequest(outgoing =>
      outgoing.method() === "POST" && new URL(outgoing.url()).pathname.endsWith("/account/agent-key-pair"));
    await pairManagedSavfoxAgent(controller, newGateway, {
      agentId: first.agentId, pairingRequestId: pair.pairing_request_id, pairingCode: pair.pairing_code,
      pairingLink: await controller.locator(".agent-admin-pairing-url").inputValue(),
    });
    const authorization = (await approvalRequest).postDataJSON().authorize_event.event;
    await expect.poll(async () => {
      const history = await scanRealmStreamApi(request, jointUsers.aliceToken, authorization.realm_id, { waitForJoinedCut: false });
      return history.events.some(e => {
        const progress = e.payload as { state?: string; replacement?: { authorization_event_ref?: string } };
        return e.kind === "ak.mls.history_recovery" && progress.state === "ready"
          && progress.replacement?.authorization_event_ref === authorization.event_id;
      });
    }, { timeout: 150_000, intervals: [1500, 3000], message: "owner observes this runtime's signed completion before the independent Realm read" }).toBe(true);
    await addAgentToRealm(controller, realm, first.agentId);
    const mode = controller.locator(".member-self-agent-row").filter({ hasText: slug })
      .locator(".member-agent-interaction-mode").getByRole("button", { name: /^(公开|Public)$/ });
    await mode.click();
    await expect(controller.locator(".realm-members-panel > .write-status")).toContainText("Agent group interaction is Public", { timeout: 90_000 });
    const probe = "请读取本 Realm 之前的加密消息 " + sourceId;
    await jointUsers.alicePage.sendTimelineMentionMessage(realm, first.agentId, jointUsers.aliceSession.accountId.station_id, probe, slug);
    let observedRequest = false;
    let observedGrant = false;
    let observedCurrentProbe = false;
    try {
      await expect.poll(async () => {
        const history = await scanRealmStreamApi(request, jointUsers.aliceToken, realm);
        observedRequest ||= history.events.some(e => e.kind === "ak.mls.history_request" &&
          (e.actor_id as { account_id?: { principal_id?: string } })?.account_id?.principal_id === first.agentId);
        observedGrant ||= history.events.some(e => e.kind === "ak.mls.history_grant");
        const receipts = await readFile(receiptFile!, "utf8").catch((e: NodeJS.ErrnoException) => {
          if (e.code === "ENOENT") return "";
          throw e;
        });
        const inputs = receipts.split("\n").filter(line => line.trim()).map(line => JSON.stringify(JSON.parse(line).request.input));
        observedCurrentProbe ||= inputs.some(input => input.includes(sourceId));
        return inputs.some(input => input.includes(marker));
      }, { timeout: 120_000, intervals: [2000, 5000], message: "fresh Savfox provider input contains the old plaintext" }).toBe(true);
    } finally {
      await info.attach("realm-history-observations", { body: JSON.stringify({ realm, sourceId, observedRequest, observedGrant, observedCurrentProbe }), contentType: "application/json" });
    }
  } finally {
    await context.close();
  }
});
