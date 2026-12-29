import { setOwnedAgentLifecycleViaAdmin } from "../../helpers/direct-structure";
import { expectPlaintextMessage, renderedMessageId } from "../../helpers/message-evidence";
import { revealTimelineEvent } from "../../helpers/timeline-visibility";
import { openCardMembers } from "../../helpers/kanban-product-ui";
import { accountActorId } from "../../helpers/coland-api";
import { agentMemberRow } from "../../helpers/product-locators";
import { test, expect, type Page, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { registrationEmailCode } from "../../helpers/coauth-register";
// mock_email supplies the delivered OTP; mock_savfox_model supplies fixed text
// to the real runtime. All identity, MLS and message operations use product UI.
import { openUserPage, uniqueUser, type JointUserPage } from "../../helpers/users";
import { decodeIngressEvents, type IngressEvent } from "../../helpers/event-ingress";
import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { enterSecretText } from "../../helpers/secret-input";
import { PRIVATE_COMPOSER_SCOPE_LABEL, openSavfoxArkretChannel, provisionAgent, pairManagedSavfoxAgent,
  addAgentToRealm, openSidecarDiscussionFeed, confirmSidecarSourceCardGrant, createSidecarSourceCard, composeSourceAgentMention,
  waitForSidecarEnsureAcceptance, submitSidecarComposerDraft, eventIdFromMessage, controlPrivateLiveHints,
} from "../../helpers/agent-sidecar-product-ui";

test.use({ trace: "off", video: "off", screenshot: "off" });

test.describe("Private accepted readback real UI @fully-implemented", () => {
  test("three private writes recover without live hints and survive a real reload", async ({ browser, request }, info) => {
    test.setTimeout(1_200_000);
    const gateway = process.env.COTEST_SAVFOX_BASE_URL;
    const gatewayToken = process.env.COTEST_SAVFOX_TOKEN;
    expect(gateway, "the managed real Savfox gateway is required").toBeTruthy();
    expect(gatewayToken).toBeTruthy();
    const user = uniqueUser("private-readback-ui");
    const owner = await openUserPage(browser, user, {
      neutralLoginConfig: true, autoCompleteRecoveryKeySetup: false,
    });
    const page = owner.page;
    const hints = await controlPrivateLiveHints(page);
    const runtimeContext = await browser.newContext();
    const runtime = await runtimeContext.newPage();
    const submissions = new Map<string, number>();
    let sourceRealmId: string | undefined;
    page.on("request", outgoing => {
      if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
      for (const event of decodeIngressEvents(outgoing.postData(), { context: "real private UI write" })) {
        if (isPrivateMessage(event, sourceRealmId) && event.event_id) {
          submissions.set(event.event_id, (submissions.get(event.event_id) ?? 0) + 1);
        }
      }
    });
    try {
      const recovery = await registerController(owner, request);
      console.info("[private-readback-ui] real registration and first Device completed");
      expect(await page.evaluate(() => localStorage.getItem("inkson.test.session_injection.v1"))).toBeNull();
      const realm = await owner.createRealm({ title: `Private readback ${Date.now()}`,
        discoverability: "public", joinRule: "invite", historyAccess: "since_join", mlsActivated: false,
        completeRecoveryKeySetup: false, allowPassivePromptDismissal: false });
      sourceRealmId = realm;
      await owner.completeMlsAccountBackupIfPrompted(recovery);
      const pairing = await provisionAgent(page, `readback-${Date.now().toString(36)}`);
      await openSavfoxArkretChannel(runtime, gateway!, gatewayToken!);
      await pairManagedSavfoxAgent(page, runtime, pairing, undefined, true);
      await addAgentToRealm(page, realm, pairing.agentId);
      console.info("[private-readback-ui] real Agent paired and Realm participation ready");
      const card = await createSidecarSourceCard(page, realm, `Readback source ${Date.now()}`);
      await confirmSidecarSourceCardGrant(page, card, realm, accountActorId(user.id).account_id, pairing.agentId);
      console.info("[private-readback-ui] controller's message grant committed for this Strand");
      const exchanges: Array<{ request: string; response: string; prompt: string }> = [];
      const replies = card.locator(".chat-message").filter({ has:
        page.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ }) });
      let ensure: Promise<string> | undefined;
      for (let index = 0; index < 3; index += 1) {
        await openCardMembers(card);
        const member = agentMemberRow(card, accountActorId(pairing.agentId).account_id);
        await expect(member).toBeVisible({ timeout: 120_000 });
        const prompt = `Readback ${index + 1}: please reply only pong`;
        await composeSourceAgentMention(card, member, pairing.agentId, prompt);
        await expect(card.locator(".composer-send-scope")).toBeVisible();
        await expect(card.locator(".composer-send-scope")).toHaveText(PRIVATE_COMPOSER_SCOPE_LABEL);
        await expect(card.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
        if (index === 0) await hints.retireHttp();
        ensure ??= waitForSidecarEnsureAcceptance(page, info);
        void ensure.catch(() => undefined);
        const outgoing = await submitSidecarComposerDraft(card, {
          controller: accountActorId(user.id).account_id,
          agent: accountActorId(pairing.agentId).account_id,
          project: realm,
        }, ensure, index === 0, hints.suppress);
        const accepted = await outgoing.response();
        if (!accepted) throw new Error("Private publication did not receive an admission response");
        const original = decodeIngressEvents(accepted.request().postData(), { context: "private signed original" })
          .find(event => isPrivateMessage(event, sourceRealmId))!;
        expect(original.scope_ref).toEqual({ kind: "realm", realm_id: await ensure });
        expect(accepted.ok()).toBe(true);
        assertAuthoritySubmitOutcome(await accepted.json(), original, "real private UI accepted write");
        if (!original.event_id) throw new Error("The accepted private write has no Event reference");
        // Switching from Members to Discussion can leave the virtual window
        // above the new exchange. Locate only the admitted original in this feed.
        const feed = card.locator(".card-discussion-panel .message-list:visible");
        const authored = feed.locator("#" + renderedMessageId(original.event_id));
        await revealTimelineEvent(page, authored.filter({ hasText: prompt }), 120_000, feed);
        await expect(authored).toHaveCount(1);
        await expectPlaintextMessage(authored);
        await expect(authored).toContainText(prompt);
        await expect(replies).toHaveCount(index + 1, { timeout: 180_000 });
        const reply = replies.last();
        await expectPlaintextMessage(reply);
        await expect(reply.locator(".member-badge-agent")).toBeVisible();
        await expect(reply.locator(".message-private-sidecar-badge")).toBeVisible();
        const requestId = await eventIdFromMessage(authored);
        const responseId = await eventIdFromMessage(reply);
        expect(requestId).toBe(original.event_id);
        expect(responseId).toMatch(/^ak:event:/);
        await assertFold(page, realm, requestId, responseId);
        console.info(`[private-readback-ui] private exchange ${index + 1} accepted, installed and visible without live hints`);
        exchanges.push({ request: requestId, response: responseId, prompt });
        await expect(card.locator(".chat-input")).toHaveValue("");
      }
      const blockedHints = hints.observations();
      expect(blockedHints.dropped_live_frames,
        "the cut must suppress live data after the authenticated baseline").toBeGreaterThan(0);
      expect(submissions.size).toBe(3);
      expect([...submissions.values()]).toEqual([1, 1, 1]);
      await info.attach("private-no-hint-evidence", { contentType: "application/json",
        body: Buffer.from(JSON.stringify({ ...hints.observations(), real_registration_and_first_device: true,
          session_injection: false, private_accepted_writes: 3, authenticated_visible_replies: 3,
          original_discussion_fold_matches: true, writes_reauthored: 0 })) });
      // A cold page must obtain a fresh baseline; restored data is never an allow ticket.
      await hints.restore();
      await page.bringToFront();
      await page.reload();
      const reopened = page.locator(".card-detail-modal");
      await expect(reopened).toBeVisible({ timeout: 180_000 });
      const feed = await openSidecarDiscussionFeed(reopened);
      for (const exchange of exchanges) {
        const prompt = reopened.locator("#" + renderedMessageId(exchange.request));
        await revealTimelineEvent(page, prompt, 120_000, feed);
        await expect(prompt).toHaveCount(1);
        await expectPlaintextMessage(prompt, { timeout: 120_000 });
        await expect(prompt).toContainText(exchange.prompt);
        expect(await eventIdFromMessage(prompt)).toBe(exchange.request);
        const reply = reopened.locator("#" + renderedMessageId(exchange.response));
        await revealTimelineEvent(page, reply, 120_000, feed);
        await expect(reply).toHaveCount(1);
        await expectPlaintextMessage(reply, { timeout: 120_000 });
        await expect(reply.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ })).toHaveCount(1);
        await expect(reply.locator(".member-badge-agent")).toBeVisible();
        await expect(reply.locator(".message-private-sidecar-badge")).toBeVisible();
        expect(await eventIdFromMessage(reply)).toBe(exchange.response);
        await assertFold(page, realm, exchange.request, exchange.response);
      }
      const cardUrl = page.url();
      await reopened.getByRole("button", { name: "Close card detail", exact: true }).click();
      await setOwnedAgentLifecycleViaAdmin(page, pairing.agentId, false);
      await page.goto(cardUrl, { waitUntil: "domcontentloaded" });
      await expect(reopened).toBeVisible({ timeout: 120_000 });
      const pausedFeed = await openSidecarDiscussionFeed(reopened);
      const firstResponse = exchanges[0]!.response;
      const retainedReply = pausedFeed.locator("#" + renderedMessageId(firstResponse));
      await revealTimelineEvent(page, retainedReply, 120_000, pausedFeed);
      await expectPlaintextMessage(retainedReply, { timeout: 120_000 });
      await expect(retainedReply.locator(".message-private-sidecar-badge")).toBeVisible();
      expect(await eventIdFromMessage(retainedReply)).toBe(firstResponse);
      expect(submissions.size).toBe(3);
      expect([...submissions.values()]).toEqual([1, 1, 1]);
      await info.attach("private-cold-reload-evidence", { contentType: "application/json",
        body: Buffer.from(JSON.stringify({ fresh_baseline: true, retained_exchanges: 3, original_reply_retained_after_pause: true, duplicate_writes: 0 })) });
      console.info("[private-readback-ui] real reload restored all three exchanges without duplicate writes");
    } finally {
      const layout = await page.locator(".card-detail-modal").evaluateAll(nodes => nodes.map(node => ({
        discussion_selected: node.querySelector(".card-detail-tab-discussion")?.getAttribute("aria-selected") === "true",
        feeds: Array.from(node.querySelectorAll<HTMLElement>(".message-list")).map(feed => ({
          height: feed.clientHeight, scroll_height: feed.scrollHeight, scroll_top: feed.scrollTop,
          mounted_rows: feed.querySelectorAll(".chat-message").length,
          pending_rows: feed.querySelectorAll(".chat-message.is-crypto-pending").length,
        })),
      }))).catch(() => []);
      await info.attach("private-cold-public-layout", {
        contentType: "application/json", body: JSON.stringify(layout),
      });
      const projection = await page.evaluate(() => {
        const hook = (window as unknown as Record<string, unknown>).__inkson_sidecar_fold_evidence_v1;
        const config = JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}");
        const realm = decodeURIComponent(location.pathname).match(/\/kanban\/([^/]+)/)?.[1];
        if (typeof hook !== "function" || !realm) return { available: false };
        const fold = JSON.parse((hook as (realm: string) => string)(realm));
        const exchanges = fold.exchanges ?? [];
        const privateIds = new Set(exchanges.flatMap((entry: { projection: {
          private_request_event_id: string; user_facing_response_event_ids: string[];
        } }) => [entry.projection.private_request_event_id, ...entry.projection.user_facing_response_event_ids]));
        return { available: !fold.error,
          fold_error: typeof fold.error === "string" ? fold.error : undefined,
          real_active_account: Boolean(config.active_account),
          exchanges: exchanges.length,
          replies: exchanges.reduce((sum: number, entry: { projection: { user_facing_response_event_ids: string[] } }) =>
            sum + entry.projection.user_facing_response_event_ids.length, 0),
          private_anchor_count: exchanges.filter((entry: { projection: { source_event_id?: string } }) =>
            privateIds.has(entry.projection.source_event_id)).length };
      }).catch(() => ({ available: false }));
      console.info("[private-readback-ui] final projection", JSON.stringify(projection));
      await info.attach("private-readback-final-stage", { contentType: "application/json",
        body: Buffer.from(JSON.stringify({ ...hints.observations(), ...projection,
          private_requests_submitted: submissions.size,
          repeated_submissions: [...submissions.values()].filter(count => count !== 1).length })) });
      await hints.restore();
      await runtimeContext.close();
      await owner.close();
    }
  });
});

function isPrivateMessage(event: IngressEvent, sourceRealmId?: string): boolean {
  const scope = event.scope_ref;
  return event.kind === "ak.message.create" && scope !== null && typeof scope === "object"
    && "kind" in scope && scope.kind === "realm"
    && Boolean(sourceRealmId) && "realm_id" in scope && scope.realm_id !== sourceRealmId;
}

async function assertFold(page: Page, realm: string, request: string, response: string) {
  await expect.poll(async () => page.evaluate(({ realm, request, response }) => {
    const hook = (window as unknown as Record<string, unknown>).__inkson_sidecar_fold_evidence_v1;
    if (typeof hook !== "function") return false;
    const result = JSON.parse((hook as (realm: string) => string)(realm));
    return !result.error && result.exchanges?.some((entry: { projection: {
      private_request_event_id: string; user_facing_response_event_ids: string[];
    } }) => entry.projection.private_request_event_id === request
      && entry.projection.user_facing_response_event_ids.includes(response));
  }, { realm, request, response }), { timeout: 120_000 }).toBe(true);
}

async function registerController(owner: JointUserPage, request: APIRequestContext): Promise<string> {
  const page = owner.page;
  const user = owner.user;
  await owner.gotoLogin();
  await page.locator(".auth-station-field input").fill(colandBaseUrl());
  await page.locator(".auth-primary").click();
  await page.getByRole("link", { name: /create account/i }).click();
  await page.getByLabel("Username", { exact: true }).fill(user.name);
  await page.getByLabel("Email address", { exact: true }).fill(`${user.name}@example.test`);
  const passwords = page.locator('input[type="password"]');
  await expect(passwords).toHaveCount(2);
  await passwords.nth(0).fill("1amTester!");
  await passwords.nth(1).fill("1amTester!");
  await page.getByRole("button", { name: /create account/i }).click();
  const code = page.getByLabel("Verification code", { exact: true });
  await expect(code).toBeVisible({ timeout: 120_000 });
  await code.fill(await registrationEmailCode(request, `${user.name}@example.test`));
  await page.getByRole("button", { name: /^verify$/i }).click();
  const display = page.getByLabel("Display Name", { exact: true });
  const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
  const finishRegistration = page.getByRole("button", { name: /^create account$/i });
  // Visibility queries are immediate; wait for the actual post-verification
  // branch before deciding whether this new account needs its profile form.
  await expect(display.or(approve).or(finishRegistration)).toBeVisible({ timeout: 120_000 });
  if (await display.isVisible()) {
    await display.fill(user.displayName);
    await page.getByRole("button", { name: /^continue$/i }).click();
  }
  await expect(approve.or(finishRegistration)).toBeVisible({ timeout: 120_000 });
  if (await finishRegistration.isVisible()) await finishRegistration.click();
  await approve.click({ timeout: 120_000 });
  await page.locator(".choose-new-identity").click();
  const words = page.locator(".onboarding-recovery-key-display .rk-word");
  await expect(words).toHaveCount(24, { timeout: 120_000 });
  const key = (await words.allTextContents()).map(value => value.trim()).join(" ");
  await enterSecretText(page, page.getByLabel("Re-enter the 24 words", { exact: true }), key);
  await page.locator(".onboarding-bind-identity").click();
  await page.locator(".onboarding-continue")
    .and(page.getByRole("button", { name: "Continue", exact: true }))
    .click({ timeout: 240_000 });
  await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
  const identity = await page.evaluate(() => JSON.parse(localStorage.getItem("inkson.config.v1")!).active_account);
  expect(identity.authority.principal_id).toMatch(/^ak:did_core:/);
  // Fixture labels follow the identity produced by the UI; no browser state is seeded.
  Object.assign(user, { id: identity.authority.principal_id, did: identity.resolution.did, deviceId: identity.device_id });
  return key;
}
