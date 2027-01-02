// Team onboarding workflow — Mei welcomes new hire Yuki
// Contract: e2e/scenarios/workflows/team-onboarding.md
// Spec refs:
//   - models/realm-and-space.md §2-§3 (Space + Join Policy)
//   - models/strand-and-message.md §8 (reply/edit)
//
// Realistic story: Manager Mei creates a welcome space, seeds Yuki, exchanges
// a reply + edit timeline thread, and wraps the day with a short reply.
// Kept timeline-only to stay aligned with feature surface that's solid;
// kanban-driven onboarding tasks live in workflows/kanban-week.

import { expect, test } from "../../helpers/arkret-test";
import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { decodeIngressEvents } from "../../helpers/event-ingress";
import { stepShot } from "../../helpers/screenshots";
import { openDpopUserPage } from "../../helpers/users";

test.describe.configure({ mode: "serial" });

test.describe("workflow: team onboarding", () => {
  test("mei seeds yuki into welcome space, exchanges reply + edit + wrap-up", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(480_000);
    const stamp = Date.now();
    const [meiFlow, yukiFlow] = await Promise.all([
      openDpopUserPage(browser, request, "wf-onboard-mei"),
      openDpopUserPage(browser, request, "wf-onboard-yuki"),
    ]);
    test.skip(
      !meiFlow || !yukiFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow || !yukiFlow) {
      return;
    }
    const yuki = yukiFlow.user;
    const meiPage = meiFlow.page;
    const yukiPage = yukiFlow.page;

    const welcome = `Hi Yuki, welcome aboard! Ping me if anything blocks you. ${stamp}`;
    const welcomeEdited = `${welcome} (Onboarding hub: https://corp.example/onboarding)`;
    const yukiThanks = `Thanks Mei — happy to be here. ${stamp}`;
    const wrap = `Great progress today — see you tomorrow ${stamp}`;
    const yukiWrap = `Will do, see you tomorrow! ${stamp}`;

    try {
      // Phase A — welcome space + seed invite.
      const realmId = await meiPage.createRealmWithDiscussion({
        title: `Welcome to the team ${stamp}`,
        summary: "Day-1 onboarding hub",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [yuki.id],
      });
      await yukiPage.acceptInvite(realmId);
      await meiPage.grantRealmCapability(
        realmId,
        yukiFlow.session.accountId,
        "ak.message.create",
      );
      await meiPage.sendTimelineMessage(realmId, welcome);
      await stepShot(meiPage.page, testInfo, "A-welcome");

      // Phase B — Yuki picks up the welcome and replies.
      await yukiPage.gotoTimelineRealm(realmId);
      await expect(yukiPage.page.locator(".message-list")).toContainText(
        welcome,
        {
          timeout: 30_000,
        },
      );
      await yukiPage.clickTimelineReply(welcome);
      await expect(
        yukiPage.page.locator(".chat-reply-banner"),
      ).toBeVisible();
      await yukiPage.sendTimelineMessage(realmId, yukiThanks);
      await expect(yukiPage.timelineEvent(yukiThanks)).toBeVisible({
        timeout: 30_000,
      });
      await expect(
        yukiPage.timelineEvent(yukiThanks).locator(".chat-reply-indicator"),
      ).toBeVisible({ timeout: 30_000 });
      await stepShot(yukiPage.page, testInfo, "B-yuki-replied");

      // Phase C — Mei edits the welcome in place; Yuki sees the patched copy.
      await meiPage.gotoTimelineRealm(realmId);
      await expect(meiPage.timelineEvent(welcome)).toBeVisible({
        timeout: 30_000,
      });
      await meiPage.clickTimelineEdit(welcome);
      await meiPage.page
        .locator(".chat-edit-composer")
        .locator("textarea")
        .fill(welcomeEdited);
      await meiPage.page.locator(".chat-save-edit-button").click();
      await meiPage.waitForTimelineEventSettled(welcomeEdited);
      await expect(meiPage.page.locator(".chat-status")).toContainText(
        /Message updated/i,
      );
      await yukiPage.gotoTimelineRealm(realmId);
      await expect(yukiPage.timelineEvent(welcomeEdited)).toBeVisible({
        timeout: 30_000,
      });
      await stepShot(meiPage.page, testInfo, "C-welcome-edited");

      // Phase D — close the day with a small back-and-forth.
      await meiPage.sendTimelineMessage(realmId, wrap);
      await yukiPage.gotoTimelineRealm(realmId);
      await expect(yukiPage.timelineEvent(wrap)).toBeVisible({
        timeout: 30_000,
      });
      await yukiPage.sendTimelineMessage(realmId, yukiWrap);
      await meiPage.gotoTimelineRealm(realmId);
      await expect(meiPage.timelineEvent(yukiWrap)).toBeVisible({
        timeout: 30_000,
      });
      await stepShot(meiPage.page, testInfo, "D-wrap-up");
    } finally {
      await Promise.allSettled([yukiPage.close(), meiPage.close()]);
    }
  });

  test("E-onboarding.1 mei pins the welcome message so yuki keeps seeing it at the top", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const [meiFlow, yukiFlow] = await Promise.all([
      openDpopUserPage(browser, request, "wf-onboard-pin-mei"),
      openDpopUserPage(browser, request, "wf-onboard-pin-yuki"),
    ]);
    test.skip(
      !meiFlow || !yukiFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow || !yukiFlow) {
      return;
    }
    const yuki = yukiFlow.user;
    const meiPage = meiFlow.page;
    const yukiPage = yukiFlow.page;
    const welcome = `Pinned welcome — read me first, Yuki! ${stamp}`;

    try {
      const realmId = await meiPage.createRealmWithDiscussion({
        title: `Pinned welcome space ${stamp}`,
        summary: "Day-1 onboarding hub with a pinned welcome",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [yuki.id],
      });
      await yukiPage.acceptInvite(realmId);
      // Realm membership and even Realm ownership are not implicit action
      // bundles (capabilities.md §3.2). Pinning is the registered medium-risk
      // `ak.pin.add` action, so establish Mei's authority explicitly before
      // driving the shared-pin UI.
      await meiPage.grantRealmCapability(realmId, meiFlow.session.accountId, "ak.pin.add");
      await meiPage.sendTimelineMessage(realmId, welcome);

      // Mei pins the welcome via the message context menu. The
      // pinned-message bar at the top of the feed then surfaces it. Spec:
      // models/pins.md (`ak.pin.add` shared event).
      const meiMessage = meiPage.timelineEvent(welcome);
      await expect(meiMessage).toBeVisible({ timeout: 30_000 });
      await meiMessage.hover();
      await meiMessage.locator(".chat-message-menu-button").click();
      const pinButton = meiMessage.locator(".message-shared-pin-button");
      await expect(pinButton).toBeVisible({ timeout: 30_000 });
      await pinButton.click();
      // Plaintext Chats review the optional note before publishing the shared pin.
      const review = meiMessage.locator(".chat-pin-note-review");
      await expect(review).toBeVisible();
      const [published] = await Promise.all([
        meiPage.page.waitForResponse(response => response.request().method() === "POST"
          && new URL(response.url()).pathname === "/_arkret/self/events"
          && decodeIngressEvents(response.request().postData()).some(event => event.kind === "ak.pin.add"),
          { timeout: 90_000 }),
        review.getByRole("button", { name: "Share pin", exact: true }).click(),
      ]);
      expect(published.ok()).toBe(true);
      const pin = decodeIngressEvents(published.request().postData()).find(event => event.kind === "ak.pin.add")!;
      expect(pin.scope_ref).toEqual({ kind: "realm", realm_id: realmId });
      const outcome = await published.json();
      expect(outcome.status).toBe("committed");
      assertAuthoritySubmitOutcome(outcome, pin, "Mei's shared welcome pin");

      const meiPinnedBar = meiPage.page.locator(".pinned-bar");
      await expect(meiPinnedBar.locator(".pinned-bar-item")).toContainText(
        welcome.slice(0, 40),
        { timeout: 30_000 },
      );
      await stepShot(meiPage.page, testInfo, "E1-mei-pinned");

      // Yuki keeps seeing the welcome at the top: the shared pin projects
      // into Yuki's pinned bar once the `ak.pin.add` event syncs.
      await yukiPage.gotoTimelineRealm(realmId);
      await expect(yukiPage.page.locator(".message-list")).toContainText(
        welcome,
        {
          timeout: 30_000,
        },
      );
      const yukiPinnedItem = yukiPage.page
        .locator(".pinned-bar")
        .locator(".pinned-bar-item");
      await expect(yukiPinnedItem).toContainText(welcome.slice(0, 40), {
        timeout: 60_000,
      });
      await stepShot(yukiPage.page, testInfo, "E1-yuki-sees-pin");
    } finally {
      await Promise.allSettled([yukiPage.close(), meiPage.close()]);
    }
  });

  test("E-onboarding.2 mei edits welcome twice; write-status reflects revision count", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const meiFlow = await openDpopUserPage(
      browser,
      request,
      "wf-onboard-rev-mei",
    );
    test.skip(
      !meiFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow) {
      return;
    }
    const meiPage = meiFlow.page;
    const welcome = `Welcome v1 ${stamp}`;
    const welcomeV2 = `Welcome v2 — added onboarding hub ${stamp}`;
    const welcomeV3 = `Welcome v3 — added benefits portal ${stamp}`;

    try {
      const realmId = await meiPage.createRealmWithDiscussion({
        title: `Revision counter space ${stamp}`,
        summary: "Edit the welcome twice; assert the numeric write-status",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      await meiPage.sendTimelineMessage(realmId, welcome);

      // First edit -> revision count 1.
      await meiPage.clickTimelineEdit(welcome);
      await meiPage.page
        .locator(".chat-edit-composer")
        .locator("textarea")
        .fill(welcomeV2);
      await meiPage.page.locator(".chat-save-edit-button").click();
      await meiPage.waitForTimelineEventSettled(welcomeV2);
      const afterFirst = meiPage
        .timelineEvent(welcomeV2)
        .locator(".message-write-status");
      await expect(afterFirst).toBeVisible({ timeout: 30_000 });
      await expect(afterFirst).toHaveText(/\(1\)$/);

      // Second edit -> revision count 2.
      await meiPage.clickTimelineEdit(welcomeV2);
      await meiPage.page
        .locator(".chat-edit-composer")
        .locator("textarea")
        .fill(welcomeV3);
      await meiPage.page.locator(".chat-save-edit-button").click();
      await meiPage.waitForTimelineEventSettled(welcomeV3);
      const afterSecond = meiPage
        .timelineEvent(welcomeV3)
        .locator(".message-write-status");
      await expect(afterSecond).toBeVisible({ timeout: 30_000 });
      await expect(afterSecond).toHaveText(/\(2\)$/);
      await expect(afterSecond).toContainText("2");
      await stepShot(meiPage.page, testInfo, "E2-revision-count");
    } finally {
      await meiPage.close();
    }
  });
});
