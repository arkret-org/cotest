import { expectComposerReadyBeforeDisconnect, submitOrdinaryComposerDraft } from "../../helpers/composer-handoff";
// Async daily standup workflow — three engineers post + cross-unblock
// Contract: e2e/scenarios/workflows/daily-standup.md
// Spec refs:
//   - models/strand-and-message.md §8 (reply / edit)
//
// Realistic story: Three engineers each post their Yesterday/Today/Blockers
// in a shared standup space. Lin replies to unblock Pat's PR review ask, and
// Pat edits the ETA on a reply (after realising EOD was wrong).

import { expect, test } from "../../helpers/arkret-test";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { stepShot } from "../../helpers/screenshots";
import { openDpopUserPage } from "../../helpers/users";

test.describe.configure({ mode: "serial" });

test.describe("workflow: async daily standup", () => {
  test("lin/pat/quincy each post standup; lin unblocks pat by reply; pat edits an ETA", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const encryptedSyncTimeout = 90_000;
    const [linFlow, patFlow, quincyFlow] = await Promise.all([
      openDpopUserPage(browser, request, "wf-standup-lin"),
      openDpopUserPage(browser, request, "wf-standup-pat"),
      openDpopUserPage(browser, request, "wf-standup-quincy"),
    ]);
    test.skip(
      !linFlow || !patFlow || !quincyFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!linFlow || !patFlow || !quincyFlow) {
      return;
    }
    const pat = patFlow.user;
    const quincy = quincyFlow.user;
    const linPage = linFlow.page;
    const patPage = patFlow.page;
    const quincyPage = quincyFlow.page;

    const linStandup = `[Standup] Yesterday: shipped onboarding. Today: code review. Blockers: none. ${stamp}`;
    const patStandup = `[Standup] Yesterday: kanban bug. Today: deploy fix. Blockers: need Lin's review on PR #88. ${stamp}`;
    const quincyStandup = `[Standup] Yesterday: design draft. Today: write tests. Blockers: ETA on test infra? ${stamp}`;
    const linUnblockPat = `Reviewing PR #88 now, ack in 30min. ${stamp}`;
    const linUnblockPatFixed = `Reviewing PR #88 now — actually ack in 1h, sorry. ${stamp}`;

    try {
      await Promise.all([
        grantInviteConsentArkret(
          request,
          patFlow.session.grantJwt,
          pat,
          linFlow.user.id,
        ),
        grantInviteConsentArkret(
          request,
          quincyFlow.session.grantJwt,
          quincy,
          linFlow.user.id,
        ),
      ]);
      // Phase A — standup space (today's edition).
      const realmId = await linPage.createRealm({
        title: `Team Daily ${stamp}`,
        summary: "Async standup channel",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [pat.id, quincy.id],
      });
      await Promise.all([
        patPage.acceptInvite(realmId),
        quincyPage.acceptInvite(realmId),
      ]);
      await linPage.grantRealmCapability(
        realmId,
        patFlow.session.accountId,
        "ak.message.create",
      );
      await linPage.grantRealmCapability(
        realmId,
        quincyFlow.session.accountId,
        "ak.message.create",
      );
      await Promise.all([
        patPage.gotoTimelineRealm(realmId),
        quincyPage.gotoTimelineRealm(realmId),
      ]);

      // Phase B — three standups land.
      await linPage.sendTimelineMessage(realmId, linStandup);
      await patPage.sendTimelineMessage(realmId, patStandup);
      await quincyPage.sendTimelineMessage(realmId, quincyStandup);

      for (const actor of [linPage, patPage, quincyPage]) {
        await actor.gotoTimelineRealm(realmId);
        for (const body of [linStandup, patStandup, quincyStandup]) {
          await expect(actor.page.locator(".message-list")).toContainText(
            body,
            {
              timeout: encryptedSyncTimeout,
            },
          );
        }
      }
      await stepShot(linPage.page, testInfo, "B-three-standups");

      // Phase C — Lin replies on Pat's standup to unblock the PR review.
      await linPage.gotoTimelineRealm(realmId);
      await expect(linPage.page.locator(".message-list")).toContainText(
        patStandup,
        {
          timeout: encryptedSyncTimeout,
        },
      );
      await linPage.clickTimelineReply(patStandup);
      await expect(linPage.page.locator(".chat-reply-banner")).toBeVisible();
      await linPage.sendTimelineMessage(realmId, linUnblockPat);
      await expect(linPage.timelineEvent(linUnblockPat)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await expect(
        linPage
          .timelineEvent(linUnblockPat)
          .locator(".chat-reply-indicator"),
      ).toBeVisible({ timeout: encryptedSyncTimeout });

      await patPage.gotoTimelineRealm(realmId);
      await expect(patPage.timelineEvent(linUnblockPat)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await stepShot(patPage.page, testInfo, "C-unblock-landed");

      // Phase D — Lin realises 30min is wrong and edits the reply.
      await linPage.gotoTimelineRealm(realmId);
      await expect(linPage.timelineEvent(linUnblockPat)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await linPage.clickTimelineEdit(linUnblockPat);
      await linPage.page
        .locator(".chat-edit-composer")
        .locator("textarea")
        .fill(linUnblockPatFixed);
      await linPage.page.locator(".chat-save-edit-button").click();
      await linPage.waitForTimelineEventSettled(
        linUnblockPatFixed,
        encryptedSyncTimeout,
      );
      await expect(linPage.page.locator(".chat-status")).toContainText(
        /Message updated/i,
      );
      await patPage.gotoTimelineRealm(realmId);
      await expect(patPage.timelineEvent(linUnblockPatFixed)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await stepShot(patPage.page, testInfo, "D-eta-corrected");
    } finally {
      await Promise.allSettled([
        quincyPage.close(),
        patPage.close(),
        linPage.close(),
      ]);
    }
  });

  test("E-standup.offline pat is offline mid-post; reconnect flushes the outbox", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const patFlow = await openDpopUserPage(
      browser,
      request,
      "wf-standup-offline-pat",
      { prepareMlsDevice: false },
    );
    test.skip(
      !patFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!patFlow) {
      return;
    }
    const patPage = patFlow.page;
    const context = patPage.page.context();
    const offlinePost = `[Standup] Today: offline post that flushes on reconnect. ${stamp}`;

    try {
      const realmId = await patPage.createRealm({
        title: `Offline standup ${stamp}`,
        summary: "Outbox + offline persistence",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      await patPage.gotoTimelineRealm(realmId);

      // Drop connectivity mid-post: navigator.onLine flips false and the
      // composer parks the send into the offline outbox instead of failing.
      await patPage.completeRecoveryKeySetupIfPrompted(30_000);
      await expectComposerReadyBeforeDisconnect(patPage.page);
      await context.setOffline(true);
      await expect
        .poll(
          async () =>
            patPage.page
              .locator(".chat-input")
              .isVisible()
              .catch(() => false),
          { timeout: 30_000 },
        )
        .toBeTruthy();
      await patPage.page.locator(".chat-input").fill(offlinePost);
      await submitOrdinaryComposerDraft(patPage.page, offlinePost);

      // The optimistic row stays visible but is marked queued-offline, and
      // the outbox banner surfaces the parked count.
      const queuedRow = patPage
        .timelineEvent(offlinePost)
        .locator(".message-send-status");
      await expect(queuedRow).toHaveClass(/\bis-queued-offline\b/, {
        timeout: 30_000,
      });
      const banner = patPage.page.locator(".chat-outbox-banner");
      await expect(banner).toBeVisible({ timeout: 30_000 });
      await expect(banner).toContainText(/offline/i);
      await expect(
        patPage.page.locator(".chat-outbox-count"),
      ).toContainText("1", { timeout: 30_000 });
      await stepShot(patPage.page, testInfo, "offline-A-queued");

      // Reconnect: the drain effect flushes the queue; the message settles
      // (send-status clears) and the banner disappears.
      await context.setOffline(false);
      await patPage.waitForTimelineEventSettled(offlinePost);
      await expect(
        patPage.page.locator(".chat-outbox-banner"),
      ).toHaveCount(0, { timeout: 60_000 });
      // Reopen the timeline after acknowledgement to verify the durable row.
      await patPage.gotoTimelineRealm(realmId);
      await patPage.waitForTimelineEventSettled(offlinePost);
      await stepShot(patPage.page, testInfo, "offline-B-flushed");
    } finally {
      await context.setOffline(false).catch(() => {});
      await patPage.close();
    }
  });

  test("E-standup.redact lin redacts their own standup after spotting a wrong template", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const linFlow = await openDpopUserPage(browser, request, "wf-standup-redact-lin");
    test.skip(
      !linFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!linFlow) {
      return;
    }
    const linPage = linFlow.page;
    const wrongTemplate = `[Standup] WRONG TEMPLATE leaked draft ${stamp}`;

    try {
      const realmId = await linPage.createRealm({
        title: `Self-redact standup ${stamp}`,
        summary: "Lin redacts their own standup",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      await linPage.sendTimelineMessage(realmId, wrongTemplate);

      // Lin spots the wrong template and redacts their own message. The
      // sender-side tombstone replaces the body in place. (Cross-user
      // receiver tombstone fold is covered by messaging/triad redaction.)
      await linPage.clickTimelineRedact(wrongTemplate);
      await linPage.page.locator(".chat-confirm-redact-button").click();

      await expect(
        linPage.page.locator(".chat-redacted-tombstone"),
      ).toBeVisible({ timeout: 30_000 });
      await expect(linPage.page.locator(".message-list")).not.toContainText(
        wrongTemplate,
        { timeout: 30_000 },
      );
      await stepShot(linPage.page, testInfo, "redact-tombstone");
    } finally {
      await linPage.close();
    }
  });
});
