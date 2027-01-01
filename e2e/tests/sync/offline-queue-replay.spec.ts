import { expectComposerReadyBeforeDisconnect, submitOrdinaryComposerDraft } from "../../helpers/composer-handoff";
// Offline queue replay
// Contract: e2e/scenarios/sync/offline-queue-replay.md

import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";

import {
  createSharedRealmViaApi,
  listRealmEventsViaApi,
} from "../../helpers/api";
import {
  assertJointStackNotRequired,
  issueUserSession,
  openDpopUserPage,
  openUserPage,
  type JointUser,
  type JointUserPage,
} from "../../helpers/users";

test.describe.configure({ mode: "serial" });

test.describe("offline queue replay", () => {
  test("offline compose is queued locally and flushed after reconnect", async ({
    browser,
    request,
  }) => {
    const fixture = await createOfflineFixture(browser, request, "queue-replay");
    if (!fixture) {
      assertJointStackNotRequired("offline queue browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    try {
      await fixture.bobPage.completeRecoveryKeySetupIfPrompted(30_000);
      await expectComposerReadyBeforeDisconnect(fixture.bobPage.page);
      await fixture.bobPage.page.context().setOffline(true);
      const stamp = Date.now();
      const bodies = [`first offline replay ${stamp}`, `second offline replay ${stamp}`];
      for (const body of bodies) {
        await composeMessage(fixture.bobPage, body);
        await expect(fixture.bobPage.timelineEvent(body).locator(".message-send-status"))
          .toHaveClass(/\bis-queued-offline\b/, { timeout: 30_000 });
      }
      const page = fixture.bobPage.page;
      await expect(page.locator(".chat-message .message-send-status.is-queued-offline")).toHaveCount(2);
      await expect(page.locator(".chat-outbox-banner, .chat-outbox-count")).toHaveCount(0);
      const offline = JSON.stringify(
        await listRealmEventsViaApi(request, fixture.aliceToken, fixture.realmId),
      );
      for (const body of bodies) expect(offline).not.toContain(body);

      await page.context().setOffline(false);
      await fixture.bobPage.gotoTimelineRealm(fixture.realmId);
      for (const body of bodies) {
        await fixture.bobPage.waitForTimelineEventSettled(body, 60_000);
        await expect(fixture.bobPage.timelineEvent(body)).toHaveCount(1);
      }
      await expect(page.locator(".chat-outbox-banner, .chat-outbox-count")).toHaveCount(0);
      const accepted = JSON.stringify(
        await listRealmEventsViaApi(request, fixture.aliceToken, fixture.realmId),
      );
      for (const body of bodies) expect(accepted).toContain(body);
    } finally {
      await fixture.bobPage.page.context().setOffline(false).catch(() => undefined);
      await closeFixture(fixture);
    }
  });
});

type OfflineFixture = {
  alice: JointUser;
  bob: JointUser;
  aliceToken: string;
  bobToken: string;
  alicePage: JointUserPage;
  bobPage: JointUserPage;
  realmId: string;
};

async function createOfflineFixture(
  browser: Parameters<typeof openUserPage>[0],
  request: APIRequestContext,
  label: string,
): Promise<OfflineFixture | undefined> {
  const stamp = Date.now();
  const [aliceFlow, bobFlow] = await Promise.all([
    openDpopUserPage(browser, request, `offline-${label}-alice-${stamp}`, {
      prepareMlsDevice: false,
    }),
    openDpopUserPage(browser, request, `offline-${label}-bob-${stamp}`, {
      prepareMlsDevice: false,
    }),
  ]);
  if (!aliceFlow || !bobFlow) {
    await Promise.allSettled([aliceFlow?.page.close(), bobFlow?.page.close()]);
    return undefined;
  }
  const alice = aliceFlow.user;
  const bob = bobFlow.user;
  const [aliceToken, bobToken] = await Promise.all([
    issueUserSession(request, alice),
    issueUserSession(request, bob),
  ]);
  const realmId = await createSharedRealmViaApi(
    request,
    alice,
    aliceToken,
    bob,
    {
      title: `offline queue ${label} ${stamp}`,
      historyAccess: "all_history_for_current_members",
    },
  );
  const alicePage = aliceFlow.page;
  const bobPage = bobFlow.page;
  await Promise.all([alicePage.gotoTimelineRealm(realmId), bobPage.gotoTimelineRealm(realmId)]);
  return { alice, bob, aliceToken, bobToken, alicePage, bobPage, realmId };
}

async function composeMessage(userPage: JointUserPage, body: string) {
  await userPage.page.locator(".chat-input").fill(body);
  await submitOrdinaryComposerDraft(userPage.page, body);
}

async function closeFixture(fixture: OfflineFixture) {
  await Promise.allSettled([fixture.bobPage.close(), fixture.alicePage.close()]);
}
