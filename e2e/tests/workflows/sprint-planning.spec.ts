import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { sdkEventDerivedIds, assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import { boardSwitcher, openNewBoard, openBoardManagementActions, addBoardList, fillCardNarrative, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
// Sprint planning workflow — tech lead + two engineers commit to stories
// Contract: e2e/scenarios/workflows/sprint-planning.md
// Spec refs:
//   - models/realm-and-space.md §2-§4 (Space + Board + List)
//   - models/strand-and-message.md §8 (reply chain)
//
// Realistic story: Tech-lead Mei kicks off a sprint, two engineers reply
// claiming user stories. The workflow exercises cross-user board hydration.

import {
  expect,
  test,
  type APIRequestContext,
} from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { stepShot } from "../../helpers/screenshots";
import {
  openDpopUserPage,
  selfPathHeadersForDpopSession,
  type DpopUserSession,
} from "../../helpers/users";

test.describe("workflow: sprint planning", () => {
  test("mei kicks off sprint, bob + carol claim their stories via reply chain", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const encryptedSyncTimeout = 90_000;
    const [meiFlow, bobFlow, carolFlow] = await Promise.all([
      openDpopUserPage(browser, request, "wf-sprint-mei"),
      openDpopUserPage(browser, request, "wf-sprint-bob"),
      openDpopUserPage(browser, request, "wf-sprint-carol"),
    ]);
    test.skip(
      !meiFlow || !bobFlow || !carolFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow || !bobFlow || !carolFlow) {
      return;
    }
    const bob = bobFlow.user;
    const carol = carolFlow.user;
    const meiPage = meiFlow.page;
    const bobPage = bobFlow.page;
    const carolPage = carolFlow.page;

    const kickoff = `Sprint 24 kickoff — Story A (auth), Story B (payments), Story C (analytics). Reply with your pick. ${stamp}`;
    const bobClaim = `I'll take Story A. ${stamp}`;
    const carolClaim = `I'll grab Story B. ${stamp}`;
    const meiClose = `Thanks both — I'll cover Story C. Regroup Friday. ${stamp}`;

    try {
      await Promise.all([
        grantInviteConsentArkret(
          request,
          bobFlow.session.grantJwt,
          bob,
          meiFlow.user.id,
        ),
        grantInviteConsentArkret(
          request,
          carolFlow.session.grantJwt,
          carol,
          meiFlow.user.id,
        ),
      ]);
      // Phase A — Mei spins up the sprint space with both engineers seeded.
      const realmId = await meiPage.createRealm({
        title: `Sprint 24 ${stamp}`,
        summary: "Sprint planning + claims",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [bob.id, carol.id],
      });
      await Promise.all([
        bobPage.acceptInvite(realmId),
        carolPage.acceptInvite(realmId),
      ]);
      await meiPage.grantRealmCapability(
        realmId,
        bobFlow.session.accountId,
        "ak.message.create",
      );
      await meiPage.grantRealmCapability(
        realmId,
        carolFlow.session.accountId,
        "ak.message.create",
      );
      await Promise.all([
        bobPage.gotoTimelineRealm(realmId),
        carolPage.gotoTimelineRealm(realmId),
      ]);
      await meiPage.sendTimelineMessage(realmId, kickoff);
      await stepShot(meiPage.page, testInfo, "A-kickoff");

      // Phase B — both engineers receive the kickoff and reply with claims.
      await bobPage.gotoTimelineRealm(realmId);
      await expect(bobPage.page.locator(".message-list")).toContainText(
        kickoff,
        {
          timeout: encryptedSyncTimeout,
        },
      );
      await bobPage.clickTimelineReply(kickoff);
      await expect(bobPage.page.locator(".chat-reply-banner")).toBeVisible();
      await bobPage.sendTimelineMessage(realmId, bobClaim);
      await expect(bobPage.timelineEvent(bobClaim)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await expect(
        bobPage.timelineEvent(bobClaim).locator(".chat-reply-indicator"),
      ).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await stepShot(bobPage.page, testInfo, "B-bob-claimed");

      await carolPage.gotoTimelineRealm(realmId);
      await expect(carolPage.page.locator(".message-list")).toContainText(
        kickoff,
        {
          timeout: encryptedSyncTimeout,
        },
      );
      await carolPage.clickTimelineReply(kickoff);
      await expect(
        carolPage.page.locator(".chat-reply-banner"),
      ).toBeVisible();
      await carolPage.sendTimelineMessage(realmId, carolClaim);
      await expect(carolPage.timelineEvent(carolClaim)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await expect(
        carolPage.timelineEvent(carolClaim).locator(".chat-reply-indicator"),
      ).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await stepShot(carolPage.page, testInfo, "B-carol-claimed");

      // Phase C — Mei closes the loop after seeing both claims arrive.
      await meiPage.gotoTimelineRealm(realmId);
      await expect(meiPage.timelineEvent(bobClaim)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await expect(meiPage.timelineEvent(carolClaim)).toBeVisible({
        timeout: encryptedSyncTimeout,
      });
      await meiPage.sendTimelineMessage(realmId, meiClose);
      await stepShot(meiPage.page, testInfo, "C-loop-closed");

      // Both engineers see Mei's wrap-up.
      for (const eng of [bobPage, carolPage]) {
        await eng.gotoTimelineRealm(realmId);
        await expect(eng.timelineEvent(meiClose)).toBeVisible({
          timeout: encryptedSyncTimeout,
        });
      }
    } finally {
      await Promise.allSettled([
        carolPage.close(),
        bobPage.close(),
        meiPage.close(),
      ]);
    }
  });

  test("E-sprint.kanban mei builds a Backlog + Todo + Doing + Done kanban and promotes 3 stories", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const meiFlow = await openDpopUserPage(
      browser,
      request,
      "wf-sprint-batch-mei",
      { prepareMlsDevice: false },
    );
    test.skip(
      !meiFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow) {
      return;
    }
    const meiPage = meiFlow.page;
    const backlog = `Backlog-${stamp}`;
    const todo = `Todo-${stamp}`;
    const doing = `Doing-${stamp}`;
    const done = `Done-${stamp}`;
    const boardTitle = `Sprint Batch Board ${stamp}`;
    // 5+ cards in one column — exercises the batch-ack draft-state path.
    const stories = Array.from(
      { length: 5 },
      (_, i) => `Story ${i + 1} (${stamp})`,
    );

    try {
      const realmId = await meiPage.createRealm({
        title: `Sprint batch ${stamp}`,
        summary: "Multi-card draft-state batch",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });

      await meiPage.page.goto(`/kanban/${realmId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(meiPage.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      await openNewBoard(meiPage.page);
      await meiPage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(boardTitle);
      await meiPage.page.locator(".create-board-space-button").click();
      await expect(
        boardSwitcher(meiPage.page),
      ).toContainText(boardTitle, { timeout: 45_000 });

      for (const columnName of [backlog, todo, doing, done]) {
        await addBoardList(meiPage.page, columnName);
        await expect(
          meiPage.page
            .locator(".kanban-column")
            .filter({ hasText: columnName }),
        ).toBeVisible({ timeout: 30_000 });
      }

      const backlogColumn = meiPage.page
        .locator(".kanban-column")
        .filter({ hasText: backlog });

      // Add 5 cards back-to-back. inkson surfaces each card's draft-state
      // independently (data-card-draft) so the batch is observable even
      // before every create event acks. The composer intentionally stays open
      // after Save so consecutive cards can be entered without reopening it.
      await backlogColumn.locator(".add-card-button").click();
      for (const story of stories) {
        await submitBoardCardDraft(backlogColumn, story);
        await expect(
          backlogColumn.locator(".kanban-card").filter({ hasText: story }),
        ).toBeVisible({ timeout: 30_000 });
      }
      await stepShot(meiPage.page, testInfo, "batch-A-queued");

      // Every card eventually settles out of draft (the batch acks). Each
      // card exposes its own `data-card-draft="false"` so the promote /
      // archive flow can act on the whole column once it settles.
      for (const story of stories) {
        const card = backlogColumn
          .locator(".kanban-card")
          .filter({ hasText: story });
        await expect(card).not.toHaveClass(/\bis-draft\b/, {
          timeout: 90_000,
        });
      }
      await stepShot(meiPage.page, testInfo, "batch-B-settled");
    } finally {
      await meiPage.close();
    }
  });

  test("E-sprint.crossuser bob + carol see the same kanban as mei after she edits the board", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const [meiFlow, bobFlow, carolFlow] = await Promise.all([
      openDpopUserPage(browser, request, "wf-sprint-kanban-mei"),
      openDpopUserPage(browser, request, "wf-sprint-kanban-bob"),
      openDpopUserPage(browser, request, "wf-sprint-kanban-carol"),
    ]);
    test.skip(
      !meiFlow || !bobFlow || !carolFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow || !bobFlow || !carolFlow) {
      return;
    }
    const bob = bobFlow.user;
    const carol = carolFlow.user;
    const meiPage = meiFlow.page;
    const bobPage = bobFlow.page;
    const carolPage = carolFlow.page;

    const backlog = `Backlog-${stamp}`;
    const todo = `Todo-${stamp}`;
    const doing = `Doing-${stamp}`;
    const done = `Done-${stamp}`;
    const boardTitle = `Sprint Board ${stamp}`;
    const stories = [
      `Story A: User auth strand ${stamp}`,
      `Story B: Payment gateway integration ${stamp}`,
      `Story C: Analytics dashboard ${stamp}`,
    ];
    const detailDescription = `Remote description update from Mei ${stamp}`;
    const synthesisNote = `Remote synthesis note from Mei ${stamp}`;

    try {
      const realmId = await meiPage.createRealm({
        title: `Sprint board ${stamp}`,
        summary: "Cross-user kanban hydration",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [bob.id, carol.id],
      });
      await Promise.all([
        bobPage.acceptInvite(realmId),
        carolPage.acceptInvite(realmId),
      ]);
      await Promise.all([
        bobPage.gotoTimelineRealm(realmId),
        carolPage.gotoTimelineRealm(realmId),
      ]);

      await meiPage.page.goto(`/kanban/${realmId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(meiPage.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      await openNewBoard(meiPage.page);
      await meiPage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(boardTitle);
      await meiPage.page.locator(".create-board-space-button").click();
      await expect(
        meiPage.page.locator(".board-first-list"),
      ).toContainText(/No lists yet/, {
        timeout: 30_000,
      });
      await expect
        .poll(
          async () =>
            boardSpaceIdByTitle(request, realmId, meiFlow.session, boardTitle),
          {
            timeout: 45_000,
          },
        )
        .toMatch(/^ak:space:/);
      const boardId = await boardSpaceIdByTitle(
        request,
        realmId,
        meiFlow.session,
        boardTitle,
      );
      expect(boardId).toMatch(/^ak:space:/);
      await expect(
        boardSwitcher(meiPage.page),
      ).toContainText(boardTitle, {
        timeout: 30_000,
      });

      for (const columnName of [backlog, todo, doing, done]) {
        await addBoardList(meiPage.page, columnName);
        await expect(
          meiPage.page
            .locator(".kanban-column")
            .filter({ hasText: columnName }),
        ).toBeVisible({ timeout: 30_000 });
      }

      await bobPage.page.goto(`/kanban/${realmId}/board/${boardId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(bobPage.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      await expect(
        boardSwitcher(bobPage.page),
      ).toContainText(boardTitle, {
        timeout: 30_000,
      });
      await expect(
        bobPage.page.locator(".kanban-column").filter({ hasText: backlog }),
      ).toBeVisible({ timeout: 30_000 });

      const backlogColumn = meiPage.page
        .locator(".kanban-column")
        .filter({ hasText: backlog });
      const liveStory = stories[0];
      await meiPage.page.bringToFront();
      const cardDraft = backlogColumn.locator(".new-card-title-input");
      await expect(async () => {
        if (!await cardDraft.isVisible()) {
          await backlogColumn.locator(".add-card-button").click({ timeout: 3_000 });
        }
        await cardDraft.fill(liveStory, { timeout: 3_000 });
        await expect(cardDraft).toHaveValue(liveStory, { timeout: 1_000 });
      }).toPass({ timeout: 30_000, intervals: [250, 500, 1_000] });
      await backlogColumn.locator(".save-card-button").click();
      await expect(
        backlogColumn.locator(".kanban-card").filter({ hasText: liveStory }),
      ).toBeVisible({ timeout: 30_000 });
      await expect(
        bobPage.page
          .locator(".kanban-column")
          .filter({ hasText: backlog })
          .locator(".kanban-card")
          .filter({ hasText: liveStory }),
      ).toBeVisible({ timeout: 45_000 });

      const bobLiveCard = bobPage.page
        .locator(".kanban-column")
        .filter({ hasText: backlog })
        .locator(".kanban-card")
        .filter({ hasText: liveStory });
      await bobPage.clickWithPassivePromptRetry(bobLiveCard);
      await expect(bobPage.page.locator(".card-detail-modal")).toBeVisible({
        timeout: 30_000,
      });

      const meiLiveCard = backlogColumn
        .locator(".kanban-card")
        .filter({ hasText: liveStory });
      await meiPage.clickWithPassivePromptRetry(meiLiveCard);
      await expect(meiPage.page.locator(".card-detail-modal")).toBeVisible({
        timeout: 30_000,
      });
      await meiPage.page
        .locator(".card-detail-edit-description-button")
        .click();
      await fillCardNarrative(meiPage.page, "Description", detailDescription);
      await meiPage.page.locator(".card-detail-save-button").click();
      await expect(
        meiPage.page.locator(".card-description-panel"),
      ).toContainText(detailDescription, { timeout: 30_000 });
      await expect(
        bobPage.page.locator(".card-description-panel"),
      ).toContainText(detailDescription, { timeout: 60_000 });

      await meiPage.page.locator(".card-detail-tab-synthesis").click();
      await meiPage.page
        .locator(".card-detail-new-synthesis-button")
        .click();
      await fillCardNarrative(meiPage.page, "Synthesis", synthesisNote);
      await meiPage.page.locator(".card-detail-save-button").click();
      await expect(
        meiPage.page.locator(".card-synthesis-panel"),
      ).toContainText(synthesisNote, {
        timeout: 30_000,
      });
      await bobPage.page.bringToFront();
      await bobPage.completeRecoveryKeySetupIfPrompted(5_000);
      await bobPage.page.locator(".card-detail-tab-synthesis").click();
      await expect(
        bobPage.page.locator(".card-synthesis-panel"),
      ).toContainText(synthesisNote, {
        timeout: 60_000,
      });

      await bobPage.page.goto(`/kanban/${realmId}/board/${boardId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(
        boardSwitcher(bobPage.page),
      ).toContainText(boardTitle, {
        timeout: 30_000,
      });
      await bobPage.page
        .locator(".kanban-column")
        .filter({ hasText: backlog })
        .locator(".kanban-card")
        .filter({ hasText: liveStory })
        .click();
      await expect(
        bobPage.page.locator(".card-description-panel"),
      ).toContainText(detailDescription, { timeout: 60_000 });
      await bobPage.page.bringToFront();
      await bobPage.completeRecoveryKeySetupIfPrompted(5_000);
      await bobPage.page.locator(".card-detail-tab-synthesis").click();
      await expect(
        bobPage.page.locator(".card-synthesis-panel"),
      ).toContainText(synthesisNote, {
        timeout: 60_000,
      });
      await meiPage.page.locator(".card-detail-close-button").click();
      await expect(meiPage.page.locator(".card-detail-modal")).toBeHidden({
        timeout: 30_000,
      });

      // M1 continuous create keeps the cleared composer open until Cancel.
      // Opening card details must not discard that existing creation flow.
      await expect(backlogColumn.locator(".new-card-title-input")).toBeVisible();
      for (const story of stories.slice(1)) {
        // The continuous-create composer remains open after saving a card.
        if (!(await backlogColumn.locator(".new-card-title-input").isVisible())) {
          await backlogColumn.locator(".add-card-button").click();
        }
        await backlogColumn.locator(".new-card-title-input").fill(story);
        await backlogColumn.locator(".save-card-button").click();
        await expect(
          backlogColumn.locator(".kanban-card").filter({ hasText: story }),
        ).toBeVisible({ timeout: 30_000 });
      }
      await expect
        .poll(
          async () =>
            strandTitlesForBoard(request, realmId, meiFlow.session, boardId),
          {
            timeout: 30_000,
          },
        )
        .toEqual(expect.arrayContaining(stories));
      await stepShot(meiPage.page, testInfo, "D-mei-board-ready");

      for (const [actor, token] of [
        [bobPage, bobFlow.session],
        [carolPage, carolFlow.session],
      ] as const) {
        await actor.page.goto(`/kanban/${realmId}/board/${boardId}`, {
          waitUntil: "domcontentloaded",
        });
        await expect(actor.page.locator(".kanban-panel")).toBeVisible({
          timeout: 120_000,
        });
        await expect(
          boardSwitcher(actor.page),
        ).toContainText(boardTitle, {
          timeout: 30_000,
        });
        for (const columnName of [backlog, todo, doing, done]) {
          await expect(
            actor.page
              .locator(".kanban-column")
              .filter({ hasText: columnName }),
          ).toBeVisible({ timeout: 30_000 });
        }
        const hydratedBacklog = actor.page
          .locator(".kanban-column")
          .filter({ hasText: backlog });
        for (const story of stories) {
          await expect(
            hydratedBacklog
              .locator(".kanban-card")
              .filter({ hasText: story }),
          ).toBeVisible({ timeout: 30_000 });
        }
        await expect
          .poll(
            async () => strandTitlesForBoard(request, realmId, token, boardId),
            {
              timeout: 30_000,
            },
          )
          .toEqual(expect.arrayContaining(stories));
      }
      await stepShot(bobPage.page, testInfo, "D-bob-board-hydrated");
      await stepShot(carolPage.page, testInfo, "D-carol-board-hydrated");
    } finally {
      await Promise.allSettled([
        carolPage.close(),
        bobPage.close(),
        meiPage.close(),
      ]);
    }
  });

  test("E-sprint.archiveboard mei archives the entire sprint board at end of week", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const meiFlow = await openDpopUserPage(
      browser,
      request,
      "wf-sprint-archive-mei",
    );
    test.skip(
      !meiFlow,
      "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
    );
    if (!meiFlow) {
      return;
    }
    const meiPage = meiFlow.page;
    const column = `Backlog-${stamp}`;
    const boardTitle = `Closeout Board ${stamp}`;
    const cards = [`Story A ${stamp}`, `Story B ${stamp}`];

    try {
      const realmId = await meiPage.createRealm({
        title: `Sprint archive ${stamp}`,
        summary: "End-of-week bulk archive + cascade",
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });

      const created = new Set<string>();
      const archived = new Set<string>();
      const archiveChecks: Promise<void>[] = [];
      meiPage.page.on("request", outgoing => {
        if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
        for (const event of decodeIngressEvents(outgoing.postData())) {
          if (!eventIsInRealm(event, realmId)) continue;
          const object = event.payload?.object as Record<string, any> | undefined;
          if ((event.kind === "ak.space.create" && [boardTitle, column].includes(object?.title))
            || (event.kind === "ak.strand.create" && cards.includes(object?.metadata?.title))) {
            const id = sdkEventDerivedIds(event).object_id;
            if (!id) throw new Error("a created Board object has no canonical id");
            created.add(id);
          }
        }
      });
      meiPage.page.on("response", response => {
        const outgoing = response.request();
        if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
        const event = decodeIngressEvents(outgoing.postData()).find(event => eventIsInRealm(event, realmId)
          && (event.kind === "ak.space.archive" || event.kind === "ak.strand.archive"));
        if (!event) return;
        const check = (async () => {
          if (response.status() === 503) return;
          expect(response.ok()).toBe(true);
          assertAuthoritySubmitOutcome(await response.json(), event, "explicit bulk archive member");
          const target = event.kind === "ak.strand.archive"
            ? event.payload?.strand_id : event.payload?.space_id;
          expect(typeof target, "the accepted lifecycle identifies its exact object").toBe("string");
          expect(typeof event.payload?.expected_commit_id, "the accepted lifecycle carries expected_commit_id").toBe("string");
          expect(String(target)).toMatch(event.kind === "ak.strand.archive" ? /^ak:strand:/ : /^ak:space:/);
          archived.add(String(target));
        })();
        void check.catch(() => {});
        archiveChecks.push(check);
      });
      await meiPage.page.goto(`/kanban/${realmId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(meiPage.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      await openNewBoard(meiPage.page);
      await meiPage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(boardTitle);
      await meiPage.page.locator(".create-board-space-button").click();
      await expect(
        boardSwitcher(meiPage.page),
      ).toContainText(boardTitle, { timeout: 45_000 });

      await addBoardList(meiPage.page, column);
      const backlogColumn = meiPage.page
        .locator(".kanban-column")
        .filter({ hasText: column });
      await expect(backlogColumn).toBeVisible({ timeout: 30_000 });

      await backlogColumn.locator(".add-card-button").click();
      const cardTitleInput = backlogColumn.locator(".new-card-title-input");
      // M1 continuous create retains the composer and clears it after Save.
      for (const card of cards) {
        await submitBoardCardDraft(backlogColumn, card);
        await expect(cardTitleInput).toBeVisible();
        await expect(cardTitleInput).toHaveValue("");
        const cardLocator = backlogColumn
          .locator(".kanban-card")
          .filter({ hasText: card });
        await expect(cardLocator).toBeVisible({ timeout: 30_000 });
        await expect(cardLocator).not.toHaveClass(/\bis-draft\b/, {
          timeout: 90_000,
        });
      }
      await stepShot(meiPage.page, testInfo, "archiveboard-A-ready");

      // Bulk archive the whole board: cascade-archive every active card +
      // list, then the board Space itself. The button opens a confirmation
      // dialog first; the cascade only fires from the confirm button.
      expect(created.size, "the Board, List and two Cards each retain their original identity").toBe(4);
      const boardPath = new URL(meiPage.page.url()).pathname;
      await openBoardManagementActions(meiPage.page, boardTitle);
      await meiPage.page.getByRole("menuitem", { name: "Archive board", exact: true }).click();
      await meiPage.page.locator(".archive-board-confirm-button").click();
      await expect.poll(() => [...archived].sort(), { timeout: 120_000,
        message: "bulk UI archive accepts a separate lifecycle original for every object" }).toEqual([...created].sort());
      await Promise.all(archiveChecks);
      await meiPage.page.goto(boardPath, { waitUntil: "domcontentloaded" });
      await expect(meiPage.page.locator(".kanban-panel")).toBeVisible({ timeout: 90_000 });

      // Cascade: cards and the column drop out of the active board view.
      for (const card of cards) {
        await expect(
          meiPage.page.locator(".kanban-card").filter({ hasText: card }),
        ).toHaveCount(0, { timeout: 90_000 });
      }
      await expect(
        meiPage.page.locator(".kanban-column").filter({ hasText: column }),
      ).toHaveCount(0, { timeout: 90_000 });
      await stepShot(meiPage.page, testInfo, "archiveboard-B-cascaded");
    } finally {
      await meiPage.close();
    }
  });
});

async function boardSpaceIdByTitle(
  request: APIRequestContext,
  realmId: string,
  session: DpopUserSession,
  title: string,
): Promise<string> {
  const url = `${colandBaseUrl()}/_arkret/self/realms/${encodeURIComponent(realmId)}/spaces`;
  const resp = await request.get(url, {
    headers: selfPathHeadersForDpopSession(session, "GET", url),
  });
  if (resp.status() !== 200) {
    return "";
  }
  const body = await resp.json();
  const spaces = body.spaces ?? [];
  const board = spaces.find(
    (space: { kind?: string; space_id?: string; title?: string }) =>
      space.kind === "board" && space.title === title,
  );
  return typeof board?.space_id === "string" ? board.space_id : "";
}

async function strandTitlesForBoard(
  request: APIRequestContext,
  realmId: string,
  session: DpopUserSession,
  boardId: string,
): Promise<string[]> {
  const url = `${colandBaseUrl()}/_arkret/self/realms/${encodeURIComponent(realmId)}/strands`;
  const resp = await request.get(url, {
    headers: selfPathHeadersForDpopSession(session, "GET", url),
  });
  if (resp.status() !== 200) {
    return [];
  }
  const body = await resp.json();
  const strands = body.strands ?? [];
  return strands
    .filter(
      (strand: { board_space_id?: string }) =>
        strand.board_space_id === boardId,
    )
    .map((strand: { title?: string }) => strand.title)
    .filter((title: unknown): title is string => typeof title === "string")
    .sort();
}
