import { prepareHolderPreferenceReset } from "../../helpers/holder-preference";
import { contentHistoryProof } from "../../helpers/content-history-proof";
import { addBoardList, submitBoardCardDraft } from "../../helpers/kanban-product-ui";
import { restartRunnerStation } from "../../helpers/station-runtime";
import { proveKanbanHistoryTail, seedKanbanHistory } from "../../helpers/kanban-history";
import { observeRequestCost } from "../../helpers/request-cost";
import { acceptPrivateRealmInvitation } from "../../helpers/private-realm-invitation";
import { waitForDurableCurrentCut } from "../../helpers/durable-current-cut";
import type { CommitStreamHead } from "../../helpers/generated/spec-wire-objects";
import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { installSubscriptionCut, isHttpSubscriptionPath } from "../../helpers/subscription-cut";
import os from "node:os";
import path from "node:path";
import { rm, writeFile } from "node:fs/promises";
import { kanbanCardTracks } from "../../helpers/kanban-card";
import { installCardPlacementFault } from "../../helpers/card-placement-fault";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { expect, test, type Page } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { accountActorId, assertAuthoritySubmitOutcome, authHeaders, canonicalJson, grantCapabilityEventApi, readCommitStreamHeadApi, readRealmSnapshotHead, retypeEventDerivedId, scanRealmStreamApi, sdkEventDerivedObjectId, signedEventEnvelope, submitSignedEventApi, wireErrCode } from "../../helpers/coland-api";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { stepShot } from "../../helpers/screenshots";
import { selfPathGrantHeaders } from "../../helpers/session-grant-dpop";
import { installMlsOutboundFault } from "../../helpers/mls-outbound-fault";
import { assertJointStackNotRequired, createDpopUserSession, canonicalSessionOptions, issueInviteLocatorToken, openDpopUserPageFromSession, openUserPage, type JointUserPage } from "../../helpers/users";
import { selectBoard, buildEncryptedBoardListCard, addEncryptedDescription, assertCardDecrypts, dismissRecoveryNags, readyReaderBoard, openReaderBoard, openTimelineDuringClaimCut } from "./cross-member-encrypted-board";
import { waitForMlsCommit, assertE2eeStorageIsHardened } from "./cross-member-encrypted-vault";


// Every variant owns fresh principals and browser contexts, with no shared
// lifecycle hooks. Preserve ordinary sequential scheduling while allowing the
// remaining independent fault cuts to run after a preceding failure.
test.describe.configure({ mode: "default" });

test.describe("cross-member encrypted kanban @fully-implemented", () => {
  for (const loseResponse of [false, true]) {
  test("creator E2EE plaintext cache is encrypted in IndexedDB and survives reload" +
    (loseResponse ? "; replays atomic Realm bootstrap after response loss" : ""), async ({
    browser,
    request,
  }) => {
    test.setTimeout(240_000);

    const stamp = Date.now();
    const creatorSession = await createDpopUserSession(
      request,
      "e2ee-cache-creator",
    );
    if (!creatorSession) {
      assertJointStackNotRequired(
        "E2EE secure-cache browser acceptance requires coauth DPoP session-grant login",
      );
      test.skip(
        true,
        "coauth DPoP session-grant login is required for MLS encryption",
      );
      return;
    }

    const creator = await openUserPage(browser, creatorSession.user, {
      grantJwt: creatorSession.grantJwt,
      dpopSeedB64url: creatorSession.dpopSeedB64url,
      eventSigningSeedB64url: creatorSession.eventSigningSeedB64url,
      grantId: creatorSession.grantId,
      accountId: creatorSession.accountId,
      principalControlRealmId: creatorSession.principalControlRealmId,
      grantAudience: creatorSession.grantAudience,
      recoveryKey: creatorSession.recoveryKey,
      recoveryMaterialEvidence: creatorSession.recoveryMaterialEvidence,
    });
    const boardTitle = `Secure cache board ${stamp}`;
    const listTitle = `Secure cache list ${stamp}`;
    const cardTitle = `Secure cache card ${stamp}`;
    const privateDescription = `Secure cache private description ${stamp}`;
    const submissions: string[] = [];
    await creator.page.route("**/_arkret/self/events", async route => {
      const req = route.request();
      if (req.method() !== "POST") return route.continue();
      const body = req.postDataJSON();
      if (body.unit_kind !== "ordinary_realm_bootstrap") return route.continue();
      const events = body.events.map((slot: Record<string, any>) => slot.event);
      // ordinary_collaboration permits the alias only after the settings slot.
      const kinds = events.map((event: Record<string, any>) => event.kind);
      expect(kinds).toEqual([
        "ak.realm.create", "ak.realm.profile", "ak.realm.settings.update",
        ...(kinds.includes("ak.realm.alias") ? ["ak.realm.alias"] : []),
        "ak.member.state", "ak.strand.create", "ak.mls.genesis",
      ]);
      expect(body.events.at(-1).mls_group_state_material).toBeTruthy();
      const key = await req.headerValue("idempotency-key");
      expect(key).toBeTruthy();
      const record = (await readCreatorRecords(creator.page))
        .find(value => value.outbound_queue_item_id === events[0].event_id);
      expect(record?.state).toBe("genesis_staged");
      expect(record?.genesis_event_id).toBe(events.at(-1).event_id);
      expect(canonicalJson(record?.request) === canonicalJson({ ...body, idempotency_key: key })).toBe(true);
      submissions.push(key + req.postData()!);
      expect(new Set(submissions).size).toBe(1);
      const response = await route.fetch();
      expect(response.ok(), await response.text()).toBe(true);
      const result = await response.json();
      expect(result.commits).toHaveLength(events.length);
      for (const [index, commit] of result.commits.entries()) {
        expect(commit.event_id).toBe(events[index].event_id);
        expect(Number(commit.stream_position)).toBe(index);
        expect(Number(commit.governance_generation)).toBe(0);
        expect(commit.previous_commit_id).toBe(index ? result.commits[index - 1].commit_id : null);
      }
      if (loseResponse && submissions.length === 1) return route.abort("failed");
      await route.fulfill({ response });
    });
    try {
      await creator.gotoHome();
      await creator.completeRecoveryKeySetupIfPrompted();
      await creator.acknowledgeRecommendedEncryptionPromptIfVisible();

      const createOptions = {
        title: `Secure cache realm ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join" as const,
        mlsActivated: true,
      };
      const realmId = await creator.createRealm(createOptions);
      if (!creatorSession.recoveryKey) throw new Error("Creator recovery key unavailable");
      await creator.completeMlsAccountRecoveryIfPrompted(creatorSession.recoveryKey);
      const boardId = await buildEncryptedBoardListCard(
        creator.page,
        realmId,
        boardTitle,
        listTitle,
        cardTitle,
        true,
      );
      await addEncryptedDescription(
        creator.page,
        cardTitle,
        privateDescription,
      );
      expect(submissions.length).toBeGreaterThanOrEqual(loseResponse ? 2 : 1);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
      const current = async () => (await readCreatorRecords(creator.page))
        .find(record => record.intent.effective_scope.realm_id === realmId)!;
      const before = await current();
      expect(before.state).toBe("ready");
      expect(before.receipt.accepted_genesis_event_id).toBe(before.genesis_event_id);
      await creator.page.reload({ waitUntil: "domcontentloaded" });
      await readyReaderBoard(creator, boardId, boardTitle);
      expect((await current()).receipt).toEqual(before.receipt);
      await assertCardDecrypts(creator, cardTitle, privateDescription);
      await assertE2eeStorageIsHardened(creator.page, [privateDescription]);
    } finally {
      await creator.close();
    }
  });
  }

  for (const fault of [undefined, "commit-response-lost", "welcome-before-durable", "welcome-response-lost", "retryable-unavailable", "private-state-blocked", "late-transition-tail", "card-before-send", "card-create-response-lost", "station-restart", "member-leave", "member-revoke", "late-join-since-join", "late-join-full-history", "history-after-501", "requests-websocket", "requests-http-fallback", "calendar-location"] as const) {
    test("bob joins an MLS-encrypted realm and decrypts alice's encrypted card content; survives reload; bob's own card projects back to alice" + (fault === "calendar-location" ? "; encrypted calendar location survives member cold recovery" : fault ? `; recovers ${fault}` : "") + (!fault || fault === "calendar-location" ? " @community-collaboration-gate" : ""), async ({
      browser,
      request,
    }, testInfo) => {
      // The full two-browser MLS flow (recovery-key setup, create, board+card,
      // encrypt, invite, Welcome, join, cross-member decrypt, reload, reverse
      // direction) does not fit the 180s default — mirror the sibling MLS browser
      // budget so it does not time out mid-flow.
      // This branch commits 501 individually signed Strands before running
      // the same browser recovery and cross-member write checks as the others.
      test.setTimeout(fault === "history-after-501" ? 1_800_000 : 600_000);

      const lateJoin = fault === "late-join-since-join" || fault === "late-join-full-history";
      const stamp = Date.now();
      const aliceSession = await createDpopUserSession(request, "xmenc-alice");
      if (!aliceSession) {
        // Do not silently green-skip the crown-jewel cross-member decrypt path on
        // the joint harness; fail loud when the stack is declared present.
        assertJointStackNotRequired(
          "cross-member encrypted kanban requires coauth DPoP session-grant login",
        );
        test.skip(
          true,
          "coauth DPoP session-grant login is required for MLS device-authorized KeyPackages",
        );
        return;
      }

      const alice = aliceSession.user;
      const profileName = `cotest-card-placement-${stamp}`;
      const profile = fault?.startsWith("card-") ? path.join(os.tmpdir(), profileName) : undefined;
      const readerProfileName = `cotest-history-reader-${stamp}`;
      const readerProfile = fault === "history-after-501"
        ? path.join(os.tmpdir(), readerProfileName) : undefined;
      const costs: Array<{ reader: string; cost: ReturnType<typeof observeRequestCost> }> = [];
      let subscriptionCut: Awaited<ReturnType<typeof installSubscriptionCut>> | undefined;
      const requestCase = fault === "requests-websocket" || fault === "requests-http-fallback";
      const observeAlice = async (page: Page) => {
        costs.push({ reader: "alice", cost: observeRequestCost(page) });
        if (requestCase) subscriptionCut = await installSubscriptionCut(page, fault === "requests-http-fallback");
      };
      const aliceFlow = await openDpopUserPageFromSession(browser, aliceSession,
        { persistentUserDataDir: profile, beforeNavigate: observeAlice });
      expect(aliceFlow).toBeTruthy();
      let alicePage = aliceFlow!.page;
      const currentAliceGrant = () => alicePage.currentSessionGrant();
      let bobPage: JointUserPage | undefined;
      let carolPage: JointUserPage | undefined;
      let outboundFault: Awaited<ReturnType<typeof installMlsOutboundFault>> | undefined;
      let cardFault: Awaited<ReturnType<typeof installCardPlacementFault>> | undefined;
      const privateClaimResolve = /\/_arkret\/self\/keys\/keypackage-claims\/resolve(?:\?.*)?$/;
      let privateClaimRouteOwner: Page | undefined;
      let historyStage = "before-seed";
      let preJoinPosition = 0;
      let holdPrivateState = fault === "private-state-blocked";
      let privateReadCuts = 0;

      const boardTitle = `Enc XM Board ${stamp}`;
      const listTitle = `Todo-${stamp}`;
      const aliceCard = `Alice secret card ${stamp}`;
      const aliceDescription = `Alice private detail ${stamp}`;
      const bobCard = `Bob reply card ${stamp}`;
      const bobDescription = `Bob private reply ${stamp}`;
      const bobEditOfAliceCard = `Bob edited Alice card ${stamp}`;
      const aliceEditOfBobCard = `Alice edited Bob card ${stamp}`;
      let retainedBoard: { boardId: string; listId: string; eventId: string; streamPosition: number } | undefined;

      try {
        // The session opener already bootstraps Home. A second hard navigation
        // interrupts its first backup publication before this flow has begun.
        await alicePage.completeRecoveryKeySetupIfPrompted();
        await alicePage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(aliceSession.recoveryKey), "Alice retains her confirmed account Recovery Key").toBe(true);
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);

        // 1) Alice creates an EMPTY realm, then activates it with accepted MLS Genesis.
        const realmId = await alicePage.createRealm({
          title: `Encrypted XM Kanban ${stamp}`,
          discoverability: "listed",
          joinRule: "invite",
          historyAccess: fault === "late-join-full-history" ? "all_history_for_current_members" : "since_join",
          mlsActivated: true,
        });
        // First MLS use can require the already confirmed account Recovery
        // Key to seal its new checkpoint secret. Complete the real backup,
        // rather than hiding a modal or treating an optimistic Realm as ready.
        await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
        let prejoinBoard: string | undefined;
        if (lateJoin) {
          prejoinBoard = await buildEncryptedBoardListCard(alicePage.page, realmId, boardTitle, listTitle, aliceCard);
          await addBoardList(alicePage.page, `Doing-${stamp}`);
          await expect(alicePage.page.locator(".kanban-column-title").filter({ hasText: `Doing-${stamp}` })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-column").filter({ hasText: listTitle }).locator(".board-column-header-actions .badge")).toHaveText("1");
        }
        if (fault === "history-after-501") {
          const receipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.space.create" && event.payload?.object?.kind === "board";
          }, { timeout: 120_000 });
          const listReceipt = alicePage.page.waitForResponse(response => {
            const request = response.request();
            if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
            const event = request.postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.space.create" && event.payload?.object?.kind === "list";
          }, { timeout: 120_000 });
          const boardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            `Retained board ${stamp}`, `Retained list ${stamp}`, "unused", false);
          await expect(alicePage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeEnabled();
          const response = await receipt;
          const event = response.request().postDataJSON().event as Record<string, unknown>;
          const outcome = await response.json();
          assertAuthoritySubmitOutcome(outcome, event, "pre-join retained Board");
          expect(retypeEventDerivedId(String(event.event_id), "space")).toBe(boardId);
          const listResponse = await listReceipt;
          const listEvent = listResponse.request().postDataJSON().event as Record<string, unknown>;
          assertAuthoritySubmitOutcome(await listResponse.json(), listEvent, "pre-join retained List");
          const listId = retypeEventDerivedId(String(listEvent.event_id), "space");
          expect(listId).toMatch(/^ak:space:/);
          await expect(alicePage.page.getByRole("button", { name: `Retained list ${stamp} (${listId})`, exact: true })).toBeVisible();
          retainedBoard = { boardId, listId: listId!, eventId: String(event.event_id), streamPosition: Number(outcome.commit.stream_position) };
          const preJoin = await seedKanbanHistory(request,
            { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          preJoinPosition = preJoin.last_seed_position;
          expect(preJoinPosition).toBeGreaterThan(500);
          await testInfo.attach("kanban-501-before-membership.json", {
            contentType: "application/json", body: JSON.stringify(preJoin) });
        }
        // Authenticate the reader after seeding. Recovery approval requires
        // recent browser authentication, even with an active SessionGrant.
        const bobSession = await createDpopUserSession(request, "xmenc-bob");
        if (!bobSession) throw new Error("Bob requires a real Coauth DPoP session");
        const bob = bobSession.user;
        let readerSession = bobSession;
        await grantInviteConsentArkret(
          request,
          bobSession.grantJwt,
          bob,
          alice.id,
        );

        // 2) Invite Bob before his browser has completed the founding-device
        // bootstrap or published a KeyPackage. The invite must persist even
        // though immediate MLS admission is deferred.
        // Bob has not published a receive policy yet. His deliberately shared
        // locator supplies the high-trust introduction the default requires;
        // a bare address would correctly enter quarantine even with consent.
        const bobLocatorToken = await issueInviteLocatorToken(request, bobSession.grantJwt);
        const inviteStatus = await alicePage.inviteFromAdmin(
          realmId,
          bob.id,
          bob.id,
          { token: bobLocatorToken },
        );
        expect(
          inviteStatus,
          "the Realm invite must persist while Bob has no claimable KeyPackage",
        ).toContain("invited");
        expect(inviteStatus).not.toContain("MLS Welcome queued");

        // Bob now completes the atomic PCR create + founding-device authorization.
        // This publishes his real event-signer KeyPackage after the invite already
        // exists, exercising the deferred Welcome reconciliation path.
        let bobPrejoinOriginalReads = 0;
        const observeBob = async (page: Page) => {
            costs.push({ reader: "bob", cost: observeRequestCost(page) });
            // A since-join member recovers from signed current and its Welcome,
            // not the creator's position-zero original. Observe the real scan
            // without intercepting or replacing any authority response.
            page.on("request", request => {
              if (request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/streams/scan") return;
              const body = request.postDataJSON();
              if (body?.stream_ref?.kind === "realm"
                  && body.stream_ref.realm_id === realmId
                  && body.before_position === 1 && body.limit === 1) {
                bobPrejoinOriginalReads += 1;
              }
            });
          };
        const bobFlow = await openDpopUserPageFromSession(browser, bobSession,
          { persistentUserDataDir: readerProfile, beforeNavigate: observeBob });
        expect(bobFlow).toBeTruthy();
        bobPage = bobFlow!.page;
        await bobPage.completeRecoveryKeySetupIfPrompted();
        await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
        expect(Boolean(bobSession.recoveryKey), "Bob retains his confirmed account Recovery Key").toBe(true);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);

        // 3) Bob JOINS before any board content exists. This matters twice over:
        //    under history_access=since_join, coland crops pre-join events from
        //    bob's view; and under MLS forward secrecy, bob has no key for epochs
        //    that predate his membership. So content alice creates AFTER this point
        //    is the content bob can legitimately both see and decrypt. (Pre-join
        //    history sharing is a separate, optional capability — not the core
        //    cross-member collaboration path this test exercises.)
        if (fault === "commit-response-lost" || fault === "welcome-before-durable" || fault === "welcome-response-lost" || fault === "retryable-unavailable") {
          outboundFault = await installMlsOutboundFault(alicePage.page, realmId, fault);
        }
        if (holdPrivateState) {
          await bobPage.page.route(privateClaimResolve, async (route) => {
            if (holdPrivateState && route.request().method() === "POST") {
              privateReadCuts += 1;
              await route.abort("failed");
            } else {
              await route.continue();
            }
          });
          privateClaimRouteOwner = bobPage.page;
        }
        let membershipPosition: number | undefined;
        if (requestCase || fault === "history-after-501") {
          historyStage = "private-membership";
          const admission = await acceptPrivateRealmInvitation(alicePage, bobPage, realmId);
          membershipPosition = admission.stream_position;
          if (fault === "history-after-501") {
            expect(admission.stream_position).toBeGreaterThan(preJoinPosition);
            await testInfo.attach("kanban-after-501-membership-commit.json", {
              contentType: "application/json", body: JSON.stringify(admission) });
          }
        } else {
          await acceptPrivateRealmInvitation(alicePage, bobPage, realmId);
        }
        if (outboundFault) {
          await outboundFault.waitForCut();
          if (fault === "retryable-unavailable") await alicePage.page.waitForTimeout(1_500);
          // Destroy the sender's wasm runtime while the real transport remains
          // cut. Recovery must reload the original durable saga and signed IDs.
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await outboundFault.restore();
        }
        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
        } else if (holdPrivateState) {
          await openTimelineDuringClaimCut(bobPage, realmId);
        } else {
          await bobPage.gotoTimelineRealm(realmId);
        }
        await waitForMlsCommit(request, realmId, bob.id, currentAliceGrant, 1, membershipPosition);
        await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await bobPage.completeRecoveryKeySetupIfPrompted();

        if (lateJoin && prejoinBoard) {
          await bobPage.page.goto(`/kanban/${realmId}/board/${prejoinBoard}`, { waitUntil: "domcontentloaded" });
          const column = bobPage.page.locator(".kanban-column").filter({ has: bobPage.page.locator(".kanban-column-title", { hasText: listTitle }) });
          const cards = column.locator(".kanban-card");
          const counter = column.locator(".board-column-header-actions .badge");
          const baseline = fault === "late-join-full-history" ? 1 : 0;
          await expect(column).toBeVisible({ timeout: 120_000 });
          const second = bobPage.page.locator(".kanban-column").filter({ hasText: `Doing-${stamp}` });
          await expect(second.locator(".board-column-header-actions .badge")).toHaveText("0");
          await expect(cards).toHaveCount(baseline, { timeout: 120_000 });
          await expect(counter).toHaveText(String(baseline));
          if (baseline) await expect(cards).toHaveText(new RegExp(aliceCard), { timeout: 120_000 });
          await stepShot(bobPage.page, testInfo, "bob-after-late-join");

          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.strand.create", "ak.strand.move"],
          });
          const endpoint = "**/_arkret/self/events";
          let release!: () => void;
          const gate = new Promise<void>(resolve => { release = resolve; });
          let held = false;
          await bobPage.page.route(endpoint, async route => {
            const req = route.request();
            if (req.method() === "POST" && decodeIngressEvents(req.postData()).some(event => event.kind === "ak.strand.create")) {
              held = true;
              await gate;
            }
            await route.continue();
          });
          try {
            await submitBoardCardDraft(column, bobCard);
            await expect.poll(() => held, { timeout: 45_000 }).toBe(true);
            await expect(cards.filter({ hasText: bobCard })).toHaveClass(/\bis-draft\b/);
            await expect(cards).toHaveCount(baseline + 1);
            await expect(counter).toHaveText(String(baseline + 1));
            await stepShot(bobPage.page, testInfo, "bob-card-awaiting-sync");
          } finally {
            release();
          }
          await expect(cards.filter({ hasText: bobCard })).not.toHaveClass(/\bis-draft\b/, { timeout: 120_000 });
          await expect(cards).toHaveCount(baseline + 1);
          await expect(counter).toHaveText(String(baseline + 1));
          await bobPage.page.unroute(endpoint);
          return;
        }

        // 4) Alice builds the board + encrypted card AFTER bob is a member, so it is
        //    post-join shared content for bob.
        if (fault === "history-after-501") {
          // Keep the reader offline through the whole seed and Card creation.
          // Restart this exact device with its own durable provider state.
          // Account recovery cannot recreate discarded endpoint MLS secrets
          // or give a newly admitted endpoint an earlier epoch (§10.2).
          await bobPage.gotoTimelineRealm(realmId);
          await expect(bobPage.page.locator(".realm-header .realm-encryption-indicator"))
            .toHaveClass(/security-state-badge--encrypted/);
          await bobPage.page.locator(".chat-input").fill("History checkpoint readiness");
          await expect(bobPage.page.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
          await bobPage.page.locator(".chat-input").fill("");
          readerSession = { ...bobSession, ...await bobPage.currentSessionGrantOptions() };
          await bobPage.close();
          bobPage = undefined;
          historyStage = "seed";
          const proof = await seedKanbanHistory(request, { ...aliceSession, ...await alicePage.currentSessionGrantOptions() }, realmId);
          await testInfo.attach("kanban-501-real-history-seed.json", {
            contentType: "application/json", body: JSON.stringify(proof) });
          historyStage = "create-board-list-card";
        }
        let latestCardEventId: string | undefined;
        let historyTailAfterPosition: number | null = null;
        const observeCard = (request: import("@playwright/test").Request) => {
          if (!(fault === "history-after-501" || requestCase || holdPrivateState) || request.method() !== "POST"
              || new URL(request.url()).pathname !== "/_arkret/self/events") return;
          const event = request.postDataJSON()?.event;
          if (eventIsInRealm(event, realmId) && event?.kind === "ak.strand.create"
              && event.payload?.object?.tracks?.synthesis?.profile === "kanban_card") {
            expect(latestCardEventId === undefined || latestCardEventId === event.event_id).toBe(true);
            latestCardEventId = event.event_id;
          }
        };
        alicePage.page.on("request", observeCard);
        if (fault === "card-before-send" || fault === "card-create-response-lost") {
          cardFault = await installCardPlacementFault(alicePage.page, realmId, fault, aliceCard);
        }
        const boardId = await buildEncryptedBoardListCard(
          alicePage.page,
          realmId,
          boardTitle,
          listTitle,
          aliceCard,
          true,
          cardFault ? async () => {
            const proof = await cardFault!.restartAtCut(profile ? async installObserver => {
              const resumed = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
              await alicePage.close();
              alicePage = await openUserPage(browser, alice, {
                ...canonicalSessionOptions(resumed),
                persistentUserDataDir: profile,
                resumePersistentProfile: true,
                beforeNavigate: async page => {
                  await observeAlice(page);
                  installObserver(page);
                },
              });
              return alicePage.page;
            } : undefined);
            expect(proof.browser_process_restarted).toBe(true);
            await alicePage.completeMlsAccountRecoveryIfPrompted(aliceSession.recoveryKey!);
            await testInfo.attach("card-placement-runtime-cut.json", { contentType: "application/json", body: JSON.stringify(proof) });
            return alicePage.page;
          } : undefined,
        );
        alicePage.page.off("request", observeCard);
        if (fault === "history-after-501") {
          historyStage = "capture-card-event";
          expect(typeof latestCardEventId).toBe("string");
          const writer = { ...aliceSession, ...await alicePage.currentSessionGrantOptions() };
          for (const [name, reader] of [["alice", writer], ["bob", readerSession]] as const) {
            historyStage = `${name}-history-tail`;
            const proof = await proveKanbanHistoryTail(request, reader, realmId, latestCardEventId!,
              name === "bob" ? retainedBoard : undefined);
            if (name === "bob") historyTailAfterPosition = proof.next_page_after_position;
            await testInfo.attach(`kanban-history-tail-${name}.json`, {
              contentType: "application/json", body: JSON.stringify(proof) });
          }
          historyStage = "write-encrypted-description";
        }
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-exact-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
        await addEncryptedDescription(
          alicePage.page,
          aliceCard,
          aliceDescription,
        );
        if (fault === "history-after-501") {
          historyStage = "open-cold-reader";
          const fresh = await openDpopUserPageFromSession(browser, readerSession,
            { persistentUserDataDir: readerProfile, resumePersistentProfile: true,
              beforeNavigate: observeBob });
          expect(fresh).toBeTruthy();
          bobPage = fresh!.page;
          await bobPage.completeRecoveryKeySetupIfPrompted();
          await bobPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await bobPage.completeMlsAccountRecoveryIfPrompted(bobSession.recoveryKey!);
          expect(retainedBoard).toBeTruthy();
          historyStage = "verify-retained-board";
          await bobPage.page.goto(`/kanban/${realmId}/board/${retainedBoard!.boardId}`, { waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".kanban-column")).toHaveCount(1);
          // Opening a local draft is not a capability. Prove the authority
          // boundary with a real, valid signed create before any write grant.
          await expect(bobPage.page.locator(".kanban-column").first().locator(".add-card-button")).toBeVisible();
          const beforeDeniedCreate = await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId);
          const deniedCreatedAt = new Date().toISOString();
          const deniedCreate = signedEventEnvelope({ actorId: bob.id, realmId,
            kind: "ak.strand.create", createdAt: deniedCreatedAt,
            payload: { object: { schema: "ak.schema.strand.v1", realm_id: realmId,
              tracks: kanbanCardTracks(),
              created_by: accountActorId(bob.id), created_at: deniedCreatedAt },
              initial_placement: {
                board_space_id: retainedBoard!.boardId,
                target_space_id: retainedBoard!.listId,
                rank: "r009",
              },
            },
          });
          const submitUrl = `${colandBaseUrl()}/_arkret/self/events`;
          const denied = await request.post(submitUrl, {
            headers: { ...authHeaders(await bobPage!.currentSessionGrant(), "POST", submitUrl), "content-type": "application/json" },
            data: canonicalJson({ event: deniedCreate }),
          });
          expect(denied.status(), "membership alone must not authorize Strand creation").toBe(403);
          expect(wireErrCode(await denied.json())).toBe("capability_denied");
          expect(await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId),
            "the denied signed create must leave the governing stream unchanged").toEqual(beforeDeniedCreate);
          // Space current retains structural identity and encrypted metadata.
          // history-visibility §4 gives a new member no pre-join MLS secrets;
          // realm-and-space §3.2.1 forbids a plaintext title mirror.
          const retainedList = bobPage.page.locator(".kanban-column-title")
            .and(bobPage.page.getByRole("button", { name: `Retained list ${stamp} (${retainedBoard!.listId})`, exact: true }));
          await expect(retainedList).toHaveCount(1, { timeout: 120_000 });
          await expect(retainedList).toBeVisible();
          await testInfo.attach("kanban-history-fresh-reader.json", { contentType: "application/json",
            body: JSON.stringify({ reader_closed_before_seed: true, original_device_restarted_after_card_commit: true,
              own_durable_mls_provider_retained: true, send_gate_ready_before_seed: true,
              unauthorized_signed_create_rejected_without_commit: true,
              no_product_current_or_history_cache_copied: true,
              pre_join_board_and_list_retained_by_current: true, pre_join_board_id: retainedBoard!.boardId }) });
        }
        if (!bobPage) throw new Error("reader did not open after encrypted Card creation");
        historyStage = "verify-delivery-and-decrypt";
        await stepShot(alicePage.page, testInfo, "A-alice-encrypted-card");

        // 4b) Cross-member DELIVERY gate (isolates coland delivery from inkson
        //     projection): coland MUST surface alice's post-join board Space create
        //     on bob's own realm events feed — the same feed the kanban backfill
        //     ingests. If the board id is absent here, the bug is coland-side
        //     Space delivery/visibility; if present but the board never appears in
        //     bob's UI below, the bug is inkson's board projection.
        await expect
          .poll(
            async () => {
              const url = `${colandBaseUrl()}/_arkret/self/streams/scan`;
              const resp = await request.fetch(url, {
                method: "POST",
                data: canonicalJson({
                  stream_ref: { kind: "realm", realm_id: realmId },
                  after_position: historyTailAfterPosition,
                  limit: 500,
                }),
                headers: {
                  "content-type": "application/json",
                  ...selfPathGrantHeaders({
                    deviceKey: bobSession.deviceKey,
                    grantJwt: await bobPage!.currentSessionGrant(),
                    method: "POST",
                    url,
                  }),
                },
              });
              if (resp.status() !== 200) return `status ${resp.status()}`;
              return JSON.stringify(await resp.json());
            },
            {
              timeout: 60_000,
              intervals: [1_000, 2_000, 5_000],
              message: `coland never delivered alice's board Space (${boardId}) to bob's realm events feed — cross-member Space delivery/visibility gap (not a inkson projection issue)`,
            },
          )
          .toContain(boardId);

        // 5) THE CORE ASSERTION: bob opens the board and decrypts alice's private
        //    card content.
        const firstReaderCost = costs.filter(entry => entry.reader === "bob").at(-1)!.cost;
        const firstBoardStart = firstReaderCost.mark();
        if (!holdPrivateState) {
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
        } else {
          // The authorized metadata grant may arrive before the menu opens.
          // Check the exact board selection using its verified title below.
          await bobPage.page.goto(`/kanban/${realmId}/board/${boardId}`, { waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
          await dismissRecoveryNags(bobPage);
          await expect.poll(() => privateReadCuts, { timeout: 90_000 }).toBeGreaterThan(0);
          // The cut withholds the Welcome claim, not independently authorized
          // history DEKs. content-history §4 allows exact metadata readback
          // without installing MLS private state or enabling fresh writes.
          const committedList = bobPage.page.locator(".kanban-column");
          await expect(committedList).toHaveCount(1, { timeout: 90_000 });
          await expect(committedList).toBeVisible({ timeout: 90_000 });
          const acceptedStructure = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
          expect(acceptedStructure.truncated).toBe(false);
          const acceptedLists = acceptedStructure.events.filter(event => {
            const object = (event.payload as { object?: { kind?: string; parent_space_id?: string } } | undefined)?.object;
            return event.kind === "ak.space.create" && object?.kind === "list" && object.parent_space_id === boardId;
          });
          expect(acceptedLists).toHaveLength(1);
          const listSpaceId = sdkEventDerivedObjectId(acceptedLists[0]);
          expect(listSpaceId).toMatch(/^ak:space:/);
          expect(decodeURIComponent(new URL(bobPage.page.url()).pathname)).toBe(`/kanban/${realmId}/board/${boardId}`);
          let historyProof: ReturnType<typeof contentHistoryProof>;
          const historyDeadline = Date.now() + 90_000;
          await expect.poll(async () => {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            const source = scan.events.find(event => event.kind === "ak.space.create"
              && sdkEventDerivedObjectId(event) === boardId);
            if (!source) return false;
            historyProof = contentHistoryProof(scan, {
              realmId, sourceEventId: String(source.event_id), sourceKind: "ak.space.create", issuerActor: accountActorId(alice.id),
              recipientActor: accountActorId(bob.id), recipientDeviceId: bob.deviceId,
            });
            return !!historyProof;
          }, { timeout: Math.max(1, historyDeadline - Date.now()),
            message: "an accepted exact Board metadata grant remains readable while the Welcome claim is cut" }).toBe(true);
          const { source, request: originalRequest, grant } = historyProof!;
          expect(canonicalJson(source).includes(boardTitle), "the original Board wire never contains its private title").toBe(false);
          // The selected Board name lives in the Realm header. The panel only
          // renders the grid and may legitimately have no readable List or Card.
          const selectedBoard = bobPage.page.locator(".realm-context-bar .realm-content-selected-name");
          await expect(selectedBoard).toBeVisible({ timeout: Math.max(1, historyDeadline - Date.now()) });
          await expect(selectedBoard).toHaveText(boardTitle, { timeout: Math.max(1, historyDeadline - Date.now()) });
          // A Board key never authorizes another object. If later metadata is
          // already visible, require its own exact accepted grant immediately;
          // do not wait for a future grant to excuse an unauthorized disclosure.
          const panel = bobPage.page.locator(".kanban-panel");
          const listVisible = await committedList.evaluate((node, title) => node.textContent?.includes(title) === true, listTitle);
          const cardVisible = await panel.evaluate((node, title) => node.textContent?.includes(title) === true, aliceCard);
          if (listVisible || cardVisible) {
            const scan = await scanRealmStreamApi(request, await bobPage!.currentSessionGrant(), realmId, { limit: 1000 });
            for (const item of [
              { visible: listVisible, eventId: acceptedLists[0]!.event_id, kind: "ak.space.create" as const },
              { visible: cardVisible, eventId: latestCardEventId, kind: "ak.strand.create" as const },
            ]) {
              if (!item.visible) continue;
              expect(typeof item.eventId === "string", "visible metadata must retain its original source").toBe(true);
              const proof = contentHistoryProof(scan, {
                realmId, sourceEventId: String(item.eventId), sourceKind: item.kind,
                issuerActor: accountActorId(alice.id), recipientActor: accountActorId(bob.id),
                recipientDeviceId: bob.deviceId,
                currentListSpaceId: item.kind === "ak.space.create" ? listSpaceId : undefined,
              });
              expect(!!proof, "no private List or Card metadata without its own exact accepted grant").toBe(true);
            }
          }
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await expect(committedList.locator(".add-card-button")).toBeDisabled();
          await testInfo.attach("private-welcome-history-key-cut.json", { contentType: "application/json",
            body: JSON.stringify({ request_event_id: originalRequest.event_id,
              grant_event_id: grant.event_id, source_event_id: source.event_id,
              content_path: "/payload/object/encrypted_metadata", exact_request_binding: true,
              board_metadata_decrypted: true, private_claim_still_cut: holdPrivateState,
              fresh_card_write_disabled: true }) });
          // Public history readiness is independent of this device's private
          // checkpoint. A nonempty draft must stay blocked across that boundary.
          const cutsBeforeChat = privateReadCuts;
          await bobPage.gotoTimelineRealm(realmId);
          await expect.poll(() => privateReadCuts, { timeout: 90_000 }).toBeGreaterThan(cutsBeforeChat);
          const warning = bobPage.page.locator(".chat-panel .epoch-update-required-banner");
          const draft = bobPage.page.locator(".chat-input");
          const send = bobPage.page.locator(".send-chat-button");
          await expect(warning).toBeVisible();
          await draft.fill("Private checkpoint readiness");
          await expect(send).toBeDisabled();
          holdPrivateState = false;
          await bobPage.page.unroute(privateClaimResolve);
          privateClaimRouteOwner = undefined;
          await expect(send).toBeEnabled({ timeout: 120_000 });
          await expect(warning).toBeHidden();
          await draft.fill("");
          await expect(bobPage.page.locator(".chat-panel")).toHaveClass(/\binitial-sync-complete\b/, { timeout: 120_000 });
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
        }
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await testInfo.attach("kanban-first-reader-display-cost.json", { contentType: "application/json",
          body: JSON.stringify({ first_board_decrypt_ms: firstReaderCost.mark() - firstBoardStart,
            browser: await firstReaderCost.snapshot(firstBoardStart) }) });
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "B-bob-decrypted-card");

        // 5) Reload survival: the decrypted card must not flash-then-vanish when
        //    the live refresh clobbers the bootstrap backfill.
        await bobPage.page.reload({ waitUntil: "domcontentloaded" });
        await readyReaderBoard(bobPage, boardId, boardTitle);
        await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
        await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription]);
        await stepShot(bobPage.page, testInfo, "C-bob-card-survives-reload");
        expect(bobPrejoinOriginalReads,
          "late-member decrypt and reload must not depend on the prejoin founding original (Inkson #37)")
          .toBe(0);

        if (fault === "calendar-location") {
          const location = `Private community entrance ${stamp}`;
          const openCalendar = async (reader: JointUserPage) => {
            await dismissRecoveryNags(reader);
            await reader.page.locator(".kanban-card").filter({hasText: aliceCard}).first().click();
            const detail = reader.page.locator(".card-detail-modal");
            await expect(detail).toBeVisible();
            return detail.locator(".card-detail-calendar");
          };
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const creatorCalendar = await openCalendar(alicePage);
          await creatorCalendar.locator("button.card-detail-calendar-edit").click();
          const editor = alicePage.page.locator(".card-detail-calendar-editor-dialog");
          await expect(editor).toBeVisible();
          await editor.locator(".card-detail-calendar-start-input input").fill("2026-10-31T13:20:00");
          await editor.locator(".card-detail-calendar-end-input input").fill("2026-10-31T16:30:00");
          await editor.locator(".card-detail-calendar-timezone-input input").fill("Asia/Shanghai");
          await editor.locator(".card-detail-calendar-location-input input").fill(location);
          const write = alicePage.page.waitForResponse(response => {
            if (response.request().method() !== "POST" ||
                new URL(response.url()).pathname !== "/_arkret/self/events") return false;
            const event = response.request().postDataJSON()?.event;
            return eventIsInRealm(event, realmId) && event?.kind === "ak.strand.update";
          }, {timeout: 120_000});
          await editor.locator(".card-detail-save-button").click();
          const response = await write;
          expect(response.status(), await response.text()).toBeLessThan(400);
          expect(response.request().postData()).not.toContain(location);
          await expect(creatorCalendar).toContainText(location, {timeout: 90_000});
          const memberCalendar = await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await bobPage.page.reload({waitUntil: "domcontentloaded"});
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await openCalendar(bobPage);
          await expect(memberCalendar).toContainText(location, {timeout: 90_000});
          await assertE2eeStorageIsHardened(bobPage.page, [aliceDescription, location]);
          expect(bobPrejoinOriginalReads).toBe(0);
          await stepShot(bobPage.page, testInfo, "C-member-decrypted-calendar-location-after-reload");
          await bobPage.page.locator(".card-detail-close-button").click();
          await alicePage.page.locator(".card-detail-close-button").click();
        }

        if (fault === "late-transition-tail") {
          const carolSession = await createDpopUserSession(request, "xmenc-carol");
          expect(carolSession).toBeTruthy();
          const carol = carolSession!.user;
          await grantInviteConsentArkret(request, carolSession!.grantJwt, carol, alice.id);
          const locator = await issueInviteLocatorToken(request, carolSession!.grantJwt);
          expect(await alicePage.inviteFromAdmin(realmId, carol.id, carol.id, { token: locator })).toContain("invited");
          const flow = await openDpopUserPageFromSession(browser, carolSession!);
          expect(flow).toBeTruthy();
          carolPage = flow!.page;
          await carolPage.gotoHome();
          await carolPage.completeRecoveryKeySetupIfPrompted();
          await carolPage.acknowledgeRecommendedEncryptionPromptIfVisible();
          await acceptPrivateRealmInvitation(alicePage, carolPage, realmId);
          await waitForMlsCommit(request, realmId, carol.id, currentAliceGrant, 2);
          await carolPage.gotoTimelineRealm(realmId);
          // Bob was not a new recipient of this Welcome. His durable epoch-one
          // group must apply the accepted tail, rather than borrow Carol's secret.
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await stepShot(bobPage.page, testInfo, "C2-bob-after-next-accepted-commit");
        }

        // Joining grants visibility, not collaboration authority. The owner
        // explicitly permits card creation/placement and Description editing;
        // the field constraint does not grant Synthesis or metadata editing.
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.create", "ak.strand.move"],
        });
        await grantCapabilityEventApi(request, await currentAliceGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId: bob.id,
          actions: ["ak.strand.update"],
          constraints: [{
            constraint_kind: "field_access",
            effect: "allow",
            allowed_write_fields: ["content", "encrypted_content"],
          }],
        });

        if (!fault || fault === "late-transition-tail" || cardFault) {
          // Both members must be able to edit the same accepted encrypted
          // Strand, rather than merely decrypt each other's own cards.
          await addEncryptedDescription(bobPage.page, aliceCard, bobEditOfAliceCard);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, bobEditOfAliceCard);
        }

        // 6) Reverse direction: bob adds his own card; it must project back to
        //    alice (the admission fork historically broke BOTH directions).
        const bobColumn = bobPage.page
          .locator(".kanban-column")
          .filter({ hasText: listTitle })
          .first();
        await submitBoardCardDraft(bobColumn, bobCard);
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).toBeVisible({
          timeout: 45_000,
        });
        await expect(
          bobColumn.locator(".kanban-card").filter({ hasText: bobCard }),
        ).not.toHaveClass(/(?:^|\s)is-draft(?:\s|$)/, { timeout: 120_000 });
        await addEncryptedDescription(bobPage.page, bobCard, bobDescription);

        await openReaderBoard(alicePage, realmId, boardId, boardTitle);
        await expect(
          alicePage.page.locator(".kanban-card").filter({ hasText: bobCard }),
          "bob's card must project back to alice (reverse cross-member sync)",
        ).toBeVisible({ timeout: 90_000 });
        await expect(
          alicePage.page
            .locator(".board-card-redacted")
            .filter({ hasText: bobCard }),
        ).toHaveCount(0);
        await assertCardDecrypts(alicePage, bobCard, bobDescription);
        await assertE2eeStorageIsHardened(alicePage.page, [bobDescription]);
        await stepShot(alicePage.page, testInfo, "D-alice-sees-bob-card");

        if (!fault || cardFault) {
          await alicePage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, bobCard, bobDescription);
          await addEncryptedDescription(alicePage.page, bobCard, aliceEditOfBobCard);
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await readyReaderBoard(bobPage, boardId, boardTitle);
          await assertCardDecrypts(bobPage, bobCard, aliceEditOfBobCard);
        }

        // 7) Raw wire stays ciphertext for the private body: the encrypted realm
        //    must never expose alice's description verbatim in the event log.
        const rawEventsUrl = `${colandBaseUrl()}/_arkret/self/streams/scan`;
        const rawEvents = await request.fetch(rawEventsUrl, {
          method: "POST",
          data: canonicalJson({
            stream_ref: { kind: "realm", realm_id: realmId },
            after_position: historyTailAfterPosition,
            limit: 200,
          }),
          headers: {
            "content-type": "application/json",
            ...selfPathGrantHeaders({
              deviceKey: aliceSession.deviceKey,
              grantJwt: await currentAliceGrant(),
              method: "POST",
              url: rawEventsUrl,
            }),
          },
        });
        expect(rawEvents.status()).toBe(200);
        const rawEventBody = JSON.stringify(await rawEvents.json());
        expect(rawEventBody).not.toContain(aliceDescription);
        expect(rawEventBody).not.toContain(bobDescription);
        expect(rawEventBody).not.toContain(bobEditOfAliceCard);
        expect(rawEventBody).not.toContain(aliceEditOfBobCard);
        if (fault === "station-restart") {
          const proof = await restartRunnerStation(request);
          await testInfo.attach("kanban-station-process-restart.json", { contentType: "application/json", body: JSON.stringify(proof) });
          for (const reader of [alicePage, bobPage]) {
            await reader.page.reload({ waitUntil: "domcontentloaded" });
            await readyReaderBoard(reader, boardId, boardTitle);
            await assertCardDecrypts(reader, aliceCard, aliceDescription);
            await assertCardDecrypts(reader, bobCard, bobDescription);
          }
        }
        if (fault === "member-leave" || fault === "member-revoke") {
          await openReaderBoard(bobPage, realmId, boardId, boardTitle);
          await assertCardDecrypts(bobPage, aliceCard, aliceDescription);
          await bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard }).first().click();
          await bobPage.page.locator(".card-detail-tab-description").click();
          await expect(bobPage.page.locator(".card-description-panel")).toContainText(aliceDescription);
          const event = signedEventEnvelope({
            actorId: fault === "member-leave" ? bob.id : alice.id,
            realmId,
            kind: "ak.member.state",
            payload: { realm_id: realmId, member_actor_id: { kind: "account", account_id: bobSession.accountId },
              membership: fault === "member-leave" ? "leave" : "ban",
              reason: "kanban_access_revocation" },
          });
          const outcome = await submitSignedEventApi(request,
            fault === "member-leave" ? await bobPage!.currentSessionGrant() : await currentAliceGrant(),
            event, { context: `real kanban ${fault}` });
          assertAuthoritySubmitOutcome(outcome, event, `real kanban ${fault}`);
          const terminalCommit = outcome.commit as Record<string, unknown>;
          expect(typeof terminalCommit.commit_id).toBe("string");
          const assertClosed = async () => {
            await expect(bobPage!.page.getByText(aliceDescription, { exact: false })).toHaveCount(0, { timeout: 90_000 });
            await expect(bobPage!.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(0);
            await expect(bobPage!.page.locator('.kanban-panel .add-card-button:enabled')).toHaveCount(0);
          };
          await assertClosed();
          await bobPage.page.addInitScript(({ description, title }) => {
            const probe = { private_content_observed: false, enabled_write_observed: false };
            (window as unknown as { __cotestRevocationProbe: typeof probe }).__cotestRevocationProbe = probe;
            const check = () => {
              if (document.body?.innerText.includes(description)
                  || Array.from(document.querySelectorAll('.kanban-card')).some(card => card.textContent?.includes(title))) {
                probe.private_content_observed = true;
              }
              if (document.querySelector('.kanban-panel .add-card-button:enabled')) {
                probe.enabled_write_observed = true;
              }
            };
            new MutationObserver(check).observe(document, { childList: true, subtree: true, characterData: true,
              attributes: true, attributeFilter: ["disabled"] });
            check();
          }, { description: aliceDescription, title: aliceCard });
          await bobPage.page.reload({ waitUntil: "domcontentloaded" });
          await expect(bobPage.page.locator(".shell.app")).toBeVisible({ timeout: 90_000 });
          await bobPage.page.waitForTimeout(5_000);
          await assertClosed();
          const cold = await bobPage.page.evaluate(() =>
            (window as unknown as { __cotestRevocationProbe: {
              private_content_observed: boolean; enabled_write_observed: boolean } }).__cotestRevocationProbe);
          expect(cold.private_content_observed).toBe(false);
          expect(cold.enabled_write_observed).toBe(false);
          await openReaderBoard(alicePage, realmId, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          await testInfo.attach("kanban-membership-terminal-ui.json", { contentType: "application/json",
            body: JSON.stringify({ fault, event_id: event.event_id, commit_id: terminalCommit.commit_id,
              open_detail_invalidated: true, reload_remains_closed: true,
              cold_start_probe: cold, remaining_member_still_decrypts: true }) });
        }
        if (requestCase) {
          // The ordinary two-member recovery keeps its 10-minute ceiling.
          // The subsequent workload has 40 real writes and 21 board switches.
          testInfo.setTimeout(testInfo.timeout + 480_000);
          const cost = costs.find(entry => entry.reader === "alice")!.cost;
          const lists = (snapshot: Awaited<ReturnType<typeof cost.snapshot>>) => snapshot.http.filter(row =>
            /\/_arkret\/self\/realms\/[^/]+\/(spaces|strands)$/.test(row.path));
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          if (fault === "requests-websocket") {
            await expect.poll(() => cost.boardReadsIdleFor(2_000), {
              timeout: 30_000, message: "initial Board inventory and historical proof reads must settle before replay",
            }).toBe(true);
          }
          const first = await cost.snapshot();
          await testInfo.attach("kanban-request-first.json", { contentType: "application/json", body: JSON.stringify(first) });
          if (fault === "requests-websocket") {
            expect(subscriptionCut!.proof().real_websocket_costs.some(socket => socket.opened_channels.some(channel =>
              channel.operation === "ak.self.account.stream.subscribe.v1"))).toBe(true);
            const steadyStart = cost.mark("same-cut");
            // A real holder preference update wakes the Account channel while
            // leaving the Board's accepted Realm cut unchanged.
            const preference = prepareHolderPreferenceReset(request, aliceSession, currentAliceGrant);
            await subscriptionCut!.repeatSameCut(preference.eventId, preference.submit);
            await alicePage.page.waitForTimeout(2_000);
            const steady = await cost.snapshot(steadyStart);
            await testInfo.attach("kanban-request-same-cut-20.json", { contentType: "application/json", body: JSON.stringify(steady) });
            expect(lists(steady)).toHaveLength(0);
            expect(steady.http.filter(row => row.path === "/_arkret/self/streams/scan")).toHaveLength(0);
          } else {
            expect(subscriptionCut!.proof().rejected_real_connections).toBeGreaterThan(0);
            expect(first.http.some(row => isHttpSubscriptionPath(row.path))).toBe(true);
            expect((await subscriptionCut!.httpProof())?.successful ?? 0).toBeGreaterThan(0);
          }
          await grantCapabilityEventApi(request, await currentAliceGrant(), {
            ownerId: alice.id, realmId, subjectId: bob.id, actions: ["ak.message.create"],
          });
          const ordinaryStart = cost.mark("ordinary-messages");
          const ordinary: string[] = [];
          let ordinaryCommit = "";
          let ordinaryHead: CommitStreamHead | undefined;
          await bobPage.gotoTimelineRealm(realmId);
          await bobPage.page.bringToFront();
          for (let index = 0; index < 20; index += 1) {
            const receipt = bobPage.page.waitForResponse(response => {
              const request = response.request();
              if (response.status() >= 300 || request.method() !== "POST"
                  || new URL(request.url()).pathname !== "/_arkret/self/events") return false;
              const event = request.postDataJSON()?.event;
              return eventIsInRealm(event, realmId) && event?.kind === "ak.message.create";
            }, { timeout: 90_000 });
            const sender = bobPage;
            const body = `Net ordinary ${stamp}/${index}`;
            const feed = sender.page.locator(".message-list");
            const [response] = await Promise.all([
              receipt,
              sender.sendTimelineMessage(realmId, body),
              // Follow the newest rows as the virtual feed grows. The normal
              // sender still checks the canonical settled row after enqueue.
              receipt.then(() => expect.poll(async () => {
                await feed.evaluate(element => { element.scrollTop = element.scrollHeight; });
                return sender.timelineEvent(body).isVisible();
              }, { timeout: 60_000 }).toBe(true)),
            ]);
            const event = response.request().postDataJSON().event as Record<string, unknown>;
            const outcome = await response.json();
            assertAuthoritySubmitOutcome(outcome, event, `ordinary message ${index + 1}/20`);
            ordinary.push(String(event.event_id)); ordinaryCommit = String(outcome.commit.commit_id);
            ordinaryHead = { stream_ref: outcome.commit.stream_ref,
              stream_position: outcome.commit.stream_position, commit_id: outcome.commit.commit_id };
          }
          expect(new Set(ordinary).size).toBe(20);
          await testInfo.attach("kanban-request-ordinary-accepted-cut.json", {
            contentType: "application/json",
            body: JSON.stringify({ accepted_count: ordinary.length,
              final_event_id: ordinary.at(-1), final_commit_id: ordinaryCommit }),
          });
          const ordinaryDelivered = await subscriptionCut!.waitForCut(ordinary.at(-1)!, ordinaryCommit);
          await waitForDurableCurrentCut(alicePage.page, ordinaryHead!);
          const ordinaryCost = await cost.snapshot(ordinaryStart);
          expect(lists(ordinaryCost)).toHaveLength(0);
          await testInfo.attach("kanban-request-ordinary-messages-20.json", { contentType: "application/json",
            body: JSON.stringify({ accepted_messages: ordinary, delivered: ordinaryDelivered, browser: ordinaryCost }) });
          expect(typeof latestCardEventId).toBe("string");
          const cardId = retypeEventDerivedId(latestCardEventId!, "strand");
          const preLifecycleHead = await readRealmSnapshotHead(
            request,
            await currentAliceGrant(),
            colandBaseUrl(),
            realmId,
          );
          expect(preLifecycleHead.status()).toBe(200);
          const preLifecycleEntries = ((await preLifecycleHead.json()).entries ?? []) as Array<{
            selector: { kind: string; strand_id?: string };
            revision: { commit_id: string };
          }>;
          const initialCardRow = preLifecycleEntries.find(
            row => row.selector.kind === "strand" && row.selector.strand_id === cardId,
          );
          expect(initialCardRow, "current Strand revision before lifecycle loop").toBeDefined();
          const changedStart = cost.mark("real-lifecycle");
          const accepted: string[] = [];
          let lastCommitId = initialCardRow!.revision.commit_id;
          let lifecycleHead: CommitStreamHead | undefined;
          // Twenty real alternating lifecycle changes retain the same Card
          // identity and finish Active; none is a synthetic current response.
          for (let index = 0; index < 20; index += 1) {
            const event = signedEventEnvelope({ actorId: alice.id, realmId,
              kind: index % 2 === 0 ? "ak.strand.archive" : "ak.strand.restore",
              payload: { strand_id: cardId, expected_commit_id: lastCommitId } });
            const outcome = await submitSignedEventApi(request, await currentAliceGrant(), event,
              { context: `kanban real lifecycle change ${index + 1}/20` });
            lastCommitId = String((outcome.commit as Record<string, unknown>).commit_id);
            const commit = outcome.commit as CommitStreamHead;
            lifecycleHead = { stream_ref: commit.stream_ref,
              stream_position: commit.stream_position, commit_id: commit.commit_id };
            accepted.push(String(event.event_id));
          }
          expect(new Set(accepted).size).toBe(20);
          const delivered = await subscriptionCut!.waitForCut(accepted.at(-1)!, lastCommitId);
          await waitForDurableCurrentCut(alicePage.page, lifecycleHead!);
          const deliveredHttpCost = await subscriptionCut!.httpProof();
          await readyReaderBoard(alicePage, boardId, boardTitle);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const changes = await cost.snapshot(changedStart);
          expect(Object.values(changes.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          expect(lists(changes)).toHaveLength(0);
          await testInfo.attach("kanban-request-real-changes-20.json", { contentType: "application/json", body: JSON.stringify(changes) });
          await testInfo.attach("kanban-request-transport-cut.json", { contentType: "application/json",
            body: JSON.stringify({ ...subscriptionCut!.proof(), accepted_lifecycle_events: accepted,
              delivered, http_stream_cost: deliveredHttpCost, final_original_card_decrypts: true }) });
          const otherCard = `Other board card ${stamp}`;
          const otherBoardTitle = `Other board ${stamp}`;
          const otherBoardId = await buildEncryptedBoardListCard(alicePage.page, realmId,
            otherBoardTitle, `Other list ${stamp}`, otherCard);
          await waitForDurableCurrentCut(alicePage.page,
            await readCommitStreamHeadApi(request, await currentAliceGrant(), realmId));
          const switchingStart = cost.mark("board-switches");
          for (let index = 0; index < 20; index += 1) {
            await selectBoard(alicePage.page, realmId,
              index % 2 === 0 ? boardId : otherBoardId,
              index % 2 === 0 ? boardTitle : otherBoardTitle);
          }
          await selectBoard(alicePage.page, realmId, boardId, boardTitle);
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toBeVisible();
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: otherCard })).toHaveCount(0);
          await assertCardDecrypts(alicePage, aliceCard, aliceDescription);
          const switching = await cost.snapshot(switchingStart);
          expect(lists(switching)).toHaveLength(0);
          expect(Object.values(switching.maximum_parallel_lists).every(value => value <= 1)).toBe(true);
          await testInfo.attach("kanban-request-rapid-board-switch.json", { contentType: "application/json",
            body: JSON.stringify({ user_board_switches: 21, final_target_content_verified: true,
              switch_elapsed_ms: switching.observed_ms - switchingStart, browser: switching }) });
        }
        outboundFault?.assertExactReplay();
        if (cardFault) {
          await expect(alicePage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await expect(bobPage.page.locator(".kanban-card").filter({ hasText: aliceCard })).toHaveCount(1);
          await testInfo.attach("card-placement-final-originals.json", { contentType: "application/json", body: JSON.stringify(await cardFault.assertOneCardAndPlacement()) });
        }
      } catch (error) {
        if (fault === "history-after-501") {
          await testInfo.attach("kanban-history-recovery-stage.json", {
            contentType: "application/json", body: JSON.stringify({ stage: historyStage }),
          });
        }
        const records = await readCreatorRecords(alicePage.page, true).catch(() => []);
        await testInfo.attach("safe-creator-cross-member-failure-coordinates", {
          contentType: "application/json",
          body: JSON.stringify({ fault: fault ?? "ordinary", records: records.map(record => ({
            scope: record.intent.effective_scope, state: record.state,
            accepted: record.receipt?.accepted_genesis_event_id,
            checkpoints: record.checkpoint_coordinates,
          })) }, null, 2),
        });
        throw error;
      } finally {
        for (const [index, entry] of costs.entries()) {
          try {
            const name = `kanban-browser-cost-${entry.reader}-${index}.json`;
            const file = testInfo.outputPath(name);
            await writeFile(file, JSON.stringify(await entry.cost.snapshot()));
            await testInfo.attach(name, { path: file, contentType: "application/json" });
          } finally {
            entry.cost.dispose();
          }
        }
        holdPrivateState = false;
        if (privateClaimRouteOwner && !privateClaimRouteOwner.isClosed()) {
          await privateClaimRouteOwner.unroute(privateClaimResolve);
        }
        await outboundFault?.dispose();
        await cardFault?.dispose();
        await Promise.allSettled([
          bobPage?.close() ?? Promise.resolve(),
          carolPage?.close() ?? Promise.resolve(),
          alicePage.close(),
        ]);
        if (profile) {
          if (path.dirname(path.resolve(profile)) !== path.resolve(os.tmpdir()) || path.basename(profile) !== profileName) {
            throw new Error("card profile cleanup escaped its task temp directory");
          }
          await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
        if (readerProfile) {
          if (path.dirname(path.resolve(readerProfile)) !== path.resolve(os.tmpdir())
              || path.basename(readerProfile) !== readerProfileName) {
            throw new Error("history reader profile cleanup escaped its task temp directory");
          }
          await rm(readerProfile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
        }
      }
    });
  }

});
