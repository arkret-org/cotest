import { scenarioTiming } from "../../helpers/scenario-timing";
import { exactEventResponse } from "../../helpers/exact-event-response";
import { prepareAccountStreamOutage, cutAccountStream } from "../../helpers/account-stream-outage";
import { saveSavfoxChannel, verifySavfoxListener } from "../../helpers/agent-sidecar-product-ui";
import { accountRow, withDiscussionUsersPanel } from "../../helpers/product-locators";
import { advanceDeviceReview } from "../../helpers/sidecar-device-review";
import { deviceAllocationCounts, deviceAddEvidence, deviceClaimEvidence, deviceFoldPair, type DeviceFoldEntry, verifyDeviceAddReplay, verifyDeviceAddSequence, verifyDeviceClaimReplay } from "../../helpers/sidecar-device-replay";
import { publicScreenshot } from "../../helpers/screenshots";
import { expectPlaintextMessage, renderedMessageId } from "../../helpers/message-evidence";
import { openCardMembers } from "../../helpers/kanban-product-ui";
import { accountActorId } from "../../helpers/coland-api";
import { agentMemberRow } from "../../helpers/product-locators";
import { actorRow } from "../../helpers/product-locators";
import { authorizeSavfoxRuntime, PRIVATE_COMPOSER_SCOPE_LABEL, openSidecarDiscussionFeed, sourceCardDiscussionAddress, confirmSidecarSourceCardGrant, confirmAgentStrandMessageGrant, openSavfoxArkretChannel, provisionAgent, pairManagedSavfoxAgent, addAgentToRealm, composeSourceAgentMention, createSidecarSourceCard, approvePrivateAgentReply, submitSidecarComposerDraft, waitForSidecarEnsureAcceptance, eventIdFromMessage } from "../../helpers/agent-sidecar-product-ui";
import { uint64Decimal } from "../../helpers/uint64-decimal";
import { observeNativeSearch } from "../../helpers/native-search";
import { openAndPairSecondController } from "../../helpers/paired-controller";
import { allowDirectChatReplies, observeDirectReplyWrites } from "../../helpers/direct-replies";
import { agentTopicChats, setOwnedAgentLifecycleViaAdmin } from "../../helpers/direct-structure";
import { revealTimelineEvent } from "../../helpers/timeline-visibility";
import {
  expect,
  operationSelector,
  type APIRequestContext,
  type BrowserContext,
  type Locator,
  type Page,
  type Request,
  type Response,
  type Route,
  type TestInfo,
} from "../../helpers/arkret-test";
import { readFile } from "node:fs/promises";
import { addressedModelReceipt } from "../../helpers/private-reply-evidence";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type {
  AccountId,
  SidecarView,
} from "../../helpers/generated/spec-wire-objects";
import { colandBaseUrl } from "../../helpers/env";
import {
  deliverInviteWithConsentGrant,
  grantInviteConsentArkret,
} from "../../helpers/contact-api";
import {
  directFoundingKinds,
  decodeIngressEvents,
  requireEventRealmId,
  type IngressEvent,
} from "../../helpers/event-ingress";
import {
  test as jointTest,
  type JointRealmFixture,
} from "../../helpers/joint-fixture";
import {
  assertAuthoritySubmitOutcome,
  canonicalJson,
  sha256CanonicalJson,
  grantCapabilityEventApi,
} from "../../helpers/coland-api";
import { readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";
import {
  type DpopUserSession,
  type JointUserPage,
  selfPathHeadersForDpopSession,
} from "../../helpers/users";

const ORIGINAL_COMPOSER_SCOPE_LABEL = /^(?:Send to this Realm discussion; visible to authorized readers of this scope|Visible to the two participants in this direct conversation)$/;
const ACCOUNT_SUBSCRIBE_PATH = "/_arkret/self/account/subscribe";
const DIRECT_CONVERSATIONS_RESOLVE_PATH =
  "/_arkret/self/direct-conversations/resolve";
const KEYPACKAGES_CLAIM_PATH = "/_arkret/self/keys/keypackages/claim";
const EVENTS_SUBMIT_PATH = "/_arkret/self/events";
const MLS_TRANSACTION_KINDS = ["ak.mls.commit"];

const isEventsSubmit = ({ pathname }: URL) => pathname === EVENTS_SUBMIT_PATH;

type DirectConversationBinding = {
  realm_id: string;
  main_strand_id: string;
  binding_event_id: string;
};

// One joint chain, not a set of independent unit tests: a single Agent goes
// through provisioning, its first runtime pairing, a replacement pairing while
// the previous runtime is still active, Direct Conversation materialization
// with a crash in the middle, and finally a real user message answered by the
// live runtime. Every later phase consumes state produced by the earlier ones.
jointTest.describe.configure({ mode: "serial" });
jointTest.setTimeout(1_200_000);

// Runtime configuration displays a signed key claim. Automatic failure
// captures must not retain those credentials as pixels or browser recordings.
const privatePairingTest = jointTest.extend({
  trace: "off", screenshot: "off", video: "off",
  prepareJointAlicePage: async ({}, use) => {
    await use(async page => { await prepareAccountStreamOutage(page,
      operationSelector("POST", ACCOUNT_SUBSCRIBE_PATH)); });
  },
});
privatePairingTest.describe("Agent Savfox split live @fully-implemented", () => {
  privatePairingTest(
    "pairs, replaces the runtime key, resumes a crashed direct conversation, and answers a real message",
    async ({ browser, jointRealm, request }, testInfo) => {
      // The two-device claim and Add replay now precede two further runtime
      // phases. Budget for the entire sequence without extending any local
      // readiness, delivery, or failure deadline.
      jointTest.setTimeout(2_400_000);

      // The scenario can also be selected without the runner's `-StartSavfox`
      // switch, so only run when both endpoints are supplied by the managed
      // runner or an external gateway. Follow the repo convention (README test tiers:
      // "a missing prerequisite must be an explicit test.skip with a
      // machine-readable reason") and skip instead of hard-throwing, which
      // otherwise reds the smoke/full gate on every run.
      const savfoxBaseUrlRaw = process.env.COTEST_SAVFOX_BASE_URL?.trim();
      const savfoxTokenRaw = process.env.COTEST_SAVFOX_TOKEN?.trim();
      if (
        (process.env.COTEST_REQUIRE_SAVFOX === "1" ||
          process.env.COTEST_REQUIRE_FULL_E2E === "1") &&
        (!savfoxBaseUrlRaw || !savfoxTokenRaw)
      ) {
        throw new Error(
          "COTEST_REQUIRE_SAVFOX=1 / COTEST_REQUIRE_FULL_E2E=1 but the Savfox base URL or token is missing",
        );
      }
      jointTest.skip(
        !savfoxBaseUrlRaw || !savfoxTokenRaw,
        "PRECONDITION_SAVFOX_UNAVAILABLE: COTEST_SAVFOX_BASE_URL / COTEST_SAVFOX_TOKEN unset (run with scripts/run-joint-e2e.ps1 -StartSavfox or provide an external gateway)",
      );
      const timing = scenarioTiming("prepare-members");
      const savfoxBaseUrl = savfoxBaseUrlRaw!.replace(/\/$/, "");
      const savfoxToken = savfoxTokenRaw!;
      const inkson = jointRealm.alicePage.page;
      const agentSlug = `savfox-live-${Date.now().toString(36)}`;
      const lifecycleEvidenceOnly =
        process.env.COTEST_AGENT_LIFECYCLE_EVIDENCE_ONLY === "1";
      if (process.env.COTEST_SEARCH_ACCEPTANCE === "1" && lifecycleEvidenceOnly) {
        throw new Error("search privacy acceptance requires the complete Sidecar chain");
      }
      // Bob is a real ordinary member of the source Realm. He is deliberately
      // neither a controller nor an Agent and later proves the non-disclosure
      // boundary against a known Sidecar id.
      if (!lifecycleEvidenceOnly) {
        const consent = await grantInviteConsentArkret(
          request,
          jointRealm.bobSession.grantJwt,
          jointRealm.bob,
          jointRealm.alice.id,
        );
        const delivery = await deliverInviteWithConsentGrant(request, {
          inviterId: jointRealm.alice.id,
          inviterToken: jointRealm.aliceToken,
          realmId: jointRealm.realmId,
          inviteeId: jointRealm.bob.id,
          consentGrantRef: consent.eventRef,
          originServer: "server1",
          recipientServer: "server1",
        });
        expect(delivery.outcome.disclosed_outcome).toBe("delivered");
        await jointRealm.bobPage.acceptInvite(jointRealm.realmId);
      }

      timing.mark("provision-agent");
      const firstPairing = await provisionAgent(inkson, agentSlug);
      const savfoxContext = await browser.newContext();
      const savfox = await savfoxContext.newPage();
      let secondController: JointUserPage | undefined;
      let unaddressedRuntimeContext: BrowserContext | undefined;
      try {
        timing.mark("pair");
        await openSavfoxArkretChannel(savfox, savfoxBaseUrl, savfoxToken);

        const firstBinding = await authorizeSavfoxRuntime(inkson, savfox, firstPairing);
        await verifySavfoxListener(savfox);
        timing.mark("replace-runtime");
        // Disconnecting the local runtime does not revoke its Station key.
        // Only the subsequent signed replacement can supersede that key.
        await openSavfoxArkretChannel(savfox, savfoxBaseUrl, savfoxToken);
        await savfox.getByRole("checkbox", { name: "Confirm disconnecting the current agent" }).click();
        await savfox.getByRole("button", { name: "Disconnect current agent", exact: true }).click();
        await expect(savfox.locator(".arkret-pairing")).toContainText("Disconnected.", { timeout: 60_000 });
        // A late account-backup prompt owns focus after the initial pairing.
        await inkson.bringToFront();
        await jointRealm.alicePage.completeRecoveryKeySetupIfPrompted(2_000);
        const replacementBinding = await authorizeSavfoxRuntime(inkson, savfox, firstPairing, firstBinding, true, true);
        await verifySavfoxListener(savfox);

        timing.mark("prepare-direct");
        // ── Phase 7: Direct Conversation materialization survives a crash ──
        // Cut the signed MLS Commit / Welcome submission exactly once, reload
        // the client, and let it resume. `contact-and-direct-conversation.md`
        // requires the resumed run to replay the SAME Commit and Welcome
        // instead of authoring a second one, and it must not claim a second
        // peer KeyPackage.
        await inkson.reload();
        await expect(inkson.locator(".agent-admin")).toBeVisible({
          timeout: 120_000,
        });
        const mlsSubmissions = trackMlsSubmissions(inkson);
        const keyPackageClaims = countRequests(inkson, KEYPACKAGES_CLAIM_PATH);
        const bindings = trackDirectConversationBindings(inkson);
        const replyWrites = observeDirectReplyWrites(inkson);
        const openResponses: string[] = [];
        inkson.on("response", (response) => {
          if (new URL(response.url()).pathname.includes("direct-conversation")) {
            openResponses.push(`${response.request().method()} ${new URL(response.url()).pathname}: ${response.status()}`);
          }
        });
        timing.mark("cut-submission");
        const crash = await cutFirstMlsTransactionSubmission(inkson);

        await openOwnAgentDirectChat(inkson, agentSlug, firstPairing.agentId);
        let crashedEventIds: string[];
        try {
          crashedEventIds = await crash.waitForCutSubmission();
        } catch (error) {
          const toasts = await inkson.locator(".toast-item").allTextContents();
          throw new Error(
            `Agent Direct Conversation did not submit MLS: ` +
              JSON.stringify({
                openResponses,
                keyPackageClaims: keyPackageClaims.count(),
                mlsSubmissions: mlsSubmissions.diagnostics(),
                toasts,
                currentUrl: inkson.url(),
              }),
            { cause: error },
          );
        }
        expect(
          crashedEventIds.length,
          "the cut submission must carry the signed Commit and Welcome",
        ).toBeGreaterThan(0);
        const claimRequestsAtCrash = keyPackageClaims.count();
        expect(claimRequestsAtCrash).toBeGreaterThan(0);
        timing.mark("reload-and-resume");
        await crash.restore();

        const replayed = () => mlsSubmissions.all().filter(
          (events) => events.map((event) => event.eventId).join("|") === crashedEventIds.join("|"),
        );
        await inkson.reload();
        await openOwnAgentDirectChat(inkson, agentSlug, firstPairing.agentId, {
          retryUntilChatReady: true,
          resumedSubmissionReady: async () => replayed().length >= 2 &&
            (await bindings.all()).length > 0,
          diagnostics: () => JSON.stringify(mlsSubmissions.diagnostics()),
        });
        await expect(inkson.locator(".chat-panel")).toBeVisible({
          timeout: 180_000,
        });
        await expect(inkson.locator(".chat-input")).toBeVisible({
          timeout: 30_000,
        });

        expect(
          replayed().length,
          "the cut submission must have been retried after the reload",
        ).toBeGreaterThanOrEqual(2);
        await testInfo.attach("direct-mls-public-governance-diagnostics", {
          body: JSON.stringify(mlsSubmissions.diagnostics()),
          contentType: "application/json",
        });
        expect(
          mlsSubmissions.distinctEventIds("ak.mls.commit", "1"),
          "a resumed materialization must not author a second epoch-1 Commit",
        ).toHaveLength(1);
        expect(
          keyPackageClaims.count(),
          "resuming the frozen MLS unit must not make another peer KeyPackage claim request",
        ).toBe(claimRequestsAtCrash);

        // The canonical binding is idempotent across the crash: every resolve
        // returns the same Realm, main Strand and first exact-pair MLS Commit, so the generic
        // MLS reconciler never raced a second Direct Conversation into being.
        const resolvedBindings = await bindings.all();
        expect(resolvedBindings.length).toBeGreaterThan(0);
        for (const binding of resolvedBindings) {
          expect(binding).toEqual(resolvedBindings[0]);
        }

        timing.mark("direct-reply");
        // ── Phase 8: a real user message is answered by the live runtime ──
        // The controller grants this exact Chat permission before asking for a reply.
        await allowDirectChatReplies(inkson, firstPairing.agentId, resolvedBindings[0].realm_id, resolvedBindings[0].main_strand_id, replyWrites);
        const prompt = "请只回复 pong";
        await inkson.locator(".chat-input").fill(prompt);
        await jointRealm.alicePage.clickWithPassivePromptRetry(
          inkson.locator(".send-chat-button"),
        );
        await expect(
          inkson.locator(".chat-message").filter({ hasText: prompt }),
        ).toBeVisible({ timeout: 30_000 });

        const pongBody = inkson
          .locator(".content-block-text")
          .filter({ hasText: /^pong(?:\r?\n|$)/ });
        const pongMessage = inkson
          .locator(".chat-message")
          .filter({ has: pongBody });
        await expect(pongMessage).toBeVisible({ timeout: 180_000 });
        expect((await pongBody.innerText()).split(/\r?\n/, 1)[0]).toBe("pong");
        await expectPlaintextMessage(pongMessage);
        await expect(
          pongMessage.locator(".member-badge-agent"),
        ).toBeVisible();
        await expect(
          pongMessage.locator(".crypto-status-needs-verification"),
        ).toHaveCount(0);

        // Realm receive and its durable signer evidence must survive a reload
        // without an Account notification carrying the Agent reply again.
        const acceptedReplyId = await eventIdFromMessage(pongMessage);
        // Reload terminates the existing stream itself. Install the cut first
        // and prove the new request was blocked after that real reload.
        const accountOutage = cutAccountStream(inkson);
        try {
          await inkson.reload();
          await expect.poll(accountOutage.blockedCount, { timeout: 30_000 }).toBeGreaterThan(0);
          await expect(pongMessage).toBeVisible({ timeout: 180_000 });
          expect(await eventIdFromMessage(pongMessage)).toBe(acceptedReplyId);
          await expectPlaintextMessage(pongMessage);
          await expect(pongMessage.locator(".member-badge-agent")).toBeVisible();
          await expect(pongMessage.locator(".crypto-status-needs-verification")).toHaveCount(0);
          await expect(inkson.getByText(/GroupStateError\(PendingCommit\)/)).toHaveCount(0);
        } finally {
          await accountOutage.restore();
        }

        await agentTopicChats(inkson, process.env.COTEST_SAVFOX_MODEL_RECEIPTS?.trim() ?? "", { request, token: jointRealm.aliceSession.grantJwt, agentId: firstPairing.agentId });

        if (lifecycleEvidenceOnly) {
          const directConversationUrl = inkson.url();
          const responseEventId = await eventIdFromMessage(pongMessage);
          expect(responseEventId).toMatch(/^ak:event:/);

          const openAgentDetails = async () => {
            await inkson.goto("/agents", {
              waitUntil: "domcontentloaded",
            });
            const row = inkson
              .locator(".agent-admin-row")
              .filter({ hasText: agentSlug })
              .first();
            await expect(row).toBeVisible({ timeout: 120_000 });
            await row.click();
          };
          const assertFrozenHistoricalEvent = async () => {
            await inkson.goto(directConversationUrl, {
              waitUntil: "domcontentloaded",
            });
            const historicalMessage = inkson
              .locator(".chat-message")
              .filter({ has: inkson.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ }) })
              .last();
            await expect(historicalMessage).toBeVisible({ timeout: 180_000 });
            expect(await eventIdFromMessage(historicalMessage)).toBe(responseEventId);
            await expectPlaintextMessage(historicalMessage);
            await expect(
              historicalMessage.locator(".member-badge-agent"),
            ).toBeVisible();
            await expect(
              historicalMessage.locator(".crypto-status-needs-verification"),
            ).toHaveCount(0);
          };

          await setOwnedAgentLifecycleViaAdmin(inkson, firstPairing.agentId, false);
          await assertFrozenHistoricalEvent();

          await setOwnedAgentLifecycleViaAdmin(inkson, firstPairing.agentId, true);
          await assertFrozenHistoricalEvent();

          await openAgentDetails();
          await inkson.locator(".agent-admin-deactivate-button").click();
          await inkson
            .locator(".agent-admin-deactivate-confirm-input input, .agent-admin-deactivate-confirm-input textarea")
            .fill("DEACTIVATE");
          await inkson
            .locator(".agent-admin-deactivate-confirm-button")
            .click();
          await expect(inkson.locator(".agent-admin .write-status")).toContainText(
            "Agent deactivated permanently.",
            { timeout: 180_000 },
          );
          await assertFrozenHistoricalEvent();

          await testInfo.attach("agent-lifecycle-evidence-live", {
            body: Buffer.from(
              JSON.stringify(
                {
                  schema: "cotest.agent_lifecycle_evidence_live.v1",
                  agent_id: firstPairing.agentId,
                  response_event_id: responseEventId,
                  verified_after_lifecycle_states: [
                    "paused",
                    "active",
                    "deactivated",
                  ],
                  historical_event_identity_preserved: true,
                },
                null,
                2,
              ),
            ),
            contentType: "application/json",
          });
          return;
        }

        // A distinct second device for the same controller is paired before
        // Sidecar creation. It remains on the account home surface while
        // Device 1 authors the request and observes the reply, so the two
        // devices begin recovery with deliberately different local histories.
        const secondControllerFlow = await openAndPairSecondController(
          browser,
          request,
          jointRealm,
        );
        secondController = secondControllerFlow.page;
        expect(secondControllerFlow.accountId).toEqual(
          jointRealm.aliceSession.accountId,
        );
        expect(secondControllerFlow.deviceId).not.toBe(
          jointRealm.alice.deviceId,
        );
        await expect(
          secondController.page.locator(".sidecar-security-state"),
        ).toHaveCount(0);

        // A paired, offline sibling must not be enrolled by an Agent grant.
        await secondController.page.context().setOffline(true);

        timing.mark("private-reply");
        // ── Phase 9: route a source-card prompt through the private Sidecar ──
        // Direct Conversation above proves the runtime can speak Arkret. This
        // phase proves the actual Sidecar contract: the controller adds the
        // paired runtime to a shared Realm, enables scoped participation, then
        // routes a source-card mention into the private backing scope. Savfox
        // consumes that accepted request and its reply is refolded by Inkson
        // back into the same hosted source card.
        await addAgentToRealm(jointRealm.alicePage, jointRealm.realmId, firstPairing.agentId);
        const sourceCard = await createSidecarSourceCard(
          inkson,
          jointRealm.realmId,
          `Sidecar source ${Date.now().toString(36)}`,
        );
        await confirmSidecarSourceCardGrant(inkson, sourceCard, jointRealm.realmId,
          jointRealm.aliceSession.accountId, firstPairing.agentId);
        await openCardMembers(sourceCard);
        const sourceAgent = agentMemberRow(sourceCard, accountActorId(firstPairing.agentId).account_id);
        await expect(sourceAgent).toBeVisible({ timeout: 120_000 });
        const sidecarPrompt = "请在私有 Sidecar 中只回复 pong";
        await composeSourceAgentMention(
          sourceCard,
          sourceAgent,
          firstPairing.agentId,
          sidecarPrompt,
        );
        // The unknown-current encrypted control becomes the hidden secure
        // alternate when this source scope resolves to plaintext. Resolve the
        // enabled Send control before click can retain that old DOM node.
        try {
          await expect.poll(async () => ({
            enabled: await sourceCard.locator(".send-chat-button").isEnabled(),
            privateSidecar: (await sourceCard.locator(".composer-send-scope").innerText()) === PRIVATE_COMPOSER_SCOPE_LABEL,
            boundAgent: await accountRow(sourceCard, ".mention-chip", { principal_id: firstPairing.agentId, station_id: jointRealm.aliceSession.accountId.station_id }).count(),
          }), { timeout: 30_000 }).toEqual({ enabled: true, privateSidecar: true, boundAgent: 1 });
        } catch (error) {
          await testInfo.attach("source-card-send-blockers", {
            body: Buffer.from(JSON.stringify({
              blockers: await sourceCard.locator(".send-chat-button")
                .getAttribute("data-send-blockers").catch(() => null),
            })),
            contentType: "application/json",
          });
          throw error;
        }
        let ensureCutFaults = 0;
        let initialEnsureAccepted = false;
        let frozenEnsureBody: string | undefined;
        const ensureCutFault = async (route: Route) => {
          const outgoing = route.request();
          if (!initialEnsureAccepted && outgoing.method() === "POST") {
            const body = outgoing.postData()!;
            if (frozenEnsureBody === undefined) frozenEnsureBody = body;
            expect(body, "Sidecar cut recovery must replay the original signed request").toBe(frozenEnsureBody);
            if (ensureCutFaults === 0) {
              ensureCutFaults += 1;
              await route.fulfill({
                status: 503,
                contentType: "application/problem+json",
                body: JSON.stringify({
                  type: "https://arkret.org/problems/temporarily_unavailable",
                  title: "Temporarily unavailable",
                  status: 503,
                  recovery_class: "retry_exact_backoff",
                  detail: "fixture: accepting stream head advanced before the unit",
                }),
              });
              return;
            }
          }
          await route.continue();
        };
        await inkson.route("**/_arkret/self/sidecars/ensure", ensureCutFault);
        const privateSourceStrand = decodeURIComponent(new URL(inkson.url()).pathname).split("/task/")[1]?.split("/")[0];
        expect(privateSourceStrand).toMatch(/^ak:strand:/);
        // Ensure acceptance establishes the scope; it is not acceptance of
        // the original message. Observe that separate protocol boundary
        // before requiring the accepted-draft UI transition.
        let privateSubmission: Request;
        let sidecarId: string;
        try {
          // The retained draft may issue a new ensure after owner approval.
          const ensureResponsePromise = waitForSidecarEnsureAcceptance(inkson, testInfo).then(id => {
            initialEnsureAccepted = true;
            return id;
          });
          [sidecarId, privateSubmission] = await Promise.all([
            ensureResponsePromise,
            submitSidecarComposerDraft(sourceCard, {
              controller: jointRealm.aliceSession.accountId,
              agent: { principal_id: firstPairing.agentId, station_id: jointRealm.aliceSession.accountId.station_id },
              project: jointRealm.realmId,
            }, ensureResponsePromise, true),
          ]);
          expect(ensureCutFaults).toBe(1);
        } finally {
          await inkson.unroute("**/_arkret/self/sidecars/ensure", ensureCutFault);
        }
        expect(sidecarId).toMatch(/^ak:realm:/);
        await assertSidecarNonDisclosure(
          request,
          jointRealm,
          sidecarId,
        );
        // Check the embedded access badge and typed readiness before the messages.
        await expect(inkson.locator(".sidecar-security-state")).toBeAttached({
          timeout: 120_000,
        });
        await expect(inkson.locator(".sidecar-security-state")).toHaveText(
          "E2EE",
          { timeout: 180_000 },
        );
        const readySidecar = await readSidecarCurrent(
          request,
          jointRealm,
          sidecarId,
        );
        expect(readySidecar.access_readiness).toBe("ready");
        expect(readySidecar.effective_endpoints.map(row => row.agent_account_id)).toContainEqual(accountActorId(firstPairing.agentId).account_id);
        const privateResponse = await privateSubmission.response();
        expect(readySidecar.main_strand_id).not.toBe(privateSourceStrand);
        expect(privateResponse, "the original private Send must reach Event admission").not.toBeNull();
        if (!privateResponse) throw new Error("the original private Send did not reach Event admission");
        const privateEvent = eventSubmissions(privateResponse.request().postData()).find(event =>
          event.kind === "ak.message.create" && event.payload?.strand_id === readySidecar.main_strand_id);
        expect(privateEvent?.scope_ref).toEqual({ kind: "realm",
          realm_id: sidecarId });
        expect(privateResponse.status(), "private message admission response").toBe(200);
        assertAuthoritySubmitOutcome(await privateResponse.json() as Record<string, unknown>, privateEvent!, "original private Send");
        // After explicit private enrollment, Send retains the original draft.
        // Accepted private
        // input clears once; restored private history cannot route a new draft.
        await expect(sourceCard.locator(".chat-input")).toHaveValue("", {
          timeout: 30_000,
        });
        await expect(sourceCard.locator(".composer-send-scope")).toHaveText(ORIGINAL_COMPOSER_SCOPE_LABEL);
        await expect(sourceCard.locator(".composer-send-scope")).toBeVisible();

        const requestMessage = sourceCard
          .locator(".chat-message")
          .filter({ hasText: sidecarPrompt })
          .last();
        await expect(requestMessage).toBeVisible({ timeout: 30_000 });
        await expect(
          requestMessage.locator(".message-private-sidecar-badge"),
        ).toBeVisible();
        const sidecarPongMessage = sourceCard
          .locator(".chat-message")
          .filter({
            has: inkson
              .locator(".content-block-text")
              .filter({ hasText: /^pong(?:\r?\n|$)/ }),
          })
          .last();
        const sidecarPongBody = sidecarPongMessage
          .locator(".content-block-text")
          .filter({ hasText: /^pong(?:\r?\n|$)/ })
          .last();
        await expect(sidecarPongMessage).toBeVisible({ timeout: 180_000 });
        await expect(
          sidecarPongMessage.locator(".message-private-sidecar-badge"),
        ).toBeVisible();
        await expect(
          sidecarPongMessage.locator(".member-badge-agent"),
        ).toBeVisible();

        const evidence = {
          schema: "cotest.sidecar_savfox_joint_evidence.v1",
          controller_account_id: jointRealm.aliceSession.accountId,
          agent_id: firstPairing.agentId,
          source_realm_id: jointRealm.realmId,
          sidecar_id: sidecarId,
          effective_agent_ids: [...new Set(readySidecar.effective_endpoints.map(row => row.agent_account_id.principal_id))],
          request_event_id: await eventIdFromMessage(requestMessage),
          response_event_id: await eventIdFromMessage(sidecarPongMessage),
          response_text: (await sidecarPongBody.innerText()).trim(),
          runtime_authorization_ref:
            replacementBinding.authorized_event_id,
        };
        expect(evidence.request_event_id).toMatch(/^ak:event:/);
        expect(evidence.response_event_id).toMatch(/^ak:event:/);
        expect(evidence.response_event_id).not.toBe(evidence.request_event_id);
        await testInfo.attach("sidecar-savfox-joint-evidence", {
          body: Buffer.from(JSON.stringify(evidence, null, 2)),
          contentType: "application/json",
        });

        // A visible reply can precede its signed control. Finish this exchange
        // before reconnecting Device 2 and testing a lost Add receipt.
        const waitForTerminalControls = (replies: readonly (readonly [string, string])[]) =>
          expect.poll(async () => {
            const { exchanges } = await readSidecarFoldEvidence(inkson, jointRealm.realmId);
            return replies.map(([requestId, replyId]) => {
              const fold = exchanges.find(entry =>
                entry.projection.private_request_event_id === requestId)?.projection;
              return fold?.realm_id === sidecarId && fold.status === "complete"
                && !!fold.terminal_event_id
                && fold.user_facing_response_event_ids.length === 1
                && fold.user_facing_response_event_ids[0] === replyId;
            });
          }, { timeout: 180_000, intervals: [500, 1_000, 2_000],
            message: "each private reply must have a verified terminal control",
          }).toEqual(replies.map(() => true));
        await waitForTerminalControls([[evidence.request_event_id, evidence.response_event_id]]);

        // Device 2 now opens the same source card for the first time. Force the
        // real accepted-Event query down to one item per page, so locator
        // discovery and exchange refold can only succeed by following every
        // opaque cursor and folding the union. Device 1 had an optimistic
        // request fact plus live response; Device 2 has neither.
        const sourceCardUrl = inkson.url();
        expect(
          decodeURIComponent(new URL(sourceCardUrl).pathname).split("/task/")[1],
          "the accepted source card deep link carries its canonical Strand id",
        ).toMatch(/^ak:strand:[A-Za-z0-9_-]+$/);
        expect(new URL(sourceCardUrl).searchParams.get("tab")).toBe("discussion");
        const paginatedBackfill = await forcePaginatedSidecarBackfill(
          secondController.page,
          sidecarId,
        );
        const sibling = secondController.page;
        await sibling.bringToFront();
        // Reconnecting can start a GET in the previous document. Navigation
        // may discard its body after the headers arrive. Require a complete
        // response from the source card before inspecting the access state.
        const pendingView = sibling.waitForResponse(async response => {
          if (response.request().method() !== "GET" || !response.ok() ||
              decodeURIComponent(new URL(response.url()).pathname) !== `/_arkret/self/sidecars/${sidecarId}` ||
              new URL(sibling.url()).pathname !== new URL(sourceCardUrl).pathname) return false;
          try {
            await response.body();
            return true;
          } catch (error) {
            if (/No data found for resource|No resource with given identifier|loading failed/i.test(String(error))) return false;
            throw error;
          }
        }, { timeout: 180_000 }).then(response => response.json() as Promise<SidecarView>);
        void pendingView.catch(() => undefined);
        await sibling.context().setOffline(false);
        await secondController.page.goto(sourceCardUrl, {
          waitUntil: "domcontentloaded",
        });
        // Pairing authorized this device without transferring the Account
        // root. Restore that root through the normal recovery UI before the
        // encrypted card and Sidecar history can be projected here.
        const controllerRecoveryKey = jointRealm.aliceSession.recoveryKey;
        expect(
          Boolean(controllerRecoveryKey?.trim().split(/\s+/).length === 24),
          "Device 2 needs the controller's confirmed Recovery Key",
        ).toBe(true);
        await secondController.unlockMlsAccountSecret(controllerRecoveryKey!);
        const secondCard =
          secondController.page.locator(".card-detail-modal");
        await expect(secondCard).toBeVisible({ timeout: 120_000 });
        await expect(secondCard.locator(".card-detail-tab-discussion"))
          .toHaveAttribute("aria-selected", "true", { timeout: 30_000 });
        await expect(
          secondController.page.locator(".sidecar-security-state"),
        ).toBeAttached({ timeout: 180_000 });
        await expect(
          secondController.page.locator(".sidecar-security-state"),
        ).toHaveText("Reconciling access", { timeout: 180_000 });
        const pending = await pendingView;
        expect(pending.access_readiness).toBe("key_material_pending");
        expect(pending.mls_context.current_controller_device_ready).toBe(false);
        expect(pending.mls_context.genesis_event_id).toBe(readySidecar.mls_context.genesis_event_id);
        const secondRequest = secondCard
          .locator(".chat-message")
          .filter({ hasText: sidecarPrompt })
          .last();
        const secondPong = secondCard
          .locator(".chat-message")
          .filter({
            has: secondController.page
              .locator(".content-block-text")
              .filter({ hasText: /^pong(?:\r?\n|$)/ }),
          })
          .last();
        await expect(secondRequest).toBeVisible({ timeout: 180_000 });
        await expect(secondPong).toBeVisible({ timeout: 180_000 });
        await expect
          .poll(() => paginatedBackfill.requestCount(), {
            timeout: 120_000,
            intervals: [500, 1_000, 2_000],
          })
          .toBeGreaterThan(1);

        const device1Projection = await sidecarEchoProjection(
          sourceCard,
          evidence.request_event_id,
          evidence.response_event_id,
        );
        const device2Projection = await sidecarEchoProjection(
          secondCard,
          evidence.request_event_id,
          evidence.response_event_id,
        );
        expect(device2Projection.serializedBytes).toBe(
          device1Projection.serializedBytes,
        );
        expect(device1Projection.requestOccurrences).toBe(1);
        expect(device1Projection.responseOccurrences).toBe(1);
        expect(device2Projection.requestOccurrences).toBe(1);
        expect(device2Projection.responseOccurrences).toBe(1);
        let pair: [DeviceFoldEntry, DeviceFoldEntry] | undefined;
        await expect.poll(async () => {
          const [first, second] = await Promise.all([
            readSidecarFoldEvidence(inkson, jointRealm.realmId),
            readSidecarFoldEvidence(secondCard.page(), jointRealm.realmId),
          ]);
          for (const fold of [first, second]) {
            expect(fold.source_realm_id).toBe(jointRealm.realmId);
            expect(fold.controller_account_id).toEqual(jointRealm.aliceSession.accountId);
          }
          const sample = deviceFoldPair(first.exchanges, second.exchanges,
            evidence.request_event_id, evidence.response_event_id);
          if (typeof sample === "string") return sample;
          pair = sample;
          return "same event set";
        }, { timeout: 180_000, intervals: [500, 1_000, 2_000] }).toBe("same event set");
        const [device1Fold, device2Fold] = pair!;
        // The canonical digest is the byte-identity claim; the checkpoint and the
        // full entry are compared as well so a digest that somehow matched a
        // different projection still fails.
        expect(device2Fold.projection_digest).toBe(
          device1Fold.projection_digest,
        );
        expect(JSON.stringify(device2Fold)).toBe(JSON.stringify(device1Fold));
        expect(device2Fold.projection.folded_checkpoint).toEqual(
          device1Fold.projection.folded_checkpoint,
        );
        expect(device1Fold.projection.folded_checkpoint.event_ids.length).toBeGreaterThan(0);
        expect(device1Fold.projection.folded_checkpoint.event_set_digest).toMatch(
          /^sha256:[0-9a-f]{64}$/,
        );
        expect(device1Fold.projection_digest).toMatch(/^sha256:[0-9a-f]{64}$/);
        await testInfo.attach("sidecar-two-device-convergence", {
          body: Buffer.from(
            JSON.stringify(
              {
                schema: "cotest.sidecar_two_device_convergence.v1",
                controller_account_id: jointRealm.aliceSession.accountId,
                device_ids: [
                  jointRealm.alice.deviceId,
                  secondControllerFlow.deviceId,
                ],
                forced_page_size: 1,
                backfill_request_count: paginatedBackfill.requestCount(),
                fold_projection: device1Fold,
                hosted_echo_projection: device1Projection,
              },
              null,
              2,
            ),
          ),
          contentType: "application/json",
        });
        await paginatedBackfill.restore();

        // Only the already effective device can approve a new reader. A
        // cancelled preview cannot allocate a package or change the epoch.
        let claimCount = 0;
        const target = secondControllerFlow.deviceId;
        const station = new URL(colandBaseUrl()).origin;
        timing.mark("claim-replay");
        const isLocalClaim = (url: URL) => url.origin === station && url.pathname === KEYPACKAGES_CLAIM_PATH;
        const isDeviceClaim = (req: Request) => req.method() === "POST" && isLocalClaim(new URL(req.url()))
          && req.postDataJSON()?.intended_scope?.realm_id === sidecarId
          && req.postDataJSON()?.target_device_ids?.[0] === target;
        const observeClaim = (req: Request) => {
          if (req.method() === "POST" &&
              new URL(req.url()).pathname === KEYPACKAGES_CLAIM_PATH &&
              req.postDataJSON()?.intended_scope?.realm_id === sidecarId) {
            claimCount++;
          }
        };
        inkson.on("request", observeClaim);
        try {
          const before = await readSidecarCurrent(request, jointRealm, sidecarId);
          expect(before.mls_context.current_controller_device_ready).toBe(true);
          const inspect = (req: Request, bytes: Buffer) =>
            deviceClaimEvidence(req, bytes, before, jointRealm.alice.deviceId, target);
          await inkson.bringToFront();
          await withDiscussionUsersPanel(inkson, async panel => {
            const review = async () => {
              // A refreshed audience retires the old review sheet. Reopen only
              // the read-only steps and verify the exact device on every pass.
              // Confirmation and fault injection stay outside this loop.
              const preview = panel.locator(".sidecar-device-scope");
              await expect.poll(() => advanceDeviceReview(panel, target), {
                timeout: 90_000, intervals: [500, 1_000, 2_000],
              }).toBe(true);
              await expect(preview).toContainText(sidecarId);
              await expect(panel.locator(".sidecar-device-reader")).toContainText(jointRealm.alice.deviceId);
              await expect(panel.locator(".sidecar-device-agent")).toContainText(firstPairing.agentId);
              await expect(panel.locator(".sidecar-device-runtime")).toContainText(firstPairing.agentId);
              await expect(panel.locator(".sidecar-device-target")).toContainText(target);
              await expect(panel.locator(".sidecar-device-target")).toContainText("ak:event:");
            };
            await review();
            await panel.locator(".sidecar-device-cancel").click();
            await expect(panel.locator(".sidecar-devices-open")).toBeVisible();
            expect(claimCount).toBe(0);
            expect((await readSidecarCurrent(request, jointRealm, sidecarId)).mls_context).toEqual(before.mls_context);
            const cancelled = await deviceAllocationCounts(station, before, target);
            expect(cancelled).toEqual({ allocated: 0, consumed: 0, matching: 0 });

            // Let H commit the allocation. Discard its successful answer before
            // the browser can start Add. The second attempt must come from the
            // owner's normal review UI and reach H without route interception.
            const lost: ReturnType<typeof inspect>[] = [];
            const dropReceipt = async (route: Route) => {
              const req = route.request();
              if (!isDeviceClaim(req) || lost.length) return route.fallback();
              const upstream = await route.fetch({ maxRedirects: 0, maxRetries: 0 })
                .catch(() => { throw new Error("Owner device claim did not reach H"); });
              try {
                expect(upstream.status()).toBe(200);
                lost.push(inspect(req, await upstream.body()));
              } finally {
                await route.abort("failed");
                await upstream.dispose();
              }
            };
            await review();
            expect(claimCount).toBe(0);
            await inkson.route(isLocalClaim, dropReceipt);
            try {
              await Promise.all([
                inkson.waitForEvent("requestfailed", { predicate: isDeviceClaim, timeout: 90_000 }),
                panel.locator(".sidecar-device-confirm").click(),
              ]);
              await expect(panel.locator(".sidecar-device-status"))
                .toHaveText("Could not confirm the addition. Check devices and readers again.", { timeout: 90_000 });
            } finally {
              await inkson.unroute(isLocalClaim, dropReceipt);
            }
            expect(lost.length).toBe(1);
            expect(claimCount).toBe(1);
            const first = lost[0];
            const reserved = await deviceAllocationCounts(station, before, target, first.packageRef);
            expect(reserved).toEqual({ allocated: 1, consumed: 0, matching: 1 });
            expect((await readSidecarCurrent(request, jointRealm, sidecarId)).mls_context).toEqual(before.mls_context);
            await expect(secondCard.page().locator(".sidecar-security-state")).toHaveText("Reconciling access");
            await review();
            expect(claimCount).toBe(1);
            // Lose only the first committed Add response. The submitting device
            // must recover automatically, even if the sibling consumes first.
            const isLocalSubmit = (url: URL) => url.origin === station && url.pathname === EVENTS_SUBMIT_PATH;
            const isAdd = (req: Request) => {
              if (req.method() !== "POST" || !isLocalSubmit(new URL(req.url()))) return false;
              const submission = req.postDataJSON();
              const event = submission?.commit_event;
              return event?.kind === "ak.mls.commit" && event.scope_ref?.realm_id === sidecarId
                && submission.welcomes?.[0]?.recipient_endpoint?.device_id === target;
            };
            const inspectAdd = (req: Request, body: Buffer) =>
              deviceAddEvidence(req, body, before, target, first, sha256CanonicalJson);
            const lostAdds: ReturnType<typeof inspectAdd>[] = [];
            const progress = {
              claimStatus: 0, addAttempts: 0, upstreamStatus: 0, retryStatus: 0, consumed: false,
            };
            const attempts: Request[] = [];
            let dropped: Request | undefined;
            let countAtFailure = 0;
            const addStarted = Date.now();
            const timeline: { attempt: number; ms: number; status: number | string }[] = [];
            const traceAdd = (req: Request, status: number | string) => {
              const attempt = attempts.indexOf(req) + 1;
              if (attempt) timeline.push({ attempt, ms: Date.now() - addStarted, status });
            };
            const addResponse = (res: Response) => traceAdd(res.request(), res.status());
            const addFailed = (req: Request) => traceAdd(req, "failed");
            const observeAdd = (req: Request) => {
              if (!isAdd(req)) return;
              progress.addAttempts = attempts.push(req);
              traceAdd(req, "started");
            };
            const dropAdd = async (route: Route) => {
              const req = route.request();
              if (!isAdd(req)) return route.fallback();
              if (dropped) return route.fallback();
              dropped = req;
              const upstream = await route.fetch({ maxRedirects: 0, maxRetries: 0 })
                .catch(() => { throw new Error("Owner device Add did not reach H"); });
              try {
                progress.upstreamStatus = upstream.status();
                expect(upstream.status()).toBe(200);
                lostAdds.push(inspectAdd(req, await upstream.body()));
              } finally {
                await route.abort("connectionfailed");
                await upstream.dispose();
              }
            };
            await inkson.route(isLocalSubmit, dropAdd);
            inkson.on("request", observeAdd);
            inkson.on("response", addResponse);
            inkson.on("requestfailed", addFailed);
            const [replayed, consumed, repeatedAdd, failedAdd] = await Promise.all([
              inkson.waitForResponse(response => isDeviceClaim(response.request()), { timeout: 180_000 })
                .then(response => { progress.claimStatus = response.status(); return response; }),
              secondCard.page().waitForResponse(response => {
                const url = new URL(response.url());
                if (url.origin !== station || url.pathname !== "/_arkret/self/keys/keypackages/consume" ||
                    response.request().method() !== "POST" || !response.ok()) return false;
                const receipt = response.request().postDataJSON();
                return receipt?.effective_scope?.realm_id === sidecarId &&
                  receipt.recipient_endpoint?.device_id === target;
              }, { timeout: 180_000 }).then(response => { progress.consumed = true; return response; }),
              inkson.waitForResponse(response => isAdd(response.request()), { timeout: 180_000 })
                .then(response => { progress.retryStatus = response.status(); return response; }),
              inkson.waitForEvent("requestfailed", { predicate: req => {
                if (req !== dropped) return false;
                countAtFailure = attempts.length;
                return true;
              }, timeout: 180_000 }),
              panel.locator(".sidecar-device-confirm").click(),
            ]).catch(async error => {
              await testInfo.attach("sidecar-device-replay-progress", {
                body: JSON.stringify({ claimCount, ...progress, droppedAdds: lostAdds.length }),
                contentType: "application/json",
              }).catch(() => {});
              throw error;
            }).finally(async () => {
              inkson.off("request", observeAdd);
              inkson.off("response", addResponse);
              inkson.off("requestfailed", addFailed);
              await testInfo.attach("sidecar-add-attempts", {
                body: JSON.stringify({ timeline, countAtFailure,
                  sameBody: attempts.every(req => req.postData() === dropped?.postData()),
                  sameKey: attempts.every(req => req.headers()["idempotency-key"] === dropped?.headers()["idempotency-key"]),
                  sameSession: attempts.every(req => req.headers().authorization === dropped?.headers().authorization),
                  distinctProofs: new Set(attempts.map(req => req.headers().dpop)).size }),
                contentType: "application/json",
              });
              return inkson.unroute(isLocalSubmit, dropAdd);
            });
            verifyDeviceAddSequence(attempts, dropped, failedAdd, countAtFailure, repeatedAdd.request());
            expect(lostAdds.length).toBe(1);
            expect(repeatedAdd.status()).toBe(200);
            const retryAdd = inspectAdd(repeatedAdd.request(), await repeatedAdd.body());
            verifyDeviceAddReplay(lostAdds[0], retryAdd, consumed.request());
            expect(replayed.status()).toBe(200);
            const retry = inspect(replayed.request(), await replayed.body());
            verifyDeviceClaimReplay(first, retry, consumed.request());
            const installed = await deviceAllocationCounts(station, before, target, first.packageRef);
            expect(installed).toEqual({ allocated: 1, consumed: 1, matching: 1 });
            const receipt = consumed.request().postDataJSON();
            expect(BigInt(uint64Decimal(receipt.mls_epoch))).toBe(BigInt(uint64Decimal(before.mls_context.epoch)) + 1n);
            const after = await readSidecarCurrent(request, jointRealm, sidecarId);
            expect(after.mls_context.epoch).toBe(receipt.mls_epoch);
            expect(after.current_permissions).toEqual(before.current_permissions);
            expect(after.effective_endpoints).toEqual(before.effective_endpoints);
            expect(claimCount).toBe(2);
            await testInfo.attach("sidecar-device-claim-replay", {
              body: JSON.stringify({
                claimCount, cancelled, reserved, installed, dropped: lost.length,
                sameRequest: first.command === retry.command,
                sameResponse: first.outcome === retry.outcome,
                freshTransportProof: first.transport !== retry.transport,
                addResponsesLost: lostAdds.length, addAttempts: attempts.length, addAttemptsAtFailure: countAtFailure,
                sameAdd: lostAdds[0].command === retryAdd.command,
                sameCommit: lostAdds[0].commit === retryAdd.commit,
                freshAddProof: lostAdds[0].transport !== retryAdd.transport,
              }),
              contentType: "application/json",
            });
          });
        } finally {
          inkson.off("request", observeClaim);
        }
        await expect(secondController.page.locator(".sidecar-security-state"))
          .toHaveText("E2EE", { timeout: 180_000 });
        expect(await eventIdFromMessage(secondRequest)).toBe(evidence.request_event_id);
        expect(await eventIdFromMessage(secondPong)).toBe(evidence.response_event_id);

        timing.mark("unaddressed-runtime");
        // ── Phase 10: a live but unaddressed eligible runtime is non-executing ──
        // Bring up a second independently paired Savfox Agent. Both runtimes
        // remain active and effective in the Realm/Sidecar, but the request
        // binding addresses only Agent 1. Agent 2 must consume no model input.
        const unaddressedBaseUrl =
          process.env.COTEST_SAVFOX_UNADDRESSED_BASE_URL?.trim() ?? "";
        const unaddressedToken =
          process.env.COTEST_SAVFOX_UNADDRESSED_TOKEN?.trim() ?? "";
        const unaddressedReceiptPath =
          process.env.COTEST_SAVFOX_UNADDRESSED_MODEL_RECEIPTS?.trim() ?? "";
        expect(unaddressedBaseUrl, "second managed Savfox gateway").not.toBe(
          "",
        );
        expect(unaddressedToken, "second managed Savfox token").not.toBe("");
        expect(
          unaddressedReceiptPath,
          "second managed Savfox receipt path",
        ).not.toBe("");
        unaddressedRuntimeContext = await browser.newContext();
        const unaddressedSavfox = await unaddressedRuntimeContext.newPage();
        await openSavfoxArkretChannel(
          unaddressedSavfox,
          unaddressedBaseUrl,
          unaddressedToken,
        );
        const unaddressedSlug = `savfox-unaddressed-${Date.now().toString(36)}`;
        const unaddressedAgent = await provisionAgent(inkson, unaddressedSlug);
        await pairManagedSavfoxAgent(
          inkson,
          unaddressedSavfox,
          unaddressedAgent,
          undefined,
          true, // Equally authorized. Only the explicit address may select a runtime.
        );
        await addAgentToRealm(
          jointRealm.alicePage,
          jointRealm.realmId,
          unaddressedAgent.agentId,
        );

        const addressedReceiptPath =
          process.env.COTEST_SAVFOX_MODEL_RECEIPTS?.trim() ?? "";
        expect(
          addressedReceiptPath,
          "managed Savfox model receipt path",
        ).not.toBe("");
        const addressedReceiptsBefore =
          await receiptCount(addressedReceiptPath);
        const unaddressedReceiptsBefore = await receiptCount(
          unaddressedReceiptPath,
        );
        await inkson.goto(sourceCardUrl, { waitUntil: "domcontentloaded" });
        const privacyCard = inkson.locator(".card-detail-modal");
        await expect(privacyCard).toBeVisible({ timeout: 120_000 });
        await openCardMembers(privacyCard);
        const addressedAgentRow = agentMemberRow(privacyCard, accountActorId(firstPairing.agentId).account_id);
        await expect(addressedAgentRow).toBeVisible({ timeout: 120_000 });
        // Restore the mapping, then explicitly approve the expanded encrypted
        // audience. Project membership alone cannot authorize a new reader.
        const review = privacyCard.locator(".sidecar-review");
        await expect(review).toBeVisible({ timeout: 120_000 });
        await review.click();
        const beforeApproval = await readSidecarCurrent(request, jointRealm, sidecarId);
        await approvePrivateAgentReply(privacyCard, {
          controller: jointRealm.aliceSession.accountId,
          project: jointRealm.realmId,
          sidecar: sidecarId,
          agent: accountActorId(unaddressedAgent.agentId).account_id,
        }, "save", [accountActorId(firstPairing.agentId).account_id]);
        await expect(inkson.locator(".sidecar-security-state")).toBeAttached({
          timeout: 120_000,
        });
        await expect(inkson.locator(".sidecar-security-state")).toHaveText(
          "E2EE",
          { timeout: 180_000 },
        );
        // The previous epoch can still show E2EE after the permission
        // receipt. Check both authorized runtimes on a later committed cut.
        await expect.poll(async () => {
          const view = await readSidecarCurrent(request, jointRealm, sidecarId);
          return {
            sameGroup: view.mls_context.genesis_event_id === beforeApproval.mls_context.genesis_event_id,
            advanced: BigInt(view.mls_context.epoch) > BigInt(beforeApproval.mls_context.epoch),
            access: view.access_readiness,
            agents: view.effective_endpoints.map(row => row.agent_account_id),
          };
        }, { timeout: 180_000, intervals: [500, 1_000, 2_000] }).toEqual({
          sameGroup: true,
          advanced: true,
          access: "ready",
          agents: expect.arrayContaining([
            accountActorId(firstPairing.agentId).account_id,
            accountActorId(unaddressedAgent.agentId).account_id,
          ]),
        });
        const privacyPrompt = `only addressed runtime may execute ${Date.now()}`;
        await composeSourceAgentMention(
          privacyCard,
          addressedAgentRow,
          firstPairing.agentId,
          privacyPrompt,
        );
        // The old single-reader session can still display E2EE and allow
        // Send while the station has already installed the second reader.
        // Check the effective audience rendered by this private draft.
        const approvedReaders = [firstPairing.agentId, unaddressedAgent.agentId]
          .map(agent => JSON.stringify(accountActorId(agent).account_id))
          .sort().join(", ");
        const actualReaders = privacyCard.locator(".sidecar-actual-readers");
        await expect(actualReaders).toBeVisible({ timeout: 180_000 });
        await expect(actualReaders).toContainText(approvedReaders, { timeout: 180_000 });
        await expect(privacyCard.locator(".send-chat-button")).toBeEnabled({
          timeout: 180_000,
        });
        await expect(inkson.locator(".sidecar-security-state")).toHaveText("E2EE");
        const privacySidecar = await readSidecarCurrent(
          request,
          jointRealm,
          sidecarId,
        );
        expect(privacySidecar.access_readiness).toBe("ready");
        expect(privacySidecar.main_strand_id).toBe(readySidecar.main_strand_id);
        expect(privacySidecar.effective_endpoints.map(row => row.agent_account_id)).toEqual(
          expect.arrayContaining([
            accountActorId(firstPairing.agentId).account_id,
            accountActorId(unaddressedAgent.agentId).account_id,
          ]),
        );
        await expect(privacyCard.locator(".send-chat-button")).toBeEnabled({
          timeout: 30_000,
        });
        await expect(actualReaders).toContainText(approvedReaders);
        const privacyPongs = privacyCard
          .locator(".content-block-text")
          .filter({ hasText: /^pong(?:\r?\n|$)/ });
        const privacyPongsBefore = await privacyPongs.count();
        // Scope readiness precedes encryption, backup and Event admission.
        // Observe acceptance of this exact private request before asserting
        // its rendered row; a normal click must still author it only once.
        const terminalPrivacy = exactEventResponse();
        const [privacyResponse] = await Promise.all([
          inkson.waitForResponse(response =>
            response.request().method() === "POST"
            && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
            && eventSubmissions(response.request().postData()).some(event => {
              const scope = event.scope_ref as { kind?: string; realm_id?: string } | undefined;
              return event.kind === "ak.message.create"
                && scope?.kind === "realm" && scope.realm_id === sidecarId
                && event.payload?.strand_id === readySidecar.main_strand_id;
            }) && terminalPrivacy(response), { timeout: 120_000 }),
          privacyCard.locator(".send-chat-button").click(),
        ]);
        const privacyEvent = eventSubmissions(privacyResponse.request().postData()).find(event =>
          event.kind === "ak.message.create" && event.payload?.strand_id === readySidecar.main_strand_id)!;
        expect(privacyResponse.status(), "addressed-only private admission response").toBe(200);
        assertAuthoritySubmitOutcome(await privacyResponse.json() as Record<string, unknown>, privacyEvent, "addressed-only private Send");
        const privacyRequest = privacyCard
          .locator(".chat-message")
          .filter({ hasText: privacyPrompt })
          .last();
        await expect(privacyRequest).toBeVisible({ timeout: 30_000 });
        const privacyRequestId = await eventIdFromMessage(privacyRequest);
        const privacyFold = await sidecarFoldProjection(
          inkson,
          jointRealm.realmId,
          privacyRequestId,
        );
        expect(privacyFold.projection.realm_id).toBe(sidecarId);
        expect(privacyFold.projection.source_track_ref?.strand_id).toBe(privateSourceStrand);
        expect(privacyFold.projection.addressed_agent_ids).toEqual([
          firstPairing.agentId,
        ]);
        // Model dispatch and the visible response share their original
        // combined budget. Never accept a late unrelated invocation.
        const responseDeadline = Date.now() + 360_000;
        const remainingResponseTime = () => Math.max(1, responseDeadline - Date.now());
        await expect.poll(async () => {
          const [addressed, unaddressed] = await Promise.all([
            receiptCount(addressedReceiptPath), receiptCount(unaddressedReceiptPath),
          ]);
          if (unaddressed !== unaddressedReceiptsBefore || addressed > addressedReceiptsBefore + 1) {
            throw new Error("Unexpected private runtime invocation");
          }
          return addressed;
        }, { timeout: remainingResponseTime(), intervals: [1_000, 2_000, 5_000] })
          .toBe(addressedReceiptsBefore + 1);
        const receiptLines = (await readFile(addressedReceiptPath, "utf8"))
          .split(/\r?\n/).filter(line => line.trim());
        expect(addressedModelReceipt(receiptLines, addressedReceiptsBefore, privacyPrompt),
          "Only the new addressed invocation may carry the private prompt").toBe(true);
        await expect(privacyPongs).toHaveCount(privacyPongsBefore + 1, {
          timeout: remainingResponseTime(),
        });
        expect(await receiptCount(addressedReceiptPath)).toBe(addressedReceiptsBefore + 1);
        expect(await receiptCount(unaddressedReceiptPath)).toBe(unaddressedReceiptsBefore);
        const privacyPong = privacyPongs.last();
        await expect(privacyPong).toBeVisible({ timeout: 180_000 });
        const privacyReplyId = await eventIdFromMessage(
          privacyCard.locator(".chat-message").filter({
            has: inkson.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ }),
          }).last(),
        );
        await testInfo.attach("sidecar-unaddressed-runtime-gate", {
          body: Buffer.from(
            JSON.stringify(
              {
                schema: "cotest.sidecar_unaddressed_runtime_gate.v1",
                addressed_agent_id: firstPairing.agentId,
                unaddressed_eligible_agent_id: unaddressedAgent.agentId,
                effective_agent_ids:
                  [...new Set(privacySidecar.effective_endpoints.map(row => row.agent_account_id.principal_id))],
                addressed_model_calls_delta: 1,
                unaddressed_model_calls_delta: 0,
              },
              null,
              2,
            ),
          ),
          contentType: "application/json",
        });

        timing.mark("pause-and-publish");
        // ── Phase 11: pause fails closed, then explicit publish is allowlisted ──
        // Retain the hosted Sidecar after pause and prove a new private request
        // cannot reach the runtime/model or become implicitly complete.
        // A visible reply precedes the controller's signed terminal control.
        // Finish both prior exchanges before measuring zero writes for the
        // paused target. Never ignore a control emitted during that window.
        const previousReplies = [
          [evidence.request_event_id, evidence.response_event_id],
          [privacyRequestId, privacyReplyId],
        ] as const;
        await waitForTerminalControls(previousReplies);
        expect(await receiptCount(addressedReceiptPath)).toBe(addressedReceiptsBefore + 1);
        expect(await receiptCount(unaddressedReceiptPath)).toBe(unaddressedReceiptsBefore);
        const receiptPath = addressedReceiptPath;
        const receiptsBeforePause = await receiptCount(receiptPath);
        await privacyCard.getByRole("button", { name: "Close card detail", exact: true }).click();
        await expect(privacyCard).toBeHidden();
        await setOwnedAgentLifecycleViaAdmin(inkson, firstPairing.agentId, false);

        await inkson.goto(sourceCardUrl, { waitUntil: "domcontentloaded" });
        const resumedCard = inkson.locator(".card-detail-modal");
        await expect(resumedCard).toBeVisible({ timeout: 120_000 });
        await expect(inkson.locator(".sidecar-security-state")).toBeAttached({
          timeout: 120_000,
        });
        await expect(inkson.locator(".sidecar-security-state")).toHaveText(
          "E2EE",
          { timeout: 180_000 },
        );
        const pausedSidecar = await readSidecarCurrent(
          request,
          jointRealm,
          sidecarId,
        );
        expect(pausedSidecar.access_readiness).toBe("ready");
        expect((pausedSidecar.current_permissions ?? []).map(row => row.agent_account_id)).not.toContainEqual(accountActorId(firstPairing.agentId).account_id);
        expect(pausedSidecar.effective_endpoints.map(row => row.agent_account_id)).not.toContainEqual(accountActorId(firstPairing.agentId).account_id);
        const postPauseSubmissions: SubmittedEvent[] = [];
        const capturePostPauseSubmissions = (outgoing: {
          method(): string;
          url(): string;
          postData(): string | null;
        }) => {
          if (
            outgoing.method() === "POST" &&
            new URL(outgoing.url()).pathname === EVENTS_SUBMIT_PATH
          ) {
            postPauseSubmissions.push(...eventSubmissions(outgoing.postData()));
          }
        };
        inkson.on("request", capturePostPauseSubmissions);
        const blockedPrompt = `paused runtime must not execute ${Date.now()}`;
        await openCardMembers(resumedCard);
        const pausedAgentRow = agentMemberRow(resumedCard, accountActorId(firstPairing.agentId).account_id);
        await expect(pausedAgentRow).toBeVisible({ timeout: 120_000 });
        await composeSourceAgentMention(
          resumedCard,
          pausedAgentRow,
          firstPairing.agentId,
          blockedPrompt,
        );
        await expect(resumedCard.locator(".send-chat-button")).toBeDisabled();
        await resumedCard.locator(".chat-input").press("Enter");
        await expect
          .poll(() => receiptCount(receiptPath), {
            timeout: 15_000,
            intervals: [1_000, 2_000, 3_000],
          })
          .toBe(receiptsBeforePause);
        await inkson.waitForTimeout(5_000);
        inkson.off("request", capturePostPauseSubmissions);
        await expect(resumedCard.locator(".chat-input")).toHaveValue(
          new RegExp(blockedPrompt),
        );
        await expect(
          resumedCard.locator(".chat-message").filter({ hasText: blockedPrompt }),
        ).toHaveCount(0);
        expect(
          postPauseSubmissions.filter(
            (event) =>
              event.kind === "ak.message.create" ||
              event.kind === "ak.sidecar.exchange.control",
          ),
          "a paused Agent target must not write a private request or implicit completion",
        ).toEqual([]);

        // The private reading surface has no publish dialog. The controller
        // explicitly edits and confirms a fresh ordinary message containing
        // only the chosen text, rather than copying a private Event envelope.
        const feed = await openSidecarDiscussionFeed(resumedCard);
        const retainedReply = feed.locator("#" + renderedMessageId(evidence.response_event_id));
        await revealTimelineEvent(inkson, retainedReply, 30_000, feed);
        await expect(retainedReply).toBeVisible();
        expect(await eventIdFromMessage(retainedReply)).toBe(evidence.response_event_id);
        const sharedBody = await retainedReply.locator(".content-block-text")
          .filter({ hasText: /^pong(?:\r?\n|$)/ }).last().innerText();
        expect(sharedBody.trim()).toBe("pong");
        await resumedCard.getByRole("button", { name: "Close card detail", exact: true }).click();
        await expect(resumedCard).toBeHidden();
        const publishCard = await createSidecarSourceCard(
          inkson, jointRealm.realmId, `Shared result ${Date.now().toString(36)}`,
        );
        const publishDiscussion = publishCard.locator(".card-detail-tab-discussion");
        await publishDiscussion.click();
        await expect(publishDiscussion).toHaveAttribute("aria-selected", "true");
        const publishUrl = new URL(inkson.url());
        const publishStrandId = decodeURIComponent(publishUrl.pathname).split("/task/")[1];
        expect(publishStrandId).toMatch(/^ak:strand:[A-Za-z0-9_-]+$/);
        expect(publishUrl.searchParams.get("tab")).toBe("discussion");
        await publishCard.locator(".chat-input").fill(sharedBody);
        await expect(publishCard.locator(".composer-send-scope")).toHaveText(ORIGINAL_COMPOSER_SCOPE_LABEL);
        await expect(publishCard.locator(".composer-send-scope")).toBeVisible();
        await expect(inkson.locator(".sidecar-security-state")).toHaveCount(0);
        await expect(publishCard.locator(".send-chat-button")).toBeEnabled({ timeout: 30_000 });
        const terminalPublish = exactEventResponse();
        const publishResponsePromise = inkson.waitForResponse(
          (response) => response.request().method() === "POST"
            && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
            && eventSubmissions(response.request().postData()).some((event) =>
              event.kind === "ak.message.create" && event.payload?.strand_id === publishStrandId) && terminalPublish(response),
          { timeout: 120_000 },
        );
        await publishCard.locator(".send-chat-button").click();
        const publishResponse = await publishResponsePromise;
        const publishSubmission = eventSubmissions(
          publishResponse.request().postData(),
        ).find((event) => event.kind === "ak.message.create"
          && event.payload?.strand_id === publishStrandId);
        expect(publishSubmission, "explicit shared publish Event").toBeTruthy();
        if (!publishSubmission) throw new Error("explicit shared publish Event is missing");
        expect(publishResponse.ok(), "explicit shared publish accepted response").toBe(true);
        assertAuthoritySubmitOutcome(
          await publishResponse.json() as Record<string, unknown>,
          publishSubmission,
          "explicit shared publish",
        );
        expect(publishSubmission?.actor_id).toEqual({
          kind: "account", account_id: jointRealm.aliceSession.accountId,
        });
        expect(publishSubmission.scope_ref).toEqual({
          kind: "realm", realm_id: jointRealm.realmId,
        });
        expect(publishSubmission.payload?.strand_id).toBe(publishStrandId);
        await expect(publishCard.locator(".chat-message")
          .filter({ hasText: sharedBody })).toBeVisible({ timeout: 120_000 });
        expect(JSON.stringify(publishSubmission)).not.toMatch(
          /sidecar_id|private_relation|exchange_id|private_history|context_locator/,
        );
        if (process.env.COTEST_SEARCH_ACCEPTANCE === "1") {
          await assertSidecarLocalSearchPrivacy(jointRealm, testInfo, sidecarPrompt,
            sidecarId, decodeURIComponent(new URL(sourceCardUrl).pathname).split("/task/")[1]!,
            String(publishSubmission.event_id),
            [evidence.request_event_id, evidence.response_event_id, privacyRequestId, privacyReplyId]);
        }
      } finally {
        timing.mark("cleanup");
        await unaddressedRuntimeContext?.close();
        await secondController?.close();
        await savfoxContext.close();
        await timing.attach(testInfo);
      }
    },
  );
});

privatePairingTest("fresh Agent pairing gates the first send until binding and answers once @fully-implemented", async ({ browser, jointUsers }, testInfo) => {
  const base = process.env.COTEST_SAVFOX_BASE_URL?.trim();
  const token = process.env.COTEST_SAVFOX_TOKEN?.trim();
  if (
    (process.env.COTEST_REQUIRE_SAVFOX === "1" ||
      process.env.COTEST_REQUIRE_FULL_E2E === "1") &&
    (!base || !token)
  ) {
    throw new Error(
      "COTEST_REQUIRE_SAVFOX=1 / COTEST_REQUIRE_FULL_E2E=1 but managed Savfox base URL or token is missing",
    );
  }
  jointTest.skip(!base || !token, "PRECONDITION_SAVFOX_UNAVAILABLE: managed Savfox required");
  const inkson = jointUsers.alicePage.page;
  const context = await browser.newContext();
  const savfox = await context.newPage();
  let releaseBinding!: () => void;
  const bindingGate = new Promise<void>((resolve) => { releaseBinding = resolve; });
  let heldBinding: SubmittedEvent | undefined;
  let releaseSecondResolve!: () => void;
  const secondResolveGate = new Promise<void>(resolve => { releaseSecondResolve = resolve; });
  let foundingSubmitted = false;
  let foundingAcceptedAt: number | undefined;
  let foundingResponse: import("@playwright/test").Response | undefined;
  let heldResolves = 0;
  const holdSecondResolve = async (route: Route) => {
    if (foundingSubmitted) { heldResolves += 1; await secondResolveGate; }
    await route.continue();
  };
  const observeFounding = (response: import("@playwright/test").Response) => {
    if (new URL(response.url()).pathname === EVENTS_SUBMIT_PATH && response.ok()
      && response.request().postDataJSON()?.unit_kind === "direct_conversation_founding") {
      foundingAcceptedAt ??= Date.now();
      foundingResponse ??= response;
    }
  };
  inkson.on("response", observeFounding);
  const messages: SubmittedEvent[] = [];
  const resolveBodies: Promise<string | null>[] = [];
  const observeResolve = (response: Response) => {
    if (new URL(response.url()).pathname !== DIRECT_CONVERSATIONS_RESOLVE_PATH || !response.ok()) return;
    // Navigation can discard a response body. Only a readable reply can prove admission.
    resolveBodies.push(response.text().catch(() => null));
  };
  inkson.on("response", observeResolve);
  const holdBinding = async (route: Route) => {
    if (route.request().postDataJSON()?.unit_kind === "direct_conversation_founding") foundingSubmitted = true;
    const submitted = eventSubmissions(route.request().postData());
    messages.push(...submitted.filter((event) => event.kind === "ak.message.create"));
    const pair = mlsTransactionEvents(route.request().postData()).find(event => event.nextEpoch === "1");
    const binding = pair && submitted.find(event => event.event_id === pair.eventId);
    if (binding) {
      heldBinding = binding;
      await bindingGate;
    }
    await route.continue();
  };
  try {
    // Cold account enrollment can open recovery setup asynchronously after a
    // click. Finish it before provisioning instead of waiting for an HTTP
    // response while the real setup dialog blocks that operation.
    await jointUsers.alicePage.completeRecoveryKeySetupIfPrompted(30_000);
    await openSavfoxArkretChannel(savfox, base!, token!);
    const slug = `cold-savfox-${Date.now().toString(36)}`;
    const pairing = await provisionAgent(inkson, slug);
    await pairManagedSavfoxAgent(inkson, savfox, pairing);
    // Hold the first pair Add until the founder has typed the first message.
    await inkson.route(`**${EVENTS_SUBMIT_PATH}`, holdBinding);
    await inkson.route(`**${DIRECT_CONVERSATIONS_RESOLVE_PATH}`, holdSecondResolve);
    const replyWrites = observeDirectReplyWrites(inkson);
    await openOwnAgentDirectChat(inkson, slug, pairing.agentId);
    await expect.poll(() => foundingAcceptedAt, { timeout: 180_000 }).toBeDefined();
    const founding = eventSubmissions(foundingResponse!.request().postData());
    const foundingOutcome = await foundingResponse!.json() as { unit_kind: string; status: string; commits: Array<Record<string, unknown>> };
    expect(foundingOutcome.unit_kind).toBe("direct_conversation_founding");
    expect(foundingOutcome.status).toBe("committed");
    expect(founding).toHaveLength(directFoundingKinds.length);
    expect(foundingOutcome.commits).toHaveLength(directFoundingKinds.length);
    for (let i = 0; i < directFoundingKinds.length; i += 1) {
      expect(foundingOutcome.commits[i].event_id).toBe(founding[i].event_id);
      expect(foundingOutcome.commits[i].stream_position).toBe(i);
      expect(foundingOutcome.commits[i].previous_commit_id).toBe(i ? foundingOutcome.commits[i - 1].commit_id : null);
    }
    await expect.poll(() => heldResolves).toBeGreaterThan(0);
    await expect(inkson.locator(".chat-panel")).toBeVisible();
    const acceptedPath = new URL(inkson.url()).pathname;
    const acceptedToVisibleMs = Date.now() - foundingAcceptedAt!;
    await expect(inkson.locator(".send-chat-button")).toBeDisabled();
    await expect(inkson.locator(".chat-panel")).not.toContainText("Strand not found");
    await inkson.locator(".rail-account").click();
    await inkson.locator(".account-page-settings").click();
    await expect(inkson.locator(".settings-content-column")).toBeVisible();
    await inkson.goBack();
    await expect(inkson).toHaveURL(url => url.pathname === acceptedPath);
    await expect(inkson.locator(".send-chat-button")).toBeDisabled();
    await testInfo.attach("owned-agent-held-second-resolve", {
      body: JSON.stringify({ accepted_to_visible_ms: acceptedToVisibleMs,
        accepted_path: acceptedPath, pending_resolve_requests: heldResolves, send_disabled: true, shell_survived_page_navigation: true }),
      contentType: "application/json",
    });
    releaseSecondResolve();
    await expect.poll(() => Boolean(heldBinding), { timeout: 180_000 }).toBe(true);
    await expect(inkson.locator(".chat-panel")).toBeVisible();
    const send = inkson.locator(".send-chat-button");
    const input = inkson.locator(".chat-input");
    const prompt = "请只回复 pong";
    await input.fill(prompt);
    await expect(send).toBeDisabled();
    expect(messages).toHaveLength(0);
    releaseBinding();
    await expect(send).toBeEnabled({ timeout: 180_000 });
    await expect(input).toHaveValue(prompt);
    const resolutions = (await Promise.all(resolveBodies)).flatMap(text => text ? [JSON.parse(text)] : []);
    inkson.off("response", observeResolve);
    const phases = resolutions.map(body => body.state);
    const foundCoordinates = resolutions.find(body => body.state === "found" && body.coordinates?.binding_event_id === heldBinding!.event_id)?.coordinates;
    const mainStrand = foundCoordinates?.main_strand_id;
    if (typeof mainStrand !== "string") throw new Error("Direct binding lacks Chat coordinates");
    await allowDirectChatReplies(inkson, pairing.agentId, requireEventRealmId(heldBinding!), mainStrand, replyWrites);
    const accepted = inkson.waitForResponse((response) =>
      new URL(response.url()).pathname === EVENTS_SUBMIT_PATH && response.ok() &&
      eventSubmissions(response.request().postData()).some((event) => event.kind === "ak.message.create"),
      { timeout: 120_000 });
    await send.click();
    await accepted;
    expect(messages).toHaveLength(1);
    expect(messages[0].authorization_ref).toBe("ak.authority.direct_conversation_participant.v1");
    expect(messages[0].semantic_refs).toContainEqual({
      id: heldBinding!.event_id,
      role: "direct_conversation_binding",
      critical: true,
    });
    const pongBody = inkson.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ });
    const pong = inkson.locator(".chat-message").filter({ has: pongBody });
    await expect(pong).toBeVisible({ timeout: 180_000 });
    await expectPlaintextMessage(pong);
    await expect(pong.locator(".member-badge-agent")).toBeVisible();
    await expect(pong.locator(".crypto-status-needs-verification")).toHaveCount(0);
    await expect(pong).toHaveCount(1);
    await expect(input).toHaveValue("");
    await expect(send).toBeDisabled();
    await input.fill("Unsent follow-up");
    await expect(send).toBeEnabled();
    await input.fill("");
    await expect(send).toBeDisabled();
    expect(messages).toHaveLength(1);
    await expect(pong).toHaveCount(1);
    await testInfo.attach("cold-first-send", { body: JSON.stringify({
      phases, binding: heldBinding!.event_id, firstMessage: messages[0].event_id,
      reply: await eventIdFromMessage(pong), messageSubmissions: messages.length,
    }, null, 2), contentType: "application/json" });
    await testInfo.attach("cold-first-reply", { body: await publicScreenshot(inkson), contentType: "image/png" });
  } finally {
    releaseSecondResolve();
    releaseBinding();
    inkson.off("response", observeFounding);
    await inkson.unroute(`**${DIRECT_CONVERSATIONS_RESOLVE_PATH}`, holdSecondResolve);
    inkson.off("response", observeResolve);
    await inkson.unroute(`**${EVENTS_SUBMIT_PATH}`, holdBinding);
    await context.close();
  }
});

// This is a separately selected native Public lane. The original two Agent
// tests and normal12/management6/refusal50 selections retain their exact titles.
const nativePublicReplyTest = jointTest.extend({ trace: "off", screenshot: "off", video: "off" });
nativePublicReplyTest.describe("Native public fixed reply @native-public-reply", () => {
  for (const restart of [false, true]) {
    nativePublicReplyTest(
      restart
        ? "retains the accepted third-party public reply across the whole Main process restart and handles a new source once"
        : "explicitly configures the first public native reply and answers an independent Human's encrypted shared Strand mention once",
      async ({ browser, jointUsers, request }, testInfo) => {
        const base = process.env.COTEST_SAVFOX_BASE_URL?.trim();
        const token = process.env.COTEST_SAVFOX_TOKEN?.trim();
        const receipts = process.env.COTEST_SAVFOX_MODEL_RECEIPTS?.trim();
        const required = process.env.COTEST_REQUIRE_NATIVE_PUBLIC_REPLY === "1";
        if (process.env.COTEST_REQUIRE_FULL_E2E === "1" && !required) {
          throw new Error(
            "COTEST_REQUIRE_FULL_E2E=1 requires Native Public reply gate (COTEST_REQUIRE_NATIVE_PUBLIC_REPLY=1)",
          );
        }
        if (required && (!base || !token || !receipts || !process.env.COTEST_TOPOLOGY_PATH)) {
          throw new Error("Native Public lane requires the runner-owned gateway, provider receipts and Station process control");
        }
        nativePublicReplyTest.skip(!required, "PRECONDITION_NATIVE_PUBLIC_REPLY: select the original runner with -StartNativeArkretPublicReply");
        if (!base || !token || !receipts) throw new Error("Native Public runner inputs missing");
        const realm = await jointUsers.alicePage.createRealm({
          title: `Native public ${restart ? "restart" : "first"} ${Date.now()}`,
          discoverability: "public", joinRule: "invite", historyAccess: "since_join", mlsActivated: true,
        });
        const jointRealm: JointRealmFixture = { ...jointUsers, realmId: realm };
        const controller = jointUsers.alicePage.page;
        const caller = jointUsers.bobPage.page;
        expect(canonicalJson(jointUsers.aliceSession.accountId) === canonicalJson(jointUsers.bobSession.accountId)).toBe(false);
        const consent = await grantInviteConsentArkret(request, jointUsers.bobToken, jointUsers.bob, jointUsers.alice.id);
        const delivered = await deliverInviteWithConsentGrant(request, {
          inviterId: jointUsers.alice.id, inviterToken: jointUsers.aliceToken, realmId: realm,
          inviteeId: jointUsers.bob.id, consentGrantRef: consent.eventRef,
          originServer: "server1", recipientServer: "server1",
        });
        expect(delivered.outcome.disclosed_outcome).toBe("delivered");
        await jointUsers.bobPage.acceptInvite(realm);
        // This is an ordinary accepted owner grant to the real member, never a
        // fixture header or an impersonated controller/Agent Event producer.
        await grantCapabilityEventApi(request, jointUsers.aliceToken, {
          ownerId: jointUsers.alice.id, subjectId: jointUsers.bob.id,
          realmId: realm, actions: ["ak.message.create"],
        });
        const context = await browser.newContext();
        const savfox = await context.newPage();
        const refusals: Array<Record<string, unknown>> = [];
        const refusalReads: Promise<void>[] = [];
        const observeRefusal = (response: Response) => {
          const outgoing = response.request();
          if (outgoing.method() !== "POST" || new URL(response.url()).pathname !== EVENTS_SUBMIT_PATH
            || response.status() < 400 || refusalReads.length >= 32) return;
          // Only standard Problem fields; never retain request bytes, headers,
          // Welcome ciphertext or decrypted provider inputs.
          const kinds = eventSubmissions(outgoing.postData()).map(event => event.kind);
          refusalReads.push(response.json().then((problem: Record<string, unknown>) => {
            refusals.push({ status: response.status(), kinds, type: problem.type,
              detail: problem.detail, reason_code: problem.reason_code });
          }).catch(() => { refusals.push({ status: response.status(), kinds, unreadable_problem: true }); }));
        };
        controller.on("response", observeRefusal);
        caller.on("response", observeRefusal);
        try {
          await openSavfoxArkretChannel(savfox, base, token);
          const pairing = await provisionAgent(controller, `native-public-${Date.now().toString(36)}`);
          await authorizeSavfoxRuntime(controller, savfox, pairing);
          await addAgentToRealm(controller, realm, pairing.agentId);
          const publicResponse = controller.waitForResponse(response => {
            const outgoing = response.request();
            return outgoing.method() === "POST" && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
              && eventSubmissions(outgoing.postData()).some(event => event.kind === "ak.agent.interaction.set"
                && event.payload?.interaction_mode === "public");
          }, { timeout: 180_000 });
          const row = actorRow(controller, ".member-self-agent-row", accountActorId(pairing.agentId));
          await row.locator(".member-agent-interaction-mode").getByRole("button", { name: /^(公开|Public)$/ }).click();
          const response = await publicResponse;
          expect(response.ok()).toBe(true);
          const mode = eventSubmissions(response.request().postData()).find(event => event.kind === "ak.agent.interaction.set")!;
          const modeOutcome = await response.json() as Record<string, unknown>;
          assertAuthoritySubmitOutcome(modeOutcome, mode, "normal explicit native Public selection");
          expect(canonicalJson(mode.actor_id) === canonicalJson({ kind: "account", account_id: jointUsers.aliceSession.accountId })).toBe(true);
          expect(mode.payload?.interaction_mode).toBe("public");
          const agentAccount = { principal_id: pairing.agentId, station_id: jointUsers.aliceSession.accountId.station_id };
          const currentUrl = `${colandBaseUrl()}/_arkret/self/current-state/exact`;
          const current = await request.post(currentUrl, {
            headers: selfPathHeadersForDpopSession(jointUsers.aliceSession, "POST", currentUrl),
            data: canonicalJson({ stream_ref: { kind: "realm", realm_id: realm }, selector: { kind: "agent_interaction", agent_account_id: agentAccount } }),
          });
          expect(current.status()).toBe(200);
          const modeCurrent = await current.json();
          expect(modeCurrent.effective_stream_head.stream_ref).toEqual({ kind: "realm", realm_id: realm });
          expect(modeCurrent.current_state.value.interaction_mode).toBe("public");
          expect(modeCurrent.current_state.revision.commit_id).toBe((modeOutcome.commit as Record<string, unknown>).commit_id);
          // Joining is a membership acceptance, not completion of its MLS Add.
          // Read a complete real authority cut after all intended joins, then
          // wait for the actual group to cover that cut before authoring Card
          // metadata. No fixture ciphertext or assumed epoch stands in for it.
          await expect.poll(async () => {
            const group = await readScopeMlsGroupCurrentApi(request, jointUsers.aliceToken, realm);
            return !!group && group.covered_key_access_revision === group.current_key_access_revision;
          }, { timeout: 120_000 }).toBe(true);
          const card = await createSidecarSourceCard(controller, realm, `Native public source ${Date.now()}`);
          const cardAddress = await sourceCardDiscussionAddress(controller, card, realm);
          const strand = decodeURIComponent(cardAddress.pathname).split("/task/")[1];
          expect(strand).toMatch(/^ak:strand:/);
          await confirmAgentStrandMessageGrant(controller, realm, jointRealm.aliceSession.accountId, pairing.agentId, strand);
          // Explicit original UI Save invokes the configuration/onboarding
          // owner AFTER real shared membership and the narrow owned source.
          // It obtains actual accepted heads; startup never initializes.
          await openSavfoxArkretChannel(savfox, base, token);
          await saveSavfoxChannel(savfox);
          await caller.goto(cardAddress.toString(), { waitUntil: "domcontentloaded" });
          const callerCard = caller.locator(".card-detail-modal");
          await expect(callerCard).toBeVisible({ timeout: 120_000 });
          await callerCard.locator(".card-detail-tab-discussion").click();
          const before = await receiptCount(receipts);
          const firstPrompt = `native-public-first-${Date.now()} 请只回复 pong`;
          const first = await nativePublicMentionAndReply(caller, callerCard, request, jointRealm,
            pairing.agentId, strand, firstPrompt, 1);
          await expect.poll(() => receiptCount(receipts), { timeout: 180_000 }).toBe(before + 1);
          await assertNativeProviderReceipt(receipts, before, firstPrompt);
          if (!restart) {
            await testInfo.attach("native-public-first-accepted", { body: JSON.stringify({
              realm_id: realm, strand_id: strand, agent_account_id: agentAccount,
              caller_account_id: jointUsers.bobSession.accountId, source_event_id: first.sourceId,
              reply_event_id: first.replyId, reply_commit_id: first.commitId, actual_provider_calls_delta: 1,
              encrypted_source_and_reply: true, first_explicit_onboarding: true,
            }), contentType: "application/json" });
            return;
          }
          const restartProof = await restartNativeMain(request);
          await caller.reload({ waitUntil: "domcontentloaded" });
          const restoredCard = caller.locator(".card-detail-modal");
          await expect(restoredCard).toBeVisible({ timeout: 120_000 });
          await restoredCard.locator(".card-detail-tab-discussion").click();
          const restored = restoredCard.locator(".chat-message").filter({
            has: caller.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ }),
          });
          await expect(restored).toHaveCount(1, { timeout: 180_000 });
          expect(await eventIdFromMessage(restored)).toBe(first.replyId);
          await expectPlaintextMessage(restored);
          await assertNativeProviderCountStable(receipts, before + 1);
          // A fresh accepted source proves the same restarted Main resumed its
          // original listener/MLS/ledger, rather than a dead process merely
          // making the old-source no-call assertion trivially true.
          const secondPrompt = `native-public-new-${Date.now()} 请只回复 pong`;
          const second = await nativePublicMentionAndReply(caller, restoredCard, request, jointRealm,
            pairing.agentId, strand, secondPrompt, 2);
          expect(second.sourceId).not.toBe(first.sourceId);
          expect(second.replyId).not.toBe(first.replyId);
          await expect.poll(() => receiptCount(receipts), { timeout: 180_000 }).toBe(before + 2);
          await assertNativeProviderReceipt(receipts, before + 1, secondPrompt);
          const firstAfter = await readNativeCommittedEvent(request, jointUsers.bobSession, first.replyId);
          expect(canonicalJson(firstAfter) === first.fullViewCanonical).toBe(true);
          await assertNativeProviderCountStable(receipts, before + 2);
          await testInfo.attach("native-public-retained-main-restart", { body: JSON.stringify({
            ...restartProof, realm_id: realm, strand_id: strand, source_event_id: first.sourceId,
            retained_reply_event_id: first.replyId, new_source_event_id: second.sourceId,
            new_reply_event_id: second.replyId, prior_source_provider_calls_after_restart: 0,
            new_source_provider_calls: 1, exact_old_signed_event_and_commit_preserved: true,
          }), contentType: "application/json" });
        } finally {
          controller.off("response", observeRefusal);
          caller.off("response", observeRefusal);
          await Promise.allSettled(refusalReads);
          if (refusals.length) await testInfo.attach("native-standard-admission-problems", {
            body: JSON.stringify(refusals), contentType: "application/json",
          });
          await context.close();
        }
      },
    );
  }
});

async function readNativeCommittedEvent(request: APIRequestContext, session: DpopUserSession, eventId: string) {
  const url = `${colandBaseUrl()}/_arkret/self/committed-events/${encodeURIComponent(eventId)}`;
  const response = await request.get(url, { headers: selfPathHeadersForDpopSession(session, "GET", url) });
  expect(response.status()).toBe(200);
  const view = await response.json() as { event: SubmittedEvent; commit: Record<string, unknown> };
  expect(Boolean(view.event && view.commit)).toBe(true);
  expect(view.event.event_id).toBe(eventId);
  expect(view.commit.event_id).toBe(eventId);
  return view;
}

async function nativePublicMentionAndReply(page: Page, card: Locator, request: APIRequestContext,
  realm: JointRealmFixture, agentId: string, strand: string, prompt: string, expectedReplies: number) {
  await card.locator(".card-detail-tab-discussion").click();
  // Independent Humans use the public composer picker. Card Agent rows are
  // supplied by the controller's private owned inventory, not this caller's.
  const stationId = realm.aliceSession.accountId.station_id;
  const composer = card.locator(".chat-input");
  await composer.fill("@");
  const account = { principal_id: agentId, station_id: stationId };
  const identity = canonicalJson(account);
  const candidate = card.getByRole("listbox").getByRole("option", { name: new RegExp(` — ${identity.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) });
  await expect(candidate).toBeVisible({ timeout: 120_000 });
  await expect(candidate.locator(".mention-suggestion-agent-badge")).toBeVisible();
  await candidate.click();
  const chip = accountRow(card, ".mention-chip", account);
  await expect(chip).toBeVisible({ timeout: 30_000 });
  const mention = (await chip.locator(".mention-chip-label").innerText()).trim();
  expect(mention).toMatch(/^@/);
  await expect(composer).toHaveValue(`${mention} `);
  await composer.fill(`${mention} ${prompt}`);
  await expect(card.locator(".composer-send-scope")).toHaveText(ORIGINAL_COMPOSER_SCOPE_LABEL);
  await expect(card.locator(".composer-send-scope")).toBeVisible();
  const sourceResponse = page.waitForResponse(response => {
    const request = response.request();
    return request.method() === "POST" && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
      && eventSubmissions(request.postData()).some(event => event.kind === "ak.message.create" && event.payload?.strand_id === strand);
  }, { timeout: 180_000 });
  await expect(card.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
  await card.locator(".send-chat-button").click();
  const response = await sourceResponse;
  expect(response.ok()).toBe(true);
  const source = eventSubmissions(response.request().postData()).find(event => event.kind === "ak.message.create" && event.payload?.strand_id === strand)!;
  assertAuthoritySubmitOutcome(await response.json() as Record<string, unknown>, source, "independent Human actual shared encrypted source");
  expect(canonicalJson(source.actor_id) === canonicalJson({ kind: "account", account_id: realm.bobSession.accountId })).toBe(true);
  expect(canonicalJson(source.scope_ref) === canonicalJson({ kind: "realm", realm_id: realm.realmId })).toBe(true);
  expect(source.payload?.content === undefined).toBe(true);
  expect(typeof source.payload?.encrypted_content === "object" && source.payload?.encrypted_content !== null).toBe(true);
  const pong = card.locator(".chat-message").filter({
    has: page.locator(".content-block-text").filter({ hasText: /^pong(?:\r?\n|$)/ }),
  });
  await expect(pong).toHaveCount(expectedReplies, { timeout: 180_000 });
  const reply = pong.last();
  await expectPlaintextMessage(reply);
  await expect(reply.locator(".member-badge-agent")).toBeVisible();
  await expect(reply.locator(".crypto-status-needs-verification")).toHaveCount(0);
  const replyId = await eventIdFromMessage(reply);
  expect(replyId).toMatch(/^ak:event:/);
  const view = await readNativeCommittedEvent(request, realm.bobSession, replyId);
  expect(view.event.kind).toBe("ak.message.create");
  expect(view.event.payload?.strand_id).toBe(strand);
  expect(canonicalJson(view.event.actor_id) === canonicalJson({ kind: "account", account_id: {
    principal_id: agentId, station_id: realm.aliceSession.accountId.station_id,
  } })).toBe(true);
  expect(canonicalJson(view.event.scope_ref) === canonicalJson(source.scope_ref)).toBe(true);
  expect(view.event.producer_proof !== undefined && view.event.producer_proof !== null).toBe(true);
  expect(view.event.payload?.content === undefined).toBe(true);
  expect(typeof view.event.payload?.encrypted_content === "object" && view.event.payload?.encrypted_content !== null).toBe(true);
  expect(canonicalJson(view.commit.stream_ref) === canonicalJson({ kind: "realm", realm_id: realm.realmId })).toBe(true);
  return { sourceId: source.event_id!, replyId, commitId: String(view.commit.commit_id), fullViewCanonical: canonicalJson(view) };
}

async function assertNativeProviderReceipt(path: string, index: number, marker: string): Promise<void> {
  // The original provider receipt is private. Inspect its real request in
  // memory; failures and attachments never serialize instructions or input.
  const lines = (await readFile(path, "utf8")).split("\n").filter(line => line.trim());
  const request = (JSON.parse(lines[index]) as { request: Record<string, unknown> }).request;
  const input = request.input as Array<{ role?: string; content?: Array<{ type?: string; text?: string }> }>;
  expect(Array.isArray(input) && input.length === 1).toBe(true);
  expect(input[0].role === "user").toBe(true);
  expect(input[0].content?.some(item => item.type === "input_text" && typeof item.text === "string"
    && item.text.includes(marker)) === true).toBe(true);
  expect(Array.isArray(request.tools) && request.tools.length === 0).toBe(true);
  expect(request.parallel_tool_calls === false).toBe(true);
  expect(request.store === false).toBe(true);
}

async function assertNativeProviderCountStable(path: string, expected: number): Promise<void> {
  const end = Date.now() + 5_000;
  do {
    expect(await receiptCount(path)).toBe(expected);
    await new Promise(resolve => setTimeout(resolve, 250));
  } while (Date.now() < end);
}

async function restartNativeMain(request: APIRequestContext) {
  const topologyPath = process.env.COTEST_TOPOLOGY_PATH;
  if (!topologyPath) throw new Error("Runner-owned Main restart control missing");
  const topology = JSON.parse(await readFile(topologyPath, "utf8")) as {
    servers: Array<{ name: string; coland: { process_id: number | null;
      control?: { kind: string; script_path: string; state_path: string } } }>;
  };
  const server = topology.servers.find(server => server.name === "server1");
  const control = server?.coland.control;
  if (!server || !control || control.kind !== "process" || !server.coland.process_id) {
    throw new Error("Native Public restart requires the original runner-owned process Station");
  }
  const originalState = await readFile(control.state_path, "utf8").then(text => JSON.parse(text)).catch(error => {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return {};
    throw error;
  }) as { current_process_id?: number };
  const oldPid = originalState.current_process_id ?? server.coland.process_id;
  // The original host controller identity-checks and kills the owned process
  // tree, then restarts the exact recorded command/config/home/working dir.
  await promisify(execFile)("pwsh", ["-NoProfile", "-File", control.script_path,
    "-TopologyPath", topologyPath, "-ServerName", "server1", "-ServiceName", "coland", "-Action", "restart"],
    { timeout: 90_000, windowsHide: true });
  const state = JSON.parse(await readFile(control.state_path, "utf8")) as {
    restarted?: boolean; current_process_id?: number; current_process_started_at?: string;
    terminated_processes?: Array<{ process_id: number }>;
  };
  expect(state.restarted).toBe(true);
  expect(Number.isInteger(state.current_process_id) && state.current_process_id! > 0).toBe(true);
  expect(state.current_process_id).not.toBe(oldPid);
  expect(typeof state.current_process_started_at).toBe("string");
  expect(state.terminated_processes?.some(identity => identity.process_id === oldPid)).toBe(true);
  await expect.poll(async () => {
    try { return (await request.get(`${colandBaseUrl()}/health`, { timeout: 5_000 })).ok(); } catch { return false; }
  }, { timeout: 120_000 }).toBe(true);
  return { old_main_pid: oldPid, new_main_pid: state.current_process_id, whole_main_owned_tree_restarted: true };
}

async function openOwnAgentDirectChat(
  inkson: Page,
  agentSlug: string,
  agentId: string,
  options: {
    retryUntilChatReady?: boolean;
    resumedSubmissionReady?: () => boolean | Promise<boolean>;
    diagnostics?: () => string | Promise<string>;
  } = {},
): Promise<void> {
  await expect(inkson.getByRole("link", { name: "Contacts", exact: true })).toBeVisible({
    timeout: 120_000,
  });
  await inkson.getByRole("link", { name: "Contacts", exact: true }).click();
  const ownAgentRow = inkson.locator(".contacts-list-pane .contact-agent-list-item")
    .and(inkson.getByRole("button", { name: agentSlug, exact: true }));
  const message = inkson.locator(".contact-agent-detail")
    .filter({ has: inkson.getByText(agentId, { exact: true }) })
    .locator(".contact-agent-message");
  const open = async (timeout = 120_000) => {
    await ownAgentRow.click({ timeout });
    await message.click({ timeout });
  };
  if (!options.retryUntilChatReady) {
    await open();
    return;
  }

  const chatPanel = inkson.locator(".chat-panel");
  let lastOpenFailure = "no product error was rendered";
  try {
    await expect
      .poll(
        async () => {
          if (await chatPanel.isVisible().catch(() => false)) {
            return (await options.resumedSubmissionReady?.()) ?? true;
          }
          const toastText = (
            await inkson.locator(".toast-item").allTextContents()
          )
            .map((text) => text.trim())
            .filter(Boolean)
            .join(" | ");
          if (toastText) lastOpenFailure = toastText;
          const directTab = inkson.getByRole("link", { name: "Contacts", exact: true });
          if (
            !(await ownAgentRow.isVisible().catch(() => false)) &&
            (await directTab.isVisible().catch(() => false))
          ) {
            await directTab.click();
            await ownAgentRow
              .waitFor({ state: "visible", timeout: 2_000 })
              .catch(() => undefined);
          }
          if (
            (await ownAgentRow.isVisible().catch(() => false)) &&
            (await ownAgentRow.isEnabled().catch(() => false)) &&
            (await ownAgentRow.getAttribute("aria-busy")) !== "true"
          ) {
            try {
              await open(2_000);
            } catch (error) {
              // The recovered transaction can replace Contacts during the click.
              // Continue observing the exact accepted replay and ready Chat.
              if (!(error instanceof Error) || error.name !== "TimeoutError") throw error;
            }
          }
          return (await chatPanel.isVisible().catch(() => false)) &&
            ((await options.resumedSubmissionReady?.()) ?? true);
        },
        {
          timeout: 180_000,
          intervals: [500, 1_000, 2_000, 5_000],
          message:
            "the reload must resume the persisted Direct Conversation transaction",
        },
      )
      .toBe(true);
  } catch (error) {
    const diagnostics = (await options.diagnostics?.()) ?? "unavailable";
    throw new Error(
      `persisted Direct Conversation recovery failed: ${lastOpenFailure}; ` +
        `MLS submissions: ${diagnostics}`,
      { cause: error },
    );
  }
}

async function forcePaginatedSidecarBackfill(
  page: Page,
  sidecarId: string,
): Promise<{ requestCount: () => number; restore: () => Promise<void> }> {
  let requests = 0;
  const handler = async (route: Route) => {
    const outgoing = route.request();
    const url = new URL(outgoing.url());
    if (
      outgoing.method() === "POST" &&
      url.pathname === "/_arkret/self/streams/scan" &&
      outgoing.postDataJSON().stream_ref?.kind === "realm" &&
      outgoing.postDataJSON().stream_ref?.realm_id === sidecarId
    ) {
      requests += 1;
      const body = { ...outgoing.postDataJSON(), limit: 1 };
      await route.continue({ postData: canonicalJson(body) });
      return;
    }
    await route.fallback();
  };
  await page.route("**/*", handler);
  return {
    requestCount: () => requests,
    restore: () => page.unroute("**/*", handler),
  };
}

async function sidecarEchoProjection(
  card: ReturnType<Page["getByTestId"]>,
  requestEventId: string,
  responseEventId: string,
): Promise<{
  serializedBytes: string;
  echoEventIds: string[];
  requestOccurrences: number;
  responseOccurrences: number;
  echoes: Array<{
    eventId: string;
    body: string;
    actorClass: "agent" | "controller";
    placement: "hosted_source_card";
  }>;
}> {
  // Inspect the foreground surface a controller sees when switching devices.
  await card.page().bringToFront();
  // Foreground activation can replace the conversation projection. Wait
  // for this one exchange before enumerating and comparing the exact IDs.
  await expect(card).toBeVisible();
  const messages = card.locator(".chat-message");
  await expect(messages.filter({ has: card.page().locator(".message-private-sidecar-badge") }))
    .toHaveCount(2, { timeout: 90_000 });
  const echoes: Array<{
    eventId: string;
    body: string;
    actorClass: "agent" | "controller";
    placement: "hosted_source_card";
  }> = [];
  for (let index = 0; index < (await messages.count()); index += 1) {
    const message = messages.nth(index);
    const eventId = await eventIdFromMessage(message);
    if (eventId !== requestEventId && eventId !== responseEventId) continue;
    await expect(
      message.locator(".message-private-sidecar-badge"),
    ).toBeVisible();
    const body = (
      await message
        .locator(
          '.content-block-text, .content-block-markdown',
        )
        .allInnerTexts()
    )
      .join("\n")
      .trim();
    expect(body).not.toBe("");
    echoes.push({
      eventId,
      body,
      actorClass:
        (await message.locator(".member-badge-agent").count()) > 0
          ? "agent"
          : "controller",
      placement: "hosted_source_card",
    });
  }
  echoes.sort((left, right) =>
    Buffer.from(left.eventId).compare(Buffer.from(right.eventId)),
  );
  const echoEventIds = [...new Set(echoes.map((echo) => echo.eventId))].sort(
    (left, right) => Buffer.from(left).compare(Buffer.from(right)),
  );
  const canonicalProjection = {
    schema: "cotest.sidecar_echo_projection.v1",
    echo_event_ids: echoEventIds,
    echoes,
  };
  return {
    serializedBytes: JSON.stringify(canonicalProjection),
    echoEventIds,
    requestOccurrences: echoes.filter((echo) => echo.eventId === requestEventId)
      .length,
    responseOccurrences: echoes.filter(
      (echo) => echo.eventId === responseEventId,
    ).length,
    echoes,
  };
}

/// Inkson's controller-only fold-cache evidence surface, installed only by a
/// `wasm-localstorage-secrets-test` build. It is a callable handle rather than
/// DOM: nothing here is rendered, screenshotted, or readable by other page
/// script that has not been told the handle exists.
const SIDECAR_FOLD_EVIDENCE_HOOK = "__inkson_sidecar_fold_evidence_v1";
const SIDECAR_FOLD_EVIDENCE_SCHEMA = "inkson.test.sidecar_fold_evidence.v1";

type SidecarFoldEvidence = {
  schema: string;
  controller_account_id: AccountId;
  source_realm_id: string;
  exchanges: DeviceFoldEntry[];
};

async function readSidecarFoldEvidence(
  page: Page,
  sourceRealmId: string,
): Promise<SidecarFoldEvidence> {
  const raw = await page.evaluate(
    ([hook, realmId]) => {
      const read = (window as unknown as Record<string, unknown>)[hook];
      if (typeof read !== "function") {
        return null;
      }
      return (read as (realm: string) => string)(realmId);
    },
    [SIDECAR_FOLD_EVIDENCE_HOOK, sourceRealmId] as const,
  );
  expect(
    raw,
    `${SIDECAR_FOLD_EVIDENCE_HOOK} is missing — the bundle was not built with ` +
      "wasm-localstorage-secrets-test",
  ).toBeTruthy();
  const evidence = JSON.parse(raw!) as SidecarFoldEvidence & { error?: string };
  expect(
    evidence.error,
    "fold evidence surface reported an error",
  ).toBeUndefined();
  expect(evidence.schema).toBe(SIDECAR_FOLD_EVIDENCE_SCHEMA);
  return evidence;
}

/// Wait until this device's fold cache holds the exchange that carries
/// `requestEventId`, then return that entry.
async function sidecarFoldProjection(
  page: Page,
  sourceRealmId: string,
  requestEventId: string,
): Promise<DeviceFoldEntry> {
  let entry: DeviceFoldEntry | undefined;
  await expect
    .poll(
      async () => {
        const evidence = await readSidecarFoldEvidence(page, sourceRealmId);
        entry = evidence.exchanges.find(
          (candidate) =>
            candidate.projection.private_request_event_id === requestEventId,
        );
        return entry !== undefined;
      },
      { timeout: 180_000, intervals: [500, 1_000, 2_000] },
    )
    .toBe(true);
  return entry!;
}

async function readSidecarCurrent(
  request: APIRequestContext,
  jointRealm: JointRealmFixture,
  sidecarId: string,
): Promise<SidecarView> {
  const url = `${colandBaseUrl().replace(/\/$/, "")}/_arkret/self/sidecars/${encodeURIComponent(sidecarId)}`;
  const response = await request.get(url, {
    headers: selfPathHeadersForDpopSession(jointRealm.aliceSession, "GET", url),
  });
  const text = await response.text();
  expect(response.status(), text).toBe(200);
  const view = JSON.parse(text) as SidecarView;
  expect(view.sidecar.id).toBe(sidecarId);
  expect(view.sidecar.source_realm_id).toBe(jointRealm.realmId);
  expect(view.mls_context.genesis_event_id).toMatch(/^ak:event:/);
  expect(view.mls_context.epoch).toMatch(/^(0|[1-9][0-9]*)$/);
  expect(view.sidecar.controller_account_id).toEqual(jointRealm.aliceSession.accountId);
  return view;
}

async function assertSidecarNonDisclosure(
  request: APIRequestContext,
  jointRealm: JointRealmFixture,
  sidecarId: string,
): Promise<void> {
  const base = colandBaseUrl().replace(/\/$/, "");
  const detailUrl = `${base}/_arkret/self/sidecars/${encodeURIComponent(sidecarId)}`;
  const controllerView = await request.get(detailUrl, {
    headers: selfPathHeadersForDpopSession(
      jointRealm.aliceSession,
      "GET",
      detailUrl,
    ),
  });
  expect(controllerView.status(), await controllerView.text()).toBe(200);

  const ordinaryMemberView = await request.get(detailUrl, {
    headers: selfPathHeadersForDpopSession(
      jointRealm.bobSession,
      "GET",
      detailUrl,
    ),
  });
  const ordinaryMemberText = await ordinaryMemberView.text();
  expect(ordinaryMemberView.status(), ordinaryMemberText).toBe(404);
  expect(ordinaryMemberText).not.toContain(sidecarId);

  const listUrl = `${base}/_arkret/self/sidecars?source_realm_id=${encodeURIComponent(jointRealm.realmId)}`;
  const ordinaryMemberList = await request.get(listUrl, {
    headers: selfPathHeadersForDpopSession(
      jointRealm.bobSession,
      "GET",
      listUrl,
    ),
  });
  const ordinaryMemberListText = await ordinaryMemberList.text();
  expect(ordinaryMemberList.status(), ordinaryMemberListText).toBe(200);
  expect(ordinaryMemberListText).not.toContain(sidecarId);
  expect(ordinaryMemberListText).not.toMatch(
    /private_strand|sidecar_of|exchange_id/,
  );

  const anonymousView = await request.get(detailUrl);
  const anonymousText = await anonymousView.text();
  expect([401, 404]).toContain(anonymousView.status());
  expect(anonymousText).not.toContain(sidecarId);
}

type MlsTransactionEvent = {
  kind: string;
  eventId: string;
  nextEpoch?: string;
  governanceMetadata?: Record<string, unknown>;
};
/// The signed Event carried by an `EventInitialSubmission`; the shared decoder
/// owns the wrapper shape.
type SubmittedEvent = IngressEvent;

function eventSubmissions(postData: string | null): SubmittedEvent[] {
  return decodeIngressEvents(postData, {
    context: "Agent split-live Event ingress",
  });
}

/// Event ingress carries `EventInitialSubmission` values, so inspect the
/// nested signed Events rather than the deleted bare-Event request shape.
function mlsTransactionEvents(postData: string | null): MlsTransactionEvent[] {
  return eventSubmissions(postData)
    .filter((event) => MLS_TRANSACTION_KINDS.includes(event.kind ?? ""))
    .filter((event) => (event.event_id ?? "") !== "")
    .map((event) => {
      const governanceBinding = event.payload?.governance_binding;
      const nextEpoch =
        typeof governanceBinding === "object" && governanceBinding !== null
          ? (governanceBinding as Record<string, unknown>).next_epoch
          : undefined;
      return {
        kind: event.kind!,
        eventId: event.event_id!,
        nextEpoch: nextEpoch === undefined ? undefined : uint64Decimal(nextEpoch),
        governanceMetadata: typeof governanceBinding === "object" && governanceBinding !== null
          ? Object.fromEntries([
              "effective_scope", "base_group_state_event_id", "previous_epoch",
              "next_epoch", "key_access_revision",
            ].map((field) => [field, (governanceBinding as Record<string, unknown>)[field]]))
          : undefined,
      };
    });
}

async function receiptCount(path: string): Promise<number> {
  try {
    return (await readFile(path, "utf8"))
      .split(/\r?\n/)
      .filter((line) => line.trim() !== "").length;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return 0;
    throw new Error("Could not read managed model receipt count");
  }
}

/// Record every MLS Commit / Welcome the client submits, so a resumed
/// materialization can be compared against the one that was cut.
function trackMlsSubmissions(page: Page): {
  all: () => MlsTransactionEvent[][];
  distinctEventIds: (kind: string, nextEpoch?: string) => string[];
  diagnostics: () => unknown;
} {
  const submitted: MlsTransactionEvent[][] = [];
  const outcomes: Array<{
    eventIds: string[];
    status: number | "failed" | "pending";
    failure?: string;
  }> = [];
  const tracked = new Map<Request, number>();
  page.on("request", (outgoing) => {
    if (
      outgoing.method() !== "POST" ||
      new URL(outgoing.url()).pathname !== EVENTS_SUBMIT_PATH
    ) {
      return;
    }
    const events = mlsTransactionEvents(outgoing.postData());
    if (events.length > 0) {
      submitted.push(events);
      outcomes.push({
        eventIds: events.map((event) => event.eventId),
        status: "pending",
      });
      tracked.set(outgoing, outcomes.length - 1);
    }
  });
  page.on("response", (response) => {
    const index = tracked.get(response.request());
    if (index !== undefined) {
      outcomes[index].status = response.status();
    }
  });
  page.on("requestfailed", (request) => {
    const index = tracked.get(request);
    if (index !== undefined) {
      outcomes[index].status = "failed";
      outcomes[index].failure = request.failure()?.errorText;
    }
  });
  return {
    all: () => submitted,
    diagnostics: () => ({ submissions: submitted, outcomes }),
    distinctEventIds: (kind, nextEpoch) => [
      ...new Set(
        submitted
          .flat()
          .filter(
            (event) =>
              event.kind === kind &&
              (nextEpoch === undefined || event.nextEpoch === nextEpoch),
          )
          .map((event) => event.eventId),
      ),
    ],
  };
}

function countRequests(page: Page, pathname: string): { count: () => number } {
  let seen = 0;
  page.on("request", (outgoing) => {
    if (new URL(outgoing.url()).pathname === pathname) {
      seen += 1;
    }
  });
  return { count: () => seen };
}

/// Abort the first signed MLS Commit / Welcome submission, which is the mid-flow
/// crash point of a Direct Conversation materialization.
async function cutFirstMlsTransactionSubmission(page: Page): Promise<{
  waitForCutSubmission: () => Promise<string[]>;
  restore: () => Promise<void>;
}> {
  let cut = false;
  let resolveCut: (eventIds: string[]) => void = () => {};
  const cutObserved = new Promise<string[]>((resolve) => {
    resolveCut = resolve;
  });
  const handler = async (route: Route) => {
    const outgoing = route.request();
    if (!cut && outgoing.method() === "POST") {
      const events = mlsTransactionEvents(outgoing.postData());
      if (events.length > 0) {
        cut = true;
        resolveCut(events.map((event) => event.eventId));
        await route.abort("connectionfailed");
        return;
      }
    }
    await route.continue();
  };
  await page.route(isEventsSubmit, handler);
  return {
    waitForCutSubmission: async () => {
      let timeout: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([
          cutObserved,
          new Promise<string[]>((_, reject) => {
            timeout = setTimeout(
              () =>
                reject(
                  new Error(
                    "timed out waiting for the first signed MLS Commit / Welcome submission",
                  ),
                ),
              180_000,
            );
          }),
        ]);
      } finally {
        if (timeout !== undefined) clearTimeout(timeout);
      }
    },
    restore: async () => {
      await page.unroute(isEventsSubmit, handler);
    },
  };
}

/// Record the canonical Direct Conversation binding returned by every
/// successful resolve, so the crash/reload chain can assert they never diverge.
function trackDirectConversationBindings(page: Page): {
  all: () => Promise<DirectConversationBinding[]>;
} {
  const pending: Promise<DirectConversationBinding | null>[] = [];
  page.on("response", (response) => {
    if (
      response.request().method() !== "POST" ||
      new URL(response.url()).pathname !== DIRECT_CONVERSATIONS_RESOLVE_PATH ||
      response.status() !== 200
    ) {
      return;
    }
    pending.push(
      response
        .json()
        .then((body: Record<string, unknown>) => {
          const coordinates = body.coordinates as Record<string, unknown> | undefined;
          if (body.state !== "found" || !coordinates) return null;
          const { realm_id, main_strand_id, binding_event_id } = coordinates;
          return typeof realm_id === "string" && realm_id !== "" &&
            typeof main_strand_id === "string" && main_strand_id !== "" &&
            typeof binding_event_id === "string" && binding_event_id !== ""
            ? { realm_id, main_strand_id, binding_event_id }
            : null;
        })
        .catch(() => null),
    );
  });
  return {
    all: async () =>
      (await Promise.all(pending)).filter(
        (binding): binding is DirectConversationBinding => binding !== null,
      ),
  };
}

// Append to the existing complete real Savfox Sidecar scenario, under its
// explicit search acceptance flag. Every private source was rendered there.
async function assertSidecarLocalSearchPrivacy(
  joint: JointRealmFixture,
  testInfo: TestInfo,
  privateBody: string,
  sidecarId: string,
  sourceStrandId: string,
  sharedEventId: string,
  privateEventIds: string[],
): Promise<void> {
  const observations: Array<Record<string, unknown>> = [];
  for (const [label, user, session] of [
    ["controller", joint.alicePage, joint.aliceSession],
    ["ordinary-parent-member", joint.bobPage, joint.bobSession],
  ] as const) {
    await user.gotoTimelineRealm(joint.realmId);
    await user.page.reload({ waitUntil: "domcontentloaded" });
    await expect(user.page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
    await user.completeRecoveryKeySetupIfPrompted(100);
    await user.page.keyboard.press("Control+F");
    const panel = user.page.locator(".global-search-panel");
    const rows = panel.locator(".global-search-result-item");
    for (const query of ["pong", privateBody, sourceStrandId]) {
      await panel.locator(".global-search-input").fill(query);
      await panel.locator(".global-search-submit").click();
      if (query === "pong") {
        await expect(rows.filter({ has: user.page.getByText(sharedEventId, { exact: true }) }))
          .toHaveCount(1);
      } else if (query === privateBody) {
        await expect(panel.locator(".global-search-results-no-results")).toBeVisible();
        await expect(rows).toHaveCount(0);
      } else {
        await expect(panel.locator(".global-search-results-loading")).toHaveCount(0);
      }
      const visible = await rows.evaluateAll(elements => elements.map(element => ({
        event_id: element.querySelector(".global-search-result-event-reference")?.textContent ?? null,
        text: element.textContent,
      })));
      for (const result of visible) {
        expect(privateEventIds).not.toContain(result.event_id);
        expect(JSON.stringify(result)).not.toContain(sidecarId);
        expect(result.text).not.toContain(privateBody);
      }
      const native = await observeNativeSearch(session, joint.realmId, query,
        testInfo.outputPath(`search-sidecar-${label}.json`));
      if (query === "pong") {
        expect(native.view.results.some(result => result.event_id === sharedEventId)).toBe(true);
      } else if (query === privateBody) expect(native.view.results).toEqual([]);
      for (const result of native.view.results) {
        expect(privateEventIds).not.toContain(result.event_id);
        expect(result.covering_commit.stream_ref.kind).not.toBe("sidecar");
        expect(JSON.stringify(result)).not.toContain(sidecarId);
        expect(result.content.body).not.toContain(privateBody);
      }
      observations.push({ label, query, visible, native });
    }
  }
  await testInfo.attach("0540-real-Sidecar-local-search.json", {
    body: JSON.stringify({ sharedEventId, privateEventIds, observations }, null, 2),
    contentType: "application/json",
  });
}
