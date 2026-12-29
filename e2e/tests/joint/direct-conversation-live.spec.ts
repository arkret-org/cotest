import type { KeyPackagesClaimRequestBody, RecipientMlsDurableReceipt } from "../../helpers/generated/spec-wire-objects";
import { publicMlsRuntimeDiagnostic } from "../../helpers/mls-runtime-diagnostics";
import { withDiscussionUsersPanel } from "../../helpers/product-locators";
import { uint64Decimal, uint64Value } from "../../helpers/uint64-decimal";
import { submitOrdinaryComposerDraft } from "../../helpers/composer-handoff";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { contactMessage, selectContact } from "../../helpers/contact-product-ui";
import { openAndPairSecondController } from "../../helpers/paired-controller";
import { test, expect, type JointUsersFixture } from "../../helpers/joint-fixture";
import type { APIRequestContext, Browser, Page, Response } from "@playwright/test";
import { requestContactArkret, respondContactArkret, resolvePrincipalLocator, tombstoneContactArkret } from "../../helpers/contact-api";
import { accountActorId, assertAuthoritySubmitOutcome, canonicalJson, createRealmApi, resolveDefaultStrandId, scanRealmStreamApi, sdkEventDerivedObjectId, signedEventEnvelope, submitSignedEventApi, wireErrCode } from "../../helpers/coland-api";
import { directFoundingKinds, eventIsInRealm, requireEventRealmId, decodeEventIngressBody, ingressEvents } from "../../helpers/event-ingress";
import { readScopeMlsGroupCurrentApi } from "../../helpers/coland-api/mls";

import { approvePairingLinkOnAuthorizedDevice, createDpopUserSession, selfPathHeadersForDpopSession } from "../../helpers/users";
import { serverLoginViaCoauth, submitCoauthPasswordCredentials } from "../../helpers/real-oidc-login";
import { colandBaseUrl } from "../../helpers/env";

import { boundDirectComposer, captureDirectMainMessages, directStructureLifecycleGate, flatTopicChats } from "../../helpers/direct-structure";

const fullDirectTimeout = 1_500_000;

function directConversationCase(mode: "normal" | "interrupted" | "offline" | "lost" | "logout" | "account" | "withdrawal" | "leave", remoteBob = false) {
return async ({ jointUsers, request, browser }: { jointUsers: JointUsersFixture; request: APIRequestContext; browser: Browser }) => {
  // Both full flows include device pairing, cold reloads and the final
  // return to the main Chat on each page. Keep each step's own deadline.
  test.setTimeout(remoteBob || mode === "normal" ? fullDirectTimeout : 480_000);
  // A Contact pair must establish its own Direct Conversation without any
  // pre-existing shared Realm. Exercise only the two account prerequisites.
  const { alicePage, bobPage, aliceSession, bobSession } = jointUsers;
  const currentAliceToken = () => alicePage.currentSessionGrant();
  const currentBobToken = () => bobPage.currentSessionGrant();
  const alice = alicePage.page;
  const bob = bobPage.page;
  const interruptPreparation = mode === "interrupted" || mode === "offline";
  const holdSecondResolve = mode === "normal" || mode === "logout" || mode === "account";
  const phase = (stage: string) => {
    if (remoteBob) console.info("Cross-station Direct preparation", JSON.stringify({ stage, mode }));
  };
  const recoveryKeys = new Map<Page, string>();
  const resolveObservations = new Map<Page, string>();
  phase("recovery_start");
  await Promise.all([
    alicePage.completeRecoveryKeySetupIfPrompted(30_000).then(key => {
      if (key) recoveryKeys.set(alice, key);
      phase("alice_recovery_finished");
    }),
    bobPage.completeRecoveryKeySetupIfPrompted(30_000).then(key => {
      if (key) recoveryKeys.set(bob, key);
      phase("bob_recovery_finished");
    }),
  ]);

  // Claim blocking fixes the pre-join boundary at epoch 0; since_join forbids
  // delivering that epoch to the future peer. Consume blocking instead tests
  // post-Add delivery before the peer's durable acknowledgement.
  const preparationPath = mode === "offline"
    ? "**/_arkret/self/keys/keypackages/claim"
    : "**/_arkret/self/keys/keypackages/consume";
  const interruptedPreparationRequests = new Map<string, number>();
  const interruptedWelcomeEpochs = new Map<string, string>();
  const interruptedReceipts = new Map<string, Set<string>>();
  for (const page of interruptPreparation ? [alice, bob] : []) {
    await page.route(preparationPath, async (route) => {
      const body: KeyPackagesClaimRequestBody | RecipientMlsDurableReceipt = route.request().postDataJSON();
      const isClaim = "intended_scope" in body;
      expect(isClaim, "interrupted KeyPackage operation must match the selected fault").toBe(mode === "offline");
      const scope = isClaim ? body.intended_scope : body.effective_scope;
      if (scope.kind !== "realm" || typeof scope.realm_id !== "string" || !scope.realm_id) {
        throw new Error("Interrupted KeyPackage request must identify its exact Realm");
      }
      const realm = scope.realm_id;
      interruptedPreparationRequests.set(realm, (interruptedPreparationRequests.get(realm) ?? 0) + 1);
      if (!isClaim) {
        expect(typeof body.claim_id).toBe("string");
        interruptedWelcomeEpochs.set(realm, uint64Decimal(body.mls_epoch));
        const receipts = interruptedReceipts.get(realm) ?? new Set<string>();
        receipts.add(route.request().postData()!);
        interruptedReceipts.set(realm, receipts);
      }
      await route.abort("failed");
    });
  }
  let founder: Page | undefined;
  let foundingAcceptedAt: number | undefined;
  let releaseResolve!: () => void;
  const resolveDelay = new Promise<void>(resolve => { releaseResolve = resolve; });
  let acceptFounding!: (response: Response) => void;
  const foundingAccepted = new Promise<Response>(resolve => { acceptFounding = resolve; });
  let foundingRequestCount = 0;
  let foundingResponseCount = 0;
  const waitForFoundingAcceptance = async () => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      return await Promise.race([
        foundingAccepted,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("Direct founding acceptance was not observed within180s")), 180_000);
        }),
      ]);
    } catch (error) {
      const diagnostic = { mode, cross_station: remoteBob, founding_requests: foundingRequestCount,
        founding_responses: foundingResponseCount, committed_response_observed: foundingAcceptedAt !== undefined,
        resolver_observations: [...resolveObservations.values()].map(value => JSON.parse(value)) };
      console.warn("Direct founding observation timeout", JSON.stringify(diagnostic));
      await test.info().attach("direct-founding-observation-timeout", {
        body: JSON.stringify(diagnostic), contentType: "application/json",
      });
      throw error;
    } finally { if (timer) clearTimeout(timer); }
  };
  const resolvePath = "**/_arkret/self/direct-conversations/resolve";
  const pendingResolveRoutes = new Set<Promise<void>>();
  let browserCancelledOldResolves = 0;
  let heldResolvedCoordinates: { realm_id: string; main_strand_id: string } | undefined;
  let oldResolutionReady!: () => void;
  const actualOldResolution = new Promise<void>(resolve => { oldResolutionReady = resolve; });
  let lostAccepted!: () => void;
  const lostAcceptance = new Promise<void>(resolve => { lostAccepted = resolve; });
  let originalUnit: string | undefined;
  let originalKey: string | undefined;
  let originalChain: string | undefined;
  const foundingIds: string[][] = [];
  let observedUnitRaw: string | undefined;
  let unchangedUnit = true;
  const observeUnit = (request: import("@playwright/test").Request) => {
    if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events"
      || request.postDataJSON()?.unit_kind !== "direct_conversation_founding") return;
    const raw = request.postData()!;
    if (observedUnitRaw === undefined) observedUnitRaw = raw;
    else unchangedUnit = unchangedUnit && observedUnitRaw === raw;
    foundingIds.push(ingressEvents(decodeEventIngressBody(request.postDataJSON())).map(event => event.event_id!));
  };
  const originalCommits: string[] = [];
  const verifiedReplayStarts: number[] = [];
  let coldDocumentStart: number | undefined;
  const lossRoutes: Array<{ page: Page; handler: (route: import("@playwright/test").Route) => Promise<void> }> = [];
  if (mode === "lost") {
    for (const page of [alice, bob]) {
      page.on("request", observeUnit);
      const handler = async (route: import("@playwright/test").Route) => {
        if (route.request().postDataJSON()?.unit_kind !== "direct_conversation_founding") { await route.continue(); return; }
        const raw = route.request().postData()!;
        const key = await route.request().headerValue("Idempotency-Key");
        expect(key).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
        expect(route.request().postDataJSON()).not.toHaveProperty("idempotency_key");
        const events = ingressEvents(decodeEventIngressBody(route.request().postDataJSON()));
        if (originalUnit !== undefined) {
          expect(raw === originalUnit, "lost acceptance must replay the exact signed five-Event unit").toBe(true);
          expect(key === originalKey, "the creator must reuse its original idempotency key").toBe(true);
          expect(page === founder, "only the original creator may replay the signed unit").toBe(true);
          // Only the first receipt is lost. Observe the browser's real replay
          // through body completion, without proxying it through APIRequestContext.
          const request = route.request();
          const [finished] = await Promise.all([
            page.waitForEvent("requestfinished", { predicate: candidate => candidate === request, timeout: 30_000 }),
            route.continue(),
          ]);
          const replay = await finished.response();
          if (!replay?.ok()) throw new Error("Direct founding replay did not return a successful response");
          const duplicate = await replay.json();
          expect(duplicate.unit_kind).toBe("direct_conversation_founding");
          expect(duplicate.status).toBe("duplicate");
          expect(canonicalJson(duplicate.commits) === originalChain,
            "the duplicate must carry the originally committed chain").toBe(true);
          verifiedReplayStarts.push(finished.timing().startTime);
          return;
        }
        originalKey = key!;
        originalUnit = raw;
        founder = page;
        expect(route.request().postDataJSON().events).toHaveLength(directFoundingKinds.length);
        const response = await route.fetch();
        expect(response.ok(), "Direct founding must commit before dropping its receipt").toBe(true);
        const outcome = await response.json() as { unit_kind: string; status: string; commits: Array<Record<string, unknown>> };
        expect(outcome.unit_kind).toBe("direct_conversation_founding");
        expect(outcome.status).toBe("committed");
        expect(outcome.commits).toHaveLength(directFoundingKinds.length);
        originalChain = canonicalJson(outcome.commits);
        for (let i = 0; i < directFoundingKinds.length; i += 1) {
          expect(outcome.commits[i].event_id).toBe(events[i].event_id);
          expect(outcome.commits[i].stream_position).toBe(i);
          expect(outcome.commits[i].previous_commit_id).toBe(i ? outcome.commits[i - 1].commit_id : null);
          originalCommits.push(outcome.commits[i].commit_id as string);
        }
        // The Station really commits; only the browser's receipt is lost.
        await route.abort("failed");
        lostAccepted();
      };
      lossRoutes.push({ page, handler });
      await page.route("**/_arkret/self/events", handler);
    }
  }

  if (holdSecondResolve) {
    for (const page of [alice, bob]) {
      page.on("request", request => {
        if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return;
        if (request.postDataJSON()?.unit_kind === "direct_conversation_founding") {
          // Both participants may submit. Only the accepted unit establishes
          // which page must navigate while its next resolve is held.
          foundingRequestCount += 1;
        }
      });
      page.on("response", async response => {
        if (response.request().method() !== "POST" || new URL(response.url()).pathname !== "/_arkret/self/events") return;
        if (response.request().postDataJSON()?.unit_kind !== "direct_conversation_founding") return;
        foundingResponseCount += 1;
        const outcome = await response.json().catch(() => null);
        const committed = response.ok() && outcome?.unit_kind === "direct_conversation_founding"
          && outcome.status === "committed" && Array.isArray(outcome.commits) && outcome.commits.length === directFoundingKinds.length;
        console.info("Direct founding submit observation", JSON.stringify({
          side: page === alice ? "alice" : "bob", http_status: response.status(),
          committed, commit_count: Array.isArray(outcome?.commits) ? outcome.commits.length : 0,
        }));
        if (!response.ok()) return;
        if (committed) {
          founder = page;
          foundingAcceptedAt ??= Date.now();
        }
        acceptFounding(response);
      });
      await page.route(resolvePath, async route => {
        const handling = (async () => {
          // A submit request does not establish acceptance. A failed first
          // attempt must retain the real resolver path needed for recovery.
          const holdAcceptedResolve = founder === page && foundingAcceptedAt !== undefined;
          const heldResponse = mode === "account" && holdAcceptedResolve ? await route.fetch() : undefined;
          const observedResponse = remoteBob && !holdAcceptedResolve ? await route.fetch() : undefined;
          if (observedResponse) {
            const resolved = await observedResponse.json();
            const state = ["creation_required", "creation_blocked", "awaiting_founder", "provisional", "found", "suspended", "temporarily_unavailable"].includes(resolved.state)
              ? resolved.state : "unexpected_state";
            const observation = JSON.stringify({ side: page === alice ? "alice" : "bob",
              http_status: observedResponse.status(), state,
              blockers: Array.isArray(resolved.blockers) ? resolved.blockers
                .filter((value: unknown) => typeof value === "string" && /^[a-z_]{1,80}$/.test(value)) : [],
              founding_input_present: resolved.next_founding_input !== undefined });
            if (resolveObservations.get(page) !== observation) {
              console.info("Cross-station Direct real resolver observation", observation);
              resolveObservations.set(page, observation);
            }
          }
          if (heldResponse) {
            expect(heldResponse.ok(), "the old Account's actual resolver must answer before identity replacement").toBe(true);
            const resolved = await heldResponse.json();
            expect(["found", "provisional", "suspended"]).toContain(resolved.state);
            expect(resolved.coordinates?.realm_id).toMatch(/^ak:realm:/);
            expect(resolved.coordinates?.main_strand_id).toMatch(/^ak:strand:/);
            heldResolvedCoordinates = resolved.coordinates;
            oldResolutionReady();
          }
          if (holdAcceptedResolve) await resolveDelay;
          try {
            if (heldResponse) await route.fulfill({ response: heldResponse });
            else if (observedResponse) await route.fulfill({ response: observedResponse });
            else await route.continue();
          } catch (error) {
            if (mode !== "account") throw error;
            // Complete OIDC navigation may cancel the original document's
            // fetch. Only actual browser cancellation is an accepted fence.
            const failure = route.request().failure();
            if (!failure || !/abort|cancel/i.test(failure.errorText)) throw error;
            browserCancelledOldResolves += 1;
          }
        })();
        pendingResolveRoutes.add(handling);
        try {
          await handling;
        } finally {
          pendingResolveRoutes.delete(handling);
        }
      });
    }
  }
  try {
  phase("contact_request_start");
  const remoteLocator = remoteBob ? await resolvePrincipalLocator(request, bobSession.user.id, "server2", await currentBobToken()) : undefined;
  const { outcome } = await requestContactArkret(request, await currentAliceToken(), bobSession.user.id, {
    requestedScopes: ["direct_message", "presence"],
    ...(remoteLocator ? { recipientServiceId: bobSession.accountId.station_id,
      introductionEvidence: { kind: "locator_ref", principal_locator: remoteLocator } } : {}),
  });
  if (remoteBob) {
    // Render the actual pending projection before Bob accepts. The same open
    // page must consume the background Contact refresh without a document reload.
    await alice.reload();
    await alicePage.clickWithPassivePromptRetry(alice.getByRole("link", { name: "Contacts", exact: true }));
    const pending = await selectContact(alice, bobSession.accountId);
    await expect(pending.locator(".contact-pending-outgoing")).toBeVisible();
    await expect(pending.locator(".contact-message")).toHaveCount(0);
  }
  const accepted = await respondContactArkret(request, await currentBobToken(), {
    requestId: outcome.request_event_id,
    requesterId: aliceSession.user.id,
    action: "accept",
    grantedScopes: ["direct_message", "presence"],
    ...(remoteBob ? { server: "server2" as const, requesterServiceId: aliceSession.accountId.station_id } : {}),
  });
  expect(accepted.state).toBe("accepted");
  phase("contact_accepted");
  phase("participant_reload_start");
  await Promise.all([...(remoteBob ? [] : [alice.reload()]), bob.reload()]);
  phase("participant_reload_finished");
  // Either Human can found the conversation. These fault cases need Bob
  // to author the original before Alice starts her independent resolution.
  const bobFirst = interruptPreparation || mode === "lost";
  const participants = [[alice, bobSession.user.id], [bob, aliceSession.user.id]] as const;
  for (const [page, peer] of bobFirst ? [...participants].reverse() : participants) {
    if (bobFirst && page === alice) {
      if (mode === "lost") {
        // Reload immediately after the lost response. Opening the peer first
        // lets the live creator enter its retry loop during the peer UI steps.
        await lostAcceptance;
        expect(founder === bob).toBe(true);
        const navigation = await bob.reload();
        expect(navigation?.ok(), "the creator must actually load a new document").toBe(true);
        coldDocumentStart = await bob.evaluate(() => performance.timeOrigin);
      } else await expect(bob).toHaveURL(/\/direct\/ak:realm:.*\/ak:strand:/, { timeout: 120_000 });
    }
    phase(page === alice ? "alice_direct_open_start" : "bob_direct_open_start");
    if (!remoteBob || page !== alice) {
      await (page === alice ? alicePage : bobPage).clickWithPassivePromptRetry(page.getByRole("link", { name: "Contacts", exact: true }));
    }
    const row = await contactMessage(page, accountActorId(peer, peer === bobSession.user.id && remoteBob ? "server2" : "default").account_id);
    if (remoteBob && page === alice) {
      await test.info().attach("contact-live-acceptance", {
        body: Buffer.from(JSON.stringify({ actual_pending_rendered_before_accept: true,
          accepted_action_rendered_without_reload: true, complete_account_identity_verified: true })),
        contentType: "application/json",
      });
    }
    await (page === alice ? alicePage : bobPage).clickWithPassivePromptRetry(row);
    phase(page === alice ? "alice_direct_open_finished" : "bob_direct_open_finished");
  }
  if (remoteBob) {
    await Promise.all([
      alicePage.completeRecoveryKeySetupIfPrompted(2_000).then(key => {
        if (key) recoveryKeys.set(alice, key);
        phase("alice_direct_recovery_finished");
      }),
      bobPage.completeRecoveryKeySetupIfPrompted(2_000).then(key => {
        if (key) recoveryKeys.set(bob, key);
        phase("bob_direct_recovery_finished");
      }),
    ]);
  }
  if (holdSecondResolve) {
    const acceptedResponse = await waitForFoundingAcceptance();
    phase("founding_accepted");
    expect(acceptedResponse.ok(), await acceptedResponse.text()).toBeTruthy();
    const unit = ingressEvents(decodeEventIngressBody(acceptedResponse.request().postDataJSON()));
    const acceptedBody = await acceptedResponse.json() as { unit_kind: string; status: string; commits: Array<Record<string, unknown>> };
    expect(acceptedBody.unit_kind).toBe("direct_conversation_founding");
    expect(acceptedBody.status).toBe("committed");
    expect(unit).toHaveLength(directFoundingKinds.length);
    expect(acceptedBody.commits).toHaveLength(directFoundingKinds.length);
    for (let i = 0; i < directFoundingKinds.length; i += 1) {
      expect(acceptedBody.commits[i].event_id).toBe(unit[i].event_id);
      expect(acceptedBody.commits[i].stream_position).toBe(i);
      expect(acceptedBody.commits[i].previous_commit_id).toBe(i ? acceptedBody.commits[i - 1].commit_id : null);
    }
    expect(foundingAcceptedAt).toBeDefined();
    const acceptedAt = foundingAcceptedAt!;
    expect(founder).toBeDefined();
    const acceptedPage = founder!;
    await expect(acceptedPage).toHaveURL(/\/direct\/ak:realm:.*\/ak:strand:/, { timeout: 15_000 }).catch(async error => {
      const records = await readCreatorRecords(acceptedPage).catch(() => undefined);
      const realmId = sdkEventDerivedObjectId(unit[0]);
      const record = records?.find(row => row.intent.effective_scope.realm_id === realmId);
      const visible = (selector: string) => acceptedPage.locator(selector).first().isVisible().catch(() => false);
      const navigation = {
        side: acceptedPage === bob ? "bob" : "alice", remoteBob, mode,
        elapsed_ms: Date.now() - acceptedAt, held_resolves: pendingResolveRoutes.size,
        creator_record_readable: records !== undefined, creator_record_present: Boolean(record),
        creator_ready: record?.state === "ready",
        accepted_genesis: Boolean(record?.receipt?.accepted_genesis_event_id)
          && record?.receipt?.accepted_genesis_event_id === unit[unit.length - 1].event_id,
        restore_visible: await acceptedPage.getByRole("dialog", { name: "Restore encryption keys", exact: true }).isVisible(),
        backup_visible: await acceptedPage.getByRole("dialog", { name: "Back up encrypted history", exact: true }).isVisible(),
        session_visible: await visible(".shell.app"), auth_visible: await visible(".auth-panel"),
        contact_visible: await visible(".contact-message"), chat_visible: await visible(".chat-panel"),
        feedback_visible: await visible(".contact-row-status"), direct_path: new URL(acceptedPage.url()).pathname.startsWith("/direct/"),
      };
      console.warn("Direct founding navigation failed", JSON.stringify(navigation));
      await test.info().attach("direct-founding-navigation", { body: JSON.stringify(navigation), contentType: "application/json" });
      throw error;
    });
    await expect(founder!.locator(".chat-panel")).toBeVisible();
    await expect(founder!.locator(".chat-panel")).toHaveClass(/\bdirect-mode\b/);
    const acceptedToVisibleMs = Date.now() - acceptedAt;
    test.info().annotations.push({ type: "founding-navigation-ms", description: String(acceptedToVisibleMs) });
    await founder!.locator(".chat-input").fill("held-second-resolve-send-probe");
    await expect(founder!.locator(".send-chat-button")).toBeDisabled();
    await expect(founder!.locator(".chat-panel")).not.toContainText("Strand not found");
    const firstPath = new URL(founder!.url()).pathname;
    if (mode === "logout" || mode === "account") {
      const previousIdentity = mode === "account" ? await founder!.evaluate(() => {
        const config = JSON.parse(window.localStorage.getItem("inkson.config.v1") ?? "{}");
        return { accountId: config.active_account?.authority, deviceId: config.active_account?.device_id };
      }) : undefined;
      if (previousIdentity) {
        expect(previousIdentity.accountId).toEqual(founder === alice ? aliceSession.accountId : bobSession.accountId);
        expect(previousIdentity.deviceId).toMatch(/^ak:device:/);
        await actualOldResolution;
      }
      await founder!.locator(".rail-account").click();
      await founder!.locator(".account-page-settings").click();
      await founder!.locator(".settings-session-card").getByRole("button", { name: "Sign out of this account", exact: true }).click();
      await expect(founder!.locator(".auth-panel")).toBeVisible({ timeout: 60_000 });
      await expect(founder!.locator(".shell.app")).toHaveCount(0);
      if (mode === "account") {
        expect(heldResolvedCoordinates, "hold a real old resolution response, not an unissued request").toBeDefined();
        const acceptedPathParts = firstPath.split("/").map(decodeURIComponent);
        expect(heldResolvedCoordinates!.realm_id).toBe(acceptedPathParts[2]);
        expect(heldResolvedCoordinates!.main_strand_id).toBe(acceptedPathParts[3]);
        const replacement = founder === alice ? bobSession : aliceSession;
        const authorized = founder === alice ? bobPage : alicePage;
        expect(previousIdentity!.accountId).not.toEqual(replacement.accountId);
        await founder!.locator(".auth-station-field input").fill(colandBaseUrl());
        await founder!.locator(".auth-primary").click();
        await submitCoauthPasswordCredentials(founder!, replacement.account);
        const consent = founder!.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
        if (await consent.waitFor({ state: "visible", timeout: 20_000 }).then(() => true).catch(() => false)) {
          await consent.click();
        }
        await expect(founder!.locator(".device-setup-required")).toBeVisible({ timeout: 120_000 });
        await expect(founder!.locator(".shell.app")).toHaveCount(0);
        await founder!.locator(".device-setup-pairing-start").click();
        const pairingCode = founder!.locator(".device-setup-pairing-code");
        await expect(pairingCode).toBeVisible({ timeout: 30_000 });
        const code = (await pairingCode.textContent())?.trim() ?? "";
        expect(code).not.toBe("");
        const pairingLink = await founder!.locator(".device-setup-pairing-link").inputValue();
        await approvePairingLinkOnAuthorizedDevice(authorized, pairingLink, code);
        await founder!.locator(".device-setup-pairing-status").click();
        await expect(founder!.locator(".device-setup-status")).toContainText("Device authorization is accepted", { timeout: 90_000 });
        await founder!.getByRole("button", { name: "Sign in again after approval", exact: true }).click();
        await expect(founder!.locator(".auth-panel")).toBeVisible({ timeout: 30_000 });
        await serverLoginViaCoauth(founder!, replacement.account);
        const currentIdentity = await founder!.evaluate(() => {
          const config = JSON.parse(window.localStorage.getItem("inkson.config.v1") ?? "{}");
          return { accountId: config.active_account?.authority, deviceId: config.active_account?.device_id };
        });
        expect(currentIdentity.accountId).toEqual(replacement.accountId);
        expect(currentIdentity.deviceId).toMatch(/^ak:device:/);
        expect(currentIdentity.deviceId).not.toBe(previousIdentity!.deviceId);
        const viewerUrl = `${colandBaseUrl()}/_arkret/self/account/viewer`;
        await expect.poll(async () => {
          const response = await request.get(viewerUrl, {
            headers: selfPathHeadersForDpopSession({ ...replacement, grantJwt: founder === alice ? await currentBobToken() : await currentAliceToken() }, "GET", viewerUrl),
          });
          expect(response.ok(), "the replacement Account must confirm its actual accepted Device").toBe(true);
          const body = await response.json();
          return body.devices?.find((device: { device_id?: string; status?: string }) => device.device_id === currentIdentity.deviceId)?.status;
        }, { timeout: 90_000 }).toBe("active");
        await expect(founder!.locator(".chat-panel")).toHaveCount(0);
        const replacementPath = new URL(founder!.url()).pathname;
        expect(replacementPath).not.toBe(firstPath);
        releaseResolve();
        await Promise.all([...pendingResolveRoutes]);
        await expect(founder!).toHaveURL(url => url.pathname === replacementPath);
        await expect(founder!.locator(".shell.app")).toBeVisible();
        await expect(founder!.locator(".chat-panel")).toHaveCount(0);
        await expect(founder!.locator(".chat-input")).toHaveCount(0);
        await test.info().attach("founding-held-resolve-real-account-device-reentry", {
          body: Buffer.from(JSON.stringify({ original_account: previousIdentity!.accountId,
            original_device: previousIdentity!.deviceId, accepted_account: currentIdentity.accountId,
            accepted_device: currentIdentity.deviceId, actual_hard_logout: true,
            actual_oidc_and_authorized_device_pairing: true, accepted_device_status: "active",
            actual_old_resolver_response_fetched_before_identity_replacement: true,
            actual_old_resolver_coordinates: heldResolvedCoordinates,
            old_resolve_released_after_new_account_device_acceptance: true,
            browser_cancelled_old_requests: browserCancelledOldResolves,
            old_chat_and_draft_not_installed: true, same_document_account_switch_claimed: false })),
          contentType: "application/json",
        });
        return;
      }
      releaseResolve();
      await Promise.all([...pendingResolveRoutes]);
      await expect(founder!.locator(".auth-panel")).toBeVisible();
      await expect(founder!.locator(".chat-panel")).toHaveCount(0);
      await expect(founder!.locator(".shell.app")).toHaveCount(0);
      await test.info().attach("founding-held-resolve-session-terminated", {
        body: Buffer.from(JSON.stringify({ accepted_path: firstPath, actual_hard_logout: true,
          old_resolve_released_after_shell_unmount: true, old_chat_not_installed: true })),
        contentType: "application/json",
      });
      return;
    }
    // The first encrypted chat can open recovery while the follow-up resolve
    // is held. Do not dismiss a backup that the paired device will need.
    const founderUser = acceptedPage === alice ? alicePage : bobPage;
    const founderSession = acceptedPage === alice ? aliceSession : bobSession;
    const founderKey = recoveryKeys.get(acceptedPage) ?? founderSession.recoveryKey;
    if (!founderKey) throw new Error("Direct navigation requires the founder's confirmed Recovery Key");
    await founderUser.completeMlsAccountRecoveryIfPrompted(founderKey);
    for (const selector of [".rail-account", ".account-page-settings"]) {
      const control = acceptedPage.locator(selector);
      await expect(control).toBeVisible();
      await expect(control).toBeEnabled();
      try {
        await control.click({ trial: true, timeout: 5_000 });
      } catch (error) {
        const hit = await control.evaluate(element => {
          const box = element.getBoundingClientRect();
          const target = document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2);
          return {
            centerInViewport: target !== null,
            centerHitsControl: element.contains(target),
            centerHitsShell: target?.matches(".workspace-shell") === true,
            inertAncestor: element.closest("[inert]") !== null,
          };
        });
        const backup = await acceptedPage.getByRole("dialog", { name: "Back up encrypted history", exact: true }).isVisible();
        const restore = await acceptedPage.getByRole("dialog", { name: "Restore encryption keys", exact: true }).isVisible();
        await test.info().attach("direct-founder-navigation-blocker", {
          contentType: "application/json",
          body: JSON.stringify({ accountButton: selector === ".rail-account", ...hit, backup, restore }),
        });
        if (!hit.centerInViewport || hit.centerHitsControl || !(backup || restore)) throw error;
        expect(await founderUser.completeMlsAccountRecoveryIfPrompted(founderKey)).toBe(true);
      }
      await control.click();
    }
    await expect(founder!.locator(".settings-content-column")).toBeVisible();
    await founder!.goBack();
    await expect(founder!).toHaveURL(url => url.pathname === firstPath);
    await expect(founder!.locator(".chat-panel")).toBeVisible();
    await expect(founder!.locator(".send-chat-button")).toBeDisabled();
    await test.info().attach("founding-held-resolve-page-navigation", {
      body: Buffer.from(JSON.stringify({ accepted_to_visible_ms: acceptedToVisibleMs,
        accepted_path: firstPath, second_resolve_released: false, strict_send_gate: true, shell_survived_page_navigation: true })),
      contentType: "application/json",
    });
  }
  } finally {
    releaseResolve();
    await Promise.all([...pendingResolveRoutes]);
    if (holdSecondResolve) await Promise.all([alice.unroute(resolvePath), bob.unroute(resolvePath)]);
  }
  // The first click may belong to the non-founder. Once the selected founder
  // creates the pair, opening the same sidebar row must resolve its coordinates.
  for (const [page, peer] of [[alice, bobSession.user.id], [bob, aliceSession.user.id]] as const) {
    const user = page === alice ? alicePage : bobPage;
    if (mode === "normal" && !new URL(page.url()).pathname.startsWith("/direct/")) {
      const key = recoveryKeys.get(page) ?? (page === alice ? aliceSession : bobSession).recoveryKey;
      if (!key) throw new Error("Direct reopen requires the holder's accepted Recovery Key");
      await user.completeMlsAccountRecoveryIfPrompted(key);
    }
    await expect(async () => {
      if (!new URL(page.url()).pathname.startsWith("/direct/")) {
        await user.clickWithPassivePromptRetry(page.getByRole("link", { name: "Contacts", exact: true }));
        const row = await contactMessage(page, accountActorId(peer, peer === bobSession.user.id && remoteBob ? "server2" : "default").account_id);
        await user.clickWithPassivePromptRetry(row);
      }
      await expect(page).toHaveURL(/\/direct\/ak:realm:.*\/ak:strand:/, { timeout: 5_000 });
    }).toPass({ timeout: 180_000, intervals: [2_000] });
  }
  const path = new URL(alice.url()).pathname;
  expect(new URL(bob.url()).pathname).toBe(path);
  const messages: string[] = [];
  if (interruptPreparation) {
    const directRealm = decodeURIComponent(path.split("/")[2]);
    await expect.poll(() => interruptedPreparationRequests.get(directRealm) ?? 0, { timeout: 120_000 }).toBeGreaterThan(0);
    if (mode === "interrupted") {
      await expect.poll(() => uint64Value(interruptedWelcomeEpochs.get(directRealm) ?? "0"), { timeout: 120_000 }).toBeGreaterThan(0n);
      // The peer can observe Welcome before the founder has replayed the
      // covering MLS Commit. Reopen the founder while consume stays blocked;
      // its durable admission must restore the post-Add sending state.
      await bob.reload();
      await expect.poll(async () => uint64Value((await readScopeMlsGroupCurrentApi(
        request, await currentBobToken(), directRealm, { kind: "realm", realm_id: directRealm },
        remoteBob ? "server2" : "default",
      ))?.epoch ?? "0"), { timeout: 180_000 }).toBeGreaterThan(0n);
    }
    if (mode === "offline") {
      await alice.context().setOffline(true);
      try {
        await bob.locator(".chat-input").fill("preparation probe");
        await expect(bob.locator(".send-chat-button")).toBeDisabled();
        await bob.locator(".chat-input").fill("");
      } finally {
        await alice.context().setOffline(false);
      }
    } else {
      // The founding Add already authorizes the pair while Welcome consume is held.
      const participant = `direct-participant-${Date.now()}`;
      await bob.locator(".chat-input").fill(participant);
      await expect(bob.locator(".send-chat-button")).toBeEnabled({ timeout: 120_000 });
      const submitted = bob.waitForResponse(response => {
        const observed = response.request();
        if (observed.method() !== "POST" || new URL(response.url()).pathname !== "/_arkret/self/events") return false;
        return ingressEvents(decodeEventIngressBody(observed.postDataJSON()))
          .some(event => event.kind === "ak.message.create");
      }, { timeout: 90_000 });
      void submitted.catch(() => {});
      await submitOrdinaryComposerDraft(bob, participant);
      const response = await submitted;
      const sentEvent = ingressEvents(decodeEventIngressBody(response.request().postDataJSON()))
        .find(event => event.kind === "ak.message.create");
      const submission = await response.json() as Record<string, unknown>;
      expect(response.ok(), wireErrCode(submission) ?? "participant send refused").toBeTruthy();
      expect(sentEvent, "the participant submission carries its message").toBeTruthy();
      expect(submission.status, `participant outcome reason: ${String(submission.reason_code ?? "none")}`).toBe("committed");
      assertAuthoritySubmitOutcome(submission, sentEvent!, "participant Direct message");
      const envelope = sentEvent?.payload?.encrypted_content as { encryption_context?: { epoch?: string } } | undefined;
      expect(uint64Value(envelope?.encryption_context?.epoch)).toBeGreaterThan(0n);
      messages.push(participant);
    }
    await Promise.all([alice.unroute(preparationPath), bob.unroute(preparationPath)]);
    if (mode === "interrupted") {
      // One peer device has installed one Welcome. Until consume succeeds, a
      // replenishment cycle must never revoke it and force a second Add.
      expect(interruptedReceipts.get(directRealm)?.size, "only the original signed consume may be retried").toBe(1);
    }
    await Promise.all([alice.reload(), bob.reload()]);
  }
  for (const [user, session, server] of [[alicePage, aliceSession, "default"],
    [bobPage, bobSession, remoteBob ? "server2" : "default"]] as const) {
    const page = user.page;
    await page.bringToFront();
    const restore = page.getByRole("dialog", { name: "Restore encryption keys", exact: true });
    const recoveryKey = recoveryKeys.get(page) ?? session.recoveryKey;
    if (mode === "normal" && page === alice) {
      // The second controller needs Alice's durable account secret. Never let
      // the passive composer helper dismiss her backup prompt before upload.
      if (!recoveryKey) throw new Error("Direct pairing requires Alice's accepted Recovery Key");
      await user.completeMlsAccountRecoveryIfPrompted(recoveryKey);
    } else if (await restore.waitFor({ state: "visible", timeout: 2_000 }).then(() => true).catch(() => false)) {
      if (!recoveryKey) throw new Error("Direct readiness requires this holder's actual accepted Recovery Key");
      await user.unlockMlsAccountSecret(recoveryKey);
    }
    await user.fillWithPassivePromptRetry(page.locator(".chat-input"), "preparation probe");
    await expect(page.locator(".chat-input")).toHaveValue("preparation probe");
    await expect(page.locator(".chat-input-hint")).toHaveCount(0);
    await expect(page.locator(".send-chat-button")).toBeEnabled({ timeout: 180_000 }).catch(async error => {
      const realm = decodeURIComponent(new URL(page.url()).pathname.split("/")[2] ?? "");
      let currentReadFailed = false;
      // Teardown can already have closed this page after a routing failure.
      // Keep the original assertion and never fall back to a stale credential.
      if (page.isClosed()) throw error;
      const current = await user.currentSessionGrant().then(token => readScopeMlsGroupCurrentApi(
        request, token, realm, { kind: "realm", realm_id: realm }, server,
      )).catch(() => { currentReadFailed = true; return undefined; });
      let creatorProbeFailed = false;
      const creatorRecords = await readCreatorRecords(page, true).catch(() => { creatorProbeFailed = true; return []; });
      await test.info().attach("safe-direct-preparation-readiness", {
        contentType: "application/json",
        body: JSON.stringify({ mode, server,
          draftMatches: await page.locator(".chat-input").inputValue().then(value => value === "preparation probe").catch(() => false),
          checking: await page.locator(".send-chat-button").getAttribute("aria-busy").catch(() => null),
          restoreVisible: await restore.isVisible().catch(() => false),
          backupVisible: await page.getByRole("dialog", { name: "Back up encrypted history", exact: true }).isVisible().catch(() => false),
          actualRecoveryKeyKnown: Boolean(recoveryKey), currentEpoch: current?.epoch ?? null, currentReadFailed,
          creatorProbeFailed, creatorRecords: creatorRecords.map(record => ({ state: record.state,
            scope: record.intent.effective_scope, acceptedGenesis: Boolean(record.receipt) })) }),
      });
      throw error;
    });
    expect(new URL(page.url()).pathname).toBe(path);
    // Clear the readiness probe before any incoming message can save it as
    // this peer's draft. Wait for the application to consume the input event.
    const preparedInput = boundDirectComposer(page, decodeURIComponent(path.split("/")[3]));
    await expect(preparedInput).toHaveValue("preparation probe");
    await expect(preparedInput).toHaveClass(/\bis-draft-saved\b/, { timeout: 90_000 });
    await preparedInput.clear();
    await expect(preparedInput).toHaveValue("");
    await expect(page.locator(".send-chat-button")).toBeDisabled();
    await expect(preparedInput).toHaveClass(/\bis-draft-saved\b/, { timeout: 90_000 });
  }
  const exchangeStrand = decodeURIComponent(path.split("/")[3]);
  // Direct can restore an earlier composer during navigation and account
  // sync. Admit input only on this exact chat, then observe its saved draft.
  const enterMessage = async (page: Page, message: string) => {
    await page.bringToFront();
    const input = boundDirectComposer(page, exchangeStrand);
    await expect(input).toBeEnabled({ timeout: 90_000 });
    await expect(input).toHaveValue("");
    const user = page === alice ? alicePage : bobPage;
    const session = page === alice ? aliceSession : bobSession;
    const key = recoveryKeys.get(page) ?? session.recoveryKey;
    if (key && await page.getByRole("dialog", { name: /^(Back up encrypted history|Restore encryption keys)$/ }).isVisible()) {
      await user.completeMlsAccountRecoveryIfPrompted(key);
    }
    await user.clickWithPassivePromptRetry(input);
    await expect(input).toBeFocused();
    await page.keyboard.insertText(message);
    await expect(input).toHaveValue(message);
    await expect(input).toHaveClass(/\bis-draft-saved\b/, { timeout: 90_000 });
  };
  const sendMessage = (page: Page, message: string) => {
    const user = page === alice ? alicePage : bobPage;
    return submitOrdinaryComposerDraft(page, message, {
      click: () => user.clickWithPassivePromptRetry(page.locator(".send-chat-button")),
    });
  };
  if (mode === "offline") {
    // Verify the joined public state, then prove both local private snapshots
    // by accepting and decrypting real ordinary encrypted messages at that epoch.
    const directRealm = decodeURIComponent(path.split("/")[2]);
    await expect.poll(async () => {
      const currents = await Promise.all([
        readScopeMlsGroupCurrentApi(request, await currentAliceToken(), directRealm),
        readScopeMlsGroupCurrentApi(request, await currentBobToken(), directRealm, undefined,
          remoteBob ? "server2" : "default"),
      ]);
      const epochs = currents.map(current => uint64Value(current?.epoch ?? "0"));
      return epochs[0] > 0n && epochs[0] === epochs[1];
    }, { timeout: 180_000 }).toBe(true);
    const privateEpochs: bigint[] = [];
    for (const [sender, recipient, name] of [[alice, bob, "alice"], [bob, alice, "bob"]] as const) {
      const probe = `direct-joined-readiness-${name}-${Date.now()}`;
      await enterMessage(sender, probe);
      const [response] = await Promise.all([
        sender.waitForResponse(response => response.request().method() === "POST"
          && new URL(response.url()).pathname === "/_arkret/self/events"
          && ingressEvents(decodeEventIngressBody(response.request().postDataJSON()))
            .some(event => event.kind === "ak.message.create"), { timeout: 90_000 }),
        sendMessage(sender, probe),
      ]);
      expect(response.ok(), "the ordinary readiness probe must reach authority admission").toBe(true);
      const original = ingressEvents(decodeEventIngressBody(response.request().postDataJSON()))
        .find(event => event.kind === "ak.message.create")!;
      const outcome = await response.json() as Record<string, unknown>;
      expect(outcome.status).toBe("committed");
      assertAuthoritySubmitOutcome(outcome, original, "joined Direct private-state readiness");
      expect(original.scope_ref).toEqual({ kind: "realm", realm_id: directRealm });
      const envelope = original.payload?.encrypted_content as { encryption_context?: { epoch?: string } } | undefined;
      const epoch = uint64Value(envelope?.encryption_context?.epoch);
      expect(epoch).toBeGreaterThan(0n);
      privateEpochs.push(epoch);
      await expect(recipient.locator(".chat-message").filter({ hasText: probe })).toBeVisible({ timeout: 90_000 });
      messages.push(probe);
    }
    expect(privateEpochs[0]).toBe(privateEpochs[1]);
    await alice.context().setOffline(true);
    const offlineMessage = `direct-offline-after-join-${Date.now()}`;
    await enterMessage(bob, offlineMessage);
    const offlineSubmission = bob.waitForResponse(response =>
      response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/events"
      && ingressEvents(decodeEventIngressBody(response.request().postDataJSON()))
        .some(event => event.kind === "ak.message.create"), { timeout: 90_000 });
    await sendMessage(bob, offlineMessage);
    const offlineResponse = await offlineSubmission;
    expect(offlineResponse.ok(), await offlineResponse.text()).toBeTruthy();
    const offlineEvent = ingressEvents(decodeEventIngressBody(offlineResponse.request().postDataJSON()))
      .find(event => event.kind === "ak.message.create");
    const offlineOutcome = await offlineResponse.json() as Record<string, unknown>;
    expect(offlineEvent, "the offline submission carries its message").toBeTruthy();
    expect(offlineOutcome.status, `post-join outcome reason: ${String(offlineOutcome.reason_code ?? "none")}`).toBe("committed");
    assertAuthoritySubmitOutcome(offlineOutcome, offlineEvent!, "post-join offline Direct message");
    const offlineEnvelope = offlineEvent?.payload?.encrypted_content as { encryption_context?: { epoch?: string } } | undefined;
    expect(uint64Value(offlineEnvelope?.encryption_context?.epoch)).toBeGreaterThan(0n);
    await expect(bob.locator(".chat-message").filter({ hasText: offlineMessage })).toBeVisible();
    await alice.context().setOffline(false);
    await alice.reload();
    await expect(alice.locator(".chat-message").filter({ hasText: offlineMessage })).toBeVisible({ timeout: 90_000 });
    messages.push(offlineMessage);
  }

  const exchangeRealm = decodeURIComponent(path.split("/")[2]);
  if (remoteBob) {
    await expect(async () => {
      const [aliceGroup, bobGroup] = await Promise.all([
        readScopeMlsGroupCurrentApi(request, await currentAliceToken(), exchangeRealm),
        readScopeMlsGroupCurrentApi(request, await currentBobToken(), exchangeRealm, undefined, "server2"),
      ]);
      const joinedCut = Boolean(aliceGroup && bobGroup
        && uint64Value(aliceGroup.epoch) > 0n && aliceGroup.epoch === bobGroup.epoch
        && aliceGroup.current_mls_commit_event_id === bobGroup.current_mls_commit_event_id
        && aliceGroup.current_key_access_revision === aliceGroup.covered_key_access_revision
        && bobGroup.current_key_access_revision === bobGroup.covered_key_access_revision);
      expect(joinedCut, "the two Stations must expose the same covered MLS cut before exchanging messages").toBe(true);
    }).toPass({ timeout: 120_000 });
  }
  const exchange = [`direct-alice-${Date.now()}`, `direct-bob-${Date.now()}`];
  messages.push(...exchange);
  for (const [sender, recipient, message] of [[alice, bob, exchange[0]], [bob, alice, exchange[1]]] as const) {
    await enterMessage(sender, message);
    let accepted: { eventId: string; commitId: string; position: number } | undefined;
    if (remoteBob) {
      const selectedEvent = (response: Response) => {
        const request = response.request();
        if (request.method() !== "POST" || new URL(request.url()).pathname !== "/_arkret/self/events") return undefined;
        return ingressEvents(decodeEventIngressBody(request.postDataJSON())).find(event =>
          event.kind === "ak.message.create" && eventIsInRealm(event, exchangeRealm) && event.payload?.strand_id === exchangeStrand);
      };
      let frozenSubmission: string | undefined;
      const [response] = await Promise.all([
        sender.waitForResponse(async response => {
          if (!selectedEvent(response)) return false;
          const body = response.request().postData()!;
          if (frozenSubmission === undefined) frozenSubmission = body;
          expect(body === frozenSubmission, "ordinary Direct retry must retain the complete signed submission").toBe(true);
          if (response.status() === 503) {
            const outcome = await response.json().catch(() => undefined);
            if (outcome?.status === 503 && outcome?.type === "https://arkret.org/problems/temporarily_unavailable") {
              return false;
            }
          }
          return true;
        }, { timeout: 90_000 }),
        sendMessage(sender, message),
      ]);
      const sentEvent = selectedEvent(response)!;
      expect(response.ok(), "the cross-Station sender must obtain an actual accepted response").toBe(true);
      const outcome = await response.json();
      assertAuthoritySubmitOutcome(outcome, sentEvent, "cross-Station ordinary Direct send");
      expect(sentEvent.payload?.encrypted_content).toBeTruthy();
      expect(JSON.stringify(sentEvent.payload)).not.toContain(message);
      const commit = outcome.commit;
      expect(Number.isSafeInteger(commit.stream_position) && commit.stream_position > 0).toBe(true);
      accepted = { eventId: sentEvent.event_id!, commitId: commit.commit_id, position: commit.stream_position };
    } else {
      await sendMessage(sender, message);
    }
    try {
      await expect(recipient.locator(".chat-message").filter({ hasText: message })).toBeVisible({ timeout: 90_000 });
    } catch (error) {
      if (accepted) {
        const peerToken = recipient === bob ? await currentBobToken() : await currentAliceToken();
        const observed = await scanRealmStreamApi(request, peerToken, exchangeRealm, {
          server: recipient === bob ? "server2" : "default", afterPosition: accepted.position - 1,
          waitForJoinedCut: true,
        }).catch(() => undefined);
        await test.info().attach("cross-direct-message-replication", {
          contentType: "application/json",
          body: JSON.stringify({ accepted_at_source: true, peer_scan_completed: Boolean(observed),
            peer_authorization_pending: observed?.authorizationPending === true,
            peer_has_exact_commit: observed?.commits.some(commit => commit.commit_id === accepted!.commitId
              && commit.event_id === accepted!.eventId) === true,
            peer_has_full_event: observed?.events.some(event => event.event_id === accepted!.eventId) === true }),
        });
      }
      throw error;
    }
  }
  await Promise.all([alice.reload(), bob.reload()]);
  for (const page of [alice, bob]) {
    for (const message of messages) {
      await expect(page.locator(".chat-message").filter({ hasText: message })).toBeVisible({ timeout: 90_000 });
    }
  }
  const afterReload = `direct-after-reload-${Date.now()}`;
  await enterMessage(bob, afterReload);
  await sendMessage(bob, afterReload);
  await expect(alice.locator(".chat-message").filter({ hasText: afterReload })).toBeVisible({ timeout: 90_000 });
  if (mode === "withdrawal" || mode === "leave") {
    for (const [client, session] of [[alicePage, aliceSession], [bobPage, bobSession]] as const) {
      const key = recoveryKeys.get(client.page) ?? session.recoveryKey;
      if (key) await client.completeMlsAccountRecoveryIfPrompted(key);
      await client.dismissPassiveBlockingPrompts();
    }
    await directStructureLifecycleGate(alice, bob, { request, token: await currentAliceToken(),
      peer: { token: await currentBobToken(), server: "default", currentToken: currentBobToken } }, mode, async author => {
      if (mode === "withdrawal") {
        const withdrawn = await tombstoneContactArkret(request, await currentAliceToken(), bobSession.user.id);
        expect(withdrawn.state).toBe("tombstoned");
      } else {
        const event = signedEventEnvelope({ actorId: author.actor_id as ReturnType<typeof accountActorId>,
          realmId: requireEventRealmId(author), kind: "ak.member.state",
          authorizationRef: author.authorization_ref as string, semanticRefs: author.semantic_refs as Array<Record<string, unknown>>,
          proofVerificationMethod: (author.producer_proof as { verification_method: string }).verification_method,
          payload: { member_actor_id: author.actor_id, membership: "leave", reason: "self_leave" },
        });
        const token = await currentBobToken();
        await submitSignedEventApi(request, token, event, { context: "Direct participant self leave", controlObserverToken: await currentAliceToken() });
      }
    });
    return;
  }
  if (mode === "normal") {
    const mainMessages = await captureDirectMainMessages(alice, [...messages, afterReload]);
    const actualRecoveryKey = recoveryKeys.get(alice) ?? aliceSession.recoveryKey;
    if (!actualRecoveryKey) throw new Error("the paired holder requires Alice's accepted Recovery Key");
    const backups = new URL("/_arkret/self/keys/backups?backup_kind=secret_storage", colandBaseUrl()).href;
    await expect.poll(async () => {
      const response = await request.get(backups, {
        headers: selfPathHeadersForDpopSession({ ...aliceSession, grantJwt: await currentAliceToken() }, "GET", backups),
      });
      if (!response.ok()) return false;
      const { active_series, backups: entries } = await response.json();
      const active = active_series?.secret_storage;
      return active?.state === "active" && entries.some((entry: Record<string, unknown>) =>
        entry.backup_kind === "secret_storage" && entry.series_id === active.active_series_id);
    }, { timeout: 90_000, intervals: [500, 1_000, 2_000],
      message: "Alice must have a durable active backup before her second device can restore it",
    }).toBe(true);
    // Observe the change of MLS epoch itself. flatTopicChats only starts
    // observing once the new device is unlocked and its composer is ready.
    const pairingSignals = new Map<string, number>();
    const observePairing = (page: Page, participant: number) => {
      const listener = (message: { text(): string }) => {
        const sample = publicMlsRuntimeDiagnostic(message.text());
        if (!sample || !/historical|history key|material boundary|stream follow/.test(sample.code)) return;
        const key = JSON.stringify({ participant, ...sample });
        if (pairingSignals.size < 128 || pairingSignals.has(key)) {
          pairingSignals.set(key, (pairingSignals.get(key) ?? 0) + 1);
        }
      };
      page.on("console", listener);
      return () => page.off("console", listener);
    };
    const stop = [observePairing(alice, 0), observePairing(bob, 1)];
    const paired = await openAndPairSecondController(browser, request, jointUsers).catch(error => {
      stop.forEach(detach => detach());
      throw error;
    });
    stop.push(observePairing(paired.page.page, 2));
    try {
      // Pairing navigates the authorizing device home. Return via its live
      // router and restore each holder's keys before reading the timeline.
      await alicePage.navigateWithinApp(path);
      await alicePage.completeMlsAccountRecoveryIfPrompted(actualRecoveryKey);
      await paired.page.page.goto(path, { waitUntil: "domcontentloaded" });
      await paired.page.unlockMlsAccountSecret(actualRecoveryKey);
      const pairedDraft = paired.page.page.locator(".chat-input");
      await paired.page.fillWithPassivePromptRetry(pairedDraft, "paired device readiness probe");
      await expect(pairedDraft).toHaveValue("paired device readiness probe");
      await expect(paired.page.page.locator(".send-chat-button")).toBeEnabled({ timeout: 180_000 });
      await pairedDraft.fill("");
      const outsideRealm = await createRealmApi(request, await currentAliceToken(), {
        title: `DM boundary outside ${Date.now()}`, mls_activated: false,
      });
      const outsideStrand = await resolveDefaultStrandId(request, await currentAliceToken(), outsideRealm);
      const control = paired.page.page;
      const third = await createDpopUserSession(request, "direct-outsider", {});
      expect(third, "negative author must be a real registered principal/device").toBeDefined();
      // Keep the paired device's unlocked session while authoring the
      // boundary probes. A second cold navigation would require a new unlock.
      await expect(control).toHaveURL(url => url.pathname === new URL(alice.url()).pathname);
      await flatTopicChats(alice, bob, mainMessages, [paired.page.page], { request, token: await currentAliceToken(),
        peer: { token: await currentBobToken(), server: remoteBob ? "server2" : "default" }, boundaryTargets: {
          realmStrand: outsideStrand, thirdActor: accountActorId(third!.user.id), thirdToken: third!.grantJwt,
        } });
    } finally {
      stop.forEach(detach => detach());
      await paired.page.close();
      await test.info().attach("direct-pairing-public-diagnostics", {
        contentType: "application/json",
        body: JSON.stringify(Array.from(pairingSignals, ([key, count]) => ({ ...JSON.parse(key), count }))),
      });
    }
  }
  for (const [page, peer] of [[alice, bobSession.user.id], [bob, aliceSession.user.id]] as const) {
    const identity = canonicalJson(accountActorId(peer, peer === bobSession.user.id && remoteBob ? "server2" : "default"));
    await withDiscussionUsersPanel(page, async panel => {
      const presence = panel.locator(".presence-row").filter({ has: page.getByLabel(identity, { exact: true }) });
      await expect.soft(presence).toHaveClass(/\bpresence-row-online\b/, { timeout: 90_000 });
    }, control => (page === alice ? alicePage : bobPage).clickWithPassivePromptRetry(control));
  }
  if (mode === "lost") {
    expect(unchangedUnit, "all founding submissions after restart preserve the original signed bytes").toBe(true);
    expect(verifiedReplayStarts.length, "every repeat must have its own verified duplicate response")
      .toBe(foundingIds.length - 1);
    const coldReplays = verifiedReplayStarts.filter(start => coldDocumentStart !== undefined && start >= coldDocumentStart).length;
    expect(coldReplays, "a retry from the original document is not cold recovery").toBeGreaterThan(0);
    expect(new Set(foundingIds.map(ids => canonicalJson(ids))).size).toBe(1);
    const realm = decodeURIComponent(path.split("/")[2]);
    const records = (await readCreatorRecords(founder!)).filter(record =>
      record.intent.effective_scope.kind === "realm" && record.intent.effective_scope.realm_id === realm);
    expect(records.length, "cold recovery retains one original Direct creator transaction").toBe(1);
    expect(records[0].state).toBe("ready");
    expect(records[0].receipt.accepted_genesis_event_id).toBe(records[0].genesis_event_id);
    await test.info().attach("founding-acceptance-lost-cold-resume", {
      body: Buffer.from(JSON.stringify({ submitted_event_ids: foundingIds, original_commit_ids: originalCommits,
        first_response_lost_after_actual_commit: true, process_restarted: true, unique_founding_unit: true,
        verified_duplicate_responses: verifiedReplayStarts.length, cold_document_replays: coldReplays })),
      contentType: "application/json",
    });
  }
  for (const { page, handler } of lossRoutes) {
    await page.unroute("**/_arkret/self/events", handler);
    page.off("request", observeUnit);
  }
};
}

test("same-server Direct Conversation exchanges encrypted messages and retains them after reload", directConversationCase("normal"));
test("same-server Direct Conversation resumes interrupted preparation and exchanges messages after reload", directConversationCase("interrupted"));
test("same-server Direct Conversation founder sends while the peer device is offline and the peer decrypts after reconnect", directConversationCase("offline"));


test.describe("remote peer", () => {
  test.use({ jointBobServer: "server2" });
  test("cross-station Direct Conversation preserves encrypted Chat and Topic state across participants and reload",
    directConversationCase("normal", true));
});

test("Direct Conversation resumes a genuinely lost founding acceptance after cold reload without creating another pair", directConversationCase("lost"));

test("Direct Conversation rejects a delayed founding resolve after actual hard logout and shell termination", directConversationCase("logout"));

test("Direct Conversation rejects its old delayed resolve after real OIDC Account and paired Device replacement", directConversationCase("account"));

test("Direct Conversation rejects Chat Topic and own watch writes after known Contact withdrawal", directConversationCase("withdrawal"));
test("Direct Conversation rejects Chat Topic and own watch writes after participant self leave", directConversationCase("leave"));
