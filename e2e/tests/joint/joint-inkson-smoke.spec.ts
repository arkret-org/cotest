// T-P0-05 joint harness smoke.
// Contract: true inkson UI + true coland process create a realm and render messages.

import type { APIRequestContext } from "../../helpers/arkret-test";
import { test, expect } from "../../helpers/joint-fixture";
import {
  accountActorId,
  canonicalJson,
  grantCapabilityEventApi,
  retypeEventDerivedId,
  signedEventEnvelope,
  type SignedEvent,
} from "../../helpers/coland-api";
import {
  assertJointStackNotRequired,
  createDpopUserSession,
  type DpopUserSession,
  openDpopUserPage,
  openDpopUserPageFromSession,
  selfPathHeadersForDpopSession,
} from "../../helpers/users";
import { withDiscussionUsersPanel } from "../../helpers/product-locators";
import { coauthBaseUrl } from "../../helpers/env";
import {
  deliverInviteWithConsentGrant,
  grantInviteConsentArkret,
} from "../../helpers/contact-api";

test.describe.configure({ mode: "serial" });

test.describe("joint-inkson smoke @fully-implemented", () => {
  // Inkson consumes the accepted default-Strand projection. The Realm token
  // is never retyped into a Strand token; this smoke test resolves the exact
  // projected coordinate before submitting the message.
  test("creates a public realm and renders a coland message in inkson", async ({
    jointRealm,
    request,
  }) => {
    // Regression: the Coauth service-account hint belongs to the Account
    // Authority namespace. Public principal identity must instead use the
    // Coland-signed handle consistently across every shell/chat surface.
    const stamp = Date.now();
    const aliceMessage = `joint smoke from Alice ${stamp}`;
    const principalHandle = await verifiedPrimaryHandle(
      request, { ...jointRealm.aliceSession, grantJwt: await jointRealm.alicePage.currentSessionGrant() },
      jointRealm.alicePage.serverUrl,
    );
    const registeredLocalpart = jointRealm.alice.handle.trim().replace(/^@/, "").split(":", 1)[0];
    expect(principalHandle.split(":", 1)[0]).toBe(registeredLocalpart);
    const accountAuthority = coauthBaseUrl();
    const accountAuthorityHandle = accountAuthority
      ? `${registeredLocalpart}:${new URL(accountAuthority).hostname.toLowerCase()}`
      : undefined;

    await jointRealm.alicePage.sendTimelineMessage(
      jointRealm.realmId,
      aliceMessage,
    );
    const message = jointRealm.alicePage.timelineEvent(aliceMessage);
    await expect(message).toBeVisible({
      timeout: 30_000,
    });
    await expect(message.locator(".msg-head .name")).toHaveText(
      principalHandle,
    );

    await withDiscussionUsersPanel(jointRealm.alicePage.page, async panel => {
      const selfParticipant = panel.locator(".participant-row").filter({
        has: jointRealm.alicePage.page.locator(".actor-identity-self-badge"),
      });
      await expect(selfParticipant).toContainText(principalHandle);
      if (accountAuthorityHandle && accountAuthorityHandle !== principalHandle) {
        await expect(selfParticipant).not.toContainText(accountAuthorityHandle);
      }
    });

    if (accountAuthorityHandle && accountAuthorityHandle !== principalHandle) {
      await expect(message).not.toContainText(accountAuthorityHandle);
    }
    await jointRealm.alicePage.page.locator(".rail-account").click();
    const account = jointRealm.alicePage.page.locator(".account-page");
    await expect(
      account.locator(".account-page__head .who"),
    ).toHaveText(principalHandle);
    if (accountAuthorityHandle && accountAuthorityHandle !== principalHandle) {
      await expect(account).not.toContainText(accountAuthorityHandle);
    }
  });

  test("does not promote mention audit metadata to Agent identity", async ({
    browser,
    jointRealm,
    request,
  }) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const slug = `summary${stamp.toString(36)}`;
    const forgedDisplayName = `Forged Summary Agent ${stamp}`;
    const controllerHandle = await verifiedPrimaryHandle(
      request, { ...jointRealm.aliceSession, grantJwt: await jointRealm.alicePage.currentSessionGrant() },
      jointRealm.alicePage.serverUrl,
    );
    const participantSession = await createDpopUserSession(
      request,
      `joint-participant-${stamp}`,
    );
    expect(participantSession, "joint participant DPoP session").toBeTruthy();
    const participantId = participantSession!.user.id;
    const participantFlow = await openDpopUserPageFromSession(
      browser,
      participantSession,
      { prepareMlsDevice: false },
    );
    expect(
      participantFlow,
      "joint participant browser enrollment flow",
    ).toBeTruthy();
    await participantFlow!.page.gotoHome();

    try {
      const strandId = await resolveDefaultStrandId(
        request,
        { ...jointRealm.aliceSession, grantJwt: await jointRealm.alicePage.currentSessionGrant() },
        jointRealm.alicePage.serverUrl,
        jointRealm.realmId,
      );
      await grantCapabilityEventApi(request, await jointRealm.alicePage.currentSessionGrant(), {
        ownerId: jointRealm.alice.id,
        realmId: jointRealm.realmId,
        subjectId: jointRealm.alice.id,
        actions: ["ak.message.create"],
      });
      const consent = await grantInviteConsentArkret(
        request,
        participantSession!.grantJwt,
        participantSession!.user,
        jointRealm.alice.id,
      );
      const delivery = await deliverInviteWithConsentGrant(request, {
        inviterId: jointRealm.alice.id,
        inviterToken: await jointRealm.alicePage.currentSessionGrant(),
        realmId: jointRealm.realmId,
        inviteeId: participantId,
        consentGrantRef: consent.eventRef,
        originServer: "server1",
        recipientServer: "server1",
      });
      expect(delivery.outcome.disclosed_outcome).toBe("delivered");
      await participantFlow!.page.acceptInvite(jointRealm.realmId);
      // Membership does not confer the action capability needed by the reply.
      await grantCapabilityEventApi(request, await jointRealm.alicePage.currentSessionGrant(), {
        ownerId: jointRealm.alice.id,
        realmId: jointRealm.realmId,
        subjectId: participantId,
        actions: ["ak.message.create"],
      });
      const controllerMessageId = await submitSignedEvent(
        request,
        { ...jointRealm.aliceSession, grantJwt: await jointRealm.alicePage.currentSessionGrant() },
        jointRealm.alice.id,
        jointRealm.alicePage.serverUrl,
        jointRealm.realmId,
        "ak.message.create",
        {
          strand_id: strandId,
          track_name: "discussion",
          content: {
            kind: "ak.content.text",
            body: `mention ${forgedDisplayName}`,
            mentions: [
              {
                kind: "mention",
                subject_account_id: accountActorId(participantId).account_id,
                controller_subject_account_id: accountActorId(jointRealm.alice.id)
                  .account_id,
                controller_handle_at_time: controllerHandle,
                agent_slug_at_time: slug,
                display_name_at_time: forgedDisplayName,
                mention_text_original: `@${controllerHandle}/${slug}`,
              },
            ],
          },
        },
      );
      const replyBody = `${participantSession!.user.displayName} visible reply`;
      await submitSignedEvent(
        request,
        participantSession!,
        participantId,
        jointRealm.alicePage.serverUrl,
        jointRealm.realmId,
        "ak.message.create",
        {
          strand_id: strandId,
          track_name: "discussion",
          reply_to_id: retypeEventDerivedId(controllerMessageId, "message"),
          content: {
            kind: "ak.content.text",
            body: replyBody,
          },
        },
      );

      await jointRealm.alicePage.page.goto(`/chat/${jointRealm.realmId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(
        jointRealm.alicePage.page.locator(".chat-panel"),
      ).toBeVisible({
        timeout: 120_000,
      });
      await expect(jointRealm.alicePage.timelineEvent(replyBody)).toBeVisible({
        timeout: 30_000,
      });
      await withDiscussionUsersPanel(jointRealm.alicePage.page, async panel => {
        await expect(
          // This isolated Realm contains only its three human participants.
          panel.locator(".participant-agent-group"),
        ).toHaveCount(0);

        const participantRow = panel
          .locator(".participant-row")
          .filter({
            // A dev-login display name is not an authoritative profile label.
            // Select the human row by the canonical full Account ActorId kept
            // in the identity label's accessible name; visible copy may be a handle.
            has: jointRealm.alicePage.page.getByLabel(
              canonicalJson(accountActorId(participantId)), { exact: true },
            ),
          });
        await expect(participantRow).toBeVisible({ timeout: 60_000 });
        await expect(participantRow).not.toContainText(forgedDisplayName);
        await expect(
          participantRow.locator(".member-badge-agent"),
        ).toHaveCount(0);
        await expect(
          participantRow.locator(".participant-agent-selector"),
        ).toHaveCount(0);
      });

      const input = jointRealm.alicePage.page.locator(".chat-input");
      await input.fill(`@me/${slug}`);
      await expect(
        jointRealm.alicePage.page
          .locator(".mention-suggestion")
          .filter({ hasText: `@me/${slug}` }),
      ).toHaveCount(0);
    } finally {
      await participantFlow!.page.close();
    }
  });

  // inviteFromAdmin drives the current modal flow: gotoRealmAdminSection
  // navigates to /realms/:id/members (realm-members-panel), opens the invite
  // modal via open-invite-modal-button, fills invite-target-input, and submits
  // send-invite-button, asserting the "invited ..." realm-members-status. The
  // inkson route + testids (routes.rs RealmMembersPage, realm_admin/
  // members_panel.rs) match the helper, so the cursor-poisoning regression this
  // test guards runs end-to-end.
  test("admin invite preserves since-join history and a writable current baseline without poisoning the account cursor", async ({
    browser,
    request,
  }) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const [aliceFlow, bobFlow] = await Promise.all([
      openDpopUserPage(browser, request, "joint-invite-alice"),
      openDpopUserPage(browser, request, "joint-invite-bob"),
    ]);
    if (!aliceFlow || !bobFlow) {
      assertJointStackNotRequired("joint-inkson smoke invite browser login");
      test.skip(
        true,
        "coauth DPoP session-grant login is required for joint UI",
      );
      return;
    }
    const alice = aliceFlow.user;
    const bob = bobFlow.user;
    const alicePage = aliceFlow.page;
    const bobPage = bobFlow.page;
    let cursorRefusals = 0;
    let reloadStartedAt: number | undefined;
    let reloadCommitted = false;
    let acceptedResume = false;
    const cursorRefused = /cursor_integrity_invalid|cursor principal does not match request actor/;
    alicePage.page.on("framenavigated", frame => {
      if (reloadStartedAt !== undefined && frame === alicePage.page.mainFrame()) reloadCommitted = true;
    });

    for (const observedPage of [alicePage.page, bobPage.page]) {
      observedPage.on("response", async (response) => {
        const url = new URL(response.url());
        if (url.pathname !== "/_arkret/self/account/subscribe") return;
        if (response.status() >= 400) {
          if (cursorRefused.test(await response.text().catch(() => ""))) cursorRefusals++;
        } else if (observedPage === alicePage.page && reloadStartedAt !== undefined
          && response.request().timing().startTime >= reloadStartedAt
          && response.status() === 200 && url.searchParams.get("after")?.startsWith("ak:cursor:")) {
          acceptedResume = true;
        }
      });
      observedPage.on("websocket", socket => {
        if (!new URL(socket.url()).pathname.startsWith("/_arkret/")) return;
        const afterReload = observedPage === alicePage.page && reloadCommitted;
        const accountChannels = new Map<string, boolean>();
        socket.on("framesent", ({ payload }) => {
          try {
            const frame = JSON.parse(payload.toString());
            if (frame.kind === "open" && frame.operation_id === "ak.self.account.stream.subscribe.v1") {
              accountChannels.set(frame.channel_id, typeof frame.parameters?.after === "string"
                && frame.parameters.after.startsWith("ak:cursor:"));
            }
          } catch { /* Non-JSON frames do not prove a subscription. */ }
        });
        socket.on("framereceived", ({ payload }) => {
          try {
            const frame = JSON.parse(payload.toString());
            if (!accountChannels.has(frame.channel_id)) return;
            if (frame.kind === "error" && (frame.error?.error_code === "cursor_integrity_invalid"
              || cursorRefused.test(frame.error?.message ?? ""))) cursorRefusals++;
            if (afterReload && accountChannels.get(frame.channel_id)
              && ((frame.kind === "data" && frame.payload?.kind === "delta")
                || (frame.kind === "control" && ["checkpoint", "catchup_complete", "heartbeat"].includes(frame.payload?.kind)))) {
              acceptedResume = true;
            }
            if (frame.kind === "closed") accountChannels.delete(frame.channel_id);
          } catch { /* Only decoded Account frames count as evidence. */ }
        });
      });
    }

    try {
      const realmId = await alicePage.createRealm({
        title: `joint invite ${stamp}`,
        summary: "regression for write sync_token cursor poisoning",
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: false,
      });
      await grantInviteConsentArkret(
        request,
        bobFlow.session.grantJwt,
        bob,
        alice.id,
      );
      const beforeJoin = `before Bob joined ${stamp}`;
      await alicePage.sendTimelineMessage(realmId, beforeJoin);
      await alicePage.inviteFromAdmin(realmId, bob.id);

      await expect
        .poll(
          async () => {
            const invites = await listInvitesForDpop(
              request,
              bobFlow.session,
              bobPage.serverUrl,
              bob.id,
            );
            return invites.some(
              (invite) =>
                invite.realm_id === realmId && canonicalJson(invite.invitee_account_id) === canonicalJson(accountActorId(bob.id).account_id),
            );
          },
          { timeout: 30_000 },
        )
        .toBe(true);

      await bobPage.page.goto("/notifications", {
        waitUntil: "domcontentloaded",
      });
      const inviteCard = bobPage.page
        .getByRole("group", { name: realmId, exact: true })
        .and(bobPage.page.locator(".notification-item"));
      await expect(inviteCard).toHaveCount(1, { timeout: 30_000 });
      await expect(inviteCard).toContainText("Realm invite");
      await expect(inviteCard).toContainText("You were invited to join");
      // The recovery-key setup dialog can pop asynchronously once the MLS
      // device state loads and its backdrop swallows every click; complete or
      // dismiss it before accepting the invite.
      await bobPage.clickWithPassivePromptRetry(
        inviteCard.locator(".notification-action"),
      );

      await expect(
        bobPage.page.locator(".notifications-status"),
      ).toContainText(/Joined Realm/, { timeout: 30_000 });
      await expect(inviteCard).toHaveCount(0, { timeout: 30_000 });
      await bobPage.page.getByRole("link", { name: "Realms", exact: true }).click();
      await expect(bobPage.page.locator(".realm-tree-list")).toContainText(
        `joint invite ${stamp}`,
        { timeout: 30_000 },
      );

      // Membership is not an authorization source (capabilities.md §3.2).
      // Give Bob exactly the post-join action exercised below.
      await alicePage.grantRealmCapability(
        realmId,
        bobFlow.session.accountId,
        "ak.message.create",
      );

      // `since_join` is an authorization boundary, not a presentation hint:
      // the joiner receives the current baseline needed to author successors,
      // but no pre-join timeline contents.
      await bobPage.gotoTimelineRealm(realmId);
      await expect(bobPage.timelineEvent(beforeJoin)).toHaveCount(0);

      const bobAfterJoin = `Bob writes after joining ${stamp}`;
      await bobPage.sendTimelineMessage(realmId, bobAfterJoin);
      await expect(bobPage.timelineEvent(beforeJoin)).toHaveCount(0);
      await alicePage.gotoTimelineRealm(realmId);
      await alicePage.expectTimelineEventVisible(bobAfterJoin, 30_000);

      const aliceAfterJoin = `Alice replies after Bob joined ${stamp}`;
      await alicePage.sendTimelineMessage(realmId, aliceAfterJoin);
      await bobPage.expectTimelineEventVisible(aliceAfterJoin, 30_000);
      await expect(bobPage.timelineEvent(beforeJoin)).toHaveCount(0);

      // Resume from Alice's saved cursor in a new document on whichever
      // advertised binding the product selects.
      reloadStartedAt = Date.now();
      await alicePage.page.reload({ waitUntil: "domcontentloaded" });
      await expect.poll(() => acceptedResume, { timeout: 30_000 }).toBe(true);
      expect(cursorRefusals, "neither participant may submit a poisoned Account cursor").toBe(0);
    } finally {
      await Promise.allSettled([bobPage.close(), alicePage.close()]);
    }
  });
});

async function verifiedPrimaryHandle(
  request: APIRequestContext,
  session: DpopUserSession,
  stationUrl: string,
): Promise<string> {
  const url = new URL("/_arkret/self/account/viewer", stationUrl).toString();
  const response = await request.get(url, {
    headers: selfPathHeadersForDpopSession(session, "GET", url),
  });
  expect(response.status()).toBe(200);
  const viewer = await response.json();
  expect(viewer.principal_id).toBe(session.user.id);
  const primary = viewer.primary_handle_claim;
  expect(primary).toMatchObject({
    status: "verified",
    claim: { subject_account_id: session.accountId, handle: expect.any(String) },
  });
  expect(primary.revocation ?? null).toBeNull();
  return primary.claim.handle;
}

async function submitSignedEvent(
  request: APIRequestContext,
  session: DpopUserSession,
  actorId: string,
  serverUrl: string,
  realmId: string,
  kind: SignedEvent["kind"],
  payload: Record<string, unknown>,
): Promise<string> {
  const url = `${serverUrl}/_arkret/self/events`;
  const envelope = signedEventEnvelope({
    actorId,
    realmId,
    kind,
    payload,
  });
  const response = await request.post(url, {
    headers: {
      ...selfPathHeadersForDpopSession(session, "POST", url),
      "content-type": "application/json",
    },
    data: canonicalJson({ event: envelope }),
  });
  const text = await response.text();
  expect(
    [200, 201],
    `submit ${kind} returned ${response.status()}: ${text}`,
  ).toContain(response.status());
  const eventId = envelope.event_id;
  if (typeof eventId !== "string") {
    throw new Error(`derived ${kind} Event is missing event_id`);
  }
  return eventId;
}

async function listInvitesForDpop(
  request: APIRequestContext,
  session: DpopUserSession,
  serverUrl: string,
  subjectId: string,
): Promise<Array<{ id: string; realm_id: string; invitee_account_id?: import("../../helpers/generated/spec-wire-objects").AccountId }>> {
  const url = new URL("/_arkret/self/authz/invites", serverUrl);
  url.searchParams.set("subject_account_id", canonicalJson({
    principal_id: subjectId,
    station_id: session.accountId.station_id,
  }));
  const href = url.toString();
  const response = await request.get(href, {
    headers: {
      ...selfPathHeadersForDpopSession(session, "GET", href),
      "Arkret-Operation": "ak.self.authz.invites.read.list.v1",
    },
  });
  const text = await response.text();
  expect(
    response.ok(),
    `list invites returned ${response.status()}: ${text}`,
  ).toBeTruthy();
  const body = JSON.parse(text) as {
    invites?: Array<{ id: string; realm_id: string; invitee_account_id?: import("../../helpers/generated/spec-wire-objects").AccountId }>;
  };
  return body.invites ?? [];
}

// COT-06-004: discover the default Strand via projection rather than deriving it
// from the Realm identity token. This joint harness submits against an explicit serverUrl
// (true coland process), so it cannot reuse the shared colandBaseUrl-bound
// helper; the discovery logic mirrors it: authoritative Realm `default_strand_id`
// first, Strand projection `is_default` marker as fallback.
async function resolveDefaultStrandId(
  request: APIRequestContext,
  session: DpopUserSession,
  serverUrl: string,
  realmId: string,
): Promise<string> {
  const realmUrl = `${serverUrl}/_arkret/self/realms/${encodeURIComponent(realmId)}`;
  const realmResp = await request.get(realmUrl, {
    headers: selfPathHeadersForDpopSession(session, "GET", realmUrl),
  });
  if (realmResp.ok()) {
    const realm = (await realmResp.json()) as { default_strand_id?: unknown };
    if (
      typeof realm.default_strand_id === "string" &&
      realm.default_strand_id
    ) {
      return realm.default_strand_id;
    }
  }
  const flowsUrl = `${serverUrl}/_arkret/self/realms/${encodeURIComponent(realmId)}/strands`;
  const flowsResp = await request.get(flowsUrl, {
    headers: selfPathHeadersForDpopSession(session, "GET", flowsUrl),
  });
  expect(
    flowsResp.ok(),
    `resolveDefaultStrandId: strand projection for ${realmId} returned ${flowsResp.status()}`,
  ).toBeTruthy();
  const body = (await flowsResp.json()) as {
    strands?: Array<{ strand_id?: string; is_default?: boolean }>;
  };
  const strands = body.strands ?? [];
  const def = strands.find((strand) => strand.is_default === true);
  if (def?.strand_id) {
    return def.strand_id;
  }
  throw new Error(
    `resolveDefaultStrandId: accepted projections for ${realmId} expose no default Strand`,
  );
}
