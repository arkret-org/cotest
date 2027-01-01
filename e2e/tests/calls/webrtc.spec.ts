import { expect, test, type Page } from "../../helpers/arkret-test";
import { callDiagnostics, expectRemoteMedia, observeCallSignals, peerMedia } from "../../helpers/call-media";
import { accountActorId, assertAuthoritySubmitOutcome, discoverRealmAuthorityRootRef, grantCapabilityEventApi,
  resolveDefaultStrandId, retypeEventDerivedId } from "../../helpers/coland-api";
import { replaceConsentScopeApi } from "../../helpers/consent-api";
import { grantInviteConsentArkret } from "../../helpers/contact-api";
import { inksonBaseUrl } from "../../helpers/env";
import { acceptPrivateRealmInvitation } from "../../helpers/private-realm-invitation";
import { createDpopUserSession, issueInviteLocatorToken, openDpopUserPageFromSession } from "../../helpers/users";
import { waitForMlsCommit } from "../kanban/cross-member-encrypted-vault";

// Keep the runner's TLS pinning and proxy arguments. Only the capture devices
// are synthetic. Inkson owns both peers, the MLS state and all signaling.
test.use({
  launchOptions: async ({ launchOptions }, use) => {
    await use({ ...launchOptions, args: [...(launchOptions.args ?? []),
      "--use-fake-device-for-media-stream", "--autoplay-policy=no-user-gesture-required"] });
  },
});

async function grantDevices(page: Page) {
  await page.context().grantPermissions(["camera", "microphone"], { origin: new URL(inksonBaseUrl()).origin });
}

async function acceptedCallEvent(page: Page, kind: string, perform: () => Promise<void>) {
  const [response] = await Promise.all([
    page.waitForResponse(reply => reply.request().method() === "POST"
      && new URL(reply.url()).pathname === "/_arkret/self/events"
      && reply.request().postDataJSON()?.event?.kind === kind
      && (kind !== "ak.call.state" || !!reply.request().postDataJSON().event.payload.recording_transition),
    { timeout: 45_000 }),
    perform(),
  ]);
  expect([200, 201], `The Station must accept ${kind}`).toContain(response.status());
  const event = response.request().postDataJSON().event;
  assertAuthoritySubmitOutcome(await response.json(), event, kind);
  return event;
}

function observeIce(page: Page, realmId: string) {
  const accepted = new Set<string>();
  page.on("response", reply => {
    if (!reply.ok() || reply.request().method() !== "POST"
        || new URL(reply.url()).pathname !== "/_arkret/self/calls/ice-configurations/resolve") return;
    const body = reply.request().postDataJSON();
    if (body.ice_transport_kind === "p2p" && body.scope_ref?.kind === "realm"
        && body.scope_ref.realm_id === realmId) accepted.add(body.call_id);
  });
  return accepted;
}

async function recordingNotice(recorder: Page, peer: Page, callId: string) {
  const start = "ak.call.recording.start";
  const button = recorder.locator(".call-record-button");
  const confirmation = recorder.locator(".call-capture-confirmation");
  let submitted = 0;
  recorder.on("request", request => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/_arkret/self/events"
        && request.postDataJSON()?.event?.kind === start) submitted++;
  });
  await button.click();
  await expect(confirmation).toContainText("Confirm recording");
  await confirmation.locator(".call-capture-cancel-button").click();
  await expect(confirmation).toHaveCount(0);
  await expect(peer.locator(".call-recording-notice")).toHaveCount(0);
  await button.click();
  await expect(confirmation).toBeVisible();
  expect(submitted, "No recording Start before explicit confirmation").toBe(0);

  const event = await acceptedCallEvent(recorder, start, () =>
    confirmation.locator(".call-capture-confirm-button").click());
  expect(event.payload.call_id).toBe(callId);
  expect(event.payload.capture_kind).toBe("recording");
  expect(event.payload.visible_notice).toBe(true);
  expect(event.payload.capture_metadata.retention.consent_confirmed).toBe(true);
  expect(event.payload.capture_producer.kind).toBe("participant_endpoint");
  await Promise.all([recorder, peer].map(page =>
    expect(page.locator(".call-recording-notice")).toBeVisible({ timeout: 60_000 })));
  const stop = await acceptedCallEvent(recorder, "ak.call.state", () => button.click());
  expect(stop.payload.call_id).toBe(callId);
  expect(stop.payload.recording_transition).toMatchObject({
    recording_id: event.payload.recording_id, from: "recording", to: "stopped",
  });
  await Promise.all([recorder, peer].map(page =>
    expect(page.locator(".call-recording-finalizing")).toBeVisible({ timeout: 60_000 })));
}

test("two members exchange video, mute and confirm a recording @webrtc-ui", async ({ browser, request }, testInfo) => {
  test.setTimeout(720_000);
  const alice = await createDpopUserSession(request, "call-alice");
  if (!alice) throw new Error("WebRTC requires a real Coauth session");
  const caller = await openDpopUserPageFromSession(browser, alice, { beforeNavigate: grantDevices });
  if (!caller) throw new Error("WebRTC requires a caller browser");
  const a = caller.page;
  let callee: typeof caller | undefined;
  let ice: Set<string>[] = [];
  let signals: ReturnType<typeof observeCallSignals>[] = [];
  try {
    await a.completeRecoveryKeySetupIfPrompted();
    await a.acknowledgeRecommendedEncryptionPromptIfVisible();
    await a.completeMlsAccountRecoveryIfPrompted(alice.recoveryKey!);
    const realmId = await a.createRealm({
      title: "Video call " + Date.now(), discoverability: "listed",
      joinRule: "invite", historyAccess: "since_join", mlsActivated: true,
    });
    await a.completeMlsAccountRecoveryIfPrompted(alice.recoveryKey!);
    const bob = await createDpopUserSession(request, "call-bob");
    if (!bob) throw new Error("WebRTC requires a separate recipient session");
    await grantInviteConsentArkret(request, bob.grantJwt, bob.user, alice.user.id);
    await replaceConsentScopeApi(request, bob.grantJwt, bob.user.id,
      { kind: "actor", actor_id: accountActorId(alice.user.id) }, "video_call", { consent_scope: "video_call" });
    const token = await issueInviteLocatorToken(request, bob.grantJwt);
    expect(await a.inviteFromAdmin(realmId, bob.user.id, bob.user.id, { token })).toContain("invited");
    callee = await openDpopUserPageFromSession(browser, bob, { beforeNavigate: grantDevices });
    if (!callee) throw new Error("WebRTC requires a callee browser");
    const b = callee.page;
    await b.completeRecoveryKeySetupIfPrompted();
    await b.acknowledgeRecommendedEncryptionPromptIfVisible();
    await b.completeMlsAccountRecoveryIfPrompted(bob.recoveryKey!);
    const membership = await acceptPrivateRealmInvitation(a, b, realmId);
    await waitForMlsCommit(request, realmId, bob.user.id, () => a.currentSessionGrant(), 1, membership.stream_position);
    await b.completeMlsAccountRecoveryIfPrompted(bob.recoveryKey!);
    // An ordinary Realm may have no default Strand. Establish the discussion
    // route before either browser expects a readable chat scope.
    const ownerGrant = await a.currentSessionGrant();
    await discoverRealmAuthorityRootRef(request, ownerGrant, realmId);
    const strandId = await resolveDefaultStrandId(request, ownerGrant, realmId, { authorityRootController: alice.user.id });
    // Realm ownership authorizes Call Events, but signaling is a non-Event
    // action. The owner must hold an explicit grant too.
    await grantCapabilityEventApi(request, ownerGrant, {
      ownerId: alice.user.id, subjectId: alice.user.id, realmId, actions: ["ak.call.signal.send"],
    });
    await grantCapabilityEventApi(request, ownerGrant, {
      ownerId: alice.user.id, subjectId: bob.user.id, realmId,
      actions: ["ak.call.join", "ak.call.signal.send", "ak.call.record"],
    });
    expect(await resolveDefaultStrandId(request, await b.currentSessionGrant(), realmId)).toBe(strandId);
    for (const client of [a, b]) {
      await client.gotoTimelineRealm(realmId);
      await expect(client.page.locator(".realm-header .realm-encryption-indicator")).toHaveClass(/security-state-badge--encrypted/);
    }

    ice = [a.page, b.page].map(page => observeIce(page, realmId));
    signals = [a.page, b.page].map(page => observeCallSignals(page, realmId));
    const callId = await test.step("Ring the other member through the encrypted Realm", async () => {
      await a.page.locator(".chat-call-video-button").click();
      const picker = a.page.locator(".chat-call-picker");
      await expect(picker.locator(".call-target-choice")).toHaveCount(1);
      await picker.locator(".call-target-choice").click();
      const [create, sent] = await Promise.all([
        acceptedCallEvent(a.page, "ak.call.create", () => picker.locator(".chat-call-start").click()),
        a.page.waitForResponse(reply => reply.request().method() === "POST"
          && new URL(reply.url()).pathname === "/_arkret/self/calls/invitations", { timeout: 45_000 }),
      ]);
      expect(create.scope_ref).toEqual({ kind: "realm", realm_id: realmId });
      const id = retypeEventDerivedId(create.event_id, "call");
      expect(sent.ok()).toBe(true);
      expect((await sent.json()).status).toBe("deferred");
      const invitation = sent.request().postDataJSON().invitation;
      expect(invitation.call_id).toBe(id);
      expect(invitation.media).toEqual({ audio_enabled: true, video_enabled: true, screen_share_enabled: false });
      await expect(a.page.locator(".call-outgoing-banner")).toBeVisible({ timeout: 45_000 });
      await expect(b.page.locator(".call-active-id")).toHaveText(id, { timeout: 50_000 });
      await b.page.locator(".call-incoming-banner .call-accept-button").click({ timeout: 50_000 });
      return id;
    });
    for (const page of [a.page, b.page]) {
      await expect(page.locator(".call-active-panel")).toBeVisible({ timeout: 90_000 });
    }
    await expect(a.page.locator(".call-active-id")).toHaveText(callId);
    await expect(b.page.locator(".call-active-id")).toHaveText(callId);
    await test.step("Decode both remote streams", async () => {
      await Promise.all([a.page, b.page].map(expectRemoteMedia));
      expect(ice.map(accepted => accepted.has(callId)),
        "Both peers obtain a P2P ICE configuration for this Call").toEqual([true, true]);
    });
    await test.step("Mute and unmute the actual sender and observe the peer badge", async () => {
      const mute = a.page.locator(".call-mute-button");
      const remoteMute = b.page.locator(".call-tile-badges").getByText("muted", { exact: true });
      for (const muted of [true, false]) {
        await mute.click();
        await expect(mute).toHaveAttribute("aria-pressed", String(muted));
        await expect.poll(async () => (await peerMedia(a.page)).micEnabled).toBe(!muted);
        await expect(remoteMute).toHaveCount(muted ? 1 : 0);
      }
    });
    await test.step("Cancel, then explicitly confirm and stop recording", () =>
      recordingNotice(b.page, a.page, callId));
    for (const page of [b.page, a.page]) {
      await page.locator(".call-active-panel .call-leave-button").click();
      await expect(page.locator(".call-ended-panel")).toBeVisible();
      await expect(page.locator(".call-remote-media video, .call-remote-media audio")).toHaveCount(0);
    }
  } catch (failure) {
    const evidence = await Promise.all([a, callee?.page].map(client =>
      client && callDiagnostics(client.page).catch(() => null)));
    await testInfo.attach("call-progress.json", { contentType: "application/json",
      body: JSON.stringify({ caller: evidence[0], recipient: evidence[1],
        acceptedIceConfigurations: ice.map(accepted => accepted.size),
        callerSignals: callee && await signals[0]?.(callee.page.page),
        recipientSignals: await signals[1]?.(a.page) }) });
    throw failure;
  } finally {
    await Promise.all([a.close(), callee?.page.close()]);
  }
});
