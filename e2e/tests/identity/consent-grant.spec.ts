import type { Route } from "@playwright/test";
import { decodeEventIngressBody, ingressEvents } from "../../helpers/event-ingress";
// Exact-peer complete Consent replacement, explicit confirmation and MIMI replay.
import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl, colandServiceId } from "../../helpers/env";
import {
  accountActorId, authHeaders, canonicalJson, canonicalTimestamp, expectJsonOk,
  prepareSignedEventSubmissionApi, principalControlRealmForId,
  principalControlRootAuthorizationRefForId, registeredEventSigningSeedB64url,
  registeredEventVerificationMethod, rawSignedEventEnvelope, signedEventEnvelope, sdkMimiConsentProof,
  sdkMimiRequestConsentProof, typedId,
} from "../../helpers/coland-api";
import {
  consentExpectedCurrent, consentPermissions, consentReplacementEvent,
  readConsentCurrentApi, replaceConsentApi, replaceConsentScopeApi,
  type ConsentPermission, type ConsentSubmitOutcome,
} from "../../helpers/consent-api";
import {
  assertJointStackNotRequired, ensureRegistered, issueUserSession,
  openDpopUserPage, uniqueUser,
} from "../../helpers/users";
import { selectProductOptionByLabel } from "../../helpers/product-select";
import { createMimiProvider, postSignedMimiProviderRequest } from "../../helpers/mimi-provider";
import { contactRow, requestContactArkret } from "../../helpers/contact-api";

test.describe.configure({ mode: "default" });

const consentScopeLabels: Record<string, string> = {
  invite: "Group invites", voice_call: "Voice calls", video_call: "Video calls", presence: "Presence",
};

function consentPeer(peerId: string, stationId = colandServiceId()) {
  return { kind: "actor" as const, actor_id: accountActorId(peerId, undefined, stationId) };
}

async function consentFixture(request: APIRequestContext, suffix: string) {
  const alice = uniqueUser(`consent-set-${suffix}-alice`);
  const bob = uniqueUser(`consent-set-${suffix}-bob`);
  await Promise.all([ensureRegistered(request, alice), ensureRegistered(request, bob)]);
  const token = await issueUserSession(request, alice);
  return { alice, bob, token, peer: consentPeer(bob.id) };
}

test.describe("complete peer Consent", () => {
  test("Contact request and Consent replacement keep their independent current facts", async ({ request }) => {
    const { alice, bob, token, peer } = await consentFixture(request, "contact-independent");
    const bobToken = await issueUserSession(request, bob);
    await requestContactArkret(request, bobToken, alice.id, { requestedScopes: ["invite"] });
    expect((await readConsentCurrentApi(request, token, alice.id, peer)).current).toEqual({ state: "never_written" });
    await expect.poll(async () => (await contactRow(request, token, bob.id))?.state,
      { timeout: 30_000, intervals: [250, 500, 1_000] }).toBe("pending_incoming");
    await replaceConsentScopeApi(request, token, alice.id, peer, "invite", { consent_scope: "invite" });
    expect((await contactRow(request, token, bob.id))?.state).toBe("pending_incoming");
    await replaceConsentScopeApi(request, token, alice.id, peer, "invite", undefined);
    expect((await contactRow(request, token, bob.id))?.state).toBe("pending_incoming");
  });

  test("full read preserves expired, future, unknown constraints and optional presence across replacement and exact retry", async ({ request }) => {
    const { alice, token, peer } = await consentFixture(request, "preserve");
    const absent = await readConsentCurrentApi(request, token, alice.id, peer);
    expect(absent.current).toEqual({ state: "never_written" });
    const original: ConsentPermission[] = [
      { consent_scope: "invite", expires_at: "2020-01-01T00:00:00.000Z", reason: "", constraints: [] },
      { consent_scope: "voice_call", not_before: "2099-01-01T00:00:00.000Z", constraints: [{ unknown: { nested: true } }], evidence_ref: "" },
    ];
    const first = await replaceConsentApi(request, token, alice.id, {
      peer, expected_current: consentExpectedCurrent(absent), permissions: original,
    });
    const full = await readConsentCurrentApi(request, token, alice.id, peer);
    expect(consentPermissions(full)).toEqual(original);
    const added = await replaceConsentScopeApi(request, token, alice.id, peer, "presence", { consent_scope: "presence" });
    expect(consentPermissions(await readConsentCurrentApi(request, token, alice.id, peer))).toEqual([
      ...original, { consent_scope: "presence" },
    ]);
    // Old original bytes may be acknowledged again but cannot overwrite a later set.
    const replay = await expectJsonOk<ConsentSubmitOutcome>(await first.submit(), "old exact Consent replacement replay");
    expect(replay.status).toBe("duplicate");
    expect(replay.commit).toEqual(first.commit);
    const afterReplay = await readConsentCurrentApi(request, token, alice.id, peer);
    expect(consentExpectedCurrent(afterReplay)).toEqual({ state: "present", commit_id: added.view.revision.commit_id });
    expect(consentPermissions(afterReplay)).toEqual([...original, { consent_scope: "presence" }]);
  });

  test("empty remains present, stale and never_written CAS cannot reopen it, same principal at another Station is independent", async ({ request }) => {
    const { alice, bob, token, peer } = await consentFixture(request, "cas");
    const never = await readConsentCurrentApi(request, token, alice.id, peer);
    const first = await replaceConsentApi(request, token, alice.id, {
      peer, expected_current: consentExpectedCurrent(never), permissions: [{ consent_scope: "voice_call" }],
    });
    const current = await readConsentCurrentApi(request, token, alice.id, peer);
    const closed = await replaceConsentApi(request, token, alice.id, {
      peer, expected_current: consentExpectedCurrent(current), permissions: [],
    });
    const readClosed = await readConsentCurrentApi(request, token, alice.id, peer);
    expect(readClosed.current.state).toBe("present");
    expect(consentPermissions(readClosed)).toEqual([]);
    expect(consentExpectedCurrent(readClosed)).toEqual({ state: "present", commit_id: closed.view.revision.commit_id });
    for (const expected of [consentExpectedCurrent(never), { state: "present" as const, commit_id: first.view.revision.commit_id }]) {
      const event = consentReplacementEvent(alice.id, {
        peer, expected_current: expected, permissions: [{ consent_scope: "presence" }],
      });
      const url = `${colandBaseUrl()}/_arkret/self/events`;
      const refused = await request.post(url, {
        headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" },
        data: canonicalJson({ event }),
      });
      expect(refused.status()).toBe(409);
      expect(consentExpectedCurrent(await readConsentCurrentApi(request, token, alice.id, peer)))
        .toEqual({ state: "present", commit_id: closed.view.revision.commit_id });
    }
    const other = consentPeer(bob.id, "ak:did_core:web:other-station.example");
    expect((await readConsentCurrentApi(request, token, alice.id, other)).current).toEqual({ state: "never_written" });
  });

  test("outbound request is opaque and any is rejected", async ({ request }) => {
    const { alice, bob, token, peer } = await consentFixture(request, "request");
    const url = `${colandBaseUrl()}/_arkret/self/consent/request`;
    for (const scope of ["voice_call", "video_call", "presence"]) {
      const response = await request.post(url, {
        headers: { ...authHeaders(token, "POST", url), "content-type": "application/json", "Idempotency-Key": crypto.randomUUID() },
        data: canonicalJson({ holder_account_id: accountActorId(bob.id).account_id, consent_scope: scope }),
      });
      expect(await expectJsonOk(response, "opaque concrete Consent request")).toEqual({ accepted_for_processing: true });
    }
    const invalid = await request.post(url, {
      headers: { ...authHeaders(token, "POST", url), "content-type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      data: canonicalJson({ holder_account_id: accountActorId(bob.id).account_id, consent_scope: "any" }),
    });
    expect(invalid.status()).toBe(422);
    expect((await readConsentCurrentApi(request, token, alice.id, peer)).current).toEqual({ state: "never_written" });
  });

  test("settings reads the full original and confirms a real complete diff before replacing", async ({ browser, request }) => {
    test.setTimeout(300_000);
    const bob = uniqueUser("consent-ui-peer");
    await ensureRegistered(request, bob);
    const flow = await openDpopUserPage(browser, request, "consent-ui-holder", { prepareMlsDevice: false });
    if (!flow) {
      assertJointStackNotRequired("Consent full-set UI");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const actor = flow.page;
    const token = await issueUserSession(request, flow.user);
    const peer = consentPeer(bob.id);
    const preserved: ConsentPermission = {
      consent_scope: "invite", expires_at: "2020-01-01T00:00:00.000Z",
      constraints: [{ unknown: { nested: [true, "untouched"] } }], reason: "", evidence_ref: "",
    };
    await replaceConsentScopeApi(request, token, flow.user.id, peer, "invite", preserved);
    try {
      await actor.gotoAppPanel("/settings/consent", ".consent-settings-panel");
      await actor.page.locator(".consent-peer-input").locator("input, textarea").fill(bob.id);
      await actor.page.locator(".consent-peer-station-input").locator("input, textarea").fill(colandServiceId());
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
      const input = actor.page.locator(".consent-permissions-input").locator("input, textarea");
      await expect(input).toBeVisible({ timeout: 30_000 });
      await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual([preserved]);
      for (const scope of ["voice_call", "video_call", "presence"]) {
        await actor.page.locator(".consent-permissions-editor").getByRole("checkbox", { name: consentScopeLabels[scope], exact: true }).check();
      }
      const replacement: ConsentPermission[] = [
        preserved, { consent_scope: "voice_call" },
        { consent_scope: "video_call" }, { consent_scope: "presence" },
      ];
      await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(replacement);
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-preview-button"));
      const diff = actor.page.locator(".consent-replacement-diff");
      await expect(diff).toBeVisible();
      expect(JSON.parse(await diff.locator(".preformatted").nth(0).innerText())).toEqual([preserved]);
      expect(JSON.parse(await diff.locator(".preformatted").nth(1).innerText())).toEqual(replacement);
      // Preview is not a write; only explicit confirmation changes the current.
      expect(consentPermissions(await readConsentCurrentApi(request, token, flow.user.id, peer))).toEqual([preserved]);
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-confirm-replace-button"));
      await expect.poll(async () => consentPermissions(await readConsentCurrentApi(request, token, flow.user.id, peer)))
        .toEqual(replacement);
      await expect(actor.page.locator(".consent-confirm-replace-button")).toHaveCount(0);

      const extended = await readConsentCurrentApi(request, token, flow.user.id, peer);
      expect(extended.current.state).toBe("present");
      const extendedExpectedCurrent = consentExpectedCurrent(extended);
      expect(extendedExpectedCurrent.state).toBe("present");
      if (extendedExpectedCurrent.state !== "present" || extended.current.state !== "present") {
        throw new Error("confirmed four-scope Consent has no accepted revision");
      }
      const extendedRevision = extended.current.current_state.revision;

      // A page reload must retain the complete authenticated set, including
      // inactive permissions and the presence of every optional member.
      await actor.page.reload();
      await actor.gotoAppPanel("/settings/consent", ".consent-settings-panel");
      await actor.page.locator(".consent-peer-input").locator("input, textarea").fill(bob.id);
      await actor.page.locator(".consent-peer-station-input").locator("input, textarea").fill(colandServiceId());
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
      await expect(input).toBeVisible({ timeout: 30_000 });
      await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(replacement);
      for (const scope of ["invite", "voice_call", "video_call", "presence"]) {
        await expect(actor.page.locator(".consent-permissions-editor").getByRole("checkbox", { name: consentScopeLabels[scope], exact: true })).toBeChecked();
      }
      expect(consentExpectedCurrent(await readConsentCurrentApi(request, token, flow.user.id, peer)))
        .toEqual(extendedExpectedCurrent);

      for (const scope of ["invite", "voice_call", "video_call", "presence"]) {
        await actor.page.locator(".consent-permissions-editor").getByRole("checkbox", { name: consentScopeLabels[scope], exact: true }).uncheck();
      }
      await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual([]);
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-preview-button"));
      await expect(diff).toBeVisible();
      expect(JSON.parse(await diff.locator(".preformatted").nth(0).innerText())).toEqual(replacement);
      expect(JSON.parse(await diff.locator(".preformatted").nth(1).innerText())).toEqual([]);
      const beforeEmptyConfirmation = await readConsentCurrentApi(request, token, flow.user.id, peer);
      expect(consentPermissions(beforeEmptyConfirmation)).toEqual(replacement);
      expect(consentExpectedCurrent(beforeEmptyConfirmation)).toEqual(extendedExpectedCurrent);
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-confirm-replace-button"));
      await expect.poll(async () => {
        const current = await readConsentCurrentApi(request, token, flow.user.id, peer);
        return { state: current.current.state, permissions: consentPermissions(current) };
      }).toEqual({ state: "present", permissions: [] });
      await expect(actor.page.locator(".consent-confirm-replace-button")).toHaveCount(0);
      const empty = await readConsentCurrentApi(request, token, flow.user.id, peer);
      const emptyExpectedCurrent = consentExpectedCurrent(empty);
      expect(emptyExpectedCurrent.state).toBe("present");
      if (emptyExpectedCurrent.state !== "present" || empty.current.state !== "present") {
        throw new Error("confirmed empty Consent reverted to never_written");
      }
      const emptyRevision = empty.current.current_state.revision;
      const previousPosition = extendedRevision.stream_position;
      const emptyPosition = emptyRevision.stream_position;
      expect(Number.isSafeInteger(previousPosition) && previousPosition >= 0).toBe(true);
      expect(Number.isSafeInteger(emptyPosition) && emptyPosition >= 0).toBe(true);
      expect(emptyPosition).toBeGreaterThan(previousPosition);
      expect(emptyRevision.commit_id).not.toBe(extendedRevision.commit_id);
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
      await expect(input).toBeVisible({ timeout: 30_000 });
      await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual([]);
      for (const scope of ["invite", "voice_call", "video_call", "presence"]) {
        await expect(actor.page.locator(".consent-permissions-editor").getByRole("checkbox", { name: consentScopeLabels[scope], exact: true })).not.toBeChecked();
      }
      // The opaque request surface contains concrete non-invite scopes only.
      await selectProductOptionByLabel(actor.page.locator(".consent-request-scope-input"), "Video calls");
      await actor.page.locator(".consent-request-holder-input").fill(bob.id);
      await actor.page.locator(".consent-request-holder-station-input").fill(colandServiceId());
      await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-request-submit-button"));
      await expect(actor.page.locator(".write-status")).toContainText(/accepted for processing|已受理/i, { timeout: 30_000 });
    } finally {
      await actor.close();
    }
  });
});

test.describe("MIMI complete Consent", () => {
  test("MIMI consent update admits exact Events, rejects conflicts, and hides correlations", async ({
    request,
  }) => {
    const alice = uniqueUser("g2t5-consent-api-alice");
    const bob = uniqueUser("g2t5-consent-api-bob");
    const charlie = uniqueUser("g2t5-consent-api-charlie");
    await Promise.all([
      ensureRegistered(request, alice),
      ensureRegistered(request, bob),
      ensureRegistered(request, charlie),
    ]);
    // Each principal's canonical session provisions its device signer; only
    // alice's session is used, to prepare her own consent Event.
    const [aliceToken, , charlieToken] = await Promise.all([
      issueUserSession(request, alice),
      issueUserSession(request, bob),
      issueUserSession(request, charlie),
    ]);
    const aliceSigningSeed = registeredEventSigningSeedB64url(alice.id);
    const bobSigningSeed = registeredEventSigningSeedB64url(bob.id);
    const charlieSigningSeed = registeredEventSigningSeedB64url(charlie.id);
    if (!aliceSigningSeed || !bobSigningSeed || !charlieSigningSeed) {
      throw new Error("canonical provisioning omitted a MIMI consent device signer");
    }
    const describe = await expectJsonOk<{
      service_id: string;
      trust_domain: string;
    }>(
      await request.get(`${colandBaseUrl()}/_arkret/describe`),
      "MIMI consent destination describe",
    );

    // `mimi_request_consent_request_body` names the requester by complete
    // ActorId and the holder by complete AccountId — consent-model.md §6.1
    // forbids falling back to a bare principal — and requires the requester
    // operation proof over `ak.mimi_request_consent_request_proof.v1`.
    const openUnsigned = {
      requester_actor_id: accountActorId(bob.id),
      holder_account_id: accountActorId(alice.id).account_id,
      purpose: "voice_call",
    };
    const bobVerificationMethod = registeredEventVerificationMethod(bob.id);
    if (!bobVerificationMethod) {
      throw new Error("canonical provisioning omitted bob's device verification method");
    }
    const openProof = sdkMimiRequestConsentProof({
      request: openUnsigned,
      verificationMethod: bobVerificationMethod,
      createdAt: canonicalTimestamp(),
      domain: describe.trust_domain,
      audience: describe.service_id,
      signingSeedB64url: bobSigningSeed,
    });
    // mimi-interop.md section 5: both consent operations are provider-to-
    // provider and MUST carry the RFC 9421 provider-source signature. One
    // provider opens the correlation and answers it, because the correlation
    // is bound to the authenticated source service.
    const provider = createMimiProvider("g2t5-consent");
    const open = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      `${colandBaseUrl()}/_arkret/open/mimi/consent/request`,
      { ...openUnsigned, proofs: [openProof] },
    );
    const openText = await open.text();
    expect(open.status(), openText).toBe(200);
    const openBody = JSON.parse(openText) as Record<string, unknown>;
    // `mimi_request_consent_response_body` is closed over `consent_id` and an
    // optional `challenge`; it carries no status member.
    expect(Object.keys(openBody).filter((key) => key !== "challenge")).toEqual(["consent_id"]);
    expect(openBody.consent_id).toMatch(/^ak:consent:/);

    const updateUrl = `${colandBaseUrl()}/_arkret/open/mimi/consent/update`;
    const peer = { kind: "actor" as const, actor_id: accountActorId(bob.id) };
    const before = await readConsentCurrentApi(request, aliceToken, alice.id, peer);
    const grantEvent = consentReplacementEvent(alice.id, {
      peer, expected_current: consentExpectedCurrent(before),
      permissions: [{ consent_scope: "voice_call" }],
    });
    const consentEvent = await prepareSignedEventSubmissionApi(
      request,
      aliceToken,
      grantEvent,
      { context: "freeze MIMI Consent replacement" },
    );
    const unsignedUpdate = {
      consent_id: openBody.consent_id,
      decision: "accept",
      actor_id: accountActorId(alice.id),
      consent_event: consentEvent,
    };
    const signature = sdkMimiConsentProof({
      request: unsignedUpdate,
      verificationMethod: `${alice.did}#${alice.deviceId}`,
      createdAt: canonicalTimestamp(),
      domain: describe.trust_domain,
      audience: describe.service_id,
      signingSeedB64url: aliceSigningSeed,
    });

    const signedUpdate = { ...unsignedUpdate, signature };
    const update = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      updateUrl,
      signedUpdate,
    );
    const updateText = await update.text();
    expect(update.status(), updateText).toBe(200);
    const updateBody = JSON.parse(updateText);
    // `mimi_update_consent_response_body` reports the decision it admitted.
    expect(updateBody.decision).toBe("accept");
    expect(updateBody.consent_id).toBe(openBody.consent_id);
    expect(updateBody.event_ref).toBe(grantEvent.event_id);

    const replay = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      updateUrl,
      signedUpdate,
    );
    expect(replay.status()).toBe(200);
    const replayBody = await replay.json();
    expect(replayBody).toEqual(updateBody);

    // An exact provider retry returns its original outcome after a later
    // native replacement; it must never restore the old permission set.
    await replaceConsentScopeApi(request, aliceToken, alice.id, peer, "voice_call", undefined);
    const later = await readConsentCurrentApi(request, aliceToken, alice.id, peer);
    const historicalReplay = await postSignedMimiProviderRequest(
      request, provider, describe.service_id, updateUrl, signedUpdate,
    );
    expect(await expectJsonOk(historicalReplay, "MIMI historical exact replay")).toEqual(updateBody);
    expect((await readConsentCurrentApi(request, aliceToken, alice.id, peer)).current).toEqual(later.current);

    const conflictingEvent = rawSignedEventEnvelope({
      actorId: alice.id, realmId: principalControlRealmForId(alice.id),
      eventId: String(grantEvent.event_id),
      authorizationRef: principalControlRootAuthorizationRefForId(alice.id),
      kind: "ak.consent.replace",
      payload: { peer, expected_current: consentExpectedCurrent(before), permissions: [] },
    });
    const conflictingUnsigned = {
      ...unsignedUpdate,
      consent_event: { ...consentEvent, event: conflictingEvent },
    };
    const conflictingBody = {
      ...conflictingUnsigned,
      signature: sdkMimiConsentProof({
        request: conflictingUnsigned,
        verificationMethod: `${alice.did}#${alice.deviceId}`,
        createdAt: canonicalTimestamp(),
        domain: describe.trust_domain,
        audience: describe.service_id,
        signingSeedB64url: aliceSigningSeed,
      }),
    };
    const conflicting = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      updateUrl,
      conflictingBody,
    );
    expect(conflicting.status()).toBe(422);
    const conflictingOutcome = await conflicting.json();
    expect(conflictingOutcome.type).toBe(
      "https://arkret.org/problems/schema_violation",
    );
    expect(conflictingOutcome.reason_code).toBe("event_id_digest_mismatch");

    const invisibleUnsigned = structuredClone(unsignedUpdate);
    invisibleUnsigned.actor_id = accountActorId(charlie.id);
    const charliePeer = consentPeer(bob.id);
    const charlieCurrent = await readConsentCurrentApi(
      request, charlieToken, charlie.id, charliePeer,
    );
    invisibleUnsigned.consent_event = {
      event: consentReplacementEvent(charlie.id, {
        peer: charliePeer,
        expected_current: consentExpectedCurrent(charlieCurrent),
        permissions: [{ consent_scope: "voice_call" }],
      }),
    };
    const invisibleBody = {
      ...invisibleUnsigned,
      signature: sdkMimiConsentProof({
        request: invisibleUnsigned,
        verificationMethod: `${charlie.did}#${charlie.deviceId}`,
        createdAt: canonicalTimestamp(),
        domain: describe.trust_domain,
        audience: describe.service_id,
        signingSeedB64url: charlieSigningSeed,
      }),
    };
    const invisible = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      updateUrl,
      invisibleBody,
    );

    const unknownConsentId = typedId("operation").replace(
      "ak:operation:",
      "ak:consent:",
    );
    const unknownUnsigned = structuredClone(invisibleUnsigned);
    unknownUnsigned.consent_id = unknownConsentId;
    const unknownBody = {
      ...unknownUnsigned,
      signature: sdkMimiConsentProof({
        request: unknownUnsigned,
        verificationMethod: `${charlie.did}#${charlie.deviceId}`,
        createdAt: canonicalTimestamp(),
        domain: describe.trust_domain,
        audience: describe.service_id,
        signingSeedB64url: charlieSigningSeed,
      }),
    };
    const unknown = await postSignedMimiProviderRequest(
      request,
      provider,
      describe.service_id,
      updateUrl,
      unknownBody,
    );
    expect(unknown.status()).toBe(invisible.status());
    const invisibleOutcome = await invisible.json();
    const unknownOutcome = await unknown.json();
    delete invisibleOutcome.request_id;
    delete unknownOutcome.request_id;
    delete invisibleOutcome.instance;
    delete unknownOutcome.instance;
    expect(unknownOutcome).toEqual(invisibleOutcome);
  });

});

test("complete peer Consent lost outcome replays the original after cold reload and preserves a later current", async ({ browser, request }, testInfo) => {
  test.setTimeout(480_000);
  const peerUser = uniqueUser("consent-cold-peer");
  await ensureRegistered(request, peerUser);
  const flow = await openDpopUserPage(browser, request, "consent-cold-holder", {
    prepareMlsDevice: false,
  });
  if (!flow) throw new Error("Consent cold recovery requires a real DPoP holder session");
  const actor = flow.page;
  const peer = { kind: "actor" as const, actor_id: accountActorId(peerUser.id) };
  const bytes: string[] = [];
  const replayCommits: string[] = [];
  let originalCommit: string | undefined;
  let originalEvent: string | undefined;
  let loseResponses = true;
  let blockedOriginalReads = 0;
  let recoveredOriginalReads = 0;
  const handler = async (route: Route) => {
    const sent = route.request();
    if (sent.method() !== "POST") { await route.continue(); return; }
    const events = ingressEvents(decodeEventIngressBody(sent.postDataJSON()));
    if (!events.some(event => event.kind === "ak.consent.replace")) {
      await route.continue(); return;
    }
    expect(events).toHaveLength(1);
    const eventId = events[0]!.event_id!;
    originalEvent ??= eventId;
    expect(eventId).toBe(originalEvent);
    const raw = sent.postData()!;
    if (bytes.length) expect(raw, "unknown recovery must keep the complete original signed bytes").toBe(bytes[0]);
    bytes.push(raw);
    if (originalCommit === undefined || !loseResponses) {
      const response = await route.fetch();
      // Nonce challenges and protocol failures remain visible to the client.
      if (!response.ok()) { await route.fulfill({ response }); return; }
      const outcome = await response.json() as {
        status: string; commit: { event_ref: string; commit_id: string };
      };
      if (originalCommit === undefined) expect(outcome.status).toBe("committed");
      else expect(["committed", "duplicate"]).toContain(outcome.status);
      expect(outcome.commit.event_ref).toBe(eventId);
      if (originalCommit === undefined) {
        originalCommit = outcome.commit.commit_id;
        originalEvent = eventId;
      } else {
        expect(outcome.commit.commit_id).toBe(originalCommit);
        replayCommits.push(outcome.commit.commit_id);
      }
      if (!loseResponses) { await route.fulfill({ response }); return; }
    }
    // The first request really commits. Subsequent unknown attempts stay off
    // the Station until this test explicitly releases the cold replay.
    await route.abort("connectionfailed");
  };
  const readHandler = async (route: Route) => {
    const sent = route.request();
    const eventId = decodeURIComponent(new URL(sent.url()).pathname.split("/").at(-1)!);
    if (sent.method() !== "GET" || eventId !== originalEvent) {
      await route.continue(); return;
    }
    // Loss of the historical read exercises the original-byte POST fallback.
    // No synthetic rejection or success is injected into the protocol.
    if (loseResponses) {
      blockedOriginalReads++;
      await route.abort("connectionfailed"); return;
    }
    const response = await route.fetch();
    if (response.ok()) {
      const accepted = await response.json() as {
        commit: { event_ref: string; commit_id: string }; event?: unknown;
      };
      expect(accepted.event).toEqual(ingressEvents(decodeEventIngressBody(JSON.parse(bytes[0]!)))[0]);
      expect(accepted.commit.event_ref).toBe(originalEvent);
      expect(accepted.commit.commit_id).toBe(originalCommit);
      replayCommits.push(accepted.commit.commit_id);
      recoveredOriginalReads++;
    }
    await route.fulfill({ response });
  };
  const selectPeer = async () => {
    await actor.page.locator(".consent-peer-input").locator("input, textarea").fill(peerUser.id);
    await actor.page.locator(".consent-peer-station-input").locator("input, textarea").fill(colandServiceId());
  };
  try {
    await actor.gotoAppPanel("/settings/consent", ".consent-settings-panel");
    await selectPeer();
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
    const input = actor.page.locator(".consent-permissions-input").locator("input, textarea");
    await expect(input).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual([]);
    await actor.page.locator(".consent-permissions-editor").getByRole("checkbox", { name: "Group invites", exact: true }).check();
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-preview-button"));
    await actor.page.route("**/_arkret/self/events", handler);
    await actor.page.route("**/_arkret/self/committed-events/*", readHandler);
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-confirm-replace-button"));
    await expect.poll(() => originalCommit, { timeout: 60_000 }).toBeTruthy();
    await expect(actor.page.locator(".consent-read-complete-button")).toBeEnabled({ timeout: 60_000 });
    const accepted = await readConsentCurrentApi(request, flow.session.grantJwt, flow.user.id, peer);
    expect(accepted.current.state).toBe("present");
    if (accepted.current.state !== "present") throw new Error("real original acceptance is missing");
    expect(accepted.current.current_state.revision.commit_id).toBe(originalCommit);
    const target: ConsentPermission[] = [...consentPermissions(accepted), {
      consent_scope: "voice_call", expires_at: "2020-01-01T00:00:00.000Z", constraints: [], reason: "",
    }];
    const later = await replaceConsentApi(request, flow.session.grantJwt, flow.user.id, {
      peer, expected_current: consentExpectedCurrent(accepted), permissions: target,
    });
    expect(later.view.revision.commit_id).not.toBe(originalCommit);
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
    await expect(input).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(target);
    await expect(actor.page.locator(".consent-confirm-replace-button")).toHaveCount(0);
    const beforeReload = bytes.length;
    await actor.page.reload();
    await actor.gotoAppPanel("/settings/consent", ".consent-settings-panel");
    await selectPeer();
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-recover-original-button"));
    await expect.poll(() => bytes.length, { timeout: 60_000 }).toBeGreaterThan(beforeReload);
    expect(blockedOriginalReads).toBeGreaterThan(0);
    loseResponses = false;
    await expect(actor.page.locator(".consent-recover-original-button")).toBeEnabled({ timeout: 60_000 });
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-recover-original-button"));
    await expect.poll(() => replayCommits.length, { timeout: 60_000 }).toBeGreaterThan(0);
    expect(recoveredOriginalReads).toBeGreaterThan(0);
    expect(new Set(bytes).size).toBe(1);
    const current = await readConsentCurrentApi(request, flow.session.grantJwt, flow.user.id, peer);
    expect(current.current.state).toBe("present");
    if (current.current.state !== "present") throw new Error("later current disappeared");
    expect(current.current.current_state.revision).toEqual(later.view.revision);
    expect(consentPermissions(current)).toEqual(target);
    await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
    await expect(input).toBeVisible({ timeout: 30_000 });
    await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(target);
    await testInfo.attach("cold-consent-original-recovery", {
      body: JSON.stringify({ originalEvent, originalCommit, laterRevision: later.view.revision, replayRequests: bytes.length, blockedOriginalReads, recoveredOriginalReads }),
      contentType: "application/json",
    });
  } finally {
    await actor.page.unroute("**/_arkret/self/events", handler);
    await actor.page.unroute("**/_arkret/self/committed-events/*", readHandler);
    await actor.close();
  }
});

type ConsentActor = NonNullable<Awaited<ReturnType<typeof openDpopUserPage>>>["page"];

async function openCompletePeer(actor: ConsentActor, peerId: string) {
  await actor.gotoAppPanel("/settings/consent", ".consent-settings-panel");
  await actor.page.locator(".consent-peer-input").locator("input, textarea").fill(peerId);
  await actor.page.locator(".consent-peer-station-input").locator("input, textarea").fill(colandServiceId());
  await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-read-complete-button"));
  const input = actor.page.locator(".consent-permissions-input").locator("input, textarea");
  await expect(input).toBeVisible({ timeout: 30_000 });
  return input;
}

async function confirmPermissions(actor: ConsentActor, permissions: ConsentPermission[]) {
  await actor.page.bringToFront();
  const input = actor.page.locator(".consent-permissions-input").locator("input, textarea");
  await actor.clickWithPassivePromptRetry(input);
  await actor.fillWithPassivePromptRetry(input, canonicalJson(permissions));
  // Observe the editor's derived state before previewing the replacement.
  // A DOM value alone does not acknowledge the application input event.
  for (const [scope, label] of Object.entries(consentScopeLabels)) {
    await expect(actor.page.locator(".consent-permissions-editor").getByRole("checkbox", {
      name: label, exact: true,
    })).toBeChecked({ checked: permissions.some(permission => permission.consent_scope === scope) });
  }
  await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(permissions);
  await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-preview-button"));
  const diff = actor.page.locator(".consent-replacement-diff");
  await expect(diff).toBeVisible();
  expect(JSON.parse(await diff.locator(".preformatted").nth(1).innerText())).toEqual(permissions);
  await actor.clickWithPassivePromptRetry(actor.page.locator(".consent-confirm-replace-button"));
}

test("complete peer Consent real expiry preserves the stored permission and original revision", async ({ browser, request }) => {
  test.setTimeout(240_000);
  const peerUser = uniqueUser("consent-window-peer");
  await ensureRegistered(request, peerUser);
  const flow = await openDpopUserPage(browser, request, "consent-window-holder", { prepareMlsDevice: false });
  if (!flow) throw new Error("Consent window acceptance requires a real DPoP holder session");
  const peer = { kind: "actor" as const, actor_id: accountActorId(peerUser.id) };
  try {
    await openCompletePeer(flow.page, peerUser.id);
    const expiresAt = new Date(Date.now() + 30_000).toISOString();
    const permissions: ConsentPermission[] = [{
      consent_scope: "invite", expires_at: expiresAt, constraints: [], reason: "window remains stored",
    }];
    await confirmPermissions(flow.page, permissions);
    await expect.poll(async () => consentPermissions(await readConsentCurrentApi(
      request, flow.session.grantJwt, flow.user.id, peer,
    )), { timeout: 30_000 }).toEqual(permissions);
    const before = await readConsentCurrentApi(request, flow.session.grantJwt, flow.user.id, peer);
    expect(Date.now(), "observe the accepted row before its real window ends").toBeLessThan(Date.parse(expiresAt));
    expect(before.current.state).toBe("present");
    await expect.poll(() => Date.now() > Date.parse(expiresAt), {
      timeout: 45_000, intervals: [250, 500, 1_000],
    }).toBe(true);
    const after = await readConsentCurrentApi(request, flow.session.grantJwt, flow.user.id, peer);
    expect(consentExpectedCurrent(after)).toEqual(consentExpectedCurrent(before));
    expect(consentPermissions(after)).toEqual(permissions);
    const input = await openCompletePeer(flow.page, peerUser.id);
    await expect.poll(async () => JSON.parse(await input.inputValue())).toEqual(permissions);
  } finally {
    await flow.page.close();
  }
});

test("complete peer Consent UI clears and regrants one peer while a voice request cannot widen Invite", async ({ browser, request }) => {
  test.setTimeout(300_000);
  const peerUser = uniqueUser("consent-regrant-peer");
  await ensureRegistered(request, peerUser);
  const peerToken = await issueUserSession(request, peerUser);
  const flow = await openDpopUserPage(browser, request, "consent-regrant-holder", { prepareMlsDevice: false });
  if (!flow) throw new Error("Consent regrant acceptance requires a real DPoP holder session");
  const peer = { kind: "actor" as const, actor_id: accountActorId(peerUser.id) };
  const permissions: ConsentPermission[] = [{ consent_scope: "invite" }];
  const read = () => readConsentCurrentApi(request, flow.session.grantJwt, flow.user.id, peer);
  try {
    await requestContactArkret(request, peerToken, flow.user.id, { requestedScopes: ["invite"] });
    await expect.poll(async () => (await contactRow(request, flow.session.grantJwt, peerUser.id))?.state,
      { timeout: 30_000 }).toBe("pending_incoming");
    await openCompletePeer(flow.page, peerUser.id);
    await confirmPermissions(flow.page, permissions);
    await expect.poll(async () => consentPermissions(await read())).toEqual(permissions);
    const first = consentExpectedCurrent(await read());
    await openCompletePeer(flow.page, peerUser.id);
    await confirmPermissions(flow.page, []);
    await expect.poll(async () => {
      const current = await read();
      return { state: current.current.state, permissions: consentPermissions(current) };
    }).toEqual({ state: "present", permissions: [] });
    const empty = consentExpectedCurrent(await read());
    expect(empty).not.toEqual(first);
    await openCompletePeer(flow.page, peerUser.id);
    await confirmPermissions(flow.page, permissions);
    await expect.poll(async () => consentPermissions(await read())).toEqual(permissions);
    const regranted = consentExpectedCurrent(await read());
    expect(regranted).not.toEqual(first);
    expect(regranted).not.toEqual(empty);
    await expect(flow.page.page.locator(".consent-peer-row")).toHaveCount(1);
    await expect(flow.page.page.locator(".consent-peer-row").getByRole("heading", {
      name: `${peer.actor_id.account_id.principal_id} @ ${peer.actor_id.account_id.station_id}`, exact: true,
    })).toBeVisible();
    const url = `${colandBaseUrl()}/_arkret/self/consent/request`;
    const requested = await request.post(url, {
      headers: { ...authHeaders(peerToken, "POST", url), "content-type": "application/json", "Idempotency-Key": crypto.randomUUID() },
      data: canonicalJson({ holder_account_id: accountActorId(flow.user.id).account_id, consent_scope: "voice_call" }),
    });
    expect(await expectJsonOk(requested, "opaque concrete voice request")).toEqual({ accepted_for_processing: true });
    const unchanged = await read();
    expect(consentExpectedCurrent(unchanged)).toEqual(regranted);
    expect(consentPermissions(unchanged)).toEqual(permissions);
    expect((await contactRow(request, flow.session.grantJwt, peerUser.id))?.state).toBe("pending_incoming");
  } finally {
    await flow.page.close();
  }
});

test("complete peer Consent remains never_written when the real contacts modal submits a Contact", async ({ browser, request }) => {
  test.setTimeout(300_000);
  const flows = await Promise.all([
    openDpopUserPage(browser, request, "consent-contact-ui-holder", { prepareMlsDevice: false }),
    openDpopUserPage(browser, request, "consent-contact-ui-requester", { prepareMlsDevice: false }),
  ]);
  const [holder, requester] = flows;
  try {
    if (!holder || !requester) throw new Error("Contact/Consent UI acceptance requires two real DPoP sessions");
    const actor = requester.page;
    await actor.gotoAppPanel("/contacts", ".contacts-panel");
    await actor.clickWithPassivePromptRetry(actor.page.locator(".add-contact-button"));
    await expect(actor.page.locator(".contact-request-panel")).toBeVisible({ timeout: 30_000 });
    await actor.fillWithPassivePromptRetry(actor.page.locator(".contact-target-input input, .contact-target-input textarea"),
      canonicalJson(accountActorId(holder.user.id)));
    await expect(actor.page.locator(".contact-scope-direct_message")).toHaveCount(0);
    await expect(actor.page.locator(".contact-scope-invite")).toHaveCount(0);
    await actor.clickWithPassivePromptRetry(actor.page.locator(".send-contact-request-button"));
    await expect.poll(async () => (await contactRow(request, requester.session.grantJwt, holder.user.id))?.state,
      { timeout: 60_000 }).toBe("pending_outgoing");
    const holderPeer = { kind: "actor" as const, actor_id: accountActorId(requester.user.id) };
    const requesterPeer = { kind: "actor" as const, actor_id: accountActorId(holder.user.id) };
    expect((await readConsentCurrentApi(request, holder.session.grantJwt, holder.user.id, holderPeer)).current)
      .toEqual({ state: "never_written" });
    expect((await readConsentCurrentApi(request, requester.session.grantJwt, requester.user.id, requesterPeer)).current)
      .toEqual({ state: "never_written" });
  } finally {
    await Promise.allSettled(flows.map(flow => flow?.page.close()));
  }
});
