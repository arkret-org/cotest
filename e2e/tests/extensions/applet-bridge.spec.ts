// Applet bridge (Service-only installation and independent Bot/Ghost actors)
// Contract: e2e/scenarios/extensions/applet-bridge.md
// Spec: extensions/applet-integration.md §3-§5, extensions/applet-schema.md

import { randomBytes, type KeyObject } from "node:crypto";
import { activateRealmMlsApi, addRealmMlsMemberApi } from "../../helpers/coland-api/mls";
import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl, colandServiceDid, colandServiceId } from "../../helpers/env";
import { sha256CanonicalJson, accountActorId, authHeaders, canonicalEventTimestamp, canonicalTimestamp, canonicalJson, sdkEventDerivedIds, createRealmApi, joinRealmMemberByInviteApi, sendMessageApi, discoverRealmAuthorityRootRef, queryRealmEventsApi, rawSubmitSignedEventApi, realmAuthorityRootRef, retypeEventDerivedId, resolveDefaultStrandId, signedEventEnvelope, submitSignedEventApi, typedId, uuidV7, serviceActorId, wireErrCode } from "../../helpers/coland-api";
import { assertJointStackNotRequired, ensureRegistered, issueUserSession, openDpopUserPage, uniqueUser } from "../../helpers/users";
import { generateWebvhKey } from "../../helpers/webvh-api";
import type { ActorId, CapabilityGrantObject } from "../../helpers/generated/spec-wire-objects";
import { buildRealmActorIdentity, botActorId, requireMockAppletRegistry, appletRegistrationPayload, verifyHostedAppletIdentity, typedAppletId, appletEventProof } from "./applet-bridge-material";
import { createAppletInstallRealm, revokeAppletRuntime } from "./applet-bridge-lifecycle";
import { capabilityGrantRefForAction, grantManagedActorActions } from "./applet-bridge-actor";
import { serviceProxyManagedActorEvent, appletProducerKeyRef, rawDeliverAppletEvents, rejectServiceProxyMembership, expectAppletTransactionProblem, signedAppletTransactionHeaders } from "./applet-bridge-delivery";
import { signPackage, tamperSignedPackage } from "./applet-bridge-package";
import { installApplet, rawInstallApplet } from "./applet-bridge-install";
import { provisionAppletBot } from "./applet-bridge-provision";
import { prepareAppletInstallAuthoringBasis } from "./applet-bridge-basis";


// Each case provisions its own identities and Realm; a failed case must not
// skip the remaining independent admission and replay checks.
test.describe.configure({ mode: "default" });

test.describe("applet bridge", () => {
  test("AC browser installation, revoke and Bot audit retain exact originals and isolate Realms", async ({ browser, request }, testInfo) => {
    test.setTimeout(480_000);
    const stamp = uuidV7();
    const flow = await openDpopUserPage(browser, request, `ac-browser-${stamp}`);
    expect(flow, "authenticated native browser is required").toBeDefined();
    const { page: client, user } = flow!;
    try {
      const token = await issueUserSession(request, user);
      const realm = await client.createRealmWithDiscussion({ title: `AC ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const otherRealm = await client.createRealmWithDiscussion({ title: `AC other ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const signed = await signPackage(request, requireMockAppletRegistry(), { package_handle: `package:ac:${stamp}`, namespace: `ac.${stamp}`, capabilities: ["ak.applet.bridge_error", "ak.applet.bot.provision"] });
      await verifyHostedAppletIdentity(request, signed);
      const registration_epoch_evidence = (appletRegistrationPayload(signed).manifest as Record<string,unknown>).registration_epoch_evidence;
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const panel = client.page.locator(".applets-panel");
      await expect(client.page.locator(".connection-status .sync-cursor")).toContainText("ak:cursor:", { timeout: 90_000 });
      await panel.locator(".applet-install-button").click();
      const manifestInput = panel.locator(".applet-install-manifest-input").locator("textarea,input");
      const tampered = { ...signed.applet_package, rate_limited: !signed.applet_package.rate_limited };
      await manifestInput.fill(canonicalJson({ applet_package: tampered, registration_epoch_evidence }));
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).not.toBeChecked();
      await panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox").check();
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).toBeChecked();
      await panel.locator(".applet-install-verify-button").click();
      await expect(panel.locator(".applet-install-status")).toContainText(/failed|失败|invalid|无效/i, { timeout: 60_000 });
      await expect(panel.locator(".applet-install-confirm-button")).toBeDisabled();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(0);
      await manifestInput.fill(canonicalJson({ applet_package: signed.applet_package, registration_epoch_evidence }));
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).not.toBeChecked();
      await panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox").check();
      await expect(panel.locator(".applet-permission-choice").filter({ hasText: "ak.applet.bridge_error" }).getByRole("checkbox")).toBeChecked();
      await panel.locator(".applet-install-verify-button").click();
      await expect.poll(async () => await panel.locator(".applet-install-confirm-button").isEnabled()
        ? "enabled" : await panel.locator(".applet-install-status").innerText(),
      { timeout: 60_000 }).toBe("enabled");
      const installPath = "/_arkret/self/applets/install";
      let installOriginal: unknown;
      let installOriginalBytes: string | null | undefined;
      let installKey: string | undefined;
      let acceptedInstallOriginal: unknown;
      let installReceiptLost = false;
      await client.page.route(url => url.pathname === installPath, async route => {
        installOriginal = route.request().postDataJSON();
        installOriginalBytes = route.request().postData();
        installKey = route.request().headers()["idempotency-key"];
        const accepted = await route.fetch();
        expect(accepted.status(), await accepted.text()).toBe(200);
        acceptedInstallOriginal = await accepted.json();
        await route.abort("connectionfailed");
        installReceiptLost = true;
      }, { times: 1 });
      await panel.locator(".applet-install-confirm-button").click();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(1, { timeout: 60_000 });
      await expect.poll(() => installReceiptLost, { timeout: 60_000 }).toBe(true);
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const installRecovered = client.page.waitForResponse(response => new URL(response.url()).pathname === installPath && response.request().method() === "POST");
      await panel.locator(".applet-audit-resume").click();
      const installResponse = await installRecovered;
      expect(installResponse.request().postDataJSON()).toEqual(installOriginal);
      expect(installResponse.request().postData()).toBe(installOriginalBytes);
      // The receipt was lost across a browser restart. Recovery binds a fresh
      // slot to the same signed originals, distinct from a transport retry.
      expect(installKey).toBe((installOriginal as { plan_digest: string }).plan_digest);
      const recoveredKey = installResponse.request().headers()["idempotency-key"];
      expect(recoveredKey).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(recoveredKey).not.toBe(installKey);
      expect(installResponse.status(), await installResponse.text()).toBe(200);
      const installed = await installResponse.json();
      expect(installed).toEqual(acceptedInstallOriginal);
      expect(installed).not.toHaveProperty("widget_policy_event_id");
      expect(installed.effective_status).toBe("installed");
      expect(installed.capability_grant_ids).toHaveLength(1);
      await expect(panel.locator(".applet-audit-resume")).toHaveCount(0);
      await panel.locator(".applet-audit-refresh").click();
      await expect(panel.locator(".applet-audit-record")).toContainText(installed.registration_event_id, { timeout: 60_000 });
      for (const grant of installed.capability_grant_ids) await expect(panel.locator(".applet-audit-record")).toContainText(grant);
      await expect(panel.locator(".applet-audit-record")).toContainText("ak.applet.bot.provision");
      await expect(panel.locator(".applet-audit-record")).toContainText("installed");
      await expect(panel.locator(".applet-audit-record")).toContainText("active", { timeout: 60_000 });
      await expect(panel.locator(".applet-audit-line").filter({ hasText: /Verified Bot service and registration|已验证的 Bot 服务及注册记录/ })).toContainText(/Unconfirmed|不可确认/);
      await client.gotoTimelineRealm(otherRealm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(panel.locator(".applet-audit-record")).toHaveCount(0);
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(panel.locator(".applet-row")).toHaveCount(1, { timeout: 60_000 });
      await panel.locator(".applet-uninstall-button").click();
      await expect(panel.locator(".applet-audit-record")).toHaveCount(2, { timeout: 60_000 });
      const revokePath = `/_arkret/self/applets/${signed.applet_package.applet_id}/revoke`;
      let revokeOriginal: unknown;
      let revokeOriginalBytes: string | null | undefined;
      let revokeKey: string | undefined;
      let acceptedRevokeOriginal: unknown;
      let revokeReceiptLost = false;
      await client.page.route(url => decodeURIComponent(url.pathname) === revokePath, async route => {
        revokeOriginal = route.request().postDataJSON();
        revokeOriginalBytes = route.request().postData();
        revokeKey = route.request().headers()["idempotency-key"];
        const accepted = await route.fetch();
        expect(accepted.status(), await accepted.text()).toBe(200);
        acceptedRevokeOriginal = await accepted.json();
        expect(acceptedRevokeOriginal).toHaveProperty("effective_stream_head");
        await route.abort("connectionfailed");
        revokeReceiptLost = true;
      }, { times: 1 });
      await panel.locator(".applet-audit-resume").click();
      await expect.poll(() => revokeReceiptLost, { timeout: 60_000 }).toBe(true);
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const recovered = client.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === revokePath && response.request().method() === "POST");
      await panel.locator(".applet-audit-resume").click();
      const revokeResponse = await recovered;
      expect(revokeResponse.request().postDataJSON()).toEqual(revokeOriginal);
      expect(revokeResponse.request().postData()).toBe(revokeOriginalBytes);
      expect(revokeResponse.request().headers()["idempotency-key"]).toBe(revokeKey);
      expect(revokeResponse.status(), await revokeResponse.text()).toBe(200);
      const revoked = await revokeResponse.json();
      expect(revoked).toEqual(acceptedRevokeOriginal);
      expect(revoked).toHaveProperty("effective_stream_head");
      await expect(panel.locator(".applet-audit-resume")).toHaveCount(0);
      await panel.locator(".applet-audit-refresh").first().click();
      await expect(panel.locator(".applet-audit-record").first()).toContainText("revoked", { timeout: 60_000 });
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-recovered.png"), fullPage: true });
      await testInfo.attach("exact-request-recovery", { body: JSON.stringify({ realm, otherRealm, applet_id: installed.applet_id, service_id: installed.service_id, requested_scopes: signed.applet_package.requested_scopes, approved_actions: ["ak.applet.bridge_error"], registration_event_id: installed.registration_event_id, capability_grant_ids: installed.capability_grant_ids, revoke_key: revokeKey, receipt: revoked }, null, 2), contentType: "application/json" });

      const actorRealm = await client.createRealmWithDiscussion({ title: `AC actors ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      const actorSigned = await signPackage(request, requireMockAppletRegistry(), {
        package_handle: `package:ac-actors:${stamp}`, namespace: `ac.actors.${stamp}`,
        capabilities: ["ak.applet.bot.provision"],
      });
      const actorRegistration = await installApplet(request, token, actorSigned, actorRealm, `ac-actors-${stamp}`, { exerciseAuthoringKats: false });
      await client.gotoTimelineRealm(actorRealm);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const actorRecord = panel.locator(".applet-audit-record").filter({ hasText: actorRegistration.applet_id });
      await expect(actorRecord).toHaveCount(1, { timeout: 60_000 });
      await client.clickWithPassivePromptRetry(actorRecord.locator(".applet-audit-refresh"));
      await expect(actorRecord.locator(".applet-audit-line").filter({ hasText: /Verified Bot service and registration|已验证的 Bot 服务及注册记录/ })).toContainText(/Unconfirmed|不可确认/);
      const probePrivateMaterial = async (expectedStatus: number) => {
        const url = `${colandBaseUrl()}/_arkret/self/realm-actors/material/resolve`;
        const body = { material_kind: "current" as const, actor_id: actorRegistration.bot_actor_id,
          request_nonce: randomBytes(32).toString("base64url"),
          selector: { kind: "realm_actor_state", actor_id: actorRegistration.bot_actor_id } };
        const response = await request.post(url, { headers: { ...authHeaders(token, "POST", url), "content-type": "application/json" }, data: canonicalJson(body) });
        expect(response.status(), await response.text()).toBe(expectedStatus);
        const outcome = await response.json();
        if (expectedStatus === 200) {
          expect(outcome.material_kind).toBe(body.material_kind);
          expect(outcome.request_nonce).toBe(body.request_nonce);
          expect(outcome.requester_actor_id).toEqual(accountActorId(user.id));
          expect(outcome.actor_id).toEqual(actorRegistration.bot_actor_id);
          expect(outcome.material.entry).toMatchObject({
            status: "present",
            current_state: { selector: body.selector, value: {
              applet_id: actorRegistration.applet_id, service_id: actorSigned.applet_package.service_id,
              profile: { display_name: expect.any(String) }, control_generation: expect.stringMatching(/^\d+$/),
            } },
          });
          return outcome.material.entry.current_state.value;
        } else expect(outcome).not.toHaveProperty("material");
      };
      await probePrivateMaterial(404);
      await discoverRealmAuthorityRootRef(request, token, actorRealm);
      const auditRoot = realmAuthorityRootRef(undefined, actorRealm);
      expect(auditRoot).toBeDefined();
      const auditIssuedAt = canonicalTimestamp();
      const auditGrant: Pick<CapabilityGrantObject, "schema" | "realm_id" | "issuer_actor_id" | "subject" | "actions" | "resources" | "constraints" | "issued_at" | "issuer_authority_refs"> = {
        schema: "ak.schema.capability.v1", realm_id: actorRealm,
        issuer_actor_id: accountActorId(user.id), subject: accountActorId(user.id),
        actions: ["ak.realm.actor.audit"],
        resources: [{ kind: "realm_actor", actor_id: actorRegistration.bot_actor_id }],
        constraints: [], issued_at: auditIssuedAt,
        issuer_authority_refs: [{ kind: "realm_root", realm_id: actorRealm, authority_event_id: auditRoot!, authority_generation: "0" }],
      };
      const auditGrantEvent = signedEventEnvelope({ actorId: user.id, realmId: actorRealm, kind: "ak.capability.grant", createdAt: auditIssuedAt, payload: { grant: auditGrant } });
      const auditGrantOutcome = await submitSignedEventApi(request, token, auditGrantEvent);
      const auditGrantCommit = auditGrantOutcome.commit as Record<string, unknown>;
      expect(typeof auditGrantCommit.commit_id).toBe("string");
      const currentBot = await probePrivateMaterial(200);
      const botPrincipal = actorRegistration.bot_actor_id.realm_actor_id.bot_id;
      await expect.poll(async () => {
        const text = await actorRecord.innerText();
        if (text.includes(botPrincipal) && text.includes(actorRegistration.registration_event_id)) return true;
        const refresh = actorRecord.locator(".applet-audit-refresh");
        if (await refresh.isEnabled()) await client.clickWithPassivePromptRetry(refresh);
        return false;
      }, { timeout: 90_000, intervals: [1_000, 2_000] }).toBe(true);
      const roles = actorRecord.locator(".applet-audit-line").filter({ hasText: /Bot name and control generation|Bot 名称和控制代数/ });
      await expect(roles).toHaveCount(1);
      await expect(roles).toContainText([canonicalJson(actorRegistration.bot_actor_id), currentBot.profile.display_name, currentBot.control_generation].join(" · "));
      const service = actorRecord.locator(".applet-audit-line").filter({ hasText: /Verified Bot service and registration|已验证的 Bot 服务及注册记录/ });
      await expect(service).toContainText([canonicalJson(actorRegistration.bot_actor_id), currentBot.service_id, currentBot.registration_ref].join(" · "));
      const gates = actorRecord.locator(".applet-audit-line").filter({ hasText: /Actor status gate|主体状态门/ });
      await expect(gates).toHaveCount(2);
      await expect(gates).toContainText(["active", "active"]);
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-actors.png"), fullPage: true });
      await testInfo.attach("accepted-realm-actor-audit", { body: JSON.stringify({ realm_id: actorRealm, applet_id: actorRegistration.applet_id,
        service_id: actorSigned.applet_package.service_id, registration_event_id: actorRegistration.registration_event_id,
        audit_grant_ref: retypeEventDerivedId(String(auditGrantEvent.event_id), "grant"),
        bot_actor_id: actorRegistration.bot_actor_id }, null, 2), contentType: "application/json" });
      await submitSignedEventApi(request, token, signedEventEnvelope({ actorId: user.id, realmId: actorRealm, kind: "ak.capability.revoke",
        payload: { grant_id: retypeEventDerivedId(String(auditGrantEvent.event_id), "grant"),
          expected_commit_id: auditGrantCommit.commit_id, reason: "requested_by_admin" } }));
      await probePrivateMaterial(404);
      await expect(actorRecord.locator(".applet-audit-refresh")).toBeEnabled();
      await client.clickWithPassivePromptRetry(actorRecord.locator(".applet-audit-refresh"));
      await expect(actorRecord.locator(".applet-audit-refresh")).toBeEnabled();
      await expect(roles).toHaveCount(0, { timeout: 60_000 });
      await expect(gates).toHaveCount(0);
      await expect(actorRecord.locator(".applet-audit-line")
        .filter({ hasText: /Verified Bot service and registration|已验证的 Bot 服务及注册记录|Current state and originals|当前状态与原件/ })
        .filter({ hasText: /Unconfirmed|不可确认/ })).toHaveCount(1);
      await client.page.screenshot({ path: testInfo.outputPath("applet-audit-actors-revoked.png"), fullPage: true });
    } finally { await client.close(); }
  });

  test("AC lightweight Ghost creation returns the exact realm_control audit reference", async ({ request }) => {
    // realm-actors.md §§3.1 and 8.2
    const stamp = Date.now();
    const admin = uniqueUser(`ghost-audit-${stamp}`);
    await ensureRegistered(request, admin);
    const token = await issueUserSession(request, admin);
    const realmId = await createRealmApi(request, token, {
      title: `Ghost audit ${stamp}`, ownerId: admin.id, mls_activated: false,
    });
    const signed = await signPackage(request, requireMockAppletRegistry(), {
      package_handle: `package:ghost-audit:${stamp}`, namespace: `ghost.audit.${stamp}`,
      capabilities: ["ak.realm.ghost.create"],
    });
    await discoverRealmAuthorityRootRef(request, token, realmId);
    const issuer = accountActorId(admin.id);
    const root = { kind: "realm_root" as const, realm_id: realmId,
      authority_event_id: realmAuthorityRootRef(undefined, realmId)!, authority_generation: "0" };
    const createGrant = async (
      action: string, resource: CapabilityGrantObject["resources"][number],
    ) => {
      const issuedAt = canonicalTimestamp();
      const event = signedEventEnvelope({
        actorId: admin.id, realmId, kind: "ak.capability.grant", createdAt: issuedAt,
        payload: { grant: {
          schema: "ak.schema.capability.v1", realm_id: realmId, issuer_actor_id: issuer, subject: issuer,
          actions: [action], resources: [resource],
          constraints: action === "ak.realm.admin" ? [{
            constraint_kind: "authority_control", effect: "allow", max_authority_depth: 1, authority_regrant_allowed: true,
          }] : [],
          issued_at: issuedAt,
          issuer_authority_refs: [root],
        } },
      });
      const accepted = await submitSignedEventApi(request, token, event);
      return {
        grantId: retypeEventDerivedId(String(event.event_id), "grant"),
        commit: accepted.commit as Record<string, unknown>,
      };
    };
    const adminGrant = await createGrant("ak.realm.admin", { kind: "realm", realm_id: realmId });
    const ghostExternalNamespace = { protocol: "bridge", external_instance_id: "joint-e2e" };
    const installed = await rawInstallApplet(request, token, signed, realmId, `ghost-install-${stamp}`, undefined, {
      ghostAuthority: { namespace: ghostExternalNamespace, adminGrantId: adminGrant.grantId },
    });
    expect(installed.response.status(), await installed.response.text()).toBe(200);
    const registration = await installed.response.json();
    const ghostGrants = (registration.capability_grant_ids as string[])
      .filter(ref => installed.grantActionsById.get(ref)?.includes("ak.realm.ghost.create"));
    expect(ghostGrants).toHaveLength(1);
    const [authorizationRef] = ghostGrants;
    expect(authorizationRef).toMatch(/^ak:grant:/);

    const sourceServiceId = signed.applet_package.service_id;
    const appletId = signed.applet_package.applet_id;
    const streamRef = { kind: "realm_control", realm_id: realmId };
    const original = {
      kind: "ak.realm.ghost.create",
      actor_id: serviceActorId(sourceServiceId),
      scope_ref: streamRef,
      created_at: canonicalEventTimestamp(),
      applet_id: appletId,
      authorization_ref: authorizationRef,
      payload: {
        applet_id: appletId,
        authorization_ref: authorizationRef,
        external_ref: { ...ghostExternalNamespace, external_user_id: `ghost-${stamp}` },
        display_name: "AC Ghost",
      },
    };
    const keyId = appletProducerKeyRef(signed);
    const ghostTransaction = (draft: typeof original) => {
      const event = { ...draft, event_id: sdkEventDerivedIds(draft).event_id };
      return {
        source_id: sourceServiceId,
        applet_id: appletId,
        events: [{ ...event, producer_proof: appletEventProof(keyId, event, signed.service_signing_private_key) }],
      };
    };
    const targetUri = `${colandBaseUrl()}/_arkret/edge/applets/transactions`;
    const submitGhost = (body: ReturnType<typeof ghostTransaction>, idempotencyKey: string) =>
      request.post(targetUri, {
        headers: signedAppletTransactionHeaders({
          body, targetUri, sourceServiceId, destinationServiceId: colandServiceId(),
          keyId, signingKey: signed.service_signing_private_key, idempotencyKey,
        }),
        data: canonicalJson(body),
      });
    const body = ghostTransaction(original);
    const [event] = body.events;
    const response = await submitGhost(body, `ghost-create-${stamp}`);
    expect(response.status(), await response.text()).toBe(200);
    const outcome = await response.json();
    expect(outcome.status, JSON.stringify(outcome.rejections)).toBe("accepted");
    expect(outcome.rejections ?? []).toEqual([]);
    expect(outcome.committed_event_refs).toEqual([expect.objectContaining({
      event_id: event.event_id, stream_ref: streamRef, commit_id: expect.stringMatching(/^ak:stream_commit:/),
    })]);
    const [target] = outcome.committed_event_refs;
    const ghostId = { realm_id: realmId, ghost_id: retypeEventDerivedId(event.event_id, "ghost") };
    const selector = { kind: "realm_ghost_status", realm_ghost_id: ghostId };
    const materialUrl = `${colandBaseUrl()}/_arkret/self/realm-actors/material/resolve`;
    const readMaterial = async (
      fields: { material_kind: "current"; selector: typeof selector } | { material_kind: "event"; target: typeof target },
      status = 200,
    ) => {
      const body = { request_nonce: randomBytes(32).toString("base64url"), realm_ghost_id: ghostId, ...fields };
      const response = await request.post(materialUrl, {
        headers: { ...authHeaders(token, "POST", materialUrl), "content-type": "application/json" },
        data: canonicalJson(body),
      });
      expect(response.status(), await response.text()).toBe(status);
      const value = await response.json();
      if (status === 200) {
        expect(value).toMatchObject({ material_kind: body.material_kind, realm_ghost_id: ghostId, request_nonce: body.request_nonce, requester_actor_id: issuer });
        expect(response.headers()["cache-control"]).toBe("no-store");
      } else {
        expect(value).not.toHaveProperty("material");
      }
      return value;
    };
    await readMaterial({ material_kind: "event", target }, 404);
    const auditGrant = await createGrant("ak.realm.ghost.audit", { kind: "realm_ghost", realm_ghost_id: ghostId });
    const current = await readMaterial({ material_kind: "current", selector });
    expect(current.material.entry).toEqual({
      status: "present", source_ref: target, current_state: expect.objectContaining({
        selector,
        revision: { commit_id: target.commit_id, stream_position: target.stream_position },
        value: expect.objectContaining({ realm_ghost_id: ghostId, status: "active", external_ref: original.payload.external_ref }),
      }),
    });
    const readBack = await readMaterial({ material_kind: "event", target });
    expect(readBack.material.event).toEqual(body.events[0]);
    expect(readBack.material.commit).toMatchObject({ commit_id: target.commit_id, stream_ref: streamRef });
    expect(readBack.material.producer_signer_fact).toBeDefined();
    const revokeGrant = (grant: Awaited<ReturnType<typeof createGrant>>) =>
      submitSignedEventApi(request, token, signedEventEnvelope({
        actorId: admin.id, realmId, kind: "ak.capability.revoke",
        payload: { grant_id: grant.grantId, expected_commit_id: grant.commit.commit_id, reason: "requested_by_admin" },
      }));
    await revokeGrant(auditGrant);
    await readMaterial({ material_kind: "current", selector }, 404);
    await readMaterial({ material_kind: "event", target }, 404);

    await revokeGrant(adminGrant);
    const deniedBody = ghostTransaction({
      ...original,
      created_at: canonicalEventTimestamp(),
      payload: {
        ...original.payload,
        external_ref: { ...ghostExternalNamespace, external_user_id: `revoked-${stamp}` },
      },
    });
    const denied = await submitGhost(deniedBody, `ghost-revoked-${stamp}`);
    expect(denied.status(), await denied.text()).toBe(403);
    const deniedOutcome = await denied.json();
    expect(wireErrCode(deniedOutcome)).toBe("capability_denied");
    expect(deniedOutcome).not.toHaveProperty("committed_event_refs");
  });
  test("configuration preserves its exact intent across a browser reload when the Applet is unavailable", async ({ browser, request }) => {
    test.setTimeout(300_000);
    const stamp = uuidV7();
    const flow = await openDpopUserPage(browser, request, `applet-config-${stamp}`);
    expect(flow, "the joint stack must provide an authenticated browser").toBeDefined();
    const { page: client, user } = flow!;
    try {
      const token = await issueUserSession(request, user);
      const realmId = await client.createRealmWithDiscussion({ title: `configuration ${stamp}`, discoverability: "listed", historyAccess: "since_join", mlsActivated: false });
      // This package deliberately has no configuration endpoint. A real Station
      // rejection must leave the browser's original intent recoverable.
      const signed = await signPackage(request, requireMockAppletRegistry(), {
        package_handle: `package:configuration:${stamp}`,
        namespace: `configuration.${stamp}`,
        capabilities: ["ak.applet.bot.provision"],
        endpoint_policy: {
          endpoints: [{
            method: "POST",
            path: "/_arkret/edge/applets/transactions",
            authentication_kind: "webhook_signature",
          }],
        },
      });
      const installed = await rawInstallApplet(request, token, signed, realmId, `configuration-${stamp}`, undefined, { exerciseAuthoringKats: false });
      expect(installed.response.status(), await installed.response.text()).toBe(200);
      await client.gotoTimelineRealm(realmId);
      await client.gotoAppPanel("/applets", ".applets-panel");
      const row = client.page.locator(".applet-row");
      await expect(row).toHaveCount(1);
      await expect(row).toBeVisible({ timeout: 60_000 });
      const name = row.locator(".applet-bot-name").locator("input, textarea");
      const create = row.locator(".applet-create-bot");
      await expect(create).toBeEnabled({ timeout: 30_000 });
      await name.fill(`Durable Bot ${stamp}`);
      const cursor = client.page.locator(".connection-status .sync-cursor");
      await expect(cursor).toContainText("ak:cursor:", { timeout: 90_000 });
      const previousCursor = await cursor.textContent();
      await resolveDefaultStrandId(request, token, realmId, { authorityRootController: user.id });
      await sendMessageApi(request, token, realmId, `configuration background frame ${stamp}`);
      await expect(cursor).not.toHaveText(previousCursor!, { timeout: 90_000 });
      await expect(name).toHaveValue(`Durable Bot ${stamp}`);
      const before = await queryRealmEventsApi(request, token, realmId);
      const endpoint = `/_arkret/self/applets/${signed.applet_package.applet_id}/configurations`;
      const responseForClick = async (testId: string) => {
        const received = client.page.waitForResponse(response => decodeURIComponent(new URL(response.url()).pathname) === endpoint && response.request().method() === "POST");
        await row.locator('[class~="' + testId + '"]').click();
        const response = await received;
        expect(response.status(), await response.text()).toBe(403);
        expect(wireErrCode(await response.json())).toBe("capability_denied");
        await expect(row.locator(".applet-configuration-status")).not.toBeEmpty();
        return response.request().postDataJSON();
      };
      const original = await responseForClick("applet-create-bot");
      expect(original.command).toBe("configure");
      expect(original.intent).toMatchObject({ service_id: signed.applet_package.service_id, effective_scope: { kind: "realm", realm_id: realmId }, selection: { kind: "new_bot", display_name: `Durable Bot ${stamp}` } });
      expect(original.intent.request_id).toMatch(/^ak:request:/);
      await expect(create).toBeDisabled();
      await client.page.reload({ waitUntil: "domcontentloaded" });
      await client.gotoTimelineRealm(realmId);
      await client.gotoAppPanel("/applets", ".applets-panel");
      await expect(name).toHaveValue(`Durable Bot ${stamp}`, { timeout: 30_000 });
      await expect(name).toBeDisabled();
      await expect(create).toBeDisabled();
      const recovered = await responseForClick("applets.configure_recover");
      expect(recovered).toEqual({ ...original, command: "recover" });
      const replayed = await responseForClick("applets.configure_retry");
      expect(replayed).toEqual(original);
      await expect(create).toBeDisabled();
      expect(await queryRealmEventsApi(request, token, realmId)).toEqual(before);
    } finally {
      await client.close();
    }
  });

  test("Service installation creates zero Bots and permits two independent Bot provisions", async ({request}) => {
    test.setTimeout(300_000);
    const stamp = uuidV7();
    const user = uniqueUser(`applet-multiple-bots-${stamp}`);
    await ensureRegistered(request, user);
    const token = await issueUserSession(request, user);
    const realmId = await createAppletInstallRealm(request,token,{title:`multiple Bots ${stamp}`, discoverability:"listed",history_access:"since_join"});
    const signed = await signPackage(request,requireMockAppletRegistry(),{package_handle:`package:multiple-bots:${stamp}`,namespace:`multiple.bots.${stamp}`,capabilities:["ak.applet.bot.provision"]});
    const installed = await rawInstallApplet(request,token,signed,realmId,`service-only-${stamp}`,undefined,{exerciseAuthoringKats:false});
    expect(installed.response.status(),await installed.response.text()).toBe(200);
    const installation = await installed.response.json();
    for (const field of ["bot_actor_id","managed_actor_provision_ref","principal_control_realm_id","profile_event_ref","accountability_grant_ref"]) expect(installation).not.toHaveProperty(field);
    const beforeBots = await queryRealmEventsApi(request,token,realmId);
    expect((beforeBots.events as Array<Record<string,unknown>>).some(event=>event.kind==="ak.realm.actor.create")).toBe(false);
    const first = await provisionAppletBot(request,token,signed,realmId,`first-${stamp}`,{exerciseAuthoringKats:false});
    const secondIdentity = await buildRealmActorIdentity(request,colandBaseUrl(),`applet-bot-second-${stamp}`);
    const second = await provisionAppletBot(request,token,signed,realmId,`second-${stamp}`,{exerciseAuthoringKats:false,botOperation:secondIdentity});
    expect(first.bot_actor_id).not.toEqual(second.bot_actor_id);
    expect(first.creation_ref).not.toEqual(second.creation_ref);
    for (const outcome of [first,second]) {
      expect(outcome.creation_ref).toMatchObject({stream_ref:{kind:"realm_control",realm_id:realmId}});
      for (const field of ["principal_control_realm_id","profile_event_ref","accountability_grant_ref","device_id"])
        expect(outcome).not.toHaveProperty(field);
    }
    const afterBots = await queryRealmEventsApi(request,token,realmId);
    expect(afterBots).toEqual(beforeBots);

  });

  test("applet installs and provisions a Bot; Service child grants cannot authorize RealmActor impersonation", async ({
    browser,
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(
      browser,
      request,
      `applet-alice-${stamp}`,
    );
    if (!aliceFlow) {
      assertJointStackNotRequired("applet bridge UI setup");
      test.skip(true, "joint stack is not available");
      return;
    }
    const { page: alicePage, user: alice } = aliceFlow;
    const aliceToken = await issueUserSession(request, alice);

    try {
      const signed = await signPackage(request, registryBase, {
        package_handle: `package:bridge:demo-${stamp}`,
        namespace: `bridge.demo.${stamp}`,
        display_name: "Demo Bridge Applet",
        capabilities: ["ak.message.create"],
      });
      expect(signed.applet_package.claimed_profiles).toEqual([
        "ak.profile.applet_bridge.v1",
        "ak.profile.applet_service.v1",
      ]);
      const realmId = await alicePage.createRealmWithDiscussion({
        title: `applet-bridge Demo Space ${stamp}`,
        discoverability: "listed",
        historyAccess: "since_join",
        mlsActivated: false,
      });
      await verifyHostedAppletIdentity(request, signed);
      const preInstallMembership = signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.member.state",
        appletId: signed.applet_package.applet_id,
        // `applet_id` requires `authorization_ref` on the wire
        // (event-envelope.schema.json allOf), so the Event cannot be authored
        // without one at all. Nothing has been installed yet, so this names a
        // grant that resolves to no active registration. The Service producer
        // guard rejects this human-authored Applet Event before installation.
        authorizationRef: typedId("grant"),
        payload: {
          realm_id: realmId,
          member_actor_id: { kind:"realm", realm_actor_id:{realm_id:realmId,bot_id:"ak:bot:AQMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD"}},
          membership: "join",
        },
      });
      const preInstallSubmit = await rawSubmitSignedEventApi(
        request,
        aliceToken,
        preInstallMembership,
      );
      expect(preInstallSubmit.status()).not.toBe(200);
      const preInstallBody = await preInstallSubmit.json();
      expect(wireErrCode(preInstallBody), JSON.stringify(preInstallBody)).toBe(
        "failed_precondition",
      );
      const registration = await installApplet(
        request,
        aliceToken,
        signed,
        realmId,
        `register-${stamp}`,
        { exerciseAuthoringKats: false, delegateBotMessages: true },
      );
      expect(registration.status).toBe("installed");
      expect(registration.bot_actor_id).toEqual(botActorId(signed,realmId));
      expect(registration.portal_realm_id).toBe(realmId);
      // Installation alone authorizes no Bot membership write: an
      // Applet-carried Event must cite an active grant of the Bot itself, and
      // the registration Event is not one (applet-integration.md §8, §11).
      const registrationOnlyJoin = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: registration.registration_event_id,
        kind: "ak.member.state",
        payload: {
          realm_id: realmId,
          member_actor_id: registration.bot_actor_id,
          membership: "join",
        },
      });
      const registrationOnlyResponse = await rawDeliverAppletEvents(
        request,
        signed,
        [registrationOnlyJoin],
        `bot-registration-only-join-${stamp}`,
      );
      await expectAppletTransactionProblem(registrationOnlyResponse, "failed_precondition");

      // Real Service-signed terminal creation succeeds. It grants the Bot,
      // so it cannot authorize the Service writing the Bot's membership.
      const botGrantRef = await grantManagedActorActions(
        request,
        aliceToken,
        signed,
        realmId,
        registration.bot_actor_id,
        ["ak.message.create"],
      );
      const botAcceptance = await rejectServiceProxyMembership({
        request,
        token: aliceToken,
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: botGrantRef,
        idempotencyKey: `bot-join-${stamp}`,
      });
      const membershipTimeline = await queryRealmEventsApi(
        request,
        aliceToken,
        realmId,
      );
      const membershipEvents = (membershipTimeline.events ?? []) as Array<
        Record<string, unknown>
      >;
      expect(
        membershipEvents.some(
          (event) =>
            event.event_id === registrationOnlyJoin.event_id,
        ),
      ).toBe(false);
      expect(
        membershipEvents.some(
          (event) =>
            event.kind === "ak.member.state" &&
            event.event_id === botAcceptance.event_id &&
            canonicalJson(event.actor_id) === canonicalJson(registration.bot_actor_id) &&
            canonicalJson(event.executed_by) ===
              canonicalJson(serviceActorId(signed.applet_package.service_id)),
        ),
      ).toBe(false);

      const portalStrandId = await resolveDefaultStrandId(request, aliceToken, realmId);
      const events = await queryRealmEventsApi(request, aliceToken, realmId);
      // A valid delivery signature and a terminal Bot Grant cannot replace its producer.
      const directText = `direct Service write after revoke ${stamp}`;
      const directWrite = serviceProxyManagedActorEvent({
        signed,
        realmId,
        actorId: registration.bot_actor_id,
        authorizationRef: botGrantRef,
        kind: "ak.message.create",
        payload: {
          strand_id: portalStrandId,
          track_name: "discussion",
          content: { kind: "ak.content.text", body: directText },
        },
      });
      const directRejected = await rawDeliverAppletEvents(request, signed, [directWrite], `bot-direct-proxy-${stamp}`);
      await expectAppletTransactionProblem(directRejected, "capability_denied");
      expect(await queryRealmEventsApi(request, aliceToken, realmId)).toEqual(events);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".message-list")).toBeVisible({timeout:30_000});
      await expect(alicePage.page.locator(".message-list")).not.toContainText(directText);

      const revoke = await revokeAppletRuntime(
        request,
        aliceToken,
        alice.id,
        registration.applet_id,
        signed.applet_package.service_id,
        realmId,
        `revoke-${stamp}`,
      );
      expect(revoke).toHaveProperty("effective_stream_head");
      expect(revoke.applied_fence_refs).not.toContain(registration.bot_actor_id.realm_actor_id.bot_id);
      expect(revoke.revoked_widget_token_ids).not.toContain(registration.bot_actor_id.realm_actor_id.bot_id);
      // The authenticated delivery names a previously accepted install. Its revoke fence blocks new Events.
      const directAfterRevoke = await rawDeliverAppletEvents(
        request,
        signed,
        [directWrite],
        `bot-direct-after-revoke-${stamp}`,
      );
      const directAfterRevokeText = await directAfterRevoke.text();
      expect(directAfterRevoke.status(), directAfterRevokeText).toBe(403);
      expect(JSON.parse(directAfterRevokeText)).toMatchObject({
        type: "https://arkret.org/problems/capability_denied", reason_code: "applet_revoked",
      });
      expect(JSON.stringify(await queryRealmEventsApi(request, aliceToken, realmId)))
        .not.toContain(directText);
    } finally {
      await alicePage.close();
    }
  });

  test("E4.1 namespace conflict: second applet claiming same namespace is rejected with 409 applet_namespace_conflict", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-conflict-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const namespace = `bridge.conflict.${stamp}`;

    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet conflict ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });

    const first = await signPackage(request, registryBase, {
      package_handle: `package:bridge:conflict-a-${stamp}`,
      namespace,
    }, { dropResponseAfterPersistence: true });
    await installApplet(
      request,
      aliceToken,
      first,
      realmId,
      `conflict-first-${stamp}`,
      { exerciseAuthoringKats: false },
    );

    const second = await signPackage(request, registryBase, {
      package_handle: `package:bridge:conflict-b-${stamp}`,
      namespace,
    });
    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      second,
      realmId,
      `conflict-second-${stamp}`,
    );
    expect(denied.status()).toBe(409);
    expect(await denied.json()).toMatchObject({
      type: "https://arkret.org/problems/failed_precondition", reason_code: "applet_namespace_conflict",
    });
  });

  test("E4.2 capability revoke preserves Bot creation history and removes the legacy private write route", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-revoke-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet revoke ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:revoke-${stamp}`,
      namespace: `bridge.revoke.${stamp}`,
    });
    const registration = await installApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `revoke-${stamp}`,
      { delegateBotMessages: true },
    );
    await rejectServiceProxyMembership({
      request,
      token: aliceToken,
      signed,
      realmId,
      actorId: registration.bot_actor_id,
      authorizationRef: await grantManagedActorActions(
        request,
        aliceToken,
        signed,
        realmId,
        registration.bot_actor_id,
        ["ak.message.create"],
      ),
      idempotencyKey: `revoke-bot-join-${stamp}`,
    });

    const revoke = await revokeAppletRuntime(
      request,
      aliceToken,
      alice.id,
      registration.applet_id,
      signed.applet_package.service_id,
      realmId,
      `revoke-bot-${stamp}`,
    );
    expect(revoke).toHaveProperty("effective_stream_head");
    expect(revoke.applied_fence_refs).not.toContain(registration.bot_actor_id.realm_actor_id.bot_id);
    expect(revoke.revoked_widget_token_ids).not.toContain(registration.bot_actor_id.realm_actor_id.bot_id);

    const history = await queryRealmEventsApi(request, aliceToken, realmId);
    expect(JSON.stringify(history)).toContain("ak.applet.registration");
    expect((history.events as Array<Record<string,unknown>>).some(event=>event.kind==="ak.realm.actor.create")).toBe(false);
  });

  test("E4.3 idempotency: active signed originals recover across keys, stale new signatures require rebase", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-idem-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet idem ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:idem-${stamp}`,
      namespace: `bridge.idem.${stamp}`,
    });

    const firstResult = await rawInstallApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `idem-${stamp}`,
      undefined,
      { checkPlanMismatch: true },
    );
    const firstResponse = firstResult.response;
    expect(firstResponse.status()).toBe(200);
    const first = await firstResponse.json();
    expect(first).not.toHaveProperty("bot_actor_id");

    const secondResult = await rawInstallApplet(
      request,
      aliceToken,
      signed,
      realmId,
      `idem-${stamp}`,
      firstResult.prepared,
    );
    const secondResponse = secondResult.response;
    expect(secondResponse.status()).toBe(200);
    const second = await secondResponse.json();
    expect(second.applet_id).toBe(first.applet_id);
    expect(second).not.toHaveProperty("bot_actor_id");

    expect(second).toEqual(first);
    const otherKey = `idem-other-${stamp}`;
    const recovered = await rawInstallApplet(
      request, aliceToken, signed, realmId, otherKey, firstResult.prepared,
    );
    expect(recovered.response.status(), await recovered.response.text()).toBe(200);
    expect(await recovered.response.json()).toEqual(first);

    // New signed events still assert never_written. The Station must reject
    // this revision before considering the old plan digest.
    const renewed = await prepareAppletInstallAuthoringBasis(
      request, aliceToken, signed, realmId, { kind: "realm", realm_id: realmId },
    );
    const fresh = {
      commitBody: { ...firstResult.prepared!.commitBody, authoring_request_basis: renewed.sign() },
      grantActionsById: renewed.grantActionsById,
    };
    expect(fresh.commitBody.authoring_request_basis).not.toEqual(
      firstResult.prepared!.commitBody.authoring_request_basis,
    );
    const assertStale = async (result: Awaited<ReturnType<typeof rawInstallApplet>>) => {
      expect(result.response.status(), await result.response.text()).toBe(409);
      const stale = await result.response.json();
      expect(stale).toMatchObject({
        type: "https://arkret.org/problems/failed_precondition", status: 409,
        reason_code: "commit_revision_mismatch", recovery_class: "resync_state_and_rebase",
      });
      expect(stale).not.toHaveProperty("current");
      expect(stale).not.toHaveProperty("current_state");
    };
    await assertStale(await rawInstallApplet(
      request, aliceToken, signed, realmId, `idem-stale-${stamp}`, fresh,
    ));
    const replay = await rawInstallApplet(
      request, aliceToken, signed, realmId, otherKey, firstResult.prepared,
    );
    expect(replay.response.status()).toBe(200);
    expect(await replay.response.json()).toEqual(first);

    // Both retained slots must reject changed input before CAS.
    for (const key of [`idem-${stamp}`, otherKey]) {
      const changed = await rawInstallApplet(request, aliceToken, signed, realmId, key, fresh);
      expect(changed.response.status()).toBe(409);
      expect(wireErrCode(await changed.response.json())).toBe("duplicate_conflict");
    }
    await revokeAppletRuntime(
      request, aliceToken, alice.id, first.applet_id, signed.applet_package.service_id,
      realmId, `revoke-idem-${stamp}`,
    );
    await assertStale(await rawInstallApplet(
      request, aliceToken, signed, realmId, `idem-revoked-${stamp}`, firstResult.prepared,
    ));
  });

  // COTEST-SEC-02: production-mode controller-signed package signature negative
  // tests. Spec: extensions/applet-integration.md §4.1 — `controller_principal_id` MUST
  // sign the registration; `proof` MUST be a controller DID detached proof
  // covering the canonical registration object (excluding `proof` itself), and
  // a package whose proof does not cover its body MUST be rejected. coland's
  // canonical install validator (validate_applet_package) recomputes
  // `package_digest` over the bare body and recomputes the proof
  // `payload_digest`; a package mutated after signing therefore fails closed at
  // the preview/commit gate. These run for real against coland in dev-mode —
  // no live deployment required — mirroring the runnable positive install case
  // above and the RFC 9421 inbound-signature negative cases below.

  test("E4.4 install evidence has one carrier in the caller-signed registration manifest", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-evidence-carrier-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet evidence carrier ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:evidence-carrier-${stamp}`,
      namespace: `bridge.evidence.carrier.${stamp}`,
    });
    const previewUrl = `${colandBaseUrl()}/_arkret/self/applets/install/preview`;
    await verifyHostedAppletIdentity(request, signed);
    const prepared = await prepareAppletInstallAuthoringBasis(
      request,
      aliceToken,
      signed,
      realmId,
      { kind: "realm", realm_id: realmId },
    );
    const registrationEvidence = structuredClone((appletRegistrationPayload(signed).manifest as Record<string,unknown>).registration_epoch_evidence as Record<string,unknown>);
    const missingIntent = structuredClone(prepared.intent);
    delete missingIntent.expected_commit_id;
    const missingEvidence = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        install_intent: missingIntent,
      }),
    });
    expect(missingEvidence.status()).toBe(422);
    expect(wireErrCode(await missingEvidence.json())).toBe("schema_violation");

    const duplicateSibling = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: signed.applet_package,
        install_intent: prepared.intent,
        // Negative-only closed-shape probe: the canonical carrier is nested in
        // `authoring_request_basis.registration_event.payload.manifest`.
        registration_epoch_evidence: registrationEvidence,
      }),
    });
    expect(duplicateSibling.status()).toBe(422);
    expect(wireErrCode(await duplicateSibling.json())).toBe("schema_violation");

    const misplacedPackage = {
      ...signed.applet_package,
      // Negative-only package probe; no positive helper carries this sibling.
      registration_epoch_evidence: registrationEvidence,
    };
    const misplaced = await request.fetch(previewUrl, {
      method: "POST",
      headers: {
        ...authHeaders(aliceToken, "POST", previewUrl),
        "content-type": "application/json",
      },
      data: canonicalJson({
        applet_package: misplacedPackage,
        install_intent: prepared.intent,
      }),
    });
    expect(misplaced.status()).toBe(422);
    expect(wireErrCode(await misplaced.json())).toBe("schema_violation");

    // The nested evidence is schema-bound through
    // `applet-install-authoring.schema.json#/$defs/registration_event` to
    // `applet-registration-epoch-evidence.schema.json`: a shape violation is
    // `schema_violation` (422). The sealed registration epoch also binds the
    // service DID, document digest and accepted signing keys. Changing those
    // inputs without changing the signed package fails transcript validation
    // before service DID resolution can decide a current-state mismatch.
    const validPreview=await request.fetch(previewUrl,{method:"POST",
      headers:{...authHeaders(aliceToken,"POST",previewUrl),"content-type":"application/json"},
      data:canonicalJson({applet_package:signed.applet_package,install_intent:prepared.intent})});
    expect(validPreview.ok()).toBeTruthy();
    const {plan}=await validPreview.json();
    const commitUrl=previewUrl.slice(0,-"/preview".length);
    const expectNestedEvidenceRejected = async (
      label: string,
      evidence: Record<string, unknown>,
      expected: { status: 422; code: "schema_violation" },
    ) => {
      const candidate = await prepareAppletInstallAuthoringBasis(
        request,
        aliceToken,
        signed,
        realmId,
        { kind: "realm", realm_id: realmId },
        (manifest) => {
          manifest.registration_epoch_evidence = evidence;
        },
      );
      const denied = await request.fetch(commitUrl, {
        method: "POST",
        headers: {
          ...authHeaders(aliceToken, "POST", commitUrl),
          "content-type": "application/json",
          "idempotency-key": "invalid-evidence-"+Date.now(),
        },
        data: canonicalJson({
          applet_package: signed.applet_package,
          authoring_request_basis: candidate.sign(),
          plan_digest:`sha256:${sha256CanonicalJson(plan)}`,
        }),
      });
      const deniedBody = await denied.json();
      expect(denied.status(), `${label}: ${JSON.stringify(deniedBody)}`).toBe(
        expected.status,
      );
      expect(wireErrCode(deniedBody), label).toBe(expected.code);
    };
    const schemaViolation = { status: 422, code: "schema_violation" } as const;

    // `accepted_signing_keys` is `minItems: 1`.
    const emptyKeys = structuredClone(registrationEvidence);
    emptyKeys.accepted_signing_keys = [];
    await expectNestedEvidenceRejected(
      "empty accepted key set",
      emptyKeys,
      schemaViolation,
    );

    // Only `did:webvh` and `did:key` are admitted evidence methods.
    const currentSnapshotDid = structuredClone(registrationEvidence);
    currentSnapshotDid.did = "did:web:swapped-applet.example";
    await expectNestedEvidenceRejected(
      "did:web current snapshot",
      currentSnapshotDid,
      schemaViolation,
    );

    // A schema-valid did:webvh naming another service breaks the sealed epoch.
    const serviceDid = String(registrationEvidence.did);
    const swappedDid = serviceDid.replace(
      /^(did:webvh:[^:]+):.+$/,
      "$1:swapped-applet.example",
    );
    if (swappedDid === serviceDid) {
      throw new Error(`fixture service DID is not did:webvh: ${serviceDid}`);
    }
    const swappedService = structuredClone(registrationEvidence);
    swappedService.did = swappedDid;
    await expectNestedEvidenceRejected(
      "swapped service DID",
      swappedService,
      schemaViolation,
    );

    const rotatedSnapshot = structuredClone(registrationEvidence);
    rotatedSnapshot.document_digest = `sha256:${"44".repeat(32)}`;
    const rotatedKeys = rotatedSnapshot.accepted_signing_keys;
    if (!Array.isArray(rotatedKeys) || rotatedKeys.length === 0) {
      throw new Error(
        "fixture registration evidence has no accepted signing key",
      );
    }
    (rotatedKeys[0] as Record<string, unknown>).public_key_digest =
      `sha256:${"55".repeat(32)}`;
    await expectNestedEvidenceRejected(
      "rotated DID snapshot under the sealed epoch",
      rotatedSnapshot,
      schemaViolation,
    );
  });

  test("E4.4a runtime service identity cannot substitute for controller_principal_id", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-service-as-controller-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet service as controller ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:service-as-controller-${stamp}`,
      namespace: `bridge.service.as.controller.${stamp}`,
    });
    const serviceAsController = tamperSignedPackage(signed, (pkg) => {
      pkg.controller_principal_id = pkg.service_id;
    });

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      serviceAsController,
      realmId,
      `service-as-controller-${stamp}`,
    );
    expect(denied.status()).toBe(422);
    expect(wireErrCode(await denied.json())).toBe("schema_violation");
  });

  test("E4.5 tampered package body: post-signing mutation breaks package_digest and is rejected with schema_violation", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-tamper-body-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet tamper body ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:tamper-body-${stamp}`,
      namespace: `bridge.tamper.body.${stamp}`,
    });

    // Mutate the signed package body WITHOUT re-signing: the sealed
    // `package_digest` and the controller proof now cover a different byte
    // sequence than what is submitted. coland recomputes the digest over the
    // bare body and MUST reject the mismatch.
    // The distribution ID is covered by the package seal, but is not part of
    // registration epoch or grant approval. Keep those independent gates valid
    // so this mutation reaches the package-digest check.
    const tampered = tamperSignedPackage(signed, (pkg) => {
      pkg.package_handle = `${String(pkg.package_handle)}:tampered`;
    });
    expect(tampered.applet_package.package_digest).toBe(signed.applet_package.package_digest);
    expect(tampered.applet_package.proof).toEqual(signed.applet_package.proof);
    const historyBefore = await queryRealmEventsApi(request, aliceToken, realmId);

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      tampered,
      realmId,
      `tamper-body-${stamp}`,
    );
    expect(denied.status()).toBe(422);
    expect(wireErrCode(await denied.json())).toBe("schema_violation");
    expect(await queryRealmEventsApi(request, aliceToken, realmId)).toEqual(historyBefore);
  });

  test("E4.6 tampered proof: proof that no longer covers the package body is rejected with proof_invalid", async ({
    request,
  }) => {
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-tamper-proof-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, aliceToken, {
      title: `applet tamper proof ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:tamper-proof-${stamp}`,
      namespace: `bridge.tamper.proof.${stamp}`,
    });

    // Mutate only the detached controller signature.
    const tampered = tamperSignedPackage(signed, (pkg) => {
      const proof = pkg.proof as Record<string, unknown> | undefined;
      if (!proof) {
        throw new Error("signed package is missing controller proof");
      }
      const bytes=Buffer.from(String(proof.signature),"base64url");
      bytes[0]^=1;
      proof.signature=bytes.toString("base64url");
    });

    const { response: denied } = await rawInstallApplet(
      request,
      aliceToken,
      tampered,
      realmId,
      `tamper-proof-${stamp}`,
    );
    expect(denied.status()).toBe(401);
    const deniedBody = await denied.json();
    expect(wireErrCode(deniedBody)).toBe("signature_invalid");
    expect(deniedBody).toMatchObject({
      reason_code: "proof_invalid",
      recovery_class: "fail_terminal_no_retry",
    });
  });

  test("E4.7 an exact successful install replay remains byte-stable", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-commit-expiry-${stamp}`);
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, token, {
      title: `applet commit expiry ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });

    const succeedsBeforeExpiry = await signPackage(request, registryBase, {
      package_handle: `package:bridge:replay-expired-${stamp}`,
      namespace: `bridge.replay.expired.${stamp}`,
    });
    const idempotencyKey = `success-then-expired-${stamp}`;
    const first = await rawInstallApplet(
      request,
      token,
      succeedsBeforeExpiry,
      realmId,
      idempotencyKey,
      undefined,
      { exerciseAuthoringKats: false },
    );
    expect(first.response.status()).toBe(200);
    const firstOutcome = await first.response.json();
    if (!first.prepared) {
      throw new Error(
        "successful install omitted its exact prepared commit bytes",
      );
    }
    const replay = await rawInstallApplet(
      request,
      token,
      succeedsBeforeExpiry,
      realmId,
      idempotencyKey,
      first.prepared,
      { exerciseAuthoringKats: false },
    );
    expect(replay.response.status()).toBe(200);
    expect(canonicalJson(await replay.response.json())).toBe(
      canonicalJson(firstOutcome),
    );
  });
});

// Spec: extensions/applet-integration.md §7.3.1. The inbound direction
// app/bridge → arkret edge (`POST /_arkret/edge/applets/transactions`) MUST
// verify an RFC 9421 HTTP Message Signature per delivery before processing any
// event or side effect.
test.describe("applet inbound transaction push — per-delivery source signature", () => {
  const TRANSACTIONS_PATH = "/_arkret/edge/applets/transactions";

  function transactionPushBody(args: {
    stamp: number;
    sourceServiceId?: string;
    realmId?: string;
    actorId?: ActorId;
    appletId?: string;
    authorizationRef?: string;
    verificationMethod?: string;
    signingKey?: KeyObject;
  }) {
    const sourceServiceId = args.sourceServiceId ?? colandServiceId();
    const realmId = args.realmId ?? typedId("realm");
    const actorId = args.actorId ?? serviceActorId(sourceServiceId);
    const verificationMethod =
      args.verificationMethod ??
      `${colandServiceDid()}#applet-service-key`;
    const appletId = args.appletId ?? typedAppletId();
    const unidentified = {
      kind: "ak.applet.bridge_error",
      scope_ref: {kind: "realm", realm_id: realmId},
      actor_id: actorId,
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: appletId,
        failed_transaction_ref: typedId("event"),
        error_class: "external_network",
        error_code: "external_unavailable",
        retriable: true,
        visibility_scope: "realm_members",
      },
      authorization_ref: args.authorizationRef ?? typedId("grant"),
      applet_id: appletId,
    };
    // The Service Event's id is derived from the Event, so the envelope is
    // assembled first and identified afterwards.
    const event = {
      ...unidentified,
      event_id: sdkEventDerivedIds(unidentified).event_id,
    };
    return {
      applet_id: unidentified.applet_id,
      source_id: sourceServiceId,
      events: [
        {
          ...event,
          producer_proof: appletEventProof(
            verificationMethod,
            event,
            args.signingKey,
          ),
        },
      ],
    };
  }

  // RFC 9457 Problem `type` is the sole machine discriminator.  The operation
  // registry deliberately forbids a second generic `reason`/`reason_code`
  // discriminator for these signature failures.
  function signatureReason(body: { reason_code?: string }, problem: string): string | undefined {
    expect(wireErrCode(body)).toBe(problem);
    return body.reason_code;
  }

  async function setupBearer(request: APIRequestContext): Promise<string> {
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-${stamp}`);
    await ensureRegistered(request, alice);
    return issueUserSession(request, alice);
  }

  test("AC signed Signal-only ingress rejects Account forwarding without consuming the original self Signal", async ({ request }, testInfo) => {
    test.setTimeout(300_000);
    const stamp = Date.now();
    const alice = uniqueUser(`ac-signal-alice-${stamp}`), bob = uniqueUser(`ac-signal-bob-${stamp}`);
    await ensureRegistered(request, alice); await ensureRegistered(request, bob);
    const token = await issueUserSession(request, alice), bobToken = await issueUserSession(request, bob);
    const realm = await createRealmApi(request, token, { title: `AC Signal ${stamp}`, ownerId: alice.id, mls_activated: false, history_access: "since_join" });
    const joined = await joinRealmMemberByInviteApi(request, token, realm, { id: bob.id, token: bobToken });
    const membershipCommitId = (joined.commit as Record<string, unknown>).commit_id;
    if (typeof membershipCommitId !== "string") throw new Error("accepted join did not return its membership Commit");
    await activateRealmMlsApi(request, { id: alice.id, deviceId: alice.deviceId, token }, realm);
    await addRealmMlsMemberApi(request, realm, { id: bob.id, deviceId: bob.deviceId, token: bobToken }, { membershipCommitId });
    const signed = await signPackage(request, requireMockAppletRegistry(), { package_handle: `package:ac-signal:${stamp}`, namespace: `ac.signal.${stamp}`, capabilities: ["ak.applet.bridge_error"] });
    const installed = await rawInstallApplet(request, token, signed, realm, `ac-signal-install-${stamp}`, undefined, { exerciseAuthoringKats: false });
    expect(installed.response.status(), await installed.response.text()).toBe(200);
    const { buildSignalEnvelope, prepareSignalEnvelope, captureSignalEnvelopes, postPreparedSignalEnvelopeRaw } = await import("../../helpers/webrtc");
    const strand = await resolveDefaultStrandId(request, token, realm);
    const envelope = buildSignalEnvelope({ actorId: alice.id, deviceId: alice.deviceId, realmId: realm, plaintext: { kind: "ak.typing", target_ref: { kind: "strand", strand_id: strand }, typing: true, payload_sequence: Date.now().toString(), ttl_ms: 15_000 } });
    await prepareSignalEnvelope(request, token, envelope);
    const body = { applet_id: signed.applet_package.applet_id, source_id: signed.applet_package.service_id, signals: [envelope] };
    const keyId = String((signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref);
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const delivery = async (payload: Record<string, unknown>, key: string) => request.post(targetUri, {
      headers: signedAppletTransactionHeaders({ body: payload, targetUri, sourceServiceId: body.source_id, destinationServiceId: colandServiceId(), idempotencyKey: key, keyId, signingKey: signed.service_signing_private_key }), data: canonicalJson(payload),
    });
    const before = await queryRealmEventsApi(request, token, realm);
    // Managed Device acceptance, proof tampering and revocation run against the
    // native Bot in applet_signal_managed_device_original_replay_and_forgery.
    const serviceEnvelope = { ...envelope, sender_actor_id: { kind: "service", service_id: body.source_id } };
    const agentRuntimeEnvelope = {
      ...envelope,
      sender_endpoint: {
        kind: "agent_runtime",
        verification_method: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#runtime-1",
      },
    };
    const oversizedManagedLike = Array.from({ length: 65 }, () => ({
      ...envelope,
      sender_actor_id: {
        kind: "realm",
        realm_actor_id: {
          realm_id: realm,
          bot_id: "ak:bot:AWtGn0YZ0jaVJfj6d5os50OlpvNe8GIjZnyw04m4N4kS",
        },
      },
    }));
    const rejected = await captureSignalEnvelopes(bobToken, realm, async () => {
      const key = `ac-signal-${stamp}`;
      const results = [];
      for (const payload of [
        body,
        body,
        { ...body, signals: [envelope, envelope] },
        { ...body, signals: [serviceEnvelope] },
        { ...body, signals: [agentRuntimeEnvelope] },
        { ...body, signals: oversizedManagedLike },
        { ...body, committed_events: [] },
      ]) {
        const denied = await delivery(payload, key);
        expect(denied.status(), await denied.text()).toBe(422);
        expect(denied.headers()["content-type"]).toContain("application/problem+json");
        const problem = await denied.json();
        expect(problem.type).toBe("https://arkret.org/problems/schema_violation");
        results.push(denied.status());
      }
      return results;
    });
    expect(rejected.envelopes).toHaveLength(0);
    // The Applet cannot consume the Account's Signal replay identity.
    const captured = await captureSignalEnvelopes(bobToken, realm, () => postPreparedSignalEnvelopeRaw(request, token, envelope));
    expect(captured.result.status(), await captured.result.text()).toBe(200);
    expect(captured.envelopes).toEqual([envelope]);
    expect(await queryRealmEventsApi(request, token, realm)).toEqual(before);
    await testInfo.attach("signal-only-live-observation", {
      body: JSON.stringify({ applet_id: body.applet_id, service_id: body.source_id, realm_id: realm,
        receiver_actor: accountActorId(bob.id), applet_statuses: rejected.result,
        applet_deliveries: rejected.envelopes.length, self_deliveries: captured.envelopes.length }, null, 2),
      contentType: "application/json",
    });
  });

  test("valid applet service signature inbound transaction push → 200 accepted", async ({
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-ok-${stamp}`);
    await test.step("inbound preparation: ensureRegistered", () => ensureRegistered(request, alice), { box: true });
    const token = await test.step("inbound preparation: token", () => issueUserSession(request, alice), { box: true });
    const realmId = await test.step("inbound preparation: realmId", () => createAppletInstallRealm(request, token, {
      title: `applet inbound signed ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    }), { box: true });
    const signed = await test.step("inbound preparation: signed", () => signPackage(request, registryBase, {
      package_handle: `package:bridge:inbound-${stamp}`,
      namespace: `bridge.inbound.${stamp}`,
      capabilities: ["ak.message.create", "ak.applet.bridge_error"],
      webhook_signature_policy: {
        kind: "http_message_signature",
        accepted_signature_algorithms: ["ed25519"],
      },
    }), { box: true });
    const sourceServiceId = signed.applet_package.service_id;
    const registration = await test.step("inbound preparation: registration", () => installApplet(
      request,
      token,
      signed,
      realmId,
      `inbound-install-${stamp}`,
      { delegateBotMessages: true },
    ), { box: true });
    const botGrantRef = await test.step("inbound preparation: botGrantRef", () => grantManagedActorActions(
      request,
      token,
      signed,
      realmId,
      registration.bot_actor_id,
      ["ak.message.create"],
    ), { box: true });
    const idempotencyKey = `inbound-ok-${stamp}`;
    const body = transactionPushBody({
      stamp,
      sourceServiceId,
      realmId,
      actorId: serviceActorId(sourceServiceId),
      appletId: registration.applet_id,
      authorizationRef: capabilityGrantRefForAction(registration, "ak.applet.bridge_error"),
      verificationMethod: String(
        (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
      ),
      signingKey: signed.service_signing_private_key,
    });
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const deliveryCreated = Math.floor(Date.now() / 1000);
    const resp = await test.step("inbound preparation: resp", () => request.post(targetUri, {
      headers: {
        ...signedAppletTransactionHeaders({
          body,
          targetUri,
          sourceServiceId,
          keyId: String(
            (signed.applet_package.webhook_signature_policy as Record<string, unknown>)
              .key_ref,
          ),
          destinationServiceId: colandServiceId(),
          idempotencyKey,
          created: deliveryCreated,
          signingKey: signed.service_signing_private_key,
        }),
      },
      data: canonicalJson(body),
    }), { box: true });
    const responseText = await test.step("inbound preparation: responseText", () => resp.text(), { box: true });
    expect(resp.status(), responseText).toBe(200);
    const outcome = JSON.parse(responseText) as {
      status: "accepted" | "partial" | "rejected";
      rejections?: unknown[];
      committed_event_refs?: Array<Record<string, unknown>>;
    };
    expect(outcome.status, JSON.stringify(outcome.rejections ?? [])).toBe("accepted");
    expect(outcome.rejections ?? []).toEqual([]);
    // applet-integration.md §11.1 / applet_transaction_response_body: an accepted
    // Applet→Station submission names the exact Commit of every admitted Event.
    expect(outcome.committed_event_refs?.map((ref) => ref.event_id)).toEqual([
      body.events[0].event_id,
    ]);
    const timeline = await test.step("inbound preparation: timeline", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const accepted = (timeline.events as Array<Record<string, unknown>>).find(
      (event) => event.event_id === body.events[0].event_id,
    );
    expect(accepted, "producer-only inbound is persisted as an accepted Event").toBeDefined();
    expect(accepted?.actor_id).toEqual(serviceActorId(sourceServiceId));
    expect(accepted?.executed_by).toBeUndefined();
    // The unique original producer proof is preserved byte-for-byte; no
    // Station signature joins the Event proof model.
    const producerProof = accepted?.producer_proof as Record<string, unknown>;
    expect(producerProof).toEqual(body.events[0].producer_proof);
    expect(producerProof.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(producerProof).not.toHaveProperty("jws");
    expect(producerProof).not.toHaveProperty("kind");
    expect(producerProof).not.toHaveProperty("signer_resolution_evidence_ref");
    expect(accepted).not.toHaveProperty("proofs");

    const deliver = async (payload: Record<string, unknown>, key: string) => request.post(targetUri, {
      headers: signedAppletTransactionHeaders({
        body: payload, targetUri, sourceServiceId,
        keyId: String((signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref),
        destinationServiceId: colandServiceId(), idempotencyKey: key,
        created: key === idempotencyKey ? deliveryCreated : undefined,
        signingKey: signed.service_signing_private_key,
      }),
      data: canonicalJson(payload),
    });
    const retry = await test.step("inbound preparation: retry", () => deliver(body, `inbound-event-retry-${stamp}`), { box: true });
    expect(retry.status(), await retry.text()).toBe(200);
    expect((await retry.json()).status).toBe("accepted");
    const transactionRetry = await test.step("inbound preparation: transactionRetry", () => deliver(body, idempotencyKey), { box: true });
    expect(transactionRetry.status(), await transactionRetry.text()).toBe(200);
    expect(await transactionRetry.json()).toEqual(JSON.parse(responseText));
    // The accepted Event ID is bound to its original bytes, including the
    // producer proof. A changed envelope conflicts during delivery preflight.
    const { producer_proof: originalProducer, ...previousUnsigned } = body.events[0];
    const replaced = Buffer.from(String(originalProducer.signature), "base64url");
    expect(replaced).toHaveLength(64);
    replaced[0] ^= 1;
    for (const [label, submittedProof] of [
      [
        "foreign-key-producer",
        appletEventProof(
          String(originalProducer.verification_method),
          previousUnsigned,
          generateWebvhKey().privateKey,
        ),
      ],
      [
        "replaced-producer",
        { ...originalProducer, signature: replaced.toString("base64url") },
      ],
    ] as const) {
      const forbidden = { ...body, events: [{ ...previousUnsigned, producer_proof: submittedProof }] };
      const rejected = await deliver(forbidden, `inbound-forbidden-${label}-${stamp}`);
      await expectAppletTransactionProblem(rejected, "duplicate_conflict");
    }
    // The retired `proofs[]` carrier is not an Event Envelope member
    // (event-envelope.schema.json is closed and requires producer_proof).
    const legacyCarrier = {
      ...body,
      events: [{ ...previousUnsigned, proofs: [originalProducer] }],
    };
    const legacy = await test.step("inbound preparation: legacy", () => deliver(legacyCarrier, `inbound-legacy-proofs-${stamp}`), { box: true });
    const legacyText = await test.step("inbound preparation: legacyText", () => legacy.text(), { box: true });
    expect(legacy.status(), legacyText).toBe(422);
    expect(wireErrCode(JSON.parse(legacyText))).toBe("schema_violation");
    const after = await test.step("inbound preparation: after", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const retained = (after.events as Array<Record<string, unknown>>).filter((event) => event.event_id === body.events[0].event_id);
    expect(retained).toHaveLength(1);
    expect(retained[0].producer_proof).toEqual(originalProducer);

    // A Service-actor self-signed write (§8): no delegation, so no
    // executed_by. Its explicit grant must name the Service subject pair
    // `(service_id, target_station_id)` (§4b), and is signed with the same
    // registration producer key.
    const serviceDraft = {
      kind: "ak.applet.bridge_error",
      scope_ref: { kind: "realm", realm_id: realmId },
      actor_id: serviceActorId(sourceServiceId),
      applet_id: registration.applet_id,
      authorization_ref: capabilityGrantRefForAction(registration, "ak.applet.bridge_error"),
      created_at: canonicalEventTimestamp(),
      payload: {
        applet_id: registration.applet_id,
        failed_transaction_ref: body.events[0].event_id,
        error_class: "external_network",
        error_code: "external_unavailable",
        retriable: true,
        visibility_scope: "realm_members",
      },
    };
    for (const [label, forbiddenDraft, expectedProblem] of [
      ["borrowed-bot-grant", { ...serviceDraft, authorization_ref: botGrantRef }, "capability_denied"],
      ["account-masquerade", { ...serviceDraft, actor_id: accountActorId(sourceServiceId) }, "failed_precondition"],
    ] as const) {
      const unsigned = { ...forbiddenDraft, event_id: sdkEventDerivedIds(forbiddenDraft).event_id };
      const forbiddenEvent = {
        ...unsigned,
        producer_proof: appletEventProof(String(originalProducer.verification_method), unsigned, signed.service_signing_private_key),
      };
      const rejected = await deliver({ ...body, events: [forbiddenEvent] }, `inbound-service-${label}-${stamp}`);
      await expectAppletTransactionProblem(rejected, expectedProblem);
      const history = await queryRealmEventsApi(request, token, realmId);
      expect((history.events as Array<Record<string, unknown>>).some((event) => event.event_id === forbiddenEvent.event_id)).toBe(false);
    }
    const authorizedServiceUnsigned = {
      ...serviceDraft,
      event_id: sdkEventDerivedIds(serviceDraft).event_id,
    };
    const serviceEvent = {
      ...authorizedServiceUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        authorizedServiceUnsigned,
        signed.service_signing_private_key,
      ),
    };
    const serviceResponse = await test.step("inbound preparation: serviceResponse", () => deliver({ ...body, events: [serviceEvent] }, `inbound-service-self-${stamp}`), { box: true });
    const serviceResponseText = await test.step("inbound preparation: serviceResponseText", () => serviceResponse.text(), { box: true });
    expect(serviceResponse.status(), serviceResponseText).toBe(200);
    expect(JSON.parse(serviceResponseText).status, serviceResponseText).toBe("accepted");
    const serviceHistory = await test.step("inbound preparation: serviceHistory", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const acceptedService = (serviceHistory.events as Array<Record<string, unknown>>).find((event) => event.event_id === serviceEvent.event_id);
    expect(acceptedService?.actor_id).toEqual(serviceActorId(sourceServiceId));
    expect(acceptedService?.executed_by).toBeUndefined();
    expect(acceptedService?.producer_proof).toEqual(serviceEvent.producer_proof);

    const nextUnidentified = {
      ...previousUnsigned,
      created_at: canonicalEventTimestamp(),
      payload: { ...previousUnsigned.payload, error_code: `race_${stamp}` },
    };
    const nextUnsigned = {
      ...nextUnidentified,
      event_id: sdkEventDerivedIds(nextUnidentified).event_id,
    };
    const next = {
      ...nextUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        nextUnsigned,
        signed.service_signing_private_key,
      ),
    };
    let racingDelivery: ReturnType<typeof deliver> | undefined;
    const revoked = await test.step("inbound preparation: revoked", () => revokeAppletRuntime(request, token, alice.id, registration.applet_id, signed.applet_package.service_id, realmId, `inbound-revoke-${stamp}`, () => {
      racingDelivery = deliver({ ...body, events: [next] }, `inbound-revoke-race-${stamp}`);
      return racingDelivery;
    }), { box: true });
    expect(revoked).toHaveProperty("effective_stream_head");
    expect(racingDelivery).toBeDefined();
    const raceResponse = await test.step("inbound preparation: raceResponse", () => racingDelivery!, { box: true });
    const raceText = await test.step("inbound preparation: raceText", () => raceResponse.text(), { box: true });
    const raceOutcome = JSON.parse(raceText);
    const racedHistory = await test.step("inbound preparation: racedHistory", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const racedEvents = racedHistory.events as Array<Record<string, unknown>>;
    const racedEvent = racedEvents.find((event) => event.event_id === next.event_id);
    if (raceResponse.status() === 200 && raceOutcome.status === "accepted") {
      expect(racedEvent).toBeDefined();
      expect(racedEvents.filter((event) => event.event_id === next.event_id)).toHaveLength(1);
      expect(racedEvent!.producer_proof).toEqual(next.producer_proof);
    } else {
      // A delivery rejected after the fence reports the revoked exact install.
      if (raceResponse.status() !== 200) {
        expect(raceResponse.status(), raceText).toBe(403);
        expect(raceOutcome).toMatchObject({
          type: "https://arkret.org/problems/capability_denied", reason_code: "applet_revoked",
        });
      }
      expect(racedEvent).toBeUndefined();
    }
    const fencedUnidentified = {
      ...previousUnsigned,
      created_at: canonicalEventTimestamp(),
      payload: { ...previousUnsigned.payload, error_code: `fenced_${stamp}` },
    };
    const fencedUnsigned = {
      ...fencedUnidentified,
      event_id: sdkEventDerivedIds(fencedUnidentified).event_id,
    };
    const fenced = {
      ...fencedUnsigned,
      producer_proof: appletEventProof(
        String(originalProducer.verification_method),
        fencedUnsigned,
        signed.service_signing_private_key,
      ),
    };
    // Both subsequent deliveries must report the committed revoke fence.
    const afterRevoke = await test.step("inbound preparation: afterRevoke", () => deliver({ ...body, events: [fenced] }, `inbound-after-revoke-${stamp}`), { box: true });
    const afterRevokeText = await test.step("inbound preparation: afterRevokeText", () => afterRevoke.text(), { box: true });
    expect(afterRevoke.status(), afterRevokeText).toBe(403);
    expect(JSON.parse(afterRevokeText)).toMatchObject({
      type: "https://arkret.org/problems/capability_denied", reason_code: "applet_revoked",
    });
    const fencedServiceDraft = { ...serviceDraft, created_at: canonicalEventTimestamp() };
    const fencedServiceUnsigned = { ...fencedServiceDraft, event_id: sdkEventDerivedIds(fencedServiceDraft).event_id };
    const fencedService = {
      ...fencedServiceUnsigned,
      producer_proof: appletEventProof(String(originalProducer.verification_method), fencedServiceUnsigned, signed.service_signing_private_key),
    };
    const serviceAfterRevoke = await test.step("inbound preparation: serviceAfterRevoke", () => deliver({ ...body, events: [fencedService] }, `inbound-service-after-revoke-${stamp}`), { box: true });
    const serviceAfterRevokeText = await test.step("inbound preparation: serviceAfterRevokeText", () => serviceAfterRevoke.text(), { box: true });
    expect(serviceAfterRevoke.status(), serviceAfterRevokeText).toBe(403);
    expect(JSON.parse(serviceAfterRevokeText)).toMatchObject({
      type: "https://arkret.org/problems/capability_denied", reason_code: "applet_revoked",
    });
    const historical = await test.step("inbound preparation: historical", () => queryRealmEventsApi(request, token, realmId), { box: true });
    const historicalEvents = historical.events as Array<Record<string, unknown>>;
    expect(historicalEvents.find((event) => event.event_id === previousUnsigned.event_id)?.producer_proof).toEqual(originalProducer);
    expect(historicalEvents.some((event) => event.event_id === fenced.event_id)).toBe(false);
    expect(historicalEvents.some((event) => event.event_id === fencedService.event_id)).toBe(false);
  });

  test("missing Signature on service-only inbound transaction push → 401 http_signature_required", async ({
    request,
  }) => {
    const stamp = Date.now();
    // Keep the otherwise complete delivery headers, but omit both RFC 9421
    // signature headers. Mixing session and service selectors would fail earlier.
    const transactionUrl = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const body = transactionPushBody({ stamp });
    const unsignedDeliveryHeaders = signedAppletTransactionHeaders({
      body,
      targetUri: transactionUrl,
      sourceServiceId: colandServiceId(),
      keyId: `${colandServiceDid()}#applet-service-key`,
      destinationServiceId: colandServiceId(),
      idempotencyKey: `inbound-nosig-${stamp}`,
    });
    delete unsignedDeliveryHeaders.signature;
    delete unsignedDeliveryHeaders["signature-input"];
    const token = await setupBearer(request);
    const mixed = await request.post(transactionUrl, {
      headers: { ...authHeaders(token, "POST", transactionUrl), ...unsignedDeliveryHeaders },
      data: canonicalJson(body),
    });
    expect(mixed.status()).toBe(401);
    expect(wireErrCode(await mixed.json())).toBe("unauthenticated");
    const resp = await request.post(transactionUrl, {
      headers: unsignedDeliveryHeaders,
      data: canonicalJson(body),
    });
    const responseText = await resp.text();
    expect(resp.status(), responseText).toBe(401);
    expect(signatureReason(JSON.parse(responseText), "unauthenticated")).toBe(
      "http_signature_required",
    );
  });

  test("invalid/forged Signature inbound transaction push → 401 http_signature_invalid", async ({
    request,
  }) => {
    test.setTimeout(300_000);
    const registryBase = requireMockAppletRegistry();
    const stamp = Date.now();
    const alice = uniqueUser(`applet-inbound-forged-${stamp}`);
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);
    const realmId = await createAppletInstallRealm(request, token, {
      title: `applet inbound forged signature ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
    });
    const signed = await signPackage(request, registryBase, {
      package_handle: `package:bridge:inbound-forged-${stamp}`,
      namespace: `bridge.inbound.forged.${stamp}`,
      capabilities: ["ak.message.create"],
      webhook_signature_policy: {
        kind: "http_message_signature",
        accepted_signature_algorithms: ["ed25519"],
      },
    });
    const registration = await installApplet(
      request,
      token,
      signed,
      realmId,
      `inbound-forged-install-${stamp}`,
      { exerciseAuthoringKats: false },
    );
    const sourceServiceId = signed.applet_package.service_id;
    const verificationMethod = String(
      (signed.applet_package.webhook_signature_policy as Record<string, unknown>).key_ref,
    );

    // Establish the exact active install and current webhook key first. The
    // request is otherwise signed correctly with that key; only Signature bytes
    // are then replaced, so a 401 proves the RFC 9421 verification gate rather
    // than the no-install 403 gate from §7.3.1.
    const transactionUrl = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    const body = transactionPushBody({
      stamp,
      sourceServiceId,
      realmId,
      appletId: registration.applet_id,
      verificationMethod,
      signingKey: signed.service_signing_private_key,
    });
    const forgedHeaders = signedAppletTransactionHeaders({
      body,
      targetUri: transactionUrl,
      sourceServiceId,
      keyId: verificationMethod,
      destinationServiceId: colandServiceId(),
      idempotencyKey: `inbound-badsig-${stamp}`,
      signingKey: signed.service_signing_private_key,
    });
    // Keep the canonical body digest, covered components, key id and freshness
    // window valid so this case changes only the signature bytes.
    forgedHeaders.signature =
      "sig1=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==:";
    const resp = await request.post(transactionUrl, {
      headers: {
        ...forgedHeaders,
      },
      data: canonicalJson(body),
    });
    expect(resp.status()).toBe(401);
    expect(signatureReason(await resp.json(), "signature_invalid")).toBe("http_signature_invalid");
  });

  test("expired signature window inbound transaction push → 401 signature_window_invalid", async ({
    request,
  }) => {
    const stamp = Date.now();
    const sourceServiceId = colandServiceId();
    const idempotencyKey = `inbound-expired-${stamp}`;
    const body = transactionPushBody({ stamp, sourceServiceId });
    const targetUri = `${colandBaseUrl()}${TRANSACTIONS_PATH}`;
    // created/expires far in the past → outside the §7.3.1 freshness window
    // (expires-created ≤ 300s, created within ±30s skew, expires not past). Even
    // a byte-identical replay after replay-cache eviction MUST be rejected on the
    // created/expires check alone.
    const expired = await request.post(targetUri, {
      headers: {
        ...signedAppletTransactionHeaders({
          body,
          targetUri,
          sourceServiceId,
          keyId: `${colandServiceDid()}#applet-service-key`,
          destinationServiceId: colandServiceId(),
          idempotencyKey,
          created: 1_000_000_000,
          expires: 1_000_000_200,
        }),
      },
      data: canonicalJson(body),
    });
    expect(expired.status()).toBe(401);
    expect(signatureReason(await expired.json(), "auth_expired")).toBe(
      "signature_window_invalid",
    );
  });
});
