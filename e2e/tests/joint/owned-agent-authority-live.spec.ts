import { accountActorId, authHeaders } from "../../helpers/coland-api";
import { actorRow, ownedAgentAuthorityCard } from "../../helpers/product-locators";
import { selectProductOptionByReference } from "../../helpers/product-select";
import { selectProductOptionByLabel } from "../../helpers/product-select";
// A normal member confirms a narrow owned source through Inkson, without an
// admin granting capability-management actions. Immutable private scope evidence
// is required before authorization; pairing itself must not grant content rights.
import { test, expect } from "../../helpers/joint-fixture";
import type { Page, Locator, APIRequestContext, Route } from "../../helpers/arkret-test";
import { coauthBaseUrl, colandBaseUrl, mockEmailBaseUrl, requiredEnv } from "../../helpers/env";
import { grantInviteConsentArkret, deliverInviteWithConsentGrant } from "../../helpers/contact-api";
import { assertAuthoritySubmitOutcome, buildCapabilityGrantEnvelope, canonicalJson, grantCapabilityEventApi, rawSubmitSignedEventApi, refreshEventEnvelopeProof, resolveDefaultStrandId, retypeEventDerivedId, signedEventEnvelope, wireErrCode } from "../../helpers/coland-api";
import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { waitForDurableCurrentCut } from "../../helpers/durable-current-cut";
import { openDpopUserPageFromSession, type JointUserPage } from "../../helpers/users";
import { ProvisioningBridge } from "../../helpers/provisioning-bridge";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { readFile } from "node:fs/promises";

test.use({ trace: "off", screenshot: "off", video: "off" });
test.setTimeout(720_000);

type Footprint = { tables: Record<string, { count: number; sha256: string }>;
  candidate_absence?: Record<string, number> };

function grantRow(scope: Locator, id: string, retained = false): Locator {
  const exactId = id.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return scope.locator(retained ? ".event" : ".owned-agent-accepted-grant")
    .filter({ hasText: new RegExp(retained ? `${exactId}；` : `(?:Accepted ${exactId}, status |已接纳：${exactId}；状态：)`) });
}

async function footprint(realm: string, station: string, candidate?: string): Promise<Footprint> {
  const topology = JSON.parse(await readFile(process.env.COTEST_TOPOLOGY_PATH!, "utf8"));
  const servers = topology.servers.filter((s: { coland: { service_id: string } }) => s.coland.service_id === station);
  expect(servers).toHaveLength(1);
  const script = fileURLToPath(new URL("../../../scripts/realm-business-footprint.py", import.meta.url));
  const args = [script, "--server", servers[0].name, "--realm", realm];
  if (candidate) args.push("--candidate-event", candidate);
  const { stdout } = await promisify(execFile)(requiredEnv("COTEST_PYTHON_EXECUTABLE"), args, { timeout: 45_000, maxBuffer: 1_048_576 });
  return JSON.parse(stdout) as Footprint;
}

async function rejectedWithoutEffects(bridge: ProvisioningBridge, runtime: string, realm: string, strand: string, station: string) {
  const event = await bridge.prepareAgentMessage({ runtimeId: runtime, realmId: realm, strandId: strand,
    text: "revoked owned source must not commit this original Agent intent" });
  expect(event).toMatch(/^ak:event:/);
  const before = await footprint(realm, station, event);
  expect(Object.values(before.candidate_absence!)).toEqual([0, 0, 0, 0, 0, 0]);
  const result = await bridge.submitAgentMessage(runtime, event);
  expect(result.eventId).toBe(event);
  expect(result.accepted).toBe(false);
  expect(result.registeredCode).toBe("capability_denied");
  // A typed HTTP refusal carries its original status; a registered wire
  // Rejected outcome carries its reason code rather than an invented status.
  if (result.httpStatus !== undefined) expect(result.httpStatus).toBe(403);
  const after = await footprint(realm, station, event);
  expect(after.tables).toEqual(before.tables);
  expect(Object.values(after.candidate_absence!)).toEqual([0, 0, 0, 0, 0, 0]);
}

async function provisionOwnedAgent(user: JointUserPage): Promise<string> {
  const page = user.page;
  await page.bringToFront();
  await user.completeRecoveryKeySetupIfPrompted(5_000);
  await user.gotoSettings();
  await page.locator(".rail-agents:visible").click();
  await expect(page.locator(".agent-admin")).toBeVisible();
  await page.locator(".agent-admin-create-open-button").click();
  await page.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill(`owned-member-${Date.now().toString(36)}`);
  const committed = page.waitForResponse(response => {
    const request = response.request();
    return response.status() === 200 && request.method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/agents"
      && request.postDataJSON()?.genesis_event?.event !== undefined;
  }, { timeout: 180_000 });
  await page.locator(".agent-admin-provision-button").click();
  // Retain only the public principal locator.
  const agent = (await (await committed).json()).agent_id;
  expect(typeof agent).toBe("string");
  expect(agent).toMatch(/^ak:did_core:/);
  return agent;
}

async function members(page: Page, realm: string, agent: string): Promise<Locator> {
  await page.goto(`/realms/${realm}/members`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".realm-members-panel")).toBeVisible({ timeout: 120_000 });
  await page.getByRole("button", { name: "My agents", exact: true }).click();
  return actorRow(page, ".member-self-agent-row", accountActorId(agent));
}

async function confirm(page: Page, panel: Locator, realm: string, account: unknown, agent: unknown, strand: string,
  expectedRejection?: "agent_requested_scope_commitment_invalid"): Promise<string> {
  await selectProductOptionByReference(panel.locator(".owned-agent-scope"), strand);
  await panel.getByRole("checkbox", { name: /^(发送消息|Send messages)$/ }).check();
  const published = page.waitForResponse(response => {
    const request = response.request();
    if (request.method() !== "POST" || new URL(response.url()).pathname !== "/_arkret/self/events") return false;
    return decodeIngressEvents(request.postData()).some(event => eventIsInRealm(event, realm) && event.kind === "ak.capability.grant");
  }, { timeout: 180_000 });
  await panel.locator(".owned-agent-confirm-authority").click();
  const response = await published;
  const event = decodeIngressEvents(response.request().postData()).find(event => event.kind === "ak.capability.grant")!;
  if (expectedRejection) {
    const body = await response.json();
    expect(response.status()).toBe(409);
    expect(wireErrCode(body)).toBe("failed_precondition");
    expect(body.reason_code).toBe(expectedRejection);
    expect(body.commit === undefined && body.commits === undefined).toBe(true);
    return retypeEventDerivedId(event.event_id!, "grant");
  }
  const refusal = response.ok() ? undefined : await response.json();
  expect(response.ok(), `owned grant ${response.status()} ${refusal?.reason_code ?? ""}`).toBe(true);
  expect(event.actor_id).toEqual({ kind: "account", account_id: account });
  const grant = event.payload!.grant as Record<string, unknown>;
  expect(grant.subject).toEqual({ kind: "account", account_id: agent });
  expect(grant.actions).toEqual(["ak.message.create"]);
  expect(grant.resources).toEqual([{ kind: "strand", realm_id: realm, strand_id: strand }]);
  const sources = grant.issuer_authority_refs as Array<Record<string, unknown>>;
  expect(sources).toHaveLength(1);
  expect(sources[0].kind).toBe("owned_agent");
  expect(sources[0].controller_account_id).toEqual(account);
  expect(sources[0].controller_join_event_id).toMatch(/^ak:event:/);
  expect(sources[0].agent_join_event_id).toMatch(/^ak:event:/);
  expect(sources[0].controller_join_event_id).not.toBe(sources[0].agent_join_event_id);
  const id = retypeEventDerivedId(event.event_id!, "grant");
  await expect(grantRow(panel, id))
    .toContainText("Active", { timeout: 180_000 });
  return id;
}

test("ordinary member explicitly grants, withdraws cold and confirms a new owned Agent source @fully-implemented @owned-agent-authority", async ({ jointRealm, request }) => {
  expect(coauthBaseUrl(), "canonical Coauth founding is required").toBeTruthy();
  expect(mockEmailBaseUrl(), "canonical founding verification delivery is required").toBeTruthy();
  const realm = jointRealm.realmId;
  const consent = await grantInviteConsentArkret(request, await jointRealm.bobPage.currentSessionGrant(), jointRealm.bob, jointRealm.alice.id);
  const delivery = await deliverInviteWithConsentGrant(request, {
    inviterId: jointRealm.alice.id, inviterToken: await jointRealm.alicePage.currentSessionGrant(), realmId: realm,
    inviteeId: jointRealm.bob.id, consentGrantRef: consent.eventRef,
    originServer: "server1", recipientServer: "server1",
  });
  expect(delivery.outcome.disclosed_outcome).toBe("delivered");
  await jointRealm.bobPage.acceptInvite(realm);
  const strand = await resolveDefaultStrandId(request, await jointRealm.alicePage.currentSessionGrant(), realm);
  // Only the underlying content action is granted to Bob. The dedicated owned
  // source must work even though ordinary grant/revoke/admin authority is denied.
  await grantCapabilityEventApi(request, await jointRealm.alicePage.currentSessionGrant(), {
    ownerId: jointRealm.alice.id, subjectId: jointRealm.bob.id,
    realmId: realm, actions: ["ak.message.create"],
  });
  const grantsUrl = new URL("/_arkret/self/authz/effective-grants/resolve", colandBaseUrl());
  const href = grantsUrl.toString();
  const grants = await request.post(href, {
    data: canonicalJson({ realm_id: realm }),
    headers: { ...authHeaders(await jointRealm.bobPage.currentSessionGrant(), "POST", href), "content-type": "application/json" },
  });
  expect(grants.status()).toBe(200);
  const actions = new Set(((await grants.json()) as { grants: Array<{ grant: { actions: string[] } }> })
    .grants.flatMap((row) => row.grant.actions));
  for (const action of ["ak.capability.grant", "ak.capability.revoke", "ak.realm.admin"]) {
    expect(actions.has(action)).toBe(false);
  }
  await jointRealm.bobPage.sendTimelineMessage(realm, "ordinary controller content before Agent confirmation");
  const bob = jointRealm.bobPage.page;
  const agentId = await provisionOwnedAgent(jointRealm.bobPage);
  const row = await members(bob, realm, agentId);
  await bob.locator(".open-add-realm-agent-modal-button").click();
  const available = actorRow(bob.locator(".add-realm-agent-modal"), ".member-self-agent-row", accountActorId(agentId));
  await expect(available).toBeVisible({ timeout: 120_000 });
  await available.locator(".member-agent-add-to-realm").click();
  await expect(row).toBeVisible({ timeout: 180_000 });
  const panel = ownedAgentAuthorityCard(row);
  await expect(panel).toBeVisible({ timeout: 180_000 });
  // The roster row already existed before Add. Re-read the two accepted join
  // generations through the normal control before asserting confirmation UI.
  await expect(async () => {
    const confirmButton = panel.locator(".owned-agent-confirm-authority");
    if (!await confirmButton.isVisible()) {
      const refresh = panel.getByRole("button", { name: /^(刷新当前权限与管理限制|Refresh permissions and management restrictions)$/ });
      if (await refresh.isEnabled()) await refresh.click();
    }
    await expect(confirmButton).toBeVisible({ timeout: 1_000 });
  }).toPass({ timeout: 120_000, intervals: [1_000, 2_000, 5_000] }).catch(async error => {
    const status = await panel.locator(".write-status").textContent().catch(() => null);
    const safeStatus = status && !/Bearer|eyJ[A-Za-z0-9_-]{20}|recovery.key|private.key/i.test(status)
      ? status.slice(0, 1_000) : "status unavailable";
    await test.info().attach("owned-agent-authority-join-status", {
      body: Buffer.from(JSON.stringify({ status: safeStatus })), contentType: "application/json",
    });
    throw error;
  });
  await expect(panel.locator(".owned-agent-confirm-authority")).toBeDisabled();
  await expect(panel.getByRole("checkbox", { name: /^(发送消息|Send messages)$/ })).not.toBeChecked();
  const agentAccount = { principal_id: agentId, station_id: jointRealm.bobSession.accountId.station_id };
  const beforeUnqualified = await footprint(realm, jointRealm.bobSession.accountId.station_id);
  const unqualified = await confirm(bob, panel, realm, jointRealm.bobSession.accountId, agentAccount, strand,
    "agent_requested_scope_commitment_invalid");
  expect((await footprint(realm, jointRealm.bobSession.accountId.station_id)).tables).toEqual(beforeUnqualified.tables);
  await expect(grantRow(panel, unqualified)).toHaveCount(0);
  await row.locator(".member-agent-interaction-mode").getByRole("button", { name: /^(公开|Public)$/ }).click();
  const reply = row.getByRole("switch", { name: /^(Reply as agent|以 Agent 身份回复)$/ });
  if (await reply.getAttribute("aria-checked") !== "true") await reply.click();
  await expect(reply).toHaveAttribute("aria-checked", "true", { timeout: 120_000 });
  const bridge = ProvisioningBridge.start();
  try {
    const session = jointRealm.bobSession;
    const runtime = await bridge.pairAgentRuntime({
      endpoints: { colandBaseUrl: colandBaseUrl(), coauthBaseUrl: coauthBaseUrl()! },
      controllerAccountId: session.accountId, controllerGrant: await jointRealm.bobPage.currentSessionGrant(),
      controllerIssuerId: session.grantIssuerId,
      controllerHolderSeed: session.dpopSeedB64url, controllerEventSeed: session.eventSigningSeedB64url,
      controllerVerificationMethod: `${session.user.did}#${session.user.deviceId}`,
      agentId, strandId: strand,
    });
    expect(runtime.authorizationEventId).toMatch(/^ak:event:/);
    // Current pairing custody proves the private immutable ceiling, but is
    // neither a content grant nor the ordinary member's explicit confirmation.
    await rejectedWithoutEffects(bridge, runtime.runtimeId, realm, strand, session.accountId.station_id);
    const qualifiedPanel = ownedAgentAuthorityCard(await members(bob, realm, agentId));
    const first = await confirm(bob, qualifiedPanel, realm, session.accountId, agentAccount, strand);
    await expect(grantRow(qualifiedPanel, first)).toContainText(/本地授权预判未知|Local check inconclusive/, { timeout: 120_000 });
    // Exercise the authoritative path with the Agent's signed message and exact read-back.
    await bridge.issueAgentContentSession(runtime.runtimeId);
    const authored = await bridge.prepareAgentMessage({ runtimeId: runtime.runtimeId, realmId: realm, strandId: strand,
      text: "real Agent signs and commits using the explicitly confirmed narrow owned source" });
    const accepted = await bridge.submitAgentMessage(runtime.runtimeId, authored);
    expect(accepted.accepted).toBe(true);
    expect(accepted.eventId).toBe(authored);
    expect(accepted.commitId).toMatch(/^ak:stream_commit:/);
    await bob.reload({ waitUntil: "domcontentloaded" });
    await members(bob, realm, agentId);
    const ledger = bob.locator(".owned-agent-withdrawal-ledger");
    const retained = grantRow(ledger, first, true);
    await expect(retained).toContainText("Active", { timeout: 120_000 });
    await retained.locator(".owned-agent-withdraw-retained").click();
    await expect(retained).toContainText("Revoked", { timeout: 180_000 });
    await expect(retained.locator(".owned-agent-withdraw-retained")).toHaveCount(0);
    await rejectedWithoutEffects(bridge, runtime.runtimeId, realm, strand, session.accountId.station_id);
    const currentPanel = ownedAgentAuthorityCard(await members(bob, realm, agentId));
    await expect(currentPanel.locator(".owned-agent-confirm-authority")).toBeDisabled();
    const second = await confirm(bob, currentPanel, realm, jointRealm.bobSession.accountId, agentAccount, strand);
    expect(second).not.toBe(first);
    await expect(grantRow(currentPanel, first)).toContainText("Revoked");
    await expect(grantRow(currentPanel, second)).toContainText("Active");
    await bridge.issueAgentContentSession(runtime.runtimeId);
    const renewed = await bridge.prepareAgentMessage({ runtimeId: runtime.runtimeId, realmId: realm, strandId: strand,
      text: "new explicit owned confirmation authorizes a new Agent message" });
    expect((await bridge.submitAgentMessage(runtime.runtimeId, renewed)).accepted).toBe(true);
    // Departure must not hide the dedicated original-issuer withdrawal, even
    // though the ordinary snapshot/Agent roster read gate now refuses access.
    await jointRealm.bobPage.dismissPassiveBlockingPrompts();
    await bob.locator(".members-admin-menu").getByRole("button", { name: "Members", exact: true }).click();
    await expect(bob.locator(".member-row-leave-button")).toHaveCount(1);
    // members() performs a document navigation. Let the original leave
    // retire from the durable writer before destroying its browser owner.
    const [leaveResponse] = await Promise.all([
      bob.waitForResponse(response => response.request().method() === "POST"
        && new URL(response.url()).pathname === "/_arkret/self/events"
        && decodeIngressEvents(response.request().postData()).some(event => event.kind === "ak.member.state"
          && eventIsInRealm(event, realm) && event.payload?.membership === "leave"), { timeout: 120_000 }),
      bob.locator(".member-row-leave-button").click(),
    ]);
    const leave = decodeIngressEvents(leaveResponse.request().postData()).find(event =>
      event.kind === "ak.member.state" && eventIsInRealm(event, realm) && event.payload?.membership === "leave")!;
    expect(leave.actor_id).toEqual({ kind: "account", account_id: jointRealm.bobSession.accountId });
    expect(leave.payload?.member_actor_id).toEqual(leave.actor_id);
    expect(leaveResponse.status()).toBe(200);
    assertAuthoritySubmitOutcome(await leaveResponse.json(), leave, "controller self-departure");
    await expect(bob.locator(".realm-members-panel .member-command-status"))
      .toContainText(`left ${realm}; local cache cleared`, { timeout: 120_000 });
    await members(bob, realm, agentId);
    const departed = grantRow(bob.locator(".owned-agent-withdrawal-ledger"), second, true);
    await expect(departed).toContainText("Active", { timeout: 120_000 });
    const withdrawalPath = "**/_arkret/self/events";
    let originalWithdrawal: string | undefined;
    let forwardedWithdrawals = 0;
    const loseWithdrawalResponse = async (route: Route) => {
      const events = decodeIngressEvents(route.request().postData());
      const event = events.find(value => value.kind === "ak.capability.revoke" && eventIsInRealm(value, realm)
        && value.payload?.grant_id === second);
      if (!event) { await route.continue(); return; }
      const body = canonicalJson(route.request().postDataJSON());
      if (originalWithdrawal !== undefined) {
        expect(body === originalWithdrawal, "withdrawal retries retain the complete signed original").toBe(true);
        await route.abort("failed");
        return;
      }
      originalWithdrawal = body;
      // Commit once at the actual Station, then lose every browser response.
      // Only an independent original-issuer exact current may confirm revoke.
      const actual = await route.fetch({ timeout: 180_000, maxRedirects: 0, maxRetries: 0 });
      if (actual.status() !== 200) {
        const problem = await actual.json().catch(() => null) as Record<string, unknown> | null;
        const safe: Record<string, string | number> = { status: actual.status() };
        for (const key of ["code", "type", "title", "detail", "message"]) {
          const value = problem?.[key];
          if (typeof value === "string") {
            safe[key] = value
              .replace(/(?:Bearer|DPoP)\s+\S+|eyJ[A-Za-z0-9_.-]{20,}/g, "[redacted-credential]")
              .slice(0, 512);
          }
        }
        await test.info().attach("departed-controller-withdrawal-refusal", {
          body: Buffer.from(JSON.stringify(safe)), contentType: "application/json",
        });
      }
      expect(actual.status()).toBe(200);
      assertAuthoritySubmitOutcome(await actual.json(), event, "departed controller withdrawal");
      forwardedWithdrawals += 1;
      await route.abort("failed");
    };
    await bob.route(withdrawalPath, loseWithdrawalResponse);
    try {
      await departed.locator(".owned-agent-withdraw-retained").click();
      await expect.poll(() => forwardedWithdrawals, {
        message: "original controller withdrawal reached the Station and committed once",
        timeout: 180_000,
      }).toBe(1);
      await expect(departed).toContainText("Revoked", { timeout: 180_000 });
      await expect(departed.locator(".owned-agent-withdraw-retained")).toHaveCount(0);
      expect(forwardedWithdrawals).toBe(1);
    } finally {
      await bob.unroute(withdrawalPath, loseWithdrawalResponse);
    }
    await rejectedWithoutEffects(bridge, runtime.runtimeId, realm, strand, session.accountId.station_id);
  } finally {
    await bridge.dispose();
  }
});

// Configuration acceptance is separate from business effectiveness. These
// scenarios use the mounted administrator editor and its original SDK author;
// the signed HTTP negatives below retain the same registered Event contract.
const managementOperations = ["join", "authorize", "execute", "read", "deliver", "publish", "serve"] as const;

async function policyEditor(user: JointUserPage, realm: string): Promise<Locator> {
  await user.page.bringToFront();
  await user.gotoRealmAdminSection(realm, "access");
  await user.dismissPassiveBlockingPrompts(false);
  const editor = user.page.locator(".realm-settings-content .event.content-card").filter({
    has: user.page.getByRole("heading", { name: "Agent management Policy", exact: true }),
  });
  await expect(editor).toBeVisible({ timeout: 120_000 });
  return editor;
}

async function loadPolicyEditor(user: JointUserPage, realm: string, id?: string): Promise<Locator> {
  const editor = await policyEditor(user, realm);
  if (id) await editor.getByLabel("Exact Policy id", { exact: true }).fill(id);
  await editor.locator(".agent-policy-read-current").click();
  await expect(editor.locator(".write-status"))
    .toContainText(/Accepted current|Authoritative never_written/, { timeout: 120_000 });
  // A backup reminder can arrive while the authoritative read is in flight.
  await user.dismissPassiveBlockingPrompts(false);
  return editor;
}

async function chooseManagementOperations(rule: Locator, operations: readonly string[]) {
  for (const operation of managementOperations) {
    await rule.getByRole("checkbox", { name: operation, exact: true }).setChecked(operations.includes(operation));
  }
}

async function exactPolicy(request: APIRequestContext, user: JointUserPage, realm: string, id: string) {
  const url = `${colandBaseUrl()}/_arkret/self/current-state/exact`;
  const response = await request.post(url, {
    headers: { ...authHeaders(await user.currentSessionGrant(), "POST", url), "content-type": "application/json" },
    data: canonicalJson({ stream_ref: { kind: "realm", realm_id: realm }, selector: { kind: "policy", policy_id: id } }),
  });
  expect(response.status(), "exact administrator Policy read").toBe(200);
  const result = await response.json() as Record<string, any>;
  expect(result.effective_stream_head.stream_ref).toEqual({ kind: "realm", realm_id: realm });
  expect(result.status).toBe("present");
  expect(result.current_state.selector).toEqual({ kind: "policy", policy_id: id });
  // current_policy projects the ID into the selector and omits the schema.
  expect(result.current_state.value).not.toHaveProperty("id");
  expect(result.current_state.value).not.toHaveProperty("schema");
  const document = { schema: "ak.schema.policy.v1", id: result.current_state.selector.policy_id, ...result.current_state.value };
  return Object.assign(result, { document });
}

async function savePolicyEditor(user: JointUserPage, editor: Locator, realm: string) {
  const id = await editor.getByLabel("Exact Policy id", { exact: true }).inputValue();
  const response = user.page.waitForResponse(response => {
    if (response.request().method() !== "POST" || new URL(response.url()).pathname !== "/_arkret/self/events") return false;
    return decodeIngressEvents(response.request().postData()).some(event =>
      event.kind === "ak.policy.set" && eventIsInRealm(event, realm) && event.payload?.policy_id === id);
  }, { timeout: 180_000 });
  await expect(editor.locator(".agent-policy-save")).toBeEnabled();
  await editor.locator(".agent-policy-save").click();
  const observed = await response;
  const outcome = await observed.json() as Record<string, any>;
  // Never stringify a surprising signed Commit or whole outcome as diagnostics.
  expect(observed.status(), `Policy ${String(outcome.status)} ${String(outcome.reason_code ?? outcome.code ?? "")}`).toBe(200);
  expect(outcome.status).toBe("committed");
  const event = decodeIngressEvents(observed.request().postData()).find(event => event.payload?.policy_id === id)!;
  expect(typeof event.producer_proof === "object").toBe(true);
  expect(outcome.commit?.event_id).toBe(event.event_id);
  await expect(editor.locator(".write-status"))
    .toContainText("Policy committed and exact current confirmed", { timeout: 180_000 });
  return { event, outcome };
}

async function assertPolicyCurrent(request: APIRequestContext, user: JointUserPage, realm: string,
  write: Awaited<ReturnType<typeof savePolicyEditor>>) {
  const current = await exactPolicy(request, user, realm, String(write.event.payload!.policy_id));
  expect(canonicalJson(current.document) === canonicalJson(write.event.payload!.value), "whole accepted Policy value").toBe(true);
  expect(current.current_state.revision.commit_id).toBe(write.outcome.commit.commit_id);
  expect(current.current_state.revision.stream_position).toBe(write.outcome.commit.stream_position);
  expect(canonicalJson(current.effective_stream_head.stream_ref) === canonicalJson(write.event.scope_ref)).toBe(true);
  return current;
}

test("administrator configures all Realm operations with exact current CAS through normal UI @agent-policy-admin", async ({ jointRealm, request }) => {
  const realm = jointRealm.realmId;
  const user = jointRealm.alicePage;
  let editor = await loadPolicyEditor(user, realm);
  const id = await editor.getByLabel("Exact Policy id", { exact: true }).inputValue();
  let previous: string | null = null;
  for (const operation of managementOperations) {
    const rule = editor.locator(".agent-policy-rules > .event");
    await chooseManagementOperations(rule, [operation]);
    await selectProductOptionByLabel(rule.getByLabel("Effect", { exact: true }), "deny");
    const write = await savePolicyEditor(user, editor, realm);
    expect(write.event.payload!.expected_commit_id, "exact nullable CAS predecessor").toBe(previous);
    expect((write.event.payload!.value as any).rules[0].agent_operations).toEqual([operation]);
    expect((write.event.payload!.value as any).policy_kind).toBe("agent");
    const current = await assertPolicyCurrent(request, jointRealm.alicePage, realm, write);
    previous = current.current_state.revision.commit_id;
    // A reload must re-read accepted exact current, not reuse the form as proof.
    await user.page.reload({ waitUntil: "domcontentloaded" });
    editor = await loadPolicyEditor(user, realm, id);
    await expect(editor.locator(".agent-policy-rules > .event").getByRole("checkbox", { name: operation, exact: true })).toBeChecked();
  }
});

test("administrator Policy stale CAS and ordinary member edits refuse without effects through normal UI and HTTP @agent-policy-admin", async ({ jointRealm, browser, request }) => {
  const realm = jointRealm.realmId;
  const user = jointRealm.alicePage;
  const editor = await loadPolicyEditor(user, realm);
  const id = await editor.getByLabel("Exact Policy id", { exact: true }).inputValue();
  const sibling = await openDpopUserPageFromSession(browser, jointRealm.aliceSession, { prepareMlsDevice: false });
  expect(Boolean(sibling)).toBe(true);
  // Metadata-only Policy editing does not require opening encrypted history.
  // Handle its optional restore prompt through the product's real Not now action,
  // including a prompt that mounts after the editor's initial readiness check.
  const unlockPrompt = sibling!.page.page.getByRole("dialog", { name: "Restore encryption keys", exact: true });
  await sibling!.page.page.addLocatorHandler(unlockPrompt, async () => {
    await unlockPrompt.getByRole("button", { name: "Not now", exact: true }).click();
  });
  let releaseStale!: () => void;
  const staleHold = new Promise<void>(resolve => { releaseStale = resolve; });
  let originalStale: string | undefined;
  const stalePage = sibling!.page.page;
  const stalePattern = (url: URL) => url.pathname === "/_arkret/self/events";
  await stalePage.route(stalePattern, async route => {
    if (route.request().method() !== "POST") return route.continue();
    const events = decodeIngressEvents(route.request().postData());
    const policy = events.find(event => event.kind === "ak.policy.set"
      && eventIsInRealm(event, realm) && event.payload?.policy_id === id);
    if (!policy) { await route.continue(); return; }
    expect(policy.payload?.expected_commit_id).toBeNull();
    const raw = route.request().postData()!;
    if (originalStale === undefined) originalStale = raw;
    expect(raw === originalStale, "the delayed candidate keeps every original signed request byte").toBe(true);
    await staleHold;
    await route.continue();
  });
  try {
    const initialRead = stalePage.waitForResponse(response => {
      if (response.request().method() !== "POST"
          || new URL(response.url()).pathname !== "/_arkret/self/current-state/exact") return false;
      const read = response.request().postDataJSON();
      return read.stream_ref?.realm_id === realm && read.selector?.policy_id === id;
    }, { timeout: 120_000 });
    const staleEditor = await loadPolicyEditor(sibling!.page, realm, id);
    // The cold sibling's exact read can finish before Account sync has
    // installed its first authoring baseline. Keep this null CAS draft.
    const baseline = await (await initialRead).json();
    expect(baseline.status).toBe("never_written");
    await waitForDurableCurrentCut(stalePage, baseline.effective_stream_head);
    await expect(staleEditor.getByLabel("Exact Policy id", { exact: true })).toHaveValue(id);
    await expect(staleEditor.locator(".write-status")).toContainText("Authoritative never_written");
    await selectProductOptionByLabel(staleEditor.locator(".agent-policy-rules > .event").getByLabel("Effect", { exact: true }), "allow");
    const save = staleEditor.locator(".agent-policy-save");
    await expect(save).toBeEnabled();
    await save.click();
    // Prove that the sibling has already authored and dispatched the original
    // null CAS before the competing save. Its response cannot arrive while
    // the route is held, so observe the response only when releasing it.
    await expect.poll(async () => {
      if (originalStale !== undefined) return "held";
      const status = await staleEditor.locator(".write-status").innerText();
      return status.startsWith("Authoritative never_written") ? "awaiting dispatch"
        : status.startsWith("No pending signed submission") ? "authoring failed"
        : status.startsWith("Final outcome remains unknown") ? "submission unresolved"
        : "editor status changed before dispatch";
    }, {
      timeout: 120_000, message: "the signed stale Policy must reach the held route",
    }).toBe("held");
    await user.page.bringToFront();
    const first = await savePolicyEditor(user, editor, realm);
    expect(first.event.payload?.expected_commit_id).toBeNull();
    const accepted = await assertPolicyCurrent(request, user, realm, first);
    const before = await footprint(realm, jointRealm.aliceSession.accountId.station_id);
    await stalePage.bringToFront();
    const staleResponse = stalePage.waitForResponse(response =>
      response.request().method() === "POST" && stalePattern(new URL(response.url()))
      && response.request().postData() === originalStale, { timeout: 180_000 });
    releaseStale();
    const refusal = await staleResponse;
    const body = await refusal.json();
    expect(refusal.status(), "stale null revision must not overwrite the accepted Policy").toBe(409);
    expect(wireErrCode(body) ?? body.reason_code).toBe("failed_precondition");
    expect(body.commit === undefined && body.commits === undefined).toBe(true);
    await expect(staleEditor.locator(".write-status")).toContainText("The original Policy was rejected", { timeout: 120_000 });
    expect(canonicalJson((await footprint(realm, jointRealm.aliceSession.accountId.station_id)).tables) === canonicalJson(before.tables)).toBe(true);
    const unchanged = await exactPolicy(request, jointRealm.alicePage, realm, id);
    expect(canonicalJson(unchanged.current_state) === canonicalJson(accepted.current_state)).toBe(true);
  } finally {
    releaseStale();
    await sibling!.page.page.removeLocatorHandler(unlockPrompt);
    await sibling!.page.page.unrouteAll({ behavior: "wait" });
    await sibling!.page.close();
  }

  const consent = await grantInviteConsentArkret(request, await jointRealm.bobPage.currentSessionGrant(), jointRealm.bob, jointRealm.alice.id);
  const delivery = await deliverInviteWithConsentGrant(request, {
    inviterId: jointRealm.alice.id, inviterToken: await jointRealm.alicePage.currentSessionGrant(), realmId: realm,
    inviteeId: jointRealm.bob.id, consentGrantRef: consent.eventRef, originServer: "server1", recipientServer: "server1",
  });
  expect(delivery.outcome.disclosed_outcome).toBe("delivered");
  await jointRealm.bobPage.acceptInvite(realm);
  const memberEditor = await policyEditor(jointRealm.bobPage, realm);
  await memberEditor.getByLabel("Exact Policy id", { exact: true }).fill(id);
  const read = jointRealm.bobPage.page.waitForResponse(response => response.request().method() === "POST"
    && new URL(response.url()).pathname === "/_arkret/self/current-state/exact"
    && response.request().postDataJSON()?.selector?.policy_id === id);
  await memberEditor.locator(".agent-policy-read-current").click();
  expect((await read).status()).toBe(404);
  await expect(memberEditor.locator(".write-status")).toContainText("creation remains blocked", { timeout: 120_000 });
  await expect(memberEditor.locator(".agent-policy-save")).toBeDisabled();
  const accepted = await exactPolicy(request, jointRealm.alicePage, realm, id);
  const event = signedEventEnvelope({ actorId: jointRealm.bob.id, realmId: realm, kind: "ak.policy.set",
    payload: { policy_id: id, expected_commit_id: accepted.current_state.revision.commit_id, value: accepted.document } });
  const before = await footprint(realm, jointRealm.bobSession.accountId.station_id, String(event.event_id));
  const refusal = await rawSubmitSignedEventApi(request, await jointRealm.bobPage.currentSessionGrant(), event);
  const body = await refusal.json();
  expect(refusal.status(), "membership does not authorize administrator Policy writes").toBe(403);
  expect(wireErrCode(body) ?? body.reason_code).toBe("capability_denied");
  expect(body.commit === undefined && body.commits === undefined).toBe(true);
  const after = await footprint(realm, jointRealm.bobSession.accountId.station_id, String(event.event_id));
  expect(canonicalJson(after) === canonicalJson(before), "rejected Policy has no Event/Commit/current/quota/delivery effects").toBe(true);
});

test("normal administrator default denial admits an exact controller exception @agent-policy-admin", async ({ jointRealm, request }) => {
  const realm = jointRealm.realmId;
  const user = jointRealm.alicePage;
  const consent = await grantInviteConsentArkret(request, await jointRealm.bobPage.currentSessionGrant(), jointRealm.bob, jointRealm.alice.id);
  const delivery = await deliverInviteWithConsentGrant(request, { inviterId: jointRealm.alice.id, inviterToken: await jointRealm.alicePage.currentSessionGrant(),
    realmId: realm, inviteeId: jointRealm.bob.id, consentGrantRef: consent.eventRef, originServer: "server1", recipientServer: "server1" });
  expect(delivery.outcome.disclosed_outcome).toBe("delivered");
  await jointRealm.bobPage.acceptInvite(realm);
  // Discover the real accepted Realm root through the original signed grant helper.
  await grantCapabilityEventApi(request, await jointRealm.alicePage.currentSessionGrant(), { ownerId: jointRealm.alice.id, realmId: realm,
    subjectId: jointRealm.bob.id, actions: ["ak.message.create"] });
  const agent = await provisionOwnedAgent(user);
  let editor = await loadPolicyEditor(user, realm);
  const id = await editor.getByLabel("Exact Policy id", { exact: true }).inputValue();
  await selectProductOptionByLabel(editor.getByLabel("Default effect", { exact: true }), "deny");
  let rule = editor.locator(".agent-policy-rules > .event");
  await chooseManagementOperations(rule, ["join"]);
  await selectProductOptionByLabel(rule.getByLabel("Effect", { exact: true }), "allow");
  await selectProductOptionByLabel(rule.getByLabel("Agent selector", { exact: true }), "controller");
  await rule.getByLabel("Complete Account: principal_id", { exact: true }).fill(jointRealm.aliceSession.accountId.principal_id);
  await rule.getByLabel("Complete Account: station_id", { exact: true }).fill(jointRealm.aliceSession.accountId.station_id);
  await assertPolicyCurrent(request, jointRealm.alicePage, realm, await savePolicyEditor(user, editor, realm));
  await members(user.page, realm, agent);
  await user.page.locator(".open-add-realm-agent-modal-button").click();
  const available = actorRow(user.page.locator(".add-realm-agent-modal"), ".member-self-agent-row", accountActorId(agent));
  await expect(available).toBeVisible({ timeout: 120_000 });
  const joining = user.page.waitForResponse(response => response.request().method() === "POST"
    && new URL(response.url()).pathname === "/_arkret/self/events"
    && decodeIngressEvents(response.request().postData()).some(event => event.kind === "ak.member.state"
      && canonicalJson(event.payload?.member_actor_id) === canonicalJson({ kind: "account", account_id: {
        principal_id: agent, station_id: jointRealm.aliceSession.accountId.station_id } })));
  await available.locator(".member-agent-add-to-realm").click();
  expect((await joining).status()).toBe(200);
  await expect(actorRow(user.page, ".member-self-agent-row", accountActorId(agent))).toBeVisible({ timeout: 120_000 });

  const other = await provisionOwnedAgent(jointRealm.bobPage);
  await members(jointRealm.bobPage.page, realm, other);
  await jointRealm.bobPage.page.locator(".open-add-realm-agent-modal-button").click();
  const denied = actorRow(jointRealm.bobPage.page.locator(".add-realm-agent-modal"), ".member-self-agent-row", accountActorId(other));
  await expect(denied).toBeVisible({ timeout: 120_000 });
  const beforeJoin = await footprint(realm, jointRealm.bobSession.accountId.station_id);
  const refusing = jointRealm.bobPage.page.waitForResponse(response => response.request().method() === "POST"
    && new URL(response.url()).pathname === "/_arkret/self/events"
    && decodeIngressEvents(response.request().postData()).some(event => event.kind === "ak.member.state"
      && (event.payload?.member_actor_id as any)?.account_id?.principal_id === other));
  await denied.locator(".member-agent-add-to-realm").click();
  const rejection = await refusing;
  const rejectionBody = await rejection.json();
  expect(rejection.status()).toBe(403);
  expect(wireErrCode(rejectionBody) ?? rejectionBody.reason_code).toBe("capability_denied");
  expect(rejectionBody.commit === undefined && rejectionBody.commits === undefined).toBe(true);
  expect(canonicalJson((await footprint(realm, jointRealm.bobSession.accountId.station_id)).tables) === canonicalJson(beforeJoin.tables)).toBe(true);

  editor = await loadPolicyEditor(user, realm, id);
  await selectProductOptionByLabel(editor.getByLabel("Default effect", { exact: true }), "allow");
  rule = editor.locator(".agent-policy-rules > .event");
  await chooseManagementOperations(rule, ["authorize"]);
  await selectProductOptionByLabel(rule.getByLabel("Effect", { exact: true }), "deny");
  await savePolicyEditor(user, editor, realm);
  // Grant admission consumes the accepted immutable provision/key custody.
  // Establish it before testing the parent authorize policy, then keep the
  // runtime offline so no Agent action can manufacture this admin authority.
  const custody = ProvisioningBridge.start();
  try {
    const session = jointRealm.aliceSession;
    await custody.pairAgentRuntime({
      endpoints: { colandBaseUrl: colandBaseUrl(), coauthBaseUrl: coauthBaseUrl()! },
      controllerAccountId: session.accountId, controllerGrant: await jointRealm.alicePage.currentSessionGrant(),
      controllerIssuerId: session.grantIssuerId,
      controllerHolderSeed: session.dpopSeedB64url, controllerEventSeed: session.eventSigningSeedB64url,
      controllerVerificationMethod: `${session.user.did}#${session.user.deviceId}`,
      agentId: agent,
      strandId: await resolveDefaultStrandId(request, await jointRealm.alicePage.currentSessionGrant(), realm),
    });
  } finally { await custody.dispose(); }
  const built = buildCapabilityGrantEnvelope({ ownerId: jointRealm.alice.id, realmId: realm, subjectId: agent,
    subjectStationId: jointRealm.aliceSession.accountId.station_id, actions: ["ak.message.create"] });
  refreshEventEnvelopeProof(built.envelope);
  const before = await footprint(realm, jointRealm.aliceSession.accountId.station_id, String(built.envelope.event_id));
  const parentDenied = await rawSubmitSignedEventApi(request, await jointRealm.alicePage.currentSessionGrant(), built.envelope);
  const body = await parentDenied.json();
  expect(parentDenied.status(), "Realm policy denies authorize").toBe(403);
  expect(wireErrCode(body) ?? body.reason_code).toBe("capability_denied");
  expect(body.commit === undefined && body.commits === undefined).toBe(true);
  expect(canonicalJson(await footprint(realm, jointRealm.aliceSession.accountId.station_id, String(built.envelope.event_id))) === canonicalJson(before)).toBe(true);
  editor = await loadPolicyEditor(user, realm, id);
  await selectProductOptionByLabel(editor.locator(".agent-policy-rules > .event").getByLabel("Effect", { exact: true }), "allow");
  await savePolicyEditor(user, editor, realm);
  const accepted = await rawSubmitSignedEventApi(request, await jointRealm.alicePage.currentSessionGrant(), built.envelope);
  expect(accepted.status(), "removing the parent denial admits the same narrow original grant").toBe(200);
  const outcome = await accepted.json();
  expect(outcome.status).toBe("committed");
  expect(outcome.commit?.event_id).toBe(built.envelope.event_id);
});

test("administrator freezes join and publish approval requirements at a Policy revision @agent-policy-admin", async ({ jointRealm, request }) => {
  const realm = jointRealm.realmId;
  const station = jointRealm.bobSession.accountId.station_id;
  const consent = await grantInviteConsentArkret(request, await jointRealm.bobPage.currentSessionGrant(), jointRealm.bob, jointRealm.alice.id);
  const delivery = await deliverInviteWithConsentGrant(request, { inviterId: jointRealm.alice.id,
    inviterToken: await jointRealm.alicePage.currentSessionGrant(), realmId: realm, inviteeId: jointRealm.bob.id,
    consentGrantRef: consent.eventRef, originServer: "server1", recipientServer: "server1" });
  expect(delivery.outcome.disclosed_outcome).toBe("delivered");
  await jointRealm.bobPage.acceptInvite(realm);
  const editor = await loadPolicyEditor(jointRealm.alicePage, realm);
  await selectProductOptionByLabel(editor.getByLabel("Default effect", { exact: true }), "allow");
  const rule = editor.locator(".agent-policy-rules > .event");
  await chooseManagementOperations(rule, ["join", "publish"]);
  await selectProductOptionByLabel(rule.getByLabel("Agent selector", { exact: true }), "controller");
  await rule.getByLabel("Complete Account: principal_id", { exact: true }).fill(jointRealm.bobSession.accountId.principal_id);
  await rule.getByLabel("Complete Account: station_id", { exact: true }).fill(station);
  await selectProductOptionByLabel(rule.getByLabel("Effect", { exact: true }), "require_review");
  await rule.getByLabel("Approvers (array of 1–8 complete Account ActorIds)", { exact: true }).fill(canonicalJson([
    { kind: "account", account_id: jointRealm.aliceSession.accountId },
  ]));
  await rule.getByLabel("Minimum approver count", { exact: true }).fill("1");
  await rule.getByLabel("Approval lifetime seconds (1–86400)", { exact: true }).fill("3600");
  const current = await assertPolicyCurrent(request, jointRealm.alicePage, realm,
    await savePolicyEditor(jointRealm.alicePage, editor, realm));
  expect(current.document.rules).toHaveLength(1);
  expect(current.document.rules[0]).toMatchObject({
    effect: "require_review",
    review_requirement: {
      approver_actor_ids: [{ kind: "account", account_id: jointRealm.aliceSession.accountId }],
      min_approver_count: 1,
      max_age_ms: 3_600_000,
    },
  });
});
