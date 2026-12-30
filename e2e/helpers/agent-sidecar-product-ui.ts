import { privateControlAttempt, privateLiveFilter, verifyInitialReplyGrant, type PrivateReplyTarget } from "./private-reply-evidence";
import { accountActorId, canonicalJson, retypeEventDerivedId } from "./coland-api";
import { selectProductOptionByLabel, selectProductOptionByReference } from "./product-select";
import { boardSwitcher, openBoardOptions, openNewBoard, addBoardList, prepareBoardTitle, submitBoardCardDraft } from "./kanban-product-ui";
import { accountRow, actorRow, ownedAgentAuthorityCard } from "./product-locators";
import type { JointUserPage } from "./users";
import { enterSecretText } from "./secret-input";
// Shared product UI actions; no session or protocol outcome is injected.
import { expect, test, type Page, type Route, type Request, type TestInfo, type Locator } from './arkret-test';
import { assertAuthoritySubmitOutcome, sdkEventDerivedIds, wireErrCode } from './coland-api';
import { eventIsInRealm, decodeIngressEvents, type IngressEvent as SubmittedEvent } from './event-ingress';
import type { SidecarEnsureResponseBody, AccountId, ActorId } from './generated/spec-wire-objects';
export type PairingHandle={agentId:string;pairingRequestId:string;pairingCode:string};
export const PRIVATE_COMPOSER_SCOPE_LABEL = "Private · You and your authorized agents";
const AGENT_LIST_PATH='/_arkret/self/agents';
const EVENTS_SUBMIT_PATH='/_arkret/self/events';
const isEventsSubmit=({pathname}:URL)=>pathname===EVENTS_SUBMIT_PATH;
const eventSubmissions=(data:string|null)=>decodeIngressEvents(data,{context:'Agent product UI ingress'});


export async function openSavfoxArkretChannel(
  savfox: Page,
  savfoxBaseUrl: string,
  savfoxToken: string,
): Promise<void> {
  await savfox.goto(`${savfoxBaseUrl}/channels`, { waitUntil: "domcontentloaded" });
  const tokenInput = savfox.getByLabel("Gateway token", { exact: true });
  const add = savfox.getByRole("button", { name: "+ Add Channel", exact: true });
  await expect(tokenInput.or(add)).toBeVisible({ timeout: 30_000 });
  if (await tokenInput.isVisible()) {
    await tokenInput.fill(savfoxToken);
    const connect = savfox.getByRole("button", { name: "Connect", exact: true });
    await expect(connect).toBeEnabled({ timeout: 30_000 });
    await connect.click();
  }
  await expect(add).toBeVisible({ timeout: 30_000 });
  const empty = savfox.locator(".channels-empty");
  const instance = savfox.locator(".channels-card").filter({
    has: savfox.locator(".channels-card__config-id").filter({ hasText: /^arkret-/ }),
  });
  await expect(empty.or(instance)).toBeVisible({ timeout: 30_000 });
  const fresh = await empty.isVisible();
  if (fresh) {
    await add.click();
  } else {
    await instance.getByRole("button", { name: "Channel actions", exact: true }).click();
    await savfox.getByRole("menu", { name: "Channel actions", exact: true })
      .getByRole("menuitem", { name: "Configure", exact: true }).click();
    await expect(savfox).toHaveURL(url => /^\/channels\/edit\/arkret-.+/.test(url.pathname));
  }
  await expect(savfox.getByRole("heading", { name: "Configure channel", exact: true }))
    .toBeVisible({ timeout: 30_000 });
  if (fresh) {
    await selectProductOptionByLabel(savfox.getByRole("combobox", {
      name: "Messaging platform", exact: true,
    }), "Arkret");
  }
  const deliveryMode = savfox.getByRole("combobox", { name: "Delivery mode", exact: true });
  await expect(savfox.getByRole("combobox", { name: "Messaging platform", exact: true })).toHaveText("Arkret");
  // Fresh pairing must provide ordinary replies without a test-only mode fix.
  // Explicit task delivery remains a separate checkpoint workflow.
  await expect(deliveryMode).toBeEnabled({ timeout: 30_000 });
  await expect(deliveryMode).toHaveText("interactive_chat");
}


export async function startSavfoxPairing(
  savfox: Page,
  pairingLink: string,
): Promise<void> {
  const pairingInput = savfox.getByLabel("Inkson pairing link", { exact: true });
  await expect(pairingInput).toBeVisible({ timeout: 120_000 });
  await expect(pairingInput).toBeEnabled({ timeout: 120_000 });
  const startPairing = savfox.getByRole("button", {
    name: "Start pairing / Check approval",
    exact: true,
  });
  await enterSecretText(savfox, pairingInput, pairingLink);
  const savedConfiguration = new URL(savfox.url()).pathname.startsWith("/channels/edit/");
  const ready = await expect(startPairing).toBeEnabled({ timeout: 5_000 })
    .then(() => true, () => false);
  if (!ready && savedConfiguration) {
    await savfox.getByRole("checkbox", { name: "Confirm disconnecting the current agent", exact: true }).check();
    await savfox.getByRole("button", { name: "Disconnect current agent", exact: true }).click();
    await expect(savfox.locator(".arkret-pairing")).toContainText("Disconnected. Paste a new Inkson pairing link to connect another agent.");
    await enterSecretText(savfox, pairingInput, pairingLink);
  }
  await expect(startPairing).toBeEnabled({ timeout: 30_000 });
  await startPairing.click({ timeout: 30_000 });
  const pairingStatus = savfox.locator(".arkret-pairing");
  await expect(pairingStatus).toBeVisible({ timeout: 30_000 });
  await expect(pairingStatus).toContainText("Waiting for Inkson approval", {
    timeout: 30_000,
  });
}


export async function saveSavfoxChannel(savfox: Page): Promise<void> {
  await savfox
    .getByRole("button", { name: "Save channel", exact: true })
    .click();
  await expect(savfox.locator(".error-message")).toHaveText("Channel saved", { timeout: 120_000 });
  await savfox.getByRole("button", { name: "Back to channels", exact: true }).click();
  await expect(
    savfox.getByRole("heading", { name: "Configure channel", exact: true }),
  ).toHaveCount(0, { timeout: 120_000 });
}


export async function assertAgentPermissionOverview(inkson: Page, agentSlug: string): Promise<void> {
  const overview = inkson.locator(".agent-permission-overview");
  await expect(overview).toContainText("configured ceilings, not current effective access");
  await expect(overview).toContainText("Read ceiling");
  await expect(overview).toContainText("Write and proposal ceiling");
  await expect(overview).toContainText("does not disclose physical location");
  await expect(inkson.locator(".agent-admin-exact-permissions > .sapid-collapsible-trigger")).toHaveAttribute("aria-expanded", "false");
  // Capture only the public permission summary; pairing credentials are outside it.
  await expect(async () => {
    await expect(overview).toBeVisible();
    await overview.screenshot({ path: test.info().outputPath(`permission-overview-${agentSlug.replace(/[^a-zA-Z0-9-]/g, "-")}.png`), animations: "disabled", timeout: 5_000 });
  }).toPass({ timeout: 30_000, intervals: [200, 500, 1_000] });
}

export async function provisionAgent(
  inkson: Page,
  agentSlug: string,
): Promise<{ agentId: string }> {
  await inkson.goto("/agents", { waitUntil: "domcontentloaded" });
  await expect(inkson.locator(".agent-admin")).toBeVisible({
    timeout: 120_000,
  });
  await inkson.locator(".agent-admin-create-open-button").click();
  await inkson.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill(agentSlug);
  const commitResponsePromise = inkson.waitForResponse(
    (response) => {
      const outgoing = response.request();
      return (
        response.status() === 200 &&
        outgoing.method() === "POST" &&
        new URL(outgoing.url()).pathname === AGENT_LIST_PATH &&
        outgoing.postDataJSON()?.genesis_event?.event !== undefined
      );
    },
    { timeout: 180_000 },
  );
  await inkson.locator(".agent-admin-provision-button").click();
  const response = await commitResponsePromise;
  expect(response.status()).toBe(200);
  const body = await response.json();
  // HTTP 200 confirms both PCR writes. The receipt binds both signed originals.
  const submission = response.request().postDataJSON();
  const genesis = submission.genesis_event.event;
  expect(body).toEqual({
    agent_id: genesis.actor_id.account_id.principal_id,
    initial_resolution: genesis.payload.object.initial_resolution,
    principal_control_realm_id: retypeEventDerivedId(genesis.event_id, "realm"),
    agent_account_id: genesis.actor_id.account_id,
    controller_account_id: submission.provision_event.event.actor_id.account_id,
    station_base_url: expect.stringMatching(/^https:\/\/[^?#]+$/),
    account_authority_base_url: expect.stringMatching(/^https:\/\/[^?#]+$/),
  });
  expect(body.initial_resolution.did).toBe(submission.did);
  const provisionDeadline = Date.now() + 180_000;
  const remainingProvisionBudget = () => Math.max(1, provisionDeadline - Date.now());
  await expect(
    actorRow(inkson, ".agent-admin-row", accountActorId(body.agent_id)),
  ).toHaveAttribute("aria-pressed", "true", { timeout: remainingProvisionBudget() });
  await expect(inkson.locator(".agent-admin-slug-title")).toHaveText(agentSlug, {
    timeout: remainingProvisionBudget(),
  });
  await assertAgentPermissionOverview(inkson, agentSlug);
  return { agentId: body.agent_id };
}

export async function reviewAgentApproval(controller: Page, requestId?: string): Promise<void> {
  const list = controller.locator(".agent-approval-list");
  const notice = requestId
    ? list.getByRole("button", { name: requestId, exact: true })
    : list.locator(".agent-approval-request");
  await expect(notice).toHaveCount(1, { timeout: 120_000 });
  await notice.click();
  await expect(controller.locator(".agent-runtime-approval-dialog")).toBeVisible({ timeout: 120_000 });
}

export async function pairManagedSavfoxAgent(
  inkson: Page,
  savfox: Page,
  pairing: { agentId: string },
  previous?: AuthorizedRuntime,
  privateReplies = false,
): Promise<AuthorizedRuntime> {
  const binding = await authorizeSavfoxRuntime(inkson, savfox, pairing, previous, false, privateReplies);
  await verifySavfoxListener(savfox);
  return binding;
}

type AuthorizedRuntime = {
  signing_key: string;
  authorized_event_id: string;
  authority_commit_id: string;
  principal_control_realm_id: string;
  key_id: string;
  verification_method: string;
};

export async function authorizeSavfoxRuntime(
  inkson: Page, savfox: Page, pairing: { agentId: string }, previous?: AuthorizedRuntime,
  loseReplacementReceipt = false, privateReplies = false,
): Promise<AuthorizedRuntime> {
  await inkson.bringToFront();
  const toggle = inkson.locator(".agent-key-import-toggle");
  await expect(toggle).toBeVisible();
  await expect(toggle).toBeEnabled();
  const importForm = inkson.locator(".agent-key-import-form");
  const approved = inkson.locator(".agent-runtime-connection");
  if (previous) {
    // A cold directory refresh can replace the key section. Bind the exact
    // incumbent before selecting scopes, then recheck it with the export.
    await expect(approved).toContainText(previous.authorized_event_id, { timeout: 90_000 });
  }
  // Replacement can leave the previous export mounted until the refreshed
  // directory arrives. Close that form before requesting a fresh key.
  if (previous && await importForm.isVisible()) {
    await toggle.click();
    await expect(importForm).toBeHidden();
  }
  await toggle.click();
  await expect(importForm).toBeVisible();
  // Each authorization starts empty, including replacement keys.
  const capabilities = ["Read", "Reply as agent", "Subscribe events", "Scan catch-up", "Submit events", "Secure messaging"];
  if (privateReplies) capabilities.push("Private replies");
  await expect(importForm.getByRole("checkbox", { checked: true })).toHaveCount(0);
  for (const name of capabilities) {
    const option = importForm.getByRole("checkbox", { name, exact: true });
    // The controller view can reflow as verification completes. Use the
    // focused checkbox and verify each explicit choice before continuing.
    await expect(option).toBeVisible();
    await expect(option).toBeEnabled();
    await expect(option).not.toBeChecked();
    await option.press("Space");
    await expect(option).toBeChecked();
  }
  await expect(importForm.getByRole("checkbox", { checked: true })).toHaveCount(capabilities.length);
  const target = inkson.locator(".agent-runtime-target");
  // Wait for the exported target to include the final checkbox update.
  // Checking the native input alone can precede the reactive export.
  await expect(target).toContainText("ak.self.signal.command.send.v1");
  if (privateReplies) await expect(target).toContainText("ak.sidecar.write");
  const config = JSON.parse(await target.innerText());
  expect(config.agent_account_id.principal_id).toBe(pairing.agentId);
  expect(Object.keys(config).sort()).toEqual([
    "account_authority_base_url", "agent_account_id", "controller_account_id",
    "controller_device_generation", "key_id", "principal_control_realm_id", "proposed_key_scope", "station_base_url",
  ]);
  const {controller_device_generation, key_id, proposed_key_scope, ...connectionTarget}=config;
  expect(controller_device_generation).toBeGreaterThan(0);
  expect(key_id).toMatch(/^agent-key-/);
  if (previous) {
    await expect(approved).toContainText(previous.authorized_event_id, { timeout: 90_000 });
    expect(JSON.parse(await approved.innerText())).toEqual({
      ...connectionTarget, authorized_event_id: previous.authorized_event_id,
      authority_commit_id: previous.authority_commit_id, verification_method: previous.verification_method,
    });
  } else {
    await expect(approved).toHaveCount(0);
  }
  const field = (name: string) => savfox.locator(".form-group.form-field")
    .filter({ has: savfox.getByText(name, { exact: true }) })
    .locator("input, textarea");
  // Managed gateways are reused across cases. Do not paste another
  // controller's target over a saved binding or reuse its runtime key.
  const gateway = new URL(savfox.url());
  if (/^\/channels\/edit\/arkret-/.test(gateway.pathname)) {
    const currentAgent = await field("Agent Core ID").inputValue();
    if (currentAgent && currentAgent !== pairing.agentId) {
      expect([process.env.COTEST_SAVFOX_BASE_URL, process.env.COTEST_SAVFOX_UNADDRESSED_BASE_URL]
        .some(base => base && new URL(base).origin === gateway.origin)).toBe(true);
      await expect(field("Arkret Service DID")).toHaveValue(config.agent_account_id.station_id);
      await savfox.getByRole("checkbox", { name: "Confirm disconnecting the current agent", exact: true }).check();
      await savfox.getByRole("button", { name: "Disconnect current agent", exact: true }).click();
      await expect(savfox.locator(".arkret-pairing")).toContainText("Disconnected.", { timeout: 60_000 });
      // Disconnect removes the authorization but retains the selected target.
      for (const name of ["Agent Core ID", "Principal Control Realm ID", "Controller Account ID"]) {
        await field(name).fill("");
      }
    }
  }
  await field("Arkret Base URL").fill(config.station_base_url);
  await field("Arkret Service DID").fill(config.agent_account_id.station_id);
  await field("Trusted Agent target").fill(canonicalJson(config));
  await savfox.getByRole("button", { name: "Generate key & sign AgentRuntimeEnrollmentPackage", exact: true }).click();
  const signed = savfox.locator(".arkret-pairing").getByText(/Signed AgentRuntimeEnrollmentPackage/);
  const signError = savfox.locator(".error-message").filter({ hasText: /\S/ });
  await expect.poll(async () => (await signed.isVisible()) || (await signError.count()) > 0,
    { timeout: 120_000 }).toBe(true);
  if (await signError.count()) {
    // Only report the failure class. The channel form may contain private material.
    const detail = (await signError.allTextContents()).join(" ");
    const kind = /canonical (encoding|JSON)/i.test(detail) ? "canonical encoding"
      : /Station|Account Authority/i.test(detail) ? "Station binding" : "channel sign action";
    throw new Error("Savfox enrollment failed during " + kind);
  }
  await expect(signed).toBeVisible();
  const parts = (await signed.textContent())?.match(/Signed AgentRuntimeEnrollmentPackage \(digest (sha256:[a-f0-9]{64})\):\s*(\{[\s\S]*\})/);
  if (!parts) throw new Error("Savfox did not display the signed claim and key fingerprint");
  const enrollment = JSON.parse(parts[2]);
  const claim = enrollment.agent_runtime_key_claim;
  const proof = enrollment.endpoint_capability_candidate_pop;
  expect(claim.public_key.key).toMatch(/^[A-Za-z0-9_-]{43}$/);
  // A replacement must use a fresh runtime key even when both gateways
  // share an OS account. A new method fragment alone cannot rotate it.
  if (previous) expect(claim.public_key.key).not.toBe(previous.signing_key);
  if ("runtime_installation_id" in claim) {
    expect(claim.runtime_installation_id).toMatch(/^ak:runtime_installation:[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  }
  expect(claim.agent_account_id).toEqual(config.agent_account_id);
  expect(claim.controller_account_id).toEqual(config.controller_account_id);
  expect(claim.principal_control_realm_id).toBe(config.principal_control_realm_id);
  expect(proof.candidate.endpoint_subject.key_id).toBe(config.key_id);
  expect(proof.candidate.device_generation).toBe(config.controller_device_generation);
  expect(JSON.parse(await target.innerText()), "the controller must retain its exact exported target").toEqual(config);
  await enterSecretText(inkson, inkson.locator(".agent-key-claim-input"), canonicalJson(enrollment));
  const verified = inkson.locator(".agent-key-verified-box");
  const rejected = inkson.locator(".agent-key-claim-error");
  await expect(verified.or(rejected)).toBeVisible({ timeout: 60_000 });
  await expect(rejected, "the controller must validate the complete runtime enrollment").toBeHidden();
  await verified.locator(".agent-key-details-collapsible").getByRole("button").click();
  await expect(verified).toContainText(parts[1]);
  expect(proof.candidate.account_id).toEqual(config.controller_account_id);
  expect(proof.candidate.endpoint_subject.agent_id).toBe(pairing.agentId);
  expect(proof.candidate.endpoint_subject.signing_key).toBe(claim.public_key.key);
  // Runtime-self is an exact operation on the signed key ceiling. Neither
  // content-read capabilities nor a stream subscription can stand in for it.
  const runtimeSelf = "ak.self.agent.resource.get.v1";
  expect(proposed_key_scope.actions).toContain(runtimeSelf);
  expect(proposed_key_scope.actions.includes("ak.sidecar.write")).toBe(privateReplies);
  expect(proposed_key_scope.resources).toContainEqual({ kind: "operation", operation: runtimeSelf });
  const authorizes = (request: Request) => request.method() === "POST"
    && new URL(request.url()).pathname === EVENTS_SUBMIT_PATH
    && request.postDataJSON()?.event?.kind === "ak.agent.key.authorize";
  // Lose the accepted replacement receipt. A retry must use the exact
  // controller original and claim, including the prior authorization set.
  let lost = false;
  let frozen = "";
  const cut = async (route: Route) => {
    if (!authorizes(route.request())) return route.continue();
    const body = route.request().postDataJSON();
    if (lost) {
      expect(canonicalJson(body) === frozen, "replayed authorization changed").toBe(true);
      return route.continue();
    }
    const response = await route.fetch();
    expect(response.status()).toBe(200);
    assertAuthoritySubmitOutcome(await response.json(), body.event, "replacement before receipt loss");
    frozen = canonicalJson(body);
    lost = true;
    await route.abort("failed");
  };
  if (loseReplacementReceipt) {
    expect(previous).toBeDefined();
    await inkson.route(isEventsSubmit, cut);
  }
  const accepted = inkson.waitForResponse(response => authorizes(response.request()), { timeout: 180_000 });
  await inkson.locator(".agent-key-authorize-submit").click();
  if (loseReplacementReceipt) {
    await expect.poll(() => lost, { timeout: 120_000 }).toBe(true);
    await inkson.reload({ waitUntil: "domcontentloaded" });
    await actorRow(inkson, ".agent-admin-row", accountActorId(pairing.agentId)).click();
  }
  const response = await accepted;
  if (loseReplacementReceipt) await inkson.unroute(isEventsSubmit, cut);
  expect(response.status()).toBe(200);
  const submission = response.request().postDataJSON();
  expect(canonicalJson(submission.agent_runtime_key_claim) === canonicalJson(claim)).toBe(true);
  expect(submission).not.toHaveProperty("expected_commit_id");
  const payload = submission.event.payload;
  const { issuer_signature, candidate_pop_signature, ...certificate } = payload.endpoint_capability_certificate;
  expect(certificate).toMatchObject(proof.candidate);
  expect(candidate_pop_signature === proof.candidate_pop_signature).toBe(true);
  expect(typeof issuer_signature === "string" && issuer_signature.length > 0).toBe(true);
  expect(payload.agent_key_scope).toEqual(proposed_key_scope);
  expect(payload.public_key.key).toBe(claim.public_key.key);
  // The Station retires active authorizations under the signed control CAS.
  // The writer cannot nominate a subset of keys to supersede.
  expect(payload).not.toHaveProperty("supersedes");
  expect(payload).not.toHaveProperty("verification_method");
  expect(payload.expected_control_commit_id).toMatch(/^ak:stream_commit:/);
  expect(payload.public_key.verification_method).toBe(proof.candidate.endpoint_subject.verification_method);
  if (previous) {
    expect(submission.event.event_id).not.toBe(previous.authorized_event_id);
    expect(payload.public_key.verification_method).not.toBe(previous.verification_method);
    expect(payload.key_id).not.toBe(previous.key_id);
  }
  const outcome = await response.json();
  assertAuthoritySubmitOutcome(outcome, submission.event, "runtime authorization");
  expect(outcome.commit.commit_id).toMatch(/^ak:stream_commit:/);
  if (loseReplacementReceipt) {
    // Reload can read the directory before the durable replay completes.
    // Re-read controller state only after verifying the exact replay receipt.
    await inkson.locator(".agent-admin-refresh-button").click();
  }
  await expect(approved).toContainText(submission.event.event_id, { timeout: 120_000 });
  expect(payload.key_id).toBe(key_id);
  expect("runtime_installation_id" in payload).toBe("runtime_installation_id" in claim);
  expect(payload.runtime_installation_id).toBe(claim.runtime_installation_id);
  expect(payload.public_key.verification_method.split("#").slice(1)).toEqual([key_id]);
  const connection = JSON.parse(await approved.innerText());
  expect(connection).toEqual({ ...connectionTarget, authorized_event_id: submission.event.event_id,
    authority_commit_id: outcome.commit.commit_id, verification_method: payload.public_key.verification_method });
  await field("Approved connection").fill(canonicalJson(connection));
  await savfox.getByRole("button", { name: "Verify runtime-self & Save", exact: true }).click();
  const saved = "Agent runtime-self verified and channel saved";
  await expect.poll(async () => {
    const problem = await savfox.locator(".error-message").allTextContents();
    const status = await savfox.locator(".arkret-pairing").innerText();
    return problem.some(message => message.trim()) || status.includes(saved);
  }, { timeout: 180_000 }).toBe(true);
  await expect(savfox.locator(".error-message").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(savfox.locator(".arkret-pairing")).toContainText(saved);
  await savfox.getByRole("button", { name: "Back to channels", exact: true }).click();
  expect(submission.event.scope_ref.realm_id).toBe(config.principal_control_realm_id);
  return { authorized_event_id: submission.event.event_id, authority_commit_id: outcome.commit.commit_id, key_id: payload.key_id,
    signing_key: payload.public_key.key,
    principal_control_realm_id: config.principal_control_realm_id,
    verification_method: payload.public_key.verification_method };
}

export async function verifySavfoxListener(savfox: Page): Promise<void> {
  const arkretCard = savfox
    .locator(".channels-card")
    .filter({ hasText: "Arkret" });
  await expect(arkretCard).toHaveCount(1);
  await arkretCard.getByRole("button", { name: "Channel actions", exact: true }).click();
  await savfox.getByRole("menu", { name: "Channel actions", exact: true })
    .getByRole("menuitem", { name: "Health", exact: true }).click();
  await expect(savfox).toHaveURL(url => /^\/channels\/health\/arkret(?:-|$)/.test(url.pathname));
  const health = savfox.getByText(/Runtime_pairing_state:/);
  await expect
    .poll(
      async () => {
        await savfox.getByRole("button", { name: "Refresh", exact: true }).click({ timeout: 5_000 });
        const status = await health.textContent({ timeout: 2_000 }).catch(() => "");
        return {
          paired: /Runtime_pairing_state:\s*paired\b/.test(status ?? ""),
          listening: /Runtime_phase:\s*Listening\b/.test(status ?? ""),
        };
      },
      {
        timeout: 120_000,
        intervals: [1_000, 2_000, 5_000],
        message: "second Savfox runtime should enter Listening",
      },
    )
    .toEqual({ paired: true, listening: true });
}


export async function joinAgentToRealm(
  controller: Page | JointUserPage,
  realmId: string,
  agentId: string,
): Promise<void> {
  const page = "gotoRealmAdminSection" in controller ? controller.page : controller;
  await page.bringToFront();
  if ("gotoRealmAdminSection" in controller) {
    await controller.gotoRealmAdminSection(realmId, "members");
  } else {
    await page.goto(`/realms/${realmId}/members`, { waitUntil: "domcontentloaded" });
    await expect(page.locator(".realm-members-panel")).toBeVisible({ timeout: 120_000 });
  }
  await page.getByRole("button", { name: "My agents", exact: true }).click();
  const existing = actorRow(page, ".member-self-agent-row", accountActorId(agentId));
  if ((await existing.count()) === 0) {
    await page.locator(".open-add-realm-agent-modal-button").click();
    const available = actorRow(page.locator(".add-realm-agent-modal"), ".member-self-agent-row", accountActorId(agentId));
    await expect(available).toBeVisible({ timeout: 120_000 });
    const isTargetJoin = (event: SubmittedEvent) => {
      const member = event.payload?.member_actor_id as { kind?: string; account_id?: AccountId } | undefined;
      return event.kind === "ak.member.state" && eventIsInRealm(event, realmId)
        && event.payload?.membership === "join" && member?.kind === "account"
        && member.account_id?.principal_id === agentId;
    };
    const submittedJoin = page.waitForResponse(response => {
      const outgoing = response.request();
      return outgoing.method() === "POST" && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
        && eventSubmissions(outgoing.postData()).some(isTargetJoin);
    }, { timeout: 180_000 });
    await available.locator(".member-agent-add-to-realm").click();
    const joinResponse = await submittedJoin;
    const joinOutcome = await joinResponse.json() as Record<string, unknown>;
    expect(joinResponse.ok(), `Agent join HTTP ${joinResponse.status()}: ${String(joinOutcome.detail ?? "missing Problem detail")}`)
      .toBe(true);
    const join = eventSubmissions(joinResponse.request().postData()).find(isTargetJoin)!;
    assertAuthoritySubmitOutcome(joinOutcome, join, "normal controller-authored Agent first join");
    await expect(page.locator(".add-realm-agent-modal")).toHaveCount(0, { timeout: 180_000 });
    await expect(page.locator(".realm-members-panel .member-command-status")).toContainText(
      "added agent",
      { timeout: 180_000 },
    );
  }
}

export async function addAgentToRealm(controller: Page | JointUserPage, realmId: string, agentId: string): Promise<void> {
  await joinAgentToRealm(controller, realmId, agentId);
  const page = "gotoRealmAdminSection" in controller ? controller.page : controller;
  const agentRow = actorRow(page, ".member-self-agent-row", accountActorId(agentId));
  await expect(agentRow).toBeVisible({ timeout: 120_000 });
  for (const name of ["Reply as agent", "Accept @mentions"]) {
    const toggle = agentRow.getByRole("switch", { name, exact: true });
    await expect(toggle).toBeVisible();
    if (await toggle.getAttribute("aria-checked") !== "true") await toggle.click();
    await expect(toggle).toHaveAttribute("aria-checked", "true", { timeout: 120_000 });
  }
}


export async function approvePrivateAgentReply(
  card: Locator, target: PrivateReplyTarget, action: "save" | "send", existing: AccountId[] = [],
): Promise<void> {
  const page = card.page();
  const editor = card.locator(".sidecar-permission-editor");
  const rows = editor.locator(".sidecar-permissions");
  await expect(rows).toHaveCount(1 + existing.length, { timeout: 120_000 });
  const forAccount = (account: AccountId) => rows.filter({ hasText: canonicalJson(account) });
  for (const agent of existing) {
    await expect(forAccount(agent).getByRole("button", { name: "✓ Reply", exact: true })).toBeVisible();
  }
  const row = forAccount(target.agent);
  await row.getByRole("button", { name: "○ Reply", exact: true }).click();
  await expect(row.getByRole("button", { name: "✓ Reply", exact: true })).toBeVisible();
  const consent = editor.getByRole("button", {
    name: action === "send"
      ? /^Approve encrypted recipients .+ and send to /
      : /^Confirm encrypted recipients .+ and save permissions for /,
  });
  for (const agent of existing) await expect(consent).toContainText(agent.principal_id);
  await expect(consent).toContainText(target.agent.principal_id);
  const attempt = privateControlAttempt();
  const [response] = await Promise.all([
    page.waitForResponse(async candidate => {
      const outgoing = candidate.request();
      if (outgoing.method() !== "POST" || new URL(candidate.url()).pathname !== "/_arkret/self/sidecars/ensure") return false;
      const body = outgoing.postData();
      if (!body || JSON.parse(body).realm_id !== target.sidecar || !JSON.parse(body).permission_set_events?.length) return false;
      const problem = candidate.status() === 503 ? await candidate.json() : undefined;
      return attempt(body, candidate.status(), wireErrCode(problem), problem);
    }, { timeout: 120_000 }),
    consent.click(),
  ]);
  const { permission_set_events: [permission] } = response.request().postDataJSON();
  const outcome = await response.json();
  expect(response.ok(), "Sidecar approval HTTP " + response.status() + " " + (wireErrCode(outcome) ?? "")).toBe(true);
  expect(outcome.committed_event_refs.map((ref: {event_id:string}) => ref.event_id)).toEqual([permission.event_id]);
  verifyInitialReplyGrant(target, outcome.sidecar_view, permission, existing);
}

/** Send the retained draft, explicitly confirming this Agent's private enrollment. */
export async function submitSidecarComposerDraft(
  card: Locator, target: Omit<PrivateReplyTarget, "sidecar">, ensured: Promise<string>, firstDraft: boolean,
  beforeFirstPublication?: () => Promise<void>,
): Promise<Request> {
  const page = card.page();
  const input = card.locator(".chat-input");
  const original = await input.inputValue();
  expect(original.length > 0, "the private draft must be prepared before Send").toBe(true);
  let started = false;
  const messages: { event: SubmittedEvent; request: Request }[] = [];
  // Let the signed Add window establish the audience. Cut delivery before
  // the first message can reach admission, including its own echo.
  let cutApplied = false;
  const cut = async (route: Route) => {
    const request = route.request();
    if (!cutApplied && request.method() === "POST" &&
        eventSubmissions(request.postData()).some(event => event.kind === "ak.message.create")) {
      await beforeFirstPublication!();
      cutApplied = true;
    }
    await route.fallback();
  };
  const observe = (request: Request) => {
    if (request.method() !== "POST") return;
    const path = new URL(request.url()).pathname;
    if (path === "/_arkret/self/sidecars/ensure") started = true;
    if (path === EVENTS_SUBMIT_PATH) {
      for (const event of eventSubmissions(request.postData())) {
        if (event.kind !== "ak.message.create") continue;
        started = true;
        messages.push({ event, request });
      }
    }
  };
  page.on("request", observe);
  try {
    await page.bringToFront();
    await expect(async () => {
      if (started) return;
      expect(await input.inputValue() === original, "retain the complete private draft before handoff").toBe(true);
      await expect(card.locator(".mention-chip")).toHaveCount(1, { timeout: 1_000 });
      await expect(card.locator(".composer-send-scope")).toBeVisible({ timeout: 1_000 });
      await expect(card.locator(".composer-send-scope")).toHaveText(PRIVATE_COMPOSER_SCOPE_LABEL, { timeout: 1_000 });
      const send = card.locator(".send-chat-button");
      await expect(send).toBeEnabled({ timeout: 1_000 });
      if (!started) await send.click({ timeout: 2_000 });
      await expect.poll(() => started, { timeout: 2_000 }).toBe(true);
    }).toPass({ timeout: 30_000, intervals: [250, 500, 1_000] });
    const sidecar = await ensured;
    expect(sidecar).not.toBe(target.project);
    const editor = card.locator(".sidecar-permission-editor");
    await expect.poll(async () => messages.length > 0 || await editor.isVisible(), {
      timeout: 120_000, message: "private publication or explicit owner enrollment",
    }).toBe(true);
    if (firstDraft) {
      expect(messages, "the first private draft requires explicit owner review").toHaveLength(0);
      await expect(input).toHaveValue(original);
      if (beforeFirstPublication) await page.route(isEventsSubmit, cut);
      await approvePrivateAgentReply(card, { ...target, sidecar }, "send");
      await expect.poll(() => messages.length, { timeout: 120_000 }).toBeGreaterThan(0);
    }
    if (firstDraft && beforeFirstPublication) {
      await expect.poll(() => cutApplied, { timeout: 10_000 }).toBe(true);
    }
    expect(messages.length, "the approved draft must publish").toBeGreaterThan(0);
    for (const { event } of messages) {
      expect(eventIsInRealm(event, sidecar), "private intent publishes only to the ensured Realm").toBe(true);
    }
    return messages[0]!.request;
  } finally {
    page.off("request", observe);
    if (firstDraft && beforeFirstPublication) await page.unroute(isEventsSubmit, cut);
  }
}

export async function waitForSidecarEnsureAcceptance(
  page: Page,
  testInfo: TestInfo,
): Promise<string> {
  let frozenSubmission: string | undefined;
  const response = await page.waitForResponse(
    async (candidate) => {
      const outgoing = candidate.request();
      if (
        outgoing.method() !== "POST" ||
        new URL(candidate.url()).pathname !== "/_arkret/self/sidecars/ensure"
      ) return false;
      const body = outgoing.postData()!;
      if (frozenSubmission === undefined) frozenSubmission = body;
      expect(body === frozenSubmission, "Sidecar ensure retry must retain every frozen request byte").toBe(true);
      if (candidate.status() === 503) {
        const problem = await candidate.json().catch(() => undefined);
        if (wireErrCode(problem) === "temporarily_unavailable") return false;
      }
      return true;
    },
    { timeout: 120_000 },
  );
  type SignedSlot = { event_id: string, scope_ref: unknown };
  const submitted = response.request().postDataJSON() as {
    create_event: SignedSlot & { actor_id: ActorId, payload: { object: { source_realm_id: string } } },
    main_strand_event: SignedSlot,
    context_attach_event?: SignedSlot,
    mls_genesis_submission: { event: SignedSlot },
    permission_set_events?: SignedSlot[],
  };
  const { create_event: create, main_strand_event: main } = submitted;
  if (response.status() !== 200) {
    await testInfo.attach("sidecar-ensure-failure", {
      body: Buffer.from(JSON.stringify({
        status: response.status(),
        source_realm_id: create.payload.object.source_realm_id,
        controller_account_id: create.actor_id.kind === "account" ? create.actor_id.account_id : undefined,
      }, null, 2)),
      contentType: "application/json",
    });
  }
  expect(response.status()).toBe(200);
  const accepted = await response.json() as SidecarEnsureResponseBody;
  if (accepted.outcome === "existing") {
    const { sidecar } = accepted.sidecar_view;
    expect(sidecar.source_realm_id).toBe(create.payload.object.source_realm_id);
    expect(create.actor_id).toEqual({ kind: "account", account_id: sidecar.controller_account_id });
    return sidecar.id;
  }
  expect(["committed", "duplicate"]).toContain(accepted.outcome);
  expect(create.scope_ref).toEqual({ kind: "realm_genesis" });
  const sidecarId = retypeEventDerivedId(create.event_id, "realm");
  const stream = { kind: "realm", realm_id: sidecarId };
  expect(main.scope_ref).toEqual(stream);
  expect(accepted.sidecar_view.sidecar.id).toBe(sidecarId);
  const slots = [create, main, submitted.mls_genesis_submission.event, submitted.context_attach_event, ...(submitted.permission_set_events ?? [])].filter((event): event is SignedSlot => !!event);
  expect(accepted.committed_event_refs).toHaveLength(slots.length);
  for (const [position, event] of slots.entries()) {
    expect(accepted.committed_event_refs[position]).toMatchObject({
      event_id: event.event_id,
      stream_ref: stream,
      stream_position: position,
    });
  }
  return sidecarId;
}


export async function composeSourceAgentMention(
  card: Locator,
  agentRow: Locator,
  agentId: string,
  prompt: string,
): Promise<void> {
  const identity = await agentRow.locator(".card-detail-member-identity").innerText();
  const match = /^Agent: (\S+) · Principal: (\S+) · Station: (\S+)$/.exec(identity);
  expect(match, "the source member supplies its complete Account identity").not.toBeNull();
  expect(match![1]).toBe(agentId);
  expect(match![2]).toBe(agentId);
  const account: AccountId = { principal_id: match![2], station_id: match![3] };
  await agentRow.locator(".card-detail-member-mention-button").click();
  const chip = accountRow(card, ".mention-chip", account);
  await expect(chip).toBeVisible({ timeout: 30_000 });
  const composer = card.locator(".chat-input");
  const mention = (await chip.locator(".mention-chip-label").innerText()).trim();
  expect(mention).toMatch(/^@/);
  await expect(composer).toHaveValue(`${mention} `);
  // Keep the actual picker insertion so the composer retains the structured
  // mention; a controller/slug string is ordinary text under v1.
  await composer.fill(`${mention} ${prompt}`);
}


export async function confirmAgentStrandMessageGrant(page: Page, realm: string, controller: AccountId,
  agentId: string, strand: string): Promise<void> {
  const members = `/realms/${realm}/members`;
  if (decodeURIComponent(new URL(page.url()).pathname) !== members) {
    await page.goto(members, { waitUntil: "domcontentloaded" });
  }
  await expect(page.locator(".realm-members-panel")).toBeVisible({ timeout: 120_000 });
  await page.getByRole("button", { name: "My agents", exact: true }).click();
  const row = actorRow(page, ".member-self-agent-row", accountActorId(agentId));
  const panel = ownedAgentAuthorityCard(row);
  await expect(panel.locator(".owned-agent-scope")).toBeVisible({ timeout: 120_000 });
  await selectProductOptionByReference(panel.locator(".owned-agent-scope"), strand);
  // Membership supplies ordinary reads. Do not exceed the immutable provision
  // ceiling by inventing a Strand-read grant for these replies.
  for (const checkbox of await panel.getByRole("checkbox").all()) await checkbox.uncheck();
  await panel.getByRole("checkbox", { name: /^(发送消息|Send messages)$/ }).check();
  const accepted = page.waitForResponse(response => response.request().method() === "POST"
    && new URL(response.url()).pathname === EVENTS_SUBMIT_PATH
    && eventSubmissions(response.request().postData()).some(event => event.kind === "ak.capability.grant"),
  { timeout: 180_000 });
  await panel.locator(".owned-agent-confirm-authority").click();
  const response = await accepted;
  expect(response.ok()).toBe(true);
  const event = eventSubmissions(response.request().postData()).find(event => event.kind === "ak.capability.grant")!;
  assertAuthoritySubmitOutcome(await response.json() as Record<string, unknown>, event, "controller-confirmed Strand message grant");
  const grant = event.payload!.grant as Record<string, unknown>;
  expect(canonicalJson(event.actor_id) === canonicalJson({ kind: "account", account_id: controller })).toBe(true);
  expect(canonicalJson(grant.subject) === canonicalJson({ kind: "account", account_id: {
    principal_id: agentId, station_id: controller.station_id,
  } })).toBe(true);
  expect(canonicalJson(grant.resources) === canonicalJson([{ kind: "strand", realm_id: realm, strand_id: strand }])).toBe(true);
  expect(Array.isArray(grant.actions)).toBe(true);
  expect(canonicalJson([...(grant.actions as string[])].sort()) === canonicalJson([
    "ak.message.create",
  ].sort())).toBe(true);
  const sources = grant.issuer_authority_refs as Array<Record<string, unknown>>;
  expect(sources.length).toBe(1);
  expect(sources[0].kind).toBe("owned_agent");
  expect(canonicalJson(sources[0].controller_account_id) === canonicalJson(controller)).toBe(true);
  expect(String(sources[0].controller_join_event_id)).toMatch(/^ak:event:/);
  expect(String(sources[0].agent_join_event_id)).toMatch(/^ak:event:/);
  expect(sources[0].controller_join_event_id === sources[0].agent_join_event_id).toBe(false);
  await expect(panel.locator(".owned-agent-accepted-grant")).toContainText("Active", { timeout: 180_000 });
}

export async function openSidecarDiscussionFeed(card: Locator): Promise<Locator> {
  const discussion = card.getByRole("tab", { name: "Discussion", exact: true });
  await discussion.click();
  await expect(discussion).toHaveAttribute("aria-selected", "true");
  const feed = card.locator(".card-discussion-panel .message-list:visible");
  await expect(feed).toHaveCount(1);
  await expect.poll(() => feed.evaluate(element => element.clientHeight), {
    timeout: 30_000, message: "the selected discussion has a usable visible viewport",
  }).toBeGreaterThan(0);
  return feed;
}

export async function sourceCardDiscussionAddress(page: Page, card: Locator, realm: string): Promise<URL> {
  // The modal can render before navigation finishes. Bind the Strand first,
  // then wait for both the selected tab and the router's replacement URL.
  await expect(page).toHaveURL(url => {
    const path = decodeURIComponent(url.pathname);
    return path.startsWith(`/kanban/${realm}/`) && /\/task\/ak:strand:[^/]+$/.test(path);
  }, { timeout: 120_000 });
  const address = new URL(page.url());
  address.searchParams.set("tab", "discussion");
  const discussion = card.locator(".card-detail-tab-discussion");
  await discussion.click();
  await expect(discussion).toHaveAttribute("aria-selected", "true");
  await expect(page).toHaveURL(address.toString(), { timeout: 120_000 });
  return address;
}

export async function confirmSidecarSourceCardGrant(
  page: Page, card: Locator, realm: string, controller: AccountId, agentId: string,
): Promise<void> {
  const cardAddress = await sourceCardDiscussionAddress(page, card, realm);
  const strand = decodeURIComponent(cardAddress.pathname).split("/task/")[1];
  expect(strand).toMatch(/^ak:strand:/);
  const title = await card.locator(".card-detail-title-block h2").innerText();
  await card.getByRole("button", { name: "Close card detail", exact: true }).click();
  await expect(card).toBeHidden();
  const boardPath = cardAddress.pathname.split("/task/")[0];
  await expect(page).toHaveURL(url => url.pathname === boardPath, { timeout: 120_000 });
  const boardAddress = page.url();
  await openBoardOptions(page, { timeout: 120_000 });
  await page.locator(".realm-row-actions-panel:visible")
    .locator(`a[href="/realms/${realm}/members"]`).click();
  await expect(page).toHaveURL(url => decodeURIComponent(url.pathname) === `/realms/${realm}/members`);
  await confirmAgentStrandMessageGrant(page, realm, controller, agentId, strand);
  await page.goBack({ waitUntil: "domcontentloaded" });
  await expect(page).toHaveURL(boardAddress, { timeout: 120_000 });
  await page.locator(".kanban-card").filter({ hasText: title }).click({ timeout: 120_000 });
  await expect(card).toBeVisible({ timeout: 120_000 });
  const reopened = await sourceCardDiscussionAddress(page, card, realm);
  expect(reopened.toString()).toBe(cardAddress.toString());
}

export async function createSidecarSourceCard(
  page: Page,
  realmId: string,
  title: string,
) {
  // Use the real Realm action in the active session. It navigates to the
  // Board composer itself, without tearing down the just-updated membership.
  const segments = decodeURIComponent(new URL(page.url()).pathname).split("/");
  if (segments[2] !== realmId) {
    await page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
  }
  let acceptedBoardId: string | undefined;
  let publicationError: unknown;
  let frozenSubmission: string | undefined;
  const boardAcceptance = page.waitForResponse(async response => {
    const outgoing = response.request();
    if (outgoing.method() !== "POST" || new URL(response.url()).pathname !== EVENTS_SUBMIT_PATH) return false;
    const event = eventSubmissions(outgoing.postData()).find(event =>
      event.kind === "ak.space.create" && eventIsInRealm(event, realmId)
      && (event.payload?.object as Record<string, unknown> | undefined)?.kind === "board");
    if (!event) return false;
    const body = outgoing.postData()!;
    if (frozenSubmission === undefined) frozenSubmission = body;
    expect(body === frozenSubmission, "Board retry retains its original signed submission").toBe(true);
    if (response.status() === 503) {
      const problem = await response.json().catch(() => undefined);
      if (wireErrCode(problem) === "temporarily_unavailable") return false;
    }
    return true;
  }, { timeout: 120_000 }).then(async response => {
    const event = eventSubmissions(response.request().postData()).find(event =>
      event.kind === "ak.space.create" && eventIsInRealm(event, realmId))!;
    expect(response.ok(), "the new source Board must have an actual accepted response").toBe(true);
    assertAuthoritySubmitOutcome(await response.json(), event, "Sidecar source Board");
    const id = sdkEventDerivedIds(event).object_id;
    if (!id?.startsWith("ak:space:")) throw new Error("accepted source Board has no derived Space id");
    acceptedBoardId = id;
  });
  void boardAcceptance.catch(error => { publicationError = error; });
  await page.bringToFront();
  await openNewBoard(page, { timeout: 120_000 });
  await expect(page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
  await prepareBoardTitle(page, title);
  await page.locator(".create-board-space-button").click();
  // The toolbar is visible while the Board is still a local pending create.
  // Wait for its accepted canonical route before composing a child List.
  const acceptedBoardRoute = (url: URL) => acceptedBoardId !== undefined
    && decodeURIComponent(url.pathname) === `/kanban/${realmId}/board/${acceptedBoardId}`;
  const deadline = Date.now() + 120_000;
  while (Date.now() < deadline) {
    if (publicationError) throw publicationError;
    try {
      await expect(page).toHaveURL(acceptedBoardRoute, {
        timeout: Math.max(1, Math.min(2_000, deadline - Date.now())),
      });
      break;
    } catch {
      if (Date.now() >= deadline) break;
      const picker = boardSwitcher(page);
      if (!(await picker.isVisible())) continue;
      if (await picker.getAttribute("aria-expanded") !== "true") {
        await picker.click({ timeout: Math.max(1, Math.min(3_000, deadline - Date.now())) });
      }
      const retry = page.locator(".board-select-menu-panel")
        .getByRole("button", { name: `${title} (create failed)`, exact: true });
      if (await retry.count() !== 1 || !(await retry.isVisible()) || !(await retry.isEnabled())) continue;
      // Drive the existing same-operation retry only for the observed local
      // pre-authoring encryption transition, never an authority rejection.
      const reason = await retry.getAttribute("title");
      if (!reason?.includes("MLS state is not converged yet: encryption transition")) continue;
      if (Date.now() >= deadline) break;
      await retry.click({ timeout: Math.max(1, Math.min(3_000, deadline - Date.now())) });
    }
  }
  await boardAcceptance;
  await expect(page).toHaveURL(acceptedBoardRoute, { timeout: 1 });
  // The accepted route can converge while the retry picker is open. Close
  // that ordinary product popover before interacting with the Board below it.
  const boardPicker = boardSwitcher(page);
  if (await boardPicker.getAttribute("aria-expanded") === "true") await boardPicker.click();
  await expect(boardPicker).toHaveAttribute("aria-expanded", "false");
  const column = await addBoardList(page, "Work");
  await submitBoardCardDraft(column, title);
  const card = page.locator(".kanban-card").filter({ hasText: title });
  await expect(card).toBeVisible({ timeout: 120_000 });
  await expect(card).not.toHaveClass(/\bis-draft\b/, { timeout: 120_000 });
  await card.click();
  const detail = page.locator(".card-detail-modal");
  await expect(detail).toBeVisible({ timeout: 30_000 });
  return detail;
}


export { eventIdFromMessage } from "./message-evidence";


// Observe authentic sockets from page startup, then suppress live data while
// preserving handshakes, independent controls and HTTP resource reads.
export async function controlPrivateLiveHints(page: Page): Promise<{
  retireHttp: () => Promise<void>;
  suppress: () => Promise<void>;
  observations: () => { blocked_http_subscriptions: number; observed_websockets: number; dropped_live_frames: number };
  restore: () => Promise<void>;
}> {
  let http = 0;
  let sockets = 0;
  let dropped = 0;
  let active = false;
  let blockHttp = false;
  const httpMatch = (url: URL) => /\/_arkret\/self\/(account|committed-events|signals)\/subscribe$/.test(url.pathname);
  const socketMatch = (url: URL) => url.pathname.startsWith("/_arkret/");
  const activeHttp = new Set<Request>();
  const started = (request: Request) => {
    if (!blockHttp && httpMatch(new URL(request.url()))) activeHttp.add(request);
  };
  const finished = (request: Request) => { activeHttp.delete(request); };
  page.on("request", started);
  page.on("requestfinished", finished);
  page.on("requestfailed", finished);
  const handler = async (route: Route) => {
    if (!blockHttp) { await route.fallback(); return; }
    http += 1; await route.abort("connectionfailed");
  };
  await page.route(httpMatch, handler);
  await page.routeWebSocket(socketMatch, route => {
    sockets += 1;
    const server = route.connectToServer();
    const withhold = privateLiveFilter();
    server.onMessage(message => {
      if (active) {
        const frame = JSON.parse(message.toString());
        if (withhold(frame)) {
          if (frame.kind === "data") dropped += 1;
          return;
        }
      }
      route.send(message);
    });
  });
  return {
    retireHttp: async () => {
      blockHttp = true;
      if (activeHttp.size) {
        await page.context().setOffline(true);
        await page.context().setOffline(false);
      }
      await expect.poll(() => sockets, { timeout: 60_000 }).toBeGreaterThan(0);
      await expect.poll(() => activeHttp.size, { timeout: 30_000,
        message: "all pre-cut HTTP live subscriptions must retire before the private write" }).toBe(0);
    },
    suppress: async () => {
      // Retain the authenticated connection. A reconnect would revoke the
      // audience and require a fresh baseline before the first legal Send.
      expect(blockHttp).toBe(true);
      expect(activeHttp.size).toBe(0);
      active = true;
    },
    observations: () => ({ blocked_http_subscriptions: http, observed_websockets: sockets, dropped_live_frames: dropped }),
    restore: async () => {
      active = false;
      blockHttp = false;
      await page.unroute(httpMatch, handler);
      page.off("request", started);
      page.off("requestfinished", finished);
      page.off("requestfailed", finished);
      activeHttp.clear();
    },
  };
}


export function displayPairingCode(pairingCode: string): string {
  expect(pairingCode).toMatch(/^[0-9]{8}$/);
  return `${pairingCode.slice(0, 4)} ${pairingCode.slice(4)}`;
}
