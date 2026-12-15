import { accountRow } from "../../helpers/product-locators";
import { contactMessage } from "../../helpers/contact-product-ui";
import type { ContactView } from "../../helpers/generated/spec-wire-objects";
import { expect, type APIRequestContext } from "../../helpers/arkret-test";
import {
  requestContactArkret,
  respondContactArkret,
} from "../../helpers/contact-api";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import { test as jointTest } from "../../helpers/joint-fixture";
import { publicRequestFailure } from "../../helpers/secret-safe";
import { accountActorId, canonicalJson, sha256CanonicalJson } from "../../helpers/coland-api";
import {
  selfPathHeadersForDpopSession,
  type DpopUserSession,
  type JointUserPage,
} from "../../helpers/users";

jointTest.describe.configure({ mode: "serial" });

jointTest.describe("Contacts agent hierarchy @fully-implemented", () => {
  jointTest(
    "pins self first, hides never-effective own agents, and hides non-receiving contact agents",
    async ({ jointRealm, request }) => {
      jointTest.setTimeout(360_000);
      const stamp = Date.now();
      const slug = `contacts-${stamp.toString(36)}`;
      await jointRealm.bobPage.completeRecoveryKeySetupIfPrompted(30_000);
      const pendingAgentId = await provisionPendingAgent(
        request,
        jointRealm.aliceSession,
        jointRealm.alicePage,
        slug,
      );
      await establishDirectMessageContact(
        request,
        jointRealm.aliceSession,
        jointRealm.bobSession,
      );
      const realBobContacts = await listContacts(
        request,
        jointRealm.bobSession,
      );
      const realAliceRow = realBobContacts.find(
        (row) =>
          canonicalJson(row.peer) ===
          canonicalJson({
            kind: "human",
            account_id: jointRealm.aliceSession.accountId,
          }),
      );
      expect(realAliceRow).toBeTruthy();
      expect(realAliceRow?.contact_agents ?? []).toHaveLength(0);
      const realAliceContacts = await listContacts(request, jointRealm.aliceSession);
      expect(realAliceContacts.some((row) =>
        canonicalJson(row.peer) === canonicalJson({
          kind: "human", account_id: jointRealm.bobSession.accountId,
        }) && row.state === "accepted",
      )).toBe(true);

      const alicePage = jointRealm.alicePage.page;
      const bobPage = jointRealm.bobPage.page;
      // Refresh both real accepted projections. The responder is still the
      // only eligible founder; either participant may need another user open
      // while the founding evidence converges.
      await Promise.all([bobPage, alicePage].map(page => page.reload({ waitUntil: "domcontentloaded" })));
      const participants = [
        [bobPage, jointRealm.aliceSession.accountId],
        [alicePage, jointRealm.bobSession.accountId],
      ] as const;
      await Promise.all(participants.map(async ([page, peer]) => {
        await page.getByRole("link", { name: "Contacts", exact: true }).click();
        await expect(async () => {
          if (!new URL(page.url()).pathname.startsWith("/direct/")) {
            const message = await contactMessage(page, peer);
            await message.click({ timeout: 5_000 });
          }
          await expect(page).toHaveURL(/\/direct\/ak:realm:.*\/ak:strand:/, { timeout: 8_000 });
        }).toPass({ timeout: 180_000, intervals: [2_000] });
      }));
      expect(new URL(alicePage.url()).pathname).toBe(new URL(bobPage.url()).pathname);

      await alicePage.goto("/direct/new", { waitUntil: "domcontentloaded" });
      const aliceGroups = alicePage.locator(".contact-sidebar-group");
      const aliceSelfGroup = alicePage.locator(".contact-sidebar-self-group");
      await expect(aliceGroups.first()).toHaveClass(/\bcontact-sidebar-self-group\b/);
      await expect(accountRow(aliceSelfGroup, ".contact-sidebar-self-row", jointRealm.aliceSession.accountId)).toBeVisible();
      await expect(aliceSelfGroup).toContainText("ME");

      // The Contacts sidebar is a chat surface: only agents that ever became
      // effective (active / paused) belong here. The freshly provisioned
      // agent is still not ready with runtime_key_missing, so it must stay out of the
      // sidebar and out of the Agents count pill until pairing completes;
      // it remains manageable in My Agents. Wait for Bob's
      // contact row first — contacts and own agents land from the same
      // sidebar load, so this guards against asserting before data arrives.
      const bobContact = accountRow(alicePage, ".direct-conversation-row", jointRealm.bobSession.accountId);
      await expect(bobContact).toBeVisible({ timeout: 30_000 });
      await expect(bobContact).toHaveCount(1);
      await expect(
        aliceSelfGroup.locator(
          ".contact-sidebar-agent-row",
        ).filter({ has: alicePage.getByText(`Agent: ${pendingAgentId} · Controller: ${jointRealm.alice.id}`, { exact: true }) }),
      ).toHaveCount(0);
      await expect(aliceSelfGroup).not.toContainText("Agents");

      const allowedAgent = {
        actor_id: accountActorId(`ak:did_core:web:agents.joint-e2e.local:${stamp}`),
        controller_account_id: jointRealm.aliceSession.accountId,
        display_name: `Alice Allowed Agent ${stamp}`,
        agent_slug: `allowed-${stamp.toString(36)}`,
        direct_conversation: {
          realm_id: "ak:realm:AdrCf1FpSdW2-osrupL1Va1DkS3PNlzZsPum0wyLnQwz",
          main_strand_id: "ak:strand:AQAG6N7vDa1nxssksTCIdqNm-FTDJoKuBrHIclJ7FBy0",
          binding_event_ref: "ak:event:ARn7D_ihLMur4IPmD8Tz75ZThvC26r14I60hC2_uRS8q",
          state: "found",
        },
      };
      // The live API assertion above owns the permission/filtering contract.
      // This one-response overlay isolates Inkson's positive nested-row and
      // navigation behavior without fabricating server state in a database.
      await bobPage.route(
        ({ pathname }) => pathname === "/_arkret/self/contacts",
        async (route) => {
          if (route.request().method() !== "GET") {
            await route.continue();
            return;
          }
          const upstream = await route.fetch().catch((error: unknown) => {
            throw publicRequestFailure(error, "GET", "ak.self.contact.read.list.v1");
          });
          const body = (await upstream.json()) as {
            contacts?: Array<Record<string, unknown>>;
          };
          const contacts = (body.contacts ?? []).map((row) =>
            canonicalJson(row.peer) ===
            canonicalJson({
              kind: "human",
              account_id: jointRealm.aliceSession.accountId,
            })
              ? {
                  ...row,
                  direct_conversation:
                    row.direct_conversation ?? allowedAgent.direct_conversation,
                  contact_agents: [allowedAgent],
                }
              : row,
          );
          await route.fulfill({
            response: upstream,
            json: { ...body, contacts },
          });
        },
      );
      try {
        await bobPage.goto("/direct/new", { waitUntil: "domcontentloaded" });
        const bobGroups = bobPage.locator(".contact-sidebar-group");
        await expect(bobGroups.first()).toHaveClass(/\bcontact-sidebar-self-group\b/);
        const aliceContact = accountRow(bobPage, ".direct-conversation-row", jointRealm.aliceSession.accountId);
        await expect(aliceContact).toBeVisible({ timeout: 30_000 });
        await expect(aliceContact).toHaveCount(1);
        const aliceGroup = bobPage
          .locator(".contact-sidebar-group")
          .filter({ has: aliceContact });
        const toggle = aliceGroup.locator(".contact-sidebar-agent-toggle");
        await expect(toggle).toContainText("Agents 1");
        await toggle.click();
        const allowedAgentRow = aliceGroup
          .locator(".contact-sidebar-agent-row")
          .filter({ hasText: allowedAgent.display_name });
        await expect(allowedAgentRow).toBeVisible();
        await expect(allowedAgentRow.getByText(`Agent: ${canonicalJson(allowedAgent.actor_id)} · Controller: ${canonicalJson(jointRealm.aliceSession.accountId)}`, { exact: true })).toHaveCount(1);
        await allowedAgentRow.click();
        await expect
          .poll(() => new URL(bobPage.url()).pathname)
          .toBe(
            `/direct/${allowedAgent.direct_conversation.realm_id}/${allowedAgent.direct_conversation.main_strand_id}`,
          );
        } finally {
        // Drain intercepted requests before fixture teardown closes the context.
        await bobPage.unrouteAll({ behavior: "wait" });
      }
    },
  );
});

function asJsonObject(value: unknown, where: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`${where} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function requiredString(
  object: Record<string, unknown>,
  field: string,
  where: string,
): string {
  const value = object[field];
  if (typeof value !== "string" || value.length === 0) {
    throw new Error(`${where}.${field} must be a non-empty string`);
  }
  return value;
}

async function provisionPendingAgent(
  request: APIRequestContext,
  controller: DpopUserSession,
  controllerPage: JointUserPage,
  agentSlug: string,
): Promise<string> {
  const url = `${colandBaseUrl()}/_arkret/self/agents`;
  const page = controllerPage.page;
  await controllerPage.gotoSettings();
  await page.locator(".rail-agents:visible").click();
  await expect(page).toHaveURL(/\/agents(?:\?|$)/);
  await page.locator(".agent-admin-create-open-button").click();
  await expect(page.locator('.agent-admin-detail-pane:has(> .event-head :text-is("Create agent"))')).toBeVisible();
  await page.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill(agentSlug);
  await expect(page.locator(".agent-admin-provision-button")).toBeEnabled();

  let releaseCommit = () => {};
  const commitGate = new Promise<void>((resolve) => {
    releaseCommit = resolve;
  });
  let observeCommit = (_body: Record<string, unknown>) => {};
  const commitObserved = new Promise<Record<string, unknown>>((resolve) => {
    observeCommit = resolve;
  });
  const holdCommit = async (route: Parameters<Parameters<typeof page.route>[1]>[0]) => {
    const intercepted = route.request();
    if (intercepted.method() === "POST") {
      const body = asJsonObject(intercepted.postDataJSON(), "provision request");
      if (body.phase === "commit") {
        observeCommit(body);
        await commitGate;
      }
    }
    await route.continue();
  };
  await page.route("**/_arkret/self/agents", holdCommit);

  try {
    const prepareResponsePromise = page.waitForResponse(
      (response) => {
        const outgoing = response.request();
        return (
          outgoing.method() === "POST" &&
          new URL(outgoing.url()).pathname === "/_arkret/self/agents" &&
          (outgoing.postDataJSON() as { phase?: string }).phase === "prepare"
        );
      },
      { timeout: 90_000 },
    );
    await page.locator(".agent-admin-provision-button").click();
    const prepareResponse = await prepareResponsePromise;
    const prepareText = await prepareResponse.text();
    expect(prepareResponse.status(), prepareText).toBe(200);
    const preparation = asJsonObject(
      JSON.parse(prepareText),
      "Agent provision prepare outcome",
    );
    expect(preparation.status).toBe("awaiting_controller_event");
    const agentId = requiredString(preparation, "agent_id", "prepare outcome");
    // The prepare phase is allocation-only.  The controller derives the Agent
    // PCR id from its locally frozen genesis Event and first discloses it in
    // the commit; the Station must not allocate or predict it here.
    expect(preparation).not.toHaveProperty("principal_control_realm_id");
    const controllerRealmId = requiredString(
      preparation,
      "controller_realm_id",
      "prepare outcome",
    );
    const allocationHandle = requiredString(
      preparation,
      "allocation_handle",
      "prepare outcome",
    );
    expect(preparation).not.toHaveProperty("requested_scope_digest");
    expect(agentId).toMatch(/^ak:did_core:/);
    expect(controllerRealmId).toMatch(/^ak:realm:/);
    expect(allocationHandle).toBeTruthy();

    const commit = await commitObserved;
    const principalControlRealmId = requiredString(
      commit,
      "principal_control_realm_id",
      "Agent provision commit",
    );
    expect(principalControlRealmId).toMatch(/^ak:realm:/);
    expect(commit.agent_id).toBe(agentId);
    expect(commit.principal_control_realm_id).toBe(principalControlRealmId);
    expect(commit.allocation_handle).toBe(allocationHandle);
    expect(typeof commit.operation_id).toBe("string");
    expect(typeof commit.idempotency_key).toBe("string");
    expect(commit.slug).toBe(agentSlug);
    const requestedScopeDigest = `sha256:${sha256CanonicalJson({
      agent_id: agentId,
      controller_principal_id: controller.user.id,
      kind: "ak.agent.requested_scope_commitment.v1",
      requested_scope: asJsonObject(commit.requested_scope, "Agent requested scope"),
    })}`;
    const provisionSubmission = asJsonObject(
      commit.provision_event,
      "Agent provision commit.provision_event",
    );
    const provisionEvent = asJsonObject(
      provisionSubmission.event,
      "Agent provision EventInitialSubmission.event",
    );
    expect(provisionEvent.kind).toBe("ak.agent.provision");
    expect(provisionEvent.actor_id).toEqual(accountActorId(controller.user.id));
    expect(provisionEvent.scope_ref).toEqual({ kind: "realm", realm_id: controllerRealmId });
    expect(provisionEvent.producer_proof).toMatchObject({
      kind: "detached_jws",
      verification_method: `${controller.user.did}#${controller.user.deviceId}`,
      event_digest: expect.stringMatching(/^sha256:[0-9a-f]{64}$/),
      jws: expect.any(String),
    });
    expect(provisionEvent).not.toHaveProperty("proofs");
    const provisionPayload = asJsonObject(
      provisionEvent.payload,
      "ak.agent.provision payload",
    );
    expect(provisionPayload.schema).toBe("ak.schema.agent_provision.v1");
    expect(provisionPayload.agent_id).toBe(agentId);
    expect(provisionPayload.controller_principal_id).toBe(controller.user.id);
    expect(provisionPayload.principal_control_realm_id).toBe(
      principalControlRealmId,
    );
    expect(provisionPayload.agent_slug).toBe(agentSlug);
    expect(provisionPayload.requested_scope_digest).toBe(requestedScopeDigest);

    // prepare is allocation-only: before commit is released, the Agent MUST
    // not exist in the durable self projection and no pairing handle exists.
    const beforeCommit = await request.get(url, {
      headers: selfPathHeadersForDpopSession(controller, "GET", url),
    });
    const beforeCommitText = await beforeCommit.text();
    expect(beforeCommit.status(), beforeCommitText).toBe(200);
    const beforeCommitBody = asJsonObject(
      JSON.parse(beforeCommitText),
      "Agent list before provision commit",
    );
    const beforeCommitAgents = Array.isArray(beforeCommitBody.agents)
      ? beforeCommitBody.agents
      : [];
    expect(
      beforeCommitAgents.some((agent) => {
        const candidate = asJsonObject(agent, "Agent list entry");
        return candidate.agent_id === agentId;
      }),
    ).toBeFalsy();

    const commitResponsePromise = page.waitForResponse((response) => {
      const outgoing = response.request();
      return (
        outgoing.method() === "POST" &&
        new URL(outgoing.url()).pathname === "/_arkret/self/agents" &&
        asJsonObject(outgoing.postDataJSON(), "Agent provision request").phase ===
          "commit"
      );
    });
    const terminal = page.waitForResponse(response =>
      response.status() === 201 && response.request().method() === "POST"
      && new URL(response.url()).pathname === "/_arkret/self/agents"
      && response.request().postDataJSON().operation_id === commit.operation_id,
      { timeout: 180_000 });
    releaseCommit();
    const commitResponse = await commitResponsePromise;
    const commitText = await commitResponse.text();
    expect(commitResponse.status(), commitText).toBe(200);
    const awaitingPcrGenesis = asJsonObject(
      JSON.parse(commitText),
      "Agent provision awaiting-PCR-genesis outcome",
    );
    expect(awaitingPcrGenesis.status).toBe("awaiting_pcr_genesis");
    expect(awaitingPcrGenesis.agent_id).toBe(agentId);
    expect(awaitingPcrGenesis.principal_control_realm_id).toBe(
      principalControlRealmId,
    );
    expect(awaitingPcrGenesis).not.toHaveProperty("requested_scope_digest");

    // The client now submits and seals the separately frozen Agent PCR
    // genesis and publishes the DID binding before exposing the target.
    const first = await (await terminal).json();
    await expect(page.locator(".agent-admin .write-status")).toContainText("Created", { timeout: 180_000 });
    expect(first.agent_account_id).toEqual(accountActorId(agentId).account_id);
    expect(first.controller_account_id).toEqual(controller.accountId);
    expect(new URL(first.station_base_url).href).toBe(new URL(colandBaseUrl()).href);
    expect(new URL(first.auth_base_url).href).toBe(new URL(coauthBaseUrl()!).href);

    // Exact commit replay after those external acceptance steps returns the
    // first terminal materialization without minting another pairing handle.
    const retry = await request.post(url, {
      headers: selfPathHeadersForDpopSession(controller, "POST", url),
      data: commit,
    });
    const retryText = await retry.text();
    expect(retry.status(), retryText).toBe(201);
    const completed = asJsonObject(
      JSON.parse(retryText),
      "Agent provision complete outcome",
    );
    expect(completed.status).toBe("complete");
    expect(completed.agent_id).toBe(agentId);
    expect(completed.principal_control_realm_id).toBe(principalControlRealmId);
    expect(completed).not.toHaveProperty("requested_scope_digest");
    expect(completed).not.toHaveProperty("pairing_request_id");
    expect(completed).not.toHaveProperty("pairing_code");
    expect(completed).not.toHaveProperty("expires_at");
    expect(canonicalJson(completed) === canonicalJson(first), "identical terminal receipt").toBe(true);
    return requiredString(completed, "agent_id", "complete outcome");
  } finally {
    releaseCommit();
    await page.unroute("**/_arkret/self/agents", holdCommit);
  }
}

async function establishDirectMessageContact(
  request: APIRequestContext,
  requester: DpopUserSession,
  responder: DpopUserSession,
): Promise<void> {
  const { outcome } = await requestContactArkret(
    request,
    requester.grantJwt,
    responder.user.id,
    { requestedScopes: ["direct_message"] },
  );
  const responded = await respondContactArkret(
    request,
    responder.grantJwt,
    {
      requestId: outcome.request_event_ref,
      requesterId: requester.user.id,
      action: "accept",
      grantedScopes: ["direct_message"],
    },
  );
  expect(responded.state).toBe("accepted");
}

async function listContacts(
  request: APIRequestContext,
  session: DpopUserSession,
): Promise<ContactView[]> {
  const url = `${colandBaseUrl()}/_arkret/self/contacts`;
  const response = await request.get(url, {
    headers: selfPathHeadersForDpopSession(session, "GET", url),
  });
  const text = await response.text();
  expect(response.status(), text).toBe(200);
  const body = JSON.parse(text) as { contacts?: ContactView[] };
  return body.contacts ?? [];
}
