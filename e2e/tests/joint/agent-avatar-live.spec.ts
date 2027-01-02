import { expectAcceptedAvatar } from "../../helpers/accepted-avatar";
import { expectAgentProvisionReceipt } from "../../helpers/agent-provision-receipt";
import { openManageAccounts } from "../../helpers/account-navigation";
import { test as jointTest, expect } from "../../helpers/joint-fixture";
import { decodeIngressEvents } from "../../helpers/event-ingress";
import { canonicalJson } from "../../helpers/coland-api";
import { openDpopUserPageFromSession, selfPathHeadersForDpopSession, type JointUserPage } from "../../helpers/users";
import { publicRequestFailure } from "../../helpers/secret-safe";
import type { Page, Route } from "../../helpers/arkret-test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";

type PersistentAgentClient = { user: JointUserPage; restart(beforeNavigate?: (page: Page) => Promise<void>): Promise<JointUserPage> };
const test = jointTest.extend<{ agentClient: PersistentAgentClient }>({
  jointAliceUserDataDir: async ({}, use) => {
    const prefix = path.join(os.tmpdir(), "cotest-agent-avatar-");
    const directory = await mkdtemp(prefix);
    try {
      await use(directory);
    } finally {
      if (!path.resolve(directory).startsWith(path.resolve(prefix))) throw new Error("unexpected browser custody directory");
      await rm(directory, { recursive: true, force: true });
    }
  },
  agentClient: async ({ jointUsers, browser, jointAliceUserDataDir }, use) => {
    if (!jointAliceUserDataDir) throw new Error("Agent avatar requires a durable controller profile");
    await jointUsers.alicePage.completeRecoveryKeySetupIfPrompted();
    await jointUsers.alicePage.acknowledgeRecommendedEncryptionPromptIfVisible();
    await use({
      user: jointUsers.alicePage,
      async restart(beforeNavigate) {
        const session = { ...jointUsers.aliceSession, ...await jointUsers.alicePage.currentSessionGrantOptions() };
        await jointUsers.alicePage.close();
        const reopened = await openDpopUserPageFromSession(browser, session, {
          persistentUserDataDir: jointAliceUserDataDir, resumePersistentProfile: true, beforeNavigate,
        });
        if (!reopened) throw new Error("Agent controller could not reopen its durable profile");
        jointUsers.alicePage = reopened.page;
        return reopened.page;
      },
    });
  },
});

test.use({ trace: "off", screenshot: "off", video: "off" });
test.setTimeout(720_000);

async function openAgentSettings(user: JointUserPage) {
  await user.page.bringToFront();
  await user.completeRecoveryKeySetupIfPrompted(5_000);
  await user.gotoSettings();
  await user.page.locator(".rail-agents:visible").click();
  await expect(user.page).toHaveURL(url => url.pathname === "/agents");
  await expect(user.page.locator(".agent-admin")).toBeVisible();
}

const avatarPng = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAwAAAAICAYAAADN5B7xAAAAy0lEQVR4nBXLIRXEMBBAwRURHBwRK6I4OCJWRHFwRXwRxcH18u/d8IkIbIEjMAOvwBVYgXfgE0jgG/gFRnRsHUfH7Hh1XB2r493x6UjHt+PX/yGxJY7ETLwSV2Il3olPIolv4pf/MLFNHBNz4jVxTayJ98RnIhPfid/8h8JWOAqz8CpchVV4Fz6FFL6FX/3DxrZxbMyN18a1sTbeG5+NbHw3fvsfwAYOMMELXGCBN/iAgC/48Q8H28FxMA9eB9fBOngffA5y8D34HfwBl3vzwZTfUBgAAAAASUVORK5CYII=",
  "base64",
);

for (const mode of ["avatar", "lost-responses", "retryable-profile", "account-switch", "provision-rejected", "profile-rejected", "no-avatar"] as const) {
  test(`Agent creation persists accepted avatar: ${mode} @fully-implemented`, async ({ jointUsers, agentClient, request }) => {
    let user = agentClient.user;
    let page = user.page;
    const policyUrl = new URL("/_arkret/self/recovery-policy", user.serverUrl).toString();
    const controllerPolicy = async () => {
      const session = { ...jointUsers.aliceSession, grantJwt: await user.currentSessionGrant() };
      const response = await request.get(policyUrl, {
        headers: selfPathHeadersForDpopSession(session, "GET", policyUrl),
      });
      const policy = response.ok() ? (await response.json()).active_policy : undefined;
      return { status: response.status(), activeForController: Boolean(policy
        && canonicalJson(policy.account_id) === canonicalJson(jointUsers.aliceSession.accountId)) };
    };
    if (!(await controllerPolicy()).activeForController) {
      await user.gotoHome();
      await user.completeRecoveryKeySetupIfPrompted(120_000);
    }
    await expect.poll(controllerPolicy, { timeout: 30_000 }).toEqual({ status: 200, activeForController: true });
    const slug = `avatar-${Date.now().toString(36)}`;
    let avatar: string | undefined;
    let agent: string | undefined;
    let pcr: string | undefined;
    let delegation: string | undefined;
    let lostProvision = false;
    let lostProfile = false;
    let profileAttempts = 0;
    let profileConfirmed = false;
    let holdProfile = mode === "retryable-profile" || mode === "account-switch";
    let rejectProvision = mode === "provision-rejected";
    let clientGeneration = 0;
    let retiredGeneration = 0;
    const profileBytes = new Set<string>();
    let rejectedIntent: { key: string; bytes: string } | undefined;
    const idempotencyKeys = new Set<string>();
    const provisionBytes = new Set<string>();
    const allocatedAgents = new Set<string>();
    const fetchLive = async (route: Route, generation: number, operation: string) => {
      try {
        return await route.fetch();
      } catch (error) {
        if (generation <= retiredGeneration && error instanceof Error
          && /Request context disposed|Target page, context or browser has been closed/.test(error.message)) {
          return null;
        }
        throw publicRequestFailure(error, "POST", operation);
      }
    };
    const restart = async (beforeNavigate?: (page: Page) => Promise<void>) => {
      retiredGeneration = clientGeneration;
      return agentClient.restart(beforeNavigate);
    };
    const installRoutes = async (target: Page) => {
      const generation = ++clientGeneration;
      await target.route("**/_arkret/self/agents", async route => {
        const request = route.request();
        if (request.method() !== "POST") return route.continue();
        const body = request.postDataJSON();
        expect(body.avatar_blob_ref).toBeUndefined();
        expect(body).not.toHaveProperty("phase");
        expect(body.genesis_event.event.producer_proof).toBeTruthy();
        const commitment = body.genesis_event.event.payload.birth_anchor_assertion.requested_scope_digest;
        expect(commitment).toMatch(/^sha256:[0-9a-f]{64}$/);
        expect(commitment).toBe(body.provision_event.event.payload.requested_scope_digest);
        expect(body.provision_event.event.producer_proof).toBeTruthy();
        const key = request.headers()["idempotency-key"];
        expect(key).toBeTruthy();
        const bytes = canonicalJson(body);
        if (rejectProvision) {
          expect(rejectedIntent).toBeUndefined();
          rejectedIntent = { key, bytes };
          return route.fulfill({ status: 403, contentType: "application/problem+json", body: JSON.stringify({
            type: "https://arkret.org/problems/capability_denied", title: "Capability denied",
            status: 403, detail: "Avatar test controller create denial",
          }) });
        }
        // A terminal refusal retires the original intent. Only an explicit second
        // submission can create a new one. Retries of that intent stay byte-identical.
        if (mode === "provision-rejected") {
          expect(rejectedIntent).toBeDefined();
          expect(key).not.toBe(rejectedIntent?.key);
          expect(bytes).not.toBe(rejectedIntent?.bytes);
        }
        idempotencyKeys.add(key);
        provisionBytes.add(bytes);
        const response = await fetchLive(route, generation, "Agent provisioning");
        if (!response) return;
        expect(response.ok()).toBe(true);
        const result = await response.json();
        expectAgentProvisionReceipt(request, result);
        allocatedAgents.add(result.agent_id);
        agent = result.agent_id;
        pcr = result.principal_control_realm_id;
        delegation = body.genesis_event.event.event_id;
        if (mode === "lost-responses" && generation === 1) {
          await route.abort("failed");
          lostProvision = true;
          return;
        }
        await route.fulfill({ response });
      });
      await target.route("**/_arkret/self/events", async route => {
        const request = route.request();
        if (request.method() !== "POST") return route.continue();
        const events = decodeIngressEvents(request.postData());
        const profile = events.find(event => event.kind === "ak.actor_profile.create");
        if (!profile) return route.continue();
        profileAttempts++;
        profileBytes.add(canonicalJson(profile));
        expect(profile.actor_id).toEqual({ kind: "account", account_id: {
          principal_id: agent, station_id: jointUsers.aliceSession.accountId.station_id,
        } });
        expect(profile.executed_by).toEqual({ kind: "account", account_id: jointUsers.aliceSession.accountId });
        expect(profile.authorization_ref).toBe(delegation);
        expect(profile.scope_ref).toEqual({ kind: "realm", realm_id: pcr });
        expect(profile.payload?.object).toMatchObject({ principal_id: agent, actor_kind: "agent",
          avatar_blob_ref: avatar, accountable_principal_ids: [jointUsers.aliceSession.accountId.principal_id] });
        if (holdProfile) {
          return route.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({
            type: "https://arkret.org/problems/temporarily_unavailable", title: "Temporarily unavailable",
            status: 503, detail: "Avatar test retry boundary",
          }) });
        }
        if (mode === "profile-rejected") {
          return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({
            status: "rejected", reason_code: "capability_denied",
          }) });
        }
        const response = await fetchLive(route, generation, "Agent Profile submission");
        if (!response) return;
        expect(response.ok()).toBe(true);
        const outcome = await response.json();
        expect(outcome.commit.event_id).toBe(profile.event_id);
        if (mode === "lost-responses" && generation === 2) {
          await route.abort("failed");
          lostProfile = true;
          return;
        }
        await route.fulfill({ response });
        profileConfirmed = true;
      });
    };
    await installRoutes(page);
    await openAgentSettings(user);
    await page.locator(".agent-admin-create-open-button").click();
    await page.locator(".agent-admin-provision-agent-slug").locator("input, textarea").fill(slug);
    if (mode !== "no-avatar") {
      const avatarPath = test.info().outputPath("agent.png");
      await writeFile(avatarPath, avatarPng);
      const [chooser] = await Promise.all([
        page.waitForEvent("filechooser"),
        page.locator("button.agent-admin-avatar-input").click(),
      ]);
      await chooser.setFiles(avatarPath);
      const crop = page.locator(".avatar-crop-editor");
      try {
        await expect(crop).toBeVisible();
      } catch (error) {
        const diagnostic = await page.evaluate(() => {
          const status = document.querySelector(".agent-admin .avatar-uploader-controls > .muted")?.textContent ?? "";
          return {
            statusKind: status === "" ? "empty" : status.startsWith("Adjust crop") ? "selected"
              : status.startsWith("Could not decode image") ? "decode-error"
              : status.startsWith("Could not start image read") ? "spawn-error" : "other",
            files: Array.from(document.querySelectorAll<HTMLInputElement>('input[type="file"]'))
              .map(input => Array.from(input.files ?? []).map(file => ({ size: file.size, type: file.type }))),
            cropCount: document.querySelectorAll(".avatar-crop-editor").length,
          };
        });
        await test.info().attach("safe-avatar-picker-boundary", {
          contentType: "application/json", body: JSON.stringify(diagnostic),
        });
        throw error;
      }
      const [uploaded] = await Promise.all([
        page.waitForResponse(response => response.request().method() === "POST"
          && new URL(response.url()).pathname === "/_arkret/self/blobs/upload"),
        crop.getByRole("button", { name: "Save avatar", exact: true }).click(),
      ]);
      expect(uploaded.ok()).toBe(true);
      avatar = (await uploaded.json()).blob_ref;
      expect(avatar).toMatch(/^ak:blob:/);
      await expect(crop).toHaveCount(0);
    }
    await page.locator(".agent-admin-provision-button").click();
    if (mode === "provision-rejected") {
      await expect(page.locator(".agent-admin .write-status")).toContainText("Agent creation was rejected. Submitting again starts a new request", { timeout: 180_000 });
      await expect(page.locator(".agent-admin-provision-agent-slug").locator("input, textarea")).toHaveValue(slug);
      await expect(page.locator(".agent-admin .avatar-uploader-preview .avatar-img")).not.toHaveClass(/generated-avatar/);
      expect(rejectedIntent).toBeDefined();
      expect(allocatedAgents.size).toBe(0);
      expect(profileAttempts).toBe(0);
      rejectProvision = false;
      await page.locator(".agent-admin-provision-button").click();
    }
    if (mode === "lost-responses") {
      await expect.poll(() => lostProvision, { timeout: 180_000 }).toBe(true);
      user = await restart(installRoutes);
      page = user.page;
      await expect.poll(() => lostProfile, { timeout: 180_000 }).toBe(true);
      user = await restart(installRoutes);
      page = user.page;
      await expect.poll(() => profileConfirmed, { timeout: 180_000 }).toBe(true);
      expect(profileAttempts).toBeGreaterThan(1);
      await openAgentSettings(user);
    } else if (mode === "account-switch") {
      await expect(page.locator(".agent-admin .write-status")).toContainText("Agent was created; its avatar is still pending", { timeout: 180_000 });
      await page.bringToFront();
      const accountPage = await openManageAccounts(page);
      await expect(accountPage).toBeVisible();
      const originalProfile = await page.evaluate(() => JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}").active_account?.profile_id ?? "");
      expect(originalProfile).not.toBe("");
      await accountPage.getByRole("button", { name: "Sign in to another account", exact: true }).click();
      await expect(page.locator(".auth-panel")).toBeVisible();
      await expect(page.locator(".shell.app")).toHaveCount(0);
      const beforeSwitch = profileAttempts;
      holdProfile = false;
      // Observe a complete retry interval while the original account is inactive.
      await page.waitForTimeout(6_000);
      expect(profileAttempts).toBe(beforeSwitch);
      await page.getByRole("button", { name: "Back to previous account", exact: true }).click();
      await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
      await expect.poll(() => page.evaluate(() =>
        JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}").active_account?.profile_id,
      )).toBe(originalProfile);
      await expect.poll(() => profileConfirmed, { timeout: 180_000 }).toBe(true);
      await openAgentSettings(user);
    } else if (mode === "retryable-profile") {
      await expect(page.locator(".agent-admin .write-status")).toContainText("Agent was created; its avatar is still pending", { timeout: 180_000 });
      await expect(page.locator(".agent-admin-provision-agent-slug").locator("input, textarea")).toHaveValue(slug);
      holdProfile = false;
      await expect(page.locator(".agent-admin .write-status")).toContainText("Created", { timeout: 180_000 });
      await expect(page.locator('.agent-admin-detail-pane:has(> .event-head :text-is("Create agent"))')).toHaveCount(0);
    } else if (mode === "profile-rejected") {
      await expect(page.locator(".agent-admin .write-status")).toContainText("Agent was created; its avatar is still pending", { timeout: 180_000 });
      await expect(page.locator(".agent-admin .write-status")).toContainText("capability_denied");
      await expect(page.locator(".agent-admin-provision-agent-slug").locator("input, textarea")).toHaveValue(slug);
      await expect(page.locator(".agent-admin .avatar-uploader-preview .avatar-img")).not.toHaveClass(/generated-avatar/);
    } else {
      await expect(page.locator(".agent-admin .write-status")).toContainText("Created", { timeout: 180_000 });
      await expect(page.locator('.agent-admin-detail-pane:has(> .event-head :text-is("Create agent"))')).toHaveCount(0);
    }
    await expect.poll(() => agent, { timeout: 180_000 }).toMatch(/^ak:did_core:/);
    for (let reload = 0; reload < 2; reload++) {
      const readStartedAt = Date.now();
      const listed = page.waitForResponse(response => response.request().method() === "GET"
        && response.request().timing().startTime >= readStartedAt
        && new URL(response.url()).pathname === "/_arkret/self/agents");
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect(page).toHaveURL(url => url.pathname === "/agents");
      const listResponse = await listed;
      expect(listResponse.status()).toBe(200);
      const directory = await listResponse.json();
      const matching = directory.agents.filter((row: { agent_id: string }) => row.agent_id === agent);
      expect(matching).toHaveLength(1);
      const acceptedAvatar = mode === "profile-rejected" ? undefined : avatar;
      expect(matching[0].avatar_blob_ref).toBe(acceptedAvatar);
      const row = page.locator(".agent-admin-row").filter({ hasText: slug });
      await expect(row).toHaveCount(1);
      const image = row.locator(".agent-admin-row-avatar");
      if (acceptedAvatar) await expectAcceptedAvatar(image, acceptedAvatar, 120_000);
      else await expect(image).toHaveClass(/generated-avatar/);
      await expect.poll(async () => {
        const bounds = await image.boundingBox({ timeout: 1_000 }).catch(() => null);
        return bounds && { width: bounds.width, height: bounds.height };
      }, { timeout: 30_000 }).toEqual({ width: 36, height: 36 });
      const details = page.waitForResponse(response => response.request().method() === "GET"
        && decodeURIComponent(new URL(response.url()).pathname).endsWith(`/_arkret/self/agents/${agent}`));
      await row.click();
      // A selected row may already have loaded its authoritative details on mount.
      await page.locator(".agent-admin-filter-paused").click();
      await page.locator(".agent-admin-filter-all").click();
      await row.click();
      const detailResponse = await details;
      expect(detailResponse.status()).toBe(200);
      expect((await detailResponse.json()).agent.avatar_blob_ref).toBe(acceptedAvatar);
    }
    expect(allocatedAgents.size).toBe(1);
    expect(idempotencyKeys.size).toBe(1);
    expect(provisionBytes.size).toBe(1);
    expect(profileBytes.size).toBe(mode === "no-avatar" ? 0 : 1);
    const before = profileAttempts;
    // A duplicate upload during the next retry interval is a failure.
    await page.waitForTimeout(6_000);
    expect(profileAttempts).toBe(before);
    const cold = await restart();
    const directoryRead = cold.page.waitForResponse(response => response.request().method() === "GET"
      && new URL(response.url()).pathname === "/_arkret/self/agents")
      .then(response => response.json());
    await openAgentSettings(cold);
    const coldDirectory = await directoryRead;
    expect(coldDirectory.agents.filter((row: { agent_id: string }) => row.agent_id === agent)).toHaveLength(1);
    expect(coldDirectory.agents.find((row: { agent_id: string }) => row.agent_id === agent).avatar_blob_ref)
      .toBe(mode === "profile-rejected" ? undefined : avatar);
    await expect(cold.page.locator(".agent-admin-row").filter({ hasText: slug })).toHaveCount(1);
    await openAgentSettings(jointUsers.bobPage);
    await expect(jointUsers.bobPage.page.locator(".agent-admin-row").filter({ hasText: slug })).toHaveCount(0);
  });
}
