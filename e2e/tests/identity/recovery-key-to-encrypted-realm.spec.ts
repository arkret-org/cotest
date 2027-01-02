import { createFirstDiscussionFromGuide, createFirstDiscussionFromSetup, openEmptyRealmFromSetup, prepareFirstDiscussion } from "../../helpers/first-discussion";
import { requestedSnapshotRealm } from "../../helpers/snapshot-url";
import { decodeIngressEvents, eventIsInRealm } from "../../helpers/event-ingress";
import { expect, test, type Page, type Response } from "../../helpers/arkret-test";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
// The mock_email delivery boundary supplies the verification code; registration stays in the UI.
import { expectIdentityEntry } from "../../helpers/real-oidc-login";
import { registrationEmailCode } from "../../helpers/coauth-register";
import { openUserPage, uniqueUser } from "../../helpers/users";
import { assertAuthoritySubmitOutcome, retypeEventDerivedId } from "../../helpers/coland-api";
import { enterSecretText } from "../../helpers/secret-input";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isDeepStrictEqual } from "node:util";

test.use({ trace: "off", video: "off", screenshot: "off" });

type ProtocolHit = {
  method: string;
  path: string;
  status: number;
  observedAt: number;
  requestRealmId?: string;
  requestBody?: Record<string, unknown>;
  responseBody?: Record<string, unknown>;
  errorCode?: string;
};

test.describe("identity.recovery-key-to-encrypted-realm @fully-implemented", () => {
  for (const cut of ["none", "accepted_create_response_loss", "accepted_discussion_response_loss", "accepted_default_selection_response_loss"] as const) {
  test("fresh browser registration creates, writes, and reloads plaintext and encrypted Realms; " + cut, async ({
    browser,
    request,
  }) => {
    test.setTimeout(600_000);
    const coauth = coauthBaseUrl();
    if (!coauth) {
      throw new Error(
        "canonical encrypted-Realm journey requires the Coauth preflight to succeed",
      );
    }

    const user = uniqueUser("canonical-encrypted-realm");
    const password = "1amTester!";
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), "arkret-live-creator-"));
    let jointPage = await openUserPage(browser, user, {
      persistentUserDataDir: profile,
      neutralLoginConfig: true,
      autoCompleteRecoveryKeySetup: false,
    });
    let page = jointPage.page;
    const protocolHits: ProtocolHit[] = [];
    const protocolDiagnostics: string[] = [];
    const pendingBootstrapReads = new Map<Page, Set<string>>();
    observeProtocol(page, protocolHits, protocolDiagnostics, pendingBootstrapReads);

    try {
      await test.step("register and authorize through the product UI", async () => {
        await jointPage.gotoLogin();
        await page.locator(".auth-station-field input").fill(colandBaseUrl());
        await page.locator(".auth-primary").click();

        await page.getByRole("link", { name: /create account/i }).click();
        await page.getByLabel("Username", { exact: true }).fill(user.name);
        await page
          .getByLabel("Email address", { exact: true })
          .fill(`${user.name}@example.test`);
        const passwordFields = page.locator('input[type="password"]');
        await expect(passwordFields).toHaveCount(2);
        await passwordFields.nth(0).fill(password);
        await passwordFields.nth(1).fill(password);
        await page.getByRole("button", { name: /create account/i }).click();

        const verificationCode = page.getByLabel("Verification code", { exact: true });
        await expect(verificationCode).toBeVisible({ timeout: 120_000 });
        const deliveredCode = await registrationEmailCode(
          request,
          `${user.name}@example.test`,
        );
        const verify = page.getByRole("button", { name: /^verify$/i });
        await expect
          .poll(
            async () => {
              if (!(await verificationCode.isVisible().catch(() => false))) {
                return true;
              }
              await verificationCode.fill(deliveredCode);
              await verify.click();
              return !(await verificationCode.isVisible().catch(() => false));
            },
            {
              timeout: 30_000,
              intervals: [500],
              message:
                "Coauth must accept the delivered email verification code",
            },
          )
          .toBe(true);

        const displayName = page.getByLabel("Display Name", { exact: true });
        const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
        const finishRegistration = page.getByRole("button", { name: /^create account$/i });
        await expect(displayName.or(approve).or(finishRegistration)).toBeVisible({ timeout: 120_000 });
        if (await displayName.isVisible()) {
          await displayName.fill(user.displayName);
          await page.getByRole("button", { name: /^continue$/i }).click();
        }

        await expect(approve.or(finishRegistration)).toBeVisible({ timeout: 120_000 });
        if (await finishRegistration.isVisible()) await finishRegistration.click();
        await expect(approve).toBeVisible({ timeout: 120_000 });
        await approve.click();

        await expectIdentityEntry(page, ".choose-new-identity");
        await page.locator(".choose-new-identity").click();
        const words = page
          .locator(".onboarding-recovery-key-display")
          .locator(".rk-word");
        await expect(words).toHaveCount(24, { timeout: 120_000 });
        const recoveryKey = (await words.allTextContents())
          .map((word) => word.trim())
          .join(" ");
        expect(recoveryKey.split(/\s+/)).toHaveLength(24);
        await enterSecretText(page, page.getByLabel("Re-enter the 24 words", { exact: true }), recoveryKey);
        await page.locator(".onboarding-bind-identity").click();
        const continueSetup = page.locator(".onboarding-continue")
          .and(page.getByRole("button", { name: "Continue", exact: true }));
        await expect
          .poll(
            async () => {
              if (await continueSetup.isVisible().catch(() => false)) {
                return "complete";
              }
              if (new URL(page.url()).pathname === "/login") {
                return `unexpected-login\n${protocolDiagnostics.join("\n")}`;
              }
              return "pending";
            },
            { timeout: 240_000 },
          )
          .toBe("complete");
        await continueSetup.click();
        await expect(page.locator(".shell.app")).toBeVisible({
          timeout: 120_000,
        });
      });

      const identity = await readActiveIdentity(page);
      expect(identity.coreId).toMatch(/^ak:did_core:/);
      expect(identity.did).toMatch(/^did:/);
      expect(identity.coreId).not.toBe(identity.did);

      await test.step("Inkson publishes its RFC 9420 KeyPackage", async () => {
        await expect
          .poll(
            () =>
              protocolHits.find(
                (hit) =>
                  hit.path === "/_arkret/self/keys/keypackages/upload" &&
                  hit.status === 200,
              ),
            { timeout: 180_000 },
          )
          .toBeTruthy();
        const upload = protocolHits.find(
          (hit) =>
            hit.path === "/_arkret/self/keys/keypackages/upload" &&
            hit.status === 200,
        )!;
        expect(upload.requestBody?.actor_id).toEqual({ kind: "account", account_id: identity.accountId });
        expect(upload.requestBody?.endpoint).toEqual({ kind: "device", device_id: identity.deviceId });
        expect(upload.requestBody).not.toHaveProperty("device_id");
        expect(upload.requestBody).not.toHaveProperty("agent_key_authorize_event_id");
        expect(upload.requestBody).not.toHaveProperty("principal_id");
        expect(upload.requestBody).not.toHaveProperty("endpoint_signature");
        const entries = upload.requestBody?.keypackages;
        expect(entries).toHaveLength(8);
        for (const entry of entries as Array<Record<string, unknown>>) {
          expect(entry).not.toHaveProperty("endpoint_signature");
        }
        expect(upload.responseBody?.accepted_count).toBe(8);
        expect(upload.responseBody).not.toHaveProperty("rejections");
        if (upload.responseBody?.keypackage_refs !== undefined) {
          expect(upload.responseBody.keypackage_refs).toEqual(
            (entries as Array<Record<string, unknown>>).map(entry => entry.keypackage_ref),
          );
        }
        expect(upload.responseBody).not.toHaveProperty("available_count");
      });

      const backupPut = protocolHits.find(
        (hit) =>
          hit.method === "PUT" &&
          /^\/_arkret\/self\/keys\/backups\//.test(hit.path) &&
          hit.status === 200,
      );
      expect(
        backupPut,
        "Recovery Key onboarding must persist encrypted recovery metadata",
      ).toBeTruthy();
      expect(backupPut?.requestBody?.actor_id).toEqual({ kind: "account", account_id: identity.accountId });

      const message = `canonical encrypted message ${Date.now()}`;
      let realmId = "";
      let strandId = "";
      const reopenProfile = async (beforeHome?: (page: Page) => void) => {
        jointPage = await openUserPage(browser, user, {
          persistentUserDataDir: profile,
          resumePersistentProfile: true,
          neutralLoginConfig: true,
          autoCompleteRecoveryKeySetup: false,
        });
        page = jointPage.page;
        observeProtocol(page, protocolHits, protocolDiagnostics, pendingBootstrapReads);
        beforeHome?.(page);
        await jointPage.gotoHome();
        await expect(page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
        expect(await readActiveIdentity(page)).toEqual(identity);
      };
      const uploadCountBeforeReload = protocolHits.filter(
        (hit) => hit.path === "/_arkret/self/keys/keypackages/upload",
      ).length;
      await test.step("create, open, write and reload the encrypted Realm", async () => {
        // An empty bootstrap selects null. The first chat is a separate
        // user action and must lose its own response in the discussion case.
        const loseBootstrap = cut === "accepted_create_response_loss" || cut === "accepted_default_selection_response_loss";
        const faultKind = cut === "accepted_create_response_loss" ? "ak.realm.create" : "ak.realm.settings.update";
        let lostResponse = false;
        const originals: string[] = [];
        const trackCreate = (eventPage: Page) => eventPage.on("request", outgoing => {
          if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
          const raw = outgoing.postData()!;
          const events = decodeIngressEvents(raw);
          const create = events[0];
          if (create?.kind !== "ak.realm.create") return;
          const id = String(create.event_id).replace(/^ak:event:/, "ak:realm:");
          if (!realmId) realmId = id;
          if (id === realmId) originals.push(raw);
        });
        trackCreate(page);
        if (loseBootstrap) {
          await page.route(/\/_arkret\/self\/events(?:\?.*)?$/, async route => {
            const raw = route.request().postData();
            const events = decodeIngressEvents(raw);
            if (events[0]?.kind !== "ak.realm.create" || !events.some(event => event.kind === faultKind)) {
              return route.continue();
            }
            expect(raw === originals[0], "retry must preserve the original signed bytes").toBe(true);
            if (!lostResponse) {
              const accepted = await route.fetch();
              expect(accepted.ok(), "the complete bootstrap must commit before response loss").toBe(true);
              const outcome = await accepted.json();
              expect(outcome.unit_kind).toBe("ordinary_realm_bootstrap");
              expect(outcome.commits).toHaveLength(events.length);
              events.forEach((event, index) => assertAuthoritySubmitOutcome(
                { status: outcome.status, commit: outcome.commits[index] }, event, "accepted original bootstrap"));
              lostResponse = true;
            }
            await route.abort("aborted");
          });
        }
        const creating = jointPage.createRealm({
          title: `Canonical encrypted Realm ${Date.now()}`,
          summary: "fresh-user real-stack encrypted Realm acceptance",
          discoverability: "unlisted",
          joinRule: "invite",
          historyAccess: "since_join",
          mlsActivated: true,
          completeRecoveryKeySetup: false,
          allowPassivePromptDismissal: false,
        }).then(value => ({ value }), error => ({ error }));
        if (loseBootstrap) {
          await expect.poll(() => lostResponse, { timeout: 120_000 }).toBe(true);
          expect(realmId).toMatch(/^ak:realm:/);
          expect(decodeIngressEvents(originals[0]).at(-1)?.kind).toBe("ak.mls.genesis");
          const beforeRestart = originals.length;
          await jointPage.close();
          await creating;
          await reopenProfile(trackCreate);
          await expect.poll(() => originals.length, {
            timeout: 120_000, message: "restart must replay the accepted bootstrap",
          }).toBeGreaterThan(beforeRestart);
        } else {
          const result = await creating;
          if ("error" in result) throw result.error;
          realmId = result.value;
        }
        await waitForEventIngress(protocolHits,
          (wire) => wire.includes(realmId) && wire.includes("ak.mls.genesis"),
          "original creator Genesis in the empty Realm bootstrap");
        expect(new Set(originals).size, "one immutable original across all retries").toBe(1);
        expect(safeRecord(originals[0])?.unit_kind).toBe("ordinary_realm_bootstrap");
        const events = decodeIngressEvents(originals[0]);
        const kinds = events.map(event => event.kind);
        expect(kinds).toEqual([
          "ak.realm.create", "ak.realm.profile", "ak.realm.settings.update",
          ...(kinds.includes("ak.realm.alias") ? ["ak.realm.alias"] : []),
          "ak.member.state", "ak.mls.genesis",
        ]);
        for (const event of events.slice(1)) expect(eventIsInRealm(event, realmId)).toBe(true);
        expect(events[2].payload?.settings).toHaveProperty("default_strand_id", null);
        const title = "Encrypted recovery";
        if (loseBootstrap) {
          await jointPage.navigateWithinApp(`/realms/${encodeURIComponent(realmId)}`);
          strandId = await createFirstDiscussionFromGuide(page, realmId, title);
        } else if (cut === "accepted_discussion_response_loss") {
          let original = "";
          let originalCommit: unknown;
          await page.route(/\/_arkret\/self\/events(?:\?.*)?$/, async route => {
            const raw = route.request().postData()!;
            const [event] = decodeIngressEvents(raw);
            if (event?.kind !== "ak.strand.create" || !eventIsInRealm(event, realmId)) return route.continue();
            if (!original) {
              original = raw;
              const accepted = await route.fetch();
              expect(accepted.ok()).toBe(true);
              const outcome = await accepted.json();
              assertAuthoritySubmitOutcome(outcome, event, "accepted original discussion");
              originalCommit = outcome.commit;
              strandId = retypeEventDerivedId(String(event.event_id), "strand");
            }
            expect(raw === original, "discussion retries must retain the original bytes").toBe(true);
            await route.abort("aborted");
          });
          await openEmptyRealmFromSetup(page, realmId);
          const create = await prepareFirstDiscussion(page, title);
          await create.click();
          await expect.poll(() => strandId, { timeout: 120_000 }).toMatch(/^ak:strand:/);
          await jointPage.close();
          const replays: string[] = [];
          await reopenProfile(resumed => resumed.on("request", outgoing => {
            if (outgoing.method() !== "POST" || new URL(outgoing.url()).pathname !== "/_arkret/self/events") return;
            const raw = outgoing.postData()!;
            const [event] = decodeIngressEvents(raw);
            if (event?.kind === "ak.strand.create" && eventIsInRealm(event, realmId)) replays.push(raw);
          }));
          const [event] = decodeIngressEvents(original);
          const replay = await waitForEventIngress(protocolHits,
            wire => decodeIngressEvents(wire)[0]?.event_id === event.event_id,
            "replayed discussion after process restart");
          expect(replays.length).toBeGreaterThan(0);
          expect(replays.every(raw => raw === original), "replayed discussion must be byte-identical").toBe(true);
          assertAuthoritySubmitOutcome(replay.responseBody!, event, "replayed discussion");
          expect(replay.responseBody!.commit).toEqual(originalCommit);
        } else {
          strandId = await createFirstDiscussionFromSetup(page, realmId, title);
        }
        await jointPage.gotoTimelineRealm(realmId, { strandId });
        await jointPage.sendTimelineMessage(realmId, message);
        await expect(jointPage.timelineEvent(message)).toBeVisible({
          timeout: 120_000,
        });

        const encryptedWrite = await waitForEventIngress(
          protocolHits,
          (wire) =>
            wire.includes(realmId) &&
            wire.includes("ak.message.create") &&
            wire.includes("encrypted_content"),
          "encrypted Realm message ingress",
        );
        expect(
          JSON.stringify(encryptedWrite.requestBody),
          "server ingress must contain ciphertext rather than the message plaintext",
        ).not.toContain(message);

        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(page.locator(".shell.app")).toBeVisible({
          timeout: 120_000,
        });
        const returningIdentity = await readActiveIdentity(page);
        expect(returningIdentity).toEqual(identity);
        await jointPage.gotoTimelineRealm(realmId, { strandId });
        await expect(jointPage.timelineEvent(message)).toBeVisible({
          timeout: 120_000,
        });
        await expect(page.locator(".network-state-badge")).toHaveText(
          "online",
          { timeout: 120_000 },
        );
        // This is a negative temporal assertion: give the publisher effect a
        // bounded observation window after the authenticated network and Chat
        // surface are ready, then verify that it emitted no refill upload.
        await page.waitForTimeout(5_000);
        expect(
          protocolHits.filter(
            (hit) => hit.path === "/_arkret/self/keys/keypackages/upload",
          ),
          "healthy local KeyPackage inventory reload must perform zero uploads",
        ).toHaveLength(uploadCountBeforeReload);
      });

      await test.step("restart the browser process and resume the original encrypted Realm", async () => {
        const genesis = await waitForEventIngress(
          protocolHits,
          (wire) => wire.includes(realmId) && wire.includes("ak.mls.genesis"),
          "original encrypted Realm Genesis ingress",
        );
        const originalGenesis = genesis.requestBody;
        await jointPage.close();
        await reopenProfile();
        await jointPage.gotoTimelineRealm(realmId, { strandId });
        await expect(jointPage.timelineEvent(message)).toBeVisible({ timeout: 120_000 });
        const originalIngress = new Set(protocolHits);
        const resumedMessage = `process resumed encrypted message ${Date.now()}`;
        await jointPage.sendTimelineMessage(realmId, resumedMessage);
        await expect(jointPage.timelineEvent(resumedMessage)).toBeVisible({ timeout: 120_000 });
        const resumedWrite = await waitForEventIngress(
          protocolHits,
          (wire) => wire.includes(realmId) && wire.includes("ak.message.create") && wire.includes("encrypted_content") &&
            ![...originalIngress].some((hit) => JSON.stringify(hit.requestBody) === wire),
          "resumed encrypted Realm message ingress",
        );
        expect(JSON.stringify(resumedWrite.requestBody)).not.toContain(resumedMessage);
        const genesisWrites = protocolHits.filter(
          (hit) => hit.path === "/_arkret/self/events" && hit.requestBody &&
            JSON.stringify(hit.requestBody).includes(realmId) &&
            JSON.stringify(hit.requestBody).includes("ak.mls.genesis"),
        );
        expect(genesisWrites.length).toBeGreaterThan(0);
        for (const hit of genesisWrites) expect(hit.requestBody).toEqual(originalGenesis);
      });

      const plaintextMessage = `canonical plaintext message ${Date.now()}`;
      let plaintextRealmId = "";
      await test.step("create, open, write and reload the non-encrypted Realm", async () => {
        plaintextRealmId = await jointPage.createRealm({
          title: `Canonical plaintext Realm ${Date.now()}`,
          summary: "fresh-user real-stack non-encrypted Realm acceptance",
          discoverability: "unlisted",
          joinRule: "invite",
          historyAccess: "all_history_for_current_members",
          mlsActivated: false,
          completeRecoveryKeySetup: false,
          allowPassivePromptDismissal: false,
        });
        const plaintextStrand = await createFirstDiscussionFromSetup(page, plaintextRealmId, "Plaintext recovery");
        await jointPage.gotoTimelineRealm(plaintextRealmId, { strandId: plaintextStrand });
        await jointPage.sendTimelineMessage(
          plaintextRealmId,
          plaintextMessage,
        );
        await expect(jointPage.timelineEvent(plaintextMessage)).toBeVisible({
          timeout: 120_000,
        });

        const plaintextWrite = await waitForEventIngress(
          protocolHits,
          (wire) =>
            wire.includes(plaintextRealmId) &&
            wire.includes("ak.message.create") &&
            wire.includes(plaintextMessage),
          "non-encrypted Realm message ingress",
        );
        expect(JSON.stringify(plaintextWrite.requestBody)).not.toContain(
          "encrypted_content",
        );

        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(page.locator(".shell.app")).toBeVisible({
          timeout: 120_000,
        });
        await jointPage.gotoTimelineRealm(plaintextRealmId, { strandId: plaintextStrand });
        await expect(jointPage.timelineEvent(plaintextMessage)).toBeVisible({
          timeout: 120_000,
        });
        await expect(page.locator(".network-state-badge")).toHaveText(
          "online",
          { timeout: 120_000 },
        );
      });

      await test.step("manual recovery preserves a healthy bounded inventory", async () => {
        await jointPage.gotoSettings();
        await page.locator('.settings-nav-list a[href="/settings/encryption"]').click();
        await expect(page).toHaveURL(url => url.pathname === "/settings/encryption");
        const recovery = page.locator(".settings-mls-recovery");
        await expect(recovery).toBeVisible();
        await recovery.getByRole("button", { name: "Check and replenish KeyPackages", exact: true }).click();
        await expect(
          recovery.getByText(/^(?:KeyPackage maintenance complete; published:|KeyPackage 维护完成，本次发布：)\s*0$/),
        ).toBeVisible({ timeout: 120_000 });

        // The fresh device still owns its full initial batch.  Replenishment
        // is threshold based, so the explicit maintenance action is a no-op;
        // it must not upload a duplicate batch merely because the user clicked
        // the button.  The initial bounded upload shape is asserted above.
        expect(
          protocolHits.filter(
            (hit) => hit.path === "/_arkret/self/keys/keypackages/upload",
          ),
        ).toHaveLength(uploadCountBeforeReload);
      });

      expect(
        protocolHits.some(
          (hit) => hit.path === "/_arkret/self/events" && hit.status < 400,
        ),
        "Realm bootstrap/write event ingress was not observed",
      ).toBe(true);
      const journeyRealms = [realmId, plaintextRealmId];
      const pendingSnapshots = protocolHits.filter(hit =>
        isExpectedSnapshotCutPending(hit, journeyRealms));
      if (pendingSnapshots.length > 0) {
        await expect.poll(() => protocolHits.filter(hit => isExpectedSnapshotCutPending(hit, journeyRealms)).every(pending => protocolHits.some(hit =>
          hit.path === pending.path && hit.method === pending.method && hit.status === 200 &&
          hit.observedAt > pending.observedAt && hit.requestRealmId === pending.requestRealmId &&
          isSignedSnapshotFor(hit, pending.requestRealmId))),
          { timeout: 120_000, message: "each unavailable exact Realm cut must resolve to a later signed snapshot" },
        ).toBe(true);
      }
      expect(
        protocolHits.filter(
          (hit) =>
            hit.status >= 500 &&
            !isExpectedSnapshotCutPending(hit, journeyRealms) &&
            !keyPackageUploadRecovered(hit, protocolHits),
        ).map(({ method, path, status, errorCode }) => ({ method, path, status, errorCode })),
        "unexpected Arkret 5xx responses",
      ).toEqual([]);
      expect(Array.from(pendingBootstrapReads.values(), labels => Array.from(labels)),
        "each interrupted bootstrap request must recover on its own page").toEqual([]);
      expect(protocolDiagnostics, protocolDiagnostics.join("\n")).toEqual([]);
    } finally {
      await jointPage.close();
      fs.rmSync(profile, { recursive: true, force: true });
    }
  });
  }
});

function observeProtocol(
  page: Page,
  hits: ProtocolHit[],
  diagnostics: string[],
  pendingBootstrapReads: Map<Page, Set<string>>,
): void {
  page.on("console", (message) => {
    const text = message.text().replace(/%c|\x1b\[[0-9;]*m/g, "");
    if (text.includes("session boot state transition")) return;
    if (text.includes("session bootstrap request completed")) {
      if (/\bcurrent\s*=\s*false\b/.test(text)) return;
      const succeeded = /\bsucceeded\s*=\s*true\b/.test(text);
      const label = /\blabel\s*=\s*"(account viewer|current principal|device authorization check)"/.exec(text)?.[1];
      if (label) {
        const pending = pendingBootstrapReads.get(page) ?? new Set<string>();
        if (succeeded) pending.delete(label);
        else pending.add(label);
        if (pending.size) pendingBootstrapReads.set(page, pending);
        else pendingBootstrapReads.delete(page);
        return;
      }
      if (succeeded) return;
    }
    // A deferred retry is accounted for by its exact failed request above.
    if (text.includes("session bootstrap deferred") && pendingBootstrapReads.has(page)) return;
    if (
      /retry.*exhaust|MLS runtime|session coordinator|session_state|session boot|onboarding/i.test(
        message.text(),
      )
    ) {
      diagnostics.push(`console:${message.type()}:${message.text()}`);
    }
  });
  page.on("pageerror", (error) => {
    // A document reload aborts Inkson's in-flight Fetch streams. Chromium
    // surfaces that lifecycle cancellation both as requestfailed below and as
    // this exact page error; neither is a service or protocol failure.
    if (/^The user aborted a request\.?$/i.test(error.message)) return;
    diagnostics.push(`pageerror:${error.message}`);
  });
  page.on("requestfailed", (request) => {
    const path = new URL(request.url()).pathname;
    const errorText = request.failure()?.errorText ?? "";
    if (
      path.startsWith("/_arkret/") &&
      /ERR_ABORTED|NS_BINDING_ABORTED|aborted|cancel/i.test(errorText)
    ) {
      return;
    }
    if (path.startsWith("/_arkret/")) {
      diagnostics.push(
        `requestfailed:${request.method()} ${request.url()} ${errorText}`,
      );
    }
  });
  page.on("response", (response) => {
    const path = new URL(response.url()).pathname;
    if (!path.startsWith("/_arkret/")) return;
    const observedAt = Date.now();
    void recordResponse(response, path, observedAt).then((hit) => hits.push(hit));
  });
}

async function recordResponse(
  response: Response,
  path: string,
  observedAt: number,
): Promise<ProtocolHit> {
  const request = response.request();
  const requestBody = request.postData()
    ? safeRecord(request.postData()!)
    : undefined;
  const responseBody = safeRecord(await response.text().catch(() => ""));
  return {
    method: request.method(),
    path,
    status: response.status(),
    observedAt,
    requestRealmId: requestedSnapshotRealm(response.request()),
    requestBody,
    responseBody,
    errorCode: errorCode(responseBody),
  };
}

function safeRecord(raw: string): Record<string, unknown> | undefined {
  try {
    const value = JSON.parse(raw) as unknown;
    return value && typeof value === "object" && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

function errorCode(
  body: Record<string, unknown> | undefined,
): string | undefined {
  if (typeof body?.type !== "string") return undefined;
  const base = body.type.match(/^https:\/\/arkret\.org\/problems\/([a-z_]+)$/)?.[1];
  if (!base) return undefined;
  return typeof body.reason_code === "string" ? body.reason_code : base;
}

function isSignedSnapshotFor(hit: ProtocolHit, realmId?: string): boolean {
  const manifest = hit.responseBody?.manifest as { realm_id?: string; signature?: { signature?: string } } | undefined;
  return !!realmId && manifest?.realm_id === realmId && !!manifest.signature?.signature;
}

function keyPackageUploadRecovered(pending: ProtocolHit, hits: ProtocolHit[]): boolean {
  const request = pending.requestBody;
  if (pending.method !== "POST" || pending.path !== "/_arkret/self/keys/keypackages/upload"
    || pending.status !== 503 || pending.errorCode !== "temporarily_unavailable"
    || pending.responseBody?.detail !== "KeyPackage operation refused by its current authority"
    || (request?.endpoint as { kind?: string } | undefined)?.kind !== "device" || !request?.actor_id
    || !Array.isArray(request.keypackages) || request.keypackages.length !== 8) return false;
  // The PCR can be locked during registration. Require a later, complete
  // publication by the same endpoint before counting that refusal as recovered.
  return hits.some(hit => hit.observedAt > pending.observedAt && hit.path === pending.path
    && hit.method === pending.method && hit.status === 200
    && hit.requestBody !== undefined
    && isDeepStrictEqual(hit.requestBody, request)
    && hit.responseBody?.accepted_count === 8 && !Object.hasOwn(hit.responseBody, "rejections"));
}

// A mixed durable cut cannot be signed as a valid snapshot. This registered
// unavailable response is pending, and the journey requires a later real read.
function isExpectedSnapshotCutPending(hit: ProtocolHit, realmIds: string[]): boolean {
  return hit.status === 503 && hit.errorCode === "realm_state_snapshot_unavailable" &&
    hit.method === "POST" && hit.path === "/_arkret/self/realm-state-snapshots/head/resolve" &&
    hit.requestRealmId !== undefined && realmIds.includes(hit.requestRealmId);
}

async function readActiveIdentity(page: Page): Promise<{
  coreId: string;
  accountId: { principal_id: string; station_id: string };
  did: string;
  deviceId: string;
}> {
  return page.evaluate(() => {
    const config = JSON.parse(
      localStorage.getItem("inkson.config.v1") ?? "{}",
    ) as {
      active_account?: {
        authority?: { principal_id?: string; station_id?: string };
        resolution?: { did?: string };
        device_id?: string;
      };
    };
    const coreId = config.active_account?.authority?.principal_id;
    const stationId = config.active_account?.authority?.station_id;
    const did = config.active_account?.resolution?.did;
    const deviceId = config.active_account?.device_id;
    if (
      typeof coreId !== "string" ||
      typeof stationId !== "string" ||
      typeof did !== "string" ||
      typeof deviceId !== "string"
    ) {
      throw new Error(
        "Inkson active account omitted its typed identity coordinates",
      );
    }
    return { coreId, accountId: { principal_id: coreId, station_id: stationId }, did, deviceId };
  });
}

async function waitForEventIngress(
  hits: ProtocolHit[],
  predicate: (wire: string) => boolean,
  context: string,
): Promise<ProtocolHit> {
  await expect
    .poll(
      () =>
        hits.find(
          (hit) =>
            hit.method === "POST" &&
            hit.path === "/_arkret/self/events" &&
            hit.status < 400 &&
            hit.requestBody !== undefined &&
            predicate(JSON.stringify(hit.requestBody)),
        ),
      { timeout: 120_000, message: `${context} was not observed` },
    )
    .toBeTruthy();
  return hits.find(
    (hit) =>
      hit.method === "POST" &&
      hit.path === "/_arkret/self/events" &&
      hit.status < 400 &&
      hit.requestBody !== undefined &&
      predicate(JSON.stringify(hit.requestBody)),
  )!;
}
