import { expect, test, type Page } from "../../helpers/arkret-test";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import { registrationEmailCode } from "../../helpers/coauth-register";
import { submitCoauthPasswordCredentials } from "../../helpers/real-oidc-login";
import { enterSecretText } from "../../helpers/secret-input";
import { openUserPage, uniqueUser } from "../../helpers/users";
import { assertAuthoritySubmitOutcome } from "../../helpers/coland-api";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

test.use({ trace: "off", video: "off", screenshot: "off" });

for (const scenario of ["fresh browser", "handoff response loss", "stale busy checkpoint", "active-series response loss"]) {
  const loseHandoffResponse = scenario === "handoff response loss";
  const staleBusy = scenario === "stale busy checkpoint";
  const losePointerResponse = scenario === "active-series response loss";
  test(`direct registration with ${scenario} preserves setup through reload and same-device sign-in @fully-implemented @onboarding-resume-gate`, async ({ browser, request }) => {
    test.setTimeout(180_000);
    test.skip(!coauthBaseUrl(), "Coauth is required for the registration continuation");
    const user = uniqueUser("registration-continuation");
    const account = { handle: user.name, password: "1amTester!" };
    const email = `${user.name}@example.test`;
    const profile = losePointerResponse
      ? fs.mkdtempSync(path.join(os.tmpdir(), "arkret-pcr-replay-")) : undefined;
    let jointPage = await openUserPage(browser, user, {
      persistentUserDataDir: profile,
      neutralLoginConfig: true,
      autoCompleteRecoveryKeySetup: false,
    });
    let page = jointPage.page;
    let lostResponse = false;
    const leases: Array<{ id: string; fence: number; expires: number }> = [];
    const holderPublicKeys: string[] = [];
    page.on("request", (request) => {
      if (new URL(request.url()).pathname.endsWith("/authentication-handoffs") && request.method() === "POST") {
        const proof = request.headers()["dpop"];
        const header = JSON.parse(Buffer.from(proof.split(".")[0], "base64url").toString("utf8"));
        holderPublicKeys.push(header.jwk.x);
      }
    });
    {
      await page.route("**/_arkret/gate/account/authentication-handoffs", async (route) => {
        if (route.request().method() !== "POST") {
          await route.continue();
          return;
        }
        const response = await route.fetch();
        expect(response.status()).toBe(200);
        const outcome = await response.json();
        expect(outcome.binding.state).toBe("identity_creation_active");
        const lease = outcome.binding.identity_creation_lease;
        expect(lease.identity_creation_lease_handle).toBeTruthy();
        expect(Number.isSafeInteger(lease.fence)).toBe(true);
        leases.push({ id: lease.identity_creation_lease_handle, fence: lease.fence, expires: Date.parse(lease.expires_at) });
        const injectFault = !lostResponse && (loseHandoffResponse || staleBusy);
        if (injectFault) lostResponse = true;
        if (injectFault && loseHandoffResponse) {
          await route.abort("connectionfailed");
        } else if (injectFault && staleBusy) {
          // Exercise replacement of a previously persisted busy view with a
          // fresh authoritative active response, without waiting for a lease.
          outcome.binding = {
            state: "identity_creation_busy",
            retry_after_ms: 131_000,
            expires_at: outcome.binding.identity_creation_lease.expires_at,
          };
          await route.fulfill({ response, json: outcome });
        } else {
          await route.fulfill({ response });
        }
      });
    }
    try {
      await page.goto("/register");
      await page.locator(".register-server input, .register-server textarea").fill(colandBaseUrl());
      await page.locator(".register-open-account-authority").click();
      await page.getByLabel("Username", { exact: true }).fill(account.handle);
      await page.getByLabel("Email address", { exact: true }).fill(email);
      await expect(page.getByLabel("Email address", { exact: true })).toBeFocused();
      await expect(page.getByLabel("Email address", { exact: true })).toHaveValue(email);
      await expect(page.getByLabel("Username", { exact: true })).toHaveValue(account.handle);
      const passwords = page.locator('input[type="password"]');
      await expect(passwords).toHaveCount(2);
      await passwords.nth(0).fill(account.password);
      await passwords.nth(1).fill(account.password);
      await expect(page.getByLabel("Email address", { exact: true })).toHaveValue(email);
      await expect(page.getByLabel("Username", { exact: true })).toHaveValue(account.handle);
      await page.getByRole("button", { name: /create account/i }).click();
      const codeInput = page.getByLabel("Verification code", { exact: true });
      await expect(codeInput).toBeVisible();
      const code = await registrationEmailCode(request, email);
      await expect.poll(async () => {
        if (!(await codeInput.isVisible())) return true;
        await codeInput.fill(code);
        await page.getByRole("button", { name: /^verify$/i }).click();
        return !(await codeInput.isVisible());
      }, { timeout: 30_000, intervals: [500] }).toBe(true);
      const displayName = page.getByLabel("Display Name", { exact: true });
      await expect(displayName).toBeVisible();
      await displayName.fill(user.displayName);
      await page.getByRole("button", { name: /^continue$/i }).click();
      const initialApproval = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
      const finishRegistration = page.getByRole("button", { name: /^create account$/i });
      await expect(initialApproval.or(finishRegistration).or(page.locator(".choose-new-identity"))).toBeVisible();
      if (await finishRegistration.isVisible()) await finishRegistration.click();
      await expect(initialApproval.or(page.locator(".choose-new-identity"))).toBeVisible();
      if (await initialApproval.isVisible()) await initialApproval.click();
      if (loseHandoffResponse) {
        await expect(page.locator(".auth-status")).toContainText("Start sign-in again");
        expect(lostResponse).toBe(true);
      } else if (staleBusy) {
        await expect(page.getByText("Setup is already in progress", { exact: true })).toBeVisible();
        await page.reload();
        await expect(page.getByText("Setup is already in progress", { exact: true })).toBeVisible();
      } else {
        await expect(page.locator(".choose-new-identity")).toBeVisible();
        await expect(page).toHaveURL(/\/onboarding$/);
        await page.reload();
        await expect(page.locator(".choose-new-identity")).toBeVisible();
      }
      const firstDevice = await page.evaluate(() =>
        JSON.parse(localStorage.getItem("inkson.local_state.v1") ?? "{}").pending_login?.device_id,
      );
      expect(firstDevice).toMatch(/^ak:device:/);
      await jointPage.gotoLogin();
      await page.locator(".auth-station-field input").fill(colandBaseUrl());
      await page.locator(".auth-primary").click();
      await submitCoauthPasswordCredentials(page, account);
      const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
      if (await approve.waitFor({ state: "visible", timeout: 5_000 }).then(() => true).catch(() => false)) {
        await approve.click();
      }
      await expect(page.locator(".choose-new-identity")).toBeVisible();
      await expect(page.getByText("Setup is already in progress", { exact: true })).toHaveCount(0);
      expect(leases).toHaveLength(2);
      // account-lifecycle §2.1.2 requires a new ID precisely when the
      // same holder extends an unfrozen lease. Its fence stays unchanged.
      const [initial, renewed] = leases;
      expect(renewed!.fence).toBe(initial!.fence);
      expect(renewed!.expires).toBeGreaterThanOrEqual(initial!.expires);
      expect(renewed!.id !== initial!.id, "lease ID rotation must match deadline extension")
        .toBe(renewed!.expires > initial!.expires);
      expect(holderPublicKeys).toHaveLength(2);
      expect(holderPublicKeys[0]).toBeTruthy();
      expect(holderPublicKeys[1], "reauthentication must use the exact original DPoP public key").toBe(holderPublicKeys[0]);
      expect(await page.evaluate(() =>
        JSON.parse(localStorage.getItem("inkson.local_state.v1") ?? "{}").pending_login?.device_id,
      )).toBe(firstDevice);
      if (scenario === "fresh browser" || losePointerResponse) {
        // Reach the actual Human PCR successor and durable completion. The
        // identity chooser alone cannot detect a failed first backup pointer.
        await page.locator(".choose-new-identity").click();
        const words = page.locator(".onboarding-recovery-key-display .rk-word");
        await expect(words).toHaveCount(24);
        const recoveryKey = (await words.allTextContents()).map((word) => word.trim()).join(" ");
        await enterSecretText(page, page.getByLabel("Re-enter the 24 words", { exact: true }), recoveryKey);
        let pointerEventId: string | undefined;
        let originalPointer: Record<string, unknown> | undefined;
        let originalOutcome: Record<string, unknown> | undefined;
        let pointerResponseLost = false;
        const pointerRequests: string[] = [];
        const foundingUnits: unknown[] = [];
        const observeSubmissions = (target: Page) => target.on("request", (request) => {
          if (request.method() !== "POST" || !request.postData()) return;
          let body: Record<string, unknown>;
          try { body = request.postDataJSON(); } catch { return; }
          const creation = body.identity_creation as Record<string, unknown> | undefined;
          if (creation?.pcr_genesis_unit) foundingUnits.push(creation.pcr_genesis_unit);
          if (!new URL(request.url()).pathname.endsWith("/_arkret/self/events")) return;
          const event = body.event as Record<string, unknown> | undefined;
          if (event?.kind === "ak.key_backup.active_series") pointerRequests.push(request.postData()!);
        });
        observeSubmissions(page);
        if (losePointerResponse) {
          await page.route(/\/_arkret\/self\/events(?:\?.*)?$/, async (route) => {
            const event = route.request().postDataJSON()?.event;
            if (event?.kind !== "ak.key_backup.active_series") { await route.continue(); return; }
            if (!pointerResponseLost) {
              const accepted = await route.fetch();
              expect(accepted.ok(), "active-series must be committed before losing its response").toBe(true);
              originalOutcome = await accepted.json();
              assertAuthoritySubmitOutcome(originalOutcome!, event, "original PCR successor");
              originalPointer = event;
              pointerEventId = event.event_id;
              pointerResponseLost = true;
            }
            await route.abort("connectionfailed");
          });
          await page.locator(".onboarding-bind-identity").click();
          await expect.poll(() => pointerResponseLost, { timeout: 90_000 }).toBe(true);
          expect(originalPointer).toBeDefined();
          await expect(page.locator(".onboarding-continue")).toHaveCount(0);
          await jointPage.close();
          jointPage = await openUserPage(browser, user, {
            persistentUserDataDir: profile,
            resumePersistentProfile: true,
            neutralLoginConfig: true,
            autoCompleteRecoveryKeySetup: false,
          });
          page = jointPage.page;
          observeSubmissions(page);
        }
        const pointerAcceptance = page.waitForResponse((response) => {
          if (!new URL(response.url()).pathname.endsWith("/_arkret/self/events")) return false;
          const event = response.request().postDataJSON()?.event;
          if (event?.kind !== "ak.key_backup.active_series") return false;
          pointerEventId = event.event_id;
          return true;
        }, { timeout: 90_000 });
        const historicalLookup = page.waitForRequest((request) => {
          if (!new URL(request.url()).pathname.endsWith("/_arkret/self/signer-keys/resolve")) return false;
          return request.postDataJSON()?.queries?.some((selector: Record<string, unknown>) =>
            selector.verification_mode === "historical_event" && selector.sender_kind === "account_device"
            && pointerEventId !== undefined
            && (selector.committed_event_ref as { event_id?: string } | undefined)?.event_id === pointerEventId,
          ) === true;
        }, { timeout: 90_000 });
        const connectCompletedIdentity = async () => {
          const continueSetup = page.locator(".onboarding-continue")
            .and(page.getByRole("button", { name: "Continue", exact: true }));
          if (losePointerResponse) {
            await page.goto("/onboarding");
            // Restart may restore custody and ask for the same explicit confirmation.
            const confirm = page.getByLabel("Re-enter the 24 words", { exact: true });
            await expect(continueSetup.or(confirm)).toBeVisible({ timeout: 90_000 });
            if (await confirm.isVisible()) {
              const restoredWords = await page.locator(".onboarding-recovery-key-display .rk-word").allTextContents();
              expect(restoredWords.map(word => word.trim()).join(" ") === recoveryKey,
                "restart must retain the original recovery authority").toBe(true);
              await enterSecretText(page, confirm, recoveryKey);
              await page.locator(".onboarding-bind-identity").click();
            }
          } else {
            await page.locator(".onboarding-bind-identity").click();
          }
          // Connecting the completed identity starts its durable outbound drain.
          await continueSetup.click({ timeout: 90_000 });
          await expect(page.locator(".shell.app")).toBeVisible();
        };
        const [accepted, lookupRequest] = await Promise.all([
          pointerAcceptance, historicalLookup, connectCompletedIdentity(),
        ]);
        expect(accepted.ok()).toBe(true);
        const event = accepted.request().postDataJSON().event;
        const outcome = await accepted.json();
        if (losePointerResponse) {
          expect(outcome.status).toBe("duplicate");
          expect(event).toEqual(originalPointer);
          expect(outcome.commit).toEqual(originalOutcome!.commit);
          expect(pointerRequests.length, "restart must replay the frozen original submission").toBeGreaterThan(1);
          expect(new Set(pointerRequests).size, "no new active-series Event or signature on resume").toBe(1);
          expect(foundingUnits.length, "the real register must carry the original PCR founding unit").toBeGreaterThan(0);
          expect(new Set(foundingUnits.map(unit => JSON.stringify(unit))).size,
            "resume must not create a second PCR founding unit").toBe(1);
        }
        expect(outcome.commit.event_id).toBe(event.event_id);
        expect(outcome.commit).not.toHaveProperty("producer_signer_fact_digest");
        const lookup = lookupRequest.postDataJSON();
        expect(lookup).not.toHaveProperty("recipient_account_id");
        expect(lookup.stream_ref).toEqual(outcome.commit.stream_ref);
        expect((await lookupRequest.headerValue("authorization"))?.startsWith("DPoP ")).toBe(true);
        expect(lookup.queries).toContainEqual({
          verification_mode: "historical_event", sender_kind: "account_device",
          actor: event.actor_id, device_id: firstDevice,
          verification_method: event.producer_proof.verification_method,
          committed_event_ref: {
            event_id: event.event_id, commit_id: outcome.commit.commit_id,
            stream_position: outcome.commit.stream_position,
          },
        });
        if (losePointerResponse) {
          const active = await page.evaluate(() => {
            const account = JSON.parse(localStorage.getItem("inkson.config.v1") ?? "{}").active_account;
            return { authority: account?.authority, device: account?.device_id, pcr: account?.principal_control_realm_id };
          });
          expect(active.authority).toEqual((originalPointer!.actor_id as { account_id: unknown }).account_id);
          expect(active.device).toBe(firstDevice);
          expect(originalPointer!.scope_ref).toEqual({ kind: "realm", realm_id: active.pcr });
        }
        await page.reload();
        await expect(page.locator(".shell.app")).toBeVisible();
        await expect(page.locator(".retry-onboarding-resume")).toHaveCount(0);
      }
    } catch (error) {
      console.error("Registration continuation failed at", new URL(page.url()).pathname,
        await page.locator("h1,h2").allTextContents());
      throw error;
    } finally {
      await jointPage.close();
      if (profile) {
        const actual = fs.realpathSync(profile);
        if (path.dirname(actual) !== fs.realpathSync(os.tmpdir()) || !path.basename(actual).startsWith("arkret-pcr-replay-")) {
          throw new Error("PCR replay profile escaped the test temp root");
        }
        fs.rmSync(actual, { recursive: true, force: true });
      }
    }
  });
}
