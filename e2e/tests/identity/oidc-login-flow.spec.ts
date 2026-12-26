// Real OIDC browser login — the full inkson → coauth → coland lifecycle.
//
// End-to-end regression net for the login chain brought up on 2026-06-16:
// inkson Continue → coauth /authorize → password login → consent →
// /auth/callback → session-grant issuance → self-path grant+DPoP →
// signed-in app. One serial flow walks the whole account lifecycle:
//
//   1. new-user registration (self-contained, over coauth's registration API)
//   2. first login            → reaches the signed-in app shell, no /login bounce
//   3. session persistence    → a full page reload stays signed in (this is the
//                               exact regression for the "login succeeds but
//                               reload bounces to /login" bug — naked-bearer 401
//                               on /_arkret/root/* + bearer not re-persisted to
//                               the upgraded secure store)
//   4. logout                 → returns to the login panel, session cleared
//   5. returning-user login   → the same account signs back in
//
// The account is created by canonical registration and its delivered email
// verification code. Returning-device fixtures retain that accepted signer;
// unbound-account onboarding is tested separately through the real browser UI.
//
// ── CI gate ──────────────────────────────────────────────────────────────────
// It drives Coauth's interactive login and consent through their labelled
// fields and buttons, and uses the deterministic dev code when Coauth is
// built from source. The joint harness provisions that stack and sets
// COTEST_REAL_OIDC_LOGIN=1, so this regression flow is part of the default
// joint-smoke gate. Ad-hoc runs without that env still skip; if the harness
// declares the joint stack present, missing prerequisites fail loudly instead
// of reporting a false green.
//
//   COTEST_REAL_OIDC_LOGIN=1 \
//   COTEST_COAUTH_BASE_URL=…  COTEST_COLAND_BASE_URL=…  COTEST_INKSON_BASE_URL=… \
//     npx playwright test identity/oidc-login-flow
//
import { expect, test } from "../../helpers/arkret-test";
import { coauthBaseUrl, optionalEnv, colandBaseUrl } from "../../helpers/env";
import { openUserPage, uniqueUser } from "../../helpers/users";
import {
  registerCoauthPasswordAccount,
  registerUnboundCoauthPasswordAccount,
} from "../../helpers/coauth-register";
import {
  hardLogoutViaAccountPage,
  openAcceptedDeviceForOidcLogin,
  serverLoginViaCoauth,
  submitCoauthPasswordCredentials,
} from "../../helpers/real-oidc-login";
import { assertJointStackNotRequired } from "../../helpers/users";

test.describe("real OIDC browser login lifecycle @fully-implemented", () => {
  const coauth = coauthBaseUrl();
  const optIn = optionalEnv("COTEST_REAL_OIDC_LOGIN");

  for (const injectRegistrationRateLimit of [false, true]) {
    test(`unbound account completes Recovery Key onboarding through the real UI ${injectRegistrationRateLimit ? "@identity-registration-rate-limit" : "@identity-registration-direct"} @onboarding-recovery-gate @onboarding-resume-gate`, async ({
      browser,
      request,
    }) => {
      // A cold joint stack may compile/load WASM and publish the first
      // recovery policy. Keep the test-level deadline above its longest explicit
      // assertion so Playwright cannot abort a healthy flow at the global 180s
      // default while that assertion is still waiting.
      test.setTimeout(360_000);
      test.skip(!coauth, "coauth not started for this run");
      if (!optIn) {
        assertJointStackNotRequired("Recovery Key onboarding UI lifecycle");
        test.skip(
          true,
          "set COTEST_REAL_OIDC_LOGIN=1 to opt into the real browser onboarding ceremony",
        );
      }

      const browserUser = uniqueUser("onboarding-ui");
      const account = await registerUnboundCoauthPasswordAccount(
        request,
        coauth!,
        {
          handle: browserUser.name,
        },
      );
      const jointPage = await openUserPage(browser, browserUser, {
        neutralLoginConfig: true,
        autoCompleteRecoveryKeySetup: false,
      });
      const page = jointPage.page;
      const onboardingResponses: Array<{ url: string; status: number }> = [];
      const identityCreationRequests: string[] = [];
      page.on("response", (response) => {
        const url = new URL(response.url());
        if (url.pathname === "/_arkret/gate/account/onboarding") {
          onboardingResponses.push({
            url: response.url(),
            status: response.status(),
          });
        }
      });
      page.on("request", (request) => {
        const url = request.url();
        if (
          url.includes("/_arkret/gate/account/register") ||
          url.includes("/_arkret/root/identity/did-operations")
        ) {
          identityCreationRequests.push(url);
        }
      });
      try {
        await jointPage.gotoLogin();
        await page.getByLabel("Account server URL", { exact: true }).fill(colandBaseUrl());
        await page.locator(".auth-panel:not(.registration-panel)").getByRole("button", { name: "Sign in to this server", exact: true }).click();
        await submitCoauthPasswordCredentials(page, account);
        const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
        if (
          await approve
            .waitFor({ state: "visible", timeout: 20_000 })
            .then(() => true)
            .catch(() => false)
        ) {
          await approve.click();
        }

        await page.locator(".identity-choice-card").getByRole("button", { name: "Continue", exact: true }).click().catch(async (error) => {
          const status = await page.locator(".auth-status").textContent().catch(() => null);
          const stage = status?.match(/(?:Account handoff outcome failed validation|Persist account handoff credential failed|Persist account handoff checkpoint failed|Account Authority handoff failed|Account handoff request failed):[^\n]*/)?.[0];
          throw new Error(`Onboarding was not reached: ${stage?.replace(/[A-Za-z0-9_-]{32,}/g, "[redacted]") ?? "no recognized authentication failure"}`, { cause: error });
        });
        const displayedWords = page
          .locator(".onboarding-recovery-key-display .rk-word");
        await expect(displayedWords).toHaveCount(24, { timeout: 120_000 });
        const recoveryKey = (await displayedWords.allTextContents())
          .map((word) => word.trim())
          .join(" ");
        expect(recoveryKey.split(/\s+/)).toHaveLength(24);
        expect(identityCreationRequests).toHaveLength(0);
        await page
          .getByLabel("Re-enter the 24 words", { exact: true })
          .fill(recoveryKey);

        const firstBackupRoute = "**/_arkret/self/keys/backups/*";
        const backupAttempts: Array<{ url: string; body: Buffer; key: string }> = [];
        let interruptUpload = true;
        const registrationAttempts: Array<{ body: Buffer; at: number; holder: string; jti: string }> = [];
        // Above the SDK's first 1s + 0–20% jitter, so a local-only delay cannot pass.
        const registrationRetryAfterMs = 2_000;
        await page.route("**/_arkret/gate/account/register", async (route) => {
          if (route.request().method() !== "POST") {
            await route.continue();
            return;
          }
          const at = performance.now();
          const [header, claims] = (route.request().headers().dpop ?? "").split(".");
          if (!header || !claims) throw new Error("registration omitted its DPoP proof");
          // Inspect only continuity metadata. The live authority verifies the submitted proof.
          const holder = JSON.parse(Buffer.from(header, "base64url").toString("utf8")).jwk?.x;
          const jti = JSON.parse(Buffer.from(claims, "base64url").toString("utf8")).jti;
          if (typeof holder !== "string" || !holder || typeof jti !== "string" || !jti) {
            throw new Error("registration omitted DPoP holder or proof identity");
          }
          registrationAttempts.push({ body: route.request().postDataBuffer() ?? Buffer.alloc(0), at, holder, jti });
          if (injectRegistrationRateLimit && registrationAttempts.length === 1) {
            await route.fulfill({
              status: 429,
              contentType: "application/problem+json",
              headers: {
                "access-control-allow-origin": new URL(page.url()).origin,
                "access-control-allow-credentials": "true",
                "access-control-expose-headers": "Retry-After",
                "retry-after": String(registrationRetryAfterMs / 1_000),
              },
              json: {
                type: "https://arkret.org/problems/rate_limited",
                title: "Rate limited",
                status: 429,
                detail: "identity registration is rate limited",
                instance: "ak:request:01904100-0000-7000-8000-000000000001",
                recovery_class: "retry_exact_backoff",
                retry_after_ms: registrationRetryAfterMs,
              },
            });
            return;
          }
          await route.continue();
        });
        // The initial recovery policy is already in the closed PCR genesis.
        // The initial pointer and the first backup share one atomic PUT.
        // Block delivery until the user reloads, then require exact replay.
        const interruptFirstActiveSeriesPublish = async (
          route: import("@playwright/test").Route,
        ) => {
          if (
            route.request().method() === "PUT" &&
            route.request().postDataJSON()?.initial_active_series_event?.kind === "ak.key_backup.active_series"
          ) {
            const acceptedDraft = JSON.parse(registrationAttempts.at(-1)!.body.toString("utf8"));
            expect(acceptedDraft.identity_creation?.pcr_genesis_unit?.events?.map(
              (event: { kind: string }) => event.kind,
            )).toEqual(["ak.realm.create", "ak.device.authorize", "ak.policy.set"]);
            const upload = route.request();
            const key = upload.headers()["idempotency-key"];
            const body = upload.postDataBuffer();
            if (!key || !body?.length) throw new Error("first backup omitted its idempotency key or body");
            backupAttempts.push({ url: upload.url(), body, key });
            if (interruptUpload) {
              await route.abort("connectionfailed");
              return;
            }
          }
          await route.continue();
        };
        await page.route(
          firstBackupRoute,
          interruptFirstActiveSeriesPublish,
        );
        await page.locator("button.onboarding-bind-identity").click();

        if (injectRegistrationRateLimit) {
          const progress = page.locator(".account-handoff-status");
          await expect(progress).toHaveText(
            "The Account Authority asked this device to wait 2 seconds. Retrying automatically…",
            { timeout: 120_000 },
          );
          await expect(progress).toBeVisible();
          await expect(page.locator("button.onboarding-bind-identity")).toBeDisabled();
        }

        await expect(
          page.locator(".onboarding-resume-inventory"),
        ).toBeVisible({ timeout: 240_000 });
        await expect(page.locator("button.retry-onboarding-resume")).toBeVisible();
        expect(
          backupAttempts.length,
          "the test must interrupt the recovery-material gate after account acceptance",
        ).toBeGreaterThan(0);
        if (injectRegistrationRateLimit) {
          expect(registrationAttempts.length).toBeGreaterThanOrEqual(2);
        } else {
          expect(registrationAttempts).toHaveLength(1);
        }
        expect(registrationAttempts[0].body.length).toBeGreaterThan(0);
        expect(
          registrationAttempts.every((attempt) =>
            attempt.body.equals(registrationAttempts[0].body) && attempt.holder === registrationAttempts[0].holder),
          "429 retries must retain the exact registration request and device binding",
        ).toBe(true);
        if (injectRegistrationRateLimit) {
          expect(new Set(registrationAttempts.map(({ jti }) => jti)).size,
            "every retry must mint a fresh DPoP proof").toBe(registrationAttempts.length);
          expect(registrationAttempts[1].at - registrationAttempts[0].at).toBeGreaterThanOrEqual(registrationRetryAfterMs);
        }
        const creationRequestCountAtInterruption =
          identityCreationRequests.length;

        const interruptedCount = backupAttempts.length;
        interruptUpload = false;
        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(
          page.locator(".onboarding-recovery-key-display .rk-word"),
        ).toHaveCount(24, { timeout: 120_000 });
        await page
          .getByLabel("Re-enter the 24 words", { exact: true })
          .fill(recoveryKey);
        const postConfirmationNavigations: string[] = [];
        page.on("framenavigated", (frame) => {
          if (frame === page.mainFrame()) {
            postConfirmationNavigations.push(frame.url());
          }
        });
        await page.locator("button.onboarding-bind-identity").click();

        const completion = page.locator(".onboarding-panel .onboarding-card").filter({
          has: page.getByRole("heading", { name: /^(Identity ready|You're all set)$/ }),
        });
        await expect(completion).toBeVisible({ timeout: 240_000 });
        await page.unroute(firstBackupRoute, interruptFirstActiveSeriesPublish);
        expect(backupAttempts.length).toBeGreaterThan(interruptedCount);
        const initial = backupAttempts[0]!;
        expect(backupAttempts.every((attempt) =>
          attempt.url === initial.url && attempt.key === initial.key && attempt.body.equals(initial.body)),
          "first backup replay must keep the same path, idempotency key and signed body",
        ).toBe(true);
        expect(
          onboardingResponses.length,
          "the UI must reconcile onboarding through the Account Authority",
        ).toBeGreaterThan(0);
        for (const response of onboardingResponses) {
          expect(new URL(response.url).origin).toBe(new URL(coauth!).origin);
          expect(response.status).not.toBe(401);
          expect(response.status).not.toBe(404);
        }
        expect(
          identityCreationRequests.length,
          "resuming an accepted setup must not create another identity or device",
        ).toBe(creationRequestCountAtInterruption);

        await completion
          .getByRole("button", {
            name: "Continue",
            exact: true,
          })
          .click();
        await expect(page.locator("html[data-inkson-app-shell] .shell.app")).toBeVisible({
          timeout: 120_000,
        });
        await expect(page.locator(".auth-panel:not(.registration-panel)")).toHaveCount(0);
        expect(
          postConfirmationNavigations.map((url) => new URL(url).pathname),
          "accepted Recovery Key confirmation must never transit through /login",
        ).not.toContain("/login");
      } finally {
        await jointPage.close();
      }
    });

  }

  test("register → login → reload persists → logout → returning login @returning-login-gate", async ({
    browser,
    request,
  }) => {
    test.skip(!coauth, "coauth not started for this run");
    if (!optIn) {
      assertJointStackNotRequired("OIDC browser login lifecycle");
      test.skip(
        true,
        "set COTEST_REAL_OIDC_LOGIN=1 to opt into the real browser login ceremony " +
          "(needs coauth built from source: login/consent testids + deterministic dev code)",
      );
    }

    // 1. Establish a client-signed principal account. A bare password account
    // is intentionally insufficient because the session-grant request cannot
    // infer a principal DID from the OAuth subject.
    const account = await registerCoauthPasswordAccount(request, coauth!);

    // The returning browser must possess the accepted registration device key.
    const jointPage = await openAcceptedDeviceForOidcLogin(browser, request, account, "oidc-login");
    const page = jointPage.page;
    let firstDeviceId = "";
    try {
      // 2. First login (new user).
      await test.step("new user signs in and reaches the app", async () => {
        await jointPage.gotoLogin();
        await serverLoginViaCoauth(page, account);
        firstDeviceId = await page.evaluate(() => {
          const config = JSON.parse(
            window.localStorage.getItem("inkson.config.v1") ?? "{}",
          ) as { active_account?: { device_id?: string } };
          return config.active_account?.device_id ?? "";
        });
        expect(firstDeviceId, "first login must persist its device id").not.toBe("");
      });

      // 3. Session persists across a full reload — the core "reload bounces to
      //    /login" regression. Give it room: the secure-store upgrade that
      //    persists the bearer can lag the first paint.
      await test.step("session survives a full page reload", async () => {
        await page.reload({ waitUntil: "domcontentloaded" });
        await expect(page.locator("html[data-inkson-app-shell] .shell.app")).toBeVisible({
          timeout: 120_000,
        });
        await expect(page.locator(".auth-panel:not(.registration-panel)")).toHaveCount(0);
        expect(new URL(page.url()).pathname).not.toBe("/login");
      });

      // 4. Logout.
      await test.step("logout clears the session and returns to /login", async () => {
        await hardLogoutViaAccountPage(jointPage);
      });

      // 5. Returning-user login (same account, no re-registration).
      await test.step("returning user signs back in", async () => {
        await serverLoginViaCoauth(page, account);
        expect(new URL(page.url()).pathname).not.toBe("/onboarding");
        await expect(page.locator(".pcr-policy-device-recovery")).toHaveCount(0);
        const returningDeviceId = await page.evaluate(() => {
          const config = JSON.parse(
            window.localStorage.getItem("inkson.config.v1") ?? "{}",
          ) as { active_account?: { device_id?: string } };
          return config.active_account?.device_id ?? "";
        });
        expect(
          returningDeviceId,
          "hard re-login must preserve the durable device identity",
        ).toBe(firstDeviceId);
      });
    } finally {
      await jointPage.close();
    }
  });

  test("wrong password is rejected at coauth and never reaches the app", async ({
    browser,
    request,
  }) => {
    test.skip(!coauth, "coauth not started for this run");
    if (!optIn) {
      assertJointStackNotRequired("OIDC wrong-password browser login");
      test.skip(
        true,
        "set COTEST_REAL_OIDC_LOGIN=1 to opt into the real browser login ceremony",
      );
    }

    const account = await registerCoauthPasswordAccount(request, coauth!);
    const jointPage = await openUserPage(
      browser,
      uniqueUser("oidc-login-bad"),
      {
        neutralLoginConfig: true,
      },
    );
    const page = jointPage.page;
    try {
      await jointPage.gotoLogin();
      await page.locator(".auth-station-field input").fill(colandBaseUrl());
      await page.locator(".auth-primary").click();

      // Submit the real handle with a wrong password.
      await submitCoauthPasswordCredentials(page, {
        handle: account.handle,
        password: `${account.password}-WRONG`,
      });

      // coauth surfaces the error and stays on its login page; inkson never
      // reaches the signed-in shell.
      await expect(page.locator(".login-container").getByRole("alert").filter({ hasText: "Invalid credentials" })).toBeVisible({
        timeout: 30_000,
      });
      await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
      await expect(page.locator(".shell.app")).toHaveCount(0);
    } finally {
      await jointPage.close();
    }
  });

  test("a bound client that receives a forged principal_unknown fails closed without minting a second identity", async ({
    browser,
    request,
  }) => {
    test.skip(!coauth, "coauth not started for this run");
    if (!optIn) {
      assertJointStackNotRequired("forged principal_unknown fail-closed flow");
      test.skip(
        true,
        "set COTEST_REAL_OIDC_LOGIN=1 to opt into the real browser login ceremony",
      );
    }

    // A fully bound account: client-signed entry 0 with a verified binding.
    const account = await registerCoauthPasswordAccount(request, coauth!);
    const jointPage = await openAcceptedDeviceForOidcLogin(browser, request, account, "forged-unknown");
    const page = jointPage.page;
    try {
      // Establish the bound client state with one real login, then log out so
      // the durable per-account entry and returning-account selection exist.
      await test.step("bound client signs in once and logs out", async () => {
        await jointPage.gotoLogin();
        await serverLoginViaCoauth(page, account);
        await jointPage.completeRecoveryKeySetupIfPrompted();
        await hardLogoutViaAccountPage(jointPage);
      });

      // Force the full credential ceremony on the next attempt and forge the
      // Account Authority's session-grant answer into `principal_unknown`,
      // pretending the verified binding vanished.
      await page.context().clearCookies();
      let forgedResponses = 0;
      await page.route(
        "**/_arkret/gate/account/session-grants",
        async (route) => {
          if (route.request().method() !== "POST") {
            await route.continue();
            return;
          }
          forgedResponses += 1;
          // Exact RFC 9457 Problem Details shape per api-conventions.md §5.
          await route.fulfill({
            status: 404,
            contentType: "application/problem+json",
            headers: {
              "access-control-allow-origin": new URL(page.url()).origin,
              "access-control-allow-credentials": "true",
            },
            body: JSON.stringify({
              type: "https://arkret.org/problems/not_found",
              reason_code: "principal_unknown",
              recovery_class: "fail_terminal_no_retry",
              title: "Not found",
              status: 404,
              detail: "principal_unknown",
              instance: "ak:request:01964137-0000-7000-8000-000000000000",
            }),
          });
        },
      );
      const identityCreationCalls: string[] = [];
      page.on("request", (interceptedRequest) => {
        const url = interceptedRequest.url();
        if (
          url.includes("/_arkret/gate/account/register") ||
          url.includes("/_arkret/root/identity/did-operations")
        ) {
          identityCreationCalls.push(url);
        }
      });

      await test.step("forged principal_unknown surfaces recovery guidance", async () => {
        await page.locator(".auth-station-field input").fill(colandBaseUrl());
        await page.locator(".auth-primary").click();
        await submitCoauthPasswordCredentials(page, account);
        const approve = page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
        if (
          await approve
            .waitFor({ state: "visible", timeout: 20_000 })
            .then(() => true)
            .catch(() => false)
        ) {
          await approve.click();
        }
        const authStatus = page.locator(".auth-status");
        await expect(authStatus).toContainText("No new identity was created", {
          timeout: 120_000,
        });
        await expect(authStatus).toContainText("recovery or diagnostics");
      });

      await test.step("no second identity is minted or drafted", async () => {
        expect(forgedResponses).toBeGreaterThan(0);
        expect(
          identityCreationCalls,
          "a forged principal_unknown must never trigger identity creation calls",
        ).toEqual([]);
        await expect(page.locator(".onboarding-panel")).toHaveCount(0);
        await expect(
          page.locator(".account-handoff-onboarding"),
        ).toHaveCount(0);
        await expect(page.locator(".auth-panel")).toBeVisible();
        const state = await page.evaluate((expectedId) => {
          const pendingKeys: string[] = [];
          for (let index = 0; index < localStorage.length; index += 1) {
            const key = localStorage.key(index) ?? "";
            if (!key.startsWith("inkson.local_state.v1")) {
              continue;
            }
            const raw = localStorage.getItem(key) ?? "";
            if (
              raw.includes('"pending_account_handoff":{') ||
              raw.includes('"pending_principal_registration":{')
            ) {
              pendingKeys.push(key);
            }
          }
          // The per-account blob lives in the encrypted IndexedDB store on
          // wasm; the localStorage root index keeps the durable typed authority
          // marker for the bound account.
          const rootIndex = JSON.parse(
            localStorage.getItem("inkson.local_state.v1") ?? "{}",
          ) as {
            known_profiles?: Array<{
              authority?: { principal_id?: string };
            }>;
          };
          const boundAccountKnown = (rootIndex.known_profiles ?? []).some(
            (profile) => profile.authority?.principal_id === expectedId,
          );
          return { pendingKeys, boundAccountKnown };
        }, account.id);
        expect(
          state.pendingKeys,
          "a forged principal_unknown must not draft identity creation checkpoints",
        ).toEqual([]);
        expect(
          state.boundAccountKnown,
          "the bound account's typed authority marker must survive the forged error",
        ).toBe(true);
      });
    } finally {
      await page.unrouteAll({ behavior: "ignoreErrors" });
      await jointPage.close();
    }
  });
});
