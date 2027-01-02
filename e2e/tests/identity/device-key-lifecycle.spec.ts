import { createFirstDiscussionFromSetup } from "../../helpers/first-discussion";
import { openBoardOptions, newBoardTrigger, prepareBoardTitle, addBoardList, fillCardNarrative } from "../../helpers/kanban-product-ui";
import {
  expect,
  test,
  type Browser,
  type Page,
} from "../../helpers/arkret-test";
import {
  coauthBaseUrl,
  optionalEnv,
  realOidcLoginHandle,
  realOidcLoginPassword,
  colandBaseUrl,
} from "../../helpers/env";
import {
  registerCoauthPasswordAccount,
  type CoauthPasswordAccount,
} from "../../helpers/coauth-register";
import {
  hardLogoutViaAccountPage,
  openAcceptedDeviceForOidcLogin,
  serverLoginViaCoauth,
  submitCoauthPasswordCredentials,
  type RealOidcAccount,
} from "../../helpers/real-oidc-login";
import {
  assertJointStackNotRequired,
  openUserPage,
  uniqueUser,
  type JointUserPage,
} from "../../helpers/users";
import { projectDidToCoreId } from "../../helpers/coland-api";
import { jwkThumbprintEd25519 } from "../../helpers/session-grant-dpop";

type CapturedGrant = {
  jwt: string;
  jkt: string;
};

test.use({ trace: "off", video: "off", screenshot: "off" });
test.describe.configure({ mode: "serial" });

test.describe("holder device key lifecycle separation @fully-implemented", () => {
  const coauth = coauthBaseUrl();
  const optIn = optionalEnv("COTEST_REAL_OIDC_LOGIN");

  test("real OIDC hard re-login rotates cnf.jkt without rotating the device event signer @returning-device-key-gate", async ({
    browser,
    request,
  }) => {
    test.setTimeout(420_000);
    test.skip(!coauth, "coauth not started for this run");
    if (!optIn) {
      assertJointStackNotRequired("device key lifecycle real OIDC login");
      test.skip(
        true,
        "set COTEST_REAL_OIDC_LOGIN=1 to opt into the real browser login ceremony",
      );
    }

    const envHandle = realOidcLoginHandle();
    const envPassword = realOidcLoginPassword();
    const configuredDid = optionalEnv("COTEST_REAL_OIDC_PRINCIPAL_DID");
    const registeredAccount =
      envHandle && envPassword
        ? undefined
        : await registerCoauthPasswordAccount(request, coauth!);
    const account: RealOidcAccount = registeredAccount ?? {
      handle: envHandle!,
      password: envPassword!,
    };
    const principalDid = registeredAccount?.did ?? configuredDid;
    test.skip(
      !principalDid,
      "COTEST_REAL_OIDC_PRINCIPAL_DID is required with a preconfigured OIDC account",
    );
    const returningUser = uniqueUser("oidc-key-life");
    returningUser.did = principalDid!;
    returningUser.id =
      registeredAccount?.id ?? projectDidToCoreId(principalDid!);
    if (registeredAccount) {
      returningUser.deviceId = registeredAccount.genesisDeviceId;
    }
    const jointPage = registeredAccount
      ? await openAcceptedDeviceForOidcLogin(
          browser,
          request,
          registeredAccount,
          "oidc-key-life",
        )
      : await openUserPage(browser, returningUser);
    const page = jointPage.page;
    const grants = observeSessionGrants(page);
    const refreshes = observeSessionGrantRefreshes(page);
    const stamp = Date.now();
    const boardTitle = `OIDC Key Board ${stamp}`;
    const listTitle = `Todo-${stamp}`;
    const cardTitle = `OIDC encrypted card ${stamp}`;
    const cardDescription = `OIDC private detail ${stamp}`;
    const postReloginMessage = `OIDC post relogin message ${stamp}`;

    try {
      await test.step("first real OIDC login establishes the device identity", async () => {
        await jointPage.gotoLogin();
        await serverLoginViaCoauth(page, account);
        // Drive one authenticated self-path read so the observer captures the
        // newly minted proof-bound grant rather than racing the first shell
        // effect after the OAuth callback.
        await jointPage.gotoHome();
      });

      let activeGrant = await grants.waitForLatest();

      let realmId = "";
      let boardId = "";
      let strandId = "";
      let firstSignerDid = "";
      await test.step("the first session creates readable encrypted card content", async () => {
        await jointPage.gotoHome();
        await jointPage.completeRecoveryKeySetupIfPrompted();
        await jointPage.acknowledgeRecommendedEncryptionPromptIfVisible();
        realmId = await jointPage.createRealm({
          title: `OIDC key lifecycle ${stamp}`,
          discoverability: "listed",
          joinRule: "invite",
          historyAccess: "since_join",
          mlsActivated: true,
        });
        strandId = await createFirstDiscussionFromSetup(page, realmId, "Device continuity");
        boardId = await buildEncryptedBoardListCard(
          jointPage,
          realmId,
          boardTitle,
          listTitle,
          cardTitle,
        );
        await addEncryptedDescription(page, cardTitle, cardDescription);
        await assertCardDescription(
          jointPage,
          realmId,
          boardId,
          cardTitle,
          cardDescription,
        );
        firstSignerDid = await currentSettingsSignerDid(page);
      });

      await test.step("new-device pairing advertises the device identity key, not the grant-binding key", async () => {
        const pairingProbe = await openFreshLoginBrowser(
          browser,
          "oidc-key-life-pairing-probe",
        );
        try {
          await loginFreshBrowserToDeviceSetup(pairingProbe.page, account);
          await pairingProbe.page
            .locator(".device-setup-pairing-start")
            .click();
          const pairingLinkInput = pairingProbe.page.locator(".device-setup-pairing-link");
          await expect(pairingLinkInput).toBeVisible({ timeout: 30_000 });
          const pairingLink = new URL(await pairingLinkInput.inputValue());
          expect(pairingLink.search).toBe("");
          const pairingToken = new URLSearchParams(
            pairingLink.hash.slice(1),
          ).get("token");
          expect(
            pairingToken,
            "pairing token must be carried in the URL fragment",
          ).toBeTruthy();
          const resolve = await request.post(
            new URL(
              "/_arkret/open/device-pairings/resolve",
              pairingLink.origin,
            ).toString(),
            { data: { pairing_token: pairingToken } },
          );
          expect(resolve.status(), await resolve.text()).toBe(200);
          const bootstrap = (await resolve.json()) as {
            new_device_public_key?: {
              kty?: string;
              key?: string;
              kid?: string;
              algorithm?: string;
            };
          };
          const pairingPublicKey = bootstrap.new_device_public_key?.key;
          expect(
            pairingPublicKey,
            "pairing request must publish the device identity signing public key",
          ).toBeTruthy();
          expect(bootstrap.new_device_public_key?.kty).toBe("OKP");
          expect(bootstrap.new_device_public_key?.algorithm).toBe("Ed25519");
          expect(
            Buffer.from(pairingPublicKey as string, "base64url"),
            "pairing request must publish a canonical raw Ed25519 public key",
          ).toHaveLength(32);
          expect(
            bootstrap.new_device_public_key?.key,
            "pairing request must not publish the grant-binding cnf.jkt",
          ).not.toBe(activeGrant.jkt);
        } finally {
          await pairingProbe.close();
        }
      });

      await test.step("soft refresh preserves the grant-binding key and device signer", async () => {
        const refreshStartIndex = grants.count();
        await reloadWithSessionGrantExpiringSoon(page, activeGrant.jwt, 60);
        await expect(page.locator(".shell.app")).toBeVisible({
          timeout: 120_000,
        });
        await expect(page.locator(".auth-panel")).toHaveCount(0);

        const refreshedGrant = await refreshes.waitForLatest();
        expect(
          refreshedGrant.jwt,
          "soft refresh must rotate the grant JWT",
        ).not.toBe(activeGrant.jwt);
        expect(
          refreshedGrant.jkt,
          "soft refresh must keep the same grant-binding DPoP key",
        ).toBe(activeGrant.jkt);
        const signerAfterRefresh = await currentSettingsSignerDid(page);
        await grants.waitForDifferentAfter(activeGrant.jwt, refreshStartIndex);
        expect(
          signerAfterRefresh,
          "soft refresh must not rotate the device event signer",
        ).toBe(firstSignerDid);
        activeGrant = refreshedGrant;
      });

      await test.step("hard logout clears the browser session", async () => {
        await hardLogoutViaAccountPage(jointPage);
      });

      const reloginStartIndex = grants.count();
      await test.step("returning real OIDC login gets a fresh grant-binding key", async () => {
        await serverLoginViaCoauth(page, account);
        await jointPage.gotoHome();
      });
      const secondGrant = await grants.waitForDifferentAfter(
        activeGrant.jwt,
        reloginStartIndex,
      );
      expect(
        secondGrant.jkt,
        "hard re-login must rotate the grant-bound DPoP key",
      ).not.toBe(activeGrant.jkt);

      await test.step("the durable device event signer survives the hard re-login", async () => {
        const secondSignerDid = await currentSettingsSignerDid(page);
        expect(
          secondSignerDid,
          "event signer verification method should be stable across re-login",
        ).toBe(firstSignerDid);
      });

      await test.step("old encrypted content still decrypts and new events verify", async () => {
        await jointPage.completeRecoveryKeySetupIfPrompted(1_000);
        await assertCardDescription(
          jointPage,
          realmId,
          boardId,
          cardTitle,
          cardDescription,
        );
        await jointPage.gotoTimelineRealm(realmId, { strandId });
        await jointPage.sendTimelineMessage(realmId, postReloginMessage);
        await expect(jointPage.timelineEvent(postReloginMessage)).toBeVisible({
          timeout: 45_000,
        });
      });
    } finally {
      await jointPage.close();
    }
  });
});

async function openFreshLoginBrowser(
  browser: Browser,
  label: string,
): Promise<JointUserPage> {
  return openUserPage(browser, uniqueUser(label), {
    neutralLoginConfig: true,
    autoCompleteRecoveryKeySetup: false,
  });
}

async function loginFreshBrowserToDeviceSetup(
  page: Page,
  account: RealOidcAccount | CoauthPasswordAccount,
): Promise<void> {
  await page.goto("/login", { waitUntil: "domcontentloaded" });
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

  await expect(page.locator(".device-setup-required")).toBeVisible({
    timeout: 120_000,
  });
  await expect(page.locator(".shell.app")).toHaveCount(0);
}

function observeSessionGrants(page: Page) {
  const seen: CapturedGrant[] = [];
  page.on("request", (request) => {
    // Playwright's synchronous header snapshot may omit security-sensitive
    // headers. Read the complete request header set before extracting the
    // proof-bound SessionGrant.
    void request
      .allHeaders()
      .then((headers) => {
        const jwt = headers.authorization?.match(/^DPoP\s+(.+)$/i)?.[1];
        if (!jwt) return;
        const jkt = dpopProofJkt(headers.dpop);
        if (!jkt) return;
        if (seen.at(-1)?.jwt !== jwt) {
          seen.push({ jwt, jkt });
        }
      })
      .catch(() => undefined);
  });
  return {
    count: () => seen.length,
    async waitForLatest(): Promise<CapturedGrant> {
      await expect
        .poll(() => seen.at(-1)?.jkt ?? "", { timeout: 90_000 })
        .not.toBe("");
      return seen.at(-1)!;
    },
    async waitForDifferentAfter(
      previousJwt: string,
      startIndex: number,
    ): Promise<CapturedGrant> {
      await expect
        .poll(
          () =>
            seen
              .slice(startIndex)
              .filter((grant) => grant.jwt !== previousJwt)
              .at(-1)?.jkt ?? "",
          { timeout: 120_000 },
        )
        .not.toBe("");
      return seen
        .slice(startIndex)
        .filter((grant) => grant.jwt !== previousJwt)
        .at(-1)!;
    },
  };
}

function observeSessionGrantRefreshes(page: Page) {
  const seen: CapturedGrant[] = [];
  page.on("response", (response) => {
    if (
      response.request().method() !== "POST" ||
      !response.url().includes("/session-grants/refresh") ||
      !response.ok()
    ) {
      return;
    }
    void response
      .json()
      .then(async (body) => {
        const jwt =
          typeof body?.session_grant === "string" ? body.session_grant : "";
        const headers = await response.request().allHeaders();
        const jkt = dpopProofJkt(headers.dpop);
        if (jwt && jkt && seen.at(-1)?.jwt !== jwt) {
          seen.push({ jwt, jkt });
        }
      })
      .catch(() => undefined);
  });
  return {
    async waitForLatest(): Promise<CapturedGrant> {
      await expect
        .poll(() => seen.at(-1)?.jkt ?? "", { timeout: 120_000 })
        .not.toBe("");
      return seen.at(-1)!;
    },
  };
}

function dpopProofJkt(proof: string | undefined): string | undefined {
  if (!proof) return undefined;
  const parts = proof.split(".");
  if (parts.length !== 3) return undefined;
  try {
    // The RFC 9449 proof declares the actual request signer. SessionGrant
    // internals are issuer-owned and are not a client-side key discovery API.
    const header = JSON.parse(
      Buffer.from(parts[0], "base64url").toString("utf8"),
    );
    const jwk = header?.jwk;
    return jwk?.kty === "OKP" &&
      jwk?.crv === "Ed25519" &&
      typeof jwk?.x === "string"
      ? jwkThumbprintEd25519(jwk.x)
      : undefined;
  } catch {
    return undefined;
  }
}

async function reloadWithSessionGrantExpiringSoon(
  page: Page,
  expectedGrantJwt: string,
  secondsFromNow: number,
): Promise<void> {
  const resultKey = `cotest.session-grant-expiry-override.${Date.now()}`;
  await page.evaluate(
    ({ expectedGrantJwt, secondsFromNow, resultKey }) => {
      window.localStorage.setItem(
        "inkson.test.session_grant_expiry_override.v1",
        JSON.stringify({
          expected_session_grant: expectedGrantJwt,
          seconds_from_now: secondsFromNow,
          result_key: resultKey,
        }),
      );
    },
    { expectedGrantJwt, secondsFromNow, resultKey },
  );
  await page.reload({ waitUntil: "domcontentloaded" });
  await expect
    .poll(
      () =>
        page.evaluate((key) => window.sessionStorage.getItem(key), resultKey),
      {
        timeout: 30_000,
      },
    )
    .toBe("1");
}

async function currentSettingsSignerDid(page: Page): Promise<string> {
  await page.goto("/developer", { waitUntil: "domcontentloaded" });
  const diagnostics = page.locator(".diagnostics-session");
  const trigger = diagnostics.getByRole("button", { name: "Session diagnostics", exact: true });
  await expect(trigger).toBeVisible({ timeout: 120_000 });
  if (await trigger.getAttribute("aria-expanded") !== "true") {
    await trigger.click();
  }
  const signerDid = diagnostics.locator(".diagnostics-detail")
    .filter({ has: page.getByText("Active signer", { exact: true }) })
    .locator(".diagnostics-detail-value");
  await expect(signerDid).toHaveText(/^(?:ak:did_core:|did:)[^\s]+$/, { timeout: 60_000 });
  await expect(signerDid).not.toContainText("...");
  return (await signerDid.innerText()).trim();
}

async function buildEncryptedBoardListCard(
  userPage: JointUserPage,
  realmId: string,
  boardTitle: string,
  listTitle: string,
  cardTitle: string,
): Promise<string> {
  const page = userPage.page;
  await page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".kanban-panel")).toBeVisible({
    timeout: 120_000,
  });
  await openBoardOptions(page);
  await userPage.clickWithPassivePromptRetry(newBoardTrigger(page));
  await prepareBoardTitle(page, boardTitle);
  const previousPath = decodeURIComponent(new URL(page.url()).pathname);
  await userPage.clickWithPassivePromptRetry(
    page.locator(".create-board-space-button"),
  );
  await expect(page).toHaveURL(url => {
    const path = decodeURIComponent(url.pathname);
    return path !== previousPath && path.startsWith(`/kanban/${realmId}/board/ak:space:`);
  }, { timeout: 30_000 });
  await expect(page.locator(".board-first-list")).toContainText(
    /No lists yet/,
    {
      timeout: 45_000,
    },
  );
  const boardId = decodeURIComponent(
    new URL(page.url()).pathname.split("/board/")[1]?.split("/")[0] ?? "",
  );
  expect(boardId, `board id from url ${page.url()}`).toMatch(/^ak:space:/);

  const column = await addBoardList(page, listTitle);
  await userPage.clickWithPassivePromptRetry(
    column.locator(".add-card-button"),
  );
  await column.locator(".new-card-title-input").fill(cardTitle);
  await userPage.clickWithPassivePromptRetry(
    column.locator(".save-card-button"),
  );
  await expect(
    column.locator(".kanban-card").filter({ hasText: cardTitle }),
  ).toBeVisible({
    timeout: 45_000,
  });
  return boardId;
}

async function addEncryptedDescription(
  page: Page,
  cardTitle: string,
  description: string,
): Promise<void> {
  const card = page
    .locator(".kanban-card")
    .filter({ hasText: cardTitle })
    .first();
  await expect(card).not.toHaveClass(/\bis-draft\b/, { timeout: 45_000 });
  await card.click();
  await expect(page.locator(".card-detail-modal")).toBeVisible({
    timeout: 45_000,
  });
  await page.locator(".card-detail-tab-description").click();
  await page.locator(".card-detail-edit-description-button").click();

  await fillCardNarrative(page, "Description", description);

  const strandUpdate = page.waitForResponse(
    (response) =>
      response.url().includes("/_arkret/self/events") &&
      response.request().method() === "POST" &&
      (response.request().postData() ?? "").includes("ak.strand.update"),
    { timeout: 60_000 },
  );
  await page.locator(".card-detail-save-button").click();
  const response = await strandUpdate;
  const body = await response.text();
  expect(
    response.status(),
    `ak.strand.update should be accepted; body=${body.slice(0, 500)}`,
  ).toBeLessThan(400);
  expect(
    (response.request().postData() ?? "").includes(description),
    "description leaked as plaintext into the encrypted realm wire",
  ).toBe(false);
  await expect(page.locator(".card-description-panel")).toContainText(
    description,
    {
      timeout: 120_000,
    },
  );
  await page.locator(".card-detail-close-button").click();
}

async function assertCardDescription(
  userPage: JointUserPage,
  realmId: string,
  boardId: string,
  cardTitle: string,
  description: string,
): Promise<void> {
  const page = userPage.page;
  await page.goto(`/kanban/${realmId}/board/${boardId}`, {
    waitUntil: "domcontentloaded",
  });
  await dismissBlockingEncryptedPrompts(userPage);
  await expect(page.locator(".kanban-panel")).toBeVisible({
    timeout: 120_000,
  });
  const card = page
    .locator(".kanban-card")
    .filter({ hasText: cardTitle })
    .first();
  await expect(card).toBeVisible({ timeout: 90_000 });
  await expect(
    page.locator(".kanban-card-redacted").filter({ hasText: cardTitle }),
  ).toHaveCount(0);
  // The encrypted-write backup prompt is scheduled asynchronously and can
  // appear after the page-level cleanup above. Use the bounded prompt-aware
  // click so a prompt racing this interaction is dismissed and retried.
  await userPage.clickWithPassivePromptRetry(card);
  await expect(page.locator(".card-detail-modal")).toBeVisible({
    timeout: 45_000,
  });
  // The first accepted encrypted write can legitimately trigger the MLS
  // backup prompt after the earlier page-level prompt cleanup. Dismiss that
  // newly-created modal before interacting with the card detail underneath.
  await dismissBlockingEncryptedPrompts(userPage);
  await page.locator(".card-detail-tab-description").click();
  await expect(page.locator(".card-description-panel")).toContainText(
    description,
    {
      timeout: 120_000,
    },
  );
  await expect(page.locator(".card-detail-body-locked")).toHaveCount(0);
  await page.locator(".card-detail-close-button").click();
  // Closing details replaces the route. Finish that transition before
  // opening chat so the board cannot supersede the post-login send.
  await expect(page.locator(".card-detail-modal")).toHaveCount(0);
  await expect(page).toHaveURL(url =>
    decodeURIComponent(url.pathname) === `/kanban/${realmId}/board/${boardId}` && !url.search);
}

async function dismissBlockingEncryptedPrompts(
  userPage: JointUserPage,
): Promise<void> {
  await userPage.completeRecoveryKeySetupIfPrompted(500).catch(() => undefined);
  for (const testId of [
    "mls-backup-dismiss",
    "mls-recovery-missing-dismiss",
    "mls-unlock-dismiss",
  ]) {
    const button = userPage.page.locator('[class~="' + testId + '"]').last();
    if (await button.isVisible({ timeout: 300 }).catch(() => false)) {
      await button.click({ timeout: 3_000 }).catch(() => {});
    }
  }
}
