import { completeRecoverySetup } from "../../helpers/recovery-setup";
import { boardSwitcher, openNewBoard, prepareBoardTitle, addBoardList, fillCardNarrative } from "../../helpers/kanban-product-ui";
import { clickCardSave } from "../../helpers/card-save";
import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { cotestWire } from "../../helpers/coland-api/wire-client";
import { assertAuthoritySubmitOutcome, authHeaders } from "../../helpers/coland-api";
import { readCreatorRecords } from "../../helpers/creator-bootstrap";
import { admitExistingMemberDevice } from "../../helpers/private-realm-invitation";
import { accountTransportRotationProbe, assertOriginalAcceptedMlsRows } from "../../helpers/session-transport-recovery";
import { isCanonicalSessionGrant } from "../../helpers/session-transport-observation";
// Key backup + restore
// Contract: e2e/scenarios/encryption/key-backup.md
// Spec refs:
//   - identity/key-management.md §3.3 (Recovery Key = sole content-recovery
//     credential), §7 (backup), §7.2 (envelope), §7.3 (restore), §7.7
//     (recovery UI MUST take the 24-word Recovery Key), §7.10 (automatic
//     continuous backup)
//   - crypto-media/device-lifecycle.md §12-§12.1 (key backup durable form + API)

import {
  expect,
  test,
  type APIRequestContext,
  type Browser,
  type Page,
  type Request,
} from "../../helpers/arkret-test";
import {
  coauthBaseUrl,
  optionalEnv,
  realOidcLoginHandle,
  realOidcLoginPassword,
  colandBaseUrl,
} from "../../helpers/env";
import {
  approvePairingLinkOnAuthorizedDevice,
  ensureRegistered,
  assertJointStackNotRequired,
  createDpopUserSessionForAccount,
  issueUserSession,
  openUserPage,
  selfPathHeadersForDpopSession,
  type DpopUserSession,
  type JointUser,
  type JointUserPage,
  uniqueUser,
} from "../../helpers/users";
import {
  registerCoauthPasswordAccount,
  type CoauthPasswordAccount,
} from "../../helpers/coauth-register";
import {
  openAcceptedDeviceWithRecoveryKeyForOidcLogin,
  serverLoginViaCoauth,
  submitCoauthPasswordCredentials,
} from "../../helpers/real-oidc-login";

test.use({ trace: "off", video: "off", screenshot: "off" });

test.describe("key backup + restore", () => {
  test("backup endpoint exists; listing exposes metadata only (no plaintext)", async ({
    browser,
    request,
  }) => {
    const alice = uniqueUser("s13-alice");
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const alicePage = await openUserPage(browser, alice, {
      sessionCredential: aliceToken,
    });

    try {
      const listResp = await request.get(
        `${colandBaseUrl()}/_arkret/self/keys/backups`,
        {
          headers: authHeaders(aliceToken, "GET", `${colandBaseUrl()}/_arkret/self/keys/backups`),
        },
      );
      expect(listResp.status()).toBe(200);
      const body = await listResp.json();
      expect(Array.isArray(body.backups)).toBe(true);
      // Spec §12: listing MUST NOT return plaintext keys or passphrase.
      expect(JSON.stringify(body)).not.toMatch(/password|passphrase|plaintext_key/i);
    } finally {
      await alicePage.close();
    }
  });

  test("first-device bootstrap activates a recovery policy and durable encrypted account backup; direct replacement requires staged handoff", async ({
    browser,
    request,
  }) => {
    // spec: key-management.md §3.3 / §7.1-§7.2 / §7.7 / §7.10
    // Beyond A1/A2 (the MlsBackupPrompt path), this covers first-device
    // recovery bootstrap, the passphrase-free recovery_public_key envelope,
    // and the staged-handoff-only replacement rule.
    test.setTimeout(420_000);
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("key backup settings recovery coauth");
      test.skip(
        true,
        "coauth DPoP session-grant login is required for device-authorized key backup",
      );
      return;
    }
    const account = await registerCoauthPasswordAccount(request, coauth);
    const deviceFlow = await openDpopDeviceForAccount(
      browser,
      request,
      "settings-recovery-alice",
      account,
      coauth,
      false,
    );
    if (!deviceFlow) {
      assertJointStackNotRequired("key backup settings recovery browser login");
      test.skip(true, "coauth DPoP password login is unavailable");
      return;
    }
    const { page: device, session } = deviceFlow;

    try {
      await device.gotoHome();
      await expectDpopDeviceActive(request, session);

      // Recovery bootstrap is asynchronous after session injection. This test
      // disables the global locator handler so it can retain the generated key;
      // explicitly complete the mandatory setup once the enrolled device is
      // authoritative, then verify the resulting durable protocol state.
      const promptedKey =
        await device.completeRecoveryKeySetupIfPrompted(120_000);
      const firstKey = promptedKey ?? session.recoveryKey ?? "";
      expect(firstKey.split(/\s+/)).toHaveLength(24);
      await device.gotoAppPanel("/settings/recovery", ".recovery-panel");
      await expect(device.page.locator(".recovery-key-section")).toBeVisible(
        {
          timeout: 120_000,
        },
      );

      // The settings page MUST NOT ask for a user passphrase.
      await expect(
        device.page.locator(".recovery-key-passphrase"),
      ).toHaveCount(0);

      // key-management.md §7.6.1: list metadata only classifies an envelope
      // (it never carries the signed `contents` index), and the durable
      // backup is the one the accepted active-series pointer names. The
      // recovery_public_key recipient is the passphrase-free §7.2 envelope.
      const backupsUrl = `${colandBaseUrl()}/_arkret/self/keys/backups?backup_kind=secret_storage`;
      await expect
        .poll(
          async () => {
            const response = await request.get(backupsUrl, {
              headers: selfPathHeadersForDpopSession(
                session,
                "GET",
                backupsUrl,
              ),
            });
            if (!response.ok()) {
              return false;
            }
            const body = await response.json();
            const pointer = body?.active_series?.secret_storage;
            if (pointer?.state !== "active") {
              return false;
            }
            const backups: any[] = Array.isArray(body?.backups) ? body.backups : [];
            return backups.some(
              (backup) =>
                backup?.backup_kind === "secret_storage" &&
                backup?.series_id === pointer.active_series_id &&
                backup?.encryption?.recipient_kind === "recovery_public_key",
            );
          },
          { timeout: 120_000 },
        )
        .toBe(true);

      // Direct replacement was removed by the staged two-entry handoff
      // protocol. The settings surface must not silently rotate the key.
      await expect(
        device.page.locator(".recovery-key-regenerate"),
      ).toBeDisabled();
      await expect(
        device.page.locator(".recovery-key-regenerate"),
      ).toHaveText(/staged handoff required/i);
    } finally {
      await device.close();
    }
  });

  test("A1 automatic MLS recovery-key dialogs restore encrypted cards on a fresh browser", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("A1 MLS restore coauth");
      test.skip(
        true,
        "coauth DPoP session-grant login is required for device-authorized key backup",
      );
      return;
    }
    const account = await registerCoauthPasswordAccount(request, coauth);
    const deviceAFlow = await openDpopDeviceForAccount(
      browser,
      request,
      "a1-mls-restore-alice-a",
      account,
      coauth,
      false,
    );
    if (!deviceAFlow) {
      assertJointStackNotRequired("A1 MLS restore device A login");
      test.skip(true, "coauth DPoP password login is unavailable");
      return;
    }
    const { page: deviceA, session: deviceASession } = deviceAFlow;
    const sessionsToClose: JointUserPage[] = [deviceA];
    const keyBackupPuts = collectKeyBackupPuts(deviceA.page);
    const protocolFailures: string[] = [];
    let deviceAReloading = false;
    const transportRecovery = accountTransportRotationProbe(deviceA.page, request, deviceASession);
    collectA1ProtocolFailures(deviceA.page, protocolFailures, () => deviceAReloading, transportRecovery.expectedRetiredRead);

    try {
      await deviceA.gotoHome();
      await expectDpopDeviceActive(request, deviceASession);
      const recoveryKey = await createMlsRecoveryBackupFromPrompt(
        deviceA.page,
        keyBackupPuts,
        deviceASession.recoveryKey,
      );
      await deviceA.gotoSetup();
      await deviceA.acknowledgeRecommendedEncryptionPromptIfVisible(30_000);

      const realmId = await deviceA.createRealm({
        title: `A1 MLS restore ${stamp}`,
        summary:
          "same-account fresh-profile MLS account secret recovery acceptance",
        discoverability: "unlisted",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });

      const historicalCards = [
        `A1 historical encrypted card 1 ${stamp}`,
        `A1 historical encrypted card 2 ${stamp}`,
        `A1 historical encrypted card 3 ${stamp}`,
      ];
      for (const card of historicalCards) {
        await sendTimelineMessageAndWaitForContentBackup(
          deviceA,
          realmId,
          card,
          keyBackupPuts,
        );
      }
      await expectMlsAccountSecretBackupUploaded(keyBackupPuts);

      const originalAcceptedRows = await transportRecovery.read(realmId);
      await transportRecovery.arm();

      const deviceB = await openAndPairFreshDeviceForAccount(
        browser,
        deviceA,
        "a1-mls-restore-alice-b",
        account,
        false,
      );
      sessionsToClose.push(deviceB);
      const deviceBKeyBackupPuts = collectKeyBackupPuts(deviceB.page, keyBackupPuts);
      collectA1ProtocolFailures(deviceB.page, protocolFailures);

      await deviceB.gotoHome();
      await expect(deviceB.page.locator(".mls-unlock-dialog")).toBeVisible({
        timeout: 90_000,
      });
      await unlockMlsAccountSecret(deviceB.page, recoveryKey);
      await deviceB.gotoTimelineRealm(realmId);
      await deviceB.acknowledgeRecommendedEncryptionPromptIfVisible(30_000);
      for (const card of historicalCards) {
        await expect(deviceB.timelineEvent(card)).toBeVisible({
          timeout: 90_000,
        });
      }

      await admitExistingMemberDevice(deviceA, deviceB, realmId);
      const deviceBCard = `A1 restored device writes encrypted card ${stamp}`;
      await sendTimelineMessageAndWaitForContentBackup(deviceB, realmId, deviceBCard, deviceBKeyBackupPuts);
      // Verify recovery before reload could construct an unrelated new client.
      const recoveryEvidence = await transportRecovery.verify();
      await deviceA.gotoTimelineRealm(realmId);
      if (await restoreMlsHistoryIfPrompted(deviceA.page, recoveryKey)) {
        await deviceA.gotoTimelineRealm(realmId);
      }
      deviceAReloading = true;
      try {
        await deviceA.page.reload({ waitUntil: "domcontentloaded" });
      } finally {
        deviceAReloading = false;
      }
      await expect(deviceA.timelineEvent(deviceBCard)).toBeVisible({
        timeout: 90_000,
      });

      const deviceACard = `A1 original device continues encrypted writes ${stamp}`;
      await sendTimelineMessageAndWaitForContentBackup(
        deviceA, realmId, deviceACard, keyBackupPuts,
      );
      await expect(deviceB.timelineEvent(deviceACard)).toBeVisible({ timeout: 90_000 });
      assertOriginalAcceptedMlsRows(originalAcceptedRows, await transportRecovery.read(realmId));
      await transportRecovery.assertSubscriptionRecovery();
      await testInfo.attach("a1-real-successor-transport-recovery", {
        contentType: "application/json",
        body: JSON.stringify(recoveryEvidence),
      });

      expect(
        protocolFailures.filter((line) =>
          /MLS runtime|SnapshotDecryptFailed|\/(?:api\/v1|_arkret\/self)\/(account\/subscribe|subscribe|describe|events)/.test(
            line,
          ),
        ),
        protocolFailures.join("\n"),
      ).toEqual([]);
    } catch (error) {
      const records = await readCreatorRecords(deviceA.page, true).catch(() => []);
      const privateFailure = (detail: unknown) => {
        if (detail === "advanced creator cache has no accepted Genesis") return "advanced-cache-current-unavailable";
        if (detail === "creator private cache has another Genesis ref") return "cache-genesis-ref";
        if (detail === "creator durable private cache differs from the winning unit") return "cache-private-unit";
        return "other-private-invariant";
      };
      await testInfo.attach("safe-a1-creator-failure-coordinates", {
        contentType: "application/json",
        body: JSON.stringify(records.map(record => ({
          scope: record.intent.effective_scope, state: record.state,
          invariant: record.diagnostic?.invariant,
          privateFailure: record.diagnostic ? privateFailure(record.diagnostic.invariant_detail) : undefined,
          lastState: record.diagnostic?.last_state,
          accepted: record.accepted_genesis?.accepted.event.event_id,
          checkpoints: record.checkpoint_coordinates,
        })), null, 2),
      });
      throw error;
    } finally {
      await Promise.allSettled(
        sessionsToClose.map((session) => session.close()),
      );
    }
  });

  test("A3 real password/OIDC login restores MLS on a fresh browser with session-grant holder proof @fully-implemented", async ({
    browser,
    request,
  }) => {
    test.setTimeout(420_000);
    const coauth = coauthBaseUrl();
    const restoreOptIn = optionalEnv("COTEST_REAL_MLS_RESTORE_OIDC");
    if (restoreOptIn && !coauth) {
      throw new Error(
        "COTEST_REAL_MLS_RESTORE_OIDC=1 requires COTEST_COAUTH_BASE_URL; refusing to fall back to dev-login",
      );
    }
    if (!coauth) {
      assertJointStackNotRequired("A3 real OIDC MLS restore coauth");
      test.skip(true, "coauth not started for this run");
      return;
    }
    test.skip(
      !restoreOptIn && !optionalEnv("COTEST_REAL_OIDC_LOGIN"),
      "set COTEST_REAL_MLS_RESTORE_OIDC=1 to run the real OIDC MLS restore acceptance",
    );

    const stamp = Date.now();
    const envHandle = realOidcLoginHandle();
    const envPassword = realOidcLoginPassword();
    const registeredAccount =
      envHandle && envPassword
        ? undefined
        : await registerCoauthPasswordAccount(request, coauth!);
    const account: PasswordAccount = registeredAccount ?? {
      handle: envHandle!,
      password: envPassword!,
    };
    const preparedDeviceA = registeredAccount
      ? await openAcceptedDeviceWithRecoveryKeyForOidcLogin(
          browser,
          request,
          registeredAccount,
          "a3-oidc-mls-a",
        )
      : undefined;
    const deviceA =
      preparedDeviceA?.page ??
      (await openUserPage(browser, uniqueUser("a3-oidc-mls-a")));
    const sessionsToClose: JointUserPage[] = [deviceA];
    const protocolFailures: string[] = [];
    const deviceATrace = collectSessionGrantHolderProofTrace(deviceA.page);
    const keyBackupPuts = collectKeyBackupPuts(deviceA.page);
    collectA1ProtocolFailures(deviceA.page, protocolFailures);

    try {
      await deviceA.gotoLogin();
      await serverLoginViaCoauth(deviceA.page, account);
      await expectGrantDpopSelfPath(deviceATrace, "device A real OIDC login");

      const realmId = await deviceA.createRealm({
        title: `A3 real OIDC MLS restore ${stamp}`,
        summary: "fresh-browser restore must use real coauth session grant",
        discoverability: "unlisted",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });
      const recoveryKey = await createMlsRecoveryBackupFromPrompt(
        deviceA.page,
        keyBackupPuts,
        preparedDeviceA?.recoveryKey ?? registeredAccount?.recoveryKey,
      );
      await expectGrantDpopSelfPath(deviceATrace, "device A key backup upload");
      expect(
        deviceATrace.authorizedSelfRequests.filter((hit) => hit.missingDpop),
        "real OIDC device A must not fall back to naked bearer self/root calls",
      ).toEqual([]);
      const historicalCards = [
        `A3 historical encrypted card 1 ${stamp}`,
        `A3 historical encrypted card 2 ${stamp}`,
      ];
      for (const card of historicalCards) {
        await sendTimelineMessageAndWaitForContentBackup(
          deviceA,
          realmId,
          card,
          keyBackupPuts,
        );
      }
      await expect
        .poll(
          () =>
            deviceATrace.keyBackupWrites.some(
              (hit) => hit.status === 200 && hit.hasDpop,
            ),
          { timeout: 120_000 },
        )
        .toBe(true);
      expect(
        deviceATrace.keyBackupWrites.some(
          (hit) => hit.status === 200 && hit.hasDpop,
        ),
        "key backup write must be authenticated by the real grant plus DPoP holder proof",
      ).toBe(true);

      const deviceB = await openAndPairFreshDeviceForAccount(
        browser,
        deviceA,
        "a3-oidc-mls-b",
        account,
        false,
      );
      sessionsToClose.push(deviceB);
      const deviceBTrace = collectSessionGrantHolderProofTrace(deviceB.page);
      collectA1ProtocolFailures(deviceB.page, protocolFailures);

      await deviceB.gotoHome();
      await expectGrantDpopSelfPath(deviceBTrace, "device B real OIDC login");
      await expect(deviceB.page.locator(".mls-unlock-dialog")).toBeVisible({
        timeout: 90_000,
      });
      await unlockMlsAccountSecret(deviceB.page, recoveryKey);
      const successfulUnlock =
        await expectSuccessfulUnlockWithHolderProof(deviceBTrace);

      const nakedUnlock = await deviceB.page.request.post(
        successfulUnlock.url,
        {
          headers: {
            authorization: `Bearer ${successfulUnlock.grantJwt}`,
            "content-type": "application/json",
          },
          data: JSON.parse(successfulUnlock.postData),
        },
      );
      expect(
        [401, 403],
        `bearer-only key-backup unlock must fail closed, got ${nakedUnlock.status()}: ${await nakedUnlock.text()}`,
      ).toContain(nakedUnlock.status());

      const reloadTraceStart = deviceBTrace.authorizedSelfRequests.length;
      await deviceB.page.reload({ waitUntil: "domcontentloaded" });
      await expect(deviceB.page.locator(".shell.app")).toBeVisible({
        timeout: 120_000,
      });
      await expect(deviceB.page.locator(".auth-panel")).toHaveCount(0);
      await expectNewGrantDpopSelfPath(
        deviceBTrace,
        reloadTraceStart,
        "device B fresh-browser reload",
      );

      await deviceB.gotoTimelineRealm(realmId);
      await deviceB.acknowledgeRecommendedEncryptionPromptIfVisible(30_000);
      for (const card of historicalCards) {
        await expect(deviceB.timelineEvent(card)).toBeVisible({
          timeout: 90_000,
        });
      }

      expect(
        deviceBTrace.authorizedSelfRequests.filter((hit) => hit.missingDpop),
        "real OIDC device B must not fall back to naked bearer self/root calls",
      ).toEqual([]);
      expect(
        protocolFailures.filter((line) =>
          /MLS runtime|SnapshotDecryptFailed|MissingWelcome|schema_violation|payload violates registered payload schema|\/(?:api\/v1|_arkret\/self)\/(account\/subscribe|subscribe|describe|events)/.test(
            line,
          ),
        ),
        protocolFailures.join("\n"),
      ).toEqual([]);
    } finally {
      await Promise.allSettled(
        sessionsToClose.map((session) => session.close()),
      );
    }
  });

  test("A2 automatic MLS recovery-key dialogs keep restored Kanban writes encrypted", async ({
    browser,
    request,
  }) => {
    test.setTimeout(480_000);
    const stamp = Date.now();
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("A2 MLS Kanban restore coauth");
      test.skip(
        true,
        "coauth DPoP session-grant login is required for device-authorized key backup",
      );
      return;
    }
    const account = await registerCoauthPasswordAccount(request, coauth);
    const deviceAFlow = await openDpopDeviceForAccount(
      browser,
      request,
      "a2-mls-kanban-alice-a",
      account,
      coauth,
      false,
    );
    if (!deviceAFlow) {
      assertJointStackNotRequired("A2 MLS Kanban restore device A login");
      test.skip(true, "coauth DPoP password login is unavailable");
      return;
    }
    const { page: deviceA, session: deviceASession } = deviceAFlow;
    const sessionsToClose: JointUserPage[] = [deviceA];
    const keyBackupPuts = collectKeyBackupPuts(deviceA.page);
    const protocolFailures: string[] = [];
    collectA1ProtocolFailures(deviceA.page, protocolFailures);

    const boardTitle = `A2 Board ${stamp}`;
    const listTitle = `A2 Todos ${stamp}`;
    const cardTitle = `A2 encrypted kanban card ${stamp}`;
    const restoredDescription = `A2 restored-device encrypted detail ${stamp}`;

    try {
      await deviceA.gotoHome();
      await expectDpopDeviceActive(request, deviceASession);
      const recoveryKey = await createMlsRecoveryBackupFromPrompt(
        deviceA.page,
        keyBackupPuts,
        deviceASession.recoveryKey,
      );
      await deviceA.gotoSetup();
      await deviceA.acknowledgeRecommendedEncryptionPromptIfVisible(30_000);

      const realmId = await deviceA.createRealm({
        title: `A2 MLS Kanban ${stamp}`,
        summary: "kanban encrypted detail MLS restore acceptance",
        discoverability: "unlisted",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });
      const boardId = await createKanbanBoardListAndCard(
        deviceA.page,
        realmId,
        boardTitle,
        listTitle,
        cardTitle,
      );
      // Structural creation alone does not establish recoverable encrypted content.
      await writeAndExpectContentRootBackup(deviceA.page, realmId, "ak.strand.update", keyBackupPuts,
        () => updateCardDescription(deviceA.page, cardTitle, `A2 original encrypted detail ${stamp}`));

      await expect
        .poll(
          () =>
            keyBackupPuts.some(
              (hit) =>
                hit.status === 200 &&
                /"item_kind"\s*:\s*"mls_account_secret"/.test(
                  keyBackupWireData(hit),
                ),
            ),
          { timeout: 120_000 },
        )
        .toBe(true);

      const deviceB = await openAndPairFreshDeviceForAccount(
        browser,
        deviceA,
        "a2-mls-kanban-alice-b",
        account,
      );
      sessionsToClose.push(deviceB);
      const deviceBKeyBackupPuts = collectKeyBackupPuts(deviceB.page, keyBackupPuts);
      collectA1ProtocolFailures(deviceB.page, protocolFailures);

      await deviceB.gotoHome();
      await expect(deviceB.page.locator(".mls-unlock-dialog")).toBeVisible({
        timeout: 90_000,
      });
      await unlockMlsAccountSecret(deviceB.page, recoveryKey);
      await deviceB.page.goto(`/kanban/${realmId}/board/${boardId}`, {
        waitUntil: "domcontentloaded",
      });
      await deviceB.acknowledgeRecommendedEncryptionPromptIfVisible(30_000);
      await expect(deviceB.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      await expect(
        boardSwitcher(deviceB.page),
      ).toContainText(boardTitle, {
        timeout: 45_000,
      });
      await expect(
        deviceB.page.locator(".kanban-card").filter({ hasText: cardTitle }),
      ).toBeVisible({ timeout: 90_000 });

      await admitExistingMemberDevice(deviceA, deviceB, realmId);
      await deviceB.page.goto(`/kanban/${realmId}/board/${boardId}`, { waitUntil: "domcontentloaded" });
      await expect(deviceB.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
      await writeAndExpectContentRootBackup(deviceB.page, realmId, "ak.strand.update", deviceBKeyBackupPuts,
        () => updateCardDescription(deviceB.page, cardTitle, restoredDescription));
      await expectEncryptedKanbanSaveErrorsAbsent(deviceB.page);

      await deviceA.page.goto(`/kanban/${realmId}/board/${boardId}`, {
        waitUntil: "domcontentloaded",
      });
      await expect(deviceA.page.locator(".kanban-panel")).toBeVisible({
        timeout: 120_000,
      });
      if (await restoreMlsHistoryIfPrompted(deviceA.page, recoveryKey)) {
        await deviceA.page.goto(`/kanban/${realmId}/board/${boardId}`, {
          waitUntil: "domcontentloaded",
        });
        await expect(deviceA.page.locator(".kanban-panel")).toBeVisible({
          timeout: 120_000,
        });
        await expect(
          boardSwitcher(deviceA.page),
        ).toContainText(boardTitle, {
          timeout: 45_000,
        });
      }
      await deviceA.page
        .locator(".kanban-card")
        .filter({ hasText: cardTitle })
        .click();
      await expect(
        deviceA.page
          .locator('.card-description-panel:visible')
          .filter({ hasText: restoredDescription })
          .first(),
      ).toBeVisible({ timeout: 90_000 });

      const fatalProtocolPattern =
        /MLS runtime|SnapshotDecryptFailed|MissingWelcome|schema_violation|payload violates registered payload schema|MLS commit event failed|\/(?:api\/v1|_arkret\/self)\/(account\/subscribe|subscribe|describe|events)/;
      expect(
        protocolFailures.filter((line) => fatalProtocolPattern.test(line)),
        protocolFailures.join("\n"),
      ).toEqual([]);
    } finally {
      await Promise.allSettled(
        sessionsToClose.map((session) => session.close()),
      );
    }
  });
});

type KeyBackupPut = {
  url: string;
  status: number;
  postData: string;
  responseData: string;
};

type PasswordAccount = {
  handle: string;
  password: string;
};

async function openDpopDeviceForAccount(
  browser: Browser,
  request: APIRequestContext,
  prefix: string,
  account: CoauthPasswordAccount,
  coauth: string,
  autoCompleteRecoveryKeySetup = true,
): Promise<{ page: JointUserPage; session: DpopUserSession } | undefined> {
  const session = await createDpopUserSessionForAccount(
    request,
    prefix,
    account,
    {
      coauthBase: coauth,
    },
  );
  if (!session) {
    return undefined;
  }
  const page = await openUserPage(browser, session.user, {
    grantJwt: session.grantJwt,
    dpopSeedB64url: session.dpopSeedB64url,
    eventSigningSeedB64url: session.eventSigningSeedB64url,
    recoveryKey: session.recoveryKey,
    recoveryMaterialEvidence: session.recoveryMaterialEvidence,
    grantId: session.grantId,
    accountId: session.accountId,
    principalControlRealmId: session.principalControlRealmId,
    grantAudience: session.grantAudience,
    autoCompleteRecoveryKeySetup,
  });
  return { page, session };
}

async function expectDpopDeviceActive(
  request: APIRequestContext,
  session: DpopUserSession,
) {
  const url = `${colandBaseUrl()}/_arkret/self/account/viewer`;
  await expect
    .poll(
      async () => {
        const response = await request.get(url, {
          headers: selfPathHeadersForDpopSession(session, "GET", url),
        });
        if (!response.ok()) {
          return `http-${response.status()}`;
        }
        const body = await response.json();
        const devices = Array.isArray(body?.devices) ? body.devices : [];
        const current = devices.find(
          (device: any) => device?.device_id === session.user.deviceId,
        );
        return current?.status ?? "missing";
      },
      { timeout: 90_000 },
    )
    .toBe("active");
}

async function openAndPairFreshDeviceForAccount(
  browser: Browser,
  authorizingDevice: JointUserPage,
  prefix: string,
  account: PasswordAccount,
  autoCompleteRecoveryKeySetup = true,
): Promise<JointUserPage> {
  // A password/OIDC handoff identifies the fresh browser but does not
  // authorize it to write events or unwrap account E2EE history. Complete
  // the spec-required same-account pairing before exercising recovery.
  const requestingDevice = await openUserPage(browser, uniqueUser(prefix), {
    neutralLoginConfig: true,
    autoCompleteRecoveryKeySetup,
  });
  try {
    await requestingDevice.page.goto("/login", {
      waitUntil: "domcontentloaded",
    });
    await requestingDevice.page
      .locator(".auth-station-field input")
      .fill(colandBaseUrl());
    await requestingDevice.page
      .locator(".auth-primary")
      .click();
    await submitCoauthPasswordCredentials(requestingDevice.page, account);
    const approve = requestingDevice.page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
    if (
      await approve
        .waitFor({ state: "visible", timeout: 20_000 })
        .then(() => true)
        .catch(() => false)
    ) {
      await approve.click();
    }
    await expect(
      requestingDevice.page.locator(".device-setup-required"),
    ).toBeVisible({ timeout: 120_000 });
    await requestingDevice.page
      .locator(".device-setup-pairing-start")
      .click();
    const pairingCode = requestingDevice.page.locator(".device-setup-pairing-code");
    await expect(pairingCode).toBeVisible({ timeout: 30_000 });
    const code = (await pairingCode.textContent())?.trim() ?? "";
    expect(code).not.toBe("");
    const pairingLink = await requestingDevice.page
      .locator(".device-setup-pairing-link")
      .inputValue();
    await approvePairingLinkOnAuthorizedDevice(
      authorizingDevice,
      pairingLink,
      code,
    );

    await requestingDevice.page
      .locator(".device-setup-pairing-status")
      .click();
    await expect(
      requestingDevice.page.locator(".device-setup-status"),
    ).toContainText("Device authorization is accepted", {
      timeout: 90_000,
    });
    await requestingDevice.page
      .getByRole("button", { name: "Sign in again after approval", exact: true })
      .click();
    await expect(requestingDevice.page.locator(".auth-panel")).toBeVisible({
      timeout: 30_000,
    });
    await serverLoginViaCoauth(requestingDevice.page, account);
    await expect(requestingDevice.page.locator(".shell.app")).toBeVisible(
      {
        timeout: 120_000,
      },
    );
    return requestingDevice;
  } catch (error) {
    await requestingDevice.close();
    throw error;
  }
}

type HolderProofRequest = {
  method: string;
  url: string;
  status: number;
  hasDpop: boolean;
  missingDpop: boolean;
  authorization: string;
  grantJwt: string;
  postData: string;
};

type KeyBackupUnlockRequest = HolderProofRequest & {
  hasProofBody: boolean;
};

type SessionGrantHolderProofTrace = {
  authorizedSelfRequests: HolderProofRequest[];
  keyBackupWrites: HolderProofRequest[];
  unlocks: KeyBackupUnlockRequest[];
};

function collectKeyBackupPuts(page: Page, hits: KeyBackupPut[] = []): KeyBackupPut[] {
  page.on("response", async (response) => {
    if (
      response.request().method() !== "PUT" ||
      !/\/(?:api\/v1|_arkret\/self)\/keys\/backups\//.test(response.url())
    ) {
      return;
    }
    const responseData = await response.text().catch(() => "");
    hits.push({
      url: response.url(),
      status: response.status(),
      postData: response.request().postData() ?? "",
      responseData,
    });
  });
  return hits;
}

function keyBackupWireData(hit: KeyBackupPut): string {
  return hit.postData || hit.responseData;
}

function collectSessionGrantHolderProofTrace(
  page: Page,
): SessionGrantHolderProofTrace {
  const trace: SessionGrantHolderProofTrace = {
    authorizedSelfRequests: [],
    keyBackupWrites: [],
    unlocks: [],
  };
  page.on("response", (response) => {
    const request = response.request();
    const url = response.url();
    if (!/\/_arkret\/(?:self|root)\//.test(url)) {
      return;
    }
    const headers = request.headers();
    const authorization = headers.authorization ?? "";
    if (!/^DPoP\s+\S+/.test(authorization)) {
      return;
    }
    const postData = request.postData() ?? "";
    const hit: HolderProofRequest = {
      method: request.method(),
      url,
      status: response.status(),
      hasDpop: Boolean(headers.dpop),
      missingDpop: !headers.dpop,
      authorization,
      grantJwt: authorization.replace(/^DPoP\s+/i, ""),
      postData,
    };
    trace.authorizedSelfRequests.push(hit);
    if (
      hit.method === "PUT" &&
      /\/_arkret\/self\/keys\/backups\/[^/]+$/.test(url)
    ) {
      trace.keyBackupWrites.push(hit);
    }
    if (
      hit.method === "POST" &&
      /\/_arkret\/self\/keys\/backups\/[^/]+\/unlock$/.test(url)
    ) {
      trace.unlocks.push({
        ...hit,
        hasProofBody: /"proof"\s*:/.test(postData),
      });
    }
  });
  return trace;
}

async function expectGrantDpopSelfPath(
  trace: SessionGrantHolderProofTrace,
  label: string,
) {
  await expectNewGrantDpopSelfPath(trace, 0, label);
}

async function expectNewGrantDpopSelfPath(
  trace: SessionGrantHolderProofTrace,
  startIndex: number,
  label: string,
) {
  await expect
    .poll(
      () =>
        trace.authorizedSelfRequests
          .slice(startIndex)
          .some(isRealGrantDpopSelfRequest),
      { timeout: 60_000 },
    )
    .toBe(true);
  expect(
    trace.authorizedSelfRequests
      .slice(startIndex)
      .some(isRealGrantDpopSelfRequest),
    `${label}: expected an opaque SessionGrant self/root request with DPoP`,
  ).toBe(true);
}

function isRealGrantDpopSelfRequest(hit: HolderProofRequest): boolean {
  return hit.hasDpop && hit.status < 500 && isCanonicalSessionGrant(hit.grantJwt);
}

async function expectSuccessfulUnlockWithHolderProof(
  trace: SessionGrantHolderProofTrace,
): Promise<KeyBackupUnlockRequest> {
  await expect
    .poll(
      () =>
        trace.unlocks.some(
          (hit) =>
            hit.status === 200 &&
            hit.hasProofBody &&
            isRealGrantDpopSelfRequest(hit),
        ),
      { timeout: 120_000 },
    )
    .toBe(true);
  return trace.unlocks.find(
    (hit) =>
      hit.status === 200 && hit.hasProofBody && isRealGrantDpopSelfRequest(hit),
  )!;
}

function collectA1ProtocolFailures(
  page: Page,
  failures: string[],
  isIntentionalReload: () => boolean = () => false,
  isExpectedRetiredRead: (response: import("@playwright/test").Response) => boolean | Promise<boolean> = () => false,
) {
  page.on("console", (message) => {
    const text = message.text();
    if (/MLS runtime|SnapshotDecryptFailed/.test(text)) {
      failures.push(`console:${message.type()}:${text}`);
    }
  });
  page.on("pageerror", (error) => {
    failures.push(`pageerror:${error.message}`);
  });
  page.on("requestfailed", (request) => {
    const url = request.url();
    const errorText = request.failure()?.errorText ?? "";
    if (
      isIntentionalReload() &&
      request.method() === "QUERY" &&
      new URL(url).pathname === "/_arkret/self/events" &&
      /ERR_ABORTED|NS_BINDING_ABORTED|aborted|cancel/i.test(errorText)
    ) {
      return;
    }
    if (
      ((request.method() === "POST" && new URL(url).pathname === "/_arkret/self/account/subscribe") ||
        (request.method() === "GET" && /\/(?:api\/v1|_arkret\/self)\/(subscribe|events\/describe|describe)(?:\?|$)/.test(url))) &&
      /ERR_ABORTED|NS_BINDING_ABORTED|aborted|cancel/i.test(errorText)
    ) {
      return;
    }
    if (
      /\/(?:api\/v1|_arkret\/self)\/(account\/subscribe|subscribe|describe|events)/.test(
        url,
      )
    ) {
      failures.push(`requestfailed:${request.method()} ${new URL(url).pathname} ${errorText}`);
    }
  });
  page.on("response", async (response) => {
    const url = response.url();
    if (await isExpectedRetiredRead(response)) return;
    if (
      response.status() >= 400 &&
      /\/(?:api\/v1|_arkret\/self)\/(account\/subscribe|subscribe|describe|events)/.test(
        url,
      )
    ) {
      const entry = `http:${response.status()} ${response.request().method()} ${new URL(url).pathname}`;
      failures.push(entry);
      if (/\/(?:api\/v1|_arkret\/self)\/events/.test(url)) {
        void response
          .text()
          .then((body) => {
            if (body) {
              failures.push(`${entry} ${body.slice(0, 1000)}`);
            }
          })
          .catch(() => {});
      }
    }
  });
}

async function createMlsRecoveryBackupFromPrompt(
  page: Page,
  keyBackupPuts: KeyBackupPut[],
  bootstrapRecoveryKey?: string,
): Promise<string> {
  const setupRecoveryKey = await completeRecoveryKeySetupPrompt(page, 30_000, bootstrapRecoveryKey);
  if (setupRecoveryKey) {
    return setupRecoveryKey;
  }

  const backupPrompt = page.getByRole("dialog", { name: "Back up encrypted history", exact: true });
  const backupPromptVisible = await backupPrompt
    .waitFor({ state: "visible", timeout: 5_000 })
    .then(() => true)
    .catch(() => false);
  if (!backupPromptVisible) {
    if (bootstrapRecoveryKey) {
      expect(bootstrapRecoveryKey.split(/\s+/)).toHaveLength(24);
      return bootstrapRecoveryKey;
    }
    throw new Error(
      "Recovery Key bootstrap completed without exposing a setup prompt or bootstrap key",
    );
  }

  await expect(backupPrompt).toBeVisible({
    timeout: 90_000,
  });
  await expect(backupPrompt).toHaveAttribute(
    "role",
    "dialog",
  );
  await expect(backupPrompt).toHaveAttribute(
    "aria-modal",
    "true",
  );
  await expect(page.getByRole("button", { name: /^(Create recovery key|Back up with Recovery Key|Retry backup|Backing up\.\.\.)$/ })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Recovery Key (24 words)", exact: true })).toHaveCount(0);
  await expect(page.locator(".mls-backup-confirm")).toHaveCount(0);

  await page.getByRole("button", { name: /^(Create recovery key|Back up with Recovery Key|Retry backup|Backing up\.\.\.)$/ }).click();
  const generatedKeyField = page.locator(".mls-backup-banner .recovery-key-words");
  await expect(generatedKeyField).toBeVisible({ timeout: 120_000 });
  const recoveryKey = (await generatedKeyField.inputValue()).trim();
  expect(recoveryKey.split(/\s+/)).toHaveLength(24);
  await expect(
    page.locator(".mls-backup-banner .form-hint-warn"),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Confirm saved key", exact: true })).toBeVisible();

  await expectMlsAccountSecretBackupUploaded(keyBackupPuts);

  await backupPrompt.getByRole("textbox", { name: "Re-enter the saved Recovery Key", exact: true }).fill(recoveryKey);
  await page.getByRole("button", { name: "Confirm saved key", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Back up encrypted history", exact: true })).toHaveCount(0);
  return recoveryKey;
}

async function completeRecoveryKeySetupPrompt(
  page: Page,
  timeout: number,
  bootstrapRecoveryKey?: string,
): Promise<string | undefined> {
  const setupPrompt = page.getByRole("dialog", { name: "Set up your recovery key", exact: true });
  const setupPromptVisible = await setupPrompt
    .waitFor({ state: "visible", timeout })
    .then(() => true)
    .catch(() => false);
  if (!setupPromptVisible) {
    return undefined;
  }

  await expect(setupPrompt).toHaveAttribute(
    "role",
    "dialog",
  );
  await expect(setupPrompt).toHaveAttribute(
    "aria-modal",
    "true",
  );

  if (bootstrapRecoveryKey && await setupPrompt.getByText(/^Enter the 24 words you saved when you registered/).isVisible()) {
    return completeRecoverySetup(page, bootstrapRecoveryKey);
  }
  const generatedKeyField = page
    .locator(".recovery-key-setup-modal .recovery-key-words")
    .last();
  await expect(generatedKeyField).toBeVisible({ timeout: 120_000 });
  const recoveryKey = (await generatedKeyField.inputValue()).trim();
  expect(recoveryKey.split(/\s+/)).toHaveLength(24);
  await expect(
    page.locator(".recovery-key-setup-modal .form-hint-warn").last(),
  ).toBeVisible();

  await page
    .getByRole("textbox", { name: "Re-enter the saved recovery key", exact: true })
    .last()
    .fill(recoveryKey);
  await page.getByRole("button", { name: "Confirm saved key", exact: true }).last().click();
  await expect(setupPrompt).toBeHidden({ timeout: 30_000 });
  return recoveryKey;
}

async function expectMlsAccountSecretBackupUploaded(
  keyBackupPuts: KeyBackupPut[],
) {
  await expect
    .poll(
      () =>
        keyBackupPuts.some(
          (hit) =>
            hit.status === 200 &&
            /"item_kind"\s*:\s*"mls_account_secret"/.test(
              keyBackupWireData(hit),
            ),
        ),
      { timeout: 120_000 },
    )
    .toBe(true);
}

async function writeAndExpectContentRootBackup(
  page: Page,
  realmId: string,
  kind: string,
  keyBackupPuts: KeyBackupPut[],
  write: () => Promise<unknown>,
): Promise<void> {
  const accepted = page.waitForResponse(response =>
    response.ok() && response.request().method() === "POST"
    && new URL(response.url()).pathname === "/_arkret/self/events"
    && decodeIngressEvents(response.request().postData()).some(event =>
      eventIsInRealm(event, realmId) && event.kind === kind), { timeout: 120_000 });
  void accepted.catch(() => {});
  await write();
  const response = await accepted;
  const event = decodeIngressEvents(response.request().postData())
    .find(event => eventIsInRealm(event, realmId) && event.kind === kind)!;
  assertAuthoritySubmitOutcome(await response.json(), event, "recoverable encrypted write");
  await expect.poll(() => {
    const backups = keyBackupPuts.filter(hit => hit.status === 200)
      .map(hit => {
        const upload = JSON.parse(hit.postData);
        expect(upload).not.toHaveProperty("backup_id");
        const path = new URL(hit.url).pathname;
        const backupId = decodeURIComponent(path.slice(path.lastIndexOf("/") + 1));
        return { ...upload, backup_id: backupId };
      });
    const coverage = cotestWire<{ registered_slots: number; covered_slots: number }>(
      "content-backup-coverage", { event, backups });
    // A root can already be durable before this write, including earlier
    // content at the same epoch. Do not demand a new backup per message.
    return coverage.registered_slots > 0 && coverage.covered_slots === coverage.registered_slots;
  }, { timeout: 120_000, intervals: [250, 500, 1_000],
    message: "every registered encrypted slot must name an observed durable Content Epoch Root backup" })
    .toBe(true);
}

async function sendTimelineMessageAndWaitForContentBackup(
  device: JointUserPage,
  realmId: string,
  body: string,
  keyBackupPuts: KeyBackupPut[],
) {
  await writeAndExpectContentRootBackup(device.page, realmId, "ak.message.create", keyBackupPuts,
    () => device.sendTimelineMessage(realmId, body));
}

async function unlockMlsAccountSecret(page: Page, recoveryKey: string) {
  const unlockPrompt = page.getByRole("dialog", { name: "Restore encryption keys", exact: true });

  await expect(unlockPrompt).toBeVisible({
    timeout: 90_000,
  });
  await expect(unlockPrompt).toHaveCount(1);
  await expect(unlockPrompt).toHaveAttribute("role", "dialog");
  await expect(unlockPrompt).toHaveAttribute("aria-modal", "true");
  const showRecoveryKey = unlockPrompt.getByRole("button", { name: "Use recovery key instead", exact: true });
  if (await showRecoveryKey.isVisible().catch(() => false)) {
    await showRecoveryKey.click();
  }
  await expect(unlockPrompt.getByRole("textbox", { name: "24-word recovery key", exact: true })).toBeVisible({
    timeout: 30_000,
  });
  await unlockPrompt.getByRole("textbox", { name: "24-word recovery key", exact: true }).fill(recoveryKey);
  await unlockPrompt.getByRole("button", { name: "Unlock with key", exact: true }).click();
  await expect(unlockPrompt).not.toBeVisible({
    timeout: 120_000,
  });
}

async function restoreMlsHistoryIfPrompted(
  page: Page,
  recoveryKey: string,
): Promise<boolean> {
  try {
    await expect(page.locator(".mls-unlock-dialog")).toBeVisible({
      timeout: 45_000,
    });
  } catch {
    return false;
  }
  await unlockMlsAccountSecret(page, recoveryKey);
  return true;
}

async function createKanbanBoardListAndCard(
  page: Page,
  realmId: string,
  boardTitle: string,
  listTitle: string,
  cardTitle: string,
): Promise<string> {
  await page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".kanban-panel")).toBeVisible({
    timeout: 120_000,
  });
  await openNewBoard(page);
  await prepareBoardTitle(page, boardTitle, 30_000);
  const previousBoardPath = decodeURIComponent(new URL(page.url()).pathname);
  await page.locator(".create-board-space-button").click();
  await expect(page).toHaveURL(url => {
    const current = decodeURIComponent(url.pathname);
    return current !== previousBoardPath && current.startsWith(`/kanban/${realmId}/board/ak:space:`);
  }, { timeout: 30_000 });
  await expect(page.locator(".board-first-list")).toContainText(
    /No lists yet/,
    {
      timeout: 45_000,
    },
  );
  await expect
    .poll(() => decodeURIComponent(new URL(page.url()).pathname), { timeout: 30_000 })
    .toContain("/board/ak:space:");
  const boardId = decodeURIComponent(
    new URL(page.url()).pathname.split("/board/")[1]?.split("/")[0] ?? "",
  );
  expect(boardId).toMatch(/^ak:space:/);

  await addBoardList(page, listTitle);
  const column = page
    .locator(".kanban-column")
    .filter({ hasText: listTitle })
    .first();
  await expect(column).toBeVisible({ timeout: 45_000 });
  await column.locator(".add-card-button").click();
  await column.locator(".new-card-title-input").fill(cardTitle);
  await column.locator(".save-card-button").click();
  const createdCard = column.locator(".kanban-card").filter({ hasText: cardTitle });
  await expect(createdCard).toBeVisible({ timeout: 45_000 });
  // Editing requires the accepted Strand, not its optimistic queued draft.
  await expect(createdCard).not.toHaveClass(/\bis-draft\b/, {
    timeout: 120_000,
  });
  return boardId;
}

async function updateCardDescription(
  page: Page,
  cardTitle: string,
  description: string,
) {
  await page
    .locator(".kanban-card")
    .filter({ hasText: cardTitle })
    .first()
    .click();
  await expect(page.locator(".card-detail-modal")).toBeVisible({
    timeout: 45_000,
  });
  await expect.poll(() => decodeURIComponent(new URL(page.url()).pathname), { timeout: 15_000 })
    .toContain("/task/ak:strand:");
  const taskId = decodeURIComponent(new URL(page.url()).pathname.split("/task/")[1]?.split("/")[0] ?? "");
  expect(taskId).toMatch(/^ak:strand:/);
  await page.locator(".card-detail-tab-description").click();
  await page.locator(".card-detail-edit-description-button").click();
  await fillCardNarrative(page, "Description", description);
  const form = page.locator(".card-detail-edit-form");
  const save = form.locator(".card-detail-save-button");
  const panel = page.locator(".card-description-panel");
  const readDescription = () => panel.evaluateAll(panels => {
    if (panels.length > 1) throw new Error("card description panel must be unique");
    return panels[0]?.textContent ?? "";
  });
  let ingressObserved = false;
  let preAuthoringRetries = 0;
  const retryDelays = [2_000, 5_000, 15_000, 30_000];
  let retryAfter = 0;
  const publicStatuses = new Set<string>();
  const captureRequest = (request: Request) => {
    if (request.method() === "POST"
      && new URL(request.url()).pathname === "/_arkret/self/events"
      && decodeIngressEvents(request.postData()).some(event =>
        event.kind === "ak.strand.update" && event.payload?.strand_id === taskId)) {
      ingressObserved = true;
    }
  };
  page.on("request", captureRequest);
  try {
    const deadline = Date.now() + 120_000;
    await clickCardSave(form, Math.min(30_000, deadline - Date.now()));
    await expect.poll(async () => {
      const text = await readDescription();
      if (text.includes(description)) return text;
      const remaining = Math.max(1, deadline - Date.now());
      const status = await page.locator(".card-detail-edit-status")
        .textContent({ timeout: Math.min(1_000, remaining) }).catch(() => null);
      // Project only fixed product reasons; never retain the narrative, a
      // transport error body, or recovery material in this diagnostic.
      const reasons = [
        "Saving...", "Restoring encrypted Realm state before saving...",
        "Waiting for the current card before saving...", "Unable to save changes.",
        "account checkpoint changed before committed read",
        "account checkpoint changed during committed read",
        "the Realm detail awaits a complete baseline",
        "the local group is not at the accepted epoch",
        "the scope's MLS Genesis is not accepted yet", "epoch_update_required",
        "encryption_transition_pending", "cannot prepare card encryption",
        "MissingKeyMaterial", "current card value is not available",
        "pending local write", "Failed to fetch", "session changed",
      ].filter(reason => status?.includes(reason));
      publicStatuses.add(!status?.trim() ? "empty_or_absent" : reasons.join(" | ") || "other_withheld");
      // Retry the retained draft only for a known refusal before any ingress.
      // Once a request exists, recovery belongs to the original signed Event.
      const beforeAuthoring = /^encrypted card write is not ready: MLS send gate is not ready: (?:account checkpoint changed (?:before|during) committed read|the local group is not at the accepted epoch \d+)$/.test(status?.trim() ?? "");
      if (!ingressObserved && beforeAuthoring && preAuthoringRetries < retryDelays.length) {
        if (!retryAfter) retryAfter = Date.now() + retryDelays[preAuthoringRetries];
        if (Date.now() >= retryAfter && Date.now() < deadline
          && await save.isEnabled({ timeout: Math.min(1_000, remaining) }).catch(() => false)) {
          preAuthoringRetries++;
          retryAfter = 0;
          await clickCardSave(form, Math.max(1, Math.min(30_000, deadline - Date.now())));
        }
      }
      return await readDescription();
    }, { timeout: Math.max(1, deadline - Date.now()), intervals: [100, 250, 500] }).toContain(description);
  } finally {
    // This window ends at local description projection. The caller separately
    // awaits original Event acceptance and durable Content Epoch Root coverage.
    page.off("request", captureRequest);
    await test.info().attach("kanban-description-pre-authoring-retries", {
      body: JSON.stringify({ pre_authoring_retries: preAuthoringRetries, ingress_observed: ingressObserved,
        public_statuses: [...publicStatuses], editor_present: await form.count(),
        description_panel_present: await panel.count() }),
      contentType: "application/json",
    });
  }
}

async function expectEncryptedKanbanSaveErrorsAbsent(page: Page) {
  await expect(
    page.getByText(/MLS state is not ready on this device yet/i),
  ).toHaveCount(0);
  await expect(
    page.getByText(
      /schema_violation|payload violates registered payload schema/i,
    ),
  ).toHaveCount(0);
  await expect(page.getByText(/MLS commit event failed/i)).toHaveCount(0);
}

function sameActorFreshDevice(user: JointUser, label: string): JointUser {
  const suffix =
    `${Date.now().toString(16)}${Math.random().toString(16).slice(2)}`
      .replace(/[^a-f0-9]/g, "")
      .slice(0, 12)
      .padEnd(12, "0");
  return {
    ...user,
    name: `${user.name}-${label}`,
    deviceId: `ak:device:01904100-0000-7000-8000-${suffix}`,
  };
}
