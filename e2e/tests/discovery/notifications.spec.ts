// Notifications (push prefs / DnD / per-realm mute / mark-all-read)
// Contract: e2e/scenarios/discovery/notifications.md
// Spec: discovery/push-notifications.md §2-§4, discovery/client-preferences.md

import type { Page } from "@playwright/test";
import { enrollBackedPreferences } from "../../helpers/backed-account-data";
import { expect, test } from "../../helpers/arkret-test";
import { stepShot } from "../../helpers/screenshots";
import {
  accountSubscribeDeltaApi,
  authHeaders,
  createRealmApi,
  grantCapabilityEventApi,
  joinRealmMemberByInviteApi,
  resolveDefaultStrandId,
  sendMessageApi,
  setStrandWatchLevelApi,
  replaceAccountDataApi,
  signedEventEnvelope,
  submitSignedEventApi,
} from "../../helpers/coland-api";
import {
  addRealmMlsMemberApi,
  readScopeMlsGroupCurrentApi,
  realmMlsCreatorGroupApi,
} from "../../helpers/coland-api/mls";
import { sealNativeContentMessage } from "../../helpers/native-content-custody";
import {
  approvePairingLinkOnAuthorizedDevice,
  assertJointStackNotRequired,
  ensureRegistered,
  issueUserSession,
  openDpopUserPage,
  openDpopUserPageForAccount,
  openUserPage,
  uniqueUser,
} from "../../helpers/users";
import { selectProductOptionByLabel, selectProductOptionByReference } from "../../helpers/product-select";
import { coauthBaseUrl, colandBaseUrl } from "../../helpers/env";
import { registerCoauthPasswordAccount } from "../../helpers/coauth-register";
import { serverLoginViaCoauth, submitCoauthPasswordCredentials } from "../../helpers/real-oidc-login";

// The private reporter discards DOM snapshots. Keep only actionability
// categories on failure, never labels, message text or invitation material.
async function notificationControlFailure(
  page: Page, action: "realm" | "level" | "invite", error: unknown,
): Promise<never> {
  const state = await page.evaluate((action) => {
    const selector = action === "invite" ? ".invite-member-modal .send-invite-button"
      : action === "realm" ? ".realm-override-realm-select" : ".realm-override-level-select";
    const control = document.querySelector(selector);
    const r = control?.getBoundingClientRect();
    const hit = r && document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
    const status = document.querySelector(".member-command-status")?.textContent?.trim() ?? "";
    return {
      foreground: document.visibilityState === "visible", focused: document.hasFocus(),
      modal: Array.from(document.querySelectorAll('[role="dialog"]')).some(d => d.getClientRects().length > 0),
      present: Boolean(control), inert: Boolean(control?.closest("[inert]")),
      disabled: control?.matches(':disabled, [aria-disabled="true"]'),
      active: control?.contains(document.activeElement),
      hit: !hit ? "outside" : control?.contains(hit) ? "control" : "covered",
      invite: !status ? "none" : status.startsWith("submitting invite") ? "pending"
        : status.startsWith("invite target resolve failed") ? "resolution-failed"
        : status.startsWith("invite queued") ? "queued"
        : status.startsWith("invite failed") ? "failed"
        : status.startsWith("invited ") ? "accepted" : "other",
    };
  }, action).catch(() => ({ sampled: false }));
  console.warn("[notification-controls] " + JSON.stringify({ action, ...state }));
  throw error;
}

test.describe.configure({ mode: "default" });

test.describe("notifications", () => {
  test("watch-all notification: alice sends, bob sees the message in /notifications", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const [aliceSession, bobSession] = await Promise.all([
      openDpopUserPage(browser, request, "s23-alice", {
        prepareMlsDevice: false,
      }),
      openDpopUserPage(browser, request, "s23-bob", {
        prepareMlsDevice: false,
      }),
    ]);
    if (!aliceSession || !bobSession) {
      assertJointStackNotRequired("notifications default browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceSession.page;
    const alice = aliceSession.user;
    const bob = bobSession.user;
    const bobPage = bobSession.page;

    try {
      const realmId = await alicePage.createRealm({
        title: `S23 Notif ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [bob.id],
      });
      await bobPage.acceptInvite(realmId);
      const [aliceToken, bobToken] = await Promise.all([
        issueUserSession(request, alice),
        issueUserSession(request, bob),
      ]);
      // Membership alone grants Bob no baseline `ak.strand.create`
      // capability. Let the Realm authority-root controller establish the
      // discussion Strand after Bob has joined, then let Bob manage only his
      // own watch state.
      const strandId = await resolveDefaultStrandId(
        request,
        aliceToken,
        realmId,
        { authorityRootController: alice.id },
      );
      await grantCapabilityEventApi(request, aliceToken, {
        ownerId: alice.id,
        realmId,
        subjectId: bob.id,
        actions: ["ak.strand.watch.set"],
      });
      await setStrandWatchLevelApi(
        request,
        bobToken,
        realmId,
        strandId,
        bob.id,
        "all",
        { expectedCommitId: null }, // Bob has never written this watch row.
      );

      const msg = `S23 note ${stamp}`;
      await alicePage.sendTimelineMessage(realmId, msg);

      // bob navigates to /notifications and should see the new message in the list.
      await bobPage.gotoNotifications();
      await expect(bobPage.page.locator(".workspace-list-rows")).toBeVisible(
        {
          timeout: 30_000,
        },
      );
      const notification = bobPage.page
        .locator(".navigation-notice")
        .filter({ hasText: msg });
      await expect
        .poll(
          async () => {
            await bobPage.refreshNotifications();
            return await notification.count();
          },
          { timeout: 90_000, intervals: [500, 1_000, 2_000] },
        )
        .toBeGreaterThan(0);
      await expect(notification).toBeVisible({ timeout: 5_000 });
      await stepShot(bobPage.page, testInfo, "watch-all-notification");
    } finally {
      await Promise.allSettled([bobPage.close(), alicePage.close()]);
    }
  });

  test(// @user-promise: e2e/scenarios/discovery/notifications.md
  "muting a Realm stops ordinary and directed notifications", async ({
    browser,
    request,
  }, testInfo) => {
    // spec: push-notifications.md §4.3.2.
    const stamp = Date.now();
    const [aliceSession, bobSession] = await Promise.all([
      openDpopUserPage(browser, request, `s23-mute-alice-${stamp}`),
      openDpopUserPage(browser, request, `s23-mute-bob-${stamp}`),
    ]);
    if (!aliceSession || !bobSession) {
      assertJointStackNotRequired("notifications mute browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceSession.page;
    const bob = bobSession.user;
    const bobPage = bobSession.page;
    const normalMsg = `muted normal message ${stamp}`;
    const mentionSuffix = `muted direct mention ${stamp}`;

    try {
      await alicePage.page.bringToFront();
      const realmId = await alicePage.createRealm({
        title: `S23 Muted ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [bob.id],
      });
      await bobPage.page.bringToFront();
      await bobPage.acceptInvite(realmId);
      const aliceToken = await issueUserSession(request, aliceSession.user);
      await resolveDefaultStrandId(request, aliceToken, realmId, {
        authorityRootController: aliceSession.user.id,
      });
      await grantCapabilityEventApi(request, aliceToken, {
        ownerId: aliceSession.user.id,
        realmId,
        subjectId: aliceSession.user.id,
        actions: ["ak.message.create"],
      });

      await bobPage.gotoNotificationSettings();
      // The first post-join sync can surface a passive prompt over Settings.
      await bobPage.dismissPassiveBlockingPrompts();
      await expect(
        bobPage.page.locator(".settings-page"),
      ).toBeVisible({
        timeout: 30_000,
      });
      await selectProductOptionByReference(
        bobPage.page.locator(".realm-override-realm-select"),
        realmId,
      ).catch(error => notificationControlFailure(bobPage.page, "realm", error));
      await selectProductOptionByLabel(
        bobPage.page.locator(".realm-override-level-select"),
        "Muted",
      ).catch(error => notificationControlFailure(bobPage.page, "level", error));
      await bobPage.page.locator(".realm-override-add").click();
      await expect(
        bobPage.page.locator(".settings-muted-realm-row").filter({
          has: bobPage.page.getByText(realmId, { exact: true }),
        }),
      ).toBeVisible({ timeout: 30_000 });

      await alicePage.page.bringToFront();
      await alicePage.sendTimelineMessage(realmId, normalMsg);
      await bobPage.gotoNotifications();
      await expect(bobPage.page.locator(".workspace-list-rows")).toBeVisible(
        {
          timeout: 30_000,
        },
      );
      await expect(
        bobPage.page
          .locator(".navigation-notice")
          .filter({ hasText: normalMsg }),
      ).toHaveCount(0);

      const mentionMsg = mentionSuffix;
      await sendMessageApi(request, aliceToken, realmId, mentionMsg, {
        mentions: [bob.id],
      });
      await bobPage.page.reload({ waitUntil: "domcontentloaded" });
      await expect(
        bobPage.page
          .locator(".navigation-notice")
          .filter({ hasText: mentionMsg }),
      ).toHaveCount(0);
      await stepShot(bobPage.page, testInfo, "muted-mention-suppressed");
    } finally {
      await Promise.allSettled([bobPage.close(), alicePage.close()]);
    }
  });

  test(// @user-promise: e2e/scenarios/discovery/notifications.md
  "Do-not-disturb window suppresses all notifications during configured hours; resumes after window ends", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    // spec: push-notifications.md §3.2 do-not-disturb preference.
    const stamp = Date.now();
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("notifications dnd browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const bobAccount = await registerCoauthPasswordAccount(request, coauth, {
      password: "1amTester!",
    });
    const [aliceSession, bobDeviceASession] = await Promise.all([
      openDpopUserPage(browser, request, `s23-dnd-alice-${stamp}`),
      openDpopUserPageForAccount(
        browser,
        request,
        `s23-dnd-bob-${stamp}-device-a`,
        bobAccount,
      ),
    ]);
    if (!aliceSession || !bobDeviceASession) {
      assertJointStackNotRequired("notifications dnd browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceSession.page;
    const bob = bobDeviceASession.user;
    const bobDeviceA = bobDeviceASession.page;
    const suppressedSuffix = `DND suppressed ${stamp}`;
    const resumedSuffix = `DND resumed ${stamp}`;
    let suppressedMsg = "";
    let resumedMsg = "";

    try {
      // Private preferences require a backed core key even in a plaintext
      // Realm. Complete the holder's real enrollment before writing DND.
      await bobDeviceA.page.bringToFront();
      const recoveryKey = bobDeviceASession.session.recoveryKey;
      if (!recoveryKey) throw new Error("DND setup requires Bob's accepted recovery key");
      if (!await bobDeviceA.completeMlsAccountBackupIfPrompted(recoveryKey, 3_000)) {
        await bobDeviceA.createRealm({
          title: `DND recovery ${stamp}`, joinRule: "invite", discoverability: "listed",
          historyAccess: "since_join", mlsActivated: true,
        });
        await bobDeviceA.completeMlsAccountRecoveryIfPrompted(recoveryKey);
      }

      // The one invitation is a keyboard activation on the creator's page.
      await alicePage.page.bringToFront();
      const realmId = await alicePage.createRealmWithDiscussion({
        title: `S23 DND ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
        seedMembers: [bob.id],
      }).catch(error => notificationControlFailure(alicePage.page, "invite", error));
      await bobDeviceA.page.bringToFront();
      await bobDeviceA.acceptInvite(realmId);
      // Membership and Realm ownership are not substitutes for an action
      // capability. Bind the API-authored mention writes to an accepted
      // ak.message.create grant before testing notification policy.
      await alicePage.page.bringToFront();
      await alicePage.grantRealmCapability(
        realmId,
        aliceSession.session.accountId,
        "ak.message.create",
      );

      await bobDeviceA.page.bringToFront();
      await bobDeviceA.gotoNotificationSettings();
      await expect(
        bobDeviceA.page.locator(".settings-page"),
      ).toBeVisible({
        timeout: 30_000,
      });
      const dndCard = bobDeviceA.page.locator(".settings-page .event")
        .filter({ has: bobDeviceA.page.locator(".dnd-enabled-toggle") });
      await expect(dndCard).toHaveCount(1);
      await bobDeviceA.checkWithPassivePromptRetry(
        bobDeviceA.page.locator(".dnd-enabled-toggle"),
      );
      await selectProductOptionByLabel(
        bobDeviceA.page.locator(".dnd-mode-select"),
        "Now",
      );
      await bobDeviceA.clickWithPassivePromptRetry(
        bobDeviceA.page.locator(".save-notification-settings-button"),
      );
      const dndStatus = dndCard.locator(".write-status");
      await expect(dndStatus).toHaveText("Do not disturb enabled.", { timeout: 30_000 });

      const accountDataUrl = `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent("ak.dnd_schedule")}`;
      let storedDnd: Record<string, unknown> = {};
      await expect
        .poll(
          async () => {
            const response = await request.get(accountDataUrl, {
              headers: authHeaders(await bobDeviceA.currentSessionGrant(), "GET", accountDataUrl),
            });
            if (!response.ok()) return `http-${response.status()}`;
            storedDnd = await response.json();
            return storedDnd.account_data_key === "ak.dnd_schedule" && isEncryptedDndAccountData(storedDnd.content);
          },
          { timeout: 30_000 },
        )
        .toBe(true);
      const storedWire = JSON.stringify(storedDnd);
      expect(storedWire).not.toContain('"enabled":true');
      expect(storedWire).not.toContain('"mode":"now"');
      expect(storedWire).not.toContain('"dnd"');

      suppressedMsg = suppressedSuffix;
      await sendMessageApi(request, await alicePage.currentSessionGrant(), realmId, suppressedMsg, {
        mentions: [bob.id],
      });
      await bobDeviceA.gotoNotifications();
      await expect(
        bobDeviceA.page
          .locator(".navigation-notice")
          .filter({ hasText: suppressedMsg }),
      ).toHaveCount(0);

      await bobDeviceA.gotoNotificationSettings();
      await bobDeviceA.uncheckWithPassivePromptRetry(
        bobDeviceA.page.locator(".dnd-enabled-toggle"),
      );
      await bobDeviceA.clickWithPassivePromptRetry(
        bobDeviceA.page.locator(".save-notification-settings-button"),
      );
      await expect(dndStatus).toHaveText("DND disabled.", { timeout: 30_000 });
      resumedMsg = resumedSuffix;
      await sendMessageApi(request, await alicePage.currentSessionGrant(), realmId, resumedMsg, {
        mentions: [bob.id],
      });
      await bobDeviceA.gotoNotifications();
      await bobDeviceA.waitForNotification(resumedMsg);
      await expect(
        bobDeviceA.page
          .locator(".navigation-notice")
          .filter({ hasText: resumedMsg }),
      ).toBeVisible({ timeout: 30_000 });
      await stepShot(bobDeviceA.page, testInfo, "dnd-resumed");
    } finally {
      await Promise.allSettled([bobDeviceA.close(), alicePage.close()]);
    }
  });

  test("marking an unread source read advances its cursor and clears its badge", async ({
    browser,
    request,
  }, testInfo) => {
    // spec: discovery/read-receipts.md §6.6 + sync/client-sync.md §3.
    // The sidebar projects account notifications and advances a scoped read cursor.
    const stamp = Date.now();
    const alice = uniqueUser(`s23-mark-${stamp}`);
    const bobSession = await openDpopUserPage(
      browser,
      request,
      `s23-mark-bob-${stamp}`,
    );
    if (!bobSession) {
      assertJointStackNotRequired("notifications mark-all-read browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const bob = bobSession.user;
    await ensureRegistered(request, alice);
    const [aliceToken, bobToken] = await Promise.all([
      issueUserSession(request, alice),
      issueUserSession(request, bob),
    ]);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `S23 Mark Read ${stamp}`,
      discoverability: "listed",
      history_access: "all_history_for_current_members",
      mls_activated: false,
    });
    // common-fields.md section 4.5: only the target itself, or its accepted
    // directed invite, writes its `leave -> join` edge.
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: bob.id,
      token: bobToken,
    });
    const msg = `mark all read notification ${stamp}`;
    await sendMessageApi(request, aliceToken, realmId, msg, {
      mentions: [bob.id],
    });

    const bobPage = bobSession.page;
    try {
      await bobPage.gotoNotifications();
      const row = bobPage.page
        .locator(".navigation-notice")
        .filter({ hasText: msg });
      await bobPage.waitForNotification(msg);
      await expect(row).toBeVisible({ timeout: 30_000 });
      const badge = bobPage.page.locator(".rail-notification-badge");
      await expect(badge).toBeVisible({ timeout: 30_000 });
      await row.getByRole("button", { name: "Mark as read", exact: true }).click();
      await expect(row).toHaveCount(0, { timeout: 30_000 });
      await expect(bobPage.page.locator(".notice-activity-toggle")).toHaveCount(0);
      await expect(badge).toHaveCount(0, { timeout: 30_000 });
      await stepShot(bobPage.page, testInfo, "mark-all-read");
    } finally {
      await bobPage.close();
    }
  });

  test(// @user-promise: e2e/scenarios/discovery/notifications.md
  "E2EE Realm with evaluation_locus=client: server sends blind wake; client decrypts and evaluates 'contains_keyword' rule locally", async ({
    browser, request,
  }) => {
    test.setTimeout(240_000);
    // spec: push-notifications.md §4.5
    const stamp = Date.now();
    const alice = uniqueUser("s23-e2ee-alice");
    const { user: bob, token: bobToken, seal } = await enrollBackedPreferences(browser, request, "s23-e2ee-bob");
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `S23 E2EE Blind Wake ${stamp}`,
      discoverability: "listed",
      history_access: "since_join",
      mls_activated: true,
    });
    // bob's own invite acceptance advances the scope's key-access revision;
    // new ciphertext is admitted only after an Add Commit covers it
    // (encryption-and-audit.md sections 2.4.1 and 2.5.2).
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: bob.id,
      token: bobToken,
    });
    await addRealmMlsMemberApi(request, realmId, {
      id: bob.id,
      deviceId: bob.deviceId,
      token: bobToken,
    });
    const mlsGroup = await readScopeMlsGroupCurrentApi(
      request,
      aliceToken,
      realmId,
    );
    if (!mlsGroup) throw new Error(`Realm ${realmId} has no accepted MLS group`);
    expect(mlsGroup.covered_key_access_revision).toBe(
      mlsGroup.current_key_access_revision,
    );
    await replaceAccountDataApi(
      request,
      bobToken,
      bob.id,
      "ak.push_rules",
      {
        rules: [
          {
            rule_key: "keyword.local", kind: "content", enabled: true,
            evaluation_locus: "client",
            conditions: [
              { kind: "contains_keyword", keywords: ["sealed-keyword"] },
            ],
            actions: ["notify"],
          },
        ],
      },
      0,
      { context: "set ak.push_rules", seal },
    );

    const plaintext = `sealed-keyword plaintext must stay client-side ${stamp}`;
    const strandId = await resolveDefaultStrandId(request, aliceToken, realmId);
    const aliceGroup = await realmMlsCreatorGroupApi(request, realmId);
    expect(aliceGroup.groupStateRef).toBe(mlsGroup.current_mls_commit_event_id);
    expect(aliceGroup.epoch).toBe(mlsGroup.epoch);
    const draft = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.message.create",
      payload: {
        strand_id: strandId,
        track_name: "discussion",
        content: { kind: "ak.content.text", body: plaintext, format: "plain" },
      },
    });
    const sealed = await sealNativeContentMessage(
      aliceToken, aliceGroup.groupState, aliceGroup.groupStateRef, draft,
    );
    aliceGroup.groupState = sealed.groupState;
    const encrypted = sealed.event;
    await submitSignedEventApi(request, aliceToken, encrypted, {
      context: "encrypted message with blind wake sidecar",
    });

    const body = await accountSubscribeDeltaApi(request, bobToken);
    const notifications = isRecord(body.notifications)
      ? body.notifications
      : {};
    const items = Array.isArray(notifications.deltas)
      ? notifications.deltas.filter(isRecord)
      : [];
    expect(items.every((item) => item.type === "agent")).toBe(true);
    const wire = JSON.stringify(notifications);
    expect(wire).not.toContain(encrypted.event_id);
    expect(wire).not.toContain(plaintext);
    expect(wire).not.toContain("sealed-keyword");
    expect(wire).not.toContain(bob.id);
  });

  test(// @user-promise: e2e/scenarios/discovery/notifications.md
  "cross-device read state: marking read on device-2 clears unread on device-1 within sync window", async ({
    browser,
    request,
  }, testInfo) => {
    // spec: client-preferences.md read marker is per-account, synced to all devices.
    const stamp = Date.now();
    const alice = uniqueUser("s23-crossdev-alice");
    const coauth = coauthBaseUrl();
    if (!coauth) {
      assertJointStackNotRequired("notifications cross-device browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const bobAccount = await registerCoauthPasswordAccount(request, coauth, {
      password: "1amTester!",
    });
    const bobDevice1Session = await openDpopUserPageForAccount(
      browser,
      request,
      `s23-crossdev-bob-${stamp}-d1`,
      bobAccount,
    );
    if (!bobDevice1Session) {
      assertJointStackNotRequired("notifications cross-device browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const bob = bobDevice1Session.user;
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const bobDevice1 = bobDevice1Session.page;
    const bobDevice2Page = await openUserPage(
      browser,
      uniqueUser(`s23-crossdev-bob-${stamp}-d2`),
      { neutralLoginConfig: true, autoCompleteRecoveryKeySetup: false },
    );

    try {
      // A password/OIDC handoff identifies the fresh browser but does not make
      // it an authorized event author. Complete the spec-required same-account
      // pairing before device 2 advances the durable read cursor.
      await bobDevice1.gotoHome();
      await bobDevice2Page.page.goto("/login", {
        waitUntil: "domcontentloaded",
      });
      await bobDevice2Page.page.locator(".auth-station-field input").fill(colandBaseUrl());
      await bobDevice2Page.page.locator(".auth-primary").click();
      await submitCoauthPasswordCredentials(bobDevice2Page.page, bobAccount);
      const approve = bobDevice2Page.page.locator(".login-container").getByRole("button", { name: "Allow", exact: true });
      if (await approve.waitFor({ state: "visible", timeout: 20_000 }).then(() => true).catch(() => false)) {
        await approve.click();
      }
      await expect(bobDevice2Page.page.locator(".device-setup-required")).toBeVisible({ timeout: 120_000 });
      await expect(bobDevice2Page.page.locator(".shell.app")).toHaveCount(0);
      await bobDevice2Page.page.locator(".device-setup-pairing-start").click();
      const pairingCode = bobDevice2Page.page.locator(".device-setup-pairing-code");
      await expect(pairingCode).toBeVisible({ timeout: 30_000 });
      const code = (await pairingCode.textContent())?.trim() ?? "";
      expect(code).not.toBe("");
      const pairingLink = await bobDevice2Page.page
        .locator(".device-setup-pairing-link")
        .inputValue();
      await approvePairingLinkOnAuthorizedDevice(
        bobDevice1,
        pairingLink,
        code,
      );

      await bobDevice2Page.page.locator(".device-setup-pairing-status").click();
      await expect(bobDevice2Page.page.locator(".device-setup-status")).toContainText(
        "Device authorization is accepted", { timeout: 90_000 },
      );
      await bobDevice2Page.page.getByRole("button", { name: "Sign in again after approval", exact: true }).click();
      await serverLoginViaCoauth(bobDevice2Page.page, bobAccount);
      await expect(bobDevice2Page.page.locator(".shell.app")).toBeVisible({ timeout: 120_000 });
      await bobDevice2Page.completeRecoveryKeySetupIfPrompted();
      const unlockPrompt = bobDevice2Page.page.locator(
        '.mls-unlock-dialog, .mls-unlock-dialog',
      ).last();
      if (await unlockPrompt.isVisible()) {
        const recoveryKey = bobDevice1Session.session.recoveryKey;
        if (!recoveryKey) throw new Error("paired notification device requires the account recovery key");
        await bobDevice2Page.unlockMlsAccountSecret(recoveryKey);
      }

      const realmId = await createRealmApi(request, aliceToken, {
        title: `S23 Cross Device ${stamp}`,
        discoverability: "listed",
        history_access: "all_history_for_current_members",
        mls_activated: false,
      });
      await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
        id: bob.id,
        token: await bobDevice1.currentSessionGrant(),
      });
      const msg = `cross-device unread ${stamp}`;
      const sent = await sendMessageApi(request, aliceToken, realmId, msg, {
        mentions: [bob.id],
      });

      await bobDevice1.gotoNotifications();
      await bobDevice1.waitForNotification(msg);
      const device1Row = bobDevice1.page
        .locator(".navigation-notice")
        .filter({ hasText: msg });
      await expect(device1Row).toBeVisible({ timeout: 30_000 });
      await expect(device1Row.getByRole("button", { name: "Mark as read", exact: true })).toBeVisible();

      await bobDevice2Page.gotoNotifications();
      // Finish prompt handling before expanding the activity. The click
      // must produce a signed advance for this exact source.
      await bobDevice2Page.dismissPassiveBlockingPrompts();
      const device2Row = await bobDevice2Page.waitForNotification(msg);
      const mark = device2Row.getByRole("button", { name: "Mark as read", exact: true });
      await expect(mark).toBeVisible();
      const [advance] = await Promise.all([
        bobDevice2Page.page.waitForResponse(response => {
          const submitted = response.request();
          if (submitted.method() !== "POST" ||
              new URL(response.url()).pathname !== "/_arkret/self/actor-private-events") return false;
          // ActorPrivateEventSubmitRequestBody is the signed Event itself.
          const event = submitted.postDataJSON();
          return event?.kind === "ak.read_cursor.advance" && event.payload?.position?.event_id === sent.event_id;
        }, { timeout: 30_000 }),
        mark.click({ timeout: 20_000 }),
      ]);
      expect(advance.ok(), "device 2 submitted a read cursor").toBe(true);
      const event = advance.request().postDataJSON();
      expect(event).not.toHaveProperty("event");
      expect(event.actor_id).toEqual({ kind: "account", account_id: bobDevice1Session.session.accountId });
      expect(event.scope_ref).toEqual({ kind: "realm", realm_id: realmId });
      expect(Object.keys(event.payload).sort()).toEqual(["position", "read_scope"]);
      expect(event.payload).not.toHaveProperty("updated_at");
      const accepted = await advance.json();
      expect(accepted).toMatchObject({
        event_kind: "ak.read_cursor.advance",
        accepted_event_id: event.event_id,
        marker: {
          realm_id: realmId,
          read_scope: event.payload.read_scope,
          position: event.payload.position,
          updated_at: event.created_at,
        },
      });
      expect(accepted.marker.endpoint).toEqual({
        kind: "device", device_id: expect.stringMatching(/^ak:device:/),
      });
      expect(accepted.marker.endpoint.device_id).not.toBe(bob.deviceId);
      expect(event.producer_proof.verification_method).toBe(`${bob.did}#${accepted.marker.endpoint.device_id}`);
      expect(accepted.marker.winner_sequence).toMatch(/^[1-9][0-9]*$/);
      await expect(device2Row).toHaveCount(0, { timeout: 30_000 });
      await expect(bobDevice2Page.page.locator(".notice-activity-toggle")).toHaveCount(0);
      // Device 1 must consume the same Account cursor while it stays mounted.
      await expect(device1Row).toHaveCount(0, { timeout: 30_000 });
      await expect(bobDevice1.page.locator(".notice-activity-toggle")).toHaveCount(0);
      await bobDevice1.page.reload({ waitUntil: "domcontentloaded" });
      await bobDevice1.gotoNotifications();
      await expect(bobDevice1.page.locator(".navigation-notice").filter({ hasText: msg })).toHaveCount(0);
      await expect(bobDevice1.page.locator(".notice-activity-toggle")).toHaveCount(0);
      await stepShot(
        bobDevice1.page,
        testInfo,
        "device1-cleared-after-device2-read",
      );
    } finally {
      await Promise.allSettled([bobDevice2Page.close(), bobDevice1.close()]);
    }
  });
});

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isEncryptedDndAccountData(value: unknown): boolean {
  if (!isRecord(value)) return false;
  return (
    value.schema === "ak.schema.account_data_encrypted_value.v1" &&
    value.version === "1.0" &&
    value.aead_profile === "ak.aead.xchacha20_poly1305.v1" &&
    Object.keys(value).sort().join(",") === "aead_profile,ciphertext,key_ref,nonce,schema,version" &&
    typeof value.key_ref === "string" &&
    /^sha256:[0-9a-f]{64}$/.test(value.key_ref) &&
    typeof value.ciphertext === "string" &&
    value.ciphertext.length > 0 &&
    typeof value.nonce === "string" &&
    /^[A-Za-z0-9_-]{32}$/.test(value.nonce)
  );
}
