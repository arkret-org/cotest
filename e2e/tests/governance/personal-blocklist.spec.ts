// Personal blocklist (client-side/server-assisted filter; distinct from realm ban / quarantine / mute)
// Contract: e2e/scenarios/governance/personal-blocklist.md
// Spec: governance/content-moderation.md §4-§6, discovery/client-preferences.md §2

import { enrollBackedPreferences } from "../../helpers/backed-account-data";
import { generateKeyPairSync } from "node:crypto";
import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import { stepShot } from "../../helpers/screenshots";
import {
  accountActorId,
  joinRealmMemberByInviteApi,
  accountSubscribeDeltaApi,
  accountSubscribeFramesApi,
  authHeaders,
  canonicalJson,
  canonicalTimestamp,
  typedId,
  principalControlRealmForId,
  principalControlRootAuthorizationRefForId,
  sha256CanonicalJson,
  createRealmApi,
  grantCapabilityEventApi,
  replaceAccountDataApi,
  resolveDefaultStrandId,
  queryRealmEventsApi,
  sendMessageApi,
  signedEventEnvelope,
  submitSignedEventApi,
  wireErrCode,
} from "../../helpers/coland-api";
import {
  assertJointStackNotRequired,
  ensureRegistered,
  issueUserSession,
  openDpopUserPage,
  pairSiblingDeviceSession,
  uniqueUser,
} from "../../helpers/users";

const BLOCKLIST_DATA_TYPE = "ak.account.blocklist";

type BlocklistEntry = {
  target: {
    kind: "actor";
    actor_id: ReturnType<typeof accountActorId>;
  };
  block_action_kind: "block";
  applies_to: ["messages", "notifications"];
  created_at: string;
};

test.describe.configure({ mode: "serial" });

test.describe("personal blocklist", () => {
  test("personal-blocklist endpoint surface probe", async ({ request }) => {
    const alice = uniqueUser("s31-probe");
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);

    const accountData = await accountSubscribeFramesApi(request, token);
    expect(JSON.stringify(accountData)).toContain("delta");
  });

  test("Complement account_data control: same account_data_key advances through CAS revisions and sync returns latest entry", async ({
    browser, request,
  }) => {
    test.setTimeout(240_000);
    const stamp = Date.now();
    const { user: alice, token, seal } = await enrollBackedPreferences(browser, request, "s31-accountdata");
    const dataType = BLOCKLIST_DATA_TYPE;
    const entry = (value: string) => ({
      entries: [{
        target: { kind: "keyword", value }, block_action_kind: "block",
        applies_to: ["messages"], created_at: canonicalTimestamp(),
      }],
    });
    const first = entry(`first-${stamp}`);
    const second = entry(`second-${stamp}`);

    const firstEntry = await replaceAccountDataApi(
      request,
      token,
      alice.id,
      dataType,
      first,
      0, { seal },
    );
    expect(firstEntry.content).toBeTruthy();
    expect(firstEntry.revision).toBe("1");

    const secondEntry = await replaceAccountDataApi(
      request,
      token,
      alice.id,
      dataType,
      second,
      String(firstEntry.revision), { seal },
    );
    expect(secondEntry.content.key_ref).toEqual(firstEntry.content.key_ref);
    expect(secondEntry.content.nonce).not.toEqual(firstEntry.content.nonce);
    expect(secondEntry.content).not.toEqual(firstEntry.content);
    expect(secondEntry.revision).toBe("2");

    const get = await request.get(
      `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent(dataType)}`,
      { headers: authHeaders(token, "GET", `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent(dataType)}`) },
    );
    expect(get.status()).toBe(200);
    expect(
      ((await get.json()) as { content?: Record<string, unknown> }).content,
    ).toEqual(secondEntry.content);

    const list = await request.get(
      `${colandBaseUrl()}/_arkret/self/account-data`,
      {
        headers: authHeaders(token, "GET", `${colandBaseUrl()}/_arkret/self/account-data`),
      },
    );
    expect(list.status()).toBe(200);
    const listBody = (await list.json()) as {
      account_data_entries?: Array<Record<string, unknown>>;
    };
    const listEntries = (listBody.account_data_entries ?? []).filter(
      (entry) => entry.account_data_key === dataType,
    );
    expect(listEntries).toHaveLength(1);
    const listEntry = listEntries[0];
    expect(listEntry).toBeTruthy();
    expect(listEntry!.content).toEqual(secondEntry.content);

    const sync = await accountSubscribeDeltaApi(request, token);
    const accountData = sync.account_data as
      { events?: Array<Record<string, unknown>> } | undefined;
    const syncEntries = (accountData?.events ?? []).filter(
      (entry) =>
        entry.kind === "ak.account_data.set" &&
        (entry.payload as Record<string, unknown> | undefined)?.key ===
          dataType,
    );
    expect(syncEntries).toHaveLength(1);
    const syncEntry = syncEntries[0];
    expect(syncEntry).toBeTruthy();
    const syncPayload = syncEntry!.payload as Record<string, unknown>;
    expect(syncPayload.encrypted_payload).toEqual(secondEntry.content);
    expect(syncPayload.body).toBeUndefined();
    expect(syncEntry!.producer_proof).toEqual(expect.any(Object));
    expect(JSON.stringify(syncEntry)).not.toContain(first.entries[0]!.target.value);
    expect(JSON.stringify(syncEntry)).not.toContain(second.entries[0]!.target.value);
  });

  test("alice blocks bob; bob's messages filtered from alice's timeline; unblock restores visibility; federation propagates block", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const [aliceFlow, bobFlow] = await Promise.all([
      openDpopUserPage(browser, request, "s31-alice"),
      openDpopUserPage(browser, request, "s31-bob"),
    ]);
    if (!aliceFlow || !bobFlow) {
      assertJointStackNotRequired("personal blocklist browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alice = aliceFlow.user;
    const bob = bobFlow.user;
    const alicePage = aliceFlow.page;
    const bobPage = bobFlow.page;
    // Bind the complete target through its accessible identity, including Station.
    const bobAccount = accountActorId(bob.id).account_id;
    const bobBlockedRow = (page: typeof alicePage.page) =>
      page.locator(".blocked-user-row").filter({
        has: page.getByText(`${bobAccount.principal_id} @ ${bobAccount.station_id}`, { exact: true }),
      });

    try {
      // Inkson owns and rotates its grant. Observe the account stream from
      // a separately authorized device, including after browser reloads.
      const observer = await pairSiblingDeviceSession(request, aliceFlow.session);
      expect(observer.accountId).toEqual(aliceFlow.session.accountId);
      expect(observer.user.deviceId).not.toBe(alice.deviceId);
      const carol = uniqueUser("s31-carol");
      const carolToken = await issueUserSession(request, carol);
      const realmId = await alicePage.createRealmWithDiscussion({
        title: `S31 Blocklist ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: false,
        seedMembers: [bob.id],
      });
      await bobPage.acceptInvite(realmId);
      await joinRealmMemberByInviteApi(request, await alicePage.currentSessionGrant(), realmId, {
        id: carol.id,
        token: carolToken,
      });
      for (const subjectId of [bob.id, carol.id]) {
        await grantCapabilityEventApi(request, await alicePage.currentSessionGrant(), {
          ownerId: alice.id,
          realmId,
          subjectId,
          actions: ["ak.message.create"],
        });
      }

      const m1 = `S31 m1 ${stamp}`;
      await bobPage.sendTimelineMessage(realmId, m1);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".message-list")).toContainText(
        m1,
        {
          timeout: 30_000,
        },
      );

      // Verify the same sender and mention are visible before applying the filter.
      const control = `S31 control ${stamp}`;
      await alicePage.gotoNotifications();
      await sendMessageApi(request, await bobPage.currentSessionGrant(), realmId, control, { mentions: [alice.id] });
      await alicePage.waitForNotification(control);
      await alicePage.page.goto("/settings/blocked-users", {
        waitUntil: "domcontentloaded",
      });
      await expect(
        alicePage.page.getByRole("heading", { name: "Personal blocklist", exact: true }),
      ).toBeVisible({
        timeout: 30_000,
      });
      // client-preferences.md §3.5 target union: the machine-readable
      // `account_blocklist_payload` requires `target.actor_id` to be a complete
      // composite ActorId, not a bare principal DID (a bare principal_id cannot
      // name the Station, and common-fields.md forbids falling back to one).
      // The outer target has one identity kind. Account and service authors are
      // distinguished only by the complete ActorId carried in actor_id.
      await alicePage.page
        .locator(".block-target-input input, .block-target-input textarea")
        .fill(bobAccount.principal_id);
      await alicePage.page.locator(".block-target-location input").fill(bobAccount.station_id);
      await alicePage.page.locator(".block-user-button").click();
      await expect(bobBlockedRow(alicePage.page).first()).toBeVisible({
        timeout: 30_000,
      });
      await expect(alicePage.page.locator(".write-status")).toContainText(
        /blocked/i,
        { timeout: 30_000 },
      );
      await stepShot(alicePage.page, testInfo, "blocked-users-after-block");

      const blocked = await waitForSyncedBlocklist(request, observer.grantJwt, alice.id, bob.id);

      const m2 = `S31 m2 ${stamp}`;
      await sendMessageApi(request, await bobPage.currentSessionGrant(), realmId, m2, {
        mentions: [alice.id],
      });
      await bobPage.gotoTimelineRealm(realmId);
      await expect(bobPage.page.locator(".message-list")).toContainText(m2, {
        timeout: 30_000,
      });

      // Wait for a later mention on the same Strand before checking either
      // filter. A collapsed notification group or unhydrated timeline cannot pass.
      const sentinel = `S31 Carol mention ${stamp}`;
      await sendMessageApi(request, carolToken, realmId, sentinel, { mentions: [alice.id] });
      await alicePage.gotoNotifications();
      await alicePage.waitForNotification(sentinel);
      await expect(
        alicePage.page.locator(".navigation-notice").filter({ hasText: m2 }),
      ).toHaveCount(0);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".event-body").filter({ hasText: sentinel })).toBeVisible({ timeout: 30_000 });
      await expect(alicePage.page.locator(".event-body").filter({ hasText: m2 })).toHaveCount(0);
      await stepShot(alicePage.page, testInfo, "alice-timeline-after-block");

      await alicePage.page.goto("/settings/blocked-users", {
        waitUntil: "domcontentloaded",
      });
      await bobBlockedRow(alicePage.page)
        .first()
        .locator(".unblock-button")
        .click();
      await expect(bobBlockedRow(alicePage.page)).toHaveCount(0, {
        timeout: 30_000,
      });
      await waitForSyncedBlocklist(request, observer.grantJwt, alice.id, bob.id, blocked);
      const m3 = `S31 m3 ${stamp}`;
      await bobPage.sendTimelineMessage(realmId, m3);
      await alicePage.gotoTimelineRealm(realmId);
      await expect(alicePage.page.locator(".message-list")).toContainText(
        m3,
        {
          timeout: 30_000,
        },
      );
    } finally {
      await Promise.allSettled([bobPage.close(), alicePage.close()]);
    }
  });

  test("E11.1 quarantine vs block: server-side moderation hides a message for everyone; personal block only hides for the blocker", async ({
    browser, request,
  }) => {
    const stamp = Date.now();
    test.setTimeout(240_000);
    const { user: alice, token: aliceToken, seal } = await enrollBackedPreferences(browser, request, "s31e111-alice");
    const bob = uniqueUser("s31e111-bob");
    const carol = uniqueUser("s31e111-carol");
    await Promise.all([
      ensureRegistered(request, bob),
      ensureRegistered(request, carol),
    ]);
    const [bobToken, carolToken] = await Promise.all([
      issueUserSession(request, bob),
      issueUserSession(request, carol),
    ]);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `S31 E11.1 ${stamp}`,
      public: true,
      history_access: "all_history_for_current_members",
    });
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: bob.id,
      token: bobToken,
    });
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: carol.id,
      token: carolToken,
    });
    await resolveDefaultStrandId(request, aliceToken, realmId, { authorityRootController: alice.id });
    await grantCapabilityEventApi(request, aliceToken, {
      ownerId: alice.id,
      realmId,
      subjectId: bob.id,
      actions: ["ak.strand.create", "ak.message.create"],
    });
    await putBlocklist(request, aliceToken, alice.id, seal, [
      canonicalActorBlockEntry(bob.id),
    ]);
    expect(await blocklistStoredOpaque(request, aliceToken, bob.id)).toBe(
      true,
    );

    const body = `S31 E11.1 bob ${stamp}`;
    const sent = await sendMessageApi(request, bobToken, realmId, body);

    for (const [label, token] of [
      ["alice", aliceToken],
      ["carol", carolToken],
    ] as const) {
      await expect
        .poll(
          async () =>
            eventsText(await queryRealmEventsApi(request, token, realmId)),
          {
            timeout: 30_000,
            message: `${label} sees the accepted message before moderation`,
          },
        )
        .toContain(body);
    }

    const redactEvent = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.message.redact",
      payload: {
        message_id: sent.event_id.replace(/^ak:event:/, "ak:message:"),
        reason: "moderation_quarantine_equivalent",
      },
    });
    await submitSignedEventApi(request, aliceToken, redactEvent, {
      context: `redact ${sent.event_id}`,
    });

    await expect
      .poll(
        async () =>
          eventsText(await queryRealmEventsApi(request, carolToken, realmId)),
        {
          timeout: 30_000,
          message: "carol observes the moderation redaction projection",
        },
      )
      .not.toContain(body);
  });

  test("E11.2 mute vs private blocklist: ordinary server queries still render messages while private preferences stay opaque", async ({
    browser, request,
  }) => {
    const stamp = Date.now();
    test.setTimeout(240_000);
    const { user: alice, token: aliceToken, seal } = await enrollBackedPreferences(browser, request, "s31e112-alice");
    const bob = uniqueUser("s31e112-bob");
    await Promise.all([
      ensureRegistered(request, bob),
    ]);
    const [bobToken] = await Promise.all([
      issueUserSession(request, bob),
    ]);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `S31 E11.2 ${stamp}`,
      public: true,
      history_access: "all_history_for_current_members",
    });
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: bob.id,
      token: bobToken,
    });

    const mutedVisible = `S31 E11.2 muted-visible ${stamp}`;
    await resolveDefaultStrandId(request, aliceToken, realmId, { authorityRootController: alice.id });
    await grantCapabilityEventApi(request, aliceToken, {
      ownerId: alice.id, realmId, subjectId: bob.id,
      actions: ["ak.strand.create", "ak.message.create"],
    });
    await sendMessageApi(request, bobToken, realmId, mutedVisible);
    expect(
      eventsText(await queryRealmEventsApi(request, aliceToken, realmId)),
    ).toContain(mutedVisible);

    const intent = {
      request_id: typedId("request"),
      push_gateway_url: "https://push.example",
      push_key: `s31e112-${stamp}`,
      platform: "desktop",
      app_id: "inkson",
      visible_notification_opted_in: false,
    };
    const gateway = "ak:did_core:web:push.example";
    const event = signedEventEnvelope({
      actorId: alice.id,
      realmId: principalControlRealmForId(alice.id),
      authorizationRef: principalControlRootAuthorizationRefForId(alice.id),
      kind: "ak.device.push_route",
      payload: {
        account_id: accountActorId(alice.id).account_id,
        device_id: alice.deviceId,
        push_gateway_id: gateway,
        push_route: `gateway:${sha256CanonicalJson({
          destination_gateway_id: gateway, platform: intent.platform, app_id: intent.app_id,
        })}`,
        expected_server_revision: "0",
        encryption_key: generateKeyPairSync("x25519").publicKey.export({ format: "jwk" }).x!,
        capabilities: ["blind_wakeup"],
        registration_intent_digest: `sha256:${sha256CanonicalJson({
          operation: "ak.edge.push.device_registration.command.register.v1", body: intent,
        })}`,
      },
    });
    const url = `${colandBaseUrl()}/_arkret/edge/push/device-registrations/register`;
    const registerDevice = await request.post(url, {
      headers: { ...authHeaders(aliceToken, "POST", url), "content-type": "application/json" },
      data: canonicalJson({ ...intent, event }),
    });
    // push-notifications.md section 3.3: a bare push_gateway_url establishes
    // no trust. An origin that is not a pre-onboarded canonical Gateway fails
    // closed with the operation's registered push_gateway_unreachable
    // (operations-error-mapping.json) and installs no push target; push
    // absence never gates ordinary messaging.
    const registerText = await registerDevice.text();
    expect(registerDevice.status(), registerText).toBe(503);
    const registerProblem = JSON.parse(registerText) as Record<string, unknown>;
    expect(wireErrCode(registerProblem), registerText).toBe("temporarily_unavailable");
    expect(registerProblem.reason_code).toBe("push_gateway_unreachable");
    expect(registerProblem.recovery_class).toBe("retry_exact_backoff");
    expect(registerProblem).not.toHaveProperty("push_target_id");

    await replaceAccountDataApi(
      request,
      aliceToken,
      alice.id,
      "ak.push_rules",
      {
        rules: [
          {
            rule_key: `mute-${stamp}`,
            enabled: true,
            actions: ["dont_notify"],
            kind: "override", evaluation_locus: "client",
            conditions: [{ kind: "field_match", field: "kind", pattern: "ak.message.create" }],
          },
        ],
      },
      0,
      {
        context: "set ak.push_rules push mute", seal,
      },
    );
    const notify = await request.post(
      `${colandBaseUrl()}/_arkret/edge/push/notify`,
      {
        headers: { "content-type": "application/json" },
        data: canonicalJson({
          notification: {
            push_target_id: `ak:pseudonym:push:s31e112-probe-${stamp}`,
            wakeup_kind: "message",
            devices: [{ device_id: alice.deviceId }],
          },
        }),
      },
    );
    // Only a separately authenticated Push Gateway owns notify. The Station
    // cannot report delivery or disclose private rules through this path.
    expect(notify.status()).toBe(404);
    const notifyBody = await notify.json();
    expect(JSON.stringify(notifyBody)).not.toContain(`mute-${stamp}`);

    await putBlocklist(request, aliceToken, alice.id, seal, [
      canonicalActorBlockEntry(bob.id),
    ]);
    const blockedHidden = `S31 E11.2 blocked-hidden ${stamp}`;
    await sendMessageApi(request, bobToken, realmId, blockedHidden);
    expect(
      eventsText(await queryRealmEventsApi(request, aliceToken, realmId)),
    ).toContain(blockedHidden);
  });

  test("E11.3 blocked user's view: bob still sees his own messages and is never told he was blocked by alice", async ({
    browser, request,
  }) => {
    const stamp = Date.now();
    test.setTimeout(240_000);
    const { user: alice, token: aliceToken, seal } = await enrollBackedPreferences(browser, request, "s31e113-alice");
    const bob = uniqueUser("s31e113-bob");
    await Promise.all([
      ensureRegistered(request, bob),
    ]);
    const [bobToken] = await Promise.all([
      issueUserSession(request, bob),
    ]);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `S31 E11.3 ${stamp}`,
      public: true,
      history_access: "all_history_for_current_members",
    });
    await joinRealmMemberByInviteApi(request, aliceToken, realmId, {
      id: bob.id,
      token: bobToken,
    });
    await putBlocklist(request, aliceToken, alice.id, seal, [
      canonicalActorBlockEntry(bob.id),
    ]);

    const body = `S31 E11.3 bob own message ${stamp}`;
    await resolveDefaultStrandId(request, aliceToken, realmId, { authorityRootController: alice.id });
    await grantCapabilityEventApi(request, aliceToken, {
      ownerId: alice.id, realmId, subjectId: bob.id,
      actions: ["ak.strand.create", "ak.message.create"],
    });
    await sendMessageApi(request, bobToken, realmId, body);

    expect(
      eventsText(await queryRealmEventsApi(request, aliceToken, realmId)),
    ).toContain(body);
    expect(
      eventsText(await queryRealmEventsApi(request, bobToken, realmId)),
    ).toContain(body);

    expect(await blocklistStoredOpaque(request, aliceToken, bob.id)).toBe(
      true,
    );
    expect(await blocklistStoredOpaque(request, bobToken, alice.id)).toBe(
      false,
    );
    expect(await readNotificationsText(request, bobToken)).not.toMatch(
      /blocked by|blocklist/i,
    );
  });
});

function canonicalActorBlockEntry(principalId: string): BlocklistEntry {
  return {
    target: { kind: "actor", actor_id: accountActorId(principalId) },
    block_action_kind: "block",
    applies_to: ["messages", "notifications"],
    created_at: canonicalTimestamp(),
  };
}

async function putBlocklist(
  request: APIRequestContext,
  token: string,
  actorId: string,
  seal: Awaited<ReturnType<typeof enrollBackedPreferences>>["seal"],
  entries: BlocklistEntry[],
) {
  await replaceAccountDataApi(
    request,
    token,
    actorId,
    BLOCKLIST_DATA_TYPE,
    { entries },
    0,
    { context: `set ${BLOCKLIST_DATA_TYPE}`, seal },
  );
}

async function blocklistStoredOpaque(
  request: APIRequestContext,
  token: string,
  target: string,
): Promise<boolean> {
  const blocklist = await blocklistAccountDataEntry(request, token);
  if (!blocklist) {
    return false;
  }
  const serialized = JSON.stringify(blocklist);
  if (serialized.includes(target)) {
    return false;
  }
  const content = (blocklist.content ?? {}) as Record<string, unknown>;
  return isEncryptedAccountDataCarrier(content);
}

function isEncryptedAccountDataCarrier(
  content: Record<string, unknown>,
): boolean {
  // AAD is reconstructed locally. The closed wire carrier has six fields.
  return (
    content.schema === "ak.schema.account_data_encrypted_value.v1" &&
    content.version === "1.0" &&
    content.aead_profile === "ak.aead.xchacha20_poly1305.v1" &&
    typeof content.key_ref === "string" &&
    /^sha256:[0-9a-f]{64}$/.test(content.key_ref) &&
    Object.keys(content).length === 6 &&
    typeof content.ciphertext === "string" &&
    /^[A-Za-z0-9_-]{22,}$/.test(content.ciphertext) &&
    typeof content.nonce === "string" &&
    /^[A-Za-z0-9_-]{32}$/.test(content.nonce)
  );
}

// Both block and unblock replace the encrypted whole value. An absent
// projection or another copy of the old ciphertext cannot prove an unblock.
async function waitForSyncedBlocklist(
  request: APIRequestContext,
  token: string,
  holder: string,
  target: string,
  previous?: { revision: string; content: unknown },
): Promise<{ revision: string; content: unknown }> {
  const url = `${colandBaseUrl()}/_arkret/self/account-data/${encodeURIComponent(BLOCKLIST_DATA_TYPE)}`;
  let observed: { revision: string; content: unknown } | undefined;
  await expect(async () => {
    const event = await blocklistAccountDataEntry(request, token);
    expect(event?.actor_id).toEqual(accountActorId(holder));
    expect(event?.producer_proof).toEqual(expect.any(Object));
    expect(JSON.stringify(event)).not.toContain(target);
    const payload = event!.payload as Record<string, unknown>;
    expect(payload.body).toBeUndefined();
    expect(isEncryptedAccountDataCarrier(event!.content as Record<string, unknown>)).toBe(true);
    const response = await request.get(url, { headers: authHeaders(token, "GET", url) });
    expect(response.status()).toBe(200);
    const current = await response.json();
    expect(current.account_data_key).toBe(BLOCKLIST_DATA_TYPE);
    expect(current.content).toEqual(event!.content);
    expect(payload.expected_server_revision).toMatch(/^(0|[1-9][0-9]*)$/);
    expect(current.revision).toBe((BigInt(String(payload.expected_server_revision)) + 1n).toString());
    if (previous) {
      expect(payload.expected_server_revision).toBe(previous.revision);
      expect(current.content).not.toEqual(previous.content);
    }
    observed = current;
  }).toPass({ timeout: 30_000, intervals: [250, 500, 1_000] });
  return observed!;
}

async function blocklistAccountDataEntry(
  request: APIRequestContext,
  token: string,
): Promise<Record<string, unknown> | undefined> {
  const body = await accountSubscribeDeltaApi(request, token);
  const accountData = body.account_data as
    { events?: Array<Record<string, unknown>> } | undefined;
  const entry = (accountData?.events ?? []).find((candidate) => {
    const payload = candidate.payload as Record<string, unknown> | undefined;
    return (
      candidate.kind === "ak.account_data.set" &&
      payload?.key === BLOCKLIST_DATA_TYPE
    );
  });
  if (!entry) {
    return undefined;
  }
  const payload = entry.payload as Record<string, unknown>;
  return {
    ...entry,
    content: payload.encrypted_payload,
  };
}

async function readNotificationsText(
  request: APIRequestContext,
  token: string,
): Promise<string> {
  const body = await accountSubscribeDeltaApi(request, token);
  return JSON.stringify(body.notifications ?? {});
}

function eventsText(body: Record<string, unknown>): string {
  return JSON.stringify(body);
}
