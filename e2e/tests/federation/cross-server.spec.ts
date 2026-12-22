import { snapshotBody } from "../../helpers/snapshot-url";
import { verifiedSnapshot } from "../../helpers/snapshot-pages";
// Cross-server federation
// Contract: e2e/scenarios/federation/cross-server.md
// Spec refs:
//   - sync/federation.md §2.1-§2.4 (trust roots, Event verification, profiles)
//   - §3.1-§3.2 DID server identity + RFC 9421 request signature
//   - §4.1 push protocol, §4.1.0 push sequence
//   - §4.2 authorized per-stream backfill and continuity
//   - §5.1 cross-domain invite
//
// Peer surfaces exercised (spec v1):
//   - POST /_arkret/peer/events, `committed_replication` branch: exact
//     source-committed (StreamCommit, Event) pairs, per-item stored|duplicate|
//     rejected outcomes (authority-commit-operations.schema.json)
//   - POST /_arkret/peer/streams/scan: per-stream replication read
//     (ak.peer.committed_event.read.scan.v1); QUERY peer/events is not v1
//   - own-Station join: self/realm-joins/prepare + self Event submit, which the
//     applicant's Station forwards to the current governance Station
//   - Realm fanout targets are the routing services of effective joined
//     members (federation.md §4.1.1)

import { expect, test, type APIRequestContext } from "../../helpers/arkret-test";
import {
  assertServerCountNotRequired,
  hasServerCount,
  colandBaseUrl,
  colandServiceId,
} from "../../helpers/env";
import { stepShot } from "../../helpers/screenshots";
import { actorRow } from "../../helpers/product-locators";
import type { MlsDevice } from "../../helpers/coland-api/mls";
import {
  acceptPreparedInviteApi,
  federationRouteHeaders,
  waitForInviteDeliveryApi,
  accountActorId,
  authHeaders,
  canonicalJson,
  createRealmApi,
  grantCapabilityEventApi,
  resolveDefaultStrandId,
  type StreamScanResponseBody,
  type CommittedEventFullView,
  pushCommittedRowsApi,
  rawPushFederationEvents,
  replicationOutcomesOutside,
  queryRealmEventsApi,
  readCommitStreamHeadApi,
  scanPeerRealmStreamViewsApi,
  scanRealmStreamApi,
  sendMessageApi,
  sendLocalAuthoredMessageApi,
  signedEventEnvelope,
  submitSignedEventApi,
  typedId,
  joinedRealmActors,
  readRealmSnapshotHead,
  pendingRealmSnapshot,
} from "../../helpers/coland-api";
import {
  createDpopUserSession,
  allowExplicitInviteNotifications,
  ensureRegistered,
  issueInviteLocatorToken,
  issueUserSession,
  openDpopUserPage,
  openDpopUserPageFromSession,
  selfPathHeadersForDpopSession,
  uniqueUser,
} from "../../helpers/users";

test.beforeEach(() => {
  if (!hasServerCount(2)) {
    assertServerCountNotRequired("cross-server federation", 2);
    test.skip(
      true,
      "S2 requires two-server topology — pass -ServerCount 2 to scripts/run-joint-e2e.ps1",
    );
  }
});

function accountActorRoutesThrough(
  value: unknown,
  stationId: string,
  principalId?: string,
): boolean {
  if (!value || typeof value !== "object") return false;
  const actor = value as Record<string, unknown>;
  if (actor.kind !== "account" || !actor.account_id || typeof actor.account_id !== "object") {
    return false;
  }
  const account = actor.account_id as Record<string, unknown>;
  return (
    account.station_id === stationId &&
    (principalId === undefined || account.principal_id === principalId)
  );
}

/// Directed-invite join through the invitee's own Station: the invitation
/// arrives as `ak.account.invite_delivery` account data (invite-addressing.md
/// §7), and the join is prepared and submitted to that same Station, which
/// forwards the exact Event to the current governance Station.
async function joinFromOwnStation(
  request: APIRequestContext,
  token: string,
  inviteeId: string,
  realmId: string,
  server: "server1" | "server2",
  committer?: MlsDevice,
) {
  const invitation = await waitForInviteDeliveryApi(request, token, inviteeId, realmId, server);
  return await acceptPreparedInviteApi(request, token, inviteeId, realmId, invitation.id, { server, committer });
}

/// The self read of one committed Event at `server`, or the HTTP status when
/// the Station does not disclose it to this caller.
async function committedEventStatus(
  request: APIRequestContext,
  token: string,
  eventId: string,
  server: "server1" | "server2",
): Promise<number> {
  const url = `${colandBaseUrl(server)}/_arkret/self/committed-events/${eventId}`;
  const response = await request.get(url, { headers: authHeaders(token, "GET", url) });
  return response.status();
}

async function waitForMember(
  request: APIRequestContext,
  token: string,
  memberId: string,
  realmId: string,
  server: "server1" | "server2",
  memberServer: "server1" | "server2",
) {
  await expect
    .poll(
      async () => {
        const response = await readRealmSnapshotHead(request, token, colandBaseUrl(server), realmId);
        if (await pendingRealmSnapshot(response)) return false;
        expect(response.status(), await response.text()).toBe(200);
        const body = await response.json();
        return joinedRealmActors(body).some(
          (member: unknown) => accountActorRoutesThrough(member, colandServiceId(memberServer), memberId),
        );
      },
      { timeout: 45_000, intervals: [1_000, 2_000, 5_000] },
    )
    .toBeTruthy();
}

async function waitForEventBody(
  request: APIRequestContext,
  token: string,
  realmId: string,
  bodyText: string,
  server: "server1" | "server2",
) {
  let afterPosition: number | undefined;
  await expect
    .poll(
      async () => {
        // Large Schema history can span several responses. Advance through
        // verified Commit positions, including withheld rows, never Event counts.
        for (;;) {
          const page = await scanRealmStreamApi(request, token, realmId, {
            server, limit: 8, waitForJoinedCut: true, afterPosition,
          });
          if (page.authorizationPending) return false;
          if (page.events.some((event) => JSON.stringify(event).includes(bodyText))) return true;
          const last = page.commits.at(-1);
          if (!last) {
            expect(page.truncated, "a truncated scan must advance").toBe(false);
            return false;
          }
          const next = Number(last.stream_position);
          expect(Number.isSafeInteger(next)).toBe(true);
          expect(next).toBeGreaterThan(afterPosition ?? -1);
          afterPosition = next;
          if (!page.truncated) return false;
        }
      },
      { timeout: 45_000, intervals: [1_000, 2_000, 5_000] },
    )
    .toBeTruthy();
}

test.describe("cross-server federation", () => {
  test.describe.configure({ mode: "serial" });
  test("both coland instances expose the peer Event submit and peer stream scan endpoints", async ({
    request,
  }) => {
    // Sanity: both servers up and exposing the federation surface.
    const server1Health = await request.get(`${colandBaseUrl("server1")}/health`);
    expect(server1Health.ok()).toBeTruthy();
    const server2Health = await request.get(`${colandBaseUrl("server2")}/health`);
    expect(server2Health.ok()).toBeTruthy();

    // POST without auth/body should not 404 — both registered peer paths
    // (ak.peer.events.command.submit.v1, ak.peer.committed_event.read.scan.v1)
    // MUST exist.
    for (const path of ["/_arkret/peer/events", "/_arkret/peer/streams/scan"]) {
      const probe = await request.post(`${colandBaseUrl("server2")}${path}`, { data: {} });
      expect(probe.status(), path).not.toBe(404);
    }
  });

  test("unsigned peer stream scan is rejected", async ({ request }) => {
    const realmId = typedId("realm");
    const response = await request.post(
      `${colandBaseUrl("server2")}/_arkret/peer/streams/scan`,
      {
        data: canonicalJson({
          stream_ref: { kind: "realm", realm_id: realmId },
          after_position: null,
          limit: 1,
        }),
        headers: {
          "content-type": "application/json",
          ...federationRouteHeaders(
            colandServiceId("server1"),
            colandServiceId("server2"),
          ),
        },
      },
    );
    expect(
      response.ok(),
      `unsigned peer scan unexpectedly returned ${response.status()}: ${await response.text()}`,
    ).toBeFalsy();
    expect(response.status()).toBeLessThan(500);
  });

  test("alice uses canonical DPoP browser auth on server1 while bob holds an independent dev API session on server2", async ({
    browser,
    request,
  }) => {
    const stamp = Date.now();
    const aliceSession = await createDpopUserSession(
      request,
      `s2-alice-${stamp}`,
      { server: "server1" },
    );
    const bob = uniqueUser(`s2-bob-${stamp}`);
    await ensureRegistered(request, bob, { server: "server2" });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    expect(aliceSession, "server1 DPoP session").toBeTruthy();

    const alicePageSession = await openDpopUserPageFromSession(
      browser,
      aliceSession,
      { server: "server1", prepareMlsDevice: false },
    );
    const alicePage = alicePageSession!.page;

    try {
      await alicePage.gotoHome();
      expect(alicePage.serverUrl).toBe(colandBaseUrl("server1"));

      // Each principal context binds to its own server.
      const aliceMeUrl = `${colandBaseUrl("server1")}/_coland/self/account/me`;
      const aliceMeResp = await request.get(aliceMeUrl, {
        headers: selfPathHeadersForDpopSession(
          aliceSession!,
          "GET",
          aliceMeUrl,
        ),
      });
      expect(aliceMeResp.ok()).toBeTruthy();
      const aliceMe = await aliceMeResp.json();
      expect(aliceMe.principal_id).toBe(aliceSession!.user.id);

      const bobMeUrl = `${colandBaseUrl("server2")}/_coland/self/account/me`;
      const bobMeResp = await request.get(bobMeUrl, {
        headers: authHeaders(bobToken, "GET", bobMeUrl),
      });
      expect(bobMeResp.ok()).toBeTruthy();
      const bobMe = await bobMeResp.json();
      expect(bobMe.principal_id).toBe(bob.id);
    } finally {
      await alicePage.close();
    }
  });

  test("alice@server1 creates a space and invites bob (whose DID lives on server2); UI surfaces the invite locally", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const bob = uniqueUser(`s2-bob-${stamp}`);
    await ensureRegistered(request, bob, { server: "server2" });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    const bobLocatorToken = await issueInviteLocatorToken(
      request,
      bobToken,
      "server2",
    );

    const alice = await openDpopUserPage(
      browser,
      request,
      `s2-alice-${stamp}`,
      {
        server: "server1",
      },
    );
    test.skip(!alice, "canonical DPoP session requires managed Coauth");
    const alicePage = alice!.page;

    try {
      const realmId = await alicePage.createRealm({
        title: `S2 Cross-server ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
      });
      await alicePage.inviteFromAdmin(realmId, bob.id, undefined, {
        token: bobLocatorToken,
        serverUrl: colandBaseUrl("server2"),
      });
      await stepShot(alicePage.page, testInfo, "server1-invite-issued");

      // The invite MUST be visible in server1's space-invites list right after issuing.
      await alicePage.page
        .getByRole("button", { name: "Pending invites", exact: true })
        .click();
      // Bind the complete recipient, including the remote Station.
      const aliceInviteRow = actorRow(alicePage.page, ".pending-invite-row", accountActorId(bob.id, "server2"));
      await expect(aliceInviteRow).toBeVisible({ timeout: 30_000 });
    } finally {
      await alicePage.close();
    }
  });

  test("server1→server2 committed replication smoke: a Station hosting no joined member refuses the Realm; after the member's own join the exact committed pair is held", async ({
    request,
  }) => {
    // federation.md §4.1.1: a remote Station enters the committed-replication
    // target set only through a hosted effective joined member, and the
    // receiver re-verifies that hosted membership from committed history.
    const stamp = Date.now();
    const alice = uniqueUser(`s2-replica-alice-${stamp}`, "server1");
    const bob = uniqueUser(`s2-replica-bob-${stamp}`, "server2");
    await ensureRegistered(request, alice, { server: "server1" });
    await ensureRegistered(request, bob, { server: "server2" });
    const aliceToken = await issueUserSession(request, alice, {
      server: "server1",
    });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    await allowExplicitInviteNotifications(request, bobToken, "server2");
    const realmId = await createRealmApi(
      request,
      aliceToken,
      {
        title: `S2 committed replication ${stamp}`,
        discoverability: "listed",
        history_access: "since_join",
        invitees: [bob.id],
        invitee_ids: { [bob.id]: colandServiceId("server2") },
        ownerId: alice.id,
        creator_id: colandServiceId("server1"),
        plaintext_visible_services: [
          colandServiceId("server1"),
          colandServiceId("server2"),
        ],
      },
      { server: "server1" },
    );
    const server1RealmEvents = await queryRealmEventsApi(
      request,
      aliceToken,
      realmId,
      { server: "server1", limit: 100 },
    );
    const bootstrapEvents = (
      Array.isArray(server1RealmEvents.events)
        ? (server1RealmEvents.events as Array<Record<string, unknown>>)
        : []
    ).filter((event) => event.kind !== "ak.invite.create");
    expect(bootstrapEvents.length).toBeGreaterThan(0);

    // server2 hosts no joined member yet: every exact, validly signed pair is
    // refused item by item and nothing is stored.
    // Read through the source Station's own actual joined creator interval.
    // The intended receiver is deliberately not authorized to scan yet.
    const sourceRows = await scanPeerRealmStreamViewsApi(request, {
      server: "server1",
      sourceServiceId: colandServiceId("server1"),
      realmId,
    });
    const bootstrapRows = bootstrapEvents.map((event) => {
      const matches = sourceRows.filter((row) => row.event.event_id === event.event_id);
      expect(matches, "each bootstrap Event has exactly one authorized source original").toHaveLength(1);
      expect(canonicalJson(matches[0].event)).toBe(canonicalJson(event));
      return matches[0];
    });
    const refused = await pushCommittedRowsApi(request, bootstrapRows, {
      origin: colandServiceId("server1"),
      destination: colandServiceId("server2"),
      server: "server2",
      realmId,
    });
    expect(
      replicationOutcomesOutside(bootstrapEvents, refused, ["rejected"]),
      "a Station without a hosted joined member must not hold the Realm",
    ).toEqual([]);

    await resolveDefaultStrandId(request, aliceToken, realmId, { server: "server1" });
    await joinFromOwnStation(request, bobToken, bob.id, realmId, "server2");
    await waitForMember(request, aliceToken, bob.id, realmId, "server1", "server2");
    await waitForMember(request, bobToken, bob.id, realmId, "server2", "server2");

    // Wait for each single-item fanout before sending the next message.
    // Replaying the fanout body itself must preserve its original outcome
    // (api-conventions §6.1). A new two-item batch exercises pair deduplication.
    const messages = [];
    for (const index of [1, 2]) {
      const body = `committed replication smoke ${stamp} item ${index}`;
      const sent = await sendMessageApi(request, aliceToken, realmId, body, {
        server: "server1",
      });
      await waitForEventBody(request, bobToken, realmId, body, "server2");
      expect(await committedEventStatus(request, bobToken, sent.event_id, "server2")).toBe(200);
      messages.push(sent);
    }
    expect(messages[0].event_id).not.toBe(messages[1].event_id);

    const rows = await scanPeerRealmStreamViewsApi(request, {
      server: "server1",
      sourceServiceId: colandServiceId("server2"),
      realmId,
    });
    const batch = messages.map((sent) => {
      const matches = rows.filter((candidate) => candidate.event.event_id === sent.event_id);
      expect(matches, "the governance Station discloses the exact message once").toHaveLength(1);
      expect(matches[0].commit.commit_id).toBe(sent.commit_id);
      return matches[0];
    });
    for (const attempt of ["first", "exact replay"]) {
      const outcome = await pushCommittedRowsApi(request, batch, {
        origin: colandServiceId("server1"),
        destination: colandServiceId("server2"),
        server: "server2",
        realmId,
      });
      expect(outcome.replication_outcomes, attempt).toEqual([{ status: "duplicate" }, { status: "duplicate" }]);
    }
    for (const sent of messages) {
      expect(await committedEventStatus(request, bobToken, sent.event_id, "server2")).toBe(200);
    }
  });

  test("server1 invite UI event reaches bob@server2, whose own-Station join is committed by server1", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const bob = uniqueUser(`s2-auto-bob-${stamp}`, "server2");
    await ensureRegistered(request, bob, { server: "server2" });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    const bobLocatorToken = await issueInviteLocatorToken(
      request,
      bobToken,
      "server2",
    );

    const aliceFlow = await openDpopUserPage(
      browser,
      request,
      `s2-auto-alice-${stamp}`,
      {
        server: "server1",
        prepareMlsDevice: false,
      },
    );
    test.skip(!aliceFlow, "canonical DPoP session requires managed Coauth");
    if (!aliceFlow) {
      return;
    }
    const alicePage = aliceFlow.page;

    try {
      const realmId = await alicePage.createRealm({
        title: `S2 auto federation ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
      });
      await alicePage.inviteFromAdmin(realmId, bob.id, undefined, {
        token: bobLocatorToken,
        serverUrl: colandBaseUrl("server2"),
      });
      await stepShot(alicePage.page, testInfo, "server1-auto-invite-issued");

      await joinFromOwnStation(request, bobToken, bob.id, realmId, "server2", {
        id: aliceFlow.user.id, deviceId: aliceFlow.user.deviceId, server: "server1",
        token: await issueUserSession(request, aliceFlow.user, { server: "server1" }),
      });
      const server1RealmUrl = `${colandBaseUrl("server1")}/_arkret/self/realm-state-snapshots/head/resolve`;
      await expect
        .poll(
          async () => {
            const response = await request.post(server1RealmUrl, {
              data: snapshotBody(realmId),
              headers: selfPathHeadersForDpopSession(
                aliceFlow.session,
                "POST",
                server1RealmUrl,
              ),
            });
            if (!response.ok()) {
              return false;
            }
            const body = await verifiedSnapshot(request, colandBaseUrl("server1"),
              url => selfPathHeadersForDpopSession(aliceFlow.session, "GET", url),
              realmId, await response.json());
            return joinedRealmActors(body).some((member) =>
              accountActorRoutesThrough(member, colandServiceId("server2"), bob.id),
            );
          },
          { timeout: 45_000, intervals: [1_000, 2_000, 5_000] },
        )
        .toBeTruthy();
    } finally {
      await alicePage.close();
    }
  });

  test("peer stream scan recovery: server2 reads a committed message from server1 through ak.peer.committed_event.read.scan.v1 and holds it exactly once", async ({
    request,
  }) => {
    const stamp = Date.now();
    const alice = uniqueUser(`s2-backfill-alice-${stamp}`, "server1");
    const bob = uniqueUser(`s2-backfill-bob-${stamp}`, "server2");
    await ensureRegistered(request, alice, { server: "server1" });
    await ensureRegistered(request, bob, { server: "server2" });
    const aliceToken = await issueUserSession(request, alice, {
      server: "server1",
    });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    await allowExplicitInviteNotifications(request, bobToken, "server2");

    const realmId = await createRealmApi(
      request,
      aliceToken,
      {
        title: `S2 backfill ${stamp}`,
        discoverability: "listed",
        history_access: "since_join",
        invitees: [bob.id],
        invitee_ids: { [bob.id]: colandServiceId("server2") },
        ownerId: alice.id,
        creator_id: colandServiceId("server1"),
        plaintext_visible_services: [
          colandServiceId("server1"),
          colandServiceId("server2"),
        ],
      },
      { server: "server1" },
    );
    await resolveDefaultStrandId(request, aliceToken, realmId, { server: "server1" });
    await joinFromOwnStation(request, bobToken, bob.id, realmId, "server2");
    await waitForMember(request, aliceToken, bob.id, realmId, "server1", "server2");
    await waitForMember(request, bobToken, bob.id, realmId, "server2", "server2");

    const missingBody = `recovered through peer scan ${stamp}`;
    const sent = await sendMessageApi(request, aliceToken, realmId, missingBody, {
      server: "server1",
    });

    // Recovery reads the one authorized stream from its governance Station
    // (federation.md §3) and replicates the exact pair; whether the durable
    // outbox got there first only decides stored versus duplicate.
    const rows = await scanPeerRealmStreamViewsApi(request, {
      server: "server1",
      sourceServiceId: colandServiceId("server2"),
      realmId,
    });
    const row = rows.find((candidate) => candidate.event.event_id === sent.event_id);
    expect(row, "server2 may read the committed message on the Realm stream").toBeTruthy();
    const positions = rows.map((candidate) => Number(candidate.commit.stream_position));
    expect(positions).toEqual([...positions].sort((left, right) => left - right));
    const replicaRows = [row!];
    const replicaTarget = {
      origin: colandServiceId("server1"),
      destination: colandServiceId("server2"),
      server: "server2" as const,
      realmId,
    };
    // A missing predecessor triggers receiver-side peer scan convergence.
    // federation.md section 4.1.1 keeps the exact complete body pending;
    // only dependency_missing may be retried, never another refusal.
    const recoveryDeadline = Date.now() + 45_000;
    for (;;) {
      const ingest = await pushCommittedRowsApi(request, replicaRows, replicaTarget);
      const result = ingest.replication_outcomes[0];
      if (result.status === "rejected") {
        expect(result.reason_code, "peer recovery refusal").toBe("dependency_missing");
        expect(Date.now(), "peer recovery must finish anchoring its authorized prefix").toBeLessThan(recoveryDeadline);
        await new Promise((resolve) => setTimeout(resolve, 1_000));
        continue;
      }
      expect(["stored", "duplicate"], JSON.stringify(result)).toContain(result.status);
      break;
    }
    await waitForEventBody(request, bobToken, realmId, missingBody, "server2");

    const server2After = await queryRealmEventsApi(request, bobToken, realmId, {
      server: "server2",
      limit: 100,
    });
    const server2AfterIds = (Array.isArray(server2After.events)
      ? (server2After.events as Array<Record<string, unknown>>)
      : []
    ).map((event) => String(event.event_id));
    expect(server2AfterIds.filter((eventId) => eventId === sent.event_id)).toHaveLength(1);
  });

  test("membership-terminating fanout: after bob@server2 leaves, server1 delivers no later Realm Commit to server2 (federation.md §4.1.1)", async ({
    request,
  }) => {
    // federation.md §4.1.1: the fanout target set is the routing services of
    // the effective joined members of the accepted Realm view. Once the only
    // member server2 hosts has left, server2 is no longer a target, and a
    // grant or peer relationship never re-creates delivery authority.
    const stamp = Date.now();
    const alice = uniqueUser(`s2-leave-alice-${stamp}`, "server1");
    const bob = uniqueUser(`s2-leave-bob-${stamp}`, "server2");
    await ensureRegistered(request, alice, { server: "server1" });
    await ensureRegistered(request, bob, { server: "server2" });
    const aliceToken = await issueUserSession(request, alice, {
      server: "server1",
    });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    await allowExplicitInviteNotifications(request, bobToken, "server2");

    const realmId = await createRealmApi(
      request,
      aliceToken,
      {
        title: `S2 leave fanout ${stamp}`,
        discoverability: "listed",
        history_access: "since_join",
        invitees: [bob.id],
        invitee_ids: { [bob.id]: colandServiceId("server2") },
        ownerId: alice.id,
        creator_id: colandServiceId("server1"),
        plaintext_visible_services: [
          colandServiceId("server1"),
          colandServiceId("server2"),
        ],
      },
      { server: "server1" },
    );
    await resolveDefaultStrandId(request, aliceToken, realmId, { server: "server1" });
    await joinFromOwnStation(request, bobToken, bob.id, realmId, "server2");
    await waitForMember(request, aliceToken, bob.id, realmId, "server1", "server2");
    await waitForMember(request, bobToken, bob.id, realmId, "server2", "server2");

    // Baseline: while bob is joined, server2 is a routable target.
    const beforeBody = `before leave ${stamp}`;
    await sendMessageApi(request, aliceToken, realmId, beforeBody, {
      server: "server1",
    });
    await waitForEventBody(request, bobToken, realmId, beforeBody, "server2");

    // bob leaves through his own Station, which forwards the exact Event to
    // the governance Station.
    await submitSignedEventApi(request, bobToken, signedEventEnvelope({
      actorId: bob.id,
      server: "server2",
      realmId,
      kind: "ak.member.state",
      payload: { member_actor_id: accountActorId(bob.id, "server2"), membership: "leave" },
    }), { server: "server2", context: "bob leaves the Realm from server2" });
    await expect
      .poll(
        async () => {
          const response = await readRealmSnapshotHead(request, aliceToken, colandBaseUrl("server1"), realmId);
          expect(response.status(), await response.text()).toBe(200);
          const body = await response.json();
          return joinedRealmActors(body).some((member) =>
            accountActorRoutesThrough(member, colandServiceId("server2"), bob.id),
          );
        },
        { timeout: 45_000, intervals: [1_000, 2_000, 5_000] },
      )
      .toBe(false);

    // A message after the leave is still accepted on server1 …
    const afterBody = `after leave ${stamp}`;
    const after = await sendMessageApi(request, aliceToken, realmId, afterBody, {
      server: "server1",
    });
    await waitForEventBody(request, aliceToken, realmId, afterBody, "server1");

    // … but server2 never holds its Commit: poll long enough that a fanout
    // would have arrived.
    await expect
      .poll(
        async () => await committedEventStatus(request, bobToken, after.event_id, "server2"),
        { timeout: 20_000, intervals: [1_000, 2_000, 4_000] },
      )
      .toBe(404);
    await new Promise((resolve) => setTimeout(resolve, 5_000));
    expect(await committedEventStatus(request, bobToken, after.event_id, "server2")).toBe(404);
  });

  test("RFC 9421 signature failure: tampered Signature header makes server2 reject the entire batch with 4xx", async ({
    request,
  }) => {
    // The body is an exact accepted pair, so only the transport signature is
    // wrong: service authentication precedes any inner object (§3.2).
    const stamp = Date.now();
    const alice = uniqueUser(`s2-rfc9421-alice-${stamp}`, "server1");
    await ensureRegistered(request, alice, { server: "server1" });
    const aliceToken = await issueUserSession(request, alice, { server: "server1" });
    const bob = uniqueUser(`s2-rfc9421-bob-${stamp}`, "server2");
    await ensureRegistered(request, bob, { server: "server2" });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    await allowExplicitInviteNotifications(request, bobToken, "server2");
    const realmId = await createRealmApi(
      request,
      aliceToken,
      {
        title: `S2 RFC 9421 ${stamp}`,
        ownerId: alice.id,
        creator_id: colandServiceId("server1"),
        invitees: [bob.id],
        invitee_ids: { [bob.id]: colandServiceId("server2") },
        plaintext_visible_services: [colandServiceId("server1"), colandServiceId("server2")],
      },
      { server: "server1" },
    );
    await resolveDefaultStrandId(request, aliceToken, realmId, { server: "server1" });
    await joinFromOwnStation(request, bobToken, bob.id, realmId, "server2");
    await waitForMember(request, aliceToken, bob.id, realmId, "server1", "server2");
    await waitForMember(request, bobToken, bob.id, realmId, "server2", "server2");
    const sent = await sendMessageApi(request, aliceToken, realmId, `tampered signature ${stamp}`, {
      server: "server1",
    });
    const response = await rawPushFederationEvents(request, [{ event_id: sent.event_id }], {
      origin: colandServiceId("server1"),
      destination: colandServiceId("server2"),
      server: "server2",
      realmId,
      tamperSignature: true,
    });
    const text = await response.text();
    expect(response.status()).toBeGreaterThanOrEqual(400);
    expect(response.status()).toBeLessThan(500);
    // federation.md §3.2/§8.3 minimal disclosure: every auth failure folds to a
    // single indistinguishable envelope. The key_rotation_hint is audit-only
    // (coland signature_error → tracing::warn) and MUST NOT leak in the body.
    expect(text).not.toContain("key_rotation_hint");
    expect(text).toContain("federation request authentication failed");
  });

  test("member-Station self publication replays through its explicit governance source to an authorized third Station", async ({ request }) => {
    if (!hasServerCount(3)) {
      assertServerCountNotRequired("member self publication governance route", 3);
      test.skip(true, "this independent route regression requires three Stations");
    }
    test.setTimeout(180_000);
    const stamp = Date.now();
    const alice = uniqueUser(`s2-route-alice-${stamp}`, "server1");
    const bob = uniqueUser(`s2-route-bob-${stamp}`, "server2");
    const carol = uniqueUser(`s2-route-carol-${stamp}`, "server3");
    await ensureRegistered(request, alice, { server: "server1" });
    await ensureRegistered(request, bob, { server: "server2" });
    await ensureRegistered(request, carol, { server: "server3" });
    const aliceToken = await issueUserSession(request, alice, { server: "server1" });
    const bobToken = await issueUserSession(request, bob, { server: "server2" });
    const carolToken = await issueUserSession(request, carol, { server: "server3" });
    await allowExplicitInviteNotifications(request, bobToken, "server2");
    await allowExplicitInviteNotifications(request, carolToken, "server3");
    const realmId = await createRealmApi(request, aliceToken, {
      title: `member governance replay ${stamp}`,
      ownerId: alice.id,
      creator_id: colandServiceId("server1"),
      invitees: [bob.id, carol.id],
      invitee_ids: { [bob.id]: colandServiceId("server2"), [carol.id]: colandServiceId("server3") },
      plaintext_visible_services: [colandServiceId("server1"), colandServiceId("server2"), colandServiceId("server3")],
      history_access: "since_join",
    }, { server: "server1" });
    await resolveDefaultStrandId(request, aliceToken, realmId, { server: "server1" });
    for (const participant of [
      { user: bob, token: bobToken, server: "server2" as const },
      { user: carol, token: carolToken, server: "server3" as const },
    ]) {
      const invitation = await waitForInviteDeliveryApi(request, participant.token, participant.user.id, realmId, participant.server);
      await acceptPreparedInviteApi(request, participant.token, participant.user.id, realmId, invitation.id, { server: participant.server });
      await expect.poll(async () => {
        const response = await readRealmSnapshotHead(request, participant.token, colandBaseUrl(participant.server), realmId);
        if (await pendingRealmSnapshot(response)) return false;
        expect(response.status(), await response.text()).toBe(200);
        return true;
      }, { timeout: 45_000, intervals: [1_000, 2_000, 5_000] }).toBe(true);
    }
    const grant = await grantCapabilityEventApi(request, aliceToken, {
      ownerId: alice.id, realmId, subjectId: bob.id, subjectServer: "server2",
      actions: ["ak.message.create"], server: "server1",
    });
    const grantUrl = `${colandBaseUrl("server2")}/_arkret/self/committed-events/${grant.eventId}`;
    await expect.poll(async () => {
      const response = await request.get(grantUrl, { headers: authHeaders(bobToken, "GET", grantUrl) });
      expect([200, 404], "the member must hold its actual accepted grant").toContain(response.status());
      if (!response.ok()) return false;
      const row = await response.json() as CommittedEventFullView;
      expect(row.event.event_id).toBe(grant.eventId);
      expect(row.commit.event_id).toBe(grant.eventId);
      return true;
    }, { timeout: 45_000, intervals: [1_000, 2_000, 5_000] }).toBe(true);
    const sent = await sendMessageApi(request, bobToken, realmId, `member route ${stamp}`, { server: "server2" });
    const sourceUrl = `${colandBaseUrl("server2")}/_arkret/self/committed-events/${sent.event_id}`;
    let original: CommittedEventFullView | undefined;
    await expect.poll(async () => {
      const source = await request.get(sourceUrl, { headers: authHeaders(bobToken, "GET", sourceUrl) });
      expect([200, 404], "the publishing member must not hide a service error").toContain(source.status());
      if (!source.ok()) return false;
      const row = await source.json() as CommittedEventFullView;
      expect(row.event.event_id).toBe(sent.event_id);
      expect(row.commit.commit_id).toBe(sent.commit_id);
      original = row;
      return true;
    }, { timeout: 45_000, intervals: [1_000, 2_000, 5_000] }).toBe(true);
    expect(original, "the member holds the exact original accepted Full").toBeTruthy();
    // This exercises the publication cache's server2 self GET and the helper's
    // explicit server1 governance peer scan authorized for server3.
    let exactReplay: (() => ReturnType<APIRequestContext["post"]>) | undefined;
    let freshDelivery: undefined | (() => ReturnType<APIRequestContext["post"]>);
    let canonicalSubmissionBody: string | undefined;
    const options = {
      origin: colandServiceId("server1"), destination: colandServiceId("server3"),
      server: "server3" as const, realmId,
      captureExactReplay: (submit: () => ReturnType<APIRequestContext["post"]>, body: string, retry: () => ReturnType<APIRequestContext["post"]>) => {
        freshDelivery = retry;
        if (canonicalSubmissionBody === undefined) canonicalSubmissionBody = body;
        else expect(body, "dependency recovery preserves the complete canonical request identity")
          .toBe(canonicalSubmissionBody);
        exactReplay = submit;
      },
    };
    // Acceptance at the publishing member does not imply that the third
    // Station has installed the message's governing prefix. Retry only that
    // dependency refusal, using the same immutable original within the test's
    // existing total budget; each dependency recovery attempt is freshly signed.
    const replicationDeadline = Date.now() + 45_000;
    let durableOutcome: "stored" | "duplicate";
    for (;;) {
      const first = await rawPushFederationEvents(request, [{ event_id: sent.event_id }], options);
      expect(first.status()).toBe(200);
      const firstOutcome = await first.json();
      expect(firstOutcome.submission_kind).toBe("committed_replication");
      expect(firstOutcome.replication_outcomes).toHaveLength(1);
      const outcome = firstOutcome.replication_outcomes[0];
      if (outcome.status === "stored" || outcome.status === "duplicate") {
        durableOutcome = outcome.status;
        expect(firstOutcome).toEqual({
          submission_kind: "committed_replication",
          replication_outcomes: [{ status: durableOutcome }],
        });
        break;
      }
      expect(outcome).toEqual({ status: "rejected", reason_code: "dependency_missing" });
      expect(Date.now(), "the exact original must become stored or duplicate within the prefix budget")
        .toBeLessThan(replicationDeadline);
      await new Promise((resolve) => setTimeout(resolve, 1_000));
    }
    // service-http-binding §8.3 rejects the consumed transport nonce before
    // business replay. Under the same authorization basis a fresh signature
    // over the identical body replays the first durable outcome, including
    // "stored" when this request installed the original (federation §3.2).
    expect(exactReplay).toBeTruthy();
    const replay = await exactReplay!();
    expect(replay.status()).toBe(401);
    expect((await replay.json()).type).toMatch(/\/http_signature_invalid$/);
    const retry = await freshDelivery!();
    expect(retry.status()).toBe(200);
    expect(await retry.json()).toEqual({
      submission_kind: "committed_replication",
      replication_outcomes: [{ status: durableOutcome }],
    });
    const heldUrl = `${colandBaseUrl("server3")}/_arkret/self/committed-events/${sent.event_id}`;
    const held = await request.get(heldUrl, { headers: authHeaders(carolToken, "GET", heldUrl) });
    expect(held.status()).toBe(200);
    expect(canonicalJson(await held.json())).toBe(canonicalJson(original));
  });
});

test.describe("local authoring and join", () => {
  test.describe.configure({ mode: "default" });
  for (const largeHistory of [false, true]) {
    test(`two-way timeline messaging${largeHistory ? " after paged governance history" : ""}: alice@server1 and bob@server2 exchange messages and both servers converge on identical effective state`, async ({
      request,
    }, testInfo) => {
      test.setTimeout(600_000);
      const stamp = Date.now();
      const aliceSession = await createDpopUserSession(request, `s2-msg-alice-${stamp}`, { server: "server1" });
      const bobSession = await createDpopUserSession(request, `s2-msg-bob-${stamp}`, { server: "server2" });
      if (!aliceSession || !bobSession) throw new Error("local authoring requires real Coauth sessions");
      const charlieSession = largeHistory
        ? await createDpopUserSession(request, `s2-history-charlie-${stamp}`, { server: "server1" })
        : undefined;
      if (largeHistory && !charlieSession) throw new Error("historical member requires a real Coauth session");
      await allowExplicitInviteNotifications(request, bobSession, "server2");
      if (charlieSession) await allowExplicitInviteNotifications(request, charlieSession, "server1");
      const alice = aliceSession.user;
      const bob = bobSession.user;
      const charlie = charlieSession?.user;
      const aliceToken = aliceSession.grantJwt;
      const bobToken = bobSession.grantJwt;
      const charlieToken = charlieSession?.grantJwt;

      const realmId = await createRealmApi(
        request,
        aliceToken,
        {
          title: `S2 two-way ${stamp}`,
          discoverability: "listed",
          history_access: "since_join",
          invitees: [bob.id, ...(charlie ? [charlie.id] : [])],
          invitee_ids: {
            [bob.id]: colandServiceId("server2"),
            ...(charlie ? { [charlie.id]: colandServiceId("server1") } : {}),
          },
          ownerId: alice.id,
          creator_id: colandServiceId("server1"),
          plaintext_visible_services: [
            colandServiceId("server1"),
            colandServiceId("server2"),
          ],
        },
        { server: "server1" },
      );

      await test.step("owner locally signs and exact-replays a message", async () => {
        await sendLocalAuthoredMessageApi(request, aliceToken, realmId, `owner ready ${stamp}`, {
          server: "server1",
        });
      });

      if (charlie && charlieToken) {
        const invitation = await waitForInviteDeliveryApi(request, charlieToken, charlie.id, realmId, "server1");
        const beforeJoin = await readCommitStreamHeadApi(request, aliceToken, realmId, { server: "server1" });
        const joined = await acceptPreparedInviteApi(request, charlieToken, charlie.id, realmId, invitation.id, { server: "server1" });
        // The join advanced the Realm's own stream by exactly the commits it
        // caused, and the accepted head is a later position than before it.
        const afterJoin = await readCommitStreamHeadApi(request, aliceToken, realmId, { server: "server1" });
        expect(afterJoin, "join must advance the Realm commit stream").toBeTruthy();
        expect(afterJoin!.stream_position).toBeGreaterThan(beforeJoin?.stream_position ?? -1);
        expect(String(joined.event_id)).toMatch(/^ak:event:/);
        await waitForMember(request, aliceToken, charlie.id, realmId, "server1", "server1");
        await submitSignedEventApi(request, charlieToken, signedEventEnvelope({
          actorId: charlie.id,
          realmId,
          kind: "ak.member.state",
          payload: { member_actor_id: accountActorId(charlie.id, "server1"), membership: "leave" },
        }), { server: "server1", controlObserverToken: aliceToken });

        // One immutable Schema subject keeps the current Snapshot bounded.
        // Distinct signed Events of the same definition create real accepted
        // history; changing the occupied subject's bytes is forbidden.
        const payload = { value: {
          $schema: "https://json-schema.org/draft/2020-12/schema",
          $id: "ak.schema.bootstrap_history_0.v1",
          type: "object",
          description: `Historical schema: ${"x".repeat(512 * 1024)}`,
        } };
        const acceptedSchemas = new Set<string>();
        for (let index = 0; index < 18; index += 1) {
          const event = signedEventEnvelope({
            actorId: alice.id, realmId, kind: "ak.schema.define", payload,
          });
          await submitSignedEventApi(request, aliceToken, event, {
            server: "server1", context: `accept historical schema Event ${index}`,
          });
          acceptedSchemas.add(String(event.event_id));
        }
        expect(acceptedSchemas.size).toBe(18);
        const observedSchemas = new Set<string>();
        let historicalPayloadBytes = 0;
        let afterPosition: number | null = null;
        let historyPages = 0;
        const streamRef = { kind: "realm", realm_id: realmId };
        const scanUrl = `${colandBaseUrl("server1")}/_arkret/self/streams/scan`;
        for (;;) {
          historyPages += 1;
          expect(historyPages, "historical scan must make bounded progress").toBeLessThanOrEqual(100);
          const response = await request.post(scanUrl, {
            headers: { ...authHeaders(aliceToken, "POST", scanUrl), "content-type": "application/json" },
            data: canonicalJson({ stream_ref: streamRef, after_position: afterPosition, limit: 5 }),
          });
          expect(response.status(), response.ok() ? "accepted historical stream scan" : await response.text()).toBe(200);
          const scan = await response.json() as StreamScanResponseBody;
          expect(scan.committed_events.length).toBeGreaterThan(0);
          expect(scan.committed_events.length).toBeLessThanOrEqual(5);
          for (const row of scan.committed_events) {
            expect(row.commit.stream_ref).toEqual(streamRef);
            if (!("event" in row)) throw new Error("the owner's historical Schema readback must be full");
            expect(row.event.event_id).toBe(row.commit.event_id);
            const position = Number(row.commit.stream_position);
            expect(Number.isSafeInteger(position)).toBe(true);
            if (afterPosition !== null) expect(position).toBe(afterPosition + 1);
            afterPosition = position;
            const eventId = String(row.event.event_id);
            if (acceptedSchemas.has(eventId)) {
              expect(observedSchemas.has(eventId), "a historical Schema is read exactly once").toBe(false);
              expect(row.event.payload).toEqual(payload);
              observedSchemas.add(eventId);
              historicalPayloadBytes += Buffer.byteLength(canonicalJson(row.event.payload), "utf8");
            }
          }
          expect(typeof scan.truncated).toBe("boolean");
          if (!scan.truncated) break;
        }
        expect([...observedSchemas].sort()).toEqual([...acceptedSchemas].sort());
        expect(historyPages).toBeGreaterThan(1);
        expect(historicalPayloadBytes).toBeGreaterThan(8 * 1024 * 1024);
        await testInfo.attach("accepted-history-audit.json", {
          body: JSON.stringify({ schema_subjects: 1, accepted_schema_events: observedSchemas.size,
            accepted_payload_bytes: historicalPayloadBytes, stream_scan_pages: historyPages,
            final_stream_position: afterPosition }),
          contentType: "application/json",
        });
      }

      const server2Invite = await waitForInviteDeliveryApi(
        request,
        bobToken,
        bob.id,
        realmId,
        "server2",
      );
      await acceptPreparedInviteApi(
        request,
        bobToken,
        bob.id,
        server2Invite.realm_id,
        server2Invite.id,
        {
          server: "server2",
        },
      );
      await waitForMember(request, aliceToken, bob.id, realmId, "server1", "server2");
      await waitForMember(request, bobToken, bob.id, realmId, "server2", "server2");
      const messageGrant = await grantCapabilityEventApi(request, aliceToken, {
        ownerId: alice.id,
        realmId,
        subjectId: bob.id,
        subjectServer: "server2",
        actions: ["ak.message.create"],
        server: "server1",
      });
      const grantUrl = `${colandBaseUrl("server2")}/_arkret/self/committed-events/${messageGrant.eventId}`;
      await expect.poll(async () => {
        const response = await request.get(grantUrl, { headers: authHeaders(bobToken, "GET", grantUrl) });
        expect([200, 404], "the member's exact grant read must not bypass a service error").toContain(response.status());
        if (!response.ok()) return false;
        const pair = await response.json() as CommittedEventFullView;
        expect(pair.commit?.event_id).toBe(messageGrant.eventId);
        expect(pair.event?.event_id).toBe(messageGrant.eventId);
        return true;
      }, { timeout: 60_000, intervals: [500, 1_000, 2_000] }).toBe(true);

      // Exercise the exact grant just verified on the member Station.
      const aliceBody = `alice from server1 ${stamp}`;
      await sendLocalAuthoredMessageApi(request, aliceToken, realmId, aliceBody, {
        server: "server1",
      });
      await waitForEventBody(request, bobToken, realmId, aliceBody, "server2");

      const bobBody = `bob from server2 ${stamp}`;
      await sendLocalAuthoredMessageApi(request, bobToken, realmId, bobBody, {
        server: "server2",
      });
      await waitForEventBody(request, aliceToken, realmId, bobBody, "server1");
    });
  }
  });
