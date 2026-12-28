import { verifiedSnapshot } from "../../helpers/snapshot-pages";
// Core object invariants — common fields, patch precondition CAS, lifecycle
// cascade, relation cardinality, object projection.
//
// Contract: e2e/scenarios/models/core-object-invariants.md
// Spec refs:
//   - models/common-fields.md §3 (Common Object Fields), §5 / §5.1 (lifecycle
//     state machine + canonical reason codes)
//   - models/event-and-patch.md §2.2 (Event Envelope required fields),
//     §4.2.4 / §4.2.5 (redactable / reducer-managed field protection)
//   - models/realm-and-space.md §2.5 / §2.5.1 (Realm tombstone / destroy
//     cascade), §3.4 (Space lifecycle, space_has_live_dependents)
//   - models/relation.md §3.2 (cardinality table, dedup rule), §4.4
//     (cross-Realm structural constraint)
//   - models/space-hierarchy.md (Board, List and Strand placement)
//
// Phase B uses the ordinary data Event's explicit position CAS. Phase C
// verifies independent Space lifecycles and the live-dependent refusal.

import { snapshotBody } from "../../helpers/snapshot-url";
import { type APIRequestContext, expect, test } from "../../helpers/arkret-test";
import { colandBaseUrl } from "../../helpers/env";
import type {
  ActorId,
  CommitStreamHead,
  SpaceObject,
} from "../../helpers/generated/spec-wire-objects";
import { stepShot } from "../../helpers/screenshots";
import {
  accountActorId,
  authHeaders,
  canonicalJson,
  canonicalTimestamp,
  createRealmApi,
  rawSubmitSignedEventApi,
  retypeEventDerivedId,
  signedEventEnvelope,
  type SignedEvent,
  submitSignedEventApi,
  wireErrCode,
  readCommitStreamHeadApi,
  scanRealmStreamApi,
} from "../../helpers/coland-api";
import { relationCreatePayload } from "../../helpers/relation-api";
import {
  assertJointStackNotRequired,
  ensureRegistered,
  issueUserSession,
  openDpopUserPage,
  selfPathHeadersForDpopSession,
  uniqueUser,
} from "../../helpers/users";

// Shared Strand factory with its registered stage independent of metadata.
async function createStrandApi(
  request: APIRequestContext,
  token: string,
  actorId: string,
  realmId: string,
  title: string,
  initialPlacement?: { board_space_id: string; target_space_id: string; rank: string },
): Promise<string> {
  const createdAt = canonicalTimestamp();
  // `ak.strand.create` derives the object id from the create Event, so the
  // payload MUST NOT carry `id` (`object_id_not_event_derived`). Retype the
  // finished envelope's event id instead of minting one up front.
  const envelope = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.strand.create",
    createdAt,
    payload: {
      ...(initialPlacement ? { initial_placement: initialPlacement } : {}),
      object: {
        schema: "ak.schema.strand.v1",
        realm_id: realmId,
        metadata: { title },
        tracks: { discussion: { enabled: true, primary: true } },
        created_by: accountActorId(actorId),
        created_at: createdAt,
      },
    },
  });
  await submitSignedEventApi(request, token, envelope, {
    context: `create strand ${title}`,
  });
  return retypeEventDerivedId(String(envelope.event_id), "strand");
}

/// The Realm's accepted commit head, as the probe for "did accepted state
/// advance". A rejected Event produces no StreamCommit, so the head is
/// unchanged by construction.
async function fetchStreamCommitHead(
  request: APIRequestContext,
  token: string,
  realmId: string,
): Promise<CommitStreamHead | undefined> {
  return await readCommitStreamHeadApi(request, token, realmId);
}

test.describe.configure({ mode: "serial" });

test.describe("core object invariants", () => {
  test("Phase A — newly created Realm exposes spec §3 common fields (id, created_at, actor, lifecycle_state equivalents) on the read-back wire", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(
      browser,
      request,
      `s-coinv-alice-${stamp}`,
    );
    if (!aliceFlow) {
      assertJointStackNotRequired("core object invariants browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alice = aliceFlow.user;
    const alicePage = aliceFlow.page;
    const authFor = (method: string, url: string) =>
      selfPathHeadersForDpopSession(aliceFlow.session, method, url);

    try {
      // ── Step 1-2: alice creates Realm R via the standard setup wizard
      // (same path messaging/triad-collaboration uses).
      const realmId = await alicePage.createRealm({
        title: `models/core-object-invariants Realm ${stamp}`,
        summary: "core object invariants coverage",
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
      });
      expect(realmId).toMatch(/^ak:realm:/);
      await stepShot(alicePage.page, testInfo, "A-alice-realm-created");

      // Check membership in the signed Realm snapshot and creator identity in
      // the committed genesis Event.
      const snapshotUrl = new URL(`${colandBaseUrl()}/_arkret/self/realm-state-snapshots/head/resolve`);
      const realmRes = await request.post(snapshotUrl.toString(), { data: snapshotBody(realmId),
        headers: authFor("POST", snapshotUrl.toString()),
      });
      expect(realmRes.status(), await realmRes.text()).toBe(200);
      const snapshot = await verifiedSnapshot(request, colandBaseUrl(),
        url => authFor("GET", url), realmId, await realmRes.json());
      expect(snapshot.entries).toContainEqual(expect.objectContaining({
        selector: { kind: "member_state", actor_id: accountActorId(alice.id) },
        value: expect.objectContaining({ membership: "join" }),
      }));

      const scan = await scanRealmStreamApi(request, aliceFlow.session.grantJwt, realmId, { limit: 20 });
      const events = scan.events as Array<{
        event_id?: string;
        kind?: string;
        actor_id?: ActorId;
        created_at?: string;
        scope_ref?: { kind?: string; realm_id?: string };
      }>;
      expect(events.length).toBeGreaterThan(0);

      // Find the Realm lifecycle / create event — coland writes lifecycle
      // ops via record_space_lifecycle_operation, so the kind is in the
      // ak.realm.* family. We accept any ak.realm.* kind to stay
      // resilient to coland's exact lifecycle op naming.
      const lifecycleEvent =
        events.find((event) => event.kind?.startsWith("ak.realm.")) ??
        events[0];
      expect(lifecycleEvent).toBeTruthy();
      // Common-field (Event Envelope §2.2): event_id.
      expect(lifecycleEvent.event_id).toMatch(/^ak:event:/);
      // Common-field (§2.2 / §3): created_at (RFC 3339, MUST end with Z).
      expect(lifecycleEvent.created_at).toMatch(
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/,
      );
      // Common-field (§2.2): actor_id.
      expect(lifecycleEvent.actor_id).toEqual(accountActorId(alice.id));
      // Common-field: kind (§2.2 — Event Envelope `kind`).
      expect(typeof lifecycleEvent.kind).toBe("string");
      expect(lifecycleEvent.kind?.length ?? 0).toBeGreaterThan(0);
      // Realm genesis omits realm_id from both the top-level envelope and
      // scope_ref to avoid a digest cycle. Its Realm id is self-authenticating
      // through retype(event_id, "realm").
      if (lifecycleEvent.kind === "ak.realm.create") {
        expect(lifecycleEvent.scope_ref).toEqual({ kind: "realm_genesis" });
        expect(retypeEventDerivedId(lifecycleEvent.event_id!, "realm")).toBe(
          realmId,
        );
      } else {
        expect(lifecycleEvent.scope_ref?.realm_id).toBe(realmId);
      }

      await stepShot(
        alicePage.page,
        testInfo,
        "A-alice-common-fields-verified",
      );
    } finally {
      await alicePage.close();
    }
  });

  // realm-and-space section 3.6: ordinary moves have an optional complete
  // expected_position; they carry neither head_eq nor a sealing basis.
  test("Phase B — stale ak.strand.move expected_position rejects with zero writes; fresh position CAS succeeds", async ({
    request,
  }) => {
    const stamp = Date.now();
    const alice = uniqueUser(`s-coinv-b-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `core-invariants B ${stamp}`,
      ownerId: alice.id,
    });

    const createSpace = async (kind: "board" | "list", title: string, parentSpaceId?: string) => {
      const createdAt = canonicalTimestamp();
      const event = signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.space.create",
        createdAt,
        payload: { object: {
          schema: "ak.schema.space.v1",
          realm_id: realmId,
          kind,
          title,
          ...(parentSpaceId ? { parent_space_id: parentSpaceId, rank: "m" } : {}),
          created_by: accountActorId(alice.id),
          created_at: createdAt,
        } },
      });
      await submitSignedEventApi(request, aliceToken, event, { context: `create CAS ${kind}` });
      return retypeEventDerivedId(String(event.event_id), "space");
    };
    const boardSpaceId = await createSpace("board", `CAS board ${stamp}`);
    const sourceListId = await createSpace("list", `CAS source ${stamp}`, boardSpaceId);
    const staleExpectedListId = await createSpace("list", `CAS wrong preimage ${stamp}`, boardSpaceId);
    const targetListId = await createSpace("list", `CAS target ${stamp}`, boardSpaceId);

    const initialHead = await fetchStreamCommitHead(
      request,
      aliceToken,
      realmId,
    );
    const strandId = await createStrandApi(
      request, aliceToken, alice.id, realmId, `core-invariants strand ${stamp}`,
      { board_space_id: boardSpaceId, target_space_id: sourceListId, rank: "m" },
    );

    await expect
      .poll(() => fetchStreamCommitHead(request, aliceToken, realmId), {
        message:
          "the positioned Strand create advances the Realm commit head",
        timeout: 30_000,
      })
      .not.toEqual(initialHead);
    const acceptedHead = await fetchStreamCommitHead(
      request,
      aliceToken,
      realmId,
    );
    const staleMoveEnvelope = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.strand.move",
      payload: {
        board_space_id: boardSpaceId,
        strand_id: strandId,
        // Submit a coherent but stale preimage so admission reaches the CAS.
        from_space_id: staleExpectedListId,
        target_space_id: targetListId,
        rank: "z",
        expected_position: { list_space_id: staleExpectedListId, rank: "m" },
      },
    });
    const staleMove = await rawSubmitSignedEventApi(request, aliceToken, staleMoveEnvelope);
    expect(staleMove.status(), await staleMove.text()).toBe(409);
    expect(wireErrCode(await staleMove.json())).toBe("failed_precondition");

    const headAfterReject = await fetchStreamCommitHead(
      request,
      aliceToken,
      realmId,
    );
    expect(headAfterReject).toEqual(acceptedHead);
    const freshMove = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.strand.move",
      payload: {
        board_space_id: boardSpaceId,
        strand_id: strandId,
        from_space_id: sourceListId,
        target_space_id: targetListId,
        rank: "z",
        expected_position: { list_space_id: sourceListId, rank: "m" },
      },
    });
    await submitSignedEventApi(request, aliceToken, freshMove, {
      context: "fresh Strand position CAS after stale rejection",
    });
    const headAfterFresh = await fetchStreamCommitHead(request, aliceToken, realmId);
    expect(headAfterFresh).not.toEqual(acceptedHead);

    // The accepted fresh move really replaced the durable position. A stale
    // old preimage still refuses without advancing the stream; the new full
    // preimage admits a return move, not just a receipt-only happy path.
    const returnMove = (expectedPosition: { list_space_id: string; rank: string }) =>
      signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.strand.move",
        payload: {
          board_space_id: boardSpaceId,
          strand_id: strandId,
          target_space_id: sourceListId,
          rank: "n",
          expected_position: expectedPosition,
        },
      });
    const staleReturn = returnMove({ list_space_id: sourceListId, rank: "m" });
    const rejectedReturn = await rawSubmitSignedEventApi(request, aliceToken, staleReturn);
    expect(rejectedReturn.status(), await rejectedReturn.text()).toBe(409);
    expect(wireErrCode(await rejectedReturn.json())).toBe("failed_precondition");
    expect(await fetchStreamCommitHead(request, aliceToken, realmId)).toEqual(headAfterFresh);
    const freshReturn = returnMove({ list_space_id: targetListId, rank: "z" });
    await submitSignedEventApi(request, aliceToken, freshReturn, {
      context: "current position CAS returns to the source List",
    });
    const scan = await scanRealmStreamApi(request, aliceToken, realmId);
    const acceptedMoves = scan.events.filter(event => event.kind === "ak.strand.move");
    expect(acceptedMoves.map(event => event.event_id)).toEqual([
      freshMove.event_id, freshReturn.event_id,
    ]);
    expect(scan.events.some(event => event.event_id === staleMoveEnvelope.event_id || event.event_id === staleReturn.event_id)).toBe(false);
  });

  // ── Phase C — Cascade / archive / delete.
  test(
  "Phase C — ak.space.archive does NOT cascade; tombstone with live dependents fails; post-tombstone writes are rejected", async ({
    request,
  }) => {
    const stamp = Date.now();
    const alice = uniqueUser(`s-coinv-c-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `core-invariants C ${stamp}`,
      ownerId: alice.id,
    });
    const accepted: Record<string, unknown>[] = [];
    const rejected: Record<string, unknown>[] = [];
    const spaceCommits = new Map<string, string>();
    const submit = async (kind: SignedEvent["kind"], payload: Record<string, unknown>, createdAt?: string) => {
      const event = signedEventEnvelope({ actorId: alice.id, realmId, kind, payload, createdAt });
      const outcome = await submitSignedEventApi(request, aliceToken, event);
      const commitId = String((outcome.commit as Record<string, unknown>).commit_id);
      if (kind === "ak.space.create") {
        spaceCommits.set(retypeEventDerivedId(String(event.event_id), "space"), commitId);
      } else if (typeof payload.space_id === "string") {
        spaceCommits.set(payload.space_id, commitId);
      }
      accepted.push(event);
      return event;
    };
    const createSpace = async (kind: "board" | "list", title: string, parentSpaceId?: string) => {
      const createdAt = canonicalTimestamp();
      const event = await submit("ak.space.create", { object: {
        schema: "ak.schema.space.v1",
        realm_id: realmId,
        kind,
        title,
        ...(parentSpaceId ? { parent_space_id: parentSpaceId, rank: "m" } : {}),
        created_by: accountActorId(alice.id),
        created_at: createdAt,
      } }, createdAt);
      return retypeEventDerivedId(String(event.event_id), "space");
    };
    const parentSpaceId = await createSpace("board", `lifecycle parent ${stamp}`);
    const childSpaceId = await createSpace("list", `lifecycle child ${stamp}`, parentSpaceId);
    const readStates = async () => {
      const url = `${colandBaseUrl()}/_arkret/self/realms/${encodeURIComponent(realmId)}/spaces?include_terminal=true`;
      const response = await request.get(url, { headers: authHeaders(aliceToken, "GET", url) });
      expect(response.ok(), await response.text()).toBeTruthy();
      const body = await response.json() as { spaces: Array<{ space_id: string; state: string }> };
      return [parentSpaceId, childSpaceId].map(id => body.spaces.find(row => row.space_id === id)?.state);
    };
    const refuse = async (kind: SignedEvent["kind"], spaceId: string, reason: string, extra: Record<string, unknown> = {}) => {
      const head = await fetchStreamCommitHead(request, aliceToken, realmId);
      const event = signedEventEnvelope({ actorId: alice.id, realmId, kind,
        payload: { space_id: spaceId, expected_commit_id: spaceCommits.get(spaceId)!, ...extra } });
      const response = await rawSubmitSignedEventApi(request, aliceToken, event);
      expect(response.status(), await response.text()).toBe(409);
      const problem = await response.json();
      expect(wireErrCode(problem)).toBe("failed_precondition");
      expect(problem.reason_code).toBe(reason);
      expect(await fetchStreamCommitHead(request, aliceToken, realmId)).toEqual(head);
      rejected.push(event);
    };

    expect(await readStates()).toEqual(["active", "active"]);
    const initialParentCommit = spaceCommits.get(parentSpaceId)!;
    await submit("ak.space.archive", { space_id: parentSpaceId, expected_commit_id: initialParentCommit });
    expect(await readStates()).toEqual(["archived", "active"]);
    const staleRestore = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.space.restore",
      payload: { space_id: parentSpaceId, expected_commit_id: initialParentCommit },
    });
    const staleRestoreResponse = await rawSubmitSignedEventApi(request, aliceToken, staleRestore);
    expect(staleRestoreResponse.status()).toBe(409);
    expect(wireErrCode(await staleRestoreResponse.json())).toBe("failed_precondition");
    rejected.push(staleRestore);
    await refuse("ak.space.tombstone", parentSpaceId, "space_has_live_dependents");

    // An archived child remains a dependency; restoring its parent neither
    // restores that child nor makes the dependency disappear.
    await submit("ak.space.archive", { space_id: childSpaceId, expected_commit_id: spaceCommits.get(childSpaceId)! });
    expect(await readStates()).toEqual(["archived", "archived"]);
    await refuse("ak.space.tombstone", parentSpaceId, "space_has_live_dependents");
    await submit("ak.space.restore", { space_id: parentSpaceId, expected_commit_id: spaceCommits.get(parentSpaceId)! });
    expect(await readStates()).toEqual(["active", "archived"]);
    await refuse("ak.space.tombstone", parentSpaceId, "space_has_live_dependents");

    await submit("ak.space.tombstone", {
      space_id: childSpaceId,
      expected_commit_id: spaceCommits.get(childSpaceId)!,
    });
    expect(await readStates()).toEqual(["active", "tombstoned"]);
    await submit("ak.space.tombstone", {
      space_id: parentSpaceId,
      expected_commit_id: spaceCommits.get(parentSpaceId)!,
    });
    expect(await readStates()).toEqual(["tombstoned", "tombstoned"]);
    await refuse("ak.space.update", parentSpaceId, "space_not_active", { patch: { title: "must not revive" } });
    await refuse("ak.space.restore", parentSpaceId, "space_already_terminal");
    await refuse("ak.space.tombstone", parentSpaceId, "space_already_terminal");
    expect(await readStates()).toEqual(["tombstoned", "tombstoned"]);

    const scan = await scanRealmStreamApi(request, aliceToken, realmId);
    const history = scan.events.filter(event => String(event.kind).startsWith("ak.space."));
    expect(history.map(event => event.event_id)).toEqual(accepted.map(event => event.event_id));
    expect(scan.events.some(event => rejected.some(refusedEvent => refusedEvent.event_id === event.event_id))).toBe(false);
  });

  // Space lifecycle preserves independently owned child/card state and history.
  test("Phase C2 — archive preserves children; live dependencies block tombstone; explicit removal closes the parent", async ({ request }) => {
    const stamp = Date.now();
    const alice = uniqueUser(`s-coinv-c-${stamp}`);
    await ensureRegistered(request, alice);
    const token = await issueUserSession(request, alice);
    const realmId = await createRealmApi(request, token, {
      title: `core-invariants C ${stamp}`, ownerId: alice.id,
    });
    const envelope = (kind: SignedEvent["kind"], payload: Record<string, unknown>) => signedEventEnvelope({
      actorId: alice.id, realmId, kind, payload,
    });
    const submit = async (event: Record<string, unknown>, context: string) =>
      await submitSignedEventApi(request, token, event, { context });
    const createSpace = async (kind: "project" | "board" | "list", title: string, parent?: string) => {
      const createdAt = canonicalTimestamp();
      const object = {
        schema: "ak.schema.space.v1", realm_id: realmId, kind, title,
        ...(parent ? { parent_space_id: parent, rank: "m" } : {}),
        created_by: accountActorId(alice.id), created_at: createdAt,
      } satisfies SpaceObject;
      const event = signedEventEnvelope({ actorId: alice.id, realmId,
        kind: "ak.space.create", createdAt, payload: { object } });
      await submit(event, `create lifecycle ${kind}`);
      return retypeEventDerivedId(String(event.event_id), "space");
    };
    const parent = await createSpace("project", `Lifecycle parent ${stamp}`);
    const board = await createSpace("board", `Lifecycle board ${stamp}`, parent);
    const list = await createSpace("list", `Lifecycle source list ${stamp}`, board);
    const otherList = await createSpace("list", `Lifecycle destination list ${stamp}`, board);
    const strand = await createStrandApi(
      request, token, alice.id, realmId, `Lifecycle card ${stamp}`,
      { board_space_id: board, target_space_id: list, rank: "m" },
    );
    const snapshotEntries = async () => {
      const url = new URL(`${colandBaseUrl()}/_arkret/self/realm-state-snapshots/head/resolve`);
      const response = await request.post(url.toString(), { data: snapshotBody(realmId),
        headers: authHeaders(token, "POST", url.toString()),
      });
      expect(response.status(), await response.text()).toBe(200);
      const body = await verifiedSnapshot(request, colandBaseUrl(), token, realmId, await response.json());
      expect(Array.isArray(body.entries)).toBe(true);
      return body.entries;
    };
    const entry = (entries: Array<Record<string, unknown>>, selector: Record<string, unknown>) => {
      const matches = entries.filter(row => canonicalJson(row.selector) === canonicalJson(selector));
      expect(matches).toHaveLength(1);
      return matches[0];
    };
    const space = (id: string) => ({ kind: "space", space_id: id });
    const card = { kind: "strand", strand_id: strand };
    const position = { kind: "strand_position", board_space_id: board, strand_id: strand };
    const beforeArchive = await snapshotEntries();
    const originalParent = entry(beforeArchive, space(parent));
    const originalBoard = entry(beforeArchive, space(board));
    const originalList = entry(beforeArchive, space(list));
    const originalCard = entry(beforeArchive, card);
    const originalPlacement = entry(beforeArchive, position);
    expect(originalPlacement.value).toEqual({ list_space_id: list, rank: "m" });
    expect((originalCard.value as Record<string, unknown>).state).toBe("active");
    const retry = async (event: Record<string, unknown>, accepted: Record<string, unknown>) => {
      const beforeHead = await fetchStreamCommitHead(request, token, realmId);
      const beforeRows = await snapshotEntries();
      const outcome = await submit(event, `exact replay ${String(event.kind)}`);
      expect(outcome.status).toBe("duplicate");
      expect(outcome.commit).toEqual(accepted.commit);
      expect(await fetchStreamCommitHead(request, token, realmId)).toEqual(beforeHead);
      expect(await snapshotEntries()).toEqual(beforeRows);
    };
    const refuse = async (event: Record<string, unknown>, reason: string) => {
      const beforeHead = await fetchStreamCommitHead(request, token, realmId);
      const beforeRows = await snapshotEntries();
      const result = await rawSubmitSignedEventApi(request, token, event);
      expect(result.status(), await result.text()).toBe(409);
      const problem = await result.json() as Record<string, unknown>;
      expect(wireErrCode(problem)).toBe("failed_precondition");
      expect(problem.reason_code).toBe(reason);
      expect(await fetchStreamCommitHead(request, token, realmId)).toEqual(beforeHead);
      expect(await snapshotEntries()).toEqual(beforeRows);
      return String(event.event_id);
    };
    const archive = envelope("ak.space.archive", {
      space_id: parent,
      expected_commit_id: (originalParent.revision as Record<string, unknown>).commit_id,
    });
    const archiveOutcome = await submit(archive, "archive parent without cascade");
    const archived = await snapshotEntries();
    expect((entry(archived, space(parent)).value as Record<string, unknown>).state).toBe("archived");
    expect(entry(archived, space(board))).toEqual(originalBoard);
    expect(entry(archived, space(list))).toEqual(originalList);
    expect(entry(archived, card)).toEqual(originalCard);
    expect(entry(archived, position)).toEqual(originalPlacement);
    await retry(archive, archiveOutcome);
    const rejected = [await refuse(envelope("ak.space.tombstone", {
      space_id: parent,
      expected_commit_id: (archiveOutcome.commit as Record<string, unknown>).commit_id,
      reason: "nonterminal child Board",
    }), "space_has_live_dependents")];
    rejected.push(await refuse(envelope("ak.space.tombstone", {
      space_id: list,
      expected_commit_id: (originalList.revision as Record<string, unknown>).commit_id,
      reason: "live card placement",
    }), "space_has_live_dependents"));
    const restore = envelope("ak.space.restore", {
      space_id: parent,
      expected_commit_id: (archiveOutcome.commit as Record<string, unknown>).commit_id,
    });
    const restoreOutcome = await submit(restore, "restore parent before explicit structural changes");
    await retry(restore, restoreOutcome);
    const moved = envelope("ak.strand.move", {
      board_space_id: board, strand_id: strand, from_space_id: list,
      target_space_id: otherList, rank: "n",
      expected_position: { list_space_id: list, rank: "m" },
    });
    const moveOutcome = await submit(moved, "explicitly move card off the original List");
    const afterMove = await snapshotEntries();
    expect(entry(afterMove, card)).toEqual(originalCard);
    const movedPlacement = entry(afterMove, position);
    expect(movedPlacement.value).toEqual({ list_space_id: otherList, rank: "n" });
    expect(movedPlacement.revision).not.toEqual(originalPlacement.revision);
    expect((movedPlacement.revision as Record<string, unknown>).commit_id)
      .toBe((moveOutcome.commit as Record<string, unknown>).commit_id);
    await retry(moved, moveOutcome);
    const childTerminal = envelope("ak.space.tombstone", {
      space_id: list,
      expected_commit_id: (originalList.revision as Record<string, unknown>).commit_id,
    });
    const childOutcome = await submit(childTerminal, "tombstone the original empty List");
    await retry(childTerminal, childOutcome);
    const detached = envelope("ak.space.parent", {
      space_id: board, parent_space_id: null, expected_parent_space_id: parent,
    });
    const detachOutcome = await submit(detached, "explicitly detach the live Board from its parent");
    await retry(detached, detachOutcome);
    const detachedRows = await snapshotEntries();
    expect(entry(detachedRows, { kind: "space_parent", space_id: board }).value)
      .toEqual({ parent_space_id: null });
    expect(entry(detachedRows, position)).toEqual(movedPlacement);
    expect(entry(detachedRows, card)).toEqual(originalCard);
    const staleTombstone = envelope("ak.space.tombstone", {
      space_id: parent,
      expected_commit_id: (originalParent.revision as Record<string, unknown>).commit_id,
    });
    const staleTombstoneResult = await rawSubmitSignedEventApi(request, token, staleTombstone);
    expect(staleTombstoneResult.status()).toBe(409);
    expect(wireErrCode(await staleTombstoneResult.json())).toBe("failed_precondition");
    rejected.push(String(staleTombstone.event_id));
    const parentTerminal = envelope("ak.space.tombstone", {
      space_id: parent,
      expected_commit_id: (restoreOutcome.commit as Record<string, unknown>).commit_id,
    });
    const parentOutcome = await submit(parentTerminal, "tombstone the explicitly emptied parent");
    await retry(parentTerminal, parentOutcome);
    const terminalRows = await snapshotEntries();
    expect((entry(terminalRows, space(parent)).value as Record<string, unknown>).state).toBe("tombstoned");
    expect((entry(terminalRows, space(list)).value as Record<string, unknown>).state).toBe("tombstoned");
    expect(entry(terminalRows, position)).toEqual(movedPlacement);
    expect(entry(terminalRows, card)).toEqual(originalCard);
    rejected.push(await refuse(envelope("ak.space.restore", {
      space_id: parent,
      expected_commit_id: (parentOutcome.commit as Record<string, unknown>).commit_id,
      reason: "fresh terminal restore",
    }), "space_already_terminal"));
    rejected.push(await refuse(envelope("ak.space.update", {
      space_id: parent,
      expected_commit_id: (parentOutcome.commit as Record<string, unknown>).commit_id,
      patch: { title: { "$op": "set", value: "Cannot revive" } },
    }), "space_not_active"));
    rejected.push(await refuse(envelope("ak.strand.move", {
      board_space_id: board, strand_id: strand, from_space_id: otherList,
      target_space_id: list, rank: "z", expected_position: movedPlacement.value,
    }), "space_not_active"));
    const history = await scanRealmStreamApi(request, token, realmId);
    expect(history.truncated).toBe(false);
    expect(history.events.some(event => rejected.includes(String(event.event_id)))).toBe(false);
    for (const [event, accepted] of [[archive, archiveOutcome], [restore, restoreOutcome],
      [moved, moveOutcome], [detached, detachOutcome], [childTerminal, childOutcome],
      [parentTerminal, parentOutcome]] as const) {
      expect(history.events.filter(row => row.event_id === event.event_id)).toHaveLength(1);
      expect(history.commits.filter(row => row.event_id === event.event_id)).toEqual([accepted.commit]);
    }
  });

  // ── Phase D — Relation primary conflict domain CAS (relation.md section 6).
  // - belongs_to registers a `from` domain: the first create at a
  //   never-written domain (`expected_commit_id=null`) wins; a second create on
  //   the same active domain is `failed_precondition` with zero writes, so the
  //   relation list shows exactly the first edge. No implicit auto-tombstone.
  // - an exact accepted Event replay returns the original Commit.
  // - structural `contains` across Realms is rejected with
  //   `cross_realm_structural_relation` (HTTP 409) — relation.md section 4.4.
  // Reads use the product-private `/_coland/self/relations` list.
  test("Phase D — belongs_to is one active value per from domain; exact Relation replay is idempotent; cross-Realm contains rejected", async ({
    request,
  }) => {
    const stamp = Date.now();
    const alice = uniqueUser(`s-coinv-d-${stamp}`);
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);
    const realmId = await createRealmApi(request, aliceToken, {
      title: `core-invariants D ${stamp}`,
      ownerId: alice.id,
    });

    const sourceRef = await createStrandApi(
      request,
      aliceToken,
      alice.id,
      realmId,
      `belongs_to anchor ${stamp}`,
    );
    const firstParent = await createStrandApi(request, aliceToken, alice.id, realmId, `first parent ${stamp}`);
    const secondParent = await createStrandApi(request, aliceToken, alice.id, realmId, `second parent ${stamp}`);
    const eventsUrl = `${colandBaseUrl()}/_arkret/self/events`;
    const postEvent = (envelope: Record<string, unknown>) =>
      request.post(eventsUrl, {
        headers: {
          ...authHeaders(aliceToken, "POST", eventsUrl),
          "content-type": "application/json",
        },
        data: canonicalJson({ event: envelope }),
      });
    const belongsTo = (parent: string) =>
      signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.relation.create",
        payload: relationCreatePayload({
          relationKind: "belongs_to",
          fromRef: sourceRef,
          toRef: parent,
        }),
      });

    await submitSignedEventApi(request, aliceToken, belongsTo(firstParent), {
      context: `belongs_to -> ${firstParent}`,
    });
    const headBeforeSecond = await fetchStreamCommitHead(request, aliceToken, realmId);
    const second = await postEvent(belongsTo(secondParent));
    expect(second.status(), await second.text()).toBe(409);
    expect(wireErrCode(await second.json())).toBe("failed_precondition");
    expect(await fetchStreamCommitHead(request, aliceToken, realmId)).toEqual(
      headBeforeSecond,
    );

    const relationsUrl = `${colandBaseUrl()}/_coland/self/relations?from_ref=${encodeURIComponent(sourceRef)}&relation_kind=belongs_to&state=active`;
    const activeEdges = await request.get(relationsUrl, {
      headers: authHeaders(aliceToken, "GET", relationsUrl),
    });
    expect(activeEdges.ok()).toBeTruthy();
    const activeItems = ((await activeEdges.json()).items ?? []) as Array<{
      to_ref?: string;
    }>;
    expect(activeItems.map((item) => item.to_ref)).toEqual([firstParent]);

    // An exact accepted Event replay is idempotent and returns the original
    // Commit.
    const duplicateEnvelope = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.relation.create",
      payload: relationCreatePayload({
        relationKind: "references",
        fromRef: sourceRef,
        toRef: secondParent,
      }),
    });
    const first = await submitSignedEventApi(request, aliceToken, duplicateEnvelope, {
      context: "create references relation",
    });
    const dupAgain = await postEvent(duplicateEnvelope);
    expect(dupAgain.status(), "exact accepted Event replay must remain successful").toBe(200);
    const replay = (await dupAgain.json()) as Record<string, unknown>;
    expect(replay.status).toBe("duplicate");
    expect(replay.commit).toEqual(first.commit);

    // Cross-Realm structural `contains` MUST fail (relation.md §4.4). Create a
    // strand in another Realm and try to `contains` it from this Realm.
    const realmB = await createRealmApi(request, aliceToken, {
      title: `core-invariants D other ${stamp}`,
      ownerId: alice.id,
    });
    const strandInA = await createStrandApi(
      request,
      aliceToken,
      alice.id,
      realmId,
      `card in A ${stamp}`,
    );
    const strandInB = await createStrandApi(
      request,
      aliceToken,
      alice.id,
      realmB,
      `card in B ${stamp}`,
    );
    const crossRealmEnvelope = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.relation.create",
      payload: relationCreatePayload({
        relationKind: "contains",
        fromRef: strandInA,
        toRef: strandInB,
      }),
    });
    const crossRealm = await postEvent(crossRealmEnvelope);
    expect(crossRealm.status()).toBe(409);
    const crossRealmBody = await crossRealm.json();
    expect(wireErrCode(crossRealmBody), JSON.stringify(crossRealmBody)).toBe(
      "failed_precondition",
    );
    expect(
      crossRealmBody.reason_code ?? crossRealmBody.details?.reason_code,
      JSON.stringify(crossRealmBody),
    ).toBe(
      "cross_realm_structural_relation",
    );
  });
});
