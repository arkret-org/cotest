import { exactEventResponse } from "../../helpers/exact-event-response";
import { revealTimelineEvent } from "../../helpers/timeline-visibility";
import { expectPlaintextMessage } from "../../helpers/message-evidence";
import { writeFile } from "node:fs/promises";
import { createBoardWithCard, createCardStrandApi } from "../../helpers/kanban-card";
import { createAcceptedBoard, openNewBoard, addBoardList, fillCardNarrative, openArchivedBoardItems, acceptBoardLifecycle } from "../../helpers/kanban-product-ui";
import type { StrandTracksUpdatePayload } from "../../helpers/generated/spec-wire-objects";
// Kanban end-to-end
// Contract: e2e/scenarios/kanban/end-to-end.md
// Spec refs:
//   - models/realm-and-space.md §3 (Space containers), §3.5 (parent/rank basis)
//   - models/strand-and-message.md §2-§3 (Strand), §4.3 (discussion track)
//   - models/relation.md §3.2 (contains)

import {
  expect,
  test,
  type APIRequestContext,
  type Locator,
  type Page,
} from "../../helpers/arkret-test";
import { eventIsInRealm, decodeIngressEvents } from "../../helpers/event-ingress";
import { readOrdinaryHistoryDiagnostic } from "../../helpers/ordinary-history-diagnostics";
import { colandBaseUrl } from "../../helpers/env";
import { stepShot } from "../../helpers/screenshots";
import {
  accountActorId,
  assertAuthoritySubmitOutcome,
  authHeaders,
  canonicalJson,
  canonicalTimestamp,
  createRealmApi,
  scanRealmStreamApi,
  sdkEventDerivedObjectId,
  signedEventEnvelope,
  submitSignedEventApi,
  wireErrCode,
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

async function dragListBefore(page: Page, source: Locator, target: Locator): Promise<void> {
  // Keep the source and the first half of the destination visible together,
  // so focusing the source cannot scroll the intended insertion slot away.
  await page.setViewportSize({ width: 1700, height: 900 });
  // The drag host excludes buttons and inputs from pointer capture. The count
  // badge is inside the source header without overlapping either control.
  const grip = source.locator(".board-column-head .badge");
  await grip.scrollIntoViewIfNeeded();
  const start = await grip.boundingBox();
  const end = await target.boundingBox();
  const grid = await page.locator(".board-grid").boundingBox();
  if (!start || !end || !grid) throw new Error("List drag requires visible source and target columns");
  const x = start.x + start.width / 2;
  const y = start.y + start.height / 2;
  const dropX = end.x + end.width / 4;
  expect(dropX).toBeGreaterThanOrEqual(grid.x);
  expect(dropX).toBeLessThan(grid.x + grid.width);
  await page.mouse.move(x, y);
  await page.mouse.down();
  try {
    await expect(page.locator(".board-grid.is-column-dragging")).toBeVisible();
    await page.mouse.move(dropX, y, { steps: 15 });
    await expect(page.locator(".board-list-placeholder")).toBeVisible();
  } finally {
    await page.mouse.up();
  }
}

// ---------------------------------------------------------------------------
// Shared rig for the "creator device, encrypted Realm" regression trio
// (description / synthesis / discussion comment). Each guards that a private
// Strand content path round-trips as an ENCRYPTED write on the SAME device that
// just created the Realm. The plaintext happy-paths above never arm the
// content-encryption floor (createRealm defaults encryption_profile to
// "none"), and encryption/key-backup.spec.ts A2 only reaches the encrypted
// kanban write on a RESTORED second device — never on the original creator
// device, which is the path this trio covers.
// ---------------------------------------------------------------------------

// The plaintext-vs-encrypted decision is client-side and the optimistic UI
// still renders typed text even when the server bounced the write, so any
// content_encryption_floor_violation on the wire is the source of truth.
function recordFloorViolations(page: Page): string[] {
  const hits: string[] = [];
  page.on("response", (response) => {
    if (
      !response.url().includes("/_arkret/self/events") ||
      response.request().method() !== "POST"
    ) {
      return;
    }
    void response
      .text()
      .then((body) => {
        if (body.includes("content_encryption_floor_violation")) {
          hits.push(`${response.status()} ${body.slice(0, 500)}`);
        }
      })
      .catch(() => {});
  });
  return hits;
}

async function waitForStrandProjection(
  request: APIRequestContext,
  token: string,
  realmId: string,
  strandId: string,
): Promise<void> {
  const url = `${colandBaseUrl()}/_arkret/self/realms/${encodeURIComponent(realmId)}/strands`;
  await expect
    .poll(
      async () => {
        const response = await request.get(url, {
          headers: authHeaders(token, "GET", url),
        });
        if (!response.ok()) return false;
        const body = (await response.json()) as {
          strands?: Array<{ strand_id?: string }>;
        };
        return (body.strands ?? []).some(
          (strand) => strand.strand_id === strandId,
        );
      },
      {
        message: `Strand ${strandId} reaches the ${realmId} projection`,
        timeout: 60_000,
        intervals: [100, 250, 500, 1_000],
      },
    )
    .toBe(true);
}

async function addCardThroughColumn(column: Locator, title: string) {
  const titleInput = column.getByRole("textbox", { name: "Card title", exact: true }).last();
  if (!(await titleInput.isVisible({ timeout: 250 }).catch(() => false))) {
    const addButton = column.locator(".add-card-button").last();
    await expect(addButton).toBeVisible({ timeout: 30_000 });
    await expect(addButton).toBeEnabled({ timeout: 30_000 });
    await addButton.click({ timeout: 5_000 }).catch(async (error) => {
      if (!(await titleInput.isVisible({ timeout: 500 }).catch(() => false))) {
        throw error;
      }
    });
  }
  await expect(titleInput).toBeVisible({ timeout: 30_000 });
  await titleInput.fill(title);
  const saveButton = column.locator(".save-card-button").last();
  await expect(saveButton).toBeEnabled({ timeout: 30_000 });
  await saveButton.click({ timeout: 10_000 });
}

async function buildEncryptedBoardAndCard(
  page: Page,
  realmId: string,
  stamp: number,
  cardTitle: string,
): Promise<void> {
  await page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
  await expect(page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
  await createAcceptedBoard(page, realmId, `Enc Board ${stamp}`, 45_000);
  await expect(page.locator(".board-first-list")).toContainText(/No lists yet/, {
    timeout: 45_000,
  });
  const columnName = `Todo-${stamp}`;
  await addBoardList(page, columnName);
  const column = page.locator(".kanban-column").filter({ hasText: columnName }).first();
  await expect(column.locator(".add-card-button")).toBeEnabled({ timeout: 45_000 });
  await addCardThroughColumn(column, cardTitle);
  await expect(column.locator(".kanban-card").filter({ hasText: cardTitle })).toBeVisible({
    timeout: 45_000,
  });
  await expect(column.locator(".kanban-card").filter({ hasText: cardTitle })).not.toHaveClass(/\bis-draft\b/, { timeout: 45_000 });
}

async function createSpaceApi(
  request: APIRequestContext,
  token: string,
  actorId: string,
  realmId: string,
  kind: "board" | "list",
  title: string,
  parentSpaceId?: string,
): Promise<string> {
  const createdAt = canonicalTimestamp();
  const envelope = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.space.create",
    createdAt,
    payload: {
      object: {
        schema: "ak.schema.space.v1",
        realm_id: realmId,
        kind,
        title,
        ...(parentSpaceId
          ? { parent_space_id: parentSpaceId, rank: "m" }
          : {}),
        created_by: accountActorId(actorId),
        created_at: createdAt,
      },
    },
  });
  await submitSignedEventApi(request, token, envelope, {
    context: `create ${kind} space ${title}`,
  });
  return sdkEventDerivedObjectId(envelope);
}

test.describe("kanban end-to-end", () => {
  test("alice opens kanban, adds 3 columns, adds 2 cards in Todo, archives Card A, restores it", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(360_000);
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(browser, request, "kanban-alice");
    if (!aliceFlow) {
      assertJointStackNotRequired("kanban end-to-end browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const cardA = `Card A ${stamp}`;
    const cardB = `Card B ${stamp}`;
    const boardTitle = `Sprint 23 ${stamp}`;

    try {
      // Create a Realm so the kanban view has a selected Realm context.
      const realmId = await alicePage.createRealm({
        title: `Kanban Realm ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      // Kanban scopes writes to the selected Realm; navigate with the explicit
      // realm_id so the route resolves to the freshly-created Realm (plain
      // `/kanban` falls back to the first preview, which on a fresh session
      // is the hardcoded demo Realm the test user is NOT a member of, and
      // every ak.strand.* event would 403 with capability_denied).
      await alicePage.page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
      await openNewBoard(alicePage.page);
      await alicePage.page
        .locator(".new-board-title-input input, .new-board-title-input textarea")
        .fill(boardTitle);
      await alicePage.page.locator(".create-board-space-button").click();
      await expect(alicePage.page.locator(".board-first-list")).toContainText(
        /No lists yet/,
        { timeout: 30_000 },
      );
      await stepShot(alicePage.page, testInfo, "A-kanban-open");

      // Add three columns (lists).
      for (const columnName of [`Todo-${stamp}`, `InProgress-${stamp}`, `Done-${stamp}`]) {
        await addBoardList(alicePage.page, columnName);
        await expect(
          alicePage.page.locator(".kanban-column").filter({ hasText: columnName }),
        ).toBeVisible({ timeout: 30_000 });
      }
      await stepShot(alicePage.page, testInfo, "B-three-columns");

      const todoColumn = alicePage.page
        .locator(".kanban-column")
        .filter({ hasText: `Todo-${stamp}` })
        .first();

      // Add two cards in Todo. Each "add-card-button" click reveals the
      // new-card-title-input; fill + save.
      for (const cardName of [cardA, cardB]) {
        await addCardThroughColumn(todoColumn, cardName);
        await expect(
          todoColumn.locator(".kanban-card").filter({ hasText: cardName }),
        ).toBeVisible({ timeout: 30_000 });
      }
      await stepShot(alicePage.page, testInfo, "C-two-cards");

      // Archive Card A → it should disappear from the active column.
      // The card-archive-button is hidden until the parent .board-card is
      // hovered, so hover the card first to make it actionable.
      const cardALocator = todoColumn
        .locator(".kanban-card")
        .filter({ hasText: cardA })
        .first();
      await expect(cardALocator).not.toHaveClass(/\bis-draft\b/, {
        timeout: 120_000,
      });
      await cardALocator.hover();
      const boardPath = new URL(alicePage.page.url()).pathname;
      await acceptBoardLifecycle(alicePage.page, "ak.strand.archive", () => cardALocator.locator(".card-archive-button").click());
      await expect(todoColumn.locator(".kanban-card").filter({ hasText: cardA })).toHaveCount(0, {
        timeout: 30_000,
      });
      // Browse the actual archive management surface after verifying the Board.
      await openArchivedBoardItems(alicePage.page, boardTitle);
      await expect(
        alicePage.page.locator(".kanban-archived-card-row").filter({ hasText: cardA }),
      ).toBeVisible({ timeout: 30_000 });
      await stepShot(alicePage.page, testInfo, "D-card-archived");

      // The archived state must come back from durable server data, rather
      // than only from the optimistic board projection in this page.
      await alicePage.page.goto(boardPath, { waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
      await expect(
        alicePage.page.locator(".kanban-card").filter({ hasText: cardA }),
      ).toHaveCount(0);
      await openArchivedBoardItems(alicePage.page, boardTitle);
      await expect(
        alicePage.page.locator(".kanban-archived-card-row").filter({ hasText: cardA }),
      ).toBeVisible({ timeout: 30_000 });

      // Restore Card A from archive — it should reappear on the board.
      const archivedRow = alicePage.page
        .locator(".kanban-archived-card-row")
        .filter({ hasText: cardA })
        .first();
      await acceptBoardLifecycle(alicePage.page, "ak.strand.restore", () => archivedRow.locator(".card-restore-button").click());
      await alicePage.page.goto(boardPath, { waitUntil: "domcontentloaded" });
      await expect(
        alicePage.page.locator(".kanban-card").filter({ hasText: cardA }),
      ).toBeVisible({ timeout: 30_000 });
      await stepShot(alicePage.page, testInfo, "E-card-restored");

      await alicePage.page.reload({ waitUntil: "domcontentloaded" });
      await expect(
        alicePage.page.locator(".kanban-card").filter({ hasText: cardA }),
      ).toBeVisible({ timeout: 120_000 });
      await openArchivedBoardItems(alicePage.page, boardTitle);
      await expect(
        alicePage.page.locator(".kanban-archived-card-row").filter({ hasText: cardA }),
      ).toHaveCount(0);
    } finally {
      await alicePage.close();
    }
  });

  test("two moves of one card commit in order and the later commit wins", async ({
    request,
  }) => {
    // Both later moves intentionally omit expected_position. The governor
    // serializes them on the same position created with the original card.
    const stamp = Date.now();
    const alice = uniqueUser("kanban-cas-alice");
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);

    const realmId = await createRealmApi(request, aliceToken, {
      title: `Kanban CAS ${stamp}`,
      ownerId: alice.id,
    });
    const { boardId: boardSpaceId, listId: todoListId, cardId } = await createBoardWithCard(
      request, aliceToken, alice.id, realmId, {
        boardTitle: `CAS Board ${stamp}`,
        listTitle: `CAS Todo ${stamp}`,
        cardTitle: `CAS Card ${stamp}`,
      },
    );
    const inProgressListId = await createSpaceApi(
      request,
      aliceToken,
      alice.id,
      realmId,
      "list",
      `CAS In Progress ${stamp}`,
      boardSpaceId,
    );
    const doneListId = await createSpaceApi(
      request,
      aliceToken,
      alice.id,
      realmId,
      "list",
      `CAS Done ${stamp}`,
      boardSpaceId,
    );

    const winnerMove = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.strand.move",
      payload: {
        strand_id: cardId,
        board_space_id: boardSpaceId,
        target_space_id: inProgressListId,
        rank: "m",
      },
    });
    const loserMove = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.strand.move",
      payload: {
        strand_id: cardId,
        board_space_id: boardSpaceId,
        target_space_id: doneListId,
        rank: "m",
      },
    });
    // Winner is accepted (submitSignedEventApi asserts 200/201).
    await submitSignedEventApi(request, aliceToken, winnerMove, {
      context: "concurrent move winner",
    });
    await createCardStrandApi(
      request,
      aliceToken,
      alice.id,
      realmId,
      { boardId: boardSpaceId, listId: todoListId, rank: "r008", cardTitle: `CAS frontier advance ${stamp}` },
    );

    // The second move of the same card is admitted too: nothing on the
    // envelope binds it to a state the first move invalidated.
    const later = await submitSignedEventApi(request, aliceToken, loserMove, {
      context: "concurrent move follower",
    });
    const laterCommit = later.commit as Record<string, unknown>;

    // Both moves sit in this Realm's own stream, and the follower is strictly
    // after the winner. That ordering — not a stamp the producer carried — is
    // what makes the outcome deterministic for every reader.
    const scan = await scanRealmStreamApi(request, aliceToken, realmId);
    const moves = scan.commits.filter(
      (_commit: Record<string, unknown>, index: number) =>
        scan.eventSlots[index]?.kind === "ak.strand.move",
    );
    expect(moves.length, "both moves were committed").toBe(2);
    expect(
      Number(moves[1]!.stream_position) > Number(moves[0]!.stream_position),
      "the follower commit is strictly after the winner",
    ).toBe(true);
    expect(
      laterCommit.commit_id,
      "the follower is the last committed move",
    ).toBe(moves[1]!.commit_id);
    expect(
      moves[1]!.stream_ref,
      "both moves stay in the one Realm stream",
    ).toEqual({ kind: "realm", realm_id: realmId });
  });

  test("cross-realm contains relation rejected with reason=cross_realm_structural_relation", async ({
    request,
  }) => {
    // spec: models/relation.md §4 — structural relations (contains /
    // belongs_to) MUST NOT cross Realm boundaries. coland resolves both
    // endpoints' home Realms (apply_relations.rs check_relation_cross_realm →
    // SDK validate_structural_relation_same_realm) and rejects a contains
    // edge whose endpoints live in different Realms with
    // cross_realm_structural_relation. A Strand→Strand contains stays a
    // directly-writable weak relation, so a Strand from_ref (not a ak:space:
    // from_ref, which is the derived Board/List containment) reaches this
    // check instead of relation_kind_contains_derived.
    const stamp = Date.now();
    const alice = uniqueUser("kanban-crossrealm-alice");
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);

    const realmA = await createRealmApi(request, aliceToken, {
      title: `Kanban Realm A ${stamp}`,
      ownerId: alice.id,
    });
    const realmB = await createRealmApi(request, aliceToken, {
      title: `Kanban Realm B ${stamp}`,
      ownerId: alice.id,
    });
    const { cardId: cardInA } = await createBoardWithCard(
      request, aliceToken, alice.id, realmA, {
        boardTitle: `Card in A board ${stamp}`,
        listTitle: `Card in A list ${stamp}`,
        cardTitle: `Card in A ${stamp}`,
      },
    );
    const { cardId: cardInB } = await createBoardWithCard(
      request, aliceToken, alice.id, realmB, {
        boardTitle: `Card in B board ${stamp}`,
        listTitle: `Card in B list ${stamp}`,
        cardTitle: `Card in B ${stamp}`,
      },
    );
    // Admission resolves endpoint home Realms from the accepted projection.
    // Observe both create Events before submitting the negative relation so
    // this test cannot accidentally exercise out-of-order replication
    // tolerance for an endpoint that has not materialized yet.
    await Promise.all([
      waitForStrandProjection(request, aliceToken, realmA, cardInA),
      waitForStrandProjection(request, aliceToken, realmB, cardInB),
    ]);

    // contains edge in realm A pointing at a Card that lives in realm B.
    const crossRealm = signedEventEnvelope({
      actorId: alice.id,
      realmId: realmA,
      kind: "ak.relation.create",
      payload: relationCreatePayload({
        relationKind: "contains",
        fromRef: cardInA,
        toRef: cardInB,
      }),
    });
    const response = await request.post(
      `${colandBaseUrl()}/_arkret/self/events`,
      {
        headers: {
          ...authHeaders(aliceToken, "POST", `${colandBaseUrl()}/_arkret/self/events`),
          "content-type": "application/json",
        },
        data: canonicalJson({ event: crossRealm }),
      },
    );
    const responseBody = await response.json();
    // relation.md §4 fixes this as failed_precondition. The canonical HTTP
    // error-code-registry.json binds failed_precondition to HTTP 409. The
    // cross-Realm discriminator is carried as its reason_code; 412 is reserved
    // for HTTP/CBS precondition failures.
    expect(response.status(), JSON.stringify(responseBody)).toBe(409);
    expect(wireErrCode(responseBody), JSON.stringify(responseBody)).toBe(
      "failed_precondition",
    );
    const reason =
      responseBody.reason_code ?? responseBody.details?.reason_code ??
      responseBody.rejections?.[0]?.reason_code;
    expect(reason, JSON.stringify(responseBody)).toBe(
      "cross_realm_structural_relation",
    );
  });

  test("commenting on an archived strand is rejected by reducer (no writes on archived Strand)", async ({
    request,
  }) => {
    // spec: common-fields.md §5.1 — writes on a non-active object MUST fail
    // with strand_not_active. Posting into a Card's discussion track after it
    // is archived is a track mutation (ak.strand.tracks.update); coland gates
    // it on the parent Strand lifecycle in apply_objects/strand.rs
    // (check_strand_tracks_transition admission preflight + apply_strand_track_touch
    // reducer defence-in-depth), both returning strand_not_active.
    const stamp = Date.now();
    const alice = uniqueUser("kanban-archived-alice");
    await ensureRegistered(request, alice);
    const aliceToken = await issueUserSession(request, alice);

    const realmId = await createRealmApi(request, aliceToken, {
      title: `Kanban Archived ${stamp}`,
      ownerId: alice.id,
    });
    const { cardId, cardCommitId } = await createBoardWithCard(
      request, aliceToken, alice.id, realmId, {
        boardTitle: `Archived Card board ${stamp}`,
        listTitle: `Archived Card list ${stamp}`,
        cardTitle: `Archived Card ${stamp}`,
      },
    );

    // Archive the Card (ak.strand.archive, strand_id + expected_commit_id).
    // Accepted: the strand is Active before this transition.
    const archived = await submitSignedEventApi(
      request,
      aliceToken,
      signedEventEnvelope({
        actorId: alice.id,
        realmId,
        kind: "ak.strand.archive",
        payload: { strand_id: cardId, expected_commit_id: cardCommitId },
      }),
      { context: "archive card strand" },
    );
    const archivedCommitId = String(
      (archived.commit as Record<string, unknown>)?.commit_id ?? cardCommitId,
    );

    // Post into the archived Card's discussion track → strand_not_active.
    const trackWrite = signedEventEnvelope({
      actorId: alice.id,
      realmId,
      kind: "ak.strand.tracks.update",
      payload: {
        strand_id: cardId,
        expected_commit_id: archivedCommitId,
        patch: {
          "tracks.discussion.enabled": { $op: "set", value: true },
        },
      } satisfies StrandTracksUpdatePayload,
    });
    const response = await request.post(
      `${colandBaseUrl()}/_arkret/self/events`,
      {
        headers: {
          ...authHeaders(aliceToken, "POST", `${colandBaseUrl()}/_arkret/self/events`),
          "content-type": "application/json",
        },
        data: canonicalJson({ event: trackWrite }),
      },
    );
    const responseBody = await response.json();
    expect(response.status(), JSON.stringify(responseBody)).toBe(409);
    expect(wireErrCode(responseBody), JSON.stringify(responseBody)).toBe(
      "failed_precondition",
    );
    expect(
      responseBody.reason_code ?? responseBody.details?.reason_code,
      JSON.stringify(responseBody),
    ).toBe("strand_not_active");
  });

  test("column drag handles expose stable targets and reorder columns locally", async ({
    browser,
    request,
  }, testInfo) => {
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(
      browser,
      request,
      `kanban-column-drag-alice-${stamp}`,
    );
    if (!aliceFlow) {
      assertJointStackNotRequired("kanban column drag browser login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const first = `First-${stamp}`;
    const second = `Second-${stamp}`;
    const third = `Third-${stamp}`;

    try {
      const realmId = await alicePage.createRealm({
        title: `Kanban Column Drag ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
      });
      await alicePage.page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
      await openNewBoard(alicePage.page);
      await alicePage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(`Column Drag ${stamp}`);
      await alicePage.page.locator(".create-board-space-button").click();
      await expect(alicePage.page.locator(".board-first-list")).toContainText(/No lists yet/, {
        timeout: 30_000,
      });

      for (const columnName of [first, second, third]) {
        await addBoardList(alicePage.page, columnName);
        await expect(alicePage.page.locator(".kanban-column").filter({ hasText: columnName }).locator(".add-card-button")).toBeEnabled({ timeout: 30_000 });
      }

      const firstColumn = alicePage.page.locator(".kanban-column").filter({ hasText: first });
      const thirdColumn = alicePage.page.locator(".kanban-column").filter({ hasText: third });
      await expect(firstColumn.locator(".board-column-title")).toHaveCount(1);
      await expect(thirdColumn.locator(".board-column-head")).toBeVisible();
      await expect(thirdColumn.locator(".board-column-head")).toBeEnabled({ timeout: 45_000 });

      await dragListBefore(alicePage.page, thirdColumn, firstColumn);
      await stepShot(alicePage.page, testInfo, "column-handles-reordered");

      await expect(alicePage.page.locator(".kanban-column-title")).toHaveText(
        [third, first, second],
        { timeout: 30_000 },
      );
    } finally {
      await alicePage.close();
    }
  });

  test("reordering lists persists canonical Space ranks", async ({
    browser,
    request,
  }, testInfo) => {
    // spec: realm-and-space.md Space-container rank projection basis
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(browser, request, "kanban-order-alice", {
      prepareMlsDevice: false,
    });
    if (!aliceFlow) {
      assertJointStackNotRequired("kanban order DPoP login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const first = `First-${stamp}`;
    const second = `Second-${stamp}`;
    const third = `Third-${stamp}`;

    try {
      const realmId = await alicePage.createRealm({
        title: `Kanban Order ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        mlsActivated: false,
      });
      await alicePage.page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });
      await openNewBoard(alicePage.page);
      await alicePage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(`Order Board ${stamp}`);
      await alicePage.page.locator(".create-board-space-button").click();
      await expect(alicePage.page.locator(".board-first-list")).toContainText(/No lists yet/, {
        timeout: 30_000,
      });
      await expect
        .poll(() => alicePage.page.url(), { timeout: 30_000 })
        .toContain("/board/ak:space:");
      const boardId = decodeURIComponent(
        new URL(alicePage.page.url()).pathname.split("/board/")[1]?.split("/")[0] ?? "",
      );
      expect(boardId).toMatch(/^ak:space:/);

      for (const columnName of [first, second, third]) {
        await addBoardList(alicePage.page, columnName);
        await expect(alicePage.page.locator(".kanban-column").filter({ hasText: columnName }).locator(".add-card-button")).toBeEnabled({ timeout: 30_000 });
      }

      const firstColumn = alicePage.page.locator(".kanban-column").filter({ hasText: first });
      const thirdColumn = alicePage.page.locator(".kanban-column").filter({ hasText: third });
      await expect(thirdColumn.locator(".board-column-head")).toBeEnabled({ timeout: 45_000 });
      await dragListBefore(alicePage.page, thirdColumn, firstColumn);
      await stepShot(alicePage.page, testInfo, "columns-reordered");

      await expect(alicePage.page.locator(".kanban-column-title")).toHaveText(
        [third, first, second], { timeout: 30_000 },
      );
      const spacesUrl = `${colandBaseUrl()}/_arkret/self/realms/${encodeURIComponent(realmId)}/spaces`;
      await expect.poll(async () => {
        const response = await request.get(spacesUrl, {
          headers: {
            ...selfPathHeadersForDpopSession(aliceFlow.session, "GET", spacesUrl),
          },
        });
        expect(response.status()).toBe(200);
        const body = await response.json() as {
          has_more: boolean;
          spaces: Array<{ title: string; parent_space_id?: string; rank?: string; state: string }>;
        };
        expect(body.has_more).toBe(false);
        return body.spaces
          .filter((space) => space.parent_space_id === boardId && space.state === "active")
          .sort((a, b) => (a.rank ?? "") < (b.rank ?? "") ? -1 : (a.rank ?? "") > (b.rank ?? "") ? 1 : 0)
          .map((space) => space.title);
      }, { timeout: 30_000 }).toEqual([third, first, second]);
      await alicePage.page.reload({ waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-column-title")).toHaveText(
        [third, first, second], { timeout: 60_000 },
      );
    } finally {
      await alicePage.close();
    }
  });

  // Regression: creator-device "add description on a fresh encrypted Realm".
  //
  // The happy-path kanban tests above build PLAINTEXT Realms — createRealm
  // leaves encryption_profile unset, which defaults to "none" (see
  // helpers/users.ts + coland-api.ts), so coland's content-encryption floor
  // (operations.rs validate_content_encryption_floor) is never armed and the
  // card detail only ever carries a `title`, never a private `body`. The
  // inkson setup wizard, however, defaults new Realms to `mls_rfc9420` (the
  // "Encrypted" badge). Adding a Strand description writes the private `body`
  // patch path, so on an encrypted Realm the client MUST encrypt it before
  // submit; if it ships plaintext, coland rejects the ak.strand.update with 412
  // `content_encryption_floor_violation` (exactly the failure reported from
  // the UI). encryption/key-backup.spec.ts A2 exercises this only on a
  // RESTORED second device — never on the original creator device, which is
  // the path this guards.
  test("alice adds a strand description on a freshly-created MLS-encrypted realm; coland accepts the encrypted ak.strand.update (no content_encryption_floor_violation)", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(180_000);
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(browser, request, "kanban-enc-desc-alice");
    if (!aliceFlow) {
      assertJointStackNotRequired("encrypted kanban description DPoP login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const cardTitle = `Encrypted Card ${stamp}`;
    const description = `Encrypted description body ${stamp}`;

    // The plaintext-vs-encrypted decision is client-side, and on the buggy
    // path the optimistic UI still renders the typed text even though the
    // server bounced the write — so the network verdict, not the rendered
    // DOM, is the source of truth. Record any events submit that coland
    // rejects with the content-encryption floor reason.
    const floorViolations: string[] = [];
    alicePage.page.on("response", (response) => {
      if (
        !response.url().includes("/_arkret/self/events") ||
        response.request().method() !== "POST"
      ) {
        return;
      }
      void response
        .text()
        .then((body) => {
          if (body.includes("content_encryption_floor_violation")) {
            floorViolations.push(`${response.status()} ${body.slice(0, 500)}`);
          }
        })
        .catch(() => {});
    });

    try {
      // Encrypted Realm — mirrors the inkson setup-wizard default. This is the
      // single line that distinguishes this case from the plaintext happy
      // paths above and arms the content-encryption floor.
      const realmId = await alicePage.createRealm({
        title: `Encrypted Kanban ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });

      await alicePage.page.goto(`/kanban/${realmId}`, { waitUntil: "domcontentloaded" });
      await expect(alicePage.page.locator(".kanban-panel")).toBeVisible({ timeout: 120_000 });

      // Board + one column + one card (title only).
      await openNewBoard(alicePage.page);
      await alicePage.page.locator(".new-board-title-input input, .new-board-title-input textarea").fill(`Enc Board ${stamp}`);
      await alicePage.page.locator(".create-board-space-button").click();
      await expect(alicePage.page.locator(".board-first-list")).toContainText(/No lists yet/, {
        timeout: 45_000,
      });

      const todoColumnName = `Todo-${stamp}`;
      await addBoardList(alicePage.page, todoColumnName);
      const todoColumn = alicePage.page
        .locator(".kanban-column")
        .filter({ hasText: todoColumnName })
        .first();
      await expect(todoColumn).toBeVisible({ timeout: 45_000 });

      await todoColumn.locator(".add-card-button").click();
      await todoColumn.locator(".new-card-title-input").fill(cardTitle);
      await todoColumn.locator(".save-card-button").click();
      const cardLocator = todoColumn
        .locator(".kanban-card")
        .filter({ hasText: cardTitle })
        .first();
      await expect(cardLocator).toBeVisible({ timeout: 45_000 });
      await expect(cardLocator).not.toHaveClass(/\bis-draft\b/, { timeout: 45_000 });
      await stepShot(alicePage.page, testInfo, "A-encrypted-card-created");

      // Open the card → Description tab → add a description through the UI.
      // The Description editor binds to the Strand's private `body` field, which
      // is exactly what the content-encryption floor inspects.
      await cardLocator.click();
      await expect(alicePage.page.locator(".card-detail-modal")).toBeVisible({ timeout: 45_000 });
      await alicePage.page.locator(".card-detail-tab-description").click();
      await alicePage.page.locator(".card-detail-edit-description-button").click();

      await fillCardNarrative(alicePage.page, "Description", description);

      // The encrypted ak.strand.update submit must reach coland and be accepted,
      // not bounced by the content-encryption floor.
      const terminal = exactEventResponse();
      const strandUpdate = alicePage.page.waitForResponse(
        (response) =>
          response.url().includes("/_arkret/self/events") &&
          response.request().method() === "POST" &&
          decodeIngressEvents(response.request().postData()).some(event =>
            event.kind === "ak.strand.update" && eventIsInRealm(event, realmId)) && terminal(response),
        { timeout: 60_000 },
      );
      await alicePage.page.locator(".card-detail-save-button").click();

      const response = await strandUpdate;
      const responseBody = await response.text();
      expect(
        responseBody.includes("content_encryption_floor_violation"),
        `ak.strand.update for the description hit the content-encryption floor — the client shipped plaintext body to an encrypted Realm: ${response.status()} ${responseBody.slice(0, 500)}`,
      ).toBe(false);
      expect(
        response.status(),
        `ak.strand.update should be accepted; body=${responseBody.slice(0, 500)}`,
      ).toBeLessThan(400);
      // Prove the write was actually ENCRYPTED, not a false-green on a
      // plaintext realm: the private description must not appear verbatim in
      // the submitted payload (it should be an MLS encrypted envelope).
      expect(
        (response.request().postData() ?? "").includes(description),
        `description leaked as plaintext into the ak.strand.update body — the realm was not actually encrypted or the client skipped MLS encryption`,
      ).toBe(false);

      // UI corroboration: the description renders and no encrypted-write error
      // surfaces anywhere in the detail panel.
      await expect(alicePage.page.locator(".card-description-panel")).toContainText(description, {
        timeout: 120_000,
      });
      await expect(
        alicePage.page.getByText(/content_encryption_floor_violation|blocks plaintext/i),
      ).toHaveCount(0);
      expect(floorViolations, floorViolations.join("\n")).toEqual([]);
      await stepShot(alicePage.page, testInfo, "B-encrypted-description-saved");
    } finally {
      await alicePage.close();
    }
  });

  // Regression: encrypted Strand SYNTHESIS on the creator device. `synthesis` is
  // a distinct private content path from `body` (see coland operations.rs
  // strand_operation_carries_plaintext_private_content / inkson
  // KANBAN_PRIVATE_STRAND_PATCH_PATHS) and rides its own client encryption +
  // commit code path, so it needs its own guard.
  test("alice adds a strand synthesis on a freshly-created MLS-encrypted realm; coland accepts the encrypted ak.strand.update", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(180_000);
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(browser, request, "kanban-enc-synth-alice");
    if (!aliceFlow) {
      assertJointStackNotRequired("encrypted kanban synthesis DPoP login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const cardTitle = `Synthesis Card ${stamp}`;
    const synthesis = `Encrypted synthesis note ${stamp}`;
    const floorViolations = recordFloorViolations(alicePage.page);

    try {
      const realmId = await alicePage.createRealm({
        title: `Encrypted Kanban Synthesis ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });
      // The first MLS checkpoint can start the account backup ceremony.
      // Finish it in the creating session before the Board deep link reloads it.
      const recoveryKey = aliceFlow.session.recoveryKey;
      if (!recoveryKey) throw new Error("Encrypted synthesis needs the creator's confirmed recovery key");
      await alicePage.completeMlsAccountRecoveryIfPrompted(recoveryKey);
      await buildEncryptedBoardAndCard(alicePage.page, realmId, stamp, cardTitle);

      await alicePage.page
        .locator(".kanban-card")
        .filter({ hasText: cardTitle })
        .first()
        .click();
      await expect(alicePage.page.locator(".card-detail-modal")).toBeVisible({ timeout: 45_000 });
      await alicePage.page.locator(".card-detail-tab-synthesis").click();
      await alicePage.page.locator(".card-detail-new-synthesis-button").click();
      await fillCardNarrative(alicePage.page, "Synthesis", synthesis);

      const terminal = exactEventResponse();
      const strandUpdate = alicePage.page.waitForResponse(
        (response) =>
          response.url().includes("/_arkret/self/events") &&
          response.request().method() === "POST" &&
          decodeIngressEvents(response.request().postData()).some(event =>
            event.kind === "ak.strand.update" && eventIsInRealm(event, realmId)) && terminal(response),
        { timeout: 60_000 },
      );
      await alicePage.page.locator(".card-detail-save-button").click();

      const response = await strandUpdate;
      const responseBody = await response.text();
      expect(
        responseBody.includes("content_encryption_floor_violation"),
        `synthesis ak.strand.update hit the content-encryption floor — client shipped plaintext synthesis: ${response.status()} ${responseBody.slice(0, 500)}`,
      ).toBe(false);
      expect(
        response.status(),
        `synthesis ak.strand.update should be accepted; body=${responseBody.slice(0, 500)}`,
      ).toBeLessThan(400);
      expect(
        (response.request().postData() ?? "").includes(synthesis),
        `synthesis leaked as plaintext into the ak.strand.update body — realm not actually encrypted or client skipped MLS encryption`,
      ).toBe(false);

      await expect(alicePage.page.locator(".card-synthesis-panel")).toContainText(synthesis, {
        timeout: 120_000,
      });
      expect(floorViolations, floorViolations.join("\n")).toEqual([]);
      await stepShot(alicePage.page, testInfo, "encrypted-synthesis-saved");
    } finally {
      await alicePage.close();
    }
  });

  // Regression: encrypted Strand DISCUSSION comment on the creator device.
  //
  // Historical regression: this path used to submit plaintext ak.message.create
  // envelopes from the discussion composer. The client now routes chat sends
  // through secure_send and SDK encrypted-envelope construction; this test pins
  // that coland accepts the encrypted event and that plaintext does not appear
  // in the submitted request body.
  test("alice posts a strand discussion comment on a freshly-created MLS-encrypted realm; coland accepts the encrypted ak.message.create", async ({
    browser,
    request,
  }, testInfo) => {
    test.setTimeout(180_000);
    const stamp = Date.now();
    const aliceFlow = await openDpopUserPage(browser, request, "kanban-enc-disc-alice");
    if (!aliceFlow) {
      assertJointStackNotRequired("encrypted kanban discussion DPoP login");
      test.skip(true, "coauth DPoP session-grant login is unavailable");
      return;
    }
    const alicePage = aliceFlow.page;

    const cardTitle = `Discussion Card ${stamp}`;
    const comment = `Encrypted discussion comment ${stamp}`;
    const floorViolations = recordFloorViolations(alicePage.page);

    try {
      const realmId = await alicePage.createRealm({
        title: `Encrypted Kanban Discussion ${stamp}`,
        discoverability: "listed",
        joinRule: "invite",
        historyAccess: "since_join",
        mlsActivated: true,
      });
      await alicePage.completeMlsAccountRecoveryIfPrompted(aliceFlow.session.recoveryKey!);
      await buildEncryptedBoardAndCard(alicePage.page, realmId, stamp, cardTitle);

      await alicePage.page
        .locator(".kanban-card")
        .filter({ hasText: cardTitle })
        .first()
        .click();
      await expect(alicePage.page.locator(".card-detail-modal")).toBeVisible({ timeout: 45_000 });
      await alicePage.page.locator(".card-detail-tab-discussion").click();
      await expect(alicePage.page.locator(".chat-panel")).toBeVisible({ timeout: 45_000 });

      await alicePage.page.locator(".chat-input").fill(comment);
      await expect(alicePage.page.locator(".send-chat-button")).toBeEnabled({ timeout: 90_000 });
      const discussion = alicePage.page.locator(".card-detail-modal .chat-panel");
      const originalDocument = await alicePage.page.evaluateHandle(() => document);

      const messageCreate = alicePage.page.waitForResponse(response =>
        response.request().method() === "POST" && new URL(response.url()).pathname === "/_arkret/self/events"
        && decodeIngressEvents(response.request().postData()).some(event =>
          event.kind === "ak.message.create" && eventIsInRealm(event, realmId)), { timeout: 60_000 });
      const [response] = await Promise.all([messageCreate, discussion.locator(".send-chat-button").click()]);
      const original = decodeIngressEvents(response.request().postData()).find(event =>
        event.kind === "ak.message.create" && eventIsInRealm(event, realmId))!;
      expect(response.ok()).toBe(true);
      expect(original.event_id).toBeTruthy();
      expect(original.payload?.encrypted_content).toBeTruthy();
      expect(response.request().postData()).not.toContain(comment);
      const outcome = await response.json();
      expect(outcome.status).toBe("committed");
      assertAuthoritySubmitOutcome(outcome, original, "encrypted card discussion");
      const evidence = testInfo.outputPath("card-discussion-commit.json");
      await writeFile(evidence, JSON.stringify({ event_id: original.event_id, commit_id: outcome.commit.commit_id }));
      await testInfo.attach("card-discussion-commit", { path: evidence, contentType: "application/json" });

      await expect.poll(async () => {
        const diagnostic = await readOrdinaryHistoryDiagnostic(alicePage.page, realmId, original.event_id);
        return diagnostic.exact_committed_count;
      }, { timeout: 120_000, message: "install the verified commit for the submitted message" }).toBe(1);
      const row = discussion.locator(".chat-message").filter({ hasText: comment });
      await revealTimelineEvent(alicePage.page, row, 30_000, discussion.locator(".message-list"));
      await expectPlaintextMessage(row);
      expect(await originalDocument.evaluate(original => original === document)).toBe(true);
      expect(floorViolations, floorViolations.join("\n")).toEqual([]);
      await stepShot(alicePage.page, testInfo, "encrypted-discussion-comment");
    } finally {
      await alicePage.close();
    }
  });
});
