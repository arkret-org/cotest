import { expect, type APIRequestContext } from "@playwright/test";
import { accountActorId, readCommitStreamHeadApi, retypeEventDerivedId, scanRealmStreamApi, signedEventEnvelopes, submitSignedEventApi } from "./coland-api";
import type { DpopUserSession } from "./users";

// Keep the inventory size independent of the number of real history commits.
// Inkson authors the encrypted Card after the discussion Strands' history.
export async function seedKanbanHistory(
  request: APIRequestContext,
  session: DpopUserSession,
  realmId: string,
) {
  const eventIds = new Set<string>();
  const commitIds = new Set<string>();
  let previousCommitId: string | undefined;
  let lastPosition = -1;
  let previousTimestamp = Date.now() - 1;
  let submitted = 0;
  const signingBatches: Array<{ count: number; elapsedMs: number }> = [];
  const receiptMs: number[] = [];
  const seedStrands: Array<{ strandId: string; commitId: string; archived: boolean }> = [];
  const SEED_POOL_SIZE = 16;
  while (submitted < 501) {
    // Use elapsed milliseconds for distinct Event timestamps. The first batch
    // creates independent seed Strands; later batches toggle each seed Strand's
    // lifecycle using its own accepted expected_commit_id.
    const now = Date.now();
    const creatingSeeds = seedStrands.length < SEED_POOL_SIZE;
    const maxBatch = creatingSeeds ? SEED_POOL_SIZE - seedStrands.length : seedStrands.length;
    const size = Math.min(maxBatch, 501 - submitted, Math.max(1, now - previousTimestamp));
    const firstTimestamp = Math.max(previousTimestamp + 1, now - size + 1);
    const drafts = Array.from({ length: size }, (_, index) => {
      const createdAt = new Date(firstTimestamp + index).toISOString();
      if (!creatingSeeds) {
        const target = seedStrands[index]!;
        const kind: "ak.strand.archive" | "ak.strand.restore" = target.archived
          ? "ak.strand.restore" : "ak.strand.archive";
        return {
          actorId: session.user.id,
          realmId,
          kind,
          createdAt,
          payload: { strand_id: target.strandId, expected_commit_id: target.commitId },
        };
      }
      return { actorId: session.user.id, realmId, kind: "ak.strand.create" as const, createdAt,
        payload: { object: { schema: "ak.schema.strand.v1", realm_id: realmId,
          tracks: { discussion: { enabled: true, primary: true, profile: "discussion" } },
          created_by: accountActorId(session.user.id), created_at: createdAt } },
      };
    });
    previousTimestamp = firstTimestamp + size - 1;
    const signingStarted = performance.now();
    const signed = signedEventEnvelopes(drafts);
    signingBatches.push({ count: signed.length, elapsedMs: performance.now() - signingStarted });
    // The Strand revisions are independent, but all admissions share one Realm
    // stream head. Keep the requests serial and check the actual accepted order.
    for (const [index, event] of signed.entries()) {
      const context = `history commit ${submitted + 1}/501`;
      const draft = drafts[index]!;
      if (!/^ak:event:[A-Za-z0-9_-]{44}$/.test(event.event_id) || eventIds.has(event.event_id)
          || event.kind !== draft.kind || event.created_at !== draft.createdAt
          || event.scope_ref.kind !== "realm" || event.scope_ref.realm_id !== realmId) {
        throw new Error(`${context}: repeated or mismatched signed Event`);
      }
      if (!creatingSeeds) {
        const target = seedStrands[index]!;
        if (event.payload.strand_id !== target.strandId || event.payload.expected_commit_id !== target.commitId) {
          throw new Error(`${context}: signed transition does not match its Strand revision`);
        }
      }
      const submittedAt = performance.now();
      const outcome = await submitSignedEventApi(request, session.grantJwt, event, { context });
      receiptMs.push(performance.now() - submittedAt);
      const commit = outcome.commit as Record<string, unknown>;
      const position = commit.stream_position;
      const commitId = commit.commit_id;
      if (typeof position !== "number" || !Number.isSafeInteger(position) || position <= lastPosition) {
        throw new Error(`${context}: expected an advancing Realm stream position`);
      }
      if (typeof commitId !== "string" || !/^ak:stream_commit:[A-Za-z0-9_-]{44}$/.test(commitId)
          || commitIds.has(commitId)) {
        throw new Error(`${context}: invalid or repeated StreamCommit`);
      }
      // Other writers may commit between seeds. Only adjacent receipts prove a direct link.
      if (previousCommitId && position === lastPosition + 1 && commit.previous_commit_id !== previousCommitId) {
        throw new Error(`${context}: adjacent StreamCommit has the wrong predecessor`);
      }
      commitIds.add(commitId);
      previousCommitId = commitId;
      lastPosition = position;
      if (creatingSeeds) {
        seedStrands.push({
          strandId: retypeEventDerivedId(event.event_id, "strand"),
          commitId,
          archived: false,
        });
      } else {
        const target = seedStrands[index]!;
        target.commitId = commitId;
        target.archived = !target.archived;
      }
      submitted++;
      eventIds.add(event.event_id);
      if (submitted % 100 === 0 || submitted === 501) {
        console.info(`Kanban history seed accepted ${eventIds.size}/501 Events`);
      }
    }
  }
  expect(eventIds.size).toBe(501);
  return { inserted_events: eventIds.size, last_seed_position: lastPosition, signingBatches, receiptMs };
}

export async function proveKanbanHistoryTail(
  request: APIRequestContext,
  session: DpopUserSession,
  realmId: string,
  latestCardEventId: string,
  preJoinCreate?: { eventId: string; streamPosition: number },
) {
  const head = await readCommitStreamHeadApi(request, session.grantJwt, realmId);
  if (!head) throw new Error("Expected an accepted Realm stream head before scanning for the Card");
  const first = await scanRealmStreamApi(request, session.grantJwt, realmId, { limit: 500 });
  expect(first.commits).toHaveLength(500);
  expect(first.truncated).toBe(true);
  expect(first.events.some(event => event?.event_id === latestCardEventId)).toBe(false);
  const afterPosition = Number(first.commits.at(-1)!.stream_position);
  expect(Number.isSafeInteger(afterPosition)).toBe(true);
  if (preJoinCreate) {
    expect(preJoinCreate.streamPosition).toBeLessThan(afterPosition);
    expect(first.events.some(event => event?.event_id === preJoinCreate.eventId)).toBe(false);
  }
  let cursor = afterPosition;
  let tailCommits = 0;
  for (;;) {
    const tail = await scanRealmStreamApi(request, session.grantJwt, realmId,
      { limit: 500, afterPosition: cursor });
    for (const commit of tail.commits) {
      const position = Number(commit.stream_position);
      expect(position).toBeGreaterThan(cursor);
      cursor = position;
    }
    tailCommits += tail.commits.length;
    if (preJoinCreate) {
      expect(tail.events.some(event => event?.event_id === preJoinCreate.eventId)).toBe(false);
    }
    if (tail.events.some(event => event?.event_id === latestCardEventId)) {
      return { first_page_commits: first.commits.length, first_page_truncated: true,
        next_page_after_position: afterPosition, tail_commits: tailCommits,
        latest_card_event_id: latestCardEventId, latest_card_is_after_first_page: true,
        pre_join_create_not_disclosed: preJoinCreate ? true : null };
    }
    expect(tail.truncated && tail.commits.length > 0 && cursor < head.stream_position,
      "registered scan reached the recorded head before the accepted Card").toBe(true);
  }
}
