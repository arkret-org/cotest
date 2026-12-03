import { expect, type APIRequestContext } from "@playwright/test";
import { accountActorId, readCommitStreamHeadApi, retypeEventDerivedId, scanRealmStreamApi, signedEventEnvelopes, submitSignedEventApi } from "./coland-api";
import type { DpopUserSession } from "./users";

// Keep the inventory size independent of the number of real history commits.
// Inkson authors the encrypted Card after this discussion Strand's history.
export async function seedKanbanHistory(
  request: APIRequestContext,
  session: DpopUserSession,
  realmId: string,
) {
  const eventIds = new Set<string>();
  let lastPosition = -1;
  let previousTimestamp = Date.now() - 1;
  let submitted = 0;
  let seedStrand: string | undefined;
  while (submitted < 501) {
    // Use elapsed milliseconds for distinct Event timestamps. The first batch
    // can be a singleton; later batches amortize native signer startup.
    const now = Date.now();
    const size = seedStrand ? Math.min(16, 501 - submitted, Math.max(1, now - previousTimestamp)) : 1;
    const firstTimestamp = Math.max(previousTimestamp + 1, now - size + 1);
    const drafts = Array.from({ length: size }, (_, index) => {
      const createdAt = new Date(firstTimestamp + index).toISOString();
      if (seedStrand) {
        const kind: "ak.strand.archive" | "ak.strand.restore" = (submitted + index) % 2 === 1
          ? "ak.strand.archive" : "ak.strand.restore";
        return { actorId: session.user.id, realmId, kind, createdAt, payload: { target_ref: seedStrand } };
      }
      return { actorId: session.user.id, realmId, kind: "ak.strand.create" as const, createdAt,
        payload: { object: { schema: "ak.schema.strand.v1", realm_id: realmId,
          tracks: { discussion: { enabled: true, is_primary: true, profile: "discussion" } },
          created_by: accountActorId(session.user.id), created_at: createdAt } },
      };
    });
    previousTimestamp = firstTimestamp + size - 1;
    for (const event of signedEventEnvelopes(drafts)) {
      const outcome = await submitSignedEventApi(request, session.grantJwt, event,
        { context: `history commit ${submitted + 1}/501` });
      const commit = outcome.commit as Record<string, unknown>;
      const position = Number(commit.stream_position);
      expect(position).toBeGreaterThan(lastPosition);
      lastPosition = position;
      if (!seedStrand) seedStrand = retypeEventDerivedId(String(event.event_id), "strand");
      submitted++;
      eventIds.add(String(event.event_id));
      if (submitted % 100 === 0 || submitted === 501) {
        console.info(`Kanban history seed accepted ${eventIds.size}/501 Events`);
      }
    }
  }
  expect(eventIds.size).toBe(501);
  return { inserted_events: eventIds.size, last_seed_position: lastPosition };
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
