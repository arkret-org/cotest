import type { APIRequestContext } from "@playwright/test";
import {
  accountActorId,
  canonicalTimestamp,
  sdkEventDerivedObjectId,
  signedEventEnvelope,
  submitSignedEventApi,
} from "./coland-api";

export function kanbanCardTracks() {
  return {
    synthesis: { primary: true, profile: "kanban_card" },
    discussion: { profile: "discussion" },
  };
}

// The create Event supplies the Strand ID and commits its initial board position.
export async function createCardStrandApi(
  request: APIRequestContext,
  token: string,
  actorId: string,
  realmId: string,
  opts: { boardId: string; listId: string; rank: string; cardTitle: string; dueDate?: string },
): Promise<string> {
  const createdAt = canonicalTimestamp();
  const card = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.strand.create",
    createdAt,
    payload: {
      object: {
        schema: "ak.schema.strand.v1",
        realm_id: realmId,
        metadata: {
          title: opts.cardTitle,
          fields: { strand_kind: "card", ...(opts.dueDate ? { due_date: opts.dueDate } : {}) },
        },
        tracks: kanbanCardTracks(),
        created_by: accountActorId(actorId),
        created_at: createdAt,
      },
      initial_placement: {
        board_space_id: opts.boardId,
        target_space_id: opts.listId,
        rank: opts.rank,
      },
    },
  });
  await submitSignedEventApi(request, token, card, { context: `create card ${opts.cardTitle}` });
  return sdkEventDerivedObjectId(card);
}

export async function createBoardWithCard(
  request: APIRequestContext,
  token: string,
  actorId: string,
  realmId: string,
  opts: {
    boardTitle: string;
    listTitle: string;
    cardTitle: string;
    dueDate?: string;
  },
): Promise<{ boardId: string; listId: string; cardId: string }> {
  const createdAt = canonicalTimestamp();

  const boardEnvelope = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.space.create",
    createdAt,
    payload: {
      object: {
        schema: "ak.schema.space.v1",
        realm_id: realmId,
        kind: "board",
        title: opts.boardTitle,
        created_by: accountActorId(actorId),
        created_at: createdAt,
      },
    },
  });
  await submitSignedEventApi(
    request,
    token,
    boardEnvelope,
    { context: `create board ${opts.boardTitle}` },
  );
  const boardId = sdkEventDerivedObjectId(boardEnvelope);

  const listEnvelope = signedEventEnvelope({
    actorId,
    realmId,
    kind: "ak.space.create",
    createdAt,
    payload: {
      object: {
        schema: "ak.schema.space.v1",
        realm_id: realmId,
        kind: "list",
        title: opts.listTitle,
        parent_space_id: boardId,
        rank: "r001",
        created_by: accountActorId(actorId),
        created_at: createdAt,
      },
    },
  });
  await submitSignedEventApi(
    request,
    token,
    listEnvelope,
    { context: `create list ${opts.listTitle}` },
  );
  const listId = sdkEventDerivedObjectId(listEnvelope);

  const cardId = await createCardStrandApi(request, token, actorId, realmId, {
    boardId, listId, rank: "r007", cardTitle: opts.cardTitle, dueDate: opts.dueDate,
  });
  return { boardId, listId, cardId };
}
