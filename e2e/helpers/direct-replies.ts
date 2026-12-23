import { expect, type Page, type Response } from "@playwright/test";
import type { ActorPrivateEventSubmitResponseBody, AgentParticipationResponseBody, AgentParticipationSetPayload } from "./generated/spec-wire-objects";

// Inkson can grant replies while resolving the main Chat. Preserve that
// original acceptance across the crash/reload, before coordinates are known.
export function observeDirectReplyWrites(page: Page) {
  const seen: { response: Response; receipt: Promise<ActorPrivateEventSubmitResponseBody | null> }[] = [];
  const capture = (response: Response) => {
    if (response.request().method() === "POST" &&
        new URL(response.url()).pathname === "/_arkret/self/actor-private-events" &&
        response.request().postDataJSON()?.kind === "ak.agent.participation.set") {
      // A subsequent navigation can retire the response body.
      seen.push({ response, receipt: response.json().catch(() => null) });
    }
  };
  page.on("response", capture);
  return {
    stop: () => page.off("response", capture),
    matching: (agentId: string, realmId: string, strandId: string) => seen.filter(({ response }) => {
      const payload: AgentParticipationSetPayload = response.request().postDataJSON().payload;
      return payload.agent_id === agentId && payload.target_scope.kind === "strand" &&
        payload.target_scope.realm_id === realmId && payload.target_scope.strand_id === strandId;
    }),
  };
}

export async function allowDirectChatReplies(
  page: Page, agentId: string, realmId: string, strandId: string,
  writes = observeDirectReplyWrites(page),
) {
  const panel = page.locator(".direct-structure");
  const preference = panel.locator(".direct-agent-reply-preference");
  await expect(preference).toBeVisible();
  const chat = panel.getByRole("combobox", { name: "Chat", exact: true });
  if (await chat.count()) {
    await expect(chat).toHaveValue(strandId);
  }
  const matching = () => writes.matching(agentId, realmId, strandId);
  let readback: Response;
  try {
    // EnableReplies first reads current participation. An already-enabled
    // Chat succeeds without a second write. A new Chat writes and rereads.
    [readback] = await Promise.all([
      page.waitForResponse(response => response.request().method() === "GET" &&
        decodeURIComponent(new URL(response.url()).pathname) === `/_arkret/self/agents/${agentId}/participation` &&
        matching().length > 0),
      preference.getByRole("button", { name: "Allow Agent replies in this Chat", exact: true }).click(),
    ]);
    await expect(preference.getByRole("status")).toHaveText("Reply preference saved for this Chat");
  } finally {
    writes.stop();
  }
  const originals = matching();
  expect(originals, "one signed preference write for this Agent and Chat").toHaveLength(1);
  const [{ response: saved, receipt }] = originals;
  const event = saved.request().postDataJSON();
  expect(event).not.toHaveProperty("event");
  const payload: AgentParticipationSetPayload = event.payload;
  expect(event.actor_id.kind).toBe("account");
  expect(event.scope_ref).toEqual({ kind: "realm", realm_id: realmId });
  expect(event.producer_proof).toBeDefined();
  expect(payload.target_scope).toEqual({ kind: "strand", realm_id: realmId, strand_id: strandId });
  expect(payload.selection.message_creation_allowed).toBe(true);
  expect(saved.ok(), "the Station must accept the owner's preference").toBe(true);
  const outcome = await receipt;
  expect(payload.expected_server_revision).toMatch(/^(?:0|[1-9][0-9]*)$/);
  const revision = (BigInt(payload.expected_server_revision) + 1n).toString();
  expect(outcome).toEqual({ event_kind: event.kind, accepted_event_id: event.event_id, revision });
  expect(readback.ok()).toBe(true);
  const current: AgentParticipationResponseBody = await readback.json();
  expect(current.agent_id).toBe(agentId);
  expect(current.participation_entries).toContainEqual(expect.objectContaining({
    target_scope: payload.target_scope, selection: payload.selection, revision,
  }));
  return payload;
}
