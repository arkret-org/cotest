import { isDeepStrictEqual } from "node:util";
import assert from "node:assert/strict";
import type { IngressEvent } from "./event-ingress";
import type { AccountId } from "./generated/spec-wire-objects";

export interface PrivateReplyTarget {
  controller: AccountId;
  agent: AccountId;
  project: string;
  sidecar: string;
}

export function verifyInitialReplyGrant(
  target: PrivateReplyTarget, view: { sidecar: { id:string, source_realm_id:string, controller_account_id:AccountId }, mls_context:{genesis_event_id:string}, current_permissions: {agent_account_id:AccountId,controller_join_event_id:string,agent_join_event_id:string,admission_generation:string}[] }, permission: IngressEvent,
  existing: AccountId[] = [],
): void {
  const {controller,agent,project,sidecar}=target;
  assert.notEqual(project,sidecar);
  assert.equal(view.sidecar.id,sidecar);
  assert.equal(view.sidecar.source_realm_id,project);
  assert.deepEqual(view.sidecar.controller_account_id,controller);
  assert.match(view.mls_context.genesis_event_id,/^ak:event:/);
  assert.equal(permission.kind,"ak.sidecar.permission.set");
  assert.deepEqual(permission.scope_ref,{kind:"realm",realm_id:sidecar});
  assert.deepEqual(permission.actor_id,{kind:"account",account_id:controller});
  const find=(account:AccountId)=>view.current_permissions.find(row=>isDeepStrictEqual(row.agent_account_id,account));
  for(const prior of existing) assert.ok(find(prior));
  const recipient=find(agent);
  assert.ok(recipient);
  assert.match(recipient.controller_join_event_id,/^ak:event:/);
  assert.match(recipient.agent_join_event_id,/^ak:event:/);
  assert.match(recipient.admission_generation,/^[0-9]+$/);
  assert.deepEqual(permission.payload,{
    agent_account_id:agent,
    controller_join_event_id:recipient.controller_join_event_id,
    agent_join_event_id:recipient.agent_join_event_id,
    admission_generation:recipient.admission_generation,
    expected_commit_id: null,
    reply_allowed: true,
    call_initiate_allowed: false,
    allowed_call_media: { audio_enabled: false, video_enabled: false, screen_share_enabled: false },
    recording_allowed: false,
    transcription_allowed: false,
  });
}

// A suppressed baseline must not be acknowledged by a later control on the same channel.
export function privateLiveFilter() {
  const withheld = new Set<string>();
  return (frame: { kind: string; channel_key?: string; payload?: { kind?: string } }) => {
    if (!frame.channel_key) return false;
    if (frame.kind === "data") {
      withheld.add(frame.channel_key);
      return true;
    }
    return frame.kind === "control" && withheld.has(frame.channel_key)
      && (frame.payload?.kind === "checkpoint" || frame.payload?.kind === "catchup_complete");
  };
}

// Each signed membership or permission change has its own frozen submission. A transport
// retry is not an admission receipt and cannot replace the original bytes.
export function frozenControlAttempt() {
  let original: string | undefined;
  return (body: string, status: number, code?: string, outcome?: unknown): boolean => {
    original ??= body;
    assert.ok(original === body, "control retry changed its signed submission");
    if (status !== 503 || code !== "temporarily_unavailable") return true;
    assert.ok(outcome && typeof outcome === "object"
      && !("commit" in outcome) && !("commits" in outcome), "temporary refusal included a commit");
    return false;
  };
}

// Managed runtime requests can include prior turns. Keep provider input
// and parse failures out of Playwright diagnostics and attachments.
export function addressedModelReceipt(lines: string[], before: number, marker: string): boolean {
  if (!marker || lines.length !== before + 1) return false;
  try {
    return lines.every((line, index) => {
      const input = JSON.parse(line)?.request?.input;
      if (!Array.isArray(input)) return false;
      const turns = input.filter(row => row?.role === "user");
      const matches = turns.filter(row => Array.isArray(row.content) && row.content.some(
        (part: { type?: string; text?: string }) => part?.type === "input_text"
          && typeof part.text === "string" && part.text.includes(marker)));
      return index === before
        ? matches.length === 1 && matches[0] === turns.at(-1)
        : matches.length === 0;
    });
  } catch {
    return false;
  }
}
