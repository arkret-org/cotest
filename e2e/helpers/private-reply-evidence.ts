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
  target: PrivateReplyTarget, confirmation: IngressEvent, permission: IngressEvent,
  existing: AccountId[] = [],
): void {
  const { controller, agent, project, sidecar } = target;
  assert.notEqual(project, sidecar);
  assert.equal(confirmation.kind, "ak.sidecar.audience.confirm");
  assert.equal(permission.kind, "ak.sidecar.permission.set");
  for (const event of [confirmation, permission]) {
    assert.deepEqual(event.scope_ref, { kind: "realm", realm_id: sidecar });
    assert.deepEqual(event.actor_id, { kind: "account", account_id: controller });
  }
  const audience = confirmation.payload;
  assert.equal(audience?.encryption_mode, "mls_required");
  assert.match(audience?.genesis_event_id as string, /^ak:event:/);
  const cut = audience?.participant_authority as Record<string, unknown>;
  assert.equal(cut.sidecar_kind, "project");
  assert.equal(cut.realm_id, sidecar);
  assert.equal(cut.source_realm_id, project);
  assert.deepEqual(cut.controller_account_id, controller);
  assert.match(cut.controller_join_event_id as string, /^ak:event:/);
  assert.ok(Array.isArray(cut.desired_agents));
  assert.equal(cut.desired_agents.length, 1 + existing.length);
  const recipients = cut.desired_agents;
  const find = (account: AccountId) => recipients.find(row => isDeepStrictEqual(row.agent_account_id, account));
  for (const prior of existing) assert.ok(find(prior));
  const recipient = find(agent);
  assert.ok(recipient);
  assert.match(recipient.agent_join_event_id, /^ak:event:/);
  assert.match(recipient.admission_generation, /^[0-9]+$/);
  assert.deepEqual(permission.payload, {
    agent_account_id: agent,
    controller_join_event_id: cut.controller_join_event_id,
    agent_join_event_id: recipient.agent_join_event_id,
    admission_generation: recipient.admission_generation,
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
  return (frame: { kind: string; channel_id?: string; payload?: { kind?: string } }) => {
    if (!frame.channel_id) return false;
    if (frame.kind === "data") {
      withheld.add(frame.channel_id);
      return true;
    }
    return frame.kind === "control" && withheld.has(frame.channel_id)
      && (frame.payload?.kind === "checkpoint" || frame.payload?.kind === "catchup_complete");
  };
}

// Each signed permission change has its own frozen submission. A transport
// retry is not an admission receipt and cannot replace the original bytes.
export function privateControlAttempt() {
  let original: string | undefined;
  return (body: string, status: number, code?: string, outcome?: unknown): boolean => {
    original ??= body;
    assert.ok(original === body, "private control retry changed its signed submission");
    if (status !== 503 || code !== "temporarily_unavailable") return true;
    assert.ok(outcome && typeof outcome === "object"
      && !("commit" in outcome) && !("commits" in outcome), "temporary refusal included a commit");
    return false;
  };
}
