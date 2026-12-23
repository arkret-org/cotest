import assert from "node:assert/strict";
import test from "node:test";
import { privateControlAttempt, privateLiveFilter, verifyInitialReplyGrant } from "../helpers/private-reply-evidence.ts";

function grant() {
  const controller = { principal_id: "owner", station_id: "station" };
  const agent = { principal_id: "agent", station_id: "station" };
  const target = { controller, agent, project: "project", sidecar: "private" };
  const base = {
    scope_ref: { kind: "realm" as const, realm_id: target.sidecar },
    actor_id: { kind: "account", account_id: controller },
  };
  const recipient = {
    agent_account_id: agent, agent_join_event_id: "ak:event:agent", admission_generation: "1",
  };
  const confirmation = {
    ...base, kind: "ak.sidecar.audience.confirm",
    payload: {
      encryption_mode: "mls_required", genesis_event_id: "ak:event:genesis",
      participant_authority: {
        sidecar_kind: "project", source_realm_id: target.project, realm_id: target.sidecar,
        controller_account_id: controller, controller_join_event_id: "ak:event:owner",
        desired_agents: [recipient],
      },
    },
  };
  const permission = {
    ...base, kind: "ak.sidecar.permission.set",
    payload: {
      ...recipient, controller_join_event_id: "ak:event:owner", expected_commit_id: null,
      reply_allowed: true, call_initiate_allowed: false, recording_allowed: false, transcription_allowed: false,
      allowed_call_media: { audio_enabled: false, video_enabled: false, screen_share_enabled: false },
    },
  };
  return { target, confirmation, permission };
}

test("private Reply accepts only the confirmed encrypted audience and matching admission", () => {
  const { target, confirmation, permission } = grant();
  verifyInitialReplyGrant(target, confirmation, permission);
  for (const override of [
    { scope_ref: { kind: "realm" as const, realm_id: target.project } },
    { kind: "ak.sidecar.member.state" },
    { payload: { ...permission.payload, admission_generation: "2" } },
    { payload: { ...permission.payload, recording_allowed: true } },
    { payload: { ...permission.payload, agent_account_id: { ...target.agent, station_id: "other" } } },
  ]) assert.throws(() => verifyInitialReplyGrant(target, confirmation, { ...permission, ...override }));
  confirmation.payload.encryption_mode = "plaintext_allowed";
  assert.throws(() => verifyInitialReplyGrant(target, confirmation, permission));
});

test("suppressing live data holds only dependent checkpoints on that socket and channel", () => {
  const withhold = privateLiveFilter();
  const control = (kind: string, channel_id = "a") => ({ kind: "control", channel_id, payload: { kind } });
  assert.equal(withhold(control("catchup_complete")), false);
  assert.equal(withhold({ kind: "data", channel_id: "a" }), true);
  for (const kind of ["checkpoint", "catchup_complete"]) {
    assert.equal(withhold(control(kind)), true);
    assert.equal(withhold(control(kind, "b")), false);
    assert.equal(privateLiveFilter()(control(kind)), false);
  }
  assert.equal(withhold(control("heartbeat")), false);
  assert.equal(withhold({ kind: "error", channel_id: "a" }), false);
});

test("expanding the encrypted audience requires the complete expected reader set", () => {
  const { target, confirmation, permission } = grant();
  const existing = { ...target.agent, principal_id: "existing" };
  const readers = confirmation.payload.participant_authority.desired_agents;
  readers.unshift({ ...readers[0]!, agent_account_id: existing, agent_join_event_id: "ak:event:existing" });
  assert.throws(() => verifyInitialReplyGrant(target, confirmation, permission));
  verifyInitialReplyGrant(target, confirmation, permission, [existing]);
  assert.throws(() => verifyInitialReplyGrant(target, confirmation, permission, [{ ...existing, station_id: "other" }]));
});

test("private controls await unchanged retries only after a zero-write temporary refusal", () => {
  const attempt = privateControlAttempt();
  assert.equal(attempt("first", 503, "temporarily_unavailable", {}), false);
  assert.throws(() => attempt("second", 200));
  assert.throws(() => attempt("first", 503, "temporarily_unavailable", { commit: {} }));
  assert.equal(attempt("first", 200), true);
  assert.equal(attempt("first", 403, "capability_denied"), true);
  assert.equal(attempt("first", 503, "other"), true);
  assert.equal(privateControlAttempt()("independent", 200), true);
});
