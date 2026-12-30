import assert from "node:assert/strict";
import test from "node:test";
import { addressedModelReceipt, frozenControlAttempt, privateLiveFilter, verifyInitialReplyGrant } from "../helpers/private-reply-evidence.ts";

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
  const view = {
    sidecar:{id:target.sidecar,source_realm_id:target.project,controller_account_id:controller},
    mls_context:{genesis_event_id:"ak:event:genesis"},
    current_permissions:[{...recipient,controller_join_event_id:"ak:event:owner"}],
  };
  const permission = {
    ...base, kind: "ak.sidecar.permission.set",
    payload: {
      ...recipient, controller_join_event_id: "ak:event:owner", expected_commit_id: null,
      reply_allowed: true, call_initiate_allowed: false, recording_allowed: false, transcription_allowed: false,
      allowed_call_media: { audio_enabled: false, video_enabled: false, screen_share_enabled: false },
    },
  };
  return { target, view, permission };
}

test("private Reply accepts only the confirmed encrypted audience and matching admission", () => {
  const { target, view, permission } = grant();
  verifyInitialReplyGrant(target, view, permission);
  for (const override of [
    { scope_ref: { kind: "realm" as const, realm_id: target.project } },
    { kind: "ak.sidecar.member.state" },
    { payload: { ...permission.payload, admission_generation: "2" } },
    { payload: { ...permission.payload, recording_allowed: true } },
    { payload: { ...permission.payload, agent_account_id: { ...target.agent, station_id: "other" } } },
  ]) assert.throws(() => verifyInitialReplyGrant(target, view, { ...permission, ...override }));
  view.mls_context.genesis_event_id="missing";
  assert.throws(() => verifyInitialReplyGrant(target, view, permission));
});

test("suppressing live data holds only dependent checkpoints on that socket and channel", () => {
  const withhold = privateLiveFilter();
  const control = (kind: string, channel_key = "a") => ({ kind: "control", channel_key, payload: { kind } });
  assert.equal(withhold(control("catchup_complete")), false);
  assert.equal(withhold({ kind: "data", channel_key: "a" }), true);
  for (const kind of ["checkpoint", "catchup_complete"]) {
    assert.equal(withhold(control(kind)), true);
    assert.equal(withhold(control(kind, "b")), false);
    assert.equal(privateLiveFilter()(control(kind)), false);
  }
  assert.equal(withhold(control("heartbeat")), false);
  assert.equal(withhold({ kind: "error", channel_key: "a" }), false);
});

test("private reply requires the original admission coordinates", () => {
  const { target, view, permission } = grant();
  const existing = { ...target.agent, principal_id: "existing" };
  const readers = view.current_permissions;
  readers.unshift({ ...readers[0]!, agent_account_id: existing, agent_join_event_id: "ak:event:existing" });
  verifyInitialReplyGrant(target, view, permission, [existing]);
  assert.throws(() => verifyInitialReplyGrant(target, view, permission, [{ ...existing, station_id: "other" }]));
});

test("membership and permission controls await unchanged retries only after a zero-write temporary refusal", () => {
  const attempt = frozenControlAttempt();
  assert.equal(attempt("first", 503, "temporarily_unavailable", {}), false);
  assert.throws(() => attempt("second", 200));
  assert.throws(() => attempt("first", 503, "temporarily_unavailable", { commit: {} }));
  assert.throws(() => attempt("first", 503, "temporarily_unavailable", { commits: [] }));
  assert.equal(attempt("first", 503, "temporarily_unavailable", {}), false);
  assert.equal(attempt("first", 200), true);
  assert.equal(attempt("first", 403, "capability_denied"), true);
  assert.equal(attempt("first", 503, "other"), true);
  assert.equal(frozenControlAttempt()("independent", 200), true);
});

test("only the next invocation's last user turn may match the private prompt", () => {
  const user = (text: string) => ({ role: "user", content: [{ type: "input_text", text }] });
  const line = (...input: unknown[]) => JSON.stringify({ request: { input } });
  const earlier = line(user("earlier"));
  const addressed = line({ role: "developer" }, user("context"), user("target"));
  assert.equal(addressedModelReceipt([earlier, addressed], 1, "target"), true);
  for (const lines of [
    [earlier], [earlier, earlier], [addressed, addressed], [earlier, addressed, addressed],
    [earlier, line(user("target"), user("later"))], [earlier, "{"],
    [earlier, line({ ...user("target"), role: "developer" })],
  ]) assert.equal(addressedModelReceipt(lines, 1, "target"), false);
});
