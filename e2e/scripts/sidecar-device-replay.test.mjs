import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { deviceAddEvidence, deviceClaimEvidence, deviceFoldPair, verifyDeviceAddReplay, verifyDeviceAddSequence, verifyDeviceClaimReplay } from "../helpers/sidecar-device-replay.ts";

test("two-device comparison waits only for the same contributing events and expected reply", () => {
  const entry = (set, replies = ["reply"], digest = "projection") => ({
    projection_digest: digest,
    projection: {
      private_request_event_id: "request", user_facing_response_event_ids: replies,
      folded_checkpoint: { event_ids: ["head"], event_set_digest: set },
    },
  });
  const pair = (first, second) => deviceFoldPair(first, second, "request", "reply");
  const current = entry("a");
  assert.equal(pair([], [current]), "request pending");
  assert.equal(pair([entry("b")], [current]), "different event sets");
  assert.equal(pair([entry("a", [])], [entry("a", [])]), "response pending");
  assert.throws(() => pair([current, current], [current]), /Duplicate/);
  assert.throws(() => pair([current], [entry("a", [])]), /disagree/);
  const divergent = entry("a", ["reply"], "different");
  // The strict byte comparisons in the live test must see this mismatch now.
  assert.deepEqual(pair([current], [divergent]), [current, divergent]);
  assert.deepEqual(pair([current], [current]), [current, current]);
});

test("the second Add starts after the intercepted request failed", () => {
  const first = {}, second = {}, other = {};
  verifyDeviceAddSequence([first, second], first, first, 1, second);
  for (const args of [
    [[first, second], first, first, 2, second],
    [[first, second], first, other, 1, second],
    [[first, second], other, other, 1, second],
    [[first, second], first, first, 1, other],
    [[first, second, other], first, first, 1, second],
  ]) assert.throws(() => verifyDeviceAddSequence(...args), /Add retry/);
});

// Exercise only the observer's comparisons. The live case obtains both signed
// outcomes from the real Station and leaves signature verification to Inkson.
const marker = "private-fixture-must-not-appear";
const owner = { principal_id: "controller", station_id: "home" };
const actor = { kind: "account", account_id: owner };
const endpoint = { kind: "device", device_id: "second" };
const view = {
  sidecar: { id: "sidecar", controller_account_id: owner },
  mls_context: { genesis_event_id: "genesis", epoch: "1", mls_group_id: "group" },
};
const scope = { kind: "realm", realm_id: view.sidecar.id };
const receipt = { claim_request_token: marker, claim_id: "claim", keypackage_ref: "package", authorization_event_id: "target" };
const consume = (changes = {}) => ({ postDataBuffer: () => Buffer.from(JSON.stringify({ ...receipt, ...changes })) });
function exchange(dpop, { changedBody, changedReply, leak, wrongKey } = {}) {
  const body = Buffer.from(JSON.stringify({
    claim_request_token: marker, target_account_id: owner, requester_account_id: owner,
    claim_kind: "realm_membership", intended_scope: scope, mls_group_id: "group",
    service_binding: { source_id: "home", destination_id: "home" }, target_device_ids: ["second"],
    requester_authorization: { kind: "device", requester_device_id: "first", device_authorize_event_id: "first-key",
      signature: { signature: changedBody ? "resigned" : marker } },
    sidecar_device_allocation: { device_generation: 1, device_authorize_event_id: "target",
      genesis_event_id: "genesis", epoch: "1", base_group_state_event_id: "base" },
  }));
  const request_digest = "sha256:" + createHash("sha256").update(body).digest("hex");
  const binding = { claim_id: "claim", keypackage_ref: "package", authorization_event_id: "target", actor_id: actor, endpoint };
  const result = Buffer.from(JSON.stringify({
    claims: [{ ...binding, keypackage: marker, claim_attestation: {
      ...binding, intended_scope: scope, mls_group_id: "group", request_digest, signature: marker,
      claim_request_token: marker, ...(leak ? { permission_commit_id: marker } : {}),
    } }],
    claim_receipt: { request_digest, claim_request_token: marker, claims_digest: "batch",
      source_id: "home", destination_id: "home", signature: changedReply ? "resigned" : marker },
  }));
  return deviceClaimEvidence({ postDataBuffer: () => body,
    headers: () => ({ dpop, "idempotency-key": wrongKey ? "different" : marker }) }, result, view, "first", "second");
}

test("exact original, receipt and recipient consumption require fresh transport proof", () => {
  const first = exchange("one");
  const replay = exchange("two");
  verifyDeviceClaimReplay(first, replay, consume());
  assert.ok(!JSON.stringify(first).includes(marker));
  assert.throws(() => verifyDeviceClaimReplay(first, first, consume()), /fresh DPoP/);
  for (const change of [{ changedBody: true }, { changedReply: true }]) {
    assert.throws(() => verifyDeviceClaimReplay(first, exchange("two", change), consume()), /frozen bytes/);
  }
  for (const field of Object.keys(receipt)) {
    assert.throws(() => verifyDeviceClaimReplay(first, replay, consume({ [field]: "other" })), /consumption/);
  }
});

test("wrong idempotency or exposed allocation fields fail without logging originals", () => {
  for (const change of [{ wrongKey: true }, { leak: true }]) {
    assert.throws(() => exchange("one", change), error =>
      error.message.startsWith("Sidecar device claim mismatch") && !error.message.includes(marker));
  }
});

const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const welcome = {
  welcome_id: "delivery", effective_scope: scope, commit_event_id: "event",
  recipient_actor_id: actor, recipient_endpoint: endpoint, keypackage_claim_id: "claim",
  ciphertext_base64url: marker, producer_proof: { signature: marker },
};
const installed = { welcome_delivery_id: welcome.welcome_id, welcome_digest: "sha256:" + digest(welcome) };

function add(dpop, { status = "committed", key = "first-add", commit = {}, welcomes = [welcome] } = {}) {
  const command = { commit_event: { event_id: "event", actor_id: actor, kind: "ak.mls.commit", scope_ref: scope },
    welcomes };
  const response = { status, commit: { commit_id: "winner", event_id: "event", stream_ref: scope,
    signature: { signature: marker }, ...commit } };
  return deviceAddEvidence({
    postDataBuffer: () => Buffer.from(JSON.stringify(command)),
    headers: () => ({ dpop, "idempotency-key": key }),
  }, Buffer.from(JSON.stringify(response)), view, "second", exchange("claim"), digest);
}

test("one Add loss keeps the signed submission, winning Commit and consumed Welcome", () => {
  const first = add("first");
  const retry = add("second", { status: "duplicate" });
  verifyDeviceAddReplay(first, retry, consume(installed));
  verifyDeviceAddReplay(first, add("second"), consume(installed));
  assert.ok(!JSON.stringify(first).includes(marker));
  for (const changed of [first, add("second", { key: "replacement" }),
    add("second", { commit: { signature: { signature: "replacement" } } }),
    add("second", { welcomes: [{ ...welcome, ciphertext_base64url: "changed" }] })]) {
    assert.throws(() => verifyDeviceAddReplay(first, changed, consume(installed)), /Add exact replay/);
  }
  assert.throws(() => verifyDeviceAddReplay(retry, add("third"), consume(installed)), /Add exact replay/);
  for (const key of Object.keys(installed)) {
    assert.throws(() => verifyDeviceAddReplay(first, retry, consume({ ...installed, [key]: "changed" })),
      /Add consumed Welcome/);
  }
});

test("a different private Add, another recipient or extra Welcome cannot prove recovery", () => {
  for (const change of [{ status: "rejected" }, { commit: { event_id: "other" } },
    { commit: { stream_ref: { ...scope, realm_id: "another" } } },
    { welcomes: [welcome, welcome] }, { welcomes: [{ ...welcome, keypackage_claim_id: "other" }] },
    { welcomes: [{ ...welcome, recipient_endpoint: { ...endpoint, device_id: "other" } }] }]) {
    assert.throws(() => add("one", change), error =>
      error.message.startsWith("Sidecar device claim mismatch") && !error.message.includes(marker));
  }
});
