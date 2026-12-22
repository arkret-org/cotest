import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { setImmediate } from "node:timers/promises";
import test from "node:test";
import { observeBrowserSessionRefresh } from "./browser-session-refresh.ts";

// Only fixture bookkeeping is mocked. Live scenarios still require the issuer.
const accountId = { principal_id: "alice", station_id: "station" };
const holderJwk = { kty: "OKP", crv: "Ed25519", x: "holder" };
const options = { issuerUrl: "https://issuer.test", accountId, deviceId: "device",
  audience: "station", grantedScope: ["read", "write"], holderJwk, holderJkt: "holder-thumbprint",
  initialCredential: "initial", initialGrantId: "grant-0" };
const expiry = new Date(Date.now() + 3600000).toISOString();
function setup() {
  const page = new EventEmitter(); return { page, tracker: observeBrowserSessionRefresh(page, options) };
}
function emit(page, predecessor = "initial", credential = "next", extra = {}) {
  const input = {
    device_id: "device", audience_id: "station",
    accepted_device_possession_proof: {
      context: "ak.session_grant_accepted_device_possession_proof.v1",
      purpose: "session_grant_refresh", account_id: accountId,
      device_id: "device", audience_id: "station", holder_jkt: options.holderJkt,
      predecessor_session_grant_ref: { issuer_id: "station", id: predecessor === "next" ? "grant-1" : "grant-0" },
      ...extra.proof,
    },
    ...extra.input,
  };
  const body = { account_id: accountId, issuer_id: "station", device_id: "device", audience_id: "station",
    granted_scope: ["read", "write"], session_public_key: JSON.stringify(holderJwk),
    session_grant: credential, session_grant_id: "grant-1", previous_session_grant_id: "grant-0",
    expires_at: expiry, ...extra.outcome };
  page.emit("request", {
    method: () => "POST", url: () => `${extra.origin ?? options.issuerUrl}/_arkret/gate/account/session-grants/refresh`,
    postDataJSON: () => input,
    headersArray: async () => [
      { name: "Authorization", value: extra.authorization ?? `DPoP ${predecessor}` },
      { name: "DPoP", value: extra.dpop ?? "proof" },
      ...extra.headers ?? [],
    ],
    response: async () => ({ status: () => extra.status ?? 200, json: () => extra.body ?? Promise.resolve(body) }),
  });
  return body;
}
test("real successful refresh can replace the fixture credential without another login", async () => {
  const { page, tracker } = setup(); emit(page); await setImmediate(); assert.equal(tracker.credential(), "next");
  assert.equal(tracker.refreshCount(), 1);
});
test("API reads wait for a browser refresh already in flight", async () => {
  const { page, tracker } = setup();
  let finish;
  const body = new Promise(resolve => { finish = resolve; });
  const outcome = emit(page, "initial", "next", { body });
  const read = tracker.settledGrant();
  finish(outcome);
  assert.deepEqual(await read, { grantJwt: "next", grantId: "grant-1", grantExpiresAt: expiry });
});
test("a persistent profile continues the issuer chain across a browser restart", async () => {
  const { page, tracker } = setup();
  emit(page);
  const saved = await tracker.settledGrant();
  page.emit("close");
  const resumedPage = new EventEmitter();
  const resumed = observeBrowserSessionRefresh(resumedPage, {
    ...options, initialCredential: saved.grantJwt, initialGrantId: saved.grantId,
  });
  emit(resumedPage, "next", "latest", { outcome: { previous_session_grant_id: "grant-1", session_grant_id: "grant-2" } });
  assert.deepEqual(await resumed.settledGrant(), { grantJwt: "latest", grantId: "grant-2", grantExpiresAt: expiry });
});
test("foreign issuer and failed refresh cannot change the credential", async () => {
  for (const extra of [{ origin: "https://other.test" }, { status: 401 }]) {
    const { page, tracker } = setup(); emit(page, "initial", "bad", extra); await setImmediate();
    assert.equal(tracker.credential(), "initial");
  }
});
test("Account, Device, audience, scope and holder changes are refused", async () => {
  for (const outcome of [{ account_id: { ...accountId, station_id: "other" } },
    { issuer_id: "other" }, { issuer_id: undefined },
    { account_id: { ...accountId, principal_id: "bob" } }, { device_id: "other" },
    { audience_id: "other" }, { granted_scope: ["admin"] },
    { session_public_key: JSON.stringify({ ...holderJwk, x: "other" }) }, { expires_at: "2000-01-01T00:00:00Z" }]) {
    const { page, tracker } = setup(); emit(page, "initial", "bad", { outcome }); await setImmediate();
    assert.equal(tracker.credential(), "initial");
  }
});

test("retired grant_jwt refresh input cannot advance the observed chain", async () => {
  const { page, tracker } = setup();
  emit(page, "initial", "next", { input: { grant_jwt: "initial" } });
  await setImmediate();
  assert.equal(tracker.credential(), "initial");
  assert.equal(tracker.refreshCount(), 0);
});
test("an unrelated chain cannot replace this browser fixture", async () => {
  const { page, tracker } = setup(); emit(page, "unrelated"); await setImmediate();
  assert.equal(tracker.credential(), "initial");
});
test("out-of-order decoding still follows the original exact predecessor chain", async () => {
  const { page, tracker } = setup();
  emit(page, "next", "latest", { outcome: { previous_session_grant_id: "grant-1", session_grant_id: "grant-2" } });
  await setImmediate(); assert.equal(tracker.credential(), "initial");
  emit(page); await setImmediate(); assert.equal(tracker.credential(), "latest");
  assert.equal(tracker.refreshCount(), 2);
  emit(page); await setImmediate(); assert.equal(tracker.credential(), "latest");
});
test("a fork of the same refresh predecessor fails closed", async () => {
  const { page, tracker } = setup(); emit(page); await setImmediate(); emit(page, "initial", "fork"); await setImmediate();
  assert.throws(() => tracker.credential(), /unavailable/);
});
test("an incorrect previous grant id cannot be installed", async () => {
  const { page, tracker } = setup(); emit(page, "initial", "bad", { outcome: { previous_session_grant_id: "wrong" } });
  await setImmediate(); assert.throws(() => tracker.credential(), /unavailable/);
});
test("close discards pending credentials and stops delayed responses", async () => {
  const { page, tracker } = setup(); let release;
  const body = new Promise(resolve => { release = resolve; });
  const outcome = emit(page, "initial", "next", { body }); page.emit("close"); release(outcome); await setImmediate();
  assert.equal(page.listenerCount("request"), 0); assert.throws(() => tracker.credential(), /unavailable/);
});

test("refresh requires one unambiguous DPoP presentation and no secret in the body", async () => {
  for (const extra of [
    { input: { session_grant: "initial" } }, { authorization: "" },
    { authorization: "Bearer initial" }, { authorization: "DPoP initial,DPoP initial" },
    { dpop: "" }, { dpop: "proof,proof" },
    { headers: [{ name: "authorization", value: "DPoP initial" }] },
    { headers: [{ name: "dpop", value: "proof" }] },
  ]) {
    const { page, tracker } = setup();
    emit(page, "initial", "next", extra);
    assert.equal((await tracker.settledGrant()).grantJwt, "initial");
    assert.equal(tracker.refreshCount(), 0);
  }
});
test("refresh binds the accepted device, account, issuer, audience and original holder", async () => {
  for (const proof of [
    { predecessor_session_grant_ref: { issuer_id: "other", id: "grant-0" } },
    { context: "other" }, { purpose: "session_grant_issue" },
    { account_id: { ...accountId, principal_id: "other" } }, { device_id: "other" },
    { audience_id: "other" }, { holder_jkt: "other" },
  ]) {
    const { page, tracker } = setup();
    emit(page, "initial", "next", { proof });
    assert.equal((await tracker.settledGrant()).grantJwt, "initial");
  }
});
test("the proof and issuer must name the same predecessor", async () => {
  const { page, tracker } = setup();
  emit(page, "initial", "next", { proof: { predecessor_session_grant_ref: { issuer_id: "station", id: "other" } } });
  await assert.rejects(tracker.settledGrant(), /unavailable/);
});
test("a later rotation cannot reuse a retired grant id with a new secret", async () => {
  const { page, tracker } = setup();
  emit(page);
  await tracker.settledGrant();
  emit(page, "next", "latest", { outcome: { previous_session_grant_id: "grant-1", session_grant_id: "grant-0" } });
  await assert.rejects(tracker.settledGrant(), /unavailable/);
});
