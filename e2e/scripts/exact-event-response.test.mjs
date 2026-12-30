import assert from "node:assert/strict";
import test from "node:test";
import { exactEventResponse } from "../helpers/exact-event-response.ts";

const unavailable = { status: 503, type: "https://arkret.org/problems/temporarily_unavailable",
  recovery_class: "retry_exact_backoff" };

function response(status, problem, { body = "original", proof = "first" } = {}) {
  return {
    request: () => ({ postDataBuffer: () => Buffer.from(body),
      headers: () => ({ dpop: proof }) }),
    status: () => status,
    json: async () => problem,
  };
}

test("wait only for a registered temporary refusal with exact backoff", async () => {
  const observe = exactEventResponse();
  assert.equal(await observe(response(503, unavailable)), false);
  assert.equal(await observe(response(200, {}, { proof: "fresh" })), true);
  for (const problem of [null, { ...unavailable, type: "unknown" },
    { ...unavailable, recovery_class: "resync_state_and_rebase" }, { ...unavailable, status: 409 }]) {
    assert.equal(await exactEventResponse()(response(503, problem)), true);
  }
  assert.equal(await exactEventResponse()(response(409, unavailable)), true);
});

test("reject changed Event bytes or repeated transport proofs", async () => {
  for (const change of [{ body: "edited", proof: "fresh" }, {}]) {
    const observe = exactEventResponse();
    assert.equal(await observe(response(503, unavailable)), false);
    await assert.rejects(observe(response(200, {}, change)), /Event retry/);
  }
});
