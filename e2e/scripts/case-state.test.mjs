import assert from "node:assert/strict";
import { test } from "node:test";
import { errors } from "@playwright/test";
import { caseMap, resetCaseState } from "../helpers/case-state.ts";
import { optionalProbe } from "../helpers/optional-probe.ts";

test("teardown clears all case-owned grants and identities", () => {
  const grants = caseMap();
  const identities = caseMap();
  grants.set("grant", "first");
  identities.set("owner", 1);
  resetCaseState();
  assert.equal(grants.size + identities.size, 0);
  grants.set("grant", "second");
  resetCaseState();
  assert.equal(grants.size, 0);
});

test("only optional UI probes may tolerate a transient failure", async () => {
  for (const error of [new errors.TimeoutError("not ready"), new Error("Element is not attached to the DOM")]) {
    assert.equal(await Promise.reject(error).catch(optionalProbe(false)), false);
  }
  for (const error of [new Error("Target closed"), new Error("HTTP 503"), new SyntaxError("unexpected JSON")]) {
    await assert.rejects(Promise.reject(error).catch(optionalProbe(false)), value => value === error);
  }
});
