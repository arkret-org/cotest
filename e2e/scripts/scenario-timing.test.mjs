import assert from "node:assert/strict";
import { test } from "node:test";
import { orderedPool, scenarioTiming } from "../helpers/scenario-timing.ts";

test("slow first claim never blocks replenishing another slot, results keep input order", async () => {
  const first = Promise.withResolvers();
  let live = 0;
  let peak = 0;
  const job = orderedPool(6, 2, async i => {
    peak = Math.max(peak, ++live);
    if (i === 0) await first.promise;
    if (i === 5) first.resolve();
    live--;
    return i * 2;
  });
  const { results, timing } = await job;
  assert.deepEqual(results, [0, 2, 4, 6, 8, 10]);
  assert.equal(peak, 2);
  assert.equal(timing.slots, 2);
  assert.equal(timing.elapsedMs.length, 6);
  assert.ok(timing.idleSlotMs >= 0);
});

test("failure stops new claims and waits for all in-flight results", async () => {
  const last = Promise.withResolvers();
  const started = [];
  const failure = Error("first");
  const job = orderedPool(20, 4, async i => {
    started.push(i);
    if (i === 0) throw failure;
    await last.promise;
    if (i === 2) throw Error("second");
  });
  let settled = false;
  const rejected = assert.rejects(job, error => { settled = true; return error === failure; });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(settled, false);
  last.resolve();
  await rejected;
  assert.deepEqual(started, [0, 1, 2, 3]);
});

test("single anchor, empty and invalid allocations", async () => {
  const one = await orderedPool(1, 4, async () => "anchor");
  assert.equal(one.timing.slots, 1);
  assert.deepEqual(one.results, ["anchor"]);
  assert.deepEqual((await orderedPool(0, 4, assert.fail)).results, []);
  await assert.rejects(orderedPool(1, 0, assert.fail), RangeError);
  await assert.rejects(orderedPool(-1, 4, assert.fail), RangeError);
});

test("phase durations are sequential and do not expose runtime inputs", async () => {
  const times = [20, 23, 28, 41];
  const timer = scenarioTiming("start", () => times.shift());
  timer.mark("waiting");
  timer.mark("resume");
  await timer.attach({ attach: async (name, item) => {
    assert.equal(name, "scenario-stages.json");
    assert.deepEqual(JSON.parse(item.body), [
      { stage: "start", elapsed_ms: 3 }, { stage: "waiting", elapsed_ms: 5 },
      { stage: "resume", elapsed_ms: 13 },
    ]);
  } });
});
