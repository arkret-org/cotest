import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { before, test } from "node:test";

// Exercise the actual history loop with a deterministic signing and HTTP boundary.
// These fixtures never participate in Playwright collection or acceptance evidence.
let seedKanbanHistory;
before(async () => {
  const helper = new URL("../helpers/kanban-history.ts", import.meta.url).href;
  const hook = registerHooks({ resolve(specifier, context, next) {
    if (context.parentURL === helper && specifier === "./coland-api") {
      return next(import.meta.url, context);
    }
    return next(specifier, context);
  } });
  try {
    ({ seedKanbanHistory } = await import(helper));
  } finally {
    hook.deregister();
  }
});

export const accountActorId = id => id;
export const retypeEventDerivedId = id => id.replace("ak:event:", "ak:strand:");
export const readCommitStreamHeadApi = assert.fail;
export const scanRealmStreamApi = assert.fail;
export const submitSignedEventApi = (submit, token, event) => submit(event);
const token = n => "AQ" + String(n).padStart(42, "0");
export let signedEventEnvelopes = drafts => drafts.map(draft => ({
  event_id: "ak:event:" + token(Date.parse(draft.createdAt)),
  created_at: draft.createdAt,
  scope_ref: { kind: "realm", realm_id: draft.realmId },
  kind: draft.kind,
  payload: draft.payload,
}));

const session = { user: { id: "writer" }, grantJwt: "fixture" };
const commitId = index => "ak:stream_commit:" + token(index);
function receipt(index) {
  return {
    commit_id: commitId(index),
    stream_position: 30 + index,
    previous_commit_id: commitId(index - 1),
  };
}

test("501 serialized receipts preserve 16 independent Strand revisions across an interleaved writer", async t => {
  // Ensure full signing batches even on a fast machine, then exercise the partial tail.
  let now = Date.now();
  t.mock.method(Date, "now", () => now += 20);
  const strands = new Map();
  const events = new Set();
  let active = false;
  const proof = await seedKanbanHistory(async event => {
    assert.equal(active, false);
    active = true;
    await Promise.resolve();
    assert.ok(!events.has(event.event_id));
    events.add(event.event_id);
    const index = events.size;
    const commit = receipt(index >= 100 ? index + 1 : index);
    if (index <= 16) {
      assert.equal(event.kind, "ak.strand.create");
      strands.set(retypeEventDerivedId(event.event_id), { latest: commit.commit_id, archived: false, updates: 0 });
    } else {
      const target = strands.get(event.payload.strand_id);
      assert.equal(event.payload.expected_commit_id, target.latest);
      assert.equal(event.kind, target.archived ? "ak.strand.restore" : "ak.strand.archive");
      target.latest = commit.commit_id;
      target.archived = !target.archived;
      target.updates++;
    }
    active = false;
    return { status: "committed", commit };
  }, session, "realm");
  assert.equal(events.size, 501);
  assert.equal(strands.size, 16);
  assert.deepEqual([...strands.values()].map(s => s.updates),
    [...Array(5).fill(31), ...Array(11).fill(30)]);
  assert.equal(proof.inserted_events, 501);
  assert.equal(proof.last_seed_position, 532);
  assert.equal(proof.receiptMs.length, 501);
  assert.equal(proof.signingBatches.reduce((n, batch) => n + batch.count, 0), 501);
});

for (const [name, at, change, reason] of [
  ["reused signed identity", 2, (event, first) => { event.event_id = first; }, /mismatched signed Event/],
  ["different Realm", 1, event => { event.scope_ref.realm_id = "other"; }, /mismatched signed Event/],
  ["stale Strand revision", 17, event => { event.payload.expected_commit_id = commitId(2); }, /Strand revision/],
]) {
  test(`refuses ${name} before sending the affected request`, async t => {
    const sign = signedEventEnvelopes;
    t.after(() => { signedEventEnvelopes = sign; });
    let drafted = 0, submitted = 0, firstId;
    signedEventEnvelopes = drafts => sign(drafts).map(event => {
      firstId ??= event.event_id;
      if (++drafted === at) change(event, firstId);
      return event;
    });
    await assert.rejects(seedKanbanHistory(async () => ({
      status: "committed", commit: receipt(++submitted),
    }), session, "realm"), reason);
    assert.equal(submitted, at - 1);
  });
}

for (const [name, change, reason] of [
  ["duplicate commit despite new position", { commit_id: commitId(1) }, /repeated StreamCommit/],
  ["missing commit ID", { commit_id: undefined }, /invalid or repeated/],
  ["truncated commit ID", { commit_id: commitId(2).slice(0, -1) }, /invalid or repeated/],
  ["reused position", { stream_position: 31 }, /advancing/],
  ["regressing position", { stream_position: 30 }, /advancing/],
  ["numeric string", { stream_position: "32" }, /advancing/],
  ["unsafe position", { stream_position: Number.MAX_SAFE_INTEGER + 1 }, /advancing/],
  ["wrong adjacent predecessor", { previous_commit_id: commitId(0) }, /wrong predecessor/],
]) {
  test(`rejects ${name} before submitting a third Event`, async () => {
    let calls = 0;
    await assert.rejects(seedKanbanHistory(async () => {
      const commit = receipt(++calls);
      if (calls === 2) Object.assign(commit, change);
      return { status: "committed", commit };
    }, session, "realm"), reason);
    assert.equal(calls, 2);
  });
}
