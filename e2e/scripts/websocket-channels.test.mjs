import assert from "node:assert/strict";
import { test } from "node:test";
import { WebSocketChannels } from "../helpers/websocket-channels.ts";

const account = "ak.self.account.stream.subscribe.v1";
const signal = "ak.self.signal.stream.subscribe.v1";
const open = (channel_id, operation_id) => ({ kind: "open", channel_id, operation_id });
const opened = channel_id => ({ kind: "opened", channel_id });

test("channel acceptance matches the pending operation on the same connection", () => {
  const left = new WebSocketChannels();
  const right = new WebSocketChannels();
  left.sent(open("a", account));
  left.sent(open("b", signal));
  right.sent(open("a", signal));
  assert.equal(left.operation("a"), undefined);
  assert.equal(right.received(opened("b")), undefined);
  assert.deepEqual(left.received(opened("b")), { channel_id: "b", operation_id: signal });
  assert.deepEqual(left.received(opened("a")), { channel_id: "a", operation_id: account });
  assert.equal(left.received(opened("a")), undefined);
  assert.equal(left.operation("a"), account);
  assert.equal(right.received(opened("a")).operation_id, signal);
});

test("duplicate opens, retired IDs and late acknowledgements cannot switch a channel", () => {
  const channels = new WebSocketChannels();
  channels.sent(open("a", account));
  channels.sent(open("a", signal));
  assert.equal(channels.received(opened("a")).operation_id, account);
  channels.received({ kind: "closed", channel_id: "a" });
  channels.sent(open("a", signal));
  assert.equal(channels.received(opened("a")), undefined);
  assert.equal(channels.operation("a"), undefined);
  channels.sent(open("b", account));
  channels.sent({ kind: "close", channel_id: "b" });
  assert.equal(channels.received(opened("b")), undefined);
  assert.equal(channels.operation("b"), undefined);
});
