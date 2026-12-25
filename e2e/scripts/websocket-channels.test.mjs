import assert from "node:assert/strict";
import { test } from "node:test";
import { installSubscriptionCut } from "../helpers/subscription-cut.ts";
import { WebSocketChannels } from "../helpers/websocket-channels.ts";

const account = "ak.self.account.stream.subscribe.v1";
const signal = "ak.self.signal.stream.subscribe.v1";
const open = (channel_key, operation) => ({ kind: "open", channel_key, operation });
const opened = channel_key => ({ kind: "opened", channel_key });

test("channel acceptance matches the pending operation on the same connection", () => {
  const left = new WebSocketChannels();
  const right = new WebSocketChannels();
  left.sent(open("a", account));
  left.sent(open("b", signal));
  right.sent(open("a", signal));
  assert.equal(left.operation("a"), undefined);
  assert.equal(right.received(opened("b")), undefined);
  assert.deepEqual(left.received(opened("b")), { channel_key: "b", operation: signal });
  assert.deepEqual(left.received(opened("a")), { channel_key: "a", operation: account });
  assert.equal(left.received(opened("a")), undefined);
  assert.equal(left.operation("a"), account);
  assert.equal(right.received(opened("a")).operation, signal);
});

test("duplicate opens, retired IDs and late acknowledgements cannot switch a channel", () => {
  const channels = new WebSocketChannels();
  channels.sent(open("a", account));
  channels.sent(open("a", signal));
  assert.equal(channels.received(opened("a")).operation, account);
  channels.received({ kind: "closed", channel_key: "a" });
  channels.sent(open("a", signal));
  assert.equal(channels.received(opened("a")), undefined);
  assert.equal(channels.operation("a"), undefined);
  channels.sent(open("b", account));
  channels.sent({ kind: "close", channel_key: "b" });
  assert.equal(channels.received(opened("b")), undefined);
  assert.equal(channels.operation("b"), undefined);
});

test("same-cut replay selects only the signed holder event on the active Account channel", async () => {
  const delivered = [];
  let send, receive;
  const server = { onClose() {}, send() {}, onMessage(handler) { receive = handler; } };
  const client = {
    connectToServer: () => server, url: () => "wss://station.example/_arkret/ws",
    onClose() {}, send(message) { delivered.push(message); }, onMessage(handler) { send = handler; },
  };
  const cut = await installSubscriptionCut({ routeWebSocket: async (_, handler) => handler(client) }, false);
  for (const [id, operation] of [["a", account], ["b", signal]]) {
    send(JSON.stringify(open(id, operation)));
    receive(JSON.stringify(opened(id)));
  }
  const frame = (channel_key, event_id, realms_page = {}) => JSON.stringify({
    kind: "data", channel_key, payload: { kind: "delta", realms_page, account_data: {
      events: [{ kind: "ak.account_data.set", event_id, payload: { key: "ak.push_rules", tombstone: true } }],
    } },
  });
  const intended = frame("a", "reset");
  const messages = [frame("b", "reset"), frame("a", "old"), frame("a", "reset", { realm: {} }), intended];
  delivered.length = 0;
  await cut.repeatSameCut("reset", async () => messages.forEach(receive));
  assert.deepEqual(delivered, [...messages, ...Array(20).fill(intended)]);
  assert.equal(cut.proof().exact_duplicate_account_frames, 20);
});
