import assert from "node:assert/strict";
import { createSocket } from "node:dgram";
import { once } from "node:events";
import test from "node:test";
import { startLoopbackStun } from "./loopback-stun.mjs";

test("loopback STUN responds only to a valid Binding Request and maps the sender", { timeout: 5000 }, async t => {
  const server = await startLoopbackStun();
  t.after(() => server.close());
  assert.equal(server.address().address, "127.0.0.1");
  const peer = createSocket("udp4");
  peer.bind(0, "127.0.0.1");
  await once(peer, "listening");
  t.after(() => peer.close());
  const requested = Buffer.from("000100002112a4420102030405060708090a0b0c", "hex");
  const result = once(peer, "message");
  const send = data => peer.send(data, server.address().port, "127.0.0.1");
  send(requested.subarray(0, 7));
  for (const offset of [1, 3, 4]) {
    const malformed = Buffer.from(requested);
    malformed[offset] ^= 1;
    malformed[8] = 0xff;
    send(malformed);
  }
  send(requested);
  const [response, from] = await result;
  assert.equal(from.port, server.address().port);
  assert.equal(response.length, 32);
  assert.equal(response.subarray(0, 4).toString("hex"), "0101000c");
  assert.deepEqual(response.subarray(4, 20), requested.subarray(4));
  assert.equal(response.subarray(20, 26).toString("hex"), "002000080001");
  assert.equal(response.readUInt16BE(26) ^ 0x2112, peer.address().port);
  assert.equal(response.readUInt32BE(28) ^ 0x2112a442, 0x7f000001);
});
