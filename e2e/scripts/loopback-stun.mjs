// A run-local IPv4 STUN Binding service. Chrome and this service share the
// same host. No external discovery, authentication, relay or packet logging.
import { createSocket } from "node:dgram";
import { networkInterfaces } from "node:os";
import { once } from "node:events";
import { pathToFileURL } from "node:url";

export async function startLoopbackStun() {
  const socket = createSocket("udp4");
  const cookie = 0x2112a442;
  // Chrome may bind its ICE socket to a local interface even when the
  // discovery address is loopback. Only answer addresses owned by this host.
  const addresses = new Set(Object.values(networkInterfaces()).flat().filter(
    address => address?.family === "IPv4").map(address => address.address));
  socket.on("message", (message, peer) => {
    // Support only the attribute-free Binding Request sent by Chromium.
    if (!addresses.has(peer.address) || message.length !== 20 ||
        message.readUInt16BE(0) !== 0x0001 || message.readUInt16BE(2) !== 0 ||
        message.readUInt32BE(4) !== cookie) return;
    // RFC 8489 sections 5 and 14.2. Echo the transaction ID and return
    // XOR-MAPPED-ADDRESS using the source port and local IPv4 interface.
    const reply = Buffer.alloc(32);
    reply.writeUInt16BE(0x0101, 0);
    reply.writeUInt16BE(12, 2);
    message.copy(reply, 4, 4, 20);
    reply.writeUInt16BE(0x0020, 20);
    reply.writeUInt16BE(8, 22);
    reply[25] = 1;
    reply.writeUInt16BE(peer.port ^ (cookie >>> 16), 26);
    const ip = Buffer.from(peer.address.split(".").map(Number));
    reply.writeUInt32BE((ip.readUInt32BE(0) ^ cookie) >>> 0, 28);
    socket.send(reply, peer.port, peer.address);
  });
  socket.bind(0, "127.0.0.1");
  await once(socket, "listening");
  return socket;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const socket = await startLoopbackStun();
  console.log("stun:127.0.0.1:" + socket.address().port);
}
