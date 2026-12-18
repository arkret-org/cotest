"""One loopback LiveKit publisher and a subscribe-only test recorder.

Only the subscriber's actual decoded mono audio is returned on stdout.
The test room has no external participants and no production credentials.
"""
import asyncio
import base64
import hmac
import json
import math
import os
import secrets
import socket
import struct
import subprocess
import sys
import time

# All traffic belongs to the ephemeral loopback room.
for variable in list(os.environ):
    if variable.lower() in {"all_proxy", "http_proxy", "https_proxy"}:
        del os.environ[variable]
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

if len(sys.argv) > 2:
    sys.path.insert(0, sys.argv[2])
from livekit import rtc


def port(kind=socket.SOCK_STREAM):
    with socket.socket(socket.AF_INET, kind) as lease:
        lease.bind(("127.0.0.1", 0))
        return lease.getsockname()[1]


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def ticket(key, secret, room, identity, publish):
    now = int(time.time())
    grant = {"roomJoin": True, "room": room, "canPublish": publish,
             "canSubscribe": not publish, "canPublishData": False}
    claims = {"iss": key, "sub": identity, "exp": now + 45, "nbf": now - 2, "video": grant}
    body = b".".join(encode(json.dumps(item).encode()) for item in
                     ({"alg": "HS256", "typ": "JWT"}, claims))
    return (body + b"." + encode(hmac.digest(secret.encode(), body, "sha256"))).decode()


async def capture():
    key, secret = secrets.token_hex(12), secrets.token_hex(32)
    name = secrets.token_hex(16)
    config = {"port": port(), "bind_addresses": ["127.0.0.1"], "keys": {key: secret},
              "rtc": {"tcp_port": port(), "udp_port": port(socket.SOCK_DGRAM),
                      "node_ip": "127.0.0.1", "use_external_ip": False},
              "logging": {"level": "error"}}
    fd = os.memfd_create("livekit")
    try:
        os.write(fd, json.dumps(config).encode())
        os.fchmod(fd, 0o600)
        server = subprocess.Popen([sys.argv[1], "--config", f"/proc/self/fd/{fd}"],
                                  pass_fds=(fd,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    finally:
        os.close(fd)
    sender, receiver = rtc.Room(), rtc.Room()
    track_ready = asyncio.get_running_loop().create_future()

    @receiver.on("track_subscribed")
    def subscribed(track, publication, participant):
        if (participant.identity == "publisher" and track.kind == rtc.TrackKind.KIND_AUDIO
                and publication.name == "tone" and not track_ready.done()):
            track_ready.set_result(track)

    async def send(source):
        samples = struct.pack("<480h", *(int(4000 * math.sin(i * math.pi / 24)) for i in range(480)))
        while True:
            await source.capture_frame(rtc.AudioFrame(samples, 48000, 1, 480))
            await asyncio.sleep(0.01)

    task = None
    try:
        for _ in range(100):
            if server.poll() is not None:
                raise RuntimeError("SFU startup failed")
            try:
                with socket.create_connection(("127.0.0.1", config["port"]), timeout=0.2):
                    break
            except OSError:
                await asyncio.sleep(0.05)
        else:
            raise TimeoutError("SFU readiness")
        url = "ws://127.0.0.1:" + str(config["port"])
        await receiver.connect(url, ticket(key, secret, name, "recorder", False))
        await sender.connect(url, ticket(key, secret, name, "publisher", True))
        source = rtc.AudioSource(48000, 1)
        publication = await sender.local_participant.publish_track(
            rtc.LocalAudioTrack.create_audio_track("tone", source),
            rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_MICROPHONE))
        task = asyncio.create_task(send(source))
        track = await track_ready
        if track.sid != publication.sid:
            raise RuntimeError("unexpected track")
        stream = rtc.AudioStream(track, sample_rate=48000, num_channels=1)
        audio = bytearray()
        try:
            async for packet in stream:
                audio.extend(bytes(packet.frame.data))
                if len(audio) >= 24000:
                    break
        finally:
            await stream.aclose()
        if len(audio) < 24000 or max(memoryview(audio)[:24000].cast("h")) < 500:
            raise RuntimeError("missing audible subscriber frames")
        return audio[:24000]
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        try:
            await asyncio.wait_for(asyncio.gather(sender.disconnect(), receiver.disconnect()), 3)
        finally:
            server.terminate()
            try:
                server.wait(3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    print("ARMED", flush=True)
    if sys.stdin.readline().strip() != "start":
        sys.exit(1)
    print("PCM=" + encode(asyncio.run(asyncio.wait_for(capture(), 15))).decode())
