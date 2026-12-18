"""Loopback LiveKit server and publisher for the independent Cadra recorder.

Only admission checks and decoded mono audio cross the private control pipe.
The test room has no external participants and no production credentials.
"""
import asyncio
import base64
import hmac
import json
import math
import os
import runpy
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


def start_server(key, secret):
    # Only retry a confirmed bind collision before any RTC identity connects.
    for attempt in range(3):
        with socket.socket() as api, socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            for sock in (api, tcp, udp):
                sock.bind(("127.0.0.1", 0))
            config = {"port": api.getsockname()[1], "bind_addresses": ["127.0.0.1"], "keys": {key: secret},
                      "rtc": {"tcp_port": tcp.getsockname()[1], "udp_port": udp.getsockname()[1],
                              "node_ip": "127.0.0.1", "use_external_ip": False},
                      "logging": {"level": "error"}}
        with os.fdopen(os.memfd_create("livekit"), "wb") as cfg, os.fdopen(os.memfd_create("sfudiag"), "w+b") as diag:
            cfg.write(json.dumps(config).encode())
            cfg.flush()
            fd = cfg.fileno()
            server = subprocess.Popen([sys.argv[1], "--config", f"/proc/self/fd/{fd}"],
                                      pass_fds=(fd,), stdout=diag, stderr=diag)
            try:
                for _ in range(100):
                    if server.poll() is not None:
                        diag.seek(0)
                        if b"address already in use" in diag.read(65536).lower():
                            print("RTC_SFU_BIND_COLLISION", file=sys.stderr, flush=True)
                            break
                        raise RuntimeError(f"SFU startup exit {server.returncode}")
                    try:
                        with socket.create_connection(("127.0.0.1", config["port"]), timeout=0.2):
                            return server, config
                    except OSError:
                        time.sleep(0.05)
                else:
                    raise TimeoutError("SFU readiness")
            except BaseException:
                server.kill()
                server.wait()
                raise
    raise RuntimeError("SFU port collision limit")


def encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=")


def publisher_ticket(key, secret, room):
    now = int(time.time())
    grant = {"roomJoin": True, "room": room, "canPublish": True,
             "canSubscribe": False, "canPublishData": False, "hidden": False, "recorder": False}
    claims = {"iss": key, "sub": "publisher", "iat": now, "exp": now + 30, "nbf": now, "video": grant}
    body = b".".join(encode(json.dumps(item).encode()) for item in
                     ({"alg": "HS256", "typ": "JWT"}, claims))
    return (body + b"." + encode(hmac.digest(secret.encode(), body, "sha256"))).decode()


async def capture(worker, binding):
    lease, secret = binding
    key, name = lease["issuer"], lease["room"]
    server, config = await asyncio.to_thread(start_server, key, secret)
    sender = rtc.Room()

    async def send(source, other):
        samples = struct.pack("<480h", *(int(4000 * math.sin(i * math.pi / 24)) for i in range(480)))
        while True:
            await source.capture_frame(rtc.AudioFrame(samples, 48000, 1, 480))
            await other.capture_frame(rtc.AudioFrame(bytes(960), 48000, 1, 480))
            await asyncio.sleep(0.01)

    task = None
    try:
        url = "ws://127.0.0.1:" + str(config["port"])
        await sender.connect(url, publisher_ticket(key, secret, name))
        source = rtc.AudioSource(48000, 1)
        publication = await sender.local_participant.publish_track(
            rtc.LocalAudioTrack.create_audio_track("tone", source),
            rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_MICROPHONE))
        other = rtc.AudioSource(48000, 1)
        ignored = await sender.local_participant.publish_track(
            rtc.LocalAudioTrack.create_audio_track("unselected", other),
            rtc.TrackPublishOptions(source=rtc.TrackSource.SOURCE_SCREENSHARE_AUDIO))
        if ignored.sid == publication.sid:
            raise RuntimeError("distinct track required")
        task = asyncio.create_task(send(source, other))
        # Only Coland signs the subscriber JWT. SFU credentials stay with the fixture.
        cut, start, service = lease["cut"], lease["start"], lease["service"]
        lease.update(url=url, publisher="publisher", track=publication.sid, samples=12000)
        worker.stdin.write(json.dumps(lease).encode() + b"\n")
        await worker.stdin.drain()
        while True:
            line = await worker.stdout.readline()
            if not line:
                raise RuntimeError(f"recorder closed before PCM, exit {worker.returncode}")
            if line.startswith(b"PCM="):
                if await worker.wait() != 0:
                    raise RuntimeError(f"recorder failed after PCM, exit {worker.returncode}")
                return line.strip().decode()
            actual_cut, opening, recording_service, sequence, count = json.loads(line)
            if (actual_cut, opening, recording_service) != (cut, start, service):
                raise RuntimeError("changed capture binding")
            print("CHECK", sequence, count, flush=True)
            response = await asyncio.to_thread(sys.stdin.readline)
            if response.strip() == "deny":
                # Keep the RTC worker blocked on a sample until the SFU has evicted it.
                disconnect = runpy.run_path(sys.argv[4])["disconnect"]
                origin = f"http://127.0.0.1:{config['port']}"
                if not await asyncio.to_thread(disconnect, origin, key, secret, lease):
                    raise RuntimeError("old participant was not connected")
                if await asyncio.to_thread(disconnect, origin, key, secret, lease):
                    raise RuntimeError("non-idempotent eviction")
            worker.stdin.write(response.encode())
            await worker.stdin.drain()
            if response.strip() == "deny":
                if await worker.stdout.read() or await worker.wait() == 0:
                    raise RuntimeError("revoked release")
                return "EVICTED_DENIED"
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        try:
            await asyncio.wait_for(sender.disconnect(), 3)
        finally:
            server.terminate()
            try:
                server.wait(3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


async def run():
    packages = sys.argv[2]
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-B", "-c",
        "import sys,runpy;sys.path.insert(0,sys.argv[1]);runpy.run_path(sys.argv[2],run_name='__main__')",
        packages, sys.argv[3], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        if await child.stdout.readline() != b"ARMED\n":
            raise RuntimeError("recorder unavailable")
        print("ARMED", flush=True)
        binding = json.loads(await asyncio.to_thread(sys.stdin.readline))
        print(await asyncio.wait_for(capture(child, binding), 22), flush=True)
    finally:
        if child.returncode is None:
            child.kill()
            await child.wait()


if __name__ == "__main__":
    asyncio.run(run())
