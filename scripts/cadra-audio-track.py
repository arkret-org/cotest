"""Loopback LiveKit server and publisher for the independent Cadra recorder.

Only admission checks and decoded mono audio cross the private control pipe.
The test room has no external participants and no production credentials.
"""
import asyncio
import base64
import errno
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import runpy
import secrets
import socket
import struct
import subprocess
import sys
import time

# All signaling belongs to the ephemeral loopback room.
for variable in list(os.environ):
    if variable.lower() in {"all_proxy", "http_proxy", "https_proxy"}:
        del os.environ[variable]
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

if len(sys.argv) > 2 and sys.argv[2]:
    sys.path.insert(0, sys.argv[2])
# Reserve the inherited pipe for control records and exact-length PCM.
# Native publisher diagnostics can otherwise split a binary frame.
sys.stdout = os.fdopen(os.dup(1), "w", newline="\n")
with open(os.devnull, "w") as sink:
    os.dup2(sink.fileno(), 1)
from livekit import rtc


def owns_listener(pid, port):
    # A successful TCP handshake may belong to a different concurrent test.
    # Never hand the publisher token to a listener outside our SFU child.
    if os.name == "nt":
        import ctypes
        table = ctypes.windll.iphlpapi.GetExtendedTcpTable
        size = ctypes.c_ulong()
        # TCP_TABLE_OWNER_PID_LISTENER for IPv4, with MIB_TCPROW_OWNER_PID rows.
        if table(None, ctypes.byref(size), False, socket.AF_INET, 3, 0) != 122:
            return False
        buf = ctypes.create_string_buffer(size.value)
        if table(buf, ctypes.byref(size), False, socket.AF_INET, 3, 0):
            return False
        rows, = struct.unpack_from("<I", buf)
        for i in range(rows):
            state, ip, local, owner = struct.unpack_from("<I4sI8xI", buf, 4 + i * 24)
            if (state == 2 and ip == socket.inet_aton("127.0.0.1")
                    and socket.ntohs(local & 0xffff) == port and owner == pid):
                return True
        return False
    if sys.platform == "darwin":
        probe = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), "-iTCP:" + str(port),
             "-sTCP:LISTEN", "-Fn"], capture_output=True, text=True, timeout=2)
        return probe.returncode == 0 and f"n127.0.0.1:{port}" in probe.stdout.splitlines()
    root = Path("/proc") / str(pid)
    wanted = f"0100007F:{port:04X}"
    with (root / "net/tcp").open() as table:
        sockets = {f"socket:[{row[9]}]" for line in table
                   if len(row := line.split()) >= 10 and row[1] == wanted and row[3] == "0A"}
    if sockets:
        for fd in (root / "fd").iterdir():
            try:
                if os.readlink(fd) in sockets:
                    return True
            except FileNotFoundError:
                continue
    return False


def reserve_test_port(sock):
    # The child cannot inherit these listeners. Stay out of the ephemeral
    # range so outgoing connections cannot take a port during the handoff.
    first, low = 32768, 10000
    if sys.platform.startswith("linux"):
        first = int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
        low = max(low, int(Path("/proc/sys/net/ipv4/ip_unprivileged_port_start").read_text()))
    if first > low:
        for _ in range(32):
            try:
                sock.bind(("127.0.0.1", low + secrets.randbelow(first - low)))
                return
            except OSError as error:
                if error.errno != errno.EADDRINUSE and getattr(error, "winerror", 0) != 10013:
                    raise
    sock.bind(("127.0.0.1", 0))


def start_server(key, secret):
    # Only retry a confirmed bind collision before any RTC identity connects.
    for attempt in range(3):
        with socket.socket() as api, socket.socket(type=socket.SOCK_DGRAM) as udp:
            for sock in (api, udp):
                reserve_test_port(sock)
            config = {"port": api.getsockname()[1], "bind_addresses": ["127.0.0.1"], "keys": {key: secret},
                      "rtc": {"tcp_port": 0, "udp_port": udp.getsockname()[1],
                              "node_ip": "127.0.0.1", "use_external_ip": False,
                              "enable_loopback_candidate": True, "ips": {"includes": ["127.0.0.1/32"]}},
                      "logging": {"level": "warn"}}
        # Windows WebRTC needs an interface candidate. The hosted workflow
        # blocks external ingress before opting in. Keep signaling on loopback.
        if os.name == "nt" and os.environ.get("COTEST_MEDIA_PRIVATE_ICE") == "1":
            networks = [ipaddress.ip_network(cidr) for cidr in
                        ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
            addresses = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
            ip = next((row[4][0] for row in addresses
                       if any(ipaddress.ip_address(row[4][0]) in net for net in networks)), None)
            if not ip:
                raise RuntimeError("no private Windows RTC adapter")
            with socket.socket(type=socket.SOCK_DGRAM) as local:
                local.bind((ip, config["rtc"]["udp_port"]))
            config["rtc"].update(node_ip=ip, ips={"includes": [ip + "/32"]})
        if os.name == "nt" or sys.platform == "darwin":
            # The config never enters the command line or the filesystem.
            server = subprocess.Popen([sys.argv[1]], env=dict(os.environ, LIVEKIT_CONFIG=json.dumps(config)),
                                      stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            try:
                for _ in range(1200):
                    if server.poll() is not None:
                        raise RuntimeError(f"SFU startup exit {server.returncode}")
                    if owns_listener(server.pid, config["port"]) and server.poll() is None:
                        return server, config
                    time.sleep(0.05)
                raise TimeoutError("SFU readiness")
            except BaseException:
                server.kill()
                server.wait()
                raise
        with os.fdopen(os.memfd_create("livekit"), "wb") as cfg, os.fdopen(os.memfd_create("sfudiag"), "w+b") as diag:
            cfg.write(json.dumps(config).encode())
            cfg.flush()
            fd = cfg.fileno()
            server = subprocess.Popen([sys.argv[1], "--config", f"/proc/self/fd/{fd}"],
                                      pass_fds=(fd,), stdout=diag, stderr=diag)
            try:
                for _ in range(1200):
                    if server.poll() is not None:
                        diag.seek(0)
                        if b"address already in use" in diag.read(65536).lower():
                            print("RTC_SFU_BIND_COLLISION", file=sys.stderr, flush=True)
                            break
                        raise RuntimeError(f"SFU startup exit {server.returncode}")
                    try:
                        if owns_listener(server.pid, config["port"]) and server.poll() is None:
                            server.diagnostics = os.dup(diag.fileno())
                            return server, config
                    except (ProcessLookupError, FileNotFoundError):
                        pass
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


def publisher_ticket(key, secret, room, until):
    now = int(time.time())
    grant = {"roomJoin": True, "room": room, "canPublish": True,
             "canSubscribe": False, "canPublishData": False, "hidden": False, "recorder": False}
    claims = {"iss": key, "sub": "publisher", "iat": now, "exp": until, "nbf": now, "video": grant}
    body = b".".join(encode(json.dumps(item).encode()) for item in
                     ({"alg": "HS256", "typ": "JWT"}, claims))
    return (body + b"." + encode(hmac.digest(secret.encode(), body, "sha256"))).decode()


def verify_selected_tone(data):
    # 20 ms windows tolerate Opus startup and phase changes between packets.
    matched = 0
    basis = [complex(math.cos(i * math.pi / 24), math.sin(i * math.pi / 24)) for i in range(48)]
    for offset in range(0, len(data) - 1919, 1920):
        block = struct.unpack_from("<960h", data, offset)
        power = sum(x * x for x in block)
        if power > 960 * 500**2:
            amplitude = abs(sum(sum(block[i::48]) * v for i, v in enumerate(basis)))
            matched += 2 * amplitude**2 > 0.65 * power * 960
    if matched * 2 <= len(data) // 1920:
        raise RuntimeError("missing selected tone")


async def capture(worker, binding, key, secret, server, config):
    lease = binding[0]
    if lease["issuer"] != key:
        raise ValueError("unexpected issuer")
    speech = base64.urlsafe_b64decode(binding[1] + "==") if len(binding) == 2 else None
    if speech is not None and len(speech) != 192000:
        raise ValueError("unexpected speech fixture length")
    name = lease["room"]
    sender = rtc.Room()

    subscribed = asyncio.Event()

    async def send(source, other):
        samples = struct.pack("<480h", *(int(4000 * math.sin(i * math.pi / 24)) for i in range(480)))
        pos = 0
        while True:
            if speech:
                # Send silence until the subscriber has actually received a
                # frame. Do not start in the middle of an utterance.
                samples = bytes(960)
                if subscribed.is_set() and pos < len(speech):
                    samples = speech[pos:pos + 960]
                    pos += 960
            await source.capture_frame(rtc.AudioFrame(samples, 48000, 1, 480))
            await other.capture_frame(rtc.AudioFrame(bytes(960), 48000, 1, 480))
            # AudioSource paces long speech via its bounded queue. Sleeping
            # after two asynchronous captures inserts gaps into the speech.
            if not speech:
                await asyncio.sleep(0.01)

    publisher = os.environ.get("COTEST_BROWSER_PUBLISHER")
    browser = None
    task = None
    try:
        url = "ws://127.0.0.1:" + str(config["port"])
        ticket = publisher_ticket(key, secret, name, lease["until"])
        if publisher and not speech:
            env = {k: os.environ[k] for k in ("HOME", "PATH", "TMPDIR", "PLAYWRIGHT_BROWSERS_PATH")
                   if k in os.environ}
            browser = await asyncio.create_subprocess_exec(
                "node", publisher, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env)
            browser.stdin.write(json.dumps([url, ticket]).encode() + b"\n")
            await browser.stdin.drain()
            selected, decoy = json.loads(await asyncio.wait_for(browser.stdout.readline(), 9))
            if not selected or not decoy or selected == decoy:
                raise RuntimeError("distinct browser tracks required")
        else:
            try:
                await sender.connect(url, ticket)
            except rtc.ConnectError:
                raise RuntimeError("RTC_PUBLISHER_CONNECT") from None
            source = rtc.AudioSource(48000, 1, queue_size_ms=150 if speech else 1000)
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
            selected = publication.sid
        # Only Coland signs the subscriber JWT. SFU credentials stay with the fixture.
        cut, start, service = lease["cut"], lease["start"], lease["service"]
        if lease["samples"] not in ((192000,) if speech else (12000, 48000, 1440000)):
            raise ValueError("unexpected sample budget")
        lease.update(url=url, publisher="publisher", track=selected)
        # A governor ahead of this host can issue a not-yet-active SFU token.
        # Delay delivery only. The recorder and SFU still validate the original
        # token, and the original lease deadline never moves.
        payload = lease["token"].split(".")[1]
        not_before = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))["nbf"]
        delay = not_before - time.time()
        if delay > 4:
            raise RuntimeError("lease activation exceeds configured test drift")
        if delay > 0:
            await asyncio.sleep(delay)
        print("TRACK", json.dumps([lease["room"], lease["publisher"], selected]), flush=True)
        worker.stdin.write(json.dumps(lease).encode() + b"\n")
        await worker.stdin.drain()
        while True:
            line = await worker.stdout.readline()
            if not line:
                raise RuntimeError(f"recorder closed before PCM, exit {worker.returncode}")
            if line.startswith(b"PCM_BYTES="):
                size = 2 * lease["samples"]
                if line != f"PCM_BYTES={size}\n".encode():
                    raise RuntimeError("incorrect audio length")
                data = await worker.stdout.readexactly(size)
                if await worker.stdout.read(1) or await worker.wait() != 0 or time.time() >= lease["until"]:
                    raise RuntimeError("failed or expired audio delivery")
                if browser:
                    verify_selected_tone(data)
                    print("Chromium LiveKit 1000 Hz selected track verified", file=sys.stderr, flush=True)
                elif os.environ.get("COTEST_CAPTURE_PHASE") in ("resume", "resume-denied"):
                    verify_selected_tone(data)
                    print("Native LiveKit 1000 Hz selected track verified", file=sys.stderr, flush=True)
                return data
            actual_cut, opening, recording_service, sequence, count = json.loads(line)
            if (actual_cut, opening, recording_service) != (cut, start, service):
                raise RuntimeError("changed capture binding")
            if count > 0:
                subscribed.set()
            print("CHECK", sequence, count, flush=True)
            response = await asyncio.to_thread(sys.stdin.readline)
            if response.strip() == "stall":
                # Performance probe: withhold a permit while publishing continues.
                if count <= 0 or await asyncio.wait_for(worker.stdout.read(), 5) or await worker.wait() != 4:
                    raise RuntimeError("pending overflow released media")
                return "STALLED"
            if response.strip() == "unpublish":
                if count <= 0:
                    raise RuntimeError("no media to interrupt")
                # Leave the unrelated track live and withhold the current permit.
                # Only loss of the selected publication should cancel the capture.
                if browser:
                    browser.stdin.write(b"unpublish\n")
                    await browser.stdin.drain()
                    if await asyncio.wait_for(browser.stdout.readline(), 2) != b"withdrawn\n":
                        raise RuntimeError("browser did not withdraw selected track")
                else:
                    await sender.local_participant.unpublish_track(selected)
                if await asyncio.wait_for(worker.stdout.read(), 3) or await worker.wait() != 3:
                    raise RuntimeError("track loss did not cancel the pending frame")
                return "TRACK_LOST"
            if response.strip() == "deny":
                # Keep the RTC worker blocked on a sample until the SFU has evicted it.
                disconnect = runpy.run_path(sys.argv[4])["disconnect"]
                origin = f"http://127.0.0.1:{config['port']}"
                if not await asyncio.to_thread(disconnect, origin, key, secret, lease):
                    raise RuntimeError("old participant was not connected")
                if await asyncio.to_thread(disconnect, origin, key, secret, lease):
                    raise RuntimeError("non-idempotent eviction")
            try:
                worker.stdin.write(response.encode())
                await worker.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                if response.strip() != "deny":
                    raise
            if response.strip() == "deny":
                if await worker.stdout.read() or await worker.wait() == 0:
                    raise RuntimeError("revoked release")
                return "EVICTED_DENIED"
    except (RuntimeError, TimeoutError, asyncio.CancelledError):
        # Only emit a fixed classification. SFU logs can include room data.
        diagnostics = os.pread(server.diagnostics, 65536, 0) if hasattr(server, "diagnostics") else b""
        if b"could not find any available nodes" in diagnostics:
            print("RTC_SFU_NO_AVAILABLE_NODE", file=sys.stderr, flush=True)
        raise
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        if browser:
            browser.stdin.close()
            try:
                if await asyncio.wait_for(browser.wait(), 4):
                    raise RuntimeError("browser publisher failed")
            except TimeoutError:
                browser.kill()
                await browser.wait()
                raise
        else:
            await asyncio.wait_for(sender.disconnect(), 3)


async def run():
    packages = sys.argv[2]
    child = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-B", "-c",
        "import sys,runpy;sys.argv[1] and sys.path.insert(0,sys.argv[1]);runpy.run_path(sys.argv[2],run_name='__main__')",
        packages, sys.argv[3], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        limit=65536)
    server = None
    try:
        limit = int(sys.argv[5])
        if (await child.stdout.readline()).strip() != f"ARMED {limit}".encode():
            raise RuntimeError("recorder unavailable or subscriber lease limit mismatch")
        # Start the isolated SFU before the controller issues the short-lived
        # subscriber ticket. The recorder never receives the signing secret.
        key, secret = json.loads(await asyncio.to_thread(sys.stdin.readline))
        server, config = await asyncio.to_thread(start_server, key, secret)
        print("ARMED", flush=True)
        binding = json.loads(await asyncio.to_thread(sys.stdin.readline))
        result = await asyncio.wait_for(capture(child, binding, key, secret, server, config), limit)
        if isinstance(result, bytes):
            print(f"PCM_BYTES={len(result)}", flush=True)
            sys.stdout.buffer.write(result)
            sys.stdout.buffer.flush()
        else:
            print(result, flush=True)
    finally:
        if server is not None:
            if hasattr(server, "diagnostics"):
                os.close(server.diagnostics)
            server.terminate()
            try:
                server.wait(3)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        if child.returncode is None:
            child.kill()
            await child.communicate()


if __name__ == "__main__":
    asyncio.run(run())
