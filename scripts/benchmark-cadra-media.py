"""Linux and macOS loopback only. Local tickets measure RTC behavior, not Station admission."""
import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import runpy
import secrets
import signal
import subprocess
import sys
import time
import threading


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def measure(options, mode):
    root = Path(__file__).resolve().parents[2]
    recorder = root / "cadra/recorder/livekit_audio.py"
    limit = runpy.run_path(str(recorder))["MAX_LEASE_SECONDS"]
    count = 1440000 if mode in ("full", "loss") else 12000
    args = [sys.executable, "-B", "-I", str(root / "cotest/scripts/cadra-audio-track.py"),
            str(options.server.resolve(strict=True)), str(options.packages.resolve(strict=True)),
            str(recorder), str(root / "coland/scripts/recording_disconnect.py"), str(limit)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, start_new_session=True) as peer:
        overflow = threading.Event()
        lost = threading.Event()

        def diagnostics():
            for row in peer.stderr:
                if row.strip() == b"RTC_RECORDER_FAILURE AudioOverflow":
                    overflow.set()
                if row.strip() == b"RTC_RECORDER_FAILURE SelectedTrackLost":
                    lost.set()
                if row.startswith((b"RTC_RECORDER_FAILURE ", b"RTC_SUBSCRIBER_CONNECT ")):
                    print(row.decode(errors="replace").strip(), file=sys.stderr)

        drain = threading.Thread(target=diagnostics, daemon=True)
        drain.start()
        try:
            key, secret = secrets.token_hex(10), secrets.token_hex(28)
            peer.stdin.write(json.dumps([key, secret]).encode()+b"\n")
            peer.stdin.flush()
            if peer.stdout.readline().strip() != b"ARMED":
                raise RuntimeError("recorder unavailable")
            signal.alarm(65)
            now = int(time.time())
            grant = dict(roomJoin=True, room="loopback", canPublish=False, canSubscribe=True,
                         canPublishData=False, hidden=False, recorder=False)
            claims = dict(iss=key, sub="listener", iat=now, nbf=now, exp=now+limit, video=grant)
            body = ".".join(encode(json.dumps(row).encode()) for row in
                            ({"alg": "HS256", "typ": "JWT"}, claims))
            token = body+"."+encode(hmac.digest(secret.encode(), body.encode(), "sha256"))
            lease = dict(issuer=key, room=grant["room"], cut="fixture-cut", start="fixture-opening",
                         service="local-test", participant=claims["sub"], until=claims["exp"],
                         token=token, samples=count)
            started = time.monotonic()
            peer.stdin.write(json.dumps([lease]).encode()+b"\n")
            peer.stdin.flush()
            if not peer.stdout.readline().startswith(b"TRACK "):
                raise RuntimeError("missing track")
            times = []
            step = 4800 if count >= 48000 else 480
            expected = [0, *range(0, count, step), count]
            for seq, sample in enumerate(expected):
                if peer.stdout.readline().strip() != f"CHECK {seq} {sample}".encode():
                    raise RuntimeError("discontinuous frame count")
                times.append(time.monotonic())
                stop = mode in ("loss", "stall") and sample > 0
                reply = ("stall" if mode == "stall" else "unpublish") if stop else f"allow {seq}"
                peer.stdin.write(f"{reply}\n".encode())
                peer.stdin.flush()
                if stop:
                    break
            line = peer.stdout.readline().strip()
            if stop:
                if line != (b"STALLED" if mode == "stall" else b"TRACK_LOST"):
                    raise RuntimeError("unexpected response to interrupted permit")
            else:
                if line != f"PCM_BYTES={count*2}".encode():
                    raise RuntimeError("bad payload length")
                data = peer.stdout.read(count*2)
                if len(data) != count*2 or not any(data):
                    raise RuntimeError("truncated or silent track")
            if peer.stdout.read(1):
                raise RuntimeError("unexpected trailing data")
            _, status, usage = os.wait4(peer.pid, 0)
            peer.returncode = os.waitstatus_to_exitcode(status)
            if peer.returncode:
                raise RuntimeError("failed cleanup")
            drain.join(timeout=3)
            if mode == "stall" and not overflow.is_set():
                raise RuntimeError("missing overflow signal")
            if mode == "loss" and not lost.is_set():
                raise RuntimeError("missing track withdrawal")
            gaps = sorted(round((b-a)*1000, 3) for a,b in zip(times[1:-2],times[2:-1]))
            print(json.dumps(dict(mode=mode, pcm_bytes=0 if stop else count*2, checks=len(times),
                                  queue_overflow=overflow.is_set(), track_withdrawn=lost.is_set(),
                                  elapsed_s=round(time.monotonic()-started,3),
                                  frame_interval_p95_ms=gaps[int(.95*len(gaps))] if gaps else None,
                                  peak_child_rss_kib=usage.ru_maxrss // 1024 if sys.platform == "darwin" else usage.ru_maxrss)),
                  flush=True)
        finally:
            signal.alarm(0)
            if peer.poll() is None:
                try:
                    os.killpg(peer.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                peer.wait()
            drain.join(timeout=3)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", type=Path, required=True)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--modes", nargs="+", choices=["short","full","stall","loss"],
                        default=["short","full","stall","loss"])
    options = parser.parse_args()

    def expired(*_):
        raise TimeoutError("loopback benchmark stalled")
    signal.signal(signal.SIGALRM, expired)
    # Warm the native executable before issuing a short-lived test ticket.
    subprocess.run([options.server.resolve(strict=True), "--version"], check=True,
                   stdout=subprocess.DEVNULL, timeout=90)
    for mode in options.modes:
        signal.alarm(300)
        measure(options, mode)
        signal.alarm(0)


if __name__ == "__main__":
    main()
