#!/usr/bin/env python3
"""
Fleet metering shim: sits in front of sing-box (VLESS + WebSocket).

- Listens on $PORT (the public port the platform routes to).
- For WebSocket upgrades: relays the handshake to sing-box on
  127.0.0.1:$UPSTREAM_PORT, then sniffs ONLY the first client->server
  WebSocket frame(s) to extract the VLESS UUID (version byte + 16 bytes).
  After that it is a dumb byte pipe that counts up/down bytes per UUID.
  No byte is ever modified.
- Non-WebSocket requests get a plain "200 ok" (platform health checks).
- Every $REPORT_INTERVAL seconds (default 300) it POSTs per-UUID deltas
  to $REPORT_URL as JSON: {"node":..., "ts":..., "buckets":[{"uuid","up","down"}]}.
  Counters only advance past a bucket once the POST succeeds; failed
  reports are kept in memory AND persisted to $SPOOL_FILE, and are
  re-sent on the next round / after a restart. Nothing is dropped.
- UUIDs not in the allowlist ($UUIDS / $UUID env, same vars sing-box
  uses) are relayed (sing-box will reject them) but never counted.

Pure standard library. Typical RSS ~15 MB.
"""

import asyncio
import json
import os
import sys
import time
import urllib.request
import uuid as uuidlib

LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("PORT", "8080"))
UPSTREAM_HOST = os.environ.get("UPSTREAM_HOST", "127.0.0.1")
UPSTREAM_PORT = int(os.environ.get("UPSTREAM_PORT", "18080"))
REPORT_URL = os.environ.get("REPORT_URL", "")
REPORT_TOKEN = os.environ.get("REPORT_TOKEN", "")
NODE_NAME = os.environ.get("NODE_NAME", "unknown")
BOOT_ID = uuidlib.uuid4().hex
REPORT_INTERVAL = float(os.environ.get("REPORT_INTERVAL", "300"))
SPOOL_FILE = os.environ.get("SPOOL_FILE", "/tmp/meter-spool.json")
DEBUG = bool(os.environ.get("SHIM_DEBUG"))


def dbg(*a):
    if DEBUG:
        print("[shim][dbg]", *a, flush=True)


def build_allowlist():
    raw = os.environ.get("UUIDS") or os.environ.get("UUID") or ""
    out = set()
    for part in raw.replace(",", " ").split():
        part = part.strip().lower()
        if part:
            out.add(part)
    return out


ALLOWLIST = build_allowlist()

# uuid -> [up, down] not yet acknowledged by the collector
pending = {}
pending_lock = asyncio.Lock()


def spool_save():
    try:
        tmp = SPOOL_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(pending, f)
        os.replace(tmp, SPOOL_FILE)
    except OSError:
        pass


def spool_load():
    global pending
    try:
        with open(SPOOL_FILE) as f:
            data = json.load(f)
        pending = {str(k): [int(v[0]), int(v[1])] for k, v in data.items()}
    except Exception:
        pending = {}


async def add_traffic(user_uuid, up, down):
    if user_uuid is None or (up == 0 and down == 0):
        return
    async with pending_lock:
        cur = pending.setdefault(user_uuid, [0, 0])
        cur[0] += up
        cur[1] += down
        spool_save()


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post_report(payload):
    headers = {"Content-Type": "application/json"}
    if REPORT_TOKEN:
        headers["x-report-token"] = REPORT_TOKEN
    req = urllib.request.Request(
        REPORT_URL,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    # Never route collector traffic through http_proxy env proxies.
    with _OPENER.open(req, timeout=15) as resp:
        return 200 <= resp.status < 300


async def reporter():
    if not REPORT_URL:
        print("[shim] REPORT_URL not set; reporting disabled", flush=True)
        return
    seq = 0
    queued = None  # (payload, snapshot) built but not yet acknowledged;
    # retried verbatim (same boot+seq) so the collector can dedup it.
    while True:
        await asyncio.sleep(REPORT_INTERVAL)
        if queued is None:
            async with pending_lock:
                snapshot = {k: list(v) for k, v in pending.items() if v[0] or v[1]}
            if not snapshot:
                continue
            seq += 1
            payload = {
                "node": NODE_NAME,
                "ts": int(time.time()),
                "boot": BOOT_ID,
                "seq": seq,
                "buckets": [
                    {"uuid": k, "up": v[0], "down": v[1]}
                    for k, v in snapshot.items()
                ],
            }
            queued = (payload, snapshot)
        payload, snapshot = queued
        try:
            ok = await asyncio.get_running_loop().run_in_executor(
                None, post_report, payload
            )
        except Exception as e:
            print(f"[shim] report failed ({e}); will retry next round", flush=True)
            ok = False
        if ok:
            async with pending_lock:
                for k, v in snapshot.items():
                    if k in pending:
                        pending[k][0] -= v[0]
                        pending[k][1] -= v[1]
                        if pending[k][0] <= 0 and pending[k][1] <= 0:
                            del pending[k]
                spool_save()
            print(f"[shim] reported {len(snapshot)} bucket(s)", flush=True)
            queued = None


class VlessSniffer:
    """Incrementally parse client->server WS frames until the VLESS
    header's UUID (payload bytes 1..17) is known. Feed raw stream bytes;
    parsing stops as soon as the UUID is resolved."""

    def __init__(self):
        self.done = False
        self.uuid = None
        self._buf = bytearray()
        self._payload = bytearray()
        self._state = "header"  # header -> extlen -> mask -> payload
        self._need = 0
        self._mask = None
        self._mask_pos = 0
        self._payload_left = 0
        self._is_data = False

    def feed(self, data):
        if self.done:
            return
        self._buf += data
        while not self.done:
            if self._state == "header":
                if len(self._buf) < 2:
                    return
                b0, b1 = self._buf[0], self._buf[1]
                del self._buf[:2]
                opcode = b0 & 0x0F
                self._is_data = opcode in (0, 1, 2)
                self._masked = bool(b1 & 0x80)
                length = b1 & 0x7F
                if length == 126:
                    self._state, self._need = "extlen", 2
                elif length == 127:
                    self._state, self._need = "extlen", 8
                else:
                    self._payload_left = length
                    self._state = "mask" if self._masked else "payload"
            elif self._state == "extlen":
                if len(self._buf) < self._need:
                    return
                self._payload_left = int.from_bytes(self._buf[: self._need], "big")
                del self._buf[: self._need]
                self._state = "mask" if self._masked else "payload"
            elif self._state == "mask":
                if len(self._buf) < 4:
                    return
                self._mask = bytes(self._buf[:4])
                del self._buf[:4]
                self._mask_pos = 0
                self._state = "payload"
            elif self._state == "payload":
                if self._payload_left == 0:
                    self._state = "header"
                    continue
                if not self._buf:
                    return
                take = min(self._payload_left, len(self._buf))
                chunk = bytes(self._buf[:take])
                del self._buf[:take]
                self._payload_left -= take
                if self._is_data:
                    if self._mask:
                        chunk = bytes(
                            b ^ self._mask[(self._mask_pos + i) % 4]
                            for i, b in enumerate(chunk)
                        )
                    self._mask_pos += take
                    self._payload += chunk
                    if len(self._payload) >= 17:
                        raw = bytes(self._payload[1:17])
                        try:
                            found = str(uuidlib.UUID(bytes=raw)).lower()
                        except ValueError:
                            found = None
                        if found and (not ALLOWLIST or found in ALLOWLIST):
                            self.uuid = found
                        self.done = True
                        return
                else:
                    self._mask_pos += take
                if self._payload_left == 0:
                    self._state = "header"


async def handle_client(reader, writer):
    peer = writer.get_extra_info("peername")
    try:
        header = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
    except Exception:
        writer.close()
        return
    low = header.lower()
    if b"websocket" not in low or b"upgrade" not in low:
        # Health checks / stray HTTP: answer directly, never touch sing-box.
        try:
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
                b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
            )
            await writer.drain()
        except Exception:
            pass
        writer.close()
        return
    try:
        up_reader, up_writer = await asyncio.open_connection(
            UPSTREAM_HOST, UPSTREAM_PORT
        )
    except Exception as e:
        print(f"[shim] upstream connect failed: {e}", flush=True)
        writer.close()
        return
    try:
        up_writer.write(header)
        await up_writer.drain()
        resp = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"), 15)
        writer.write(resp)
        await writer.drain()
        status_line = resp.split(b"\r\n", 1)[0]
        if b" 101" not in status_line:
            # Upgrade refused (e.g. bad path): plain splice, no counting.
            await _splice_plain(reader, writer, up_reader, up_writer)
            return
        await _splice_counted(reader, writer, up_reader, up_writer)
    except Exception:
        pass
    finally:
        for w in (writer, up_writer):
            try:
                w.close()
            except Exception:
                pass


async def _splice_plain(reader, writer, up_reader, up_writer):
    async def pump(r, w):
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                w.write(data)
                await w.drain()
        except Exception:
            pass

    t1 = asyncio.create_task(pump(reader, up_writer))
    t2 = asyncio.create_task(pump(up_reader, writer))
    _, pending_tasks = await asyncio.wait(
        {t1, t2}, return_when=asyncio.FIRST_COMPLETED
    )
    for t in pending_tasks:
        t.cancel()


async def _splice_counted(reader, writer, up_reader, up_writer):
    sniffer = VlessSniffer()
    counters = {"up": 0, "down": 0}

    async def pump_c2s():
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                counters["up"] += len(data)
                if not sniffer.done:
                    sniffer.feed(data)
                up_writer.write(data)
                await up_writer.drain()
        except Exception:
            pass

    async def pump_s2c():
        try:
            while True:
                data = await up_reader.read(65536)
                if not data:
                    break
                counters["down"] += len(data)
                writer.write(data)
                await writer.drain()
        except Exception:
            pass

    t1 = asyncio.create_task(pump_c2s())
    t2 = asyncio.create_task(pump_s2c())
    _, pending_tasks = await asyncio.wait(
        {t1, t2}, return_when=asyncio.FIRST_COMPLETED
    )
    for t in pending_tasks:
        t.cancel()
    try:
        await asyncio.gather(t1, t2, return_exceptions=True)
    except Exception:
        pass
    dbg("conn closed uuid=", sniffer.uuid, "up=", counters["up"], "down=", counters["down"])
    await add_traffic(sniffer.uuid, counters["up"], counters["down"])


async def main():
    spool_load()
    if pending:
        print(f"[shim] restored unreported buckets from spool: {pending}", flush=True)
    server = await asyncio.start_server(handle_client, LISTEN_HOST, LISTEN_PORT)
    print(
        f"[shim] listening on {LISTEN_HOST}:{LISTEN_PORT} -> "
        f"{UPSTREAM_HOST}:{UPSTREAM_PORT}, node={NODE_NAME}, "
        f"report_interval={REPORT_INTERVAL}s, allowlist={len(ALLOWLIST)} uuid(s)",
        flush=True,
    )
    asyncio.create_task(reporter())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
