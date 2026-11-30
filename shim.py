#!/usr/bin/env python3
"""
Fleet metering shim: sits in front of sing-box (VLESS + WebSocket).

- Listens on $PORT (the public port the platform routes to).
- For WebSocket upgrades: relays the handshake to sing-box on
  127.0.0.1:$UPSTREAM_PORT, then sniffs ONLY the first client->server
  WebSocket frame(s) to parse the VLESS header: the user UUID and the
  target address (domain or IP literal from the header; the port is
  parsed over but never recorded). After that it is a dumb byte pipe
  that counts up/down bytes per UUID and per (UUID, target host).
  No byte is ever modified.
- Non-WebSocket requests get a plain "200 ok" (platform health checks).
- Every $REPORT_INTERVAL seconds (default 300) it POSTs per-UUID deltas
  to $REPORT_URL as JSON: {"node":..., "ts":..., "boot":..., "seq":...,
  "buckets":[{"uuid","up","down"}],
  "flows":[{"uuid","host","up","down","conns"}]}   (protocol v2;
  "flows" is the per-destination breakdown of the same bytes; older
  collectors ignore the unknown field, so the shim can deploy first).
  Counters only advance past a bucket once the POST succeeds; failed
  reports are kept in memory AND persisted to $SPOOL_FILE, and are
  re-sent on the next round / after a restart. Nothing is dropped.
- UUIDs not in the allowlist ($UUIDS / $UUID env, same vars sing-box
  uses) are relayed (sing-box will reject them) but never counted.

Privacy scope: destination accounting stops at the domain/IP level of
the VLESS target. Full URLs, paths, page titles and search terms are
inside TLS and are never visible to (or recorded by) this shim.

Pure standard library. Typical RSS ~15 MB.
"""

import asyncio
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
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
# (uuid, host) -> [up, down, conns] not yet acknowledged (protocol v2)
pending_flows = {}
pending_lock = asyncio.Lock()

# Per-report destination cap: keep the largest hosts, fold the tail
# into "_other_" so a port-scan/DNS-noise day cannot blow up memory
# or the report payload.
FLOWS_HOST_CAP = 200
OTHER_HOST = "_other_"


def spool_save():
    try:
        tmp = SPOOL_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(
                {
                    "buckets": pending,
                    "flows": [
                        [u, h, v[0], v[1], v[2]]
                        for (u, h), v in pending_flows.items()
                    ],
                },
                f,
            )
        os.replace(tmp, SPOOL_FILE)
    except OSError:
        pass


def spool_load():
    global pending, pending_flows
    try:
        with open(SPOOL_FILE) as f:
            data = json.load(f)
    except Exception:
        pending, pending_flows = {}, {}
        return
    try:
        if isinstance(data, dict) and "buckets" in data:
            # v2 spool format
            pending = {
                str(k): [int(v[0]), int(v[1])] for k, v in data["buckets"].items()
            }
            pending_flows = {}
            for u, h, up, down, conns in data.get("flows", []):
                pending_flows[(str(u), str(h))] = [int(up), int(down), int(conns)]
        else:
            # legacy v1 spool: flat {uuid: [up, down]}
            pending = {str(k): [int(v[0]), int(v[1])] for k, v in data.items()}
            pending_flows = {}
    except Exception:
        pending, pending_flows = {}, {}


async def add_traffic(user_uuid, up, down):
    if user_uuid is None or (up == 0 and down == 0):
        return
    async with pending_lock:
        cur = pending.setdefault(user_uuid, [0, 0])
        cur[0] += up
        cur[1] += down
        spool_save()


async def add_flow(user_uuid, host, up, down):
    # One closed connection's bytes attributed to its VLESS target host.
    # conns counts even zero-byte connections (failed handshakes still
    # show intent); bytes may legitimately be 0.
    if user_uuid is None or not host:
        return
    async with pending_lock:
        cur = pending_flows.setdefault((user_uuid, host), [0, 0, 0])
        cur[0] += up
        cur[1] += down
        cur[2] += 1
        spool_save()


_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Some platforms hand the container a resolver that returns wrong answers
# for the collector host (observed on AletCloud: the shim's direct lookup
# landed on a server presenting a mismatched certificate, so every report
# died with CERTIFICATE_VERIFY_FAILED while the same host verified fine
# through the node's own egress). Fallback for exactly that case: resolve
# the collector via DNS-over-HTTPS (IP-literal endpoints, so no local DNS
# is involved), connect to a returned address directly, and keep full
# TLS verification against the original hostname (SNI + cert check).
_DOH_ENDPOINTS = (
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/resolve",
)


def _doh_resolve(host):
    for base in _DOH_ENDPOINTS:
        try:
            q = urllib.parse.urlencode({"name": host, "type": "A"})
            req = urllib.request.Request(
                f"{base}?{q}", headers={"Accept": "application/dns-json"}
            )
            with _OPENER.open(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
            ips = [
                a["data"]
                for a in data.get("Answer", [])
                if a.get("type") == 1
                and isinstance(a.get("data"), str)
                and a["data"].replace(".", "").isdigit()
            ]
            if ips:
                return ips
        except Exception:
            continue
    return []


def _post_via_doh(body, headers):
    parts = urllib.parse.urlsplit(REPORT_URL)
    host = parts.hostname
    port = parts.port or 443
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    ctx = ssl.create_default_context()
    last_err = None
    for ip in _doh_resolve(host):
        try:
            raw = socket.create_connection((ip, port), timeout=15)
            tls = ctx.wrap_socket(raw, server_hostname=host)
            conn = http.client.HTTPConnection(host, port, timeout=15)
            conn.sock = tls
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return 200 <= resp.status < 300
        except Exception as e:  # try the next resolved address
            last_err = e
            continue
    if last_err is not None:
        raise last_err
    raise OSError(f"DoH resolution returned no addresses for {host}")


def post_report(payload):
    headers = {"Content-Type": "application/json"}
    if REPORT_TOKEN:
        headers["x-report-token"] = REPORT_TOKEN
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        REPORT_URL,
        data=body,
        headers=headers,
        method="POST",
    )
    # Never route collector traffic through http_proxy env proxies.
    try:
        with _OPENER.open(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except urllib.error.URLError as e:
        if not isinstance(e.reason, ssl.SSLError):
            raise
        print(
            "[shim] report TLS failed via system DNS; retrying via DoH",
            flush=True,
        )
        return _post_via_doh(body, headers)


def build_flows_list(flows_snapshot):
    """Flatten {(uuid, host): [up, down, conns]} into the wire list,
    capping distinct hosts at FLOWS_HOST_CAP (largest by bytes kept,
    the tail folded into one "_other_" entry per uuid)."""
    if len(flows_snapshot) <= FLOWS_HOST_CAP:
        items = list(flows_snapshot.items())
    else:
        ranked = sorted(
            flows_snapshot.items(), key=lambda kv: kv[1][0] + kv[1][1], reverse=True
        )
        items = ranked[:FLOWS_HOST_CAP]
        folded = {}
        for (u, _h), v in ranked[FLOWS_HOST_CAP:]:
            o = folded.setdefault(u, [0, 0, 0])
            o[0] += v[0]
            o[1] += v[1]
            o[2] += v[2]
        items += [((u, OTHER_HOST), v) for u, v in folded.items()]
    return [
        {"uuid": u, "host": h, "up": v[0], "down": v[1], "conns": v[2]}
        for (u, h), v in items
    ]


async def reporter():
    if not REPORT_URL:
        print("[shim] REPORT_URL not set; reporting disabled", flush=True)
        return
    seq = 0
    queued = None  # (payload, snapshot, flows_snapshot) built but not yet
    # acknowledged; retried verbatim (same boot+seq) so the collector
    # can dedup it.
    while True:
        await asyncio.sleep(REPORT_INTERVAL)
        if queued is None:
            async with pending_lock:
                snapshot = {k: list(v) for k, v in pending.items() if v[0] or v[1]}
                flows_snapshot = {
                    k: list(v)
                    for k, v in pending_flows.items()
                    if v[0] or v[1] or v[2]
                }
            if not snapshot and not flows_snapshot:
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
            if flows_snapshot:
                payload["flows"] = build_flows_list(flows_snapshot)
            queued = (payload, snapshot, flows_snapshot)
        payload, snapshot, flows_snapshot = queued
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
                for k, v in flows_snapshot.items():
                    if k in pending_flows:
                        cur = pending_flows[k]
                        cur[0] -= v[0]
                        cur[1] -= v[1]
                        cur[2] -= v[2]
                        if cur[0] <= 0 and cur[1] <= 0 and cur[2] <= 0:
                            del pending_flows[k]
                spool_save()
            print(
                f"[shim] reported {len(snapshot)} bucket(s), "
                f"{len(flows_snapshot)} flow(s)",
                flush=True,
            )
            queued = None


class VlessSniffer:
    """Incrementally parse client->server WS frames until the VLESS
    request header is fully parsed. Feed raw stream bytes; parsing
    stops as soon as both the user UUID and the target host are known
    (or the header proves unparseable).

    VLESS request header layout (payload of the first data frame(s)):
        version(1) | uuid(16) | addonsLen(1) | addons(n) |
        command(1: 1=TCP, 2=UDP) | port(2, big-endian) |
        addrType(1: 1=IPv4, 2=domain, 3=IPv6) | address(...)
    The port is stepped over but deliberately never stored."""

    # A real header is < 300 bytes even with addons; anything larger is
    # not a parseable header -- stop buffering rather than grow forever.
    MAX_HEADER = 4096

    def __init__(self):
        self.done = False
        self.uuid = None
        self.host = None
        self._buf = bytearray()
        self._payload = bytearray()
        self._state = "header"  # header -> extlen -> mask -> payload
        self._need = 0
        self._mask = None
        self._mask_pos = 0
        self._payload_left = 0
        self._is_data = False
        self._masked = False

    def _parse_header(self):
        """Try to extract uuid + target host from the accumulated
        payload. Returns True when parsing is finished (successfully
        or not), False when more payload bytes are needed."""
        p = self._payload
        # version(1) + uuid(16) + addonsLen(1)
        if len(p) < 18:
            return False
        raw = bytes(p[1:17])
        try:
            found = str(uuidlib.UUID(bytes=raw)).lower()
        except ValueError:
            found = None
        if found and (not ALLOWLIST or found in ALLOWLIST):
            self.uuid = found
        i = 17
        addons = p[i]
        i += 1 + addons
        # command(1) + port(2) + addrType(1); command/port not recorded
        if len(p) < i + 4:
            return False
        i += 3  # step over command + port
        atype = p[i]
        i += 1
        host = None
        if atype == 1:  # IPv4
            if len(p) < i + 4:
                return False
            host = ".".join(str(b) for b in p[i : i + 4])
        elif atype == 3:  # IPv6
            if len(p) < i + 16:
                return False
            host = str(ipaddress.IPv6Address(bytes(p[i : i + 16])))
        elif atype == 2:  # domain
            if len(p) < i + 1:
                return False
            dlen = p[i]
            i += 1
            if len(p) < i + dlen:
                return False
            host = bytes(p[i : i + dlen]).decode("utf-8", "replace").strip().lower()
        # unknown atype: give up on the host, uuid (if any) still counts
        if host:
            self.host = host
        return True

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
                    if self._parse_header():
                        self.done = True
                        return
                    if len(self._payload) > self.MAX_HEADER:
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
    dbg("conn closed uuid=", sniffer.uuid, "host=", sniffer.host, "up=", counters["up"], "down=", counters["down"])
    await add_traffic(sniffer.uuid, counters["up"], counters["down"])
    if sniffer.host:
        await add_flow(sniffer.uuid, sniffer.host, counters["up"], counters["down"])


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
