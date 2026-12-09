#!/usr/bin/env python3
"""Minimal authenticated TCP relay server.

Written from scratch, stdlib only. Listens on PORT (default 1080).
Also answers plain HTTP GET /health on the same port so a platform
health check can confirm the process is alive.

At startup the server creates its own guest network on the URnetwork
API (no email, no account prepared in advance) and asks it for a
hosted hop in the US. Traffic then leaves through that hop, so the
exit address is a US residential address instead of this host's own.
When the hop is not available (setup refused, hop down, or a single
connection fails) traffic goes out directly, and the setup is retried
in the background.
"""
import asyncio
import ipaddress
import json
import logging
import os
import secrets
import socket
import ssl
import struct
import time
import urllib.error
import urllib.request

logging.basicConfig(
    level=getattr(logging, os.environ.get("LOG_LEVEL", "info").upper(), logging.INFO),
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("relay")

USERNAME = os.environ.get("RELAY_USERNAME", "relayuser")
PASSWORD = os.environ.get("RELAY_PASSWORD", "")
PORT = int(os.environ.get("PORT", "1080"))

API_BASE = os.environ.get("UPSTREAM_API_BASE", "https://api.bringyour.com")
COUNTRY = os.environ.get("UPSTREAM_COUNTRY", "US")
RETRY_SECONDS = int(os.environ.get("BOOTSTRAP_RETRY_SECONDS", "1800"))

# Rate limit: >10 failed logins from one IP in 60s -> block it for 300s.
_failed = {}
_blocked_until = {}


def _blocked(ip):
    until = _blocked_until.get(ip, 0)
    if until and time.time() < until:
        return True
    if until:
        del _blocked_until[ip]
    return False


def _record_fail(ip):
    now = time.time()
    recent = [t for t in _failed.get(ip, []) if now - t < 60]
    recent.append(now)
    _failed[ip] = recent
    if len(recent) >= 10:
        _blocked_until[ip] = now + 300
        _failed[ip] = []
        log.warning("blocking %s for 5m after 10 failed logins", ip)


async def _read_exact(reader, n):
    data = await reader.readexactly(n)
    return data


async def _pipe(reader, writer):
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def _handle_health(reader, writer, first):
    """First bytes looked like HTTP: answer GET /health, else 404."""
    try:
        rest = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5)
    except Exception:
        return
    line = (first + rest).split(b"\r\n", 1)[0].decode("latin1", "ignore")
    parts = line.split(" ")
    path = parts[1] if len(parts) > 1 else "/"
    body = b"ok" if path == "/health" else b"not found"
    code = b"200 OK" if path == "/health" else b"404 Not Found"
    writer.write(b"HTTP/1.1 " + code + b"\r\nContent-Length: " + str(len(body)).encode() +
                 b"\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" + body)
    await writer.drain()


# ---------------------------------------------------------------------------
# Upstream hop: self-bootstrapping guest network + hosted US hop.
# The hop is a plain dict {"host", "port", "token"} or None (direct mode).
# ---------------------------------------------------------------------------
_upstream = None


def _api_post(path, body, token=None):
    """One JSON POST to the URnetwork API. Returns (status, data dict).
    Never raises; network problems come back as status 0."""
    req = urllib.request.Request(
        API_BASE + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read() or b""
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"error": raw.decode("latin1", "ignore")}
    except Exception as exc:
        return 0, {"error": str(exc)}


def _exit_address_via_hop(hop):
    """Best-effort check: ask an IP echo service for our exit address
    through the hop. Returns the address string, or None."""
    try:
        ctx = ssl._create_unverified_context()
        raw = socket.create_connection((hop["host"], hop["port"]), timeout=10)
        sock = ctx.wrap_socket(raw, server_hostname=hop["token"] + "." + hop["host"])
        try:
            sock.sendall(b"CONNECT api.ipify.org:80 HTTP/1.1\r\n"
                         b"Host: api.ipify.org:80\r\n\r\n")
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    return None
                buf += chunk
            if b" 200" not in buf.split(b"\r\n", 1)[0]:
                return None
            sock.sendall(b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\n"
                         b"Connection: close\r\n\r\n")
            data = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            body = data.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in data else b""
            for line in body.decode("latin1", "ignore").splitlines():
                line = line.strip()
                try:
                    ipaddress.ip_address(line)
                    return line
                except ValueError:
                    continue
            return None
        finally:
            sock.close()
    except Exception:
        return None


def _setup_hop_once():
    """Create a fresh guest network and a US hop for it. Returns the hop
    dict, or None when anything fails. Secrets stay in memory only and
    are never logged."""
    name = "relay-" + secrets.token_hex(5)
    status, data = _api_post("/auth/network-create", {
        "terms": True,
        "network_name": name,
        "product_updates": False,
        "result_errors": True,
    })
    net = data.get("network") or {}
    jwt = net.get("by_jwt")
    if status != 200 or not jwt:
        err = data.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else err
        log.warning("guest network setup failed: status=%s err=%s",
                    status, msg or data)
        return None
    log.info("guest network ready: %s", net.get("network_name"))
    status, data = _api_post("/network/auth-client", {
        "description": "relay-gateway",
        "proxy_config": {"initial_device_state": {"country_code": COUNTRY}},
    }, token=jwt)
    result = data.get("proxy_config_result") or {}
    host = result.get("proxy_host")
    port = result.get("https_proxy_port")
    auth = result.get("auth_token")
    if status != 200 or not host or not port or not auth:
        err = data.get("error") or {}
        msg = err.get("message") if isinstance(err, dict) else err
        log.warning("hop setup failed: status=%s err=%s",
                    status, msg or data)
        return None
    hop = {"host": host, "port": int(port), "token": auth}
    exit_ip = _exit_address_via_hop(hop)
    if exit_ip:
        log.info("hop ready via %s:%s exit=%s", host, port, exit_ip)
    else:
        log.info("hop ready via %s:%s (exit check unavailable)", host, port)
    return hop


async def _setup_loop():
    """Keep a hop available: set one up at startup, retry while there is
    none, and drop one whose exit check fails twice in a row."""
    global _upstream
    fails = 0
    while True:
        try:
            if _upstream is None:
                hop = await asyncio.to_thread(_setup_hop_once)
                if hop is not None:
                    _upstream = hop
                    fails = 0
            else:
                alive = await asyncio.to_thread(_exit_address_via_hop, _upstream)
                if alive is None:
                    fails += 1
                    if fails >= 2:
                        log.warning("hop check failed twice, dropping hop")
                        _upstream = None
                        fails = 0
                else:
                    fails = 0
        except Exception as exc:
            log.warning("setup loop error (will retry): %s", exc)
        await asyncio.sleep(RETRY_SECONDS)


async def _dial_via_hop(host, port):
    """Open a tunnel to (host, port) through the hop. Returns
    (reader, writer), or None when there is no hop or the hop refuses."""
    hop = _upstream
    if not hop:
        return None
    try:
        ctx = ssl._create_unverified_context()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                hop["host"], hop["port"], ssl=ctx,
                server_hostname=hop["token"] + "." + hop["host"]),
            timeout=10)
        writer.write(("CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n"
                      % (host, port, host, port)).encode())
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), timeout=10)
        if not line.startswith(b"HTTP/1.1 200") and not line.startswith(b"HTTP/1.0 200"):
            writer.close()
            return None
        while True:
            header = await asyncio.wait_for(reader.readline(), timeout=10)
            if header in (b"\r\n", b"\n", b""):
                break
        return reader, writer
    except Exception as exc:
        log.info("hop dial failed: %s", exc)
        return None


async def handle_client(reader, writer):
    peer = writer.get_extra_info("peername") or ("?", 0)
    ip = peer[0]
    if _blocked(ip):
        log.warning("refusing blocked ip %s", ip)
        writer.close()
        return
    try:
        first = await _read_exact(reader, 1)
    except Exception:
        writer.close()
        return
    # HTTP health check on the same port.
    if first in (b"G", b"H", b"P", b"D", b"O"):
        await _handle_health(reader, writer, first)
        writer.close()
        return
    if first != b"\x05":
        writer.close()
        return
    try:
        nmethods = (await _read_exact(reader, 1))[0]
        methods = await _read_exact(reader, nmethods)
    except Exception:
        writer.close()
        return
    if 0x02 in methods:
        writer.write(b"\x05\x02")  # username/password auth (required)
    else:
        writer.write(b"\x05\xff")  # no acceptable methods
        await writer.drain()
        writer.close()
        return
    await writer.drain()

    authed = True
    if 0x02 in methods:
        authed = False
        try:
            ver = await _read_exact(reader, 1)
            if ver != b"\x01":
                raise ValueError("bad auth version")
            ulen = (await _read_exact(reader, 1))[0]
            user = (await _read_exact(reader, ulen)).decode("utf-8", "ignore")
            plen = (await _read_exact(reader, 1))[0]
            pw = (await _read_exact(reader, plen)).decode("utf-8", "ignore")
        except Exception:
            writer.close()
            return
        if user == USERNAME and pw == PASSWORD:
            authed = True
            writer.write(b"\x01\x00")
        else:
            _record_fail(ip)
            log.warning("failed login for %s from %s", user, ip)
            writer.write(b"\x01\x01")
        await writer.drain()
    if not authed:
        writer.close()
        return

    try:
        ver, cmd, _, atyp = struct.unpack("!BBBB", await _read_exact(reader, 4))
    except Exception:
        writer.close()
        return
    if ver != 0x05 or cmd != 0x01:  # only CONNECT
        writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
        await writer.drain()
        writer.close()
        return
    try:
        if atyp == 0x01:  # IPv4
            raw = await _read_exact(reader, 4)
            host = socket.inet_ntoa(raw)
            host_bytes = raw
        elif atyp == 0x03:  # domain
            dlen = (await _read_exact(reader, 1))[0]
            host = (await _read_exact(reader, dlen)).decode("utf-8", "ignore")
            host_bytes = bytes([dlen]) + host.encode()
        elif atyp == 0x04:  # IPv6
            raw = await _read_exact(reader, 16)
            host = socket.inet_ntop(socket.AF_INET6, raw)
            host_bytes = raw
        else:
            raise ValueError("bad address type")
        dest_port = struct.unpack("!H", await _read_exact(reader, 2))[0]
    except Exception:
        writer.close()
        return

    via = "direct"
    target = await _dial_via_hop(host, dest_port)
    if target is not None:
        target_reader, target_writer = target
        via = "hop"
    else:
        try:
            target_reader, target_writer = await asyncio.wait_for(
                asyncio.open_connection(host, dest_port), timeout=15)
        except Exception as exc:
            log.info("connect %s:%d failed: %s", host, dest_port, exc)
            writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            writer.close()
            return

    local = target_writer.get_extra_info("sockname") or ("0.0.0.0", 0)
    try:
        bind_ip = ipaddress.ip_address(local[0])
        if bind_ip.version == 4:
            reply = b"\x05\x00\x00\x01" + socket.inet_aton(local[0]) + struct.pack("!H", local[1])
        else:
            reply = b"\x05\x00\x00\x04" + socket.inet_pton(socket.AF_INET6, local[0]) + struct.pack("!H", local[1])
    except Exception:
        reply = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    writer.write(reply)
    await writer.drain()
    log.info("relay %s -> %s:%d via %s", ip, host, dest_port, via)
    await asyncio.gather(_pipe(reader, target_writer), _pipe(target_reader, writer))
    writer.close()


async def main():
    server = await asyncio.start_server(handle_client, "0.0.0.0", PORT)
    log.info("listening on 0.0.0.0:%d", PORT)
    asyncio.create_task(_setup_loop())
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
