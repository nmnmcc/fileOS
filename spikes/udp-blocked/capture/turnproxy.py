# SPDX-License-Identifier: AGPL-3.0-only
"""A logging proxy between a browser and a TURN server, for spike S5.

It writes every STUN/TURN message in both directions as JSON lines, with
the raw bytes in hex and the attributes decoded, so the messages can be test
vectors for our own TURN server (T1) and client (T2). ChannelData frames and
Send/Data indications are counted, and the first few are kept.

  python3 -I turnproxy.py --tcp 127.0.0.1:4443 --to 127.0.0.1:3478 --out x.jsonl
  python3 -I turnproxy.py --udp 127.0.0.1:3479 --to 127.0.0.1:3478 --out x.jsonl
  python3 -I turnproxy.py --tls 127.0.0.1:4444 --cert c.pem --key k.pem --to 127.0.0.1:3478 --out x.jsonl

With --tls the proxy ends TLS itself (self-signed) and talks plain TCP to the
server, so the messages inside TLS can be seen.
"""

import argparse
import json
import select
import socket
import ssl
import struct
import threading
import time

METHODS = {
    0x001: "Binding",
    0x003: "Allocate",
    0x004: "Refresh",
    0x006: "Send",
    0x007: "Data",
    0x008: "CreatePermission",
    0x009: "ChannelBind",
    0x00A: "Connect",
    0x00B: "ConnectionBind",
    0x00C: "ConnectionAttempt",
}
CLASSES = {0: "request", 1: "indication", 2: "success", 3: "error"}
ATTRS = {
    0x0001: "MAPPED-ADDRESS",
    0x0006: "USERNAME",
    0x0008: "MESSAGE-INTEGRITY",
    0x0009: "ERROR-CODE",
    0x000A: "UNKNOWN-ATTRIBUTES",
    0x000C: "CHANNEL-NUMBER",
    0x000D: "LIFETIME",
    0x0012: "XOR-PEER-ADDRESS",
    0x0013: "DATA",
    0x0014: "REALM",
    0x0015: "NONCE",
    0x0016: "XOR-RELAYED-ADDRESS",
    0x0017: "REQUESTED-ADDRESS-FAMILY",
    0x0018: "EVEN-PORT",
    0x0019: "REQUESTED-TRANSPORT",
    0x001A: "DONT-FRAGMENT",
    0x001C: "MESSAGE-INTEGRITY-SHA256",
    0x001D: "PASSWORD-ALGORITHM",
    0x001E: "USERHASH",
    0x0020: "XOR-MAPPED-ADDRESS",
    0x0022: "RESERVATION-TOKEN",
    0x0024: "PRIORITY",
    0x0025: "USE-CANDIDATE",
    0x8000: "ADDITIONAL-ADDRESS-FAMILY",
    0x8001: "ADDRESS-ERROR-CODE",
    0x8002: "PASSWORD-ALGORITHMS",
    0x8003: "ALTERNATE-DOMAIN",
    0x8004: "ICMP",
    0x8022: "SOFTWARE",
    0x8023: "ALTERNATE-SERVER",
    0x8027: "CACHE-TIMEOUT",
    0x8028: "FINGERPRINT",
    0x8029: "ICE-CONTROLLED",
    0x802A: "ICE-CONTROLLING",
    0x802B: "RESPONSE-ORIGIN",
    0x802C: "OTHER-ADDRESS",
    0xC057: "GOOG-NETWORK-INFO",
}
MAGIC = 0x2112A442
KEEP_PER_KIND = 4  # Data/Send/ChannelData frames kept in full, per direction


class Log:
    def __init__(self, path):
        self.f = open(path, "a")
        self.lock = threading.Lock()
        self.t0 = time.time()
        self.counts = {}

    def write(self, rec):
        rec["t_ms"] = round((time.time() - self.t0) * 1000, 1)
        with self.lock:
            self.f.write(json.dumps(rec) + "\n")
            self.f.flush()

    def count(self, key):
        with self.lock:
            self.counts[key] = self.counts.get(key, 0) + 1
            return self.counts[key]


def xaddr(v, tid):
    fam = v[1]
    port = struct.unpack("!H", v[2:4])[0] ^ (MAGIC >> 16)
    if fam == 1:
        a = struct.unpack("!I", v[4:8])[0] ^ MAGIC
        return f"{socket.inet_ntoa(struct.pack('!I', a))}:{port}"
    key = struct.pack("!I", MAGIC) + tid
    a = bytes(x ^ y for x, y in zip(v[4:20], key))
    return f"[{socket.inet_ntop(socket.AF_INET6, a)}]:{port}"


def decode(msg):
    t, ln = struct.unpack("!HH", msg[:4])
    tid = msg[8:20]
    method = (t & 0x000F) | ((t & 0x00E0) >> 1) | ((t & 0x3E00) >> 2)
    cls = ((t >> 4) & 1) | ((t >> 7) & 2)
    attrs = []
    i = 20
    while i + 4 <= len(msg):
        at, al = struct.unpack("!HH", msg[i : i + 4])
        v = msg[i + 4 : i + 4 + al]
        name = ATTRS.get(at, f"0x{at:04X}")
        a = {"type": f"0x{at:04X}", "name": name, "len": al}
        if name.startswith("XOR-") and "ADDRESS" in name:
            a["value"] = xaddr(v, tid)
        elif name in ("USERNAME", "REALM", "NONCE", "SOFTWARE"):
            a["value"] = v.decode("utf-8", "replace")
        elif name == "REQUESTED-TRANSPORT":
            a["value"] = {17: "UDP", 6: "TCP"}.get(v[0], v[0])
        elif name in ("REQUESTED-ADDRESS-FAMILY", "ADDITIONAL-ADDRESS-FAMILY"):
            a["value"] = {1: "IPv4", 2: "IPv6"}.get(v[0], v[0])
        elif name in ("LIFETIME", "PRIORITY"):
            a["value"] = struct.unpack("!I", v)[0]
        elif name == "CHANNEL-NUMBER":
            a["value"] = f"0x{struct.unpack('!H', v[:2])[0]:04X}"
        elif name == "ERROR-CODE":
            a["value"] = f"{v[2] * 100 + v[3]} {v[4:].decode('utf-8', 'replace')}"
        elif name in ("DATA",):
            a["value"] = f"{len(v)} bytes, first byte {v[0] if v else None}"
        else:
            a["hex"] = v.hex()
        attrs.append(a)
        i += 4 + al + ((4 - al % 4) % 4)
    return {
        "method": METHODS.get(method, f"0x{method:03X}"),
        "class": CLASSES[cls],
        "length": ln,
        "transaction": tid.hex(),
        "attributes": attrs,
    }


def record(log, conn, direction, frame):
    """One whole frame (STUN message or ChannelData) from the stream."""
    if frame[0] >> 6 == 0 and len(frame) >= 20:
        d = decode(frame)
        kind = f"{d['method']} {d['class']}"
        n = log.count((conn, direction, kind))
        if d["method"] in ("Send", "Data") and n > KEEP_PER_KIND:
            return
        log.write({"conn": conn, "dir": direction, "kind": "stun", **d, "hex": frame.hex()})
    elif 0x40 <= frame[0] <= 0x7F:
        n = log.count((conn, direction, "ChannelData"))
        if n <= KEEP_PER_KIND:
            ch, ln = struct.unpack("!HH", frame[:4])
            log.write(
                {
                    "conn": conn,
                    "dir": direction,
                    "kind": "channel-data",
                    "channel": f"0x{ch:04X}",
                    "length": ln,
                    "inner_first_byte": frame[4] if ln else None,
                    "hex": frame[: 4 + min(ln, 64)].hex(),
                    "note": "hex cut to 64 bytes of data",
                }
            )
    else:
        log.write({"conn": conn, "dir": direction, "kind": "unknown", "hex": frame[:64].hex()})


class Framer:
    """Splits a TURN-over-TCP stream into STUN messages and ChannelData."""

    def __init__(self):
        self.buf = b""

    def push(self, b):
        self.buf += b
        out = []
        while len(self.buf) >= 4:
            if self.buf[0] >> 6 == 0:
                n = 20 + struct.unpack("!H", self.buf[2:4])[0]
            elif 0x40 <= self.buf[0] <= 0x7F:
                ln = struct.unpack("!H", self.buf[2:4])[0]
                n = 4 + ln + ((4 - ln % 4) % 4)  # padded over TCP (RFC 8656)
            else:
                out.append(self.buf)
                self.buf = b""
                break
            if len(self.buf) < n:
                break
            out.append(self.buf[:n])
            self.buf = self.buf[n:]
        return out


def pipe(log, conn, a, b, direction, framer):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            for f in framer.push(d):
                record(log, conn, direction, f)
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def serve_tcp(log, listen, to, tls_ctx, label):
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(listen)
    ls.listen(16)
    n = 0
    while True:
        c, addr = ls.accept()
        n += 1
        conn = f"{label}-{n}"
        if tls_ctx:
            try:
                c = tls_ctx.wrap_socket(c, server_side=True)
            except (ssl.SSLError, OSError) as e:
                log.write({"conn": conn, "kind": "tls-handshake-failed", "error": str(e)})
                continue
            log.write(
                {"conn": conn, "kind": "tls-ok", "version": c.version(), "cipher": c.cipher()[0]}
            )
        s = socket.create_connection(to)
        log.write({"conn": conn, "kind": "open", "from": f"{addr[0]}:{addr[1]}"})
        threading.Thread(target=pipe, args=(log, conn, c, s, "c2s", Framer()), daemon=True).start()
        threading.Thread(target=pipe, args=(log, conn, s, c, "s2c", Framer()), daemon=True).start()


def serve_udp(log, listen, to):
    ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ls.bind(listen)
    ups = {}  # client addr -> upstream socket
    while True:
        r, _, _ = select.select([ls, *ups.values()], [], [], 1)
        for s in r:
            if s is ls:
                d, addr = ls.recvfrom(65536)
                if addr not in ups:
                    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    u.connect(to)
                    ups[addr] = u
                    log.write(
                        {"conn": f"udp-{len(ups)}", "kind": "open", "from": f"{addr[0]}:{addr[1]}"}
                    )
                conn = f"udp-{list(ups).index(addr) + 1}"
                record(log, conn, "c2s", d)
                ups[addr].send(d)
            else:
                d = s.recv(65536)
                addr = next(k for k, v in ups.items() if v is s)
                conn = f"udp-{list(ups).index(addr) + 1}"
                record(log, conn, "s2c", d)
                ls.sendto(d, addr)


def hostport(s):
    h, p = s.rsplit(":", 1)
    return (h, int(p))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tcp")
    ap.add_argument("--udp")
    ap.add_argument("--tls")
    ap.add_argument("--cert")
    ap.add_argument("--key")
    ap.add_argument("--to", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    log = Log(a.out)
    to = hostport(a.to)
    ts = []
    if a.tcp:
        ts.append(
            threading.Thread(
                target=serve_tcp, args=(log, hostport(a.tcp), to, None, "tcp"), daemon=True
            )
        )
    if a.tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(a.cert, a.key)
        ts.append(
            threading.Thread(
                target=serve_tcp, args=(log, hostport(a.tls), to, ctx, "tls"), daemon=True
            )
        )
    if a.udp:
        ts.append(threading.Thread(target=serve_udp, args=(log, hostport(a.udp), to), daemon=True))
    for t in ts:
        t.start()
    for t in ts:
        t.join()


if __name__ == "__main__":
    main()
