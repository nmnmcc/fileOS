# SPDX-License-Identifier: AGPL-3.0-only
"""Send numbered UDP packets over lo and count how many come out of order (for netem)."""

import socket
import struct
import sys
import threading

N = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
r = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
r.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
r.bind(("127.0.0.1", 0))
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 << 20)
res = {}


def rx():
    r.settimeout(2)
    last = -1
    ooo = 0
    got = 0
    try:
        while True:
            d = r.recv(2000)
            n = struct.unpack("!I", d[:4])[0]
            got += 1
            if n < last:
                ooo += 1
            last = max(last, n)
    except socket.timeout:
        pass
    res.update(got=got, ooo=ooo)


t = threading.Thread(target=rx)
t.start()
pad = b"x" * 1196
err = 0
for i in range(N):
    try:
        s.sendto(struct.pack("!I", i) + pad, r.getsockname())
    except OSError:
        err += 1
t.join()
print("sent", N, "send_err", err, "got", res["got"], "out_of_order", res["ooo"])
