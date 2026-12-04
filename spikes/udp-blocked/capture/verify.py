# SPDX-License-Identifier: AGPL-3.0-only
"""Checks MESSAGE-INTEGRITY and FINGERPRINT of every captured STUN message,
so the vectors are known good before T1 and T2 use them.

The long-term key (RFC 8489 9.2.2) is MD5(username ":" realm ":" password),
and with TURN REST credentials the password is
base64(HMAC-SHA1(secret, username)).

  python3 -I capture/verify.py --secret s5-spike-secret vectors/turn-*.jsonl
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import struct


def attrs(msg):
    i = 20
    while i + 4 <= len(msg):
        t, n = struct.unpack("!HH", msg[i : i + 4])
        yield t, i, msg[i + 4 : i + 4 + n]
        i += 4 + n + ((4 - n % 4) % 4)


def check(msg, key):
    out = {}
    for t, at, v in attrs(msg):
        if t == 0x0008:  # MESSAGE-INTEGRITY covers the header with the length cut after it
            head = msg[:2] + struct.pack("!H", at + 24 - 20) + msg[4:at]
            out["mi"] = (
                hmac.compare_digest(hmac.new(key, head, hashlib.sha1).digest(), v) if key else None
            )
        if t == 0x8028:  # FINGERPRINT
            head = msg[:2] + struct.pack("!H", at + 8 - 20) + msg[4:at]
            out["fp"] = (binascii.crc32(head) ^ 0x5354554E) & 0xFFFFFFFF == struct.unpack("!I", v)[
                0
            ]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secret", required=True)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args()
    bad = 0
    total = {"mi": 0, "fp": 0}
    for path in a.files:
        user = realm = None
        for line in open(path):
            r = json.loads(line)
            if r.get("kind") != "stun":
                continue
            msg = bytes.fromhex(r["hex"])
            for x in r["attributes"]:
                if x["name"] == "USERNAME":
                    user = x["value"]
                if x["name"] == "REALM":
                    realm = x["value"]
            key = None
            if user and realm:
                pw = base64.b64encode(
                    hmac.new(a.secret.encode(), user.encode(), hashlib.sha1).digest()
                )
                key = hashlib.md5(f"{user}:{realm}:".encode() + pw).digest()
            res = check(msg, key)
            for k, ok in res.items():
                if ok is None:
                    continue
                total[k] += 1
                if not ok:
                    bad += 1
                    print(f"BAD {k}: {path} {r['dir']} {r['method']} {r['class']}")
    print(f"checked MESSAGE-INTEGRITY {total['mi']}, FINGERPRINT {total['fp']}, bad {bad}")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
