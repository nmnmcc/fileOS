# SPDX-License-Identifier: AGPL-3.0-only
"""Runs spike S1 on this machine and writes out/results.json and out/tables.md.

    cargo build --release
    uv run --with playwright==1.65.3 python run.py [--repeat 5] [--only nodes|browsers|direct]

Everything stays on this machine. The "internet" is one address of this
machine (--ip; by default the address of en0). A node behind a NAT has an
inside address no one can reach (192.0.2.x), and the NAT in its process takes
a new port on the "internet" address for each mapping. Nodes send nothing to
other addresses.

Why not 127.0.0.1: Firefox gathers ICE candidates only on the interface of the
default route when the page does not use the camera or microphone, and it
never pairs with loopback then. On the test Mac the default route is a proxy's
TUN interface, and packets to its own address there are lost. The en0 address
works for all three browsers.
"""

import argparse
import functools
import json
import statistics
import subprocess
import threading
import time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).parent
BIN = ROOT / "target" / "release" / "rtc-nat"
OUT = ROOT / "out"
RELAY, RELAY_TAMPER_OFFERS, RELAY_TAMPER_ANSWERS = 18100, 18102, 18103
HTTP, STUN, LITE = 18101, 13478, 19000
PROCS = []
IP = "127.0.0.1"


def default_ip():
    try:
        return (
            subprocess.check_output(["ipconfig", "getifaddr", "en0"], text=True).strip()
            or "127.0.0.1"
        )
    except OSError, subprocess.CalledProcessError:
        return "127.0.0.1"


def start(args, log=None):
    p = subprocess.Popen(
        [str(BIN), *args],
        stdout=open(log, "w") if log else subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    PROCS.append(p)
    return p


def stop(p):
    p.kill()
    p.wait()


def lines(path):
    out = []
    for l in Path(path).read_text().splitlines():
        try:
            out.append(json.loads(l))
        except json.JSONDecodeError:
            pass
    return out


def key_of(name):
    return json.loads(subprocess.check_output([str(BIN), "key", "--name", name]))


def wait_ready(log, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if Path(log).exists() and any(e.get("ev") == "ready" for e in lines(log)):
            return next(e for e in lines(log) if e.get("ev") == "ready")
        time.sleep(0.02)
    raise RuntimeError(f"not ready: {log}")


def node_args(name, nat, line, relay=RELAY, impair_in=False):
    loss, delay, jitter = line
    a = ["node", "--name", name, "--relay", f"ws://127.0.0.1:{relay}/", "--ip", IP]
    a += ["--stun", f"{IP}:{STUN}", "--nat", nat]
    a += ["--loss", str(loss), "--delay-ms", str(delay), "--jitter-ms", str(jitter)]
    if impair_in:
        a += ["--impair-in", "yes"]
    return a


LINES = {
    "clean": (0, 0, 0),
    "5% 50ms": (0.05, 50, 10),
    "20% 100ms": (0.2, 100, 30),
}


def run_nodes(repeat):
    """Two str0m nodes, each behind its own NAT. Each impairs what it sends."""
    results = []
    pairs = [
        ("none", "none"),
        ("full", "full"),
        ("restricted", "restricted"),
        ("symmetric", "full"),
        ("restricted", "symmetric"),
        ("symmetric", "symmetric"),
    ]
    for a, b in pairs:
        for lname, line in LINES.items():
            if (a, b) in [
                ("restricted", "symmetric"),
                ("symmetric", "symmetric"),
            ] and lname != "clean":
                continue
            for i in range(repeat):
                blog = OUT / f"node-b-{a}-{b}.log"
                pb = start(node_args("node-b", b, line), blog)
                wait_ready(blog)
                alog = OUT / f"node-a-{a}-{b}.log"
                pa = start(
                    node_args("node-a", a, line) + ["--call", "node-b", "--give-up", "15"], alog
                )
                pa.wait(timeout=25)
                stop(pb)
                r = next(
                    (e for e in lines(alog) if e.get("ev") == "result"),
                    {"ok": False, "why": "no result"},
                )
                r.update(kind="nodes", a=a, b=b, line=lname, i=i)
                results.append(r)
                print(f"nodes {a:10} {b:10} {lname:9} #{i} ok={r['ok']} open={r.get('open_ms')}")
    return results


def launch(pw, name, flags):
    if name == "chromium":
        args = [
            "--allow-loopback-in-peer-connection",
            "--disable-features=WebRtcHideLocalIpsWithMdns",
        ]
        return pw.chromium.launch(args=args if flags else [])
    if name == "firefox":
        prefs = {
            "media.peerconnection.ice.loopback": True,
            "media.peerconnection.ice.obfuscate_host_addresses": False,
        }
        return pw.firefox.launch(firefox_user_prefs=prefs if flags else {})
    return pw.webkit.launch()


def browser_once(browser, url, timeout_s=25):
    page = browser.new_page()
    try:
        page.goto(url)
        page.wait_for_function("window.result !== null", timeout=timeout_s * 1000)
        return page.evaluate("window.result")
    except Exception as e:  # a page that never finishes is a result too
        return {"ok": False, "why": f"runner: {type(e).__name__}"}
    finally:
        page.close()


def run_browsers(repeat, names):
    from playwright.sync_api import sync_playwright

    node_key = key_of("node-n")["key"]
    results = []
    scenarios = [
        # (name, nat, line, relay, extra query, browser flags)
        ("none clean", "none", "clean", RELAY, "", True),
        ("full clean", "full", "clean", RELAY, "", True),
        ("restricted clean", "restricted", "clean", RELAY, "", True),
        ("symmetric clean", "symmetric", "clean", RELAY, "", True),
        ("restricted 5% 50ms", "restricted", "5% 50ms", RELAY, "", True),
        ("restricted 20% 100ms", "restricted", "20% 100ms", RELAY, "", True),
        ("restricted clean, default browser settings", "restricted", "clean", RELAY, "", False),
        ("relay changes offers", "restricted", "clean", RELAY_TAMPER_OFFERS, "", True),
        ("relay changes answers", "restricted", "clean", RELAY_TAMPER_ANSWERS, "", True),
        ("forged answer signature", "restricted", "clean", RELAY, "&forge=1", True),
    ]
    with sync_playwright() as pw:
        for sname, nat, lname, relay, extra, flags in scenarios:
            log = OUT / f"node-n-{sname.replace(' ', '_').replace(',', '').replace('%', 'pc')}.log"
            pn = start(node_args("node-n", nat, LINES[lname], relay, impair_in=True), log)
            wait_ready(log)
            for bname in names:
                b = launch(pw, bname, flags)
                for i in range(repeat):
                    url = (
                        f"http://127.0.0.1:{HTTP}/index.html?mode=signal&relay=ws://127.0.0.1:{relay}/"
                        f"&node=node-n&key={node_key}&stun={IP}:{STUN}{extra}"
                    )
                    r = browser_once(b, url)
                    r.update(kind="browser", scenario=sname, browser=bname, i=i)
                    results.append(r)
                    print(
                        f"browser {bname:8} {sname:44} #{i} ok={r.get('ok')} open={r.get('steps', {}).get('open')}"
                        f" why={r.get('why') or r.get('refused_by_browser') or r.get('refused_by_node') or ''}"
                    )
                b.close()
            stop(pn)
            results.append({"kind": "node-log", "scenario": sname, "events": lines(log)[-60:]})
    return results


def run_direct(repeat, names):
    from playwright.sync_api import sync_playwright

    results = []
    scenarios = [
        ("direct clean", 0.0, 0, False),
        ("direct 5% 50ms", 0.05, 50, False),
        ("direct wrong fingerprint", 0.0, 0, True),
    ]
    with sync_playwright() as pw:
        for sname, loss, delay, wrong in scenarios:
            log = OUT / f"lite-{sname.replace(' ', '_').replace('%', 'pc')}.log"
            pl = start(
                [
                    "lite",
                    "--listen",
                    f"{IP}:{LITE}",
                    "--name",
                    "lite",
                    "--loss",
                    str(loss),
                    "--delay-ms",
                    str(delay),
                ],
                log,
            )
            ready = wait_ready(log)
            fp = ready["fingerprint"]
            if wrong:
                fp = ("00" if fp[:2] != "00" else "11") + fp[2:]
            for bname in names:
                b = launch(pw, bname, True)
                for i in range(repeat):
                    url = f"http://127.0.0.1:{HTTP}/index.html?mode=direct&ip={IP}&port={LITE}&fp={fp}&give_up=15000"
                    r = browser_once(b, url)
                    r.update(kind="direct", scenario=sname, browser=bname, i=i)
                    results.append(r)
                    print(
                        f"direct  {bname:8} {sname:26} #{i} ok={r.get('ok')} open={r.get('steps', {}).get('open')} why={r.get('why', '')}"
                    )
                b.close()
            stop(pl)
            results.append({"kind": "lite-log", "scenario": sname, "events": lines(log)[-40:]})
    return results


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))] if xs else None


def fmt(x):
    return "-" if x is None else f"{x:.0f} ms"


def tables(results):
    md = []
    nodes = [r for r in results if r.get("kind") == "nodes"]
    if nodes:
        md += ["## Node to node (real UDP sockets on this machine)", ""]
        md += [
            "| A | B | line, each way | open | open median | open max | RTT median |",
            "|---|---|---|---|---|---|---|",
        ]
        keys = []
        for r in nodes:
            k = (r["a"], r["b"], r["line"])
            if k not in keys:
                keys.append(k)
        for k in keys:
            rs = [r for r in nodes if (r["a"], r["b"], r["line"]) == k]
            ok = [r for r in rs if r["ok"]]
            o = [r["open_ms"] for r in ok]
            rtt = [r["rtt_ms_median"] for r in ok if r.get("rtt_ms_median") is not None]
            md.append(
                f"| {k[0]} | {k[1]} | {k[2]} | {len(ok)}/{len(rs)} | {fmt(statistics.median(o) if o else None)} "
                f"| {fmt(max(o) if o else None)} | {('%.2f ms' % statistics.median(rtt)) if rtt else '-'} |"
            )
        md.append("")
    for kind, title in [
        ("browser", "Browser to node, with signaling"),
        ("direct", "Browser to ICE-lite node, no signaling"),
    ]:
        rs_all = [r for r in results if r.get("kind") == kind]
        if not rs_all:
            continue
        md += [f"## {title}", ""]
        md += [
            "| case | browser | open | open median | open max | RTT median | pair (browser side -> node) | not open because |"
        ]
        md += ["|---|---|---|---|---|---|---|---|"]
        keys = []
        for r in rs_all:
            k = (r["scenario"], r["browser"])
            if k not in keys:
                keys.append(k)
        for k in keys:
            rs = [r for r in rs_all if (r["scenario"], r["browser"]) == k]
            ok = [r for r in rs if r.get("ok")]
            o = [r["steps"]["open"] for r in ok]
            rtt = [r["rtt_ms_median"] for r in ok]
            kinds = [
                f"{r['pair']['local'].split()[0]} -> {r['pair']['remote'].split()[0]}"
                for r in ok
                if r.get("pair")
            ]
            pairs = [f"{k} ({kinds.count(k)})" for k in sorted(set(kinds))]
            why = sorted(
                {
                    r.get("refused_by_browser") or r.get("refused_by_node") or r.get("why") or ""
                    for r in rs
                    if not r.get("ok")
                }
            )
            md.append(
                f"| {k[0]} | {k[1]} | {len(ok)}/{len(rs)} | {fmt(statistics.median(o) if o else None)} | {fmt(max(o) if o else None)} "
                f"| {('%.2f ms' % statistics.median(rtt)) if rtt else '-'} | {'; '.join(pairs) or '-'} | {'; '.join(w for w in why if w) or '-'} |"
            )
        md.append("")
    return "\n".join(md)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repeat", type=int, default=5)
    ap.add_argument("--only", default="")
    ap.add_argument("--browsers", default="chromium,firefox,webkit")
    ap.add_argument("--ip", default="")
    ap.add_argument(
        "--tables", default="", help="only remake the tables from these results files (comma list)"
    )
    o = ap.parse_args()
    if o.tables:
        rs = [r for f in o.tables.split(",") for r in json.loads(Path(f).read_text())]
        print(tables(rs))
        return
    global IP
    IP = o.ip or default_ip()
    print("test internet address:", IP)
    OUT.mkdir(exist_ok=True)
    names = o.browsers.split(",")

    class Quiet(SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass

    handler = functools.partial(Quiet, directory=str(ROOT / "web"))
    httpd = ThreadingHTTPServer(("127.0.0.1", HTTP), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    start(["relay", "--listen", f"127.0.0.1:{RELAY}"])
    start(["relay", "--listen", f"127.0.0.1:{RELAY_TAMPER_OFFERS}", "--tamper", "offers"])
    start(["relay", "--listen", f"127.0.0.1:{RELAY_TAMPER_ANSWERS}", "--tamper", "answers"])
    start(["stun", "--listen", f"{IP}:{STUN}"])
    time.sleep(0.3)
    results = []
    try:
        if o.only in ("", "nodes"):
            results += run_nodes(o.repeat)
        if o.only in ("", "browsers"):
            results += run_browsers(o.repeat, names)
        if o.only in ("", "direct"):
            results += run_direct(o.repeat, names)
    finally:
        for p in PROCS:
            p.kill()
        httpd.shutdown()
    suffix = f"-{o.only}" if o.only else ""
    (OUT / f"results{suffix}.json").write_text(json.dumps(results, indent=1))
    # A copy to keep in git: no addresses of this machine, no candidate lists.
    for r in results:
        r.pop("candidates", None)
    (OUT / f"results{suffix}-public.json").write_text(
        json.dumps(results, indent=1).replace(IP, "<test-ip>")
    )
    t = tables(results)
    (OUT / f"tables{suffix}.md").write_text(t)
    print(t)


if __name__ == "__main__":
    main()
