# SPDX-License-Identifier: AGPL-3.0-only
# /// script
# requires-python = ">=3.11"
# dependencies = ["playwright==1.65.3"]
# ///
"""Opens the S5 test page in Chromium, Firefox and WebKit (Playwright) and
prints one JSON result per browser.

uv run browsers.py --url 'http://localhost:18580/?policy=relay&turn=...' \
    [--browsers chromium,firefox,webkit] [--out results.jsonl] [--label x]
"""

import argparse
import json
import time

from playwright.sync_api import sync_playwright

ap = argparse.ArgumentParser()
ap.add_argument("--url", required=True)
ap.add_argument("--browsers", default="chromium,firefox,webkit")
ap.add_argument("--out")
ap.add_argument("--label", default="")
ap.add_argument("--save-sdp", help="folder for offer-<browser>.sdp and answer-<browser>.sdp")
ap.add_argument("--chrome-arg", action="append", default=[])
ap.add_argument(
    "--firefox-pref", action="append", default=[], help="name=value (true/false/int/str)"
)
a = ap.parse_args()


def pref(v):
    if v in ("true", "false"):
        return v == "true"
    try:
        return int(v)
    except ValueError:
        return v


with sync_playwright() as pw:
    for name in a.browsers.split(","):
        bt = getattr(pw, name)
        kw = {}
        if name == "chromium" and a.chrome_arg:
            kw["args"] = a.chrome_arg
        if name == "firefox" and a.firefox_pref:
            kw["firefox_user_prefs"] = {
                k: pref(v) for k, v in (p.split("=", 1) for p in a.firefox_pref)
            }
        b = bt.launch(**kw)
        page = b.new_page()
        console = []
        page.on("console", lambda m: console.append(m.text))
        t = time.time()
        try:
            page.goto(a.url)
            res = page.evaluate("runTest()")
        except Exception as e:  # noqa: BLE001
            res = {"error": str(e).splitlines()[0]}
        res["browser"] = name
        res["version"] = b.version
        res["label"] = a.label
        res["wallSeconds"] = round(time.time() - t, 2)
        if console:
            res["console"] = console[-5:]
        b.close()
        offer, answer = res.pop("offer", None), res.pop("answer", None)
        if a.save_sdp and offer:
            with open(f"{a.save_sdp}/offer-{name}.sdp", "w") as f:
                f.write(offer)
            if answer:
                with open(f"{a.save_sdp}/answer-{name}.sdp", "w") as f:
                    f.write(answer)
        line = json.dumps(res)
        print(line, flush=True)
        if a.out:
            with open(a.out, "a") as f:
                f.write(line + "\n")
