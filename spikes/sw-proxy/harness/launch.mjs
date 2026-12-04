// SPDX-License-Identifier: AGPL-3.0-only
//
// Launch options that make Playwright browsers act like the browsers people
// use, where it matters for this spike.
//
// Playwright starts Chromium with ThirdPartyStoragePartitioning turned off.
// Chrome has it on, so storage, Service Workers and cookies of a frame from
// another site are in a partition. We take that one feature out of
// Playwright's --disable-features list. Firefox: see below.

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const require = createRequire(import.meta.url);

function playwrightDisabledFeatures() {
  const core = path.dirname(require.resolve("playwright-core/package.json"));
  const src = readFileSync(path.join(core, "lib/coreBundle.js"), "utf8");
  const start = src.indexOf("disabledFeatures = [\n");
  const at = src.indexOf('"ThirdPartyStoragePartitioning"');
  const begin = src.lastIndexOf("disabledFeatures = [", at);
  const end = src.indexOf("].filter(Boolean)", at);
  if (start < 0 || begin < 0 || end < 0)
    throw new Error("cannot find Playwright's feature list");
  return [
    ...src.slice(begin, end).matchAll(/^\s*"([A-Za-z0-9]+)",?\s*$/gm),
  ].map((m) => m[1]);
}

export function launchOptions(name, opts = {}) {
  if (name === "chromium") {
    const all = playwrightDisabledFeatures();
    const args = [
      "--disable-features=" +
        all.filter((f) => f !== "ThirdPartyStoragePartitioning").join(","),
    ];
    // The HTTPS front uses Caddy's local CA. Chromium refuses Service
    // Workers on a certificate error, unless it is told to trust all.
    if (opts.https) args.push("--ignore-certificate-errors");
    return { ignoreDefaultArgs: ["--disable-features=" + all.join(",")], args };
  }
  if (name === "firefox") {
    const prefs = {
      // Playwright sets 4 and turns CHIPS off. Firefox's default is 5
      // (Total Cookie Protection: storage of frames from other sites is in
      // a partition), with CHIPS on.
      "network.cookie.cookieBehavior": 5,
      "network.cookie.CHIPS.enabled": true,
    };
    if (opts.https) {
      // Firefox refuses Service Workers on a page with a certificate error;
      // this test pref lets them work.
      prefs["dom.serviceWorkers.testing.enabled"] = true;
    }
    if (opts.fastIdle) {
      // Only for the cold start test: stop idle workers after 1 s (the
      // default is 30 s). This also stops workers that still stream an
      // answer, so other tests must not use it.
      prefs["dom.serviceWorkers.idle_timeout"] = 1000;
      prefs["dom.serviceWorkers.idle_extended_timeout"] = 2000;
    }
    return { firefoxUserPrefs: prefs };
  }
  return {};
}
