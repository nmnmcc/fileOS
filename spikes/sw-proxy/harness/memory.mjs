// SPDX-License-Identifier: AGPL-3.0-only
//
// Browser memory during a 500 MiB download, through the line and straight
// from the lab service, each in a new browser, so that the two can be
// compared.
//
//   node memory.mjs [chromium,firefox,webkit] [runs]
//
// "line": topology B, the lab service origin at the top, the download from
// the service's page (in fileOS's frame page) through the Service Worker and
// the line. "straight": a page of the lab service on 127.0.0.1:9000 at the
// top, the same download with no Service Worker and no line. The page reads
// the body and keeps nothing.
//
// Only the browser under test is counted (see rss.mjs). The node must run.
// Results go to out/memory-<browsers>.json.

import { mkdirSync, writeFileSync } from "node:fs";
import { chromium, firefox, webkit } from "playwright";
import { launchOptions } from "./launch.mjs";
import { rssSampler } from "./rss.mjs";

const LAB = "http://lab.fam.localhost:8080";
const STRAIGHT = "http://127.0.0.1:9000";
const BROWSERS = { chromium, firefox, webkit };
const SIZE = 500 * 1024 * 1024;

const browsers = (process.argv[2] || "chromium,firefox,webkit").split(",");
const runs = +(process.argv[3] || 3);

mkdirSync("out", { recursive: true });

async function lineFrame(page) {
  await page.goto(LAB + "/");
  for (let i = 0; i < 300; i++) {
    const f = await (await page.$("#app").catch(() => null))?.contentFrame();
    if (f) {
      await f.waitForFunction(
        () => document.body && document.body.dataset.app === "ran",
        null,
        { timeout: 30000 },
      );
      return f;
    }
    await page.waitForTimeout(50);
  }
  throw new Error("no app frame");
}

async function straightFrame(page) {
  await page.goto(STRAIGHT + "/");
  return page.mainFrame();
}

async function one(name, mode) {
  const sample = rssSampler(name);
  const browser = await BROWSERS[name].launch(launchOptions(name));
  const page = await (await browser.newContext()).newPage();
  const frame =
    mode === "line" ? await lineFrame(page) : await straightFrame(page);
  await page.waitForTimeout(3000);
  const before = sample();
  let peak = before.mib;
  let clean = before.clean;
  const timer = setInterval(() => {
    const s = sample();
    peak = Math.max(peak, s.mib);
    clean &&= s.clean;
  }, 250);
  const r = await frame.evaluate(async (n) => {
    const a = performance.now();
    const res = await fetch("/bytes?n=" + n, { cache: "no-store" });
    const reader = res.body.getReader();
    let got = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      got += value.byteLength;
    }
    return { got, ms: performance.now() - a };
  }, SIZE);
  clearInterval(timer);
  const after = sample();
  await page.waitForTimeout(10000);
  const later = sample();
  await browser.close();
  return {
    browser: name,
    mode,
    ok: r.got === SIZE,
    MiBps: +(SIZE / 1048576 / (r.ms / 1000)).toFixed(1),
    beforeMiB: before.mib,
    peakMiB: Math.max(peak, after.mib),
    afterMiB: after.mib,
    after10sMiB: later.mib,
    clean: clean && after.clean && later.clean,
  };
}

const out = [];
for (const name of browsers) {
  for (let i = 0; i < runs; i++) {
    const modes = i % 2 ? ["straight", "line"] : ["line", "straight"];
    for (const mode of modes) {
      let r;
      try {
        r = await one(name, mode);
      } catch (e) {
        r = { browser: name, mode, failed: String(e).split("\n")[0] };
      }
      r.run = i + 1;
      out.push(r);
      console.log(JSON.stringify(r));
    }
  }
}
writeFileSync(
  `out/memory-${browsers.join("+")}.json`,
  JSON.stringify(out, null, 2),
);
