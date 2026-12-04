// SPDX-License-Identifier: AGPL-3.0-only
//
// Where does the time of a video seek go? Prints the video events and the
// node's log of the video requests, for topology B.
//
//   node seek.mjs [chromium|firefox|webkit]

import { chromium, webkit, firefox } from "playwright";
import { launchOptions } from "./launch.mjs";
const name = process.argv[2] || "chromium";
const b = await { chromium, webkit, firefox }[name].launch(launchOptions(name));
const ctx = await b.newContext();
const page = await ctx.newPage();
await page.goto("http://lab.fam.localhost:8080/");
let app;
for (;;) {
  app = await (await page.$("#app"))?.contentFrame();
  if (app) break;
  await page.waitForTimeout(50);
}
await app.waitForFunction(() => document.body?.dataset.app === "ran");
await fetch("http://fileos.localhost:8080/__node/log", { method: "DELETE" });
const t0 = Date.now();
const r = await app.evaluate(async () => {
  const v = document.createElement("video");
  v.muted = true;
  v.src = "/video.mp4";
  document.body.append(v);
  const ev = [];
  const T = performance.now();
  const mark = (n) => ev.push([n, Math.round(performance.now() - T)]);
  for (const n of [
    "loadedmetadata",
    "canplay",
    "playing",
    "seeking",
    "seeked",
    "waiting",
    "progress",
  ])
    v.addEventListener(n, () => mark(n));
  await new Promise((r) =>
    v.addEventListener("loadedmetadata", r, { once: true }),
  );
  await v.play().catch(() => {});
  await new Promise((r) => setTimeout(r, 500));
  mark("seek-start");
  v.currentTime = 90;
  await new Promise((r) => v.addEventListener("seeked", r, { once: true }));
  return ev;
});
const log = await (
  await fetch("http://fileos.localhost:8080/__node/log")
).json();
console.log(JSON.stringify(r));
console.log(
  log.requests.map((x) => [
    x.at_ms,
    x.url,
    x.range,
    x.status,
    Math.round(x.head_ms),
    Math.round(x.total_ms),
    x.bytes_out,
    x.error,
  ]),
);
await b.close();
