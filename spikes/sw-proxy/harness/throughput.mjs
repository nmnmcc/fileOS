// SPDX-License-Identifier: AGPL-3.0-only
//
// Where does download speed go? For each browser, 200 MiB from the lab
// service:
//
// - line only: the "fileos.app" page asks the node itself (data channel and
//   node, no Service Worker, no MessagePort);
// - through the Service Worker, in topology B (all hops);
// - straight from the lab service (no fileOS at all).
//
//   node throughput.mjs [chromium,firefox,webkit]
//
// Start the node with SPIKE_WINDOW=<bytes> to try other credit windows for
// the line-only case.

import { chromium, firefox, webkit } from "playwright";
import { launchOptions } from "./launch.mjs";

const BROWSERS = { chromium, firefox, webkit };
const N = 200 * 1024 * 1024;
const browsers = (process.argv[2] || "chromium,firefox,webkit").split(",");

async function readAll(frame, url) {
  return frame.evaluate(
    async ([u, n]) => {
      const a = performance.now();
      const r = await fetch(u + "?n=" + n, { cache: "no-store" });
      const rd = r.body.getReader();
      let got = 0;
      for (;;) {
        const { done, value } = await rd.read();
        if (done) break;
        got += value.byteLength;
      }
      return { got, ms: performance.now() - a };
    },
    [url, N],
  );
}

const mibps = (r) => +(r.got / 1048576 / (r.ms / 1000)).toFixed(1);

for (const name of browsers) {
  const b = await BROWSERS[name].launch(launchOptions(name));
  const ctx = await b.newContext();
  const out = { browser: name };

  const shell = await ctx.newPage();
  await shell.goto("http://fileos.localhost:8080/shell.html");
  await shell.evaluate(() => window.fileosLine.ready);
  const line = [];
  for (let i = 0; i < 3; i++) {
    line.push(
      await shell.evaluate(
        (n) =>
          window.fileosLine.rawGet(
            "lab",
            "http://lab.fam.localhost:8080",
            "/bytes?n=" + n,
          ),
        N,
      ),
    );
  }
  out.lineOnlyMiBps = line.map(mibps);

  const page = await ctx.newPage();
  await page.goto("http://lab.fam.localhost:8080/");
  let app;
  for (let i = 0; i < 200 && !app; i++) {
    app = await (await page.$("#app"))?.contentFrame();
    if (!app) await page.waitForTimeout(50);
  }
  await app.waitForFunction(
    () => document.body && document.body.dataset.app === "ran",
  );
  const sw = [];
  for (let i = 0; i < 3; i++) sw.push(await readAll(app, "/bytes"));
  out.throughServiceWorkerMiBps = sw.map(mibps);

  const direct = await ctx.newPage();
  await direct.goto("http://127.0.0.1:9000/");
  out.directMiBps = [mibps(await readAll(direct.mainFrame(), "/bytes"))];

  console.log(JSON.stringify(out));
  await b.close();
}
