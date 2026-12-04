// SPDX-License-Identifier: AGPL-3.0-only
//
// The lab tests: exact checks of the Service Worker web proxy against the
// lab service, for each browser and topology.
//
//   node lab.mjs [chromium,firefox,webkit] [A,B]
//
// Topology A: "fileos.app" at the top holds the line; the service is a frame.
// Topology B: the service origin is at the top; a hidden "fileos.app" frame
// holds the line.
//
// The node must run (see RESULTS.md). Results go to out/lab-<browser>-<topo>.json.

import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { chromium, firefox, webkit } from "playwright";
import { launchOptions } from "./launch.mjs";

const NODE = "http://fileos.localhost:8080";
const LAB = "http://lab.fam.localhost:8080";
const BROWSERS = { chromium, firefox, webkit };

const browsers = (process.argv[2] || "chromium,firefox,webkit").split(",");
const topos = (process.argv[3] || "A,B").split(",");
const only = process.argv[4] ? process.argv[4].split(",") : null;

mkdirSync("out", { recursive: true });

async function nodeLog() {
  return (await fetch(NODE + "/__node/log")).json();
}
async function clearLog() {
  await fetch(NODE + "/__node/log", { method: "DELETE" });
}

function browserRssMiB() {
  let pids;
  try {
    pids = execFileSync("pgrep", ["-f", "ms-playwright"], { encoding: "utf8" })
      .trim()
      .split("\n");
  } catch {
    return 0;
  }
  const out = execFileSync("ps", ["-o", "rss=", "-p", pids.join(",")], {
    encoding: "utf8",
  });
  const kb = out
    .split("\n")
    .reduce((s, l) => s + (parseInt(l.trim(), 10) || 0), 0);
  return Math.round(kb / 1024);
}

function quantile(xs, q) {
  const s = [...xs].sort((a, b) => a - b);
  return +s[Math.min(s.length - 1, Math.floor(q * s.length))].toFixed(2);
}

async function appFrame(page, topo) {
  for (let i = 0; i < 300; i++) {
    try {
      let f;
      if (topo === "B") {
        f = await (await page.$("#app"))?.contentFrame();
      } else {
        const wrap = await (await page.$("#svc"))?.contentFrame();
        f = wrap && (await (await wrap.$("#app"))?.contentFrame());
      }
      if (f) return f;
    } catch {
      // Frames are still being made.
    }
    await page.waitForTimeout(50);
  }
  throw new Error("no app frame");
}

async function wrapperFrame(page, topo) {
  if (topo === "B") return page.mainFrame();
  return (await page.$("#svc")).contentFrame();
}

function startUrl(topo, path = "/") {
  return topo === "B"
    ? LAB + path
    : `${NODE}/shell.html?open=lab&path=${encodeURIComponent(path)}`;
}

async function loadLab(page, topo, path = "/") {
  const t0 = Date.now();
  await page.goto(startUrl(topo, path));
  const app = await appFrame(page, topo);
  await app.waitForFunction(
    () => document.body && document.body.dataset.app === "ran",
    null,
    {
      timeout: 30000,
    },
  );
  await app.waitForFunction(
    () => document.getElementById("img").complete,
    null,
    { timeout: 30000 },
  );
  return { app, ms: Date.now() - t0 };
}

async function swEval(ctx, fn, arg) {
  const w = ctx.serviceWorkers().find((s) => s.url().startsWith(LAB));
  if (!w) return { error: "no service worker handle" };
  return w.evaluate(fn, arg);
}

const tests = {
  async firstLoad(t) {
    const r = await loadLab(t.page, t.topo);
    const marks = await (
      await wrapperFrame(t.page, t.topo)
    ).evaluate(() => window.fileosFrame);
    const log = await nodeLog();
    t.app = r.app;
    return { ms: r.ms, marks, peers: log.peers };
  },

  async warmReload(t) {
    await clearLog();
    const r = await loadLab(t.page, t.topo);
    t.app = r.app;
    const log = await nodeLog();
    const marks = await (
      await wrapperFrame(t.page, t.topo)
    ).evaluate(() => window.fileosFrame);
    return { ms: r.ms, marks, newLines: log.peers.length, peers: log.peers };
  },

  async innerNavigation(t) {
    await clearLog();
    const t0 = Date.now();
    await t.app.click("#next");
    const app = await appFrame(t.page, t.topo);
    await app.waitForSelector("text=Page 2", { timeout: 15000 });
    const ms = Date.now() - t0;
    await t.page.waitForTimeout(400);
    const topUrl = t.page.url();
    const log = await nodeLog();
    await app.click("#back");
    await t.page.waitForTimeout(300);
    t.app = await appFrame(t.page, t.topo);
    await t.app.waitForFunction(
      () => document.body && document.body.dataset.app === "ran",
    );
    return { ms, topUrl, newLines: log.peers.length };
  },

  async latency(t) {
    const viaLine = await t.app.evaluate(async () => {
      const xs = [];
      for (let i = 0; i < 200; i++) {
        const a = performance.now();
        await (
          await fetch("/bytes?n=100", { cache: "no-store" })
        ).arrayBuffer();
        xs.push(performance.now() - a);
      }
      return xs;
    });
    const p2 = await t.ctx.newPage();
    await p2.goto("http://127.0.0.1:9000/");
    const direct = await p2.evaluate(async () => {
      const xs = [];
      for (let i = 0; i < 200; i++) {
        const a = performance.now();
        await (
          await fetch("/bytes?n=100", { cache: "no-store" })
        ).arrayBuffer();
        xs.push(performance.now() - a);
      }
      return xs;
    });
    await p2.close();
    const par = await t.app.evaluate(async () => {
      const a = performance.now();
      await Promise.all(
        Array.from({ length: 50 }, (_, i) =>
          fetch("/bytes?n=20000&i=" + i, { cache: "no-store" }).then((r) =>
            r.arrayBuffer(),
          ),
        ),
      );
      return performance.now() - a;
    });
    return {
      viaLine: { p50: quantile(viaLine, 0.5), p95: quantile(viaLine, 0.95) },
      direct: { p50: quantile(direct, 0.5), p95: quantile(direct, 0.95) },
      parallel50x20kMs: +par.toFixed(1),
    };
  },

  async download(t) {
    const size = 500 * 1024 * 1024;
    const before = browserRssMiB();
    let peak = before;
    const timer = setInterval(() => {
      peak = Math.max(peak, browserRssMiB());
    }, 250);
    const r = await t.app.evaluate(async (n) => {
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
    }, size);
    clearInterval(timer);
    const after = browserRssMiB();
    // Direct, for a baseline.
    const p2 = await t.ctx.newPage();
    await p2.goto("http://127.0.0.1:9000/");
    const d = await p2.evaluate(async (n) => {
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
    }, size);
    await p2.close();
    return {
      ok: r.got === size,
      MiBps: +(size / 1048576 / (r.ms / 1000)).toFixed(1),
      directMiBps: +(size / 1048576 / (d.ms / 1000)).toFixed(1),
      rssBeforeMiB: before,
      rssPeakMiB: peak,
      rssAfterMiB: after,
    };
  },

  async longStream(t) {
    // A slow 48 MiB answer that takes about 60 s: does the browser keep the
    // Service Worker alive while it streams?
    const r = await t.app.evaluate(async () => {
      const a = performance.now();
      const res = await fetch("/bytes?n=" + 48 * 1048576, {
        cache: "no-store",
      });
      const reader = res.body.getReader();
      let got = 0;
      let err = null;
      try {
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          got += value.byteLength;
          // Read at about 0.8 MiB/s, so 48 MiB takes about 60 s.
          const due = (got / (0.8 * 1048576)) * 1000 - (performance.now() - a);
          if (due > 0) await new Promise((r) => setTimeout(r, due));
        }
      } catch (e) {
        err = String(e);
      }
      return { got, err, s: (performance.now() - a) / 1000 };
    });
    return {
      ok: r.got === 48 * 1048576,
      gotMiB: +(r.got / 1048576).toFixed(1),
      seconds: +r.s.toFixed(1),
      error: r.err,
    };
  },

  async upload(t) {
    const r = await t.app.evaluate(async () => {
      const n = 100 * 1024 * 1024;
      const parts = [];
      for (let off = 0; off < n; off += 1 << 20) {
        const b = new Uint8Array(1 << 20);
        for (let i = 0; i < b.length; i += 4096) b[i] = (off / 4096 + i) & 255;
        parts.push(b);
      }
      const blob = new Blob(parts);
      const want = Array.from(
        new Uint8Array(
          await crypto.subtle.digest("SHA-256", await blob.arrayBuffer()),
        ),
      )
        .map((x) => x.toString(16).padStart(2, "0"))
        .join("");
      const a = performance.now();
      const res = await fetch("/upload", { method: "POST", body: blob });
      const j = await res.json();
      const ms = performance.now() - a;
      return { ok: j.bytes === n && j.sha256 === want, ms, n };
    });
    return { ok: r.ok, MiBps: +(r.n / 1048576 / (r.ms / 1000)).toFixed(1) };
  },

  async videoRange(t) {
    await clearLog();
    const r = await t.app.evaluate(async () => {
      const v = document.createElement("video");
      v.muted = true;
      v.src = "/video.mp4";
      document.body.append(v);
      const ev = (name, ms) =>
        new Promise((res, rej) => {
          v.addEventListener(name, res, { once: true });
          v.addEventListener(
            "error",
            () => rej(new Error("video error " + v.error?.code)),
            { once: true },
          );
          setTimeout(() => rej(new Error("timeout " + name)), ms);
        });
      const out = {};
      try {
        await ev("loadedmetadata", 20000);
        out.duration = v.duration;
        await v.play().catch((e) => (out.playError = String(e)));
        const a = performance.now();
        v.currentTime = 90;
        await ev("seeked", 20000);
        out.seekMs = performance.now() - a;
        await new Promise((res) => setTimeout(res, 1500));
        out.timeAfter = v.currentTime;
        out.readyState = v.readyState;
      } catch (e) {
        out.error = String(e);
      }
      v.remove();
      return out;
    });
    const log = await nodeLog();
    const vids = log.requests.filter((x) => x.url === "/video.mp4");
    // The same seek straight from the lab service, for a baseline.
    const p2 = await t.ctx.newPage();
    await p2.goto("http://127.0.0.1:9000/");
    const direct = await p2.evaluate(async () => {
      const v = document.createElement("video");
      v.muted = true;
      v.src = "/video.mp4";
      document.body.append(v);
      await new Promise((r) =>
        v.addEventListener("loadedmetadata", r, { once: true }),
      );
      await v.play().catch(() => {});
      const a = performance.now();
      v.currentTime = 90;
      await new Promise((r) => v.addEventListener("seeked", r, { once: true }));
      return performance.now() - a;
    });
    await p2.close();
    r.directSeekMs = +direct.toFixed(1);
    return {
      ...r,
      requests: vids.length,
      ranged: vids.filter((x) => x.range).length,
      status206: vids.filter((x) => x.status === 206).length,
      bytesSent: vids.reduce((s, x) => s + x.bytes_out, 0),
      errors: vids.filter((x) => x.error).map((x) => x.error),
    };
  },

  async cookies(t) {
    return t.app.evaluate(async () => {
      const echo = async () =>
        (await (await fetch("/cookie/echo", { cache: "no-store" })).json())
          .cookie;
      const out = {};
      await fetch("/cookie/clear");
      await fetch("/cookie/set");
      out.afterSetDocumentCookie = document.cookie;
      out.afterSetServerSees = await echo();
      document.cookie = "js=from-script; path=/";
      out.afterScriptSetServerSees = await echo();
      await fetch("/cookie/clear");
      out.afterClearDocumentCookie = document.cookie;
      out.afterClearServerSees = await echo();
      document.cookie = "js=; path=/; max-age=0";
      out.ok =
        out.afterSetDocumentCookie.includes("ui=visible-from-lab") &&
        !out.afterSetDocumentCookie.includes("sid=") &&
        out.afterSetServerSees.includes("sid=secret-from-lab") &&
        out.afterSetServerSees.includes("ui=visible-from-lab") &&
        out.afterScriptSetServerSees.includes("js=from-script") &&
        !out.afterClearDocumentCookie.includes("ui=") &&
        !out.afterClearServerSees.includes("sid=");
      return out;
    });
  },

  async cookiesWithoutMirror(t) {
    await swEval(t.ctx, () => (mirror = false));
    const r = await t.app.evaluate(async () => {
      const echo = async () =>
        (await (await fetch("/cookie/echo", { cache: "no-store" })).json())
          .cookie;
      await fetch("/cookie/set");
      const out = { documentCookie: document.cookie, serverSees: await echo() };
      await fetch("/cookie/clear");
      return out;
    });
    await swEval(t.ctx, () => (mirror = true));
    return r;
  },

  async redirectSseGzipForm(t) {
    const r = await t.app.evaluate(async () => {
      const out = {};
      const rr = await fetch("/redirect");
      out.redirect = {
        redirected: rr.redirected,
        url: new URL(rr.url).pathname,
        status: rr.status,
      };
      out.sse = await new Promise((res) => {
        const msgs = [];
        const es = new EventSource("/sse");
        es.onmessage = (e) => {
          msgs.push(e.data);
          if (msgs.length === 5) {
            es.close();
            res(msgs.length);
          }
        };
        es.onerror = () => {
          es.close();
          res("error after " + msgs.length);
        };
        setTimeout(() => res("timeout after " + msgs.length), 5000);
      });
      out.gzipTextLength = (await (await fetch("/gzip-text")).text()).length;
      out.echoHeaders = await (
        await fetch("/echo-headers", { method: "POST", body: "x" })
      ).json();
      return out;
    });
    // A form POST that navigates the frame.
    await t.app.evaluate(() => {
      const f = document.createElement("form");
      f.method = "post";
      f.action = "/form";
      f.innerHTML = '<input name="who" value="spike">';
      document.body.append(f);
      f.submit();
    });
    const app = await appFrame(t.page, t.topo);
    let form = null;
    try {
      await app.waitForSelector("#r", { timeout: 10000 });
      form = await app.textContent("#r");
    } catch (e) {
      form = "failed: " + String(e).split("\n")[0];
    }
    await app.goto(LAB + "/");
    t.app = await appFrame(t.page, t.topo);
    await t.app.waitForFunction(
      () => document.body && document.body.dataset.app === "ran",
    );
    const eh = r.echoHeaders;
    return {
      redirect: r.redirect,
      sse: r.sse,
      gzipTextOk: r.gzipTextLength === 950000,
      form,
      upstreamSaw: {
        host: eh.host,
        origin: eh.origin,
        xForwardedHost: eh["x-forwarded-host"],
        referer: eh.referer,
        userAgent: !!eh["user-agent"],
      },
    };
  },

  async framingHeaders(t) {
    const out = {};
    for (const p of ["/xfo", "/csp-frame-ancestors"]) {
      await t.app.goto(LAB + p, { timeout: 8000 }).catch(() => {});
      await t.page.waitForTimeout(1000);
      const app = await appFrame(t.page, t.topo);
      out[p] = await Promise.race([
        app
          .evaluate(
            () =>
              document.querySelector("#h")?.textContent ||
              "empty: " + location.href,
          )
          .catch((e) => "blocked: " + String(e).split("\n")[0].slice(0, 100)),
        new Promise((r) =>
          setTimeout(() => r("blocked: no answer in 5 s"), 5000),
        ),
      ]);
    }
    await t.page.goto(startUrl(t.topo));
    t.app = await appFrame(t.page, t.topo);
    await t.app.waitForFunction(
      () => document.body && document.body.dataset.app === "ran",
      null,
      {
        timeout: 20000,
      },
    );
    return out;
  },

  async isolation(t) {
    await clearLog();
    const r = await t.app.evaluate(async () => {
      const out = {};
      try {
        await fetch(
          "http://jellyfin.fam.localhost:8080/should-not-be-forwarded",
          { mode: "no-cors" },
        );
        out.crossOrigin = "went to the network";
      } catch (e) {
        out.crossOrigin = "error: " + e;
      }
      const f = await fetch("/__fileos/forge");
      out.forgedStatus = f.status;
      return out;
    });
    const log = await nodeLog();
    return {
      ...r,
      forwardedCrossOrigin: log.requests.some((x) =>
        x.url.includes("should-not-be-forwarded"),
      ),
      forgedWentTo: log.requests
        .filter((x) => x.url === "/echo-headers")
        .map((x) => x.service),
    };
  },

  async ownServiceWorker(t) {
    await clearLog();
    const r = await t.app.evaluate(async () => {
      try {
        await navigator.serviceWorker.register("/own-sw.js", { scope: "/" });
        return { registered: true };
      } catch (e) {
        return { registered: false, error: String(e).slice(0, 160) };
      }
    });
    await t.page.waitForTimeout(500);
    const still = await t.app.evaluate(async () => {
      const r = await fetch("/__fileos/whoami");
      return {
        controller: navigator.serviceWorker.controller?.scriptURL,
        whoami: r.ok,
        fetchOk: (await fetch("/bytes?n=10")).ok,
      };
    });
    const log = await nodeLog();
    return { ...r, ...still, refused: log.refused_sw_scripts };
  },

  async coldStart(t) {
    const before = await t.app.evaluate(
      async () => (await (await fetch("/__fileos/whoami")).json()).boot.id,
    );
    let how;
    if (t.name === "chromium") {
      const cdp = await t.ctx.newCDPSession(t.page);
      await cdp.send("ServiceWorker.enable");
      await cdp.send("ServiceWorker.stopAllWorkers");
      how = "CDP ServiceWorker.stopAllWorkers";
      await t.page.waitForTimeout(500);
    } else if (t.name === "firefox") {
      how =
        "idle timeout set to 1 s (firefoxUserPrefs, in its own browser), wait 8 s";
      await t.page.waitForTimeout(8000);
    } else {
      how = "no way to stop it: wait 70 s idle";
      await t.page.waitForTimeout(70000);
    }
    const r = await t.app.evaluate(async () => {
      const a = performance.now();
      const res = await fetch("/bytes?n=10", { cache: "no-store" });
      await res.arrayBuffer();
      const firstMs = performance.now() - a;
      const w = await (await fetch("/__fileos/whoami")).json();
      return { ok: res.ok, firstMs, boot: w.boot.id, stats: w.stats };
    });
    return {
      how,
      restarted: r.boot !== before,
      ok: r.ok,
      firstRequestMs: +r.firstMs.toFixed(1),
      askedForPort: r.stats.askedForPort,
      portWaitMs: r.stats.firstPortWaitMs,
    };
  },

  async storage(t) {
    // Where the line page keeps its data: first-party, or in a partition.
    const fileosFrame =
      t.topo === "B"
        ? await (await t.page.$("iframe[hidden]")).contentFrame()
        : t.page.mainFrame();
    const inLine = await fileosFrame.evaluate(() =>
      localStorage.getItem("fileos-session"),
    );
    const p2 = await t.ctx.newPage();
    await p2.goto(NODE + "/line.html");
    const firstParty = await p2.evaluate(() =>
      localStorage.getItem("fileos-session"),
    );
    await p2.close();
    return { sameSessionAsFirstPartyFileos: inLine === firstParty };
  },
};

const order = [
  "firstLoad",
  "warmReload",
  "innerNavigation",
  "latency",
  "cookies",
  "cookiesWithoutMirror",
  "redirectSseGzipForm",
  "isolation",
  "ownServiceWorker",
  "videoRange",
  "upload",
  "download",
  "longStream",
  "storage",
  "framingHeaders",
  "coldStart",
];

for (const name of browsers) {
  for (const topo of topos) {
    const opts = launchOptions(name);
    const coldApart = name === "firefox";
    const browser = await BROWSERS[name].launch(opts);
    const ctx = await browser.newContext({ locale: "en-US" });
    const page = await ctx.newPage();
    const errors = [];
    page.on("pageerror", (e) => errors.push(String(e).slice(0, 200)));
    await clearLog();
    const t = { name, topo, browser, ctx, page, app: null };
    const results = { browser: name, version: browser.version(), topo };
    for (const test of order) {
      if (only && !only.includes(test) && test !== "firstLoad") continue;
      if (test === "coldStart" && coldApart) continue;
      const a = Date.now();
      try {
        results[test] = await Promise.race([
          tests[test](t),
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error("test timeout")), 180000),
          ),
        ]);
      } catch (e) {
        results[test] = { failed: String(e).split("\n")[0].slice(0, 300) };
        try {
          await page.goto(startUrl(topo));
          t.app = await appFrame(page, topo);
        } catch {}
      }
      console.log(
        name,
        topo,
        test,
        `${Date.now() - a} ms`,
        JSON.stringify(results[test]).slice(0, 400),
      );
    }
    if (coldApart && (!only || only.includes("coldStart"))) {
      await browser.close();
      const b2 = await BROWSERS[name].launch(
        launchOptions(name, { fastIdle: true }),
      );
      const ctx2 = await b2.newContext();
      const page2 = await ctx2.newPage();
      const t2 = { name, topo, browser: b2, ctx: ctx2, page: page2, app: null };
      try {
        t2.app = (await loadLab(page2, topo)).app;
        results.coldStart = await tests.coldStart(t2);
      } catch (e) {
        results.coldStart = { failed: String(e).split("\n")[0].slice(0, 300) };
      }
      console.log(name, topo, "coldStart", JSON.stringify(results.coldStart));
      await b2.close();
    }
    results.pageErrors = errors;
    writeFileSync(
      `out/lab-${name}-${topo}.json`,
      JSON.stringify(results, null, 2),
    );
    await browser.close();
  }
}
