// SPDX-License-Identifier: AGPL-3.0-only
//
// Real outside services through the Service Worker web proxy, with their
// pages as they are.
//
//   node services.mjs [chromium,firefox,webkit] [B,A] [immich,jellyfin,vaultwarden,hass]
//
// The services must run (docker compose up -d) and be set up (accounts, see
// RESULTS.md). Results go to out/svc-<browser>-<topo>.json, and screenshots
// to out/shots/.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { chromium, firefox, webkit } from "playwright";
import { launchOptions } from "./launch.mjs";
import { seekSeries } from "./seekprobe.mjs";

// The node's own log is read on plain http. The browser uses the HTTPS front
// (tls/Caddyfile) when SPIKE_HTTPS=1.
const NODE = "http://fileos.localhost:8080";
const HTTPS = !!process.env.SPIKE_HTTPS;
const BASE = HTTPS
  ? { scheme: "https", port: 9443 }
  : { scheme: "http", port: 8080 };
const SHELL = `${BASE.scheme}://fileos.localhost:${BASE.port}`;
const BROWSERS = { chromium, firefox, webkit };
const MEDIA = path.resolve("../.data/media");
const PASS = "spike-pass-1";
// The services themselves, with no fileOS between, for the baselines.
const STRAIGHT = {
  immich: "http://127.0.0.1:2283",
  jellyfin: "http://127.0.0.1:8096",
};

const browsers = (process.argv[2] || "chromium,firefox,webkit").split(",");
const topos = (process.argv[3] || "B,A").split(",");
const services = (process.argv[4] || "immich,jellyfin,vaultwarden,hass").split(
  ",",
);

mkdirSync("out/shots", { recursive: true });

const origin = (svc) => `${BASE.scheme}://${svc}.fam.localhost:${BASE.port}`;

async function nodeLog() {
  return (await fetch(NODE + "/__node/log")).json();
}
// Clears the node's log. With `t`, the log is first kept in `t.seen`, so the
// summary at the end counts every request of the flow, not only the ones
// after the last clear.
async function clearLog(t) {
  if (t) {
    const log = await nodeLog();
    t.seen.requests.push(...log.requests);
    t.seen.refused_sw_scripts.push(...log.refused_sw_scripts);
  }
  await fetch(NODE + "/__node/log", { method: "DELETE" });
}

// Seeks a video of the service's page as the service's own player does it,
// once the video has played for 1.5 s. Gives the time to the "seeked" event
// (the same measure as seekprobe.mjs) and to 0.5 s of playback after it.
async function playerSeek(app) {
  return app.evaluate(async () => {
    const v = document.querySelector("video");
    const seeked = new Promise((res) =>
      v.addEventListener("seeked", res, { once: true }),
    );
    const a = performance.now();
    v.currentTime = 90;
    await seeked;
    const seekedMs = Math.round(performance.now() - a);
    while (v.currentTime <= 90.5) {
      if (performance.now() - a > 30000) throw new Error("no play after seek");
      await new Promise((r) => setTimeout(r, 10));
    }
    return { seekedMs, playingPastMs: Math.round(performance.now() - a) };
  });
}

// True when every seek of both series got to the end.
function allSeeked(...series) {
  return series.every((s) =>
    [...s.early, ...s.steady].every((x) => x.playingPastMs !== undefined),
  );
}

// Stops every video in the page, so a measurement after it does not share
// the line with the service's own player.
async function stopVideos(app) {
  await app.evaluate(() =>
    document.querySelectorAll("video").forEach((v) => {
      v.pause();
      v.removeAttribute("src");
      v.load();
    }),
  );
}

// Takes sign-in codes and tokens out of text that goes into the results.
function redact(text) {
  return text.replace(/\b(code|access_token|api_key)=[^&'"\s]+/g, "$1=REMOVED");
}

function startUrl(svc, topo, p = "/") {
  return topo === "B"
    ? origin(svc) + p
    : `${SHELL}/shell.html?open=${svc}&path=${encodeURIComponent(p)}`;
}

async function appFrame(page, topo) {
  for (let i = 0; i < 300; i++) {
    try {
      let f;
      if (topo === "B") f = await (await page.$("#app"))?.contentFrame();
      else {
        const wrap = await (await page.$("#svc"))?.contentFrame();
        f = wrap && (await (await wrap.$("#app"))?.contentFrame());
      }
      if (f) return f;
    } catch {
      // Still loading.
    }
    await page.waitForTimeout(50);
  }
  throw new Error("no app frame");
}

async function step(out, name, fn) {
  const a = Date.now();
  try {
    out[name] = { ok: true, ms: Date.now() - a, ...((await fn()) || {}) };
    out[name].ms = Date.now() - a;
  } catch (e) {
    out[name] = {
      ok: false,
      ms: Date.now() - a,
      error: String(e).split("\n")[0].slice(0, 300),
    };
  }
}

function summarize(log, svc) {
  const rs = log.requests.filter((r) => r.service === svc);
  const statuses = {};
  for (const r of rs) statuses[r.status] = (statuses[r.status] || 0) + 1;
  return {
    requests: rs.length,
    statuses,
    errors: rs
      .filter((r) => r.error)
      .map((r) => `${r.method} ${r.url.slice(0, 80)}: ${r.error}`)
      .slice(0, 5),
    bad: rs
      .filter((r) => r.status >= 400)
      .map((r) => `${r.method} ${r.url.slice(0, 80)} ${r.status}`)
      .slice(0, 8),
    // Every answer with a Location, and those that point at the service's
    // own address (which would need mapping).
    locations: rs.filter((r) => r.location).length,
    locationSample: [
      ...new Set(rs.filter((r) => r.location).map((r) => r.location)),
    ].slice(0, 4),
    locationsToUpstream: rs.filter(
      (r) =>
        r.location &&
        /127\.0\.0\.1|localhost:\d{4}\//.test(r.location) &&
        !r.location.includes("fam.localhost"),
    ).length,
    refusedSwScripts: log.refused_sw_scripts,
  };
}

const flows = {
  async immich(t, out) {
    const { page } = t;
    await step(out, "load", async () => {
      await page.goto(startUrl("immich", t.topo));
      t.app = await appFrame(page, t.topo);
      await t.app.waitForSelector("#email", { timeout: 30000 });
    });
    await step(out, "login", async () => {
      await t.app.fill("#email", "admin@spike.test");
      await t.app.fill("#password", PASS);
      await t.app.click('button[type="submit"]');
      await t.app.waitForURL(/\/photos/, { timeout: 30000 });
      return {
        cookieVisibleToScripts: await t.app.evaluate(() => document.cookie),
      };
    });
    await step(out, "thumbnails", async () => {
      await t.app.waitForFunction(
        () =>
          [...document.images].filter(
            (i) => i.src.includes("/api/assets/") && i.naturalWidth > 0,
          ).length >= 2,
        null,
        { timeout: 30000 },
      );
      return {
        shown: await t.app.evaluate(
          () =>
            [...document.images].filter(
              (i) => i.src.includes("/api/assets/") && i.naturalWidth > 0,
            ).length,
        ),
      };
    });
    await page.screenshot({
      path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-immich-photos.png`,
    });
    await step(out, "reloadStaysSignedIn", async () => {
      await page.reload();
      t.app = await appFrame(page, t.topo);
      await t.app.waitForURL(/\/photos/, { timeout: 30000 });
      await t.app.waitForFunction(
        () =>
          [...document.images].filter(
            (i) => i.src.includes("/api/assets/") && i.naturalWidth > 0,
          ).length >= 1,
        null,
        { timeout: 30000 },
      );
    });
    await step(out, "videoPlayback", async () => {
      const ids = await t.app.evaluate(async () => {
        const r = await fetch("/api/search/metadata", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ type: "VIDEO" }),
        });
        return (await r.json()).assets.items.map((a) => a.id);
      });
      t.videoId = ids[0];
      await clearLog(t);
      await t.app.goto(origin("immich") + "/photos/" + ids[0]);
      await t.app.waitForSelector("video", { timeout: 20000 });
      await t.app.waitForFunction(
        () => document.querySelector("video")?.currentTime > 1.5,
        null,
        { timeout: 30000 },
      );
      const seek = await playerSeek(t.app);
      const log = await nodeLog();
      const vids = log.requests.filter((r) =>
        r.url.includes("/video/playback"),
      );
      await page.screenshot({
        path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-immich-video.png`,
      });
      return {
        ...seek,
        requests: vids.length,
        ranged: vids.filter((r) => r.range).length,
        status206: vids.filter((r) => r.status === 206).length,
      };
    });
    await step(out, "seekLikeForLike", async () => {
      // The same video, in a <video> of our own, through the line and
      // straight to Immich (signed in there with the API), made the same way.
      if (!t.videoId) throw new Error("no video from the step before");
      await stopVideos(t.app);
      await t.app.goto(origin("immich") + "/photos");
      await t.app.waitForURL(/\/photos/, { timeout: 20000 });
      const src = (i, mode) =>
        `/api/assets/${t.videoId}/video/playback?try=${i}-${mode}-${Date.now()}`;
      const line = await seekSeries(t.app, src);
      const p2 = await t.ctx.newPage();
      await p2.goto(STRAIGHT.immich + "/api/server/ping");
      await p2.evaluate(async (pass) => {
        const r = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ email: "admin@spike.test", password: pass }),
        });
        if (!r.ok) throw new Error("straight sign-in " + r.status);
      }, PASS);
      const straight = await seekSeries(p2, src);
      await p2.close();
      return { ok: allSeeked(line, straight), line, straight };
    });
    await step(out, "uploadThroughUi", async () => {
      await t.app.goto(origin("immich") + "/photos");
      await t.app.waitForURL(/\/photos/, { timeout: 20000 });
      await clearLog(t);
      const [chooser] = await Promise.all([
        page.waitForEvent("filechooser", { timeout: 15000 }),
        t.app
          .getByRole("button", { name: /upload/i })
          .first()
          .click(),
      ]);
      // A new file each time (bytes after the JPEG end), so Immich does not
      // skip it as a copy.
      const file = path.resolve(`out/upload-${Date.now()}.jpg`);
      writeFileSync(
        file,
        Buffer.concat([
          readFileSync(path.join(MEDIA, "photo2.jpg")),
          Buffer.from(String(Math.random())),
        ]),
      );
      await chooser.setFiles(file);
      for (let i = 0; i < 100; i++) {
        const log = await nodeLog();
        const up = log.requests.find(
          (r) => r.method === "POST" && r.url === "/api/assets" && r.status,
        );
        if (up) return { status: up.status, bytesIn: up.bytes_in };
        await page.waitForTimeout(200);
      }
      throw new Error("no upload request seen");
    });
  },

  async jellyfin(t, out) {
    const { page } = t;
    await step(out, "load", async () => {
      await page.goto(startUrl("jellyfin", t.topo));
      t.app = await appFrame(page, t.topo);
      await t.app.waitForSelector("#txtManualName", {
        state: "attached",
        timeout: 30000,
      });
    });
    await step(out, "login", async () => {
      if (!(await t.app.isVisible("#txtManualName")))
        await t.app.click("text=Manual Login");
      await t.app.fill("#txtManualName", "admin");
      await t.app.fill("#txtManualPassword", PASS);
      await t.app.click('button:has-text("Sign In")');
      await t.app.waitForURL(/#\/home/, { timeout: 30000 });
    });
    await page.waitForTimeout(1500);
    await page.screenshot({
      path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-jellyfin-home.png`,
    });
    await step(out, "videoPlayback", async () => {
      const id = await t.app.evaluate(async () => {
        const r = await window.ApiClient.getItems(
          window.ApiClient.getCurrentUserId(),
          {
            Recursive: true,
            IncludeItemTypes: "Movie",
          },
        );
        return r.Items[0].Id;
      });
      t.videoId = id;
      await t.app.goto(origin("jellyfin") + "/web/#/details?id=" + id);
      await clearLog(t);
      await t.app.click("button.btnPlay", { timeout: 20000 });
      await t.app.waitForFunction(
        () => document.querySelector("video")?.currentTime > 1.5,
        null,
        { timeout: 40000 },
      );
      const seek = await playerSeek(t.app);
      await page.screenshot({
        path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-jellyfin-video.png`,
      });
      const log = await nodeLog();
      const vids = log.requests.filter((r) => r.url.startsWith("/Videos/"));
      return {
        ...seek,
        mode: vids.some((r) => r.url.includes(".m3u8")) ? "hls" : "static",
        requests: vids.length,
        ranged: vids.filter((r) => r.range).length,
        status206: vids.filter((r) => r.status === 206).length,
        sample: vids
          .slice(0, 3)
          .map((r) => `${r.url.slice(0, 70)} ${r.status} ${r.range || ""}`),
      };
    });
    await step(out, "seekLikeForLike", async () => {
      // The same file, in a <video> of our own, through the line and
      // straight to Jellyfin, made the same way. The token is the one the
      // page signed in with.
      if (!t.videoId) throw new Error("no video from the step before");
      await stopVideos(t.app);
      const token = await t.app.evaluate(() => window.ApiClient.accessToken());
      const src = (i, mode) =>
        `/Videos/${t.videoId}/stream?static=true&api_key=${token}&try=${i}-${mode}-${Date.now()}`;
      const line = await seekSeries(t.app, src);
      const p2 = await t.ctx.newPage();
      await p2.goto(STRAIGHT.jellyfin + "/System/Info/Public");
      const straight = await seekSeries(p2, src);
      await p2.close();
      return { ok: allSeeked(line, straight), line, straight };
    });
  },

  async vaultwarden(t, out) {
    const { page } = t;
    const email = `u${Date.now()}-${t.name}-${t.topo}@spike.test`;
    await step(out, "load", async () => {
      await page.goto(startUrl("vaultwarden", t.topo, "/#/signup"));
      t.app = await appFrame(page, t.topo);
      await t.app.waitForSelector("#register-start_form_input_email", {
        timeout: 30000,
      });
    });
    await step(out, "createAccount", async () => {
      await t.app.fill("#register-start_form_input_email", email);
      await t.app.fill("#register-start_form_input_name", "Spike");
      await t.app.click('button[type="submit"]');
      const pw = t.app.locator('input[type="password"]');
      await pw.first().waitFor({ timeout: 30000 });
      const n = await pw.count();
      for (let i = 0; i < n; i++)
        await pw.nth(i).fill("spike-master-password-1");
      await t.app.click('button[type="submit"]');
      await t.app.waitForURL(/#\/(login|vault|setup-extension)/, {
        timeout: 60000,
      });
      const landed = t.app.url().split("#")[1];
      const later = t.app.getByText("Add it later");
      if (
        await later.waitFor({ timeout: 15000 }).then(
          () => true,
          () => false,
        )
      ) {
        await later.click();
        await t.app.getByText("Skip to web app").click({ timeout: 15000 });
        await t.app.waitForURL(/#\/vault/, { timeout: 30000 });
      }
      return { landed };
    });
    await step(out, "login", async () => {
      if (!/#\/vault/.test(t.app.url())) {
        if (await t.app.isVisible('input[type="email"]')) {
          await t.app.fill('input[type="email"]', email);
          await t.app.click('button:has-text("Continue")');
        }
        await t.app.fill("#masterPassword", "spike-master-password-1", {
          timeout: 20000,
        });
        await t.app.click('button[type="submit"]:has-text("Log in")');
        await t.app.waitForURL(/#\/vault/, { timeout: 60000 });
      }
    });
    await page.waitForTimeout(1500);
    await page.screenshot({
      path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-vaultwarden-vault.png`,
    });
    await step(out, "addItem", async () => {
      await clearLog(t);
      // A welcome dialog ("Start tour") may be open first.
      await page.waitForTimeout(2000);
      await t.app
        .getByRole("button", { name: "Skip", exact: true })
        .click({ timeout: 5000, force: true })
        .catch(() => {});
      await t.app
        .locator('[aria-label="Add"], [aria-label="New"]')
        .first()
        .click();
      await t.app.getByRole("menuitem", { name: /login/i }).first().click();
      await t.app
        .getByLabel(/item name/i)
        .first()
        .fill("Spike login");
      await t.app
        .getByRole("button", { name: /^save$/i })
        .first()
        .click();
      for (let i = 0; i < 100; i++) {
        const log = await nodeLog();
        const c = log.requests.find(
          (r) =>
            r.method === "POST" && r.url.startsWith("/api/ciphers") && r.status,
        );
        if (c) {
          await page.screenshot({
            path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-vaultwarden-item.png`,
          });
          return { status: c.status, url: c.url };
        }
        await page.waitForTimeout(200);
      }
      throw new Error("no POST /api/ciphers seen");
    });
  },

  async hass(t, out) {
    const { page } = t;
    await step(out, "load", async () => {
      await page.goto(startUrl("hass", t.topo));
      t.app = await appFrame(page, t.topo);
      await t.app.waitForSelector("input[name=username]", { timeout: 30000 });
    });
    await step(out, "login", async () => {
      await t.app.fill("input[name=username]", "admin");
      await t.app.fill("input[name=password]", PASS);
      await t.app.press("input[name=password]", "Enter");
      await t.app.waitForURL(/auth_callback|\/lovelace|\/home|\/$/, {
        timeout: 30000,
      });
      await page.waitForTimeout(6000);
      const log = await nodeLog();
      const token = log.requests.find((r) => r.url.startsWith("/auth/token"));
      return {
        url: redact(t.app.url().slice(0, 80)),
        tokenStatus: token?.status,
        websocketTriesSeenByNode: log.requests.filter((r) =>
          r.url.startsWith("/api/websocket"),
        ).length,
        bodyText: (await t.app.evaluate(() => document.body.innerText)).slice(
          0,
          160,
        ),
      };
    });
    await page.screenshot({
      path: `out/shots/${t.name}-${t.topo}${HTTPS ? "-https" : ""}-hass-after-login.png`,
    });
  },
};

for (const name of browsers) {
  for (const topo of topos) {
    const browser = await BROWSERS[name].launch(
      launchOptions(name, { https: HTTPS }),
    );
    const results = { browser: name, version: browser.version(), topo };
    for (const svc of services) {
      const ctx = await browser.newContext({
        viewport: { width: 1280, height: 800 },
        ignoreHTTPSErrors: HTTPS,
        locale: "en-US",
      });
      const page = await ctx.newPage();
      const consoleErrors = [];
      ctx.on("console", (m) => {
        if (m.type() === "error")
          consoleErrors.push(redact(m.text().slice(0, 160)));
      });
      page.on("pageerror", (e) =>
        consoleErrors.push(redact("pageerror: " + String(e).slice(0, 160))),
      );
      await clearLog();
      const out = {};
      const t = {
        name,
        topo,
        page,
        ctx,
        app: null,
        seen: { requests: [], refused_sw_scripts: [] },
      };
      try {
        await Promise.race([
          flows[svc](t, out),
          new Promise((_, rej) =>
            setTimeout(() => rej(new Error("flow timeout")), 300000),
          ),
        ]);
      } catch (e) {
        out.flowError = String(e).split("\n")[0];
      }
      const last = await nodeLog();
      out.node = summarize(
        {
          requests: [...t.seen.requests, ...last.requests],
          refused_sw_scripts: [
            ...t.seen.refused_sw_scripts,
            ...last.refused_sw_scripts,
          ],
        },
        svc,
      );
      const ws = consoleErrors.filter((e) => /websocket|socket\.io/i.test(e));
      out.websocketErrors = ws.length;
      out.websocketSample = ws[0];
      out.otherConsoleErrors = consoleErrors
        .filter((e) => !/websocket|socket\.io/i.test(e))
        .slice(0, 8);
      results[svc] = out;
      console.log(name, topo, svc, JSON.stringify(out).slice(0, 900));
      await ctx.close();
    }
    writeFileSync(
      `out/svc-${name}-${topo}${HTTPS ? "-https" : ""}-${services.join("+")}.json`,
      JSON.stringify(results, null, 2),
    );
    await browser.close();
  }
}
