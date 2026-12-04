// SPDX-License-Identifier: AGPL-3.0-only
//
// The fileOS Service Worker of one service origin. It is only a router:
//
// - A request to another origin is not touched: it goes to the network.
//   It never goes on the line.
// - /__fileos/ is fileOS's own and goes to the static host.
// - A top-level page load gets the fileOS frame (frame.html).
// - Everything else of this origin goes through a MessagePort to the line
//   in a "fileos.app" page, and the answer comes back as a stream.
//
// Nothing in the service's pages or answers is rewritten. Cookies: the node
// keeps them; the ones page scripts can read are put in the browser with the
// Cookie Store API, and sent back from it.

const ME = self.location.origin;
const WINDOW = 1 << 20; // the node gives this much credit at the start
const CHUNK = 64 * 1024;
const NULL_BODY = new Set([101, 103, 204, 205, 304]);

const boot = { id: Math.random().toString(36).slice(2), at: Date.now() };
const stats = {
  requests: 0,
  errors: 0,
  portsAdopted: 0,
  askedForPort: 0,
  firstPortWaitMs: null,
  cookieSets: 0,
  cookieSetErrors: 0,
  cookieReadErrors: 0,
  gunzipped: 0,
};
// Set by the harness to turn the Cookie Store mirror off.
let mirror = true;
// True when the fileOS frame said it is in a page of another site
// (topology A): then cookies must be SameSite=None and Partitioned.
let crossSite = false;
// Whether this browser lets this worker keep cookies with the Cookie Store
// API (found out once). If not, the node keeps all cookies, and scripts
// cannot read them.
let cookieStoreWorks = null;

function cookieOptions() {
  return crossSite
    ? { sameSite: "none", partitioned: true }
    : { sameSite: "lax" };
}

// Deletes a cookie by setting it with an end time in the past. Chromium
// refuses cookieStore.delete() in a frame of another site (it uses
// SameSite=Strict there), but takes this.
function deleteCookie(name, path) {
  return self.cookieStore.set({
    name,
    value: "",
    path,
    expires: Date.now() - 86400000,
    ...cookieOptions(),
  });
}

async function probeCookieStore() {
  if (cookieStoreWorks !== null) return cookieStoreWorks;
  cookieStoreWorks = false;
  if (self.cookieStore) {
    try {
      await self.cookieStore.set({
        name: "__fileos_probe",
        value: "1",
        path: "/",
        ...cookieOptions(),
      });
      cookieStoreWorks = !!(await self.cookieStore.get("__fileos_probe"));
      await deleteCookie("__fileos_probe", "/").catch(() => {});
    } catch {
      cookieStoreWorks = false;
    }
  }
  stats.cookieStoreWorks = cookieStoreWorks;
  return cookieStoreWorks;
}

let ports = []; // { port, clientId, checkedAt }
let waiters = [];
let nextRid = 1;
const inflight = new Map();

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

self.addEventListener("message", (e) => {
  const d = e.data;
  if (!d) return;
  const clientId = e.source && e.source.id;
  if (d.fileos === "port" && e.ports[0]) {
    const port = e.ports[0];
    port.onmessage = onPortMessage;
    if (crossSite !== (d.topo === "A")) cookieStoreWorks = null;
    crossSite = d.topo === "A";
    ports.push({ port, clientId, checkedAt: Date.now() });
    stats.portsAdopted++;
    for (const w of waiters.splice(0)) w();
  } else if (d.fileos === "bye") {
    ports = ports.filter((p) => p.clientId !== clientId);
  } else if (d.fileos === "mirror") {
    mirror = !!d.on;
  }
});

function isFrame(c) {
  return (
    c.frameType === "top-level" ||
    new URL(c.url).pathname === "/__fileos/frame.html"
  );
}

async function getPort() {
  const start = Date.now();
  let asked = 0;
  while (Date.now() - start < 15000) {
    for (const p of [...ports]) {
      if (Date.now() - p.checkedAt < 1000) continue;
      if (!p.clientId || (await self.clients.get(p.clientId)))
        p.checkedAt = Date.now();
      else ports = ports.filter((x) => x !== p);
    }
    if (ports.length) {
      if (stats.firstPortWaitMs === null)
        stats.firstPortWaitMs = Date.now() - start;
      return ports[ports.length - 1].port;
    }
    if (Date.now() - asked > 1000) {
      asked = Date.now();
      stats.askedForPort++;
      const cs = await self.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const c of cs)
        if (isFrame(c)) c.postMessage({ fileos: "need-port" });
    }
    await new Promise((r) => {
      waiters.push(r);
      setTimeout(r, 100);
    });
  }
  throw new Error("no line");
}

function onPortMessage(ev) {
  const d = ev.data;
  const h = inflight.get(d.rid);
  if (!h) return;
  switch (d.t) {
    case "head":
      h.onHead(d.head);
      break;
    case "body":
      h.onBody(d.chunk);
      break;
    case "end":
      inflight.delete(d.rid);
      h.onEnd();
      break;
    case "error":
      inflight.delete(d.rid);
      h.onError(new Error(d.msg));
      break;
    case "reqcredit":
      h.onReqCredit(d.n);
      break;
  }
}

function json(v) {
  return new Response(JSON.stringify(v), {
    headers: { "content-type": "application/json" },
  });
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (url.origin !== ME) return;
  if (url.pathname.startsWith("/__fileos/")) {
    if (url.pathname === "/__fileos/whoami") {
      e.respondWith(
        json({
          boot,
          stats,
          ports: ports.length,
          cookieStore: typeof self.cookieStore,
          mirror,
          crossSite,
        }),
      );
    } else if (url.pathname === "/__fileos/forge") {
      // A test: a head that names another service. The line must not
      // follow it.
      e.respondWith(
        viaLine(new Request(ME + "/echo-headers"), { service: "jellyfin" }),
      );
    }
    return;
  }
  if (req.mode === "navigate" && req.destination === "document") {
    e.respondWith(fetch("/__fileos/frame.html", { cache: "no-cache" }));
    return;
  }
  e.respondWith(viaLine(req));
});

async function browserCookies(url) {
  if (!mirror || !(await probeCookieStore())) return null;
  try {
    // getAll({ url }) fails in Chromium ("URL must be within Service
    // Worker scope") even for URLs in the scope, so take all and match the
    // path here.
    const path = new URL(url).pathname;
    const all = await self.cookieStore.getAll();
    return all
      .filter((c) => c.name !== "__fileos_probe")
      .filter(
        (c) =>
          !c.path ||
          path === c.path ||
          path.startsWith(c.path.endsWith("/") ? c.path : c.path + "/"),
      )
      .map((c) => [c.name, c.value]);
  } catch {
    stats.cookieReadErrors++;
    return null;
  }
}

async function putCookies(list) {
  if (!mirror || !(await probeCookieStore())) return;
  for (const c of list) {
    try {
      if (c.delete) await deleteCookie(c.name, c.path);
      else
        await self.cookieStore.set({
          name: c.name,
          value: c.value,
          path: c.path,
          expires: c.expires,
          ...cookieOptions(),
        });
      stats.cookieSets++;
    } catch {
      stats.cookieSetErrors++;
    }
  }
}

async function viaLine(req, extra) {
  stats.requests++;
  let port;
  try {
    port = await getPort();
  } catch {
    stats.errors++;
    return Response.error();
  }
  const rid = nextRid++;
  const url = new URL(req.url);
  const headers = [...req.headers];
  if (req.referrer && req.referrer !== "about:client")
    headers.push(["referer", req.referrer]);
  // Firefox and Safari do not show User-Agent in a Service Worker request.
  if (!req.headers.has("user-agent"))
    headers.push(["user-agent", navigator.userAgent]);
  const cookies = await browserCookies(req.url);
  // The body is read in pieces: readPart(offset, length) gives an
  // ArrayBuffer.
  let body = null;
  if (req.method !== "GET" && req.method !== "HEAD") {
    const copy = req.clone();
    const blob = await req.blob();
    body = {
      size: blob.size,
      readPart: (o, n) => blob.slice(o, o + n).arrayBuffer(),
    };
    // WebKit, in a Service Worker of a frame from another site: reading any
    // Blob fails with NotFoundError. Then read the whole body into memory
    // (bad for big uploads, but it works).
    try {
      if (blob.size) await blob.slice(0, 1).arrayBuffer();
    } catch {
      stats.bodyInMemory = (stats.bodyInMemory || 0) + 1;
      const ab = await copy.arrayBuffer();
      body = {
        size: ab.byteLength,
        readPart: async (o, n) => ab.slice(o, o + n),
      };
    }
  }
  const head = {
    method: req.method,
    url: url.pathname + url.search,
    headers,
    cookies,
    body_len: body ? body.size : null,
    ...extra,
  };

  return new Promise((resolve) => {
    let ctrl = null;
    let enqueued = 0;
    let credited = 0;
    let upCredit = WINDOW;
    let upWake = null;
    let headDone = false;
    const early = [];

    function grant() {
      if (!ctrl) return;
      const queued = WINDOW - (ctrl.desiredSize ?? 0);
      const give = enqueued - Math.max(queued, 0) - credited;
      if (give > 0) {
        credited += give;
        port.postMessage({ t: "credit", rid, n: give });
      }
    }

    inflight.set(rid, {
      async onHead(h) {
        headDone = true;
        if (h.set_cookies && h.set_cookies.length)
          await putCookies(h.set_cookies);
        const hs = new Headers();
        let gzip = false;
        for (const [k, v] of h.headers) {
          if (k === "content-encoding" && v === "gzip") {
            gzip = true;
            continue;
          }
          try {
            hs.append(k, v);
          } catch {
            // A header the browser does not take.
          }
        }
        if (gzip) hs.delete("content-length");
        const nullBody = req.method === "HEAD" || NULL_BODY.has(h.status);
        let stream = null;
        if (!nullBody) {
          stream = new ReadableStream(
            {
              start(c) {
                ctrl = c;
                for (const ch of early.splice(0)) {
                  enqueued += ch.byteLength;
                  c.enqueue(new Uint8Array(ch));
                }
              },
              pull() {
                grant();
              },
              cancel() {
                inflight.delete(rid);
                port.postMessage({ t: "cancel", rid });
              },
            },
            new ByteLengthQueuingStrategy({ highWaterMark: WINDOW }),
          );
          if (gzip) {
            stats.gunzipped++;
            stream = stream.pipeThrough(new DecompressionStream("gzip"));
          }
        }
        resolve(
          new Response(stream, {
            status: h.status,
            statusText: h.status_text,
            headers: hs,
          }),
        );
      },
      onBody(chunk) {
        if (!ctrl) {
          early.push(chunk);
          return;
        }
        enqueued += chunk.byteLength;
        try {
          ctrl.enqueue(new Uint8Array(chunk));
        } catch {
          // The page stopped reading.
        }
      },
      onEnd() {
        if (ctrl) {
          try {
            ctrl.close();
          } catch {}
        } else if (headDone) {
          // Ended before the stream started: close it when it starts.
          const wait = setInterval(() => {
            if (ctrl) {
              clearInterval(wait);
              try {
                ctrl.close();
              } catch {}
            }
          }, 5);
        }
      },
      onError(err) {
        stats.errors++;
        if (!headDone) resolve(Response.error());
        else if (ctrl) ctrl.error(err);
      },
      onReqCredit(n) {
        upCredit += n;
        if (upWake) upWake();
      },
    });

    port.postMessage({ t: "head", rid, head });
    if (body) {
      (async () => {
        stats.uploads = (stats.uploads || 0) + 1;
        let off = 0;
        while (off < body.size) {
          while (upCredit <= 0) await new Promise((r) => (upWake = r));
          upWake = null;
          const n = Math.min(CHUNK, body.size - off);
          stats.uploadStep = "read";
          const buf = await body.readPart(off, n);
          stats.uploadStep = "post";
          port.postMessage({ t: "body", rid, chunk: buf }, [buf]);
          stats.uploadStep = "posted";
          off += n;
          upCredit -= n;
        }
        port.postMessage({ t: "end", rid });
      })().catch((e) => {
        stats.uploadError = String(e).slice(0, 200);
        port.postMessage({ t: "cancel", rid });
      });
    }
  });
}
