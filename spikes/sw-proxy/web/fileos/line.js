// SPDX-License-Identifier: AGPL-3.0-only
//
// The line: one RTCPeerConnection to the node, in a page of "fileos.app".
// Service Workers of service origins get a MessagePort to it. The service a
// port may reach is fixed here, from the origin of the frame that gave the
// port. A Service Worker cannot pick another service.

const SERVICE_ORIGIN = /^https?:\/\/([a-z0-9-]+)\.fam\.localhost(?::\d+)?$/;

const REQ_HEAD = 1;
const REQ_BODY = 2;
const REQ_END = 3;
const REQ_CANCEL = 4;
const RES_CREDIT = 5;
const RES_HEAD = 17;
const RES_BODY = 18;
const RES_END = 19;
const RES_ERROR = 20;
const REQ_CREDIT = 21;

const HIGH_WATER = 8 << 20;

export const stats = {
  connectMs: null,
  gatherMs: null,
  ports: 0,
  requests: 0,
  bytesIn: 0,
  bytesOut: 0,
  maxBuffered: 0,
};

let pc = null;
let dc = null;
let opening = null;
let nextId = 1;
const routes = new Map(); // line id -> { port, rid }
const queue = []; // frames while the channel is not open or is full

const enc = new TextEncoder();
const dec = new TextDecoder();

function session() {
  let s = localStorage.getItem("fileos-session");
  if (!s) {
    s = crypto.randomUUID();
    localStorage.setItem("fileos-session", s);
  }
  return s;
}

function frame(kind, id, payload) {
  const f = new Uint8Array(5 + (payload ? payload.byteLength : 0));
  f[0] = kind;
  new DataView(f.buffer).setUint32(1, id);
  if (payload) f.set(payload, 5);
  return f;
}

function u32(n) {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

function send(f) {
  if (
    !dc ||
    dc.readyState !== "open" ||
    queue.length ||
    dc.bufferedAmount > HIGH_WATER
  ) {
    queue.push(f);
    return;
  }
  dc.send(f);
  stats.bytesOut += f.byteLength;
  stats.maxBuffered = Math.max(stats.maxBuffered, dc.bufferedAmount);
}

function flush() {
  while (
    queue.length &&
    dc &&
    dc.readyState === "open" &&
    dc.bufferedAmount <= HIGH_WATER
  ) {
    const f = queue.shift();
    dc.send(f);
    stats.bytesOut += f.byteLength;
  }
}

export function connect() {
  if (opening) return opening;
  opening = (async () => {
    const t0 = performance.now();
    pc = new RTCPeerConnection({ iceServers: [] });
    dc = pc.createDataChannel("http", { ordered: true });
    dc.binaryType = "arraybuffer";
    dc.bufferedAmountLowThreshold = 1 << 20;
    dc.onbufferedamountlow = flush;
    dc.onmessage = (e) => onFrame(new Uint8Array(e.data));
    await pc.setLocalDescription(await pc.createOffer());
    await new Promise((res) => {
      if (pc.iceGatheringState === "complete") return res();
      pc.addEventListener("icegatheringstatechange", () => {
        if (pc.iceGatheringState === "complete") res();
      });
      setTimeout(res, 2000);
    });
    stats.gatherMs = performance.now() - t0;
    const r = await fetch("/__node/offer?session=" + session(), {
      method: "POST",
      body: JSON.stringify(pc.localDescription),
    });
    if (!r.ok) throw new Error("offer: " + (await r.text()));
    await pc.setRemoteDescription(await r.json());
    await new Promise((res, rej) => {
      if (dc.readyState === "open") return res();
      dc.onopen = res;
      setTimeout(() => rej(new Error("data channel did not open")), 15000);
    });
    stats.connectMs = performance.now() - t0;
    flush();
  })();
  return opening;
}

function onFrame(data) {
  stats.bytesIn += data.byteLength;
  const kind = data[0];
  const id = new DataView(data.buffer, data.byteOffset).getUint32(1);
  const route = routes.get(id);
  if (!route) return;
  const { port, rid } = route;
  switch (kind) {
    case RES_HEAD:
      port.postMessage({
        t: "head",
        rid,
        head: JSON.parse(dec.decode(data.subarray(5))),
      });
      break;
    case RES_BODY: {
      const chunk = data.slice(5).buffer;
      port.postMessage({ t: "body", rid, chunk }, [chunk]);
      break;
    }
    case RES_END:
      port.postMessage({ t: "end", rid });
      routes.delete(id);
      break;
    case RES_ERROR:
      port.postMessage({ t: "error", rid, msg: dec.decode(data.subarray(5)) });
      routes.delete(id);
      break;
    case REQ_CREDIT:
      port.postMessage({
        t: "reqcredit",
        rid,
        n: new DataView(data.buffer, data.byteOffset).getUint32(5),
      });
      break;
  }
}

function bindPort(port, service, origin) {
  stats.ports++;
  const ids = new Map(); // rid of the Service Worker -> line id
  port.onmessage = (ev) => {
    const d = ev.data;
    if (d.t === "head") {
      const id = nextId++;
      ids.set(d.rid, id);
      routes.set(id, { port, rid: d.rid });
      stats.requests++;
      // The service and origin come from the binding, never from the
      // message.
      const head = { ...d.head, service, origin };
      send(frame(REQ_HEAD, id, enc.encode(JSON.stringify(head))));
      return;
    }
    const id = ids.get(d.rid);
    if (id === undefined) return;
    switch (d.t) {
      case "body":
        send(frame(REQ_BODY, id, new Uint8Array(d.chunk)));
        break;
      case "end":
        send(frame(REQ_END, id));
        break;
      case "credit":
        send(frame(RES_CREDIT, id, u32(d.n)));
        break;
      case "cancel":
        send(frame(REQ_CANCEL, id));
        routes.delete(id);
        ids.delete(d.rid);
        break;
    }
  };
}

export function listen() {
  window.addEventListener("message", (e) => {
    const m = SERVICE_ORIGIN.exec(e.origin);
    if (!m || !e.data || e.data.fileos !== "bind" || !e.ports[0]) return;
    bindPort(e.ports[0], m[1], e.origin);
  });
}

// For the measurements only: a GET on the line from this page, with no
// Service Worker and no MessagePort, to see what the line itself can carry.
export async function rawGet(service, origin, url) {
  await connect();
  const id = nextId++;
  let got = 0;
  let done;
  const finished = new Promise((r) => (done = r));
  const sink = {
    postMessage(m) {
      if (m.t === "body") {
        got += m.chunk.byteLength;
        send(frame(RES_CREDIT, id, u32(m.chunk.byteLength)));
      } else if (m.t === "end" || m.t === "error") {
        done(m.t);
      }
    },
  };
  routes.set(id, { port: sink, rid: 0 });
  const head = {
    method: "GET",
    url,
    headers: [],
    cookies: null,
    body_len: null,
    service,
    origin,
  };
  const t0 = performance.now();
  send(frame(REQ_HEAD, id, enc.encode(JSON.stringify(head))));
  const how = await finished;
  return { how, got, ms: performance.now() - t0 };
}
