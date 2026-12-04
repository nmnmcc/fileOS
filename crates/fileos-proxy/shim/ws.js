// SPDX-License-Identifier: AGPL-3.0-only
// fileOS WebSocket shim. The service worker puts it first in every HTML page
// and every dedicated worker. It replaces WebSocket with a class that sends
// the frames over a MessagePort to a hidden fileos.app frame (the bridge).
// prettier-ignore
(() => {
  'use strict';
  const G = globalThis, KEY = Symbol.for('fileos.ws');
  if (G[KEY]) return;
  const isWindow = !!G.document;
  if (!isWindow && typeof DedicatedWorkerGlobalScope !== 'function') return;
  Object.defineProperty(G, KEY, { value: true });

  const BRIDGE = 'http://127.0.0.1:8002/bridge.html';
  const MARK = '__fileosBridge';
  const enc = new TextEncoder();
  const size = d => (typeof d === 'string' ? enc.encode(d).length : d.byteLength ?? d.size);
  const tag = x => Object.prototype.toString.call(x);
  const err = (m, n) => new DOMException(m, n);

  // The control port to the bridge comes later; work waits for it, but not
  // for ever: after WAIT ms without a bridge the socket fails as a lost network does.
  const WAIT = 5000;
  let ctl;
  const waiting = new Set();
  const withCtl = (f, fail) => {
    if (ctl) return f(ctl);
    const w = { f, t: setTimeout(() => { waiting.delete(w); fail && fail(); }, WAIT) };
    waiting.add(w);
  };
  const setCtl = p => { ctl = p; for (const w of waiting) { clearTimeout(w.t); w.f(p); } waiting.clear(); };

  const S = new WeakMap(), live = new Set();
  const drop = () => { for (const ws of live) { const s = S.get(ws); recv(ws, s, { t: 'error' }); recv(ws, s, { t: 'close', code: 1006, reason: '', wasClean: false }); } };
  let frame;
  const bridge = () => {
    ctl = null;
    const f = frame = document.createElement('iframe');
    f.src = BRIDGE;
    f.hidden = true;
    f.tabIndex = -1;
    f.setAttribute('aria-hidden', 'true');
    // Every load is a new bridge (first load, or a reload after the frame was
    // moved): the old lines are gone. Use the port only when the bridge says so.
    f.addEventListener('load', () => {
      if (frame !== f) return;
      if (ctl) { ctl = null; drop(); }
      const c = new MessageChannel();
      c.port1.onmessage = e => { if (e.data === 'ready' && frame === f) { c.port1.onmessage = null; setCtl(c.port1); } };
      f.contentWindow.postMessage(MARK, new URL(BRIDGE).origin, [c.port2]);
    });
    (document.head || document.documentElement).appendChild(f);
  };
  // If the page takes the frame out, its lines are gone: end the sockets the
  // way a lost network does (error, close 1006), and make a new frame.
  const heal = () => {
    if (frame.isConnected) return;
    bridge();
    drop();
  };

  if (isWindow) {
    bridge(); // now, before any <meta> CSP of the page can stop the frame
    setInterval(() => live.size && heal(), 1000);
  } else {
    // A dedicated worker gets its port as the first message (see Worker below).
    G.addEventListener('message', e => {
      if (e.data && e.data[MARK]) { e.stopImmediatePropagation(); setCtl(e.data[MARK]); }
    });
  }

  const fire = (ws, ev) => ws.dispatchEvent(ev);
  const Native = G.WebSocket;

  class WebSocket extends EventTarget {
    constructor(url, protocols = []) {
      super();
      let u;
      try { u = new URL(url, isWindow ? document.baseURI : location.href); }
      catch { throw err(`The URL '${url}' is invalid.`, 'SyntaxError'); }
      if (u.protocol === 'http:') u.protocol = 'ws:';
      else if (u.protocol === 'https:') u.protocol = 'wss:';
      if ((u.protocol !== 'ws:' && u.protocol !== 'wss:') || u.hash)
        throw err(`The URL '${u.href}' is invalid.`, 'SyntaxError');
      // Only the app's own host goes home over the bridge; other hosts are
      // the open Internet, which the engine reaches itself.
      if (u.host !== location.host) return Reflect.construct(Native, arguments.length > 1 ? [url, protocols] : [url], new.target === WebSocket ? Native : new.target);
      protocols = typeof protocols === 'string' ? [protocols] : [...protocols].map(String);
      if (new Set(protocols).size !== protocols.length ||
          protocols.some(p => !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(p)))
        throw err('The subprotocol is invalid.', 'SyntaxError');
      const c = new MessageChannel();
      const s = { url: u.href, ready: 0, type: 'blob', protocol: '', extensions: '',
                  inflight: 0, remote: 0, h: {}, port: c.port1 };
      S.set(this, s);
      if (isWindow) { heal(); live.add(this); }
      c.port1.onmessage = e => recv(this, s, e.data);
      withCtl(p => p.postMessage({ open: s.url, protocols }, [c.port2]),
              () => { recv(this, s, { t: 'error' }); recv(this, s, { t: 'close', code: 1006, reason: '', wasClean: false }); });
    }
    get url() { return S.get(this).url; }
    get readyState() { return S.get(this).ready; }
    get bufferedAmount() { const s = S.get(this); return s.inflight + s.remote; }
    get protocol() { return S.get(this).protocol; }
    get extensions() { return S.get(this).extensions; }
    get binaryType() { return S.get(this).type; }
    set binaryType(t) { if (t === 'blob' || t === 'arraybuffer') S.get(this).type = t; }
    send(data) {
      const s = S.get(this);
      if (s.ready === 0) throw err('Still in CONNECTING state.', 'InvalidStateError');
      if (ArrayBuffer.isView(data)) data = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
      else if (!/ArrayBuffer|Blob|File/.test(tag(data))) data = String(data);
      s.inflight += size(data);
      if (s.ready === 1) s.port.postMessage({ t: 'send', data });
    }
    close(code, reason) {
      if (code !== undefined) {
        code = Math.min(Math.max(Math.round(Number(code)) || 0, 0), 65535);
        if (code !== 1000 && (code < 3000 || code > 4999))
          throw err(`The close code must be 1000 or 3000-4999 (got ${code}).`, 'InvalidAccessError');
      }
      if (reason !== undefined) {
        reason = String(reason);
        if (enc.encode(reason).length > 123) throw err('The close reason is too long.', 'SyntaxError');
      }
      const s = S.get(this);
      if (s.ready >= 2) return;
      s.ready = 2;
      s.port.postMessage({ t: 'close', code, reason });
    }
  }

  function recv(ws, s, m) {
    if (m.t === 'open') {
      s.ready = 1; s.protocol = m.protocol; s.extensions = m.extensions;
      fire(ws, new Event('open'));
    } else if (m.t === 'msg') {
      if (s.ready !== 1) return;
      const data = typeof m.data === 'string' || s.type === 'arraybuffer' ? m.data : new Blob([m.data]);
      fire(ws, new MessageEvent('message', { data, origin: new URL(s.url).origin }));
    } else if (m.t === 'ack') {
      s.inflight -= m.n; s.remote = m.buf;
    } else if (m.t === 'buf') {
      s.remote = m.buf;
    } else if (m.t === 'error') {
      s.ready = 3; // an error always comes just before close
      fire(ws, new Event('error'));
    } else if (m.t === 'close') {
      s.ready = 3; s.remote = 0; s.port.close(); live.delete(ws);
      fire(ws, new CloseEvent('close', { code: m.code, reason: m.reason, wasClean: m.wasClean }));
    }
  }

  const P = WebSocket.prototype;
  ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach((k, i) => {
    Object.defineProperty(WebSocket, k, { value: i, enumerable: true });
    Object.defineProperty(P, k, { value: i, enumerable: true });
  });
  ['open', 'message', 'error', 'close'].forEach(t => Object.defineProperty(P, 'on' + t, {
    configurable: true, enumerable: true,
    get() { return S.get(this).h[t] ?? null; },
    set(f) {
      const s = S.get(this);
      if (!(t in s.h)) this.addEventListener(t, e => { const h = s.h[t]; if (h) h.call(this, e); });
      s.h[t] = typeof f === 'function' ? f : null;
    },
  }));
  Object.defineProperty(P, Symbol.toStringTag, { value: 'WebSocket', configurable: true });
  Object.defineProperty(WebSocket, Symbol.hasInstance, { value: x => S.has(x) || x instanceof Native });
  G.WebSocket = WebSocket;

  // A dedicated worker from a same-origin URL gets the shim from the service
  // worker; here it gets its own control port to the bridge.
  if (G.Worker) {
    const Native = G.Worker, post = Native.prototype.postMessage;
    G.Worker = class Worker extends Native {
      constructor(url, options) {
        super(url, options);
        const u = new URL(url, isWindow ? document.baseURI : location.href);
        if (u.origin !== location.origin) return; // blob: and data: workers are not covered
        const c = new MessageChannel();
        withCtl(p => p.postMessage({ sub: 1 }, [c.port2]));
        post.call(this, { [MARK]: c.port1 }, [c.port1]);
      }
    };
  }

  // about:blank frames made by script have their own WebSocket. Patch it when
  // the page gets the frame's window through iframe.contentWindow.
  if (G.HTMLIFrameElement) {
    const d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', { ...d, get() {
      const w = d.get.call(this);
      try { if (w && w.WebSocket !== WebSocket) { w.WebSocket = WebSocket; w.Worker = G.Worker; } } catch {}
      return w;
    } });
  }
})();
