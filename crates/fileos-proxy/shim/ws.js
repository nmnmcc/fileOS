// SPDX-License-Identifier: AGPL-3.0-only
// fileOS WebSocket shim. When the WebSocket switch of a service is on, the
// reverse proxy puts it first in the <head> of every HTML page of the service.
// The page is in a same-origin iframe of the top page of its origin, a small
// fileOS page that holds the WebRTC line. The shim puts a class that acts the
// same in the place of WebSocket, and sends the frames to the top page.
//
// With the top page: the shim posts 'fileos.ws/1' to top, only to its own
// origin, with a control port; the top page takes it only from its own origin
// and answers 'ready' on it at once (it holds sockets itself while the line is
// not up). For each socket, { open: url, protocols } goes on the control port
// with the port of the socket. On that port the shim sends { t: 'send', data }
// and { t: 'close', code, reason }, and gets { t: 'open', protocol,
// extensions }, { t: 'msg', data }, { t: 'ack', n, buf }, { t: 'buf', buf },
// { t: 'error' } and { t: 'close', code, reason, wasClean }. When the line
// breaks, the top page sends error and close 1006 on every socket.
//
// Not covered: workers (the shim goes only in pages, so a worker has the
// browser's own WebSocket), and a page with no fileOS top page (its sockets
// fail after WAIT ms, as after a lost network).
// prettier-ignore
(() => {
  'use strict';
  const G = globalThis, KEY = Symbol.for('fileos.ws');
  if (G[KEY] || !G.document) return;
  Object.defineProperty(G, KEY, { value: true });

  const HELLO = 'fileos.ws/1';
  const enc = new TextEncoder();
  const size = d => (typeof d === 'string' ? enc.encode(d).length : d.byteLength ?? d.size);
  const tag = x => Object.prototype.toString.call(x);
  const err = (m, n) => new DOMException(m, n);

  // The control port comes from the top page. Work waits for it, but not
  // for ever: after WAIT ms with no port the socket fails as a lost network does.
  const WAIT = 5000;
  let ctl;
  const waiting = new Set();
  const withCtl = (f, fail) => {
    if (ctl) return f(ctl);
    const w = { f, t: setTimeout(() => { waiting.delete(w); fail(); }, WAIT) };
    waiting.add(w);
  };
  if (G.top !== G) {
    const c = new MessageChannel();
    c.port1.onmessage = e => {
      if (e.data !== 'ready') return;
      c.port1.onmessage = null;
      ctl = c.port1;
      for (const w of waiting) { clearTimeout(w.t); w.f(ctl); }
      waiting.clear();
    };
    // Now, before any <meta> CSP of the page; the top page gets it only if
    // it is of this origin.
    G.top.postMessage(HELLO, location.origin, [c.port2]);
  }

  const S = new WeakMap();
  const fire = (ws, ev) => ws.dispatchEvent(ev);
  const Native = G.WebSocket;

  class WebSocket extends EventTarget {
    constructor(url, protocols = []) {
      super();
      let u;
      try { u = new URL(url, document.baseURI); }
      catch { throw err(`The URL '${url}' is invalid.`, 'SyntaxError'); }
      if (u.protocol === 'http:') u.protocol = 'ws:';
      else if (u.protocol === 'https:') u.protocol = 'wss:';
      if ((u.protocol !== 'ws:' && u.protocol !== 'wss:') || u.hash)
        throw err(`The URL '${u.href}' is invalid.`, 'SyntaxError');
      // Only the service's own host goes home over the line; other hosts are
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
      s.ready = 3; s.remote = 0; s.port.close();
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

  // about:blank frames made by script have their own WebSocket. Patch it when
  // the page gets the frame's window through iframe.contentWindow.
  if (G.HTMLIFrameElement) {
    const d = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow');
    Object.defineProperty(HTMLIFrameElement.prototype, 'contentWindow', { ...d, get() {
      const w = d.get.call(this);
      try { if (w && w.WebSocket !== WebSocket) w.WebSocket = WebSocket; } catch {}
      return w;
    } });
  }
})();
