// SPDX-License-Identifier: AGPL-3.0-only
//
// The fileOS frame on a service origin. It runs in two places:
//
// - Topology A: it is a frame in the "fileos.app" shell, and the line is the
//   shell (window.parent). The service path is in the hash.
// - Topology B: it is the top page of the service origin, and it makes a
//   hidden "fileos.app" frame that holds the line. The service path is the
//   page's own path.
//
// In both, the service's page is shown as it is, in a frame of the same
// origin, and its requests go through the Service Worker. Nothing is put in
// the service's page.

const FILEOS = `${location.protocol}//fileos.localhost:${location.port}`;
const topo = window.top === window ? "B" : "A";
const t0 = performance.now();
const marks = { topo };
window.fileosFrame = marks;

const path =
  topo === "A"
    ? decodeURIComponent(location.hash.slice(1)) || "/"
    : location.pathname + location.search + location.hash;

const reg = await navigator.serviceWorker.register("/__fileos/sw.js", {
  scope: "/",
});
await navigator.serviceWorker.ready;
marks.swReadyMs = performance.now() - t0;
marks.wasControlled = !!navigator.serviceWorker.controller;

let lineWin;
if (topo === "A") {
  lineWin = window.parent;
} else {
  const f = document.createElement("iframe");
  f.hidden = true;
  f.src = FILEOS + "/line.html";
  await new Promise((res) => {
    f.onload = res;
    document.body.append(f);
  });
  lineWin = f.contentWindow;
}
marks.lineFrameMs = performance.now() - t0;

function worker() {
  return navigator.serviceWorker.controller || reg.active;
}

marks.portsGiven = 0;
function givePort() {
  const ch = new MessageChannel();
  lineWin.postMessage({ fileos: "bind" }, FILEOS, [ch.port1]);
  worker().postMessage({ fileos: "port", topo }, [ch.port2]);
  marks.portsGiven++;
}

navigator.serviceWorker.addEventListener("message", (e) => {
  if (e.data && e.data.fileos === "need-port") givePort();
});
navigator.serviceWorker.startMessages();
givePort();

addEventListener("pagehide", () => {
  worker()?.postMessage({ fileos: "bye" });
});

const inner = document.createElement("iframe");
inner.id = "app";
inner.allow =
  "fullscreen; autoplay; clipboard-read; clipboard-write; picture-in-picture; publickey-credentials-get; publickey-credentials-create";
inner.src = path;
inner.addEventListener("load", () => {
  marks.firstLoadMs ??= performance.now() - t0;
  marks.loads = (marks.loads || 0) + 1;
  sync();
});
document.body.append(inner);

// Topology B: keep the address bar and title in step with the service's
// page. This reads the frame; it changes nothing in it.
function sync() {
  try {
    const l = inner.contentWindow.location;
    const p = l.pathname + l.search + l.hash;
    if (
      topo === "B" &&
      p !== location.pathname + location.search + location.hash
    ) {
      history.replaceState(null, "", p);
    }
    if (inner.contentDocument.title)
      document.title = inner.contentDocument.title;
  } catch {
    // Not ready yet.
  }
}
if (topo === "B") setInterval(sync, 300);
