// SPDX-License-Identifier: AGPL-3.0-only
//
// The memory (RSS) of the one browser under test, and nothing else.
//
// Playwright starts the browser as a child of this Node process, so for
// Chromium and Firefox every process of the browser is under this process.
// WebKit on macOS is different: its Networking, GPU and WebContent processes
// are XPC services that launchd starts (their parent is 1). For WebKit, we
// also count the XPC processes of Playwright's WebKit that were not there
// before the launch, and the sample is "clean" only if no other Playwright
// WebKit browser runs at the same time (then those processes could be its).
//
// RSS counts shared pages once in each process, so the sum is more than the
// real use. It is the same for every run, so it is good for growth, not for
// the size itself.

import { execFileSync } from "node:child_process";

function processes() {
  return execFileSync("ps", ["-A", "-o", "pid=,ppid=,rss=,command="], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  })
    .split("\n")
    .map((l) => l.trim().match(/^(\d+)\s+(\d+)\s+(\d+)\s+(.*)$/))
    .filter(Boolean)
    .map((m) => ({ pid: +m[1], ppid: +m[2], kib: +m[3], cmd: m[4] }));
}

function under(rows, root) {
  const kids = new Map();
  for (const r of rows) {
    if (!kids.has(r.ppid)) kids.set(r.ppid, []);
    kids.get(r.ppid).push(r.pid);
  }
  const seen = new Set();
  const stack = [root];
  while (stack.length) {
    for (const k of kids.get(stack.pop()) || []) {
      if (!seen.has(k)) {
        seen.add(k);
        stack.push(k);
      }
    }
  }
  return seen;
}

const isWebKitXpc = (cmd) =>
  /ms-playwright\/webkit-[^/]+\/com\.apple\.WebKit\./.test(cmd);
const isWebKitUi = (cmd) =>
  /ms-playwright\/webkit-[^/]+\/Playwright\.app\/Contents\/MacOS\/Playwright/.test(
    cmd,
  );

// Call before the browser is launched.
export function rssSampler(engine) {
  const old = new Set(
    processes()
      .filter((r) => isWebKitXpc(r.cmd))
      .map((r) => r.pid),
  );
  return () => {
    const rows = processes();
    const mine = under(rows, process.pid);
    let kib = 0;
    let clean = true;
    for (const r of rows) {
      if (mine.has(r.pid) && r.cmd.includes("ms-playwright")) kib += r.kib;
      else if (engine === "webkit" && isWebKitXpc(r.cmd) && !old.has(r.pid))
        kib += r.kib;
      if (engine === "webkit" && isWebKitUi(r.cmd) && !mine.has(r.pid))
        clean = false;
    }
    return { mib: Math.round(kib / 1024), clean };
  };
}
