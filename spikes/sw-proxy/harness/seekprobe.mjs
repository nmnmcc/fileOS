// SPDX-License-Identifier: AGPL-3.0-only
//
// One video seek, made the same way through the line and straight to the
// service, so the numbers can be put side by side.
//
// It runs in the page (pass it to frame.evaluate). It makes its own <video>,
// plays it, and seeks to `to` seconds:
//
// - mode "early": at once after play(), while the first Range answer is
//   still coming;
// - mode "steady": after the video has played for 1.5 s.
//
// It gives two times, both from the seek: `seekedMs` (the "seeked" event)
// and `playingPastMs` (currentTime is 0.5 s past the seek point, so it holds
// some playback too). Each call should use a new `src` (for example with a
// "?try=" part), so the browser's cache does not answer.

export async function seekProbe({ src, mode, to = 90 }) {
  const v = document.createElement("video");
  v.muted = true;
  v.preload = "auto";
  v.style.width = "320px";
  v.src = src;
  document.body.append(v);
  const failed = new Promise((_, rej) =>
    v.addEventListener(
      "error",
      () => rej(new Error("video error " + v.error?.code)),
      { once: true },
    ),
  );
  const timeout = (what, ms) =>
    new Promise((_, rej) =>
      setTimeout(() => rej(new Error("timeout " + what)), ms),
    );
  const event = (name, ms) =>
    Promise.race([
      new Promise((res) => v.addEventListener(name, res, { once: true })),
      failed,
      timeout(name, ms),
    ]);
  const until = (what, test, ms) =>
    Promise.race([
      new Promise((res) => {
        const look = () => (test() ? res() : setTimeout(look, 10));
        look();
      }),
      failed,
      timeout(what, ms),
    ]);
  const out = { mode };
  try {
    await event("loadedmetadata", 20000);
    await v.play();
    if (mode === "steady")
      await until("1.5 s of play", () => v.currentTime > 1.5, 20000);
    out.from = +v.currentTime.toFixed(2);
    const seeked = event("seeked", 30000);
    const a = performance.now();
    v.currentTime = to;
    await seeked;
    out.seekedMs = Math.round(performance.now() - a);
    await until("play past the seek", () => v.currentTime > to + 0.5, 30000);
    out.playingPastMs = Math.round(performance.now() - a);
  } catch (e) {
    out.error = String(e);
  }
  v.removeAttribute("src");
  v.load();
  v.remove();
  return out;
}

// Runs `seekProbe` `tries` times for each mode, with a new src each time.
// `srcFor(i, mode)` gives the src. Gives { early: [...], steady: [...] }.
// The first try of the first mode is the first video on the line. With
// SEEK_FIRST=steady in the environment, "steady" goes first.
export async function seekSeries(frame, srcFor, tries = 4) {
  const out = { early: [], steady: [] };
  const modes =
    process.env.SEEK_FIRST === "steady"
      ? ["steady", "early"]
      : ["early", "steady"];
  for (let i = 0; i < tries; i++)
    for (const mode of modes)
      out[mode].push(
        await frame.evaluate(seekProbe, { src: srcFor(i, mode), mode }),
      );
  return out;
}
