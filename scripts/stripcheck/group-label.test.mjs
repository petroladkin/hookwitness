// Tests of the strip's group labels (internal/web/static/strip.js): attempts
// or deliveries of one group that lie closer than their labels are wide get
// one label for the group, by kind; groups with room keep their own labels.
// A mark of an event group carries byEvent: true, a by-body mark does not.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const src = readFileSync(new URL("../../internal/web/static/strip.js", import.meta.url), "utf8");
const sandbox = {};
vm.runInNewContext(src, sandbox);
const { layout } = sandbox.HookwitnessStrip;

const measure = (s) => s.length * 6;
const WINDOW = 120000;
const NOW = 200000;

// n marks of one group starting 30 s ago, gapMs apart, on a 2-minute strip.
function run(w, h, n, gapMs, byEvent) {
  const pen = w - 28;
  const x = (t) => pen - ((NOW - t) / WINDOW) * (pen - 8);
  const marks = [];
  for (let i = 0; i < n; i++) {
    const at = NOW - 30000 + i * gapMs;
    marks.push({ at, group: "g", x: x(at), ...(byEvent ? { byEvent: true } : {}) });
  }
  return { pen, ppm: (pen - 8) / WINDOW, ...layout(marks, w, h, pen, measure) };
}

const shown = (s) => Array.from(s.brackets, (b) => b.label).filter(Boolean);
const widths = [[358, 110], [390, 110], [1280, 150], [1300, 150]];

for (const [w, h] of widths) {
  for (const [kind, byEvent, noun] of [["event", true, "attempts"], ["by-body", false, "deliveries"]]) {
    // AC-1, AC-3: the three-attempts case (10 ms apart) and within a millisecond.
    for (const gap of [10, 1]) {
      test(`AC-1 AC-3 ${kind} group ${gap} ms apart has one label (${w} px)`, () => {
        const s = run(w, h, 3, gap, byEvent);
        assert.deepEqual(shown(s), [`3 ${noun} in 0.0 s`]);
      });
    }

    // AC-2: marks a few pixels apart.
    test(`AC-2 ${kind} group a few pixels apart has one label (${w} px)`, () => {
      const gap = Math.round(3 / run(w, h, 3, 1, byEvent).ppm);
      const s = run(w, h, 3, gap, byEvent);
      const total = ((2 * gap) / 1000).toFixed(1);
      assert.deepEqual(shown(s), [`3 ${noun} in ${total} s`]);
    });

    // AC-2: marks within one pixel, two attempts.
    test(`AC-2 ${kind} group of two within a pixel has one label (${w} px)`, () => {
      const s = run(w, h, 2, 100, byEvent);
      assert.deepEqual(shown(s), [`2 ${noun} in 0.1 s`]);
    });

    // AC-2: with room, per-bracket labels stay.
    test(`AC-2 ${kind} group with room keeps a label per bracket (${w} px)`, () => {
      const s = run(w, h, 3, 8000, byEvent);
      assert.deepEqual(shown(s), ["+8.0 s", "+8.0 s"]);
    });
  }

  // AC-1: the group label stays on the paper.
  test(`AC-1 the group label is on the paper (${w} px)`, () => {
    const s = run(w, h, 3, 10, true);
    const br = s.brackets.find((b) => b.label);
    assert.ok(br, "no label");
    const wd = measure(br.label);
    assert.ok(br.lx - wd / 2 >= 2 && br.lx + wd / 2 <= s.pen - 4, `label off the paper at ${br.lx}`);
  });
}
