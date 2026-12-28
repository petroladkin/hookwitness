// Generated cases for the strip's group labels (internal/web/static/strip.js):
// many spacings, positions and group sizes, so no fake keyed on one spacing or
// one position passes. Attempts or deliveries of one group that lie closer
// than their labels are wide get one label for the group, by kind; groups
// with room keep per-bracket labels. A mark of an event group carries
// byEvent: true, a by-body mark does not.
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
const widths = [[358, 110], [390, 110], [1280, 150], [1300, 150]];
const kinds = [["event", true, "attempts"], ["by-body", false, "deliveries"]];
const agos = [4000, 33000, 76000, 112000]; // positions on the strip
const counts = [2, 3, 4, 5];

// A group whose marks lie at the given offsets (ms, may be fractional) after
// a first mark placed `ago` ms before NOW.
function runAt(w, h, ago, offsets, byEvent) {
  const pen = w - 28;
  const x = (t) => pen - ((NOW - t) / WINDOW) * (pen - 8);
  const marks = offsets.map((o) => {
    const at = NOW - ago + o;
    return { at, group: "g", x: x(at), ...(byEvent ? { byEvent: true } : {}) };
  });
  return { pen, ppm: (pen - 8) / WINDOW, ...layout(marks, w, h, pen, measure) };
}

const even = (n, gap) => Array.from({ length: n }, (_, i) => i * gap);
const shown = (s) => Array.from(s.brackets, (b) => b.label).filter(Boolean);
const total = (offsets) => ((offsets[offsets.length - 1] - offsets[0]) / 1000).toFixed(1);
const msFor = (w, h, ago, byEvent, px) => Math.max(1, Math.round(px / runAt(w, h, ago, [0], byEvent).ppm));

// The general property: no two labels lie within the width of each other.
function assertNoOverlap(s, what) {
  const ls = s.brackets.filter((b) => b.label).map((b) => ({ c: b.lx, wd: measure(b.label), t: b.label }));
  ls.sort((p, q) => p.c - q.c);
  for (let i = 1; i < ls.length; i++) {
    const need = (ls[i - 1].wd + ls[i].wd) / 2;
    assert.ok(ls[i].c - ls[i - 1].c >= need, `${what}: "${ls[i - 1].t}" and "${ls[i].t}" overlap`);
  }
}

function assertOnPaper(s) {
  for (const b of s.brackets.filter((b) => b.label)) {
    const wd = measure(b.label);
    assert.ok(b.lx - wd / 2 >= 2 && b.lx + wd / 2 <= s.pen - 4, `"${b.label}" off the paper at ${b.lx}`);
  }
}

const gaps = [0, 0.1, 0.25, 0.5, 0.75, 0.999, 1, 1.5, 2, 3, 5, 7, 10, 25, 40];
const mixed = [
  [0, 0.3, 0.3, 0.9],
  [0, 0, 0, 0],
  [0, 0.5, 1.5, 1.6, 9],
  [0, 0.2, 10.2, 10.4],
  [0, 3, 3.5, 4, 12],
  [0, 0.9],
];

for (const [w, h] of widths) {
  for (const [kind, byEvent, noun] of kinds) {
    // AC-1: gaps within a millisecond (0 included), fractional and whole
    // milliseconds, a few ms; 2 to 5 marks at several positions.
    for (const n of counts) {
      for (const gap of gaps) {
        for (const ago of agos) {
          test(`AC-1 ${kind} ${n} marks ${gap} ms apart ${ago} ms ago: one group label (${w} px)`, () => {
            const offsets = even(n, gap);
            const s = runAt(w, h, ago, offsets, byEvent);
            assert.deepEqual(shown(s), [`${n} ${noun} in ${total(offsets)} s`]);
            assertNoOverlap(s, "group");
          });
        }
      }
    }

    // AC-1: mixed sub-millisecond and few-millisecond gaps.
    for (const offsets of mixed) {
      for (const ago of agos) {
        test(`AC-1 ${kind} mixed gaps [${offsets}] ${ago} ms ago: one group label (${w} px)`, () => {
          const s = runAt(w, h, ago, offsets, byEvent);
          assert.deepEqual(shown(s), [`${offsets.length} ${noun} in ${total(offsets)} s`]);
          assertNoOverlap(s, "group");
        });
      }
    }

    // AC-2: marks a fraction of a pixel up to three pixels apart.
    for (const px of [0.2, 0.5, 1, 2, 3]) {
      for (const n of counts) {
        for (const ago of agos) {
          test(`AC-2 ${kind} ${n} marks ${px} px apart ${ago} ms ago: one group label (${w} px)`, () => {
            const offsets = even(n, msFor(w, h, ago, byEvent, px));
            const s = runAt(w, h, ago, offsets, byEvent);
            assert.deepEqual(shown(s), [`${n} ${noun} in ${total(offsets)} s`]);
            assertNoOverlap(s, "group");
          });
        }
      }
    }

    // AC-1 AC-2: from collision to room, labels never overlap and stay on the paper.
    for (const px of [0.5, 1, 2, 3, 4, 6, 8, 12, 20, 40]) {
      for (const n of counts) {
        for (const ago of agos) {
          test(`AC-1 AC-2 ${kind} ${n} marks ${px} px apart ${ago} ms ago: labels never overlap (${w} px)`, () => {
            const s = runAt(w, h, ago, even(n, msFor(w, h, ago, byEvent, px)), byEvent);
            assertNoOverlap(s, `${px} px`);
            assertOnPaper(s);
          });
        }
      }
    }

    // AC-2: with room, per-bracket labels stay, at several spacings and positions.
    for (const gapS of [8, 10, 12, 15, 20]) {
      for (const ago of [45000, 70000, 90000]) {
        // The full gap or its short form, whichever fits the width.
        const ok = (l) => l === `+${gapS}.0 s` || l === `${gapS}s`;
        test(`AC-2 ${kind} 3 marks ${gapS} s apart ${ago} ms ago keep a label per bracket (${w} px)`, () => {
          const s = runAt(w, h, ago, even(3, gapS * 1000), byEvent);
          assert.equal(shown(s).length, 2);
          assert.ok(shown(s).every(ok), `labels ${shown(s)}`);
          assertNoOverlap(s, "room");
        });
        test(`AC-2 ${kind} 2 marks ${gapS} s apart ${ago} ms ago keep their bracket label (${w} px)`, () => {
          const s = runAt(w, h, ago, even(2, gapS * 1000), byEvent);
          assert.equal(shown(s).length, 1);
          assert.ok(shown(s).every(ok), `labels ${shown(s)}`);
        });
      }
    }
  }
}
