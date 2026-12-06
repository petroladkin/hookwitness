// The strip's layout, kept apart from drawing so it can be tested without a
// browser (scripts/stripcheck): where the brackets between deliveries of
// the same body go, on which row, and where their gap labels fit.
(function (root) {
  "use strict";

  const ROW = 13; // pixels between bracket rows
  const TICK = 6; // a bracket's end ticks
  const GAP = 3; // free pixels around a label
  const TIGHT = 6; // a bracket narrower than this gives its group one label

  // rowsFor is how many bracket rows a strip of height h has room for.
  function rowsFor(h) {
    return h >= 140 ? 3 : 2;
  }

  // top is the highest a mark reaches: below every bracket row and its
  // labels, so a timeout's circle there never meets a bracket's tick.
  function top(rows) {
    return 27 + ROW * (rows - 1);
  }

  // rowY is the bracket line of row r; its ticks end 8 px above top.
  function rowY(rows, r) {
    return top(rows) - 14 - ROW * r;
  }

  // The ranges the strip offers, in ms: the paper's width (span), a grid
  // line every line, a major one every major, a time label every label.
  const SPANS = {
    "2m": { span: 120000, line: 2000, major: 10000, label: 30000 },
    "10m": { span: 600000, line: 10000, major: 60000, label: 120000 },
    "1h": { span: 3600000, line: 60000, major: 600000, label: 600000 },
    "6h": { span: 21600000, line: 600000, major: 3600000, label: 3600000 },
  };
  const MIN = 60000, HOUR = 3600000;

  // ago names a time label in the unit of the range: "−90 s" on the 2 min
  // paper, "−2 min" up to an hour, "−1 h" beyond.
  function ago(ms, span) {
    if (span <= 2 * MIN) return "−" + Math.round(ms / 1000) + " s";
    if (span <= HOUR) return "−" + Math.round(ms / MIN) + " min";
    return "−" + Math.round(ms / HOUR) + " h";
  }

  // A gap between deliveries in its own unit: seconds under a minute,
  // minutes under an hour, hours beyond (+4.0 s, +5 min, +2 h).
  function num(v) {
    return v < 10 && Math.round(v * 10) % 10 !== 0 ? v.toFixed(1) : String(Math.round(v));
  }
  function full(gapMs) {
    if (gapMs < MIN) return "+" + (gapMs / 1000).toFixed(1) + " s";
    if (gapMs < HOUR) return "+" + num(gapMs / MIN) + " min";
    return "+" + num(gapMs / HOUR) + " h";
  }
  function short(gapMs) {
    if (gapMs >= HOUR) return num(gapMs / HOUR) + "h";
    if (gapMs >= MIN) return num(gapMs / MIN) + "m";
    const sec = gapMs / 1000;
    return (sec < 10 ? sec.toFixed(1) : String(Math.round(sec))) + "s"; // a tenth kept where it matters
  }

  // layout places the brackets of marks (sorted by time, each {x, group,
  // at}) on a strip of width w and height h with the pen at pen; measure
  // gives a label's width in pixels. It returns the top of the marks, the
  // brackets ({a, b, row, y, openLeft, label, lx}; label "" when none fits)
  // and where "now" is written.
  function layout(marks, w, h, pen, measure) {
    const rows = rowsFor(h);
    const segs = [];
    const prev = {};
    marks.forEach((m) => {
      if (!m.group) return;
      const p = prev[m.group];
      prev[m.group] = m;
      if (p && m.x >= 0) segs.push({ a: p.x, b: m.x, group: m.group, gap: m.at - p.at, from: p.at, to: m.at, byEvent: !!m.byEvent });
    });
    segs.sort((s, t) => s.a - t.a || s.b - t.b);

    // Rows: the lowest whose last bracket ended before this one starts, or
    // that holds the same body's previous bracket ending here (a chain of
    // retries shares its ticks); when none is free, the least crowded.
    const ends = [], groups = [];
    for (let r = 0; r < rows; r++) {
      ends.push(-Infinity);
      groups.push("");
    }
    segs.forEach((s) => {
      let row = -1;
      for (let r = 0; r < rows && row < 0; r++) {
        if (ends[r] < s.a - TICK || (groups[r] === s.group && ends[r] === s.a)) row = r;
      }
      if (row < 0) {
        row = 0;
        for (let r = 1; r < rows; r++) if (ends[r] < ends[row]) row = r;
        s.crowded = true;
      }
      ends[row] = Math.max(ends[row], s.b);
      groups[row] = s.group;
      s.row = row;
      s.y = rowY(rows, row);
      s.openLeft = s.a < 0;
    });

    const taken = [];
    for (let r = 0; r < rows; r++) taken.push([]);
    const free = (row, l, rgt) => l >= 2 && rgt <= pen - 4 && taken[row].every(([x0, x1]) => rgt + GAP <= x0 || l >= x1 + GAP);

    // A run of brackets of one group, each narrower than TIGHT, gets one
    // label, by kind: "3 attempts in 0.0 s" (an event's attempts) or "3
    // deliveries in 0.0 s" (a body's); its brackets carry none.
    const items = [];
    const open = {}; // group: the run being gathered
    segs.forEach((s) => {
      s.label = "";
      const tight = Math.min(s.b, pen) - Math.max(s.a, 0) < TIGHT;
      let run = open[s.group];
      if (!tight) {
        open[s.group] = null;
        items.push({ a: s.a, b: s.b, owner: s, texts: [full(s.gap), short(s.gap)], inside: true });
        return;
      }
      if (!run || run.owner.b < s.a - TIGHT) {
        run = open[s.group] = { a: s.a, b: s.b, owner: s, segs: [], inside: false };
        items.push(run);
      }
      run.segs.push(s);
      run.owner = s;
      run.b = Math.max(run.b, s.b);
    });
    items.forEach((it) => {
      if (!it.segs) return;
      const f = it.segs[0], total = Math.max(...it.segs.map((t) => t.to)) - Math.min(...it.segs.map((t) => t.from));
      it.texts = [(it.segs.length + 1) + (f.byEvent ? " attempts" : " deliveries") + " in " + (total / 1000).toFixed(1) + " s"];
    });

    // Labels, newest first: the full gap inside the bracket, the short one
    // inside it, then either beside it; never over another label of its
    // row, never off the paper. A label that fits nowhere is left out: the
    // register's row says "retry N" anyway. A group's label is, as a last
    // resort, pushed onto the paper.
    items
      .sort((s, t) => t.b - s.b)
      .forEach((it) => {
        const s = it.owner;
        const lo = Math.max(it.a, 0), hi = Math.min(it.b, pen);
        const tries = [];
        if (it.inside) {
          it.texts.forEach((text) => {
            const wd = measure(text);
            tries.push({ text, l: (lo + hi) / 2 - wd / 2, wd, inside: true });
          });
        }
        it.texts.forEach((text) => {
          const wd = measure(text);
          tries.push({ text, l: hi + GAP, wd }, { text, l: lo - GAP - wd, wd });
        });
        if (!it.inside) {
          const wd = measure(it.texts[0]);
          tries.push({ text: it.texts[0], l: Math.max(2, Math.min((lo + hi) / 2 - wd / 2, pen - 4 - wd)), wd });
        }
        for (const c of tries) {
          if (c.inside && c.wd + 2 * GAP > hi - lo) continue;
          if (!free(s.row, c.l, c.l + c.wd)) continue;
          s.label = c.text;
          s.lx = c.l + c.wd / 2;
          taken[s.row].push([c.l, c.l + c.wd]);
          break;
        }
      });

    return { top: top(rows), rows, brackets: segs, now: { x: w - 2, align: "right" } };
  }

  // pruned reports whether a loaded row of a lane ("normal", "anomaly",
  // "pinned") with this id is gone from the store, given each lane's lowest
  // kept id (0: the lane holds nothing): retention prunes a lane oldest
  // first, never a pinned request.
  function pruned(lane, id, low) {
    const w = low[lane];
    if (typeof w !== "number") return false;
    return w === 0 || id < w;
  }

  root.HookwitnessStrip = { layout, rowsFor, top, rowY, SPANS, ago, full, short, pruned };
})(typeof window !== "undefined" ? window : globalThis);
