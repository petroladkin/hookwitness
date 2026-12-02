// Hookwitness UI behaviour: the live feed's bookkeeping, the recorder strip,
// and the small things plain HTML cannot do (confirm, navigate on select).
(function () {
  "use strict";

  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // The newest request already on the page and the change sequence the
  // page has seen; a feed (re)opened from scratch starts after them. A
  // browser's own reconnect sends Last-Event-ID ("<id>.<seq>") instead.
  function newestShown() {
    let max = 0;
    document.querySelectorAll("#register > li[data-id]").forEach((li) => {
      max = Math.max(max, Number(li.dataset.id) || 0);
    });
    return max;
  }
  if (window.htmx) {
    htmx.createEventSource = function (url) {
      const u = new URL(url, location.href);
      u.searchParams.set("after", String(newestShown()));
      const reg = document.getElementById("register");
      if (reg && reg.dataset.seq) u.searchParams.set("seq", reg.dataset.seq);
      return new EventSource(u.toString());
    };
  }

  const state = document.getElementById("feed-state");
  function feed(s, label) {
    if (!state) return;
    state.dataset.state = s;
    state.lastElementChild.textContent = label;
  }

  document.addEventListener("htmx:sseOpen", () => feed("live", "Recording"));
  // A closed feed: reload onto the login page when the login ended, else
  // say so; the SSE extension reopens it with back-off (feed.js).
  let probing = false;
  document.addEventListener("htmx:sseError", (e) => {
    feed("lost", "Reconnecting");
    const src = e.detail && e.detail.source;
    if (!src || src.readyState !== EventSource.CLOSED || probing || !window.HookwitnessFeed) return;
    probing = true;
    HookwitnessFeed.closed(() => fetch(location.href, { redirect: "manual", cache: "no-store", credentials: "same-origin" }))
      .then((what) => {
        if (what === "reload") location.reload();
        else feed("lost", "Feed lost \u2014 retrying");
      })
      .finally(() => { probing = false; });
  });

  // Each request appears once, whatever the feed resends; an "update"
  // replaces the row it names with its final outcome.
  document.addEventListener("htmx:sseBeforeMessage", (e) => {
    const ev = e.detail || {};
    if (ev.type === "update") {
      e.preventDefault();
      const tpl = document.createElement("template");
      tpl.innerHTML = String(ev.data || "").trim();
      const fresh = tpl.content.firstElementChild;
      const old = fresh && fresh.id && document.getElementById(fresh.id);
      if (!old) return;
      old.replaceWith(fresh);
      htmx.process(fresh);
      const ex = document.querySelector("#exhibit [data-exhibit]");
      if (ex && "req-" + ex.dataset.exhibit === fresh.id) {
        // The open exhibit shows the request that changed: reload it.
        htmx.ajax("GET", fresh.querySelector("a").getAttribute("href"), { target: "#exhibit", swap: "innerHTML" });
      }
      markSelected();
      return;
    }
    const id = String(ev.lastEventId || "").split(".")[0];
    if (id && document.getElementById("req-" + id)) e.preventDefault();
  });
  document.addEventListener("htmx:sseMessage", (e) => {
    if (e.detail && e.detail.type === "update") return;
    const empty = document.getElementById("register-empty");
    if (empty) empty.remove();
    // The exact count follows with the pass's "counts" event.
    const kept = document.getElementById("kept");
    if (kept) kept.textContent = String((Number(kept.textContent) || 0) + 1);
    markSelected();
    draw();
  });

  // After rows change the server sends the register's totals ("counts"):
  // the kept count and the header's verdict counts follow them.
  document.addEventListener("htmx:sseOpen", (e) => {
    const src = e.detail && e.detail.source;
    if (!src || src.hwCounts) return;
    src.hwCounts = true;
    // The login of this page ended: reload onto the login page.
    src.addEventListener("login", () => location.reload());
    src.addEventListener("counts", (m) => {
      // The pass's last event: the change sequence the page has now seen.
      const seq = String(m.lastEventId || "").split(".")[1];
      const reg = document.getElementById("register");
      if (seq && reg) reg.dataset.seq = seq;
      let c;
      try { c = JSON.parse(m.data); } catch { return; }
      document.querySelectorAll("[data-count]").forEach((el) => {
        const n = c[el.dataset.count];
        if (typeof n !== "number") return;
        el.textContent = String(n);
        if (el.dataset.count === "nc") el.parentElement.hidden = n === 0;
      });
      // Retention pruned in lanes: a loaded row below its lane's lowest kept
      // id is gone from the store, so from the page; pinned rows stay.
      if (reg && typeof c.wm_normal === "number") {
        const low = { normal: c.wm_normal, anomaly: c.wm_anomaly };
        reg.querySelectorAll(":scope > li.row").forEach((li) => {
          if (window.HookwitnessStrip.pruned(li.dataset.lane, Number(li.dataset.id), low)) li.remove();
        });
        draw();
      }
      const form = document.querySelector(".verdict-counts form[data-confirm]");
      if (form && typeof c.kept === "number") {
        form.dataset.confirm = form.dataset.confirm.replace(/^Re-check the \d+ /, "Re-check the " + c.kept + " ");
      }
    });
  });

  // The row of the exhibit on show is marked in the register.
  function markSelected() {
    const ex = document.querySelector("#exhibit [data-exhibit]");
    const id = ex ? ex.dataset.exhibit : "";
    document.querySelectorAll("#register > li.row").forEach((li) => {
      if (li.dataset.id === id) li.setAttribute("aria-current", "true");
      else li.removeAttribute("aria-current");
    });
    draw();
  }
  const narrow = window.matchMedia("(max-width: 820px)");
  document.addEventListener("htmx:afterSwap", (e) => {
    if (!e.target) return;
    if (e.target.id === "exhibit") {
      markSelected();
      // In one column the exhibit is below the register: bring it up.
      if (narrow.matches) e.target.scrollIntoView({ block: "start", behavior: reduce ? "auto" : "smooth" });
    } else if (e.target.closest("#register")) {
      markSelected();
    }
  });

  // Menus (details[data-menu]) open one at a time and close on a click
  // elsewhere or Escape; without scripts they open and close on their own.
  document.addEventListener("click", (e) => {
    const inside = e.target.closest && e.target.closest("details[data-menu]");
    document.querySelectorAll("details[data-menu][open]").forEach((d) => { if (d !== inside) d.open = false; });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    const open = document.querySelector("details[data-menu][open]");
    if (!open) return;
    open.open = false;
    open.querySelector("summary").focus();
  });
  // Copy buttons: data-copy names the field whose value is copied (a token
  // shown once); without a clipboard the field is selected for Ctrl-C.
  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("button[data-copy]");
    if (!b) return;
    const field = document.getElementById(b.dataset.copy);
    if (!field) return;
    field.select();
    if (navigator.clipboard) {
      navigator.clipboard.writeText(field.value).then(() => { b.textContent = "Copied"; }, () => {});
    }
  });
  document.addEventListener("submit", (e) => {
    const by = e.submitter && e.submitter.dataset.confirm;
    const msg = by || (e.target.dataset && e.target.dataset.confirm);
    if (msg && !window.confirm(msg)) e.preventDefault();
  });
  // A form that waits on the server (a replay waits for its target's
  // answer) says so on its button, which cannot be pressed twice.
  document.addEventListener("submit", (e) => {
    const f = e.target;
    if (e.defaultPrevented || !f.dataset || !f.dataset.busy) return;
    const b = e.submitter || f.querySelector("button[type=submit]");
    if (!b) return;
    setTimeout(() => {
      b.disabled = true;
      b.textContent = f.dataset.busy;
    }, 0);
  });

  // Editors are dialogs with their own URL: the page renders one open, here
  // it becomes modal; Escape goes back to the list it was opened from.
  document.querySelectorAll("dialog[data-modal]").forEach((d) => {
    d.close();
    d.showModal();
    d.addEventListener("cancel", (e) => {
      e.preventDefault();
      location.assign(d.dataset.close);
    });
  });

  // The strip: the last span of time on recorder paper (2 min by default;
  // 10 min, 1 h or 6 h chosen in its legend), the pen on the right, a mark
  // per request (height = body size, log scale; refused in red), and
  // deliveries of the same body bracketed with the gap between them. The
  // marks of the range come from the server (every kept request, not only
  // the rows loaded); live arrivals and updates come from the register's
  // rows. The time before the oldest kept request, when older ones are
  // gone, is shaded "not kept".
  const cv = document.getElementById("trace");
  const S = window.HookwitnessStrip;
  let ctx = cv ? cv.getContext("2d") : null;
  let spanKey = "2m";
  let fetched = new Map(); // id → mark, from the server
  let keptFrom = 0; // unix ms; 0: nothing before is lost
  let thinnedUntil = 0, thinned = ""; // before it only one lane is kept
  let loading = null;

  function css(v) {
    return getComputedStyle(document.documentElement).getPropertyValue(v).trim();
  }
  function remembered() {
    const fromURL = new URLSearchParams(location.search).get("span");
    if (fromURL && S.SPANS[fromURL]) return fromURL;
    try {
      const v = localStorage.getItem("hookwitness.span");
      if (v && S.SPANS[v]) return v;
    } catch {}
    return "2m";
  }
  function choose(key, remember) {
    if (!S.SPANS[key]) return;
    spanKey = key;
    document.querySelectorAll(".strip [data-span]").forEach((b) => {
      b.setAttribute("aria-pressed", b.dataset.span === key ? "true" : "false");
    });
    const sec = document.querySelector("section.strip");
    const words = document.querySelector(`.strip [data-span="${key}"]`);
    if (sec && words) sec.setAttribute("aria-label", "Arrivals over the last " + words.textContent.trim());
    if (remember) {
      try { localStorage.setItem("hookwitness.span", key); } catch {}
      const u = new URL(location.href);
      if (key === "2m") u.searchParams.delete("span");
      else u.searchParams.set("span", key);
      history.replaceState(history.state, "", u);
    }
    fetched = new Map();
    keptFrom = 0;
    thinnedUntil = 0;
    load();
  }
  function load() {
    if (!cv || !cv.dataset.marks) return;
    const key = spanKey;
    const req = (loading = fetch(cv.dataset.marks + "?span=" + key, { headers: { Accept: "application/json" }, credentials: "same-origin" })
      .then((r) => (r.ok ? r.json() : Promise.reject(r.status)))
      .then((a) => {
        if (req !== loading || key !== spanKey) return; // a newer choice won
        const m = new Map();
        a.marks.forEach(([id, at, size, mark, verdict, group, pinned]) =>
          m.set(String(id), { id: String(id), at, size, mark, verdict, group, pinned: !!pinned }));
        fetched = m;
        keptFrom = a.kept_from || 0;
        thinnedUntil = a.thinned_until || 0;
        thinned = a.thinned || "";
        draw();
      })
      .catch(() => {})); // the rows still draw; the next load tries again
  }
  // marks is the server's marks of the range with the register's rows over
  // them: a row is newer (a live arrival, an updated outcome).
  function marks() {
    const all = new Map(fetched);
    let selected = "";
    document.querySelectorAll("#register > li.row").forEach((li) => {
      if (li.getAttribute("aria-current") === "true") selected = li.dataset.id;
      all.set(li.dataset.id, {
        id: li.dataset.id,
        at: Number(li.dataset.at),
        size: Number(li.dataset.size),
        mark: li.dataset.mark || "ok",
        verdict: li.dataset.verdict || "",
        group: li.dataset.group || "",
        pinned: li.dataset.lane === "pinned",
      });
    });
    const out = [...all.values()];
    out.forEach((m) => (m.byEvent = m.group.startsWith("event:"))); // an event's attempts, not a body's deliveries
    out.forEach((m) => (m.selected = m.id === selected));
    return out.sort((a, b) => a.at - b.at);
  }

  function draw() {
    if (!ctx) return;
    const sp = S.SPANS[spanKey];
    const WINDOW = sp.span;
    const now = Date.now();
    const dpr = window.devicePixelRatio || 1;
    const w = cv.clientWidth, h = cv.clientHeight;
    if (cv.width !== Math.round(w * dpr) || cv.height !== Math.round(h * dpr)) {
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const c = {
      paper: css("--paper"), paper2: css("--paper-2"), grid: css("--grid"), major: css("--grid-major"),
      ink: css("--ink"), inkSoft: css("--ink-soft"), alarm: css("--alarm"), muted: css("--muted"),
    };
    const pen = w - 28, base = h - 22;
    const x = (t) => pen - ((now - t) / WINDOW) * (pen - 8);
    const mono = css("--f-data");
    const ms = marks().filter((m) => m.at > now - WINDOW - WINDOW / 24);
    ms.forEach((m) => (m.x = x(m.at)));
    ctx.font = "600 10px " + mono;
    const lay = S.layout(ms, w, h, pen, (s) => ctx.measureText(s).width);
    const top = lay.top;

    ctx.fillStyle = c.paper;
    ctx.fillRect(0, 0, w, h);
    // Where retention or a clear left the register without requests it
    // cannot say what arrived: hatched, never an empty paper. Densely
    // before keptFrom (nothing kept but pins), lightly where only one lane
    // is kept.
    const hatch = (x0, x1, step, label) => {
      if (x1 <= x0) return;
      ctx.fillStyle = c.paper2;
      ctx.fillRect(x0, top - 10, x1 - x0, base - top + 10);
      ctx.save();
      ctx.beginPath();
      ctx.rect(x0, top - 10, x1 - x0, base - top + 10);
      ctx.clip();
      ctx.strokeStyle = c.grid;
      ctx.lineWidth = 1;
      for (let d = x0 - h; d < x1 + h; d += step) {
        ctx.beginPath();
        ctx.moveTo(d, base);
        ctx.lineTo(d + (base - top + 10), top - 10);
        ctx.stroke();
      }
      ctx.restore();
      ctx.font = "600 10px " + mono;
      if (x1 - x0 > ctx.measureText(label).width + 12) {
        ctx.fillStyle = c.muted;
        ctx.strokeStyle = c.paper2;
        ctx.lineWidth = 3;
        ctx.textAlign = "center";
        ctx.strokeText(label, (x0 + x1) / 2, (top + base) / 2);
        ctx.fillText(label, (x0 + x1) / 2, (top + base) / 2);
      }
    };
    const xk = keptFrom && keptFrom > now - WINDOW ? Math.min(pen, x(keptFrom)) : 0;
    if (thinnedUntil && thinnedUntil > now - WINDOW) {
      hatch(Math.max(0, xk), Math.min(pen, x(thinnedUntil)), 16, thinned === "normal" ? "only normal kept" : "only anomalies kept");
    }
    if (xk) hatch(0, xk, 8, "not kept");
    // Grid: a line every sp.line, a major one every sp.major, moving with
    // the paper.
    ctx.lineWidth = 1;
    for (let t = now - (now % sp.line); t >= now - WINDOW - sp.line; t -= sp.line) {
      ctx.strokeStyle = t % sp.major === 0 ? c.major : c.grid;
      ctx.beginPath();
      ctx.moveTo(Math.round(x(t)) + 0.5, top - 10);
      ctx.lineTo(Math.round(x(t)) + 0.5, base);
      ctx.stroke();
    }
    ctx.strokeStyle = c.grid;
    for (let y = base; y >= top - 10; y -= 16) {
      ctx.beginPath();
      ctx.moveTo(0, Math.round(y) + 0.5);
      ctx.lineTo(pen, Math.round(y) + 0.5);
      ctx.stroke();
    }
    ctx.fillStyle = c.muted;
    ctx.font = "10px " + mono;
    ctx.textAlign = "center";
    for (let k = sp.label; k < WINDOW; k += sp.label) ctx.fillText(S.ago(k, WINDOW), x(now - k), h - 7);
    ctx.textAlign = "right"; // clear of the pen's arrow
    ctx.fillText("now", lay.now.x, h - 7);
    ctx.textAlign = "center";
    ctx.strokeStyle = c.ink;
    ctx.globalAlpha = 0.35;
    ctx.beginPath();
    ctx.moveTo(0, base + 0.5);
    ctx.lineTo(pen, base + 0.5);
    ctx.stroke();
    ctx.globalAlpha = 1;

    // Brackets between deliveries of the same body, on rows (strip.js).
    lay.brackets.forEach((br) => {
      ctx.strokeStyle = c.inkSoft;
      ctx.lineWidth = 1;
      ctx.setLineDash(br.crowded ? [1, 2] : [3, 3]);
      ctx.beginPath();
      if (br.openLeft) {
        ctx.moveTo(0, br.y);
      } else {
        ctx.moveTo(br.a, br.y + 6);
        ctx.lineTo(br.a, br.y);
      }
      ctx.lineTo(br.b, br.y);
      ctx.lineTo(br.b, br.y + 6);
      ctx.stroke();
      ctx.setLineDash([]);
    });
    // Labels after every bracket, edged with paper: a row's label sits
    // where the row above may draw its line.
    ctx.font = "600 10px " + mono;
    ctx.fillStyle = c.ink;
    ctx.strokeStyle = c.paper;
    ctx.lineWidth = 3;
    lay.brackets.forEach((br) => {
      if (!br.label) return;
      ctx.strokeText(br.label, br.lx, br.y - 4);
      ctx.fillText(br.label, br.lx, br.y - 4);
    });
    ms.forEach((m) => {
      const mx = m.x;
      if (mx < -4) return;
      const size = m.size > 0 ? m.size : 64;
      const hgt = Math.max(10, Math.min(base - top, (Math.log2(Math.max(size, 64)) - 6) * 9));
      const col = m.mark === "ok" ? c.ink : c.alarm;
      const tip = base - hgt;
      if (m.verdict === "fail") {
        // Failed authorization: a red bar under the line, whatever the reply.
        ctx.fillStyle = c.alarm;
        ctx.fillRect(mx - 4, base + 3, 8, 3);
      }
      ctx.strokeStyle = col;
      ctx.fillStyle = col;
      ctx.lineWidth = m.selected ? 3 : 2;
      if (m.mark === "timeout") {
        // A timeout: a dashed stem to the top, nothing came back.
        ctx.setLineDash([3, 3]);
        ctx.beginPath();
        ctx.moveTo(mx, base);
        ctx.lineTo(mx, top);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.beginPath();
        ctx.arc(mx, top, m.selected ? 5 : 4, 0, Math.PI * 2);
        ctx.stroke();
        return;
      }
      ctx.beginPath();
      ctx.moveTo(mx, base);
      ctx.lineTo(mx, tip);
      ctx.stroke();
      if (m.mark === "drop") {
        // A drop: the stem ends in a cross, the line was cut.
        const r = m.selected ? 6 : 5;
        ctx.beginPath();
        ctx.moveTo(mx - r, tip - r);
        ctx.lineTo(mx + r, tip + r);
        ctx.moveTo(mx + r, tip - r);
        ctx.lineTo(mx - r, tip + r);
        ctx.stroke();
        return;
      }
      ctx.beginPath();
      ctx.arc(mx, tip, m.selected ? 4 : 3, 0, Math.PI * 2);
      ctx.fill();
      if (m.pinned) {
        // Pinned: a small pin over the head, never pruned by retention.
        ctx.strokeStyle = c.ink;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(mx, tip - 6);
        ctx.lineTo(mx, tip - 12);
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(mx, tip - 14, 2.5, 0, Math.PI * 2);
        ctx.stroke();
      }
    });
    // The pen.
    ctx.strokeStyle = c.alarm;
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.moveTo(pen + 0.5, top - 12);
    ctx.lineTo(pen + 0.5, base + 4);
    ctx.stroke();
    ctx.fillStyle = c.alarm;
    ctx.beginPath();
    ctx.moveTo(pen - 5, base + 4);
    ctx.lineTo(pen + 6, base + 4);
    ctx.lineTo(pen + 0.5, base + 12);
    ctx.closePath();
    ctx.fill();
  }

  if (cv) {
    document.addEventListener("click", (e) => {
      const b = e.target.closest && e.target.closest(".strip [data-span]");
      if (b) choose(b.dataset.span, true);
    });
    choose(remembered(), false);
    // The range's older part moves off the paper and the server prunes:
    // read the range again now and then (arrivals come with the rows).
    setInterval(() => {
      if (!document.hidden) load();
    }, 60000);
    if (reduce) {
      // No paper feed: redraw on arrivals and every few seconds.
      setInterval(draw, 5000);
    } else {
      const loop = () => {
        draw();
        requestAnimationFrame(loop);
      };
      requestAnimationFrame(loop);
    }
    window.addEventListener("resize", draw);
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", draw);
    new MutationObserver(draw).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
  }
  // The theme switch: applied at once, kept by the server in the background
  // (without scripts the form posts and the page comes back themed).
  document.addEventListener("submit", (e) => {
    const form = e.target.closest("form.theme");
    const b = e.submitter;
    if (!form || !b || b.name !== "theme") return;
    e.preventDefault();
    const t = b.value === "auto" ? "" : b.value;
    if (t) document.documentElement.dataset.theme = t;
    else delete document.documentElement.dataset.theme;
    const meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.content = t || "light dark";
    form.querySelectorAll("button[name=theme]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    const data = new FormData(form);
    data.set("theme", b.value);
    fetch(form.action, { method: "POST", body: new URLSearchParams(data), redirect: "manual", credentials: "same-origin" }).catch(() => {});
  });
  // Images under a request's body: a thumbnail opens the viewer, fitted to
  // the window; 1:1 shows the pixels, scrolling when larger. The exhibit is
  // swapped by htmx, so clicks are taken at the document.
  document.addEventListener("click", (e) => {
    const thumb = e.target.closest(".thumb[data-full]");
    const viewer = document.getElementById("viewer");
    if (thumb && viewer) {
      viewer.querySelector(".viewer-stage img").src = thumb.dataset.full;
      viewer.querySelector(".viewer-stage img").alt = "The image at " + thumb.dataset.title;
      viewer.querySelector(".viewer-title").textContent = thumb.dataset.title;
      const dl = viewer.querySelector('[data-viewer="download"]');
      dl.href = thumb.dataset.download || thumb.dataset.full;
      viewer.classList.remove("actual");
      viewer.querySelector('[data-viewer="zoom"]').setAttribute("aria-pressed", "false");
      viewer.showModal();
      return;
    }
    const ctl = e.target.closest("[data-viewer]");
    if (ctl && viewer && viewer.contains(ctl)) {
      if (ctl.dataset.viewer === "close") viewer.close();
      if (ctl.dataset.viewer === "zoom") {
        const on = viewer.classList.toggle("actual");
        ctl.setAttribute("aria-pressed", on ? "true" : "false");
      }
      return;
    }
    if (viewer && e.target === viewer) viewer.close(); // a click on the backdrop
  });

  markSelected();
})();
