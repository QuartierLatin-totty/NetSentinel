// グラフ部品: 折れ線(十字線 + ツールチップ + 凡例 + 表での表示)と、棒の一覧。SVG は createElementNS、文字は textContent だけ。
import { clear, el, niceScale, segments, svg } from "./util.js";

const DEFAULT_W = 720;

/**
 * 折れ線グラフ。
 *   series: [{ name, cls: "s-1", format?: (v) => string }]  — 色は CSS(.s-N)で決まる(色だけに頼らず、凡例・ツールチップ・表でも区別できる)
 *   draw({ xs: [ms…], values: [[…]…] })  — values[i][j] = series i の j 番目の値(null は欠損 = 線を切る)
 */
export function lineChart(host, { series, yFormat, xFormat, tooltipTime, title, tableLabel = "時刻" }) {
  const root = el("div", { class: "chart" });
  const tip = el("div", { class: "tooltip", hidden: true, role: "presentation" });
  const legend = el("ul", { class: "legend", "aria-label": "凡例" },
    series.map((s) => el("li", {}, el("span", { class: `sw ${s.cls}` }), s.name)));
  const tableHost = el("div", { class: "tablewrap", hidden: true });
  const chartHost = el("div", {});
  root.append(chartHost, tip);
  host.append(root, legend, tableHost);
  let hideNow = () => {};
  root.addEventListener("pointerleave", () => { if (!root.contains(document.activeElement)) hideNow(); }); // root は作り直さないので、SVG が入れ替わっても効く

  // SVG は、表示する幅(ピクセル)で作る(viewBox で拡大縮小すると、狭い画面で文字が読めなくなる)。幅が変わったら描き直す。
  const M = { l: 64, r: 12, t: 10, b: 24 }; // 余白(左は、狭い画面で詰める)
  let W = DEFAULT_W, H = 220;
  let data = { xs: [], values: series.map(() => []) };
  let cursor = null;
  let tableOn = false;

  const geometry = () => {
    const xs = data.xs;
    const all = data.values.flat().filter((v) => v !== null && Number.isFinite(v));
    const scale = niceScale(all.length ? Math.max(...all) : 0);
    const x0 = xs.length ? xs[0] : 0, x1 = xs.length ? xs[xs.length - 1] : 1;
    const span = x1 - x0 || 1;
    const px = (x) => M.l + ((x - x0) / span) * (W - M.l - M.r);
    const py = (v) => H - M.b - (v / scale.max) * (H - M.t - M.b);
    return { scale, px, py, x0, x1 };
  };

  const render = () => {
    // 毎秒の更新で SVG を作り直しても、キーボードのフォーカスと、十字線の位置は保つ
    const keep = cursor;
    const hadFocus = chartHost.contains(document.activeElement) && document.activeElement.classList.contains("hit");
    clear(chartHost);
    const measured = Math.round(root.clientWidth || chartHost.clientWidth || 0);
    W = measured >= 200 ? measured : W;
    H = W < 520 ? 190 : 220;
    M.l = W < 520 ? 52 : 64;
    const g = geometry();
    const node = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": title || "グラフ", width: W, height: H });
    const grid = svg("g", { class: "grid" });
    const axis = svg("g", { class: "axis" });
    for (const t of g.scale.ticks) {
      const y = g.py(t);
      grid.append(svg("line", { x1: M.l, x2: W - M.r, y1: y, y2: y }));
      axis.append(svg("text", { x: M.l - 8, y: y + 4, "text-anchor": "end", text: yFormat(t) }));
    }
    if (data.xs.length > 1) {
      const n = Math.min(W < 520 ? 3 : 5, data.xs.length);
      for (let i = 0; i < n; i++) {
        const x = data.xs[Math.round((i * (data.xs.length - 1)) / (n - 1))];
        axis.append(svg("text", { x: g.px(x), y: H - 6, "text-anchor": i === 0 ? "start" : i === n - 1 ? "end" : "middle", text: xFormat(x) }));
      }
    }
    node.append(grid, axis);
    if (!data.xs.length) {
      node.append(svg("text", { class: "empty", x: W / 2, y: H / 2, "text-anchor": "middle", text: "データがありません" }));
    }
    series.forEach((s, i) => {
      for (const seg of segments(data.values[i])) {
        if (seg.length === 1) {
          const [j, v] = seg[0];
          node.append(svg("circle", { class: `dot ${s.cls}`, cx: g.px(data.xs[j]), cy: g.py(v), r: 2.5 }));
        } else {
          const d = seg.map(([j, v], k) => `${k ? "L" : "M"}${g.px(data.xs[j]).toFixed(1)} ${g.py(v).toFixed(1)}`).join("");
          node.append(svg("path", { class: `line ${s.cls}`, d }));
        }
      }
    });
    const cross = svg("line", { class: "cross", y1: M.t, y2: H - M.b, hidden: true });
    const dots = series.map((s) => svg("circle", { class: `dot ${s.cls}`, r: 4, hidden: true }));
    const hit = svg("rect", { class: "hit", x: M.l, y: M.t, width: W - M.l - M.r, height: H - M.t - M.b, tabindex: 0, role: "application",
      "aria-label": `${title || "グラフ"}: 左右の矢印キーで値を確認` });
    node.append(cross, ...dots, hit);
    chartHost.append(node);

    const show = (j) => {
      if (j === null || !data.xs.length) { hide(); return; }
      j = Math.max(0, Math.min(data.xs.length - 1, j));
      cursor = j;
      const x = g.px(data.xs[j]);
      cross.setAttribute("x1", x); cross.setAttribute("x2", x); cross.removeAttribute("hidden");
      clear(tip);
      tip.append(el("div", { class: "t", text: (tooltipTime || xFormat)(data.xs[j]) }));
      series.forEach((s, i) => {
        const v = data.values[i][j];
        if (v === null || v === undefined) { dots[i].setAttribute("hidden", ""); return; }
        dots[i].setAttribute("cx", x); dots[i].setAttribute("cy", g.py(v)); dots[i].removeAttribute("hidden");
        tip.append(el("div", { class: "row" }, el("span", {}, el("span", { class: `sw ${s.cls}` }), s.name), el("b", { text: (s.format || yFormat)(v) })));
      });
      tip.removeAttribute("hidden");
      const box = root.getBoundingClientRect();
      const left = (x / W) * box.width;
      tip.style.left = `${Math.max(0, Math.min(box.width - tip.offsetWidth, left + 12))}px`;
      tip.style.top = "8px";
      if (left + 12 + tip.offsetWidth > box.width) tip.style.left = `${Math.max(0, left - 12 - tip.offsetWidth)}px`;
    };
    const hide = () => {
      cursor = null;
      cross.setAttribute("hidden", ""); dots.forEach((d) => d.setAttribute("hidden", "")); tip.setAttribute("hidden", "");
    };
    hideNow = hide;
    const nearest = (ev) => {
      const r = hit.getBoundingClientRect();
      const frac = (ev.clientX - r.left) / (r.width || 1);
      const x = g.x0 + Math.max(0, Math.min(1, frac)) * (g.x1 - g.x0);
      let best = 0, bd = Infinity;
      data.xs.forEach((v, j) => { const d = Math.abs(v - x); if (d < bd) { bd = d; best = j; } });
      return best;
    };
    hit.addEventListener("pointermove", (ev) => show(nearest(ev)));
    hit.addEventListener("pointerdown", (ev) => show(nearest(ev)));
    hit.addEventListener("blur", hide);
    hit.addEventListener("keydown", (ev) => {
      if (!data.xs.length) return;
      const last = data.xs.length - 1;
      const keys = { ArrowLeft: (cursor ?? last + 1) - 1, ArrowRight: (cursor ?? -1) + 1, Home: 0, End: last };
      if (ev.key in keys) { ev.preventDefault(); show(keys[ev.key]); } else if (ev.key === "Escape") hide();
    });
    if (hadFocus) hit.focus({ preventScroll: true });
    if (keep !== null && data.xs.length) show(Math.min(keep, data.xs.length - 1));
  };

  const renderTable = () => {
    clear(tableHost);
    const n = data.xs.length;
    const rows = [];
    for (let j = n - 1; j >= Math.max(0, n - 300); j--) {
      rows.push(el("tr", {}, el("td", { text: (tooltipTime || xFormat)(data.xs[j]) }),
        series.map((s, i) => el("td", { class: "num", text: data.values[i][j] === null || data.values[i][j] === undefined ? "–" : (s.format || yFormat)(data.values[i][j]) }))));
    }
    tableHost.append(el("table", {}, el("caption", { class: "muted", text: `${title || "グラフ"}(新しい順${n > 300 ? "、最新 300 件" : ""})` }),
      el("thead", {}, el("tr", {}, el("th", { text: tableLabel }), series.map((s) => el("th", { class: "num", text: s.name })))), el("tbody", {}, rows)));
  };

  if (typeof ResizeObserver === "function") {
    let lastW = 0, queued = false;
    new ResizeObserver(() => {
      const w = Math.round(root.clientWidth);
      if (w < 200 || Math.abs(w - lastW) < 2 || queued) return;
      lastW = w;
      queued = true;
      requestAnimationFrame(() => { queued = false; render(); });
    }).observe(root);
  }

  return {
    draw(next) {
      data = next;
      render();
      if (tableOn) renderTable();
    },
    /** 表の表示を切り替える(スクリーンリーダー・色の区別が難しい人向け) */
    setTable(on) {
      tableOn = on;
      if (on) { renderTable(); tableHost.removeAttribute("hidden"); root.setAttribute("hidden", ""); legend.setAttribute("hidden", ""); }
      else { tableHost.setAttribute("hidden", ""); root.removeAttribute("hidden"); legend.removeAttribute("hidden"); }
    },
    get tableOn() { return tableOn; },
  };
}

/** 棒の一覧(Top-N)。items: [{ name, value }]。name は必ずテキストとして入れる。 */
export function barList(host, items, format, { emptyText = "データがありません" } = {}) {
  clear(host);
  if (!items.length) { host.append(el("p", { class: "empty-note", text: emptyText })); return; }
  const max = Math.max(...items.map((i) => i.value), 1);
  host.append(el("ol", { class: "bars" }, items.map((it) => {
    const fill = el("div", { class: "fill" });
    fill.style.width = `${Math.max(1, (it.value / max) * 100).toFixed(1)}%`;
    return el("li", {}, el("span", { class: "name mono", title: it.name, text: it.name }), el("span", { class: "val", text: format(it.value) }), el("div", { class: "track" }, fill));
  })));
}
