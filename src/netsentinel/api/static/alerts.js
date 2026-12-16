// 検知のアラート: 共通の表(概要の「最近のアラート」と、アラートの画面)と、保存した履歴の画面。
// アラートの文字列(メッセージ・根拠・DNS 名の例)は、パケット由来のものを含むので、すべて safeText を通して textContent で出す。
import { clear, el, fmtCount, fmtDateTime, safeText } from "./util.js";

const SEVERITY = { 1: "低", 2: "中", 3: "高" };
const CONFIDENCE = { 1: "低", 2: "中", 3: "高" };
// details のうち、標準の根拠(evidenceText が文にするもの)。「キー=値」の行からは外して、二重に出さない。
const STANDARD_EVIDENCE = new Set(["observed", "threshold", "unit", "window_s", "features", "baseline", "sample"]);
const DETECTORS = { port_scan: "ポートスキャン", syn_flood: "SYN flood", dns: "DNS の異常", beacon: "ビーコニング", bad_ip: "悪性 IP" };
const RANGES = [["1h", 3600, "1 時間"], ["24h", 86400, "24 時間"], ["7d", 7 * 86400, "7 日"], ["30d", 30 * 86400, "30 日"]];
const MIN_SEV = [[0, "すべて"], [2, "中以上"], [3, "高のみ"]];

export function detectorName(key) {
  return DETECTORS[key] || safeText(key, 24);
}

/** 標準の根拠(観測値・基準値・単位・窓・確信度・対象)を 1 行の文にする。無ければ ""。値はすべて文字列にして safeText を通す(呼び出し側は textContent で出す)。 */
export function evidenceText(a) {
  const d = a && typeof a.details === "object" && a.details !== null ? a.details : {};
  const parts = [];
  const conf = CONFIDENCE[a && a.confidence];
  if (conf) parts.push(`確信度 ${conf}`);
  if (a && a.subject) parts.push(`対象 ${safeText(a.subject, 80)}`);
  const unit = d.unit === undefined ? "" : ` ${safeText(d.unit, 16)}`;
  if (d.observed !== undefined && d.threshold !== undefined) parts.push(`観測 ${safeText(d.observed, 24)}${unit} / 基準 ${safeText(d.threshold, 24)}${unit}`);
  else if (d.observed !== undefined) parts.push(`観測 ${safeText(d.observed, 24)}${unit}`);
  if (d.window_s !== undefined) parts.push(`${safeText(d.window_s, 12)} 秒の間`);
  return parts.join(" ・ ");
}

/** 根拠(details)を「キー=値」の短い 1 行にする(長い値・入れ子は切る)。標準の根拠は evidenceText で出すので、ここでは省く。 */
export function detailsText(details) {
  if (!details || typeof details !== "object") return "";
  const parts = [];
  for (const [k, v] of Object.entries(details)) {
    if (STANDARD_EVIDENCE.has(k)) continue;
    const text = Array.isArray(v) ? v.map((x) => safeText(x, 40)).join(", ") : typeof v === "object" && v !== null ? "…" : safeText(v, 60);
    parts.push(`${safeText(k, 24)}=${text}`);
    if (parts.length >= 8) break;
  }
  return parts.join(" / ");
}

/** アラートの表を host に描く。 */
export function drawAlerts(host, alerts, empty) {
  clear(host);
  if (!alerts.length) { host.append(el("p", { class: "empty-note", text: empty })); return; }
  const head = ["時刻", "重大度", "種類", "送信元", "宛先", "内容"];
  host.append(el("table", {},
    el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, alerts.map((a) => el("tr", {},
      el("td", { text: fmtDateTime(a.ts_ns) }),
      el("td", {}, el("span", { class: "pill sev", "data-sev": String(a.severity), text: SEVERITY[a.severity] || String(a.severity) })),
      el("td", { text: `${detectorName(a.detector)}${a.kind ? ` / ${safeText(a.kind, 24)}` : ""}` }),
      el("td", { class: "mono", text: safeText(a.src || "–", 60) }),
      el("td", { class: "mono", text: safeText(a.dst || "–", 60) }),
      el("td", { class: "wrap" }, el("div", { text: safeText(a.message, 300) }), el("div", { class: "small", "data-role": "evidence", text: evidenceText(a) }),
        el("div", { class: "muted small", text: detailsText(a.details) })))))));
}

export function createAlerts(host, api) {
  let rangeKey = "24h";
  let minSev = 0;
  let seq = 0;

  const status = el("p", { class: "muted", role: "status", text: "" });
  const tableHost = el("div", { class: "tablewrap" });
  const rangeBtns = RANGES.map(([key, , label]) => el("button", { type: "button", class: "btn", "aria-pressed": String(key === rangeKey), text: label,
    onclick: () => { rangeKey = key; sync(); load(); } }));
  const sevBtns = MIN_SEV.map(([value, label]) => el("button", { type: "button", class: "btn", "aria-pressed": String(value === minSev), text: label,
    onclick: () => { minSev = value; sync(); load(); } }));
  const sync = () => {
    rangeBtns.forEach((b, i) => b.setAttribute("aria-pressed", String(RANGES[i][0] === rangeKey)));
    sevBtns.forEach((b, i) => b.setAttribute("aria-pressed", String(MIN_SEV[i][0] === minSev)));
  };
  const reload = el("button", { type: "button", class: "btn", text: "再読み込み", onclick: () => load() });
  host.append(el("div", { class: "card" },
    el("div", { class: "card-head" }, el("h2", { text: "検知のアラート" }), el("span", { class: "spacer" }), ...rangeBtns, el("span", { class: "sep", "aria-hidden": "true", text: "|" }), ...sevBtns, reload),
    el("p", { class: "muted", text: "疑わしい通信の記録です。断定ではありません(誤検知はありえます)。同じ内容は一定時間 1 件にまとめられ、まとめた数は「内容」の suppressed に出ます。" }),
    tableHost, status));

  async function load() {
    const mine = ++seq;
    const [, secs] = RANGES.find((r) => r[0] === rangeKey);
    status.textContent = "読み込み中…";
    try {
      const params = { since: `${secs}s`, limit: 500 };
      if (minSev) params.min_severity = minSev;
      const res = await api.get("alerts", params);
      if (mine !== seq) return;
      drawAlerts(tableHost, res.alerts, "この期間のアラートはありません");
      status.textContent = `${fmtCount(res.alerts.length)} 件${res.source === "memory" ? "(保存が無効なので、起動してからのぶんだけです)" : ""}`;
    } catch (err) {
      if (mine !== seq) return;
      clear(tableHost);
      status.textContent = err.code === "detect_disabled" ? "検知が無効です(設定の [detect] enabled)。"
        : err.code === "storage_unavailable" ? "保存先(DB)に接続できません。概要の画面は、そのまま使えます。" : `読み込めませんでした: ${safeText(err.message, 200)}`;
    }
  }

  return { load };
}
