// 部品: DOM の組み立て・数値の整形・目盛り。ブラウザにも Node にも依存しない純粋な関数が中心(Node で単体テストできる)。
//
// セキュリティの約束: **文字列は、必ず textContent(テキストノード)で DOM に入れる。** innerHTML / insertAdjacentHTML /
// document.write / eval / new Function は、このコードのどこにも無い(テストが検査する)。ブラウザ側も Trusted Types の
// 必須化(CSP)で、文字列の代入を拒否する。パケット由来の文字列(DNS 名など)は、さらに safeText で制御文字・双方向制御文字を見える形にする。

const SVG_NS = "http://www.w3.org/2000/svg";

/** 要素を作る。attrs: class / text / on<イベント>(関数)/ style(オブジェクト。CSSOM で設定: CSP に抵触しない)/ その他は属性。 */
export function el(tag, attrs = {}, ...children) {
  return build(document.createElement(tag), attrs, children);
}

export function svg(tag, attrs = {}, ...children) {
  return build(document.createElementNS(SVG_NS, tag), attrs, children);
}

function build(node, attrs, children) {
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.setAttribute("class", value);
    else if (key === "text") node.textContent = String(value);
    else if (key === "style") Object.assign(node.style, value);
    else if (key.startsWith("on")) {
      if (typeof value !== "function") throw new TypeError(`${key} には関数だけを渡せます`);
      node.addEventListener(key.slice(2), value);
    } else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(typeof child === "string" || typeof child === "number" ? document.createTextNode(String(child)) : child);
  }
  return node;
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

// ---------------------------------------------------------------- 文字列
/** パケット由来の文字列を、画面に出して安全にする: 制御文字・書式文字(双方向制御を含む)・行/段落区切りを \u{…} の形で見えるようにし、長すぎれば … で切る。 */
export function safeText(text, limit = 80) {
  const s = String(text ?? "");
  let out = "";
  let n = 0;
  for (const ch of s) {
    if (n >= limit) return out + "…";
    const cp = ch.codePointAt(0);
    out += /[\p{C}\u2028\u2029]/u.test(ch) ? `\\u{${cp.toString(16)}}` : ch;
    n += 1;
  }
  return out;
}

export function endpoint(addr, port) {
  return String(addr).includes(":") ? `[${addr}]:${port}` : `${addr}:${port}`;
}

const PROTOS = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 132: "SCTP" };
export function protoName(n) {
  return Object.hasOwn(PROTOS, n) ? PROTOS[n] : `proto ${n}`;
}

// ---------------------------------------------------------------- 数値
export function fmtCount(n) {
  if (!Number.isFinite(n)) return "–";
  return Math.round(n).toLocaleString("en-US");
}

/** バイト数: 1024 区切り(KiB…)。 */
export function fmtBytes(n) {
  if (!Number.isFinite(n)) return "–";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = Math.abs(n);
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  const text = i === 0 ? String(Math.round(v)) : v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2);
  return `${n < 0 ? "-" : ""}${text} ${units[i]}`;
}

/** 通信速度(bit/s): 1000 区切り(kbit/s…)。 */
export function fmtBits(bps) {
  if (!Number.isFinite(bps)) return "–";
  const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
  let v = Math.abs(bps);
  let i = 0;
  while (v >= 1000 && i < units.length - 1) { v /= 1000; i += 1; }
  const text = i === 0 ? String(Math.round(v)) : v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2);
  return `${bps < 0 ? "-" : ""}${text} ${units[i]}`;
}

export function fmtPps(pps) {
  if (!Number.isFinite(pps)) return "–";
  if (pps >= 1e6) return `${(pps / 1e6).toFixed(2)} Mpps`;
  if (pps >= 1e3) return `${(pps / 1e3).toFixed(pps >= 1e4 ? 1 : 2)} kpps`;
  return `${pps >= 100 ? Math.round(pps) : pps.toFixed(pps >= 10 ? 1 : 2)} pps`;
}

export function fmtDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "–";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} 秒`;
  const s = Math.floor(seconds);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d > 0) return `${d} 日 ${h} 時間`;
  if (h > 0) return `${h} 時間 ${m} 分`;
  return `${m} 分 ${s % 60} 秒`;
}

const pad = (n, w = 2) => String(n).padStart(w, "0");

/** ns(UNIX)→ 手元の時計の "HH:MM:SS"。 */
export function fmtClock(ns, withMs = false) {
  const d = new Date(Number(ns) / 1e6);
  if (Number.isNaN(d.getTime())) return "–";
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${withMs ? "." + pad(d.getMilliseconds(), 3) : ""}`;
}

export function fmtDateTime(ns) {
  const d = new Date(Number(ns) / 1e6);
  if (Number.isNaN(d.getTime())) return "–";
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** 軸の目盛り用: 秒なし("MM-DD HH:MM") */
export function fmtDateTimeShort(ns) {
  const d = new Date(Number(ns) / 1e6);
  if (Number.isNaN(d.getTime())) return "–";
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fmtPercent(ratio) {
  return Number.isFinite(ratio) ? `${(ratio * 100).toFixed(ratio > 0 && ratio < 0.001 ? 3 : 1)}%` : "–";
}

// ---------------------------------------------------------------- 目盛り
/** 0 から max までの、きりのよい目盛り(count 本前後)。戻り値: { max: きりのよい上限, ticks: [0, …, max] }。 */
export function niceScale(max, count = 4) {
  if (!Number.isFinite(max) || max <= 0) return { max: 1, ticks: [0, 1] };
  const rough = max / count;
  const mag = 10 ** Math.floor(Math.log10(rough));
  const norm = rough / mag;
  const step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10) * mag;
  const top = Number((Math.ceil(max / step - 1e-9) * step).toPrecision(12));
  const ticks = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(Number(v.toPrecision(12)));
  return { max: top, ticks };
}

/** 値(null は欠損)の並びから、折れ線を途切れさせる区間ごとの [index, value] の配列にする。 */
export function segments(values) {
  const out = [];
  let cur = [];
  values.forEach((v, i) => {
    if (v === null || v === undefined || !Number.isFinite(v)) {
      if (cur.length) out.push(cur);
      cur = [];
    } else cur.push([i, v]);
  });
  if (cur.length) out.push(cur);
  return out;
}

/** 1 秒バケットの Counters から、向き別の速度の系列を作る。 */
export function rateSeries(points, metric) {
  const f = metric === "pps" ? (p, k) => p[`packets_${k}`] / p.width_s : (p, k) => (p[`bytes_${k}`] * 8) / p.width_s;
  return { inbound: points.map((p) => f(p, "in")), outbound: points.map((p) => f(p, "out")), other: points.map((p) => f(p, "other")) };
}

/** 通信量の期間(since)から、取得する粒度(秒)を選ぶ。点の数が API の上限(5000)を十分に下回るように。 */
export function pickResolution(rangeSeconds) {
  if (rangeSeconds <= 6 * 3600) return 60;
  if (rangeSeconds <= 24 * 3600) return 300;
  if (rangeSeconds <= 3 * 86400) return 900;
  return 3600;
}
