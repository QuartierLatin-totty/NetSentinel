// フロー検索の画面: 保存したフローを、アドレス・ポート・プロトコル・期間で絞り、ページ送りで読む。
import { clear, el, endpoint, fmtBytes, fmtCount, fmtDateTime, fmtDuration, protoName, safeText } from "./util.js";

const SINCE = [["1h", "1 時間"], ["6h", "6 時間"], ["24h", "24 時間"], ["7d", "7 日"], ["30d", "30 日"]];
const PROTO = [["", "すべて"], ["6", "TCP"], ["17", "UDP"], ["1", "ICMP"], ["58", "ICMPv6"]];
const PAGE = [25, 50, 100];
const MAX_WINDOW = 9999; // API: offset + limit の上限

export function createFlows(host, api) {
  let offset = 0;
  let limit = 50;
  let seq = 0;

  const input = (cls, label, attrs) => {
    const node = el("input", { class: cls, ...attrs });
    return { node, label: el("label", {}, label, node) };
  };
  const addr = input("addr", "アドレス(IP)", { type: "text", spellcheck: "false", autocomplete: "off", maxlength: "45", placeholder: "例: 192.168.1.10" });
  const port = input("port", "ポート", { type: "text", inputmode: "numeric", maxlength: "5", placeholder: "例: 443" });
  const select = (label, options, value) => {
    const node = el("select", {}, options.map(([v, t]) => el("option", { value: v, text: t })));
    node.value = value;
    return { node, label: el("label", {}, label, node) };
  };
  const since = select("期間", SINCE, "24h");
  const proto = select("プロトコル", PROTO, "");
  const per = select("件数", PAGE.map((n) => [String(n), `${n} 件`]), String(limit));

  const status = el("p", { class: "muted", role: "status", text: "" });
  const tableHost = el("div", { class: "tablewrap" });
  const prev = el("button", { type: "button", class: "btn", text: "← 新しい方", onclick: () => go(Math.max(0, offset - limit)) });
  const next = el("button", { type: "button", class: "btn", text: "古い方 →", onclick: () => go(offset + limit) });
  const pageInfo = el("span", { class: "muted", text: "" });
  const form = el("form", { class: "filters", onsubmit: (ev) => { ev.preventDefault(); limit = Number(per.node.value); go(0); } },
    addr.label, port.label, proto.label, since.label, per.label, el("button", { type: "submit", class: "btn primary", text: "検索" }));

  host.append(el("div", { class: "card" }, el("div", { class: "card-head" }, el("h2", { text: "保存したフローを探す" })), form, status, tableHost,
    el("div", { class: "pager" }, prev, next, pageInfo)));

  async function go(newOffset) {
    const mine = ++seq;
    offset = newOffset;
    const params = { since: since.node.value, limit, offset, addr: addr.node.value.trim(), port: port.node.value.trim(), proto: proto.node.value };
    status.textContent = "検索中…";
    prev.disabled = next.disabled = true;
    try {
      const res = await api.get("flows", params);
      if (mine !== seq) return;
      render(res);
    } catch (err) {
      if (mine !== seq) return;
      clear(tableHost);
      pageInfo.textContent = "";
      status.textContent = err.code === "storage_disabled" ? "履歴は保存されていません([storage] backend が none です)。"
        : err.code === "storage_unavailable" ? "保存先(DB)に接続できません。"
        : `検索できませんでした: ${safeText(err.message, 200)}`;
      prev.disabled = offset === 0;
    }
  }

  function render(res) {
    clear(tableHost);
    status.textContent = res.count ? "" : "条件に合うフローはありません";
    if (res.count) {
      const heads = ["終了", "プロトコル", "クライアント", "サーバー", "送信 →", "← 受信", "パケット", "継続", "状態", "終わり方"];
      tableHost.append(el("table", {}, el("thead", {}, el("tr", {}, heads.map((h, i) => el("th", { class: i >= 4 && i <= 6 ? "num" : "", text: h })))),
        el("tbody", {}, res.flows.map((f) => el("tr", {},
          el("td", { text: fmtDateTime(f.end_ns) }), el("td", { text: protoName(f.proto) }),
          el("td", { class: "mono", text: endpoint(f.client, f.client_port) }), el("td", { class: "mono", text: endpoint(f.server, f.server_port) }),
          el("td", { class: "num", text: fmtBytes(f.c2s_bytes) }), el("td", { class: "num", text: fmtBytes(f.s2c_bytes) }),
          el("td", { class: "num", text: fmtCount(f.c2s_packets + f.s2c_packets) }), el("td", { text: fmtDuration((f.end_ns - f.start_ns) / 1e9) }),
          el("td", {}, el("span", { class: "pill", text: f.tcp_state === "NONE" ? (f.answered ? "応答あり" : "応答なし") : f.tcp_state })),
          el("td", { text: f.end_reason ?? "–" }))))));
    }
    pageInfo.textContent = res.count ? `${fmtCount(res.offset + 1)}〜${fmtCount(res.offset + res.count)} 件目` : "";
    prev.disabled = res.offset === 0;
    // API は offset + limit を 9,999 までしか受けない(それより古いものは、期間で絞る)
    next.disabled = !res.has_more || res.offset + 2 * res.limit > MAX_WINDOW;
    if (res.has_more && next.disabled) status.textContent = "これより古いものは、期間を絞って探してください(1 回で読めるのは最新の約 1 万件までです)";
  }

  return { load: () => go(0) };
}
