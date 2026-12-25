// TLS クライアントの一覧(JA4・SNI・宛先): 内部ホストごとに、どんな TLS クライアント(JA4)で、どこへ接続したか。**表示だけ**です。
// JA4 はクライアントの実装(ブラウザ・ライブラリ・OS)の目印で、悪性かどうかの判定ではありません。
// SNI・JA4 はパケット由来の文字列なので、すべて safeText を通して textContent で出す。
import { clear, el, fmtCount, fmtDateTime, safeText } from "./util.js";

/** JA4 ごとのまとめの表。onPick(ja4) は、JA4 の絞り込み(ボタン)から呼ばれる。 */
export function drawJa4s(host, ja4s, onPick) {
  clear(host);
  if (!ja4s.length) { host.append(el("p", { class: "empty-note", text: "TLS クライアントの記録はまだありません" })); return; }
  const head = ["JA4", "使ったホスト", "SNI の種類", "接続数", "最後"];
  host.append(el("table", { "data-role": "ja4s" },
    el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, ja4s.map((g) => el("tr", {},
      el("td", { class: "mono" }, el("button", { type: "button", class: "btn", title: "この JA4 だけを表示", text: safeText(g.ja4, 40), onclick: () => onPick(g.ja4) })),
      el("td", { text: fmtCount(g.hosts) }),
      el("td", { text: fmtCount(g.snis) }),
      el("td", { text: fmtCount(g.connections) }),
      el("td", { text: fmtDateTime(g.last_ns) }))))));
}

/** (ホスト, JA4, SNI, 宛先) ごとの表。 */
export function drawTls(host, rows, empty) {
  clear(host);
  if (!rows.length) { host.append(el("p", { class: "empty-note", text: empty })); return; }
  const head = ["ホスト", "JA4", "SNI", "宛先", "初めて", "最後", "回数"];
  host.append(el("table", { "data-role": "tls" },
    el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.map((r) => el("tr", {},
      el("td", { class: "mono", text: safeText(r.host, 60) }),
      el("td", { class: "mono", text: safeText(r.ja4, 40) }),
      el("td", { class: "wrap", text: safeText(r.sni || "–", 120) }),
      el("td", { class: "mono", text: safeText(r.dst, 60) }),
      el("td", { text: fmtDateTime(r.first_ns) }),
      el("td", { text: fmtDateTime(r.last_ns) }),
      el("td", { text: fmtCount(r.count) }))))));
}

export function createTls(host, api) {
  let ja4 = "";
  let seq = 0;
  const status = el("p", { class: "muted", role: "status", "data-role": "status", text: "" });
  const filterNote = el("span", { class: "muted small", role: "status" });
  const summaryHost = el("div", { class: "tablewrap" });
  const tableHost = el("div", { class: "tablewrap" });
  const clearBtn = el("button", { type: "button", class: "btn", text: "絞り込みを解除", hidden: true, onclick: () => { ja4 = ""; load(); } });
  host.append(el("div", { class: "card" },
    el("div", { class: "card-head" }, el("h2", { text: "TLS クライアント(JA4)" }), el("span", { class: "spacer" }), filterNote, clearBtn,
      el("button", { type: "button", class: "btn", text: "再読み込み", onclick: () => load() })),
    el("p", { class: "muted", text: "内部のホストが、どんな TLS クライアント(JA4)で、どの SNI・宛先へ接続したかの記録です。JA4 はクライアントの実装の目印で、悪性かどうかの判定ではありません"
      + "(アプリの更新・追加でも変わります)。ECH を使う接続の SNI は外側の名前で、本当の行き先ではありません。保存先(DB)への反映は 1 分ほど遅れます。" }),
    el("h3", { text: "JA4 ごと" }), summaryHost, el("h3", { text: "ホストごと" }), tableHost, status));

  async function load() {
    const mine = ++seq;
    status.textContent = "読み込み中…";
    try {
      const params = { limit: 500 };
      if (ja4) params.ja4 = ja4;
      const res = await api.get("tls", params);
      if (mine !== seq) return;
      drawJa4s(summaryHost, res.ja4s, (picked) => { ja4 = picked; load(); });
      drawTls(tableHost, res.tls, ja4 ? "この JA4 の記録はありません" : "TLS クライアントの記録はまだありません");
      clearBtn.hidden = !ja4;
      filterNote.textContent = ja4 ? `絞り込み: ${safeText(ja4, 40)}` : "";
      status.textContent = `${fmtCount(res.tls.length)} 件${res.source === "memory" ? "(保存が無効なので、起動してからのぶんだけです)" : ""}`;
    } catch (err) {
      if (mine !== seq) return;
      clear(summaryHost); clear(tableHost);
      status.textContent = err.code === "detect_disabled" ? "検知が無効です(設定の [detect] enabled)。"
        : err.code === "storage_unavailable" ? "保存先(DB)に接続できません。" : `読み込めませんでした: ${safeText(err.message, 200)}`;
    }
  }
  return { load };
}
