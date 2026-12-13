// 対応(遮断)の画面: 状態と、記録の一覧。**表示だけ**です(承認・却下・解除は、安全のため API / 画面からはできません: CLI の `netsentinel response`)。
// 記録の文字列(理由・エラー・アドレス)は、アラート由来(パケット由来)のものを含むので、すべて safeText を通して textContent で出す。
import { clear, el, fmtCount, fmtDateTime, fmtDuration, safeText } from "./util.js";

const MODES = { off: "無効(何もしません)", dry_run: "dry-run(提案を記録するだけ)", approve: "承認制(承認したものだけ適用)", auto: "自動(ルールどおり適用)" };
const STATUS = { pending: "承認待ち", approved: "承認済み(適用待ち)", rejected: "却下", expired: "期限切れ", applied: "適用中", failed: "失敗", removing: "解除中", removed: "解除済み", dry_run: "dry-run(未適用)" };
const DIR = { in: "受信を遮断(from)", out: "送信を遮断(to)" };
const FILTERS = [["", "すべて"], ["pending", "承認待ち"], ["applied", "適用中"], ["failed", "失敗"], ["dry_run", "dry-run"]];

/** 1 件の記録の表。pending には、承認のコマンドを「文字」として出す(ボタンは置かない)。 */
export function drawActions(host, actions, nowNs, empty) {
  clear(host);
  if (!actions.length) { host.append(el("p", { class: "empty-note", text: empty })); return; }
  const head = ["ID", "作成", "状態", "向き", "アドレス", "期限", "理由", "メモ"];
  host.append(el("table", {},
    el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, actions.map((a) => {
      const left = a.status === "applied" && a.expires_ns ? `あと ${fmtDuration(Math.max(0, (a.expires_ns - nowNs) / 1e9))}` : `${fmtDuration(a.ttl_s)}間`;
      const note = a.status === "pending" ? `承認: netsentinel response approve ${Number(a.id)}` : a.error ? safeText(a.error, 200) : a.actor ? safeText(a.actor, 40) : "";
      return el("tr", {},
        el("td", { class: "mono", text: String(Number(a.id)) }),
        el("td", { text: fmtDateTime(a.created_ns) }),
        el("td", {}, el("span", { class: "pill", "data-status": safeText(a.status, 12), text: STATUS[a.status] || safeText(a.status, 12) })),
        el("td", { text: DIR[a.direction] || safeText(a.direction, 8) }),
        el("td", { class: "mono", text: safeText(a.addr, 60) }),
        el("td", { text: left }),
        el("td", { class: "wrap", text: safeText(a.reason, 300) }),
        el("td", { class: "wrap muted small", text: note }));
    }))));
}

export function createResponse(host, api) {
  let filter = "";
  let seq = 0;
  const summary = el("div", { class: "muted", role: "status" });
  const status = el("p", { class: "muted", role: "status", text: "" });
  const tableHost = el("div", { class: "tablewrap" });
  const btns = FILTERS.map(([key, label]) => el("button", { type: "button", class: "btn", "aria-pressed": String(key === filter), text: label,
    onclick: () => { filter = key; btns.forEach((b, i) => b.setAttribute("aria-pressed", String(FILTERS[i][0] === filter))); load(); } }));
  host.append(el("div", { class: "card" },
    el("div", { class: "card-head" }, el("h2", { text: "対応(遮断)" }), el("span", { class: "spacer" }), ...btns, el("button", { type: "button", class: "btn", text: "再読み込み", onclick: () => load() })),
    el("p", { class: "muted", text: "検知のアラートから作った「遮断の提案」と、その結果です。遮断は、この機器の中だけ・期限つき・単一のアドレスだけです。承認・却下・解除は、この画面からはできません(ターミナルで netsentinel response)。" }),
    summary, tableHost, status));

  async function load() {
    const mine = ++seq;
    status.textContent = "読み込み中…";
    try {
      const params = { since: "7d", limit: 300 };
      if (filter) params.status = filter;
      const [res, st] = await Promise.all([api.get("response/actions", params), api.get("status").catch(() => null)]);
      if (mine !== seq) return;
      const r = st && st.response;
      summary.textContent = r ? `モード: ${MODES[r.mode] || safeText(r.mode, 20)} / responder: ${r.reachable === null ? "未確認" : r.reachable ? "接続中" : "届きません"}`
        + ` / 承認待ち ${fmtCount(r.pending)} / 適用中 ${fmtCount(r.applied)} / 失敗 ${fmtCount(r.failed)}` : "";
      drawActions(tableHost, res.actions, Date.now() * 1e6, "この条件の記録はありません");
      status.textContent = `${fmtCount(res.actions.length)} 件`;
    } catch (err) {
      if (mine !== seq) return;
      clear(tableHost); summary.textContent = "";
      status.textContent = err.code === "response_disabled" ? "対応は無効です(設定の [response] mode)。" : err.code === "storage_unavailable"
        ? "保存先(DB)に接続できません。" : `読み込めませんでした: ${safeText(err.message, 200)}`;
    }
  }
  return { load };
}
