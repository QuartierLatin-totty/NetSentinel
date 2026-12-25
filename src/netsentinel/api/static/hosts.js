// ホストの画面(Step 22): 調べる順のホスト一覧(点数の内訳つき)・1 台の詳細(incident・時間ごとの変化・新しく見えた相手・TLS)・
// 新しく見えたホスト・接続先・誤検知の規則の一覧。**表示だけ**です(誤検知の記録・終了は、CLI の `netsentinel suppress`)。
// 点数は確率ではなく、「どのホストから調べるか」の順番の目安です。ホスト名・SNI・アラートの文などはパケット由来なので、すべて safeText を通して textContent で出す。
import { drawAlerts, detectorName } from "./alerts.js";
import { drawTls } from "./tls.js";
import { clear, el, fmtBytes, fmtCount, fmtDateTime, safeText } from "./util.js";

const RANGES = [["1h", "1 時間"], ["24h", "24 時間"], ["7d", "7 日"]];
const KINDS = [["", "すべて"], ["host", "ホスト"], ["peer", "接続先"], ["port", "ポート"], ["name", "名前"], ["ja4", "JA4"], ["tls", "TLS"], ["dnssrv", "DNS サーバー"], ["dns", "DNS"]];
const KIND_NAME = Object.fromEntries(KINDS.filter(([k]) => k));
const SEVERITY = { 1: "低", 2: "中", 3: "高" };
const STAGE_ARROW = " → ";

/** 点数の内訳(検知器ごと)を 1 行の文字にする。上限で頭打ちになったものには「上限」を付ける。 */
export function breakdownText(parts) {
  return (parts || []).map((p) => `${detectorName(p.detector)} ${safeText(p.points, 8)}点(${fmtCount(p.count)} 件${p.capped ? "・上限" : ""})`).join(" + ");
}

/** incident の段階を、最初に現れた順に並べた文字にする。 */
export function stagesText(stages) {
  return (stages || []).map((s) => safeText(s.label, 20)).join(STAGE_ARROW);
}

/** 調べる順のホストの表。onPick(host) は、ホストのボタンから呼ばれる。 */
export function drawHosts(host, hosts, onPick, empty) {
  clear(host);
  if (!hosts.length) { host.append(el("p", { class: "empty-note", text: empty })); return; }
  const top = Math.max(...hosts.map((h) => h.score), 1);
  const head = ["順", "ホスト", "点数", "内訳(検知器ごとの点数)", "最大の重大度", "件数", "incident", "最後"];
  host.append(el("table", { "data-role": "hosts" },
    el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: i === 2 || i === 5 || i === 6 ? "num" : "", text: h })))),
    el("tbody", {}, hosts.map((h, i) => el("tr", {},
      el("td", { class: "num", text: String(i + 1) }),
      el("td", { class: "mono" }, el("button", { type: "button", class: "btn", title: "このホストの詳細を見る", text: safeText(h.host, 60), onclick: () => onPick(h.host) })),
      el("td", { class: "num" }, el("div", { "data-role": "score", text: safeText(h.score, 8) }),
        el("div", { class: "bars" }, el("div", { class: "track" }, el("div", { class: "fill", style: { width: `${Math.max(2, Math.round((h.score / top) * 100))}%` } })))),
      el("td", { class: "wrap", "data-role": "breakdown", text: breakdownText(h.breakdown) }),
      el("td", {}, el("span", { class: "pill sev", "data-sev": String(h.max_severity), text: SEVERITY[h.max_severity] || String(h.max_severity) })),
      el("td", { class: "num", text: fmtCount(h.count) }),
      el("td", { class: "num", text: fmtCount(h.incidents) }),
      el("td", { text: fmtDateTime(h.last_ns) }))))));
}

/** 新しく見えたホスト・接続先の表。 */
export function drawNew(host, rows, onPick, empty) {
  clear(host);
  if (!rows.length) { host.append(el("p", { class: "empty-note", text: empty })); return; }
  const head = ["初めて見えた", "ホスト", "種類", "内容", "最後"];
  host.append(el("table", { "data-role": "new" },
    el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.map((r) => el("tr", {},
      el("td", { text: fmtDateTime(r.first_ns) }),
      el("td", { class: "mono" }, el("button", { type: "button", class: "btn", title: "このホストの詳細を見る", text: safeText(r.host, 60), onclick: () => onPick(r.host) })),
      el("td", { text: KIND_NAME[r.kind] || safeText(r.kind, 12) }),
      el("td", { class: "mono wrap", text: safeText(r.value || (r.kind === "host" ? "(このホスト自身)" : "–"), 120) }),
      el("td", { text: fmtDateTime(r.last_ns) }))))));
}

/** 検知器ごとの内訳の表(上限前・上限後)。 */
export function drawBreakdown(host, risk) {
  clear(host);
  if (!risk) { host.append(el("p", { class: "empty-note", text: "この期間に、このホストのアラートはありません" })); return; }
  const head = ["検知器", "件数", "種類", "上限の前", "点数(上限の後)"];
  host.append(el("table", { "data-role": "breakdown-table" },
    el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: i === 1 || i >= 3 ? "num" : "", text: h })))),
    el("tbody", {}, risk.breakdown.map((p) => el("tr", {},
      el("td", { text: detectorName(p.detector) }),
      el("td", { class: "num", text: fmtCount(p.count) }),
      el("td", { class: "mono wrap", text: p.kinds.map((k) => safeText(k, 24)).join(", ") || "–" }),
      el("td", { class: "num", text: safeText(p.raw, 8) }),
      el("td", { class: "num", text: `${safeText(p.points, 8)}${p.capped ? "(上限)" : ""}` }))))));
}

/** 1 時間ごとの変化(アラート数・外部への送信量・接続した相手の数)。 */
export function drawActivity(host, activity) {
  clear(host);
  if (!activity.length) { host.append(el("p", { class: "empty-note", text: "この期間の記録はありません" })); return; }
  const most = Math.max(...activity.map((a) => a.alerts), 1);
  const head = ["時間(開始)", "アラート", "最大の重大度", "外部への送信", "接続した相手の数"];
  host.append(el("table", { "data-role": "activity" },
    el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: i === 3 || i === 4 ? "num" : "", text: h })))),
    el("tbody", {}, activity.map((a) => el("tr", {},
      el("td", { text: fmtDateTime(a.hour_s * 1e9) }),
      el("td", {}, el("div", { text: fmtCount(a.alerts) }),
        el("div", { class: "bars" }, el("div", { class: "track" }, el("div", { class: "fill", style: { width: `${Math.round((a.alerts / most) * 100)}%` } })))),
      el("td", {}, a.max_severity ? el("span", { class: "pill sev", "data-sev": String(a.max_severity), text: SEVERITY[a.max_severity] || String(a.max_severity) }) : "–"),
      el("td", { class: "num", text: a.ext_out === null || a.ext_out === undefined ? "–" : fmtBytes(a.ext_out) }),
      el("td", { class: "num", text: a.peers === null || a.peers === undefined ? "–" : fmtCount(a.peers) }))))));
}

/** incident のまとまり(段階・相手・アラート)。 */
export function drawIncidents(host, incidents) {
  clear(host);
  if (!incidents.length) { host.append(el("p", { class: "empty-note", text: "この期間の incident はありません" })); return; }
  for (const inc of incidents) {
    const alertsHost = el("div", { class: "tablewrap" });
    drawAlerts(alertsHost, inc.alerts || [], "アラートはありません");
    host.append(el("details", { class: "incident", "data-role": "incident", open: true },
      el("summary", {}, el("span", { class: "pill sev", "data-sev": String(inc.max_severity), text: SEVERITY[inc.max_severity] || String(inc.max_severity) }),
        ` ${fmtDateTime(inc.start_ns)} 〜 ${fmtDateTime(inc.end_ns)} ・ ${fmtCount(inc.count)} 件 ・ `, el("span", { "data-role": "stages", text: stagesText(inc.stages) })),
      el("p", { class: "muted small", text: `検知器: ${inc.detectors.map((d) => detectorName(d)).join(", ")}${inc.peers.length ? ` ・ 相手: ${inc.peers.map((p) => safeText(p, 45)).join(", ")}` : ""}` }),
      alertsHost,
      inc.alerts_truncated ? el("p", { class: "muted small", text: "アラートが多いので、先頭の一部だけを出しています" }) : null));
  }
}

export function createHosts(host, api) {
  let rangeKey = "24h";
  let kind = "";
  let picked = "";
  let seq = 0;
  let seqDetail = 0;
  let seqNew = 0;

  const status = el("p", { class: "muted", role: "status", "data-role": "status", text: "" });
  const hostsHost = el("div", { class: "tablewrap" });
  const rangeBtns = RANGES.map(([key, label]) => el("button", { type: "button", class: "btn", "aria-pressed": String(key === rangeKey), text: label,
    onclick: () => { rangeKey = key; syncRange(); load(); } }));
  const syncRange = () => rangeBtns.forEach((b, i) => b.setAttribute("aria-pressed", String(RANGES[i][0] === rangeKey)));

  const detail = el("div", { class: "card", hidden: true, "data-role": "detail" });
  const newHost = el("div", { class: "tablewrap" });
  const newStatus = el("p", { class: "muted", role: "status", text: "" });
  const kindSel = el("select", { "aria-label": "種類" }, KINDS.map(([v, t]) => el("option", { value: v, text: t })));
  kindSel.addEventListener("change", () => { kind = kindSel.value; loadNew(); });
  const rulesHost = el("div", { class: "tablewrap" });

  host.append(
    el("div", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "調べる順(ホスト)" }), el("span", { class: "spacer" }), ...rangeBtns,
        el("button", { type: "button", class: "btn", text: "再読み込み", onclick: () => { load(); loadNew(); } })),
      el("p", { class: "muted", text: "検知のアラートを、ホストごとに足した点数の順です。確率ではなく、「どのホストから調べるか」の順番の目安です。"
        + "点数 = アラートごとの(重大度の重み × 確信度の係数)を、古いほど軽くして足したもの。1 つの検知器が点数に足せる量には上限があるので、種類の違う検知が重なったホストが上に来ます。"
        + "ホストの名前を押すと、内訳・incident・時間ごとの変化が見られます。" }),
      hostsHost, status),
    detail,
    el("div", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "新しく見えたホスト・接続先" }), el("span", { class: "spacer" }), el("label", { class: "small muted" }, "種類 ", kindSel)),
      el("p", { class: "muted", text: "期間内に「初めて」見えたものの記録です。学習を始めたばかりのときは、ほぼ全部が新しく見えます。新しい = 悪い、ではありません。" }),
      newHost, newStatus),
    el("div", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "誤検知として記録した規則" })),
      el("p", { class: "muted", text: "規則に当てはまるアラートは出さず、数だけ数えます(順位・incident からも除きます)。必ず期限があります。"
        + "ここは表示だけです。記録・終了は、サーバーで netsentinel suppress add / list / end を使います。" }),
      rulesHost));

  const msg = (err, what) => err.code === "detect_disabled" ? "検知が無効です(設定の [detect] enabled)。"
    : err.code === "storage_disabled" ? "保存(DB)が無効なので、この表は使えません。"
    : err.code === "storage_unavailable" ? "保存先(DB)に接続できません。" : `${what}を読み込めませんでした: ${safeText(err.message, 200)}`;

  async function load() {
    const mine = ++seq;
    status.textContent = "読み込み中…";
    try {
      const res = await api.get("hosts", { since: rangeKey, limit: 100 });
      if (mine !== seq) return;
      drawHosts(hostsHost, res.hosts, pick, "この期間に、アラートのあるホストはありません");
      const hidden = res.hidden_by_suppression ? ` ・ 誤検知の規則で除いた ${fmtCount(res.hidden_by_suppression)} 件` : "";
      status.textContent = `${fmtCount(res.total)} ホスト${res.source === "memory" ? "(保存が無効なので、起動してからのぶんだけです)" : ""}${hidden}`;
    } catch (err) {
      if (mine !== seq) return;
      clear(hostsHost);
      status.textContent = msg(err, "ホスト一覧");
    }
    loadNew();
    loadRules();
  }

  async function pick(addr) {
    picked = addr;
    const mine = ++seqDetail;
    detail.hidden = false;
    clear(detail);
    detail.append(el("p", { class: "muted", role: "status", text: "読み込み中…" }));
    try {
      const res = await api.get("host", { addr, since: rangeKey });
      if (mine !== seqDetail) return;
      renderDetail(res);
    } catch (err) {
      if (mine !== seqDetail) return;
      clear(detail);
      detail.append(el("p", { class: "muted", role: "status", text: msg(err, "ホストの詳細") }));
    }
  }

  function renderDetail(res) {
    clear(detail);
    const breakdownHost = el("div", { class: "tablewrap" });
    const incHost = el("div");
    const actHost = el("div", { class: "tablewrap" });
    const newSeenHost = el("div", { class: "tablewrap" });
    const tlsHost = el("div", { class: "tablewrap" });
    drawBreakdown(breakdownHost, res.risk);
    drawIncidents(incHost, res.incidents);
    drawActivity(actHost, res.activity);
    drawNew(newSeenHost, res.new_seen, () => {}, "この期間に、新しく見えた接続先はありません");
    drawTls(tlsHost, res.tls, "TLS クライアントの記録はありません");
    detail.append(
      el("div", { class: "card-head" }, el("h2", { "data-role": "detail-title", text: `ホスト ${safeText(res.host, 60)}` }), el("span", { class: "spacer" }),
        res.risk ? el("span", { class: "muted", text: `点数 ${safeText(res.risk.score, 8)}` }) : null,
        el("button", { type: "button", class: "btn", text: "閉じる", onclick: () => { detail.hidden = true; clear(detail); picked = ""; } })),
      el("h3", { text: "点数の内訳" }), breakdownHost,
      el("h3", { text: "incident(同じホストの検知のまとまり)" }),
      el("p", { class: "muted small", text: "段階は、検知した時刻の順にならべただけです(攻撃の筋書きを断定するものではありません)。" }), incHost,
      el("h3", { text: "1 時間ごとの変化" }), actHost,
      el("h3", { text: "新しく見えた接続先・名前など" }), newSeenHost,
      el("h3", { text: "TLS クライアント" }), tlsHost);
    detail.scrollIntoView?.({ block: "nearest" });
  }

  async function loadNew() {
    const mine = ++seqNew;
    newStatus.textContent = "読み込み中…";
    try {
      const params = { since: rangeKey, limit: 200 };
      if (kind) params.kind = kind;
      const res = await api.get("new", params);
      if (mine !== seqNew) return;
      drawNew(newHost, res.new, pick, "この期間に、新しく見えたものはありません");
      newStatus.textContent = `${fmtCount(res.new.length)} 件`;
    } catch (err) {
      if (mine !== seqNew) return;
      clear(newHost);
      newStatus.textContent = msg(err, "新しく見えたもの");
    }
  }

  async function loadRules() {
    try {
      const res = await api.get("suppressions", { all: 1, limit: 100 });
      clear(rulesHost);
      if (!res.suppressions.length) { rulesHost.append(el("p", { class: "empty-note", text: "記録した規則はありません" })); return; }
      const head = ["番号", "状態", "期限", "条件", "記録した人", "理由"];
      rulesHost.append(el("table", { "data-role": "rules" },
        el("thead", {}, el("tr", {}, head.map((h) => el("th", { text: h })))),
        el("tbody", {}, res.suppressions.map((r) => el("tr", {},
          el("td", { text: String(r.id) }),
          el("td", { text: r.active ? "有効" : "終了" }),
          el("td", { text: fmtDateTime(r.expires_ns) }),
          el("td", { class: "mono wrap", text: ["detector", "kind", "src", "dst", "subject"].filter((k) => r[k]).map((k) => `${k}=${safeText(r[k], 80)}`).join(" ") }),
          el("td", { text: safeText(r.actor, 40) }),
          el("td", { class: "wrap", text: safeText(r.reason, 200) }))))));
    } catch (err) {
      clear(rulesHost);
      rulesHost.append(el("p", { class: "empty-note", text: msg(err, "規則") }));
    }
  }

  return { load };
}
