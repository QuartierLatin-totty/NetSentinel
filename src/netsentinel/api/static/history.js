// 履歴の画面: 保存した通信量(グラフ)・健全性イベント・起動の履歴。保存が無効 / 止まっているときは、その旨を出す。
import { lineChart } from "./charts.js";
import { clear, el, fmtBits, fmtCount, fmtDateTime, fmtDateTimeShort, fmtDuration, pickResolution, safeText } from "./util.js";

const RANGES = [["1h", 3600, "1 時間"], ["6h", 6 * 3600, "6 時間"], ["24h", 86400, "24 時間"], ["7d", 7 * 86400, "7 日"], ["30d", 30 * 86400, "30 日"]];
const SERIES = [{ name: "入(自分宛て)", cls: "s-1" }, { name: "出(自分から)", cls: "s-2" }, { name: "その他(ブロードキャスト等)", cls: "s-3" }];
const LEVEL_TEXT = { 0: "正常", 1: "注意", 2: "異常" };

/** /traffic の points を、折れ線用に並べる。連続していない所(取り込みが止まっていた所)には null を入れて、線を切る。 */
export function trafficToSeries(res, points) {
  const xs = [], inb = [], out = [], oth = [];
  let prev = null;
  for (const p of points) {
    if (prev !== null && p.start_s - prev > res * 1.5) {
      xs.push((prev + res) * 1000); inb.push(null); out.push(null); oth.push(null);
    }
    xs.push(p.start_s * 1000);
    inb.push((p.bytes_in * 8) / res); out.push((p.bytes_out * 8) / res); oth.push((p.bytes_other * 8) / res);
    prev = p.start_s;
  }
  return { xs, values: [inb, out, oth] };
}

export function createHistory(host, api) {
  let rangeKey = "24h";
  let seq = 0;

  const status = el("p", { class: "muted", role: "status", text: "" });
  const chartHost = el("div", {});
  const eventsHost = el("div", { class: "tablewrap" });
  const runsHost = el("div", { class: "tablewrap" });
  const countsHost = el("p", { class: "muted", text: "" });
  const rangeBtns = RANGES.map(([key, , label]) => el("button", { type: "button", class: "btn", "aria-pressed": String(key === rangeKey), text: label, onclick: () => { rangeKey = key; sync(); load(); } }));
  const sync = () => rangeBtns.forEach((b, i) => b.setAttribute("aria-pressed", String(RANGES[i][0] === rangeKey)));
  const reload = el("button", { type: "button", class: "btn", text: "再読み込み", onclick: () => load() });
  const tableBtn = el("button", { type: "button", class: "btn", "aria-pressed": "false", text: "表で見る", onclick: () => {
    chart.setTable(!chart.tableOn); tableBtn.setAttribute("aria-pressed", String(chart.tableOn));
  } });
  const chart = lineChart(chartHost, {
    series: SERIES, title: "通信速度(保存した履歴)", yFormat: fmtBits, xFormat: (ms) => fmtDateTimeShort(ms * 1e6), tooltipTime: (ms) => fmtDateTime(ms * 1e6),
  });

  host.append(
    el("div", { class: "card" },
      el("div", { class: "card-head" }, el("h2", { text: "通信速度の履歴" }), el("span", { class: "spacer" }), ...rangeBtns, tableBtn, reload), chartHost, status, countsHost),
    el("div", { class: "grid2" },
      el("div", { class: "card" }, el("h2", { text: "監視の健全性イベント(いつ何が見えていなかったか)" }), eventsHost),
      el("div", { class: "card" }, el("h2", { text: "起動の履歴" }), runsHost)));

  function table(hostNode, heads, rows, empty) {
    clear(hostNode);
    if (!rows.length) { hostNode.append(el("p", { class: "empty-note", text: empty })); return; }
    hostNode.append(el("table", {}, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { text: h })))), el("tbody", {}, rows)));
  }

  async function load() {
    const mine = ++seq;
    const [, secs] = RANGES.find((r) => r[0] === rangeKey);
    const res = pickResolution(secs);
    status.textContent = "読み込み中…";
    try {
      const [traffic, events, runs, storage] = await Promise.all([
        api.get("traffic", { since: `${secs}s`, resolution: res }), api.get("events", { since: `${secs}s`, limit: 200 }),
        api.get("runs", { limit: 20 }), api.get("storage"),
      ]);
      if (mine !== seq) return;
      chart.draw(trafficToSeries(traffic.resolution_s, traffic.points));
      status.textContent = traffic.points.length ? `${fmtCount(traffic.points.length)} 点(1 点 = ${traffic.resolution_s >= 3600 ? "1 時間" : traffic.resolution_s / 60 + " 分"}の平均)。線が途切れている所は、記録が無い時間です。` : "この期間の記録はありません";
      countsHost.textContent = `保存件数: 起動 ${fmtCount(storage.runs)} / フロー ${fmtCount(storage.flows)} / 通信量 ${fmtCount(storage.traffic_minutes)} 分 / イベント ${fmtCount(storage.events)} / アラート ${fmtCount(storage.alerts)}`;
      table(eventsHost, ["時刻", "レベル", "内容"], events.events.map((e) => el("tr", {}, el("td", { text: fmtDateTime(e.ts_ns) }),
        el("td", {}, el("span", { class: "pill", text: LEVEL_TEXT[e.level] ?? e.level_name })), el("td", { text: safeText(e.message, 200) }))), "イベントはありません");
      table(runsHost, ["開始", "継続", "入力", "終わり方"], runs.runs.map((r) => el("tr", {}, el("td", { text: fmtDateTime(r.started_ns) }),
        el("td", { text: r.ended_ns === null ? "実行中" : fmtDuration((r.ended_ns - r.started_ns) / 1e9) }), el("td", { class: "mono", text: safeText(r.iface) }),
        el("td", { text: safeText(r.end_reason || (r.ended_ns === null ? "" : "–")) }))), "記録はありません");
    } catch (err) {
      if (mine !== seq) return;
      chart.draw({ xs: [], values: [[], [], []] });
      clear(eventsHost); clear(runsHost); countsHost.textContent = "";
      status.textContent = err.code === "storage_disabled" ? "履歴は保存されていません([storage] backend が none です)。設定で sqlite / postgres を選ぶと、ここに出ます。"
        : err.code === "storage_unavailable" ? "保存先(DB)に接続できません。概要の画面は、そのまま使えます。" : `読み込めませんでした: ${safeText(err.message, 200)}`;
    }
  }

  return { load };
}
