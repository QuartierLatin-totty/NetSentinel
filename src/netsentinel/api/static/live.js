// 概要の画面: WebSocket(または最初の REST)で届くスナップショットを描く。DOM は最初に 1 度だけ組み立て、以後は中身だけ更新する。
import { drawAlerts } from "./alerts.js";
import { barList, lineChart } from "./charts.js";
import { clear, el, endpoint, fmtBits, fmtBytes, fmtClock, fmtCount, fmtDuration, fmtPps, protoName, rateSeries, safeText } from "./util.js";

const LEVELS = { OK: ["✓", "正常"], WARN: ["!", "注意"], CRITICAL: ["×", "異常"] };
const SERIES = [{ name: "入(自分宛て)", cls: "s-1" }, { name: "出(自分から)", cls: "s-2" }, { name: "その他(ブロードキャスト等)", cls: "s-3" }];

function tile(label) {
  const value = el("div", { class: "value", text: "–" });
  const sub = el("div", { class: "sub", text: "" });
  return { node: el("div", { class: "tile" }, el("div", { class: "label", text: label }), value, sub), value, sub };
}

export function createLive(host) {
  let metric = "bps";
  let last = null;

  const banner = el("div", { class: "banner", "data-level": "OK", role: "status" });
  const tiles = { rate: tile("通信速度(直近 5 秒)"), pps: tile("パケット数"), flows: tile("続いているフロー"), drops: tile("取りこぼし"), dns: tile("DNS(直近)"), tls: tile("TLS(ClientHello)"), alerts: tile("検知"), response: tile("対応"), store: tile("保存") };
  const chartCard = el("div", { class: "card" });
  const bandwidthHost = el("div", {});
  const metricBtns = [["bps", "bit/s"], ["pps", "pkt/s"]].map(([key, label]) =>
    el("button", { type: "button", class: "btn", "aria-pressed": key === metric ? "true" : "false", text: label, onclick: () => { metric = key; sync(); if (last) draw(last); } }));
  const tableBtn = el("button", { type: "button", class: "btn", "aria-pressed": "false", text: "表で見る", onclick: () => {
    chart.setTable(!chart.tableOn);
    tableBtn.setAttribute("aria-pressed", String(chart.tableOn));
  } });
  const sync = () => metricBtns.forEach((b, i) => b.setAttribute("aria-pressed", String((i === 0 ? "bps" : "pps") === metric)));
  const chart = lineChart(bandwidthHost, {
    series: SERIES, title: "通信速度(直近 60 秒)",
    yFormat: (v) => (metric === "bps" ? fmtBits(v) : fmtPps(v)), xFormat: (ms) => fmtClock(ms * 1e6), tooltipTime: (ms) => fmtClock(ms * 1e6, false),
  });
  chartCard.append(el("div", { class: "card-head" }, el("h2", { text: "通信速度(直近 60 秒、1 秒ごと)" }), el("span", { class: "spacer" }), ...metricBtns, tableBtn), bandwidthHost);

  const srcHost = el("div", {}), dstHost = el("div", {}), dnsHost = el("div", {}), nxHost = el("div", {});
  const flowsHost = el("div", { class: "tablewrap" });
  const alertsHost = el("div", { class: "tablewrap" });
  const meta = el("p", { class: "muted", text: "" });

  host.append(banner, el("div", { class: "tiles" }, Object.values(tiles).map((t) => t.node)),
    el("div", { class: "card" }, el("div", { class: "card-head" }, el("h2", { text: "最近のアラート(検知)" }), el("span", { class: "spacer" }), el("a", { href: "#alerts", text: "すべて見る" })), alertsHost),
    chartCard,
    el("div", { class: "grid2" },
      el("div", { class: "card" }, el("h2", { text: "通信量の多い送信元(直近)" }), srcHost),
      el("div", { class: "card" }, el("h2", { text: "通信量の多い宛先(直近)" }), dstHost)),
    el("div", { class: "grid2" },
      el("div", { class: "card" }, el("h2", { text: "DNS の問い合わせが多い名前" }), dnsHost),
      el("div", { class: "card" }, el("h2", { text: "DNS で「存在しない」が返った名前(NXDOMAIN)" }), nxHost)),
    el("div", { class: "card" }, el("h2", { text: "いま続いているフロー(通信量の多い順)" }), flowsHost),
    meta);
  sync();

  function drawHealth(health) {
    const [icon, label] = LEVELS[health.level] || ["?", String(health.level)];
    banner.setAttribute("data-level", LEVELS[health.level] ? health.level : "WARN");
    clear(banner);
    const body = el("div", {}, el("div", { class: "title", text: `監視の状態: ${label}` }));
    if (health.issues.length) body.append(el("ul", {}, health.issues.map((i) => el("li", { text: `${(LEVELS[i.level] || ["", "?"])[1]}: ${safeText(i.message, 300)}` }))));
    else body.append(el("div", { class: "muted", text: "取りこぼしや問題は見つかっていません" }));
    banner.append(el("span", { class: "icon", "aria-hidden": "true", text: icon }), body);
  }

  function drawFlows(flows) {
    clear(flowsHost);
    if (!flows.length) { flowsHost.append(el("p", { class: "empty-note", text: "いま続いているフローはありません" })); return; }
    const head = ["プロトコル", "クライアント", "サーバー", "送信 →", "← 受信", "パケット", "状態", "継続"];
    flowsHost.append(el("table", {},
      el("thead", {}, el("tr", {}, head.map((h, i) => el("th", { class: i >= 3 && i <= 5 ? "num" : "", text: h })))),
      el("tbody", {}, flows.map((f) => el("tr", {},
        el("td", { text: protoName(f.proto) }),
        el("td", { class: "mono", text: endpoint(f.client, f.client_port) }),
        el("td", { class: "mono", text: endpoint(f.server, f.server_port) }),
        el("td", { class: "num", text: fmtBytes(f.c2s_bytes) }),
        el("td", { class: "num", text: fmtBytes(f.s2c_bytes) }),
        el("td", { class: "num", text: fmtCount(f.c2s_packets + f.s2c_packets) }),
        el("td", {}, el("span", { class: "pill", text: f.tcp_state === "NONE" ? (f.answered ? "応答あり" : "応答なし") : f.tcp_state })),
        el("td", { text: fmtDuration((f.end_ns - f.start_ns) / 1e9) }))))));
  }

  function draw(snap) {
    last = snap;
    drawHealth(snap.health);
    const st = snap.stats;
    tiles.rate.value.textContent = fmtBits(snap.rate.bps);
    tiles.rate.sub.textContent = `${fmtPps(snap.rate.pps)} / 平均 ${snap.rate.window_s} 秒`;
    tiles.pps.value.textContent = fmtCount(st.totals.packets);
    tiles.pps.sub.textContent = `合計 ${fmtBytes(st.totals.bytes)}`;
    tiles.flows.value.textContent = fmtCount(snap.flows.active);
    tiles.flows.sub.textContent = `作成 ${fmtCount(snap.flows.created)} / 追い出し ${fmtCount(snap.flows.evicted)}`;
    const drops = snap.health.total_drops;
    tiles.drops.value.textContent = fmtCount(drops);
    tiles.drops.sub.textContent = drops ? `直近 ${fmtCount(snap.health.recent_drops)}` : "なし";
    const dns = st.dns;
    tiles.dns.value.textContent = fmtCount(dns.recent_queries);
    tiles.dns.sub.textContent = `NXDOMAIN ${fmtCount(dns.recent_nxdomain)}`;
    const al = snap.alerts || { enabled: false };
    const tls = al.tls || {};
    tiles.tls.value.textContent = al.enabled && al.tls && al.tls.candidates !== undefined ? fmtCount(tls.ok || 0) : "無効";
    const tlsLost = (tls.truncated || 0) + (tls.incomplete || 0) + (tls.too_large || 0) + (tls.dropped_full || 0) + (tls.dropped_ooo || 0);
    tiles.tls.sub.textContent = !(al.enabled && al.tls && al.tls.candidates !== undefined) ? "設定の [detect.tls] enabled"
      : tlsLost ? `読めなかった ${fmtCount(tlsLost)}(snaplen で切れた ${fmtCount(tls.truncated || 0)}) / 待ち ${fmtCount(tls.pending || 0)}` : `分割から読んだ ${fmtCount(tls.reassembled || 0)} / 待ち ${fmtCount(tls.pending || 0)}`;
    tiles.alerts.value.textContent = al.enabled ? fmtCount(al.alerts) : "無効";
    tiles.alerts.sub.textContent = !al.enabled ? "設定の [detect] enabled" : al.disabled.length ? `停止中の検知器: ${al.disabled.map((d) => safeText(d, 20)).join(", ")}` : al.history && al.history.learning > 0 ? `学習中 ${fmtCount(al.history.learning)} 台(あと ${fmtDuration(al.history.learning_left_s)})` : `まとめた ${fmtCount(al.suppressed_cooldown)} 件`;
    if (al.enabled) drawAlerts(alertsHost, al.recent, "アラートはありません(疑わしい通信は見つかっていません)");
    else { clear(alertsHost); alertsHost.append(el("p", { class: "empty-note", text: "検知は無効です" })); }
    const resp = snap.service && snap.service.response;
    tiles.response.value.textContent = !resp ? "無効" : resp.mode === "dry_run" ? "dry-run" : resp.mode === "approve" ? "承認制" : resp.mode === "auto" ? "自動" : "無効";
    tiles.response.sub.textContent = !resp ? "設定の [response] mode" : resp.mode === "approve" || resp.mode === "auto"
      ? `${resp.reachable === false ? "responder に届きません / " : ""}承認待ち ${fmtCount(resp.pending)} / 適用中 ${fmtCount(resp.applied)}` : `承認待ち ${fmtCount(resp.pending)}`;
    const store = snap.service && snap.service.storage;
    tiles.store.value.textContent = !store || !store.enabled ? "なし" : store.down ? "停止中" : "記録中";
    tiles.store.sub.textContent = store && store.enabled ? `待ち ${fmtCount(store.queued)} / 失った ${fmtCount(store.lost)}` : "履歴は残りません";

    const rs = rateSeries(st.seconds, metric);
    chart.draw({ xs: st.seconds.map((p) => p.start_ns / 1e6), values: [rs.inbound, rs.outbound, rs.other] });
    barList(srcHost, st.top_sources.map((e) => ({ name: safeText(e.key), value: e.count })), fmtBytes);
    barList(dstHost, st.top_destinations.map((e) => ({ name: safeText(e.key), value: e.count })), fmtBytes);
    barList(dnsHost, dns.top_queries.map((e) => ({ name: safeText(e.key), value: e.count })), (v) => `${fmtCount(v)} 回`);
    barList(nxHost, dns.top_nxdomain.map((e) => ({ name: safeText(e.key), value: e.count })), (v) => `${fmtCount(v)} 回`, { emptyText: "ありません" });
    drawFlows(snap.flows.top);

    const svc = snap.service || {};
    meta.textContent = `入力: ${safeText(snap.source)}(${svc.mode === "pcap" ? "pcap の再生" : "ライブ"}) / agent: ${safeText(svc.agent ?? "–")} / 稼働 ${fmtDuration(snap.elapsed_s)} / 更新 ${fmtClock(st.now_ns)}${snap.finished ? " / 入力が終わりました" : ""}`;
  }

  return { update: draw };
}
