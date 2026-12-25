// UI の、DOM に依らない部分の単体テスト(Node 組み込みのテストランナー)。実行: node --test tests/ui/
import assert from "node:assert/strict";
import { test } from "node:test";

const base = new URL("../../src/netsentinel/api/static/", import.meta.url);
const util = await import(new URL("util.js", base));
const { LiveSocket, ApiClient, ApiError, tokenStore } = await import(new URL("client.js", base));
const { trafficToSeries } = await import(new URL("history.js", base));
const alertsView = await import(new URL("alerts.js", base));
const hostsView = await import(new URL("hosts.js", base));

test("safeText: 制御文字・双方向制御・行区切りを見える形にし、長いものは切る", () => {
  assert.equal(util.safeText("abc"), "abc");
  assert.equal(util.safeText("a\u001b[31mb"), "a\\u{1b}[31mb");
  assert.equal(util.safeText("a‮b"), "a\\u{202e}b");
  assert.equal(util.safeText("a b c"), "a\\u{2028}b\\u{2029}c");
  assert.equal(util.safeText("a\nb\tc\0"), "a\\u{a}b\\u{9}c\\u{0}");
  assert.equal(util.safeText("​x﻿"), "\\u{200b}x\\u{feff}");
  assert.equal(util.safeText("<img src=x onerror=alert(1)>"), "<img src=x onerror=alert(1)>"); // HTML の記号は、そのまま(textContent に入れるので無害)
  assert.equal(util.safeText("x".repeat(100), 10), "x".repeat(10) + "…");
  assert.equal(util.safeText("x".repeat(10), 10), "x".repeat(10));
  assert.equal(util.safeText(null), "");
  assert.equal(util.safeText("日本語🙂"), "日本語🙂");
  assert.equal(util.safeText("🙂".repeat(5), 3), "🙂🙂🙂…"); // サロゲートペアの途中で切らない
});

test("fmtBytes / fmtBits / fmtPps / fmtCount の境界", () => {
  assert.equal(util.fmtBytes(0), "0 B");
  assert.equal(util.fmtBytes(1023), "1023 B");
  assert.equal(util.fmtBytes(1024), "1.00 KiB");
  assert.equal(util.fmtBytes(1536), "1.50 KiB");
  assert.equal(util.fmtBytes(10 * 1024), "10.0 KiB");
  assert.equal(util.fmtBytes(100 * 1024), "100 KiB");
  assert.equal(util.fmtBytes(1024 ** 3), "1.00 GiB");
  assert.equal(util.fmtBytes(1024 ** 6), "1048576 TiB");
  assert.equal(util.fmtBytes(NaN), "–");
  assert.equal(util.fmtBits(0), "0 bit/s");
  assert.equal(util.fmtBits(999), "999 bit/s");
  assert.equal(util.fmtBits(1000), "1.00 kbit/s");
  assert.equal(util.fmtBits(12345678), "12.3 Mbit/s");
  assert.equal(util.fmtBits(1e9), "1.00 Gbit/s");
  assert.equal(util.fmtBits(Infinity), "–");
  assert.equal(util.fmtPps(0), "0.00 pps");
  assert.equal(util.fmtPps(99.5), "99.5 pps");
  assert.equal(util.fmtPps(150), "150 pps");
  assert.equal(util.fmtPps(1500), "1.50 kpps");
  assert.equal(util.fmtPps(25000), "25.0 kpps");
  assert.equal(util.fmtPps(2.5e6), "2.50 Mpps");
  assert.equal(util.fmtCount(1234567), "1,234,567");
  assert.equal(util.fmtCount(undefined), "–");
  assert.equal(util.fmtPercent(0.5), "50.0%");
  assert.equal(util.fmtPercent(0.0004), "0.040%");
});

test("fmtDuration", () => {
  assert.equal(util.fmtDuration(0.25), "250 ms");
  assert.equal(util.fmtDuration(5), "5.0 秒");
  assert.equal(util.fmtDuration(42), "42 秒");
  assert.equal(util.fmtDuration(65), "1 分 5 秒");
  assert.equal(util.fmtDuration(3700), "1 時間 1 分");
  assert.equal(util.fmtDuration(90000), "1 日 1 時間");
  assert.equal(util.fmtDuration(2 * 86400 + 5 * 3600), "2 日 5 時間");
  assert.equal(util.fmtDuration(86400), "1 日 0 時間");
  assert.equal(util.fmtDuration(10 * 86400 - 1), "9 日 23 時間");
  assert.equal(util.fmtDuration(-1), "–");
  assert.equal(util.fmtDuration(NaN), "–");
});

test("endpoint / protoName", () => {
  assert.equal(util.endpoint("10.0.0.1", 443), "10.0.0.1:443");
  assert.equal(util.endpoint("fe80::1", 443), "[fe80::1]:443");
  assert.equal(util.protoName(6), "TCP");
  assert.equal(util.protoName(99), "proto 99");
  assert.equal(util.protoName("__proto__"), "proto __proto__"); // 継承したプロパティを拾わない
  assert.equal(util.protoName("constructor"), "proto constructor");
});

test("niceScale: 上限は max 以上で、目盛りは 0 から等間隔", () => {
  for (const max of [0.3, 1, 7, 87, 100, 999, 1234, 5e6, 3.3e9]) {
    const s = util.niceScale(max);
    assert.ok(s.max >= max, `${max}`);
    assert.equal(s.ticks[0], 0);
    assert.equal(s.ticks.at(-1), s.max);
    assert.ok(s.ticks.length >= 2 && s.ticks.length <= 8, `${max}: ${s.ticks}`);
    const step = s.ticks[1] - s.ticks[0];
    s.ticks.forEach((t, i) => assert.ok(Math.abs(t - i * step) < step * 1e-9));
  }
  assert.deepEqual(util.niceScale(0), { max: 1, ticks: [0, 1] });
  assert.deepEqual(util.niceScale(NaN), { max: 1, ticks: [0, 1] });
  assert.deepEqual(util.niceScale(-5), { max: 1, ticks: [0, 1] });
});

test("segments: null / NaN で線を切る", () => {
  assert.deepEqual(util.segments([1, 2, null, 3, undefined, NaN, 4, 5]), [[[0, 1], [1, 2]], [[3, 3]], [[6, 4], [7, 5]]]);
  assert.deepEqual(util.segments([]), []);
  assert.deepEqual(util.segments([null, null]), []);
});

test("rateSeries: bit/s とパケット/秒(バケットの幅で割る)", () => {
  const pts = [{ width_s: 1, packets_in: 10, packets_out: 5, packets_other: 1, bytes_in: 1000, bytes_out: 500, bytes_other: 100 },
    { width_s: 2, packets_in: 10, packets_out: 4, packets_other: 0, bytes_in: 1000, bytes_out: 0, bytes_other: 0 }];
  const b = util.rateSeries(pts, "bps");
  assert.deepEqual(b.inbound, [8000, 4000]); assert.deepEqual(b.outbound, [4000, 0]); assert.deepEqual(b.other, [800, 0]);
  const p = util.rateSeries(pts, "pps");
  assert.deepEqual(p.inbound, [10, 5]); assert.deepEqual(p.outbound, [5, 2]);
});

test("pickResolution: 期間 → 粒度(API の 5000 点上限を超えない)", () => {
  const cases = [[3600, 60], [6 * 3600, 60], [6 * 3600 + 1, 300], [86400, 300], [86401, 900], [3 * 86400, 900], [3 * 86400 + 1, 3600], [30 * 86400, 3600]];
  for (const [range, res] of cases) {
    assert.equal(util.pickResolution(range), res, `${range}`);
    assert.ok(range / res <= 5000);
  }
});

test("trafficToSeries: 記録の無い時間は null を入れて線を切る(嘘の線を引かない)", () => {
  const p = (s, i) => ({ start_s: s, bytes_in: i * 60, bytes_out: 0, bytes_other: 0 });
  const r = trafficToSeries(60, [p(0, 1), p(60, 2), p(300, 3)]);
  assert.deepEqual(r.xs, [0, 60000, 120000, 300000]);
  assert.deepEqual(r.values[0], [8, 16, null, 24]);
  assert.deepEqual(trafficToSeries(60, []).xs, []);
  assert.deepEqual(trafficToSeries(60, [p(0, 1), p(90, 1)]).xs, [0, 90000]); // 1.5 倍までは連続とみなす
  assert.deepEqual(trafficToSeries(60, [p(0, 1), p(91, 1)]).xs, [0, 60000, 91000]); // 1.5 倍を超えたら切る
  assert.deepEqual(trafficToSeries(60, [p(0, 1), p(120, 1)]).values[0], [8, null, 8]); // 1 分抜けただけでも、嘘の線は引かない
});

// ---------------------------------------------------------------- LiveSocket
class FakeWS {
  static all = [];
  constructor(url) { this.url = url; this.sent = []; this.closed = null; FakeWS.all.push(this); }
  send(s) { this.sent.push(JSON.parse(s)); }
  close(code) { this.closed = code; }
  recv(obj) { this.onmessage({ data: typeof obj === "string" ? obj : JSON.stringify(obj) }); }
  drop(code = 1006) { this.onclose({ code }); }
}
function socket(extra = {}) {
  FakeWS.all = [];
  const timers = [];
  const states = [], snaps = [];
  const s = new LiveSocket({ token: "TOK", url: "ws://x/api/v1/ws", WebSocketImpl: FakeWS, random: () => 0.5,
    setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimer: (id) => { timers[id - 1].fn = null; },
    onSnapshot: (seq, data) => snaps.push([seq, data]), onState: (st, d) => states.push([st, d]), ...extra });
  return { s, timers, states, snaps };
}

test("LiveSocket: hello → auth(トークンは最初のメッセージで、URL には載せない)→ auth_ok → snapshot", () => {
  const { s, states, snaps } = socket();
  s.start();
  const ws = FakeWS.all[0];
  assert.ok(!ws.url.includes("TOK"));
  assert.equal(states.at(-1)[0], "connecting");
  ws.recv({ type: "hello", version: 1, auth_required: true });
  assert.deepEqual(ws.sent, [{ type: "auth", token: "TOK" }]);
  ws.recv({ type: "snapshot", seq: 1, data: { x: 1 } }); // 認証前の snapshot でも落ちない(サーバは送らない)
  ws.recv({ type: "auth_ok" });
  assert.equal(s.state, "live");
  ws.recv({ type: "snapshot", seq: 2, data: { a: 1 } });
  assert.deepEqual(snaps.at(-1), [2, { a: 1 }]);
});

test("LiveSocket: 不正なメッセージ(JSON でない・型違い・binary・data なし)は無視して落ちない", () => {
  const { s, snaps } = socket();
  s.start();
  const ws = FakeWS.all[0];
  for (const bad of ["not json", "null", "[]", "42", '"s"', '{"type":"snapshot"}', '{"type":"snapshot","data":5}', '{"type":"x"}', '{"type":"auth_ok"']) ws.recv(bad);
  ws.onmessage({ data: new ArrayBuffer(4) });
  assert.equal(snaps.length, 0);
});

test("LiveSocket: 切れたら 1, 2, 4, 8, 15, 15 秒(±20%)で再接続し、成功したら間隔を戻す", () => {
  const { s, timers, states } = socket();
  s.start();
  const waits = [];
  for (let i = 0; i < 6; i++) {
    FakeWS.all.at(-1).drop();
    waits.push(timers.at(-1).ms);
    timers.at(-1).fn();
  }
  assert.deepEqual(waits, [1000, 2000, 4000, 8000, 15000, 15000]);
  assert.equal(states.at(-1)[0], "reconnecting");
  const ws = FakeWS.all.at(-1);
  ws.recv({ type: "hello" }); ws.recv({ type: "auth_ok" });
  ws.drop();
  assert.equal(timers.at(-1).ms, 1000);
});

test("LiveSocket: 4401(認証できない)では再接続しない。stop() で止まる", () => {
  const a = socket();
  a.s.start();
  FakeWS.all[0].drop(4401);
  assert.equal(a.s.state, "unauthorized");
  assert.equal(a.timers.length, 0);
  const b = socket();
  b.s.start();
  FakeWS.all[0].drop();
  const t = b.timers.at(-1);
  b.s.stop();
  assert.equal(t.fn, null); // タイマーを取り消した
  assert.equal(b.s.state, "closed");
  assert.equal(FakeWS.all.length, 1);
});

test("LiveSocket: 古い接続のイベントは無視する(再接続のあとに届く遅い close など)", () => {
  const { s, timers, snaps } = socket();
  s.start();
  const old = FakeWS.all[0];
  old.drop(); timers.at(-1).fn();
  const cur = FakeWS.all[1];
  old.recv({ type: "snapshot", seq: 9, data: { stale: true } });
  old.drop(4401);
  assert.equal(snaps.length, 0);
  assert.notEqual(s.state, "unauthorized");
  assert.equal(s.ws, cur);
});

test("LiveSocket: タイマー関数をメソッドとして呼ばない(ブラウザの setTimeout は this がウィンドウ以外だと Illegal invocation)", () => {
  const strict = { set: 0, clear: 0 };
  const setTimer = function (fn, ms) { if (this !== undefined) throw new TypeError("Illegal invocation"); strict.set += 1; return 7; };
  const clearTimer = function (id) { if (this !== undefined) throw new TypeError("Illegal invocation"); strict.clear += 1; };
  const random = function () { if (this !== undefined) throw new TypeError("Illegal invocation"); return 0.5; };
  const { s } = socket({ setTimer, clearTimer, random });
  s.start();
  FakeWS.all[0].drop();
  assert.equal(strict.set, 1);
  s.stop();
  assert.equal(strict.clear, 1);
});

test("LiveSocket: WebSocket を作れない(例外)ときも、再試行に回る", () => {
  const { s, timers } = socket({ WebSocketImpl: class { constructor() { throw new Error("boom"); } } });
  s.start();
  assert.equal(timers.length, 1);
});

// ---------------------------------------------------------------- ApiClient
test("ApiClient: トークンは Authorization ヘッダだけ。空の引数は付けない。失敗は ApiError", async () => {
  const calls = [];
  globalThis.fetch = async (url, init) => { calls.push([url, init]); return { ok: true, status: 200, json: async () => ({ ok: 1 }) }; };
  const c = new ApiClient("TOK");
  await c.get("flows", { addr: "", port: undefined, limit: 5, proto: null, offset: 0 });
  const [url, init] = calls[0];
  assert.equal(url, "/api/v1/flows?limit=5&offset=0");
  assert.equal(init.headers.Authorization, "Bearer TOK");
  assert.ok(!url.includes("TOK"));
  assert.equal(init.credentials, "omit");
  assert.equal(init.cache, "no-store");

  let unauthorized = 0;
  globalThis.fetch = async () => ({ ok: false, status: 401, json: async () => ({ error: { code: "unauthorized", message: "m" } }) });
  await assert.rejects(new ApiClient("x", { onUnauthorized: () => unauthorized++ }).get("status"), (e) => e instanceof ApiError && e.status === 401 && e.code === "unauthorized");
  assert.equal(unauthorized, 1);
  globalThis.fetch = async () => ({ ok: false, status: 502, json: async () => { throw new Error("no json"); } });
  await assert.rejects(c.get("x"), (e) => e.status === 502 && e.code === "error");
  globalThis.fetch = async () => { throw new TypeError("failed"); };
  await assert.rejects(c.get("x"), (e) => e.code === "network" && e.status === 0);
});

test("tokenStore: sessionStorage が使えなくてもメモリで動く", () => {
  globalThis.sessionStorage = { getItem() { throw new Error("denied"); }, setItem() { throw new Error("denied"); }, removeItem() { throw new Error("denied"); } };
  tokenStore.set("abc");
  assert.equal(tokenStore.get(), "abc");
  tokenStore.clear();
  assert.equal(tokenStore.get(), "");
  const store = new Map();
  globalThis.sessionStorage = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: (k) => store.delete(k) };
  tokenStore.set("t2");
  assert.equal([...store.values()][0], "t2");
  tokenStore.clear();
  assert.equal(store.size, 0);
});

test("evidenceText: 観測値・基準値・単位・窓・確信度・対象を 1 行にする。無いものは出さない。敵対的な文字列は見える形にする", () => {
  const a = { confidence: 3, subject: "example.com", details: { observed: 120, threshold: 50, unit: "SYN/秒", window_s: 10, features: { x: 1 } } };
  assert.equal(alertsView.evidenceText(a), "確信度 高 ・ 対象 example.com ・ 観測 120 SYN/秒 / 基準 50 SYN/秒 ・ 10 秒の間");
  assert.equal(alertsView.evidenceText({ confidence: 1, details: { observed: 3 } }), "確信度 低 ・ 観測 3");
  assert.equal(alertsView.evidenceText({ details: {} }), "");
  assert.equal(alertsView.evidenceText({ confidence: 9, details: null }), "");
  assert.equal(alertsView.evidenceText(null), "");
  const bad = alertsView.evidenceText({ confidence: 2, subject: "a\u202eb\n" + "x".repeat(200), details: { observed: "\u001b[31m", threshold: { a: 1 }, unit: "\u0000" } });
  assert.ok(!/[\u0000-\u001f\u202e]/.test(bad));
  assert.ok(bad.includes("\\u{202e}") && bad.includes("…"));
});

test("detailsText: 標準の根拠は省き、検知器固有のキーだけを出す", () => {
  assert.equal(alertsView.detailsText({ observed: 5, threshold: 3, unit: "回", window_s: 10, features: {}, baseline: 1, sample: ["a"], ports: [1, 2], n: 7 }), "ports=1, 2 / n=7");
  assert.equal(alertsView.detailsText(null), "");
});

test("hosts: 点数の内訳と incident の段階を、文字にする(上限・敵対的な文字列・空)", () => {
  const parts = [{ detector: "bad_name", points: 12, count: 3, capped: true }, { detector: "beacon", points: 4.5, count: 2, capped: false }];
  assert.equal(hostsView.breakdownText(parts), "悪性ドメイン・SNI 12点(3 件・上限) + ビーコニング 4.5点(2 件)");
  assert.equal(hostsView.breakdownText([]), "");
  assert.equal(hostsView.breakdownText(null), "");
  const evil = hostsView.breakdownText([{ detector: "x\u202e\n", points: 1, count: 1, capped: false }]);
  assert.ok(!/[\u0000-\u001f\u202e]/.test(evil) && evil.includes("\\u{202e}"));
  assert.equal(hostsView.stagesText([{ label: "探索" }, { label: "外部との接触" }]), "探索 → 外部との接触");
  assert.equal(hostsView.stagesText(undefined), "");
  assert.equal(alertsView.detectorName("ja4"), "TLS クライアントの指紋(JA4)");
  assert.equal(alertsView.detectorName("dns_domain"), "DNS の名前(トンネル・DGA)");
});
