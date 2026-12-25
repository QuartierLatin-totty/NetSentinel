// 入口: ログイン(トークン)・タブ・WebSocket の接続状態・表示の色。画面ごとの描画は live / history / flows。
import { createAlerts } from "./alerts.js";
import { ApiClient, LiveSocket, tokenStore } from "./client.js";
import { createFlows } from "./flows.js";
import { createHistory } from "./history.js";
import { createHosts } from "./hosts.js";
import { createLive } from "./live.js";
import { createResponse } from "./response.js";
import { createTls } from "./tls.js";
import { clear, el } from "./util.js";

const $ = (id) => document.getElementById(id);
const TABS = ["live", "alerts", "hosts", "tls", "response", "history", "flows"];
const THEME_KEY = "netsentinel.theme";
const CONN_TEXT = { connecting: "接続中…", live: "● ライブ", reconnecting: "再接続中…", unauthorized: "認証できません", closed: "切断" };

const app = { api: null, socket: null, views: {}, tab: "live", loaded: new Set() };

// ---------------------------------------------------------------- 表示の色(自動 → ライト → ダーク)
function applyTheme(mode) {
  if (mode === "light" || mode === "dark") document.documentElement.setAttribute("data-theme", mode);
  else document.documentElement.removeAttribute("data-theme");
  $("theme").textContent = mode === "light" ? "色: ライト" : mode === "dark" ? "色: ダーク" : "色: 自動";
}
function initTheme() {
  let mode = "auto";
  try { mode = localStorage.getItem(THEME_KEY) || "auto"; } catch { /* 使えなくても動く */ }
  applyTheme(mode);
  $("theme").addEventListener("click", () => {
    mode = mode === "auto" ? "light" : mode === "light" ? "dark" : "auto";
    try { localStorage.setItem(THEME_KEY, mode); } catch { /* 同上 */ }
    applyTheme(mode);
  });
}

// ---------------------------------------------------------------- ログイン
function showLogin(message = "") {
  stopLive();
  app.api = null;
  app.loaded.clear();
  for (const id of ["view-live", "view-alerts", "view-hosts", "view-tls", "view-response", "view-history", "view-flows"]) { clear($(id)); $(id).hidden = true; }
  app.views = {};
  $("tabs").hidden = true; $("logout").hidden = true; $("conn").hidden = true;
  $("login").hidden = false;
  const err = $("login-error");
  err.textContent = message;
  err.hidden = !message;
  $("token").value = "";
  $("token").focus();
}

async function login(token) {
  const api = new ApiClient(token, { onUnauthorized: () => { tokenStore.clear(); showLogin("トークンが違うか、期限切れです。もう一度入力してください。"); } });
  try {
    await api.get("status");
  } catch (err) {
    if (err.status === 401) return "トークンが違います";
    if (err.code === "bad_host" || err.code === "bad_origin") return "このアドレスからは使えません(127.0.0.1 か localhost の、設定したポートで開いてください)";
    return err.code === "network" ? "サーバーに接続できません。netsentinel run が動いているか、設定の [api] enabled を確認してください" : `接続できませんでした(${err.code})`;
  }
  tokenStore.set(token);
  $("token").value = ""; // 入力欄にトークンを残さない(DOM にも置かない)
  start(api, token);
  return "";
}

// ---------------------------------------------------------------- 画面
function start(api, token) {
  app.api = api;
  $("login").hidden = true;
  $("tabs").hidden = false; $("logout").hidden = false;
  app.views = {
    live: createLive($("view-live")),
    alerts: createAlerts($("view-alerts"), api),
    hosts: createHosts($("view-hosts"), api),
    tls: createTls($("view-tls"), api),
    response: createResponse($("view-response"), api),
    history: createHistory($("view-history"), api),
    flows: createFlows($("view-flows"), api),
  };
  route();
  // 最初の 1 枚は REST で(WebSocket の接続を待たずに描く)。以後は WebSocket。
  api.get("snapshot").then((snap) => app.views.live.update(snap.data)).catch(() => {});
  const conn = $("conn");
  conn.hidden = false;
  app.socket = new LiveSocket({
    token,
    onSnapshot: (_seq, data) => app.views.live && app.views.live.update(data),
    onState: (state) => {
      conn.setAttribute("data-state", state);
      conn.textContent = CONN_TEXT[state] || state;
      if (state === "unauthorized") { tokenStore.clear(); showLogin("トークンが違うか、期限切れです。もう一度入力してください。"); }
    },
  });
  app.socket.start();
}

function stopLive() {
  if (app.socket) { app.socket.stop(); app.socket = null; }
}

function route() {
  const wanted = location.hash.replace(/^#/, "");
  app.tab = TABS.includes(wanted) ? wanted : "live";
  for (const t of TABS) $(`view-${t}`).hidden = !app.api || t !== app.tab;
  for (const a of $("tabs").querySelectorAll("a")) {
    if (a.dataset.tab === app.tab) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  if (app.api && app.tab !== "live" && !app.loaded.has(app.tab)) { app.loaded.add(app.tab); app.views[app.tab].load(); }
}

function init() {
  initTheme();
  window.addEventListener("hashchange", route);
  $("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const token = $("token").value.trim();
    if (!token) return;
    const submit = ev.target.querySelector("button[type=submit]");
    submit.disabled = true;
    const problem = await login(token);
    submit.disabled = false;
    if (problem) { const err = $("login-error"); err.textContent = problem; err.hidden = false; }
  });
  $("logout").addEventListener("click", () => { tokenStore.clear(); showLogin(""); });
  const saved = tokenStore.get();
  if (saved) login(saved).then((problem) => { if (problem) showLogin(problem); });
  else showLogin("");
}

init();
