// API への接続: REST(fetch)と WebSocket(自動の再接続つき)。トークンは Authorization ヘッダか、WebSocket の最初のメッセージだけで送る
// (URL には載せない)。接続先は常に「このページと同じオリジン」。

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

const TOKEN_KEY = "netsentinel.token";

/** トークンの置き場: sessionStorage(このタブだけ。閉じると消える)。使えない環境(例外)ではメモリだけ。 */
export const tokenStore = (() => {
  let memory = "";
  return {
    get() {
      try { return sessionStorage.getItem(TOKEN_KEY) || memory; } catch { return memory; }
    },
    set(token) {
      memory = token;
      try { sessionStorage.setItem(TOKEN_KEY, token); } catch { /* 使えなくても動く */ }
    },
    clear() {
      memory = "";
      try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* 同上 */ }
    },
  };
})();

export class ApiClient {
  constructor(token, { onUnauthorized = () => {}, base = "" } = {}) {
    this.token = token;
    this.base = base;
    this.onUnauthorized = onUnauthorized;
  }

  /** GET。params の undefined / null / "" は付けない。失敗は ApiError。 */
  async get(path, params = {}, { signal } = {}) {
    const query = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "") query.set(k, String(v));
    const url = `${this.base}/api/v1/${path}${query.size ? "?" + query : ""}`;
    let res;
    try {
      res = await fetch(url, { headers: { Authorization: `Bearer ${this.token}`, Accept: "application/json" }, cache: "no-store", credentials: "omit", signal });
    } catch (err) {
      if (err && err.name === "AbortError") throw err;
      throw new ApiError(0, "network", "サーバーに接続できません");
    }
    let body = null;
    try { body = await res.json(); } catch { /* 本文が JSON でない */ }
    if (!res.ok) {
      const e = body && body.error ? body.error : {};
      if (res.status === 401) this.onUnauthorized();
      throw new ApiError(res.status, e.code || "error", e.message || `HTTP ${res.status}`);
    }
    return body;
  }
}

const BACKOFF_S = [1, 2, 4, 8, 15];

/** WebSocket で、最新のスナップショットを受け取る。切れたら間隔を延ばしながら再接続(認証エラー 4401 のときは止まる)。 */
export class LiveSocket {
  constructor({ token, onSnapshot, onState, url = null, WebSocketImpl = globalThis.WebSocket, setTimer = setTimeout, clearTimer = clearTimeout, random = Math.random }) {
    this.token = token;
    this.onSnapshot = onSnapshot;
    this.onState = onState || (() => {});
    this.url = url || `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/api/v1/ws`;
    this.WS = WebSocketImpl;
    // ブラウザの setTimeout / clearTimeout は、this がウィンドウ以外だと "Illegal invocation" になる(メソッドとして呼ばない)
    this.setTimer = (fn, ms) => setTimer(fn, ms);
    this.clearTimer = (id) => clearTimer(id);
    this.random = () => random();
    this.ws = null;
    this.attempt = 0;
    this.timer = null;
    this.stopped = false;
    this.state = "closed";
  }

  start() {
    this.stopped = false;
    this._open();
  }

  stop() {
    this.stopped = true;
    if (this.timer !== null) this.clearTimer(this.timer);
    this.timer = null;
    const ws = this.ws;
    this.ws = null;
    if (ws) { ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null; try { ws.close(1000); } catch { /* すでに閉じている */ } }
    this._state("closed");
  }

  _state(s, detail = {}) {
    this.state = s;
    this.onState(s, detail);
  }

  _open() {
    this._state(this.attempt === 0 ? "connecting" : "reconnecting", { attempt: this.attempt });
    let ws;
    try { ws = new this.WS(this.url); } catch { this._retry(); return; }
    this.ws = ws;
    ws.onmessage = (ev) => this._message(ws, ev);
    ws.onclose = (ev) => { if (this.ws === ws) this._closed(ev.code); };
    ws.onerror = () => { /* onclose が続く */ };
  }

  _message(ws, ev) {
    if (this.ws !== ws || typeof ev.data !== "string") return;
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (!msg || typeof msg !== "object") return;
    switch (msg.type) {
      case "hello": ws.send(JSON.stringify({ type: "auth", token: this.token })); break;
      case "auth_ok": this.attempt = 0; this._state("live"); break;
      case "snapshot": if (msg.data && typeof msg.data === "object") this.onSnapshot(msg.seq, msg.data); break;
      default: break;
    }
  }

  _closed(code) {
    this.ws = null;
    if (this.stopped) return;
    if (code === 4401) { this._state("unauthorized"); return; }
    this._retry();
  }

  _retry() {
    const base = BACKOFF_S[Math.min(this.attempt, BACKOFF_S.length - 1)];
    this.attempt += 1;
    const wait = base * (0.8 + 0.4 * this.random());
    this._state("reconnecting", { attempt: this.attempt, wait_s: wait });
    this.timer = this.setTimer(() => { this.timer = null; if (!this.stopped) this._open(); }, wait * 1000);
  }
}
