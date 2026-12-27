/**
 * Lightweight fetch wrapper handling AS login, TGS service ticket exchange,
 * and fresh authenticator headers for protected HISN API endpoints.
 */
(function (global) {
  "use strict";

  const SESSION_KEY = "hisn_session";

  function generateNonceB64Url(byteLen = 24) {
    const buf = new Uint8Array(byteLen);
    crypto.getRandomValues(buf);
    let binary = "";
    for (let i = 0; i < buf.length; i += 1) {
      binary += String.fromCharCode(buf[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function utcIsoNow() {
    return new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  }

  function getSession() {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return null;
    }
  }

  function setSession(data) {
    sessionStorage.setItem(SESSION_KEY, JSON.stringify(data));
  }

  function clearSession() {
    sessionStorage.removeItem(SESSION_KEY);
  }

  async function parseResponse(resp) {
    const text = await resp.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : null;
    } catch {
      json = null;
    }
    if (!resp.ok) {
      const msg = (json && (json.detail || json.reason)) || `HTTP ${resp.status}`;
      const err = new Error(msg);
      err.status = resp.status;
      err.payload = json;
      throw err;
    }
    return json;
  }

  async function loginAndAcquireTickets(username, password) {
    const loginResp = await fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const tgt = await parseResponse(loginResp);

    const stResp = await fetch("/auth/ticket", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tgt_token: tgt.tgt_token,
        service_name: "hisn-tx-gateway",
        authenticator_timestamp: utcIsoNow(),
        authenticator_nonce: generateNonceB64Url(),
      }),
    });
    const st = await parseResponse(stResp);

    const session = {
      user_id: tgt.user_id,
      username,
      role: tgt.role,
      tgt_token: tgt.tgt_token,
      service_token: st.service_token,
      service_expires_at: st.expires_at,
    };
    setSession(session);
    return session;
  }

  async function apiFetch(path, options = {}) {
    const session = getSession();
    if (!session || !session.service_token) {
      const err = new Error("Not authenticated. Please sign in.");
      err.status = 401;
      throw err;
    }

    const headers = Object.assign({}, options.headers || {}, {
      "X-Service-Ticket": session.service_token,
      "X-Authenticator-Timestamp": utcIsoNow(),
      "X-Authenticator-Nonce": generateNonceB64Url(),
    });
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }

    const resp = await fetch(path, {
      method: options.method || "GET",
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    if (resp.status === 401) {
      clearSession();
    }
    return parseResponse(resp);
  }

  global.HISNApi = {
    apiFetch,
    clearSession,
    getSession,
    loginAndAcquireTickets,
  };
})(window);
