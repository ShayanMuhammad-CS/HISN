/**
 * Page controller for HISN Login, Customer, Bank Officer, and Security Admin views.
 * Plain DOM updates, no frameworks, no animations.
 */
(function (global) {
  "use strict";

  const ROLE_HOME = {
    CUSTOMER: "/customer",
    BANK_OFFICER: "/officer",
    SECURITY_ADMIN: "/admin",
  };

  function el(id) {
    return document.getElementById(id);
  }

  function iconHtml(iconId) {
    return `<svg class="hisn-icon hisn-icon-sm" aria-hidden="true"><use href="#${iconId}"/></svg>`;
  }

  function showAlert(id, message, level = "danger") {
    const node = el(id);
    if (!node) return;
    node.className = `alert alert-${level} py-2 px-3 small`;
    node.textContent = message;
    node.classList.remove("d-none");
  }

  function hideAlert(id) {
    const node = el(id);
    if (node) node.classList.add("d-none");
  }

  function statusBadge(value) {
    const span = document.createElement("span");
    const key = String(value || "").toLowerCase();
    span.className = `hisn-status hisn-status-${key}`;
    span.textContent = value;
    return span;
  }

  function textCell(value, className = "", title = "") {
    const td = document.createElement("td");
    if (className) td.className = className;
    if (title) td.title = String(title);
    td.textContent = value === null || value === undefined || value === "" ? "-" : String(value);
    return td;
  }

  function badgeCell(value) {
    const td = document.createElement("td");
    td.appendChild(statusBadge(value));
    return td;
  }

  function formatUtc(iso) {
    if (!iso) return "-";
    return String(iso).replace("T", " ").replace(/\.\d+/, "").replace("+00:00", "Z");
  }

  function populateHeader(session) {
    const userLabel = el("hisn-user-label");
    if (userLabel && session) {
      userLabel.textContent = `${session.username} (${session.role})`;
    }
    const logoutBtn = el("hisn-logout-btn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", () => {
        global.HISNApi.clearSession();
        window.location.href = "/login";
      });
    }
  }

  function requirePageRole(expectedRole) {
    const session = global.HISNApi.getSession();
    if (!session) {
      window.location.href = "/login";
      return null;
    }
    if (expectedRole && session.role !== expectedRole) {
      window.location.href = ROLE_HOME[session.role] || "/login";
      return null;
    }
    populateHeader(session);
    return session;
  }

  // ---- LOGIN PAGE ----
  function initLoginPage() {
    const form = el("login-form");
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      hideAlert("login-alert");
      const username = el("username").value.trim();
      const password = el("password").value;
      try {
        const session = await global.HISNApi.loginAndAcquireTickets(username, password);
        window.location.href = ROLE_HOME[session.role] || "/login";
      } catch (err) {
        showAlert("login-alert", err.message || "Sign-in failed.");
      }
    });
  }

  // ---- CUSTOMER DASHBOARD ----
  async function initCustomerPage() {
    const session = requirePageRole("CUSTOMER");
    if (!session) return;

    let activeKeyId = null;

    async function loadAccounts() {
      const accounts = await global.HISNApi.apiFetch("/api/accounts");
      const tbody = el("customer-accounts-body");
      const senderSelect = el("sender-account-id");
      tbody.innerHTML = "";
      senderSelect.innerHTML = "";

      for (const acct of accounts) {
        const tr = document.createElement("tr");
        tr.append(
          textCell(acct.id),
          textCell(acct.account_number, "hisn-mono"),
          textCell(acct.currency),
          textCell(acct.balance, "hisn-num hisn-mono"),
          badgeCell(acct.status)
        );
        tbody.appendChild(tr);

        const opt = document.createElement("option");
        opt.value = acct.id;
        opt.textContent = `#${acct.id} — ${acct.account_number} (PKR ${acct.balance})`;
        senderSelect.appendChild(opt);
      }
    }

    async function loadKeys() {
      const keys = await global.HISNApi.apiFetch("/api/keys");
      const tbody = el("customer-keys-body");
      tbody.innerHTML = "";
      activeKeyId = null;

      for (const k of keys) {
        if (k.status === "ACTIVE") activeKeyId = k.id;
        const tr = document.createElement("tr");
        tr.append(
          textCell(k.id),
          textCell(`${String(k.fingerprint_sha256).slice(0, 24)}...`, "hisn-mono"),
          textCell(k.modulus_bits),
          badgeCell(k.status),
          textCell(formatUtc(k.created_at), "hisn-mono")
        );
        tbody.appendChild(tr);
      }

      const localInfo = await global.HISNSigning.getLocalKeyInfo(session.user_id);
      const localStatus = el("local-key-status");
      if (localInfo && activeKeyId) {
        localStatus.textContent = `Local private key present in IndexedDB (Active server key #${activeKeyId}).`;
      } else if (localInfo) {
        localStatus.textContent = "Local key present in IndexedDB, but no ACTIVE server key is registered.";
      } else {
        localStatus.textContent = "No local signing key in this browser profile yet.";
      }
    }

    async function loadTransactions() {
      const txs = await global.HISNApi.apiFetch("/api/transactions");
      const tbody = el("customer-tx-body");
      tbody.innerHTML = "";

      for (const tx of txs) {
        const tr = document.createElement("tr");
        const shortId = `${String(tx.id).slice(0, 8)}...`;
        const actionTd = document.createElement("td");
        if (tx.state === "DRAFT") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-sm btn-primary";
          btn.innerHTML = `${iconHtml("icon-signature")}<span>Approve &amp; Sign</span>`;
          btn.addEventListener("click", () => approveTransaction(tx.id));
          actionTd.appendChild(btn);
        } else {
          actionTd.textContent = tx.failure_reason || "-";
          actionTd.className = "small text-muted";
        }
        tr.append(
          textCell(shortId, "hisn-mono", tx.id),
          textCell(`#${tx.sender_account_id}`),
          textCell(`#${tx.recipient_account_id}`),
          textCell(`${tx.amount} ${tx.currency}`, "hisn-num hisn-mono"),
          badgeCell(tx.state),
          textCell(formatUtc(tx.expires_at), "hisn-mono"),
          actionTd
        );
        tbody.appendChild(tr);
      }
    }

    async function approveTransaction(txId) {
      hideAlert("customer-alert");
      if (!activeKeyId) {
        showAlert("customer-alert", "Register an active signing key before approving transfers.");
        return;
      }
      try {
        const ch = await global.HISNApi.apiFetch(`/api/transactions/${txId}/challenge`, {
          method: "POST",
        });
        const signatureB64 = await global.HISNSigning.signCanonicalPayload(
          session.user_id,
          ch.canonical_payload_json
        );
        await global.HISNApi.apiFetch(`/api/transactions/${txId}/approve`, {
          method: "POST",
          body: {
            challenge_id: ch.challenge_id,
            key_id: activeKeyId,
            signature_b64: signatureB64,
          },
        });
        showAlert("customer-alert", `Transaction ${txId.slice(0, 8)} signed client-side and APPROVED.`, "success");
        await loadTransactions();
      } catch (err) {
        showAlert("customer-alert", err.message || "Approval failed.");
      }
    }

    el("generate-key-btn").addEventListener("click", async () => {
      hideAlert("customer-alert");
      try {
        const { publicKeyPem } = await global.HISNSigning.generateAndStoreCustomerKey(session.user_id);
        await global.HISNApi.apiFetch("/api/keys", {
          method: "POST",
          body: { key_pem: publicKeyPem },
        });
        showAlert(
          "customer-alert",
          "RSA-2048 key pair generated in IndexedDB. Only the public key was sent to the server.",
          "success"
        );
        await loadKeys();
      } catch (err) {
        showAlert("customer-alert", err.message || "Key registration failed.");
      }
    });

    el("create-tx-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      hideAlert("customer-alert");
      try {
        await global.HISNApi.apiFetch("/api/transactions", {
          method: "POST",
          body: {
            sender_account_id: Number(el("sender-account-id").value),
            recipient_account_id: Number(el("recipient-account-id").value),
            amount: el("tx-amount").value.trim(),
          },
        });
        el("tx-amount").value = "";
        showAlert("customer-alert", "Draft transfer created.", "success");
        await loadTransactions();
      } catch (err) {
        showAlert("customer-alert", err.message || "Could not create draft transfer.");
      }
    });

    try {
      await Promise.all([loadAccounts(), loadKeys(), loadTransactions()]);
    } catch (err) {
      showAlert("customer-alert", err.message || "Failed to load dashboard.");
    }
  }

  // ---- BANK OFFICER DASHBOARD ----
  async function initOfficerPage() {
    const session = requirePageRole("BANK_OFFICER");
    if (!session) return;

    async function loadAll() {
      const [accounts, txs, logs] = await Promise.all([
        global.HISNApi.apiFetch("/api/accounts"),
        global.HISNApi.apiFetch("/api/transactions"),
        global.HISNApi.apiFetch("/api/audit?limit=25"),
      ]);

      const acctBody = el("officer-accounts-body");
      acctBody.innerHTML = "";
      for (const a of accounts) {
        const tr = document.createElement("tr");
        tr.append(
          textCell(a.id),
          textCell(a.account_number, "hisn-mono"),
          textCell(`#${a.owner_id}`),
          textCell(`${a.balance} ${a.currency}`, "hisn-num hisn-mono"),
          badgeCell(a.status)
        );
        acctBody.appendChild(tr);
      }

      const txBody = el("officer-tx-body");
      txBody.innerHTML = "";
      for (const tx of txs) {
        const tr = document.createElement("tr");
        const actionTd = document.createElement("td");
        if (tx.state === "APPROVED") {
          const execBtn = document.createElement("button");
          execBtn.type = "button";
          execBtn.className = "btn btn-sm btn-primary me-1";
          execBtn.innerHTML = `${iconHtml("icon-verify")}<span>Execute</span>`;
          execBtn.addEventListener("click", () => handleExecute(tx.id));
          actionTd.appendChild(execBtn);
        }
        if (tx.state === "DRAFT" || tx.state === "APPROVED") {
          const rejBtn = document.createElement("button");
          rejBtn.type = "button";
          rejBtn.className = "btn btn-sm btn-outline-danger";
          rejBtn.innerHTML = `${iconHtml("icon-revoke")}<span>Reject</span>`;
          rejBtn.addEventListener("click", () => handleReject(tx.id));
          actionTd.appendChild(rejBtn);
        } else {
          actionTd.textContent = tx.failure_reason || "-";
          actionTd.className = "small text-muted";
        }
        tr.append(
          textCell(`${String(tx.id).slice(0, 8)}...`, "hisn-mono", tx.id),
          textCell(`#${tx.customer_id}`),
          textCell(`#${tx.sender_account_id} \u2192 #${tx.recipient_account_id}`),
          textCell(`${tx.amount} ${tx.currency}`, "hisn-num hisn-mono"),
          badgeCell(tx.state),
          textCell(formatUtc(tx.expires_at), "hisn-mono"),
          actionTd
        );
        txBody.appendChild(tr);
      }

      renderAuditTable("officer-audit-body", logs);
    }

    async function handleExecute(txId) {
      hideAlert("officer-alert");
      try {
        const res = await global.HISNApi.apiFetch(`/api/transactions/${txId}/execute`, {
          method: "POST",
        });
        showAlert("officer-alert", `Transaction ${txId.slice(0, 8)} verified and EXECUTED.`, "success");
        await loadAll();
        return res;
      } catch (err) {
        showAlert("officer-alert", `Execution blocked: ${err.message}`, "danger");
        await loadAll();
        return null;
      }
    }

    async function handleReject(txId) {
      hideAlert("officer-alert");
      const reason = window.prompt("Enter rejection reason:", "Manual officer review rejection");
      if (!reason) return;
      try {
        await global.HISNApi.apiFetch(`/api/transactions/${txId}/reject`, {
          method: "POST",
          body: { reason },
        });
        showAlert("officer-alert", `Transaction ${txId.slice(0, 8)} marked REJECTED.`, "warning");
        await loadAll();
      } catch (err) {
        showAlert("officer-alert", err.message || "Rejection failed.");
      }
    }

    try {
      await loadAll();
    } catch (err) {
      showAlert("officer-alert", err.message || "Failed to load officer view.");
    }
  }

  // ---- SECURITY ADMIN DASHBOARD ----
  async function initAdminPage() {
    const session = requirePageRole("SECURITY_ADMIN");
    if (!session) return;

    async function loadAll() {
      const [keys, logs] = await Promise.all([
        global.HISNApi.apiFetch("/api/keys"),
        global.HISNApi.apiFetch("/api/audit?limit=50"),
      ]);

      const tbody = el("admin-keys-body");
      tbody.innerHTML = "";
      for (const k of keys) {
        const tr = document.createElement("tr");
        const actionTd = document.createElement("td");
        if (k.status === "ACTIVE") {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-sm btn-outline-danger";
          btn.innerHTML = `${iconHtml("icon-revoke")}<span>Revoke</span>`;
          btn.addEventListener("click", () => handleRevoke(k.id));
          actionTd.appendChild(btn);
        } else {
          actionTd.textContent = "-";
        }
        tr.append(
          textCell(k.id),
          textCell(`#${k.user_id}`),
          textCell(`${String(k.fingerprint_sha256).slice(0, 24)}...`, "hisn-mono"),
          textCell(k.modulus_bits),
          badgeCell(k.status),
          textCell(k.revocation_reason || "-", "small text-muted"),
          actionTd
        );
        tbody.appendChild(tr);
      }

      renderAuditTable("admin-audit-body", logs);
    }

    async function handleRevoke(keyId) {
      hideAlert("admin-alert");
      const reason = window.prompt("Enter revocation reason:", "Administrative key revocation");
      if (!reason) return;
      try {
        const res = await global.HISNApi.apiFetch(`/api/keys/${keyId}/revoke`, {
          method: "POST",
          body: { reason },
        });
        const count = (res.blocked_transaction_ids || []).length;
        showAlert(
          "admin-alert",
          `Key #${keyId} revoked. Blocked ${count} pending APPROVED transaction(s).`,
          "warning"
        );
        await loadAll();
      } catch (err) {
        showAlert("admin-alert", err.message || "Revocation failed.");
      }
    }

    el("verify-audit-btn").addEventListener("click", async () => {
      hideAlert("admin-alert");
      try {
        const res = await global.HISNApi.apiFetch("/api/audit/verify");
        const box = el("audit-verify-result");
        if (res.is_valid) {
          box.className = "alert alert-success py-2 px-3 small mb-0";
          box.textContent = `VALID: Verified ${res.checked_count} entries up to sequence #${res.head_sequence_no}.`;
        } else {
          box.className = "alert alert-danger py-2 px-3 small mb-0";
          box.textContent = `TAMPERED at #${res.first_compromised_sequence_no}: ${res.reason}`;
        }
        box.classList.remove("d-none");
      } catch (err) {
        showAlert("admin-alert", err.message || "Audit verification failed.");
      }
    });

    try {
      await loadAll();
    } catch (err) {
      showAlert("admin-alert", err.message || "Failed to load admin view.");
    }
  }

  function renderAuditTable(tbodyId, logs) {
    const tbody = el(tbodyId);
    if (!tbody) return;
    tbody.innerHTML = "";
    for (const row of logs) {
      const tr = document.createElement("tr");
      const actorText = row.actor_id ? `#${row.actor_id} (${row.actor_role || "-"})` : "-";
      const targetText = row.target_type ? `${row.target_type}: ${row.target_id || "-"}` : "-";
      tr.append(
        textCell(row.sequence_no, "hisn-num"),
        textCell(row.event_type, "hisn-mono"),
        textCell(actorText),
        textCell(targetText),
        badgeCell(row.outcome),
        textCell(`${String(row.entry_hash).slice(0, 14)}...`, "hisn-mono"),
        textCell(formatUtc(row.occurred_at), "hisn-mono")
      );
      tbody.appendChild(tr);
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;
    if (page === "login") initLoginPage();
    if (page === "customer") initCustomerPage();
    if (page === "officer") initOfficerPage();
    if (page === "admin") initAdminPage();
  });
})(window);
