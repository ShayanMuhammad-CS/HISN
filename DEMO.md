# HISN — Classroom Demonstration Guide

This guide walks through setting up and demonstrating **HISN (Simulated Banking Security Gateway)** locally using **SQLite** (no internet or MySQL required; Bootstrap 5 CSS is bundled locally in `app/static/css/bootstrap.min.css`).

> **Academic Prototype Notice:** All users, passwords, accounts, balances, keys, tickets, and transactions below are **synthetic demo-only data**. Do not reuse these passwords anywhere outside this classroom demonstration.

---

## 1. Synthetic Demo Users & Credentials

| Full Name | Username | Email | Role | Demo-Only Password | Account Number | Starting Balance |
| --- | --- | --- | --- | --- | --- | --- |
| Ahmed Khan | `ahmed` | `ahmed@hisn.demo` | `CUSTOMER` | `HisnDemo@Ahmed2026!` | `PK00HISN00010001` | `PKR 50,000.00` |
| Ayesha Malik | `ayesha` | `ayesha@hisn.demo` | `CUSTOMER` | `HisnDemo@Ayesha2026!` | `PK00HISN00010002` | `PKR 25,000.00` |
| Bilal Ahmed | `bilal` | `bilal@hisn.demo` | `CUSTOMER` | `HisnDemo@Bilal2026!` | `PK00HISN00010003` | `PKR 10,000.00` |
| Usman Siddiqui | `usman` | `usman@hisn.demo` | `BANK_OFFICER` | `HisnDemo@Usman2026!` | — | — |
| Fatima Shah | `fatima` | `fatima@hisn.demo` | `SECURITY_ADMIN` | `HisnDemo@Fatima2026!` | — | — |

Passwords are hashed with **Argon2id** (`argon2-cffi`) before insertion; plaintext passwords are never stored in the database.

---

## 2. Environment Setup (Windows PowerShell)

From `B:\Antigravity\workspace\HISN`:

```powershell
# 1. Confirm dependencies are synced in .venv
uv sync --extra dev --no-install-project

# 2. Generate two DISTINCT 32-byte unpadded Base64URL ticket keys
.\.venv\Scripts\python.exe -c "import base64, secrets; print('AS_TICKET_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()); print('SERVICE_TICKET_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())"

# 3. Set environment variables for SQLite demo mode
$env:ENVIRONMENT = "development"
$env:DATABASE_URL = "sqlite+pysqlite:///./hisn_demo.sqlite"
$env:AS_TICKET_KEY = "<paste-first-43-char-key>"
$env:SERVICE_TICKET_KEY = "<paste-second-43-char-key>"
```

*(Optionally store these values in a local `.env` file, which is ignored by Git.)*

---

## 3. Database Initialization & Demo Seeding

```powershell
# Apply initial 9-table Alembic migration (includes singleton audit_chain_head row)
.\.venv\Scripts\alembic.exe upgrade head

# Seed the 5 demo users and 3 PKR accounts (safe to run repeatedly)
.\.venv\Scripts\python.exe -m scripts.seed_demo
```

Re-running `python -m scripts.seed_demo` prints `existing` for already-created records and never resets passwords or account balances.

---

## 4. Start the Application

```powershell
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

Open **`http://127.0.0.1:8000/login`** in Chrome or Edge.

> **Important browser note:** Customer RSA-2048 private keys are stored as **non-extractable Web Crypto `CryptoKey` objects in browser `IndexedDB`**. Use the same browser origin (`http://127.0.0.1:8000`) during the demo. For separate customer sessions simultaneously, use different browser profiles so each customer keeps an independent `IndexedDB` store.

---

## 5. Classroom Presentation Walkthrough (7 Scenarios)

### Scenario 1 — Ahmed sends money to Ayesha (Valid End-to-End)
1. Sign in as **`ahmed`** (`HisnDemo@Ahmed2026!`) → redirected to `/customer`.
2. Click **Generate & Register** to generate a non-extractable RSA-2048 key pair in `IndexedDB` and register only the SPKI public key on the server.
3. Under **Create Draft Transfer**, select Ahmed's account (`#1`), enter Recipient Account ID **`2`** (`PK00HISN00010002` — Ayesha), Amount **`5000.00`**, and click **Create Draft**.
4. In **Your Transactions**, click **Approve & Sign** (requests a one-time challenge, signs canonical UTF-8 JSON with Web Crypto `RSA-PSS`/`SHA-256`/`saltLength=32`, submits signature → status becomes `APPROVED`).
5. Sign out, sign in as **`usman`** (`BANK_OFFICER`, `HisnDemo@Usman2026!`) → `/officer`.
6. Click **Execute** on Ahmed's transaction → server verifies ticket, role, expiry, active key, consumed challenge, canonical SHA-256 digest, RSA-PSS signature, and balance atomically.
7. Confirm balances: Ahmed `45000.00 PKR`, Ayesha `30000.00 PKR`, state `EXECUTED`.

### Scenario 2 — Ayesha sends money to Bilal (Valid End-to-End)
1. Sign in as **`ayesha`** (separate browser profile so Ahmed's `IndexedDB` key stays separate), register Ayesha's RSA-2048 public key.
2. Create a draft transfer from `#2` to Recipient Account ID **`3`** (`PK00HISN00010003` — Bilal) for **`2500.00`**, then click **Approve & Sign**.
3. Sign in as **`usman`**, click **Execute**.
4. Confirm balances: Ayesha `27500.00 PKR`, Bilal `12500.00 PKR`, state `EXECUTED`.

### Scenario 3 — Invalid Digital Signature Rejected
1. As **`ahmed`**, create a new `DRAFT` transfer and request a challenge via Swagger UI (`http://127.0.0.1:8000/docs`) or `POST /api/transactions/{id}/challenge`.
2. Call `POST /api/transactions/{id}/approve` with the real `challenge_id` and `key_id`, but alter `signature_b64` (e.g., change one character).
3. Observe HTTP **`409 Conflict`** (`Invalid RSA-PSS transaction approval signature.`). Transaction remains `DRAFT`; balances do not change.

### Scenario 4 — Challenge Replay Prevented
1. Take the `challenge_id` already consumed in Scenario 1 (or approve a new draft and capture its `challenge_id`).
2. Create another `DRAFT` transfer and submit `POST /api/transactions/{new_tx_id}/approve` reusing the previously consumed `challenge_id`.
3. Observe HTTP **`409 Conflict`** (`Challenge is invalid, expired, or already consumed.`). Challenge reuse is blocked atomically by the conditional `UPDATE`.

### Scenario 5 — Security Admin Revokes a Public Key
1. As **`ahmed`**, create and **Approve & Sign** a transfer (leave it in `APPROVED` state — do **not** execute yet).
2. Sign in as **`fatima`** (`SECURITY_ADMIN`, `HisnDemo@Fatima2026!`) → `/admin`.
3. In **Registered Customer Public Keys**, click **Revoke** on Ahmed's active key and enter a reason (e.g., `Suspected device compromise`).
4. Confirm the UI reports that the key is `REVOKED` and that pending `APPROVED` transaction(s) were automatically blocked (`REJECTED`).
5. Sign in as **`usman`** → confirm the revoked-key transfer is `REJECTED` and cannot be executed.

### Scenario 6 — Bank Officer Executes an Approved Transaction
1. Highlight the separation of duties shown in Scenarios 1–2: customers approve/sign, **only** `BANK_OFFICER` (`usman`) can execute (`403 Forbidden` if a customer calls `POST /api/transactions/{id}/execute`).
2. Confirm that executing an already-`EXECUTED` transaction returns `409 Conflict` with zero double-debit.

### Scenario 7 — Audit Chain Verification & Tamper Detection
1. Sign in as **`fatima`** → `/admin` and click **Verify Hash Chain**.
2. Observe green banner: `VALID: Verified N entries up to sequence #N.`
3. *(Optional live tamper demo on SQLite copy)* Modify one row in `audit_logs` directly:
   ```powershell
   .\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('hisn_demo.sqlite'); c.execute(\"UPDATE audit_logs SET event_data_json='{\\\"tampered\\\":true}' WHERE sequence_no=2\"); c.commit(); c.close()"
   ```
4. Click **Verify Hash Chain** again → observe red banner: **`TAMPERED at #2: Hash mismatch at sequence_no 2.`**
5. *(Tip: back up `hisn_demo.sqlite` before modifying it so you can restore the clean demo state afterward.)*

---

## 6. Known Limitations
- Synthetic PKR data only; no real banking integration or external KDC federation.
- Simplified educational Kerberos-style tickets (not full RFC 4120).
- Local hash chain has no external checkpoint anchor (a DB superuser could rewrite the full chain from genesis).
- Non-extractable `IndexedDB` keys stay bound to the browser profile/origin where they were generated.
- To run on **MySQL 8.4** instead of SQLite (optional; **live MySQL execution has not been verified** — only offline Alembic SQL generation is tested), point `DATABASE_URL` to `mysql+pymysql://<user>:<pass>@127.0.0.1:3306/hisn_dev` and run the same `alembic upgrade head` and `python -m scripts.seed_demo` commands.
