# HISN — System Architecture & Security Design

> **Status:** Implemented (University Semester Project — Milestones 1–7 and hardening passes; see [`README.md`](../README.md) for release status)  
> **Branch:** `main` / `develop` (synchronized)  
> **Authoritative Sources:** [`README.md`](../README.md), [`docs/PROJECT_REQUIREMENTS.md`](PROJECT_REQUIREMENTS.md)  
> **Stack:** Python 3.12+, FastAPI, SQLAlchemy 2.x, Alembic, Pydantic v2, SQLite (demo, `PRAGMA foreign_keys=ON`, `BEGIN IMMEDIATE`) and optional MySQL 8.4 (offline SQL generation tested; live execution unverified), `cryptography`, `argon2-cffi` (Argon2id), Bootstrap 5, Vanilla JavaScript, Pytest, Ruff

---

## 1. System Architecture

HISN follows a clean, layered monolithic architecture appropriate for a university semester project. It keeps security boundaries explicit while avoiding unnecessary distributed-system overhead.

```mermaid
flowchart LR
    Browser["Bootstrap 5 + Vanilla JS\n(Web Crypto API: RSA-PSS)"]
    API["FastAPI Backend\n(app/api + app/schemas)"]
    Services["Domain & Security Services\n(app/services + app/core)"]
    DB[("SQLite (demo) / MySQL 8.4 (optional)\n(SQLAlchemy 2.x + Alembic)")]

    Browser -- "HTTPS (JSON + Service Ticket)\nPublic Key & Signature Only" --> API
    API --> Services
    Services --> DB
```

### Module Responsibilities

| Path | Responsibility |
| --- | --- |
| `app/api/` | FastAPI routers, request parsing, HTTP status codes, authentication/ticket/RBAC dependencies (`auth`, `tickets`, `accounts`, `transactions`, `keys`, `audit`). No direct SQL or business rules. |
| `app/schemas/` | Pydantic v2 request/response models with strict input validation (`Decimal` monetary amounts, enum states, length/format constraints). Rejects unexpected fields (`extra="forbid"`). |
| `app/services/` | Core business and security logic: account/transfer workflows, canonical serialization, transaction state machine, final atomic verification/execution, key-lifecycle management, Kerberos-style AS/TGS ticket service, and hash-chained audit writer/verifier. |
| `app/core/` | Environment-driven configuration (Pydantic Settings), UTC clock helper, Argon2id password hashing (`argon2-cffi`), CSPRNG helpers, AES-256-GCM ticket sealing/unsealing, RSA-PSS/SHA-256 verification wrappers, and centralized security exceptions. |
| `app/models/` | SQLAlchemy 2.x ORM models, constraints, indexes, and enum definitions mapping to MySQL 8 tables. |
| `app/templates/` | Server-rendered Jinja2/HTML templates styled with Bootstrap 5 for Customer, Bank Officer, and Security Administrator views. |
| `app/static/css/` | Bootstrap 5 assets and minimal custom stylesheets. |
| `app/static/js/` | Vanilla JavaScript modules: Web Crypto API RSA-PSS key generation, non-extractable `IndexedDB` key storage, and signing (`signing.js`), canonical JSON serialization mirror (`canonical.js`), and fetch helpers (`api.js`). |
| `migrations/` | Alembic database schema migrations. |
| `scripts/` | Local seed script for synthetic demo users/accounts and audit-chain CLI verifier. |
| `tests/` | Pytest unit, integration, concurrency/TOCTOU, crypto-interop, and attack-simulation tests. |

---

## 2. Database Design (MySQL 8)

All timestamps are stored in UTC (`DATETIME(6)`). Monetary values use fixed-point `DECIMAL(18, 2)` paired with Python `Decimal` — **floating-point types are prohibited** for money.

### Entity Relationship Overview

```mermaid
erDiagram
    users ||--o{ accounts : owns
    users ||--o{ public_keys : registers
    users ||--o{ transactions : initiates
    users ||--o{ auth_tickets : receives
    users ||--o{ audit_logs : acts_in
    accounts ||--o{ transactions : sender_account
    accounts ||--o{ transactions : recipient_account
    transactions ||--o{ approval_challenges : has
    public_keys ||--o{ transactions : verifies_with
    auth_tickets ||--o{ ticket_authenticator_nonces : tracks_nonces
    audit_chain_head ||--o| audit_logs : tracks_latest_head
```

### Proposed Tables

| Table | Key Columns | Constraints & Notes |
| --- | --- | --- |
| `users` | `id` (BIGINT PK), `username` (VARCHAR(64) UNIQUE), `email` (VARCHAR(255) UNIQUE), `password_hash` (VARCHAR(255)), `role` (ENUM: `CUSTOMER`, `BANK_OFFICER`, `SECURITY_ADMIN`), `is_active` (BOOLEAN), `created_at` (DATETIME(6)) | Passwords hashed with **Argon2id** via `argon2-cffi`. `role` enforced server-side only. |
| `accounts` | `id` (BIGINT PK), `account_number` (VARCHAR(32) UNIQUE), `owner_id` (BIGINT FK → `users.id`), `currency` (CHAR(3) DEFAULT `'PKR'`), `balance` (DECIMAL(18,2)), `status` (ENUM: `ACTIVE`, `FROZEN`), `created_at` (DATETIME(6)) | `CHECK (balance >= 0)` and `CHECK (currency = 'PKR')`. Single synthetic currency (`PKR`). Index on `(owner_id, status)`. |
| `public_keys` | `id` (BIGINT PK), `user_id` (BIGINT FK → `users.id`), `key_pem` (TEXT), `fingerprint_sha256` (CHAR(64) UNIQUE), `algorithm` (VARCHAR(32), default `'RSA-PSS-SHA256'`), `modulus_bits` (INT), `status` (ENUM: `ACTIVE`, `REPLACED`, `REVOKED`), `replaced_by_key_id` (BIGINT NULL FK → `public_keys.id`), `created_at`, `revoked_at` (NULL), `revocation_reason` (VARCHAR(255) NULL) | Public keys only — no private key column exists. `CHECK (modulus_bits >= 2048)`. |
| `transactions` | `id` (CHAR(36) PK UUID), `customer_id` (BIGINT FK → `users.id`), `sender_account_id` (BIGINT FK → `accounts.id`), `recipient_account_id` (BIGINT FK → `accounts.id`), `amount` (DECIMAL(18,2)), `currency` (CHAR(3) DEFAULT `'PKR'`), `state` (ENUM: `DRAFT`, `APPROVED`, `EXECUTED`, `REJECTED`, `EXPIRED`), `expires_at` (DATETIME(6)), `challenge_id` (CHAR(36) NULL UNIQUE FK → `approval_challenges.id`), `signing_key_id` (BIGINT NULL FK → `public_keys.id`), `canonical_payload` (TEXT NULL), `payload_sha256` (CHAR(64) NULL), `signature_b64` (TEXT NULL), `approved_at` (NULL), `executed_at` (NULL), `executed_by_id` (BIGINT NULL FK → `users.id`), `failure_reason` (VARCHAR(255) NULL), `created_at`, `updated_at` | `CHECK (amount > 0)`, `CHECK (currency = 'PKR')`, `CHECK (sender_account_id <> recipient_account_id)`. Default `expires_at = created_at + 30 min`. Index on `(state, expires_at)` and `(customer_id, created_at)`. |
| `approval_challenges` | `id` (CHAR(36) PK UUID), `transaction_id` (CHAR(36) FK → `transactions.id`), `customer_id` (BIGINT FK → `users.id`), `nonce_b64` (VARCHAR(64) UNIQUE), `expires_at` (DATETIME(6)), `consumed_at` (DATETIME(6) NULL), `created_at` (DATETIME(6)) | One-time CSPRNG nonce (256 bits). Default TTL: **5 minutes**. `UNIQUE(nonce_b64)` prevents replay at the DB layer. |
| `auth_tickets` | `jti` (CHAR(36) PK UUID), `user_id` (BIGINT FK → `users.id`), `ticket_type` (ENUM: `TGT`, `SERVICE`), `service_name` (VARCHAR(64) NULL), `parent_tgt_jti` (CHAR(36) NULL FK → `auth_tickets.jti`), `session_key_hash` (CHAR(64)), `issued_at`, `expires_at`, `revoked_at` (NULL) | Tracks active/revoked/expired tickets (default TTL: TGT **8 hours**, Service Ticket **15 minutes**). Raw session keys are not stored in plaintext in the DB (sealed inside AES-GCM ticket token). |
| `ticket_authenticator_nonces` | `id` (BIGINT PK AUTO_INCREMENT), `ticket_jti` (CHAR(36) FK → `auth_tickets.jti`), `nonce_b64` (VARCHAR(64)), `expires_at` (DATETIME(6)), `created_at` (DATETIME(6)) | `UNIQUE(ticket_jti, nonce_b64)` prevents replay of captured ticket authenticators within the ticket TTL/±60 s skew window; expired rows can be pruned periodically. |
| `audit_chain_head` | `id` (TINYINT PK, `CHECK (id = 1)`), `last_sequence_no` (BIGINT NOT NULL DEFAULT 0), `last_entry_hash` (CHAR(64) NOT NULL, genesis `'0'*64`), `updated_at` (DATETIME(6)) | Dedicated single-row lock table used with `SELECT ... FOR UPDATE` to serialize `audit_logs` appends and prevent hash-chain forks under concurrency. |
| `audit_logs` | `sequence_no` (BIGINT PK), `event_id` (CHAR(36) UNIQUE), `event_type` (VARCHAR(64)), `actor_id` (BIGINT NULL FK → `users.id`), `actor_role` (VARCHAR(32) NULL), `target_type` (VARCHAR(32) NULL), `target_id` (VARCHAR(64) NULL), `outcome` (ENUM: `SUCCESS`, `DENIED`, `FAILED`), `event_data_json` (TEXT), `occurred_at` (DATETIME(6)), `prev_hash` (CHAR(64)), `entry_hash` (CHAR(64) UNIQUE) | Append-only by application policy and DB grants (`INSERT` and `SELECT` only for app user). `sequence_no` assigned sequentially under the `audit_chain_head` lock so gaps never occur from rolled-back transactions. |

> **Note:** The prototype uses a single synthetic currency, **`PKR`**, enforced via `CHECK (currency = 'PKR')` on both `accounts` and `transactions` as well as Pydantic/service validation.

---

## 3. Transaction Lifecycle

```mermaid
stateDiagram-v2
    [*] --> DRAFT: Customer creates transfer
    DRAFT --> APPROVED: Customer submits valid RSA-PSS signature\n+ unconsumed challenge
    DRAFT --> EXPIRED: Server detects expires_at passed
    DRAFT --> REJECTED: Customer cancels or Bank Officer rejects
    APPROVED --> EXECUTED: Bank Officer triggers final atomic verification\n(all checks pass)
    APPROVED --> EXPIRED: Server detects expires_at passed
    APPROVED --> REJECTED: Verification fails (tamper, revoked key,\ninsufficient balance, or Officer rejection)
    EXECUTED --> [*]
    REJECTED --> [*]
    EXPIRED --> [*]
```

### Transition Rules & Authorization

| From | To | Triggered By | Enforcement Mechanism |
| --- | --- | --- | --- |
| `(none)` | `DRAFT` | `CUSTOMER` (must own sender account) | Server sets `state = 'DRAFT'`, ignores any client-supplied state. |
| `DRAFT` | `APPROVED` | `CUSTOMER` (owner only) | Conditional `UPDATE ... WHERE id=? AND state='DRAFT' AND expires_at > NOW()` after challenge consumption and RSA-PSS verification. |
| `APPROVED` | `EXECUTED` | `BANK_OFFICER` | Single DB transaction with `SELECT ... FOR UPDATE` on transaction and ordered account rows; all checks must pass atomically. |
| `DRAFT` / `APPROVED` | `REJECTED` | `BANK_OFFICER` (or server on verification failure) | Conditional update on non-terminal state; terminal state cannot be reverted. |
| `DRAFT` / `APPROVED` | `EXPIRED` | Server clock check (on access/verification) | Conditional update when `NOW() >= expires_at`; balances untouched. |

Clients can **never** submit a target `state` field. Terminal states (`EXECUTED`, `REJECTED`, `EXPIRED`) reject all further mutations with HTTP `409 Conflict`.

---

## 4. Cryptographic Approval Flow

All cryptographic primitives use standard, well-vetted libraries — **no custom algorithms**:
- **Browser (Client):** Web Crypto API (`window.crypto.subtle`)
- **Server:** Python `cryptography` (`hazmat.primitives.asymmetric.padding.PSS` + `hashes.SHA256`)

### Key Custody Invariant
The customer's RSA private key (minimum **2048-bit**) is generated via the Web Crypto API with `extractable: false` and stored as a **non-extractable `CryptoKey` inside the browser's `IndexedDB`**. Only the exported public key (SPKI PEM) is transmitted to the HISN server for registration. The private key is **never** exported, uploaded, transmitted, or stored by the server.

### Deterministic Canonical Transaction Payload

Both client and server construct the exact same UTF-8 canonical JSON string with sorted keys, no extra whitespace (`separators=(",", ":")`), fixed 2-decimal string amounts, and UTC ISO-8601 `Z` timestamps:

```json
{"amount":"250.00","challenge":"<base64url-nonce>","currency":"PKR","customer_id":101,"expires_at":"2026-12-23T15:00:00Z","recipient_account_id":204,"sender_account_id":102,"transaction_id":"550e8400-e29b-41d4-a716-446655440000","version":1}
```

Every required binding field is included inside the signed payload:
- `version` (schema version for canonical format)
- `transaction_id`
- `customer_id`
- `sender_account_id`
- `recipient_account_id`
- `amount` (exact fixed-point string, never float)
- `currency`
- `challenge` (one-time CSPRNG nonce)
- `expires_at` (UTC timestamp)

### Signing & Verification Parameters (Interop Contract)

| Parameter | Client (Web Crypto API) | Server (`cryptography`) |
| --- | --- | --- |
| Algorithm | `RSA-PSS` | `padding.PSS(...)` |
| Hash / MGF | `SHA-256` (MGF1-SHA-256) | `hashes.SHA256()`, `MGF1(hashes.SHA256())` |
| Salt length | `saltLength: 32` | `salt_length=32` |
| Key size | ≥ 2048-bit RSA | Enforced at registration (`modulus_bits >= 2048`) |
| Encoding | Base64url signature over UTF-8 canonical JSON | Decoded raw bytes verified directly against canonical JSON |

### Approval Sequence

1. Customer requests approval challenge for a `DRAFT` transaction they own.
2. Server generates a 256-bit CSPRNG nonce, saves it in `approval_challenges` with a **5-minute** `expires_at` (never exceeding the transaction's 30-minute `expires_at`), and returns the canonical payload fields.
3. Browser serializes the canonical payload identically, signs it with the customer's client-side RSA private key (`RSA-PSS` / `SHA-256` / `saltLength=32`), and sends `{ signature_b64, key_id, challenge_id }` (never the private key or a client-trusted copy of amount/recipient).
4. Server rebuilds the canonical payload from authoritative database fields, checks challenge validity/expiry, checks `public_keys` ownership and `ACTIVE` status, verifies the RSA-PSS signature, atomically marks the challenge consumed, stores the signature/digest/key reference, and moves the transaction to `APPROVED`.

---

## 5. Replay & TOCTOU Protection

1. **One-Time Challenge Consumption:** `approval_challenges.nonce_b64` has a `UNIQUE` constraint. Consumption uses an atomic conditional update inside a DB transaction:
   ```sql
   UPDATE approval_challenges
   SET consumed_at = :now
   WHERE id = :challenge_id
     AND transaction_id = :tx_id
     AND customer_id = :customer_id
     AND consumed_at IS NULL
     AND expires_at > :now;
   ```
   If `rowcount != 1`, the approval is rejected immediately as a replay or expired challenge.

2. **Server-Side Expiry Checks:** All time checks use server UTC time. Any `DRAFT` or `APPROVED` transaction with `now >= expires_at` is transitioned to `EXPIRED` and rejected.

3. **Authoritative Final Verification & Atomic Execution (TOCTOU Defense):**
   When a `Bank Officer` triggers execution, the server runs **one atomic MySQL transaction**:
   1. `SELECT ... FROM transactions WHERE id = :tx_id FOR UPDATE`
   2. Verify `state == 'APPROVED'` (reject if already `EXECUTED`, `REJECTED`, or `EXPIRED`).
   3. Verify `now < expires_at` (otherwise set `EXPIRED`, commit audit event, abort).
   4. Load `public_keys` row for `signing_key_id`; confirm ownership and `status == 'ACTIVE'`. If the key has been **revoked**, execution is blocked, the transaction transitions to `REJECTED`, an audit event is recorded, and **fresh approval on a new transaction signed with an active key is required**.
   5. Reconstruct the canonical JSON payload **from the locked database row** (never from request parameters) and recompute `SHA-256`.
   6. Confirm recomputed digest equals stored `payload_sha256` and re-verify the RSA-PSS signature with `key_pem`.
   7. Lock both account rows in **ascending `account.id` order** (`SELECT ... FOR UPDATE`) to prevent deadlocks.
   8. Confirm both accounts are `ACTIVE`, currencies match, and `sender.balance >= tx.amount`.
   9. Debit sender and credit recipient using `Decimal` arithmetic (`CHECK (balance >= 0)` acts as DB safety net).
   10. Transition `state = 'EXECUTED'`, set `executed_at` and `executed_by_id`.
   11. Append hash-chained `audit_logs` record.
   12. Commit transaction. On expected verification failures (expired, tampered, revoked key, insufficient balance), persist the terminal `EXPIRED`/`REJECTED` transition and audit record with **no balance change**, then return the error response. On unexpected DB/internal errors, roll back the entire transaction cleanly.

---

## 6. Simplified Kerberos-Style Authentication

> **Important Scope Note:** This is a **simplified, educational ticket-based authentication flow** designed for a university semester project. It is **not** a complete RFC 4120 Kerberos implementation (no external KDC realm federation, no PAC authorization extensions, no ASN.1 DER wire encoding).

```mermaid
sequenceDiagram
    participant C as Browser Client
    participant AS as AS (/auth/login)
    participant TGS as TGS (/auth/ticket)
    participant GW as Gateway API (/api/*)

    C->>AS: Username + password
    AS-->>C: Encrypted TGT (AES-256-GCM) + client-scoped session metadata
    C->>TGS: Present TGT + requested service ("hisn-tx-gateway") + fresh timestamp/nonce
    TGS-->>C: Encrypted Service Ticket (AES-256-GCM, short TTL)
    C->>GW: API request + Service Ticket + fresh authenticator (timestamp + nonce)
    GW-->>C: Authorized response (if ticket valid, unexpired, unrevoked, role permitted)
```

### Default Security Lifetimes (Server UTC Authoritative)

| Parameter | Default Lifetime | Enforcement |
| --- | --- | --- |
| **TGT (Ticket-Granting Ticket)** | **8 hours** | Server UTC `expires_at` in `auth_tickets` and sealed token |
| **Service Ticket** | **15 minutes** | Server UTC `expires_at` in `auth_tickets` and sealed token |
| **Approval Challenge** | **5 minutes** | Server UTC `expires_at` in `approval_challenges` (one-time) |
| **Transaction Expiry** | **30 minutes** | Server UTC `expires_at` in `transactions` (signed in payload) |
| **Authenticator Clock Skew Tolerance** | **±60 seconds** | Checked against server UTC clock during TGS and Gateway ticket validation |

### Ticket Components & Protection

- **AS (Authentication Service):** Verifies username and **Argon2id** password hash (`argon2-cffi`), checks `users.is_active`, generates a random 256-bit session key and `jti`, records metadata in `auth_tickets` (8-hour TTL), and seals the TGT payload with **AES-256-GCM** using the server-held AS key (loaded from environment config).
- **TGS (Ticket-Granting Service):** Unseals and authenticates the TGT, checks expiry/revocation in `auth_tickets`, verifies authenticator freshness (within **±60 seconds** of server UTC) and nonce uniqueness, and issues a short-lived **Service Ticket** (15-minute TTL) sealed with **AES-256-GCM** using the service key.
- **AES-256-GCM Sealing:** Each ticket encryption uses a unique 96-bit CSPRNG nonce (`iv`), authenticates header/ticket metadata via Additional Authenticated Data (AAD), and rejects any bit modification before payload parsing.
- **Replay Protection:** Both `jti` lookup (active/unrevoked) in `auth_tickets` and `UNIQUE(ticket_jti, nonce_b64)` tracking in `ticket_authenticator_nonces` prevent stolen-ticket replay and expired-ticket reuse.
- **Key Rotation (Config):** Ticket encryption keys are loaded from environment variables with a `kid` (key ID) header so old keys can be phased out cleanly.

### Service Authentication vs. Transaction Approval

| Property | Kerberos-Style Service Ticket | RSA-PSS Transaction Signature |
| --- | --- | --- |
| **Question answered** | *"Is this caller currently authenticated and authorized to access the gateway API?"* | *"Did this customer explicitly consent to these exact transfer details?"* |
| **Key holder** | Server-issued symmetric session ticket (sealed with AES-256-GCM) | Customer-only RSA private key (never leaves client) |
| **Lifetime** | Short-lived session/request window | Bound to one transaction, one nonce, and `expires_at` |
| **Impact of compromise** | Attacker can invoke permitted endpoints, **cannot** forge a customer approval signature | Cannot be forged without the customer's client-side private key |

---

## 7. Key Lifecycle (Public Keys Only)

| Stage | Actor | Action & Controls |
| --- | --- | --- |
| **Generation** | `CUSTOMER` (client-side) | Browser Web Crypto API generates a **non-extractable** RSA key pair (`extractable: false`, `modulusLength >= 2048`, `RSA-PSS`, `SHA-256`) and stores the private `CryptoKey` in `IndexedDB`. Only the SPKI PEM public key is exported for registration. |
| **Registration** | `CUSTOMER` / `SECURITY_ADMIN` | Server validates key format (RSA SPKI PEM), enforces `modulus_bits >= 2048`, computes `fingerprint_sha256`, stores public key in `public_keys` with `status = 'ACTIVE'`, and logs audit event. |
| **Replacement** | `SECURITY_ADMIN` (via key-management module) | Registers the customer's new public key, transitions the prior key to `REPLACED` (linking `replaced_by_key_id`), and logs audit event. |
| **Revocation** | `SECURITY_ADMIN` (via key-management module) | Sets `status = 'REVOKED'`, `revoked_at`, and `revocation_reason`. Immediately blocks new approvals **and blocks execution of every pending `APPROVED` transaction signed with that key** (transitioning them to `REJECTED` upon verification attempt or revocation sweep). Fresh approval on a new transaction using an active key is required. |
| **Private-Key Custody** | `CUSTOMER` (browser `IndexedDB`) | Non-extractable `CryptoKey` retained in `IndexedDB`; never exported, uploaded, logged, emailed, or persisted on the HISN server. |

---

## 8. Audit Integrity (SHA-256 Hash Chaining)

Every security-relevant event (login, ticket issuance, approval, verification failure, state change, execution, key lifecycle change) appends one row to `audit_logs`.

### Hash Chain Formula

- Genesis anchor (`sequence_no = 1`): `prev_hash = "0" * 64` (64 hex zeros).
- Canonical event string: sorted-key UTF-8 JSON containing `sequence_no`, `event_id`, `event_type`, `actor_id`, `actor_role`, `target_type`, `target_id`, `outcome`, `event_data_json`, and `occurred_at`.
- Chain hash:
  ```text
  entry_hash = SHA-256(prev_hash + "|" + canonical_event_string)
  ```

### Serialization & Tamper Detection

- **Serialized Appends via `audit_chain_head`:** Inside the DB transaction, every audit writer executes `SELECT last_sequence_no, last_entry_hash FROM audit_chain_head WHERE id = 1 FOR UPDATE`. It assigns `sequence_no = last_sequence_no + 1`, sets `prev_hash = last_entry_hash`, computes `entry_hash`, inserts the `audit_logs` row, and updates `audit_chain_head` before committing. Because `sequence_no` is incremented under the single-row lock (rather than `AUTO_INCREMENT`), rolled-back transactions do not leave sequence gaps, and concurrent writers never fork the chain.
- **Verification Routine:** `audit_service.verify_chain()` reads entries ordered by `sequence_no ASC`, verifies:
  1. Strict `1..N` sequence continuity with no missing sequence numbers (deletion detection).
  2. `row.prev_hash` matches prior row's `entry_hash` (reordering/insertion detection), starting from `"0" * 64`.
  3. Recomputed `SHA-256` equals `row.entry_hash` (field modification detection).
  4. Final row matches `audit_chain_head.last_sequence_no` and `audit_chain_head.last_entry_hash`.
- If any check fails, verification halts and reports the exact first compromised `sequence_no`.
- **Database Permissions:** The runtime MySQL account is granted `INSERT` and `SELECT` only on `audit_logs` (no `UPDATE` or `DELETE`), and `SELECT`/`UPDATE` only on `audit_chain_head`.

> **Local Hash-Chain Limitations (No External Anchor):** This prototype intentionally does **not** implement an external audit checkpoint anchor (such as remote WORM storage or a third-party timestamping service). As a result:
> - It reliably detects accidental edits, unauthorized application-layer tampering, or partial row modifications/deletions by anyone without full DB admin privileges.
> - A compromised MySQL superuser (who can alter both `audit_logs` and `audit_chain_head`) could rewrite or truncate the entire hash chain from genesis without detection.
> - Full database loss would also destroy the audit trail unless backed up externally.

---

## 9. Security Testing Strategy (Pytest)

| # | Attack / Risk Scenario | Primary Controls Verified | Test Type | Expected Result |
| --- | --- | --- | --- | --- |
| 1 | **Payload Tampering (Amount/Recipient)** | Canonical JSON + SHA-256 + RSA-PSS verification at execution | Integration | Signature mismatch detected; state → `REJECTED`; zero balance change; audit alert logged. |
| 2 | **Replay Attack (Challenge/Tx Reuse)** | `UNIQUE(nonce_b64)`, atomic challenge consumption, terminal state check | Integration | Duplicate approval/execution rejected (`409`); zero balance change; replay logged. |
| 3 | **Expired Transaction Execution** | Server UTC `expires_at` enforcement | Integration | Rejected; state → `EXPIRED`; zero balance change; event logged. |
| 4 | **Unauthorized Role / State Bypass** | RBAC dependencies + conditional state machine | Integration | `403 Forbidden` / `409 Conflict`; state unchanged; denied event logged. |
| 5 | **Forged, Missing, or Expired Ticket** | AES-256-GCM authentication tag, `jti` DB check, TTL/skew check | Unit + Integration | `401 Unauthorized`; request blocked; event logged. |
| 6 | **Revoked / Unknown Key Signature (incl. Pending `APPROVED`)** | `public_keys` ownership + `status == 'ACTIVE'` check | Integration | Both new approvals and previously `APPROVED` (unexecuted) transactions signed by a revoked key are blocked (`REJECTED`); fresh approval with an active key is required; event logged. |
| 7 | **Audit Log Tampering (Edit/Delete)** | Sequential `sequence_no` + `audit_chain_head` + SHA-256 hash chain verifier | Integration | `verify_chain()` fails and identifies the exact first altered/missing `sequence_no` or head mismatch. |
| 8 | **Concurrent Double-Execution (TOCTOU)** | `SELECT ... FOR UPDATE` + ordered account locks + `CHECK (balance >= 0)` | Concurrency test | Exactly one execution succeeds; second fails with `409`; balance debited once. |
| 9 | **Concurrent Audit-Chain Appends** | `audit_chain_head` single-row `FOR UPDATE` lock | Concurrency test | All committed audit rows form one linear, gap-free chain matching `audit_chain_head` with zero forks. |
| 10 | **Crypto Interop (Web Crypto ↔ Python)** | `RSA-PSS` + `SHA-256` + `saltLength=32` + canonical JSON vector | Unit | Test vector signed with Web Crypto parameters verifies cleanly in Python `cryptography`. |
| 11 | **Ticket Clock Skew & Expiry Bounds** | Server UTC checks (TGT 8 h, ST 15 min, challenge 5 min, tx 30 min, skew ±60 s) | Unit + Integration | Boundary requests within ±60 s pass; expired or skewed requests are rejected and logged. |

---

## 10. Approved Design Decisions

All seven previously unresolved design decisions are now finalized:

1. **Client-Side Private-Key Custody:** Non-extractable Web Crypto `CryptoKey` objects stored in browser `IndexedDB`; only the SPKI PEM public key is exported for server registration.
2. **Revoked-Key Policy for Pending Transactions:** Revoking a public key blocks execution of every pending `APPROVED` transaction approved with that key; fresh approval on a new transaction using an active key is required.
3. **Default Lifetimes (Server UTC Authoritative):** TGT = **8 hours**, Service Ticket = **15 minutes**, Approval Challenge = **5 minutes**, Transaction Expiry = **30 minutes**, Clock Skew Tolerance = **±60 seconds**.
4. **Password Hashing:** `Argon2id` via `argon2-cffi`.
5. **External Audit Checkpoint Anchor:** Intentionally omitted for this semester prototype; local hash-chain limitations are documented in Section 8.
6. **Synthetic Currency:** Single synthetic currency, **`PKR`**.
7. **Concurrent Audit-Chain Serialization:** Dedicated single-row `audit_chain_head` lock table using `SELECT ... FOR UPDATE`.

> **Remaining Implementation-Level Details:** None are blocking architectural decisions. Exact Argon2id cost parameters (memory/time/parallelism tuned for the dev machine), Alembic migration naming, and Bootstrap template layout can be selected during implementation while honoring this document.
