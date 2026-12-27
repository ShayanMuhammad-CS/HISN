# HISN — Simulated Banking Security Gateway

[![CI](https://github.com/ShayanMuhammad-CS/HISN/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ShayanMuhammad-CS/HISN/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/ShayanMuhammad-CS/HISN/blob/main/LICENSE)

HISN is a simulated banking security gateway built with **Python**, **FastAPI**, **SQLAlchemy**, **Alembic**, **MySQL / SQLite**, and **Bootstrap 5** for a university semester project. It prevents unauthorized transaction manipulation between customer approval and final execution.

> **Status:** Milestones 1–7, UI branding, CI, and security/reliability hardening passes are implemented on `main` (synchronized with `develop`). The initial GitHub release tag is [`v1.0.0`](https://github.com/ShayanMuhammad-CS/HISN/releases/tag/v1.0.0); commits after `v1.0.0` contain subsequent hardening fixes and tests. See [`DEMO.md`](DEMO.md) for the offline classroom walkthrough and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the system design.

## Problem & Purpose

In multi-step banking workflows, an approved transaction passes through intermediate stages before execution. If transfer details (such as the recipient account or amount) are altered, replayed, submitted after expiry, or executed out of order, unauthorized transfers can occur.

HISN demonstrates how a security gateway mitigates this risk by cryptographically binding customer-approved transaction data, enforcing strict server-side state transitions, validating short-lived Kerberos-style tickets, and recording tamper-evident audit trails.

## Security Controls

- **Authentication & RBAC:** Argon2id password hashing (`argon2-cffi`) with server-side role checks across FastAPI endpoints.
- **Client-Side RSA-PSS Signatures & SHA-256:** Customer RSA-2048 private keys are generated and stored as non-extractable Web Crypto `CryptoKey` objects in browser `IndexedDB`; only SPKI public keys are registered server-side. Transaction payloads are canonically serialized (UTF-8 JSON), hashed with SHA-256, and signed client-side using `RSA-PSS` (`SHA-256`, `saltLength=32`).
- **Modification Detection:** Any post-approval change to signed transaction fields causes hash/signature verification to fail and halts execution.
- **Replay Prevention & Expiry:** Unique transaction IDs, single-use approval challenges consumed atomically via conditional `UPDATE`, and server-enforced UTC `expires_at` windows block replayed and stale requests.
- **Server-Enforced State Machine:** Strict lifecycle transitions (`DRAFT` → `APPROVED` → `EXECUTED`, with terminal states `REJECTED` and `EXPIRED`) and atomic final verification prevent state skipping and double execution.
- **Simplified Kerberos-Style Ticket Authentication:** Short-lived, time-bounded TGT and service tickets sealed with **AES-256-GCM** using distinct 32-byte keys (`AS_TICKET_KEY` and `SERVICE_TICKET_KEY`), validated on protected endpoints.
- **Public Key Management & Tamper-Evident Audit Log:** Public-key registration, replacement, and revocation (which automatically rejects pending `APPROVED` transactions signed by a revoked key), paired with an append-only SHA-256 hash-chained `audit_logs` table anchored to a singleton `audit_chain_head` row.

## User Roles

| Role | Responsibility |
| --- | --- |
| **Customer** (`CUSTOMER`) | Views own accounts, registers RSA-2048 public key, creates draft transfers, and signs/approves own transactions client-side. |
| **Bank Officer** (`BANK_OFFICER`) | Reviews approved transactions and triggers final server-side verification and execution (or rejection). |
| **Security Administrator** (`SECURITY_ADMIN`) | Manages users/roles, customer public-key lifecycle (including revocation), expiry configuration, and audit-chain integrity verification. |

## Technology Stack

| Layer | Technology |
| --- | --- |
| Language & Packaging | Python `>=3.12`, `uv` (`uv.lock`), `pyproject.toml` |
| Backend Framework | FastAPI, Uvicorn, Pydantic Settings |
| Database & Migrations | SQLAlchemy 2.x, Alembic, MySQL 8.4 (`PyMySQL`) and SQLite (offline demo mode) |
| Cryptography & Auth | `cryptography` (RSA-PSS, AES-256-GCM), `argon2-cffi` (Argon2id), Web Crypto API (`IndexedDB`) |
| Frontend UI | Jinja2 templates, Bootstrap 5 (bundled offline in `app/static/css/bootstrap.min.css`), vanilla JS, custom SVG branding |
| Testing & Quality | `pytest`, `httpx`, `ruff` |
| Version Control | Git (`main` stable, `develop` active integration) |

## Quick Start (Windows PowerShell)

1. **Install dependencies:**

   ```powershell
   uv sync --extra dev --no-install-project
   ```

2. **Configure environment variables:**

   Copy [`.env.example`](.env.example) to `.env` (never commit `.env`), or set variables directly in your shell. Generate two **distinct** 32-byte unpadded Base64URL ticket keys:

   ```powershell
   .\.venv\Scripts\python.exe -c "import base64, secrets; print('AS_TICKET_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode()); print('SERVICE_TICKET_KEY=' + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b'=').decode())"
   ```

   For offline SQLite demo mode:

   ```powershell
   $env:ENVIRONMENT = "development"
   $env:DATABASE_URL = "sqlite+pysqlite:///./hisn_demo.sqlite"
   $env:AS_TICKET_KEY = "<paste-first-43-char-key>"
   $env:SERVICE_TICKET_KEY = "<paste-second-43-char-key>"
   ```

   For MySQL 8.4 (optional; **live MySQL execution has not been verified** — only offline Alembic SQL generation is tested), set `DATABASE_URL` to `mysql+pymysql://<user>:<pass>@127.0.0.1:3306/hisn_dev`.

3. **Run migrations and seed synthetic demo data:**

   ```powershell
   .\.venv\Scripts\alembic.exe upgrade head
   .\.venv\Scripts\python.exe -m scripts.seed_demo
   ```

   `scripts.seed_demo` is idempotent and safe to run repeatedly. Synthetic demo accounts and passwords are documented in [`DEMO.md`](DEMO.md).

4. **Start the server:**

   ```powershell
   .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
   ```

   Open `http://127.0.0.1:8000/login` (interactive OpenAPI docs are available at `http://127.0.0.1:8000/docs`).

5. **Run lint checks and the test suite:**

   ```powershell
   .\.venv\Scripts\ruff.exe check .
   .\.venv\Scripts\pytest.exe
   ```

   GitHub Actions CI (`.github/workflows/ci.yml`) runs both commands automatically on pushes and pull requests to `main` and `develop`.

## Documentation

- [`DEMO.md`](DEMO.md) — Synthetic demo credentials and 7-scenario classroom walkthrough.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System architecture, security protocols, and database design.
- [`docs/PROJECT_REQUIREMENTS.md`](docs/PROJECT_REQUIREMENTS.md) — Objectives, attack scenarios, and acceptance criteria.

## Scope & Limitations

- University semester project using **synthetic PKR data only**.
- **No real banking integration** or connection to live payment rails/financial APIs.
- **SQLite demo vs. MySQL:** SQLite (with `PRAGMA foreign_keys=ON`, `BEGIN IMMEDIATE`, and atomic conditional `UPDATE`s) is tested end-to-end. Optional MySQL 8.4 compatibility is checked via offline Alembic SQL generation only; live MySQL execution has not been verified.
- Simplified Kerberos-style ticket flow intended for educational demonstration rather than full RFC 4120 production deployment.
- No login rate limiting or account lockout on `/auth/login`.
- No automated headless browser E2E tests for Web Crypto/IndexedDB (frontend behavior is covered by static contract tests).
- Local audit hash chain has no external checkpoint anchor (a database superuser could rewrite the full chain from genesis).
- Non-extractable `IndexedDB` private keys stay bound to the browser profile and origin where they were generated.
- No claims of regulatory certification or production high-availability readiness.

## Project Structure

```text
HISN/
├── app/
│   ├── api/                        # FastAPI routers (auth, accounts, keys, transactions, audit, pages, deps)
│   ├── core/                       # Config, clock, canonical JSON, crypto, tickets, passwords, DB, exceptions
│   ├── models/                     # SQLAlchemy 2.x ORM models
│   ├── schemas/                    # Pydantic request/response schemas
│   ├── services/                   # Audit, key, ticket, and transaction services
│   ├── static/
│   │   ├── css/                    # Bundled Bootstrap 5 CSS and custom styles
│   │   ├── img/                    # HISN SVG logos and favicon
│   │   └── js/                     # API helpers, canonicalization, and Web Crypto signing client
│   ├── templates/                  # Jinja2 HTML templates (login, customer, officer, admin)
│   └── main.py                     # FastAPI application entry point
├── docs/
│   ├── ARCHITECTURE.md             # Technical architecture specification
│   └── PROJECT_REQUIREMENTS.md     # Project requirements specification
├── migrations/
│   ├── versions/
│   │   └── 0001_initial_schema.py  # Initial 9-table Alembic schema
│   ├── env.py
│   └── script.py.mako
├── scripts/
│   └── seed_demo.py                # Idempotent synthetic demo seeder
├── .github/
│   └── workflows/
│       └── ci.yml                  # GitHub Actions CI (Ruff + pytest)
├── tests/                          # Automated pytest suites (26 test modules, 279 tests)
├── .env.example                    # Placeholder environment configuration template
├── .gitignore                      # Python, venv, secrets, SQLite, caches, and OS files
├── alembic.ini                     # Alembic configuration
├── DEMO.md                         # Offline classroom demo guide
├── LICENSE                         # MIT License
├── pyproject.toml                  # Project metadata, dependencies, pytest & ruff config
├── README.md                       # Project overview and quick start guide
└── uv.lock                         # Locked dependency graph
```

## Branching Strategy

- `main`: Stable branch kept at verified baseline commits.
- `develop`: Active integration branch for ongoing documentation and development work.
