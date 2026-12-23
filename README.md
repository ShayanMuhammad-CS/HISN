# HISN — Simulated Banking Security Gateway

HISN is a simulated banking security gateway built with **Python**, **FastAPI**, **MySQL**, and **Bootstrap** for a university semester project. It is designed to prevent unauthorized transaction manipulation between customer approval and final execution.

> **Status:** Requirements defined ([`docs/PROJECT_REQUIREMENTS.md`](docs/PROJECT_REQUIREMENTS.md)). No application code, database schema, or packages are implemented yet.

## Problem & Purpose

In multi-step banking workflows, an approved transaction passes through intermediate stages before execution. If transfer details (such as the recipient account or amount) are altered, replayed, submitted after expiry, or executed out of order, unauthorized transfers can occur.

HISN demonstrates how a security gateway mitigates this risk by cryptographically binding customer-approved transaction data, enforcing strict server-side state transitions, validating short-lived Kerberos-style tickets, and recording tamper-evident audit trails.

## Security Controls

- **Authentication & RBAC:** Password-based authentication with server-side role checks across every FastAPI endpoint.
- **Client-Side RSA-PSS Signatures & SHA-256:** Transaction payloads are canonically serialized, hashed with SHA-256, and signed client-side with the customer's RSA private key. The private key is never uploaded to or stored by the server; the server verifies signatures using the customer's registered public key.
- **Modification Detection:** Any post-approval change to signed transaction fields causes hash/signature verification to fail and halts execution.
- **Replay Prevention & Expiry:** Unique transaction IDs, persisted single-use nonces, and server-enforced `expires_at` windows block replayed and stale requests.
- **Server-Enforced State Machine:** Strict lifecycle transitions (`DRAFT` → `APPROVED` → `EXECUTED`, with terminal states `REJECTED` and `EXPIRED`) and atomic final verification prevent state skipping and double execution.
- **Simplified Kerberos-Style Ticket Authentication:** Short-lived, time-bounded tickets validated by the gateway on protected transaction endpoints.
- **Public Key Management & Tamper-Evident Audit Log:** Public-key registration, replacement, and revocation handled through the key-management module, paired with an append-only SHA-256 hash-chained audit log.

## User Roles

| Role | Responsibility |
| --- | --- |
| **Customer** | Views own accounts, creates draft transfers, and signs/approves own transactions client-side. |
| **Bank Officer** | Reviews approved transactions and triggers final server-side verification and execution (or rejection). |
| **Security Administrator** | Manages users/roles, customer public-key lifecycle, expiry configuration, and audit-chain integrity verification. |

## Technology Stack

| Layer | Technology |
| --- | --- |
| Language | Python |
| Backend Framework | FastAPI |
| Database | MySQL |
| Frontend UI | Bootstrap |
| Version Control | Git (`main` stable, `develop` active integration) |

## Scope & Limitations

- University semester project using **synthetic data only**.
- **No real banking integration** or connection to live payment rails/financial APIs.
- Simplified Kerberos-style ticket flow intended for educational demonstration rather than full RFC 4120 production deployment.
- No claims of regulatory certification or production high-availability readiness.

For detailed objectives, attack scenarios, and acceptance criteria, see [`docs/PROJECT_REQUIREMENTS.md`](docs/PROJECT_REQUIREMENTS.md).

## Project Structure

```text
HISN/
├── app/
│   ├── api/                        # FastAPI route handlers / routers
│   ├── core/                       # Configuration, security, and shared utilities
│   ├── models/                     # Database models (MySQL)
│   ├── schemas/                    # Request/response validation schemas
│   ├── services/                   # Domain and business logic
│   ├── static/
│   │   ├── css/                    # Custom stylesheets and Bootstrap assets
│   │   └── js/                     # Client-side scripts (including signing helpers)
│   └── templates/                  # HTML templates (Bootstrap UI)
├── docs/
│   └── PROJECT_REQUIREMENTS.md     # Project requirements specification
├── migrations/                     # Database schema migration files
├── scripts/                        # Development and maintenance scripts
├── tests/                          # Automated test suites
├── .gitignore                      # Python, secrets, caches, and generated files
└── README.md                       # Project overview and repository guide
```

## Branching Strategy

- `main`: Stable branch kept at verified baseline commits.
- `develop`: Active integration branch for ongoing documentation and development work.
