# HISN — Project Requirements Specification

> **Status:** Implemented (University Semester Project — Milestones 1–7 and hardening passes)  
> **Branch:** `main` / `develop` (synchronized)  
> **Technology Stack:** Python 3.12+, FastAPI, SQLite (demo) / optional MySQL 8.4 (live execution unverified), Bootstrap 5

## 1. Problem Statement

In multi-step banking workflows, a transaction approved by a customer passes through intermediate processing stages before final execution. If transaction details (such as the recipient account or transfer amount) can be altered, replayed, submitted after expiry, or executed out of order between approval and settlement, unauthorized fund transfers can occur.

**HISN** addresses this gap by acting as a simulated banking security gateway that cryptographically binds approved transaction data, enforces strict server-side state transitions, authenticates requests using simplified Kerberos-style tickets, and maintains tamper-evident audit records.

## 2. Project Objectives

1. **Prevent Unauthorized Manipulation:** Ensure any change to a signed transaction after customer approval is detected and rejected before execution.
2. **Enforce Access & Workflow Integrity:** Restrict actions by role (RBAC) and enforce valid server-side transaction lifecycle states.
3. **Mitigate Replay & Stale Execution:** Reject duplicate nonces, previously executed transactions, and expired transaction requests.
4. **Demonstrate Applied Security Controls:** Provide an understandable, testable prototype combining RSA-PSS signatures (with SHA-256), simplified Kerberos-style ticket authentication, basic key management, and tamper-evident audit logging.
5. **Keep Scope Focused:** Deliver a clean, maintainable university semester project built with Python, FastAPI, MySQL, and Bootstrap using synthetic data only.

## 3. User Roles

| Role | Description | Core Permissions |
| --- | --- | --- |
| **Customer** | Initiates and approves simulated fund transfers from owned accounts. | View own accounts and balances; create draft transfers; review canonical transaction details; sign/approve own transactions with customer key; view own transaction status. |
| **Bank Officer** | Reviews approved transactions and triggers final verification/execution. | View assigned or pending approved transactions; trigger final server-side verification and execution; reject invalid or suspicious transactions; view operational audit summaries (read-only). |
| **Security Administrator** | Manages security posture, keys, and audit integrity without executing customer transfers. | Manage user accounts and role assignments; manage registration, replacement, and revocation of customer public keys through the key-management module; configure ticket/transaction expiry settings; inspect and verify tamper-evident audit log integrity. |

> **Separation of Duties:** Customers cannot execute their own finalized transfers or administer keys. Bank Officers cannot alter signed transaction fields or modify audit records. Security Administrators cannot initiate or approve customer transfers.

## 4. Core Features

1. **User Authentication & RBAC**
   - Secure account sign-in with hashed passwords and server-side access checks.
   - Strict role-based authorization on every FastAPI endpoint for `Customer`, `Bank Officer`, and `Security Administrator`.

2. **Simulated Bank Accounts & Transfers**
   - Synthetic accounts with numeric balances persisted in MySQL.
   - Internal simulated transfers between accounts (sender, recipient, amount, currency/unit label, timestamp, unique transaction ID, nonce, and expiry timestamp).

3. **RSA-PSS Transaction Signatures & SHA-256**
   - Canonical serialization of transaction payload fields before hashing.
   - SHA-256 digest computed over the canonical payload and signed client-side using RSA-PSS with the customer's RSA private key.
   - Signature verification performed on the server using the customer's registered active public key.

4. **Transaction Modification Detection**
   - Recompute the SHA-256 hash of the canonical transaction payload during verification/execution.
   - Compare against the stored/signed digest and verify the RSA-PSS signature; reject and flag any mismatch immediately.

5. **Replay Prevention & Transaction Expiry**
   - Require a unique nonce and transaction ID per transfer request; persist used nonces to reject replays.
   - Enforce a server-side expiry window (`expires_at`) on transactions and reject expired submissions.

6. **Server-Enforced Transaction States & Final Verification**
   - Explicit server-controlled lifecycle states: `DRAFT` → `APPROVED` → `EXECUTED` (with terminal failure/halt states `REJECTED` and `EXPIRED`).
   - Prevent direct client state overrides, skipped transitions, or double execution.
   - Perform final atomic checks (ticket validity, role authorization, state validity, non-expiry, nonce uniqueness, signature validity, and sufficient balance) before updating balances.

7. **Simplified Kerberos-Style Ticket Authentication**
   - Lightweight educational implementation of ticket-based access with a simulated Authentication Service / Ticket-Granting flow.
   - Short-lived, time-bounded tickets issued after primary authentication and validated by the gateway on protected transaction endpoints.

8. **Key Management & Tamper-Evident Audit Records**
   - The customer's RSA private key is generated and retained client-side.
   - The customer's private key is never uploaded to or stored by the HISN server.
   - The server stores only the customer's registered public key and associated metadata (status, validity timestamps) in MySQL.
   - The server verifies transaction approval signatures using that registered public key.
   - Key revocation and replacement are handled through the key-management module (public key lifecycle only).
   - Append-only audit log table storing security-relevant events (authentication, ticket issuance, approvals, verification failures, executions, key changes) chained with SHA-256 hashes (each entry includes the hash of the previous entry) so post-hoc edits or deletions can be detected.

## 5. Attack Scenarios to Demonstrate

| # | Attack Scenario | Expected Gateway Response |
| --- | --- | --- |
| 1 | **Payload Tampering (Amount or Recipient)** — Altering transfer amount or destination account after customer approval. | SHA-256 hash / RSA-PSS signature verification fails; transaction moves to `REJECTED`; balances remain unchanged; tampering event is logged. |
| 2 | **Replay Attack** — Resubmitting a previously captured valid signed transfer or reusing a nonce. | Server detects duplicate transaction ID/nonce or non-executable state; request is rejected; balances remain unchanged; replay attempt is logged. |
| 3 | **Expired Transaction Execution** — Submitting an approved transaction after its `expires_at` timestamp. | Server rejects execution, transitions state to `EXPIRED`, leaves balances unchanged, and logs the event. |
| 4 | **Unauthorized Role Action / State Bypass** — A Customer attempts to force `EXECUTED` status directly, or a Bank Officer tries to sign on a Customer's behalf. | RBAC and state-transition guard reject the request (`403` / `409`); event is logged. |
| 5 | **Forged, Missing, or Expired Ticket** — Accessing protected endpoints with a tampered, revoked, missing, or expired Kerberos-style ticket. | Ticket verification fails (`401`); request is blocked and logged. |
| 6 | **Revoked / Unknown Key Signature** — Verifying a transaction signed with a revoked or unassociated key. | Key status check fails; transaction is rejected; security event is logged. |
| 7 | **Audit Log Tampering** — Manually modifying or deleting a row in the audit log table. | Audit chain verification tool flags the broken SHA-256 hash link at the first affected entry. |

## 6. Project Limitations

- **Synthetic Data Only:** All users, accounts, balances, keys, tickets, and transactions are simulated for academic demonstration.
- **No Real Banking Integration:** HISN does not connect to real payment rails, banks, card networks, or live financial APIs.
- **Simplified Cryptographic & Ticket Model:** The Kerberos-style ticket flow is intentionally simplified for clarity in a semester project and is not a production-grade RFC 4120 Kerberos deployment.
- **No Regulatory Certification:** This project does not claim compliance with any banking standard or regulatory framework.
- **Prototype Deployment Scope:** Designed for local development, automated testing, and classroom demonstration rather than high-availability production traffic.

## 7. Functional Acceptance Criteria

1. **Authentication & RBAC:** Users can authenticate and access only the endpoints permitted for their role; unauthorized role requests are denied.
2. **Valid Transfer End-to-End:** A Customer can create and RSA-PSS-sign a valid transfer between synthetic accounts; a Bank Officer can verify and execute it once, updating both balances accurately.
3. **Tamper Detection:** Modifying any signed field (sender, recipient, amount, nonce, or expiry) after approval causes verification to fail with zero balance change and a logged alert.
4. **Replay & Expiry Protection:** Replaying an already-used nonce/transaction or submitting an expired transaction is rejected with zero balance change and a logged event.
5. **State Machine Enforcement:** Attempts to skip states (e.g., `DRAFT` → `EXECUTED`) or re-execute an `EXECUTED` transaction are rejected by the server.
6. **Ticket Validation:** Protected transaction endpoints accept valid, unexpired Kerberos-style tickets and reject missing, tampered, or expired tickets.
7. **Key Lifecycle:** A Security Administrator can replace or revoke a customer's registered public key through the key-management module, and transactions verified against a revoked key are rejected.
8. **Tamper-Evident Audit Chain:** Security-relevant actions append hash-chained audit entries, and the integrity check passes on an unmodified log and fails immediately when any entry is altered or removed.
