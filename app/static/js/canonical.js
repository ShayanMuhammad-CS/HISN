/**
 * Deterministic canonical JSON serializer mirroring app/core/canonical.py.
 * Exact 9-field contract from docs/ARCHITECTURE.md:
 *   amount, challenge, currency, customer_id, expires_at,
 *   recipient_account_id, sender_account_id, transaction_id, version
 */
(function (global) {
  "use strict";

  function serializeCanonicalTransaction(fields) {
    const ordered = {
      amount: String(fields.amount),
      challenge: String(fields.challenge),
      currency: String(fields.currency),
      customer_id: Number(fields.customer_id),
      expires_at: String(fields.expires_at),
      recipient_account_id: Number(fields.recipient_account_id),
      sender_account_id: Number(fields.sender_account_id),
      transaction_id: String(fields.transaction_id).toLowerCase(),
      version: Number(fields.version),
    };
    return JSON.stringify(ordered);
  }

  function toUtf8Bytes(text) {
    return new TextEncoder().encode(text);
  }

  global.HISNCanonical = {
    serializeCanonicalTransaction,
    toUtf8Bytes,
  };
})(window);
