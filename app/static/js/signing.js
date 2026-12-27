/**
 * Client-side Web Crypto API RSA-PSS / SHA-256 signing & IndexedDB key custody.
 * Private keys are generated with extractable: false and never leave IndexedDB.
 * Only the SPKI PEM public key is exported for server registration.
 */
(function (global) {
  "use strict";

  const DB_NAME = "hisn-keystore";
  const STORE_NAME = "rsa-keys";
  const DB_VERSION = 1;

  function ensureWebCryptoSupport() {
    if (!global.crypto || !global.crypto.subtle) {
      throw new Error(
        "Web Crypto API is unavailable. Use HTTPS or localhost in a modern browser."
      );
    }
  }

  function ensureIndexedDbSupport() {
    if (!global.indexedDB) {
      throw new Error(
        "IndexedDB is unavailable in this browser environment or privacy mode."
      );
    }
  }

  function validateUserId(userId) {
    if (!Number.isInteger(userId) || userId <= 0) {
      throw new Error("A valid positive userId is required for local key storage.");
    }
  }

  function openKeyStore() {
    ensureIndexedDbSupport();
    return new Promise((resolve, reject) => {
      const request = global.indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: "id" });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("IndexedDB open failed."));
      request.onblocked = () =>
        reject(new Error("IndexedDB key store is blocked by another tab."));
    });
  }

  function arrayBufferToBase64(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  function arrayBufferToBase64Url(buffer) {
    return arrayBufferToBase64(buffer)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");
  }

  function spkiBufferToPem(spkiBuffer) {
    const b64 = arrayBufferToBase64(spkiBuffer);
    const lines = b64.match(/.{1,64}/g) || [];
    return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
  }

  async function saveKeyRecord(record) {
    const db = await openKeyStore();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readwrite");
      tx.objectStore(STORE_NAME).put(record);
      tx.oncomplete = () => {
        db.close();
        resolve(record);
      };
      tx.onerror = () => {
        db.close();
        reject(tx.error || new Error("Failed to save key in IndexedDB."));
      };
      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error("IndexedDB transaction aborted while saving key."));
      };
    });
  }

  async function getKeyRecord(id) {
    const db = await openKeyStore();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error || new Error("Failed to read key from IndexedDB."));
      tx.oncomplete = () => db.close();
      tx.onerror = () => db.close();
      tx.onabort = () => {
        db.close();
        reject(tx.error || new Error("IndexedDB transaction aborted while reading key."));
      };
    });
  }

  async function generateAndStoreCustomerKey(userId) {
    ensureWebCryptoSupport();
    validateUserId(userId);
    const keyPair = await global.crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      false, // extractable: false — private key can never be exported
      ["sign", "verify"]
    );

    const spkiBuffer = await global.crypto.subtle.exportKey("spki", keyPair.publicKey);
    const publicKeyPem = spkiBufferToPem(spkiBuffer);
    const storageId = `customer:${userId}:active`;

    await saveKeyRecord({
      id: storageId,
      userId,
      privateKey: keyPair.privateKey,
      publicKey: keyPair.publicKey,
      publicKeyPem,
      createdAt: new Date().toISOString(),
    });

    return { storageId, publicKeyPem };
  }

  async function getLocalKeyInfo(userId) {
    validateUserId(userId);
    return getKeyRecord(`customer:${userId}:active`);
  }

  async function signCanonicalPayload(userId, canonicalJsonString) {
    ensureWebCryptoSupport();
    validateUserId(userId);
    if (typeof canonicalJsonString !== "string" || !canonicalJsonString) {
      throw new Error("Canonical payload must be a non-empty string.");
    }
    const record = await getLocalKeyInfo(userId);
    if (!record || !record.privateKey) {
      throw new Error("No local signing key found in IndexedDB for this user.");
    }
    const payloadBytes = global.HISNCanonical.toUtf8Bytes(canonicalJsonString);
    const signatureBuffer = await global.crypto.subtle.sign(
      {
        name: "RSA-PSS",
        saltLength: 32,
      },
      record.privateKey,
      payloadBytes
    );
    return arrayBufferToBase64Url(signatureBuffer);
  }

  global.HISNSigning = {
    arrayBufferToBase64Url,
    generateAndStoreCustomerKey,
    getLocalKeyInfo,
    signCanonicalPayload,
  };
})(window);
