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

  function openKeyStore() {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, DB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME, { keyPath: "id" });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error || new Error("IndexedDB open failed."));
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
      tx.oncomplete = () => resolve(record);
      tx.onerror = () => reject(tx.error || new Error("Failed to save key in IndexedDB."));
    });
  }

  async function getKeyRecord(id) {
    const db = await openKeyStore();
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, "readonly");
      const req = tx.objectStore(STORE_NAME).get(id);
      req.onsuccess = () => resolve(req.result || null);
      req.onerror = () => reject(req.error || new Error("Failed to read key from IndexedDB."));
    });
  }

  async function generateAndStoreCustomerKey(userId) {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      false, // extractable: false — private key can never be exported
      ["sign", "verify"]
    );

    const spkiBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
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
    return getKeyRecord(`customer:${userId}:active`);
  }

  async function signCanonicalPayload(userId, canonicalJsonString) {
    const record = await getLocalKeyInfo(userId);
    if (!record || !record.privateKey) {
      throw new Error("No local signing key found in IndexedDB for this user.");
    }
    const payloadBytes = global.HISNCanonical.toUtf8Bytes(canonicalJsonString);
    const signatureBuffer = await crypto.subtle.sign(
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
