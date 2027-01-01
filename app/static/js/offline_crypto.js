/* RAILGUARD Offline Verification Engine (Ed25519 + IndexedDB Snapshot & Queue Cache)
 *
 * SECURITY HONESTY:
 * - Only PUBLIC Ed25519 keys are cached here. Private signing keys never leave the backend.
 * - Offline verification proves cryptographic authenticity (signature + schema + expiry)
 *   and checks against the last cached signed revocation snapshot ONLY.
 * - A copied valid QR code redeemed on another device AFTER the snapshot timestamp
 *   CANNOT be detected while offline. Server status is explicitly reported as NOT CHECKED / UNKNOWN.
 */

(function (global) {
  "use strict";

  const DB_NAME = "railguard_offline_db";
  const DB_VERSION = 1;
  const TOKEN_PREFIX = "RG1";
  const SNAPSHOT_PREFIX = "RGS1";

  function openDb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains("meta")) {
          db.createObjectStore("meta", { keyPath: "key" });
        }
        if (!db.objectStoreNames.contains("scan_queue")) {
          db.createObjectStore("scan_queue", { keyPath: "client_event_id" });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function metaSet(key, value) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("meta", "readwrite");
      tx.objectStore("meta").put({ key, value, saved_at: new Date().toISOString() });
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
    });
  }

  async function metaGet(key) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("meta", "readonly");
      const req = tx.objectStore("meta").get(key);
      req.onsuccess = () => resolve(req.result ? req.result.value : null);
      req.onerror = () => reject(req.error);
    });
  }

  async function enqueueScan(eventObj) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("scan_queue", "readwrite");
      tx.objectStore("scan_queue").put(eventObj);
      tx.oncomplete = () => resolve(eventObj);
      tx.onerror = () => reject(tx.error);
    });
  }

  async function getQueuedScans() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("scan_queue", "readonly");
      const req = tx.objectStore("scan_queue").getAll();
      req.onsuccess = () => resolve(req.result || []);
      req.onerror = () => reject(req.error);
    });
  }

  async function removeQueuedScans(clientEventIds) {
    if (!clientEventIds.length) return;
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("scan_queue", "readwrite");
      const store = tx.objectStore("scan_queue");
      for (const id of clientEventIds) {
        store.delete(id);
      }
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
    });
  }

  async function clearQueue() {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("scan_queue", "readwrite");
      tx.objectStore("scan_queue").clear();
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => reject(tx.error);
    });
  }

  function b64urlToBytes(str) {
    const norm = str.replace(/-/g, "+").replace(/_/g, "/");
    const pad = "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(norm + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function b64ToBytes(str) {
    const bin = atob(str.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function canonicalJsonString(obj) {
    if (obj === null || typeof obj !== "object") {
      if (typeof obj === "string") {
        // Match Python ensure_ascii=True for canonical verification
        return JSON.stringify(obj).replace(/[\u0080-\uffff]/g, (ch) => {
          return "\\u" + ch.charCodeAt(0).toString(16).padStart(4, "0");
        });
      }
      return JSON.stringify(obj);
    }
    if (Array.isArray(obj)) {
      return "[" + obj.map(canonicalJsonString).join(",") + "]";
    }
    const keys = Object.keys(obj).sort();
    return "{" + keys.map((k) => canonicalJsonString(k) + ":" + canonicalJsonString(obj[k])).join(",") + "}";
  }

  function verifyEd25519Raw(messageBytes, signatureBytes, publicKeyBytes) {
    if (!global.nacl || !global.nacl.sign || !global.nacl.sign.detached) {
      throw new Error("Offline Ed25519 verifier (nacl.min.js) is not loaded.");
    }
    if (signatureBytes.length !== 64 || publicKeyBytes.length !== 32) {
      return false;
    }
    return global.nacl.sign.detached.verify(messageBytes, signatureBytes, publicKeyBytes);
  }

  async function cachePublicKeys(keysArray, issuer) {
    await metaSet("trusted_keys", { keys: keysArray, issuer, cached_at: new Date().toISOString() });
  }

  async function getCachedPublicKeys() {
    return await metaGet("trusted_keys");
  }

  async function cacheSnapshot(snapshotObj) {
    await metaSet("revocation_snapshot", { ...snapshotObj, cached_at: new Date().toISOString() });
  }

  async function getCachedSnapshot() {
    return await metaGet("revocation_snapshot");
  }

  function verifySnapshotSignature(snapshotObj, trustedKeysObj) {
    if (!snapshotObj || !snapshotObj.snapshot_token || !trustedKeysObj || !Array.isArray(trustedKeysObj.keys)) {
      return { valid: false, reason: "Missing snapshot or cached public keys." };
    }
    const parts = snapshotObj.snapshot_token.split(".");
    if (parts.length !== 3 || parts[0] !== SNAPSHOT_PREFIX) {
      return { valid: false, reason: "Invalid snapshot envelope format." };
    }
    try {
      const payloadBytes = b64urlToBytes(parts[1]);
      const sigBytes = b64urlToBytes(parts[2]);
      const payload = JSON.parse(new TextDecoder("utf-8").decode(payloadBytes));
      const keyRec = trustedKeysObj.keys.find((k) => k.key_id === payload.kid && k.status !== "REVOKED");
      if (!keyRec) {
        return { valid: false, reason: `Snapshot key '${payload.kid}' not trusted.` };
      }
      const ok = verifyEd25519Raw(payloadBytes, sigBytes, b64ToBytes(keyRec.public_key_b64));
      if (!ok) {
        return { valid: false, reason: "Snapshot Ed25519 signature invalid." };
      }
      return { valid: true, payload };
    } catch (err) {
      return { valid: false, reason: err.message || "Snapshot verification failed." };
    }
  }

  async function verifyTicketOffline(qrToken) {
    const checkedAt = new Date();
    const token = (qrToken || "").trim();
    const cachedKeys = await getCachedPublicKeys();
    const cachedSnap = await getCachedSnapshot();

    if (!cachedKeys || !Array.isArray(cachedKeys.keys) || cachedKeys.keys.length === 0) {
      return {
        outcome: "UNKNOWN_KEY",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        checked_at: checkedAt.toISOString(),
        message: "No cached public keys available offline. Connect once while online to cache public keys.",
      };
    }

    const parts = token.split(".");
    if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        checked_at: checkedAt.toISOString(),
        message: "Unrecognized QR token format (expected RG1.<payload>.<signature>).",
      };
    }

    let payloadBytes, sigBytes, payloadText, payload;
    try {
      payloadBytes = b64urlToBytes(parts[1]);
      sigBytes = b64urlToBytes(parts[2]);
      payloadText = new TextDecoder("utf-8").decode(payloadBytes);
      payload = JSON.parse(payloadText);
    } catch (_err) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        checked_at: checkedAt.toISOString(),
        message: "Malformed base64url or JSON payload inside QR token.",
      };
    }

    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        checked_at: checkedAt.toISOString(),
        message: "Ticket payload is not a JSON object.",
      };
    }

    // Strict canonical serialization check
    if (canonicalJsonString(payload) !== payloadText) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid || null,
        message: "Ticket payload is not canonically serialized (possible tampering).",
      };
    }

    // Required schema fields check
    const requiredFields = [
      "v", "iss", "kid", "tid", "ser", "pnm", "pid", "org", "dst", "trn", "cls", "cch", "brt", "dep", "iat", "exp", "far", "dmo"
    ];
    const keysPresent = Object.keys(payload);
    if (keysPresent.length !== requiredFields.length || !requiredFields.every((f) => Object.prototype.hasOwnProperty.call(payload, f))) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid || null,
        message: "Ticket schema validation failed (missing or unexpected fields).",
      };
    }

    if (payload.v !== "1.0" || payload.dmo !== true) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid,
        message: "Unsupported schema version or missing demo flag.",
      };
    }

    if (cachedKeys.issuer && payload.iss !== cachedKeys.issuer) {
      return {
        outcome: "INVALID_SCHEMA",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid,
        message: `Untrusted issuer: ${payload.iss}`,
      };
    }

    const keyRec = cachedKeys.keys.find((k) => k.key_id === payload.kid);
    if (!keyRec || keyRec.status === "REVOKED") {
      return {
        outcome: "UNKNOWN_KEY",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid,
        key_id: payload.kid,
        message: `Signing key '${payload.kid}' is unknown or revoked in cached keyring.`,
      };
    }

    let sigOk = false;
    try {
      sigOk = verifyEd25519Raw(payloadBytes, sigBytes, b64ToBytes(keyRec.public_key_b64));
    } catch (err) {
      return {
        outcome: "INVALID_SIGNATURE",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid,
        message: err.message || "Ed25519 verification error.",
      };
    }

    if (!sigOk) {
      return {
        outcome: "INVALID_SIGNATURE",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: false,
        offline: true,
        ticket_id: payload.tid,
        serial_number: payload.ser,
        key_id: payload.kid,
        issuer: payload.iss,
        payload,
        message: "Ed25519 signature INVALID — QR payload may be forged or tampered.",
      };
    }

    // Expiry check (based on device clock)
    const expDate = new Date(payload.exp);
    if (isNaN(expDate.getTime()) || expDate <= checkedAt) {
      return {
        outcome: "EXPIRED",
        server_status: "NOT CHECKED / UNKNOWN",
        signature_valid: true,
        offline: true,
        ticket_id: payload.tid,
        serial_number: payload.ser,
        key_id: payload.kid,
        issuer: payload.iss,
        payload,
        checked_at: checkedAt.toISOString(),
        message: "Signature is valid, but ticket has EXPIRED (per device clock). Server status not checked.",
      };
    }

    // Optional check against cached signed revocation snapshot
    let snapshotNote = "No revocation snapshot cached.";
    if (cachedSnap) {
      const snapCheck = verifySnapshotSignature(cachedSnap, cachedKeys);
      if (snapCheck.valid) {
        const sp = snapCheck.payload;
        const snapExpired = new Date(sp.exp) <= checkedAt;
        snapshotNote = `Snapshot v${sp.ver} (${sp.gen})${snapExpired ? " [EXPIRED SNAPSHOT]" : ""}.`;
        if (Array.isArray(sp.cancelled_ids) && sp.cancelled_ids.includes(payload.tid)) {
          return {
            outcome: "CANCELLED",
            server_status: "NOT CHECKED / UNKNOWN (Cached Snapshot Match)",
            signature_valid: true,
            offline: true,
            ticket_id: payload.tid,
            serial_number: payload.ser,
            key_id: payload.kid,
            issuer: payload.iss,
            payload,
            snapshot_note: snapshotNote,
            checked_at: checkedAt.toISOString(),
            message: `Flagged CANCELLED in cached signed snapshot v${sp.ver}. Confirm online when connected.`,
          };
        }
        if (Array.isArray(sp.used_ids) && sp.used_ids.includes(payload.tid)) {
          return {
            outcome: "ALREADY_USED",
            server_status: "NOT CHECKED / UNKNOWN (Cached Snapshot Match)",
            signature_valid: true,
            offline: true,
            ticket_id: payload.tid,
            serial_number: payload.ser,
            key_id: payload.kid,
            issuer: payload.iss,
            payload,
            snapshot_note: snapshotNote,
            checked_at: checkedAt.toISOString(),
            message: `Flagged ALREADY USED in cached signed snapshot v${sp.ver}. Possible reuse — confirm online.`,
          };
        }
      } else {
        snapshotNote = `Cached snapshot failed signature check (${snapCheck.reason}) and was ignored.`;
      }
    }

    return {
      outcome: "OFFLINE_AUTHENTICITY_ONLY",
      server_status: "NOT CHECKED / UNKNOWN",
      signature_valid: true,
      offline: true,
      ticket_id: payload.tid,
      serial_number: payload.ser,
      key_id: payload.kid,
      issuer: payload.iss,
      payload,
      snapshot_note: snapshotNote,
      checked_at: checkedAt.toISOString(),
      message:
        "Ed25519 signature authentic using cached public key. Live server redemption/cancellation status is NOT CHECKED / UNKNOWN. A copied valid QR CANNOT be detected offline.",
    };
  }

  global.RailGuardOffline = {
    cachePublicKeys,
    getCachedPublicKeys,
    cacheSnapshot,
    getCachedSnapshot,
    verifySnapshotSignature,
    verifyTicketOffline,
    enqueueScan,
    getQueuedScans,
    removeQueuedScans,
    clearQueue,
  };
})(window);
