// Private-key storage for the visitor's own passports.
//
// Primary store: IndexedDB, holding the private key as a non-extractable Web Crypto
// `CryptoKey` object. The browser will clone it into IndexedDB but will never let page
// code read its raw bytes, so the key that seals replies cannot be copied out of the
// browser by a script.
//
// Fallback: some private windows block IndexedDB. Then the key is kept as a JWK in
// localStorage, and the page says so. No server ever receives either form.

import { importPrivateKey } from "./crypto.js";

const DB_NAME = "agent-passport-keys";
const STORE = "keys";
const FALLBACK_PREFIX = "agent-passport:jwk:";

function openDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is not available."));
      return;
    }
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE)) {
        db.createObjectStore(STORE, { keyPath: "id" });
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error || new Error("IndexedDB could not be opened."));
  });
}

function runTx(db, mode, work) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE, mode);
    const store = tx.objectStore(STORE);
    let result;
    try {
      result = work(store);
    } catch (error) {
      reject(error);
      return;
    }
    tx.oncomplete = () => resolve(result && "result" in result ? result.result : undefined);
    tx.onerror = () => reject(tx.error || new Error("IndexedDB transaction failed."));
    tx.onabort = () => reject(tx.error || new Error("IndexedDB transaction was aborted."));
  });
}

export class KeyStore {
  /** Save a private CryptoKey (non-extractable) for a passport id. */
  static async put(id, privateKey, algorithm) {
    try {
      const db = await openDb();
      await runTx(db, "readwrite", (store) => store.put({ id, key: privateKey, algorithm, saved_at: new Date().toISOString() }));
      db.close();
      return { ok: true, backend: "indexeddb" };
    } catch {
      // Fallback: an extractable JWK in localStorage (only reachable if IndexedDB fails).
      try {
        const exportable = await globalThis.crypto.subtle.exportKey("jwk", privateKey);
        localStorage.setItem(FALLBACK_PREFIX + id, JSON.stringify({ key: exportable, algorithm }));
        return { ok: true, backend: "localstorage", warning: "This browser blocked private key storage, so the key is kept in localStorage." };
      } catch {
        return { ok: false, error: "This browser cannot store a private key (no IndexedDB and the key is not exportable)." };
      }
    }
  }

  /** Load the signing key for a passport id, or null. */
  static async get(id) {
    try {
      const db = await openDb();
      const record = await runTx(db, "readonly", (store) => store.get(id));
      db.close();
      if (record && record.key) {
        return { privateKey: record.key, algorithm: record.algorithm, backend: "indexeddb" };
      }
    } catch {
      // Fall through to the localStorage fallback.
    }
    try {
      const raw = localStorage.getItem(FALLBACK_PREFIX + id);
      if (raw) {
        const parsed = JSON.parse(raw);
        const privateKey = await importPrivateKey(parsed.key, parsed.algorithm);
        return { privateKey, algorithm: parsed.algorithm, backend: "localstorage" };
      }
    } catch {
      // Nothing stored.
    }
    return null;
  }

  /** Delete the signing key for a passport id. */
  static async delete(id) {
    try {
      const db = await openDb();
      await runTx(db, "readwrite", (store) => store.delete(id));
      db.close();
    } catch {
      // Nothing to delete in IndexedDB.
    }
    try {
      localStorage.removeItem(FALLBACK_PREFIX + id);
    } catch {
      // Ignore storage errors.
    }
  }
}
