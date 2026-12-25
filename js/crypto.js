// Small, dependency-free crypto helpers for Agent Passport.
//
// Everything runs in the visitor's browser with the Web Crypto API. No key, message
// or passport ever leaves the page for a server owned by this site. The same module
// also runs in Node.js 22+ (for the fixture builder and the tests), because both
// browsers and Node expose the same standard `crypto.subtle`.
//
// Algorithms: Ed25519 when the platform has it (all current browsers and Node 22+),
// with ECDSA P-256 (ES256) as an automatic fallback.

/** Base64url without padding, from bytes. */
export function toB64url(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < view.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, view.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Bytes from base64url (accepts base64 too, and missing padding). */
export function fromB64url(text) {
  if (typeof text !== "string") {
    throw new Error("Expected a base64url string.");
  }
  const clean = text.replace(/-/g, "+").replace(/_/g, "/").trim();
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) {
    throw new Error("Not valid base64url text.");
  }
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** UTF-8 bytes of a string. */
export function utf8(text) {
  return new TextEncoder().encode(text);
}

/**
 * Canonical JSON: object keys sorted, no whitespace, arrays in order.
 * Two parties who hold the same data get the same bytes, so a signature over
 * those bytes stays valid after the file is pretty-printed or re-ordered.
 */
export function canonicalize(value) {
  if (value === null) {
    return "null";
  }
  const type = typeof value;
  if (type === "string" || type === "boolean") {
    return JSON.stringify(value);
  }
  if (type === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize a non-finite number.");
    }
    return JSON.stringify(value);
  }
  if (type === "undefined" || type === "function" || type === "symbol") {
    return undefined;
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => {
      const encoded = canonicalize(item);
      return encoded === undefined ? "null" : encoded;
    });
    return `[${items.join(",")}]`;
  }
  if (type === "object") {
    const parts = [];
    for (const key of Object.keys(value).sort()) {
      const encoded = canonicalize(value[key]);
      if (encoded !== undefined) {
        parts.push(`${JSON.stringify(key)}:${encoded}`);
      }
    }
    return `{${parts.join(",")}}`;
  }
  return undefined;
}

/** SHA-256 of bytes, as bytes. */
export async function sha256(bytes) {
  return new Uint8Array(await globalThis.crypto.subtle.digest("SHA-256", bytes));
}

/** SHA-256 of a string, as lowercase hex. */
export async function sha256Hex(text) {
  const digest = await sha256(utf8(text));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** A URL-safe random identifier, e.g. "ap-3f9c1a2b". */
export function randomId(prefix = "ap", bytes = 8) {
  const data = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(data);
  return `${prefix}-${[...data].map((b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** The parameters Web Crypto uses for an algorithm name. */
function algorithmParams(algorithm, usage) {
  if (algorithm === "Ed25519") {
    return "Ed25519";
  }
  if (algorithm === "ECDSA-P256") {
    return { name: "ECDSA", namedCurve: "P-256" };
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** The JWK `alg` field (informational, not used for key import). */
export function jwkAlg(algorithm) {
  if (algorithm === "Ed25519") return "EdDSA";
  if (algorithm === "ECDSA-P256") return "ES256";
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** The public JWK fields only, so no private material can ever be published. */
export function publicJwkFields(jwk) {
  const clean = { kty: jwk.kty, crv: jwk.crv, x: jwk.x };
  if (jwk.y) clean.y = jwk.y;
  return clean;
}

/**
 * JWK thumbprint (RFC 7638 style), a short stable name for a public key.
 * The verifier recomputes it from the public key and compares it with key_id,
 * so a passport file cannot quietly swap the key under the same key_id.
 */
export async function keyThumbprint(publicJwk) {
  const fields = publicJwkFields(publicJwk);
  // Required members in lexicographic order per RFC 7638, SHA-256, base64url.
  const ordered = {};
  for (const key of Object.keys(fields).sort()) {
    ordered[key] = fields[key];
  }
  const digest = await sha256(utf8(JSON.stringify(ordered)));
  return toB64url(digest);
}

/** Whether this platform can do Ed25519 in Web Crypto. */
let ed25519Support = null;
export async function supportsEd25519() {
  if (ed25519Support === null) {
    ed25519Support = (async () => {
      try {
        await globalThis.crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
        return true;
      } catch {
        return false;
      }
    })();
  }
  return ed25519Support;
}

/** The best algorithm this platform supports. */
export async function preferredAlgorithm() {
  return (await supportsEd25519()) ? "Ed25519" : "ECDSA-P256";
}

/**
 * Make a new signing key pair.
 *
 * The public key comes back as a JWK. The private key stays a CryptoKey object and
 * is never exported here: the page stores it non-extractable in IndexedDB. When
 * `extractable` is true (used only by the fixture builder and tests) the private
 * JWK is returned too.
 *
 * :return: {algorithm, publicJwk, privateKey, privateJwk?}
 */
export async function generateKeyPair(algorithm, extractable = false) {
  const subtle = globalThis.crypto.subtle;
  if (algorithm === "Ed25519") {
    const pair = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
    const publicJwk = publicJwkFields(await subtle.exportKey("jwk", pair.publicKey));
    let privateKey = pair.privateKey;
    let privateJwk;
    if (extractable) {
      privateJwk = await subtle.exportKey("jwk", pair.privateKey);
    } else {
      // Re-import the private key as non-extractable, then let the exportable one go.
      const raw = await subtle.exportKey("jwk", pair.privateKey);
      privateKey = await subtle.importKey("jwk", raw, { name: "Ed25519" }, false, ["sign"]);
    }
    return { algorithm, publicJwk, privateKey, ...(privateJwk ? { privateJwk } : {}) };
  }
  if (algorithm === "ECDSA-P256") {
    const pair = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    const publicJwk = publicJwkFields(await subtle.exportKey("jwk", pair.publicKey));
    let privateKey = pair.privateKey;
    let privateJwk;
    if (extractable) {
      privateJwk = await subtle.exportKey("jwk", pair.privateKey);
    } else {
      const raw = await subtle.exportKey("jwk", pair.privateKey);
      privateKey = await subtle.importKey("jwk", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    }
    return { algorithm, publicJwk, privateKey, ...(privateJwk ? { privateJwk } : {}) };
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** Import a public JWK as a verification key. */
export async function importPublicKey(publicJwk, algorithm) {
  const fields = publicJwkFields(publicJwk);
  if (algorithm === "Ed25519") {
    return globalThis.crypto.subtle.importKey("jwk", fields, { name: "Ed25519" }, true, ["verify"]);
  }
  if (algorithm === "ECDSA-P256") {
    return globalThis.crypto.subtle.importKey("jwk", fields, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** Import a private JWK. Only the fixture builder, tests and the storage fallback use this. */
export async function importPrivateKey(privateJwk, algorithm) {
  const fields = { ...privateJwk };
  delete fields.key_ops;
  delete fields.ext;
  delete fields.alg;
  if (algorithm === "Ed25519") {
    return globalThis.crypto.subtle.importKey("jwk", fields, { name: "Ed25519" }, false, ["sign"]);
  }
  if (algorithm === "ECDSA-P256") {
    return globalThis.crypto.subtle.importKey("jwk", fields, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** Seal bytes with a private key. Returns the signature bytes. */
export async function signBytes(privateKey, algorithm, bytes) {
  const subtle = globalThis.crypto.subtle;
  if (algorithm === "Ed25519") {
    return new Uint8Array(await subtle.sign("Ed25519", privateKey, bytes));
  }
  if (algorithm === "ECDSA-P256") {
    const signature = new Uint8Array(await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, bytes));
    return signature;
  }
  throw new Error(`Unsupported algorithm: ${algorithm}`);
}

/** Check a signature against a public key. Never throws: returns true or false. */
export async function verifyBytes(publicKey, algorithm, signatureBytes, bytes) {
  try {
    const subtle = globalThis.crypto.subtle;
    if (algorithm === "Ed25519") {
      return await subtle.verify("Ed25519", publicKey, signatureBytes, bytes);
    }
    if (algorithm === "ECDSA-P256") {
      return await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, signatureBytes, bytes);
    }
    return false;
  } catch {
    return false;
  }
}

/** Sign a string and return a base64url signature. */
export async function signText(privateKey, algorithm, text) {
  return toB64url(await signBytes(privateKey, algorithm, utf8(text)));
}

/** Check a base64url signature over a string. */
export async function verifyText(publicJwk, algorithm, signatureB64url, text) {
  try {
    const key = await importPublicKey(publicJwk, algorithm);
    return await verifyBytes(key, algorithm, fromB64url(signatureB64url), utf8(text));
  } catch {
    return false;
  }
}

/** Short fingerprint for display: first 8 and last 4 characters of a key_id. */
export function shortKeyId(keyId) {
  if (typeof keyId !== "string" || keyId.length < 16) {
    return keyId || "";
  }
  return `${keyId.slice(0, 8)}…${keyId.slice(-4)}`;
}

export { algorithmParams };
