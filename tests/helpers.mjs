// Re-exports the crypto helpers the tests use, plus one test-only helper that tries to
// export a private key. The page never calls that helper.

export {
  canonicalize,
  generateKeyPair,
  keyThumbprint,
  signText,
  verifyText,
  importPrivateKey,
} from "../js/crypto.js";

/** Try to export a private key. Used to prove a stored key is not extractable. */
export async function exportPrivateKeyForTest(privateKey) {
  return globalThis.crypto.subtle.exportKey("jwk", privateKey);
}
