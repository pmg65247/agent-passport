// The Agent Passport notary: an append-only, hash-chained, signed log.
//
// A notary log is one JSON file (notary/log.json on this site). Each entry names the
// hash of the entry before it, and the notary signs the entry. So:
//   - if anyone edits or removes an old entry, every later hash changes;
//   - if anyone rewrites the chain from scratch, the signatures no longer match the
//     notary's public key;
//   - a revocation in the log can be shown to anyone with its index and its hash.
//
// What a chain alone cannot do is stop the host from serving an OLDER copy of the log
// (a "rollback"). That is why the site also publishes a signed checkpoint with the
// length and head hash (notary/checkpoint.json), and why a real operator should copy
// each checkpoint somewhere they do not control (a second host, a public repo commit,
// or a witness service). See README "Notary log" for the honest limits.

import { canonicalize, keyThumbprint, sha256, signText, toB64url, utf8, verifyText } from "./crypto.js";

export const NOTARY_SCHEMA = "urn:agent-passport-notary:1";
export const NOTARY_CHECKPOINT_SCHEMA = "urn:agent-passport-notary-checkpoint:1";
export const ENTRY_TYPES = ["revocation", "directory_update", "rotation", "endorsement"];

/** The hash of one entry: SHA-256 over its canonical fields without the signature. */
export async function notaryEntryHash(entry) {
  const body = {
    seq: entry.seq,
    prev_hash: entry.prev_hash,
    type: entry.type,
    recorded_at: entry.recorded_at,
    payload: entry.payload,
  };
  return toB64url(await sha256(utf8(canonicalize(body))));
}

/** The exact text the notary signs for an entry (everything except the signature). */
export function notaryEntrySigningInput(entry) {
  return canonicalize({
    seq: entry.seq,
    prev_hash: entry.prev_hash,
    type: entry.type,
    recorded_at: entry.recorded_at,
    payload: entry.payload,
    hash: entry.hash,
  });
}

/** Start an empty notary log with a fresh notary key pair (used by the build script). */
export async function createNotaryLog({ name = "Agent Passport Notary", notaryPublicJwk, algorithm, createdAt }) {
  const keyId = await keyThumbprint(notaryPublicJwk);
  return {
    schema: NOTARY_SCHEMA,
    name,
    created_at: createdAt,
    notary_key: { algorithm, key_id: keyId, public_key_jwk: notaryPublicJwk },
    entries: [],
  };
}

/** Append one signed entry to a log. seq = length, prev_hash = last entry's hash ("" for the first). */
export async function appendNotaryEntry(log, { type, payload, recordedAt, privateKey, algorithm }) {
  if (!ENTRY_TYPES.includes(type)) {
    throw new Error(`Unknown notary entry type: ${type}`);
  }
  const entries = log.entries;
  const seq = entries.length;
  const prev_hash = seq === 0 ? "" : entries[seq - 1].hash;
  const entry = {
    seq,
    prev_hash,
    type,
    recorded_at: recordedAt,
    payload: payload && typeof payload === "object" ? payload : {},
  };
  entry.hash = await notaryEntryHash(entry);
  entry.signature = {
    algorithm: algorithm || log.notary_key.algorithm,
    value: await signText(privateKey, algorithm || log.notary_key.algorithm, notaryEntrySigningInput(entry)),
  };
  entries.push(entry);
  return entry;
}

/**
 * Check the whole log: schema, notary key fingerprint, contiguous sequence numbers,
 * hash links, recomputed hashes, notary signatures and non-decreasing times.
 * Fail closed: any broken link makes ok false and names the first problem.
 */
export async function verifyNotaryLog(log) {
  const problems = [];
  if (!log || typeof log !== "object" || log.schema !== NOTARY_SCHEMA) {
    return { ok: false, length: 0, head: "", detail: "This is not a notary log.", problems: ["schema"] };
  }
  const key = log.notary_key;
  if (!key || !key.public_key_jwk || !key.algorithm || !key.key_id) {
    return { ok: false, length: 0, head: "", detail: "The notary log has no notary key.", problems: ["notary_key"] };
  }
  const thumb = await keyThumbprint(key.public_key_jwk);
  if (thumb !== key.key_id) {
    problems.push("The notary key_id does not match its public key.");
  }
  const entries = Array.isArray(log.entries) ? log.entries : [];
  let prevHash = "";
  let prevTime = -Infinity;
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object") {
      problems.push(`Entry ${i} is not an object.`);
      break;
    }
    if (entry.seq !== i) {
      problems.push(`Entry ${i} has seq ${entry.seq}: an entry is missing or out of order.`);
    }
    if ((entry.prev_hash || "") !== prevHash) {
      problems.push(`Entry ${i} does not link to the hash of entry ${i - 1}: the chain is broken.`);
    }
    if (!ENTRY_TYPES.includes(entry.type)) {
      problems.push(`Entry ${i} has an unknown type "${entry.type}".`);
    }
    const time = Date.parse(entry.recorded_at);
    if (Number.isNaN(time)) {
      problems.push(`Entry ${i} has no readable recorded_at.`);
    } else if (time < prevTime) {
      problems.push(`Entry ${i} is dated before the entry before it.`);
    } else {
      prevTime = time;
    }
    const expected = await notaryEntryHash(entry);
    if (expected !== entry.hash) {
      problems.push(`Entry ${i} was changed after the notary hashed it (its hash does not match its content).`);
    }
    const signed = entry.signature && typeof entry.signature.value === "string" && entry.signature.value;
    if (!signed) {
      problems.push(`Entry ${i} has no notary signature.`);
    } else {
      const good = await verifyText(key.public_key_jwk, key.algorithm, entry.signature.value, notaryEntrySigningInput(entry));
      if (!good) {
        problems.push(`Entry ${i} is not signed by the notary key.`);
      }
    }
    prevHash = entry.hash || "";
    if (problems.length >= 5) break;
  }
  const ok = problems.length === 0;
  const head = entries.length ? entries[entries.length - 1].hash : "";
  return {
    ok,
    length: entries.length,
    head,
    created_at: log.created_at,
    notary_key_id: key.key_id,
    detail: ok
      ? `The notary log is intact: ${entries.length} entries, each signed by the notary and linked to the one before (head ${head.slice(0, 12)}…).`
      : `The notary log failed its check: ${problems[0]}`,
    problems,
  };
}

/** All entries matching a filter, e.g. {type: "revocation", passport_id: "quiz-sprite"}. */
export function findNotaryEntries(log, filter = {}) {
  const entries = Array.isArray(log?.entries) ? log.entries : [];
  return entries.filter((entry) => {
    if (filter.type && entry.type !== filter.type) return false;
    if (filter.passport_id && entry.payload?.passport_id !== filter.passport_id) return false;
    if (filter.key_id && entry.payload?.key_id !== filter.key_id) return false;
    return true;
  });
}

/**
 * Build the proof that a passport (or one of its keys) was revoked at a given time.
 * The proof carries the entry and the chain facts a person can check by hand.
 */
export async function revocationProof(log, passportId, keyId) {
  const check = await verifyNotaryLog(log);
  if (!check.ok) {
    return { ok: false, detail: `The notary log is not trustworthy: ${check.detail}` };
  }
  const entries = findNotaryEntries(log, { type: "revocation", passport_id: passportId });
  const entry = keyId ? entries.find((item) => !item.payload.key_id || item.payload.key_id === keyId) : entries[0];
  if (!entry) {
    return { ok: false, detail: `The notary log has no revocation for "${passportId}"${keyId ? " with this key" : ""}.` };
  }
  return {
    ok: true,
    entry,
    index: entry.seq,
    length: check.length,
    head: check.head,
    link_ok: entry.seq === 0 || log.entries[entry.seq - 1].hash === entry.prev_hash,
    detail: `Notary entry #${entry.seq} records that "${passportId}" was revoked at ${entry.payload.revoked_at || entry.recorded_at}`
      + `${entry.payload.reason ? `: ${entry.payload.reason}` : "."} The entry is signed by the notary and sits in a chain of ${check.length} entries (head ${check.head.slice(0, 12)}…).`
      + " Nobody can hide it without breaking the chain or the notary signature.",
  };
}

/** A compact, signed checkpoint of the log head: length + hash + time. */
export async function createCheckpoint(log, { privateKey, algorithm, createdAt }) {
  const key = log.notary_key;
  const checkpoint = {
    schema: NOTARY_CHECKPOINT_SCHEMA,
    length: log.entries.length,
    head: log.entries.length ? log.entries[log.entries.length - 1].hash : "",
    computed_at: createdAt,
    notary_key_id: key.key_id,
  };
  checkpoint.signature = {
    algorithm: key.algorithm,
    value: await signText(privateKey, algorithm || key.algorithm, canonicalize(checkpoint)),
  };
  return checkpoint;
}

/** Check that a checkpoint is signed by the same notary key and names this log's head. */
export async function verifyCheckpoint(checkpoint, log) {
  if (!checkpoint || checkpoint.schema !== NOTARY_CHECKPOINT_SCHEMA || !checkpoint.signature) {
    return { ok: false, detail: "No readable notary checkpoint." };
  }
  const key = log?.notary_key;
  if (!key) {
    return { ok: false, detail: "The notary log has no notary key." };
  }
  const copy = {
    schema: checkpoint.schema,
    length: checkpoint.length,
    head: checkpoint.head,
    computed_at: checkpoint.computed_at,
    notary_key_id: checkpoint.notary_key_id,
  };
  const good = await verifyText(key.public_key_jwk, key.algorithm, checkpoint.signature.value, canonicalize(copy));
  if (!good) {
    return { ok: false, detail: "The checkpoint signature does not match the notary key." };
  }
  const entries = Array.isArray(log.entries) ? log.entries : [];
  const last = entries.length ? entries[entries.length - 1].hash : "";
  if (checkpoint.length !== entries.length || checkpoint.head !== last) {
    return { ok: false, detail: `The log has ${entries.length} entries (head ${last.slice(0, 12)}…) but the checkpoint names ${checkpoint.length} (head ${String(checkpoint.head).slice(0, 12)}…). The log was rolled back or replaced.` };
  }
  return { ok: true, detail: `The checkpoint matches the log: ${checkpoint.length} entries, head ${checkpoint.head.slice(0, 12)}….` };
}
