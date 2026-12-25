// Key rotation, endorsements, and "verify with history".
//
// ROTATION. A passport can replace its signing key. A rotation record is signed by
// BOTH the old private key and the new private key, so it proves two things at once:
// the old key agreed to the change, and the new key exists and is in control.
// With the record, a reply sealed by the retired key still verifies, as long as it was
// sealed before the rotation took effect. Replies after the rotation need the new key.
//
// ENDORSEMENT. One passport can vouch for another ("vouched by Aria"). The endorsement
// is signed with the endorser's key and names both passport ids and key ids. The trust
// score adds points for endorsements from passports that verify.
//
// LIMIT (stated in the README): a reply's sent_at is written by the sender. Someone
// who still holds a stolen old key could backdate a new reply to before the rotation.
// Publishing the rotation record's time in the notary log narrows that window but only
// the formal retirement of the old key (revocation list) closes it.

import { canonicalize, keyThumbprint, signText, verifyText } from "./crypto.js";
import {
  STATUS,
  envelopeSigningInput,
  validateShape,
  verifyPassportSeal,
  verifySignedMessage,
} from "./passport.js";

export const ROTATION_SCHEMA = "urn:agent-passport-rotation:1";
export const ENDORSEMENT_SCHEMA = "urn:agent-passport-endorsement:1";
export const ROTATION_GRACE_MS = 5 * 60 * 1000;

/** The text signed by both keys in a rotation record. */
export function rotationSigningInput(record) {
  const copy = JSON.parse(JSON.stringify(record));
  delete copy.signatures;
  return canonicalize(copy);
}

/**
 * Make a rotation record: the old key agrees to be replaced by the new key, and the
 * new key agrees to take over. Both private keys are needed.
 */
export async function createRotationRecord({ passport, oldPrivateKey, newPublicJwk, newPrivateKey, newAlgorithm, rotatedAt, reason }) {
  const body = passport.passport;
  const algorithm = newAlgorithm || body.key.algorithm;
  const oldKeyId = body.key.key_id;
  const newKeyId = await keyThumbprint(newPublicJwk);
  if (newKeyId === oldKeyId) {
    throw new Error("The new key is the same as the old key.");
  }
  const record = {
    schema: ROTATION_SCHEMA,
    passport_id: body.id,
    old_key_id: oldKeyId,
    old_public_key_jwk: body.key.public_key_jwk,
    new_key_id: newKeyId,
    new_public_key_jwk: newPublicJwk,
    algorithm,
    rotated_at: rotatedAt,
    reason: String(reason || "Key rotation").slice(0, 200),
  };
  const input = rotationSigningInput(record);
  record.signatures = {
    old: await signText(oldPrivateKey, body.key.algorithm, input),
    new: await signText(newPrivateKey, algorithm, input),
  };
  return record;
}

/** Check a rotation record: key ids match their keys, and both keys signed it. */
export async function verifyRotationRecord(record) {
  if (!record || typeof record !== "object" || record.schema !== ROTATION_SCHEMA) {
    return { ok: false, detail: "Not a rotation record." };
  }
  const fields = ["passport_id", "old_key_id", "old_public_key_jwk", "new_key_id", "new_public_key_jwk", "algorithm", "rotated_at", "signatures"];
  for (const field of fields) {
    if (record[field] === undefined || record[field] === null) {
      return { ok: false, detail: `The rotation record is missing ${field}.` };
    }
  }
  if (Number.isNaN(Date.parse(record.rotated_at))) {
    return { ok: false, detail: "The rotation record has no readable rotated_at time." };
  }
  const oldThumb = await keyThumbprint(record.old_public_key_jwk);
  const newThumb = await keyThumbprint(record.new_public_key_jwk);
  if (oldThumb !== record.old_key_id || newThumb !== record.new_key_id) {
    return { ok: false, detail: "A key id in the rotation record does not match its public key." };
  }
  if (!record.signatures?.old || !record.signatures?.new) {
    return { ok: false, detail: "The rotation record needs a signature from the old key and from the new key." };
  }
  const input = rotationSigningInput(record);
  const oldAlg = record.old_algorithm || record.algorithm;
  const oldOk = await verifyText(record.old_public_key_jwk, oldAlg, record.signatures.old, input);
  const newOk = await verifyText(record.new_public_key_jwk, record.algorithm, record.signatures.new, input);
  if (!oldOk) {
    return { ok: false, detail: "The old key's signature on the rotation record does not check out." };
  }
  if (!newOk) {
    return { ok: false, detail: "The new key's signature on the rotation record does not check out." };
  }
  return { ok: true, detail: `Valid rotation record: ${record.passport_id} replaced key ${record.old_key_id.slice(0, 8)}… with ${record.new_key_id.slice(0, 8)}… on ${record.rotated_at}.` };
}

/** Find the rotation record that links an old key to the passport's current key. */
export function findRotation(records, { passportId, oldKeyId, newKeyId }) {
  const list = Array.isArray(records?.entries) ? records.entries : Array.isArray(records) ? records : [];
  return list.find((record) => record?.passport_id === passportId
    && record.old_key_id === oldKeyId
    && record.new_key_id === newKeyId) || null;
}

/**
 * Verify a signed reply, and if it was sealed with a retired key, follow its rotation
 * record. Returns the same shape as verifySignedMessage, plus `rotation` (or null).
 *
 * Extra deps: rotations = {entries: [...]} (the hosted passports/rotations.json, or a
 * list of records), localRotations = [...] (records made in this browser).
 */
export async function verifyWithHistory(input, deps = {}) {
  const base = await verifySignedMessage(input, deps);
  if (base.status !== "wrong_key" || !base.passport || !base.envelope) {
    return { ...base, rotation: null };
  }
  const passport = base.passport;
  const envelope = base.envelope;
  const now = deps.now ? new Date(deps.now) : new Date();
  const records = [
    ...(Array.isArray(deps.localRotations) ? deps.localRotations : []),
    ...(Array.isArray(deps.rotations?.entries) ? deps.rotations.entries : Array.isArray(deps.rotations) ? deps.rotations : []),
  ];
  const record = findRotation(records, {
    passportId: passport.passport.id,
    oldKeyId: envelope.key_id,
    newKeyId: passport.passport.key.key_id,
  });
  if (!record) {
    return { ...base, rotation: null };
  }
  const recordCheck = await verifyRotationRecord(record);
  const extraChecks = [];
  const rotatedAt = Date.parse(record.rotated_at);
  const rotationTimeOk = !Number.isNaN(rotatedAt) && rotatedAt <= now.getTime() + 60_000;
  const rotationCheck = {
    id: "rotation",
    label: "Key rotation record",
    ok: recordCheck.ok && rotationTimeOk,
    detail: recordCheck.ok
      ? rotationTimeOk
        ? `${recordCheck.detail} The record is signed by both the old key and the new key.`
        : `The rotation record is dated in the future (${record.rotated_at}).`
      : recordCheck.detail,
  };
  extraChecks.push(rotationCheck);
  if (!rotationCheck.ok) {
    return { ...base, checks: [...base.checks, ...extraChecks], rotation: null };
  }
  const sentAt = Date.parse(envelope.sent_at);
  const withinWindow = !Number.isNaN(sentAt) && sentAt <= rotatedAt + ROTATION_GRACE_MS;
  const envelopeSealOk = await verifyText(
    record.old_public_key_jwk,
    envelope.signature.algorithm,
    envelope.signature.value,
    envelopeSigningInput(envelope),
  );
  const replyCheck = {
    id: "reply_seal",
    label: "Reply wax seal (retired key)",
    ok: envelopeSealOk && withinWindow,
    detail: !envelopeSealOk
      ? "The reply's seal does not check out under the retired key either."
      : withinWindow
        ? `The reply was sealed with the retired key ${record.old_key_id.slice(0, 8)}… before the rotation, and the seal checks out.`
        : `The reply is dated ${envelope.sent_at}, after the key was retired on ${record.rotated_at}. A retired key may not sign new replies.`,
  };
  const checks = base.checks.map((item) => {
    if (item.id === "key_binding") {
      return {
        id: "key_binding",
        label: "Key on the seal matches the passport",
        ok: true,
        detail: `The reply was sealed by the retired key ${record.old_key_id.slice(0, 8)}…, which the rotation record ties to the registered key ${record.new_key_id.slice(0, 8)}….`,
      };
    }
    if (item.id === "reply_seal") return replyCheck;
    return item;
  });
  checks.push(...extraChecks);

  const sealCheck = checks.find((item) => item.id === "passport_seal");
  const revokedCheck = checks.find((item) => item.id === "revocation");
  const oldKeyRevocation = [
    ...(Array.isArray(deps.revocations?.entries) ? deps.revocations.entries : []),
    ...(Array.isArray(deps.localRevocations) ? deps.localRevocations : []),
  ].find((entry) => entry && entry.passport_id === passport.passport.id && entry.key_id === record.old_key_id) || null;
  const validityCheck = checks.find((item) => item.id === "validity");
  let status;
  let summary;
  const name = passport.passport.name;
  if (!sealCheck?.ok || !envelopeSealOk) {
    status = "tampered";
    summary = `STOP. This reply does not match its seal under the retired key or the passport was changed after sealing.`;
  } else if (!withinWindow) {
    status = "wrong_key";
    summary = `STOP. This reply names the retired key for ${name}, but it is dated after that key was retired on ${record.rotated_at}. Do not trust it.`;
  } else if (revokedCheck && revokedCheck.ok === false) {
    status = "revoked";
    summary = `This reply carries a valid seal from ${name}'s retired key, but ${revokedCheck.detail}`;
  } else if (oldKeyRevocation) {
    status = "revoked";
    summary = `This reply carries a valid seal from ${name}'s retired key, but that key is revoked: ${oldKeyRevocation.reason || "no reason was given."} (revoked on ${oldKeyRevocation.revoked_at}).`;
  } else if (validityCheck && validityCheck.ok === false) {
    status = "expired";
    summary = `The seal is genuine (from ${name}'s retired key), but ${validityCheck.detail}`;
  } else {
    status = "valid";
    summary = `This reply was sealed by ${name}'s retired key ${record.old_key_id.slice(0, 8)}… before the key was rotated on ${record.rotated_at}. The rotation record is signed by both keys, so the reply was genuine when sent.`;
  }
  return {
    ...base,
    status,
    verdict: STATUS[status],
    summary,
    checks,
    rotation: record,
  };
}

// ------------------------------------------------------------------ endorsements

/** The text an endorser signs. */
export function endorsementSigningInput(endorsement) {
  const copy = JSON.parse(JSON.stringify(endorsement));
  delete copy.signature;
  return canonicalize(copy);
}

/** One passport vouches for another. Signed with the endorser's private key. */
export async function createEndorsement({ fromPassport, privateKey, toPassport, statement, issuedAt, expiresAt }) {
  const from = (fromPassport.passport || fromPassport);
  const to = (toPassport.passport || toPassport);
  const endorsement = {
    schema: ENDORSEMENT_SCHEMA,
    from: { passport_id: from.id, key_id: from.key.key_id },
    to: { passport_id: to.id, key_id: to.key.key_id },
    statement: String(statement || `${from.name} vouches for ${to.name}.`).slice(0, 240),
    issued_at: issuedAt,
    expires_at: expiresAt || null,
  };
  endorsement.signature = {
    algorithm: from.key.algorithm,
    value: await signText(privateKey, from.key.algorithm, endorsementSigningInput(endorsement)),
  };
  return endorsement;
}

/**
 * Check one endorsement against the endorser's passport.
 * deps: {loadPassport?, endorser?: passport, now?}
 */
export async function verifyEndorsement(endorsement, deps = {}) {
  if (!endorsement || endorsement.schema !== ENDORSEMENT_SCHEMA || !endorsement.from || !endorsement.to) {
    return { ok: false, detail: "Not an endorsement record." };
  }
  const now = deps.now ? new Date(deps.now) : new Date();
  let endorser = deps.endorser || null;
  if (!endorser && typeof deps.loadPassport === "function") {
    const wanted = deps.endorserUrl || `passports/${endorsement.from.passport_id}.json`;
    const loaded = await deps.loadPassport(wanted);
    endorser = loaded?.ok ? loaded.passport : null;
  }
  if (!endorser || !endorser.passport) {
    return { ok: false, detail: `Could not load the endorser's passport "${endorsement.from.passport_id}".` };
  }
  if (validateShape(endorser).length) {
    return { ok: false, detail: "The endorser's passport is not valid." };
  }
  if (endorser.passport.id !== endorsement.from.passport_id || endorser.passport.key.key_id !== endorsement.from.key_id) {
    return { ok: false, detail: "The endorsement does not match the endorser's registered passport and key." };
  }
  const seal = await verifyPassportSeal(endorser);
  if (!seal.ok) {
    return { ok: false, detail: "The endorser's own passport seal does not check out." };
  }
  const good = await verifyText(
    endorser.passport.key.public_key_jwk,
    endorsement.signature.algorithm,
    endorsement.signature.value,
    endorsementSigningInput(endorsement),
  );
  if (!good) {
    return { ok: false, detail: "The endorsement signature does not check out." };
  }
  if (endorsement.expires_at && now.getTime() > Date.parse(endorsement.expires_at)) {
    return { ok: false, detail: `The endorsement expired on ${endorsement.expires_at}.` };
  }
  return {
    ok: true,
    endorser,
    detail: `Vouched for by ${endorser.passport.name} (${endorser.passport.id}): "${endorsement.statement}"`,
  };
}

/** Verify every endorsement that points at a passport. */
export async function endorsementsFor(passport, endorsements, deps = {}) {
  const target = passport.passport || passport;
  const list = Array.isArray(endorsements) ? endorsements : Array.isArray(endorsements?.entries) ? endorsements.entries : [];
  const results = [];
  for (const endorsement of list) {
    if (endorsement?.to?.passport_id !== target.id || endorsement?.to?.key_id !== target.key.key_id) continue;
    const check = await verifyEndorsement(endorsement, deps);
    results.push({ ...check, endorsement });
  }
  return results;
}
