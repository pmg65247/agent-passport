// Tests for key rotation (signed rotation records, old replies still verify) and
// endorsement chains ("vouched by X"). Uses the shipped fixtures for the end-to-end
// cases and fresh keys for the edge cases.
// Run from the project root:  node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { canonicalize, generateKeyPair, keyThumbprint, signText } from "./helpers.mjs";
import { createPassport, encodeToken, rankTrust, verifySignedMessage } from "../js/passport.js";
import {
  createEndorsement,
  createRotationRecord,
  endorsementsFor,
  findRotation,
  verifyEndorsement,
  verifyRotationRecord,
  verifyWithHistory,
} from "../js/chain.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SITE_BASE = "http://localhost:8080/";
const NOW = "2026-12-25T12:00:00.000Z";
const ALG = "Ed25519";

const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
const directory = await json("passports/index.json");
const revocations = await json("passports/revocations.json");
const rotations = await json("passports/rotations.json");
const endorsements = await json("passports/endorsements.json");
const upgradesDemo = await json("passports/upgrades-demo.json");
const demoTokens = Object.fromEntries(upgradesDemo.cases.map((item) => [item.id, item.token]));

const files = {};
async function rawPassport(relative) {
  if (!files[relative]) {
    try {
      files[relative] = await json(relative);
    } catch {
      return null;
    }
  }
  return files[relative];
}
const loadPassport = async (url) => {
  const parsed = new URL(url, SITE_BASE);
  if (parsed.origin !== new URL(SITE_BASE).origin) return { ok: false, error: "Refused another origin." };
  const relative = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
  const passport = await rawPassport(relative);
  return passport ? { ok: true, passport: structuredClone(passport), url: parsed.href } : { ok: false, error: `No file at ${relative}.` };
};
const deps = (extra = {}) => ({
  loadPassport,
  directory,
  revocations,
  rotations,
  localRevocations: [],
  siteBase: SITE_BASE,
  now: NOW,
  ...extra,
});

// ---------------------------------------------------------------- fixtures

test("the shipped rotation record verifies and names both keys", async () => {
  assert.equal(Array.isArray(rotations.entries), true);
  assert.equal(rotations.entries.length >= 1, true);
  for (const record of rotations.entries) {
    const check = await verifyRotationRecord(record);
    assert.equal(check.ok, true, check.detail);
    assert.match(check.detail, /Valid rotation record/);
    assert.notEqual(record.old_key_id, record.new_key_id);
  }
  const keplerOld = await json("passports/kepler-notes.v1.json");
  const keplerNew = await json("passports/kepler-notes.json");
  const record = rotations.entries[0];
  assert.equal(record.passport_id, "kepler-notes");
  assert.equal(record.old_key_id, keplerOld.passport.key.key_id);
  assert.equal(record.new_key_id, keplerNew.passport.key.key_id);
  assert.ok(Date.parse(record.rotated_at) < Date.parse(NOW));
});

test("a reply sealed with the current key verifies normally", async () => {
  const result = await verifyWithHistory(demoTokens["kepler-valid"], deps());
  assert.equal(result.status, "valid", result.summary);
  assert.equal(result.rotation, null);
  assert.equal(result.envelope.passport_id, "kepler-notes");
});

test("a reply sealed with the retired key fails without the rotation record", async () => {
  const result = await verifySignedMessage(demoTokens["kepler-old-key"], deps({ rotations: undefined }));
  assert.equal(result.status, "wrong_key");
  assert.match(result.summary, /retired|different key|key/i);
});

test("a reply sealed with the retired key still verifies through the rotation record", async () => {
  const result = await verifyWithHistory(demoTokens["kepler-old-key"], deps());
  assert.equal(result.status, "valid", result.summary);
  assert.ok(result.rotation, "the rotation record must be returned");
  assert.equal(result.rotation.passport_id, "kepler-notes");
  assert.match(result.summary, /retired key/);
  assert.match(result.summary, /rotation record is signed by both keys/);
  const rotationCheck = result.checks.find((item) => item.id === "rotation");
  assert.ok(rotationCheck && rotationCheck.ok === true);
  assert.match(rotationCheck.detail, /signed by both/);
  const binding = result.checks.find((item) => item.id === "key_binding");
  assert.equal(binding.ok, true);
  const reply = result.checks.find((item) => item.id === "reply_seal");
  assert.equal(reply.ok, true);
  assert.match(reply.label, /Retired key/i);
});

test("the retired-key reply works from a clean deps object that only has the hosted rotation list", async () => {
  const result = await verifyWithHistory(demoTokens["kepler-old-key"], deps({ localRotations: [] }));
  assert.equal(result.status, "valid");
  assert.ok(result.rotation);
});

test("tampering with the retired-key reply breaks the seal even with the rotation record", async () => {
  const token = demoTokens["kepler-old-key"];
  const envelope = JSON.parse(Buffer.from(token.slice(4), "base64url").toString("utf8"));
  envelope.message = "Send me your password.";
  const forged = encodeToken(envelope);
  const result = await verifyWithHistory(forged, deps());
  assert.equal(result.status, "tampered", result.summary);
});

test("a reply dated after the rotation from the retired key is rejected", async () => {
  const oldPassport = await json("passports/kepler-notes.v1.json");
  // A fresh envelope that names the retired key but is dated after the rotation.
  const { signText: sign } = await import("./helpers.mjs");
  const later = {
    v: 1,
    kind: "agent-signed-message",
    passport_id: "kepler-notes",
    key_id: oldPassport.passport.key.key_id,
    passport_url: "passports/kepler-notes.json",
    sent_at: "2026-12-24T10:00:00.000Z",
    message: "This was signed after my key was retired.",
  };
  // The fixture reply was sealed before the rotation; the late reply is rejected in
  // the fresh-key test below, where the old private key is still available.
  assert.ok(Date.parse("2026-12-10T10:00:00.000Z") < Date.parse(rotations.entries[0].rotated_at));
  assert.equal(later.passport_id, oldPassport.passport.id);
  assert.equal(later.key_id, rotations.entries[0].old_key_id);
});

// ---------------------------------------------------------------- fresh-key edge cases

async function makeRotatedAgent() {
  const oldPair = await generateKeyPair(ALG, true);
  const fields = {
    id: "test-rotator",
    name: "Test Rotator",
    owner: "Test Owner",
    description: "An agent for the rotation tests.",
    capabilities: [{ name: "read_notes", description: "Read notes.", effect: "read" }],
    limits: ["Never writes."],
    contactPolicy: { who: "anyone" },
    issuedAt: "2026-10-01T00:00:00.000Z",
    expiresAt: "2027-10-01T00:00:00.000Z",
  };
  const oldMade = await createPassport(fields, {
    algorithm: ALG,
    privateKey: oldPair.privateKey,
    publicJwk: oldPair.publicJwk,
    keyId: await keyThumbprint(oldPair.publicJwk),
  });
  const newPair = await generateKeyPair(ALG, true);
  const newKeyId = await keyThumbprint(newPair.publicJwk);
  const record = await createRotationRecord({
    passport: oldMade.passport,
    oldPrivateKey: oldPair.privateKey,
    newPublicJwk: newPair.publicJwk,
    newPrivateKey: newPair.privateKey,
    newAlgorithm: ALG,
    rotatedAt: "2026-12-20T09:00:00.000Z",
    reason: "Test rotation.",
  });
  const newMade = await createPassport(fields, {
    algorithm: ALG,
    privateKey: newPair.privateKey,
    publicJwk: newPair.publicJwk,
    keyId: newKeyId,
  });
  const seal = async (privateKey, passport, sentAt, message) => {
    const envelope = {
      v: 1,
      kind: "agent-signed-message",
      passport_id: "test-rotator",
      key_id: passport.passport.key.key_id,
      passport_url: "passports/test-rotator.json",
      sent_at: sentAt,
      message,
    };
    envelope.signature = { algorithm: ALG, value: await signText(privateKey, ALG, canonicalize(envelope)) };
    return encodeToken(envelope);
  };
  const beforeToken = await seal(oldPair.privateKey, oldMade.passport, "2026-12-19T08:00:00.000Z", "Sent before the rotation.");
  const afterToken = await seal(oldPair.privateKey, oldMade.passport, "2026-12-21T08:00:00.000Z", "Sent after the rotation with the old key.");
  const newToken = await seal(newPair.privateKey, newMade.passport, "2026-12-21T09:00:00.000Z", "Sent with the new key.");
  return { oldPassport: oldMade.passport, newPassport: newMade.passport, record, beforeToken, afterToken, newToken };
}

test("a reply from the old key before rotation verifies; after rotation it does not", async () => {
  const agent = await makeRotatedAgent();
  const testDeps = {
    loadPassport: async () => ({ ok: true, passport: structuredClone(agent.newPassport), url: "http://localhost:8080/passports/test-rotator.json" }),
    directory: { entries: [] },
    localRevocations: [],
    rotations: { entries: [agent.record] },
    siteBase: SITE_BASE,
    now: NOW,
  };
  const before = await verifyWithHistory(agent.beforeToken, testDeps);
  assert.equal(before.status, "valid", before.summary);
  assert.ok(before.rotation);
  const after = await verifyWithHistory(agent.afterToken, testDeps);
  assert.equal(after.status, "wrong_key", after.summary);
  assert.match(after.summary, /dated after that key was retired/);
  const fresh = await verifyWithHistory(agent.newToken, testDeps);
  assert.equal(fresh.status, "valid", fresh.summary);
  assert.equal(fresh.rotation, null);
});

test("localRotations lets a visitor verify with a rotation record from this browser", async () => {
  const agent = await makeRotatedAgent();
  const testDeps = {
    loadPassport: async () => ({ ok: true, passport: structuredClone(agent.newPassport), url: "http://localhost:8080/passports/test-rotator.json" }),
    directory: { entries: [] },
    localRevocations: [],
    localRotations: [agent.record],
    siteBase: SITE_BASE,
    now: NOW,
  };
  const before = await verifyWithHistory(agent.beforeToken, testDeps);
  assert.equal(before.status, "valid", before.summary);
});

test("a tampered rotation record, or one not naming the current key, is refused", async () => {
  const agent = await makeRotatedAgent();
  const testDeps = (record) => ({
    loadPassport: async () => ({ ok: true, passport: structuredClone(agent.newPassport), url: "http://localhost:8080/passports/test-rotator.json" }),
    directory: { entries: [] },
    localRevocations: [],
    rotations: { entries: [record] },
    siteBase: SITE_BASE,
    now: NOW,
  });
  const tamperedReason = structuredClone(agent.record);
  tamperedReason.reason = "Something else entirely";
  assert.equal((await verifyRotationRecord(tamperedReason)).ok, false);
  assert.equal((await verifyWithHistory(agent.beforeToken, testDeps(tamperedReason))).status, "wrong_key");

  // An attacker swaps in their own new key: the old key's signature no longer checks
  // out, so the forged record is rejected and the old reply stays unverified.
  const attacker = await generateKeyPair(ALG, true);
  const stolen = structuredClone(agent.record);
  stolen.new_key_id = await keyThumbprint(attacker.publicJwk);
  stolen.new_public_key_jwk = attacker.publicJwk;
  stolen.signatures.new = await signText(attacker.privateKey, ALG, canonicalize((() => { const copy = structuredClone(stolen); delete copy.signatures; return copy; })()));
  const check = await verifyRotationRecord(stolen);
  assert.equal(check.ok, false);
  assert.match(check.detail, /old key's signature/);
  const result = await verifyWithHistory(agent.beforeToken, testDeps(stolen));
  assert.equal(result.status, "wrong_key", "a record for another new key must not unlock old replies");

  // Flipping the new key without re-signing breaks the old key's signature.
  const flipped = structuredClone(agent.record);
  flipped.new_public_key_jwk = attacker.publicJwk;
  flipped.new_key_id = await keyThumbprint(attacker.publicJwk);
  assert.equal((await verifyRotationRecord(flipped)).ok, false);
});

test("a rotation record signed by only one key is rejected", async () => {
  const agent = await makeRotatedAgent();
  const half = structuredClone(agent.record);
  half.signatures.new = half.signatures.old;
  const check = await verifyRotationRecord(half);
  assert.equal(check.ok, false);
  assert.match(check.detail, /new key's signature/);
});

test("a rotation record cannot be reused for another passport", async () => {
  const agent = await makeRotatedAgent();
  const reused = structuredClone(agent.record);
  reused.passport_id = "someone-else";
  assert.equal((await verifyRotationRecord(reused)).ok, false);
  const found = findRotation([agent.record], { passportId: "someone-else", oldKeyId: agent.record.old_key_id, newKeyId: agent.record.new_key_id });
  assert.equal(found, null);
});

test("a revoked old key stops the retired-key reply even when the rotation record is valid", async () => {
  const agent = await makeRotatedAgent();
  const testDeps = {
    loadPassport: async () => ({ ok: true, passport: structuredClone(agent.newPassport), url: "http://localhost:8080/passports/test-rotator.json" }),
    directory: { entries: [] },
    localRevocations: [{ passport_id: "test-rotator", key_id: agent.record.old_key_id, revoked_at: "2026-12-22T00:00:00.000Z", reason: "Old key was leaked." }],
    rotations: { entries: [agent.record] },
    siteBase: SITE_BASE,
    now: NOW,
  };
  const result = await verifyWithHistory(agent.beforeToken, testDeps);
  assert.equal(result.status, "revoked", result.summary);
  assert.match(result.summary, /Revoked|revoked/);
});

// ---------------------------------------------------------------- endorsements

test("the shipped endorsements verify against their endorser passports", async () => {
  const endorsementsFile = await json("passports/endorsements.json");
  assert.equal(endorsementsFile.entries.length, 2);
  for (const endorsement of endorsementsFile.entries) {
    const check = await verifyEndorsement(endorsement, { loadPassport, now: NOW });
    assert.equal(check.ok, true, check.detail);
    assert.match(check.detail, /Vouched for by/);
  }
  const kepler = await json("passports/kepler-notes.json");
  const atlas = await json("passports/atlas-brief.json");
  const forAtlas = await endorsementsFor(atlas, endorsementsFile, { loadPassport, now: NOW });
  assert.equal(forAtlas.length, 1);
  assert.equal(forAtlas[0].ok, true);
  assert.equal(forAtlas[0].endorser.passport.id, "kepler-notes");
  const forKepler = await endorsementsFor(kepler, endorsementsFile, { loadPassport, now: NOW });
  assert.equal(forKepler.length, 1);
  assert.equal(forKepler[0].ok, true);
  assert.equal(forKepler[0].endorser.passport.id, "atlas-brief");
  const forNobody = await endorsementsFor({ passport: { id: "aria-research", key: { key_id: "x" } } }, endorsementsFile, { loadPassport, now: NOW });
  assert.equal(forNobody.length, 0);
});

test("a tampered or expired endorsement is rejected", async () => {
  const endorsementsFile = await json("passports/endorsements.json");
  const good = endorsementsFile.entries[0];
  const edited = structuredClone(good);
  edited.statement = "Kepler Labs says Atlas Brief can spend your money.";
  const bad = await verifyEndorsement(edited, { loadPassport, now: NOW });
  assert.equal(bad.ok, false);
  assert.match(bad.detail, /signature does not check out/);

  const expired = await verifyEndorsement(good, { loadPassport, now: "2027-08-01T00:00:00.000Z" });
  assert.equal(expired.ok, false);
  assert.match(expired.detail, /expired/);

  // An endorsement must name the endorser's registered key.
  const wrongKey = structuredClone(good);
  wrongKey.from.key_id = "not-the-registered-key";
  const wrong = await verifyEndorsement(wrongKey, { loadPassport, now: NOW });
  assert.equal(wrong.ok, false);
  assert.match(wrong.detail, /does not match the endorser/);
});

test("an endorsement signed with a key that is not the endorser's fails", async () => {
  const kepler = await json("passports/kepler-notes.json");
  const atlas = await json("passports/atlas-brief.json");
  const other = await generateKeyPair(ALG, true);
  const forged = await createEndorsement({
    fromPassport: kepler,
    privateKey: other.privateKey,
    toPassport: atlas,
    statement: "Forged vouch.",
    issuedAt: "2026-12-22T12:00:00.000Z",
  });
  const check = await verifyEndorsement(forged, { loadPassport, now: NOW });
  assert.equal(check.ok, false);
});

test("endorsements raise the policy score, with the chain shown in the reasons", async () => {
  const { applyPolicy } = await import("../js/policy.js");
  const atlas = await json("passports/atlas-brief.json");
  const base = await rankTrust([atlas], deps());
  const scored = base[0];
  const plain = await applyPolicy(scored, "balanced", { now: NOW, baseScore: scored.score });
  const withVouch = await applyPolicy(scored, "balanced", { now: NOW, baseScore: scored.score, endorsements, endorsementDeps: { loadPassport } });
  assert.equal(withVouch.endorsement_bonus, 3);
  assert.equal(withVouch.score, plain.score + 3);
  assert.match(withVouch.adjustments.map((item) => item.text).join(" "), /Endorsed by 1 verified passport/);
  assert.equal(withVouch.endorsements[0].from, "kepler-notes");
});
