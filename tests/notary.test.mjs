// Tests for the notary transparency log: hash chain, signatures, tamper detection,
// rollback detection with the checkpoint, and revocation proofs.
// Run from the project root:  node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { generateKeyPair, keyThumbprint } from "./helpers.mjs";
import {
  appendNotaryEntry,
  createCheckpoint,
  createNotaryLog,
  findNotaryEntries,
  notaryEntryHash,
  revocationProof,
  verifyCheckpoint,
  verifyNotaryLog,
} from "../js/notary.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));

const ALG = "Ed25519";

async function makeLog(count = 4) {
  const pair = await generateKeyPair(ALG, true);
  const log = await createNotaryLog({
    name: "Test notary",
    notaryPublicJwk: pair.publicJwk,
    algorithm: ALG,
    createdAt: "2026-12-01T00:00:00.000Z",
  });
  const payloads = [
    ["directory_update", { subject: "directory", passport_count: 6 }],
    ["revocation", { passport_id: "quiz-sprite", key_id: "key-q", revoked_at: "2026-12-10T08:00:00.000Z", reason: "Owner asked." }],
    ["revocation", { passport_id: "bad-agent", key_id: "key-b", revoked_at: "2026-12-11T08:00:00.000Z", reason: "Forged seal." }],
    ["rotation", { passport_id: "kepler-notes", old_key_id: "old", new_key_id: "new", rotated_at: "2026-12-20T09:00:00.000Z" }],
  ];
  for (let i = 0; i < count; i += 1) {
    const [type, payload] = payloads[i % payloads.length];
    await appendNotaryEntry(log, {
      type,
      payload,
      recordedAt: `2026-12-${String(10 + i).padStart(2, "0")}T09:00:00.000Z`,
      privateKey: pair.privateKey,
      algorithm: ALG,
    });
  }
  return { log, pair };
}

test("a new notary log verifies and has zero entries", async () => {
  const { log } = await makeLog(0);
  const check = await verifyNotaryLog(log);
  assert.equal(check.ok, true);
  assert.equal(check.length, 0);
  assert.equal(check.head, "");
  assert.equal(log.notary_key.key_id, await keyThumbprint(log.notary_key.public_key_jwk));
});

test("appended entries form a signed hash chain", async () => {
  const { log } = await makeLog(4);
  const check = await verifyNotaryLog(log);
  assert.equal(check.ok, true, check.detail);
  assert.equal(check.length, 4);
  assert.equal(log.entries[0].prev_hash, "");
  assert.equal(log.entries[3].prev_hash, log.entries[2].hash);
  assert.equal(check.head, log.entries[3].hash);
  for (let i = 0; i < 4; i += 1) {
    assert.equal(log.entries[i].seq, i);
    assert.equal(await notaryEntryHash(log.entries[i]), log.entries[i].hash);
    assert.ok(log.entries[i].signature.value.length > 60);
  }
  assert.match(check.detail, /intact: 4 entries/);
});

test("editing an entry breaks the chain", async () => {
  const { log } = await makeLog(4);
  log.entries[1].payload.reason = "Never mind, un-revoked.";
  const check = await verifyNotaryLog(log);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(" "), /Entry 1 was changed after the notary hashed it/);
  assert.match(check.problems.join(" "), /Entry 1 is not signed by the notary key/);
});

test("removing an entry and renumbering is caught", async () => {
  const { log } = await makeLog(4);
  const forged = JSON.parse(JSON.stringify(log));
  forged.entries.splice(1, 1);
  forged.entries.forEach((entry, index) => { entry.seq = index; });
  const check = await verifyNotaryLog(forged);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(" "), /does not link to the hash/);
});

test("an entry signed by a different key is rejected", async () => {
  const { log } = await makeLog(2);
  const other = await generateKeyPair(ALG, true);
  const forged = JSON.parse(JSON.stringify(log));
  const entry = forged.entries[1];
  const { signText } = await import("./helpers.mjs");
  const { canonicalize } = await import("./helpers.mjs");
  const { notaryEntrySigningInput } = await import("../js/notary.js");
  entry.signature.value = await signText(other.privateKey, ALG, notaryEntrySigningInput(entry));
  const check = await verifyNotaryLog(forged);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(" "), /not signed by the notary key/);
});

test("replacing the notary key does not rescue a forged chain", async () => {
  const { log } = await makeLog(3);
  const other = await generateKeyPair(ALG, true);
  const forged = JSON.parse(JSON.stringify(log));
  forged.entries[1].payload.reason = "changed";
  forged.notary_key = { algorithm: ALG, key_id: await keyThumbprint(other.publicJwk), public_key_jwk: other.publicJwk };
  const check = await verifyNotaryLog(forged);
  assert.equal(check.ok, false);
  assert.match(check.problems.join(" "), /not signed by the notary key/);
});

test("a wrong-shaped object is not a notary log", async () => {
  const check = await verifyNotaryLog({ schema: "something-else", entries: [] });
  assert.equal(check.ok, false);
});

test("the shipped notary log and checkpoint verify", async () => {
  const log = await json("notary/log.json");
  const checkpoint = await json("notary/checkpoint.json");
  const check = await verifyNotaryLog(log);
  assert.equal(check.ok, true, check.detail);
  const cp = await verifyCheckpoint(checkpoint, log);
  assert.equal(cp.ok, true, cp.detail);
  assert.equal(checkpoint.length, log.entries.length);
  assert.equal(checkpoint.head, check.head);
});

test("a rolled-back log is caught by the signed checkpoint", async () => {
  const log = await json("notary/log.json");
  const checkpoint = await json("notary/checkpoint.json");
  const rolledBack = JSON.parse(JSON.stringify(log));
  rolledBack.entries = rolledBack.entries.slice(0, 2);
  // The truncated log is still a valid chain on its own...
  assert.equal((await verifyNotaryLog(rolledBack)).ok, true);
  // ...but it no longer matches the signed checkpoint, so the rollback shows.
  const cp = await verifyCheckpoint(checkpoint, rolledBack);
  assert.equal(cp.ok, false);
  assert.match(cp.detail, /rolled back or replaced/);
});

test("the shipped log proves the quiz-sprite revocation with a linked entry", async () => {
  const log = await json("notary/log.json");
  const proof = await revocationProof(log, "quiz-sprite");
  assert.equal(proof.ok, true, proof.detail);
  assert.equal(proof.entry.type, "revocation");
  assert.equal(proof.entry.payload.passport_id, "quiz-sprite");
  assert.ok(proof.entry.payload.revoked_at);
  assert.equal(proof.link_ok, true);
  assert.equal(proof.index, proof.entry.seq);
  assert.match(proof.detail, /was revoked at/);
  assert.match(proof.detail, /Nobody can hide it/);
});

test("the shipped log proves the rogue key revocation and records the rotation", async () => {
  const log = await json("notary/log.json");
  const revocations = await json("passports/revocations.json");
  for (const entry of revocations.entries) {
    const proof = await revocationProof(log, entry.passport_id);
    assert.equal(proof.ok, true, `no proof for ${entry.passport_id}`);
    assert.equal(proof.entry.payload.key_id, entry.key_id);
  }
  const rotations = findNotaryEntries(log, { type: "rotation", passport_id: "kepler-notes" });
  assert.equal(rotations.length, 1);
  assert.ok(rotations[0].payload.old_key_id && rotations[0].payload.new_key_id);
  const endorsements = findNotaryEntries(log, { type: "endorsement" });
  assert.equal(endorsements.length, 2);
});

test("no proof is invented for a passport that was not revoked", async () => {
  const log = await json("notary/log.json");
  const proof = await revocationProof(log, "aria-research-but-not-really");
  assert.equal(proof.ok, false);
  assert.match(proof.detail, /no revocation/);
});

test("a tampered log gives no revocation proof at all", async () => {
  const log = await json("notary/log.json");
  log.entries[1].payload.reason = "quietly edited";
  const proof = await revocationProof(log, "quiz-sprite");
  assert.equal(proof.ok, false);
  assert.match(proof.detail, /not trustworthy/);
});

test("a checkpoint with a bad signature or wrong key is rejected", async () => {
  const { log, pair } = await makeLog(2);
  const checkpoint = await createCheckpoint(log, { privateKey: pair.privateKey, algorithm: ALG, createdAt: "2026-12-25T00:00:00.000Z" });
  assert.equal((await verifyCheckpoint(checkpoint, log)).ok, true);
  const tampered = { ...checkpoint, head: "A".repeat(43) };
  const bad = await verifyCheckpoint(tampered, log);
  assert.equal(bad.ok, false);
  const other = await generateKeyPair(ALG, true);
  const foreignLog = await createNotaryLog({ notaryPublicJwk: other.publicJwk, algorithm: ALG, createdAt: "2026-12-25T00:00:00.000Z" });
  await appendNotaryEntry(foreignLog, { type: "directory_update", payload: {}, recordedAt: "2026-12-25T00:00:00.000Z", privateKey: other.privateKey, algorithm: ALG });
  const cross = await verifyCheckpoint(checkpoint, foreignLog);
  assert.equal(cross.ok, false);
});

test("an unknown entry type is refused at append time", async () => {
  const { log, pair } = await makeLog(1);
  await assert.rejects(
    () => appendNotaryEntry(log, { type: "delete_everything", payload: {}, recordedAt: "2026-12-25T00:00:00.000Z", privateKey: pair.privateKey, algorithm: ALG }),
    /Unknown notary entry type/,
  );
});
