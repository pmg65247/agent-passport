// Builds the fixtures for the advanced features (the "Trust lab"):
//   - a rotated agent (kepler-notes): an old passport + old-key reply, a signed rotation
//     record, the current passport with the new key and a new reply;
//   - a second agent (atlas-brief) and mutual endorsements between the two;
//   - the notary log (notary/log.json) and its signed checkpoint (notary/checkpoint.json);
//   - the A2A agent card at .well-known/agent-card.json.
//
// Run from the project root:
//   node scripts/build-upgrades.mjs
//
// It reads the existing passports/index.json and passports/revocations.json so the
// notary log records the shipped revocations, and never touches those files. Fresh keys
// are made for kepler-notes, atlas-brief and the notary; the private keys stay in memory
// and are discarded when the script exits.
//
// CI runs this only when notary/log.json is missing (see .github/workflows/hydrate.yml).

import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalize, generateKeyPair, keyThumbprint, sha256Hex, signText } from "../js/crypto.js";
import { createPassport, encodeToken } from "../js/passport.js";
import { createEndorsement } from "../js/chain.js";
import {
  appendNotaryEntry,
  createCheckpoint,
  createNotaryLog,
  verifyNotaryLog,
  verifyCheckpoint,
} from "../js/notary.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "passports");
const NOTARY_OUT = path.join(ROOT, "notary");
const ALGORITHM = "Ed25519";
const NOW = new Date().toISOString();
const SITE_URL = (process.env.SITE_URL || "").replace(/\/+$/, "");

async function readJson(relative) {
  return JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
}

async function makeAgent(fields) {
  const pair = await generateKeyPair(ALGORITHM, true);
  const made = await createPassport(fields, {
    algorithm: ALGORITHM,
    privateKey: pair.privateKey,
    publicJwk: pair.publicJwk,
    keyId: await keyThumbprint(pair.publicJwk),
    extractablePair: pair,
  });
  return { ...made, privateKey: pair.privateKey };
}

async function sealReply(passport, privateKey, message, sentAt) {
  const body = passport.passport;
  const envelope = {
    v: 1,
    kind: "agent-signed-message",
    passport_id: body.id,
    key_id: body.key.key_id,
    passport_url: SITE_URL ? `${SITE_URL}/passports/${body.id}.json` : `passports/${body.id}.json`,
    sent_at: sentAt,
    message,
  };
  envelope.signature = {
    algorithm: body.key.algorithm,
    value: await signText(privateKey, body.key.algorithm, canonicalize(envelope)),
  };
  return encodeToken(envelope);
}

async function main() {
  await mkdir(NOTARY_OUT, { recursive: true });
  const directory = await readJson("passports/index.json");
  const revocations = await readJson("passports/revocations.json");

  // ---- 1. The notary key and an empty log -----------------------------------------
  const notaryPair = await generateKeyPair(ALGORITHM, true);
  const log = await createNotaryLog({
    name: "Agent Passport Notary",
    notaryPublicJwk: notaryPair.publicJwk,
    algorithm: ALGORITHM,
    createdAt: NOW,
  });
  const notarize = (type, payload, recordedAt) => appendNotaryEntry(log, {
    type,
    payload,
    recordedAt: recordedAt || NOW,
    privateKey: notaryPair.privateKey,
    algorithm: ALGORITHM,
  });

  await notarize("directory_update", {
    subject: "trust directory",
    directory_updated_at: directory.updated_at,
    passport_count: directory.entries.length,
    note: "Notary log opened. This entry fixes the trust directory snapshot the log started from.",
  });

  // Record the revocations that the signed revocation list already carries.
  for (const entry of revocations.entries || []) {
    await notarize("revocation", {
      passport_id: entry.passport_id,
      key_id: entry.key_id,
      revoked_at: entry.revoked_at,
      reason: entry.reason,
      reported_by: entry.reported_by || "Agent Passport directory",
    });
  }

  // ---- 2. Kepler Notes: an agent that rotates its key ------------------------------
  const keplerFields = {
    id: "kepler-notes",
    name: "Kepler Notes",
    owner: "Kepler Labs",
    description: "Kepler turns long class readings into outlines and study notes. It never edits the original files.",
    capabilities: [
      { name: "summarize_reading", description: "Summarize a reading into a short outline.", effect: "read" },
      { name: "draft_outline", description: "Draft a study outline the student can edit.", effect: "write" },
    ],
    limits: [
      "Never changes or deletes the original files.",
      "Never shares a student's notes with another agent.",
      "Never writes an essay for a graded assignment.",
    ],
    contactPolicy: { who: "listed", allowed_agents: ["aria-research", "atlas-brief"] },
    issuedAt: "2026-09-01T08:00:00.000Z",
    expiresAt: "2027-09-01T00:00:00.000Z",
  };
  const keplerOld = await makeAgent(keplerFields);
  await writeFile(path.join(OUT, "kepler-notes.v1.json"), `${JSON.stringify(keplerOld.passport, null, 2)}\n`);

  const oldMessage = "My outline of chapter 4 is ready. I did not change your notes.";
  const oldToken = await sealReply(keplerOld.passport, keplerOld.privateKey, oldMessage, "2026-12-10T10:00:00.000Z");

  const newPair = await generateKeyPair(ALGORITHM, true);
  const newKeyId = await keyThumbprint(newPair.publicJwk);
  const rotatedAt = "2026-12-20T09:00:00.000Z";
  const rotationBase = {
    schema: "urn:agent-passport-rotation:1",
    passport_id: keplerFields.id,
    old_key_id: keplerOld.passport.passport.key.key_id,
    old_public_key_jwk: keplerOld.passport.passport.key.public_key_jwk,
    new_key_id: newKeyId,
    new_public_key_jwk: newPair.publicJwk,
    algorithm: ALGORITHM,
    rotated_at: rotatedAt,
    reason: "Scheduled yearly key rotation.",
  };
  const rotationInput = canonicalize(rotationBase);
  const rotation = {
    ...rotationBase,
    signatures: {
      old: await signText(keplerOld.privateKey, ALGORITHM, rotationInput),
      new: await signText(newPair.privateKey, ALGORITHM, rotationInput),
    },
  };
  const rotationBody = { ...rotationBase };
  delete rotationBody.schema;
  await notarize("rotation", {
    passport_id: rotationBody.passport_id,
    old_key_id: rotationBody.old_key_id,
    new_key_id: rotationBody.new_key_id,
    rotated_at: rotationBody.rotated_at,
    reason: rotationBody.reason,
    record_hash: await sha256Hex(canonicalize(rotation)),
  });

  const kepler = await createPassport(keplerFields, {
    algorithm: ALGORITHM,
    privateKey: newPair.privateKey,
    publicJwk: newPair.publicJwk,
    keyId: newKeyId,
  });
  await writeFile(path.join(OUT, "kepler-notes.json"), `${JSON.stringify(kepler.passport, null, 2)}\n`);
  await writeFile(path.join(OUT, "rotations.json"), `${JSON.stringify({
    schema: "urn:agent-passport-rotations:1",
    updated_at: NOW,
    note: "Key rotation records. Each record is signed by the retired key and by the new key.",
    entries: [rotation],
  }, null, 2)}\n`);

  const newMessage = "Your study outline is done and saved next to your notes. Nothing was shared.";
  const newToken = await sealReply(kepler.passport, newPair.privateKey, newMessage, "2026-12-22T11:00:00.000Z");

  // ---- 3. Atlas Brief, and mutual endorsements -------------------------------------
  const atlas = await makeAgent({
    id: "atlas-brief",
    name: "Atlas Brief",
    owner: "Atlas Media",
    description: "Atlas turns a long news story into a short, neutral brief with links to the original sources.",
    capabilities: [
      { name: "summarize_news", description: "Summarize a news story in five lines.", effect: "read" },
      { name: "draft_digest", description: "Draft a morning digest the reader can edit.", effect: "write" },
    ],
    limits: [
      "Never publishes anything without a person's approval.",
      "Never invents a quote or a source.",
    ],
    contactPolicy: { who: "anyone" },
    issuedAt: "2026-12-05T08:00:00.000Z",
    expiresAt: "2027-12-05T00:00:00.000Z",
  });
  await writeFile(path.join(OUT, "atlas-brief.json"), `${JSON.stringify(atlas.passport, null, 2)}\n`);
  const atlasMessage = "Here is a five-line brief of today's story, with links to the original report.";
  const atlasToken = await sealReply(atlas.passport, atlas.privateKey, atlasMessage, NOW);

  const keplerEndorsesAtlas = await createEndorsement({
    fromPassport: kepler.passport,
    privateKey: newPair.privateKey,
    toPassport: atlas.passport,
    statement: "Kepler Labs checked Atlas Brief's limits and key. We vouch for its summaries.",
    issuedAt: "2026-12-22T12:00:00.000Z",
    expiresAt: "2027-06-30T00:00:00.000Z",
  });
  const atlasEndorsesKepler = await createEndorsement({
    fromPassport: atlas.passport,
    privateKey: atlas.privateKey,
    toPassport: kepler.passport,
    statement: "Atlas Media vouch for Kepler Notes: it never edits the original files.",
    issuedAt: "2026-12-22T12:05:00.000Z",
    expiresAt: "2027-06-30T00:00:00.000Z",
  });
  const endorsements = [keplerEndorsesAtlas, atlasEndorsesKepler];
  await writeFile(path.join(OUT, "endorsements.json"), `${JSON.stringify({
    schema: "urn:agent-passport-endorsements:1",
    updated_at: NOW,
    note: "Endorsements: one passport vouches for another. Each is signed with the endorser's key.",
    entries: endorsements,
  }, null, 2)}\n`);
  for (const endorsement of endorsements) {
    await notarize("endorsement", {
      from: endorsement.from,
      to: endorsement.to,
      statement: endorsement.statement,
      issued_at: endorsement.issued_at,
      expires_at: endorsement.expires_at,
    });
  }

  // ---- 4. Notary log + checkpoint --------------------------------------------------
  const logCheck = await verifyNotaryLog(log);
  if (!logCheck.ok) {
    throw new Error(`The notary log did not verify after building: ${logCheck.detail}`);
  }
  await writeFile(path.join(NOTARY_OUT, "log.json"), `${JSON.stringify(log, null, 2)}\n`);
  const checkpoint = await createCheckpoint(log, { privateKey: notaryPair.privateKey, algorithm: ALGORITHM, createdAt: NOW });
  const checkpointCheck = await verifyCheckpoint(checkpoint, log);
  if (!checkpointCheck.ok) {
    throw new Error(`The notary checkpoint did not verify: ${checkpointCheck.detail}`);
  }
  await writeFile(path.join(NOTARY_OUT, "checkpoint.json"), `${JSON.stringify(checkpoint, null, 2)}\n`);

  // ---- 5. Demo replies for the Trust lab -------------------------------------------
  const upgradesDemo = {
    schema: "urn:agent-passport-demo:2",
    generated_at: NOW,
    site_url: SITE_URL,
    note: "Replies for the Trust lab. kepler-old-key was sealed before Kepler Notes rotated its key.",
    cases: [
      { id: "kepler-valid", agent: "kepler-notes", display_name: "Kepler Notes", claim: "Study notes · Kepler Labs · current key", message: newMessage, token: newToken },
      { id: "kepler-old-key", agent: "kepler-notes", display_name: "Kepler Notes", claim: "Study notes · Kepler Labs · retired key (valid until 2026-12-20)", message: oldMessage, token: oldToken },
      { id: "atlas-valid", agent: "atlas-brief", display_name: "Atlas Brief", claim: "News briefs · Atlas Media", message: atlasMessage, token: atlasToken },
    ],
  };
  await writeFile(path.join(OUT, "upgrades-demo.json"), `${JSON.stringify(upgradesDemo, null, 2)}\n`);

  // ---- 6. A2A agent card -----------------------------------------------------------
  const baseUrl = SITE_URL || "https://pmg65247.github.io/agent-passport";
  const agentCard = {
    name: "Agent Passport — Trust lab desk",
    description: "Checks AI agent passports and signed replies: looks up an agent, verifies a seal, ranks trust with reasons, and proves a revocation from a hash-chained notary log.",
    url: `${baseUrl}/`,
    version: "1.2.0",
    protocolVersion: "0.3.0",
    preferredTransport: "JSONRPC",
    provider: { organization: "Agent Passport (Pushpit Maggo)", url: `${baseUrl}/` },
    capabilities: { streaming: false, pushNotifications: false, stateTransitionHistory: false },
    defaultInputModes: ["text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "lookup-passport",
        name: "Look up a passport",
        description: "Returns an agent's public facts: owner, capabilities, limits, contact rule, key fingerprint, validity, and whether its seal and registration check out.",
        tags: ["passport", "identity", "directory"],
        examples: ["Who is Ledger Guard and what may it never do?"],
      },
      {
        id: "verify-signed-message",
        name: "Verify a signed reply",
        description: "Checks an ap1. token or #verify= link against the sender's passport and returns VALID, TAMPERED, CAUGHT, REVOKED or EXPIRED with every check explained.",
        tags: ["verify", "signature", "ed25519"],
        examples: ["Verify this reply: ap1.…"],
      },
      {
        id: "rank-trust",
        name: "Rank trust",
        description: "Scores and ranks passports 0-100 with reasons, hard caps, endorsements, time decay and per-visitor policies.",
        tags: ["trust", "ranking", "policy"],
        examples: ["Which agents should I trust for read-only work?"],
      },
      {
        id: "prove-revocation",
        name: "Prove a revocation",
        description: "Returns the hash-chained, notary-signed log entry that proves a passport was revoked at a given time.",
        tags: ["revocation", "notary", "transparency"],
        examples: ["Prove that quiz-sprite was revoked."],
      },
    ],
  };
  await mkdir(path.join(ROOT, ".well-known"), { recursive: true });
  await writeFile(path.join(ROOT, ".well-known", "agent-card.json"), `${JSON.stringify(agentCard, null, 2)}\n`);

  console.log(`Notary log: ${log.entries.length} entries, head ${logCheck.head.slice(0, 16)}…`);
  for (const entry of log.entries) {
    const subject = entry.type === "revocation" || entry.type === "rotation"
      ? `${entry.payload.passport_id} (${entry.type})`
      : entry.type === "endorsement"
        ? `${entry.payload.from?.passport_id} -> ${entry.payload.to?.passport_id} (endorsement)`
        : entry.payload.subject || entry.type;
    console.log(`  #${entry.seq} ${entry.recorded_at} ${subject}`);
  }
  console.log(`Kepler Notes old key ${rotationBase.old_key_id.slice(0, 12)}… -> new key ${newKeyId.slice(0, 12)}…`);
  console.log("Wrote kepler-notes.json, kepler-notes.v1.json, atlas-brief.json, rotations.json, endorsements.json, upgrades-demo.json, notary/log.json, notary/checkpoint.json, .well-known/agent-card.json");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
