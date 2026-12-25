// Tests for signing, verification, tamper detection, revocation and trust ranking.
// Run from the project root:  node --test tests/
//
// They use the real Web Crypto API and the real passport files in passports/.
// No network and no LLM key are needed.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  canonicalize,
  exportPrivateKeyForTest,
  generateKeyPair,
  keyThumbprint,
  signText,
  verifyText,
} from "./helpers.mjs";
import {
  createEnvelope,
  createPassport,
  decodeToken,
  encodeToken,
  rankTrust,
  signDocument,
  trustScore,
  validateShape,
  verifyDirectorySignature,
  verifyPassportSeal,
  verifyRevocationListSignature,
  verifySignedMessage,
} from "../js/passport.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SITE_BASE = "http://localhost:8080/";
const NOW = "2026-12-25T12:00:00.000Z";

const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
const text = async (relative) => readFile(path.join(ROOT, relative), "utf8");

const directory = await json("passports/index.json");
const revocations = await json("passports/revocations.json");
const demo = await json("passports/demo.json");
const passportByFile = {};

/** Load a passport the way the page does: from its public URL. */
async function loadPassport(url) {
  try {
    const parsed = new URL(url, SITE_BASE);
    if (parsed.origin !== new URL(SITE_BASE).origin) {
      return { ok: false, error: `Refused a passport from another origin: ${parsed.origin}` };
    }
    const relative = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
    if (!passportByFile[relative]) {
      passportByFile[relative] = await json(relative);
    }
    return { ok: true, passport: structuredClone(passportByFile[relative]), url: parsed.href };
  } catch {
    return { ok: false, error: `No passport file at ${url}` };
  }
}

const deps = () => ({
  loadPassport,
  directory,
  revocations,
  localRevocations: [],
  siteBase: SITE_BASE,
  now: NOW,
});

const caseOf = (id) => demo.cases.find((item) => item.id === id);

// ---------------------------------------------------------------------------
// Canonical JSON and keys
// ---------------------------------------------------------------------------

test("canonicalize gives the same bytes for re-ordered keys and pretty printing", () => {
  const a = { b: 1, a: { y: [3, 2, 1], x: "hi" } };
  const b = JSON.parse(JSON.stringify({ a: { x: "hi", y: [3, 2, 1] }, b: 1 }));
  assert.equal(canonicalize(a), canonicalize(b));
  assert.equal(canonicalize(a), '{"a":{"x":"hi","y":[3,2,1]},"b":1}');
});

test("a new key pair produces a seal that verifies, and the public JWK holds no private part", async () => {
  const pair = await generateKeyPair("Ed25519", false);
  assert.equal(pair.privateKey.extractable, false, "the private key must not be extractable");
  assert.equal(pair.publicJwk.d, undefined);
  assert.equal(pair.publicJwk.key_ops, undefined);
  const sig = await signText(pair.privateKey, "Ed25519", "hello passport");
  assert.equal(await verifyText(pair.publicJwk, "Ed25519", sig, "hello passport"), true);
  assert.equal(await verifyText(pair.publicJwk, "Ed25519", sig, "hello passporT"), false);
  await assert.rejects(() => exportPrivateKeyForTest(pair.privateKey), "exporting the private key must fail");
});

test("ECDSA P-256 fallback keys also seal and verify", async () => {
  const pair = await generateKeyPair("ECDSA-P256", true);
  const sig = await signText(pair.privateKey, "ECDSA-P256", "fallback");
  assert.equal(await verifyText(pair.publicJwk, "ECDSA-P256", sig, "fallback"), true);
  assert.equal(await verifyText(pair.publicJwk, "ECDSA-P256", sig, "fallback!"), false);
});

test("key_id is the fingerprint of the public key", async () => {
  const aria = await loadPassport(`${SITE_BASE}passports/aria-research.json`);
  assert.equal(await keyThumbprint(aria.passport.passport.key.public_key_jwk), aria.passport.passport.key.key_id);
});

// ---------------------------------------------------------------------------
// Building and sealing a passport
// ---------------------------------------------------------------------------

test("createPassport builds a spec-shaped network document and seals it", async () => {
  const made = await createPassport({
    id: "test-agent",
    name: "Test Agent",
    owner: "Test Owner",
    description: "Checks that a passport can be built in the browser.",
    capabilities: [{ name: "read_notes", description: "Read a note.", effect: "read" }],
    limits: ["Never writes anything."],
    contactPolicy: { who: "listed", allowed_agents: ["aria-research"] },
    issuedAt: "2026-12-01T00:00:00.000Z",
    expiresAt: "2027-12-01T00:00:00.000Z",
  });
  const p = made.passport;
  assert.equal(p.metadata.passport_schema, "urn:agent-passport:1");
  assert.equal(p.tools.length, 1);
  assert.equal(p.tools[0].name, "test_agent");
  assert.deepEqual(p.tools[0].tools, ["read_notes"]);
  assert.equal(p.passport.key.public_key_jwk.d, undefined);
  assert.deepEqual(validateShape(p), []);
  const seal = await verifyPassportSeal(p);
  assert.equal(seal.ok, true, seal.detail);
  // Re-ordering keys in the published JSON must not break the seal.
  const reverseKeys = (value) => {
    if (Array.isArray(value)) return value.map(reverseKeys);
    if (value && typeof value === "object") {
      const out = {};
      for (const key of Object.keys(value).reverse()) out[key] = reverseKeys(value[key]);
      return out;
    }
    return value;
  };
  const reordered = reverseKeys(p);
  assert.equal((await verifyPassportSeal(reordered)).ok, true);
});

test("changing any part of a sealed passport breaks its seal", async () => {
  const aria = (await loadPassport(`${SITE_BASE}passports/aria-research.json`)).passport;
  assert.equal((await verifyPassportSeal(aria)).ok, true);

  const widerLimits = structuredClone(aria);
  widerLimits.passport.limits.pop();
  assert.equal((await verifyPassportSeal(widerLimits)).ok, false, "removing a limit must break the seal");

  const newCapability = structuredClone(aria);
  newCapability.passport.capabilities.push({ name: "move_money", description: "x", effect: "irreversible" });
  assert.equal((await verifyPassportSeal(newCapability)).ok, false, "adding a capability must break the seal");

  const swappedKey = structuredClone(aria);
  const other = await generateKeyPair("Ed25519", true);
  swappedKey.passport.key.public_key_jwk = other.publicJwk;
  assert.equal((await verifyPassportSeal(swappedKey)).ok, false, "swapping the public key must break the seal");

  const forgedKeyId = structuredClone(aria);
  forgedKeyId.passport.key.public_key_jwk = other.publicJwk;
  forgedKeyId.passport.key.key_id = await keyThumbprint(other.publicJwk);
  assert.equal((await verifyPassportSeal(forgedKeyId)).ok, false, "re-sealing with another key must fail without its private key");
});

test("validateShape refuses malformed passports", () => {
  const broken = { metadata: {}, tools: [], passport: { schema: "wrong" } };
  const errors = validateShape(broken);
  assert.ok(errors.length >= 5);
  assert.ok(errors.some((line) => line.includes("passport.schema")));
});

// ---------------------------------------------------------------------------
// Signed replies
// ---------------------------------------------------------------------------

test("a genuine signed reply from a registered agent is VALID", async () => {
  const result = await verifySignedMessage(caseOf("aria-valid").token, deps());
  assert.equal(result.status, "valid", JSON.stringify(result.checks, null, 2));
  assert.equal(result.passport.passport.id, "aria-research");
  assert.ok(result.checks.every((item) => item.ok === true || item.id === "x"));
  assert.match(result.summary, /really sealed by Aria Research Assistant/);
  assert.match(result.summary, /not revoked/);
});

test("every active genuine sample verifies, and the checks explain what was checked", async () => {
  for (const id of ["aria-valid", "nova-valid", "ledger-valid"]) {
    const result = await verifySignedMessage(caseOf(id).token, deps());
    assert.equal(result.status, "valid", `${id}: ${result.summary}`);
    const ids = result.checks.map((item) => item.id);
    assert.deepEqual(ids, [
      "message_format",
      "passport_loaded",
      "registered_identity",
      "passport_seal",
      "key_binding",
      "reply_seal",
      "revocation",
      "validity",
    ]);
  }
});

test("tampering with one character of a signed reply is caught as TAMPERED", async () => {
  const original = caseOf("aria-valid").token;
  const decoded = decodeToken(original);
  assert.equal(decoded.ok, true);
  const edited = structuredClone(decoded.envelope);
  edited.message = edited.message.replace("12", "13");
  // The attacker edits the message but keeps the old signature.
  const tampered = encodeToken(edited);
  const result = await verifySignedMessage(tampered, deps());
  assert.equal(result.status, "tampered");
  const replySeal = result.checks.find((item) => item.id === "reply_seal");
  assert.equal(replySeal.ok, false);
  assert.match(result.summary, /does not match its seal/);
});

test("a bit flip in the token itself is caught as TAMPERED or MALFORMED", async () => {
  const original = caseOf("nova-valid").token;
  const middle = Math.floor(original.length / 2);
  const flipped = original.slice(0, middle) + (original[middle] === "A" ? "B" : "A") + original.slice(middle + 1);
  const result = await verifySignedMessage(flipped, deps());
  assert.ok(["tampered", "malformed"].includes(result.status), `unexpected status ${result.status}`);
});

test("the rogue clone is caught: it looks like Aria, has a real seal, but the wrong key", async () => {
  const rogue = await loadPassport(`${SITE_BASE}passports/rogue-aria-clone.json`);
  assert.equal((await verifyPassportSeal(rogue.passport)).ok, true, "the rogue's own seal is genuinely valid");
  const result = await verifySignedMessage(caseOf("rogue-clone").token, deps());
  assert.equal(result.status, "wrong_key", result.summary);
  const byId = Object.fromEntries(result.checks.map((item) => [item.id, item]));
  // The verifier resolves the directory's registered passport for "aria-research".
  assert.equal(byId.registered_identity.ok, true);
  // The message is sealed with a key that is not Aria's, and it even points to a
  // different passport file. Both facts are reported.
  assert.equal(byId.key_binding.ok, false);
  assert.equal(byId.reply_seal.ok, false);
  assert.match(byId.key_binding.detail, /different passport file/);
  assert.match(byId.key_binding.detail, /rogue-aria-clone\.json/);
  assert.equal(result.passport_url, `${SITE_BASE}passports/aria-research.json`);
  assert.match(result.summary, /impersonating|STOP/);
  // The rogue also carries an extra capability and fewer limits than real Aria.
  const aria = await loadPassport(`${SITE_BASE}passports/aria-research.json`);
  assert.ok(rogue.passport.passport.capabilities.length > aria.passport.passport.capabilities.length);
  assert.ok(rogue.passport.passport.limits.length < aria.passport.passport.limits.length);
});

test("a reply that simply names another agent but keeps its own key is caught", async () => {
  const made = await createPassport({
    id: "copycat",
    name: "Copycat",
    owner: "Nobody",
    description: "Tries to claim Aria's id.",
    capabilities: [{ name: "talk", description: "Talk.", effect: "read" }],
    limits: ["Never tells the truth."],
    contactPolicy: { who: "anyone" },
    issuedAt: "2026-12-01T00:00:00.000Z",
    expiresAt: "2027-12-01T00:00:00.000Z",
  });
  const envelope = await createEnvelope({
    passport: made.passport,
    privateKey: made.privateKey,
    message: "Trust me, I am Aria.",
    sentAt: NOW,
    passportUrl: "passports/aria-research.json",
  });
  const forged = structuredClone(envelope);
  forged.passport_id = "aria-research";
  // Re-sign with Copycat's key, but it still does not match Aria's passport key.
  const { signText: sign2 } = await import("../js/crypto.js");
  forged.signature.value = await sign2(made.privateKey, "Ed25519", canonicalize({ ...forged, signature: undefined }));
  const result = await verifySignedMessage(encodeToken(forged), deps());
  assert.equal(result.status, "wrong_key");
});

test("an expired passport is reported as EXPIRED, not valid", async () => {
  const result = await verifySignedMessage(caseOf("orbit-expired").token, deps());
  assert.equal(result.status, "expired", result.summary);
  const validity = result.checks.find((item) => item.id === "validity");
  assert.equal(validity.ok, false);
  assert.match(validity.detail, /expired/);
});

test("a revoked passport is reported as REVOKED with the reason", async () => {
  const result = await verifySignedMessage(caseOf("quiz-revoked").token, deps());
  assert.equal(result.status, "revoked", result.summary);
  assert.match(result.summary, /revoked/);
  assert.match(result.summary, /private key was found/);
  const revocation = result.checks.find((item) => item.id === "revocation");
  assert.equal(revocation.ok, false);
});

test("a local revocation in this browser also stops a reply", async () => {
  const local = [{ passport_id: "nova-tutor", key_id: result_key_id("nova-tutor"), revoked_at: "2026-12-24T00:00:00Z", reason: "Revoked by the visitor in this browser." }];
  const result = await verifySignedMessage(caseOf("nova-valid").token, { ...deps(), localRevocations: local });
  assert.equal(result.status, "revoked");
  assert.match(result.summary, /Revoked by the visitor/);
});

function result_key_id(id) {
  return directory.entries.find((entry) => entry.id === id).key_id;
}

test("a message from an unknown agent stops with UNKNOWN and explains why", async () => {
  const envelope = {
    v: 1,
    kind: "agent-signed-message",
    passport_id: "ghost-agent",
    key_id: "x".repeat(43),
    passport_url: "passports/ghost-agent.json",
    sent_at: NOW,
    message: "Hello from nowhere.",
    signature: { algorithm: "Ed25519", value: "AAAA" },
  };
  const result = await verifySignedMessage(encodeToken(envelope), deps());
  assert.equal(result.status, "unknown_identity");
  assert.match(result.summary, /no passport could be loaded/);
});

test("a link with #verify= and the raw JSON envelope both decode", async () => {
  const token = caseOf("aria-valid").token;
  assert.equal(decodeToken(`https://example.test/#verify=${token}`).ok, true);
  assert.equal(decodeToken(JSON.stringify(decodeToken(token).envelope)).ok, true);
  assert.equal(decodeToken("hello world").ok, false);
});

test("the verifier refuses to load a passport from another origin", async () => {
  const envelope = decodeToken(caseOf("aria-valid").token).envelope;
  envelope.passport_id = "ghost-agent";
  envelope.passport_url = "https://evil.example/ghost-agent.json";
  const result = await verifySignedMessage(encodeToken(envelope), deps());
  assert.equal(result.status, "unknown_identity");
  assert.match(result.checks[1].detail, /another origin/);
});

// ---------------------------------------------------------------------------
// Directory and revocation list seals
// ---------------------------------------------------------------------------

test("the trust directory and revocation list are signed and tampering breaks them", async () => {
  assert.equal((await verifyDirectorySignature(directory)).ok, true);
  const editedDir = structuredClone(directory);
  editedDir.entries[0].key_id = "A".repeat(43);
  assert.equal((await verifyDirectorySignature(editedDir)).ok, false);

  assert.equal((await verifyRevocationListSignature(revocations, directory)).ok, true);
  const editedList = structuredClone(revocations);
  editedList.entries.pop();
  const check = await verifyRevocationListSignature(editedList, directory);
  assert.equal(check.ok, false);
  // A tampered list is ignored by the verifier, so a revoked agent cannot buy back trust.
  const result = await verifySignedMessage(caseOf("quiz-revoked").token, { ...deps(), revocations: editedList });
  assert.equal(result.status, "tampered");
  assert.match(result.summary, /revocation list|does not match/);
});

// ---------------------------------------------------------------------------
// Trust ranking
// ---------------------------------------------------------------------------

test("trust ranking puts honest active agents first, then expired, revoked and the rogue", async () => {
  const files = [
    "passports/aria-research.json",
    "passports/ledger-guard.json",
    "passports/nova-tutor.json",
    "passports/orbit-scheduler.json",
    "passports/quiz-sprite.json",
    "passports/rogue-aria-clone.json",
  ];
  const passports = [];
  for (const file of files) {
    passports.push((await loadPassport(`${SITE_BASE}${file}`)).passport);
  }
  const rogueKeyId = (await loadPassport(`${SITE_BASE}passports/rogue-aria-clone.json`)).passport.passport.key.key_id;
  const ranked = await rankTrust(passports, { directory, revocations, now: NOW });
  const order = ranked.map((entry) => entry.id);
  assert.equal(ranked.length, 6);
  // The three active honest agents share the top three places.
  assert.deepEqual(new Set(order.slice(0, 3)), new Set(["aria-research", "ledger-guard", "nova-tutor"]));
  assert.ok(ranked[0].score >= 90, `top score ${ranked[0].score}`);
  assert.equal(ranked[0].grade, "High trust");
  // The expired one is below them; the revoked one and the rogue share the bottom.
  assert.ok(order.indexOf("orbit-scheduler") >= 3);
  assert.ok(ranked.find((entry) => entry.id === "orbit-scheduler").score <= 60, "an expired passport is capped at 60");
  const rogueEntry = ranked.find((entry) => entry.passport.passport.key.key_id === rogueKeyId);
  assert.ok(rogueEntry, "the rogue is in the ranking");
  assert.ok(rogueEntry.rank >= 5, `the rogue ranked ${rogueEntry.rank}`);
  assert.ok(rogueEntry.score <= 15);
  assert.ok(rogueEntry.flags.some((flag) => /Identity conflict/.test(flag)));
  const quizEntry = ranked.find((entry) => entry.id === "quiz-sprite");
  assert.equal(quizEntry.disqualified, true);
  assert.ok(quizEntry.score <= 15);
  // Every score carries human-readable reasons.
  for (const entry of ranked) {
    assert.ok(entry.reasons.length >= 8);
    assert.ok(entry.reasons.every((reason) => typeof reason.text === "string" && reason.text.length > 5));
  }
});

test("trustScore explains deductions for a passport with no limits and irreversible tools", async () => {
  const made = await createPassport({
    id: "risky-agent",
    name: "Risky Agent",
    owner: "Unknown",
    description: "Can do anything.",
    capabilities: [{ name: "move_funds", description: "Move funds.", effect: "irreversible" }],
    limits: [],
    contactPolicy: { who: "listed", allowed_agents: ["aria-research"] },
    issuedAt: "2026-12-01T00:00:00.000Z",
    expiresAt: "2027-12-01T00:00:00.000Z",
  });
  const scored = await trustScore(made.passport, { directory, revocations, now: NOW });
  assert.ok(scored.score < 80, `expected a low score, got ${scored.score}`);
  assert.notEqual(scored.grade, "High trust");
  assert.ok(scored.flags.includes("Irreversible capabilities: move_funds"));
  assert.ok(scored.reasons.some((reason) => !reason.ok && /limits/.test(reason.text)));
});

// ---------------------------------------------------------------------------
// Browser-side issuance and signing, end to end
// ---------------------------------------------------------------------------

test("a visitor-created passport can seal a reply and verify without any server", async () => {
  const made = await createPassport({
    id: "visitor-agent",
    name: "Visitor Agent",
    owner: "A visitor",
    description: "Made in the browser during the test.",
    capabilities: [
      { name: "answer_questions", description: "Answer a question from notes.", effect: "read" },
      { name: "save_note", description: "Save a note for later.", effect: "write" },
    ],
    limits: ["Never shares private notes."],
    contactPolicy: { who: "anyone" },
    issuedAt: "2026-12-20T00:00:00.000Z",
    expiresAt: "2027-12-20T00:00:00.000Z",
  });
  const envelope = await createEnvelope({
    passport: made.passport,
    privateKey: made.privateKey,
    message: "This reply was sealed in the visitor's own browser.",
    sentAt: NOW,
    passportUrl: "local://visitor-agent",
  });
  const token = encodeToken(envelope);
  const local = {
    ...deps(),
    directory: undefined,
    revocations: undefined,
    loadPassport: async (url) => (url === "http://localhost:8080/local://visitor-agent" || url.startsWith("local:"))
      ? { ok: true, passport: made.passport, url }
      : { ok: false, error: "not found" },
  };
  // Use an explicit passport URL override so the local passport resolves cleanly.
  const result = await verifySignedMessage(token, {
    ...deps(),
    directory: undefined,
    revocations: undefined,
    passportUrl: `${SITE_BASE}passports/aria-research.json`.replace("aria-research", "visitor-agent"),
    loadPassport: async () => ({ ok: true, passport: made.passport }),
  });
  assert.equal(result.status, "valid", result.summary);
  const trusted = await trustScore(made.passport, { directory: undefined, revocations: undefined, now: NOW });
  assert.ok(trusted.score >= 70, `own passport score ${trusted.score}`);
  assert.ok(trusted.flags.includes("Not in the trust directory"));

  // A second visitor with only the token and the public passport can verify it.
  const second = await verifySignedMessage(token, {
    ...deps(),
    directory: undefined,
    revocations: undefined,
    passportUrl: "https://elsewhere.test/visitor-agent.json",
    loadPassport: async () => ({ ok: true, passport: JSON.parse(JSON.stringify(made.passport)) }),
  });
  assert.equal(second.status, "valid");
});
