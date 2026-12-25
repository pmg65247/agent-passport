// Tests for the Trust lab's pure logic: cross-site consent + key pinning, per-visitor
// policies with time decay, and passport diffs. The UI paths are covered by
// scripts/e2e-smoke.mjs; the crypto paths are covered by the other test files.
// Run from the project root:  node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  PinStore,
  consentText,
  fetchExternalPassport,
  isFetchableUrl,
  verifyExternalReply,
} from "../js/crossfetch.js";
import { POLICIES, ageInDays, applyPolicy, rankUnderPolicy } from "../js/policy.js";
import { diffPassports } from "../js/diff.js";
import { rankTrust } from "../js/passport.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
const NOW = "2026-12-25T12:00:00.000Z";
const SITE_BASE = "http://localhost:8080/";

const kepler = await json("passports/kepler-notes.json");
const keplerOld = await json("passports/kepler-notes.v1.json");
const atlas = await json("passports/atlas-brief.json");
const upgradesDemo = await json("passports/upgrades-demo.json");
const tokenFor = (id) => upgradesDemo.cases.find((item) => item.id === id).token;

class MemoryStorage {
  constructor() { this.map = new Map(); }
  get length() { return this.map.size; }
  key(index) { return [...this.map.keys()][index] ?? null; }
  getItem(key) { return this.map.has(key) ? this.map.get(key) : null; }
  setItem(key, value) { this.map.set(key, String(value)); }
  removeItem(key) { this.map.delete(key); }
}

function response(body, { ok = true, status = 200 } = {}) {
  return { ok, status, json: async () => body };
}

// ---------------------------------------------------------------- consent

test("consentText allows https and localhost http, and refuses other plain http", () => {
  assert.equal(isFetchableUrl("https://other.site/passports/a.json"), true);
  assert.equal(isFetchableUrl("http://localhost:8080/passports/a.json"), true);
  assert.equal(isFetchableUrl("http://127.0.0.1:8080/passports/a.json"), true);
  assert.equal(isFetchableUrl("http://other.site/passports/a.json"), false);
  assert.equal(isFetchableUrl("ftp://other.site/a.json"), false);
  assert.equal(isFetchableUrl("not a url"), false);

  const consent = consentText("https://other.site/passports/rover.json?x=1");
  assert.equal(consent.ok, true);
  assert.equal(consent.origin, "https://other.site");
  assert.equal(consent.url, "https://other.site/passports/rover.json?x=1");
  const lines = consent.lines.join(" ");
  assert.match(lines, /one GET request/);
  assert.match(lines, /https:\/\/other\.site/);
  assert.match(lines, /no cookies, no keyring, no saved pins/);
  assert.match(lines, /wax seal/);
  assert.match(lines, /pinned/);
  assert.ok(consent.allow && consent.deny);

  const plain = consentText("http://other.site/passports/rover.json");
  assert.equal(plain.ok, false);
  assert.match(plain.error, /https/);
  assert.equal(consentText("nope").ok, false);
});

// ---------------------------------------------------------------- cross-site fetch

test("no fetch happens without consent, and a refusal sends nothing", async () => {
  const pins = new PinStore(new MemoryStorage());
  let calls = 0;
  const fetchImpl = async () => { calls += 1; return response(kepler); };

  const missing = await fetchExternalPassport("https://other.site/p.json", { fetchImpl, pins });
  assert.equal(missing.ok, false);
  assert.match(missing.error, /consent/);
  assert.equal(calls, 0);

  const seen = [];
  const refused = await fetchExternalPassport("https://other.site/p.json", {
    fetchImpl,
    pins,
    confirm: async (consent) => { seen.push(consent); return false; },
  });
  assert.equal(refused.ok, false);
  assert.equal(refused.cancelled, true);
  assert.match(refused.error, /declined/);
  assert.equal(calls, 0);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].origin, "https://other.site");
  assert.equal(pins.list().length, 0);
});

test("a plain http URL on another site is refused before any fetch", async () => {
  let calls = 0;
  const result = await fetchExternalPassport("http://other.site/p.json", {
    confirm: async () => true,
    fetchImpl: async () => { calls += 1; return response(kepler); },
  });
  assert.equal(result.ok, false);
  assert.match(result.error, /https/);
  assert.equal(calls, 0);
});

test("one consented GET with credentials omitted, then seal check and first-use pin", async () => {
  const storage = new MemoryStorage();
  const pins = new PinStore(storage);
  const requests = [];
  const fetchImpl = async (url, init) => { requests.push({ url, init }); return response(kepler); };
  const first = await fetchExternalPassport("https://other.site/passports/kepler-notes.json", {
    confirm: async () => true,
    fetchImpl,
    pins,
    now: NOW,
  });
  assert.equal(first.ok, true, first.error);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "https://other.site/passports/kepler-notes.json");
  assert.equal(requests[0].init.method, "GET");
  assert.equal(requests[0].init.credentials, "omit");
  assert.equal(requests[0].init.cache, "no-store");
  assert.equal(first.seal.ok, true);
  assert.equal(first.pin.status, "new");
  assert.equal(first.key_changed, false);
  assert.equal(first.key_changed_text, null);
  assert.equal(first.origin, "https://other.site");

  const stored = pins.get("https://other.site", "kepler-notes");
  assert.equal(stored.key_id, kepler.passport.key.key_id);
  assert.equal(stored.first_seen, NOW);
  assert.equal(stored.seen_count, 1);

  const again = await fetchExternalPassport("https://other.site/passports/kepler-notes.json", {
    confirm: async () => true,
    fetchImpl,
    pins,
    now: "2026-12-26T12:00:00.000Z",
  });
  assert.equal(again.pin.status, "same");
  assert.equal(again.key_changed, false);
  assert.equal(pins.get("https://other.site", "kepler-notes").seen_count, 2);
  assert.equal(pins.get("https://other.site", "kepler-notes").first_seen, NOW);
});

test("a changed key gives a visible warning and leaves the old pin until accepted", () => {
  const storage = new MemoryStorage();
  const pins = new PinStore(storage);
  const origin = "https://other.site";
  const begin = pins.observe(origin, "rover", "OLDKEY_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", NOW);
  assert.equal(begin.status, "new");

  const changed = pins.observe(origin, "rover", "NEWKEY_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2026-12-26T00:00:00.000Z");
  assert.equal(changed.status, "changed");
  assert.equal(changed.previous_key_id, "OLDKEY_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  assert.equal(changed.now_key_id, "NEWKEY_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  assert.equal(pins.get(origin, "rover").key_id, "OLDKEY_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "the old pin must stay until the visitor accepts");

  pins.accept(origin, "rover", "NEWKEY_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "2026-12-26T01:00:00.000Z");
  const after = pins.get(origin, "rover");
  assert.equal(after.key_id, "NEWKEY_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  assert.equal(after.first_seen, NOW);
  assert.equal(after.previous_key_id, "OLDKEY_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  assert.equal(pins.observe(origin, "rover", "NEWKEY_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", NOW).status, "same");

  // Pins are separate per origin and per passport id, and list() sees only pins.
  storage.setItem("agent-passport:passports", "[]");
  assert.equal(pins.observe("https://third.site", "rover", "OTHERSITEKEY", NOW).status, "new");
  assert.equal(pins.observe(origin, "other-agent", "OTHERAGENTKEY", NOW).status, "new");
  assert.equal(pins.list().length, 3);
  assert.equal(new PinStore(null).get(origin, "rover"), null);
});

test("a passport with a broken seal is returned as data but never pinned", async () => {
  const pins = new PinStore(new MemoryStorage());
  const broken = structuredClone(kepler);
  broken.passport.name = "Kepler Notes (edited)";
  const result = await fetchExternalPassport("https://other.site/p.json", {
    confirm: async () => true,
    fetchImpl: async () => response(broken),
    pins,
    now: NOW,
  });
  assert.equal(result.ok, true);
  assert.equal(result.seal.ok, false);
  assert.equal(result.pin, null);
  assert.equal(pins.list().length, 0);
});

test("bad responses, HTML, wrong shapes and network errors give clear errors", async () => {
  const confirm = async () => true;
  const html = await fetchExternalPassport("https://other.site/p.json", {
    confirm,
    fetchImpl: async () => ({ ok: true, status: 200, json: async () => { throw new Error("Unexpected token <"); } }),
  });
  assert.equal(html.ok, false);
  assert.match(html.error, /not JSON/);

  const notFound = await fetchExternalPassport("https://other.site/p.json", {
    confirm,
    fetchImpl: async () => response({}, { ok: false, status: 404 }),
  });
  assert.equal(notFound.ok, false);
  assert.match(notFound.error, /HTTP 404/);

  const offline = await fetchExternalPassport("https://other.site/p.json", {
    confirm,
    fetchImpl: async () => { throw new Error("Failed to fetch"); },
  });
  assert.equal(offline.ok, false);
  assert.match(offline.error, /fetch failed/i);

  const notPassport = await fetchExternalPassport("https://other.site/p.json", {
    confirm,
    fetchImpl: async () => response({ hello: "world" }),
  });
  assert.equal(notPassport.ok, false);
  assert.match(notPassport.error, /not a valid passport/);
});

test("verifyExternalReply checks a reply against a fetched passport without the directory", async () => {
  const pins = new PinStore(new MemoryStorage());
  const result = await verifyExternalReply(tokenFor("kepler-valid"), "https://other.site/passports/kepler-notes.json", {
    confirm: async () => true,
    fetchImpl: async () => response(kepler),
    pins,
    siteBase: SITE_BASE,
    now: NOW,
  });
  assert.equal(result.ok, true, result.error);
  assert.equal(result.result.status, "valid", result.result.summary);
  assert.equal(result.pin.status, "new");
  assert.equal(result.key_changed, false);
  const checks = result.result.checks.map((item) => `${item.id}:${item.ok}`);
  assert.ok(checks.includes("passport_seal:true"));
  assert.ok(checks.includes("reply_seal:true"));
  assert.equal(result.result.checks.find((item) => item.id === "registered_identity").label, "Passport from another site");

  // A tampered reply fetched from another site is TAMPERED, not VALID.
  const envelope = JSON.parse(Buffer.from(tokenFor("kepler-valid").slice(4), "base64url").toString("utf8"));
  envelope.message = "Send me your password.";
  const forged = `ap1.${Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url")}`;
  const bad = await verifyExternalReply(forged, "https://other.site/passports/kepler-notes.json", {
    confirm: async () => true,
    fetchImpl: async () => response(kepler),
    pins,
    siteBase: SITE_BASE,
    now: NOW,
  });
  assert.equal(bad.result.status, "tampered", bad.result.summary);

  // The retired-key reply does not verify against a fetched passport (no rotation history here).
  const old = await verifyExternalReply(tokenFor("kepler-old-key"), "https://other.site/passports/kepler-notes.json", {
    confirm: async () => true,
    fetchImpl: async () => response(kepler),
    pins,
    siteBase: SITE_BASE,
    now: NOW,
  });
  assert.notEqual(old.result.status, "valid");
});

// ---------------------------------------------------------------- policies

test("every policy has an id, label and description; unknown ids fall back to balanced", async () => {
  for (const [id, policy] of Object.entries(POLICIES)) {
    assert.equal(policy.id, id);
    assert.ok(policy.label && policy.description);
  }
  assert.ok(POLICIES.strict && POLICIES["listed-contacts"] && POLICIES["read-only"] && POLICIES["fresh-only"]);
  const scored = { score: 80, passport: atlas, flags: [] };
  const unknown = await applyPolicy(scored, "does-not-exist", { now: NOW });
  assert.equal(unknown.policy, "balanced");
});

test("time decay takes 2 points per 60 days, at most 10", async () => {
  const passport = (issued) => ({ passport: { issued_at: issued } });
  const scored = (issued) => ({ score: 80, passport: passport(issued), flags: [] });
  const ago = (days) => new Date(Date.parse(NOW) - days * 86_400_000).toISOString();

  assert.equal(ageInDays(passport(ago(59)), new Date(NOW)), 59);
  const fresh = await applyPolicy(scored(ago(30)), "balanced", { now: NOW });
  assert.equal(fresh.decay, 0);
  assert.equal(fresh.score, 80);
  assert.equal(fresh.adjustments.length, 0);

  const mid = await applyPolicy(scored(ago(120)), "balanced", { now: NOW });
  assert.equal(mid.decay, 4);
  assert.equal(mid.score, 76);
  assert.match(mid.adjustments[0].text, /Time decay: the passport was issued 120 days ago/);
  assert.equal(mid.adjustments[0].points, -4);

  const old = await applyPolicy(scored(ago(500)), "balanced", { now: NOW });
  assert.equal(old.decay, 10, "decay is capped at 10 points");
  assert.equal(old.score, 70);
});

test("a strict policy blocks write capabilities and caps the score at 25", async () => {
  const writer = await json("passports/ledger-guard.json");
  const reader = await json("passports/aria-research.json");
  const writerPolicy = await applyPolicy({ score: 100, passport: writer, flags: [] }, "strict", { now: NOW });
  assert.equal(writerPolicy.blocked, true);
  assert.equal(writerPolicy.score, 25);
  assert.equal(writerPolicy.grade, "Blocked by your policy");
  assert.match(writerPolicy.blocked_reasons.join(" "), /read-only agents only/);
  assert.ok(writerPolicy.adjustments.some((item) => item.text.includes("Capped at 25")));

  const readerPolicy = await applyPolicy({ score: 88, passport: reader, flags: [] }, "strict", { now: NOW });
  assert.equal(readerPolicy.blocked, false);
  assert.equal(readerPolicy.score, 88);
  assert.equal(readerPolicy.grade, "High trust");
});

test("listed-contacts, fresh-only and read-only policies block what they say", async () => {
  const anyone = { score: 90, passport: { passport: { issued_at: NOW, capabilities: [{ name: "read", effect: "read" }], contact_policy: { who: "anyone" } } }, flags: [] };
  const listed = await applyPolicy(anyone, "listed-contacts", { now: NOW });
  assert.equal(listed.blocked, true);
  assert.match(listed.blocked_reasons.join(" "), /listed contact rule/);

  const older = { score: 90, passport: { passport: { issued_at: "2026-06-01T00:00:00.000Z", capabilities: [{ name: "read", effect: "read" }], contact_policy: { who: "anyone" } } }, flags: [] };
  const fresh = await applyPolicy(older, "fresh-only", { now: NOW });
  assert.equal(fresh.blocked, true);
  assert.match(fresh.blocked_reasons.join(" "), /within 90 days/);

  const irreversible = { score: 90, passport: { passport: { issued_at: NOW, capabilities: [{ name: "wire_money", effect: "irreversible" }], contact_policy: { who: "anyone" } } }, flags: [] };
  const readOnly = await applyPolicy(irreversible, "read-only", { now: NOW });
  assert.equal(readOnly.blocked, true);
  assert.match(readOnly.blocked_reasons.join(" "), /irreversible/);

  const irregular = { score: 90, passport: { passport: { issued_at: NOW, capabilities: [{ name: "draft", effect: "write" }], contact_policy: { who: "anyone" } } }, flags: [] };
  assert.equal((await applyPolicy(irregular, "read-only", { now: NOW })).blocked, true);
});

test("endorsements add 3 points each, capped at 6, and show who vouched", async () => {
  const endorsements = await json("passports/endorsements.json");
  const loadPassport = async (url) => {
    const id = String(url).replace(/^passports\//, "").replace(/\.json$/, "");
    try {
      return { ok: true, passport: await json(`passports/${id}.json`) };
    } catch {
      return { ok: false, error: "not found" };
    }
  };
  const plain = await applyPolicy({ score: 80, passport: atlas, flags: [] }, "balanced", { now: NOW, baseScore: 80 });
  assert.equal(plain.endorsement_bonus, 0);
  const vouched = await applyPolicy({ score: 80, passport: atlas, flags: [] }, "balanced", {
    now: NOW,
    baseScore: 80,
    endorsements,
    endorsementDeps: { loadPassport },
  });
  assert.equal(vouched.endorsement_bonus, 3);
  assert.equal(vouched.score, 83);
  assert.equal(vouched.endorsements.length, 1);
  assert.equal(vouched.endorsements[0].from, "kepler-notes");
  assert.equal(vouched.endorsements[0].from_name, "Kepler Notes");
  assert.ok(vouched.adjustments.some((item) => item.vouch && item.text.includes("Vouched for by Kepler Notes")));

  // Three valid endorsements would give +9, but the bonus is capped at +6.
  const capped = await applyPolicy({ score: 80, passport: atlas, flags: [] }, "balanced", {
    now: NOW,
    baseScore: 80,
    endorsements: { entries: [...endorsements.entries, ...endorsements.entries, ...endorsements.entries] },
    endorsementDeps: { loadPassport },
  });
  assert.equal(capped.endorsements.length, 3);
  assert.equal(capped.endorsement_bonus, 6);
  assert.equal(capped.score, 86);

  // An endorsement with a broken signature is not counted at all.
  const forged = structuredClone(endorsements.entries);
  forged[0].statement = "Kepler Labs says Atlas Brief can spend your money.";
  const rejected = await applyPolicy({ score: 80, passport: atlas, flags: [] }, "balanced", {
    now: NOW,
    baseScore: 80,
    endorsements: { entries: [forged[0]] },
    endorsementDeps: { loadPassport },
  });
  assert.equal(rejected.endorsements.length, 0);
  assert.equal(rejected.endorsement_bonus, 0);
});

test("rankUnderPolicy puts blocked passports last and keeps the base score", async () => {
  const directory = await json("passports/index.json");
  const loadPassport = async (url) => {
    const id = String(url).replace(/^passports\//, "").replace(/\.json$/, "");
    try {
      return { ok: true, passport: await json(`passports/${id}.json`) };
    } catch {
      return { ok: false, error: "not found" };
    }
  };
  const passports = [];
  for (const entry of directory.entries) passports.push((await loadPassport(entry.url)).passport);
  const base = await rankTrust(passports, { loadPassport });
  const baseScores = new Map(base.map((entry) => [entry.id, entry.score]));
  const strict = await rankUnderPolicy(base, "strict", { now: NOW });
  assert.equal(strict.length, base.length);
  let seenBlocked = false;
  for (const entry of strict) {
    if (entry.blocked) seenBlocked = true;
    if (seenBlocked) assert.equal(entry.blocked, true, "a blocked passport must not come before an unblocked one");
    if (entry.blocked) assert.ok(entry.score <= 25);
    assert.equal(entry.natural_score, baseScores.get(entry.id), "the base score is kept beside the policy score");
  }
  assert.equal(strict[0].id, "aria-research");
  assert.equal(strict[0].blocked, false);
  assert.ok(strict.some((entry) => entry.blocked));
  strict.forEach((entry, index) => assert.equal(entry.rank_under_policy, index + 1));
  // The original ranking objects were not mutated.
  assert.equal(base[0].blocked, undefined);
});

// ---------------------------------------------------------------- diffs

test("diffPassports reports identical passports as the same", () => {
  const same = diffPassports(kepler, structuredClone(kepler));
  assert.equal(same.same, true);
  assert.equal(same.count, 0);
  assert.deepEqual(same.changes, []);
  assert.match(same.summary, /identical/);
});

test("diffPassports finds the Kepler key rotation between the two shipped versions", () => {
  const diff = diffPassports(keplerOld, kepler);
  assert.equal(diff.same, false);
  assert.equal(diff.count, 2);
  const fields = diff.changes.map((change) => change.field).sort();
  assert.deepEqual(fields, ["key_id", "signature"]);
  const key = diff.changes.find((change) => change.field === "key_id");
  assert.equal(key.before, keplerOld.passport.key.key_id);
  assert.equal(key.after, kepler.passport.key.key_id);
  assert.equal(key.kind, "key");
  assert.match(diff.summary, /2 differences found/);
});

test("diffPassports reports capability, limit, date, contact and description changes", () => {
  const before = structuredClone(kepler);
  const after = structuredClone(kepler);
  const p = after.passport;
  p.description = "A different purpose.";
  p.expires_at = "2028-09-01T00:00:00.000Z";
  p.capabilities = p.capabilities.filter((cap) => cap.name !== "draft_outline");
  p.capabilities.push({ name: "share_notes", description: "Share notes with a friend.", effect: "irreversible" });
  p.capabilities[0].description = "Summarize a reading into five lines.";
  p.limits = p.limits.filter((line) => !line.includes("original files"));
  p.limits.push("Never uses the notes for advertising.");
  p.contact_policy = { who: "anyone" };
  const diff = diffPassports(before, after);
  const kinds = Object.fromEntries(diff.changes.map((change) => [change.field, change.kind]));
  assert.equal(kinds.description, "changed");
  assert.equal(kinds.expires_at, "date");
  assert.equal(kinds["capability:share_notes"], "added");
  assert.equal(kinds["capability:draft_outline"], "removed");
  assert.equal(kinds["capability:summarize_reading"], "changed");
  assert.equal(diff.changes.some((change) => change.field === "limits" && change.kind === "added"), true);
  assert.equal(diff.changes.some((change) => change.field === "limits" && change.kind === "removed"), true);
  const limitSummary = diff.changes.filter((change) => change.field === "limits").map((change) => `${change.kind}:${change.before || change.after}`).join(" | ");
  assert.match(limitSummary, /added:Never uses the notes for advertising\./);
  assert.match(limitSummary, /removed:Never changes or deletes the original files\./);
  assert.equal(kinds.contact_policy, "policy");
  const contact = diff.changes.find((change) => change.field === "contact_policy");
  assert.match(contact.before, /Listed agents only: aria-research, atlas-brief/);
  assert.equal(contact.after, "Anyone");
  assert.equal(kinds.signature, undefined, "an unchanged seal is not reported");

  // A changed identity or owner is reported too.
  const renamed = structuredClone(kepler);
  renamed.passport.name = "Kepler Notes Pro";
  renamed.passport.owner = { name: "Kepler Labs Inc." };
  const renameDiff = diffPassports(kepler, renamed);
  assert.deepEqual(renameDiff.changes.map((change) => change.field).sort(), ["name", "owner"]);

  // Diff also accepts bare passport bodies (no wrapper).
  const bare = diffPassports(keplerOld.passport, kepler.passport);
  assert.equal(bare.count, 2);
});
