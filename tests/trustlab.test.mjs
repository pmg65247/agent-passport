// Tests for the browser-side Trust lab modules that do not need a browser:
//   pinning (crossfetch), trust policies with time decay (policy), passport diffs (diff),
//   the QR card and publish text (upgrades helpers), and the static wiring of the site.
// Run from the project root:  node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { Script } from "node:vm";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  PIN_STORAGE_KEY,
  checkPin,
  consentText,
  describeWhatLeaves,
  describeWhatStays,
  pinKeyFor,
  pinRecord,
  readPins,
  removePin,
  writePins,
} from "../js/crossfetch.js";
import {
  POLICIES,
  applyPolicy,
  baseScoreOf,
  decayPoints,
  endorsementPoints,
  policySummary,
  timeDecayDays,
} from "../js/policy.js";
import { diffPassports, summarizeDiff } from "../js/diff.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
const NOW = "2026-12-25T12:00:00.000Z";

// ------------------------------------------------------------------ pinning

function memoryStorage(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    getItem: (key) => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => { store.set(key, String(value)); },
    removeItem: (key) => { store.delete(key); },
  };
}

test("a passport seen for the first time is a new pin, then the same, then changed", () => {
  const storage = memoryStorage();
  const key = "A".repeat(43);
  const first = checkPin(storage, "aria-research", key, "https://example.test/passports/aria-research.json", NOW);
  assert.equal(first.status, "new");
  assert.ok(first.pin);
  assert.equal(first.pin.key_id, key);
  const again = checkPin(storage, "aria-research", key, "https://example.test/passports/aria-research.json", NOW);
  assert.equal(again.status, "same");
  const other = "B".repeat(43);
  const changed = checkPin(storage, "aria-research", other, "https://example.test/passports/aria-research.json", NOW);
  assert.equal(changed.status, "changed");
  assert.equal(changed.pin.key_id, key, "a changed key must not overwrite the pin");
});

test("pins are stored per passport and per origin, and survive a reload", () => {
  const storage = memoryStorage();
  const key = "C".repeat(43);
  pinRecord(storage, "https://example.test/passports/aria-research.json", "aria-research", key, NOW);
  pinRecord(storage, "https://other.test/passports/aria-research.json", "aria-research", "D".repeat(43), NOW);
  const pins = readPins(storage);
  assert.equal(Object.keys(pins).length, 2);
  assert.equal(pins[pinKeyFor("https://example.test/passports/aria-research.json")].key_id, key);
  assert.equal(checkPin(storage, "aria-research", key, "https://example.test/passports/aria-research.json", NOW).status, "same");
  assert.equal(checkPin(storage, "aria-research", "D".repeat(43), "https://example.test/passports/aria-research.json", NOW).status, "changed");
  removePin(storage, "https://example.test/passports/aria-research.json");
  assert.equal(checkPin(storage, "aria-research", key, "https://example.test/passports/aria-research.json", NOW).status, "new");
});

test("corrupt or foreign pin storage is ignored, not trusted", () => {
  assert.deepEqual(readPins(memoryStorage({ [PIN_STORAGE_KEY]: "not json" })), {});
  assert.deepEqual(readPins(memoryStorage({ [PIN_STORAGE_KEY]: "[]" })), {});
  const odd = memoryStorage({ [PIN_STORAGE_KEY]: JSON.stringify({ a: { key_id: 5 }, b: { key_id: "ok", pinned_at: "x" }, c: null }) });
  const pins = readPins(odd);
  assert.equal(Object.keys(pins).length, 1);
  assert.equal(pins.b.key_id, "ok");
});

test("the consent card says exactly what will be fetched, what is shared, and what stays", () => {
  const text = consentText({
    url: "https://other.example/passports/agent.json",
    origin: "https://other.example",
    queriedAt: NOW,
  });
  assert.match(text.title, /other\.example/);
  assert.ok(text.fetch.length >= 1);
  assert.match(text.fetch.join(" "), /https:\/\/other\.example\/passports\/agent\.json/);
  assert.match(text.fetch.join(" "), /read this browser sends/);
  assert.ok(text.leaves.length >= 1);
  assert.ok(text.stays.length >= 1);
  assert.match(text.stays.join(" "), /nothing about you is sent/i);
  assert.match(describeWhatLeaves().join(" "), /Passport id/);
  assert.match(describeWhatStays().join(" "), /No cookies/);
});

// ------------------------------------------------------------------ policies

function scored(score, flags = [], extra = {}) {
  return {
    id: extra.id || "agent-x",
    name: extra.name || "Agent X",
    owner: "Owner",
    score,
    grade: score >= 80 ? "A" : score >= 65 ? "B" : "C",
    flags,
    reasons: [],
    passport: extra.passport,
    ...extra,
  };
}

function passport({ yearsLeft = 1, capabilities, policy = { who: "anyone" } } = {}) {
  const expiresAt = new Date(Date.parse(NOW) + yearsLeft * 365 * 24 * 3600 * 1000).toISOString();
  return {
    passport: {
      id: "agent-x",
      expires_at: expiresAt,
      contact_policy: policy,
      capabilities: capabilities || [
        { name: "read", effect: "read" },
        { name: "draft", effect: "write" },
      ],
    },
  };
}

test("there are five readable policies, each with a plain summary", () => {
  assert.deepEqual(Object.keys(POLICIES), ["balanced", "strict", "read-only", "fresh-only", "listed-contacts"]);
  for (const id of Object.keys(POLICIES)) {
    assert.ok(POLICIES[id].label && POLICIES[id].description);
    assert.ok(policySummary(id).length > 20);
  }
});

test("time decay is 2 points per 60 days, capped at 10", () => {
  assert.equal(timeDecayDays(NOW, NOW), 0);
  assert.equal(timeDecayDays("2026-11-25T12:00:00.000Z", NOW), 30);
  assert.equal(timeDecayDays(NOW, "2026-11-25T12:00:00.000Z"), 0, "a base time in the future gives no decay");
  assert.equal(decayPoints(0), 0);
  assert.equal(decayPoints(29), 0);
  assert.equal(decayPoints(60), 2);
  assert.equal(decayPoints(184), 6);
  assert.equal(decayPoints(100000), 10);
});

test("endorsements give 3 points each, capped at 6", () => {
  assert.equal(endorsementPoints(0), 0);
  assert.equal(endorsementPoints(1), 3);
  assert.equal(endorsementPoints(2), 6);
  assert.equal(endorsementPoints(9), 6);
});

test("the base score is the score before any policy was applied", () => {
  assert.equal(baseScoreOf({ score: 70, base_score: 88 }), 88);
  assert.equal(baseScoreOf({ score: 70 }), 70);
  const once = applyPolicy(scored(88), "balanced", { now: NOW });
  assert.equal(once.policy_applied, true);
  const twice = applyPolicy(once, "balanced", { now: NOW });
  assert.equal(twice.score, once.score, "applying a policy twice must not double-count");
});

test("balanced policy decays with time and never raises a score", async () => {
  const entry = applyPolicy(scored(88), "balanced", { now: NOW, baseTime: "2026-08-01T12:00:00.000Z" });
  assert.equal(entry.base_score, 88);
  assert.ok(entry.score < 88);
  assert.ok(entry.score >= 78);
  assert.match(entry.adjustments.map((item) => item.text).join(" "), /No new activity for \d+ days: -\d+ points/);
  const fresh = applyPolicy(scored(88), "balanced", { now: NOW, baseTime: NOW });
  assert.equal(fresh.score, 88);
});

test("strict policy blocks write and money capabilities and caps the score at 25", () => {
  const blocked = applyPolicy(scored(92, [], { id: "w", passport: passport() }), "strict", { now: NOW });
  assert.equal(blocked.policy_blocked, true);
  assert.equal(blocked.score, 25);
  assert.ok(blocked.blocked_reasons.length >= 1);
  assert.match(blocked.blocked_reasons[0].text, /money|change|write|Write/i);
  const readOnly = passport({ capabilities: [{ name: "read", effect: "read" }] });
  const allowed = applyPolicy(scored(92, [], { id: "r", passport: readOnly }), "strict", { now: NOW });
  assert.equal(allowed.policy_blocked, false);
  assert.ok(allowed.score > 25);
});

test("read-only policy blocks any write or spend, listed-contacts requires the visitor on the list", () => {
  const write = applyPolicy(scored(90, [], { id: "w", passport: passport() }), "read-only", { now: NOW });
  assert.equal(write.policy_blocked, true);
  assert.equal(write.score, 25);

  const listed = applyPolicy(
    scored(90, [], { id: "l", passport: passport({ policy: { who: "listed", allowed_agents: ["aria-research"] } }) }),
    "listed-contacts",
    { now: NOW },
  );
  assert.equal(listed.policy_blocked, true);
  assert.equal(listed.score, 25);
  const allowed = applyPolicy(
    scored(90, [], { id: "l", passport: passport({ policy: { who: "listed", allowed_agents: ["aria-research"] } }) }),
    "listed-contacts",
    { now: NOW, visitorId: "aria-research" },
  );
  assert.equal(allowed.policy_blocked, false);
});

test("fresh-only blocks a passport that expires within 90 days", () => {
  const soon = applyPolicy(scored(90, [], { id: "s", passport: passport({ yearsLeft: 0.2 }) }), "fresh-only", { now: NOW });
  assert.equal(soon.policy_blocked, true);
  assert.equal(soon.score, 25);
  assert.ok(soon.blocked_reasons.length >= 1);
  const fine = applyPolicy(scored(90, [], { id: "f", passport: passport({ yearsLeft: 1 }) }), "fresh-only", { now: NOW });
  assert.equal(fine.policy_blocked, false);
});

test("a blocked passport sorts last and never outranks an allowed one", () => {
  const blocked = applyPolicy(scored(99, [], { id: "blocked", passport: passport() }), "strict", { now: NOW });
  const allowed = applyPolicy(scored(40, [], { id: "allowed", passport: passport({ capabilities: [{ name: "read", effect: "read" }] }) }), "strict", { now: NOW });
  const ranked = [blocked, allowed].sort((a, b) => (a.policy_blocked === b.policy_blocked ? b.score - a.score : a.policy_blocked ? 1 : -1))
    .map((entry, index) => ({ ...entry, rank_under_policy: index + 1 }));
  assert.equal(ranked[0].id, "allowed");
  assert.equal(ranked[1].id, "blocked");
  assert.ok(ranked[1].score <= blocked.score);
});

test("a blocked passport from the shipped directory is capped at 25 under strict", async () => {
  const { rankTrust } = await import("../js/passport.js");
  const { rankUnderPolicy } = await import("../js/policy.js");
  const directory = await json("passports/index.json");
  const revocations = await json("passports/revocations.json");
  const endorsements = await json("passports/endorsements.json");
  const ids = directory.entries.map((entry) => entry.id);
  const files = {};
  for (const id of ids) {
    try {
      files[id] = await json(`passports/${id}.json`);
    } catch {
      files[id] = null;
    }
  }
  const loadPassport = async (url) => {
    const parsed = new URL(url, "http://localhost:8080/");
    const relative = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
    const passport = await json(relative);
    return { ok: true, passport, url: parsed.href };
  };
  const deps = { loadPassport, directory, revocations, endorsements, localRevocations: [], siteBase: "http://localhost:8080/", now: NOW };
  const passports = Object.values(files).filter(Boolean);
  const base = await rankTrust(passports, deps);
  const strict = await rankUnderPolicy(base, "strict", { now: NOW, baseTime: NOW, endorsements, endorsementDeps: { loadPassport } });
  const blocked = strict.filter((entry) => entry.policy_blocked);
  assert.ok(blocked.length >= 1, "strict must block at least one shipped agent");
  for (const entry of blocked) {
    assert.equal(entry.score, 25);
    assert.equal(entry.policy_blocked, true);
  }
  assert.equal(strict[strict.length - 1].policy_blocked, true, "blocked agents sort last");
  for (const entry of strict) {
    assert.ok(entry.grade, "every entry keeps a grade");
    assert.ok(entry.adjustments.every((item) => typeof item.points === "number" && item.text));
  }
});

// ------------------------------------------------------------------ diffs

test("a passport diff reports no change for the same file", async () => {
  const aria = await json("passports/aria-research.json");
  const diff = diffPassports(aria, structuredClone(aria));
  assert.equal(diff.summary.total, 0);
  assert.equal(summarizeDiff(diff), "No differences");
});

test("the kepler v1 and current passports differ in the key and seal", async () => {
  const before = await json("passports/kepler-notes.v1.json");
  const after = await json("passports/kepler-notes.json");
  const diff = diffPassports(before, after);
  const paths = diff.changes.map((change) => change.path);
  assert.ok(paths.includes("passport.key.key_id"), `missing key_id change: ${paths.join(", ")}`);
  assert.ok(paths.includes("passport.key.public_key_jwk.x") || paths.includes("passport.key.public_key_jwk"), "key material change must show");
  assert.ok(paths.includes("seal.signature.value"), "the seal change must show");
  assert.equal(diff.summary.total, diff.changes.length);
  assert.match(summarizeDiff(diff), /difference/);
});

test("diff classifies changes into added, removed and changed", () => {
  const a = {
    passport: {
      name: "Agent",
      limits: ["Never lies.", "Never edits."],
      capabilities: [{ name: "read", effect: "read" }, { name: "write", effect: "write" }],
      contact_policy: { who: "anyone" },
      expires_at: "2027-01-01T00:00:00.000Z",
    },
  };
  const b = {
    passport: {
      name: "Agent v2",
      limits: ["Never lies."],
      capabilities: [{ name: "read", effect: "read" }, { name: "write", effect: "write" }, { name: "send_email", effect: "send" }],
      contact_policy: { who: "listed", allowed_agents: ["aria-research"] },
      expires_at: "2028-01-01T00:00:00.000Z",
    },
  };
  const diff = diffPassports(a, b);
  const byType = (type) => diff.changes.filter((change) => change.type === type);
  assert.ok(byType("changed").some((change) => change.path === "passport.name"));
  assert.ok(byType("removed").some((change) => /limits/.test(change.path)), "a removed limit must show");
  assert.ok(byType("added").some((change) => /capabilities/.test(change.path)), "a new capability must show");
  assert.ok(byType("changed").some((change) => change.path === "passport.contact_policy.who"));
  assert.ok(byType("added").some((change) => /allowed_agents/.test(change.path)));
  assert.ok(byType("changed").some((change) => change.path === "passport.expires_at"));
  assert.ok(diff.changes.every((change) => typeof change.path === "string" && "before" in change && "after" in change));
});

// ------------------------------------------------------------------ QR card and publish text

test("the vendored QR library loads and draws an SVG for a passport URL", async () => {
  const source = await readFile(path.join(ROOT, "vendor/qrcode.js"), "utf8");
  const sandbox = { window: {} };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  new Script(source, { filename: "vendor/qrcode.js" }).runInNewContext(sandbox);
  assert.equal(typeof sandbox.qrcode, "function");
  const qr = sandbox.qrcode(0, "M");
  qr.addData("https://pmg65247.github.io/agent-passport/passports/aria-research.json");
  qr.make();
  const svg = qr.createSvgTag({ cellSize: 4, margin: 2 });
  assert.match(svg, /^<svg /);
  assert.match(svg, /<rect /);
  assert.match(svg, /<\/svg>$/);
});

test("index.html wires the Trust lab as tab 5 with the QR library and stylesheet", async () => {
  const html = await readFile(path.join(ROOT, "index.html"), "utf8");
  assert.match(html, /<link rel="stylesheet" href="css\/upgrades\.css">/);
  assert.match(html, /<script src="vendor\/qrcode\.js"><\/script>/);
  assert.match(html, /<script type="module" src="js\/upgrades\.js"><\/script>/);
  assert.match(html, /id="tab-upgrades"/);
  assert.match(html, /id="panel-upgrades"/);
  assert.match(html, /id="upgrades-root"/);
  assert.match(html, /Trust lab/);
  // The original workbench stays in place.
  for (const id of ["tab-verify", "panel-verify", "tab-studio", "panel-studio", "tab-directory", "panel-directory", "tab-learn", "panel-learn"]) {
    assert.match(html, new RegExp(`id="${id}"`));
  }
});

test("the shipped pages do not reference remote scripts or styles", async () => {
  const html = await readFile(path.join(ROOT, "index.html"), "utf8");
  assert.equal(/<script[^>]+src="https?:\/\//.test(html), false);
  assert.equal(/<link[^>]+href="https?:\/\//.test(html), false);
});
