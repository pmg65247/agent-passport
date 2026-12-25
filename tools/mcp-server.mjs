#!/usr/bin/env node
// A small MCP (Model Context Protocol) server for Agent Passport.
//
// It speaks JSON-RPC 2.0 over stdio (one JSON message per line), which is what MCP
// hosts such as Claude Desktop, Cursor or other agent tools expect. It exposes four
// read-only tools built on the same public files and the same verification code as
// the website:
//
//   lookup_passport          - one passport's public facts and checks
//   verify_signed_message    - verify an ap1. token, #verify= link or envelope JSON
//   rank_trust               - rank passports with reasons (optionally under a policy)
//   prove_revocation         - the notary log entry that proves a revocation
//
// Run it from a checkout of this repository:
//   node tools/mcp-server.mjs
//
// Example MCP host config:
//   { "mcpServers": { "agent-passport": { "command": "node",
//       "args": ["/absolute/path/to/agent-passport/tools/mcp-server.mjs"] } } }
//
// Optional environment:
//   AGENT_PASSPORT_ROOT=/path/to/agent-passport   (default: the folder above tools/)
//
// No network, no key, no write access. The server only reads files in the repo.

import { readFile } from "node:fs/promises";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { shortKeyId } from "../js/crypto.js";
import {
  contactPolicyText,
  rankTrust,
  validateShape,
  verifyDirectorySignature,
  verifyPassportSeal,
  verifyRevocationListSignature,
} from "../js/passport.js";
import { verifyWithHistory, endorsementsFor } from "../js/chain.js";
import { revocationProof, verifyNotaryLog, verifyCheckpoint } from "../js/notary.js";
import { rankUnderPolicy, POLICIES } from "../js/policy.js";
import { MCP_TOOLS } from "../js/interop.js";

const ROOT = path.resolve(process.env.AGENT_PASSPORT_ROOT || path.join(path.dirname(fileURLToPath(import.meta.url)), ".."));
const BASE = "http://local.agent-passport/";
const SERVER_INFO = { name: "agent-passport", version: "1.2.0" };
const PROTOCOL = "2025-06-18";

const cache = new Map();
async function readJson(relative, optional = false) {
  if (cache.has(relative)) return cache.get(relative);
  try {
    const value = JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));
    cache.set(relative, value);
    return value;
  } catch (error) {
    if (optional) return null;
    throw new Error(`Cannot read ${relative} in ${ROOT}: ${error.message}`);
  }
}

/** Load a passport from the repository the way the site does: same origin only. */
async function loadPassport(url) {
  let parsed;
  try {
    parsed = new URL(url, BASE);
  } catch {
    return { ok: false, error: `"${url}" is not a readable path.` };
  }
  if (parsed.origin !== new URL(BASE).origin) {
    return { ok: false, error: `Refused a passport from another origin (${parsed.origin}). This local server reads this repository only; pass passport_json for an external agent.` };
  }
  const relative = decodeURIComponent(parsed.pathname.replace(/^\/+/, ""));
  if (relative.includes("..")) return { ok: false, error: "Refused a path outside the repository." };
  try {
    return { ok: true, passport: await readJson(relative), url: parsed.href };
  } catch {
    return { ok: false, error: `No passport file at ${relative}.` };
  }
}

async function deps(extra = {}) {
  const directory = await readJson("passports/index.json");
  const revocations = await readJson("passports/revocations.json", true);
  const rotations = await readJson("passports/rotations.json", true);
  const endorsements = await readJson("passports/endorsements.json", true);
  return {
    loadPassport,
    directory,
    revocations: revocations || undefined,
    rotations: rotations || undefined,
    endorsements: endorsements || undefined,
    localRevocations: [],
    siteBase: BASE,
    ...extra,
  };
}

// ------------------------------------------------------------------ tools

async function toolLookup({ url }) {
  if (!url || typeof url !== "string") return { ok: false, reason: "Give a passport id from the directory (e.g. aria-research) or a path such as passports/nova-tutor.json." };
  const directory = await readJson("passports/index.json");
  const revocations = await readJson("passports/revocations.json", true);
  const entry = directory.entries.find((item) => item.id === url || item.name === url);
  const loaded = await loadPassport(entry ? entry.url : url);
  if (!loaded.ok) return { ok: false, reason: loaded.error };
  const errors = validateShape(loaded.passport);
  if (errors.length) return { ok: false, reason: `The file is not a valid passport: ${errors[0]}` };
  const p = loaded.passport.passport;
  const seal = await verifyPassportSeal(loaded.passport);
  const dirEntry = directory.entries.find((item) => item.id === p.id);
  const registered = Boolean(dirEntry && dirEntry.key_id === p.key.key_id);
  const revoked = (revocations?.entries || []).some((item) => item.passport_id === p.id && (!item.key_id || item.key_id === p.key.key_id));
  return {
    ok: true,
    url: loaded.url,
    passport: {
      id: p.id,
      name: p.name,
      owner: p.owner.name,
      description: p.description,
      capabilities: p.capabilities,
      limits: p.limits,
      contact_policy_text: contactPolicyText(p.contact_policy),
      key_algorithm: p.key.algorithm,
      key_id_short: shortKeyId(p.key.key_id),
      issued_at: p.issued_at,
      expires_at: p.expires_at,
    },
    checks: { wax_seal_ok: seal.ok, in_directory: Boolean(dirEntry), registered_key_matches: registered, identity_conflict: Boolean(dirEntry && !registered), revoked },
    warning: dirEntry && !registered ? `This file claims the listed id "${p.id}" but its key is NOT the registered key. Treat it as an impostor.` : undefined,
  };
}

async function toolVerify({ token, demo_case_id, passport_json, passport_url }) {
  let input = token;
  if (!input && demo_case_id) {
    const demo = await readJson("passports/demo.json");
    const upgrades = await readJson("passports/upgrades-demo.json", true);
    const item = [...demo.cases, ...(upgrades?.cases || [])].find((entry) => entry.id === demo_case_id);
    if (!item) return { ok: false, reason: `Unknown demo_case_id "${demo_case_id}".` };
    input = item.token;
  }
  if (!input) return { ok: false, reason: "Give a signed token, a verification link, or a demo_case_id." };
  const extra = {};
  if (passport_url) extra.passportUrl = passport_url;
  if (passport_json) {
    try {
      extra.preloadedPassport = JSON.parse(passport_json);
    } catch (error) {
      return { ok: false, reason: `passport_json is not valid JSON: ${error.message}` };
    }
    if (!passport_url) extra.passportUrl = "https://external.invalid/passport.json";
  }
  const result = await verifyWithHistory(input, await deps(extra));
  const p = result.passport?.passport;
  return {
    ok: true,
    verified: result.status === "valid",
    status: result.status,
    label: result.verdict?.label,
    summary: result.summary,
    sender: p ? { id: p.id, name: p.name, owner: p.owner.name, key_id_short: shortKeyId(p.key.key_id), expires_at: p.expires_at } : null,
    message: result.envelope?.message || null,
    via_retired_key: Boolean(result.rotation),
    checks: result.checks.map((item) => ({ check: item.label, passed: item.ok === true ? true : item.ok === false ? false : null, detail: item.detail })),
    instruction: "Only status valid means the reply is genuine. Report status and summary in plain words.",
  };
}

async function toolRank({ ids, policy } = {}) {
  const directory = await readJson("passports/index.json");
  const wanted = Array.isArray(ids) && ids.length ? ids.map((id) => String(id).toLowerCase()) : null;
  const passports = [];
  for (const entry of directory.entries) {
    if (wanted && !wanted.includes(entry.id)) continue;
    const loaded = await loadPassport(entry.url);
    if (loaded.ok) passports.push(loaded.passport);
  }
  if (!passports.length) return { ok: false, reason: "No matching passports were found. Use ids from the directory or leave the list empty." };
  const base = await deps();
  let ranked = await rankTrust(passports, base);
  const policyId = policy && POLICIES[policy] ? policy : null;
  if (policyId) {
    const rankedUnder = await rankUnderPolicy(ranked, policyId, { endorsements: base.endorsements, endorsementDeps: { loadPassport } });
    ranked = rankedUnder;
  }
  return {
    ok: true,
    policy: policyId || "none",
    score_guide: "0-100. A bad seal, revocation or identity conflict caps the score at 15; expired caps at 60. A passport blocked by your policy caps at 25.",
    ranking: ranked.map((entry) => ({
      rank: entry.rank_under_policy ?? entry.rank,
      id: entry.id,
      name: entry.name,
      owner: entry.owner,
      score: entry.score,
      grade: entry.grade,
      flags: entry.flags,
      policy_reasons: (entry.adjustments || []).map((item) => item.text),
      blocked_reasons: entry.blocked_reasons || [],
      reasons: entry.reasons.map((reason) => ({ passed: reason.ok, points: reason.points, text: reason.text })),
    })),
  };
}

async function toolRevocation({ passport_id, key_id }) {
  const log = await readJson("notary/log.json");
  const chain = await verifyNotaryLog(log);
  const proof = await revocationProof(log, passport_id, key_id);
  const checkpoint = await readJson("notary/checkpoint.json", true);
  const checkpointCheck = checkpoint ? await verifyCheckpoint(checkpoint, log) : { ok: false, detail: "No checkpoint file." };
  if (!proof.ok) return { ok: false, reason: proof.detail, chain_valid: chain.ok, checkpoint_valid: checkpointCheck.ok };
  return {
    ok: true,
    chain_valid: chain.ok,
    chain_length: chain.length,
    checkpoint_valid: checkpointCheck.ok,
    entry: proof.entry,
    proof: proof.detail,
  };
}

const TOOL_DEFS = {
  lookup_passport: {
    description: "Fetch one Agent Passport's public facts (name, owner, capabilities, limits, contact rule, key id, validity) and checks (wax seal valid, listed in the trust directory, registered key matches, revoked).",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string", description: "Directory id (e.g. aria-research) or a passport path such as passports/nova-tutor.json." } },
      required: ["url"],
      additionalProperties: false,
    },
    run: toolLookup,
  },
  verify_signed_message: {
    description: "Verify a signed reply. Give a token (ap1.… text, a #verify= link or envelope JSON) or a demo_case_id. For an agent hosted elsewhere, also pass passport_json. Only status \"valid\" means the reply is genuine. Follows key-rotation records for replies sealed by a retired key.",
    inputSchema: {
      type: "object",
      properties: {
        token: { type: "string", description: "The signed message text." },
        demo_case_id: { type: "string", description: "A built-in demo reply, e.g. aria-valid, rogue-clone, kepler-old-key." },
        passport_json: { type: "string", description: "The sender's passport JSON, for an agent hosted outside this directory." },
        passport_url: { type: "string", description: "Optional passport path in the directory to check against." },
      },
      additionalProperties: false,
    },
    run: toolVerify,
  },
  rank_trust: {
    description: "Score and rank passports 0-100 with reasons, hard caps, endorsements and optional per-visitor policy (balanced, strict, read-only, fresh-only, listed-contacts).",
    inputSchema: {
      type: "object",
      properties: {
        ids: { type: "array", items: { type: "string" }, description: "Optional passport ids to compare. Leave out for all directory passports." },
        policy: { type: "string", enum: Object.keys(POLICIES), description: "Optional trust policy to apply on top of the base score." },
      },
      additionalProperties: false,
    },
    run: toolRank,
  },
  prove_revocation: {
    description: "Return the signed, hash-chained notary log entry that proves a passport or key was revoked at a given time, plus the chain and checkpoint status.",
    inputSchema: {
      type: "object",
      properties: {
        passport_id: { type: "string", description: "The revoked passport id, e.g. quiz-sprite." },
        key_id: { type: "string", description: "Optional key id to match a specific revoked key." },
      },
      required: ["passport_id"],
      additionalProperties: false,
    },
    run: toolRevocation,
  },
};

// ------------------------------------------------------------------ JSON-RPC

function send(message) {
  process.stdout.write(`${JSON.stringify(message)}\n`);
}

async function handle(message) {
  const { id, method, params } = message || {};
  const isNotification = id === undefined || id === null;
  const reply = (result) => { if (!isNotification) send({ jsonrpc: "2.0", id, result }); };
  const fail = (code, text) => { if (!isNotification) send({ jsonrpc: "2.0", id, error: { code, message: text } }); };
  try {
    if (method === "initialize") {
      reply({
        protocolVersion: params?.protocolVersion || PROTOCOL,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: "Read-only Agent Passport tools: look up a passport, verify a signed reply, rank trust, and prove a revocation from the notary log. Only status \"valid\" from verify_signed_message means a reply is genuine.",
      });
      return;
    }
    if (method === "notifications/initialized" || method === "notifications/cancelled" || method === "ping") {
      reply({});
      return;
    }
    if (method === "tools/list") {
      reply({
        tools: MCP_TOOLS.map((name) => ({ name, description: TOOL_DEFS[name].description, inputSchema: TOOL_DEFS[name].inputSchema })),
      });
      return;
    }
    if (method === "tools/call") {
      const name = params?.name;
      const def = TOOL_DEFS[name];
      if (!def || !MCP_TOOLS.includes(name)) {
        reply({ content: [{ type: "text", text: JSON.stringify({ ok: false, reason: `Unknown tool "${name}". Available: ${MCP_TOOLS.join(", ")}` }) }], isError: true });
        return;
      }
      const result = await def.run(params?.arguments || {});
      reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }], isError: result?.ok === false });
      return;
    }
    if (method === "resources/list") {
      reply({ resources: [] });
      return;
    }
    fail(-32601, `Method not found: ${method}`);
  } catch (error) {
    fail(-32603, error?.message || "Internal error");
  }
}

async function main() {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) {
    const text = line.trim();
    if (!text) continue;
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error: send one JSON object per line." } });
      continue;
    }
    if (Array.isArray(message)) {
      for (const item of message) await handle(item);
    } else {
      await handle(message);
    }
  }
}

main().catch((error) => {
  process.stderr.write(`agent-passport MCP server failed: ${error?.stack || error}\n`);
  process.exit(1);
});
