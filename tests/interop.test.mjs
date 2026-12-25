// Tests for agent interop: the A2A agent card, the peer-network builder, and the
// MCP server (spawned as a real child process and spoken to over stdio JSON-RPC).
// Run from the project root:  node --test "tests/*.test.mjs"

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { networkFromPassport, MCP_TOOLS } from "../js/interop.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const json = async (relative) => JSON.parse(await readFile(path.join(ROOT, relative), "utf8"));

test("the A2A agent card is published at .well-known with usable skills", async () => {
  const card = await json(".well-known/agent-card.json");
  assert.equal(typeof card.name, "string");
  assert.equal(typeof card.description, "string");
  assert.match(card.url, /^https?:\/\//);
  assert.equal(typeof card.version, "string");
  assert.ok(card.capabilities && typeof card.capabilities === "object");
  assert.ok(Array.isArray(card.defaultInputModes) && card.defaultInputModes.includes("text/plain"));
  assert.ok(Array.isArray(card.defaultOutputModes) && card.defaultOutputModes.includes("application/json"));
  assert.ok(Array.isArray(card.skills) && card.skills.length === 4);
  const ids = card.skills.map((skill) => skill.id);
  for (const wanted of ["lookup-passport", "verify-signed-message", "rank-trust", "prove-revocation"]) {
    assert.ok(ids.includes(wanted), `missing A2A skill ${wanted}`);
  }
  for (const skill of card.skills) {
    assert.ok(skill.name && skill.description && Array.isArray(skill.tags) && Array.isArray(skill.examples));
  }
});

test("networkFromPassport makes a loadable one-agent network without private or key material", async () => {
  const aria = await json("passports/aria-research.json");
  const network = networkFromPassport(aria);
  assert.equal(network.metadata.source_passport, "aria-research");
  assert.equal(network.metadata.name, aria.metadata.name);
  assert.equal(network.metadata.passport_key_id, aria.passport.key.key_id);
  assert.equal(network.tools.length, 1);
  assert.equal(network.tools[0].function.description, aria.passport.description);
  assert.equal(network.tools[0].function.parameters.type, "object");
  assert.ok(network.tools[0].instructions.length > 20);
  assert.deepEqual(network.tools[0].tools, [...network.tools[0].tools]);
  assert.equal(network.passport.id, "aria-research");
  assert.equal(network.passport.name, aria.passport.name);
  const text = JSON.stringify(network);
  assert.equal(text.includes("public_key_jwk"), false, "a peer network must not carry key material");
  assert.equal(text.includes("\"signature\""), false, "a peer network must not carry the passport seal");
  assert.equal("privateKey" in network, false);
});

test("networkFromPassport carries the contact rule and limits", async () => {
  const ledger = await json("passports/ledger-guard.json");
  const network = networkFromPassport(ledger, { url: "https://example.test/passports/ledger-guard.json" });
  assert.equal(network.metadata.source_passport_url, "https://example.test/passports/ledger-guard.json");
  assert.deepEqual(network.passport.limits, ledger.passport.limits);
  assert.deepEqual(network.passport.contact_policy, ledger.passport.contact_policy);
});

test("networkFromPassport refuses anything that is not a passport", () => {
  assert.throws(() => networkFromPassport({ metadata: {}, tools: [] }), /needs a passport document/);
});

function startMcp() {
  const child = spawn(process.execPath, [path.join(ROOT, "tools/mcp-server.mjs")], {
    cwd: ROOT,
    stdio: ["pipe", "pipe", "pipe"],
  });
  let buffer = "";
  const waiters = new Map();
  const notifications = [];
  let stderr = "";
  child.stderr.on("data", (chunk) => { stderr += chunk.toString(); });
  child.stdout.on("data", (chunk) => {
    buffer += chunk.toString();
    let index;
    while ((index = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, index).trim();
      buffer = buffer.slice(index + 1);
      if (!line) continue;
      const message = JSON.parse(line);
      if (message.id !== undefined && waiters.has(message.id)) {
        waiters.get(message.id)(message);
        waiters.delete(message.id);
      } else {
        notifications.push(message);
      }
    }
  });
  let nextId = 1;
  const request = (method, params) => new Promise((resolve, reject) => {
    const id = nextId;
    nextId += 1;
    const timer = setTimeout(() => reject(new Error(`MCP server did not answer ${method}. stderr: ${stderr}`)), 15000);
    waiters.set(id, (message) => { clearTimeout(timer); resolve(message); });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });
  const notify = (method, params) => child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method, params })}\n`);
  const callTool = async (name, args) => {
    const reply = await request("tools/call", { name, arguments: args });
    const text = reply.result?.content?.[0]?.text;
    return { parsed: text ? JSON.parse(text) : null, isError: reply.result?.isError, raw: reply };
  };
  return { child, request, notify, callTool, notifications, stderr: () => stderr };
}

test("the MCP server speaks initialize, tools/list and tools/call over stdio", async (t) => {
  const mcp = startMcp();
  t.after(() => {
    mcp.child.stdin.end();
    mcp.child.kill();
  });

  const init = await mcp.request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1.0.0" } });
  assert.equal(init.jsonrpc, "2.0");
  assert.equal(init.result.serverInfo.name, "agent-passport");
  assert.ok(init.result.capabilities.tools);
  assert.equal(init.result.protocolVersion, "2025-06-18");
  mcp.notify("notifications/initialized", {});
  await new Promise((resolve) => setTimeout(resolve, 50));

  const list = await mcp.request("tools/list", {});
  const names = list.result.tools.map((tool) => tool.name);
  assert.deepEqual(names.sort(), [...MCP_TOOLS].sort());
  for (const tool of list.result.tools) {
    assert.ok(tool.description && tool.inputSchema?.type === "object");
  }

  // lookup_passport
  const lookup = await mcp.callTool("lookup_passport", { url: "ledger-guard" });
  assert.equal(lookup.isError, false);
  assert.equal(lookup.parsed.ok, true);
  assert.equal(lookup.parsed.passport.id, "ledger-guard");
  assert.equal(lookup.parsed.checks.wax_seal_ok, true);
  assert.equal(lookup.parsed.checks.registered_key_matches, true);
  assert.equal(lookup.parsed.checks.revoked, false);
  assert.ok(lookup.parsed.passport.limits.length >= 3);

  const unknown = await mcp.callTool("lookup_passport", { url: "no-such-agent" });
  assert.equal(unknown.isError, true);
  assert.equal(unknown.parsed.ok, false);

  // verify_signed_message: a valid reply, a clone, and a retired-key reply.
  const good = await mcp.callTool("verify_signed_message", { demo_case_id: "aria-valid" });
  assert.equal(good.parsed.verified, true, JSON.stringify(good.parsed));
  assert.equal(good.parsed.status, "valid");
  assert.equal(good.parsed.sender.id, "aria-research");

  const rogue = await mcp.callTool("verify_signed_message", { demo_case_id: "rogue-clone" });
  assert.equal(rogue.parsed.verified, false);
  assert.notEqual(rogue.parsed.status, "valid");

  const oldKey = await mcp.callTool("verify_signed_message", { demo_case_id: "kepler-old-key" });
  assert.equal(oldKey.parsed.verified, true, JSON.stringify(oldKey.parsed));
  assert.equal(oldKey.parsed.via_retired_key, true);
  assert.match(oldKey.parsed.summary, /retired key/);

  const keplerNew = await mcp.callTool("verify_signed_message", { demo_case_id: "kepler-valid" });
  assert.equal(keplerNew.parsed.verified, true);

  // rank_trust with a policy
  const ranked = await mcp.callTool("rank_trust", { policy: "strict" });
  assert.equal(ranked.parsed.ok, true);
  assert.equal(ranked.parsed.policy, "strict");
  assert.ok(ranked.parsed.ranking.length >= 5);
  const blocked = ranked.parsed.ranking.filter((entry) => (entry.blocked_reasons || []).length > 0);
  assert.ok(blocked.length >= 1, "strict policy must block at least one shipped agent");
  for (const entry of blocked) assert.ok(entry.score <= 25);
  const plain = await mcp.callTool("rank_trust", { ids: ["aria-research", "nova-tutor"] });
  assert.equal(plain.parsed.ranking.length, 2);
  assert.equal(plain.parsed.ranking[0].id, "aria-research");

  // prove_revocation
  const proof = await mcp.callTool("prove_revocation", { passport_id: "quiz-sprite" });
  assert.equal(proof.parsed.ok, true, JSON.stringify(proof.parsed));
  assert.equal(proof.parsed.chain_valid, true);
  assert.equal(proof.parsed.checkpoint_valid, true);
  assert.equal(proof.parsed.entry.type, "revocation");
  assert.match(proof.parsed.proof, /Nobody can hide it/);

  const noProof = await mcp.callTool("prove_revocation", { passport_id: "nova-tutor" });
  assert.equal(noProof.parsed.ok, false);

  // Unknown tool and unknown method are errors, not crashes.
  const unknownTool = await mcp.callTool("drop_database", {});
  assert.equal(unknownTool.isError, true);
  const badMethod = await mcp.request("no/such/method", {});
  assert.equal(badMethod.error.code, -32601);
});

test("the MCP server is read-only and has no network code", async () => {
  const source = await readFile(path.join(ROOT, "tools/mcp-server.mjs"), "utf8");
  for (const banned of ["fetch(", "node:http", "node:https", "node:net", "writeFile", "child_process"]) {
    assert.equal(source.includes(banned), false, `mcp-server.mjs must not contain ${banned}`);
  }
});
