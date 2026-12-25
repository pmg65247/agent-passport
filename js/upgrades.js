// Trust lab: the advanced tools, all in tab 5.
//   - notary log status, entries, and "provable" revocation proofs
//   - cross-site passport fetching with a consent card and first-use key pinning
//   - key rotation (with a signed rotation record) and endorsement chains
//   - per-visitor trust policies with time decay
//   - passport diffs, printable card with QR code, publish flow, peer network, interop info
//
// This file only adds to the page. It reuses App.page's data, keys and helpers, so the
// rules stay in one place (js/passport.js, js/chain.js, js/notary.js, js/policy.js).

import { App } from "./app.js";
import { shortKeyId, generateKeyPair, keyThumbprint } from "./crypto.js";
import { rankTrust, createPassport } from "./passport.js";
import {
  verifyWithHistory,
  createRotationRecord,
  verifyRotationRecord,
  endorsementsFor,
} from "./chain.js";
import { verifyNotaryLog, verifyCheckpoint, revocationProof } from "./notary.js";
import { POLICIES, rankUnderPolicy } from "./policy.js";
import { diffPassports } from "./diff.js";
import { PinStore, verifyExternalReply, consentText } from "./crossfetch.js";
import { networkFromPassport, MCP_TOOLS } from "./interop.js";
import { KeyStore } from "./store.js";

const esc = (value) => String(value ?? "")
  .replace(/&/g, "&amp;")
  .replace(/</g, "&lt;")
  .replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;")
  .replace(/'/g, "&#39;");

const LS_ROTATIONS = "agent-passport:rotations";
const LS_PINS = "agent-passport:pin:";

function readJsonArray(key) {
  try {
    const parsed = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeJsonArray(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage can be full or blocked; the page still works for this visit.
  }
}

const SKELETON = `
  <div class="up-intro">
    <h3 class="panel-title">Trust lab — the advanced tools</h3>
    <p class="panel-sub">Five upgrades on top of the workbench: a signed notary log for revocations, cross-site passport fetching with consent and key pinning, key rotation and endorsements, per-visitor trust policies, and printable cards, diffs and a publish flow. Everything here runs in this browser on the same public files.</p>
  </div>

  <!-- 1. NOTARY -->
  <section class="up-card" id="up-notary" aria-labelledby="up-notary-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-notary-title"><span class="up-num">1</span> Notary transparency log</h4>
        <p class="up-sub">An append-only file where each entry names the hash of the entry before it, and the notary signs every entry. Edit, remove or re-sign an entry and the chain check fails. A signed checkpoint fixes the head so an older copy of the log cannot pass as current.</p>
      </div>
      <div class="btn-row">
        <button class="btn btn-primary btn-small" type="button" id="up-notary-prove">Prove: quiz-sprite was revoked</button>
        <a class="btn btn-quiet btn-small" href="notary/log.json" target="_blank" rel="noopener">Open log.json</a>
      </div>
    </div>
    <p id="up-notary-status" class="mini-result" role="status">Checking the notary log…</p>
    <div id="up-notary-proof" class="up-proof" aria-live="polite" hidden></div>
    <div class="table-wrap">
      <table class="up-table">
        <thead><tr><th scope="col">#</th><th scope="col">Type</th><th scope="col">Subject</th><th scope="col">Recorded at</th><th scope="col">Entry hash</th></tr></thead>
        <tbody id="up-notary-entries"></tbody>
      </table>
    </div>
    <p class="up-note">Static host: the log is two committed files, <code>notary/log.json</code> and <code>notary/checkpoint.json</code>. To host it separately, serve the same files from another domain and copy each checkpoint somewhere the notary host cannot change (a second host, a public repository commit, or a witness). The README explains the limit: a chain alone cannot stop a host from serving an older copy; the checkpoint and an outside copy do.</p>
  </section>

  <!-- 2. CROSS-SITE FETCH -->
  <section class="up-card" id="up-cross" aria-labelledby="up-cross-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-cross-title"><span class="up-num">2</span> Check a passport on another site</h4>
        <p class="up-sub">Verify a reply from an agent whose passport lives on a different domain. Nothing is requested until you read the consent card and allow one fetch. The first key you see is pinned in this browser; if the key changes later, you get a visible warning.</p>
      </div>
    </div>
    <div class="up-grid">
      <div class="field">
        <label for="up-cross-token">Signed reply (token or link)</label>
        <textarea id="up-cross-token" rows="3" placeholder="ap1.…"></textarea>
      </div>
      <div class="field">
        <label for="up-cross-url">Passport URL on another site (https)</label>
        <input id="up-cross-url" type="url" placeholder="https://other.site/passports/agent.json" autocomplete="off">
      </div>
    </div>
    <div class="btn-row">
      <button class="btn btn-primary btn-small" type="button" id="up-cross-ask">Show consent card</button>
      <button class="btn btn-quiet btn-small" type="button" id="up-cross-sample">Use sample: Kepler Notes reply</button>
    </div>
    <div id="up-cross-consent" class="up-consent" role="dialog" aria-labelledby="up-cross-consent-title" hidden></div>
    <div id="up-cross-result" class="up-result" aria-live="polite" hidden></div>
    <div id="up-cross-pins" class="up-pins"></div>
  </section>

  <!-- 3. ROTATION + ENDORSEMENTS -->
  <section class="up-card" id="up-rotate" aria-labelledby="up-rotate-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-rotate-title"><span class="up-num">3</span> Key rotation and endorsement chains</h4>
        <p class="up-sub">A rotation record is signed by the old key and by the new key. It lets replies sealed before the change still verify, while replies dated after the change need the new key. An endorsement is one passport vouching for another, signed with the endorser's key.</p>
      </div>
    </div>
    <div class="up-grid">
      <div class="up-block">
        <h5>Verify with history</h5>
        <p class="up-sub">Paste a reply. If it was sealed with a retired key, the verifier follows the rotation record.</p>
        <label class="sr-only" for="up-history-input">Signed reply to verify with rotation history</label>
        <textarea id="up-history-input" rows="3" placeholder="ap1.…"></textarea>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" id="up-history-btn">Verify with history</button>
          <button class="btn btn-quiet btn-small" type="button" id="up-history-sample">Sample: reply from Kepler's retired key</button>
        </div>
        <div id="up-history-result" class="up-result" aria-live="polite" hidden></div>
      </div>
      <div class="up-block">
        <h5>Rotate a key in my keyring</h5>
        <p class="up-sub">Makes a new key pair in this browser, signs the rotation record with the old key and the new key, re-seals your passport and keeps the record. Old replies still verify; the old key cannot seal new ones.</p>
        <label for="up-ring-select">Passport</label>
        <select id="up-ring-select"><option value="">No passports with a signing key yet</option></select>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" id="up-rotate-btn">Rotate key &amp; sign record</button>
        </div>
        <div id="up-rotate-result" class="up-result" aria-live="polite" hidden></div>
      </div>
    </div>
    <div class="up-block">
      <h5>Endorsements</h5>
      <p class="up-sub">Shipped examples: two agents that vouch for each other. Each endorsement is checked against the endorser's own passport seal and key.</p>
      <div id="up-endorsements" class="up-endorsements"></div>
    </div>
  </section>

  <!-- 4. POLICIES -->
  <section class="up-card" id="up-policy" aria-labelledby="up-policy-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-policy-title"><span class="up-num">4</span> Your trust policy, with time decay</h4>
        <p class="up-sub">A policy says what you accept. It runs on top of the base score: time decay takes 2 points per 60 days (at most 10), each verified endorsement adds 3 (at most 6), and a passport your policy blocks is capped at 25 so it never looks safe.</p>
      </div>
      <div class="field up-field-inline">
        <label for="up-policy-select">Policy</label>
        <select id="up-policy-select"></select>
      </div>
    </div>
    <p id="up-policy-note" class="mini-result" role="status"></p>
    <div class="table-wrap">
      <table class="up-table">
        <thead><tr><th scope="col">Rank</th><th scope="col">Agent</th><th scope="col">Base → your score</th><th scope="col">Why</th></tr></thead>
        <tbody id="up-policy-rows"></tbody>
      </table>
    </div>
  </section>

  <!-- 5. DIFF, CARD, PUBLISH, NETWORK -->
  <section class="up-card" id="up-diff" aria-labelledby="up-diff-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-diff-title"><span class="up-num">5</span> Compare two passport versions</h4>
        <p class="up-sub">See what changed between two files: name, owner, key, dates, capabilities, limits, contact rule and seal. Try Kepler Notes before and after its key rotation.</p>
      </div>
    </div>
    <div class="up-grid up-grid-3">
      <div class="field"><label for="up-diff-a">Older version</label><select id="up-diff-a"></select></div>
      <div class="field"><label for="up-diff-b">Newer version</label><select id="up-diff-b"></select></div>
      <div class="field up-field-btn"><button class="btn btn-primary btn-small" type="button" id="up-diff-btn">Show differences</button></div>
    </div>
    <div id="up-diff-result" class="up-result" aria-live="polite" hidden></div>
  </section>

  <section class="up-card" id="up-card" aria-labelledby="up-card-title">
    <div class="up-head">
      <div>
        <h4 class="up-title" id="up-card-title"><span class="up-num">6</span> Printable passport card, QR code, publish, peer network</h4>
        <p class="up-sub">A card you can print with a QR code that opens the passport file. A publish flow that names the exact file and path. A one-agent peer network built from a passport, with no key material in it.</p>
      </div>
    </div>
    <div class="up-grid">
      <div class="up-block">
        <h5>Printable card + QR</h5>
        <label for="up-card-select">Passport</label>
        <select id="up-card-select"></select>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" id="up-card-btn">Make card</button>
          <button class="btn btn-quiet btn-small" type="button" id="up-card-print" disabled>Print card</button>
        </div>
        <div id="up-card-preview" class="up-card-preview"></div>
      </div>
      <div class="up-block">
        <h5>Publish my passport</h5>
        <label for="up-publish-select">Passport</label>
        <select id="up-publish-select"></select>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" id="up-publish-btn">Show exact file and path</button>
        </div>
        <div id="up-publish-result" class="up-result" aria-live="polite" hidden></div>
      </div>
    </div>
    <div class="up-grid up-grid-2">
      <div class="up-block">
        <h5>Load a peer network from another passport URL</h5>
        <p class="up-sub">Choose a passport (from this site, or your own). The result is a loadable one-agent network: metadata, the agent's tool with its schema and instructions, and its limits. It carries no private key and no key material.</p>
        <div class="up-grid up-grid-2">
          <div class="field"><label for="up-network-select">Passport</label><select id="up-network-select"></select></div>
          <div class="field"><label for="up-network-url">Passport URL (optional, for a copy on another host)</label><input id="up-network-url" type="url" placeholder="https://other.site/passports/agent.json" autocomplete="off"></div>
        </div>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" id="up-network-btn">Build peer network</button>
          <button class="btn btn-quiet btn-small" type="button" id="up-network-copy" hidden>Copy network JSON</button>
        </div>
        <pre id="up-network-out" class="json-box up-pre" hidden></pre>
      </div>
      <div class="up-block">
        <h5>Agent interop: A2A card and MCP server</h5>
        <p class="up-sub">Other agent systems can use the passport tools without a browser:</p>
        <ul class="up-list">
          <li><strong>A2A agent card:</strong> <a href=".well-known/agent-card.json" target="_blank" rel="noopener"><code>.well-known/agent-card.json</code></a> — name, URL, capabilities and four skills (look up, verify, rank, prove revocation).</li>
          <li><strong>MCP server:</strong> <code>node tools/mcp-server.mjs</code>, JSON-RPC over stdio. Tools: ${MCP_TOOLS.map((name) => `<code>${esc(name)}</code>`).join(", ")}.</li>
          <li><strong>Peer network:</strong> any published passport can be turned into a one-agent network with the box on the left. The shipped network is <a href="agent_passport.network.json"><code>agent_passport.network.json</code></a>.</li>
        </ul>
        <p class="up-note">The MCP server is read-only, needs no key, and reads only the files in this repository. Example host config is in the README.</p>
      </div>
    </div>
  </section>
`;

class TrustLab {
  constructor(page) {
    this.page = page;
    this.root = document.getElementById("upgrades-root");
    this.notary = null;
    this.notaryCheck = null;
    this.checkpoint = null;
    this.checkpointCheck = null;
    this.rotations = { entries: [] };
    this.endorsementsData = { entries: [] };
    this.upgradesDemo = { cases: [] };
    this.pins = new PinStore();
    this.crossInput = null;
    this.ready = false;
    this.extraPassports = new Map();
  }

  el(id) {
    return document.getElementById(id);
  }

  async start() {
    try {
      await this.page.ready;
      if (this.page.loadError) throw this.page.loadError;
      const [log, checkpoint, rotations, endorsements, upgradesDemo] = await Promise.all([
        this.page.fetchJson("notary/log.json"),
        this.page.fetchJson("notary/checkpoint.json"),
        this.page.fetchJson("passports/rotations.json").catch(() => ({ entries: [] })),
        this.page.fetchJson("passports/endorsements.json").catch(() => ({ entries: [] })),
        this.page.fetchJson("passports/upgrades-demo.json").catch(() => ({ cases: [] })),
      ]);
      this.notary = log;
      this.checkpoint = checkpoint;
      this.rotations = rotations;
      this.endorsementsData = endorsements;
      this.upgradesDemo = upgradesDemo;
      this.notaryCheck = await verifyNotaryLog(log);
      this.checkpointCheck = await verifyCheckpoint(checkpoint, log);
      await this.loadExtras();
      this.root.innerHTML = SKELETON;
      this.bind();
      this.ready = true;
      await this.renderNotary();
      await this.renderEndorsements();
      await this.renderPins();
      this.refreshSelects();
      await this.renderPolicy();
      this.watchRevocations();
    } catch (error) {
      this.root.innerHTML = `<p class="alert alert-bad">The Trust lab could not load: ${esc(error.message)}</p>`;
    }
  }

  /** Passports that live on this site but are not in the directory: rotated and endorsed agents. */
  async loadExtras() {
    for (const [id, file] of [
      ["kepler-notes", "passports/kepler-notes.json"],
      ["kepler-notes-v1", "passports/kepler-notes.v1.json"],
      ["atlas-brief", "passports/atlas-brief.json"],
      ["rogue-aria-clone", "passports/rogue-aria-clone.json"],
    ]) {
      try {
        const loaded = await this.page.loadPassport(file);
        if (loaded.ok) this.extraPassports.set(id, loaded.passport);
      } catch {
        // Optional file; the lab still works without it.
      }
    }
  }

  // ------------------------------------------------------------------ bindings

  bind() {
    this.el("up-notary-prove")?.addEventListener("click", () => this.proveRevocation("quiz-sprite"));
    this.el("up-cross-ask")?.addEventListener("click", () => this.askCrossFetch());
    this.el("up-cross-sample")?.addEventListener("click", () => this.fillCrossSample());
    this.el("up-history-btn")?.addEventListener("click", () => this.historyVerify());
    this.el("up-history-sample")?.addEventListener("click", () => this.fillHistorySample());
    this.el("up-rotate-btn")?.addEventListener("click", () => this.rotateSelected());
    this.el("up-policy-select")?.addEventListener("change", () => this.renderPolicy());
    this.el("up-diff-btn")?.addEventListener("click", () => this.runDiff());
    this.el("up-card-btn")?.addEventListener("click", () => this.makeCard());
    this.el("up-card-print")?.addEventListener("click", () => window.print());
    this.el("up-publish-btn")?.addEventListener("click", () => this.showPublish());
    this.el("up-network-btn")?.addEventListener("click", () => this.buildNetwork());
    this.el("up-network-copy")?.addEventListener("click", (event) => {
      this.page.copyText(this.el("up-network-out")?.textContent || "", event.currentTarget, "Copied!");
    });
    const tab = this.el("tab-upgrades");
    tab?.addEventListener("click", () => {
      this.refreshSelects();
      this.renderPins();
      this.renderPolicy();
    });
    const policySelect = this.el("up-policy-select");
    if (policySelect) {
      policySelect.innerHTML = Object.values(POLICIES)
        .map((policy) => `<option value="${esc(policy.id)}">${esc(policy.label)} — ${esc(policy.description)}</option>`)
        .join("");
      policySelect.value = "balanced";
    }
  }

  /** All passports the lab can show in a picker: shipped, extras, local. */
  allPassports() {
    const list = [];
    for (const [id, passport] of this.extraPassports) {
      if (id === "kepler-notes-v1") continue;
      if (id === "rogue-aria-clone") continue;
      list.push(passport);
    }
    for (const passport of this.page.localPassports) list.push(passport);
    return list;
  }

  refreshSelects() {
    if (!this.root) return;
    const options = [];
    const seen = new Set();
    for (const entry of this.page.directory?.entries || []) {
      if (seen.has(entry.id)) continue;
      options.push({ id: entry.id, label: `${entry.name} (${entry.id}) · listed` });
      seen.add(entry.id);
    }
    for (const passport of this.allPassports()) {
      const p = passport.passport;
      if (seen.has(p.id)) continue;
      options.push({ id: p.id, label: `${p.name} (${p.id}) · this site` });
      seen.add(p.id);
    }
    const html = options.map((item) => `<option value="${esc(item.id)}">${esc(item.label)}</option>`).join("");
    for (const id of ["up-card-select", "up-publish-select", "up-network-select"]) {
      const select = this.el(id);
      if (!select) continue;
      const previous = select.value;
      select.innerHTML = html;
      if (previous && [...select.options].some((option) => option.value === previous)) select.value = previous;
    }
    // Diff pickers: shipped + extras + local, including the old Kepler version.
    const diffItems = [];
    const addDiff = (id, label) => {
      if (!diffItems.some((item) => item.id === id)) diffItems.push({ id, label });
    };
    for (const entry of this.page.directory?.entries || []) addDiff(entry.id, `${entry.name} (${entry.id})`);
    addDiff("kepler-notes-v1", "Kepler Notes (kepler-notes) · before rotation");
    addDiff("kepler-notes", "Kepler Notes (kepler-notes) · current");
    addDiff("atlas-brief", "Atlas Brief (atlas-brief)");
    addDiff("rogue-aria-clone", "Rogue Aria clone (not listed)");
    for (const passport of this.page.localPassports) addDiff(passport.passport.id, `${passport.passport.name} (${passport.passport.id}) · this browser`);
    const diffHtml = diffItems.map((item) => `<option value="${esc(item.id)}">${esc(item.label)}</option>`).join("");
    const diffA = this.el("up-diff-a");
    const diffB = this.el("up-diff-b");
    if (diffA && diffB) {
      const prevA = diffA.value || "kepler-notes-v1";
      const prevB = diffB.value || "kepler-notes";
      diffA.innerHTML = diffHtml;
      diffB.innerHTML = diffHtml;
      diffA.value = [...diffA.options].some((o) => o.value === prevA) ? prevA : "kepler-notes-v1";
      diffB.value = [...diffB.options].some((o) => o.value === prevB) ? prevB : "kepler-notes";
    }
    // Keyring picker for rotation: local passports with a stored key.
    const ring = this.el("up-ring-select");
    if (ring) {
      const previous = ring.value;
      const local = this.page.localPassports.map((passport) => passport.passport);
      ring.innerHTML = local.length
        ? local.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.id)}) · key ${esc(shortKeyId(p.key.key_id))}</option>`).join("")
        : `<option value="">No passports in this browser yet — make one in tab 2</option>`;
      if (previous && local.some((p) => p.id === previous)) ring.value = previous;
    }
  }

  async passportFor(id) {
    if (this.extraPassports.has(id)) return this.extraPassports.get(id);
    const local = this.page.localById(id);
    if (local) return local;
    const loaded = await this.page.loadPassport(`passports/${id}.json`);
    return loaded.ok ? loaded.passport : null;
  }

  // ------------------------------------------------------------------ 1. notary

  async renderNotary() {
    const status = this.el("up-notary-status");
    const entries = this.el("up-notary-entries");
    if (!status || !entries) return;
    const chainOk = this.notaryCheck.ok;
    const cpOk = this.checkpointCheck.ok;
    status.className = `mini-result ${chainOk && cpOk ? "up-ok" : "up-bad"}`;
    status.textContent = `${chainOk ? "✓" : "✕"} ${this.notaryCheck.detail} ${cpOk ? "✓ Checkpoint matches." : "✕ " + this.checkpointCheck.detail}`;
    const labels = { revocation: "Revocation", directory_update: "Directory update", rotation: "Key rotation", endorsement: "Endorsement" };
    entries.innerHTML = (this.notary.entries || []).map((entry) => {
      const p = entry.payload || {};
      let subject = "";
      if (entry.type === "revocation") subject = `${p.passport_id} · key ${shortKeyId(p.key_id || "")}${p.reason ? ` — ${p.reason}` : ""}`;
      else if (entry.type === "rotation") subject = `${p.passport_id} · ${shortKeyId(p.old_key_id || "")} → ${shortKeyId(p.new_key_id || "")}`;
      else if (entry.type === "endorsement") subject = `${p.from?.passport_id} vouches for ${p.to?.passport_id}`;
      else subject = p.subject || "Trust directory";
      return `<tr data-entry-seq="${entry.seq}">
        <td>${entry.seq}</td>
        <td><span class="up-chip up-chip-${esc(entry.type)}">${esc(labels[entry.type] || entry.type)}</span></td>
        <td>${esc(subject)}</td>
        <td>${esc(String(entry.recorded_at).slice(0, 19).replace("T", " "))} UTC</td>
        <td><code>${esc(String(entry.hash).slice(0, 14))}…</code></td>
      </tr>`;
    }).join("");
  }

  async proveRevocation(passportId, keyId) {
    const box = this.el("up-notary-proof");
    if (!box) return;
    const proof = await revocationProof(this.notary, passportId, keyId);
    box.hidden = false;
    if (!proof.ok) {
      box.className = "up-proof up-bad";
      box.innerHTML = `<p><strong>No proof:</strong> ${esc(proof.detail)}</p>`;
      return;
    }
    box.className = "up-proof up-ok";
    box.innerHTML = `<p class="up-proof-line"><span class="seal-ring" aria-hidden="true">✓</span> <strong>Provable:</strong> this passport was revoked at <strong>${esc(proof.entry.payload.revoked_at || proof.entry.recorded_at)}</strong> and nobody can hide it.</p>
      <p>${esc(proof.detail)}</p>
      <p class="up-note">Entry #${proof.index} of ${proof.length} · hash <code>${esc(proof.entry.hash)}</code> · previous hash <code>${esc(proof.entry.prev_hash || "(start of log)")}</code> · linked to the chain: ${proof.link_ok ? "✓ yes" : "✕ no"} · chain head <code>${esc(proof.head)}</code>.</p>`;
  }

  /** Add a "provable" line under any REVOKED verdict the workbench shows. */
  watchRevocations() {
    const checkCard = async (badge, card) => {
      if (!badge || !card) return;
      const isRevoked = String(badge.textContent || "").startsWith("REVOKED");
      // The forged clone is CAUGHT, but its key is also in the notary log as revoked.
      if (!isRevoked && card.dataset?.case !== "rogue-clone") return;
      if (card.querySelector(".notary-line") || card.dataset.notaryPending === "1") return;
      card.dataset.notaryPending = "1";
      const note = card.querySelector("[data-note]");
      const line = document.createElement("p");
      line.className = "notary-line";
      line.dataset.notary = "1";
      const id = card.dataset?.case === "quiz-revoked" ? "quiz-sprite" : card.dataset?.case === "rogue-clone" ? "aria-research" : null;
      if (id) {
        const proof = await revocationProof(this.notary, id);
        if (proof.ok) {
          line.innerHTML = `<span class="seal-ring" aria-hidden="true">✓</span> <strong>Provable:</strong> this passport was revoked at <strong>${esc(proof.entry.payload.revoked_at || proof.entry.recorded_at)}</strong> and nobody can hide it — notary entry #${proof.index}, hash <code>${esc(proof.entry.hash.slice(0, 12))}…</code> in a chain of ${proof.length}. A stripped or edited log fails its check. <a href="#tab-upgrades" data-open-up-notary>See the log</a>`;
        }
      } else {
        line.innerHTML = `<strong>Provable:</strong> the notary log records this revocation in a signed, hash-chained entry (entry #${(this.notary.entries || []).find((e) => e.type === "revocation")?.seq ?? 0}). Nobody can hide it without breaking the chain.`;
      }
      if (note) card.insertBefore(line, note);
      else card.appendChild(line);
    };
    const demoBox = this.el("demo-cards");
    if (demoBox) {
      const scanDemo = () => {
        demoBox.querySelectorAll(".demo-card").forEach((card) => {
          checkCard(card.querySelector("[data-badge]"), card);
        });
      };
      new MutationObserver(scanDemo).observe(demoBox, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["class"] });
    }
    const verifyBox = this.el("verify-result");
    if (verifyBox) {
      const scanVerify = async () => {
        if (verifyBox.hidden) return;
        const label = verifyBox.querySelector(".verdict-label");
        if (!label || String(label.textContent).trim() !== "REVOKED") return;
        if (verifyBox.querySelector(".notary-line") || verifyBox.dataset.notaryPending === "1") return;
        verifyBox.dataset.notaryPending = "1";
        const senderCode = verifyBox.querySelector(".result-meta code");
        const id = senderCode ? String(senderCode.textContent).trim() : null;
        const line = document.createElement("p");
        line.className = "notary-line";
        let text = "<strong>Provable:</strong> the notary log records this revocation in a signed, hash-chained entry.";
        if (id) {
          const proof = await revocationProof(this.notary, id);
          if (proof.ok) {
            text = `<span class="seal-ring" aria-hidden="true">✓</span> <strong>Provable:</strong> this passport was revoked at <strong>${esc(proof.entry.payload.revoked_at || proof.entry.recorded_at)}</strong> and nobody can hide it — notary entry #${proof.index}, hash <code>${esc(proof.entry.hash.slice(0, 12))}…</code> in a chain of ${proof.length}.`;
          }
        }
        line.innerHTML = text;
        verifyBox.appendChild(line);
      };
      new MutationObserver(scanVerify).observe(verifyBox, { subtree: true, childList: true, characterData: true });
    }
  }

  // ------------------------------------------------------------------ 2. cross-site fetch

  fillCrossSample() {
    const item = this.upgradesDemo.cases.find((entry) => entry.id === "kepler-valid");
    if (!item) return;
    if (this.el("up-cross-token")) this.el("up-cross-token").value = item.token;
    if (this.el("up-cross-url")) this.el("up-cross-url").value = new URL("passports/kepler-notes.json", this.page.siteBase).href;
    this.askCrossFetch();
  }

  askCrossFetch() {
    const token = (this.el("up-cross-token")?.value || "").trim();
    const url = (this.el("up-cross-url")?.value || "").trim();
    const box = this.el("up-cross-consent");
    const result = this.el("up-cross-result");
    if (!box) return;
    if (result) result.hidden = true;
    if (!token || !url) {
      box.hidden = false;
      box.innerHTML = `<p class="alert alert-bad">Paste the signed reply and the passport URL first (or press the sample button).</p>`;
      return;
    }
    const consent = consentText(url);
    if (!consent.ok) {
      box.hidden = false;
      box.innerHTML = `<p class="alert alert-bad">${esc(consent.error)}</p>`;
      return;
    }
    this.crossInput = { token, url: consent.url };
    box.hidden = false;
    box.className = "up-consent";
    box.innerHTML = `<h5 id="up-cross-consent-title">Consent card — ${esc(consent.title)}</h5>
      <ul class="up-list">${consent.lines.map((line) => `<li>${esc(line)}</li>`).join("")}</ul>
      <p class="up-note">You can say no. If you say no, no request is sent.</p>
      <div class="btn-row">
        <button class="btn btn-primary btn-small" type="button" id="up-cross-allow">${esc(consent.allow)}</button>
        <button class="btn btn-ghost btn-small" type="button" id="up-cross-deny">${esc(consent.deny)}</button>
      </div>`;
    this.el("up-cross-allow")?.addEventListener("click", () => this.runCrossFetch(consent.url, token));
    this.el("up-cross-deny")?.addEventListener("click", () => {
      box.hidden = true;
      box.innerHTML = "";
      if (result) {
        result.hidden = false;
        result.className = "up-result";
        result.innerHTML = `<p>You declined. Nothing was fetched or shared.</p>`;
      }
    });
  }

  async runCrossFetch(url, token) {
    const box = this.el("up-cross-consent");
    const result = this.el("up-cross-result");
    if (box) box.hidden = true;
    const outcome = await verifyExternalReply(token, url, {
      confirm: async () => true,
      pins: this.pins,
      siteBase: this.page.siteBase,
      localRevocations: this.page.localRevocations,
    });
    if (!result) return;
    result.hidden = false;
    if (!outcome.ok) {
      result.className = "up-result up-bad";
      result.innerHTML = `<p><strong>Not verified:</strong> ${esc(outcome.error || "The fetch failed.")}</p>`;
      return;
    }
    const r = outcome.result;
    const p = outcome.passport.passport;
    const pin = outcome.pin;
    let pinHtml = "";
    if (pin) {
      if (pin.status === "new") {
        pinHtml = `<p class="up-pin up-pin-new"><span class="seal-ring" aria-hidden="true">📌</span> <strong>First use — key pinned:</strong> ${esc(p.name)} on ${esc(outcome.origin)} uses key <code>${esc(shortKeyId(p.key.key_id))}</code>. This browser will remember it and warn you if it changes.</p>`;
      } else if (pin.status === "same") {
        pinHtml = `<p class="up-pin up-pin-same"><span class="seal-ring" aria-hidden="true">✓</span> <strong>Same key as before:</strong> <code>${esc(shortKeyId(p.key.key_id))}</code>, first seen ${esc(pin.first_seen)}. The pin matches.</p>`;
      } else {
        pinHtml = `<div class="up-pin up-pin-changed" role="alert">
          <p><span class="seal-ring" aria-hidden="true">⚠</span> <strong>Warning: the key changed.</strong> ${esc(outcome.key_changed_text)}</p>
          <p class="up-note">The old pin is still stored until you decide. A reply that checks out under the NEW key is shown below, but do not trust it unless the owner told you they rotated their key.</p>
          <div class="btn-row">
            <button class="btn btn-ghost btn-small" type="button" id="up-cross-accept">Accept the new key and update my pin</button>
            <button class="btn btn-quiet btn-small" type="button" id="up-cross-keep">Keep the old pin</button>
          </div>
        </div>`;
      }
    }
    const tone = r.status === "valid" ? "up-ok" : r.status === "expired" ? "up-warn" : "up-bad";
    const checks = r.checks.map((item) => `<li class="${item.ok === true ? "ok" : item.ok === false ? "fail" : "info"}"><span class="ck" aria-hidden="true">${item.ok === true ? "✓" : item.ok === false ? "✕" : "i"}</span><span><strong>${esc(item.label)}</strong> ${esc(item.detail)}</span></li>`).join("");
    result.className = `up-result ${tone}`;
    result.innerHTML = `<p class="up-verdict"><span class="seal-ring" aria-hidden="true">${r.status === "valid" ? "✓" : "✕"}</span> <strong>${esc(r.verdict.label)}</strong> — ${esc(r.summary)}</p>
      <p class="result-meta">Fetched from ${esc(outcome.origin)} with your consent. Passport wax seal: ${outcome.seal?.ok ? "✓ valid" : "✕ not valid"} · key <code>${esc(shortKeyId(p.key.key_id))}</code> · valid to ${esc(String(p.expires_at).slice(0, 10))}. This passport is not in this site's directory, so its own seal and your pin are the trust anchors.</p>
      ${pinHtml}
      <ul class="result-checks">${checks}</ul>
      <div class="btn-row"><button class="btn btn-quiet btn-small" type="button" id="up-cross-again">Fetch again</button></div>`;
    this.el("up-cross-again")?.addEventListener("click", () => this.runCrossFetch(url, token));
    this.el("up-cross-accept")?.addEventListener("click", () => {
      this.pins.accept(outcome.origin, p.id, p.key.key_id, new Date().toISOString());
      this.renderPins();
      if (result) result.insertAdjacentHTML("afterbegin", `<p class="up-pin up-pin-same"><span class="seal-ring" aria-hidden="true">✓</span> <strong>New key accepted and pinned:</strong> <code>${esc(shortKeyId(p.key.key_id))}</code> for ${esc(p.name)} on ${esc(outcome.origin)}.</p>`);
    });
    this.el("up-cross-keep")?.addEventListener("click", () => {
      if (result) result.insertAdjacentHTML("afterbegin", `<p class="up-pin up-pin-changed"><strong>Old pin kept.</strong> You chose not to trust the new key.</p>`);
    });
    await this.renderPins();
  }

  renderPins() {
    const box = this.el("up-cross-pins");
    if (!box) return;
    const pins = this.pins.list();
    box.innerHTML = pins.length
      ? `<p class="up-note"><strong>Pinned keys in this browser:</strong> ${pins.map((pin) => `${esc(pin.passport_id)} on ${esc(pin.origin)} → <code>${esc(shortKeyId(pin.key_id))}</code> (first seen ${esc(String(pin.first_seen).slice(0, 10))})`).join(" · ")}</p>`
      : "";
  }

  // ------------------------------------------------------------------ 3. rotation + endorsements

  fillHistorySample() {
    const item = this.upgradesDemo.cases.find((entry) => entry.id === "kepler-old-key");
    if (!item) return;
    if (this.el("up-history-input")) this.el("up-history-input").value = item.token;
    this.historyVerify();
  }

  async historyVerify() {
    const box = this.el("up-history-result");
    const input = (this.el("up-history-input")?.value || "").trim();
    if (!box) return;
    box.hidden = false;
    if (!input) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p>Paste a signed reply first, or press the sample button.</p>`;
      return;
    }
    const result = await verifyWithHistory(input, this.page.deps({
      rotations: this.rotations,
      localRotations: readJsonArray(LS_ROTATIONS),
    }));
    const tone = result.status === "valid" ? "up-ok" : result.status === "expired" ? "up-warn" : "up-bad";
    const checks = result.checks.map((item) => `<li class="${item.ok === true ? "ok" : item.ok === false ? "fail" : "info"}"><span class="ck" aria-hidden="true">${item.ok === true ? "✓" : item.ok === false ? "✕" : "i"}</span><span><strong>${esc(item.label)}</strong> ${esc(item.detail)}</span></li>`).join("");
    let rotationHtml = "";
    if (result.rotation) {
      const record = result.rotation;
      rotationHtml = `<div class="up-rotation-record"><p><strong>Rotation record used:</strong> ${esc(record.passport_id)} replaced key <code>${esc(shortKeyId(record.old_key_id))}</code> with <code>${esc(shortKeyId(record.new_key_id))}</code> on ${esc(record.rotated_at)} (${esc(record.reason || "key rotation")}). It is signed by both keys.</p></div>`;
    }
    box.className = `up-result ${tone}`;
    box.innerHTML = `<p class="up-verdict"><span class="seal-ring" aria-hidden="true">${result.status === "valid" ? "✓" : "✕"}</span> <strong>${esc(result.verdict?.label || result.status)}</strong> — ${esc(result.summary)}</p>
      ${rotationHtml}
      <ul class="result-checks">${checks}</ul>`;
  }

  async rotateSelected() {
    const box = this.el("up-rotate-result");
    const id = this.el("up-ring-select")?.value || "";
    if (!box) return;
    box.hidden = false;
    const passport = this.page.localPassports.find((item) => item.passport.id === id);
    if (!passport) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p>No passport with a signing key is selected. Make one in tab 2 first.</p>`;
      return;
    }
    const body = passport.passport;
    if (this.page.localRevocations.some((entry) => entry.passport_id === id && entry.key_id === body.key.key_id)) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p>“${esc(body.name)}” is revoked in this browser. A revoked passport cannot be given a fresh key here — make a new passport instead.</p>`;
      return;
    }
    const keyRecord = await KeyStore.get(id);
    if (!keyRecord) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p>No private key for “${esc(body.name)}” is stored in this browser (imported passports are read-only).</p>`;
      return;
    }
    try {
      const algorithm = body.key.algorithm;
      const newPair = await generateKeyPair(algorithm, false);
      const newKeyId = await keyThumbprint(newPair.publicJwk);
      const rotatedAt = new Date().toISOString();
      const record = await createRotationRecord({
        passport,
        oldPrivateKey: keyRecord.privateKey,
        newPublicJwk: newPair.publicJwk,
        newPrivateKey: newPair.privateKey,
        newAlgorithm: algorithm,
        rotatedAt,
        reason: "Rotated in this browser from the Trust lab.",
      });
      const check = await verifyRotationRecord(record);
      if (!check.ok) throw new Error(check.detail);
      const fields = {
        id: body.id,
        name: body.name,
        owner: body.owner,
        description: body.description,
        capabilities: body.capabilities,
        limits: body.limits,
        contactPolicy: body.contact_policy,
        issuedAt: body.issued_at,
        expiresAt: body.expires_at,
      };
      const made = await createPassport(fields, {
        algorithm,
        privateKey: newPair.privateKey,
        publicJwk: newPair.publicJwk,
        keyId: newKeyId,
      });
      const stored = await KeyStore.put(id, newPair.privateKey, algorithm);
      if (!stored.ok) throw new Error(stored.error || "The new key could not be stored.");
      const index = this.page.localPassports.findIndex((item) => item.passport.id === id);
      this.page.localPassports[index] = made.passport;
      try {
        localStorage.setItem("agent-passport:passports", JSON.stringify(this.page.localPassports));
      } catch {
        // The page still uses the in-memory copy this visit.
      }
      const localRotations = readJsonArray(LS_ROTATIONS);
      localRotations.push(record);
      writeJsonArray(LS_ROTATIONS, localRotations);
      await this.page.renderKeyring?.();
      this.refreshSelects();
      box.className = "up-result up-ok";
      box.innerHTML = `<p class="up-verdict"><span class="seal-ring" aria-hidden="true">✓</span> <strong>Key rotated.</strong> ${esc(body.name)} now signs with <code>${esc(shortKeyId(newKeyId))}</code>; the old key was <code>${esc(shortKeyId(body.key.key_id))}</code>.</p>
        <p class="result-meta">The rotation record is signed by the old key and by the new key and is saved in this browser (<code>agent-passport:rotations</code>). Replies sealed before ${esc(rotatedAt)} with the old key still verify here. Replies dated after it with the old key are rejected. The old private key is discarded: it was swapped out in your keyring.</p>
        <details class="optional-box" open><summary>Rotation record JSON — add it to <code>passports/rotations.json</code> so other people can verify your old replies</summary><pre class="json-box up-pre">${esc(JSON.stringify(record, null, 2))}</pre></details>
        <div class="btn-row"><button class="btn btn-ghost btn-small" type="button" id="up-rotate-copy">Copy rotation record</button></div>`;
      this.el("up-rotate-copy")?.addEventListener("click", (event) => this.page.copyText(JSON.stringify(record, null, 2), event.currentTarget, "Copied!"));
    } catch (error) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p><strong>Rotation failed:</strong> ${esc(error.message)}</p>`;
    }
  }

  async renderEndorsements() {
    const box = this.el("up-endorsements");
    if (!box) return;
    const rows = [];
    for (const passport of this.allPassports()) {
      const checks = await endorsementsFor(passport, this.endorsementsData, {
        loadPassport: async (url) => {
          const id = String(url).replace(/^passports\//, "").replace(/\.json$/, "");
          const found = await this.passportFor(id);
          return found ? { ok: true, passport: found } : { ok: false, error: "Not found." };
        },
      });
      for (const item of checks) {
        const p = passport.passport;
        rows.push(`<div class="up-vouch ${item.ok ? "up-ok" : "up-bad"}" data-vouch-to="${esc(p.id)}">
          <span class="seal-ring" aria-hidden="true">${item.ok ? "✓" : "✕"}</span>
          <div>
            <strong>${esc(p.name)} (${esc(p.id)})</strong> — ${esc(item.ok ? `vouched for by ${item.endorser.passport.name}` : item.detail)}
            <div class="up-vouch-line">${esc(item.endorsement?.statement || "")}</div>
            <div class="up-note">${item.ok ? `Signed with ${esc(item.endorser.passport.name)}'s key ${esc(shortKeyId(item.endorser.passport.key.key_id))}; the endorser's own seal checks out. Endorsement expires ${esc(String(item.endorsement.expires_at || "").slice(0, 10) || "never")}. Adds +3 to the trust score under a policy (at most +6).` : esc(item.detail)}</div>
          </div>
        </div>`);
      }
    }
    box.innerHTML = rows.join("") || `<p class="up-note">No endorsements found for the passports on this page.</p>`;
  }

  // ------------------------------------------------------------------ 4. policy

  async renderPolicy() {
    const rows = this.el("up-policy-rows");
    const note = this.el("up-policy-note");
    const select = this.el("up-policy-select");
    if (!rows || !this.ready) return;
    const policyId = select?.value || "balanced";
    const policy = POLICIES[policyId] || POLICIES.balanced;
    const passports = [];
    for (const entry of this.page.directory?.entries || []) {
      const loaded = await this.page.loadPassport(entry.url);
      if (loaded.ok) passports.push(loaded.passport);
    }
    for (const passport of this.allPassports()) {
      if (!this.page.directory?.entries.some((entry) => entry.id === passport.passport.id)) passports.push(passport);
    }
    const base = await rankTrust(passports, this.page.deps());
    const ranked = await rankUnderPolicy(base, policyId, {
      endorsements: this.endorsementsData,
      endorsementDeps: {
        loadPassport: async (url) => {
          const id = String(url).replace(/^passports\//, "").replace(/\.json$/, "");
          const found = await this.passportFor(id);
          return found ? { ok: true, passport: found } : { ok: false, error: "Not found." };
        },
      },
    });
    if (note) note.textContent = `Policy: ${policy.label}. ${policy.description}`;
    rows.innerHTML = ranked.map((entry) => {
      const p = entry.passport.passport;
      const blocked = entry.blocked;
      const lines = [
        ...entry.blocked_reasons.map((text) => `<li class="fail"><span class="ck" aria-hidden="true">✕</span><span>${esc(text)}</span></li>`),
        ...entry.adjustments.map((item) => `<li class="${item.vouch ? "info" : item.points < 0 ? "fail" : "ok"}"><span class="ck" aria-hidden="true">${item.vouch ? "♥" : item.points < 0 ? "−" : "+"}</span><span>${esc(item.text)}</span>${item.vouch || item.points === 0 ? "" : `<span class="pts">${item.points > 0 ? "+" : ""}${item.points}</span>`}</li>`),
      ].join("") || `<li class="info"><span class="ck" aria-hidden="true">i</span><span>No time decay, endorsement or policy adjustment applies.</span></li>`;
      return `<tr data-policy-id="${esc(entry.id)}" class="${blocked ? "up-blocked" : ""}">
        <td>#${entry.rank_under_policy}</td>
        <td><div class="dir-agent-name">${esc(p.name)}</div><div class="dir-agent-meta">${esc(p.id)} · ${esc(p.owner.name)}</div></td>
        <td><div class="dir-score-num">${entry.score} <small>/ 100</small></div><div class="dir-agent-meta">base ${entry.natural_score}${entry.decay ? ` · −${entry.decay} age` : ""}${entry.endorsement_bonus ? ` · +${entry.endorsement_bonus} vouched` : ""}</div><span class="grade ${entry.score >= 85 && !blocked ? "high" : entry.score >= 65 && !blocked ? "good" : entry.score >= 40 && !blocked ? "caution" : "bad"}">${esc(entry.grade)}</span></td>
        <td><ul class="reason-list">${lines}</ul></td>
      </tr>`;
    }).join("");
  }

  // ------------------------------------------------------------------ 5. diff, card, publish, network

  async runDiff() {
    const box = this.el("up-diff-result");
    if (!box) return;
    const a = await this.passportFor(this.el("up-diff-a")?.value || "");
    const b = await this.passportFor(this.el("up-diff-b")?.value || "");
    box.hidden = false;
    if (!a || !b) {
      box.className = "up-result up-bad";
      box.innerHTML = `<p>Pick two passports first.</p>`;
      return;
    }
    const diff = diffPassports(a, b);
    const rows = diff.changes.map((change) => `<tr><td><strong>${esc(change.label)}</strong></td><td>${change.before ? `<code class="up-pre-wrap">${esc(change.before)}</code>` : "<em>(empty)</em>"}</td><td>${change.after ? `<code class="up-pre-wrap">${esc(change.after)}</code>` : "<em>(empty)</em>"}</td></tr>`).join("");
    box.className = `up-result ${diff.same ? "" : "up-warn"}`;
    box.innerHTML = `<p><strong>${esc(diff.summary)}</strong> ${esc(a.passport.name)} → ${esc(b.passport.name)}</p>
      ${diff.same ? "" : `<div class="table-wrap"><table class="up-table up-diff-table"><thead><tr><th scope="col">Field</th><th scope="col">Before</th><th scope="col">After</th></tr></thead><tbody>${rows}</tbody></table></div>`}`;
  }

  async makeCard() {
    const id = this.el("up-card-select")?.value || "";
    const passport = await this.passportFor(id);
    const box = this.el("up-card-preview");
    const printBtn = this.el("up-card-print");
    if (!passport || !box) return;
    const p = passport.passport;
    const url = new URL(`passports/${p.id}.json`, this.page.siteBase).href;
    let qrSvg = "";
    try {
      const qr = window.qrcode(0, "M");
      qr.addData(url);
      qr.make();
      qrSvg = qr.createSvgTag(4, 2);
    } catch (error) {
      qrSvg = `<p class="alert alert-bad">No QR code: ${esc(error.message)}</p>`;
    }
    const caps = p.capabilities.map((cap) => `${cap.name} (${cap.effect})`).join(" · ");
    const limits = p.limits.map((line) => `<li>${esc(line)}</li>`).join("");
    const local = Boolean(this.page.localById(p.id));
    box.innerHTML = `<div class="up-passport-card" id="up-printable-card">
      <div class="up-pc-head"><span>AGENT PASSPORT</span><span>${esc(p.key.algorithm)}</span></div>
      <div class="up-pc-body">
        <div class="up-pc-info">
          <div class="up-pc-name">${esc(p.name)}</div>
          <div class="up-pc-owner">Owned by ${esc(p.owner.name)} · ID <code>${esc(p.id)}</code></div>
          <div class="up-pc-row"><strong>Can:</strong> ${esc(caps || "nothing declared")}</div>
          <div class="up-pc-row"><strong>Must never:</strong><ul>${limits || "<li>No limits declared.</li>"}</ul></div>
          <div class="up-pc-row"><strong>Contact:</strong> ${esc(p.contact_policy.who === "listed" ? `listed agents only (${p.contact_policy.allowed_agents.join(", ")})` : "anyone")}</div>
          <div class="up-pc-row"><strong>Key:</strong> <code>${esc(shortKeyId(p.key.key_id))}</code> · <strong>Valid:</strong> ${esc(p.issued_at.slice(0, 10))} → ${esc(p.expires_at.slice(0, 10))}</div>
        </div>
        <div class="up-pc-qr">${qrSvg}<div class="up-pc-qr-label">Scan to open my passport file</div></div>
      </div>
      <div class="up-pc-foot">${esc(url)}</div>
      <div class="up-pc-foot">Check the seal at the workbench${local ? " · this passport is not published yet" : ""}</div>
    </div>`;
    if (printBtn) printBtn.disabled = false;
  }

  async showPublish() {
    const id = this.el("up-publish-select")?.value || "";
    const passport = await this.passportFor(id);
    const box = this.el("up-publish-result");
    if (!passport || !box) return;
    const p = passport.passport;
    const filePath = `passports/${p.id}.json`;
    const local = Boolean(this.page.localById(p.id));
    const json = JSON.stringify(passport, null, 2);
    const dirEntry = JSON.stringify({
      id: p.id,
      name: p.name,
      owner: p.owner.name,
      url: filePath,
      key_id: p.key.key_id,
      key_algorithm: p.key.algorithm,
      status: "active",
      note: p.description,
    }, null, 2);
    box.hidden = false;
    box.className = "up-result up-ok";
    box.innerHTML = `<p class="up-verdict"><span class="seal-ring" aria-hidden="true">✓</span> <strong>Publish “${esc(p.name)}” in three steps.</strong></p>
      <ol class="up-steps">
        <li>Save this exact file as <code class="up-path">${esc(filePath)}</code>${local ? " (replace the copy from an earlier version if you rotated the key)" : ""}.
          <div class="btn-row">
            <button class="btn btn-primary btn-small" type="button" id="up-publish-download">Download ${esc(p.id)}.json</button>
            <button class="btn btn-ghost btn-small" type="button" id="up-publish-copy">Copy passport JSON</button>
          </div>
          <details class="optional-box"><summary>Show the file</summary><pre class="json-box up-pre">${esc(json)}</pre></details>
        </li>
        <li>Add this entry to <code>passports/index.json</code> (and re-sign the directory with the directory key), so other people can find it by id:
          <pre class="json-box up-pre">${esc(dirEntry)}</pre>
        </li>
        <li>Send this link. It works as soon as the file is on your host: <code class="up-path">${esc(new URL(filePath, this.page.siteBase).href)}</code></li>
      </ol>
      <p class="up-note">${local ? "This passport lives in your browser only until you upload it. Its private key never leaves this browser; this download holds the public file and its seal." : "This is a shipped example passport. The same three steps work for your own passport."}</p>`;
    this.el("up-publish-download")?.addEventListener("click", () => this.page.downloadJson(`${p.id}.json`, passport));
    this.el("up-publish-copy")?.addEventListener("click", (event) => this.page.copyText(json, event.currentTarget, "Copied!"));
  }

  async buildNetwork() {
    const id = this.el("up-network-select")?.value || "";
    const out = this.el("up-network-out");
    const copy = this.el("up-network-copy");
    const passport = await this.passportFor(id);
    if (!out || !passport) return;
    const url = (this.el("up-network-url")?.value || "").trim() || undefined;
    try {
      const network = networkFromPassport(passport, url ? { url } : {});
      out.hidden = false;
      out.textContent = JSON.stringify(network, null, 2);
      if (copy) copy.hidden = false;
    } catch (error) {
      out.hidden = false;
      out.textContent = `Could not build the network: ${error.message}`;
    }
  }
}

function boot() {
  const page = App.page;
  const root = document.getElementById("upgrades-root");
  if (!page || !root) return;
  const lab = new TrustLab(page);
  window.__trustLab = lab;
  lab.start();
}

if (typeof document !== "undefined") {
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
}
