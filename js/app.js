// The Agent Passport workbench: demo, creator, verifier, signed replies and trust
// directory. Runs entirely in the browser. App.page is the one running page; the
// assistant's site actions (site-actions.js) and its confirmation dialog call the same
// methods the buttons here call, so there is one set of rules.

import {
  contactPolicyText,
  createEnvelope,
  createPassport,
  decodeToken,
  encodeToken,
  rankTrust,
  validateShape,
  verifyDirectorySignature,
  verifyPassportSeal,
  verifyRevocationListSignature,
  verifySignedMessage,
} from "./passport.js";
import { shortKeyId } from "./crypto.js";
import { KeyStore } from "./store.js";

const LS_PASSPORTS = "agent-passport:passports";
const LS_REVOCATIONS = "agent-passport:revocations";

const esc = (value) => String(value ?? "")
  .replace(/&/g, "&amp;")
  .replace(/</g, "&lt;")
  .replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;")
  .replace(/'/g, "&#39;");

function readArray(key) {
  try {
    const parsed = JSON.parse(localStorage.getItem(key) || "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeArray(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage may be full or blocked; the page still works for this visit.
  }
}

function slugify(text) {
  return String(text || "")
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 40);
}

function ymd(date) {
  return date.toISOString().slice(0, 10);
}

function checksHtml(checks) {
  const items = [];
  for (const item of checks) {
    const cls = item.ok === true ? "ok" : item.ok === false ? "fail" : "info";
    const mark = item.ok === true ? "✓" : item.ok === false ? "✕" : "i";
    items.push(`<li class="${cls}"><span class="ck" aria-hidden="true">${mark}</span><span><strong>${esc(item.label)}</strong>${esc(item.detail)}</span></li>`);
  }
  return items.join("");
}

function verdictHtml(result) {
  const tone = result.verdict?.tone || "bad";
  const label = result.verdict?.label || "UNKNOWN";
  const headline = result.verdict?.headline || "Could not verify";
  const sealChar = tone === "ok" ? "✓" : tone === "warn" ? "!" : "✕";
  return `<div class="verdict tone-${tone}">
    <span class="seal-ring" aria-hidden="true">${sealChar}</span>
    <div>
      <div class="verdict-label">${esc(label)}</div>
      <div class="verdict-headline">${esc(headline)}</div>
      <p>${esc(result.summary)}</p>
    </div>
  </div>`;
}

class PassportPage {
  constructor(doc) {
    this.doc = doc;
    this.siteBase = new URL("./", doc.baseURI || "http://localhost/").href;
    this.directory = null;
    this.directoryCheck = null;
    this.revocations = null;
    this.revocationsCheck = null;
    this.demo = null;
    this.passportCache = new Map();
    this.localPassports = readArray(LS_PASSPORTS);
    this.localRevocations = readArray(LS_REVOCATIONS);
    this.outbox = [];
    this.ready = null;
    this.loadError = null;
  }

  el(id) {
    return this.doc.getElementById(id);
  }

  async start() {
    this.ready = this.loadData()
      .then(() => this.afterLoad())
      .catch((error) => {
        this.loadError = error;
        const box = this.el("app-error");
        if (box) {
          box.hidden = false;
          box.textContent = `The workbench could not load its data files: ${error.message}. If you opened this file directly, serve the folder over HTTP instead (see README).`;
        }
        const status = this.el("assistant-status");
        if (status) status.textContent = "The assistant could not start because the page data did not load.";
      });
    this.bindTabs();
  }

  async loadData() {
    const [directory, revocations, demo] = await Promise.all([
      this.fetchJson("passports/index.json"),
      this.fetchJson("passports/revocations.json"),
      this.fetchJson("passports/demo.json"),
    ]);
    this.directory = directory;
    this.revocations = revocations;
    this.demo = demo;
    this.directoryCheck = await verifyDirectorySignature(directory);
    this.revocationsCheck = await verifyRevocationListSignature(revocations, directory);
  }

  async fetchJson(relative) {
    const response = await fetch(new URL(relative, this.siteBase), { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`${relative} answered HTTP ${response.status}`);
    }
    return response.json();
  }

  async afterLoad() {
    this.initDemo();
    this.initCreator();
    this.initImport();
    this.initVerify();
    this.initCompose();
    this.initDirectory();
    await this.renderKeyring();
    await this.renderComposerOptions();
    await this.renderDirectory();
    this.handleHash();
  }

  // ------------------------------------------------------------------ tabs
  bindTabs() {
    const buttons = this.doc.querySelectorAll(".tab-btn[data-tab]");
    buttons.forEach((button) => {
      button.addEventListener("click", () => this.openTab(button.dataset.tab));
    });
    this.doc.querySelectorAll("[data-open-tab]").forEach((button) => {
      button.addEventListener("click", () => {
        this.openTab(button.dataset.openTab);
        this.el("app")?.scrollIntoView({ behavior: "smooth", block: "start" });
      });
    });
  }

  openTab(name) {
    const buttons = this.doc.querySelectorAll(".tab-btn[data-tab]");
    let found = false;
    buttons.forEach((button) => {
      const active = button.dataset.tab === name;
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.tabIndex = active ? 0 : -1;
      if (active) found = true;
      const panel = this.el(`panel-${button.dataset.tab}`);
      if (panel) panel.hidden = !active;
    });
    if (!found) return;
    if (name === "directory") this.renderDirectory();
    if (name === "verify") this.renderComposerOptions();
  }

  // ------------------------------------------------------------------ passport loading
  sameOrigin(url) {
    try {
      return new URL(url, this.siteBase).origin === new URL(this.siteBase).origin;
    } catch {
      return false;
    }
  }

  localById(id) {
    const wanted = String(id || "").replace(/\.json$/i, "");
    return this.localPassports.find((passport) => passport?.passport?.id === wanted) || null;
  }

  /**
   * Load a passport the way a visitor's browser can: from this origin's public files,
   * from the visitor's own keyring (local://<id>), or never from another origin unless
   * the visitor pasted its JSON in the verifier.
   */
  async loadPassport(url) {
    const raw = String(url || "");
    if (raw.startsWith("local://") || raw.startsWith("local:")) {
      const id = raw.replace(/^local:(\/\/)?/, "");
      const local = this.localById(id);
      return local
        ? { ok: true, passport: local, url: `local://${local.passport.id}` }
        : { ok: false, error: `No passport "${id}" in this browser's keyring.` };
    }
    let resolved;
    try {
      resolved = new URL(raw, this.siteBase).href;
    } catch {
      return { ok: false, error: `"${raw}" is not a readable URL or path.` };
    }
    if (!this.sameOrigin(resolved)) {
      const origin = new URL(resolved).origin;
      return { ok: false, error: `This verifier only loads passports from its own site. ${origin} is another origin. Paste the passport JSON in the verifier to check an agent hosted elsewhere.` };
    }
    const rel = resolved.startsWith(this.siteBase) ? resolved.slice(this.siteBase.length) : new URL(resolved).pathname.replace(/^\/+/, "");
    // A visitor's own passport lives in this browser's keyring. Use it before asking
    // the server, so an unpublished passport never causes a 404 and always matches
    // the copy the visitor is signing with.
    const relId = decodeURIComponent(rel.split("/").pop() || "").replace(/\.json$/i, "");
    if (rel === `passports/${relId}.json`) {
      const local = this.localById(relId);
      if (local) {
        return { ok: true, passport: local, url: resolved };
      }
    }
    if (this.passportCache.has(rel)) {
      return { ok: true, passport: this.passportCache.get(rel), url: resolved };
    }
    try {
      const response = await fetch(resolved, { cache: "no-store" });
      if (!response.ok) {
        // A visitor's own passport may not be published yet; their browser's copy counts.
        const id = decodeURIComponent(rel.split("/").pop() || "").replace(/\.json$/i, "");
        const local = this.localById(id);
        if (local) {
          this.passportCache.set(rel, local);
          return { ok: true, passport: local, url: resolved };
        }
        return { ok: false, error: `No passport file at ${rel} (HTTP ${response.status}).` };
      }
      const passport = await response.json();
      this.passportCache.set(rel, passport);
      return { ok: true, passport, url: resolved };
    } catch (error) {
      return { ok: false, error: `Could not fetch ${rel}: ${error.message}` };
    }
  }

  deps(extra = {}) {
    return {
      loadPassport: (url) => this.loadPassport(url),
      directory: this.directory,
      revocations: this.revocations,
      localRevocations: this.localRevocations,
      siteBase: this.siteBase,
      ...extra,
    };
  }

  // ------------------------------------------------------------------ demo
  initDemo() {
    this.renderDemo();
    this.el("demo-run")?.addEventListener("click", () => this.runDemo());
    this.el("demo-reset")?.addEventListener("click", () => {
      this.renderDemo();
      const summary = this.el("demo-summary");
      if (summary) {
        summary.classList.remove("done");
        summary.textContent = "Ready. Every card is unverified — exactly how a message looks before you check it.";
      }
      const tamper = this.el("tamper-result");
      if (tamper) {
        tamper.hidden = true;
        tamper.innerHTML = "";
      }
    });
    this.el("demo-tamper")?.addEventListener("click", () => this.runTamperDemo());
  }

  renderDemo() {
    const box = this.el("demo-cards");
    if (!box) return;
    box.innerHTML = this.demo.cases.map((item) => {
      const initial = (item.display_name || "?").trim().charAt(0).toUpperCase();
      return `<article class="demo-card" data-case="${esc(item.id)}">
        <div class="dc-top">
          <div class="dc-avatar" aria-hidden="true">${esc(initial)}</div>
          <div class="dc-id">
            <div class="dc-name">${esc(item.display_name)}</div>
            <div class="dc-claim">${esc(item.claim)}</div>
          </div>
        </div>
        <div class="dc-msg-label" data-msg-label>Message · unverified</div>
        <p class="dc-message">${esc(item.message)}</p>
        <span class="dc-badge" data-badge>UNVERIFIED · looks normal</span>
        <details data-checks hidden>
          <summary>What the verifier checked</summary>
          <ul class="checks" data-check-list></ul>
        </details>
        <p class="dc-note" data-note hidden></p>
      </article>`;
    }).join("");
  }

  paintCase(caseId, result) {
    const card = this.doc.querySelector(`.demo-card[data-case="${caseId}"]`);
    if (!card) return;
    const tone = result.verdict?.tone || "bad";
    card.classList.remove("tone-ok", "tone-bad", "tone-warn", "is-caught");
    card.classList.add(`tone-${tone}`);
    if (result.status === "wrong_key" || result.status === "tampered" || result.status === "revoked" || result.status === "unknown_identity") {
      card.classList.add("is-caught");
    }
    const badge = card.querySelector("[data-badge]");
    badge.className = `dc-badge ${tone}`;
    badge.textContent = `${result.verdict.label} · ${result.verdict.headline}`;
    const msgLabel = card.querySelector("[data-msg-label]");
    msgLabel.textContent = tone === "ok" ? "Message · sealed & verified" : tone === "warn" ? "Message · flagged" : "Message · rejected";
    const list = card.querySelector("[data-check-list]");
    if (list) list.innerHTML = checksHtml(result.checks);
    const details = card.querySelector("[data-checks]");
    if (details) details.hidden = false;
    const note = card.querySelector("[data-note]");
    if (note) {
      const caseInfo = this.demo.cases.find((item) => item.id === caseId);
      const text = tone === "ok" ? "" : result.summary + (caseInfo?.note ? ` ${caseInfo.note}` : "");
      note.hidden = !text;
      note.textContent = text;
    }
  }

  async runDemo() {
    if (!this.demo) return;
    const button = this.el("demo-run");
    if (button) button.disabled = true;
    try {
      const counts = { valid: 0, caught: 0, flagged: 0 };
      for (const item of this.demo.cases) {
        const result = await verifySignedMessage(item.token, this.deps());
        this.paintCase(item.id, result);
        if (result.status === "valid") counts.valid += 1;
        else if (result.status === "wrong_key" || result.status === "tampered" || result.status === "revoked") counts.caught += 1;
        else counts.flagged += 1;
      }
      const summary = this.el("demo-summary");
      if (summary) {
        summary.classList.add("done");
        summary.textContent = `Checked ${this.demo.cases.length} replies: ${counts.valid} genuinely sealed by their registered agents, ${counts.caught} caught (impostor, revoked or expired), ${counts.flagged} flagged. The fake Aria looked identical before the check — its seal exposed it.`;
      }
    } catch (error) {
      const summary = this.el("demo-summary");
      if (summary) summary.textContent = `The demo could not finish: ${error.message}`;
    } finally {
      if (button) button.disabled = false;
    }
  }

  async runTamperDemo() {
    const box = this.el("tamper-result");
    if (!box) return;
    const aria = this.demo.cases.find((item) => item.id === "aria-valid");
    const decoded = decodeToken(aria.token);
    if (!decoded.ok) return;
    const edited = JSON.parse(JSON.stringify(decoded.envelope));
    const before = edited.message;
    edited.message = edited.message.replace("12 peer-reviewed", "1,200 peer-reviewed").replace("Three of them", "All of them");
    const result = await verifySignedMessage(encodeToken(edited), this.deps());
    box.hidden = false;
    box.innerHTML = `<h4>Tamper test: one edit after signing → ${esc(result.verdict.label)}</h4>
      <p>We took Aria's genuine signed reply, changed two phrases in the text (<em>"12" → "1,200"</em> and <em>"Three" → "All"</em>) and kept the old seal.</p>
      <p><strong>Result:</strong> ${esc(result.summary)}</p>
      <ul class="result-checks">${checksHtml(result.checks)}</ul>
      <p class="key-note">Nothing else changed: same passport, same key, same date. Only the text was edited — and that was enough to break the seal.</p>`;
  }

  // ------------------------------------------------------------------ creator
  initCreator() {
    this.capRowTemplate = (values = {}) => `<div class="cap-row">
      <input class="cap-name" aria-label="Capability name" placeholder="name e.g. make_cards" maxlength="40" value="${esc(values.name || "")}" autocomplete="off">
      <input class="cap-desc" aria-label="Capability description" placeholder="what it does" maxlength="160" value="${esc(values.description || "")}" autocomplete="off">
      <select class="cap-effect" aria-label="Effect">
        <option value="read"${values.effect === "read" || !values.effect ? " selected" : ""}>Read only</option>
        <option value="write"${values.effect === "write" ? " selected" : ""}>Can change things</option>
        <option value="irreversible"${values.effect === "irreversible" ? " selected" : ""}>Cannot be undone</option>
      </select>
      <button class="cap-remove" type="button" aria-label="Remove this capability">×</button>
    </div>`;
    const expires = this.el("creator-expires");
    if (expires && !expires.value) {
      const next = new Date();
      next.setFullYear(next.getFullYear() + 1);
      expires.value = ymd(next);
      expires.min = ymd(new Date());
    }
    this.el("add-cap")?.addEventListener("click", () => {
      this.el("cap-rows")?.insertAdjacentHTML("beforeend", this.capRowTemplate());
    });
    this.el("cap-rows")?.addEventListener("click", (event) => {
      const button = event.target.closest(".cap-remove");
      if (!button) return;
      const rows = this.el("cap-rows").querySelectorAll(".cap-row");
      if (rows.length <= 1) {
        rows[0].querySelectorAll("input").forEach((input) => { input.value = ""; });
        return;
      }
      button.closest(".cap-row").remove();
    });
    const initial = [
      { name: "answer_questions", description: "Answer a question from the owner's notes.", effect: "read" },
    ];
    const rows = this.el("cap-rows");
    if (rows) rows.innerHTML = initial.map((row) => this.capRowTemplate(row)).join("");

    const contact = this.el("creator-contact");
    const toggleAllowed = () => {
      const wrap = this.el("creator-allowed-wrap");
      if (wrap) wrap.hidden = contact?.value !== "listed";
    };
    contact?.addEventListener("change", toggleAllowed);
    toggleAllowed();

    this.el("creator-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      this.createFromForm();
    });

    this.el("keyring-list")?.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-kr-action]");
      if (!button) return;
      this.onKeyringAction(button.dataset.krAction, button.dataset.id, button);
    });
  }

  capabilityName(raw) {
    return String(raw || "").trim().toLowerCase().replace(/[^a-z0-9_]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40);
  }

  uniquePassportId(name) {
    let base = slugify(name);
    if (base.length < 2) base = `agent-${base || "one"}`;
    if (base.length > 40) base = base.slice(0, 40).replace(/-+$/g, "");
    const taken = new Set([
      ...this.directory.entries.map((entry) => entry.id),
      ...this.localPassports.map((passport) => passport.passport.id),
      "rogue-aria-clone",
    ]);
    let candidate = base;
    let n = 2;
    while (taken.has(candidate)) {
      candidate = `${base}-${n}`;
      n += 1;
    }
    return candidate;
  }

  async createFromForm() {
    const errorBox = this.el("creator-error");
    const showError = (text) => {
      if (errorBox) {
        errorBox.hidden = false;
        errorBox.textContent = text;
      }
    };
    if (errorBox) errorBox.hidden = true;
    const fields = this.collectCreatorFields();
    const problems = this.checkCreatorFields(fields);
    if (problems.length) {
      showError(problems[0]);
      return;
    }
    const button = this.el("creator-submit");
    if (button) {
      button.disabled = true;
      button.textContent = "Sealing in your browser…";
    }
    try {
      const made = await this.issuePassport(fields);
      this.showCreated(made.made, made.stored);
    } catch (error) {
      showError(error.message || "The passport could not be created.");
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = "Forge passport & seal it";
      }
    }
  }

  collectCreatorFields() {
    const caps = [];
    this.el("cap-rows")?.querySelectorAll(".cap-row").forEach((row) => {
      const name = row.querySelector(".cap-name")?.value || "";
      const description = row.querySelector(".cap-desc")?.value || "";
      const effect = row.querySelector(".cap-effect")?.value || "read";
      if (name.trim() || description.trim()) {
        caps.push({ name: this.capabilityName(name), description: description.trim(), effect });
      }
    });
    const expires = this.el("creator-expires")?.value || "";
    const contactWho = this.el("creator-contact")?.value || "anyone";
    const allowed = (this.el("creator-allowed")?.value || "").split(",").map((item) => item.trim().toLowerCase()).filter(Boolean);
    return {
      name: this.el("creator-name")?.value?.trim() || "",
      owner: this.el("creator-owner")?.value?.trim() || "",
      description: this.el("creator-description")?.value?.trim() || "",
      capabilities: caps,
      limits: (this.el("creator-limits")?.value || "").split("\n").map((line) => line.trim()).filter(Boolean),
      contactPolicy: contactWho === "listed" ? { who: "listed", allowed_agents: allowed } : { who: "anyone" },
      expiresOn: expires,
      issuedAt: new Date().toISOString(),
    };
  }

  checkCreatorFields(fields) {
    const problems = [];
    if (fields.name.length < 2) problems.push("Give the agent a name (at least 2 characters).");
    if (!fields.owner) problems.push("Add the owner's name — a person or an organization.");
    if (fields.description.length < 10) problems.push("Describe what the agent is for in one or two sentences.");
    if (!fields.capabilities.length) problems.push("Add at least one capability.");
    for (const cap of fields.capabilities) {
      if (!/^[a-z][a-z0-9_]{1,39}$/.test(cap.name)) problems.push(`Capability name "${cap.name || "(empty)"}" must be 2–40 characters: lowercase letters, digits or underscores, starting with a letter.`);
      if (cap.description.length < 3) problems.push(`Describe what "${cap.name || "the capability"}" does.`);
    }
    if (fields.contactPolicy.who === "listed" && !fields.contactPolicy.allowed_agents.length) problems.push('A "listed" contact rule needs at least one allowed agent id.');
    if (!fields.expiresOn || Number.isNaN(Date.parse(fields.expiresOn))) {
      problems.push("Pick the date the passport is valid until.");
    } else if (Date.parse(`${fields.expiresOn}T23:59:59.000Z`) <= Date.now()) {
      problems.push("The validity end date must be in the future.");
    }
    return problems;
  }

  /** Build, seal and store a passport; shared by the form and the agent action. */
  async issuePassport(fields) {
    const id = fields.id && /^[a-z0-9][a-z0-9-]{1,47}$/.test(fields.id) ? fields.id : this.uniquePassportId(fields.name);
    const expiresAt = fields.expiresAt || `${fields.expiresOn || ymd(new Date(Date.now() + 365 * 86400000))}T23:59:59.000Z`;
    const made = await createPassport({
      id,
      name: fields.name,
      owner: fields.owner,
      description: fields.description,
      capabilities: fields.capabilities,
      limits: fields.limits || [],
      contactPolicy: fields.contactPolicy || { who: "anyone" },
      issuedAt: fields.issuedAt || new Date().toISOString(),
      expiresAt,
    });
    const stored = await KeyStore.put(id, made.privateKey, made.algorithm);
    this.localPassports.push(made.passport);
    writeArray(LS_PASSPORTS, this.localPassports);
    await this.renderKeyring();
    await this.renderComposerOptions();
    if (this.el("panel-directory") && !this.el("panel-directory").hidden) this.renderDirectory();
    return { made, stored };
  }

  showCreated(made, stored) {
    const box = this.el("creator-result");
    if (!box) return;
    const p = made.passport.passport;
    box.hidden = false;
    box.innerHTML = `<h4>✓ Passport forged and sealed in your browser</h4>
      ${this.passportSummaryHtml(made.passport)}
      ${stored.ok && stored.warning ? `<p class="alert alert-bad">${esc(stored.warning)}</p>` : ""}
      <p class="result-meta">Private signing key: stored in this browser (${stored.backend === "indexeddb" ? "IndexedDB, non-extractable" : "localStorage fallback"}). It is never shown and never uploaded.</p>
      <details class="optional-box" open><summary>Passport JSON — publish this at <code>passports/${esc(p.id)}.json</code></summary><pre class="json-box">${esc(JSON.stringify(made.passport, null, 2))}</pre></details>
      <div class="btn-row">
        <button class="btn btn-primary btn-small" type="button" data-created-action="sign">Seal a reply as ${esc(p.name)} →</button>
        <button class="btn btn-ghost btn-small" type="button" data-created-action="download">Download ${esc(p.id)}.json</button>
        <button class="btn btn-ghost btn-small" type="button" data-created-action="copy">Copy JSON</button>
      </div>
      <p class="key-note">To let other people verify replies, host the downloaded file at <code>passports/${esc(p.id)}.json</code> next to this page and add its key id (<code>${esc(shortKeyId(p.key.key_id))}</code>) to <code>passports/index.json</code>. Until then, this browser uses its local copy.</p>`;
    box.querySelector('[data-created-action="download"]')?.addEventListener("click", () => {
      this.downloadJson(`${p.id}.json`, made.passport);
    });
    box.querySelector('[data-created-action="copy"]')?.addEventListener("click", async (event) => {
      await this.copyText(JSON.stringify(made.passport, null, 2), event.currentTarget, "Copied!");
    });
    box.querySelector('[data-created-action="sign"]')?.addEventListener("click", async () => {
      this.openTab("verify");
      await this.renderComposerOptions(p.id);
      this.el("compose-message")?.focus();
      this.el("compose-form")?.scrollIntoView({ behavior: "smooth", block: "center" });
    });
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  passportSummaryHtml(passport) {
    const p = passport.passport;
    const caps = p.capabilities.map((cap) => `<span class="chip effect-${esc(cap.effect)}" title="${esc(cap.description)}">${esc(cap.name)} · ${esc(cap.effect)}</span>`).join("");
    const limits = p.limits.length ? p.limits.map((line) => `<li>${esc(line)}</li>`).join("") : "<li>No limits declared.</li>";
    const contactText = contactPolicyText(p.contact_policy);
    return `<div class="passport-preview">
      <div class="pp-head">
        <div class="dc-avatar" aria-hidden="true">${esc((p.name || "?").charAt(0).toUpperCase())}</div>
        <div>
          <div class="dc-name">${esc(p.name)}</div>
          <div class="dc-claim">${esc(p.id)} · owned by ${esc(p.owner.name)}</div>
        </div>
      </div>
      <div class="pp-facts">
        <div><strong>Can:</strong> ${caps || "nothing declared"}</div>
        <div><strong>Must never:</strong><ul class="limit-list">${limits}</ul></div>
        <div><strong>Contact:</strong> ${esc(contactText)}</div>
        <div><strong>Key:</strong> ${esc(p.key.algorithm)} · <code>${esc(shortKeyId(p.key.key_id))}</code></div>
        <div><strong>Valid:</strong> ${esc(p.issued_at.slice(0, 10))} → ${esc(p.expires_at.slice(0, 10))}</div>
      </div>
    </div>`;
  }

  // ------------------------------------------------------------------ keyring
  async renderKeyring() {
    const list = this.el("keyring-list");
    const empty = this.el("keyring-empty");
    const count = this.el("keyring-count");
    if (!list) return;
    if (count) count.textContent = String(this.localPassports.length);
    if (empty) empty.hidden = this.localPassports.length > 0;
    const cards = [];
    for (const passport of this.localPassports) {
      const p = passport.passport;
      const revoked = this.localRevocations.some((entry) => entry.passport_id === p.id && entry.key_id === p.key.key_id);
      const key = await KeyStore.get(p.id);
      const tag = revoked ? `<span class="kr-tag revoked">Revoked here</span>` : key ? `<span class="kr-tag active">Signing key in browser</span>` : `<span class="kr-tag imported">Read-only</span>`;
      const caps = p.capabilities.map((cap) => `<span class="chip effect-${esc(cap.effect)}">${esc(cap.name)}</span>`).join("");
      cards.push(`<article class="kr-card" data-id="${esc(p.id)}">
        <div class="kr-head">
          <div>
            <div class="kr-name">${esc(p.name)}</div>
            <div class="kr-id">${esc(p.id)} · ${esc(p.key.algorithm)} · ${esc(shortKeyId(p.key.key_id))}</div>
          </div>
          ${tag}
        </div>
        <div class="kr-line"><strong>Owner:</strong> ${esc(p.owner.name)} · <strong>Valid to</strong> ${esc(p.expires_at.slice(0, 10))}</div>
        <div class="kr-chips">${caps}</div>
        <div class="kr-actions">
          <button class="btn btn-ghost btn-small" type="button" data-kr-action="sign" data-id="${esc(p.id)}"${key && !revoked ? "" : " disabled"}>Seal a reply</button>
          <button class="btn btn-quiet btn-small" type="button" data-kr-action="download" data-id="${esc(p.id)}">Download .json</button>
          <button class="btn btn-quiet btn-small" type="button" data-kr-action="copy" data-id="${esc(p.id)}">Copy JSON</button>
          ${revoked ? "" : `<button class="btn btn-quiet btn-small" type="button" data-kr-action="revoke" data-id="${esc(p.id)}">Revoke…</button>`}
          <button class="btn btn-quiet btn-small" type="button" data-kr-action="delete" data-id="${esc(p.id)}">Delete…</button>
        </div>
      </article>`);
    }
    list.innerHTML = cards.join("");
  }

  async onKeyringAction(action, id, button) {
    const passport = this.localPassports.find((item) => item.passport.id === id);
    if (!passport) return;
    if (action === "sign") {
      this.openTab("verify");
      await this.renderComposerOptions(id);
      this.el("compose-message")?.focus();
      this.el("compose-form")?.scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (action === "download") {
      this.downloadJson(`${id}.json`, passport);
      return;
    }
    if (action === "copy") {
      await this.copyText(JSON.stringify(passport, null, 2), button, "Copied!");
      return;
    }
    if (action === "revoke") {
      if (button.dataset.armed !== "1") {
        button.dataset.armed = "1";
        button.textContent = "Click again to revoke";
        setTimeout(() => {
          if (button.isConnected) {
            button.dataset.armed = "";
            button.textContent = "Revoke…";
          }
        }, 4000);
        return;
      }
      const result = await this.revokeLocal(id, "Revoked by its owner in this browser.");
      if (!result.ok) this.el("app-error") && ((this.el("app-error").hidden = false), (this.el("app-error").textContent = result.reason));
      return;
    }
    if (action === "delete") {
      if (button.dataset.armed !== "1") {
        button.dataset.armed = "1";
        button.textContent = "Click again to delete";
        setTimeout(() => {
          if (button.isConnected) {
            button.dataset.armed = "";
            button.textContent = "Delete…";
          }
        }, 4000);
        return;
      }
      this.localPassports = this.localPassports.filter((item) => item.passport.id !== id);
      this.localRevocations = this.localRevocations.filter((entry) => entry.passport_id !== id);
      writeArray(LS_PASSPORTS, this.localPassports);
      writeArray(LS_REVOCATIONS, this.localRevocations);
      await KeyStore.delete(id);
      if (this.el("creator-result")) this.el("creator-result").hidden = true;
      await this.renderKeyring();
      await this.renderComposerOptions();
      await this.renderDirectory();
    }
  }

  // ------------------------------------------------------------------ import
  initImport() {
    this.el("import-btn")?.addEventListener("click", () => this.importPassport());
  }

  async importPassport() {
    const box = this.el("import-result");
    const text = this.el("import-json")?.value || "";
    const say = (message, ok) => {
      if (!box) return;
      box.textContent = message;
      box.className = `mini-result ${ok ? "ok" : "err"}`;
    };
    if (!text.trim()) {
      say("Paste a passport JSON first.", false);
      return;
    }
    let passport;
    try {
      passport = JSON.parse(text);
    } catch (error) {
      say(`That is not valid JSON: ${error.message}`, false);
      return;
    }
    const errors = validateShape(passport);
    if (errors.length) {
      say(`Not a valid passport: ${errors[0]}`, false);
      return;
    }
    const seal = await verifyPassportSeal(passport);
    if (!seal.ok) {
      say(`Refused: the passport's wax seal does not check out. ${seal.detail}`, false);
      return;
    }
    const p = passport.passport;
    const existing = this.localById(p.id);
    if (existing && existing.passport.key.key_id !== p.key.key_id) {
      say(`Refused: a different passport with id "${p.id}" is already in your keyring. That is an identity conflict.`, false);
      return;
    }
    if (existing) {
      say(`Already in your keyring: "${p.id}" with the same key. Seal is valid.`, true);
      return;
    }
    const directoryEntry = this.directory.entries.find((entry) => entry.id === p.id);
    this.localPassports.push(passport);
    writeArray(LS_PASSPORTS, this.localPassports);
    await this.renderKeyring();
    await this.renderComposerOptions();
    if (this.el("panel-directory") && !this.el("panel-directory").hidden) this.renderDirectory();
    say(`Imported "${p.name}" (${p.id}). Seal is valid.${directoryEntry && directoryEntry.key_id !== p.key.key_id ? " Warning: this id is listed in the directory with a different key." : ""}`, true);
    if (this.el("import-json")) this.el("import-json").value = "";
  }

  // ------------------------------------------------------------------ verifying
  initVerify() {
    this.el("verify-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      this.verifyFromForm();
    });
    this.el("verify-sample")?.addEventListener("click", () => {
      const rogue = this.demo.cases.find((item) => item.id === "rogue-clone");
      if (!rogue) return;
      this.el("verify-input").value = rogue.token;
      this.el("verify-passport-json").value = "";
      this.el("verify-passport-url").value = "";
      this.verifyFromForm();
    });
  }

  async verifyFromForm() {
    const input = this.el("verify-input")?.value || "";
    const passportUrl = this.el("verify-passport-url")?.value?.trim() || "";
    const passportJson = this.el("verify-passport-json")?.value?.trim() || "";
    const box = this.el("verify-result");
    if (!box) return;
    if (!input.trim()) {
      box.hidden = false;
      box.innerHTML = `<p class="alert alert-bad">Paste a signed message token or link first.</p>`;
      return;
    }
    let preloadedPassport;
    if (passportJson) {
      try {
        preloadedPassport = JSON.parse(passportJson);
      } catch (error) {
        box.hidden = false;
        box.innerHTML = `<p class="alert alert-bad">The pasted passport is not valid JSON: ${esc(error.message)}</p>`;
        return;
      }
    }
    const result = await this.verifyInput({ input, passportUrl, preloadedPassport });
    this.renderVerifyResult(box, result, {
      extra: preloadedPassport
        ? "Checked against the passport JSON you pasted."
        : passportUrl
          ? `Checked against the passport at ${passportUrl} (or the directory's registered passport for this id).`
          : "The verifier used the trust directory's registered passport for the id named in the message.",
    });
  }

  async verifyInput({ input, passportUrl, preloadedPassport, demoCaseId }) {
    let token = input;
    if (!token && demoCaseId) {
      const item = this.demo?.cases.find((entry) => entry.id === demoCaseId);
      token = item ? item.token : "";
    }
    const extra = {};
    if (passportUrl) extra.passportUrl = passportUrl;
    if (preloadedPassport) extra.preloadedPassport = preloadedPassport;
    return verifySignedMessage(token, this.deps(extra));
  }

  renderVerifyResult(box, result, { extra = "" } = {}) {
    box.hidden = false;
    const passport = result.passport?.passport;
    const sender = passport
      ? `<p class="result-meta"><strong>Sender:</strong> ${esc(passport.name)} (<code>${esc(passport.id)}</code>) · owned by ${esc(passport.owner.name)} · key <code>${esc(shortKeyId(passport.key.key_id))}</code> · valid to ${esc(passport.expires_at.slice(0, 10))}</p>`
      : "";
    box.innerHTML = `${verdictHtml(result)}
      ${sender}
      ${result.envelope ? `<p class="result-meta"><strong>Message:</strong> “${esc(result.envelope.message)}”</p>` : ""}
      <ul class="result-checks">${checksHtml(result.checks)}</ul>
      ${extra ? `<p class="key-note">${esc(extra)}</p>` : ""}`;
  }

  async verifyForLink(hashValue) {
    this.openTab("verify");
    const input = this.el("verify-input");
    if (input) input.value = hashValue;
    const result = await this.verifyInput({ input: hashValue });
    const box = this.el("verify-result");
    if (box) this.renderVerifyResult(box, result);
    this.el("panel-verify")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  handleHash() {
    const hash = this.doc.defaultView?.location?.hash || "";
    if (hash.startsWith("#verify=")) {
      this.verifyForLink(hash);
    }
  }

  // ------------------------------------------------------------------ signed replies
  initCompose() {
    this.el("compose-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      this.composeFromForm();
    });
    this.el("compose-result")?.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-compose-action]");
      if (!button) return;
      const action = button.dataset.composeAction;
      if (action === "copy-token") this.copyText(this.lastSigned?.token || "", button, "Token copied!");
      if (action === "copy-link") this.copyText(this.lastSigned?.link || "", button, "Link copied!");
      if (action === "verify-now") {
        this.el("verify-input").value = this.lastSigned?.token || "";
        this.el("verify-passport-json").value = "";
        this.el("verify-passport-url").value = "";
        this.verifyFromForm();
        this.el("verify-form")?.scrollIntoView({ behavior: "smooth", block: "center" });
      }
      if (action === "download-passport") {
        const passport = this.localPassports.find((item) => item.passport.id === this.lastSigned?.passportId);
        if (passport) this.downloadJson(`${passport.passport.id}.json`, passport);
      }
    });
  }

  async renderComposerOptions(selectedId) {
    const select = this.el("compose-agent");
    if (!select) return;
    const previous = selectedId || select.value;
    const options = [];
    for (const passport of this.localPassports) {
      const id = passport.passport.id;
      const revoked = this.localRevocations.some((entry) => entry.passport_id === id && entry.key_id === passport.passport.key.key_id);
      if (revoked) continue;
      const key = await KeyStore.get(id);
      if (!key) continue;
      options.push(`<option value="${esc(id)}">${esc(passport.passport.name)} (${esc(id)})</option>`);
    }
    select.innerHTML = options.length ? options.join("") : `<option value="">No passports with a signing key yet</option>`;
    if (previous && options.some((line) => line.includes(`value="${esc(previous)}"`))) {
      select.value = previous;
    }
  }

  async composeFromForm() {
    const errorBox = this.el("compose-error");
    const box = this.el("compose-result");
    const id = this.el("compose-agent")?.value || "";
    const message = this.el("compose-message")?.value || "";
    if (errorBox) errorBox.hidden = true;
    if (!id) {
      if (errorBox) {
        errorBox.hidden = false;
        errorBox.textContent = "Create a passport in tab 2 first. Sealing needs a private key stored in this browser.";
      }
      return;
    }
    if (!message.trim()) {
      if (errorBox) {
        errorBox.hidden = false;
        errorBox.textContent = "Write a message to seal.";
      }
      return;
    }
    const result = await this.signAs(id, message);
    if (!result.ok) {
      if (errorBox) {
        errorBox.hidden = false;
        errorBox.textContent = result.reason;
      }
      return;
    }
    this.lastSigned = { token: result.token, link: result.link, passportId: id };
    if (box) {
      box.hidden = false;
      box.innerHTML = `<h4>✓ Reply sealed with ${esc(result.algorithm)}</h4>
        <p class="result-meta">Signed by <code>${esc(id)}</code> at ${esc(result.envelope.sent_at)}. The seal covers the passport id, key id, sent time and the message text.</p>
        <div class="token-box" aria-label="Signed token">${esc(result.token)}</div>
        <div class="link-box" aria-label="Verification link">${esc(result.link)}</div>
        <div class="btn-row">
          <button class="btn btn-primary btn-small" type="button" data-compose-action="copy-token">Copy token</button>
          <button class="btn btn-ghost btn-small" type="button" data-compose-action="copy-link">Copy link</button>
          <button class="btn btn-ghost btn-small" type="button" data-compose-action="verify-now">Verify this reply now</button>
          <button class="btn btn-quiet btn-small" type="button" data-compose-action="download-passport">Download passport .json</button>
        </div>
        <p class="key-note">To let someone on another computer verify it: publish your passport at <code>passports/${esc(id)}.json</code> and send them the token or link. They can also verify right now by pasting your passport JSON in the verifier.</p>`;
    }
    if (this.el("compose-message")) this.el("compose-message").value = "";
  }

  /** Seal a reply with a passport's browser-held key. Shared with the agent action. */
  async signAs(id, message) {
    const passport = this.localPassports.find((item) => item.passport.id === id);
    if (!passport) {
      return { ok: false, reason: `No passport "${id}" in this browser's keyring.` };
    }
    const body = passport.passport;
    if (this.localRevocations.some((entry) => entry.passport_id === id && entry.key_id === body.key.key_id)) {
      return { ok: false, reason: `The passport "${id}" is revoked in this browser. A revoked agent cannot be trusted, so this page will not seal new replies in its name.` };
    }
    if (Date.parse(body.expires_at) < Date.now()) {
      return { ok: false, reason: `The passport "${id}" expired on ${body.expires_at.slice(0, 10)}. Create a new one before sealing replies.` };
    }
    const key = await KeyStore.get(id);
    if (!key) {
      return { ok: false, reason: `No private key for "${id}" is stored in this browser. Imported passports are read-only; only passports made here can sign.` };
    }
    try {
      const envelope = await createEnvelope({
        passport,
        privateKey: key.privateKey,
        message: String(message || ""),
        passportUrl: new URL(`passports/${id}.json`, this.siteBase).href,
      });
      const token = encodeToken(envelope);
      const link = `${this.siteBase}#verify=${token}`;
      this.outbox.push({ passport_id: id, sent_at: envelope.sent_at, token });
      return { ok: true, token, link, envelope, algorithm: body.key.algorithm };
    } catch (error) {
      return { ok: false, reason: error.message || "The message could not be sealed." };
    }
  }

  /** Revoke one of this browser's passports. Shared with the agent action. */
  async revokeLocal(id, reason) {
    const passport = this.localPassports.find((item) => item.passport.id === id);
    if (!passport) {
      return { ok: false, reason: `No passport "${id}" in this browser's keyring.` };
    }
    const body = passport.passport;
    if (this.localRevocations.some((entry) => entry.passport_id === id && entry.key_id === body.key.key_id)) {
      return { ok: false, reason: `The passport "${id}" is already revoked in this browser.` };
    }
    const entry = {
      passport_id: id,
      key_id: body.key.key_id,
      revoked_at: new Date().toISOString(),
      reason: String(reason || "Revoked by its owner in this browser.").slice(0, 240),
      reported_by: "this browser (local revocation)",
    };
    this.localRevocations.push(entry);
    writeArray(LS_REVOCATIONS, this.localRevocations);
    await this.renderKeyring();
    await this.renderComposerOptions();
    await this.renderDirectory();
    return { ok: true, revoked: entry };
  }

  /** Read-only details for the assistant's confirmation dialog before a revoke. */
  revokeDetails(args) {
    const id = args?.passport_id || "";
    const passport = this.localPassports.find((item) => item.passport.id === id);
    return {
      "Agent": passport ? passport.passport.name : "(no passport with this id in this browser)",
      "Passport id": id || "(not given)",
      "Reason": args?.reason || "Revoked by its owner in this browser.",
      "Effect": "This browser stops trusting replies sealed by this passport and will not sign new replies with it. Other browsers are not changed.",
    };
  }

  // ------------------------------------------------------------------ directory
  initDirectory() {
    this.el("directory-refresh")?.addEventListener("click", () => this.renderDirectory());
  }

  async renderDirectory() {
    const rows = this.el("directory-rows");
    const status = this.el("directory-status");
    if (!rows || !this.directory) return;
    const passports = [];
    const browserKeys = new Set();
    for (const entry of this.directory.entries) {
      const loaded = await this.loadPassport(entry.url);
      if (loaded.ok) passports.push(loaded.passport);
    }
    for (const passport of this.localPassports) {
      passports.push(passport);
      browserKeys.add(`${passport.passport.id}|${passport.passport.key.key_id}`);
    }
    const ranked = await rankTrust(passports, this.deps());
    if (status) {
      const inBrowser = this.localPassports.length;
      status.textContent = `Directory seal: ${this.directoryCheck.ok ? "✓ valid" : "✕ invalid"} (${this.directoryCheck.detail}) · Revocation list: ${this.revocationsCheck.ok ? "✓ valid" : "✕ invalid"} · ${this.directory.entries.length} listed passports${inBrowser ? ` + ${inBrowser} in this browser` : ""}.`;
    }
    rows.innerHTML = ranked.map((entry) => {
      const p = entry.passport.passport;
      const source = browserKeys.has(`${p.id}|${p.key.key_id}`) ? ` · <span class="kr-tag imported">in this browser</span>` : "";
      const gradeClass = entry.score >= 85 ? "high" : entry.score >= 65 ? "good" : entry.score >= 40 ? "caution" : "bad";
      const flags = entry.flags.map((flag) => `<span class="flag">${esc(flag)}</span>`).join("");
      const reasons = entry.reasons.map((reason) => `<li class="${reason.ok ? "ok" : "fail"}"><span class="ck" aria-hidden="true">${reason.ok ? "✓" : "✕"}</span><span>${esc(reason.text)}</span><span class="pts">${reason.ok ? `+${reason.points}` : "0"}</span></li>`).join("");
      return `<tr data-dir-id="${esc(entry.id)}">
        <td class="dir-rank">#${entry.rank}</td>
        <td>
          <div class="dir-agent-name">${esc(p.name)}</div>
          <div class="dir-agent-meta">${esc(p.id)} · ${esc(p.owner.name)} · key ${esc(shortKeyId(p.key.key_id))}${source}</div>
        </td>
        <td>
          <div class="dir-score">
            <div class="dir-score-num">${entry.score} <small>/ 100</small></div>
            <div class="score-bar" aria-hidden="true"><span style="width:${Math.max(2, entry.score)}%"></span></div>
            <span class="grade ${gradeClass}">${esc(entry.grade)}</span>
          </div>
        </td>
        <td>
          ${flags ? `<div class="dir-flags">${flags}</div>` : ""}
          <details class="dir-why"><summary>Why this score?</summary><ul class="reason-list">${reasons}</ul></details>
        </td>
      </tr>`;
    }).join("");
  }

  // ------------------------------------------------------------------ helpers
  async copyText(text, button, doneLabel) {
    try {
      await navigator.clipboard.writeText(text);
      if (button) {
        const old = button.textContent;
        button.textContent = doneLabel;
        setTimeout(() => { if (button.isConnected) button.textContent = old; }, 1600);
      }
    } catch {
      if (button) button.textContent = "Select the text and copy it";
    }
  }

  downloadJson(filename, value) {
    const blob = new Blob([`${JSON.stringify(value, null, 2)}\n`], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const link = this.doc.createElement("a");
    link.href = url;
    link.download = filename;
    this.doc.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }

  // ================================================================== agent-facing API
  // Everything below is called by site-actions.js (website_* tools) and never sees a
  // private key: the key stays inside KeyStore and inside this page's crypto calls.

  /** Synchronous snapshot of everything the agents may read. */
  getState() {
    if (!this.directory) {
      return { ok: false, reason: "The page data is still loading. Try again in a moment." };
    }
    return {
      ok: true,
      page: "Agent Passport workbench",
      today: new Date().toISOString(),
      what_this_site_does: "Makes and verifies Agent Passports: public JSON files with an agent's identity, capabilities, limits, contact rule and public key. Agents seal replies with a private key kept in the browser.",
      directory: {
        signature_valid: this.directoryCheck.ok,
        updated_at: this.directory.updated_at,
        passport_count: this.directory.entries.length,
        entries: this.directory.entries.map((entry) => ({
          id: entry.id,
          name: entry.name,
          owner: entry.owner,
          url: entry.url,
          key_id_short: shortKeyId(entry.key_id),
          status: entry.status,
          note: entry.note,
        })),
      },
      revocation_list: {
        signature_valid: this.revocationsCheck.ok,
        updated_at: this.revocations.updated_at,
        entries: (this.revocations.entries || []).map((entry) => ({
          passport_id: entry.passport_id,
          key_id_short: shortKeyId(entry.key_id),
          revoked_at: entry.revoked_at,
          reason: entry.reason,
          reported_by: entry.reported_by,
        })),
      },
      your_passports: this.localPassports.map((passport) => {
        const p = passport.passport;
        return {
          id: p.id,
          name: p.name,
          owner: p.owner.name,
          description: p.description,
          capabilities: p.capabilities,
          limits: p.limits,
          contact_policy: p.contact_policy,
          key_algorithm: p.key.algorithm,
          key_id_short: shortKeyId(p.key.key_id),
          issued_at: p.issued_at,
          expires_at: p.expires_at,
          revoked_in_this_browser: this.localRevocations.some((entry) => entry.passport_id === p.id && entry.key_id === p.key.key_id),
          note: "A passport made or imported in this browser. A private signing key exists only for passports made here.",
        };
      }),
      local_revocations: this.localRevocations,
      demo_cases: this.demo.cases.map((item) => ({
        demo_case_id: item.id,
        claimed_agent: item.display_name,
        claim: item.claim,
        message: item.message,
        note: "Check it with website_verify_signed_message using this demo_case_id. Do not tell the visitor the result before you call the tool.",
      })),
      signed_outbox: this.outbox.map((item) => ({ passport_id: item.passport_id, sent_at: item.sent_at, token: item.token })),
      cannot_do: [
        "Cannot publish files to a public web host. It gives the visitor the .json to host or share.",
        "Cannot fetch passports from other origins. The visitor can paste an external passport JSON in the verifier.",
        "Cannot recover a lost private key or sign as an imported passport.",
        "Cannot see or change the visitor's results in another browser.",
      ],
    };
  }

  /** Look one passport up and report its public facts. */
  async lookupPassport({ url }) {
    if (!url) return { ok: false, reason: "Give a passport id from the directory (e.g. aria-research) or a path such as passports/nova-tutor.json." };
    const entry = this.directory.entries.find((item) => item.id === url || item.name === url);
    const target = entry ? entry.url : String(url);
    const loaded = await this.loadPassport(target);
    if (!loaded.ok) return { ok: false, reason: loaded.error };
    const errors = validateShape(loaded.passport);
    if (errors.length) return { ok: false, reason: `The file is not a valid passport: ${errors[0]}` };
    const p = loaded.passport.passport;
    const seal = await verifyPassportSeal(loaded.passport);
    const dirEntry = this.directory.entries.find((item) => item.id === p.id);
    const registered = Boolean(dirEntry && dirEntry.key_id === p.key.key_id);
    const revoked = [...(this.revocations.entries || []), ...this.localRevocations].some((item) => item.passport_id === p.id && (!item.key_id || item.key_id === p.key.key_id));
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
        contact_policy: p.contact_policy,
        contact_policy_text: contactPolicyText(p.contact_policy),
        key_algorithm: p.key.algorithm,
        key_id_short: shortKeyId(p.key.key_id),
        issued_at: p.issued_at,
        expires_at: p.expires_at,
        agent_instructions: loaded.passport.tools?.[0]?.instructions || "",
      },
      checks: {
        wax_seal_ok: seal.ok,
        wax_seal_detail: seal.detail,
        in_directory: Boolean(dirEntry),
        registered_key_matches: registered,
        identity_conflict: Boolean(dirEntry && !registered),
        revoked,
      },
      warning: dirEntry && !registered ? `This file claims the listed id "${p.id}" but its key is NOT the registered key. Treat it as an impostor.` : undefined,
    };
  }

  /** Verify a signed message from a token/link or a demo case. */
  async verifyMessage({ token, demo_case_id, passport_url }) {
    let input = token;
    if (!input && demo_case_id) {
      const item = this.demo.cases.find((entry) => entry.id === demo_case_id);
      if (!item) {
        return { ok: false, reason: `Unknown demo_case_id "${demo_case_id}". Valid ids: ${this.demo.cases.map((entry) => entry.id).join(", ")}.` };
      }
      input = item.token;
    }
    if (!input) {
      return { ok: false, reason: "Give a signed token, a verification link, or a demo_case_id from website_get_passport_state." };
    }
    const result = await this.verifyInput({ input, passportUrl: passport_url });
    return this.compactVerdict(result);
  }

  compactVerdict(result) {
    const p = result.passport?.passport;
    return {
      ok: true,
      verified: result.status === "valid",
      status: result.status,
      label: result.verdict?.label,
      headline: result.verdict?.headline,
      summary: result.summary,
      sender: p ? { id: p.id, name: p.name, owner: p.owner.name, key_id_short: shortKeyId(p.key.key_id), expires_at: p.expires_at } : null,
      passport_url: result.passport_url || null,
      message: result.envelope?.message || null,
      sent_at: result.envelope?.sent_at || null,
      checks: result.checks.map((item) => ({ check: item.label, passed: item.ok === true ? true : item.ok === false ? false : null, detail: item.detail })),
      instruction: "Report status, label and summary in plain words. A status other than valid means DO NOT TRUST the message.",
    };
  }

  /** Rank passports for trust with reasons. */
  async rankDirectory({ ids } = {}) {
    const wanted = Array.isArray(ids) && ids.length ? ids.map((id) => String(id).toLowerCase()) : null;
    const passports = [];
    for (const entry of this.directory.entries) {
      if (wanted && !wanted.includes(entry.id)) continue;
      const loaded = await this.loadPassport(entry.url);
      if (loaded.ok) passports.push(loaded.passport);
    }
    for (const passport of this.localPassports) {
      if (wanted && !wanted.includes(passport.passport.id)) continue;
      passports.push(passport);
    }
    if (!passports.length) {
      return { ok: false, reason: "No matching passports were found. Use ids from website_get_passport_state (directory.entries) or leave the list empty for all." };
    }
    const ranked = await rankTrust(passports, this.deps());
    return {
      ok: true,
      score_guide: "0-100. A bad seal, revocation or identity conflict caps the score at 15. Grades: 85+ High trust, 65+ Good, 40+ Use caution, below 40 Do not trust.",
      ranking: ranked.map((entry) => ({
        rank: entry.rank,
        id: entry.id,
        name: entry.name,
        owner: entry.owner,
        score: entry.score,
        grade: entry.grade,
        flags: entry.flags,
        reasons: entry.reasons.map((reason) => ({ passed: reason.ok, points: reason.points, text: reason.text })),
      })),
    };
  }

  /** Create a passport from plain fields chosen with the visitor. */
  async createPassportFromAgent(args) {
    const name = String(args?.name || "").trim();
    const owner = String(args?.owner || "").trim();
    if (name.length < 2) return { ok: false, reason: "I need an agent name (at least 2 characters) before creating a passport." };
    if (!owner) return { ok: false, reason: "I need the owner's name (a person or an organization) before creating a passport." };
    const description = String(args?.description || "").trim() || `${name} is an agent owned by ${owner}.`;
    if (description.length < 10) return { ok: false, reason: "Describe what the agent is for in one short sentence." };
    const capabilities = (Array.isArray(args?.capabilities) ? args.capabilities : []).map((cap) => ({
      name: this.capabilityName(cap?.name),
      description: String(cap?.description || "").trim() || "Undescribed capability.",
      effect: ["read", "write", "irreversible"].includes(cap?.effect) ? cap.effect : "read",
    })).filter((cap) => cap.name);
    if (!capabilities.length) return { ok: false, reason: "List at least one capability, such as {name: \"answer_questions\", description: \"Answer from my notes.\", effect: \"read\"}." };
    for (const cap of capabilities) {
      if (!/^[a-z][a-z0-9_]{1,39}$/.test(cap.name)) return { ok: false, reason: `Capability name "${cap.name}" must be lowercase letters, digits or underscores, starting with a letter.` };
    }
    const limits = (Array.isArray(args?.limits) ? args.limits : []).map((line) => String(line).trim()).filter(Boolean);
    const contactWho = args?.contact_who === "listed" ? "listed" : "anyone";
    const allowed = (Array.isArray(args?.allowed_agents) ? args.allowed_agents : []).map((item) => String(item).trim().toLowerCase()).filter(Boolean);
    if (contactWho === "listed" && !allowed.length) return { ok: false, reason: "A listed contact rule needs at least one allowed agent id." };
    let expiresOn = String(args?.expires_on || "").trim();
    if (!/^\d{4}-\d{2}-\d{2}$/.test(expiresOn) || Number.isNaN(Date.parse(expiresOn))) {
      expiresOn = ymd(new Date(Date.now() + 365 * 86400000));
    }
    if (Date.parse(`${expiresOn}T23:59:59.000Z`) <= Date.now()) {
      return { ok: false, reason: "The expiry date must be in the future." };
    }
    const { made, stored } = await this.issuePassport({
      name,
      owner,
      description,
      capabilities,
      limits,
      contactPolicy: contactWho === "listed" ? { who: "listed", allowed_agents: allowed } : { who: "anyone" },
      expiresOn,
      issuedAt: new Date().toISOString(),
    });
    const p = made.passport.passport;
    return {
      ok: true,
      passport: {
        id: p.id,
        name: p.name,
        owner: p.owner.name,
        key_algorithm: p.key.algorithm,
        key_id_short: shortKeyId(p.key.key_id),
        issued_at: p.issued_at,
        expires_at: p.expires_at,
        capabilities: p.capabilities,
        limits: p.limits,
        contact_policy: p.contact_policy,
      },
      key_storage: stored.backend === "indexeddb" ? "Private key stored in this browser's IndexedDB as a non-extractable key." : "Private key stored in this browser (localStorage fallback).",
      next_steps: "The visitor can download the passport JSON in tab 2 and host it at passports/" + p.id + ".json. It is already listed under your_passports on the page.",
    };
  }

  /** Seal a reply as one of the visitor's passports. */
  async signReplyFromAgent({ passport_id, message }) {
    const id = String(passport_id || "").trim().toLowerCase();
    if (!id) return { ok: false, reason: "Which passport should sign? Use an id from your_passports in website_get_passport_state." };
    if (!String(message || "").trim()) return { ok: false, reason: "There is no message to seal." };
    const result = await this.signAs(id, String(message));
    if (!result.ok) return result;
    return {
      ok: true,
      passport_id: id,
      token: result.token,
      verification_link: result.link,
      sent_at: result.envelope.sent_at,
      signature_b64url: result.envelope.signature.value,
      note: "Give the visitor the token and link. Anyone can verify them; the private key never left the browser.",
    };
  }

  /** Revoke one of the visitor's passports in this browser. */
  async revokeFromAgent({ passport_id, reason }) {
    const id = String(passport_id || "").trim().toLowerCase();
    if (!id) return { ok: false, reason: "Which passport should be revoked? Use an id from your_passports in website_get_passport_state." };
    return this.revokeLocal(id, reason);
  }

  /** Mark a state check used by the assistant's confirmation card. */
  revokeCheck(args) {
    return this.revokeDetails(args);
  }
}

export class App {
  /** The one running page. */
  static page = null;

  static start(doc) {
    const page = new PassportPage(doc);
    page.start();
    return page;
  }
}

if (typeof document !== "undefined") {
  App.page = App.start(document);
}
