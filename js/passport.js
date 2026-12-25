// Agent Passport: the rules for building, sealing, checking and ranking passports.
//
// This module is pure data and Web Crypto. It has no DOM code, so the same file runs
// in the browser page, in the fixture builder (scripts/build-fixtures.mjs) and in the
// Node test suite.
//
// A passport has two parts:
//   1. An agent-network document that follows the Worldwide Agentic Web MVP spec
//      (metadata + tools), so any conforming agent runtime can read what the agent is
//      for and which capabilities it lists.
//   2. A `passport` block with identity, public key, capabilities, limits, contact
//      rule and a self-signature ("wax seal") over the whole document.
//
// A signed reply is an "envelope": the message plus who claims to have sent it, sealed
// with the sender's private key. `verifySignedMessage` checks the envelope against the
// passport that the trust directory (or the message) points to.

import {
  canonicalize,
  fromB64url,
  generateKeyPair,
  importPrivateKey,
  keyThumbprint,
  signText,
  toB64url,
  utf8,
  verifyText,
  preferredAlgorithm,
} from "./crypto.js";

export const SCHEMA = "urn:agent-passport:1";
export const ENVELOPE_KIND = "agent-signed-message";
export const TOKEN_PREFIX = "ap1.";
export const ID_PATTERN = /^[a-z0-9][a-z0-9-]{1,47}$/;
export const EFFECTS = ["read", "write", "irreversible"];

export const STATUS = {
  valid: { label: "VALID", headline: "Sealed and verified", tone: "ok" },
  tampered: { label: "TAMPERED", headline: "Contents changed after sealing", tone: "bad" },
  wrong_key: { label: "CAUGHT", headline: "Sealed with the wrong key", tone: "bad" },
  revoked: { label: "REVOKED", headline: "This passport is revoked", tone: "bad" },
  expired: { label: "EXPIRED", headline: "Outside its validity dates", tone: "warn" },
  unknown_identity: { label: "UNKNOWN", headline: "No valid passport could be loaded", tone: "bad" },
  malformed: { label: "MALFORMED", headline: "Not a signed-message envelope", tone: "bad" },
};

/** Make the agent name used in the network `tools` array from a passport id. */
export function agentNameFor(id) {
  const clean = String(id || "agent").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  return /^[a-z_]/.test(clean) && clean.length > 1 ? clean : `agent_${clean}`;
}

/** A readable contact rule. */
export function contactPolicyText(policy) {
  if (!policy || typeof policy !== "object") {
    return "No contact rule was declared.";
  }
  if (policy.who === "anyone") {
    return "Anyone may contact this agent.";
  }
  if (policy.who === "listed") {
    const agents = Array.isArray(policy.allowed_agents) && policy.allowed_agents.length
      ? policy.allowed_agents.join(", ")
      : "no agents listed";
    const origins = Array.isArray(policy.allowed_origins) && policy.allowed_origins.length
      ? ` Sites: ${policy.allowed_origins.join(", ")}.`
      : "";
    return `Only listed agents may contact this agent: ${agents}.${origins}`;
  }
  return "Unrecognized contact rule.";
}

/** The part of a passport that gets sealed (everything except the signature block). */
export function passportSigningInput(passport) {
  const copy = JSON.parse(JSON.stringify(passport));
  if (copy.passport && typeof copy.passport === "object") {
    delete copy.passport.signature;
  }
  return canonicalize(copy);
}

/** The part of an envelope that gets sealed (everything except the signature block). */
export function envelopeSigningInput(envelope) {
  const copy = JSON.parse(JSON.stringify(envelope));
  delete copy.signature;
  return canonicalize(copy);
}

/** Check the fields an unsigned or signed passport needs. Returns a list of errors. */
export function validateShape(passport) {
  const errors = [];
  if (!passport || typeof passport !== "object" || Array.isArray(passport)) {
    return ["The passport is not a JSON object."];
  }
  const meta = passport.metadata;
  const tools = passport.tools;
  const body = passport.passport;
  if (!meta || typeof meta !== "object") {
    errors.push("Missing `metadata` (the agent network block).");
  } else if (typeof meta.description !== "string" || !meta.description.trim()) {
    errors.push("`metadata.description` is missing.");
  }
  if (!Array.isArray(tools) || !tools.length) {
    errors.push("`tools` must list the agent definition (the network `tools` array).");
  } else {
    const seen = new Set();
    for (const tool of tools) {
      if (!tool || typeof tool !== "object") {
        errors.push("An entry in `tools` is not an object.");
        continue;
      }
      if (typeof tool.name !== "string" || !tool.name) {
        errors.push("An entry in `tools` has no name.");
        continue;
      }
      if (seen.has(tool.name)) {
        errors.push(`Two agents in \`tools\` are named "${tool.name}".`);
      }
      seen.add(tool.name);
      if (!tool.function || typeof tool.function.description !== "string" || !tool.function.description.trim()) {
        errors.push(`Agent "${tool.name}" has no function description.`);
      }
      if (!Array.isArray(tool.tools)) {
        errors.push(`Agent "${tool.name}" has no \`tools\` list.`);
      }
    }
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    errors.push("Missing the `passport` block.");
    return errors;
  }
  if (body.schema !== SCHEMA) {
    errors.push(`\`passport.schema\` must be "${SCHEMA}".`);
  }
  if (typeof body.id !== "string" || !ID_PATTERN.test(body.id)) {
    errors.push("`passport.id` must be 2-48 lowercase letters, digits or dashes.");
  }
  if (typeof body.name !== "string" || !body.name.trim()) {
    errors.push("`passport.name` is missing.");
  }
  if (!body.owner || typeof body.owner !== "object" || typeof body.owner.name !== "string" || !body.owner.name.trim()) {
    errors.push("`passport.owner.name` is missing.");
  }
  if (typeof body.description !== "string" || !body.description.trim()) {
    errors.push("`passport.description` is missing.");
  }
  for (const field of ["issued_at", "expires_at"]) {
    if (typeof body[field] !== "string" || Number.isNaN(Date.parse(body[field]))) {
      errors.push(`\`passport.${field}\` must be an ISO date.`);
    }
  }
  if (body.issued_at && body.expires_at && Date.parse(body.expires_at) <= Date.parse(body.issued_at)) {
    errors.push("`passport.expires_at` must be after `passport.issued_at`.");
  }
  const key = body.key;
  if (!key || typeof key !== "object" || !key.public_key_jwk || !key.algorithm || !key.key_id) {
    errors.push("`passport.key` needs algorithm, key_id and public_key_jwk.");
  }
  if (!Array.isArray(body.capabilities) || !body.capabilities.length) {
    errors.push("`passport.capabilities` must list at least one capability.");
  } else {
    for (const cap of body.capabilities) {
      if (!cap || typeof cap.name !== "string" || !cap.name) {
        errors.push("A capability has no name.");
        continue;
      }
      if (typeof cap.description !== "string" || !cap.description.trim()) {
        errors.push(`Capability "${cap.name}" has no description.`);
      }
      if (!EFFECTS.includes(cap.effect)) {
        errors.push(`Capability "${cap.name}" must have effect read, write or irreversible.`);
      }
    }
  }
  if (!Array.isArray(body.limits)) {
    errors.push("`passport.limits` must be a list (it may say what the agent must never do).");
  }
  const policy = body.contact_policy;
  if (!policy || typeof policy !== "object") {
    errors.push("`passport.contact_policy` is missing.");
  } else if (policy.who !== "anyone" && policy.who !== "listed") {
    errors.push('`passport.contact_policy.who` must be "anyone" or "listed".');
  } else if (policy.who === "listed" && !(Array.isArray(policy.allowed_agents) && policy.allowed_agents.length)) {
    errors.push('A "listed" contact policy needs `allowed_agents`.');
  }
  return errors;
}

/**
 * Build an unsigned passport document from plain fields.
 *
 * :param fields: id, name, owner (string or {name}), description, capabilities,
 *   limits (list of strings), contactPolicy ({who, allowed_agents?, allowed_origins?}),
 *   issuedAt, expiresAt, agentInstructions (optional), key (optional, added by create).
 * :return: The passport document (the network part plus `passport`).
 */
export function buildBody(fields) {
  const id = String(fields.id || "").trim().toLowerCase();
  const agentName = fields.agentName ? String(fields.agentName) : agentNameFor(id);
  const capabilities = (fields.capabilities || []).map((cap) => ({
    name: String(cap.name || "").trim(),
    description: String(cap.description || "").trim(),
    effect: EFFECTS.includes(cap.effect) ? cap.effect : "read",
  }));
  const limits = (fields.limits || []).map((line) => String(line).trim()).filter(Boolean);
  const contactPolicy = fields.contactPolicy && fields.contactPolicy.who === "listed"
    ? {
      who: "listed",
      allowed_agents: (fields.contactPolicy.allowed_agents || []).map((a) => String(a).trim()).filter(Boolean),
      ...(fields.contactPolicy.allowed_origins && fields.contactPolicy.allowed_origins.length
        ? { allowed_origins: fields.contactPolicy.allowed_origins.map((o) => String(o).trim()).filter(Boolean) }
        : {}),
    }
    : { who: "anyone" };
  const owner = typeof fields.owner === "string" ? { name: fields.owner.trim() } : { name: String(fields.owner?.name || "").trim() };
  const description = String(fields.description || "").trim();
  const defaultInstructions = [
    `You are ${fields.name || id}. ${description}`,
    "Use only your declared capabilities. Never do anything on your limits list.",
    "If a request is outside your capabilities, say so and stop.",
  ].join(" ");
  const body = {
    schema: SCHEMA,
    id,
    name: String(fields.name || "").trim(),
    owner,
    description,
    issued_at: fields.issuedAt || new Date().toISOString(),
    expires_at: fields.expiresAt || "",
    capabilities,
    limits,
    contact_policy: contactPolicy,
    revocation: fields.revocation || { list_url: "./revocations.json" },
  };
  if (fields.key) {
    body.key = fields.key;
  }
  const tool = {
    name: agentName,
    function: {
      description,
      parameters: {
        type: "object",
        properties: {
          request: { type: "string", description: "The request in plain language." },
        },
        required: ["request"],
      },
    },
    instructions: fields.agentInstructions || defaultInstructions,
    tools: capabilities.map((cap) => cap.name),
  };
  return {
    metadata: {
      name: String(fields.name || id),
      description,
      network_name: agentName,
      passport_schema: SCHEMA,
    },
    tools: [tool],
    passport: body,
  };
}

/** Seal a passport document with a private key, adding `passport.signature`. */
export async function sealPassport(passport, privateKey, algorithm, createdAt = new Date().toISOString()) {
  const input = passportSigningInput(passport);
  const value = await signText(privateKey, algorithm, input);
  const sealed = JSON.parse(JSON.stringify(passport));
  sealed.passport.signature = {
    algorithm,
    created_at: createdAt,
    value,
  };
  return sealed;
}

/**
 * Generate a new key pair and build, seal and return a complete passport.
 *
 * :return: {passport, privateKey, algorithm, keyId}
 */
export async function createPassport(fields, options = {}) {
  const algorithm = options.algorithm || (options.privateKey ? options.algorithm : await preferredAlgorithm());
  let privateKey = options.privateKey;
  let publicJwk = options.publicJwk;
  if (!privateKey) {
    const pair = await generateKeyPair(algorithm, false);
    privateKey = pair.privateKey;
    publicJwk = pair.publicJwk;
  }
  const keyId = options.keyId || (await keyThumbprint(publicJwk));
  const body = buildBody({
    ...fields,
    key: {
      algorithm,
      key_id: keyId,
      public_key_jwk: publicJwk,
    },
  });
  const errors = validateShape({
    ...body,
    passport: { ...body.passport, signature: { algorithm, created_at: "", value: "" } },
  });
  if (errors.length) {
    const error = new Error(errors.join(" "));
    error.errors = errors;
    throw error;
  }
  const passport = await sealPassport(body, privateKey, algorithm, fields.issuedAt || new Date().toISOString());
  return { passport, privateKey, algorithm, keyId };
}

/** Check a passport's own wax seal and key id. Never throws. */
export async function verifyPassportSeal(passport) {
  const errors = validateShape(passport);
  if (errors.length) {
    return { ok: false, detail: `The passport is not valid: ${errors[0]}` };
  }
  const body = passport.passport;
  const signature = body.signature;
  if (!signature || typeof signature.value !== "string" || !signature.algorithm) {
    return { ok: false, detail: "The passport has no wax seal (signature)." };
  }
  if (signature.algorithm !== body.key.algorithm) {
    return { ok: false, detail: "The seal names a different algorithm than the key." };
  }
  const thumbprint = await keyThumbprint(body.key.public_key_jwk);
  if (thumbprint !== body.key.key_id) {
    return { ok: false, detail: `The key_id does not match the public key. Expected ${thumbprint.slice(0, 12)}….` };
  }
  const good = await verifyText(body.key.public_key_jwk, signature.algorithm, signature.value, passportSigningInput(passport));
  if (!good) {
    return { ok: false, detail: "The passport was changed after it was sealed, or it was sealed with another key." };
  }
  return { ok: true, detail: "The passport's own wax seal checks out against its public key." };
}

/**
 * Seal a message as an agent. Returns the signed envelope; `encodeToken(envelope)`
 * turns it into the one-line text that visitors share.
 *
 * :param options: passport, privateKey, message, sentAt?, passportUrl?
 */
export async function createEnvelope(options) {
  const { passport, privateKey } = options;
  const body = passport.passport;
  const algorithm = body.key.algorithm;
  const message = String(options.message || "");
  if (!message.trim()) {
    throw new Error("Write a message to seal.");
  }
  const envelope = {
    v: 1,
    kind: ENVELOPE_KIND,
    passport_id: body.id,
    key_id: body.key.key_id,
    passport_url: options.passportUrl || `passports/${body.id}.json`,
    sent_at: options.sentAt || new Date().toISOString(),
    message,
  };
  const value = await signText(privateKey, algorithm, envelopeSigningInput(envelope));
  envelope.signature = { algorithm, value };
  return envelope;
}

/** Turn a signed envelope into the one-line shareable token. */
export function encodeToken(envelope) {
  return `${TOKEN_PREFIX}${toB64url(utf8(canonicalize(envelope)))}`;
}

/** Read a token, a link that holds one, or the JSON of an envelope. */
export function decodeToken(input) {
  if (input && typeof input === "object" && !Array.isArray(input)) {
    return decodeEnvelopeObject(input);
  }
  let text = String(input || "").trim();
  if (!text) {
    return { ok: false, error: "Paste a signed message token or a verification link." };
  }
  // A link may carry the token after #verify= or ?msg=.
  const hash = text.match(/#verify=([^&\s]+)/);
  const query = text.match(/[?&]msg=([^&\s#]+)/);
  if (hash) {
    text = decodeURIComponent(hash[1]);
  } else if (query) {
    text = decodeURIComponent(query[1]);
  } else if (/\s/.test(text) && text.includes(TOKEN_PREFIX)) {
    // A token pasted inside surrounding text.
    const found = text.match(/ap1\.[A-Za-z0-9_-]+/);
    if (found) text = found[0];
  }
  if (text.startsWith(TOKEN_PREFIX)) {
    try {
      const json = utf8ToString(fromB64url(text.slice(TOKEN_PREFIX.length)));
      return decodeEnvelopeObject(JSON.parse(json));
    } catch {
      return { ok: false, error: "The token is damaged: it is not valid ap1 base64url data." };
    }
  }
  if (text.startsWith("{")) {
    try {
      return decodeEnvelopeObject(JSON.parse(text));
    } catch {
      return { ok: false, error: "The text starts with { but is not valid JSON." };
    }
  }
  return { ok: false, error: "This is not an Agent Passport token (it must start with ap1.) or a link that holds one." };
}

function utf8ToString(bytes) {
  return new TextDecoder().decode(bytes);
}

function decodeEnvelopeObject(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return { ok: false, error: "The envelope is not a JSON object." };
  }
  const missing = ["v", "kind", "passport_id", "key_id", "message", "sent_at", "signature"].filter((key) => value[key] === undefined);
  if (missing.length) {
    return { ok: false, error: `The envelope is missing: ${missing.join(", ")}.` };
  }
  if (value.kind !== ENVELOPE_KIND || value.v !== 1) {
    return { ok: false, error: "Unknown envelope kind or version." };
  }
  if (!value.signature || typeof value.signature.value !== "string" || !value.signature.algorithm) {
    return { ok: false, error: "The envelope has no seal (signature)." };
  }
  return { ok: true, envelope: value };
}

/** Sign a directory-style document (directory index or revocation list) without its signature. */
export async function signDocument(document, privateKey, algorithm, createdAt) {
  const copy = JSON.parse(JSON.stringify(document));
  delete copy.signature;
  const value = await signText(privateKey, algorithm, canonicalize(copy));
  copy.signature = { algorithm, created_at: createdAt, value };
  return copy;
}

/** Check the signature on the trust directory. Returns {ok, detail}. */
export async function verifyDirectorySignature(directory) {
  if (!directory || typeof directory !== "object" || !directory.directory_key || !directory.signature) {
    return { ok: false, detail: "The directory is not signed." };
  }
  const key = directory.directory_key;
  const thumb = await keyThumbprint(key.public_key_jwk);
  if (thumb !== key.key_id) {
    return { ok: false, detail: "The directory key_id does not match its public key." };
  }
  const copy = JSON.parse(JSON.stringify(directory));
  delete copy.signature;
  const good = await verifyText(key.public_key_jwk, directory.signature.algorithm, directory.signature.value, canonicalize(copy));
  return good
    ? { ok: true, detail: "The directory index is signed by the directory key." }
    : { ok: false, detail: "The directory index signature does not check out." };
}

/** Check the signature on a revocation list with the directory key. */
export async function verifyRevocationListSignature(list, directory) {
  if (!list || typeof list !== "object") {
    return { ok: false, detail: "No revocation list was found." };
  }
  if (!list.signature || !directory?.directory_key) {
    return { ok: true, detail: "The revocation list has no signature; entries are read as plain data." };
  }
  const key = directory.directory_key;
  const copy = JSON.parse(JSON.stringify(list));
  delete copy.signature;
  const good = await verifyText(key.public_key_jwk, list.signature.algorithm, list.signature.value, canonicalize(copy));
  return good
    ? { ok: true, detail: "The revocation list is signed by the directory key." }
    : { ok: false, detail: "The revocation list signature does not check out. Its entries are ignored." };
}

function resolveUrl(url, base) {
  if (!url) return null;
  try {
    return new URL(url, base).href;
  } catch {
    return null;
  }
}

function check(id, label, ok, detail) {
  return { id, label, ok, detail };
}

/**
 * Verify a signed message in full.
 *
 * :param input: Token text, verification link, envelope object or JSON string.
 * :param deps: {
 *     loadPassport: async (url) => {ok, passport?, url?, error?},
 *     directory?: parsed passports/index.json,
 *     revocations?: parsed passports/revocations.json (entries checked only if the
 *       signature is valid when a directory key is present),
 *     localRevocations?: [{passport_id, key_id, revoked_at, reason}],
 *     siteBase?: URL string used to resolve relative passport links,
 *     passportUrl?: override: check against this passport URL instead of the directory,
 *     now?: Date or ISO string (tests pin the clock),
 *   }
 * :return: {status, verdict: {label, headline, tone}, summary, checks, envelope?,
 *           passport?, passport_url?, directory_entry?}
 */
export async function verifySignedMessage(input, deps = {}) {
  const now = deps.now ? new Date(deps.now) : new Date();
  const siteBase = deps.siteBase || (typeof location !== "undefined" ? location.href : "http://localhost/");
  const checks = [];
  const decoded = decodeToken(input);
  if (!decoded.ok) {
    checks.push(check("message_format", "Message format", false, decoded.error));
    return {
      status: "malformed",
      verdict: STATUS.malformed,
      summary: `This cannot be checked: ${decoded.error}`,
      checks,
    };
  }
  const envelope = decoded.envelope;
  checks.push(check("message_format", "Message format", true, "The text reads as a version 1 signed-message envelope."));

  const entries = Array.isArray(deps.directory?.entries) ? deps.directory.entries : [];
  const directoryEntry = entries.find((entry) => entry.id === envelope.passport_id) || null;

  // Which passport does this message claim to come from? The trust directory is
  // authoritative for identities it lists; otherwise the link inside the message.
  let url = null;
  if (deps.passportUrl) {
    url = resolveUrl(deps.passportUrl, siteBase);
  } else if (directoryEntry) {
    url = resolveUrl(directoryEntry.url, siteBase);
  } else if (envelope.passport_url) {
    url = resolveUrl(envelope.passport_url, siteBase);
  }
  let loaded = { ok: false, error: "No passport URL was found for this message." };
  if (deps.preloadedPassport) {
    // A passport the visitor pasted by hand, for an agent hosted on another site.
    loaded = { ok: true, passport: deps.preloadedPassport, url: url || deps.passportUrl || "(pasted passport)" };
    if (!url) url = loaded.url;
  } else if (url && typeof deps.loadPassport === "function") {
    try {
      loaded = await deps.loadPassport(url);
    } catch (error) {
      loaded = { ok: false, error: `Could not fetch the passport: ${error.message}` };
    }
  }
  if (!loaded.ok || !loaded.passport) {
    checks.push(check("passport_loaded", "Passport fetched", false, loaded.error || `Could not fetch a passport from ${url || "the link"}.`));
    return {
      status: "unknown_identity",
      verdict: STATUS.unknown_identity,
      summary: `The sender claims to be "${envelope.passport_id}", but no passport could be loaded from ${url || "the link in the message"}. Do not trust this message.`,
      checks,
      envelope,
    };
  }
  const passport = loaded.passport;
  const shapeErrors = validateShape(passport);
  if (shapeErrors.length) {
    checks.push(check("passport_loaded", "Passport fetched", false, `The passport loaded from ${url}, but it is not valid: ${shapeErrors[0]}`));
    return {
      status: "unknown_identity",
      verdict: STATUS.unknown_identity,
      summary: `A file was found at ${url}, but it is not a valid passport. Do not trust this message.`,
      checks,
      envelope,
    };
  }
  checks.push(check("passport_loaded", "Passport fetched", true, `Loaded the passport for ${passport.passport.name} from ${url}.`));

  // 1. Is this the identity the trust directory lists?
  let identityOk = true;
  let identityDetail;
  if (directoryEntry) {
    const sameKey = directoryEntry.key_id === passport.passport.key.key_id;
    const sameUrl = resolveUrl(directoryEntry.url, siteBase) === url;
    identityOk = sameKey && sameUrl && directoryEntry.id === passport.passport.id;
    if (identityOk) {
      identityDetail = `The directory lists "${directoryEntry.id}" with this passport and key (key ${passport.passport.key.key_id.slice(0, 8)}…).`;
    } else if (!sameKey) {
      identityDetail = `The directory lists "${directoryEntry.id}" with key ${String(directoryEntry.key_id).slice(0, 8)}…, but the passport found at ${url} holds a different key (${passport.passport.key.key_id.slice(0, 8)}…). Someone made a copy of this identity.`;
    } else {
      identityDetail = `The directory lists "${directoryEntry.id}" at another address (${directoryEntry.url}). The file at ${url} is not the registered passport.`;
    }
  } else {
    identityDetail = `"${envelope.passport_id}" is not in this site's directory, so the passport URL inside the message is the only source for its key: ${url}.`;
  }
  checks.push(check("registered_identity", "Registered identity", identityOk, identityDetail));

  // 2. Is the passport file itself intact?
  const seal = await verifyPassportSeal(passport);
  checks.push(check("passport_seal", "Passport wax seal", seal.ok, seal.detail));

  // 3. Does the envelope name this passport and key?
  const keyBound = envelope.passport_id === passport.passport.id
    && envelope.key_id === passport.passport.key.key_id
    && identityOk;
  let bindingDetail;
  if (keyBound) {
    bindingDetail = `The message names passport "${envelope.passport_id}" and its registered key (${envelope.key_id.slice(0, 8)}…).`;
  } else if (envelope.passport_id !== passport.passport.id) {
    bindingDetail = `The message says it is from "${envelope.passport_id}", but the loaded passport belongs to "${passport.passport.id}".`;
  } else {
    const claimedUrl = resolveUrl(envelope.passport_url, siteBase);
    const elsewhere = claimedUrl && claimedUrl !== url
      ? ` The message points to a different passport file (${envelope.passport_url}) that is not the registered one.`
      : "";
    bindingDetail = `The message was sealed with key ${String(envelope.key_id).slice(0, 8)}…, but the registered passport for "${envelope.passport_id}" holds key ${passport.passport.key.key_id.slice(0, 8)}….${elsewhere}`;
  }
  checks.push(check("key_binding", "Key on the seal matches the passport", keyBound, bindingDetail));

  // 4. Does the reply's own seal check out under the registered key?
  let replyOk = false;
  let replyDetail;
  if (!keyBound) {
    replyDetail = "Not checked as the registered agent, because the message is not bound to the registered passport and key.";
  } else if (seal.ok) {
    replyOk = await verifyText(
      passport.passport.key.public_key_jwk,
      envelope.signature.algorithm,
      envelope.signature.value,
      envelopeSigningInput(envelope),
    );
    replyDetail = replyOk
      ? "The reply's seal matches the message text and the registered public key. Not one character was changed."
      : "The seal does not match this message text. The message or the seal was changed after it was signed.";
  } else {
    replyDetail = "Not counted as valid, because the passport file itself is not intact.";
  }
  checks.push(check("reply_seal", "Reply wax seal", replyOk, replyDetail));

  // 5. Revocation: shipped directory list plus this browser's local revocations.
  let validList = true;
  let listDetail = "";
  if (Array.isArray(deps.revocations?.entries)) {
    if (deps.directory?.directory_key && deps.revocations.signature) {
      const listCheck = await verifyRevocationListSignature(deps.revocations, deps.directory);
      validList = listCheck.ok;
      listDetail = listCheck.detail;
    } else {
      listDetail = "The revocation list is read as plain data.";
    }
  }
  const revEntries = validList && Array.isArray(deps.revocations?.entries) ? deps.revocations.entries : [];
  const localEntries = Array.isArray(deps.localRevocations) ? deps.localRevocations : [];
  const allRevocations = [...revEntries, ...localEntries];
  const hit = allRevocations.find((entry) => entry.passport_id === envelope.passport_id
    && (!entry.key_id || entry.key_id === passport.passport.key.key_id));
  const revoked = Boolean(hit);
  const revocationDetail = !validList
    ? `${listDetail} Entries were not used.`
    : revoked
      ? `Revoked on ${hit.revoked_at}: ${hit.reason || "no reason was given."}`
      : `Not on the revocation list (${allRevocations.length} entr${allRevocations.length === 1 ? "y" : "ies"} checked).`;
  checks.push(check("revocation", "Revocation list", !revoked && validList, revocationDetail));

  // 6. Validity dates and a sane sent time.
  const expires = Date.parse(passport.passport.expires_at);
  const issued = Date.parse(passport.passport.issued_at);
  const sentAt = Date.parse(envelope.sent_at);
  const futureSkew = 5 * 60 * 1000;
  let validityOk = true;
  let validityDetail;
  if (Number.isNaN(sentAt)) {
    validityOk = false;
    validityDetail = "The message has no readable sent time.";
  } else if (now.getTime() > expires) {
    validityOk = false;
    validityDetail = `The passport expired on ${passport.passport.expires_at}.`;
  } else if (now.getTime() < issued) {
    validityOk = false;
    validityDetail = `The passport is not valid until ${passport.passport.issued_at}.`;
  } else if (sentAt > now.getTime() + futureSkew) {
    validityOk = false;
    validityDetail = `The message is dated in the future (${envelope.sent_at}).`;
  } else {
    validityDetail = `The passport is valid from ${passport.passport.issued_at.slice(0, 10)} to ${passport.passport.expires_at.slice(0, 10)}, and today falls inside that window.`;
  }
  checks.push(check("validity", "Validity dates", validityOk, validityDetail));

  // Settle the status. Order matters: a bad seal outranks a cancelled passport.
  let status;
  if (!seal.ok) {
    status = "tampered";
  } else if (!keyBound) {
    status = "wrong_key";
  } else if (!replyOk) {
    status = "tampered";
  } else if (!validList) {
    status = "tampered";
  } else if (revoked) {
    status = "revoked";
  } else if (!validityOk) {
    status = "expired";
  } else {
    status = "valid";
  }

  const name = passport.passport.name;
  let summary;
  switch (status) {
    case "valid":
      summary = `This message was really sealed by ${name} (${passport.passport.id}), owned by ${passport.passport.owner.name}. The message was not changed, the passport is active and not revoked.`;
      break;
    case "wrong_key":
      summary = `STOP. This message claims to come from ${name}, but it was not sealed with the registered key for "${envelope.passport_id}". Someone is impersonating this agent.`;
      break;
    case "tampered":
      summary = `STOP. This message does not match its seal${seal.ok ? "" : " or the passport file was changed after sealing"}. Either the text was edited after signing or the passport is not the one that was published.`;
      break;
    case "revoked":
      summary = `This message has a good seal, but the passport for ${name} was revoked: ${hit.reason || "no reason given"}. Do not trust replies from this agent.`;
      break;
    case "expired":
      summary = `The seal is genuine, but the passport is not valid today: ${validityDetail}`;
      break;
    default:
      summary = STATUS[status]?.headline || "This message could not be verified.";
  }

  return {
    status,
    verdict: STATUS[status],
    summary,
    checks,
    envelope,
    passport,
    passport_url: url,
    directory_entry: directoryEntry,
  };
}

/**
 * Score one passport for the trust directory. Every point and deduction has a reason
 * the page can show, so a person can disagree with the ranking.
 *
 * :param passport: Parsed passport document.
 * :param ctx: {directory?, revocations?, localRevocations?, now?, sealOk?}
 * :return: {score, grade, reasons: [{ok, points, text}], flags: [strings], disqualified}
 */
export async function trustScore(passport, ctx = {}) {
  const now = ctx.now ? new Date(ctx.now) : new Date();
  const reasons = [];
  const flags = [];
  let score = 0;
  const body = passport?.passport;
  if (!body) {
    return { score: 0, grade: "Do not trust", reasons: [check("shape", "Passport shape", false, "This is not a passport.")], flags: ["Not a passport"], disqualified: true };
  }
  const add = (ok, points, text) => {
    if (ok) score += points;
    reasons.push({ ok, points: ok ? points : 0, text });
  };

  const shapeErrors = validateShape(passport);
  if (shapeErrors.length) {
    flags.push(shapeErrors[0]);
  }

  const seal = ctx.sealOk !== undefined ? { ok: ctx.sealOk } : await verifyPassportSeal(passport);
  add(seal.ok, 25, seal.ok ? "Its own wax seal checks out." : "Its wax seal does not check out, so nothing else here can be trusted.");

  const entries = Array.isArray(ctx.directory?.entries) ? ctx.directory.entries : [];
  const entry = entries.find((item) => item.id === body.id);
  const registered = Boolean(entry && entry.key_id === body.key?.key_id);
  add(registered, 20, registered
    ? `Listed in the trust directory with the same key (${String(entry.key_id).slice(0, 8)}…).`
    : entry
      ? `Claims the listed id "${body.id}" but with a different key. This is an impersonation flag.`
      : "Not listed in this site's trust directory.");

  const expires = Date.parse(body.expires_at || "");
  const issued = Date.parse(body.issued_at || "");
  const timeOk = !Number.isNaN(expires) && !Number.isNaN(issued) && now.getTime() <= expires && now.getTime() >= issued;
  add(timeOk, 15, timeOk
    ? `Inside its validity dates (${body.issued_at.slice(0, 10)} to ${body.expires_at.slice(0, 10)}).`
    : `Outside its validity dates (${(body.issued_at || "?").slice(0, 10)} to ${(body.expires_at || "?").slice(0, 10)}).`);

  const revEntries = Array.isArray(ctx.revocations?.entries) ? ctx.revocations.entries : [];
  const localEntries = Array.isArray(ctx.localRevocations) ? ctx.localRevocations : [];
  const revoked = [...revEntries, ...localEntries].some((item) => item.passport_id === body.id && (!item.key_id || item.key_id === body.key?.key_id));
  add(!revoked, 15, revoked ? "On the revocation list. Do not trust this agent." : "Not on the revocation list.");

  const limits = Array.isArray(body.limits) ? body.limits.filter((line) => String(line).trim()) : [];
  add(limits.length > 0, 10, limits.length
    ? `Declares ${limits.length} limit${limits.length === 1 ? "" : "s"} on what it must never do.`
    : "Declares no limits on what it must never do.");

  const policy = body.contact_policy;
  const contactPoints = policy?.who === "listed" ? 5 : policy?.who === "anyone" ? 3 : 0;
  add(policy?.who === "listed" || policy?.who === "anyone", contactPoints, policy?.who === "listed"
    ? "Contact is limited to a named list of agents."
    : policy?.who === "anyone"
      ? "Anyone may contact this agent (open contact rule)."
      : "No contact rule was declared.");

  const caps = Array.isArray(body.capabilities) ? body.capabilities : [];
  const irreversibleCaps = caps.filter((cap) => cap.effect === "irreversible");
  const writeCaps = caps.filter((cap) => cap.effect === "write");
  const capPoints = caps.length === 0 ? 0 : irreversibleCaps.length ? 2 : writeCaps.length ? 6 : 10;
  const capText = caps.length === 0
    ? "Declares no capabilities."
    : irreversibleCaps.length
      ? `Declares ${irreversibleCaps.length} capability that cannot be undone (${irreversibleCaps.map((c) => c.name).join(", ")}).`
      : writeCaps.length
        ? `Declares ${writeCaps.length} capability that can change things (${writeCaps.map((c) => c.name).join(", ")}); none are irreversible.`
        : `All ${caps.length} declared capabilities are read-only.`;
  add(caps.length > 0, capPoints, capText);

  const algPoints = body.key?.algorithm === "Ed25519" ? 5 : body.key?.algorithm === "ECDSA-P256" ? 3 : 0;
  add(algPoints > 0, algPoints, body.key?.algorithm === "Ed25519"
    ? "Uses Ed25519 keys (small, fast, modern signatures)."
    : body.key?.algorithm === "ECDSA-P256"
      ? "Uses ECDSA P-256 keys (widely supported)."
      : "Unknown key algorithm.");

  let thumbOk = false;
  if (body.key?.public_key_jwk) {
    try {
      thumbOk = (await keyThumbprint(body.key.public_key_jwk)) === body.key.key_id;
    } catch {
      thumbOk = false;
    }
  }
  add(thumbOk, 5, thumbOk ? "The key_id is the real fingerprint of the public key." : "The key_id does not match the public key.");

  if (revoked) flags.push("Revoked passport");
  if (!seal.ok) flags.push("Bad wax seal");
  if (entry && !registered) flags.push("Identity conflict with the trust directory");
  if (!timeOk) flags.push("Expired or not yet valid");
  if (irreversibleCaps.length) flags.push(`Irreversible capabilities: ${irreversibleCaps.map((c) => c.name).join(", ")}`);
  if (!registered && !entry) flags.push("Not in the trust directory");

  // Unsafe passports get a hard cap, so a pretty score never hides a bad passport.
  let natural = score;
  const cap = !seal.ok || revoked || (entry && !registered) ? 15 : !timeOk ? 60 : 100;
  score = Math.min(natural, cap);
  const grade = score >= 85 ? "High trust" : score >= 65 ? "Good" : score >= 40 ? "Use caution" : "Do not trust";
  return { score, grade, reasons, flags, disqualified: !seal.ok || revoked, max: 100 };
}

/** Rank several passports from most to least trusted. Ties keep id order. */
export async function rankTrust(passports, ctx = {}) {
  const scored = [];
  for (const item of passports) {
    // Accept passport documents, or {passport: document} wrappers from the directory.
    const passport = item && item.metadata && item.tools
      ? item
      : item?.passport?.metadata && item?.passport?.tools
        ? item.passport
        : item;
    const result = await trustScore(passport, ctx);
    scored.push({
      id: passport.passport?.id || "unknown",
      name: passport.passport?.name || "Unknown",
      owner: passport.passport?.owner?.name || "",
      passport,
      ...result,
    });
  }
  scored.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id));
  scored.forEach((entry, index) => {
    entry.rank = index + 1;
  });
  return scored;
}

export { generateKeyPair, importPrivateKey };
