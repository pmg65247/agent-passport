// Cross-site passport fetching, with a consent card and first-use key pinning.
//
// The main verifier loads passports from this site only, so a message can never make
// the page contact an arbitrary origin. This module adds the missing half: a visitor
// may explicitly allow ONE fetch of ONE passport URL on another site. Before anything
// is requested, the consent card says exactly what will be fetched, from which origin,
// and what leaves the browser (only that GET request; no cookies, no keyring, no pins).
//
// Key pinning on first use (TOFU): the first time a visitor verifies an agent from
// another site, that agent's key id is remembered in this browser. If a later visit
// sees a different key under the same passport id on the same origin, the page shows a
// visible warning instead of silently trusting the new key. The pin is only accepted
// after the passport's own wax seal checks out.

import { shortKeyId } from "./crypto.js";
import { validateShape, verifyPassportSeal, verifySignedMessage } from "./passport.js";

const PIN_PREFIX = "agent-passport:pin:";

/** True for https URLs and for http on localhost/127.0.0.1 (local development). */
export function isFetchableUrl(url) {
  try {
    const parsed = new URL(url);
    if (parsed.protocol === "https:") return true;
    return parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  } catch {
    return false;
  }
}

/** Exactly what the consent card shows before a cross-site fetch. */
export function consentText(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, error: "That is not a readable passport URL." };
  }
  if (!isFetchableUrl(url)) {
    return {
      ok: false,
      error: parsed.protocol === "http:"
        ? "Only https URLs can be fetched from another site (http is allowed only on localhost)."
        : "Only http(s) passport URLs can be fetched.",
    };
  }
  return {
    ok: true,
    origin: parsed.origin,
    url: parsed.href,
    title: `Fetch a passport from ${parsed.origin}?`,
    lines: [
      `This page will send one GET request to ${parsed.origin} (${parsed.pathname}).`,
      "That site will see this browser's IP address and that the request came from this page (an Origin header). Nothing else is sent: no cookies, no keyring, no saved pins.",
      "The file that comes back is treated as untrusted data. It is only used if its own wax seal checks out.",
      "The passport's key id will be pinned in this browser the first time, so a later key change raises a warning.",
    ],
    allow: "Fetch this one passport",
    deny: "Do not fetch",
  };
}

/** Pins live in localStorage (or any storage-like object); one per origin + passport id. */
export class PinStore {
  constructor(storage) {
    this.storage = storage || (typeof localStorage !== "undefined" ? localStorage : null);
  }

  static key(origin, passportId) {
    return `${PIN_PREFIX}${origin}|${passportId}`;
  }

  /** @return {{key_id, origin, passport_id, first_seen, last_seen, seen_count}|null} */
  get(origin, passportId) {
    if (!this.storage || !passportId) return null;
    try {
      const raw = this.storage.getItem(PinStore.key(origin, passportId));
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  }

  /**
   * Compare a passport's key with the stored pin and update the pin.
   * :return: {status: "new"|"same"|"changed", previous_key_id?, first_seen}
   */
  observe(origin, passportId, keyId, nowIso) {
    const current = this.get(origin, passportId);
    if (!current) {
      const record = { origin, passport_id: passportId, key_id: keyId, first_seen: nowIso, last_seen: nowIso, seen_count: 1 };
      this.write(PinStore.key(origin, passportId), record);
      return { status: "new", previous_key_id: null, first_seen: nowIso };
    }
    if (current.key_id === keyId) {
      current.last_seen = nowIso;
      current.seen_count = (current.seen_count || 1) + 1;
      this.write(PinStore.key(origin, passportId), current);
      return { status: "same", previous_key_id: keyId, first_seen: current.first_seen };
    }
    // Key changed: keep the old pin and report the change. The visitor decides.
    return { status: "changed", previous_key_id: current.key_id, first_seen: current.first_seen, now_key_id: keyId };
  }

  /** Replace the pin after the visitor explicitly accepts the new key. */
  accept(origin, passportId, keyId, nowIso) {
    const current = this.get(origin, passportId);
    this.write(PinStore.key(origin, passportId), {
      origin,
      passport_id: passportId,
      key_id: keyId,
      first_seen: current?.first_seen || nowIso,
      last_seen: nowIso,
      seen_count: (current?.seen_count || 0) + 1,
      rotated_pin_at: current && current.key_id !== keyId ? nowIso : undefined,
      previous_key_id: current && current.key_id !== keyId ? current.key_id : undefined,
    });
  }

  write(key, value) {
    try {
      this.storage.setItem(key, JSON.stringify(value));
    } catch {
      // Storage may be full or blocked; the fetch still works without a pin.
    }
  }

  list() {
    if (!this.storage) return [];
    const pins = [];
    try {
      for (let i = 0; i < this.storage.length; i += 1) {
        const name = this.storage.key(i);
        if (name && name.startsWith(PIN_PREFIX)) {
          try {
            pins.push(JSON.parse(this.storage.getItem(name)));
          } catch {
            // Ignore a damaged pin.
          }
        }
      }
    } catch {
      return [];
    }
    return pins;
  }
}

/**
 * Fetch one passport from another site, after consent, and check its own seal.
 *
 * :param url: the passport URL (https, or http on localhost)
 * :param options: {confirm: async (consent) => boolean, fetchImpl, pins: PinStore, now?: Date}
 * :return: {ok, cancelled?, error?, passport?, url?, origin?, seal?, pin?, key_changed?}
 */
export async function fetchExternalPassport(url, options = {}) {
  const consent = consentText(url);
  if (!consent.ok) return { ok: false, error: consent.error };
  const confirm = options.confirm;
  if (typeof confirm !== "function") {
    return { ok: false, error: "A cross-site fetch needs the visitor's consent first." };
  }
  const allowed = await confirm(consent);
  if (!allowed) return { ok: false, cancelled: true, error: "The visitor declined the fetch. Nothing was requested." };

  const fetchImpl = options.fetchImpl || fetch;
  let response;
  try {
    response = await fetchImpl(consent.url, {
      method: "GET",
      mode: "cors",
      credentials: "omit",
      cache: "no-store",
      headers: { Accept: "application/json" },
    });
  } catch (error) {
    return { ok: false, error: `The fetch failed: ${error.message}. The other site may be offline or may not allow cross-origin reads.` };
  }
  if (!response.ok) {
    return { ok: false, error: `${consent.origin} answered HTTP ${response.status}.` };
  }
  let passport;
  try {
    passport = await response.json();
  } catch (error) {
    return { ok: false, error: `The file is not JSON: ${error.message}` };
  }
  const shape = validateShape(passport);
  if (shape.length) {
    return { ok: false, error: `The file is not a valid passport: ${shape[0]}` };
  }
  const seal = await verifyPassportSeal(passport);
  const body = passport.passport;
  const nowIso = (options.now ? new Date(options.now) : new Date()).toISOString();
  const pins = options.pins;
  let pin = null;
  if (seal.ok && pins) {
    pin = pins.observe(consent.origin, body.id, body.key.key_id, nowIso);
  }
  return {
    ok: true,
    passport,
    url: consent.url,
    origin: consent.origin,
    seal,
    pin,
    key_changed: pin?.status === "changed",
    key_changed_text: pin?.status === "changed"
      ? `KEY CHANGED: ${body.name} (${body.id}) on ${consent.origin} used key ${shortKeyId(pin.previous_key_id)} before and now presents key ${shortKeyId(body.key.key_id)}. Only accept this if the owner told you they rotated their key.`
      : null,
  };
}

/**
 * Full cross-site check: consent, fetch, pin, then verify a signed reply against the
 * fetched passport. The reply's own passport_url is ignored; the visitor's URL is used.
 *
 * deps: {confirm, fetchImpl, pins, now?, siteBase?, localRevocations?}
 * :return: {ok, cancelled?, error?, consent?, passport?, pin?, key_changed?, result?}
 */
export async function verifyExternalReply(input, passportUrl, deps = {}) {
  const fetched = await fetchExternalPassport(passportUrl, deps);
  if (!fetched.ok) return fetched;
  const result = await verifySignedMessage(input, {
    directory: undefined,
    revocations: undefined,
    localRevocations: Array.isArray(deps.localRevocations) ? deps.localRevocations : [],
    siteBase: deps.siteBase,
    now: deps.now,
    passportUrl: fetched.url,
    preloadedPassport: fetched.passport,
  });
  // The directory is not involved, so "registered identity" only says where the key
  // came from. Make that explicit for cross-site checks.
  const checks = result.checks.map((item) => (item.id === "registered_identity"
    ? { ...item, ok: fetched.seal.ok, label: "Passport from another site", detail: `${item.detail} It was fetched from ${fetched.origin} with the visitor's consent.` }
    : item));
  let status = result.status;
  let summary = result.summary;
  let verdict = result.verdict;
  if (!fetched.seal.ok && status === "valid") {
    status = "tampered";
    verdict = { label: "TAMPERED", headline: "The fetched passport is not intact", tone: "bad" };
    summary = "The passport fetched from the other site failed its own wax seal check. Do not trust this reply.";
  }
  return {
    ok: true,
    consent: consentText(fetched.url),
    passport: fetched.passport,
    seal: fetched.seal,
    pin: fetched.pin,
    key_changed: fetched.key_changed,
    key_changed_text: fetched.key_changed_text,
    origin: fetched.origin,
    url: fetched.url,
    result: { ...result, status, summary, verdict, checks },
  };
}
