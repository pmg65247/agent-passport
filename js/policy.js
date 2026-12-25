// Per-visitor trust policies and time decay.
//
// The base trust score (js/passport.js) says how solid a passport is. A policy says
// what THIS visitor is willing to accept, and how much age should count. Policies run
// on top of the base score, so the reasons always show both numbers.
//
//   balanced        - the base score, with mild time decay and endorsement bonus
//   strict          - no write or irreversible capabilities, nothing older than 180 days
//   listed-contacts - only agents with a listed contact rule
//   read-only       - no capability that changes anything
//   fresh-only      - nothing issued more than 90 days ago
//
// Time decay: 2 points per full 60 days since issued_at, at most 10 points.
// Endorsement bonus: +3 per verified endorsement (from a passport with a valid seal),
// at most +6. A blocked passport is capped at 25 so it never looks safe.

import { endorsementsFor } from "./chain.js";

export const POLICIES = {
  balanced: {
    id: "balanced",
    label: "Balanced (default)",
    description: "Base score, mild time decay, endorsement bonus.",
    requireListedContact: false,
    allowWrite: true,
    allowIrreversible: true,
    maxAgeDays: null,
    decay: true,
    endorsements: true,
  },
  strict: {
    id: "strict",
    label: "Strict safety",
    description: "Read-only capabilities only, issued within 180 days.",
    requireListedContact: false,
    allowWrite: false,
    allowIrreversible: false,
    maxAgeDays: 180,
    decay: true,
    endorsements: true,
  },
  "listed-contacts": {
    id: "listed-contacts",
    label: "Trusted contacts only",
    description: "Only agents that accept contact from a listed set of agent ids.",
    requireListedContact: true,
    allowWrite: true,
    allowIrreversible: true,
    maxAgeDays: null,
    decay: true,
    endorsements: true,
  },
  "read-only": {
    id: "read-only",
    label: "Read-only agents",
    description: "No capability that can change something or cannot be undone.",
    requireListedContact: false,
    allowWrite: false,
    allowIrreversible: false,
    maxAgeDays: null,
    decay: true,
    endorsements: true,
  },
  "fresh-only": {
    id: "fresh-only",
    label: "Fresh passports",
    description: "Issued within the last 90 days.",
    requireListedContact: false,
    allowWrite: true,
    allowIrreversible: true,
    maxAgeDays: 90,
    decay: true,
    endorsements: true,
  },
};

const DAY = 86_400_000;

/** The policy object for an id (unknown ids fall back to balanced). */
export function getPolicy(name) {
  return POLICIES[name] || POLICIES.balanced;
}

export function ageInDays(passport, now) {
  const issued = Date.parse(passport?.passport?.issued_at || "");
  if (Number.isNaN(issued)) return null;
  return Math.max(0, Math.floor((now.getTime() - issued) / DAY));
}

/**
 * Apply a policy to one passport that rankTrust already scored.
 *
 * :param scored: entry from rankTrust ({score, grade, reasons, flags, passport,...})
 * :param policyName: id from POLICIES
 * :param options: {now?, endorsements?, endorsementDeps?}
 * :return: {score, grade, policy, base_score, decay, endorsement_bonus, blocked,
 *           blocked_reasons, adjustments: [{points, text}], flags}
 */
export async function applyPolicy(scored, policyName, options = {}) {
  const policy = getPolicy(policyName);
  const now = options.now ? new Date(options.now) : new Date();
  const passport = scored.passport;
  const body = passport?.passport || {};
  const base = Number.isFinite(options.baseScore) ? options.baseScore : scored.score;
  const adjustments = [];
  const blockedReasons = [];
  let score = base;
  let decay = 0;
  let bonus = 0;

  const days = ageInDays(passport, now);
  if (policy.decay && days !== null) {
    decay = Math.min(10, Math.floor(days / 60) * 2);
    if (decay > 0) {
      score -= decay;
      adjustments.push({ points: -decay, text: `Time decay: the passport was issued ${days} days ago (−2 per 60 days, at most −10).` });
    }
  }

  const endorsements = [];
  if (policy.endorsements && options.endorsements) {
    let valid = [];
    try {
      const deps = { now, ...(options.endorsementDeps || {}) };
      const checks = await endorsementsFor(passport, options.endorsements, deps);
      valid = checks.filter((item) => item.ok);
    } catch {
      valid = [];
    }
    for (const item of valid) {
      endorsements.push({
        from: item.endorser.passport.id,
        from_name: item.endorser.passport.name,
        statement: item.endorsement.statement,
        detail: item.detail,
      });
    }
    bonus = Math.min(6, valid.length * 3);
    if (bonus > 0) {
      score += bonus;
      adjustments.push({ points: bonus, text: `Endorsed by ${valid.length} verified passport${valid.length === 1 ? "" : "s"} (+3 each, at most +6): ${endorsements.map((item) => item.from_name).join(", ")}.` });
      for (const item of endorsements) {
        adjustments.push({ points: 0, text: item.detail, vouch: true });
      }
    }
  }

  const caps = Array.isArray(body.capabilities) ? body.capabilities : [];
  const hasIrreversible = caps.some((cap) => cap.effect === "irreversible");
  const hasWrite = caps.some((cap) => cap.effect === "write" || cap.effect === "irreversible");
  if (policy.requireListedContact && body.contact_policy?.who !== "listed") {
    blockedReasons.push("Your policy needs a listed contact rule, but this agent lets anyone contact it.");
  }
  if (!policy.allowIrreversible && hasIrreversible) {
    blockedReasons.push("Your policy allows no irreversible capability, but this passport declares one.");
  }
  if (!policy.allowWrite && hasWrite) {
    blockedReasons.push("Your policy allows read-only agents only, but this passport can change things.");
  }
  if (policy.maxAgeDays !== null && days !== null && days > policy.maxAgeDays) {
    blockedReasons.push(`Your policy accepts passports issued within ${policy.maxAgeDays} days, but this one is ${days} days old.`);
  }

  score = Math.max(0, Math.min(100, score));
  const blocked = blockedReasons.length > 0;
  if (blocked) {
    if (score > 25) {
      adjustments.push({ points: 25 - score, text: `Capped at 25 because your policy blocks this passport (was ${score}).` });
    }
    score = Math.min(score, 25);
  }
  const grade = blocked
    ? "Blocked by your policy"
    : score >= 85
      ? "High trust"
      : score >= 65
        ? "Good"
        : score >= 40
          ? "Use caution"
          : "Do not trust";
  return {
    policy: policy.id,
    base_score: base,
    score,
    grade,
    decay,
    endorsement_bonus: bonus,
    endorsements,
    blocked,
    blocked_reasons: blockedReasons,
    adjustments,
    flags: scored.flags || [],
  };
}

/** Re-rank a rankTrust() result under a policy. Blocked passports go last. */
export async function rankUnderPolicy(ranked, policyName, options = {}) {
  const out = [];
  for (const entry of ranked) {
    const applied = await applyPolicy(entry, policyName, { ...options, baseScore: entry.score });
    out.push({ ...entry, ...applied, natural_score: entry.score, score: applied.score, grade: applied.grade });
  }
  out.sort((a, b) => Number(a.blocked) - Number(b.blocked) || b.score - a.score || a.id.localeCompare(b.id));
  out.forEach((entry, index) => {
    entry.rank_under_policy = index + 1;
  });
  return out;
}
