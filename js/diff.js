// Compare two passport documents and list what changed between them.
//
// Used for "what did the agent change since I last looked?" — e.g. a new capability,
// a limit removed, a new key, a later expiry date. Works on two passports with the
// same id (or any two passports; ids are reported as a change if they differ).

function bodyOf(passport) {
  return passport?.passport || passport || {};
}

function capKey(cap) {
  return `${cap.name}|${cap.effect}|${cap.description}`;
}

/** Compare two passports. Pure data, no crypto. */
export function diffPassports(beforePassport, afterPassport) {
  const a = bodyOf(beforePassport);
  const b = bodyOf(afterPassport);
  const changes = [];
  const add = (field, label, before, after, kind = "changed") => {
    changes.push({ field, label, before, after, kind });
  };

  for (const [field, label] of [["id", "Passport id"], ["name", "Name"], ["owner", "Owner"]]) {
    const before = field === "owner" ? a.owner?.name ?? "" : a[field] ?? "";
    const after = field === "owner" ? b.owner?.name ?? "" : b[field] ?? "";
    if (before !== after) add(field, label, before, after);
  }
  if ((a.description || "") !== (b.description || "")) {
    add("description", "Purpose", a.description || "", b.description || "");
  }

  const keyA = a.key?.key_id || "";
  const keyB = b.key?.key_id || "";
  if (keyA !== keyB) add("key_id", "Signing key", keyA, keyB, "key");
  if ((a.key?.algorithm || "") !== (b.key?.algorithm || "")) {
    add("algorithm", "Key algorithm", a.key?.algorithm || "", b.key?.algorithm || "");
  }

  for (const [field, label] of [["issued_at", "Issued at"], ["expires_at", "Valid until"]]) {
    if ((a[field] || "") !== (b[field] || "")) {
      add(field, label, (a[field] || "").slice(0, 10), (b[field] || "").slice(0, 10), "date");
    }
  }

  const capsA = Array.isArray(a.capabilities) ? a.capabilities : [];
  const capsB = Array.isArray(b.capabilities) ? b.capabilities : [];
  const setA = new Map(capsA.map((cap) => [cap.name, cap]));
  const setB = new Map(capsB.map((cap) => [cap.name, cap]));
  for (const [name, cap] of setB) {
    if (!setA.has(name)) {
      add(`capability:${name}`, "Capability added", "", `${cap.name} (${cap.effect}): ${cap.description}`, "added");
      continue;
    }
    const was = setA.get(name);
    if (capKey(was) !== capKey(cap)) {
      add(`capability:${name}`, "Capability changed", `${was.effect}: ${was.description}`, `${cap.effect}: ${cap.description}`);
    }
  }
  for (const [name, cap] of setA) {
    if (!setB.has(name)) {
      add(`capability:${name}`, "Capability removed", `${cap.name} (${cap.effect}): ${cap.description}`, "", "removed");
    }
  }

  const limitsA = Array.isArray(a.limits) ? a.limits : [];
  const limitsB = Array.isArray(b.limits) ? b.limits : [];
  for (const line of limitsB) {
    if (!limitsA.includes(line)) add("limits", "Limit added", "", line, "added");
  }
  for (const line of limitsA) {
    if (!limitsB.includes(line)) add("limits", "Limit removed", line, "", "removed");
  }

  const policyA = a.contact_policy || {};
  const policyB = b.contact_policy || {};
  const policyText = (policy) => (policy.who === "listed"
    ? `Listed agents only: ${(policy.allowed_agents || []).join(", ") || "(none)"}`
    : policy.who === "anyone" ? "Anyone" : "Not declared");
  if (JSON.stringify(policyA) !== JSON.stringify(policyB)) {
    add("contact_policy", "Contact rule", policyText(policyA), policyText(policyB), "policy");
  }

  const sigA = a.signature?.value || "";
  const sigB = b.signature?.value || "";
  if (sigA !== sigB) {
    add("signature", "Wax seal", sigA ? `${sigA.slice(0, 10)}…` : "(none)", sigB ? `${sigB.slice(0, 10)}…` : "(none)");
  }

  return {
    same: changes.length === 0,
    count: changes.length,
    changes,
    summary: changes.length === 0
      ? "These two passports are identical in every checked field."
      : `${changes.length} difference${changes.length === 1 ? "" : "s"} found.`,
  };
}
