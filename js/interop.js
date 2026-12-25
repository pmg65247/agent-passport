// Interop helpers: turn a passport into a one-agent network document that the
// agentic-web runtime (or any compatible host) can load as a peer network.
//
// A passport already carries a spec-shaped agent network block (`metadata` + `tools`
// with the agent name, function description, parameter schema, instructions and its
// capability list). networkFromPassport() returns that block as a standalone,
// data-only network: what a site needs to run the peer's agent, and nothing private.

/** Build a loadable network document from a passport. Does not include the key or seal. */
export function networkFromPassport(passport, { url } = {}) {
  const doc = passport?.passport ? passport : null;
  if (!doc) {
    throw new Error("networkFromPassport needs a passport document.");
  }
  const body = passport.passport;
  const tools = Array.isArray(passport.tools) ? passport.tools : [];
  const first = tools[0] || {};
  return {
    metadata: {
      name: passport.metadata?.name || body.name,
      description: passport.metadata?.description || body.description,
      source_passport: body.id,
      source_passport_url: url || `passports/${body.id}.json`,
      passport_key_id: body.key?.key_id || "",
      schema: "urn:agent-passport:network:1",
      note: "One-agent network derived from an Agent Passport. Public data only. Verify replies against the passport before trusting them.",
    },
    tools: [
      {
        name: first.name || String(body.id).replace(/[^a-z0-9]+/gi, "_").toLowerCase(),
        function: {
          description: first.function?.description || body.description,
          parameters: first.function?.parameters || {
            type: "object",
            properties: { request: { type: "string", description: "The request in plain language." } },
            required: ["request"],
          },
        },
        instructions: first.instructions || `You are ${body.name}. ${body.description} Use only your declared capabilities and never do anything on your limits list.`,
        tools: Array.isArray(first.tools) ? [...first.tools] : (body.capabilities || []).map((cap) => cap.name),
      },
    ],
    passport: {
      id: body.id,
      name: body.name,
      owner: body.owner?.name || "",
      limits: Array.isArray(body.limits) ? [...body.limits] : [],
      contact_policy: body.contact_policy || { who: "anyone" },
      expires_at: body.expires_at || "",
      signed_by: body.key?.key_id || "",
    },
  };
}

/** The names of the tools the MCP server exposes. Kept here so the server and docs agree. */
export const MCP_TOOLS = [
  "lookup_passport",
  "verify_signed_message",
  "rank_trust",
  "prove_revocation",
];
