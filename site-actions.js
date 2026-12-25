// Registers this website's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>.
//
// Every action wraps a method on App.page (js/app.js), so the assistant and the manual
// buttons share one set of rules. Private signing keys stay inside js/store.js and are
// never returned to an agent, put in a prompt, or sent anywhere.

import { App } from "./js/app.js";

const DEMO_CASE_IDS = ["aria-valid", "nova-valid", "ledger-valid", "rogue-clone", "orbit-expired", "quiz-revoked"];

/**
 * Describes the site's operations as actions the agents can call.
 */
class SiteActions {
  /** Register every site action with the runtime. */
  static registerActions(actions) {
    actions.register(SiteActions.readStateAction());
    actions.register(SiteActions.lookupPassportAction());
    actions.register(SiteActions.verifyMessageAction());
    actions.register(SiteActions.rankTrustAction());
    actions.register(SiteActions.createPassportAction());
    actions.register(SiteActions.signReplyAction());
    actions.register(SiteActions.revokePassportAction());
  }

  /** Wait until the page's data files have loaded, then hand back the page. */
  static async page() {
    const page = App.page;
    if (!page) {
      throw new Error("The Agent Passport page is not available.");
    }
    await page.ready;
    if (page.loadError) {
      throw new Error(`The page data did not load: ${page.loadError.message}`);
    }
    return page;
  }

  // ------------------------------------------------------------------ reads
  static readStateAction() {
    return {
      name: "get_passport_state",
      description: "Read the trust directory (passport ids, owners, key ids, status), the signed revocation list, the visitor's own passports in this browser, the six demo cases and the signed replies made in this session. Call it before answering about agents, passports or the visitor's keyring, and again in each turn that needs fresh state: the visitor can also use the page.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: async () => {
        const page = await SiteActions.page();
        return page.getState();
      },
    };
  }

  static lookupPassportAction() {
    return {
      name: "lookup_passport",
      description: "Fetch one passport and report its public facts: name, owner, capabilities, limits, contact rule, key id and validity dates, plus checks (wax seal valid, listed in the trust directory, registered key matches, revoked). Use it when the visitor asks about one named agent. Give a directory id such as \"aria-research\" or a path such as \"passports/nova-tutor.json\". Never returns a private key.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: {
            type: "string",
            minLength: 1,
            maxLength: 200,
            description: "Directory id (e.g. aria-research, ledger-guard, nova-tutor, orbit-scheduler, quiz-sprite) or a passport path like passports/rogue-aria-clone.json.",
          },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.lookupPassport(args);
      },
    };
  }

  static verifyMessageAction() {
    return {
      name: "verify_signed_message",
      description: "Verify a signed reply. Give either a token (ap1.… text, a #verify= link, or envelope JSON), or a demo_case_id from website_get_passport_state. Returns status (valid, tampered, wrong_key, revoked, expired, unknown_identity or malformed), a plain summary and every check. Only status \"valid\" means the reply is genuine; any other status means do not trust it. Optional passport_url checks against a specific passport path.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          token: {
            type: "string",
            maxLength: 20000,
            description: "The signed message: ap1. token, verification link, or envelope JSON. Leave out when using demo_case_id.",
          },
          demo_case_id: {
            type: "string",
            enum: DEMO_CASE_IDS,
            description: "One of the six built-in demo replies. Leave out when using token.",
          },
          passport_url: {
            type: "string",
            maxLength: 300,
            description: "Optional passport path on this site to check against, such as passports/aria-research.json.",
          },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.verifyMessage(args);
      },
    };
  }

  static rankTrustAction() {
    return {
      name: "rank_trust",
      description: "Score and rank passports from most to least trusted, with the reasons for every point and deduction. With no ids it ranks every passport in the directory plus the visitor's keyring. A bad seal, a revocation or an identity conflict caps the score at 15. Use it when the visitor asks who to trust or wants a comparison.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          ids: {
            type: "array",
            maxItems: 20,
            items: { type: "string", maxLength: 60 },
            description: "Optional passport ids to compare, such as [\"aria-research\", \"ledger-guard\"]. Leave out for all.",
          },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.rankDirectory(args);
      },
    };
  }

  // ------------------------------------------------------------------ writes
  static createPassportAction() {
    return {
      name: "create_passport",
      description: "Forge and seal a new passport for the visitor's own agent in this browser: it generates an Ed25519 key pair, keeps the private key in the browser, seals the passport and adds it to the visitor's keyring on the page. Call only after the visitor asked to create a passport. Ask the visitor first for anything missing: agent name, owner, purpose, at least one capability, limits (what it must never do), who may contact it and an expiry date. Never ask for or handle a private key.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["name", "owner", "description", "capabilities"],
        properties: {
          name: { type: "string", minLength: 2, maxLength: 60, description: "The agent's display name, from the visitor." },
          owner: { type: "string", minLength: 1, maxLength: 60, description: "The owner's name (a person or an organization), from the visitor." },
          description: { type: "string", minLength: 10, maxLength: 300, description: "One or two sentences on what the agent is for." },
          capabilities: {
            type: "array",
            minItems: 1,
            maxItems: 8,
            description: "What the agent can do. Each capability has a lowercase snake_case name, a one-line description and an effect.",
            items: {
              type: "object",
              additionalProperties: false,
              required: ["name", "description"],
              properties: {
                name: { type: "string", minLength: 2, maxLength: 40, description: "Snake_case capability name, e.g. answer_questions." },
                description: { type: "string", minLength: 3, maxLength: 160, description: "What the capability does." },
                effect: { type: "string", enum: ["read", "write", "irreversible"], description: "read changes nothing; write changes something the owner can undo; irreversible cannot be undone." },
              },
            },
          },
          limits: {
            type: "array",
            maxItems: 12,
            items: { type: "string", maxLength: 200 },
            description: "Things the agent must never do, one short sentence each. Strongly recommended; leave empty only if the visitor declines.",
          },
          contact_who: {
            type: "string",
            enum: ["anyone", "listed"],
            description: "Who may contact the agent: anyone, or listed (only allowed_agents). Default anyone.",
          },
          allowed_agents: {
            type: "array",
            maxItems: 20,
            items: { type: "string", maxLength: 60 },
            description: "Passport ids allowed to contact the agent when contact_who is listed, e.g. [\"aria-research\"].",
          },
          expires_on: {
            type: "string",
            format: "date",
            description: "Expiry date YYYY-MM-DD, from the visitor. Default one year from today.",
          },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.createPassportFromAgent(args);
      },
    };
  }

  static signReplyAction() {
    return {
      name: "sign_reply",
      description: "Seal a reply as one of the visitor's own passports in this browser. Returns a shareable ap1 token and verification link. Call only when the visitor asks to sign or seal a reply and has given the exact message text. The private key stays in the browser. If the visitor has no passport with a signing key, say to forge one first in tab 2 or with website_create_passport.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["passport_id", "message"],
        properties: {
          passport_id: { type: "string", minLength: 2, maxLength: 60, description: "Which of the visitor's passports signs. Use an id from your_passports in website_get_passport_state." },
          message: { type: "string", minLength: 1, maxLength: 2000, description: "The exact reply text the visitor wants sealed." },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.signReplyFromAgent(args);
      },
    };
  }

  static revokePassportAction() {
    return {
      name: "revoke_passport",
      description: "Revoke one of the visitor's passports in this browser. This is irreversible here: the browser asks the visitor to confirm before anything happens, and replies from that passport stop verifying in this browser. Other browsers are not changed; the visitor can publish an updated revocation list themselves. Call only when the visitor asks to revoke or reports a lost device.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["passport_id"],
        properties: {
          passport_id: { type: "string", minLength: 2, maxLength: 60, description: "The visitor's passport id to revoke, from your_passports in website_get_passport_state." },
          reason: { type: "string", maxLength: 240, description: "Short reason, from the visitor, e.g. \"Laptop was lost\"." },
        },
      },
      execute: async (args) => {
        const page = await SiteActions.page();
        return page.revokeFromAgent(args);
      },
    };
  }
}

export const registerActions = SiteActions.registerActions.bind(SiteActions);

export { SiteActions };
