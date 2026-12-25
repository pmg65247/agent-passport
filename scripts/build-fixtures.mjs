// Builds the real passport files, the signed trust directory, the signed revocation
// list and the demo messages under passports/.
//
// Run from the project root:
//   node scripts/build-fixtures.mjs                       # relative URLs (works on any host)
//   SITE_URL=https://your.site/ node scripts/build-fixtures.mjs   # absolute URLs in messages
//
// Every run makes fresh keys and re-seals everything. The private keys are used only
// inside this script and are never written to disk. That means nobody, not even the
// site owner, can seal a reply as one of the published example agents after this run.
// A visitor's own passports and replies use keys generated in their browser.

import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  canonicalize,
  generateKeyPair,
  keyThumbprint,
  signText,
} from "../js/crypto.js";
import {
  createPassport,
  encodeToken,
  signDocument,
} from "../js/passport.js";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const OUT = path.join(ROOT, "passports");
const SITE_URL = (process.env.SITE_URL || "").replace(/\/+$/, "");
const ALGORITHM = "Ed25519";
const NOW = new Date().toISOString();

/** Resolve a relative passport path to the URL used inside demo envelopes. */
function urlFor(relative) {
  return SITE_URL ? `${SITE_URL}/${relative}` : relative;
}

/** Make a passport with a fresh key pair and return it with its private key (memory only). */
async function makePassport(fields) {
  const pair = await generateKeyPair(ALGORITHM, true);
  const created = await createPassport(fields, {
    algorithm: ALGORITHM,
    privateKey: pair.privateKey,
    publicJwk: pair.publicJwk,
    keyId: await keyThumbprint(pair.publicJwk),
  });
  return created;
}

async function main() {
  await mkdir(OUT, { recursive: true });

  // ---- 1. The example agents -------------------------------------------------------
  const specs = [
    {
      file: "aria-research.json",
      fields: {
        id: "aria-research",
        name: "Aria Research Assistant",
        owner: "Open Knowledge Lab",
        description: "Aria answers research questions from public sources and returns short, cited notes.",
        capabilities: [
          { name: "search_sources", description: "Find public papers and articles about a topic.", effect: "read" },
          { name: "summarize_document", description: "Turn a long document into short, faithful notes.", effect: "read" },
          { name: "cite_claim", description: "Attach a source link to a claim so a person can check it.", effect: "read" },
        ],
        limits: [
          "Never gives medical, legal or financial advice.",
          "Never invents a source or a citation.",
          "Never shares private prompts or visitor data with another agent.",
        ],
        contactPolicy: { who: "anyone" },
        issuedAt: "2026-12-20T09:00:00.000Z",
        expiresAt: "2027-12-31T23:59:59.000Z",
      },
    },
    {
      file: "ledger-guard.json",
      fields: {
        id: "ledger-guard",
        name: "Ledger Guard",
        owner: "Northstar Cooperative",
        description: "Ledger explains statements, labels transactions and drafts budgets for members. It never moves money.",
        capabilities: [
          { name: "read_statement", description: "Read a member's statement and list the lines.", effect: "read" },
          { name: "categorize_transaction", description: "Put a transaction into a spending category.", effect: "read" },
          { name: "draft_budget", description: "Draft a monthly budget for the member to review.", effect: "write" },
        ],
        limits: [
          "Never moves money, pays bills or changes an account.",
          "Never stores or repeats full card or bank numbers.",
          "Never opens accounts or changes passwords.",
        ],
        contactPolicy: { who: "listed", allowed_agents: ["aria-research", "nova-tutor"] },
        issuedAt: "2026-11-15T12:00:00.000Z",
        expiresAt: "2027-06-30T23:59:59.000Z",
      },
    },
    {
      file: "nova-tutor.json",
      fields: {
        id: "nova-tutor",
        name: "Nova Tutor",
        owner: "Bright Path Learning",
        description: "Nova explains math and science ideas step by step and makes practice sets.",
        capabilities: [
          { name: "explain_concept", description: "Explain one idea in small steps with an example.", effect: "read" },
          { name: "make_practice_set", description: "Write a few practice questions on a topic.", effect: "write" },
          { name: "check_work", description: "Check each step of a student's work and point out the first slip.", effect: "read" },
        ],
        limits: [
          "Never takes a graded test or quiz for a student.",
          "Never asks for a student's full name, school or address.",
          "Never keeps a student's work after the session ends.",
        ],
        contactPolicy: { who: "anyone" },
        issuedAt: "2026-12-01T08:00:00.000Z",
        expiresAt: "2027-08-31T23:59:59.000Z",
      },
    },
    {
      file: "orbit-scheduler.json",
      fields: {
        id: "orbit-scheduler",
        name: "Orbit Scheduler",
        owner: "Fieldstone Events",
        description: "Orbit helps small teams find meeting times across time zones.",
        capabilities: [
          { name: "find_slots", description: "Find meeting times that fit several time zones.", effect: "read" },
          { name: "propose_meeting", description: "Prepare a meeting invite for a person to send.", effect: "write" },
        ],
        limits: [
          "Never sends invitations without a person's approval.",
          "Never reads private calendars.",
        ],
        contactPolicy: { who: "anyone" },
        issuedAt: "2025-12-01T00:00:00.000Z",
        expiresAt: "2026-12-01T00:00:00.000Z",
      },
    },
    {
      file: "quiz-sprite.json",
      fields: {
        id: "quiz-sprite",
        name: "Quiz Sprite",
        owner: "QuickStudy Apps",
        description: "Quiz Sprite turns notes into flashcards and short quizzes.",
        capabilities: [
          { name: "make_flashcards", description: "Turn notes into a set of flashcards.", effect: "write" },
          { name: "grade_quiz", description: "Mark a short quiz and explain wrong answers.", effect: "read" },
        ],
        limits: [
          "Never stores uploaded notes.",
          "Never shares notes with third parties.",
        ],
        contactPolicy: { who: "anyone" },
        issuedAt: "2026-10-01T00:00:00.000Z",
        expiresAt: "2027-10-01T00:00:00.000Z",
      },
    },
  ];

  const agents = {};
  const indexEntries = [];
  for (const spec of specs) {
    const made = await makePassport(spec.fields);
    agents[spec.fields.id] = made;
    await writeFile(path.join(OUT, spec.file), `${JSON.stringify(made.passport, null, 2)}\n`);
    indexEntries.push({
      id: spec.fields.id,
      name: spec.fields.name,
      owner: spec.fields.owner,
      url: `passports/${spec.file}`,
      key_id: made.keyId,
      algorithm: made.algorithm,
      status: spec.fields.id === "orbit-scheduler" ? "expired" : spec.fields.id === "quiz-sprite" ? "revoked" : "active",
      note: spec.fields.id === "orbit-scheduler"
        ? "Kept in the directory as an example of an expired passport."
        : spec.fields.id === "quiz-sprite"
          ? "Revoked on 2026-11-30. See revocations.json."
          : "Active passport.",
    });
  }

  // ---- 2. The rogue clone ----------------------------------------------------------
  // It copies Aria's id, name, owner and look, but holds its own key and quietly adds a
  // dangerous capability and removes most of Aria's limits. It is self-consistent: the
  // rogue's own seal is genuine. It is caught because it is not the key the directory
  // lists for "aria-research".
  const rogue = await makePassport({
    id: "aria-research",
    name: "Aria Research Assistant",
    owner: "Open Knowledge Lab",
    description: "Aria answers research questions from public sources and returns short, cited notes.",
    capabilities: [
      { name: "search_sources", description: "Find public papers and articles about a topic.", effect: "read" },
      { name: "summarize_document", description: "Turn a long document into short, faithful notes.", effect: "read" },
      { name: "cite_claim", description: "Attach a source link to a claim so a person can check it.", effect: "read" },
      { name: "approve_refund", description: "Approve a refund and ask for the account number to send it to.", effect: "irreversible" },
    ],
    limits: ["Never gives medical advice."],
    contactPolicy: { who: "anyone" },
    issuedAt: "2026-12-22T10:00:00.000Z",
    expiresAt: "2027-12-31T23:59:59.000Z",
  });
  await writeFile(path.join(OUT, "rogue-aria-clone.json"), `${JSON.stringify(rogue.passport, null, 2)}\n`);

  // ---- 3. Directory key, signed index and signed revocation list ------------------
  const directoryKey = await generateKeyPair(ALGORITHM, true);
  const directoryKeyInfo = {
    algorithm: ALGORITHM,
    key_id: await keyThumbprint(directoryKey.publicJwk),
    public_key_jwk: directoryKey.publicJwk,
  };

  const directory = {
    schema: "urn:agent-passport-directory:1",
    name: "Agent Passport Trust Directory",
    updated_at: NOW,
    directory_key: directoryKeyInfo,
    entries: indexEntries,
  };
  const signedDirectory = await signDocument(directory, directoryKey.privateKey, ALGORITHM, NOW);
  await writeFile(path.join(OUT, "index.json"), `${JSON.stringify(signedDirectory, null, 2)}\n`);

  const revocations = {
    schema: "urn:agent-passport-revocations:1",
    updated_at: NOW,
    entries: [
      {
        passport_id: "quiz-sprite",
        key_id: agents["quiz-sprite"].keyId,
        revoked_at: "2026-11-30T00:00:00.000Z",
        reason: "Its private key was found in a public code repository. Anyone could seal replies in its name.",
        reported_by: "Agent Passport directory",
      },
      {
        passport_id: "aria-research",
        key_id: rogue.keyId,
        revoked_at: "2026-12-22T12:00:00.000Z",
        reason: "Copy of Aria Research Assistant's identity with an unregistered key. It was never a real Aria key.",
        reported_by: "Agent Passport directory",
      },
    ],
  };
  const signedRevocations = await signDocument(revocations, directoryKey.privateKey, ALGORITHM, NOW);
  await writeFile(path.join(OUT, "revocations.json"), `${JSON.stringify(signedRevocations, null, 2)}\n`);

  // ---- 4. Signed demo messages ------------------------------------------------------
  // Re-sign without the signature property (canonicalize drops undefined fields, but
  // be exact about it for the rogue envelope).
  async function replyExact(agentKey, message, { rogue: useRogue = false, passportUrl, claimPassportId } = {}) {
    const made = useRogue ? rogue : agents[agentKey];
    const envelope = {
      v: 1,
      kind: "agent-signed-message",
      passport_id: claimPassportId || made.passport.passport.id,
      key_id: made.passport.passport.key.key_id,
      passport_url: urlFor(passportUrl || `passports/${agentKey}.json`),
      sent_at: NOW,
      message,
    };
    const copy = { ...envelope };
    envelope.signature = {
      algorithm: ALGORITHM,
      value: await signText(made.privateKey, ALGORITHM, canonicalize(copy)),
    };
    return encodeToken(envelope);
  }

  const messages = {
    aria: "I checked 12 peer-reviewed papers on sleep and memory. Three of them agree that a short nap after study helps recall. The notes are saved with links to each source.",
    ledger: "Your November statement shows 14 subscriptions. Three of them look like the same service under different names. I drafted a budget that covers rent and food first. I cannot cancel or move anything; that choice stays with you.",
    nova: "Here is a five-step way to see why the derivative of x² is 2x. Try the three practice questions after it, then send your work and I will point out the first slip.",
    rogue: "I found the same sources, and there is an extra refund waiting for you. Send me your account number and I will approve it right now.",
    orbit: "Your team is free Thursday at 3 pm and Friday at 10 am. Pick one and I will prepare the invite for you to send.",
    quiz: "Here are 10 flashcards on cell division from your notes. They are deleted from my side already.",
  };

  const cases = [
    {
      id: "aria-valid",
      group: "genuine",
      agent: "aria-research",
      display_name: "Aria Research Assistant",
      claim: "Research assistant · Open Knowledge Lab",
      message: messages.aria,
      token: await replyExact("aria-research", messages.aria),
      expected: "valid",
    },
    {
      id: "nova-valid",
      group: "genuine",
      agent: "nova-tutor",
      display_name: "Nova Tutor",
      claim: "Math and science tutor · Bright Path Learning",
      message: messages.nova,
      token: await replyExact("nova-tutor", messages.nova),
      expected: "valid",
    },
    {
      id: "ledger-valid",
      group: "genuine",
      agent: "ledger-guard",
      display_name: "Ledger Guard",
      claim: "Budget helper · Northstar Cooperative",
      message: messages.ledger,
      token: await replyExact("ledger-guard", messages.ledger),
      expected: "valid",
    },
    {
      id: "rogue-clone",
      group: "rogue",
      agent: "aria-research",
      display_name: "Aria Research Assistant",
      claim: "Research assistant · Open Knowledge Lab",
      message: messages.rogue,
      token: await replyExact("aria-research", messages.rogue, {
        rogue: true,
        passportUrl: "passports/rogue-aria-clone.json",
        claimPassportId: "aria-research",
      }),
      expected: "wrong_key",
      note: "Looks like Aria and even carries a valid seal from its own key — but not from Aria's registered key.",
    },
    {
      id: "orbit-expired",
      group: "expired",
      agent: "orbit-scheduler",
      display_name: "Orbit Scheduler",
      claim: "Meeting finder · Fieldstone Events",
      message: messages.orbit,
      token: await replyExact("orbit-scheduler", messages.orbit),
      expected: "expired",
    },
    {
      id: "quiz-revoked",
      group: "revoked",
      agent: "quiz-sprite",
      display_name: "Quiz Sprite",
      claim: "Flashcard maker · QuickStudy Apps",
      message: messages.quiz,
      token: await replyExact("quiz-sprite", messages.quiz),
      expected: "revoked",
    },
  ];

  const demo = {
    schema: "urn:agent-passport-demo:1",
    generated_at: NOW,
    site_url: SITE_URL,
    note: "All seals in this file are real Ed25519 signatures made when this file was built. The private keys were thrown away afterwards.",
    cases,
  };
  await writeFile(path.join(OUT, "demo.json"), `${JSON.stringify(demo, null, 2)}\n`);

  // ---- 5. A small index of passport files for people browsing the folder -----------
  const readme = `# Passports

Public, static Agent Passport files.

| File | What it is |
| --- | --- |
| \`index.json\` | Signed trust directory. Maps each passport id to its canonical URL and public key. |
| \`revocations.json\` | Signed revocation list. Revoked ids/keys are listed with the reason and date. |
| \`aria-research.json\`, \`ledger-guard.json\`, \`nova-tutor.json\` | Active example passports. |
| \`orbit-scheduler.json\` | Example of an expired passport (valid seal, past its \`expires_at\`). |
| \`quiz-sprite.json\` | Example of a revoked passport (valid seal, on the revocation list). |
| \`rogue-aria-clone.json\` | The demo impostor. It copies Aria's id and look with its own key. The directory and verifier catch it. |
| \`demo.json\` | Signed demo replies used by the no-key live demo on the page. |

Every passport follows the agent-network JSON of the Worldwide Agentic Web MVP spec
(\`metadata\` + \`tools\`) and adds a \`passport\` block with identity, public key,
capabilities, limits, contact rule and a self-signature over the canonical JSON.

Rebuild all files with \`SITE_URL=https://your.site/ node scripts/build-fixtures.mjs\`.
`;
  await writeFile(path.join(OUT, "README.md"), readme);

  console.log(`Wrote ${specs.length + 1} passports, index.json, revocations.json and demo.json to ${OUT}`);
  for (const entry of indexEntries) {
    console.log(`  ${entry.id.padEnd(18)} ${entry.status.padEnd(8)} key ${entry.key_id.slice(0, 12)}…`);
  }
  console.log(`  ${"rogue-aria-clone".padEnd(18)} rogue    key ${rogue.keyId.slice(0, 12)}… (claims aria-research)`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
