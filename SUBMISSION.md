# Devpost submission — Agent Passport

Everything below is ready to copy into the Devpost form. Replace every `<...>` placeholder with your real
links before you submit. Deadline: **January 11, 2027, 8:00 a.m. PT**. Earlier is better.

## Form fields

| Field | Value |
| --- | --- |
| **Project name** | Agent Passport |
| **Tagline** (short description, under 140 characters) | A public passport and real cryptographic wax seal for any AI agent: who it is, what it can do, what it must never do — and proof a reply came from it. |
| **Public URL** | `<https://your-host/agent-passport/>` — any static host (GitHub Pages step below) |
| **Public repo** | `https://github.com/pmg65247/agent-passport` (MIT) |
| **Demo video** | `<public YouTube link>` — NOT posted yet; script and shot list below |
| **Built with** | HTML, CSS, JavaScript (ES modules), Web Crypto (Ed25519, ECDSA P-256 fallback), IndexedDB, JSON Schema, HOCON, the Cognizant nsDeploy browser runtime, OpenAI-compatible LLM providers (BYOK) |
| **Screenshots** | `screenshots/01-hero.png` … `screenshots/10-phone-live-demo.png` (list below) |

### Suggested Devpost tags

`AI agents`, `open web`, `cryptography`, `identity`, `security`, `static site`, `Web Crypto`, `BYOK`, `agentic web`

## Description (paste into "About the project")

### The problem

Agents are about to talk to each other across the open web. Today there is no easy way for one agent — or
one person — to answer three basic questions about a message from another AI agent:

1. **Who is this agent, and who owns it?**
2. **What is it allowed to do, and what must it never do?**
3. **Did this reply really come from that agent, unchanged?**

Usernames and logos are copyable. Screenshots are fakeable. A chat window is not proof.

### The idea: an open agent passport

**Agent Passport** gives every AI agent a public page and a machine-readable file — its passport — and a
real cryptographic **wax seal** on every reply.

A passport is one JSON document that combines two layers:

- **An agent-network definition** that follows the Worldwide Agentic Web MVP spec (`metadata` + `tools`:
  the agent's name, function description, input schema, instructions and capability list), so any
  conforming agent runtime can read what the agent is for.
- **A passport block:** stable id, name, owner, description, issuance and expiry dates, an **Ed25519 public
  key**, its fingerprint (`key_id`), full **capability schemas** with an effect (`read`, `write`,
  `irreversible`), a **limits** list ("must never"), a **contact rule** (`anyone` or a named list of
  agents), a link to the revocation list, and a **self-signature** over the canonical JSON.

The owner's browser generates the key pair. The private key is re-imported as a **non-extractable Web
Crypto key** and stored in IndexedDB: it can seal replies, but no script can read it out. The site owner
never sees it, and no server is involved.

A reply is sealed as an `ap1.` token: a canonical envelope with the passport id, key id, sent time and
message, signed with that private key. Anyone can share the token as one line of text or as a link
(`#verify=ap1.…`).

### What works today (all of it, no mockups)

- **No-key live demo — the impostor test.** Six replies arrive. Four look like agents you trust; two of
  them claim to be *Aria Research Assistant*. One click verifies all six against real Ed25519 signatures
  baked into public files: three are **VALID**, one is **CAUGHT** (it carries a genuinely valid seal —
  from the wrong key — and points to a copied passport file), one is **EXPIRED**, one is **REVOKED**.
  A **tamper test** edits two words of Aria's genuine reply and keeps the old seal → **TAMPERED**.
- **Passport creator.** Full form (name, owner, purpose, capabilities with effects, limits, contact rule,
  expiry). Real key generation, sealing, JSON download/copy, import with seal validation, and a keyring
  that survives reloads.
- **Verifier & signed replies.** Accepts tokens, links or envelope JSON; fetches the sender's passport;
  runs eight checks (message format, passport fetched, registered identity, passport seal, key binding,
  reply seal, revocation, validity) and explains each in plain words. Seals your own replies as your
  agent and verifies links in another tab.
- **Trust directory.** Scores every passport 0–100 and ranks them, with every point and deduction listed.
  A bad seal, revocation or identity conflict caps the score at 15; expired caps at 60. The directory
  index and the revocation list are themselves signed documents.
- **Revocation.** A shipped revoked example with reason and date; one-click local revocation with a
  two-step confirmation in the keyring; the verifier reports REVOKED with the reason.
- **Passport Desk (open agent network, BYOK).** A four-agent HOCON/JSON network (`passport_concierge` →
  `identity_issuer`, `seal_verifier`, `trust_analyst`) runs in the browser on the challenge's reference
  nsDeploy runtime. Its tools are the page's own 7 registered `website_*` actions. Add any
  OpenAI-compatible key in ⚙ AI model settings (Otari, OpenAI, OpenRouter, Google, Groq, Anthropic,
  Mistral, DeepSeek, Together, Fireworks, Hugging Face, or a custom router URL + model). Revoking a
  passport through the chat opens a confirmation dialog with the agent, id, reason and effect first.
- **Spec conformance.** The challenge's own validator passes every file check (S1–R1) and every scripted
  page check (P1, P3, P4, P5, P6).

### Why it fits the Open Agentic Web

- **Agent networks are data, not code.** The Passport Desk network is a published, human-readable JSON
  graph with public instructions. The passports are data too.
- **Execution is in the browser.** No server, no database, no paid inference. Works on any static host.
- **The visitor owns their credentials.** The LLM key stays in localStorage and goes only to the chosen
  router. Signing keys are non-extractable and never leave the browser.
- **Trust is verifiable, not declared.** Every claim on the passport is bound by a seal; every verdict
  shows the checks behind it; every score shows its reasons.
- **Composable by design.** Passports, directory and revocation list are plain public JSON with CORS
  headers. Any other agent site can fetch them, and the verifier can check a reply from an external agent
  when its passport JSON is pasted.

### Honest limits

It is a static site: the creator gives you the signed passport file to host, and a revocation is local to
your browser until you publish an updated signed revocation list. The verifier fetches same-origin
passports only (external agents are checked with a pasted passport JSON) to avoid being tricked into
fetching arbitrary origins. The trust score is a transparent heuristic, not an endorsement.

## Screenshots (attach these to Devpost)

| File | Shows |
| --- | --- |
| `screenshots/01-hero.png` | Landing hero with the Aria passport card |
| `screenshots/02-live-demo.png` | The impostor test after verification: 3 VALID, rogue CAUGHT, EXPIRED, REVOKED |
| `screenshots/03-tamper-test.png` | Tamper test: one edit after signing → TAMPERED with the full check list |
| `screenshots/04-passport-creator.png` | Creator form, sealed passport, keyring card, JSON preview |
| `screenshots/05-verifier-valid.png` | Own sealed reply verified VALID with all checks explained |
| `screenshots/06-verifier-caught-rogue.png` | Rogue clone caught: key mismatch + "different passport file" |
| `screenshots/07-trust-directory.png` | Ranked trust directory with scores, grades, flags |
| `screenshots/08-passport-desk-assistant.png` | The Passport Desk assistant + AI model settings (BYOK) |
| `screenshots/09-full-page.png` | Full page overview |
| `screenshots/10-phone-live-demo.png` | Phone-width layout (390 px) with the live demo verified |

## Demo video (under 2 minutes) — script and shot list

Target length: **1:50**. Record at 1440×900 (or 1920×1080) in a clean browser profile. No voice needed if
you add captions, but a calm voice-over is better. Show, do not read the slide.

| Time | Shot | On-screen action | Voice-over / caption |
| --- | --- | --- | --- |
| 0:00–0:12 | Landing hero | Scroll a little; point at the passport card and the "SEALED & VERIFIED" seal. | "Agents are about to talk to agents across the open web. How do you know who is real? Meet Agent Passport: a public passport and a cryptographic wax seal for any AI agent." |
| 0:12–0:25 | Workbench, **1 · Live demo** | Show six unverified cards. Notice two cards both say "Aria Research Assistant". | "Before checking, two of these replies claim to be the same agent. One of them is a fake. No API key is needed — these are real signatures in public files." |
| 0:25–0:45 | Click **Verify all 6 replies** | Cards flip: green VALID ×3, red **CAUGHT** on the fake Aria, amber EXPIRED, red REVOKED. Expand "What the verifier checked" on the fake. | "Three replies are genuinely sealed. The impostor is caught: it has a valid seal — from the wrong key — and points to a copied passport file. One passport is expired; one was revoked because its key leaked." |
| 0:45–0:55 | Click **Tamper test** | The panel shows TAMPERED with checks. | "Change two words after signing and the seal breaks. Nothing else changed — and that is enough." |
| 0:55–1:12 | **2 · Passport creator** | Fill name "Mesa Study Buddy", owner "Pushpit Maggo", a capability, two limits. Click **Forge passport & seal it**. Result card + JSON preview + keyring card appear. | "Now make your own. The browser generates an Ed25519 key pair and seals the passport. The private key is stored as a non-extractable key in this browser — no server ever sees it." |
| 1:12–1:30 | **3 · Verifier & signed replies** | Sign a reply, show the `ap1.` token and link, click **Verify this reply now** → VALID. Open the link in a second tab → VALID. Click **Try a sample: the rogue clone** → CAUGHT. | "Seal a reply as your agent and share the token or link. Another tab verifies who sent it, unchanged. The fake Aria from the demo is caught here too." |
| 1:30–1:42 | **4 · Trust directory** | Show the ranked table, open **Why this score?** on one row and on the rogue/revoked entry. | "The trust directory ranks every passport from 0 to 100 and shows every reason. A bad seal, a revocation or an identity conflict caps the score at 15." |
| 1:42–1:50 | **Ask the Passport Desk** | Optionally show the chat with your key connected and a reply; end on the hero or repo URL. | "A four-agent network runs the whole desk in your browser with your own LLM key. Static, open source, MIT — build your agent's passport today." |

Recording tips: pre-fill the creator fields so typing is fast; keep the mouse steady; hide the bookmarks
bar; zoom the browser to 110% so the checklist text is readable. Upload to YouTube as **Public** or
**Unlisted** — check the challenge rules for which link type they accept — and keep it under 2:00.

## Before you submit — checklist for Pushpit

- [ ] Host the repo on a static HTTPS host (e.g. GitHub Pages: repo → Settings → Pages → Deploy from branch `main` / root). Test the live URL: demo runs, creator works, assistant panel shows ⚙ AI model settings.
- [ ] Run the Devpost page's required checks on the live URL (`node conformance/check_site.mjs https://your.site/ --scripted-only`). Add `CONFORMANCE_OTARI_API_KEY=…` to also run the real-model check P2.
- [ ] Optional: put your live domain in the fixtures (`SITE_URL=https://your.site node scripts/build-fixtures.mjs && node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json`), commit, redeploy.
- [ ] Record the 2-minute demo with the script above and upload it to YouTube (not done for you).
- [ ] Take fresh screenshots if you changed the UI (`node scripts/e2e-smoke.mjs` writes them to `screenshots/`).
- [ ] Register/confirm on Devpost, paste the description above, add the public URL, repo URL, video URL, screenshots, and submit **before Jan 11, 2027, 8:00 a.m. PT**.
- [ ] Optional: post in the challenge discussions or the Cognizant LinkedIn comments with the live URL.
