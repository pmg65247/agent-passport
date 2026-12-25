# Agent Passport

**An open identity and wax seal for AI agents.** Give any AI agent a public, machine-readable passport.
It says who the agent is, who owns it, what it can do, what it must never do and who may contact it —
and it carries a public key. The agent seals every reply with a private key kept in its owner's browser.
Anyone can fetch the passport, check the seal, and know the reply truly came from that agent and was not changed.

Built by **Pushpit Maggo** for the [Cognizant Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/).
License: **MIT** (the bundled browser runtime in `runtime/` is Apache-2.0, see `runtime/LICENSE.txt`).

- **No server, no database, no paid service.** It is a static site: HTML, CSS, JavaScript and JSON.
- **No key needed for the demo.** Real Ed25519 signatures are baked into `passports/demo.json`.
- **Bring your own LLM key** for the AI chat (any OpenAI-compatible provider). The key stays in your browser.
- **Conforms to the [Worldwide Agentic Web MVP spec 0.2](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/worldwide_agentic_web_mvp_spec.md)** and passes the official Stage 1 conformance check (see [Conformance](#conformance)).

---

## What it does

| Part | What a visitor can do |
| --- | --- |
| **Live demo** (no key) | Six replies arrive from "agents". Four look like people you trust — two claim to be Aria Research Assistant. Click **Verify all 6 replies**: three are genuinely sealed, the impostor is **caught** (wrong key), one is **expired**, one is **revoked**. Click **Tamper test** to edit one word of a genuine reply and watch the seal break. |
| **Passport creator** | Pick a name, owner, purpose, capabilities (with an effect: read / write / irreversible), limits ("must never"), contact rule and expiry date. The browser generates an Ed25519 key pair, seals the passport and stores the private key as a **non-extractable** Web Crypto key in IndexedDB. Download or copy the passport JSON. Import an existing passport (its seal is checked first). |
| **Verifier & signed replies** | Paste an `ap1.` token, a `#verify=` link or the raw envelope. The verifier fetches the sender's passport, checks both wax seals, the signed directory, revocation and dates, then shows a verdict (VALID, TAMPERED, CAUGHT, REVOKED, EXPIRED, UNKNOWN, MALFORMED) with every check written in plain words. Seal your own replies as your agent and share the token or link. |
| **Trust directory** | Every passport is scored 0–100 and ranked, with every point and deduction listed. A bad seal, revocation or identity conflict caps the score at 15. Expired passports cap at 60. |
| **Passport Desk** (AI chat) | A real open agent network in the browser: `passport_concierge` hands work to `identity_issuer`, `seal_verifier` and `trust_analyst`. Its tools are the page's own `website_*` actions. Add your own LLM key in **⚙ AI model settings**; revoking a passport asks you to confirm first. |

### Files that make it open

| File | Purpose |
| --- | --- |
| [`agent-manifest.json`](agent-manifest.json) | Site manifest (spec §3.3): network name, front agent, network file, LLM router, peer policy, actions. |
| [`agent_passport.network.json`](agent_passport.network.json) | Resolved Neuro SAN-style agent network: 4 agents with instructions and tools (built from `agent_passport.hocon`). |
| [`links.json`](links.json) | Peer-network link map (no external peers; peer policy is closed). |
| [`passports/index.json`](passports/index.json) | Signed trust directory: id → canonical URL + public key. |
| [`passports/revocations.json`](passports/revocations.json) | Signed revocation list with reasons and dates. |
| [`passports/*.json`](passports/) | Real example passports, the rogue clone and the signed demo replies (`demo.json`). |
| `runtime/` | Reference nsDeploy browser runtime (from the challenge's `agentify-website` skill). |
| `site-actions.js` | Registers 7 `website_*` actions wrapping the page's own functions. |

---

## Run it locally

Needs **Node.js 22 or newer** (no `npm install` needed).

```shell
node tools/serve_site.mjs . --port 8080 --host 127.0.0.1
```

Open <http://127.0.0.1:8080/>. This small server sends the right headers (CORS on public JSON files,
CSP on the runtime worker) and serves the folder as-is. Stop it with Ctrl+C.

`python3 -m http.server 8080` also serves the site, but it does not add CORS headers, so other sites
cannot read your public files. Always serve over HTTP, not `file://`: the page fetches its JSON files.

### Try the whole flow in two minutes

1. **1 · Live demo → Verify all 6 replies.** Three VALID, one CAUGHT (the fake Aria), one EXPIRED, one REVOKED.
   Open **What the verifier checked** on the fake to see why.
2. **Tamper test: edit Aria's reply.** Two words change after signing → TAMPERED.
3. **2 · Passport creator.** Fill the form (or keep the example capability) and click **Forge passport & seal it**.
   Download the `.json`. The keyring shows **Signing key in browser**.
4. **3 · Verifier & signed replies.** Pick your agent under **Sign as**, write a message, click **Seal & share**,
   then **Verify this reply now** → VALID. Copy the link and open it in a new tab → the verifier fills in and checks it.
   Click **Try a sample: the rogue clone** → CAUGHT.
5. **4 · Trust directory.** See the ranking, flags and **Why this score?** reasons. Your new passport appears as
   "in this browser" and scores below the signed directory members.
6. **Ask the Passport Desk.** Open **⚙ AI model settings**, paste a key for Otari, OpenAI, OpenRouter, Google,
   Groq, Anthropic, Mistral, DeepSeek or any OpenAI-compatible router + model, and click **Save and start**.
   Try: *"Which agents can I trust most, and why?"* or *"Check the demo reply rogue-clone."*
   Then ask it to forge a passport or seal a reply. Delete the saved setup in the same panel when done.

> On `localhost` the runtime may mirror your key to a host cookie so it follows local ports. Use a key with a
> spending limit. Afterwards delete the saved setup and close the tab.

### Run the tests

```shell
node --test "tests/*.test.mjs"
```

23 tests cover canonical JSON, key generation (Ed25519 + ECDSA P-256 fallback), non-extractable private keys,
passport sealing, tamper detection on text/passport/key, the rogue-clone catch, expired and revoked replies,
local revocation, signed directory/revocation-list integrity, trust ranking, and a browser-style issue → sign →
verify round trip. No network and no LLM key needed.

Check the network build and manifest match the published files:

```shell
node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json --check
```

Optional real-browser smoke test (Playwright + Chromium; takes the screenshots in `screenshots/`):

```shell
npm i --no-save playwright && npx playwright install chromium
node tools/serve_site.mjs . --port 8080 --host 127.0.0.1 &
node scripts/e2e-smoke.mjs
```

---

## Host it (any static host)

Upload this folder as-is to GitHub Pages, Cloudflare Pages, Netlify, Vercel or any HTTPS static host.
There is no build step and no environment variable. The site works at a domain root or under a subpath
(for example `https://pmg65247.github.io/agent-passport/`): all links are relative.

Set these response headers on the host (GitHub Pages already sends CORS `*` for project sites; Netlify
and Cloudflare need a `_headers` file, shown below):

| Path | Header | Why |
| --- | --- | --- |
| `/agent-manifest.json`, `/agent_passport.network.json`, `/links.json`, `/agent-mcp.json`, `/.well-known/*`, `/passports/*.json` | `Access-Control-Allow-Origin: *` | Other agent sites must be able to read the public files (spec §3.2, §3.3). |
| `/runtime/sandbox-worker.js` | `Content-Security-Policy: default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'` | Locks down the coded-tool sandbox worker. |
| Everything | HTTPS | Required by the spec outside local development. No `X-Frame-Options: DENY` on `/bridge/action-bridge.html`. |

Example `_headers` for Netlify or Cloudflare Pages:

```text
/agent-manifest.json
  Access-Control-Allow-Origin: *
/agent_passport.network.json
  Access-Control-Allow-Origin: *
/links.json
  Access-Control-Allow-Origin: *
/agent-mcp.json
  Access-Control-Allow-Origin: *
/.well-known/*
  Access-Control-Allow-Origin: *
/passports/*
  Access-Control-Allow-Origin: *
/runtime/sandbox-worker.js
  Content-Security-Policy: default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'
```

### After you host it: put your domain in the fixtures (optional but recommended)

The demo messages currently name their passport files with **relative** paths (`passports/aria-research.json`),
which resolve against whatever site is showing the page. That keeps the demo working anywhere. To embed
absolute URLs (useful when someone copies a token to another site), rebuild the fixtures with your URL:

```shell
SITE_URL=https://your.site node scripts/build-fixtures.mjs
node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json
node --test "tests/*.test.mjs"
```

This makes fresh keys for the example agents and re-signs the directory, revocation list and demo replies.
The private keys are used inside the script and never written to disk — after the run, nobody can seal new
replies as the example agents. That is on purpose.

### Publish your own passport (from the passport creator)

1. Create a passport in tab 2 and click **Download `<id>.json`**.
2. Put the file at `passports/<id>.json` on your host.
3. Add an entry to `passports/index.json` (`id`, `name`, `owner`, `url`, `key_id`, `algorithm`, `status`)
   and re-sign the directory with your directory key — or rebuild with `scripts/build-fixtures.mjs`
   after adding your agent to its `specs` list. Until then, other visitors can still verify your replies by
   pasting your passport JSON in the verifier.

---

## Conformance to the Worldwide Agentic Web MVP spec

Checked with the challenge's own validator: `node conformance/check_site.mjs <url> --local-site --scripted-only`
(from a clone of `cognizant-ai-labs/agentic-web`). Result: **PASS** on all file checks (S, M, L, N, F, R) and
all page checks (P1, P3, P4, P5, P6). P2 (`page.model`, a real model request) was skipped because that run had
no Otari key; add `CONFORMANCE_OTARI_API_KEY=<key>` to run it with a real provider key.

| Spec requirement | How Agent Passport meets it |
| --- | --- |
| §2.1–2.2 Common multi-agent representation (resolved data-only network) | `agent_passport.network.json` is the resolved JSON of `agent_passport.hocon`: 4 agents (`passport_concierge`, `identity_issuer`, `seal_verifier`, `trust_analyst`), each with a unique name, `function.description`, instructions and a `tools` list; no includes, substitutions or local paths. Each passport file also follows the spec's `metadata` + `tools` network shape and adds a `passport` block (identity, public key, capability schemas, limits, contact policy, signature). |
| §3.1 Parse, validate, run the agent loop in the browser | The reference runtime (`runtime/`) parses and validates the network before any model call, streams model output, dispatches tool calls and agent delegations, and bounds history, steps (`max_steps: 12`) and time (90-second turn clock). |
| §3.1 Grounded capabilities (MCP or registered site actions) | Seven registered local site actions in `site-actions.js`: reads `get_passport_state`, `lookup_passport`, `verify_signed_message`, `rank_trust`; writes `create_passport`, `sign_reply`; irreversible `revoke_passport`. Arguments are JSON-Schema validated before execute. |
| §3.1 User-owned confirmation | `revoke_passport` is marked `irreversible`. The runtime opens this page's own confirmation dialog (`site.js`) showing the agent, id, reason and effect before anything runs; the model cannot bypass it. Deny = nothing happens. |
| §3.1 Accurate outcomes & bounded execution | Results report status honestly (`unknown` is never shown as success). Step limit, time limit, closed peer policy (no partner calls) and max token/tool budgets bound each turn. |
| §3.2 Peer loading protocol | The runtime can load a peer network by URL with consent, and the manifest's `peer_policy` is `closed` with `allowed_peers: []`, so this site contacts no third-party origins. Passport verification is deliberately same-origin (or visitor-pasted JSON) so a message cannot make the page fetch arbitrary origins. |
| §3.3 Minimum public files | `agent-manifest.json` (networks with `name`, `front_man`, `hocon`; router; peer policy; actions), `agent_passport.network.json` at the manifest's URL, `links.json`, plus the optional bridge files, `agent-mcp.json` and `.well-known/nsdeploy*.json` written by the build. All public JSON files get CORS headers from `tools/serve_site.mjs` and the `_headers` example above. |
| §3.4 Browser origin requirements | Static bundle, same-origin content, no credentials on public artifact requests (fetches use `cache: "no-store"` and no cookies for public files). The runtime's modular runtime loads only from this origin. |
| §4 Pluggable inference (default router + BYOK) | Manifest publishes hosted Otari as default/BYOK router; the runtime's ⚙ AI model settings lets the visitor pick a provider (Otari, OpenAI, OpenRouter, Google, Groq, Anthropic, Mistral, DeepSeek, Together, Fireworks, Hugging Face) or type any OpenAI-compatible base URL + model, and paste a key. |
| §4 Credential handling | Keys live in browser `localStorage` only, are sent only to the selected router, never enter the manifest, network, prompts, action arguments, traces or peer requests. The site owner pays for no inference and has no proxy. |
| §4 Router-only disclosure | No peer networks are loaded, so a peer cannot replace the router or receive a key. |
| §4 Optional BYOK storage | Profiles are stored per origin; the visitor can delete the saved setup (and the key) in the settings panel. |
| §5 Untrusted instructions, fail closed | The published network and passports are public by design. Verification is fail-closed and explains failures; a malformed token, missing passport, bad seal, wrong key, revoked or expired passport never counts as valid. Passport/tool text is treated as data, and the verification result comes from deterministic code, not from the model. |
| §5 Private context & credentials | Signing private keys never leave the browser as readable data: they are stored as non-extractable Web Crypto keys in IndexedDB (localStorage JWK fallback only when IndexedDB is blocked). No `sly_data` rules are used; nothing private passes between networks because no peer is called. |
| §5 Observable execution | The runtime's developer log shows the router, agents and tool calls; every verification shows its full checklist; the directory shows every scoring reason. |
| §6 MVP interoperability checks | Two-or-more-agent network published from a plain host; runs in the browser with BYOK; calls internal agents and grounded site actions; invalid inputs, over-budget and denied origins produce visible errors (try an edited token, an unknown agent id, or a passport URL on another origin). Peer loading is not enabled (closed policy) — that optional check is intentionally out of scope. |

---

## Honest limits

- This is a static site: it cannot publish files for you. The creator gives you the signed JSON to host,
  and other browsers trust it when it is served at its URL or pasted into the verifier.
- A revocation done in the browser is local to that browser. To revoke for everyone, publish an updated
  signed `passports/revocations.json` (the directory key that signs it is created by the fixture builder;
  keep that key offline if you operate a real directory).
- The verifier fetches only same-origin passports; for an agent hosted elsewhere, paste its passport JSON.
  That is a deliberate safety limit, not a protocol limit.
- The trust score is a transparent heuristic for comparing passports, not an endorsement.
- Private keys are protected by the browser's same-origin boundary. Any script running on the same origin
  could call the stored key to sign; keep third-party scripts off this page and use a strict CSP in production.
- The example agents' private keys were discarded by `scripts/build-fixtures.mjs`. Nobody can sign as them again.
- The AI chat costs money on the visitor's own key; the workbench and the demo are free and complete without it.

## Project layout

```text
index.html                 landing + workbench + Passport Desk chat mount
styles.css                 dark responsive theme
site.js                    mounts the runtime, confirmation dialog, consent card
site-actions.js            7 website_* actions wrapping App.page
js/crypto.js               canonical JSON, Ed25519 / ECDSA P-256, thumbprints, base64url
js/passport.js             build/seal/verify passports & replies, directory, revocation, trust score
js/store.js                private keys in IndexedDB (non-extractable) with localStorage fallback
js/app.js                  workbench UI + agent-facing methods (App.page)
chat-follow.js             keeps the newest chat message in view
agent_passport.hocon       source of the published network (built to agent_passport.network.json)
agent-manifest.json        site manifest (spec §3.3)
agent_passport.network.json, agent-mcp.json, .well-known/*, bridge/*   built public files
links.json                 peer link map
passports/                 example passports, rogue clone, signed directory, revocations, demo
runtime/                   reference nsDeploy browser runtime (Apache-2.0, unmodified)
tools/                     build_network.mjs, serve_site.mjs, check_partner.mjs (from the challenge skill)
templates/                 network.hocon + bridge template used by tools/build_network.mjs
scripts/build-fixtures.mjs regenerates passports/, directory, revocations and demo with fresh keys
scripts/e2e-smoke.mjs      optional Playwright smoke test (also takes screenshots/)
tests/                     node:test unit tests (crypto, verification, tamper, revocation, ranking)
screenshots/               screenshots taken from the running site
ARCHITECTURE.md, SUBMISSION.md, REPORT.md
```

[`ARCHITECTURE.md`](ARCHITECTURE.md) has the text diagram and the step-by-step verification algorithm.
[`SUBMISSION.md`](SUBMISSION.md) has the Devpost text, video script and shot list.
[`REPORT.md`](REPORT.md) has the handover notes and ideas for making it ten times better.
