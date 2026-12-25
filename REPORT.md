# Report — Agent Passport (handover for Pushpit)

**What this is:** a complete, working submission for the Cognizant Open Agentic Web Challenge: a static,
MIT-licensed website called **Agent Passport** that gives any AI agent a public, verifiable passport and
real cryptographic wax seals on its replies. It passes the challenge's own Stage 1 conformance checker.

**Status at a glance**

| Check | Result |
| --- | --- |
| Unit tests (`node --test "tests/*.test.mjs"`) | **23 passed, 0 failed** |
| Network build/check (`node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json --check`) | **OK**, generated files up to date |
| Official conformance checker, files (`check_site.mjs <local url> --files-only`) | **All file checks PASS** (S1–R1; result line says FAIL only because `--files-only` skips the page check by design) |
| Official conformance checker, files + page (`--local-site --scripted-only`) | **PASS** — P1 page.runs, P3 page.grounded, P4 page.asks, P5 page.partner, P6 page.key all PASS; P2 page.model skipped (no real Otari key in this environment) |
| Real-browser end-to-end smoke test (`scripts/e2e-smoke.mjs`, Playwright + Chromium) | **All checks PASS**, no console or page errors; 9 screenshots saved in `screenshots/` |
| GitHub push | Done during this session if the connected account allowed it — see "GitHub" below |
| Devpost / YouTube / deployment | **Not done** (as instructed) |

---

## 1. How it works, step by step

### The objects

- **Passport** (`passports/<id>.json`): one public JSON file per agent. It contains
  - a network part that follows the contest spec (`metadata`, `tools` with the agent's name, function
    description, input schema, instructions and capability list), and
  - a `passport` block: id, name, owner, description, `issued_at`, `expires_at`, `key` (Ed25519 public key
    JWK, `key_id` fingerprint, algorithm), `capabilities` (each with description and effect: read / write /
    irreversible), `limits` (what it must never do), `contact_policy` (anyone, or a named list),
    `revocation.list_url`, and a `signature` over the canonical JSON of everything else.
- **Wax seal:** an Ed25519 signature over the canonical JSON (keys sorted, no spaces). The `key_id` is the
  SHA-256 thumbprint of the public key, so a swapped key no longer matches its id.
- **Signed reply** (`ap1.` token or `#verify=` link): a JSON envelope (`v`, `kind`, `passport_id`,
  `key_id`, `passport_url`, `sent_at`, `message`, `signature`) packed as base64url. The seal covers every
  field except the signature.
- **Trust directory** (`passports/index.json`) and **revocation list** (`passports/revocations.json`):
  canonical-JSON documents signed with a separate directory key. The directory says which key is the real
  key for each id and where its passport lives; the revocation list names cancelled ids/keys with date and
  reason.

### Step by step

1. **Create.** In tab 2 the visitor fills name, owner, purpose, capabilities, limits, contact rule and
   expiry. The page calls `crypto.subtle.generateKey("Ed25519")` (ECDSA P-256 if the browser lacks
   Ed25519). The public key goes into the passport; the private key is re-imported as a *non-extractable*
   `CryptoKey` and stored as an object in IndexedDB (`js/store.js`). The page signs the passport and shows
   the JSON to download or copy. Nothing is uploaded.
2. **Publish.** The visitor hosts the file at `passports/<id>.json` (for the example agents this is already
   done in this repo). The repo also ships six real example passports — three active, one expired, one
   revoked, and one rogue clone — plus the signed directory, signed revocations and signed demo replies.
3. **Seal a reply.** In tab 3 the visitor picks a passport from their keyring and writes a message. The
   page loads the stored `CryptoKey` (it can sign, but its bytes cannot be read back), seals the envelope
   and returns an `ap1.` token and a link.
4. **Verify.** Pasting a token or opening a `#verify=` link runs eight deterministic checks in `js/passport.js`:
   message format → passport fetched → registered identity → passport's own seal → key binding → reply seal →
   revocation → validity. The verdict is one of VALID, TAMPERED, CAUGHT (wrong key), REVOKED, EXPIRED,
   UNKNOWN, MALFORMED. Every check appears in the UI with a plain-language sentence.
   - *Why the rogue is caught:* the fake Aria copies Aria's id, name, owner and look, and its own passport
     is even validly self-signed. But the directory says Aria's key is `VVvhtXE0…`. The fake's message names
     key `E9gbcaVN…` and points to a different passport file (`rogue-aria-clone.json`). Key binding fails,
     and the reply seal is not checked as Aria — CAUGHT. Its passport also quietly adds an irreversible
     `approve_refund` capability and drops most of Aria's limits, which the directory shows as flags.
5. **Rank.** Tab 4 scores each passport 0–100 with reasons (seal 25, directory match 20, validity 15, not
   revoked 15, limits 10, contact 0–5, capabilities 0–10, algorithm 0–5, key fingerprint 5) and hard caps
   (bad seal / revoked / identity conflict → 15; expired → 60).
6. **Revoke.** A sample revoked passport (`quiz-sprite`, key leaked) ships in the revocation list. In the
   keyring a visitor can revoke their own passport (two-step button) — it is stored locally in that
   browser and the verifier reports REVOKED with the reason. Through the chat, the agent must go through
   the confirmation dialog.
7. **Chat (optional key).** The Passport Desk is a four-agent network (`passport_concierge` → `identity_issuer`,
   `seal_verifier`, `trust_analyst`) published in `agent_passport.network.json` and listed in
   `agent-manifest.json`. It runs on the challenge's reference browser runtime in `runtime/`. Each agent's
   tools are the page's own `website_*` actions. The visitor adds an LLM key in the runtime's ⚙ AI model
   settings; the key stays in browser localStorage and goes only to the chosen router.

---

## 2. How to run or host it

Needs Node.js 22+ for the helper server; no `npm install` is required for the site.

### Run locally

```shell
cd agent-passport
node tools/serve_site.mjs . --port 8080 --host 127.0.0.1
# open http://127.0.0.1:8080/
```

`python3 -m http.server 8080` also works for viewing, but it lacks the CORS headers other sites need.

### Run checks

```shell
node --test "tests/*.test.mjs"
node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json --check
```

Official conformance check (clone `https://github.com/cognizant-ai-labs/agentic-web` first):

```shell
node conformance/check_site.mjs http://127.0.0.1:8080/ --local-site --scripted-only
# after hosting (with a real model request, P2):
CONFORMANCE_OTARI_API_KEY=<key> node conformance/check_site.mjs https://your.site/
```

### Host it (any static HTTPS host)

The site is the repository root. No build step, no environment variables.

- **GitHub Pages (simplest):** repo `pmg65247/agent-passport` → Settings → Pages → Source "Deploy from a
  branch" → branch `main`, folder `/ (root)` → Save. URL: `https://pmg65247.github.io/agent-passport/`.
  GitHub Pages serves project sites with `Access-Control-Allow-Origin: *`.
- **Netlify / Cloudflare Pages / Vercel:** connect the repo, publish directory `.`, no build command.
  Add the `_headers` block from the README (CORS on `agent-manifest.json`, `agent_passport.network.json`,
  `links.json`, `agent-mcp.json`, `.well-known/*`, `passports/*`; CSP on `runtime/sandbox-worker.js`).
- Optional, after hosting: rebuild fixtures with your URL so shared tokens carry absolute passport URLs:
  `SITE_URL=https://your.site node scripts/build-fixtures.mjs && node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json && node --test "tests/*.test.mjs"`.

---

## 3. Changes Pushpit must make

1. **Create/confirm the public repo** `agent-passport` on GitHub as `pmg65247`, push the `main` branch
   (the commit history is already in the local git repo), and enable GitHub Pages (or another static host).
2. **Nothing else is required for the site to work.** There is no API key in the repo, no backend, no
   database, no account.
3. **Yourself (pushpit@example) — no backend keys to set.** For the chat, each *visitor* enters their own LLM
   key in ⚙ AI model settings. The manifest's default router is hosted Otari
   (`https://api.otari.ai/api/v1`, default model `alibaba/qwen3.8-flash`), the same default the challenge's
   examples use. If you want a different default model, edit `llm_config.model_name` in
   `agent_passport.hocon`, rebuild, and copy the same change nowhere else (the manifest does not hold a model).
4. **Optional: your own demo domain in fixtures** — run the `SITE_URL=…` rebuild command above if you want
   demo tokens to carry absolute URLs. Without it everything still works; the relative URLs resolve against
   whatever site serves the page.
5. **If you create a passport you want listed in the directory for everyone:** put its JSON in `passports/`,
   add it to the `specs` list in `scripts/build-fixtures.mjs` and rebuild (this regenerates the directory key
   and all demo keys — commit the result and redeploy), or host it and let people verify by pasting its JSON.
6. **Record the demo video** (script in `SUBMISSION.md`), upload to YouTube, and **submit on Devpost**
   with the live URL, repo URL, screenshots and video URL before **Jan 11, 2027, 8:00 a.m. PT**.

---

## 4. Anything needed from you

Nothing is blocking. Two nice-to-haves:

- A **live HTTPS URL** (GitHub Pages or similar) so the submission has a public URL and the conformance
  check can be run against it.
- Optional: **one Otari (or other OpenAI-compatible) key** for the judge/real-model conformance check
  (`P2 page.model`), and for a 10-second live chat shot in the video. Use a key with a low spending limit
  and never commit it.

---

## 5. What would make it ten times better — ranked (done vs. left)

### Implemented in this submission (already done)

1. **Real cryptography, not a mockup.** Ed25519 (ECDSA P-256 fallback) via Web Crypto; non-extractable
   private keys stored as `CryptoKey` objects in IndexedDB; canonical JSON signing; RFC-7638-style key
   fingerprints; signed directory and signed revocation list; tamper tests that genuinely break seals.
2. **A no-key live demo that tells a story.** Three genuine agents + one rogue clone + one expired + one
   revoked, with a before/after reveal and a one-click tamper test. This is the strongest hook for judges
   and needs zero setup.
3. **A working open agent network with BYOK.** Four-agent HOCON/JSON network on the challenge's reference
   runtime; 7 registered `website_*` actions; irreversible revoke isolated behind the browser's own
   confirmation dialog; passes the official Stage 1 check (files + scripted page).
4. **Full passport lifecycle in the browser.** Create → seal → download → import (with seal check) → sign a
   reply → share token/link → verify in another tab → rank → revoke locally.
5. **Explainable trust.** Every score point and deduction is shown; hard caps stop a pretty score from
   hiding a bad seal, revocation or identity conflict.
6. **Portable share links.** `#verify=ap1.…` links open the verifier, fill the token and show the result.
7. **Tests and evidence.** 23 unit tests, a build check, an official conformance PASS, and a real-browser
   e2e script that takes the screenshots.

### Left for later (ranked by impact)

1. **A hosted notary / transparency log for revocations and directory updates** (small Cloudflare Worker or
   static-generated log): today a browser revocation is local, and the directory key is generated at build
   time. A real directory would keep its signing key in an HSM/KMS, publish a log with timestamps, and let
   owners submit revocations through a signed request. Biggest real-world gap.
2. **Cross-site passport fetching with consent and key pinning.** Let the verifier fetch an external
   passport URL (CORS-permitting) after an explicit origin consent card, pin its key on first use (TOFU),
   and show "key changed since last visit" — the browser extension/agent-client version of this is a
   natural second product.
3. **Key rotation and endorsement chains.** A passport signed by the old key when it rotates its key;
   a second agent or a university/org endorsing another passport ("vouched by X"), with the trust score
   counting valid endorsements. This creates a real web of trust.
4. **Agent-to-agent protocol glue:** load a peer's `agent_passport.network.json` over the runtime's
   existing peer-link flow (the manifest is already peer-policy ready), and expose `verify_signed_message`
   as an MCP/WebMCP tool so other sites and coding agents can call it. Also an A2A Agent Card at
   `/.well-known/agent-card.json`.
5. **More key options:** passkey/WebAuthn-wrapped private keys (non-exportable in the platform
   authenticator), hardware-backed signing, and P-256/Ed25519 multicodec `did:key` export so the same
   passport works with DID tools.
6. **Passport QR codes and a printable card** for events/hackathons: scan to verify a reply on a phone.
7. **Publishing flow built into the creator:** a "Publish to my GitHub Pages" button that opens a
   pre-filled PR/upload, or a tiny optional same-origin server endpoint for those who want one-click
   hosting, plus automatic signing of the directory entry.
8. **Deeper scoring with user-set policies:** per-visitor policy profiles ("only listed-contact agents,
   read-only, no irreversible tools"), time-decay for old passports, and a diff view between two versions
   of a passport.
9. **Automated visual regression + accessibility sweep** in CI (axe + Playwright) and a language switch for
   plain-language verdicts.

---

## GitHub

See the final chat message for whether the push to `pmg65247/agent-passport` succeeded. If the remote
exists, the repo is public and MIT. If not, push the local `main` branch with your own credentials:

```shell
git remote add origin https://github.com/pmg65247/agent-passport.git   # if missing
git push -u origin main
```

Only this repo is touched. No other repository is modified.
