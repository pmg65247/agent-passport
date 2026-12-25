# Agent Passport — Architecture

One static site. Two halves: a **deterministic workbench** that creates and checks passwords with real
crypto, and a **portable agent network** (the Passport Desk) that runs in the same browser tab and calls
the workbench through registered site actions.

## Text diagram

```text
                              VISITOR'S BROWSER (one static origin, HTTPS)
 +-----------------------------------------------------------------------------------------------+
 |  index.html + styles.css                                                                      |
 |                                                                                               |
 |  ┌─────────────────────────────── WORKBENCH (js/app.js, no LLM needed) ────────────────────┐  |
 |  │                                                                                          │  |
 |  │  Demo tab          Creator tab             Verifier tab           Trust tab              │  |
 |  │  passports/        form ─► createPassport  token/link ─► verify   rankTrust()            │  |
 |  │  demo.json         ─► seal (Ed25519)        ─► verifySignedMessage   ─► score + reasons   │  |
 |  │  + index.json      ─► KeyStore (IndexedDB)  own reply ─► signAs()                         │  |
 |  │  + revocations.json                                                                      │  |
 |  │         │                 │                        ▲                    │                │  |
 |  │         └─────────────────┴────── App.page ────────┴────────────────────┘                │  |
 |  └───────────────────────────────────────▲──────────────────────────────────────────────────┘  |
 |                                          │ website_* actions (site-actions.js)                 |
 |  ┌───────────────────────────────────────┴──────────────────────────────────────────────────┐  |
 |  │  PASSPORT DESK — agent network in runtime/ (reference nsDeploy runtime)                   │  |
 |  │  passport_concierge (front) ──► identity_issuer  (create / sign / revoke)                 │  |
 |  │                  ├────────────► seal_verifier    (verify / lookup)                        │  |
 |  │                  └────────────► trust_analyst    (rank, compare)                          │  |
 |  │  reads: agent-manifest.json, agent_passport.network.json, links.json (same origin)        │  |
 |  │  BYOK: key from localStorage ──► chosen LLM router only (e.g. api.otari.ai)               │  |
 |  └──────────────────────────────────────────────────────────────────────────────────────────┘  |
 +-----------------------------------------------------------------------------------------------+
          │  fetch (same origin, public, CORS *)                    │  model calls
          ▼                                                         ▼
  static files: passports/*.json, index.json,               visitor's LLM router
  revocations.json, demo.json, agent-manifest.json         (never this site; key never shared)
```

## Data model

### Passport (`passports/<id>.json`)

A public document in two layers.

1. **Agent-network layer** (Worldwide Agentic Web MVP spec §2): `metadata` (name, description, network
   name, passport schema) and `tools` (one agent with `function.description`, JSON-Schema
   `function.parameters`, `instructions` and a `tools` list naming its capabilities).
2. **Passport layer** (`passport` object): `schema` (`urn:agent-passport:1`), `id`, `name`, `owner`,
   `description`, `issued_at`, `expires_at`, `key` (`algorithm`, `key_id`, `public_key_jwk`),
   `capabilities` (`name`, `description`, `effect` = read | write | irreversible), `limits` (what it
   must never do), `contact_policy` (`anyone` or `listed` + allowed agents), `revocation.list_url` and
   `signature` (`algorithm`, `created_at`, `value`).

**Wax seal:** `signature.value = Ed25519(canonicalJSON(passport without passport.signature))`.
`key_id = base64url(SHA-256(JSON-thumbprint(public_key_jwk)))` (RFC 7638 style), so swapping the public
key under the same `key_id` breaks verification.

### Signed reply envelope (`ap1.` token)

```json
{
  "v": 1, "kind": "agent-signed-message",
  "passport_id": "aria-research",
  "key_id": "…", "passport_url": "passports/aria-research.json",
  "sent_at": "2026-12-25T06:00:00Z",
  "message": "…",
  "signature": { "algorithm": "Ed25519", "value": "…" }
}
```

`token = "ap1." + base64url(canonicalJSON(envelope))`. A share link is
`<site>/#verify=<token>`; the page reads the hash on load and verifies it. The seal covers every field
except `signature` itself, so changing the message, sender id, key id, passport link or time breaks it.

### Signed trust directory (`passports/index.json`) and revocation list (`passports/revocations.json`)

Both are canonical-JSON documents signed with the directory's Ed25519 key (`directory_key` in the index).
The directory maps each id to its canonical URL and public key. The revocation list names revoked
ids/keys with date and reason. A tampered revocation list fails its signature check and its entries are
ignored (fail closed).

## Verification algorithm (`verifySignedMessage`, js/passport.js)

```
input: token / link / envelope JSON
 1. decode token ─────────────── fail → MALFORMED
 2. resolve passport URL:
      explicit passport_url (visitor)  >  directory entry for passport_id  >  envelope.passport_url
    (same-origin only, or a visitor-pasted passport JSON)
                                 fail/load error → UNKNOWN_IDENTITY
 3. validate shape (metadata/tools/passport fields)
 4. registered identity: directory entry exists, key_id matches, URL matches
 5. passport wax seal: key_id == thumbprint(public key) AND signature verifies under public key
                                 seal bad → TAMPERED (passport itself was altered)
 6. key binding: envelope.passport_id == passport.id AND envelope.key_id == passport key_id
                 AND identity registered        key mismatch → WRONG_KEY (impersonation)
 7. reply wax seal: signature verifies over canonical envelope under the registered key
                                 bad → TAMPERED
 8. revocation: signed list entries + local (this-browser) revocations
                                 revoked → REVOKED
 9. validity: now within issued_at..expires_at, sent_at not in the future
                                 out of window → EXPIRED
10. otherwise → VALID
```

Every step appends `{id, label, ok, detail}` to `checks`; the page renders all of them. The decision is
made by this code, never by the LLM.

## Trust scoring (`trustScore`, `rankTrust`)

| Part | Points |
| --- | --- |
| Valid passport wax seal | 25 |
| Listed in signed directory with the same key | 20 |
| Inside validity dates | 15 |
| Not revoked | 15 |
| Declares at least one limit | 10 |
| Contact rule (`listed` 5, `anyone` 3) | 0–5 |
| Capabilities (all read 10, any write 6, any irreversible 2) | 0–10 |
| Modern key algorithm (Ed25519 5, ECDSA P-256 3) | 0–5 |
| `key_id` equals the real public-key fingerprint | 5 |

Hard caps: bad seal, revoked, or identity conflict → **15**; expired → **60**. Grades: 85+ High trust,
65+ Good, 40+ Use caution, below 40 Do not trust. Every point has a reason string shown in the UI.

## Agent network (`agent_passport.network.json`)

| Agent | Role | Tools |
| --- | --- | --- |
| `passport_concierge` (front) | Routes requests, answers from state | `website_get_passport_state`, `identity_issuer`, `seal_verifier`, `trust_analyst` |
| `identity_issuer` | Create passport, seal reply, revoke (isolates the irreversible action) | `website_get_passport_state`, `website_create_passport`, `website_sign_reply`, `website_revoke_passport` |
| `seal_verifier` | Verify a reply, look up one passport | `website_get_passport_state`, `website_verify_signed_message`, `website_lookup_passport` |
| `trust_analyst` | Rank and compare passports | `website_get_passport_state`, `website_rank_trust`, `website_lookup_passport` |

Site actions (`site-actions.js`) are thin wrappers over `App.page` methods. The runtime turns each into a
`website_<name>` tool only for the agents whose `tools` list names it. `revoke_passport` is marked
`irreversible`; `site.js` shows its own `<dialog>` with the agent, passport id, reason and effect, and
only then does the runtime run it.

## Key custody

- **Signing keys:** generated with Web Crypto (`Ed25519`, or `ECDSA P-256` if Ed25519 is unavailable).
  The page re-imports the private key as **non-extractable** and stores the `CryptoKey` object in
  IndexedDB (`js/store.js`). It can sign but cannot be read back by any script. If IndexedDB is blocked,
  the page falls back to a JWK in localStorage and says so.
- **LLM keys:** entered only in the runtime's ⚙ AI model settings, stored in the browser's localStorage by
  the runtime, attached only to requests to the chosen router. They never touch this site's files, the
  agent network, action arguments, prompts or traces.
- **Fixture keys:** `scripts/build-fixtures.mjs` makes fresh keys per run for the example agents and the
  directory, uses them in memory and discards them. Only public keys and signatures are written.

## Static hosting

No build step is required to host. Optional rebuilds:

- `node tools/build_network.mjs agent_passport.hocon --manifest agent-manifest.json` — rebuilds
  `agent_passport.network.json`, `.well-known/*`, `agent-mcp.json` and `bridge/*`.
- `SITE_URL=https://your.site node scripts/build-fixtures.mjs` — regenerates `passports/*`.

Required host headers are listed in the README (CORS on public JSON, worker CSP, HTTPS).
