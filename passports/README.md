# Passports

Public, static Agent Passport files.

| File | What it is |
| --- | --- |
| `index.json` | Signed trust directory. Maps each passport id to its canonical URL and public key. |
| `revocations.json` | Signed revocation list. Revoked ids/keys are listed with the reason and date. |
| `aria-research.json`, `ledger-guard.json`, `nova-tutor.json` | Active example passports. |
| `orbit-scheduler.json` | Example of an expired passport (valid seal, past its `expires_at`). |
| `quiz-sprite.json` | Example of a revoked passport (valid seal, on the revocation list). |
| `rogue-aria-clone.json` | The demo impostor. It copies Aria's id and look with its own key. The directory and verifier catch it. |
| `demo.json` | Signed demo replies used by the no-key live demo on the page. |

Every passport follows the agent-network JSON of the Worldwide Agentic Web MVP spec
(`metadata` + `tools`) and adds a `passport` block with identity, public key,
capabilities, limits, contact rule and a self-signature over the canonical JSON.

Rebuild all files with `SITE_URL=https://your.site/ node scripts/build-fixtures.mjs`.
