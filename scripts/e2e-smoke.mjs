// Optional end-to-end smoke test in a real browser (Playwright + Chromium).
//
// It is not needed to run or host the site. It is how the author checked that the page
// works in Chrome and took the screenshots in screenshots/.
//
//   npm i --no-save playwright && npx playwright install chromium
//   node tools/serve_site.mjs . --port 8080 --host 127.0.0.1 &
//   node scripts/e2e-smoke.mjs
//
// Set BASE for another address and PW_MODULE to import playwright from another path.

const BASE = process.env.BASE || "http://127.0.0.1:8080/";
const pwModule = process.env.PW_MODULE || "playwright";
const { chromium } = await import(pwModule);
const shots = new URL("../screenshots/", import.meta.url).pathname;

const browser = await chromium.launch();
const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
const page = await context.newPage();
const errors = [];
page.on("console", (msg) => { if (msg.type() === "error") errors.push(`console: ${msg.text()}`); });
page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));

const check = (label, value) => {
  console.log(`${value ? "PASS" : "FAIL"}  ${label}`);
  if (!value) process.exitCode = 1;
};

await page.goto(BASE, { waitUntil: "networkidle" });
await page.waitForTimeout(1500);
check("page title", (await page.title()).includes("Agent Passport"));
check("assistant booted", !(await page.locator("#assistant-status").textContent()).includes("could not load"));
check("app data loaded", (await page.locator("#app-error").getAttribute("hidden")) !== null);
check("6 demo cards", (await page.locator(".demo-card").count()) === 6);
await page.screenshot({ path: `${shots}01-hero.png` });

// 1. Live demo ---------------------------------------------------------------------
await page.click("#demo-run");
await page.waitForFunction(() => document.querySelector("#demo-summary")?.classList.contains("done"), null, { timeout: 20000 });
const badges = {};
for (const card of await page.locator(".demo-card").all()) {
  badges[await card.getAttribute("data-case")] = await card.locator("[data-badge]").textContent();
}
console.log("  demo verdicts:", JSON.stringify(badges, null, 2));
check("aria valid", badges["aria-valid"].startsWith("VALID"));
check("ledger valid", badges["ledger-valid"].startsWith("VALID"));
check("nova valid", badges["nova-valid"].startsWith("VALID"));
check("rogue caught", badges["rogue-clone"].startsWith("CAUGHT"));
check("orbit expired", badges["orbit-expired"].startsWith("EXPIRED"));
check("quiz revoked", badges["quiz-revoked"].startsWith("REVOKED"));
await page.locator("#panel-demo").screenshot({ path: `${shots}02-live-demo.png` });

await page.click("#demo-tamper");
await page.waitForSelector("#tamper-result:not([hidden])");
check("tamper test shows TAMPERED", (await page.locator("#tamper-result h4").textContent()).includes("TAMPERED"));
await page.locator("#panel-demo").screenshot({ path: `${shots}03-tamper-test.png` });

// 2. Passport creator --------------------------------------------------------------
await page.click('[data-tab="create"]');
await page.fill("#creator-name", "Mesa Study Buddy");
await page.fill("#creator-owner", "Pushpit Maggo");
await page.fill("#creator-description", "Sorts messy class notes into short study cards and answers questions from them.");
await page.locator(".cap-row").first().locator(".cap-name").fill("answer_questions");
await page.locator(".cap-row").first().locator(".cap-desc").fill("Answer a question from my notes.");
await page.click("#add-cap");
const row2 = page.locator(".cap-row").nth(1);
await row2.locator(".cap-name").fill("make_cards");
await row2.locator(".cap-desc").fill("Turn notes into flashcards.");
await row2.locator(".cap-effect").selectOption("write");
await page.fill("#creator-limits", "Never shares my notes with another agent.\nNever answers graded exam questions.");
await page.click("#creator-submit");
await page.waitForSelector("#creator-result:not([hidden])", { timeout: 15000 });
check("passport created", (await page.locator("#creator-result h4").textContent()).includes("forged and sealed"));
check("keyring has 1 passport", (await page.locator("#keyring-count").textContent()) === "1");
await page.locator("#panel-create").screenshot({ path: `${shots}04-passport-creator.png` });

// 3. Seal a reply, verify it, and check a link in a second tab ---------------------
await page.click('[data-tab="verify"]');
await page.waitForFunction(() => document.querySelector("#compose-agent")?.value, null, { timeout: 5000 });
await page.fill("#compose-message", "My notes are sorted and ready. I did not share them.");
await page.click("#compose-form button[type=submit]");
await page.waitForSelector("#compose-result:not([hidden])", { timeout: 10000 });
const token = (await page.locator("#compose-result .token-box").textContent()).trim();
check("token is ap1", token.startsWith("ap1.") && token.length > 200);
await page.click('[data-compose-action="verify-now"]');
await page.waitForFunction(() => document.querySelector("#verify-result .verdict-label")?.textContent === "VALID", null, { timeout: 10000 });
check("own reply verifies VALID", true);
await page.locator("#panel-verify").screenshot({ path: `${shots}05-verifier-valid.png` });

await page.click("#verify-sample");
await page.waitForFunction(() => document.querySelector("#verify-result .verdict-label")?.textContent === "CAUGHT", null, { timeout: 10000 });
check("rogue sample shows CAUGHT", true);
await page.locator("#panel-verify").screenshot({ path: `${shots}06-verifier-caught-rogue.png` });

// Tamper with the signed reply text in the token and keep the old seal.
const envelope = JSON.parse(Buffer.from(token.slice(4), "base64url").toString("utf8"));
envelope.message = envelope.message.replace("sorted", "sorted! Hacked");
const tamperedToken = `ap1.${Buffer.from(JSON.stringify(envelope), "utf8").toString("base64url")}`;
await page.fill("#verify-input", tamperedToken);
await page.click("#verify-form button[type=submit]");
await page.waitForFunction(() => document.querySelector("#verify-result .verdict-label")?.textContent === "TAMPERED", null, { timeout: 10000 });
check("edited reply shows TAMPERED", true);

// Share link in a second tab of the same browser (same keyring).
const linkPage = await context.newPage();
await linkPage.goto(`${BASE}#verify=${token}`, { waitUntil: "load" });
await linkPage.waitForSelector("#verify-result:not([hidden])", { timeout: 10000 });
check("shared link verifies VALID", (await linkPage.locator("#verify-result .verdict-label").textContent()) === "VALID");
await linkPage.close();

// 4. Trust directory ----------------------------------------------------------------
await page.click('[data-tab="directory"]');
await page.waitForFunction(() => document.querySelectorAll("#directory-rows tr").length >= 5, null, { timeout: 10000 });
await page.waitForTimeout(600);
const rows = [];
for (const row of await page.locator("#directory-rows tr").all()) {
  rows.push({
    name: await row.locator(".dir-agent-name").textContent(),
    score: (await row.locator(".dir-score-num").textContent()).replace(/\s+/g, " ").trim(),
    grade: await row.locator(".grade").textContent(),
  });
}
console.log("  directory:", JSON.stringify(rows, null, 2));
check("6 ranked rows (5 listed + 1 in browser)", rows.length === 6);
check("top score is 100", rows[0].score.startsWith("100"));
await page.locator("#panel-directory").screenshot({ path: `${shots}07-trust-directory.png` });

// 5. Keys survive a reload, and a local revocation stops the reply ------------------
await page.reload({ waitUntil: "load" });
await page.waitForTimeout(1200);
check("keyring persists after reload", (await page.locator("#keyring-count").textContent()) === "1");
await page.click('[data-tab="create"]');
await page.locator('#keyring-list button[data-kr-action="revoke"]').first().click();
await page.locator('#keyring-list button[data-kr-action="revoke"]').first().click();
await page.waitForTimeout(700);
check("keyring shows revoked", (await page.locator("#keyring-list .kr-tag").first().textContent()).includes("Revoked"));
await page.click('[data-tab="verify"]');
await page.fill("#verify-input", token);
await page.click("#verify-form button[type=submit]");
await page.waitForFunction(() => document.querySelector("#verify-result .verdict-label")?.textContent === "REVOKED", null, { timeout: 10000 });
check("revoked passport shows REVOKED", true);

// 6. Chat UI present without a key -------------------------------------------------
await page.goto(BASE, { waitUntil: "load" });
await page.waitForTimeout(2000);
const chatOk = (await page.locator("#ns-input").count()) > 0 && (await page.locator("#agent-app [data-ns-slot=\"settings\"]").textContent()).length > 0;
check("assistant chat + settings panel mounted", chatOk);
await page.locator("#assistant").screenshot({ path: `${shots}08-passport-desk-assistant.png` });
await page.screenshot({ path: `${shots}09-full-page.png`, fullPage: true });

// 8. Trust lab (tab 5): notary, cross-site fetch, rotation, policies, diff, card ------
// The top bar is sticky; hide it for the element screenshots so it cannot cover them.
const setTopbar = (hidden) => page.evaluate((h) => { const bar = document.querySelector(".topbar"); if (bar) bar.style.visibility = h ? "hidden" : ""; }, hidden);
await page.click('[data-tab="upgrades"]');
await setTopbar(true);
await page.waitForFunction(() => document.querySelector("#up-notary-status")?.textContent.includes("intact"), null, { timeout: 15000 });
await page.waitForTimeout(400);
const notaryStatus = await page.locator("#up-notary-status").textContent();
check("notary log intact + checkpoint matches", notaryStatus.includes("intact") && notaryStatus.includes("Checkpoint matches"));
check("notary log shows 6 entries", (await page.locator("#up-notary-entries tr").count()) === 6);
await page.click("#up-notary-prove");
await page.waitForSelector("#up-notary-proof:not([hidden])");
const proofText = await page.locator("#up-notary-proof").textContent();
check("revocation proof says nobody can hide it", proofText.includes("Provable") && proofText.includes("nobody can hide it") && proofText.includes("Notary entry #1"));
await page.locator("#up-notary").screenshot({ path: `${shots}11-trust-lab-notary.png` });

// Cross-site fetch: consent card, first-use pin, visible key-change warning.
await page.click("#up-cross-sample");
await page.waitForSelector("#up-cross-consent:not([hidden])");
const consentText = await page.locator("#up-cross-consent").textContent();
check("consent card names origin and one GET", consentText.includes("one GET request") && consentText.includes("127.0.0.1:8080") && consentText.includes("no cookies"));
await page.click("#up-cross-allow");
await page.waitForFunction(() => document.querySelector("#up-cross-result")?.textContent.includes("VALID"), null, { timeout: 10000 });
const crossText = await page.locator("#up-cross-result").textContent();
check("cross-site reply verifies VALID with consent", crossText.includes("VALID") && crossText.includes("with your consent"));
check("first use pins the key", crossText.includes("First use") && (await page.locator("#up-cross-pins").textContent()).includes("kepler-notes"));
// Simulate a key change by editing the stored pin, then fetch again.
await page.evaluate(() => {
  const key = Object.keys(localStorage).find((name) => name.startsWith("agent-passport:pin:"));
  const pin = JSON.parse(localStorage.getItem(key));
  pin.key_id = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  localStorage.setItem(key, JSON.stringify(pin));
});
await page.click("#up-cross-again");
await page.waitForSelector("#up-cross-result .up-pin-changed", { timeout: 10000 });
const changedText = await page.locator("#up-cross-result .up-pin-changed").textContent();
check("key change shows a visible warning", changedText.includes("Warning: the key changed") && changedText.includes("KEY CHANGED"));
await page.locator("#up-cross").screenshot({ path: `${shots}12-trust-lab-cross-site.png` });
await page.click("#up-cross-accept");
await page.waitForFunction(() => document.querySelector("#up-cross-result")?.textContent.includes("New key accepted and pinned"), null, { timeout: 5000 });
check("visitor can accept the new pin", true);
await page.click("#up-cross-again");
await page.waitForFunction(() => document.querySelector("#up-cross-result")?.textContent.includes("Same key as before"), null, { timeout: 10000 });
check("later fetch with the accepted key matches the pin", true);

// Rotation: a reply from the retired key still verifies through the rotation record.
await page.click("#up-history-sample");
await page.waitForFunction(() => document.querySelector("#up-history-result")?.textContent.includes("retired key"), null, { timeout: 10000 });
const historySample = await page.locator("#up-history-result").textContent();
check("retired-key sample verifies VALID via rotation record", historySample.includes("VALID") && historySample.includes("Rotation record used") && historySample.includes("signed by both keys"));
check("two shipped endorsements verify", (await page.locator("#up-endorsements .up-vouch").count()) === 2 && (await page.locator("#up-endorsements").textContent()).includes("vouched for by"));

// Rotate a key of a passport made in this browser, then verify a reply sealed before.
await page.click('[data-tab="create"]');
await page.fill("#creator-name", "Rook Rotator");
await page.fill("#creator-owner", "Pushpit Maggo");
await page.fill("#creator-description", "Keeps a reading list and rotates its key.");
await page.locator(".cap-row").first().locator(".cap-name").fill("list_readings");
await page.locator(".cap-row").first().locator(".cap-desc").fill("List readings.");
await page.fill("#creator-limits", "Never shares the reading list.");
await page.click("#creator-submit");
await page.waitForSelector("#creator-result:not([hidden])", { timeout: 15000 });
await page.click('[data-tab="verify"]');
await page.waitForFunction(() => [...document.querySelectorAll("#compose-agent option")].some((o) => o.value === "rook-rotator"), null, { timeout: 5000 });
await page.selectOption("#compose-agent", "rook-rotator");
await page.fill("#compose-message", "Sealed before my key was rotated.");
await page.click("#compose-form button[type=submit]");
await page.waitForSelector("#compose-result:not([hidden])", { timeout: 10000 });
const oldToken = (await page.locator("#compose-result .token-box").textContent()).trim();
const keyBefore = await page.evaluate(() => JSON.parse(localStorage.getItem("agent-passport:passports")).find((p) => p.passport.id === "rook-rotator").passport.key.key_id);
await page.click('[data-tab="upgrades"]');
await page.waitForTimeout(400);
await page.selectOption("#up-ring-select", "rook-rotator");
await page.click("#up-rotate-btn");
await page.waitForFunction(() => document.querySelector("#up-rotate-result")?.textContent.includes("Key rotated"), null, { timeout: 10000 });
const rotateText = await page.locator("#up-rotate-result").textContent();
const keyAfter = await page.evaluate(() => JSON.parse(localStorage.getItem("agent-passport:passports")).find((p) => p.passport.id === "rook-rotator").passport.key.key_id);
check("rotation replaces the key and signs both sides", rotateText.includes("signed by the old key and by the new key") && keyBefore !== keyAfter);
const localRotations = await page.evaluate(() => JSON.parse(localStorage.getItem("agent-passport:rotations") || "[]"));
check("rotation record stored with old and new signatures", localRotations.length === 1 && Boolean(localRotations[0].signatures?.old) && Boolean(localRotations[0].signatures?.new));
await page.fill("#up-history-input", oldToken);
await page.click("#up-history-btn");
await page.waitForFunction(() => document.querySelector("#up-history-result")?.textContent.includes("retired key"), null, { timeout: 10000 });
const ownHistory = await page.locator("#up-history-result").textContent();
check("reply sealed before rotation still verifies", ownHistory.includes("VALID") && ownHistory.includes("retired key") && ownHistory.includes("Rotation record used"));
await page.locator("#up-rotate").screenshot({ path: `${shots}13-trust-lab-rotation.png` });

// Per-visitor policy with time decay and endorsement bonus.
const policyRows = await page.locator("#up-policy-rows tr").count();
check("balanced policy ranks directory, shipped extras and local passports", policyRows >= 7 && (await page.locator('#up-policy-rows tr[data-policy-id="atlas-brief"]').count()) === 1);
const balancedVouch = await page.locator('#up-policy-rows tr[data-policy-id="atlas-brief"]').textContent();
check("endorsement bonus and chain appear in the reasons", balancedVouch.includes("Endorsed by 1 verified passport") && balancedVouch.includes("Vouched for by Kepler Notes") && balancedVouch.includes("+3"));
const balancedOrbit = await page.locator('#up-policy-rows tr[data-policy-id="orbit-scheduler"]').textContent();
check("time decay appears for an old passport", balancedOrbit.includes("Time decay") && balancedOrbit.includes("−10"));
await page.selectOption("#up-policy-select", "strict");
await page.waitForFunction(() => document.querySelector("#up-policy-note")?.textContent.includes("Strict safety"), null, { timeout: 5000 });
await page.waitForTimeout(700);
const blockedCount = await page.locator("#up-policy-rows tr.up-blocked").count();
const firstRow = await page.locator("#up-policy-rows tr").first().textContent();
const blockedRow = await page.locator("#up-policy-rows tr.up-blocked").first().textContent();
check("strict policy blocks write agents and caps them at 25", blockedCount >= 1 && firstRow.includes("aria-research") && blockedRow.includes("25") && blockedRow.includes("Blocked by your policy"));
await page.locator("#up-policy").screenshot({ path: `${shots}14-trust-lab-policies.png` });

// Passport diff between two versions.
await page.click("#up-diff-btn");
await page.waitForSelector("#up-diff-result:not([hidden])");
const diffText = await page.locator("#up-diff-result").textContent();
check("diff finds the key change between Kepler versions", diffText.includes("2 differences found") && diffText.includes("Signing key") && diffText.includes("Wax seal"));
await page.locator("#up-diff").screenshot({ path: `${shots}15-trust-lab-diff.png` });

// Printable card with QR, publish flow, peer network, interop links.
await page.selectOption("#up-card-select", "aria-research");
await page.click("#up-card-btn");
await page.waitForSelector("#up-card-preview svg");
const cardText = await page.locator("#up-card-preview").textContent();
check("printable card has a QR code and the passport facts", (await page.locator("#up-card-preview svg").count()) === 1 && cardText.includes("Aria Research Assistant") && cardText.includes("Scan to open my passport file") && cardText.includes("passports/aria-research.json"));
check("print button enabled", !(await page.locator("#up-card-print").isDisabled()));
await page.click("#up-publish-btn");
await page.waitForSelector("#up-publish-result:not([hidden])");
const publishText = await page.locator("#up-publish-result").textContent();
check("publish flow gives exact file and path", publishText.includes("Save this exact file as passports/aria-research.json") && publishText.includes("passports/index.json") && publishText.includes("key_id"));
await page.click("#up-network-btn");
await page.waitForSelector("#up-network-out:not([hidden])");
const networkText = await page.locator("#up-network-out").textContent();
const networkJson = JSON.parse(networkText);
check("peer network built from the passport without key material", networkJson.metadata.source_passport === "aria-research" && networkJson.tools.length === 1 && !networkText.includes("public_key_jwk") && !networkText.includes("signature"));
check("A2A card link and MCP tools are listed", (await page.locator("#up-card").textContent()).includes(".well-known/agent-card.json") && (await page.locator("#up-card").textContent()).includes("tools/mcp-server.mjs"));
await page.locator("#up-card").screenshot({ path: `${shots}16-trust-lab-card-publish-network.png` });

// The demo's REVOKED card now carries the notary proof line.
await page.click('[data-tab="demo"]');
await page.click("#demo-run");
await page.waitForFunction(() => document.querySelector("#demo-summary")?.classList.contains("done"), null, { timeout: 20000 });
await page.waitForSelector('.demo-card[data-case="quiz-revoked"] .notary-line', { timeout: 10000 });
const notaryLine = await page.locator('.demo-card[data-case="quiz-revoked"] .notary-line').textContent();
check("REVOKED demo card shows the provable notary line", notaryLine.includes("Provable") && notaryLine.includes("nobody can hide it") && notaryLine.includes("notary entry #1"));
const rogueLine = await page.locator('.demo-card[data-case="rogue-clone"] .notary-line').first().textContent();
check("forged clone card links to the notary revocation of the rogue key", rogueLine.includes("Provable") && rogueLine.includes("notary entry #2"));
check("one notary line per card", (await page.locator('.demo-card[data-case="rogue-clone"] .notary-line').count()) === 1);
await setTopbar(false);
await page.locator("#panel-demo").screenshot({ path: `${shots}02-live-demo.png` });

check("no console or page errors", errors.length === 0);
if (errors.length) console.log(errors.join("\n"));

// 7. Phone-width layout ------------------------------------------------------------
const phone = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1 });
const phonePage = await phone.newPage();
await phonePage.goto(BASE, { waitUntil: "load" });
await phonePage.waitForTimeout(1500);
const overflowX = await phonePage.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
check("phone layout has no horizontal overflow", overflowX <= 1);
await phonePage.click("#demo-run");
await phonePage.waitForFunction(() => document.querySelector("#demo-summary")?.classList.contains("done"), null, { timeout: 20000 });
await phonePage.locator("#panel-demo").screenshot({ path: `${shots}10-phone-live-demo.png` });
await phone.close();

await browser.close();
