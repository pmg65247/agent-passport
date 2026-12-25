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
