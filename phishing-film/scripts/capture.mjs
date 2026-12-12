/**
 * Captures the real /phishing pages for the demo film (ONBOARDING-SPEC D1). Runs against the local
 * preview (default http://localhost:3821, override with BASE=...), on the practice case only, so no
 * listed case is shown or spoiled. Writes public/screens/*.png (2x) and src/layout.json (rects in CSS
 * px of a 1280x720 viewport, which is also the film's frame). Re-run after any UI change.
 *
 *   node scripts/capture.mjs            (uses Playwright's Chromium; CHROME=<path> to pick a binary)
 */
import { chromium } from "playwright";
import { existsSync, mkdirSync, readdirSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const BASE = process.env.BASE ?? "http://localhost:3821";
const CASE = "how-it-works";
const OUT = new URL("../public/screens/", import.meta.url);
const LAYOUT = new URL("../src/layout.json", import.meta.url);
mkdirSync(OUT, { recursive: true });

function chromePath() {
  if (process.env.CHROME) return process.env.CHROME;
  const root = join(homedir(), "AppData/Local/ms-playwright");
  if (!existsSync(root)) return undefined;
  const dirs = readdirSync(root).filter(d => /^chromium-\d+$/.test(d)).sort().reverse();
  for (const d of dirs) { const p = join(root, d, "chrome-win64/chrome.exe"); if (existsSync(p)) return p; }
  return undefined;
}

const browser = await chromium.launch({ executablePath: chromePath() });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 2, reducedMotion: "reduce" });
// The film shows the page without the tour or the first-visit sweep, and without dev overlays.
await ctx.addInitScript(() => {
  try { localStorage.setItem("hts.phish.tour.v1", JSON.stringify({ status: "done", at: 1, swept: true })); localStorage.setItem("hts.phish.intro.v1", JSON.stringify({ welcome: 1, demo: 1 })); } catch {}
});
const page = await ctx.newPage();
const CSS = "nextjs-portal, [data-nextjs-dev-tools-button], [data-nextjs-toast] { display: none !important; } * { caret-color: transparent !important; }";

const layout = {};
const rect = async (sel) => {
  const el = typeof sel === "string" ? page.locator(sel).first() : sel;
  const b = await el.boundingBox();
  return b ? [Math.round(b.x), Math.round(b.y), Math.round(b.width), Math.round(b.height)] : null;
};
async function shot(name, rects = {}) {
  await page.waitForTimeout(450);
  const r = {};
  for (const [k, sel] of Object.entries(rects)) r[k] = await rect(sel);
  await page.screenshot({ path: fileURLToPath(new URL(`${name}.png`, OUT)) });
  layout[name] = r;
  console.log("shot", name, JSON.stringify(r));
}
async function open(path) {
  await page.goto(`${BASE}${path}`, { waitUntil: "networkidle", timeout: 180000 });
  await page.addStyleTag({ content: CSS });
  await page.waitForTimeout(800);
}
const scrollTo = async (sel, offset = 140) => {
  await page.evaluate(([s, o]) => { const el = document.querySelector(s); if (el) window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - o); }, [sel, offset]);
  await page.waitForTimeout(300);
};

// 1. The list page: the four steps and the first case.
await open("/phishing");
await shot("list", { strip: "ol[aria-labelledby=phish-flow-strip]", start: "a:has-text('Start here'), a:has-text('Continue')" });

// 2. The case: ticket, flow bar, message.
await open(`/phishing/${CASE}`);
await shot("case", { ticket: "[data-tour=ticket]", artifact: "[data-tour=artifact]", bar: "[data-flowbar]" });

// 3. Every part is clickable: the toggle, then the hover tag on the sender.
await scrollTo("[data-tour=artifact]", 200);
await page.getByRole("button", { name: "Show clickable parts" }).click();
await shot("parts", { toggle: "button:has-text('Hide clickable parts')", artifact: "[data-tour=artifact]", sender: '[data-tour=artifact] [data-spot="s1"]' });
await page.getByRole("button", { name: "Hide clickable parts" }).click();
await page.locator('[data-tour=artifact] [data-spot="s1"]').hover();
await shot("hover", { sender: '[data-tour=artifact] [data-spot="s1"]' });
// The hover tag has made its point: switch it off for the rest of the capture (it is per session).
await page.evaluate(() => sessionStorage.setItem("hts.phish.markHints", "99"));
await page.mouse.move(5, 400);

// 4. Say what it shows: the label picker on the sender.
await page.locator('[data-tour=artifact] [data-spot="s1"]').click();
await page.fill("#label-search", "look-alike");
await shot("picker", { sender: '[data-tour=artifact] [data-spot="s1"]', picker: '[role=dialog][aria-label="Label this part"]', search: "#label-search", option: "[role=option]" });
await page.keyboard.press("Enter");
await shot("labeled", { picker: '[role=dialog][aria-label="Label this part"]', chip: '[aria-label="Labels on this part"]', done: '[role=dialog][aria-label="Label this part"] button:has-text("Done")' });
await page.locator('[role=dialog][aria-label="Label this part"]').getByRole("button", { name: "Done", exact: true }).click();
await page.mouse.move(5, 400);
await shot("marked", { sender: '[data-tour=artifact] [data-spot="s1"]', marks: "[data-flowbar] button:has-text('Marks')", bar: "[data-flowbar]" });

// 5. A benign part: the footer link, Checked: benign with a reason.
await scrollTo('[data-tour=artifact] [data-spot="s13"]', 420);
await page.locator('[data-tour=artifact] [data-spot="s13"]').click();
await page.getByRole("tab", { name: "Checked: benign" }).click();
await page.getByRole("button", { name: /The domain or number belongs to the claimed sender/ }).click();
await shot("benign", { part: '[data-tour=artifact] [data-spot="s13"]', picker: '[role=dialog][aria-label="Label this part"]', tab: "[role=tab]:has-text('Checked: benign')", reason: "button[aria-pressed=true]" });
await page.locator('[role=dialog][aria-label="Label this part"]').getByRole("button", { name: "Done", exact: true }).click();
await page.mouse.move(5, 400);

// 6. Check with tools: Headers, then a domain lookup.
await page.evaluate(() => window.scrollTo(0, 0));
await scrollTo("[data-tour=tools]", 200);
await shot("headers", { tools: "[data-tour=tools]", headersTab: "[data-tour=tools] [role=tab]:has-text('Headers')", panel: "aside:has([data-tour=tools])" });
await page.locator("[data-tour=tools] [role=tab]", { hasText: "Domain lookup" }).click();
await page.fill("#phish-domain", "tripsella-booking.com");
await page.getByRole("button", { name: "Look up" }).click();
await page.waitForTimeout(400);
await shot("domain", { tab: "[data-tour=tools] [role=tab]:has-text('Domain lookup')", input: "#phish-domain", lookup: "button:has-text('Look up')", whois: "aside:has([data-tour=tools]) [data-spot]" });

// 7. Decide and respond.
await page.locator("[data-flowbar] [data-tour=decide]").click();
await page.waitForTimeout(500);
await shot("sheet", { decide: "[data-flowbar] [data-tour=decide]", sheet: "#phish-decide-sheet" });
await page.locator("#phish-decide-sheet [role=radio]", { hasText: "Malicious" }).click();
for (const t of ["Block the sender", "Block at the web proxy", "Purge the message from all mailboxes", "Search proxy and mail logs"]) {
  const l = page.locator("#phish-decide-sheet label", { hasText: t }).first();
  if (await l.count()) await l.click();
}
await page.evaluate(() => { const b = document.querySelector("#phish-decide-sheet .overflow-y-auto"); if (b) b.scrollTop = b.scrollHeight; });
await shot("decided", { sheet: "#phish-decide-sheet", close: "button:has-text('Close the case')", bar: "[data-flowbar]" });

// 8. The result and the debrief (debrief text blurred: the film shows the shape, not the answers).
await page.getByRole("button", { name: "Close the case" }).click();
await page.waitForSelector("text=/\\/100/", { timeout: 60000 });
await page.waitForTimeout(800);
await page.addStyleTag({ content: "aside:has([aria-label='Investigation panel']) p, aside:has([aria-label='Investigation panel']) li { filter: blur(3.5px); }" });
await shot("result", { banner: "div.rounded-xl:has(button:has-text('Investigate again'))", score: "text=/\\/100/", debrief: "aside:has([aria-label='Investigation panel'])" });

writeFileSync(LAYOUT, JSON.stringify(layout, null, 2));
await browser.close();
console.log("wrote", Object.keys(layout).length, "shots");
