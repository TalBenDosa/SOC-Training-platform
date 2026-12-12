/** QA: drives the onboarding on the local preview (tour, Decide sheet, mobile, advanced chip, list, demo) and saves screenshots to out/check/. */
import { chromium } from "playwright";
import os from "node:os";
const exe = `${os.homedir()}/AppData/Local/ms-playwright/chromium-1248/chrome-win64/chrome.exe`;
const BASE = "http://localhost:3821";
const b = await chromium.launch({ executablePath: exe });
const logs = [];
async function page(vp) { const ctx = await b.newContext({ viewport: vp, deviceScaleFactor: 1 }); const p = await ctx.newPage(); p.on("pageerror", e => logs.push("PAGEERROR " + e.message)); p.on("console", m => { if (m.type() === "error" && !/404/.test(m.text())) logs.push(m.text()); }); return p; }
// Desktop: skip tour, mark, decide, close, results
let p = await page({ width: 1440, height: 900 });
await p.goto(`${BASE}/phishing/how-it-works`, { waitUntil: "networkidle", timeout: 120000 });
await p.waitForTimeout(1500);
await p.keyboard.press("Escape");
await p.waitForTimeout(600);
await p.screenshot({ path: "out/check/20-skipped.png" });
await p.locator("[data-tour=artifact] [data-spot]").first().hover();
await p.waitForTimeout(300);
await p.screenshot({ path: "out/check/21-hover.png" });
await p.locator('[data-tour=artifact] [data-spot="s1"]').click();
await p.waitForTimeout(500);
await p.fill("#label-search", "look-alike");
await p.keyboard.press("Enter");
await p.getByRole("button", { name: "Done", exact: true }).click();
await p.locator("[data-flowbar] [data-tour=decide]").click();
await p.waitForTimeout(600);
await p.screenshot({ path: "out/check/22-sheet.png" });
await p.locator(`#phish-decide-sheet [role=radio]`, { hasText: "Malicious" }).click();
for (const t of ["Block the sender", "Purge"]) { const l = p.locator("#phish-decide-sheet label", { hasText: t }).first(); if (await l.count()) await l.click(); }
await p.screenshot({ path: "out/check/23-sheet-filled.png" });
await p.getByRole("button", { name: "Close the case" }).click();
await p.waitForTimeout(2500);
await p.screenshot({ path: "out/check/24-result.png" });
// Mobile
p = await page({ width: 390, height: 844 });
await p.goto(`${BASE}/phishing/mailbox-storage-notice`, { waitUntil: "networkidle", timeout: 120000 });
await p.waitForTimeout(1500);
await p.screenshot({ path: "out/check/30-m-tour1.png" });
await p.locator("[data-phish-tour]").getByRole("button", { name: "Next", exact: true }).click(); await p.waitForTimeout(900);
await p.screenshot({ path: "out/check/31-m-tour2.png" });
await p.keyboard.press("Escape"); await p.waitForTimeout(700);
await p.screenshot({ path: "out/check/32-m-after.png" });
await p.locator("[data-flowbar-mobile] [data-tour=decide]").click(); await p.waitForTimeout(800);
await p.screenshot({ path: "out/check/33-m-sheet.png" });
// Advanced chip
p = await page({ width: 1440, height: 900 });
await p.goto(`${BASE}/phishing/sso-session-page`, { waitUntil: "networkidle", timeout: 120000 });
await p.waitForTimeout(1500);
await p.screenshot({ path: "out/check/40-adv.png" });
// List
await p.goto(`${BASE}/phishing`, { waitUntil: "networkidle", timeout: 120000 });
await p.waitForTimeout(800);
await p.screenshot({ path: "out/check/50-list.png" });
await p.getByRole("button", { name: "Watch the demo" }).click();
await p.waitForTimeout(2500);
console.log("video ready:", await p.evaluate(() => { const v = document.querySelector("video"); return v ? `${v.readyState} ${v.duration} tracks=${v.textTracks.length}` : "none"; }));
await p.screenshot({ path: "out/check/51-demo.png" });
console.log(logs.join("\n") || "no errors");
await b.close();
