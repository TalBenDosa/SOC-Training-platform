/**
 * Wave O (round 9 playtest fix list, 2026-12-14): what the Decide panel says is what the grader does.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkR11Bytes, checkR11Hosts, checkR11ProxyMode, checkR11Scope } from "../../../scripts/phish-gate-r11";
import { PHISH_CASES } from "./cases";
import { scopeCandidates } from "./collect";
import { gradePhish, GRADING_RULES, SCOPE_KINDS } from "./grade";
import { INDICATOR_TYPES, type PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;

describe("wave O gates hold on every shipped case", () => {
  it("G64-G67 report nothing", () => {
    const out: string[] = [];
    const rep = (code: string, id: string, m: string) => out.push(`${id} [${code}] ${m}`);
    for (const c of PHISH_CASES) {
      checkR11Hosts(c, rep); checkR11Bytes(c, rep); checkR11ProxyMode(c, rep);
      const k = keys.get(c.id); if (k) checkR11Scope(c, k, rep);
    }
    expect(out).toEqual([]);
  });
});

describe("item 1: the copied command is not in the page source", () => {
  const c = caseOf("guest-photos-page");
  const src = c.artifact.kind === "web" ? c.artifact.source ?? "" : "";
  it("the page fetches it from its own server at click time, with no encoding recipe", () => {
    expect(src).toMatch(/fetch\("\/a\/7Rk2Pq\/check/);
    expect(src).toMatch(/navigator\.clipboard\.writeText\(d\.ref\)/);
    expect(src).not.toMatch(/mshta|powershell|fromCharCode|atob|base64|\\x[0-9a-f]{2}/i);
  });
  it("the sandbox still shows the clipboard text and the one request the click sent", () => {
    const notes = c.tools.urls.map(u => u.screenshotNote ?? "").join(" ");
    expect(notes).toMatch(/Clipboard at the end of the session: 'mshta /);
    expect(notes).toMatch(/fetch 1/);
  });
  it("the reservation number is not offered as a host", () => {
    expect(scopeCandidates(c).hosts).not.toContain("TS-7305-2281");
    expect(scopeCandidates(caseOf("meeting-app-download")).hosts).not.toContain("SHA-256");
  });
});

describe("item 2: an account the attacker opened on a real platform has its own label", () => {
  it("the label exists next to the taken-over one, and the panel rule names both", () => {
    expect(INDICATOR_TYPES.attacker_account.family).toBe("Sender");
    expect(INDICATOR_TYPES.compromised_sender.label).toMatch(/taken over/);
    expect(GRADING_RULES.join(" ")).toMatch(/when no record shows which, either counts/);
  });
  it.each([
    ["guest-photos-page", "e35"], ["recruiter-message-link", "e14"], ["supply-agreement-envelope", "s1"], ["assistant-permissions-page", "s16"],
  ])("%s accepts the new label on %s, and where no record tells, the old one too", (id, spot) => {
    const k = keys.get(id)!;
    const lvl = caseOf(id).level;
    const g = (type: string) => gradePhish(k, { verdict: "malicious", flags: [{ spot, type: type as never }], actions: [] }, lvl);
    const ok = g("attacker_account").indicators.find(i => i.spots.includes(spot) && i.found);
    expect(ok?.typeCorrect, `${id} attacker_account`).toBe(true);
    if (id !== "assistant-permissions-page") expect(g("compromised_sender").indicators.find(i => i.spots.includes(spot) && i.found)?.typeCorrect, `${id} compromised_sender`).toBe(true);
  });
});

describe("item 3: one scope rule", () => {
  it("the hosts help and the Aftermath rule say the same thing", () => {
    const hosts = SCOPE_KINDS.find(s => s.key === "hosts")!.help;
    const accounts = SCOPE_KINDS.find(s => s.key === "accounts")!.help;
    expect(hosts).not.toMatch(/a file that can run code was saved/);
    expect(hosts).toMatch(/saved and never started does not put the device in scope/);
    expect(accounts).toMatch(/neither does downloading a file/);
    expect(GRADING_RULES.join(" ")).toMatch(/saved and never started puts neither in scope/);
    expect(GRADING_RULES.join(" ")).toMatch(/downloading is opening, not doing what the message asked/);
  });
  it("the grader matches: a downloaded file that never ran is not in scope", () => {
    const k = keys.get("meeting-app-download")!;
    expect(k.scope?.hosts).toEqual([]);
    expect(k.scope?.accounts).toEqual([]);
  });
});
