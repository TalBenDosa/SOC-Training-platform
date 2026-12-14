/**
 * Wave Q (Tal 2026-12-14: "the moment a tool says suspicious, you already know the scenario's verdict for sure").
 * Engine labels appear about as often on non-malicious cases as on malicious ones, at every level (G73); tool data
 * carries no verdict words, except a real product term that a non-malicious case at the same level also shows (G74);
 * the Tools panel draws every engine label in one neutral style.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkQLabels, checkQToolWords, engineLabels, labelShares } from "../../../scripts/phish-gate-q";
import { PHISH_CASES } from "./cases";
import type { PhishCase, PhishKey } from "./types";

const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  const dir = join(__dirname, "keys");
  for (const f of readdirSync(dir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(dir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});
const caseOf = (id: string) => PHISH_CASES.find(c => c.id === id)!;
const run = (fn: (report: (code: string, id: string, m: string) => void) => void) => { const out: string[] = []; fn((code, id, m) => out.push(`${code} ${id} ${m}`)); return out; };
const allKeys = () => [...keys.values()];
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));

describe("G73: an engine label never decides a case", () => {
  it("the catalogue is balanced at every level", () => {
    expect(run(r => checkQLabels(PHISH_CASES, allKeys(), r))).toEqual([]);
    for (const s of labelShares(PHISH_CASES, allKeys())) {
      expect(s.mal[0], `${s.level}: some malicious cases show no label`).toBeLessThan(s.mal[1]);
      expect(s.non[0], `${s.level}: some non-malicious cases show a label`).toBeGreaterThan(0);
    }
  });
  it("fails when every malicious case gets a suspicious label back", () => {
    const cases = PHISH_CASES.map(c => {
      if (keys.get(c.id)?.verdict !== "malicious") return c;
      const d = clone(c) as PhishCase;
      if (d.tools.domains[0]) d.tools.domains[0].reputation[0] = { engine: "Arclight", verdict: "suspicious" };
      return d;
    });
    expect(run(r => checkQLabels(cases, allKeys(), r)).join("\n")).toMatch(/G73/);
  });
  it("counts a hash lookup line as an engine label", () => {
    expect(engineLabels(caseOf("container-booking-reply")).flagged).toBe(true);
    const c = clone(caseOf("payroll-register-message")) as PhishCase;
    expect(engineLabels(c).flagged).toBe(false);
  });
});

describe("G74: no verdict words in tool data", () => {
  it("the catalogue is clean", () => {
    expect(run(r => checkQToolWords(PHISH_CASES, allKeys(), r))).toEqual([]);
  });
  it("fails a reputation note written as a judgement", () => {
    const c = clone(caseOf("parcel-address-text")) as PhishCase;
    c.tools.domains[0].reputation[1] = { engine: "Vigilo", verdict: "unrated", note: "Newly registered" };
    expect(run(r => checkQToolWords([c], allKeys(), r)).join("\n")).toMatch(/newly registered/i);
  });
  it("fails a sandbox note that names the verdict", () => {
    const c = clone(caseOf("booking-card-page")) as PhishCase;
    c.tools.urls[0].screenshotNote = "A phishing page asking for card data.";
    expect(run(r => checkQToolWords([c], allKeys(), r)).join("\n")).toMatch(/phishing/);
  });
  it("allows a real product term only where a non-malicious case at that level shows it", () => {
    // The Defender alert title appears on the advanced paste-and-run case and on an advanced legitimate case.
    expect(run(r => checkQToolWords(PHISH_CASES.filter(c => c.level === "advanced"), allKeys(), r))).toEqual([]);
    // Without the legitimate one, the title alone decides the malicious case.
    const without = PHISH_CASES.filter(c => c.level === "advanced" && c.id !== "portal-check-page");
    expect(run(r => checkQToolWords(without, allKeys(), r)).join("\n")).toMatch(/G74 guest-photos-page/);
  });
});

describe("D3: the Tools panel draws engine labels in one neutral style", () => {
  it("has no per-verdict colour for reputation labels", () => {
    const src = readFileSync(join(__dirname, "../../components/phishing/ToolsPanel.tsx"), "utf8");
    expect(src).not.toMatch(/VERDICT_CLS/);
    const rep = src.slice(src.indexOf("function Reputation"), src.indexOf("function DomainTool"));
    expect(rep).not.toMatch(/r\.verdict\]/);
    expect(rep).not.toMatch(/rose-|amber-|emerald-/);
  });
});
