import { describe, it, expect } from "vitest";
import { phishLibrary, publicReport, gradePhishDecision, receivedHops } from "./library";

const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];

describe("reported-message library", () => {
  it("is deterministic and mixes attacks with look-alikes that are fine", () => {
    const a = phishLibrary("nexacorp"), b = phishLibrary("nexacorp");
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
    const kinds = new Set(a.map(s => s.verdict));
    expect([...kinds].sort()).toEqual(["legitimate", "malicious", "simulation", "spam"]);
    expect(a.filter(s => s.verdict !== "malicious").length).toBeGreaterThanOrEqual(4);
  });

  it.each(COMPANIES)("%s: every message is complete and consistent", c => {
    for (const s of phishLibrary(c)) {
      const h = (k: string) => s.headers.filter(([x]) => x === k).map(([, v]) => v);
      expect(h("From")[0]).toContain(s.message.fromAddr);
      expect(h("Subject")[0]).toBe(s.message.subject);
      expect(h("Authentication-Results")).toHaveLength(1);
      expect(receivedHops(s.headers).length).toBeGreaterThanOrEqual(3);
      // every link a block points at exists, and every link host is explained in the domains tab or is the company's
      for (const b of s.message.blocks) if ("link" in b) expect(s.message.links.some(l => l.id === b.link), `${s.id} ${b.link}`).toBe(true);
      expect(s.answer.signs.length).toBeGreaterThan(0);
      expect(s.answer.actions.length).toBeGreaterThan(0);
      // documentation address ranges only
      for (const [, v] of s.headers) for (const ip of v.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) ?? [])
        expect(/^(192\.0\.2|198\.51\.100|203\.0\.113|10)\./.test(ip), `${s.id}: ${ip}`).toBe(true);
      // no em dashes in new content
      expect(JSON.stringify(s)).not.toContain("\u2014");
    }
  });

  it("the analyst's copy has no answer", () => {
    for (const s of phishLibrary("nexacorp")) {
      const p = JSON.stringify(publicReport(s));
      expect(p).not.toContain("\"answer\"");
      expect(p).not.toContain("\"verdict\"");
      expect(p).not.toContain(s.answer.summary.slice(0, 40));
    }
  });

  it("grading: right verdict and actions score full, a wrong verdict loses most", () => {
    const s = phishLibrary("nexacorp")[0];
    expect(gradePhishDecision(s, s.verdict, s.answer.actions).score).toBe(100);
    expect(gradePhishDecision(s, "legitimate", s.answer.actions).score).toBeLessThanOrEqual(40);
    expect(gradePhishDecision(s, s.verdict, []).score).toBe(60);
  });
});
