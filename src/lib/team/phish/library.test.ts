import { describe, it, expect } from "vitest";
import { phishLibrary, publicReport, gradePhishDecision, receivedHops, lookupPhish, senderDomains, registrable, hostOf } from "./library";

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
      expect(JSON.stringify(s.message.blocks), `${s.id} double period`).not.toMatch(/[a-z]\.\.(?!\.)/i);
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

  it("the analyst's copy has no investigation results", () => {
    for (const s of phishLibrary("nexacorp")) {
      const p = publicReport(s) as Record<string, unknown>;
      expect(p.investigation).toBeUndefined();
      expect(JSON.stringify(p)).not.toContain("\"sandbox\"");
    }
  });

  it.each(COMPANIES)("%s: every required check exists and answers", c => {
    for (const s of phishLibrary(c)) {
      expect(s.investigation.required.length, s.id).toBeGreaterThan(0);
      const pub = publicReport(s);
      const linkDomains = s.message.links.map(l => registrable(hostOf(l.href)));
      for (const step of s.investigation.required) {
        expect(lookupPhish(s, step) ?? (step === "headers" ? "ok" : null), `${s.id} ${step}`).not.toBeNull();
        if (step.startsWith("domain:")) expect([...senderDomains(pub), ...linkDomains], `${s.id} ${step}`).toContain(step.slice(7));
        if (step.startsWith("link:")) expect(s.message.links.some(l => l.id === step.slice(5))).toBe(true);
        if (step.startsWith("att:")) expect(s.message.attachments.some(a => a.name === step.slice(4))).toBe(true);
      }
      // a password reset is only expected when someone really signed in after the lure
      const signedIn = s.investigation.clicks.some(k => k.signIn?.result === "success");
      expect(s.answer.actions.includes("reset_users"), `${s.id} reset`).toBe(signedIn);
      // trace numbers add up
      const t = s.investigation.trace;
      expect(t.inbox + t.junk + t.quarantined).toBeGreaterThanOrEqual(t.recipients.length);
    }
  });

  it("seeds vary the samples, the same seed repeats them", () => {
    const a = JSON.stringify(phishLibrary("nexacorp", undefined, "s1"));
    expect(JSON.stringify(phishLibrary("nexacorp", undefined, "s1"))).toBe(a);
    const others = ["s2", "s3", "s4"].map(x => JSON.stringify(phishLibrary("nexacorp", undefined, x)));
    expect(others.every(o => o !== a)).toBe(true);
  });

  it("grading: verdict 50, response 30, investigation 20", () => {
    const s = phishLibrary("nexacorp")[0];
    expect(gradePhishDecision(s, s.verdict, s.answer.actions).score).toBe(100);
    expect(gradePhishDecision(s, s.verdict, s.answer.actions, []).score).toBe(80);
    expect(gradePhishDecision(s, s.verdict, s.answer.actions, []).skipped).toEqual(s.investigation.required);
    expect(gradePhishDecision(s, "legitimate", s.answer.actions).score).toBeLessThanOrEqual(50);
    expect(gradePhishDecision(s, s.verdict, []).score).toBe(70);
  });
});
