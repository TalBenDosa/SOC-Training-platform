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

// ── Wave Q items A and B: the visible artifact does not decide; the tools do. ──
import { caseGlossary } from "./guidance";
import { CLEAR_REASONS } from "./types";
const caseQ = (id: string): PhishCase => PHISH_CASES.find(c => c.id === id)!;
const recordsText = (c: PhishCase) => JSON.stringify(c.tools.businessRecords ?? []);

describe("wave Q, item A: no give-away on the artifact", () => {
  it("ceo-quick-task keeps the Reply-To out of the visible message (raw headers only) and shows earlier purchases", () => {
    const a = caseQ("ceo-quick-task").artifact;
    if (a.kind !== "email") throw new Error("email");
    expect(a.replyTo).toBeUndefined();
    expect(a.rawHeaders).toMatch(/^Reply-To:/m);
    expect(recordsText(caseQ("ceo-quick-task"))).toMatch(/EXP-2025-1187/);
    const k = keys.get("ceo-quick-task")!;
    expect(k.actions.required.some(x => typeof x === "object" && x.action === "fix_mail_filter_gap" && x.optional)).toBe(true);
  });
  it("network-message-page sits on a host only the tools can place, and settles which password was reused", () => {
    const c = caseQ("network-message-page");
    if (c.artifact.kind !== "web") throw new Error("web");
    expect(c.artifact.url).toMatch(/^https:\/\/view\.wvmessages\.com\//);
    // Wave R: the genuine path (wvmsg.net to www.workvine.io) is shown by her own earlier message, not stated as a rule.
    expect(c.tools.proxyLogs?.some(r => r.url.startsWith("https://wvmsg.net/"))).toBe(true);
    expect(recordsText(c)).toMatch(/Her work \(Google Workspace\) password is a different one/);
    const req = keys.get("network-message-page")!.actions.required;
    expect(req).toContain("reset_outside_account");
    expect(req.some(x => typeof x === "object" && x.action === "reset_credentials" && x.optional)).toBe(true);
  });
  it("authenticator-reregistration comes as the MFA vendor's own kind of mail; the KB says genuine ones are external too", () => {
    const c = caseQ("authenticator-reregistration");
    if (c.artifact.kind !== "email") throw new Error("email");
    expect(c.artifact.fromName).toBe("Loqvane");
    expect(recordsText(c)).toMatch(/no-reply@notify\.loqvane\.io, with an \[EXTERNAL\] banner/);
    expect(c.tools.mailboxSearch!.rows.some(r => r.sender === "no-reply@notify.loqvane.io")).toBe(true);
  });
  it("mailbox-storage-notice: the outsourced desk mails from outside, so the banner is not an indicator", () => {
    const c = caseQ("mailbox-storage-notice");
    expect(recordsText(c)).toMatch(/fenmarrow-servicedesk\.co\.uk/);
    const k = keys.get("mailbox-storage-notice")!;
    expect(k.indicators.some(i => i.spots.includes("s4"))).toBe(false);
    expect((k.decoys ?? []).some(d => d.spot === "s4")).toBe(true);
  });
  it("streaming-payment-update uses Flickwave's greeting and no billing-word sender; no reputation indicator remains", () => {
    const c = caseQ("streaming-payment-update");
    if (c.artifact.kind !== "email") throw new Error("email");
    expect(c.artifact.fromAddress).not.toMatch(/billing/);
    expect(JSON.stringify(c.artifact.body)).toMatch(/Hi Sabine,/);
    expect(keys.get("streaming-payment-update")!.indicators.some(i => i.type === "bad_reputation")).toBe(false);
  });
});

describe("wave Q, item B: fairness", () => {
  it("contest-vote-text has Hannah's own account of what happened", () => {
    expect(recordsText(caseQ("contest-vote-text"))).toMatch(/registered on another phone/);
  });
  it("the sender's own app or portal is a clear reason, used on social-page-notice", () => {
    expect(CLEAR_REASONS.sender_portal_confirms.label).toBe("The sender's own app or portal shows the same request");
    expect(keys.get("social-page-notice")!.clears!.some(c => c.reason === "sender_portal_confirms" && c.spots.includes("e6"))).toBe(true);
  });
  it("the glossary covers the terms the beginner and intermediate cases show", () => {
    const terms = (id: string) => caseGlossary(caseQ(id)).map(t => t.term);
    expect(terms("parcel-address-text")).toContain("User agent");
    expect(terms("social-page-notice")).toContain("X-Spamd-Bar / X-Spam-Level");
    expect(terms("streaming-payment-update")).toContain("X-Spamd-Bar / X-Spam-Level");
    expect(terms("staff-portal-login")).toEqual(expect.arrayContaining(["login_hint", "client_id", "Relying party"]));
    expect(terms("mailbox-storage-notice")).toContain("AuthAs");
    expect(caseGlossary(caseQ("staff-portal-login")).find(t => t.term === "login_hint")!.def).toMatch(/the owner of the host decides; login_hint only fills in your address/);
  });
  it("booking-card-page: the second recipient's message opens", () => {
    const mb = caseQ("booking-card-page").tools.mailboxSearch!;
    const row = mb.rows.find(r => r.recipient === "b.wilczarski@wirbonia.pl" && r.open);
    expect(row).toBeTruthy();
    expect(mb.messages!.some(m => m.id === row!.open && m.to === "b.wilczarski@wirbonia.pl")).toBe(true);
  });
});
