/**
 * Wave S (Tal 2026-12-14, round 12: "learners must reach the verdict on their own"). The three cases the message
 * decided get genuine look twins; the domain-versus-footer pattern shows on genuine cases too (G79); engines carry
 * facts (G80, in waveq.test.ts); lookup and proxy agree (G81); certificates sit on their own names (G82); the
 * first-contact tip never decides (G83); label and action examples tell no case's story (G84); the glossary shows
 * only what a case uses (G85); four Decide-panel rules; two new actions; the beginner Headers lines.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { LOOK_TWINS } from "../../../scripts/phish-gate-r10";
import { checkSCategories, checkSCertName, checkSExamples, checkSFirstContact, checkSFooterPattern, checkSGlossary, checkSSafeLinks, footerPattern, footerShares } from "../../../scripts/phish-gate-s";
import { PHISH_CASES } from "./cases";
import { GRADING_RULES, SCOPE_KINDS } from "./grade";
import { BEGINNER_ACTIONS, BEGINNER_HEADERS_LINES, caseGlossary, INTERMEDIATE_ACTIONS } from "./guidance";
import { INDICATOR_TYPES, RESPONSE_ACTIONS, specAction, type PhishKey } from "./types";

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
const required = (k: PhishKey) => k.actions.required.filter(a => typeof a === "string" || !a.optional).map(specAction);

describe("item 1: the three cases the message decided have genuine look twins", () => {
  it.each([
    ["thank-you-cards-request", "ceo-quick-task", "beginner"],
    ["sign-in-app-activation", "authenticator-reregistration", "intermediate"],
    ["booking-payment-page", "booking-card-page", "intermediate"],
  ])("%s is the genuine twin of %s at %s", (genuine, attack, level) => {
    expect(LOOK_TWINS.some(t => t.pair[0] === genuine && t.pair[1] === attack)).toBe(true);
    expect(caseOf(genuine).level).toBe(level);
    expect(caseOf(attack).level).toBe(level);
    expect(keys.get(genuine)!.verdict).toBe("legitimate");
    expect(keys.get(attack)!.verdict).toBe("malicious");
    const line = LOOK_TWINS.find(t => t.pair[0] === genuine)!.ticketLine;
    expect(caseOf(genuine).brief).toContain(line);
    expect(caseOf(attack).brief).toContain(line);
  });
  it("the gift-card request is no longer an indicator in ceo-quick-task", () => {
    const k = keys.get("ceo-quick-task")!;
    expect(k.indicators.some(i => i.type === "payment_request")).toBe(false);
    expect(k.decoys?.some(d => d.spot === "s10")).toBe(true);
  });
  it("the genuine Loqvane activation mail of j.claes carries the same QR and lock wording", () => {
    const rec = JSON.stringify(caseOf("authenticator-reregistration").tools);
    expect(rec).toMatch(/loqvane:\/\/activate\?org=azmeerhoven/);
    expect(rec).toMatch(/will be locked/);
  });
  it("authenticator-reregistration shows which device approved the 08:16 push and requires sign-in hardening", () => {
    expect(JSON.stringify(caseOf("authenticator-reregistration").tools)).toMatch(/approved on SM-S931B/);
    expect(required(keys.get("authenticator-reregistration")!)).toContain("harden_sign_in");
  });
});

describe("item 1 (mailbox-storage-notice) and G83: the first-contact tip never decides", () => {
  it("the tip is gone from the mailbox notice and the catalogue is clean", () => {
    const a = caseOf("mailbox-storage-notice").artifact;
    expect(a.kind === "email" && (a.clientBanners ?? []).some(b => /don't often get email/i.test(b.text))).toBe(false);
    expect(run(r => checkSFirstContact(PHISH_CASES, allKeys(), r))).toEqual([]);
  });
  it("fails when a malicious beginner case shows the tip and no genuine beginner case does", () => {
    const c = clone(caseOf("mailbox-storage-notice"));
    if (c.artifact.kind === "email") c.artifact.clientBanners = [...(c.artifact.clientBanners ?? []), { spot: "s99", text: "You don't often get email from x@example.com. Learn why this is important" }];
    const cases = PHISH_CASES.map(x => (x.id === c.id ? c : x));
    expect(run(r => checkSFirstContact(cases, allKeys(), r)).join("\n")).toMatch(/G83 mailbox-storage-notice/);
  });
});

describe("item 2 and G79: the domain-versus-footer pattern shows on genuine cases too", () => {
  it("the catalogue is within the gap at every level", () => {
    expect(run(r => checkSFooterPattern(PHISH_CASES, allKeys(), r))).toEqual([]);
  });
  it("genuine beginner and intermediate cases show it", () => {
    for (const id of ["social-page-notice", "emergency-contacts-check", "business-wallet-review", "sign-in-app-activation", "booking-payment-page", "ergonomic-chair-sale"])
      expect(footerPattern(caseOf(id))?.other.length, id).toBeGreaterThan(0);
  });
  it("beginner and intermediate shares are within 15 points", () => {
    for (const s of footerShares(PHISH_CASES, allKeys()).filter(x => x.level === "beginner" || x.level === "intermediate")) {
      const pm = s.mal[1] ? (100 * s.mal[0]) / s.mal[1] : 0, pn = s.non[1] ? (100 * s.non[0]) / s.non[1] : 0;
      expect(Math.abs(pm - pn), s.level).toBeLessThanOrEqual(15);
    }
  });
  it("circlo's notice comes from its own mail domain, owned by circlo Inc.", () => {
    const c = caseOf("social-page-notice");
    expect(c.artifact.kind === "email" && c.artifact.fromAddress).toBe("notification@circlomail.net");
    expect(c.tools.domains.find(d => d.domain === "circlomail.net")?.registrant).toBe("circlo Inc.");
  });
});

describe("G81 and G82: lookup and proxy agree, certificates on their own names", () => {
  it("the catalogue is clean", () => {
    expect(run(r => checkSCategories(PHISH_CASES, r))).toEqual([]);
    expect(run(r => checkSCertName(PHISH_CASES, r))).toEqual([]);
  });
  it("G82 fails when an apex lookup shows a subdomain's certificate", () => {
    const c = clone(caseOf("staff-sign-in-address"));
    const apex = c.tools.domains.find(d => d.domain === "kaurivale-id.nz")!;
    apex.cert = clone(c.tools.domains.find(d => d.domain === "login.kaurivale-id.nz")!.cert);
    expect(run(r => checkSCertName([c], r)).join("\n")).toMatch(/G82 staff-sign-in-address/);
  });
  it("G81 fails when a proxy row files a host under another category", () => {
    const c = clone(caseOf("voicemail-notification"));
    const row = c.tools.proxyLogs!.find(r => r.url.startsWith("https://play.rufvera-notify.com/"))!;
    row.category = "Games";
    expect(run(r => checkSCategories([c], r)).join("\n")).toMatch(/G81 voicemail-notification/);
  });
});

describe("item 4: glossary, examples and beginner help", () => {
  it("mobile-plan-text no longer shows the eSIM entry; line-transfer-text still does (G85)", () => {
    expect(caseGlossary(caseOf("mobile-plan-text")).map(g => g.term)).not.toContain("eSIM, port-out and SIM change lock");
    expect(caseGlossary(caseOf("line-transfer-text")).map(g => g.term)).toContain("eSIM, port-out and SIM change lock");
    expect(run(r => checkSGlossary(PHISH_CASES, r))).toEqual([]);
  });
  it("the vote case shows the plain line on texted codes", () => {
    const g = caseGlossary(caseOf("contest-vote-text")).find(x => x.term === "Code sent by text");
    expect(g?.def).toMatch(/A code a service texts you is a key to your account/);
  });
  it("no label or action example tells a case's story (G84)", () => {
    expect(INDICATOR_TYPES.forwarded_by_contact.example).not.toMatch(/vote/i);
    expect(run(r => checkSExamples(PHISH_CASES, r))).toEqual([]);
  });
  it("beginner Headers start with the dmarc= line and explain fail next to p=none", () => {
    expect(BEGINNER_HEADERS_LINES[0]).toMatch(/^Read our gateway's dmarc= line first/);
    expect(BEGINNER_HEADERS_LINES.join(" ")).toMatch(/dmarc=fail can sit next to p=none/);
  });
});

describe("item 5: Decide-panel rules", () => {
  const tail = GRADING_RULES.slice(-4).join("\n");
  it("the four rules are appended at the end (index filter in the Decide panel)", () => {
    expect(GRADING_RULES[3]).toMatch(/^Below advanced, actions have no target/);
    expect(GRADING_RULES[4]).toMatch(/^At advanced and expert, actions with a target/);
    expect(tail).toMatch(/copy of a real service's sign-in box/);
    expect(tail).toMatch(/carrier account/);
    expect(tail).toMatch(/^Purge or warn/m);
    expect(tail).toMatch(/Unexpected sender number or ID.*Forged sender ID/s);
  });
  it("the scope help counts a carrier PIN or an outside-platform password", () => {
    expect(SCOPE_KINDS.find(s => s.key === "accounts")!.help).toMatch(/outside platform or a carrier account/);
    expect(keys.get("line-transfer-text")!.scope?.accounts).toContain("a.feltgen@kelsbour.lu");
  });
  it("a lure in a genuine platform notification: warning required, purge accepted", () => {
    const k = keys.get("booking-card-page")!;
    expect(required(k)).toContain("warn_recipients");
    expect(required(k)).not.toContain("purge_mailboxes");
    expect(k.actions.required.some(a => typeof a !== "string" && a.action === "purge_mailboxes" && a.optional)).toBe(true);
  });
});

describe("item 6: actions", () => {
  it("genuine_go_ahead and harden_sign_in exist and sit in the level lists", () => {
    expect(RESPONSE_ACTIONS.genuine_go_ahead.label).toMatch(/normal process/);
    expect(RESPONSE_ACTIONS.harden_sign_in.label).toMatch(/phishing-resistant/);
    expect(BEGINNER_ACTIONS.flatMap(g => g.actions)).toContain("genuine_go_ahead");
    expect(INTERMEDIATE_ACTIONS.flatMap(g => g.actions)).toContain("harden_sign_in");
  });
  it("every legitimate payment case asks for the normal process and every attack key calls it wrong", () => {
    for (const id of ["thank-you-cards-request", "booking-payment-page", "import-charges-text"])
      expect(keys.get(id)!.actions.required.some(a => specAction(a) === "genuine_go_ahead" || (typeof a !== "string" && a.alt?.includes("genuine_go_ahead")))).toBe(true);
    for (const k of allKeys().filter(k => k.verdict !== "legitimate" && k.id !== "how-it-works")) expect(k.actions.wrong, k.id).toContain("genuine_go_ahead");
  });
  it("MFA phishing and token theft keys require sign-in hardening", () => {
    for (const id of ["sso-session-page", "supply-agreement-envelope", "authenticator-reregistration"]) expect(required(keys.get(id)!), id).toContain("harden_sign_in");
  });
  it("close_tune_detection says it needs an alert", () => {
    expect(RESPONSE_ACTIONS.close_tune_detection.does).toMatch(/no alert in the case there is nothing to close/i);
  });
});

describe("item 7: records agree with each other", () => {
  it("the new phone's authenticator code is explained by the device and wallet records", () => {
    const r = JSON.stringify(caseOf("wallet-sign-in-notice").tools.businessRecords);
    expect(r).toMatch(/Authenticator \(installed 07:45; accounts restored from the company backup 07:48\)/);
    expect(r).toMatch(/authenticator key unchanged since 2025-03-04/);
  });
  it("every GitHub audit row carries actor_is_agent", () => {
    const rows = caseOf("sso-session-page").tools.auditLogs!.flatMap(l => l.rows).filter(r => /"actor_is_bot"/.test(r.raw ?? ""));
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) expect(r.raw, r.event).toMatch(/"actor_is_agent":false/);
  });
  it("persistence hunts say 0 rows, so not shown and none found differ", () => {
    const r = JSON.stringify(caseOf("sso-session-page").tools.businessRecords);
    expect(r).toMatch(/public_key\.create[^"]*","v":"0 rows"/);
    expect(r).toMatch(/CreateAccessKey[^"]*","v":"0 rows"/);
  });
  it("G86: clicks in Safe Links tenants go through the wrapper", () => {
    expect(run(r => checkSSafeLinks(PHISH_CASES, r))).toEqual([]);
    const c = clone(caseOf("voicemail-notification"));
    c.tools.proxyLogs = c.tools.proxyLogs!.filter(r => !/safelinks/.test(r.url));
    expect(run(r => checkSSafeLinks([c], r)).join("\n")).toMatch(/G86 voicemail-notification/);
  });
});
