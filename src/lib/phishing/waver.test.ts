/**
 * Wave R (Tal 2026-12-14: "learners must reach the verdict on their own"; round 11 playtest). No single help line,
 * Records line, page source line or visible host decides a case:
 *  - G75 help pages, Records and earlier mail describe, they do not rule;
 *  - G76 beginners read headers without the ARC set; G77 one record shape per source (clientIp, folded EDR rows);
 *  - G78 a form's post target is never on the first screen; the page source is a tool step;
 *  - the label guidance for a real contact passing on a lure and for facts seen only on the page behind a link;
 *  - one assertion per case item of the brief.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { checkRArcAtBeginner, checkRFormHidden, checkRRecordShape, checkRRuleLines } from "../../../scripts/phish-gate-r";
import { checkPLevelMix } from "../../../scripts/phish-gate-p";
import { PHISH_CASES } from "./cases";
import { clientCase } from "./clientCase";
import { collectCase, urlToolEntries } from "./collect";
import { GRADING_RULES, AUTH_FIELDS } from "./grade";
import { BEGINNER_ARC_NOTE, caseGlossary, PHISH_GLOSSARY, stripArcHeaders } from "./guidance";
import { INDICATOR_TYPES, type PhishCase, type PhishKey } from "./types";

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
const clone = <T,>(x: T): T => JSON.parse(JSON.stringify(x));
const recordText = (c: PhishCase) => JSON.stringify(c.tools.businessRecords ?? []);

describe("G75: help pages and Records describe, they do not rule", () => {
  it("the catalogue is clean", () => {
    expect(run(r => checkRRuleLines(PHISH_CASES, r))).toEqual([]);
  });
  it.each([
    ["Links in texts", "vltr.post and veltrapost.com only"],
    ["Sign-in", "Only on www.workvine.io, or in the Workvine app"],
    ["Help", "Always sign in at login.example.com"],
    ["Banner", "We will never ask for your password by email"],
    ["Fees", "This is the only charge a text from us can point to"],
    ["KB", "Desk mail about storage carries no link"],
  ])("fails on a record line %s: %s", (k, v) => {
    const d = clone(caseOf("missed-delivery-text"));
    d.tools.businessRecords![0].fields.push({ k, v });
    expect(run(r => checkRRuleLines([d], r)).join("\n")).toMatch(/G75/);
  });
  it("a sandbox measurement is a fact, not a rule", () => {
    const d = clone(caseOf("missed-delivery-text"));
    d.tools.urls[0].screenshotNote = "Forms: 0. Requests after the 302: www.veltrapost.com only.";
    expect(run(r => checkRRuleLines([d], r))).toEqual([]);
  });
});

describe("G76 and the beginner header view: ARC is hidden at beginner", () => {
  it("no beginner header spot sits on an ARC header", () => {
    expect(run(r => checkRArcAtBeginner(PHISH_CASES, r))).toEqual([]);
  });
  it("strips the whole ARC set with its folded lines and keeps our stamp", () => {
    const raw = "ARC-Seal: i=1; a=rsa-sha256; t=1;\n cv=none; d=google.com\nARC-Authentication-Results: i=1; mx.google.com;\n spf=pass\nAuthentication-Results: mx.google.com;\n spf=pass\nSubject: x\n\nbody ARC-Seal: kept";
    const s = stripArcHeaders(raw);
    expect(s.text).not.toMatch(/^ARC-/m);
    expect(s.text).toMatch(/^Authentication-Results: mx\.google\.com;\n spf=pass/m);
    expect(s.text).toMatch(/body ARC-Seal: kept/);
    expect(s.hidden).toBe(4);
    expect(BEGINNER_ARC_NOTE).toMatch(/our gateway's Authentication-Results/);
  });
  it("the Google beginner case loses its ARC lines and says so", () => {
    const a = clientCase(caseOf("emergency-contacts-check")).artifact;
    expect(a.kind).toBe("email");
    if (a.kind === "email") expect(stripArcHeaders(a.rawHeaders).hidden).toBeGreaterThan(0);
  });
});

describe("G77: one record shape per source", () => {
  it("every proxy row has clientIp and every EDR timeline says repeat connections are folded", () => {
    expect(run(r => checkRRecordShape(PHISH_CASES, r))).toEqual([]);
  });
  it("fails on a proxy row without clientIp", () => {
    const d = clone(caseOf("voicemail-notification"));
    delete d.tools.proxyLogs![0].clientIp;
    expect(run(r => checkRRecordShape([d], r)).join("\n")).toMatch(/G77 .*clientIp/);
  });
  it("voicemail-notification now carries both", () => {
    const c = caseOf("voicemail-notification");
    expect(c.tools.proxyLogs!.every(r => !!r.clientIp)).toBe(true);
    expect(c.tools.endpointEvents!.source).toMatch(/fold/i);
  });
});

describe("G78 and the page source as a tool step", () => {
  it("no first screen names where a form posts", () => {
    expect(run(r => checkRFormHidden(PHISH_CASES, r))).toEqual([]);
  });
  it("a form action is not an artifact URL", () => {
    for (const id of ["booking-card-page", "network-message-page"]) {
      const c = caseOf(id);
      expect(collectCase(c).urls.map(u => u.where).join("|"), id).not.toMatch(/Form action/);
    }
  });
  it("URLs found only in the source are listed after the source fetch, not after opening the tab", () => {
    const c = caseOf("guest-photos-page");
    const widget = "https://albumviewer-hub.com/.vq/challenge/v3/widget.js";
    const tabOnly = urlToolEntries(c, () => true, { tabs: new Set(["source"]), ran: new Set() }).map(u => u.url);
    const fetched = urlToolEntries(c, () => true, { tabs: new Set(["source"]), ran: new Set(["source"]) }).map(u => u.url);
    expect(tabOnly).not.toContain(widget);
    expect(fetched).toContain(widget);
  });
  it("booking-card-page: the visible host carries no brand name and the post target is not on the first screen", () => {
    const c = caseOf("booking-card-page");
    if (c.artifact.kind !== "web") throw new Error("web");
    expect(new URL(c.artifact.url).host).not.toMatch(/tripsela/i);
    expect(`${c.brief} ${c.artifact.arrivedFrom}`).not.toMatch(/holdcheck/);
  });
});

describe("item 2: the ClickFix twins are a loader each; the clipboard shows in the sandbox", () => {
  const mask = (c: PhishCase) => {
    if (c.artifact.kind !== "web") return "";
    const host = new URL(c.artifact.url).host;
    return c.artifact.source.split(host).join("<HOST>").replace(/\b[0-9a-f]{16}\b/g, "<RID>").replace(/at \d\d:\d\d/g, "at <T>");
  };
  it("both sources are the same once host, reference id and save time are masked, and neither writes the clipboard", () => {
    const a = caseOf("portal-check-page"), b = caseOf("guest-photos-page");
    expect(mask(b)).toBe(mask(a));
    for (const c of [a, b]) if (c.artifact.kind === "web") expect(c.artifact.source).not.toMatch(/clipboard|execCommand|onclick|addEventListener/);
  });
  it("the sandbox run of the attack page records the clipboard write; the genuine twin's does not", () => {
    expect(caseOf("guest-photos-page").tools.urls[0].screenshotNote).toMatch(/navigator\.clipboard 1/);
    expect(caseOf("portal-check-page").tools.urls[0].screenshotNote).toMatch(/navigator\.clipboard 0/);
  });
  it("item 7: the Tripsela guest profile has an age, and the portal case holds a full process query", () => {
    expect(recordText(caseOf("guest-photos-page"))).toMatch(/On Tripsela since 5 December 2026/);
    const k = keys.get("guest-photos-page")!;
    const acct = k.indicators.find(i => i.type === "attacker_account");
    expect(acct?.accept ?? []).not.toContain("compromised_sender");
    expect(recordText(caseOf("portal-check-page"))).toMatch(/advanced hunting/);
  });
});

describe("items 3 and 4: sso-session-page and contest-vote-text", () => {
  it("sso-session-page: no visible line names the redirector, and the host is the company's name", () => {
    const c = caseOf("sso-session-page");
    if (c.artifact.kind !== "web") throw new Error("web");
    expect(`${c.title} ${c.brief} ${c.artifact.arrivedFrom}`).not.toMatch(/meetro/i);
    expect(new URL(c.artifact.url).host).not.toMatch(/-sso\./);
    expect(c.tools.domains.map(d => d.domain)).toContain("pakkasrantagames.com");
  });
  it("contest-vote-text: no single record tells the whole story, and the Vigilo note is a neutral fact", () => {
    const c = caseOf("contest-vote-text");
    const msgs = c.artifact.kind === "sms" ? JSON.stringify(c.artifact.messages) : "";
    expect(msgs).not.toMatch(/log in with Chirpa/i);
    const inc = c.tools.businessRecords!.find(r => /INC-7714/.test(r.title))!;
    expect(JSON.stringify(inc)).not.toMatch(/typed|code/i);
    expect(JSON.stringify(c.tools)).not.toMatch(/'vote' and 'contest'/);
    const k = keys.get("contest-vote-text")!;
    const fwd = k.indicators.find(i => i.type === "forwarded_by_contact")!;
    expect(fwd.spots).toEqual(["e6"]);
    expect(k.clears!.some(x => x.spots.includes("s1"))).toBe(true);
    expect(k.indicators.some(i => i.spots.includes("s13"))).toBe(false);
  });
});

describe("item 5: label guidance", () => {
  it("the new Sender label exists for a real contact passing on a lure", () => {
    expect(INDICATOR_TYPES.forwarded_by_contact.family).toBe("Sender");
  });
  it("Where a label goes covers the forwarding contact and facts seen only on the page behind a link", () => {
    const line = GRADING_RULES.find(r => r.startsWith("Where a label goes"))!;
    expect(line).toMatch(/A real contact who passed the lure on/);
    expect(line).toMatch(/A fact seen only on the page behind a link/);
    expect(GRADING_RULES.join(" ")).toMatch(/a reply to a real contact who only passed the lure on is not/);
  });
  it("parcel-address-text accepts the page-only fee on the link", () => {
    const k = keys.get("parcel-address-text")!;
    const fee = k.indicators.find(i => i.type === "payment_request" || i.accept?.includes("payment_request"));
    expect(fee?.spots).toContain("s6");
  });
});

describe("item 6: glossary and beginner help", () => {
  it("a Google Workspace company's own mail servers are explained, neutrally", () => {
    const terms = caseGlossary(caseOf("emergency-contacts-check")).map(t => t.term);
    expect(terms).toContain("Google mail servers (gmail.com, google.com)");
    const g = PHISH_GLOSSARY.find(t => t.term.startsWith("Google mail servers"))!;
    expect(g.def).toMatch(/normal for that company's mail/);
    expect(g.def).toMatch(/personal gmail\.com address uses the same servers/);
  });
  it("Return-Path and alignment have plain beginner lines with a worked example", () => {
    expect(PHISH_GLOSSARY.find(t => t.term === "Return-Path")!.def).toMatch(/envelope/);
    expect(AUTH_FIELDS.find(f => f.key === "spfAligned")!.plain).toMatch(/SPF checks the Return-Path domain, not From/);
  });
});

describe("item 7: Records gaps", () => {
  it("ceo-quick-task: n.oduya's reply opens in mail search", () => {
    const m = caseOf("ceo-quick-task").tools.mailboxSearch!;
    const row = m.rows.find(r => r.sender.startsWith("n.oduya"))!;
    expect(row.open).toBeTruthy();
    expect(m.messages!.find(x => x.id === row.open)!.body.length).toBeGreaterThan(40);
  });
  it("network-message-page: one plain record says which password she typed", () => {
    expect(recordText(caseOf("network-message-page"))).toMatch(/Which password she typed/);
  });
  it("wallet-sign-in-notice: Paylio's own login history ties the login to the new phone by value", () => {
    const t = recordText(caseOf("wallet-sign-in-notice"));
    expect(t).toMatch(/Login history/);
    expect(t).toMatch(/SM-A566B/);
  });
  it("sso-session-page: the Okta app sends the email as the SAML NameID, which AWS logs as UserName", () => {
    expect(recordText(caseOf("sso-session-page"))).toMatch(/Name ID format/);
  });
});

describe("item 8: courier-tracking-text plays at beginner", () => {
  it("is beginner, and both lower levels keep 40% not malicious", () => {
    expect(caseOf("courier-tracking-text").level).toBe("beginner");
    expect(run(r => checkPLevelMix(PHISH_CASES, [...keys.values()], r))).toEqual([]);
  });
});
