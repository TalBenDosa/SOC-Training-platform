/**
 * Onboarding spec B5 (2026-12-12): where the spots sit must never give the answer away.
 *  - Coverage: every part a learner could inspect is a spot, indicator or not: every link, button,
 *    logo, brandmark, banner, header band and QR. A part without a spot would read as "benign".
 *  - Density: every case has enough spots on the message and its headers, and indicator spots are
 *    at most about half of them at beginner and intermediate, and at most a third at advanced and expert.
 * Runs over the listed cases and the practice case. Reads the keys here, on the test side only.
 */
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { PHISH_CASES, PHISH_TUTORIAL } from "./cases";
import { caseSpots } from "./collect";
import { clientCase } from "./clientCase";
import type { Block, Inline, PhishCase, PhishKey } from "./types";

const ALL: PhishCase[] = [...PHISH_CASES, PHISH_TUTORIAL];
/**
 * Advanced and expert cases above the one-third target when this test was added (2026-12-12). They
 * need more benign spots on the message (case content, soc-phishing-lead). Each still stays under the
 * beginner cap; the test fails once a case meets the target, so the list only shrinks.
 */
const DENSE_OPEN = new Set(["sso-session-page", "shared-file-viewer", "corporate-card-alert-text", "delivery-update-thread", "container-booking-reply"]);
/**
 * R6 playtest (2026-12-13): a finding now counts on every spot that carries the same fact (a text's sender
 * prefix beside the thread sender, each of the three elicitation questions), which lifts the share above the
 * beginner and intermediate cap in these cases. Cap 0.65; every artifact part is a spot and the precision
 * scale still punishes flagging everything.
 */
const SAME_FACT_OPEN = new Set(["parcel-address-text", "maritime-briefing-request"]);

/** Parts of the artifact that must be spots, as "where: what" for any that is not. */
function unspotted(c: PhishCase): string[] {
  const out: string[] = [];
  const need = (spot: string | undefined, what: string) => { if (!spot || !spot.trim()) out.push(what); };
  const inl = (xs: Inline[], where: string) => xs.forEach(i => { if (typeof i !== "string" && i.t === "link") need(i.spot, `${where}: link "${i.text}"`); });
  const blocks = (bs: Block[], where: string) => bs.forEach(b => {
    switch (b.t) {
      case "p": case "h": case "small": inl(b.inl, where); break;
      case "list": b.items.forEach(x => inl(x, where)); break;
      case "table": b.rows.forEach(r => r.forEach(x => inl(x, where))); break;
      case "button": need(b.spot, `${where}: button "${b.text}"`); break;
      case "brandmark": need(b.spot, `${where}: brandmark ${b.brand}`); break;
      case "logo": need(b.spot, `${where}: logo ${b.brand}`); break;
      case "banner": need(b.spot, `${where}: banner`); break;
      case "qr": need(b.spot, `${where}: QR code`); break;
      case "hero": need(b.spot, `${where}: header band`); inl(b.inl, where); if (b.sub) inl(b.sub, where); break;
      case "footerlinks": b.links.forEach(l => need(l.spot, `${where}: footer link "${l.text}"`)); break;
      case "form": need(b.spot, `${where}: form`); break;
      case "popup": need(b.spot, `${where}: window`); need(b.urlSpot, `${where}: window address bar`); blocks(b.body, `${where} > window`); break;
      case "hr": break;
    }
  });
  const a = c.artifact;
  if (a.kind === "email") {
    need(a.fromSpot, "sender"); need(a.subjectSpot, "subject"); need(a.dateSpot, "date");
    if (a.replyTo) need(a.replyToSpot, "reply-to");
    a.clientBanners?.forEach(b => need(b.spot, "mail banner"));
    a.attachments?.forEach(x => need(x.spot, `attachment ${x.name}`));
    blocks(a.body, "body");
  } else if (a.kind === "web") { need(a.urlSpot, "address bar"); blocks(a.body, "page"); }
  else { need(a.senderSpot, "sender"); a.messages.forEach((m, i) => inl(m.inl, `message ${i + 1}`)); }
  return out;
}

const keyDir = join(__dirname, "keys");
const keys = new Map<string, PhishKey>();
beforeAll(async () => {
  for (const f of readdirSync(keyDir).filter(f => f.endsWith(".ts") && f !== "index.ts")) {
    const mod = await import(pathToFileURL(join(keyDir, f)).href);
    for (const v of Object.values(mod)) if (v && typeof v === "object" && "verdict" in (v as object)) keys.set((v as PhishKey).id, v as PhishKey);
  }
});

describe("spot coverage (every inspectable part is a spot)", () => {
  for (const c of ALL) it(c.id, () => { expect(unspotted(c)).toEqual([]); });
});

describe("spot density (indicator spots are a minority)", () => {
  for (const c of ALL) it(c.id, () => {
    const k = keys.get(c.id);
    expect(k, "key").toBeDefined();
    // Message and header spots only: every tool row and WHOIS record is a spot anyway (rowSpots.ts),
    // so marks there carry no positional hint, and one finding legitimately spans many rows.
    const sc = clientCase(c);
    const { spots } = caseSpots({ ...sc, tools: { ...sc.tools, proxyLogs: undefined, signInLog: undefined, endpointEvents: undefined, mailboxSearch: undefined, businessRecords: undefined, auditLogs: undefined, messageTrace: undefined, domains: [] } });
    expect(spots.size).toBeGreaterThanOrEqual(5);
    const ind = new Set(k!.indicators.flatMap(i => i.spots).filter(s => spots.has(s)));
    const deep = c.level === "advanced" || c.level === "expert";
    const share = ind.size / spots.size, msg = `${ind.size} of ${spots.size} spots are indicator spots`;
    if (deep && DENSE_OPEN.has(c.id)) {
      expect(share, msg).toBeLessThanOrEqual(0.55);
      expect(share, `${c.id} now meets the one-third target: remove it from DENSE_OPEN`).toBeGreaterThan(1 / 3);
    } else if (!deep && SAME_FACT_OPEN.has(c.id)) expect(share, msg).toBeLessThanOrEqual(0.65);
    else expect(share, msg).toBeLessThanOrEqual(deep ? 1 / 3 : 0.55);
  });
});
