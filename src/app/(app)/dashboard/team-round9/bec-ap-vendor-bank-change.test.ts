// Team round 9, family bec-ap-vendor-bank-change: a Team Training only storyline (solo already covers BEC). Checks:
// registered and team only, the bec category, one incident, a benign look-alike, native and valid rendering on every
// listed company, the offer an Azure organization gets at foundation difficulty, a pinned run in the template
// organization's timeline, the pivots, and the authoring rules (no long dash, no telling names, documentation addresses).
import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory } from "@/lib/team/storyCategory";
import type { TelemetryEvent } from "@/lib/sim/types";
import { env, expectNoAuthoredTells, offered } from "../cloud-stories/round7-shared.testkit";
import { BEC_AP_VENDOR_BANK_CHANGE } from "./bec-ap-vendor-bank-change";

const FAMILY = "bec-ap-vendor-bank-change";
const [def] = BEC_AP_VENDOR_BANK_CHANGE;
const story = () => ATTACK_STORIES.find(s => s.id === FAMILY)!;
const render = (c: string) => instantiateStory(story(), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${FAMILY}-${c}` });
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const row = (id: string) => def.events.find(e => e.id === id)!;
const text = (id: string) => JSON.stringify(row(id));

describe("team round 9: Accounts Payable mailbox takeover and vendor bank change", () => {
  it("is one Team Training only story, registered under bec, foundation, with one incident and a benign look-alike", () => {
    expect(BEC_AP_VENDOR_BANK_CHANGE).toHaveLength(1);
    expect(def.mode).toBe("team");
    const cat = story();
    expect(cat).toBeTruthy();
    expect(cat.teamOnly).toBe(true);
    expect(cat.family).toBe(FAMILY);
    expect(def.complexity).toBe("foundation");
    expect(storyCategory(FAMILY)).toBe("bec");
    expect(new Set(def.events.map(e => e.incident_id)).size).toBe(1);
    expect(def.events.filter(e => e.expected_verdict === "fp" && !!e.fp_explanation).length).toBeGreaterThanOrEqual(3);
  });

  for (const c of def.companies) {
    it(`renders natively and validly on ${c}`, () => {
      const out = render(c);
      const stack = stackFor(c);
      const bad: string[] = [];
      const seen: Record<string, number> = {};
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        expect(v, `${e.id} on ${c}`).toBeTruthy();
        seen[v!.log.sourceId] = (seen[v!.log.sourceId] ?? 0) + 1;
        const viol = validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v!.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(out.events.length).toBe(def.events.length);
      expect(Object.keys(seen).length, JSON.stringify(seen)).toBeGreaterThanOrEqual(4);
    });
  }

  it("an Azure organization is offered it at easy and medium, never at hard", () => {
    expect(offered(env("azure"), "easy")).toContain(FAMILY);
    expect(offered(env("azure"), "medium")).toContain(FAMILY);
    expect(offered(env("azure"), "hard")).not.toContain(FAMILY);
  }, 240_000);

  it("a pinned run plays out whole in the template organization's timeline, natively", () => {
    const stack = stackFor(TENANT_TEMPLATE);
    const tl = buildTeamTimeline(TENANT_TEMPLATE, "medium", `r9-pin-${FAMILY}`, FAMILY, undefined, {}, null, env("azure"));
    const mine = new Set(def.events.map(x => x.id));
    const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
    expect(rows.length).toBe(def.events.length);
    for (const ev of rows) {
      const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
      expect(v, ev.id).toBeTruthy();
      expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
    }
  }, 240_000);

  it("the pivots carry identical values across rows", () => {
    const session = "6b0e3f7a-91c4-4d28-a5e2-3c8f1d04b7e9";
    for (const id of ["bva07", "bva08", "bva09", "bva14"]) expect(text(id), id).toContain(session);
    const fwd = "DB9PR04MB84620C7E91A3F2B5D4E6A1C0B27F9@DB9PR04MB8462.eurprd04.prod.outlook.com";
    for (const id of ["bva14", "bva15"]) expect(text(id), id).toContain(fwd);
    for (const id of ["bva10", "bvb16"]) expect(text(id), id).toContain("accounts@kestrelfreight.example");
    for (const id of ["bva08", "bva09", "bva10", "bva14"]) expect(row(id).src_ip, id).toBe("203.0.113.142");
    for (const id of ["bva13", "bva17"]) expect(text(id), id).toContain("KF-20931");
  });

  it("one severity per operation on both sides", () => expectNoAuthoredTells(BEC_AP_VENDOR_BANK_CHANGE));

  it("no long dash, no telling names, documentation addresses only, rows in time order, a description on every row", () => {
    expect(JSON.stringify(def).includes(String.fromCharCode(0x2014))).toBe(false);
    expect(JSON.stringify(def.events.map(e => e.raw))).not.toMatch(/attacker|evil|backdoor|exfil|malicious/i);
    for (const e of def.events) for (const ip of [e.src_ip, e.dst_ip]) if (ip && !isPrivate(ip)) expect(ip, e.id).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
    for (const e of def.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
    const ts = def.events.map(e => Date.parse(e.ts));
    expect(ts).toEqual([...ts].sort((a, b) => a - b));
  });
});
