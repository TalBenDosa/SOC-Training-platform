// Team round 9, insider family (insider-leaver.ts): the Team Training story is registered as team only under the
// insider category, every row renders natively and validly on every company it lists, a named organization is offered
// it at the easy and medium shifts and plays it whole, the look-alikes have the attack rows' shape and level, the
// pivots carry one value across rows, and the story keeps to documentation or service addresses and the writing rules.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { techniqueById } from "@/lib/mitre/attack";
import { buildTeamTimeline } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory } from "@/lib/team/storyCategory";
import { serviceOf } from "@/lib/logs/realism/checkers/r5";
import type { TelemetryEvent } from "@/lib/sim/types";
import { env, expectNoAuthoredTells, offered } from "../cloud-stories/round7-shared.testkit";
import { TEAM_R9_INSIDER_LEAVER } from "./insider-leaver";

type R = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
const ID = "insider-leaver-supplier-contracts";
const def = TEAM_R9_INSIDER_LEAVER[0];
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (c: string) => instantiateStory(story(ID), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r9-${ID}-${c}` });
const native = (e: TelemetryEvent, c: string) => nativeView(applyStack(e, c, stackFor(c)), c, stackFor(c));
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const fp = (e: TelemetryEvent) => e.expected_verdict === "fp";

describe("Team round 9: departing employee takes supplier files", () => {
  it("is one Team Training story (no single-player twin), registered as team only under the insider category", () => {
    expect(TEAM_R9_INSIDER_LEAVER).toHaveLength(1);
    expect(def.mode).toBe("team");
    const cat = story(ID);
    expect(cat).toBeTruthy();
    expect(cat.teamOnly).toBe(true);
    expect(cat.family).toBe("insider-departing-employee");
    expect(cat.complexity).toBe("foundation");
    expect(cat.seat).toBe("finance");
    expect(storyCategory(ID)).toBe("insider");
    expect(new Set(def.events.map(e => e.incident_id))).toEqual(new Set(["inc:r9lv"]));
    expect(new Set(def.events.map(e => e.id)).size).toBe(def.events.length);
  });

  for (const c of def.companies) {
    it(`renders natively and validly on ${c}`, () => {
      const out = render(c);
      const bad: string[] = [];
      const seen: Record<string, number> = {};
      for (const e of out.events) {
        const v = native(e, c);
        expect(v, `${e.id} on ${c}`).toBeTruthy();
        seen[v!.log.sourceId] = (seen[v!.log.sourceId] ?? 0) + 1;
        const viol = validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v!.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(seen.m365).toBe(12);
      expect(seen.workday).toBe(1);
    });
  }

  it("a named organization is offered the story at the easy and medium shifts on its default environment, not at the hard one", () => {
    const e = env("azure", "linux");
    expect(offered(e, "easy")).toContain(ID);
    expect(offered(e, "medium")).toContain(ID);
    expect(offered(e, "hard")).not.toContain(ID);
  }, 240_000);

  it("a pinned run plays out whole in a named organization's timeline, natively and under the organization's own names", () => {
    const tl = buildTeamTimeline(TENANT_TEMPLATE, "easy", `r9-pin-${ID}`, ID, undefined, {}, null, env("azure", "linux"));
    const mine = new Set(def.events.map(x => x.id));
    const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
    expect(rows.length).toBe(def.events.length);
    const stack = stackFor(TENANT_TEMPLATE);
    for (const ev of rows) {
      const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
      expect(v, ev.id).toBeTruthy();
      expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
    }
    // The feed re-spaces the rows: the DLP record still says the message was sent when the Send record was written.
    const byId = new Map(tl.filter(t => t.channel === "feed").map(t => [String(t.answer?.original_id).replace(/__\d+$/, ""), t.body as unknown as TelemetryEvent]));
    const rec = (id: string) => nativeView(applyStack(byId.get(id)!, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack)!.log.record as R;
    expect(rec("r9lv15").ExchangeMetaData.Sent).toBe(rec("r9lv14").CreationTime);
    expect(rec("r9lv05").ExchangeMetaData.Sent).toBe(rec("r9lv04").CreationTime);
  }, 240_000);

  it("each operation with a look-alike has one field shape on both sides, and one level", () => {
    expectNoAuthoredTells(TEAM_R9_INSIDER_LEAVER);
    for (const c of def.companies) {
      const recs = render(c).events.map(e => ({ e, v: native(e, c)! })).filter(x => x.v.log.sourceId === "m365");
      const keys = (r: R, p = ""): string[] => Object.entries(r).flatMap(([k, v]) => v && typeof v === "object" && !Array.isArray(v) ? keys(v as R, `${p}${k}.`) : [`${p}${k}`]);
      const ops = new Set(recs.map(x => String((x.v.log.record as R).Operation)));
      for (const op of ["FileSyncDownloadedFull", "Send", "DlpRuleMatch"]) expect(ops.has(op), op).toBe(true);
      for (const op of ops) {
        const side = (benign: boolean) => recs.filter(x => (x.v.log.record as R).Operation === op && fp(x.e) === benign);
        const a = side(false), b = side(true);
        expect(a.length && b.length, `${c} ${op} has both sides`).toBeTruthy();
        expect(new Set(a.map(x => keys(x.v.log.record as R).sort().join())), `${c} ${op} attack shapes`).toEqual(new Set(b.map(x => keys(x.v.log.record as R).sort().join())));
        expect(new Set(a.map(x => x.e.severity)), `${c} ${op} level`).toEqual(new Set(b.map(x => x.e.severity)));
      }
    }
  });

  it("the pivots carry one value across rows", () => {
    const c = "nexacorp";
    const out = render(c).events;
    const rec = (id: string) => native(out.find(e => e.id === id)!, c)!.log.record as R;
    // The message the leaver sent is the message DLP matched: one Message-ID, and the DLP record names the personal recipient.
    expect(rec("r9lv14").Item.InternetMessageId).toBe(rec("r9lv15").ExchangeMetaData.MessageID);
    expect(rec("r9lv15").ObjectId).toBe(rec("r9lv15").ExchangeMetaData.MessageID);
    expect(rec("r9lv15").ExchangeMetaData.To[0]).toMatch(/@gmail\.com$/);
    expect(rec("r9lv05").ExchangeMetaData.MessageID).toBe(rec("r9lv04").Item.InternetMessageId);
    // The two attachments are files the sync client had just pulled down from the library.
    const synced = new Set(out.filter(e => /^r9lv(0[6-9]|1[01])$/.test(e.id)).map(e => rec(e.id).SourceFileName));
    expect(synced.size).toBe(6);
    for (const a of String(rec("r9lv14").Item.Attachments).split("; ")) expect(synced.has(a.replace(/ \(\d+b\)$/, "")), a).toBe(true);
    // One person, one desk: the sync records, the archive, the firewall session and the mail are one account and one host.
    const leaver = out.find(e => e.id === "r9lv06")!.user_email!;
    for (const id of ["r9lv06", "r9lv11", "r9lv14", "r9lv15"]) expect(out.find(e => e.id === id)!.user_email, id).toBe(leaver);
    expect(out.find(e => e.id === "r9lv12")!.hostname).toBe(out.find(e => e.id === "r9lv13")!.hostname);
    // The session carries about the archive's size out (the archive plus TLS and HTTP overhead, within 5%).
    const zip = rec("r9lv12").properties.FileSize as number, sent = Number(rec("r9lv13").bytes_sent);
    expect(sent).toBeGreaterThan(zip);
    expect(sent / zip).toBeLessThan(1.05);
    // The look-alike sync is the same library through the same client.
    expect(rec("r9lv02").SiteUrl).toBe(rec("r9lv06").SiteUrl);
    expect(rec("r9lv02").UserAgent).toBe(rec("r9lv06").UserAgent);
  });

  it("documentation or real service addresses only, no long dash, no telling names, ATT&CK ids in the library, rows in time order", () => {
    expect(JSON.stringify(def).includes(String.fromCharCode(0x2014))).toBe(false);
    expect(JSON.stringify(def.events.map(e => e.raw))).not.toMatch(/attacker|evil|backdoor|exfil|malicious|steal/i);
    for (const e of def.events) for (const ip of [e.src_ip, e.dst_ip]) if (ip && !isPrivate(ip)) expect(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./.test(ip) || serviceOf(ip) === "Google", `${e.id} ${ip}`).toBe(true);
    expect(def.events.filter(e => fp(e) && !!e.fp_explanation).length).toBeGreaterThanOrEqual(4);
    for (const e of def.events) {
      expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
      expect(e.description, e.id).not.toMatch(/\b\d{1,2}:\d{2}\b/);
      if (e.mitre_technique) expect(!!techniqueById(e.mitre_technique), `${e.id} ${e.mitre_technique}`).toBe(true);
      if (fp(e)) expect(e.mitre_technique, e.id).toBeUndefined();
    }
    const ts = def.events.map(e => Date.parse(e.ts));
    expect([...ts].sort((x, y) => x - y)).toEqual(ts);
    // The trigger Tier-1 sees is a DLP alert, and the look-alike DLP alert is one too.
    expect(def.events.filter(e => e.is_detection).map(e => e.id)).toEqual(["r9lv05", "r9lv15"]);
  });
});
