// Cloud round 7, Azure (round7-azure.ts): every row renders natively and validates on every company the story lists,
// the team variants stay inside an XDR (Sentinel-only) session's products, and the single-player and Team Training
// variants of a family share no person, outside address or resource.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { NOT_SENTINEL, stackForConsole } from "@/lib/team/investigationConsole";
import { DEFAULT_ENV, envAllowsStory } from "@/lib/team/environment";
import type { TelemetryEvent } from "@/lib/sim/types";
import { CLOUD_ROUND7_AZURE } from "./round7-azure";
import { expectNoAuthoredTells } from "./round7-shared.testkit";

const XDR = stackForConsole({}, "sentinel");
const FAMILIES = [...new Set(CLOUD_ROUND7_AZURE.map(s => s.family!))];
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r7az-${id}-${c}` });
const outside = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !/^10\.|^192\.168\.|^172\.|^169\.254\./.test(x)));
/** Azure resources a story names: vaults, storage accounts, resource groups, application identities. */
const resources = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => JSON.stringify(e.raw ?? {}).toLowerCase().match(/\b(?:kv|rg|sp|svc|ext|ops|app)-[a-z0-9-]{3,}\b|\bst[a-z0-9]{6,22}(?=\.blob\.core\.windows\.net)/g) ?? []));
const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));

describe("Cloud round 7: Azure families", () => {
  it("each family has one single-player and one Team Training variant, registered in the catalog", () => {
    expect(CLOUD_ROUND7_AZURE.length).toBe(FAMILIES.length * 2);
    for (const fam of FAMILIES) {
      const v = CLOUD_ROUND7_AZURE.filter(s => s.family === fam);
      expect(v.map(s => s.mode).sort(), fam).toEqual(["solo", "team"]);
      expect(fam.startsWith("cloud-azure-"), fam).toBe(true);
      for (const s of v) {
        const cat = story(s.id);
        expect(cat, s.id).toBeTruthy();
        expect(cat.family).toBe(fam);
        expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
        expect(s.id.startsWith("cloud-az-"), s.id).toBe(true);
        expect(s.events.length, s.id).toBeGreaterThanOrEqual(9);
        expect(s.events.some(e => e.expected_verdict === "fp"), `${s.id} benign look-alike`).toBe(true);
        expect(new Set(s.events.map(e => e.incident_id)).size, `${s.id} one incident`).toBe(1);
        expect(new Set(s.events.map(e => e.id)).size, `${s.id} unique ids`).toBe(s.events.length);
      }
    }
  });

  it("the batch gives Easy and Medium shifts something to draw", () => {
    const team = CLOUD_ROUND7_AZURE.filter(s => s.mode === "team");
    expect(team.some(s => s.complexity === "foundation") || team.length < 2).toBe(true);
    expect(team.some(s => s.complexity === "core")).toBe(true);
  });

  it("a named organisation on the default Environment (Azure + Linux) can be given every team variant", () => {
    for (const s of CLOUD_ROUND7_AZURE.filter(x => x.mode === "team")) expect(envAllowsStory(DEFAULT_ENV, story(s.id)), s.id).toBe(true);
  });

  for (const s of CLOUD_ROUND7_AZURE) for (const c of s.companies) {
    it(`${s.id} renders natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [];
      const missing: string[] = [];
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { missing.push(e.id); continue; }
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
      }
      expect(bad).toEqual([]);
      expect(missing, "rows with no native record").toEqual([]);
      expect(out.events.length).toBe(s.events.length);
    });
  }

  it("team variants stay inside an XDR session's products", () => {
    for (const s of CLOUD_ROUND7_AZURE.filter(x => x.mode === "team")) for (const c of s.companies) {
      const foreign = render(s.id, c).events.map(e => nativeView(applyStack(e, c, XDR), c, XDR)?.log.sourceId).filter(id => id && NOT_SENTINEL.has(id));
      expect(foreign, `${s.id} ${c}`).toEqual([]);
    }
  });

  it("the two variants of a family share no person, outside address or resource", () => {
    for (const fam of FAMILIES) {
      const [a, b] = CLOUD_ROUND7_AZURE.filter(s => s.family === fam);
      const users = (evs: TelemetryEvent[]) => new Set(evs.map(e => e.user_email).filter(Boolean));
      expect(both(users(a.events), users(b.events)), fam).toEqual([]);
      expect(both(outside(a.events), outside(b.events)).filter(ip => ip !== "192.0.2.150"), fam).toEqual([]);
      expect(both(resources(a.events), resources(b.events)), `${fam} resources`).toEqual([]);
    }
  });

  it("no outside address is shared between stories of the round", () => {
    const mine = new Map<string, string>();
    for (const s of CLOUD_ROUND7_AZURE) for (const ip of outside(s.events)) {
      if (ip === "192.0.2.150") continue;
      expect(mine.get(ip) ?? s.id, ip).toBe(s.id);
      mine.set(ip, s.id);
    }
  });

  it("no long dash, documentation addresses only, no telling names, and every row is described", () => {
    for (const s of CLOUD_ROUND7_AZURE) {
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
      expect(JSON.stringify(s).includes(String.fromCharCode(0x2013)), s.id).toBe(false);
      for (const ip of outside(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
      for (const e of s.events) {
        expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
        expect(JSON.stringify(e.raw ?? {}), e.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious|stolen/i);
      }
    }
  });

  it("one severity per operation on both sides, and no raw audit record of a team story is a detection", () => expectNoAuthoredTells(CLOUD_ROUND7_AZURE));

  it("an alert or a ticket about the activity comes after the rows it describes", () => {
    for (const s of CLOUD_ROUND7_AZURE) {
      const attack = s.events.filter(e => e.expected_verdict !== "fp" && !e.is_detection && e.source !== "soar");
      const first = Math.min(...attack.map(e => Date.parse(e.ts)));
      for (const d of s.events.filter(e => e.is_detection && e.expected_verdict !== "fp")) expect(Date.parse(d.ts), `${s.id} ${d.id}`).toBeGreaterThan(first);
    }
  });
});
