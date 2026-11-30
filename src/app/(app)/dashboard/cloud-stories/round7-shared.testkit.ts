// The checks every round-7 Google Cloud and Kubernetes family passes (round7-k8s.test.ts, round7-gcp.test.ts): one
// single-player and one Team Training variant, native and valid rendering, the offer a named organization gets from
// the same two calls the storylines route makes (teamStoryPool filtered by teamStoryFilter), a pinned run in a named
// organization's timeline, and nothing shared between the two variants of a family.
import { describe, expect, it } from "vitest";
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { buildTeamTimeline, teamStoryFilter, teamStoryPool } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory } from "@/lib/team/storyCategory";
import type { Platform, TeamEnv } from "@/lib/team/environment";
import type { TelemetryEvent } from "@/lib/sim/types";
import type { AiStoryDef } from "../ai-stories/wave2";
import { operationOf } from "../ai-stories/wave4-shared";

/** Raw audit products: a record of theirs is telemetry, never a detection (the technique of an untagged row is not public). */
const RAW_AUDIT = new Set(["GCP Cloud Audit Logs", "Kubernetes Audit", "AWS CloudTrail", "Azure Activity Log", "Azure Key Vault logs", "Azure Blob Storage", "Azure OpenAI"]);
/**
 * The marks a trainee could sort a feed by without reading a record (QA 2026-11-30), on the authored rows:
 * every operation a story shows on both sides, whatever its name, has one severity; and no raw audit record of a
 * Team Training story is authored as a detection.
 */
export function expectNoAuthoredTells(stories: AiStoryDef[]) {
  for (const s of stories) {
    const by = new Map<string, { attack: Set<string>; twin: Set<string> }>();
    for (const e of s.events) {
      const op = e.is_detection ? undefined : operationOf(e);
      if (!op) continue;
      const k = `${e.vendor} ${op}`, g = by.get(k) ?? { attack: new Set<string>(), twin: new Set<string>() };
      (e.expected_verdict === "fp" || e.is_baseline ? g.twin : g.attack).add(String(e.severity));
      by.set(k, g);
    }
    for (const [k, g] of by) if (g.attack.size && g.twin.size) expect([...g.attack].sort(), `${s.id}: severity of ${k}`).toEqual([...g.twin].sort());
    if (s.mode === "team") expect(s.events.filter(e => e.is_detection && RAW_AUDIT.has(String(e.vendor))).map(e => e.id), `${s.id}: raw audit rows authored as detections`).toEqual([]);
  }
}

type Difficulty = "easy" | "medium" | "hard";
const TIER: Record<AiStoryDef["complexity"], Difficulty[]> = { foundation: ["easy", "medium"], core: ["medium"], advanced: ["hard"] };
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r7-${id}-${c}` });
const attack = (evs: TelemetryEvent[]) => evs.filter(e => !e.is_baseline && e.expected_verdict !== "fp");
const isPrivate = (ip: string) => /^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(ip);
const outside = (evs: TelemetryEvent[]) => new Set(attack(evs).flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && !isPrivate(x)));
export const env = (...platforms: Platform[]): TeamEnv => ({ platforms, industry: "general" });
/** What GET /api/team/storylines returns for a named organization on the default product stack. */
export const offered = (e: TeamEnv, d: Difficulty) => teamStoryPool(TENANT_TEMPLATE, d, e, {}).filter(teamStoryFilter(TENANT_TEMPLATE, {}, e)).map(s => s.id);
/** The resources a story's attack rows name in their raw blocks: buckets, namespaces, pods, secrets, service accounts. */
const names = (evs: TelemetryEvent[]) => new Set(attack(evs).flatMap(e => JSON.stringify(e.raw ?? {}).match(/(?:buckets|namespaces|serviceAccounts|pods|secrets|datasets)\/[A-Za-z0-9@._-]+/g) ?? []).filter(n => !/^namespaces\/default$/.test(n)));
const people = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.user_email, ...(JSON.stringify(e.raw ?? {}).match(/[a-z][a-z.-]*@rocketstack\.io/g) ?? [])]).filter((x): x is string => !!x));

export function round7Suite(label: string, stories: AiStoryDef[], o: {
  families: string[];
  /** The platforms a named organization needs for the team variants. */
  needs: Platform[];
  /** Source ids that must render natively, with the least number of rows of each per story. */
  sources: Record<string, number>;
}) {
  describe(label, () => {
    it("each family has one single-player and one Team Training variant, registered under the cloud category with one incident", () => {
      expect(stories).toHaveLength(o.families.length * 2);
      for (const fam of o.families) {
        const v = stories.filter(s => s.family === fam);
        expect(v.map(s => s.mode).sort(), fam).toEqual(["solo", "team"]);
        for (const s of v) {
          const cat = story(s.id);
          expect(cat.family).toBe(fam);
          expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
          expect(storyCategory(s.id), s.id).toBe("cloud");
          expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
        }
      }
    });

    for (const s of stories) for (const c of s.companies) {
      it(`${s.id} renders natively and validly on ${c}`, () => {
        const out = render(s.id, c);
        const stack = stackFor(c);
        const bad: string[] = [];
        const seen: Record<string, number> = {};
        let native = 0;
        for (const e of out.events) {
          const v = nativeView(applyStack(e, c, stack), c, stack);
          if (!v) continue;
          native++;
          seen[v.log.sourceId] = (seen[v.log.sourceId] ?? 0) + 1;
          const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
          if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
        }
        expect(bad).toEqual([]);
        expect(native).toBe(out.events.length);
        for (const [src, min] of Object.entries(o.sources)) if (out.events.some(e => nativeView(applyStack(e, c, stack), c, stack)?.log.sourceId === src) || s.mode === "team") expect(seen[src] ?? 0, `${s.id} ${src}`).toBeGreaterThanOrEqual(min);
      });
    }

    it("a named organization is offered the team variants at their difficulty with the platforms they need, and not with one missing", () => {
      const full = env("azure", "linux", ...o.needs), bare = env(...o.needs);
      const cache = new Map<string, string[]>();
      const get = (key: string, e: TeamEnv, d: Difficulty) => { const kk = `${key}:${d}`; if (!cache.has(kk)) cache.set(kk, offered(e, d)); return cache.get(kk)!; };
      for (const s of stories.filter(x => x.mode === "team")) {
        for (const d of TIER[s.complexity]) {
          expect(get("full", full, d), `${s.id} ${d}`).toContain(s.id);
          expect(get("bare", bare, d), `${s.id} ${d} without azure and linux`).toContain(s.id);
          for (const drop of o.needs) expect(get(`no-${drop}`, env("azure", "linux", ...o.needs.filter(p => p !== drop)), d), `${s.id} ${d} without ${drop}`).not.toContain(s.id);
        }
      }
      for (const s of stories.filter(x => x.mode === "solo")) for (const d of ["easy", "medium", "hard"] as const) expect(get("full", full, d), s.id).not.toContain(s.id);
    }, 240_000);

    it("a pinned team variant plays out whole in a named organization's timeline, natively and under the organization's own names", () => {
      const e = env("azure", "linux", ...o.needs);
      const stack = stackFor(TENANT_TEMPLATE);
      for (const s of stories.filter(x => x.mode === "team")) {
        const d = TIER[s.complexity][TIER[s.complexity].length - 1];
        const tl = buildTeamTimeline(TENANT_TEMPLATE, d, `r7-pin-${s.id}`, s.id, undefined, {}, null, e);
        const mine = new Set(s.events.map(x => x.id));
        const rows = tl.filter(t => t.channel === "feed" && mine.has(String(t.answer?.original_id).replace(/__\d+$/, ""))).map(t => t.body as unknown as TelemetryEvent);
        expect(rows.length, `${s.id} rows in the timeline`).toBe(s.events.length);
        for (const ev of rows) {
          const v = nativeView(applyStack(ev, TENANT_TEMPLATE, stack), TENANT_TEMPLATE, stack);
          expect(v, ev.id).toBeTruthy();
          expect(validateNative(v!.log, NATIVE_SOURCES[v!.log.sourceId]!.schema), ev.id).toEqual([]);
          expect(`${JSON.stringify(v!.log.record)} ${ev.description}`, ev.id).not.toMatch(/rocketstack/i);
        }
      }
    }, 240_000);

    it("the two variants of a family share no person, no outside address and no resource", () => {
      const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
      for (const fam of o.families) {
        const [a, b] = stories.filter(s => s.family === fam);
        expect(both(people(a.events), people(b.events)), fam).toEqual([]);
        expect(both(outside(a.events), outside(b.events)), fam).toEqual([]);
        expect(both(names(a.events), names(b.events)), fam).toEqual([]);
      }
    });

    it("one severity per operation on both sides, and no raw audit record of a team story is a detection", () => expectNoAuthoredTells(stories));

    it("no long dash, no telling names, documentation addresses only, rows in time order, a benign look-alike and a description on every story", () => {
      for (const s of stories) {
        expect(JSON.stringify(s).includes(String.fromCharCode(0x2014)), s.id).toBe(false);
        expect(JSON.stringify(s.events.map(e => e.raw)), s.id).not.toMatch(/attacker|evil|backdoor|exfil|malicious/i);
        for (const ip of outside(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
        expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
        for (const e of s.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
        const ts = s.events.map(e => Date.parse(e.ts));
        expect([...ts].sort((x, y) => x - y), `${s.id} time order`).toEqual(ts);
      }
    });
  });
}
