// AI round 7 (round7-ai.ts): every story is registered with its family, a Team Training story is teamOnly, every row
// renders natively and validly on every company the story lists, a named organization is offered a team variant only
// with the platform its rows need, and the variants of a family share no person, outside address or resource.
import { describe, expect, it, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { ATTACK_STORIES, instantiateStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile } from "@/app/(app)/dashboard/feedPool";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { applyStack, nativeView, NATIVE_SOURCES, stackFor } from "@/lib/logs/native";
import { validateNative } from "@/lib/logs/native/validate";
import { teamStoryPool } from "@/lib/team/buildTimeline";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { storyCategory } from "@/lib/team/storyCategory";
import type { Platform, TeamEnv } from "@/lib/team/environment";
import type { TelemetryEvent } from "@/lib/sim/types";
import { AI_ROUND7_STORIES } from "./round7-ai";
import { expectNoAuthoredTells } from "../cloud-stories/round7-shared.testkit";

/**
 * family → the modes of its variants. ai-model-api-abuse has two Team Training variants (AWS and Azure) and no new
 * single-player one: that pool already holds the technique on both clouds (ai-llmjacking-bedrock, ai-aoai-key-capacity-abuse).
 */
const FAMILIES: Record<string, string[]> = {
  "ai-model-api-abuse": ["team", "team"],
  "ai-training-data-poisoning-azure": ["solo", "team"],
  "ai-vertex-model-export": ["solo", "team"],
};
/** The platform a named organization needs for each Team Training story. */
const PLATFORM: Record<string, Platform> = {
  "ai-bedrock-api-key-outside-use": "aws", "ai-aoai-pilot-key-night-use": "azure",
  "ai-aml-data-version-outside": "azure", "ai-vertex-impersonated-model-export": "gcp",
};
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const render = (id: string, c: string) => instantiateStory(story(id), companyFeedPool({ BENIGN_EVENTS, COMPANY_EVENTS }, c), feedCompanyProfile(c).architecture?.edr, c, () => 0.3, { seed: `r7-${id}-${c}` });
const OFFICE = "192.0.2.150";
const outside = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => [e.src_ip, e.dst_ip]).filter((x): x is string => !!x && x !== OFFICE && !/^10\.|^192\.168\.|^172\./.test(x)));
const resources = (evs: TelemetryEvent[]) => new Set(evs.flatMap(e => {
  const r = (e.raw ?? {}) as Record<string, unknown>;
  return [r["azure.resource.name"], r["azure.resource.id"], r["aws.cloudtrail.userIdentity.arn"], r["gcp.audit.resource_name"], r["gcp.audit.authentication_info.principal_email"]];
}).filter((x): x is string => typeof x === "string" && x.length > 0).map(x => x.toLowerCase()));

describe("AI round 7", () => {
  it("every family has the variants the plan names, registered in the catalog as AI stories", () => {
    expect(Object.keys(FAMILIES).sort()).toEqual([...new Set(AI_ROUND7_STORIES.map(s => s.family!))].sort());
    for (const [fam, modes] of Object.entries(FAMILIES)) {
      const v = AI_ROUND7_STORIES.filter(s => s.family === fam);
      expect(v.map(s => s.mode).sort(), fam).toEqual(modes);
      for (const s of v) {
        const cat = story(s.id);
        expect(cat, s.id).toBeTruthy();
        expect(cat.family).toBe(fam);
        expect(!!cat.teamOnly, s.id).toBe(s.mode === "team");
        expect(storyCategory(s.id)).toBe("ai");
      }
    }
    expect(AI_ROUND7_STORIES.some(s => s.mode === "team" && s.complexity !== "advanced")).toBe(true);
  });

  for (const s of AI_ROUND7_STORIES) for (const c of s.companies) {
    it(`${s.id} renders natively and validly on ${c}`, () => {
      const out = render(s.id, c);
      const stack = stackFor(c);
      const bad: string[] = [], missing: string[] = [];
      for (const e of out.events) {
        const v = nativeView(applyStack(e, c, stack), c, stack);
        if (!v) { missing.push(e.id); continue; }
        const viol = validateNative(v.log, NATIVE_SOURCES[v.log.sourceId]!.schema);
        if (viol.length) bad.push(`${e.id} ${v.log.sourceId}: ${JSON.stringify(viol.slice(0, 2))}`);
        if (e.source === "cloud_gcp") expect(v.log.sourceId, e.id).toBe("gcp_audit");
        if (e.vendor === "AWS CloudTrail") expect(v.log.sourceId, e.id).toBe("aws_cloudtrail");
        if (e.vendor === "Azure OpenAI") expect(v.log.sourceId, e.id).toBe("azure_openai");
      }
      expect(bad).toEqual([]);
      expect(missing, "rows with no native record").toEqual([]);
    });
  }

  it("a named organization is offered a team variant with its platform, and not without it", () => {
    const ids = (env: TeamEnv) => new Set((["easy", "medium", "hard"] as const).flatMap(d => teamStoryPool(TENANT_TEMPLATE, d, env).map(x => x.id)));
    const team = AI_ROUND7_STORIES.filter(x => x.mode === "team");
    expect(team.map(s => s.id).sort()).toEqual(Object.keys(PLATFORM).sort());
    for (const s of team) {
      const p = PLATFORM[s.id];
      expect(ids({ platforms: [p], industry: "general" }).has(s.id), `${s.id} with ${p}`).toBe(true);
      expect(ids({ platforms: ["linux"], industry: "general" }).has(s.id), `${s.id} without ${p}`).toBe(false);
    }
    const all = ids({ platforms: ["azure", "aws", "gcp"], industry: "general" });
    for (const s of AI_ROUND7_STORIES.filter(x => x.mode === "solo")) expect(all.has(s.id), s.id).toBe(false);
  });

  it("the variants of a family share no person, outside address or resource on their attack rows", () => {
    const attack = (evs: TelemetryEvent[]) => evs.filter(e => e.expected_verdict !== "fp");
    for (const fam of Object.keys(FAMILIES)) {
      const [a, b] = AI_ROUND7_STORIES.filter(s => s.family === fam);
      const users = (evs: TelemetryEvent[]) => new Set(attack(evs).map(e => e.user_email).filter(Boolean));
      const both = <T,>(x: Set<T>, y: Set<T>) => [...x].filter(v => y.has(v));
      // The API-abuse family's two variants are both Team Training stories on different clouds: one seat person each.
      if (FAMILIES[fam].includes("solo")) expect(both(users(a.events), users(b.events)), fam).toEqual([]);
      expect(both(outside(a.events), outside(b.events)), fam).toEqual([]);
      expect(both(resources(a.events), resources(b.events)), fam).toEqual([]);
    }
  });

  it("every story has a benign look-alike, one incident, documentation addresses, example access keys and no long dash", () => {
    const em = String.fromCharCode(0x2014);
    for (const s of AI_ROUND7_STORIES) {
      expect(s.events.some(e => e.expected_verdict === "fp" && !!e.fp_explanation), s.id).toBe(true);
      expect(new Set(s.events.map(e => e.incident_id)).size, s.id).toBe(1);
      expect(s.events.length, s.id).toBeGreaterThanOrEqual(9);
      expect(s.events.length, s.id).toBeLessThanOrEqual(18);
      expect(JSON.stringify(s).includes(em), s.id).toBe(false);
      for (const ip of outside(s.events)) expect(ip, `${s.id} ${ip}`).toMatch(/^(203\.0\.113|198\.51\.100|192\.0\.2)\./);
      for (const e of s.events) expect((e.description ?? "").length, e.id).toBeGreaterThan(20);
      for (const k of JSON.stringify(s).match(/\b(AKIA|ASIA)[A-Z0-9]{16}\b/g) ?? []) expect(k.endsWith("EXAMPLE"), `${s.id} ${k}`).toBe(true);
      expect(/attacker|evil|backdoor|exfil/i.test(JSON.stringify(s.events.map(e => e.raw))), s.id).toBe(false);
    }
  });

  it("one severity per operation on both sides, and no raw audit record of a team story is a detection", () => expectNoAuthoredTells(AI_ROUND7_STORIES));
});
