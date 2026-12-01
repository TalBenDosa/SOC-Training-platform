/**
 * GET /api/team/storylines lists every storyline the admin can choose (owner, 2026-12-01: "I want it
 * to be part of the list ... the admin chooses which attacks he wants"), each with the platforms it
 * needs beyond the Environment sent, computed on the server. Random's pool and the difficulty
 * filter are unchanged, and adding `needs` is all it takes for POST /sessions to accept a choice.
 */
import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));
vi.mock("@/lib/auth/apiGuard", () => ({ requireTeamAdmin: vi.fn(async () => ({ user: { id: "u1" } })) }));
import { resolveTeamStory, teamStoryFilter, teamStoryPool } from "@/lib/team/buildTimeline";
import { DEFAULT_ENV, PLATFORM_CHOICES, platformsOfEvent, withPlatforms, type Platform, type TeamEnv } from "@/lib/team/environment";
import { ATTACK_STORIES } from "@/app/(app)/dashboard/attackStories";
import { TENANT_TEMPLATE } from "@/lib/team/tenant";
import { stackForConsole } from "@/lib/team/investigationConsole";

const { GET } = await import("./route");
type Diff = "easy" | "medium" | "hard";
interface Row { id: string; title: string; category: string; needs: Platform[] }
const list = async (difficulty: Diff, env: TeamEnv | null = DEFAULT_ENV, stack = {}): Promise<Row[]> => {
  const q = new URLSearchParams({ company: TENANT_TEMPLATE, difficulty, stack: JSON.stringify(stack), ...(env ? { env: JSON.stringify(env) } : {}) });
  const res = await GET(new Request(`https://x/api/team/storylines?${q}`));
  expect(res.status).toBe(200);
  return (await res.json()).storylines;
};
const random = (d: Diff, env: TeamEnv) => teamStoryPool(TENANT_TEMPLATE, d, env, {}).filter(teamStoryFilter(TENANT_TEMPLATE, {}, env)).map(s => s.id).sort();
const story = (id: string) => ATTACK_STORIES.find(s => s.id === id)!;
const needsOf = (id: string) => new Set(story(id).events.flatMap(platformsOfEvent));
const EVERY: TeamEnv = { ...DEFAULT_ENV, platforms: PLATFORM_CHOICES.map(c => c.id) };

describe("GET /api/team/storylines", () => {
  for (const d of ["easy", "medium", "hard"] as Diff[]) {
    it(`${d}: lists the Random pool with needs [] plus the storylines other platforms bring, each marked`, async () => {
      const rows = await list(d);
      const fit = rows.filter(r => r.needs.length === 0).map(r => r.id).sort();
      // Random draws from storylines that fit the Environment as it is: exactly the needs-free rows.
      expect(fit).toEqual(random(d, DEFAULT_ENV));
      // Every row is a Team Training story (solo and team never share one) offered at this difficulty.
      const anyPlatform = new Set(teamStoryPool(TENANT_TEMPLATE, d, EVERY, {}).map(s => s.id));
      for (const r of rows) {
        expect(story(r.id).teamOnly, r.id).toBe(true);
        expect(anyPlatform.has(r.id) || fit.includes(r.id), r.id).toBe(true);
        expect(r.needs.every(p => !DEFAULT_ENV.platforms.includes(p)), r.id).toBe(true);
      }
      expect(new Set(rows.map(r => r.id)).size).toBe(rows.length);
    });
  }

  it("medium: an AWS storyline appears with the default Environment, marked needs AWS; an Azure one needs nothing", async () => {
    const rows = await list("medium");
    const aws = rows.find(r => needsOf(r.id).has("aws") && [...needsOf(r.id)].every(p => p === "aws" || DEFAULT_ENV.platforms.includes(p)));
    expect(aws, "an AWS-only storyline at medium").toBeDefined();
    expect(aws!.needs).toEqual(["aws"]);
    const azure = rows.find(r => needsOf(r.id).has("azure"));
    expect(azure, "an Azure storyline at medium").toBeDefined();
    expect(azure!.needs).toEqual([]);
    // More storylines are listed than fit: the AWS / Google Cloud / Kubernetes ones are no longer hidden.
    expect(rows.length).toBeGreaterThan(rows.filter(r => !r.needs.length).length);
  });

  it("adding a storyline's needs is all POST /sessions needs: it resolves and fits on env + needs, not on env", async () => {
    for (const d of ["medium", "hard"] as Diff[]) {
      for (const r of (await list(d)).filter(x => x.needs.length)) {
        const wider = withPlatforms(DEFAULT_ENV, r.needs).env;
        const pinned = resolveTeamStory(TENANT_TEMPLATE, d, r.id, wider, {});
        expect(pinned?.id, `${d} ${r.id}`).toBe(r.id);
        expect(teamStoryFilter(TENANT_TEMPLATE, {}, wider)(pinned!), `${d} ${r.id}`).toBe(true);
        const asIs = resolveTeamStory(TENANT_TEMPLATE, d, r.id, DEFAULT_ENV, {});
        expect(!asIs || !teamStoryFilter(TENANT_TEMPLATE, {}, DEFAULT_ENV)(asIs), `${d} ${r.id} must not pass as is`).toBe(true);
      }
    }
  });

  it("difficulty filtering is unchanged: a storyline listed only at Hard is not listed at Easy or Medium", async () => {
    const [easy, medium, hard] = await Promise.all((["easy", "medium", "hard"] as Diff[]).map(d => list(d)));
    const below = new Set([...easy, ...medium].map(r => r.id));
    const hardOnly = hard.filter(r => !below.has(r.id));
    expect(hardOnly.length).toBeGreaterThan(0);
    for (const d of ["easy", "medium"] as Diff[]) {
      const tier = new Set(teamStoryPool(TENANT_TEMPLATE, d, EVERY, {}).map(s => s.id));
      for (const r of d === "easy" ? easy : medium) expect(tier.has(r.id) || random(d, DEFAULT_ENV).includes(r.id), `${d} ${r.id}`).toBe(true);
    }
  });

  it("with every platform ticked nothing needs more, and the list is the Random pool", async () => {
    const rows = await list("medium", EVERY);
    expect(rows.every(r => r.needs.length === 0)).toBe(true);
    expect(rows.map(r => r.id).sort()).toEqual(random("medium", EVERY));
  });

  it("a Live-SOC company (no env) keeps the old list, every row needs []", async () => {
    const q = new URLSearchParams({ company: "nexacorp", difficulty: "medium", stack: "{}" });
    const rows: Row[] = (await (await GET(new Request(`https://x/api/team/storylines?${q}`))).json()).storylines;
    const old = teamStoryPool("nexacorp", "medium", null, {}).filter(teamStoryFilter("nexacorp", {}, null)).map(s => s.id).sort();
    expect(rows.map(r => r.id).sort()).toEqual(old);
    expect(rows.every(r => r.needs.length === 0)).toBe(true);
  });

  it("an XDR session never lists a storyline that needs AWS or Google Cloud", async () => {
    const rows = await list("medium", { ...DEFAULT_ENV, platforms: ["azure", "linux"] }, stackForConsole({}, "sentinel"));
    expect(rows.some(r => r.needs.includes("aws") || r.needs.includes("gcp"))).toBe(false);
  });

  it("the client's env is sanitized: unknown platforms are dropped, never trusted", async () => {
    const rows = await list("medium", { platforms: ["azure", "linux", "mainframe"] as unknown as Platform[], industry: "general" });
    expect(rows.filter(r => !r.needs.length).map(r => r.id).sort()).toEqual(random("medium", DEFAULT_ENV));
  });
});
