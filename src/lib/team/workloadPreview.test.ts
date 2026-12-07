import { describe, it, expect, vi } from "vitest";
vi.mock("server-only", () => ({}));
import { buildTeamTimeline, teamStoryFilter } from "./buildTimeline";
import { teamLoad, withShiftMinutes } from "./load";
import { loadWithPlan } from "./attackPlan";
import { measureWorkload } from "./workloadPreview";
import { buildFittedTimeline } from "./fitTimeline";
import { storiesForTier } from "@/app/(app)/dashboard/attackStories";

const r = (...roles: string[]) => roles.map(role => ({ role, status: "ready" }));

describe("workload preview: the exercise measured before it starts", () => {
  it("the Sdema overload (three storylines, one Tier-1, 20 minutes) stays flagged: the attacks alone are too much", () => {
    const roster = r("t1", "t2", "mgr");
    const fits = teamStoryFilter("nexacorp", {}, null);
    // Team Training stories only: the Session Builder offers no other (Tal 2026-11-12).
    const slots = storiesForTier("hard", true).filter(s => s.teamOnly).filter(fits).slice(0, 3).map(s => s.id);
    const plan = { count: 3, slots, bonus: false };
    const load = loadWithPlan(withShiftMinutes(teamLoad("hard", roster), 20), plan);
    const raw = measureWorkload(buildTeamTimeline("nexacorp", "hard", "sdema-like", slots, load, {}), load, roster);
    const fitted = buildFittedTimeline({ companyId: "nexacorp", difficulty: "hard", seed: "sdema-like", slots, load, roster });
    expect(raw.level).toBe("over");
    expect(fitted.workload.level).toBe("over");
    // Only noise is ever trimmed: every attack row stays (the fitted build may draw other ordinary rows).
    expect(fitted.workload.attackRows).toBe(raw.attackRows);
    expect(fitted.workload.incidents).toBe(raw.incidents);
  });

  it("a room with its automatic plan keeps every storyline the Session Builder showed, and only the noise is fitted", () => {
    // Tal, 2026-12-07: a 20-minute shift planned with three attacks ran one; random storylines are never dropped.
    const roster = r("t1", "t1", "t2", "t3", "mgr");
    const load = withShiftMinutes(teamLoad("medium", roster), 30);
    const { workload, timeline, load: fitted } = buildFittedTimeline({ companyId: "nexacorp", difficulty: "medium", seed: "fits", slots: null, load, roster });
    expect(fitted.stories).toBe(load.stories);
    expect(workload.incidents).toBeGreaterThanOrEqual(load.stories);
    expect(fitted.noiseCount).toBeLessThanOrEqual(load.noiseCount);
    // The fitted feed still spans the shift (spaced out, not cut short).
    const lastFeed = Math.max(...timeline.filter(t => t.channel === "feed").map(t => t.due_offset_ms));
    expect(lastFeed).toBeGreaterThan(load.shiftMin * 60_000 * 0.75);
  });

  it("no Tier-2/3 in the room: their load is not measured, Tier-1 still is", () => {
    const roster = r("t1", "mgr");
    const load = teamLoad("easy", roster);
    const w = measureWorkload(buildTeamTimeline("nexacorp", "easy", "solo", null, load, {}), load, roster);
    expect(w.tier2.pct).toBeNull();
    expect(w.tier1.pct).not.toBeNull();
  });
});
