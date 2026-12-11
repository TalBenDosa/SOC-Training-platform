import { describe, it, expect } from "vitest";
import { pickBuiltInStoryId } from "@/lib/dashboard/soloShift";
import { storyThemes } from "@/lib/team/storyCategory";
import { buildTeamTimeline, type VarietyOpts } from "@/lib/team/buildTimeline";
import { emptyHistory, type VarietyRecord } from "@/lib/team/variety";

/*
 * Attack-type rotation (Tal 2026-11-12: "vary the attack types every time"): the solo draw never deals the
 * kind of attack of the last deal while another kind is eligible, and reads the learner's server-side deal
 * history (the permanent deal gates are src/lib/dashboard/engine.invariants.test.ts); a Team session prefers the
 * kinds its organization met longest ago.
 */
describe("solo rotation", () => {
  it("the next deal never repeats the kind of attack of the last one", () => {
    for (const co of ["nexacorp", "medcore", "quantumbank"]) for (let i = 0; i < 25; i++) {
      const first = pickBuiltInStoryId(co, "medium", [], `rot-${i}-a`);
      const next = pickBuiltInStoryId(co, "medium", [first], `rot-${i}-b`);
      const shared = storyThemes(next).filter(t => storyThemes(first).includes(t));
      expect(shared, `${co}: ${first} then ${next}`).toEqual([]);
    }
  });

  it("avoids every story of the learner's history while others are left", () => {
    for (let i = 0; i < 20; i++) {
      const hist = [pickBuiltInStoryId("nexacorp", "easy", [], `h-${i}-1`)];
      hist.unshift(pickBuiltInStoryId("nexacorp", "easy", hist, `h-${i}-2`));
      expect(hist).not.toContain(pickBuiltInStoryId("nexacorp", "easy", hist, `h-${i}-3`));
    }
  });
});

describe("team rotation", () => {
  it("a session prefers the kinds of attack its organization met longest ago", () => {
    // The organization's last session ran one story; the next sessions avoid its kind while others are left.
    let last: VarietyRecord | null = null;
    const opts = (): VarietyOpts => ({ onVariety: r => { last = r; } });
    buildTeamTimeline("nexacorp", "medium", "rotation-1", null, undefined, {}, null, null, opts());
    const before = (last as VarietyRecord | null)?.stories ?? [];
    expect(before.length).toBeGreaterThan(0);
    const history = { ...emptyHistory(), stories: Object.fromEntries(before.map(id => [id, 1])) };
    const kinds = new Set(before.flatMap(id => storyThemes(id)));
    for (const seed of ["rotation-2", "rotation-3", "rotation-4"]) {
      last = null;
      buildTeamTimeline("nexacorp", "medium", seed, null, undefined, {}, null, null, { history, onVariety: r => { last = r; } });
      const primary = (last as VarietyRecord | null)?.stories[0];
      expect(primary, seed).toBeTruthy();
      expect(storyThemes(primary!).filter(t => kinds.has(t)), `${seed}: ${primary}`).toEqual([]);
    }
  });
});
