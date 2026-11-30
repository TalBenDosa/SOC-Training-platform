// Stage B2: the server-built solo shift (shiftTimeline.ts). Determinism (GRADE-019), the prefix property
// the rows channel relies on (dealing a story later never changes a row already released), the engine's
// shift rules (clean start, incident opens on its first attack row, one incident at a time) and the wire
// key set.
import { describe, it, expect } from "vitest";
import { buildBuiltInStory, pickBuiltInStoryId } from "./soloShift";
import { dbPlan, guestPlan, startAfterDeal, storyFor, timelineOf } from "./shiftRuntime";
import { buildTimeline, dueRows, shiftNoisePool, type ShiftPlan } from "./shiftTimeline";
import { toWire } from "./feedWire";
import { WIRE_KEYS } from "@/app/(app)/dashboard/wireRow";
import { WARMUP_ROWS } from "@/app/(app)/dashboard/feedEngine";

const plan1 = (company = "nexacorp", difficulty: "easy" | "medium" | "hard" = "medium", seed = "t-1"): ShiftPlan => {
  const storyId = pickBuiltInStoryId(company, difficulty, [], `${seed}:pick`);
  return { company, difficulty, seed, stories: [{ storyId, seed: `${seed}:s0`, dealAt: 0, startAt: startAfterDeal(`${seed}:s0`, 0) }] };
};
const build = (p: ShiftPlan) => buildTimeline(p, q => storyFor(p, q, null), shiftNoisePool(p.company));

describe("server shift timeline", () => {
  it("the same plan gives byte-identical rows and truth, before and after other shifts ran (GRADE-019)", () => {
    const p = plan1("medcore", "hard", "same");
    const a = JSON.stringify(build(p));
    build(plan1("globallogis", "easy", "other"));
    build(plan1("quantumbank", "medium", "third"));
    const b = JSON.stringify(build(p));
    expect(b).toBe(a);
    const s1 = JSON.stringify(buildBuiltInStory("medcore", p.stories[0].storyId, "x"));
    buildBuiltInStory("rocketstack", pickBuiltInStoryId("rocketstack", "hard", [], "y"), "y");
    expect(JSON.stringify(buildBuiltInStory("medcore", p.stories[0].storyId, "x"))).toBe(s1);
  }, 120_000);

  it("dealing a story later never changes a row released before the deal (the rows channel's prefix)", () => {
    const p = plan1("nexacorp", "hard", "prefix");
    const a = build(p);
    const dealAt = (a.marks[0].openAt ?? 300_000) + 200_000;
    const next = { storyId: pickBuiltInStoryId("nexacorp", "hard", [p.stories[0].storyId], "n1"), seed: "prefix:s1", dealAt, startAt: startAfterDeal("prefix:s1", dealAt) };
    const b = build({ ...p, stories: [...p.stories, next] });
    const before = (t: typeof a) => JSON.stringify(t.rows.filter(r => r.releaseAt <= dealAt));
    expect(before(b)).toBe(before(a));
    // The second story's rows arrive only after it was dealt and armed.
    const second = b.rows.filter(r => r.story === 1);
    expect(second.length).toBeGreaterThan(0);
    expect(Math.min(...second.map(r => r.releaseAt))).toBeGreaterThanOrEqual(next.startAt);
    // One incident at a time: the first story injects nothing after the next is dealt.
    expect(b.rows.filter(r => r.story === 0 && r.releaseAt > dealAt)).toHaveLength(0);
  }, 120_000);

  it("starts clean, opens the incident on its first attack row, and keeps the noise flowing", () => {
    const t = build(plan1("rocketstack", "easy", "clean"));
    const first = t.rows.slice(0, WARMUP_ROWS);
    expect(first.every(r => r.story === null)).toBe(true);
    expect(t.rows[0].releaseAt).toBeGreaterThanOrEqual(2_000);
    expect(t.rows[0].releaseAt).toBeLessThan(4_000);
    const open = t.marks[0].openAt!;
    expect(open).toBeGreaterThanOrEqual(t.plan.stories[0].startAt);
    const firstAttack = t.rows.find(r => r.story === 0 && r.attack)!;
    expect(firstAttack.releaseAt).toBe(open);
    expect(t.rows.filter(r => r.story === 0).every(r => r.releaseAt >= t.plan.stories[0].startAt)).toBe(true);
    expect(t.rows.filter(r => r.story === null).length).toBeGreaterThan(t.rows.filter(r => r.story === 0).length);
    // Release order is time order.
    for (let i = 1; i < t.rows.length; i++) expect(t.rows[i].releaseAt).toBeGreaterThanOrEqual(t.rows[i - 1].releaseAt);
  }, 120_000);

  it("guest plans derive their stories from the seed with the secret, and a recorded plan from the row", () => {
    const g = { v: 1 as const, c: "quantumbank", d: "medium" as const, s: "g-seed", t: Date.now(), deals: [{ at: 0 }] };
    const a = guestPlan(g), b = guestPlan(g);
    expect(a).toEqual(b);
    expect(a.stories[0].storyId).toBeTruthy();
    expect(JSON.stringify(g)).not.toContain(a.stories[0].storyId);
    expect(dbPlan({ id: "x", company_id: "nexacorp", difficulty: "easy", stories: [] })).toBeNull();
  }, 120_000);

  it("every wire row has the same keys, an opaque id and no answer field", () => {
    const p = plan1("globallogis", "medium", "wire");
    const t = timelineOf(p, null);
    const { rows } = dueRows(t, 0, 20 * 60_000);
    const wire = rows.map(r => toWire(r, p.company, 1_000));
    for (const w of wire) {
      expect(Object.keys(w).sort()).toEqual([...WIRE_KEYS].sort());
      expect(w.id).toMatch(/^[0-9a-f]{16}$/);
    }
    expect(new Set(wire.map(w => w.id)).size).toBe(wire.length);
  }, 120_000);
});
