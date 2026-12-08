import { describe, it, expect } from "vitest";
import { buildFittedTimeline } from "./fitTimeline";
import { teamLoad, withShiftMinutes } from "./load";
import { loadWithPlan, planFromConfig } from "./attackPlan";
import { envFromConfig } from "./environment";
import type { TelemetryEvent } from "@/lib/sim/types";

/**
 * A beacon is caught by its rhythm (round 9, 2026-12-08). The feed cadence used to spread a story's rows
 * a dozen seconds apart, so the team saw an even trickle instead of a call every minute. The beacon's
 * rows to its C2 host must keep a regular gap of tens of seconds in the shift itself, whatever the seed.
 */
const STORY = "net-c2-beacon-proxy-api-poll";
const CONFIG = { attacks: { bonus: false, count: 1, slots: [STORY] } };
const roster = [{ role: "t1" }, { role: "t2" }, { role: "mgr" }];

function beaconGaps(seed: string): number[] {
  const plan = planFromConfig(CONFIG);
  const { timeline } = buildFittedTimeline({
    companyId: "quantumbank", difficulty: "medium", seed, slots: plan.slots,
    load: loadWithPlan(withShiftMinutes(teamLoad("medium", roster), 60), plan), env: envFromConfig(CONFIG), opts: { bonus: false }, roster,
  });
  const story = timeline.filter(r => r.channel === "feed" && String((r.answer as { original_id?: string })?.original_id ?? "").startsWith("ncb-"));
  // The longest series of rows from one host to one domain: the beacon.
  const series = new Map<string, number[]>();
  for (const r of story) {
    const e = r.body as unknown as TelemetryEvent;
    const key = `${e.hostname}|${e.network?.domain ?? ""}`;
    if (!e.network?.domain) continue;
    (series.get(key) ?? series.set(key, []).get(key)!).push(r.due_offset_ms);
  }
  // The beacon sleeps about a minute between calls and polls every few seconds while it runs a task:
  // its rhythm is the longest stretch of calls 20 s to 150 s apart (a longer gap is a pause, not a beat).
  let best: number[] = [];
  for (const calls of series.values()) {
    const t = [...calls].sort((a, b) => a - b);
    let cur: number[] = [];
    for (let n = 1; n < t.length; n++) {
      const g = t[n] - t[n - 1];
      if (g >= 20_000 && g < 150_000) cur.push(g); else { if (cur.length > best.length) best = cur; cur = []; }
    }
    if (cur.length > best.length) best = cur;
  }
  return best;
}

describe("a beacon keeps its rhythm in the team shift", () => {
  for (const seed of ["beat-1", "beat-2", "beat-3"]) {
    it(`seed ${seed}`, () => {
      const gaps = beaconGaps(seed);
      expect(gaps.length).toBeGreaterThanOrEqual(6);
      const mean = gaps.reduce((a, b) => a + b, 0) / gaps.length;
      const sd = Math.sqrt(gaps.reduce((a, g) => a + (g - mean) ** 2, 0) / gaps.length);
      expect(mean).toBeGreaterThanOrEqual(20_000);
      expect(sd / mean).toBeLessThan(0.35);
    });
  }
});
