// Ordinary web traffic always holds a WAF rule match that is nobody's attack: without one, a rule match in a
// session is by itself the sign of a web story.
import { describe, expect, it } from "vitest";
import { COMPANY_ASSETS } from "@/lib/sim/companyProfilesMeta";
import { webNoise } from "./webNoise";

const mulberry32 = (a: number) => () => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const COMPANIES = ["nexacorp", "medcore", "rocketstack", "globallogis", "quantumbank"];

describe("ordinary web traffic", () => {
  it("every draw holds a rule match on ordinary traffic, at the smallest and at larger sizes", () => {
    for (const c of COMPANIES) for (const count of [6, 7, 10, 18]) for (let seed = 1; seed <= 60; seed++) {
      const rows = webNoise({ assets: COMPANY_ASSETS[c], storyEvents: [], avoidIps: new Set(), count, rnd: mulberry32(seed * 7919 + count), ts: "2026-01-01T08:00:00.000Z" });
      expect(rows.length, `${c} ${count} ${seed}`).toBe(count);
      const waf = rows.filter(e => e.source === "waf");
      const hits = waf.filter(e => e.is_detection);
      expect(waf.length, `${c} ${count} ${seed}`).toBe(Math.floor(count / 3));
      expect(hits.length, `${c} ${count} ${seed}: a rule match`).toBeGreaterThanOrEqual(1);
      // A match on ordinary traffic is a false positive with its reason, never a verdict of attack.
      for (const h of hits) { expect(h.expected_verdict).toBe("fp"); expect(h.fp_explanation).toBeTruthy(); }
      expect(new Set(rows.map(e => e.id)).size, "one id per row").toBe(count);
    }
  });

  it("the match is not forced on a draw that already has one: the rate of matches stays that of the draw", () => {
    let hits = 0, waf = 0;
    for (let seed = 1; seed <= 400; seed++) {
      const rows = webNoise({ assets: COMPANY_ASSETS.rocketstack, storyEvents: [], avoidIps: new Set(), count: 9, rnd: mulberry32(seed), ts: "2026-01-01T08:00:00.000Z" });
      waf += rows.filter(e => e.source === "waf").length;
      hits += rows.filter(e => e.is_detection).length;
    }
    // Three of the six WAF makers are matches: half the rows by the draw, a little more once an empty draw is topped up.
    expect(hits / waf).toBeGreaterThan(0.45);
    expect(hits / waf).toBeLessThan(0.62);
  });
});
