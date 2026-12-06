import { describe, expect, it } from "vitest";
import { SHIFT_CHOICES } from "./load";
import { defaultSlaFor, sanitizeSla, slaChoicesFor, slaFitsShift, slaOf, DEFAULT_SLA } from "./sla";

describe("SLA follows the shift length", () => {
  it("suggests a pair that fits every shift length", () => {
    expect(defaultSlaFor(20)).toEqual({ detectMin: 5, respondMin: 10 });
    expect(defaultSlaFor(30)).toEqual({ detectMin: 5, respondMin: 15 });
    expect(defaultSlaFor(45)).toEqual({ detectMin: 10, respondMin: 20 });
    expect(defaultSlaFor(60)).toEqual({ detectMin: 15, respondMin: 30 });
    for (const m of SHIFT_CHOICES) expect(slaFitsShift(defaultSlaFor(m), m)).toBe(true);
  });
  it("never offers a response target longer than half the shift", () => {
    for (const m of SHIFT_CHOICES) for (const r of slaChoicesFor(m).respond) expect(r).toBeLessThanOrEqual(m / 2);
    expect(slaChoicesFor(20).respond).not.toContain(20);
  });
  it("replaces a pair that does not fit the shift", () => {
    expect(sanitizeSla({ detectMin: 10, respondMin: 20 }, 20)).toEqual(defaultSlaFor(20));
    expect(sanitizeSla({ detectMin: 5, respondMin: 5 }, 30)).toEqual(defaultSlaFor(30));
    expect(sanitizeSla({ detectMin: 3, respondMin: 10 }, 20)).toEqual({ detectMin: 3, respondMin: 10 });
    expect(sanitizeSla(null, 45)).toEqual(defaultSlaFor(45));
  });
  it("reads back stored and legacy sessions unchanged", () => {
    expect(slaOf({ sla: { detectMin: 10, respondMin: 20 } })).toEqual({ detectMin: 10, respondMin: 20 });
    expect(slaOf({})).toEqual(DEFAULT_SLA);
  });
});
