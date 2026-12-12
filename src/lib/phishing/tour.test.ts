import { afterEach, describe, expect, it, vi } from "vitest";
import { autoSweep, tourPolicy } from "./guidance";
import { placeNear } from "./placeNear";
import { FLOW_STEPS, INTRO_FILMS, introDone, readTour, TOUR_STEPS, tourSeen, writeTour } from "./tour";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { INDICATOR_TYPES } from "./types";

describe("tour policy by level (ONBOARDING-SPEC C1, B6)", () => {
  it("auto at beginner and intermediate, a chip at advanced, the button only at expert", () => {
    expect(tourPolicy("beginner")).toBe("auto");
    expect(tourPolicy("intermediate")).toBe("auto");
    expect(tourPolicy("advanced")).toBe("offer");
    expect(tourPolicy("expert")).toBe("button");
  });
  it("the first-visit sweep fades at advanced and expert", () => {
    expect([autoSweep("beginner"), autoSweep("intermediate"), autoSweep("advanced"), autoSweep("expert")]).toEqual([true, true, false, false]);
  });
});

describe("tour storage (per device)", () => {
  afterEach(() => { vi.restoreAllMocks(); localStorage.clear(); });
  it("round-trips and merges", () => {
    writeTour({ status: "skipped", at: 1 });
    writeTour({ swept: true });
    expect(readTour()).toEqual({ status: "skipped", at: 1, swept: true });
    expect(tourSeen(readTour())).toBe(true);
  });
  it("blocked storage reads as never seen and never throws", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("blocked"); });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("blocked"); });
    expect(() => writeTour({ status: "done" })).not.toThrow();
    expect(readTour()).toEqual({});
    expect(tourSeen(readTour())).toBe(false);
  });
  it("garbage in storage reads as never seen", () => {
    localStorage.setItem("hts.phish.tour.v1", "not json");
    expect(readTour()).toEqual({});
  });
});

describe("onboarding copy gives nothing away", () => {
  const text = [...FLOW_STEPS.flatMap(s => [s.name, s.short, s.line]), ...TOUR_STEPS.flatMap(s => [s.title, s.body])].join("\n");
  it("names no indicator label and uses no em dash", () => {
    for (const t of Object.values(INDICATOR_TYPES)) expect(text.toLowerCase()).not.toContain(t.label.toLowerCase());
    expect(text).not.toMatch(/\u2014/);
  });
  it("four steps, six tour cards", () => {
    expect(FLOW_STEPS.map(s => s.n)).toEqual([1, 2, 3, 4]);
    expect(TOUR_STEPS).toHaveLength(6);
  });
});

describe("placeNear", () => {
  const view = { width: 1440, height: 900 };
  it("goes below when there is room", () => {
    const p = placeNear({ top: 100, bottom: 140, left: 200, right: 400 }, { width: 340, height: 200 }, view);
    expect(p).toMatchObject({ side: "below", top: 148, left: 200 });
  });
  it("goes above when below is full", () => {
    const p = placeNear({ top: 700, bottom: 760, left: 200, right: 400 }, { width: 340, height: 200 }, view);
    expect(p.side).toBe("above");
    expect(p.top).toBe(700 - 8 - 200);
  });
  it("goes beside a tall anchor and stays inside the viewport", () => {
    const p = placeNear({ top: 80, bottom: 880, left: 260, right: 950 }, { width: 340, height: 300 }, view);
    expect(p.side).toBe("right");
    expect(p.left + p.width).toBeLessThanOrEqual(view.width - 12);
  });
  it("on a phone with no room it scrolls inside the larger side", () => {
    const p = placeNear({ top: 300, bottom: 500, left: 10, right: 380 }, { width: 400, height: 600 }, { width: 390, height: 844 });
    expect(p.maxHeight).toBeGreaterThanOrEqual(160);
    expect(p.width).toBe(390 - 24);
  });
});

describe("mandatory intro (Tal 2026-12-12)", () => {
  it("is the welcome film, then the demo", () => {
    expect(INTRO_FILMS.map(f => f.id)).toEqual(["welcome", "demo"]);
  });
  it("is done only when every film was watched to the end", () => {
    expect(introDone({})).toBe(false);
    expect(introDone({ welcome: 1 })).toBe(false);
    expect(introDone({ demo: 1 })).toBe(false);
    expect(introDone({ welcome: 1, demo: 2 })).toBe(true);
  });
  it("ships every film, captions track and poster it names", () => {
    for (const f of INTRO_FILMS) for (const p of [f.src, f.captions, f.poster]) expect(existsSync(join(process.cwd(), "public", p)), p).toBe(true);
  });
});
