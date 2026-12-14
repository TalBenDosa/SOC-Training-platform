import { describe, it, expect } from "vitest";
import { buildLiveShifts, type ShiftRow } from "./liveShifts";
import type { IncidentRow, SessionRow } from "@/lib/progress/selfView";

const inc = (p: Partial<IncidentRow>): IncidentRow => ({
  id: 1, shift_key: "S1", incident_key: null, story_id: null, title: "Attack", company: null, severity: "high", mitre: [],
  outcome: "passed", injected_at: null, first_opened_at: null, report_opened_at: null, submitted_at: "2026-12-01T10:10:00Z",
  report_score: 80, attack_score: 30, ioc_score: 25, action_score: 25, graded_by: "deterministic",
  feedback: "Good", strengths: ["named it"], gaps: [], summary: "my report", missed_tell: null, ...p,
});
const shift = (p: Partial<ShiftRow>): ShiftRow => ({
  id: "S1", started_at: "2026-12-01T10:00:00Z", ended_at: "2026-12-01T10:30:00Z", difficulty: "easy", company_id: "nexacorp",
  stories: [], session_id: null, ...p,
});
const session = (p: Partial<SessionRow> & { id?: string }): SessionRow & { id?: string } => ({
  played_at: "2026-11-01T09:00:00Z", xp_earned: 0, detect_rate: 50, fn_count: 0, avg_catch_ms: null,
  attacks_caught_count: 1, attacks_presented_count: 2, events_opened_count: 0, duration_ms: 600_000, ...p,
});

describe("buildLiveShifts", () => {
  it("passes a shift only when every attack was caught, and scores the best report per attack", () => {
    const [s] = buildLiveShifts([shift({ stories: [
      { storyId: "a", caughtAt: "2026-12-01T10:10:00Z" },
      { storyId: "b", caughtAt: "2026-12-01T10:20:00Z" },
    ] })], [
      inc({ id: 1, story_id: "a", outcome: "failed", report_score: 40 }),
      inc({ id: 2, story_id: "a", report_score: 90 }),
      inc({ id: 3, story_id: "b", report_score: 70 }),
    ], []);
    expect(s.attacks).toBe(2);
    expect(s.caught).toBe(2);
    expect(s.passed).toBe(true);
    expect(s.score).toBe(80); // (90 + 70) / 2
    expect(s.minutes).toBe(30);
    expect(s.reports.map(r => r.id)).toEqual([1, 2, 3]);
  });

  it("an attack with no report counts 0 and fails the shift", () => {
    const [s] = buildLiveShifts([shift({ stories: [{ storyId: "a", caughtAt: "x" }, { storyId: "b", missedAt: "y" }] })],
      [inc({ story_id: "a", report_score: 80 }), inc({ id: 9, story_id: "b", outcome: "missed", report_score: null, summary: null, missed_tell: "beacon every 60s" })], []);
    expect(s.passed).toBe(false);
    expect(s.score).toBe(40);
    const missed = s.reports.find(r => r.outcome === "missed")!;
    expect(missed.text).toBeNull();
    expect(missed.missed_tell).toBe("beacon every 60s");
  });

  it("ignores attacks that had not opened when the shift ended", () => {
    const [s] = buildLiveShifts([shift({ stories: [{ storyId: "a", caughtAt: "x" }, { storyId: "late", opensAt: "2026-12-01T11:00:00Z" }] })], [inc({ story_id: "a" })], []);
    expect(s.attacks).toBe(1);
    expect(s.passed).toBe(true);
  });

  it("a shift with no attacks has no score and no pass", () => {
    const [s] = buildLiveShifts([shift({ stories: [] })], [], []);
    expect(s.score).toBeNull();
    expect(s.passed).toBeNull();
  });

  it("keeps reports whose shift has no stored row, grouped by shift key", () => {
    const out = buildLiveShifts([], [inc({ id: 1, shift_key: "old-1", story_id: "a" }), inc({ id: 2, shift_key: "old-1", story_id: "b", outcome: "missed", summary: null })], []);
    expect(out).toHaveLength(1);
    expect(out[0].legacy).toBe(true);
    expect(out[0].reports).toHaveLength(2);
    expect(out[0].attacks).toBe(2);
    expect(out[0].caught).toBe(1);
    expect(out[0].passed).toBeNull();
  });

  it("keeps an older session with no shift row as a legacy line, and drops sessions a shift already covers", () => {
    const out = buildLiveShifts([shift({ session_id: "sess-1" })], [], [session({ id: "sess-1" }), session({ id: "old", played_at: "2026-10-01T09:00:00Z" })]);
    expect(out).toHaveLength(2);
    const legacy = out.find(s => s.legacy)!;
    expect(legacy.detect_rate).toBe(50);
    expect(legacy.passed).toBeNull();
    expect(out[0].legacy).toBe(false); // newest first
  });
});
