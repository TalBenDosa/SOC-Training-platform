/**
 * Log pace dial for a team exercise (Tal, 2026-12-03): the exercise admin sets how busy the feed is
 * on five levels, live during the shift (every shift starts at level 3, the planned pace). Level 3 is the pace the room is sized to today
 * (load.ts + fitTimeline.ts), so it changes nothing.
 *
 * The dial moves ONLY the routine noise (ordinary benign telemetry). Attack rows, MSEL injects, ITSM
 * records, FP decoys and baseline rows keep their schedule, so every attack still arrives when it was
 * planned and the shift still ends on time.
 *
 *  - Slower: some future noise rows are held back (status "skipped", skip_reason "pace"), evenly.
 *  - Faster: rows held back by an earlier slow-down come back first; past that, copies of noise rows
 *    (a new opaque id, as replenish_feed recycles them) are spread over the rest of the shift.
 *
 * Pure: the routes read the rows and write back what this module plans. Rows due within `leadMs` are
 * never touched (they are about to arrive).
 */

export const PACE_LEVELS = [1, 2, 3, 4, 5] as const;
export type PaceLevel = (typeof PACE_LEVELS)[number];
export const DEFAULT_PACE: PaceLevel = 3;
/** Noise density against the room's sized pace. */
// Tal 2026-12-06: the first scale (0.5 to 2) was too gentle; in a live training Middle to Fast felt like no change.
// The ends are now about a third and three times the planned noise, so a move is plain to see.
export const PACE_FACTOR: Record<PaceLevel, number> = { 1: 0.35, 2: 0.6, 3: 1, 4: 1.8, 5: 3 };
/** The factor as the dial shows it on each step. */
export const PACE_TIMES: Record<PaceLevel, string> = { 1: "x0.35", 2: "x0.6", 3: "x1", 4: "x1.8", 5: "x3" };
/** Tal 2026-12-03: the dial reads Slow pace / Middle / Fast; 2 and 4 are the steps between. Middle is the planned pace. */
export const PACE_LABEL: Record<PaceLevel, string> = { 1: "Slow pace", 2: "", 3: "Middle", 4: "", 5: "Fast" };
export const PACE_NAME: Record<PaceLevel, string> = { 1: "Slow pace", 2: "Between slow and middle", 3: "Middle", 4: "Between middle and fast", 5: "Fast" };

export function sanitizePace(v: unknown): PaceLevel | null {
  const n = Number(v);
  return (PACE_LEVELS as readonly number[]).includes(n) ? (n as PaceLevel) : null;
}
export const paceOf = (config: unknown): PaceLevel => sanitizePace((config as { pace?: unknown } | null)?.pace) ?? DEFAULT_PACE;

export interface PaceRow {
  id: string;
  channel: string;
  due_offset_ms: number;
  status: string;
  skip_reason?: string | null;
  body: Record<string, unknown>;
  expected_action: Record<string, unknown> | null;
}

const ATTACKISH = new Set(["tp", "escalate", "fp"]);
/** Pure routine noise: the same rows replenish_feed may recycle (0084 / 0104). */
export function isPaceNoise(r: { channel: string; body?: Record<string, unknown> | null; expected_action?: Record<string, unknown> | null }): boolean {
  if (r.channel !== "feed") return false;
  const a = r.expected_action ?? {};
  const b = r.body ?? {};
  const verdict = String(a.expected_verdict ?? b.expected_verdict ?? "");
  if (ATTACKISH.has(verdict)) return false;
  if (String(a.fp_explanation ?? b.fp_explanation ?? "") !== "") return false;
  if ("incident_id" in a || "supports_inject" in a) return false;
  if (String(a.origin ?? "noise") !== "noise") return false;
  if (String(a.is_baseline ?? "") === "true" || a.is_baseline === true) return false;
  return true;
}

/** Deterministic PRNG (mulberry32) so a plan can be tested and replayed. */
export function rngFrom(seed: string): () => number {
  let h = 1779033703 ^ seed.length;
  for (let i = 0; i < seed.length; i++) { h = Math.imul(h ^ seed.charCodeAt(i), 3432918353); h = (h << 13) | (h >>> 19); }
  let a = h >>> 0;
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const newId = (rng: () => number) => "e" + Array.from({ length: 12 }, () => Math.floor(rng() * 16).toString(16)).join("");

/** `k` items picked evenly across `xs` (already in time order). */
function evenly<T>(xs: T[], k: number): T[] {
  if (k <= 0) return [];
  if (k >= xs.length) return [...xs];
  const out: T[] = [];
  for (let i = 0; i < k; i++) out.push(xs[Math.floor(((i + 0.5) * xs.length) / k)]);
  return out;
}

export interface PaceInsert { due_offset_ms: number; channel: "feed"; body: Record<string, unknown>; expected_action: Record<string, unknown> | null }
export interface PacePlan { skip: string[]; restore: string[]; insert: PaceInsert[] }

/**
 * What changes when the dial moves from `from` to `to` at `elapsedMs` of shift.
 * `rows`: the session's pending feed rows plus its pace-skipped rows (fired noise rows may be added as
 * extra templates for copies).
 */
export function planPaceChange(rows: PaceRow[], elapsedMs: number, from: PaceLevel, to: PaceLevel, rng: () => number = Math.random, leadMs = 10_000): PacePlan {
  const plan: PacePlan = { skip: [], restore: [], insert: [] };
  if (from === to) return plan;
  const after = elapsedMs + leadMs;
  const byDue = (a: PaceRow, b: PaceRow) => a.due_offset_ms - b.due_offset_ms;
  const live = rows.filter(r => r.status === "pending" && isPaceNoise(r) && r.due_offset_ms > after).sort(byDue);
  const held = rows.filter(r => r.status === "skipped" && r.skip_reason === "pace" && isPaceNoise(r) && r.due_offset_ms > after).sort(byDue);
  // How much noise this stretch of the shift had at the room's own pace (level 3): what is live now,
  // scaled back from the current level, so repeated moves never drift.
  // Counted from the room's own rows (pending or held back), never from copies, so the scale is exact.
  const isCopy = (r: PaceRow) => r.expected_action?.pace_copy === true;
  const originals = live.filter(r => !isCopy(r)).length + held.filter(r => !isCopy(r)).length;
  const atBase = originals > 0 ? originals : live.length / PACE_FACTOR[from];
  // Tal 2026-12-06: the level scales the WHOLE feed still to come, not only its noise share (noise is often
  // a minority of a shift, so x3 noise felt like no change). Only noise moves, so the rest is a fixed part.
  // Slowing keeps at least a third of the room's noise, so attack rows never stand alone in the feed.
  const fixed = rows.filter(r => r.channel === "feed" && r.status === "pending" && !isPaceNoise(r) && r.due_offset_ms > after).length;
  const wanted = Math.round((fixed + atBase) * PACE_FACTOR[to]) - fixed;
  const target = to === 3 ? Math.round(atBase) : Math.max(Math.round(atBase * PACE_FACTOR[1]), wanted);
  if (target < live.length) {
    plan.skip = evenly(live, live.length - target).map(r => r.id);
    return plan;
  }
  let need = target - live.length;
  const back = evenly(held, need);
  plan.restore = back.map(r => r.id);
  need -= back.length;
  if (need <= 0) return plan;
  const templates = rows.filter(r => isPaceNoise(r));
  if (!templates.length) return plan;
  const end = Math.max(...[...live, ...held].map(r => r.due_offset_ms), after + 60_000);
  for (let i = 0; i < need; i++) {
    const t = templates[Math.floor(rng() * templates.length)];
    const slot = (end - after) / need;
    plan.insert.push({
      due_offset_ms: Math.round(after + slot * i + rng() * slot),
      channel: "feed",
      body: { ...t.body, id: newId(rng) },
      expected_action: { ...(t.expected_action ?? {}), pace_copy: true },
    });
  }
  return plan;
}

/** The refill gap (replenish_feed) for a level, from the room's sized gap. */
export function gapForPace(baseGapMs: number, baseJitterMs: number, level: PaceLevel): { gap: number; jitter: number } {
  const f = PACE_FACTOR[level];
  // Within the database's bounds (0081: gap 2-120 s, jitter 0-60 s). At Slow a small team's gap went past
  // 120 s, the save failed and the dial stuck on the way down from Fast (Tal 2026-12-06).
  return { gap: Math.min(120_000, Math.max(2000, Math.round(baseGapMs / f))), jitter: Math.min(60_000, Math.max(0, Math.round(baseJitterMs / f))) };
}

/** Logs per minute of a gap + jitter (the mean gap is gap + jitter / 2). */
export const logsPerMinOf = (gap: number, jitter: number) => Math.round((60_000 / (gap + jitter / 2)) * 10) / 10;

/**
 * Logs per minute that will really reach the feed in the next `windowMs` (every pending feed row:
 * noise, attacks and the rest), so the dial shows the result of a move at once, not a planned figure.
 */
export function upcomingLogsPerMin(rows: { channel: string; status: string; due_offset_ms: number }[], elapsedMs: number, windowMs = 5 * 60_000): number {
  const n = rows.filter(r => r.channel === "feed" && r.status === "pending" && r.due_offset_ms > elapsedMs && r.due_offset_ms <= elapsedMs + windowMs).length;
  return Math.round((n / (windowMs / 60_000)) * 10) / 10;
}
