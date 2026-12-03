/**
 * Log pace dial for a team exercise (Tal, 2026-12-03): the exercise admin sets how busy the feed is
 * on five levels, before the shift and live during it. Level 3 is the pace the room is sized to today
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
export const PACE_FACTOR: Record<PaceLevel, number> = { 1: 0.5, 2: 0.75, 3: 1, 4: 1.5, 5: 2 };
export const PACE_LABEL: Record<PaceLevel, string> = { 1: "Very calm", 2: "Calm", 3: "Default", 4: "Busy", 5: "Very busy" };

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
  const atBase = live.length / PACE_FACTOR[from];
  const target = Math.round(atBase * PACE_FACTOR[to]);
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
      expected_action: t.expected_action ? { ...t.expected_action } : null,
    });
  }
  return plan;
}

/**
 * The same dial applied to a freshly built timeline at /start (the admin picked the level in the
 * Session Builder). Level 3 returns the timeline unchanged.
 */
export function applyPaceToTimeline<T extends { due_offset_ms: number; channel: string; body: Record<string, unknown>; answer?: Record<string, unknown> }>(timeline: T[], level: PaceLevel, rng: () => number): T[] {
  if (level === DEFAULT_PACE) return timeline;
  const asRow = (t: T, i: number): PaceRow => ({ id: String(i), channel: t.channel, due_offset_ms: t.due_offset_ms, status: "pending", body: t.body, expected_action: t.answer ?? null });
  const plan = planPaceChange(timeline.map(asRow), -10_000, DEFAULT_PACE, level, rng, 0);
  const drop = new Set(plan.skip.map(Number));
  const kept = timeline.filter((_, i) => !drop.has(i));
  const added = plan.insert.map(x => ({ ...timeline[0], due_offset_ms: x.due_offset_ms, channel: x.channel, body: x.body, answer: x.expected_action ?? undefined }) as T);
  return [...kept, ...added].sort((a, b) => a.due_offset_ms - b.due_offset_ms);
}

/** The refill gap (replenish_feed) for a level, from the room's sized gap. */
export function gapForPace(baseGapMs: number, baseJitterMs: number, level: PaceLevel): { gap: number; jitter: number } {
  const f = PACE_FACTOR[level];
  return { gap: Math.max(1000, Math.round(baseGapMs / f)), jitter: Math.max(0, Math.round(baseJitterMs / f)) };
}

/** Logs per minute of a gap + jitter (the mean gap is gap + jitter / 2). */
export const logsPerMinOf = (gap: number, jitter: number) => Math.round((60_000 / (gap + jitter / 2)) * 10) / 10;
