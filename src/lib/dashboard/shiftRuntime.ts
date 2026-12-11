/**
 * Stage B2: a solo training's plan and timeline from what the server keeps (a dashboard_shifts row for a
 * signed-in learner, a signed token for a guest), and the answers derived from it that only server routes
 * use after the fact (the grader's truth, the missed-attack debrief, the chain board, Verify with IT, the EDR
 * case). Pure apart from the secret (shiftToken.ts); the route handlers add auth and storage (shiftAccess.ts).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { AttackStory } from "@/app/(app)/dashboard/attackStories";
import type { OrgCompanyContent } from "@/lib/content/publicContent";
import { isAttackEvent } from "@/app/(app)/dashboard/groundTruth";
import { describeEvent } from "@/lib/sim/describeEvent";
import { streamOf } from "@/lib/team/variety";
import {
  buildBuiltInStory, dealOrgStory, isBuiltInCompany, pickBuiltInStoryId, storyTruth,
  type ShiftStory, type SoloDifficulty, type StoryTruth,
} from "./soloShift";
import { SHIFT_ENGINE, buildTimeline, cachedTimeline, firstPhaseDelay, shiftNoisePool, storyOpened, type PlannedStory, type ShiftPlan, type Timeline, type TimelineRow } from "./shiftTimeline";
import { openIds, sealIds, secretHex, type GuestShift } from "./shiftToken";
import { GUEST_HISTORY_CAP } from "./dealHistory";
import type { ShiftRow } from "./shiftStore";

/** Story k as the feed shows it. */
export function storyFor(plan: ShiftPlan, p: PlannedStory, org: OrgCompanyContent | null): AttackStory {
  if (isBuiltInCompany(plan.company)) return buildBuiltInStory(plan.company, p.storyId, p.seed);
  if (!org) throw new Error(`no content for company ${plan.company}`);
  return dealOrgStory(org, p.seed);
}

/** The shift's timeline (built once per plan per process). */
export function timelineOf(plan: ShiftPlan, org: OrgCompanyContent | null): Timeline {
  return cachedTimeline(plan, () => buildTimeline(plan, p => storyFor(plan, p, org), shiftNoisePool(plan.company, org ? (org.benignEvents as TelemetryEvent[]) : undefined)));
}

/** When the first phase of a story dealt at `dealAt` is armed (2-3 minutes later, from its seed). */
export const startAfterDeal = (storySeed: string, dealAt: number) => dealAt + firstPhaseDelay(streamOf(storySeed, "arm"));

// ── Signed-in shift (dashboard_shifts) ─────────────────────────────────────────

/** The plan of a recorded shift, or null for a shift started before B2 (no seeds kept). */
export function dbPlan(row: Pick<ShiftRow, "id" | "company_id" | "difficulty" | "stories">): ShiftPlan | null {
  if (!row.stories.length || row.stories.some(s => !s.storySeed || s.dealAt == null || s.startAt == null)) return null;
  // CODE-306: a training dealt on another feed engine cannot be rebuilt row for row.
  if (row.stories.some(s => (s.engine ?? 1) !== SHIFT_ENGINE)) return null;
  return {
    company: row.company_id, difficulty: row.difficulty, seed: row.id,
    stories: row.stories.map(s => ({ storyId: s.storyId, seed: s.storySeed!, dealAt: s.dealAt!, startAt: s.startAt! })),
  };
}

/** The dashboard_shifts entry of a story dealt at elapsed `dealAt` (wall `now`). */
export function shiftStoryEntry(story: AttackStory, storySeed: string, dealAt: number, now: number): ShiftStory {
  const startAt = startAfterDeal(storySeed, dealAt);
  return {
    ...storyTruth(story),
    dealtAt: new Date(now).toISOString(),
    // A wall-clock lower bound only (B1 reports); B2 reads the timeline's openAt.
    opensAt: new Date(now + (startAt - dealAt) - 10_000).toISOString(),
    bestScore: null,
    caughtAt: null,
    storySeed, dealAt, startAt, engine: SHIFT_ENGINE,
  };
}

// ── Guest shift (signed token) ─────────────────────────────────────────────────

/** A guest's stories, derived from the token's seed with the server secret (the token names none). */
export function guestPlan(g: GuestShift): ShiftPlan {
  const history = openIds(g.h);
  const picks: string[] = [];
  const stories = g.deals.map((d, k) => {
    // ENG-002: this training's deals, newest first, then every deal of the history it started with.
    const recent = [...[...picks].reverse(), ...history];
    const storyId = isBuiltInCompany(g.c) ? pickBuiltInStoryId(g.c, g.d, recent, secretHex(`guest-pick:${g.s}:${k}`), picks) : `org:${g.c}`;
    picks.push(storyId);
    // The arming offset comes from the secret too: the token says when a story was dealt, never when it starts.
    return { storyId, seed: secretHex(`guest-story:${g.s}:${k}`), dealAt: d.at, startAt: startAfterDeal(secretHex(`guest-arm:${g.s}:${k}`), d.at) };
  });
  return { company: g.c, difficulty: g.d, seed: g.s, stories };
}

/** The stories earlier guest tokens dealt (an older page's history), newest first, one entry per deal. */
export function guestHistory(tokens: GuestShift[]): string[] {
  const out: string[] = [];
  for (const g of [...tokens].sort((a, b) => b.t - a.t)) out.push(...guestPlan(g).stories.map(s => s.storyId).reverse());
  return out.slice(0, GUEST_HISTORY_CAP);
}

/**
 * PRO-022: a guest's history for the next training's anti-repeat, sealed (AES-GCM under the shift secret):
 * this training's deals, newest first, then the history it started with (one entry per deal, GUEST_HISTORY_CAP). The browser keeps this instead of
 * old tokens, so nothing it stores can be replayed against a training.
 */
export function guestHistorySeal(g: GuestShift): string {
  const own = guestPlan(g).stories.map(s => s.storyId).reverse();
  return sealIds([...own, ...openIds(g.h)].slice(0, GUEST_HISTORY_CAP));
}

// ── Answers, used only by server routes ────────────────────────────────────────

/** The newest story whose attack is on screen by `elapsed`, or -1. One incident at a time: the newest dealt. */
export function openStoryIndex(tl: Timeline, elapsed: number): number {
  const k = tl.plan.stories.length - 1;
  return k >= 0 && storyOpened(tl, k, elapsed) ? k : -1;
}

/** Released rows of story k by `elapsed` (story order = release order). */
export const releasedStoryRows = (tl: Timeline, k: number, elapsed: number): TimelineRow[] =>
  tl.rows.filter(r => r.story === k && r.releaseAt <= elapsed);

/** The grader's truth for story k (computed from the whole instantiated story, as B1 kept it). */
export const truthOf = (tl: Timeline, k: number): StoryTruth => storyTruth(tl.stories[k]);

/** The Learning-Moment debrief of an uncaught attack: what it was, its techniques, the tell, how it unfolded. */
export interface MissedDebrief {
  title: string;
  techniques: string[];
  tell: string;
  steps: { ts: string; text: string }[];
}
/** `delta`: the frame-to-wall offset, or each row's own (PRO-021: the time the feed showed it at). */
export function missedDebriefOf(tl: Timeline, k: number, elapsed: number, delta: number | ((r: TimelineRow) => number)): MissedDebrief {
  const offset = typeof delta === "function" ? delta : () => delta;
  const story = tl.stories[k];
  const rows = releasedStoryRows(tl, k, elapsed).filter(r => r.attack && !r.mirror);
  const key = story.events.find(e => e.severity === "critical") ?? story.events.find(e => e.severity === "high") ?? story.events[0];
  const desc = key?.description?.trim();
  const steps = rows
    .map(r => ({ at: Date.parse(r.event.ts ?? ""), e: r.event, d: offset(r) }))
    .sort((a, b) => a.at - b.at)
    .slice(0, 6)
    .map(({ at, e, d }) => ({ ts: new Date(at + d).toISOString(), text: e.description ?? e.displayDescription ?? describeEvent(e) }));
  return {
    title: story.title || "A multi-stage attack",
    techniques: [...new Set((story.mitre ?? []).filter(Boolean))],
    tell: desc && desc.length > 8 ? desc : "an unusual burst of high-severity activity from a single source, out of step with the normal baseline",
    steps,
  };
}

/** True when story k's events have a row whose answer is a decoy (an FP explanation). */
export function decoysSeenOf(tl: Timeline, elapsed: number): TelemetryEvent[] {
  return tl.rows.filter(r => r.releaseAt <= elapsed && !r.mirror && !!r.event.fp_explanation).map(r => r.event);
}

/** Story k's attack rows released so far (with their techniques, for the chain board after a pass). */
export const chainRowsOf = (tl: Timeline, k: number, elapsed: number): TimelineRow[] =>
  releasedStoryRows(tl, k, elapsed).filter(r => r.attack);

export const isAttackRow = (e: TelemetryEvent) => isAttackEvent(e);
export type { SoloDifficulty };
