/**
 * The solo SOC Dashboard's server-dealt story and its answer (Stage B1, dashboard review 2026-11).
 *
 * The browser used to pick the attack story and send its answer (title, techniques, indicators)
 * to the grader, which believed it. Now the server deals every story of a training here, keeps
 * the answer in dashboard_shifts and grades only against that. The story itself still travels to
 * the browser, which runs the feed (hiding the answer flags from the browser is Stage B2).
 *
 * The deal is the one the dashboard page made (resolveStory + stackedStory with the company's own
 * products): the same candidate pool, lock rule, anti-repeat and attack-type rotation, instantiation,
 * one SID per account and product relabelling. The draw and the variation run on a seeded generator,
 * so a shift's story can be rebuilt from its seed. Server only in practice (it imports the whole
 * story catalog); kept free of "server-only" so tests import it directly.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { ATTACK_STORIES, instantiateStory, pickSoloStory, storiesForCompany, type AttackStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool, feedCompanyProfile, feedStoryEvents } from "@/app/(app)/dashboard/feedPool";
import { extractIndicators, isAttackEvent } from "@/app/(app)/dashboard/groundTruth";
import { decoyValues, resourceIndicators } from "./reportEvidence";
import { applyStack, storyFitsOrg } from "@/lib/logs/native";
import { COMPANY_PROFILES } from "@/lib/sim/companyProfilesMeta";
import { hashSeed, mulberry32 } from "@/lib/team/variety";
import { TAG_PREFIX, storyTag } from "./dealHistory";
import type { OrgCompanyContent } from "@/lib/content/publicContent";

export type SoloDifficulty = "easy" | "medium" | "hard";

/** The earliest a dealt story's first attack row can reach the feed: the page arms it 2-3 minutes out. */
export const FIRST_PHASE_MIN_MS = 120_000;
/** Clock and network slack on the server-side "has the attack appeared yet" check. */
export const OPEN_SLACK_MS = 10_000;
/** A training is 30 minutes; a few more stories than it can hold is the ceiling (dealHistory.ts keeps it). */
export { MAX_STORIES_PER_SHIFT } from "./dealHistory";

/** What the grader checks a report against. Never sent to the browser. */
export interface StoryTruth {
  storyId: string;
  title: string;
  mitre: string[];
  indicators: string[];
  /** Values of the approved look-alike activity only (reportEvidence.decoyValues): never evidence, and blaming one costs points. */
  decoys?: string[];
  /** The attack rows' alert text, so a report that pastes it back is recognised without the browser's copy. */
  texts?: string[];
}

/** One dealt story as dashboard_shifts keeps it. */
export interface ShiftStory extends StoryTruth {
  dealtAt: string;
  /** Before this instant no row of the attack can be on screen, so no report can describe it. */
  opensAt: string;
  /** Highest score of a PASSED report (a failed report never raises it, GRADE-011). */
  bestScore: number | null;
  caughtAt: string | null;
  /** Reports graded for this story so far (MAX_REPORT_ATTEMPTS in reportRules.ts caps them). */
  attempts?: number;
  // ── Stage B2: the server runs the feed. Times are elapsed ms of the shift's streamed (pause-aware) time. ──
  /** The seed the story was instantiated with (never sent to the browser). */
  storySeed?: string;
  /** Elapsed ms when the story was dealt. */
  dealAt?: number;
  /** Elapsed ms when its first phase is armed. */
  startAt?: number;
  /** Elapsed ms of the passing report that caught it (catch time = caughtElapsed - the timeline's openAt). */
  caughtElapsed?: number;
  /** When the missed-attack debrief was served (recorded once). */
  missedAt?: string;
  /** The feed engine the story was dealt on (CODE-306, shiftTimeline.ts SHIFT_ENGINE). */
  engine?: number;
  /** EDR calls made while this story was the newest (CODE-301). One per host per training. */
  edr?: { host: string; choice: number; elapsed: number }[];
  /** ENG-012: /next refused a further attack after this one (it would open after minute 22): no more attacks. */
  closedOut?: boolean;
}

export const isBuiltInCompany = (id: string) => COMPANY_PROFILES.some(c => c.id === id);

const SIM = { BENIGN_EVENTS, COMPANY_EVENTS };

/** The answer of an instantiated story: its attack rows' techniques and indicators (baseline and decoy rows excluded). */
export function storyTruth(story: AttackStory): StoryTruth {
  const attack = story.events.filter(isAttackEvent);
  const seen = [...new Set(attack.map(e => e.mitre_technique).filter((m): m is string => !!m))];
  return {
    storyId: story.id,
    title: story.title,
    mitre: seen.length ? seen : [...new Set(story.mitre ?? [])],
    // Cloud and SaaS incidents are evidenced by principals and resources too (GRADE-006).
    indicators: [...new Set([...extractIndicators(attack), ...resourceIndicators(attack)])],
    decoys: decoyValues(story.events),
    texts: [...new Set(attack.map(e => e.description).filter((d): d is string => typeof d === "string" && d.length > 0))].slice(0, 80),
  };
}

/** A story as the solo Live Feed shows it with the company's own products (page.tsx stackedStory, empty stack). */
function asFed(story: AttackStory, companyId: string): AttackStory {
  return { ...story, events: feedStoryEvents(story.events, companyId).map(e => applyStack(e, companyId, {})) };
}

/**
 * The single-player stories that fit a built-in company at a level: its solo pool minus any story with a step
 * its products would show as a record they never write (storyFitsOrg). Deterministic, so kept per process.
 */
const fittingMemo = new Map<string, AttackStory[]>();
export function soloCandidates(companyId: string, difficulty: SoloDifficulty): AttackStory[] {
  const key = `${companyId}:${difficulty}`;
  const hit = fittingMemo.get(key);
  if (hit) return hit;
  const pool = companyFeedPool(SIM, companyId);
  const edr = feedCompanyProfile(companyId).architecture?.edr;
  const all = storiesForCompany(companyId, difficulty, true);
  const fitting = all.filter(st => {
    try { return storyFitsOrg(instantiateStory(st, pool, edr, companyId, () => 0.5).events, companyId); }
    catch { return false; }
  });
  const out = fitting.length ? fitting : all;
  fittingMemo.set(key, out);
  return out;
}

/**
 * Which story a built-in company deals. `recent` is the learner's deal history, newest first, one entry per deal
 * (this training's stories, then their recorded trainings and incidents; dealHistory.ts); `seed` makes the draw
 * reproducible. A guest's history may name stories by tag (storyIdsOf). `own`: the stories this training already
 * dealt, never dealt again in it while the pool holds another (VAR-A01).
 */
export function pickBuiltInStoryId(companyId: string, difficulty: SoloDifficulty, recent: string[], seed: string, own: string[] = []): string {
  const rnd = mulberry32(hashSeed(`${companyId}:${difficulty}:${seed}`));
  return pickSoloStory(soloCandidates(companyId, difficulty), storyIdsOf(recent), rnd, own).id;
}

let ID_BY_TAG: Map<string, string> | null = null;
/** A deal history with every story tag of a guest's sealed history (dealHistory.storyTag) named again; unknown tags drop. */
export function storyIdsOf(history: string[]): string[] {
  if (!history.some(h => h.startsWith(TAG_PREFIX))) return history;
  ID_BY_TAG ??= new Map(ATTACK_STORIES.map(s => [storyTag(s.id), s.id]));
  const out: string[] = [];
  for (const h of history) {
    const id = h.startsWith(TAG_PREFIX) ? ID_BY_TAG.get(h) : h;
    if (id) out.push(id);
  }
  return out;
}

/**
 * One story instantiated for a built-in company as the feed shows it, from its id and its own seed. The
 * seed drives the variation layer too (attacker addresses, domains), so the same seed always renders the
 * same indicators, in any order and any number of times in one process (GRADE-019).
 */
export function buildBuiltInStory(companyId: string, storyId: string, seed: string): AttackStory {
  const picked = ATTACK_STORIES.find(s => s.id === storyId);
  if (!picked) throw new Error(`unknown story ${storyId}`);
  const rnd = mulberry32(hashSeed(`${companyId}:${storyId}:${seed}:instance`));
  const pool = companyFeedPool(SIM, companyId);
  const edr = feedCompanyProfile(companyId).architecture?.edr;
  return asFed(instantiateStory(picked, pool, edr, companyId, rnd, { seed }), companyId);
}

/** Deal one story for a built-in company: the pick and its instance, both from the seed. */
export function dealBuiltInStory(companyId: string, difficulty: SoloDifficulty, recent: string[], seed: string): AttackStory {
  return buildBuiltInStory(companyId, pickBuiltInStoryId(companyId, difficulty, recent, seed), seed);
}

/** Deal the story of a college-authored company (its own single story, as the page did). */
export function dealOrgStory(org: OrgCompanyContent, seed = "org"): AttackStory {
  const id = org.profile.id;
  const edr = (org.profile.architecture as { edr?: string } | undefined)?.edr;
  const story = instantiateStory(org.story as unknown as AttackStory, org.benignEvents as TelemetryEvent[], edr, id, mulberry32(hashSeed(`org:${id}:${seed}`)), { seed: `org:${id}:${seed}` });
  return asFed(story, id);
}

/** The shift entry for a story dealt at `now`. */
export function shiftStoryOf(story: AttackStory, now: number): ShiftStory {
  return {
    ...storyTruth(story),
    dealtAt: new Date(now).toISOString(),
    opensAt: new Date(now + FIRST_PHASE_MIN_MS - OPEN_SLACK_MS).toISOString(),
    bestScore: null,
    caughtAt: null,
  };
}

/** Has this story's attack had time to reach the feed? */
export const storyHasOpened = (s: Pick<ShiftStory, "opensAt">, now: number) => Date.parse(s.opensAt) <= now;

/** XP of a training, from the server's own record: per caught story the dashboard's rule, plus the mission bonus. */
export const CATCH_XP = (score: number) => Math.max(25, Math.round(score * 1.5));
export const MISSION_BONUS_XP = 250;
export const ADVANCE_CATCHES = 2;

/**
 * `opened(k)`: has story k reached the feed (B2 reads the timeline; B1 the wall-clock opensAt). `complete`: the
 * training was complete with fewer catches (ENG-012, shiftTimeline trainingComplete): the mission bonus too.
 */
export function shiftTotals(stories: ShiftStory[], now: number, opened?: (k: number) => boolean, complete = false) {
  const presented = stories.filter((s, k) => s.caughtAt || (opened ? opened(k) : storyHasOpened(s, now))).length;
  const caught = stories.filter(s => s.caughtAt).length;
  const xp = stories.reduce((a, s) => a + (s.caughtAt && s.bestScore != null ? CATCH_XP(s.bestScore) : 0), 0)
    + (caught >= ADVANCE_CATCHES || complete ? MISSION_BONUS_XP : 0);
  return { presented, caught, xp, detectRate: presented > 0 ? Math.round((caught / presented) * 100) : 0 };
}
