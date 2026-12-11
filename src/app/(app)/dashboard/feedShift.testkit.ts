/**
 * A solo Live Feed shift played in code (tests only): the same pool (feedPool.ts), story pick and
 * adaptation (attackStories.ts), noise deck (noiseDeck.ts), story clock and noise quota (storyFeed.ts),
 * enrichment and SIEM mirror (useLiveEvents.ts) the dashboard uses, on the hook's cadence: a 15-row
 * backfill, a 90 s tick of 1-2 ordinary rows, the first phase after 2-3 min, a phase every 2-4 min,
 * and five minutes after the last phase. Math.random is seeded for the duration of a shift.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { BENIGN_EVENTS } from "./benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import { companyFeedPool, feedCompanyProfile, feedStoryEvents } from "./feedPool";
import { ATTACK_STORIES, familyOf, familyOfId, instantiateStory, pickInFamilies, storiesForCompany, type AttackStory } from "./attackStories";
import { storyThemes } from "@/lib/team/storyCategory";
import { applyStack, fitsStack, nativeView, storyFitsOrg } from "@/lib/logs/native";
import { enrichEvent, injectAdvancedFidelityNoise, type LiveEvent } from "./liveEventEnrich";
import { backfillTimes, benignTimes, siemMirror } from "./feedEngine";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { NoiseDeck } from "./noiseDeck";
import { RELEASE_LAG_MS, isDue, newStoryClock, noiseQuota, noiseTimes, phaseSize, placePhase } from "./storyFeed";
import { isAttackEvent } from "./groundTruth";

export type RowKind = "noise" | "story";
export interface ShiftRow {
  kind: RowKind;
  /** A SIEM mirror of the row before it. */
  mirror: boolean;
  /** Index of the story event (story rows and their mirrors). */
  storyIdx?: number;
  attack: boolean;
  event: LiveEvent;
  authoredTs?: string;
  /** Story rows: the placed row before enrichment (what useLiveEvents keeps as the incident's `injected`). */
  placed?: TelemetryEvent;
}
export interface Shift { company: string; difficulty: "easy" | "medium" | "hard"; seed: number; story: AttackStory; rows: ShiftRow[] }

export const COMPANIES = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"] as const;
export const DIFFICULTIES = ["easy", "medium", "hard"] as const;
const SIM = { BENIGN_EVENTS, COMPANY_EVENTS };
const T0 = Date.parse("2026-11-09T09:00:00Z");
/**
 * The kit's story draw: the fixed regression sample every realism suite of this kit was built and tuned on (company
 * x level x seed -> story), kept as it was when the page dealt in the browser (its last 12 stories in browser memory,
 * the old rotation; this module's shifts play as one learner in call order). It is NOT the deal a learner gets: the
 * server deals with soloShift.pickBuiltInStoryId (attackStories.pickSoloStory, the shuffle bag of engine wave A),
 * gated in src/lib/dashboard/engine.invariants.test.ts. Engine wave A kept this sample still on purpose: the new
 * deal reaches stories this sample never played, whose intel defects belong to wave B (ENG wave A report).
 */
const KIT_RECENT: string[] = [];
function kitDraw(candidates: AttackStory[]): AttackStory {
  const recent = KIT_RECENT;
  const seenFamilies = new Set(recent.map(familyOfId));
  let pool = candidates.filter(s => !recent.includes(s.id) && !seenFamilies.has(familyOf(s)));
  if (pool.length === 0) pool = candidates.filter(s => !recent.includes(s.id));
  if (pool.length === 0) pool = candidates;
  const themesOf = (ids: string[]) => new Set(ids.flatMap(id => storyThemes(id)));
  const last = themesOf(recent.slice(0, 1)), lastThree = themesOf(recent.slice(0, 3));
  const away = (avoid: Set<string>) => pool.filter(s => !storyThemes(s.id).some(t => avoid.has(t)));
  const rotated = away(lastThree).length ? away(lastThree) : away(last);
  if (rotated.length) pool = rotated;
  const picked = pickInFamilies(pool, Math.random);
  KIT_RECENT.splice(0, KIT_RECENT.length, ...[picked.id, ...KIT_RECENT.filter(x => x !== picked.id)].slice(0, 12));
  return picked;
}

function lcg(seed: number): () => number {
  let s = seed >>> 0 || 1;
  return () => { s = (Math.imul(s, 1664525) + 1013904223) >>> 0; return s / 4294967296; };
}

export function playShift(company: string, difficulty: "easy" | "medium" | "hard", seed: number, storyId?: string): Shift {
  const realRandom = Math.random;
  Math.random = lcg(seed * 7919 + company.length * 31 + difficulty.length);
  const realNow = Date.now;
  let clock = T0;
  Date.now = () => clock;
  try {
    const edr = feedCompanyProfile(company).architecture?.edr;
    const cpool = companyFeedPool(SIM, company);
    const picked = storyId
      ? ATTACK_STORIES.find(s => s.id === storyId)!
      : (() => {
        // As soloShift.soloCandidates: a fixed draw, and nothing taken from the shift's seeded stream (the fit
        // check decides which stories may run, never which seed plays which story, so a row added to one story
        // does not reshuffle every other shift of the sample).
        const all = storiesForCompany(company, difficulty, true);
        const fitting = all.filter(st => {
          const seeded = Math.random;
          Math.random = () => 0.5;
          try { return storyFitsOrg(instantiateStory(st, cpool, edr, company, () => 0.5).events, company); }
          catch { return false; }
          finally { Math.random = seeded; }
        });
        return kitDraw(fitting.length ? fitting : all);
      })();
    const st0 = instantiateStory(picked, cpool, edr, company);
    const story: AttackStory = { ...st0, events: feedStoryEvents(st0.events, company).map(e => applyStack(e, company, {})) };
    const pool = cpool.filter(e => fitsStack(e, company, {})).map(e => applyStack(e, company, {}));
    const adv = story.complexity === "advanced";
    let gi = 15;
    const enrich = (e: TelemetryEvent): LiveEvent => { const le = enrichEvent(e, gi++); if (adv || e.tier === "advanced") injectAdvancedFidelityNoise(le.raw, le); return le; };
    const rows: ShiftRow[] = [];
    const pushNoise = (e: TelemetryEvent) => {
      const le = enrich(e); rows.push({ kind: "noise", mirror: false, attack: false, event: le });
      const m = siemMirror(le, gi++); if (m) rows.push({ kind: "noise", mirror: true, attack: false, event: m });
      return m ? 2 : 1;
    };
    const deck = new NoiseDeck(pool, Math.random, company);
    deck.avoidAlarmsOn(story.events.filter(isAttackEvent).map(e => e.hostname));
    const bf = deck.backfill(15);
    const bft = backfillTimes(bf.length, T0);
    bf.forEach((e, i) => pushNoise(withRebasedTime(e, new Date(bft[i]).toISOString())));
    const sc = newStoryClock();
    let cursor = 0, noiseSince = 0, lastPhaseAt: number | null = null, doneAt = Infinity;
    let nextTick = T0 + 90_000, nextPhase = T0 + 120_000 + Math.floor(Math.random() * 60_000);
    // Live cadence (useLiveEvents): a placed phase waits in a queue and each row lands when it is due.
    let queue: { e: TelemetryEvent; idx: number }[] = [];
    while (clock < doneAt + 300_000 && clock < T0 + 4 * 3600_000) {
      const nextRelease = queue.length ? Math.max(clock, Math.min(...queue.map(q => Date.parse(q.e.ts ?? "") + RELEASE_LAG_MS))) : Infinity;
      clock = Math.min(nextTick, queue.length ? nextRelease : cursor < story.events.length ? nextPhase : Infinity);
      if (clock === nextTick) {
        nextTick += 90_000;
        const bs = Math.floor(Math.random() * 2) + 1;
        for (let i = 0; i < bs; i++) {
          const ch = deck.next(); if (!ch) continue;
          const [t] = benignTimes([ch.source], clock);
          const k = pushNoise({ ...withRebasedTime(ch, new Date(t).toISOString()), id: `${ch.id}_${clock}_${i}` });
          if (lastPhaseAt !== null) noiseSince += k;
        }
        continue;
      }
      if (queue.length === 0) {
        const n = phaseSize(story.events, cursor);
        const at = clock;
        queue = placePhase(sc, story.events.slice(cursor, cursor + n), at, Math.random, { live: true }).rows
          .map((e, i) => ({ e: { ...e, id: `atk_${story.events[cursor + i].id}_${at}_${i}` }, idx: cursor + i }));
        cursor += n;
      }
      const due = queue.filter(q => isDue(q.e, clock));
      queue = queue.filter(q => !isDue(q.e, clock));
      if (due.length === 0) continue;
      const placed = due.map(q => q.e);
      let attackRows = 0;
      due.forEach(({ e: inj, idx }) => {
        const le = enrich(inj);
        const attack = isAttackEvent(le);
        rows.push({ kind: "story", mirror: false, storyIdx: idx, attack, event: le, authoredTs: story.events[idx].ts, placed: inj });
        const m = siemMirror(le, gi++);
        if (m) rows.push({ kind: "story", mirror: true, storyIdx: idx, attack, event: m });
        if (attack) attackRows += m ? 2 : 1;
      });
      const owed = noiseQuota(attackRows, noiseSince);
      const lead = placed.some(isAttackEvent) ? placed.filter(isAttackEvent) : placed;
      // Never before the first attack row: noise owed for the attack shows while it runs (R8 counts the
      // incident's window from its first row), so a phase newer than a minute does not push it earlier.
      const leadTimes = lead.map(e => Date.parse(e.ts ?? "")).filter(Number.isFinite);
      const firstShown = leadTimes.length ? Math.min(...leadTimes) : clock - 60_000;
      const from = Math.max(lastPhaseAt ?? firstShown, clock - 240_000);
      const nt = noiseTimes(owed, from, clock - 500);
      for (let k = 0; k < owed; k++) { const ch = deck.next(); if (!ch) break; pushNoise({ ...withRebasedTime(ch, new Date(nt[k]).toISOString()), id: `${ch.id}_${clock}_q${k}` }); }
      if (attackRows > 0 || lastPhaseAt !== null) { noiseSince = 0; lastPhaseAt = clock; }
      if (queue.length === 0) {
        if (cursor >= story.events.length) doneAt = clock; else nextPhase = clock + 120_000 + Math.floor(Math.random() * 120_000);
      }
    }
    return { company, difficulty, seed, story, rows };
  } finally {
    Math.random = realRandom;
    Date.now = realNow;
  }
}

/** The row as the feed renders it (the native record), or null when the source has no native module. */
export function nativeOf(row: ShiftRow, company: string) {
  try { return nativeView(row.event, company, {}); } catch { return null; }
}
