/**
 * Stage B2 (dashboard review 2026-11-29, SEC-001..004): the solo SOC Dashboard's shift, built on the server.
 *
 * The browser used to receive the dealt attack story and run the feed itself, so the answer (which rows are
 * the attack, their verdicts, the story title) lived in the page. Now the server owns the whole shift: given
 * the company, level, shift seed and the stories dealt so far (each with its own seed, the elapsed time it was
 * dealt and the elapsed time its first phase is armed) it deterministically builds every row of the shift,
 * noise and attack mixed, each with the elapsed time at which it may reach the browser. The browser polls
 * /api/dashboard/shift/[id]/rows and receives only rows that are due, all through one sanitizer (feedWire.ts).
 *
 * The engine is the one the page ran (useLiveEvents.ts before B2): the company pool (feedPool.ts), the noise
 * deck (noiseDeck.ts), the clean start (12 warm-up rows), the per-level noise tick, the story clock and noise
 * quota (storyFeed.ts), enrichment and the SIEM mirror (liveEventEnrich.ts, feedEngine.ts). Times are "elapsed":
 * milliseconds of the shift's streamed (pause-aware) time; the rows live in a fixed frame (SHIFT_T0 + elapsed)
 * and are moved to wall time when they are sent.
 *
 * Determinism: every random draw comes from streams seeded by the shift seed and the story seeds, Math.random
 * and Date.now are pinned to them while the (synchronous) build runs, and the simulation runs in time order, so
 * dealing a story later never changes a row released before it was dealt (the prefix property the rows
 * channel relies on). Server only in practice (it imports the whole story catalog and noise pools).
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import { BENIGN_EVENTS } from "@/app/(app)/dashboard/benignEvents";
import { COMPANY_EVENTS } from "@/lib/sim/companyProfiles";
import type { AttackStory } from "@/app/(app)/dashboard/attackStories";
import { companyFeedPool } from "@/app/(app)/dashboard/feedPool";
import { enrichEvent, injectAdvancedFidelityNoise, type LiveEvent } from "@/app/(app)/dashboard/liveEventEnrich";
import { benignTimes, siemMirror, WARMUP_ROWS } from "@/app/(app)/dashboard/feedEngine";
import { NoiseDeck } from "@/app/(app)/dashboard/noiseDeck";
import { PHASE_WINDOW_MS, RELEASE_LAG_MS, isDue, newStoryClock, noiseQuota, noiseTimes, phaseSize, placePhase, type StoryClock } from "@/app/(app)/dashboard/storyFeed";
import { isAttackEvent } from "@/app/(app)/dashboard/groundTruth";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { applyStack, fitsStack } from "@/lib/logs/native";
import { threadOf, withThread } from "@/lib/logs/native/sources/edr-normalize";
import { placeRows } from "@/lib/sim/addressPlaces";
import { streamOf } from "@/lib/team/variety";
import { SESSION_LIMIT_MS } from "./sessionReport";
import type { SoloDifficulty } from "./soloShift";
import { rowKey } from "./shiftToken";
import { mitreVisible } from "@/lib/sim/mitreVisible";
import { benignAlertOf, edrAlertFor, isEdrAlertRow, isEdrTrigger, needsProcessStart, processStartOf, routinePrevention, startKey } from "@/lib/edr/processStart";

/**
 * CODE-306: the version of the rules this file builds a shift with. Row ids are positions in the timeline, so a
 * training started on one engine cannot be continued on another (its ids would name other rows): the plan and
 * the guest token carry it, and a training of another engine is refused with "started by an older version".
 * Raise it whenever a change adds, removes or reorders rows, or changes the values a seed renders (5: VAR-004, the
 * attacker's hashes, names, agents and encoded commands are drawn per render; a training started on 4 would show
 * the learner one value and grade another).
 */
export const SHIFT_ENGINE = 5;

/** The frame the timeline is built in (any fixed instant: rows are moved to wall time when sent). */
export const SHIFT_T0 = Date.UTC(2026, 0, 5, 9, 0, 0);
/** Ordinary noise per level: Hard's heavy noise is a busier feed than Easy's readable pace (page.tsx before B2). */
export const NOISE_INTERVAL_MS: Record<SoloDifficulty, number> = { easy: 90_000, medium: 55_000, hard: 35_000 };
/** The training is 30 minutes of streamed time; the timeline runs a little past it. */
export const HORIZON_MS = SESSION_LIMIT_MS + 60_000;
/** The Learning-Moment debrief of an uncaught attack: this long after its last row reached the feed. */
/**
 * Tal, 2026-12-02: every training carries TWO attacks, and passing takes reporting both. The second is dealt
 * when the first is reported or, when it was missed, once its debrief is shown, so the debrief comes soon after
 * the first attack's last row (2.5 minutes, was 9: with 9 the second attack often never arrived).
 */
export const MISS_DEBRIEF_GRACE_MS = 150_000;
/**
 * ENG-012: no attack opens after this minute of the training (the first attack row on screen): a later one leaves
 * too little time to investigate and report it. The /next route refuses a deal whose attack would open later.
 */
export const LAST_OPEN_MS = 22 * 60_000;
/**
 * ENG-012: an attack that opened this close to the end of the training (or less) and was not caught is not
 * counted as missed nor as presented at the end of the training: no analyst could have closed it in time.
 */
export const LATE_OPEN_GRACE_MS = 5 * 60_000;
/** ENG-012: did story k open in time to count (its first attack row by `elapsed` minus the grace)? */
export const storyCounts = (tl: Timeline, k: number, elapsed: number) => {
  const at = tl.marks[k]?.openAt;
  return at != null && at <= elapsed && at <= elapsed - LATE_OPEN_GRACE_MS;
};
/**
 * ENG-012: a training is complete when every attack it dealt was caught and no further attack can be dealt in time
 * (`closedOut`: /next refused one that would open after minute 22; or the last catch came after minute 22, when no
 * deal could open in time). A complete training secures the company like a second catch, with full credit.
 */
export const trainingComplete = (caught: number, dealt: number, closedOut: boolean, lastCatchElapsed?: number | null): boolean =>
  caught >= 1 && caught === dealt && (closedOut || (lastCatchElapsed != null && lastCatchElapsed > LAST_OPEN_MS));
/** A story's first phase is armed 2-3 minutes after it is dealt (the first story: after the shift starts). */
export const firstPhaseDelay = (rnd: () => number) => 120_000 + Math.floor(rnd() * 60_000);
/**
 * How long one attack runs in the feed, from its first phase to its last, so that two fit in 30 minutes with
 * time left to investigate and report the second (Tal, 2026-12-02). Was open-ended (2-4 minutes between
 * phases), which stretched a long story to 27 minutes.
 */
export const STORY_SPAN_MS: Record<SoloDifficulty, number> = { easy: 420_000, medium: 480_000, hard: 540_000 };
/** Rows a phase releases on average (storyFeed phaseSize: 2-3, bursts more): to count the phases still to come. */
const ROWS_PER_PHASE = 2.5;
/** A phase grown to fit the span stays readable: at most this many story rows at once (a real burst of its own aside). */
const SPAN_PHASE_ROWS = 12;
/**
 * The gap before a story's next phase: what is left of its span shared by the phases still to come, jittered,
 * never under 30 s (a real stage takes time) nor over 3 minutes.
 */
const phaseGap = (rnd: () => number, leftMs: number, rowsLeft: number, lastSize: number) => {
  const phases = Math.max(1, Math.ceil(rowsLeft / ROWS_PER_PHASE));
  const even = leftMs / phases;
  // After a big phase the feed breathes longer (6 s a row), so two big phases never land in the same minute.
  const floor = Math.max(30_000, lastSize * 6_000);
  return Math.round(Math.max(floor, Math.min(Math.max(180_000, floor), even * (0.8 + rnd() * 0.4))));
};

export interface PlannedStory {
  /** Catalog id (or "org:<company>" for a college-authored company). Never sent to the browser. */
  storyId: string;
  seed: string;
  /** Elapsed ms when it was dealt (the previous story stops injecting then: one incident at a time). */
  dealAt: number;
  /** Elapsed ms when its first phase is armed. */
  startAt: number;
}

export interface ShiftPlan {
  company: string;
  difficulty: SoloDifficulty;
  /** The shift's seed: the noise draws and the opaque row ids derive from it. */
  seed: string;
  stories: PlannedStory[];
}

export interface TimelineRow {
  /** Opaque id (rowKey): random-looking, no prefix, stable across rebuilds. */
  key: string;
  /** Place in the timeline (the rows channel's cursor counts these): never sent. */
  n: number;
  /** Elapsed ms at which the row reaches the browser. */
  releaseAt: number;
  /** Index of the story the row belongs to, or null for noise. Never sent. */
  story: number | null;
  /** Part of the attack itself (not a baseline / decoy row). Never sent. */
  attack: boolean;
  mirror: boolean;
  /** The enriched row in the SHIFT_T0 frame, with every field (the truth). */
  event: LiveEvent;
  /** A story row as placed, before enrichment (what the EDR case is built from). */
  placed?: TelemetryEvent;
}

export interface StoryMarks {
  /** Elapsed ms of its first attack row in the feed (the incident opens), null while it has not. */
  openAt: number | null;
  /** Elapsed ms of its last row in the feed, null while rows are still to come. */
  doneAt: number | null;
  /** Elapsed ms after which an uncaught attack gets its Learning-Moment debrief. */
  debriefAt: number | null;
}

export interface Timeline {
  plan: ShiftPlan;
  rows: TimelineRow[];
  marks: StoryMarks[];
  stories: AttackStory[];
}

const SIM = { BENIGN_EVENTS, COMPANY_EVENTS };

/** The company's noise pool as its own products log it (page.tsx stackedPool with the company's stack). */
export function shiftNoisePool(company: string, orgPool?: TelemetryEvent[]): TelemetryEvent[] {
  const base = orgPool ?? companyFeedPool(SIM, company);
  // Every address in its one place and network (addressPlaces.ts), as the stories read it.
  return placeRows(base.filter(e => fitsStack(e, company, {})).map(e => applyStack(e, company, {})), company);
}

/** Run `fn` with Math.random and Date.now pinned (the build is synchronous: nothing else runs meanwhile). */
function pinned<T>(rnd: () => number, now: () => number, fn: () => T): T {
  const realRandom = Math.random, realNow = Date.now;
  Math.random = rnd; Date.now = now;
  try { return fn(); } finally { Math.random = realRandom; Date.now = realNow; }
}

interface StoryState {
  idx: number;
  story: AttackStory;
  rnd: () => number;
  clock: StoryClock;
  cursor: number;
  queue: { e: TelemetryEvent; idx: number }[];
  next: number;          // elapsed ms of its next phase step
  noiseSince: number;
  lastPhaseAt: number | null;
  done: boolean;
  /** The company's EDR has alerted on this attack (an authored alert or its first malicious step). */
  edrAlerted: boolean;
  /** Rows of the phase released last (the next gap grows with it). */
  lastSize: number;
}

/**
 * Build the shift's timeline up to `horizon` elapsed ms. `storyOf(k)` returns story k as the feed shows it
 * (instantiated, relabelled for the company's products); `pool` is the company's noise.
 */
export function buildTimeline(plan: ShiftPlan, storyOf: (p: PlannedStory, k: number) => AttackStory, pool: TelemetryEvent[], horizon = HORIZON_MS): Timeline {
  const stories = plan.stories.map((p, k) => storyOf(p, k));
  const marks: StoryMarks[] = stories.map(() => ({ openAt: null, doneAt: null, debriefAt: null }));
  const rows: TimelineRow[] = [];
  let clock = 0;
  const main = streamOf(plan.seed, "main");
  return pinned(main, () => SHIFT_T0 + clock, () => {
    const deck = new NoiseDeck(pool, streamOf(plan.seed, "deck"), plan.company);
    const tickRnd = streamOf(plan.seed, "tick");
    const warmRnd = streamOf(plan.seed, "warm");
    let gi = 0;
    let n = 0;
    /** The story whose complexity sets the shift's log fidelity (useLiveEvents enrichWithFidelity). */
    let fidelityStory: AttackStory | null = null;
    /** `host|pid` of every process start already in the feed (an endpoint detection's start must precede it). */
    const started = new Set<string>();
    const push = (e: LiveEvent, story: number | null, attack: boolean, mirror: boolean, placed?: TelemetryEvent) => {
      const sk = startKey(e);
      if (sk) started.add(sk);
      rows.push({ key: rowKey(plan.seed, n), n: n++, releaseAt: clock, story, attack, mirror, event: e, ...(placed ? { placed } : {}) });
    };
    const enrich = (e: TelemetryEvent): LiveEvent => {
      const le = enrichEvent(e, gi++);
      if (fidelityStory?.complexity === "advanced" || e.tier === "advanced") injectAdvancedFidelityNoise(le.raw, le);
      return le;
    };
    /** The company's EDR product as its own rows name it (the sensor that alerts on an endpoint attack). */
    const edrVendor = (() => {
      const n = new Map<string, number>();
      for (const e of pool) if (e.source === "edr" && e.vendor) n.set(e.vendor, (n.get(e.vendor) ?? 0) + 1);
      return [...n].sort((a, b) => b[1] - a[1])[0]?.[0] ?? null;
    })();
    /** One ordinary row (and its SIEM mirror); returns how many rows landed. */
    const pushOne = (e: TelemetryEvent): number => {
      const le = enrich(e);
      push(le, null, false, false);
      const m = siemMirror(le, gi++);
      if (m) push(m, null, false, true);
      return m ? 2 : 1;
    };
    /**
     * An ordinary row, and the low/medium alert the company's EDR raises on it when it is a dual-use tool started
     * by staff (processStart.ts benignAlertOf), right after the process start that backs it. Not during the
     * clean start (`alerts` false), and never on a host a dealt attack keeps quiet (ENG-005: the alert would read
     * as part of the incident, the rule the deck keeps for its own alarming rows).
     */
    const pushNoise = (e: TelemetryEvent, alerts = true): number => {
      let k = pushOne(e);
      const as = alerts && edrVendor && !deck.isAvoided(e.hostname) ? benignAlertOf(e) : null;
      if (as) k += pushOne(edrAlertFor(e, edrVendor!, SHIFT_T0 + clock, as));
      return k;
    };

    // The clean start: the opening rows arrive one by one, a few seconds apart.
    const warm = deck.backfill(WARMUP_ROWS);
    let warmAt = 2_000 + Math.floor(warmRnd() * 2_000);
    const interval = NOISE_INTERVAL_MS[plan.difficulty];
    // The tick is jittered around the level's interval, so a row's arrival time says nothing about its kind.
    let nextTick = Math.round(interval * (0.75 + tickRnd() * 0.5));

    // Routine preventions (processStart.ts routinePrevention): one or two per shift, on a staff workstation, from
    // the plan's own seed only, so dealing a story never moves them (the rows channel's prefix).
    const prevRnd = streamOf(plan.seed, "edr-prevent");
    const desks = pool.filter(e => (e.source === "edr" || e.source === "sysmon") && !!e.hostname && /^(WS|WKS|LAP|LT|PC|NB|DT)-/i.test(e.hostname)
      && !/ADMIN|-IT-/i.test(e.hostname) && /^[a-z]/i.test(e.process?.user ?? e.user_email ?? "")
      && !/^(system|nt authority|local service|network service|svc|admin)/i.test((e.process?.user ?? e.user_email ?? "").split("\\").pop() ?? ""));
    const prevAt: number[] = edrVendor && desks.length
      ? Array.from({ length: prevRnd() < 0.5 ? 1 : 2 }, () => 360_000 + Math.floor(prevRnd() * 1_200_000)).sort((x, y) => x - y)
      : [];
    let prevN = 0;

    const states: StoryState[] = stories.map((story, idx) => ({
      idx, story, rnd: streamOf(plan.stories[idx].seed, "phases"), clock: newStoryClock(), cursor: 0, queue: [],
      next: plan.stories[idx].startAt, noiseSince: 0, lastPhaseAt: null, done: false, edrAlerted: false, lastSize: 0,
    }));
    /** The story injecting at `t`: the newest one dealt by then (an older one stops when the next is dealt). */
    const activeAt = (t: number): StoryState | null => {
      for (let k = states.length - 1; k >= 0; k--) if (plan.stories[k].dealAt <= t) return states[k];
      return null;
    };
    const avoided = new Set<number>();
    const dealtNext = (s: StoryState) => (s.idx + 1 < plan.stories.length ? plan.stories[s.idx + 1].dealAt : Infinity);

    for (let guard = 0; guard < 20_000; guard++) {
      // The next thing that happens: a warm-up row, a noise tick, or a step of the active story.
      const candidates: number[] = [nextTick];
      if (warm.length) candidates.push(warmAt);
      if (prevAt.length) candidates.push(prevAt[0]);
      // A story's next step, or the next story's own clock once it is dealt.
      for (const s of states) if (!s.done && s.next < dealtNext(s)) candidates.push(Math.max(s.next, plan.stories[s.idx].dealAt));
      const t = Math.min(...candidates);
      if (t > horizon) break;
      clock = t;
      const cur = activeAt(clock);
      // Alarming noise stays off the hosts of every attack dealt by now (a story dealt later changes only later draws).
      for (const st of states) if (plan.stories[st.idx].dealAt <= clock && !avoided.has(st.idx)) {
        avoided.add(st.idx);
        deck.avoidAlarmsOn(st.story.events.filter(isAttackEvent).map(ev => ev.hostname));
      }
      // Fidelity follows the newest story dealt until its last row lands (the hook's storyRef).
      fidelityStory = cur && !cur.done ? cur.story : null;

      if (warm.length && clock === warmAt) {
        const nx = warm.shift()!;
        const [ts] = benignTimes([nx.source], SHIFT_T0 + clock);
        const k = pushNoise({ ...withRebasedTime(nx, new Date(ts).toISOString()), id: `${nx.id}_w${clock}` }, false);
        if (cur?.lastPhaseAt != null) cur.noiseSince += k;
        warmAt = clock + 4_000 + Math.floor(warmRnd() * 5_000);
        continue;
      }
      if (prevAt.length && clock === prevAt[0]) {
        prevAt.shift();
        // Never on a host of a story dealt by now (the attack's host keeps its own story); a story dealt later
        // cannot move this row, which is already in the feed (the rows channel's prefix).
        const busy = new Set(states.filter(st => plan.stories[st.idx].dealAt <= clock)
          .flatMap(st => st.story.events.map(ev => (ev.hostname ?? "").toLowerCase())));
        const free = desks.filter(e => !busy.has(e.hostname!.toLowerCase()));
        const pickFrom = free.length ? free : desks;
        const base = pickFrom[Math.floor(prevRnd() * pickFrom.length)];
        const inst = `${plan.seed}:p${prevN}`;
        const rowsOf = routinePrevention(base, edrVendor!, SHIFT_T0 + clock - 6_000, prevRnd, `edrprev_${clock}_${prevN++}`);
        let k = 0;
        // Through the company stack like every pool row: the pid each native record prints is the pid the row shows.
        // VAR-A02: the writer is a process of this training (one instance for its three rows), never last training's pid.
        for (const e of rowsOf) k += pushOne(applyStack(withThread(e, { ...threadOf(e), proc: { ...threadOf(e)?.proc, inst } }), plan.company, {}));
        if (cur?.lastPhaseAt != null) cur.noiseSince += k;
        continue;
      }
      if (clock === nextTick) {
        nextTick = clock + Math.round(interval * (0.75 + tickRnd() * 0.5));
        const size = Math.floor(tickRnd() * 2) + 1;
        for (let i = 0; i < size; i++) {
          const ch = deck.next() ?? (pool.length ? pool[Math.floor(tickRnd() * pool.length)] : null);
          if (!ch) continue;
          const [ts] = benignTimes([ch.source], SHIFT_T0 + clock);
          const k = pushNoise({ ...withRebasedTime(ch, new Date(ts).toISOString()), id: `${ch.id}_${clock}_${i}` });
          if (cur?.lastPhaseAt != null) cur.noiseSince += k;
        }
        continue;
      }
      // A story step.
      const s = states.find(x => !x.done && x.next < dealtNext(x) && Math.max(x.next, plan.stories[x.idx].dealAt) === clock);
      if (!s) continue;
      if (s !== cur) { s.next = Infinity; continue; }     // superseded by a newer deal
      const evs = s.story.events;
      const now = SHIFT_T0 + clock;
      if (s.queue.length === 0) {
        if (s.cursor >= evs.length) { s.done = true; continue; }
        // A long story (a brute-force run, a 50-row chain) releases bigger phases so it still fits its span: no
        // more phases than its time left allows (a phase plays over up to PHASE_WINDOW_MS, then a short gap).
        const left = evs.length - s.cursor;
        const spanLeft = plan.stories[s.idx].startAt + STORY_SPAN_MS[plan.difficulty] - clock;
        const phasesLeft = Math.max(1, Math.floor(spanLeft / (PHASE_WINDOW_MS + 30_000)));
        const size = Math.min(left, Math.max(phaseSize(evs, s.cursor, s.rnd), Math.min(SPAN_PHASE_ROWS, Math.ceil(left / phasesLeft))));
        const cursor = s.cursor;
        s.lastSize = size;
        s.queue = placePhase(s.clock, evs.slice(cursor, cursor + size), now, s.rnd, { live: true }).rows
          .map((e, i) => ({ e: { ...e, id: `${evs[cursor + i].id}_${clock}_${i}` }, idx: cursor + i }));
        s.cursor = cursor + size;
      }
      const due = s.queue.filter(q => isDue(q.e, now));
      s.queue = s.queue.filter(q => !isDue(q.e, now));
      const nextDueIn = () => Math.max(500, Math.min(...s.queue.map(q => Date.parse(q.e.ts ?? "") + RELEASE_LAG_MS - now).filter(Number.isFinite)) || 1_000);
      if (due.length === 0) { s.next = clock + nextDueIn(); continue; }
      const storyDone = s.cursor >= evs.length && s.queue.length === 0;
      let attackRows = 0;
      // An endpoint detection naming a process whose start the feed never carried: the sensor's own start row
      // goes first (processStart.ts), so the EDR alert is backed by the SIEM (Tal, 2026-12-01).
      const withStarts: { e: TelemetryEvent; idx: number }[] = [];
      for (const q of due) {
        const sk = needsProcessStart(q.e) && mitreVisible(q.e) ? `${q.e.hostname!.toLowerCase()}|${q.e.process!.pid}` : null;
        if (sk && !started.has(sk) && !due.some(o => startKey(o.e) === sk)) { withStarts.push({ e: processStartOf(q.e), idx: q.idx }); started.add(sk); }
        withStarts.push(q);
      }
      const pushStoryRow = (e: TelemetryEvent) => {
        const attack = isAttackEvent(e);
        const le = enrich(e);
        push(le, s.idx, attack, false, e);
        const m = siemMirror(le, gi++);
        if (m) push(m, s.idx, attack, true);
        if (attack) attackRows += m ? 2 : 1;
      };
      for (const { e, idx } of withStarts) {
        pushStoryRow(e);
        if (isEdrAlertRow(e) && mitreVisible(e)) { s.edrAlerted = true; continue; }
        // A real EDR alerts at the attack's first malicious execution or persistence step on a host it covers,
        // not at the end of the chain: when the story itself has no EDR alert by then (none on this process in
        // the next steps, nor on this very process anywhere later: ENG-006), the company's EDR raises one now
        // (processStart.ts edrAlertFor). One behaviour, one alert: never a generic alert and then the story's own.
        if (s.edrAlerted || !edrVendor || !isAttackEvent(e) || !isEdrTrigger(e)) continue;
        const soon = evs.slice(idx + 1).some((x, j) => isEdrAlertRow(x) && mitreVisible(x) && x.hostname === e.hostname
          && (j < 3 || x.process?.pid === e.process?.pid));
        s.edrAlerted = true;
        if (soon) continue;
        pushStoryRow(edrAlertFor(e, edrVendor, now - 500));
      }
      // R8: ordinary traffic keeps flowing around the attack, at least twice its rows.
      const owed = noiseQuota(attackRows, s.noiseSince);
      if (owed > 0) {
        const placed = due.map(q => q.e);
        const lead = placed.some(isAttackEvent) ? placed.filter(isAttackEvent) : placed;
        const leadTimes = lead.map(e => Date.parse(e.ts ?? "")).filter(Number.isFinite);
        const firstShown = leadTimes.length ? Math.min(...leadTimes) : now - 60_000;
        const from = Math.max(s.lastPhaseAt != null ? SHIFT_T0 + s.lastPhaseAt : firstShown, now - 240_000);
        const nt = noiseTimes(owed, from, now - 500, s.rnd);
        for (let k = 0; k < owed; k++) {
          const ch = deck.next();
          if (!ch) break;
          pushNoise({ ...withRebasedTime(ch, new Date(nt[k]).toISOString()), id: `${ch.id}_${clock}_q${k}` });
        }
      }
      if (attackRows > 0 || s.lastPhaseAt !== null) { s.noiseSince = 0; s.lastPhaseAt = clock; }
      const mk = marks[s.idx];
      // The incident opens on the first attack row (a story of context rows only, on its last phase).
      if (mk.openAt === null && (attackRows > 0 || storyDone)) mk.openAt = clock;
      if (storyDone) {
        s.done = true;
        mk.doneAt = clock;
        mk.debriefAt = clock + MISS_DEBRIEF_GRACE_MS;
      } else {
        const spanLeft = plan.stories[s.idx].startAt + STORY_SPAN_MS[plan.difficulty] - clock;
        s.next = clock + (s.queue.length > 0 ? nextDueIn() : phaseGap(s.rnd, spanLeft, evs.length - s.cursor, s.lastSize));
      }
    }
    return { plan, rows, marks, stories };
  });
}

/** Rows due by `elapsed`, in release order, from index `after`. */
export function dueRows(tl: Timeline, after: number, elapsed: number): { rows: TimelineRow[]; cursor: number } {
  let i = Math.max(0, Math.floor(after));
  const out: TimelineRow[] = [];
  for (; i < tl.rows.length && tl.rows[i].releaseAt <= elapsed; i++) out.push(tl.rows[i]);
  return { rows: out, cursor: i };
}

/** Has story k's attack reached the feed by `elapsed`? */
export const storyOpened = (tl: Timeline, k: number, elapsed: number) => {
  const at = tl.marks[k]?.openAt;
  return at != null && at <= elapsed;
};

// ── Cache: one build per plan per process (a poll every few seconds must not rebuild the shift) ──

const CACHE_MAX = 64;
const cache = new Map<string, Timeline>();
export function cachedTimeline(plan: ShiftPlan, build: () => Timeline): Timeline {
  const key = JSON.stringify(plan);
  const hit = cache.get(key);
  if (hit) { cache.delete(key); cache.set(key, hit); return hit; }
  const tl = build();
  cache.set(key, tl);
  if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value as string);
  return tl;
}
