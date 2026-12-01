"use client";
/**
 * The solo Live Feed in the browser (Stage B2, dashboard review 2026-11-29).
 *
 * The server owns the whole shift (src/lib/dashboard/shiftTimeline.ts): the noise, the attack, their timing.
 * This hook only keeps the training's clock and polls GET /api/dashboard/shift/[id]/rows for the rows that are
 * due. Every row arrives through one sanitizer with the same keys and an opaque id, so nothing here can tell
 * an attack row from a noise row, and nothing here knows the story. The clock is streamed time: it stops while
 * the feed is paused, and the server bounds it by the wall clock, so the browser can slow the feed down but
 * never pull a row early.
 *
 * The whole training is kept (EXP-002 / PACE-003): a 30-minute shift is a few hundred rows at most, so no
 * row, and no early row of an attack, is ever dropped from the feed, its search or its evidence.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { mergeByTime } from "./feedEngine";
import type { WireRow } from "./wireRow";
import type { LiveEvent } from "./liveEventEnrich";
import { encodeClock, noteClock, type ShiftClock } from "@/lib/dashboard/shiftClock";

export { phaseTimes, mergeByTime, benignTimes, backfillTimes, siemMirror, WARMUP_ROWS, warmupFirst, warmupGap } from "./feedEngine";
export { enrichEvent } from "./liveEventEnrich";
export type { LiveEvent };

/** How often the feed asks the server for due rows while it streams. */
export const POLL_MS = 3_000;
/** The most rows a training keeps (a 30-minute Hard shift is under 300). */
export const MAX_ROWS = 2_000;
/** A poll that has not answered by then is abandoned, so one hung request never freezes the feed (CODE-010). */
export const POLL_TIMEOUT_MS = 10_000;

/**
 * Why the server stopped the feed (CODE-001): "ended" when the training is over (closed by /end, the pagehide
 * beacon or another tab: {ended:true}, 410) or gone (404); "outdated" when it was started by an older version
 * and can no longer be streamed (409); "signed-out" when the learner's session lapsed (401). Either way no
 * further poll is sent.
 */
export type ServerEnd = "ended" | "signed-out" | "outdated";
/** The end a rows response means, or null while the training runs. */
export function serverEndOf(status: number, body?: { ended?: unknown } | null): ServerEnd | null {
  if (status === 401) return "signed-out";
  // CODE-108: a training started by an older version (409) is its own case, not "closed elsewhere".
  if (status === 409) return "outdated";
  if (status === 404 || status === 410) return "ended";
  if (status >= 200 && status < 300 && body?.ended === true) return "ended";
  return null;
}

/** The training the feed streams: a recorded shift's id, or "guest" with its token. */
export interface ShiftConn { id: string; token?: string }

export interface DashboardSessionRecord {
  type: "dashboard";
  date: string;
  xpEarned: number;
  detectRate: number;
  fnCount?: number;
  avgCatchMs: number | null;
  attacksCaughtCount: number;
  attacksPresentedCount: number;
  eventsOpenedCount?: number;
  durationMs?: number;
}

export interface LiveEventsApi {
  events: WireRow[];
  isStreaming: boolean;
  newIds: Set<string>;
  /** Attacks the server has dealt this training (the report drafts and hints key on it). */
  deals: number;
  /** The server says an uncaught attack's Learning-Moment debrief may now be fetched. */
  debriefDue: boolean;
  /** The server ended the feed (CODE-001): no more polls; the page closes the training and says why. */
  serverEnd: ServerEnd | null;
  pause: () => void;
  resume: () => void;
  /** Start streaming a new training from an empty feed. */
  start: (conn: ShiftConn) => void;
  /** Stop the training: no more polls. */
  stop: () => void;
  /** Empty the feed when no training runs (PRO-111: a company switch shows none of the previous company's rows). */
  clearFeed: () => void;
  /** The training being streamed (null when idle). */
  conn: () => ShiftConn | null;
  /** A guest's token after a server change (a deal, a credited report). */
  setToken: (token: string) => void;
  /** Streamed (pause-aware) elapsed ms of the training. */
  elapsed: () => number;
  /** Ask for due rows now (after a deal, a resume). */
  pollNow: () => void;
  sessionXp: number;
  addXp: (xp: number) => void;
  eventsOpenedCount: number;
  recordEventOpened: (eventId?: string) => void;
  /** Rows opened this training: row id -> wall ms first opened (sent with a report for time-to-detect). */
  openedMap: () => Record<string, number>;
  /**
   * PRO-021: the offsets this training's rows arrived with (shiftClock.ts), sent with every after-the-fact
   * request so the chain, the EDR case, IT and the debrief show each row at the time the feed showed it.
   */
  clock: () => string;
}

interface Options {
  /** Poll interval (tests shorten it). */
  pollMs?: number;
  /** Fetch (tests stub it). */
  fetchImpl?: typeof fetch;
}

export const shiftHeaders = (c: ShiftConn | null): Record<string, string> => (c?.token ? { "x-shift-token": c.token } : {});

export function useLiveEvents({ pollMs = POLL_MS, fetchImpl }: Options = {}): LiveEventsApi {
  const [events, setEvents] = useState<WireRow[]>([]);
  const [isStreaming, setIsStreaming] = useState(false);
  const [newIds, setNewIds] = useState<Set<string>>(new Set());
  const [deals, setDeals] = useState(0);
  const [debriefDue, setDebriefDue] = useState(false);
  const [serverEnd, setServerEnd] = useState<ServerEnd | null>(null);
  const [sessionXp, setSessionXp] = useState(0);
  const [eventsOpenedCount, setEventsOpenedCount] = useState(0);
  /** Bumped by start(): a new training polls at once. */
  const [startGen, setStartGen] = useState(0);

  const connRef = useRef<ShiftConn | null>(null);
  const cursorRef = useRef(0);
  const genRef = useRef(0);              // a new training discards answers to the previous one's polls
  const inflightRef = useRef(false);
  const streamingRef = useRef(false);
  /** The server ended this training: nothing polls or resumes until the next start(). */
  const endedRef = useRef(false);
  streamingRef.current = isStreaming;
  // The training's clock: streamed time only.
  const baseRef = useRef(0);
  const sinceRef = useRef<number | null>(null);
  const xpRef = useRef(0);
  const openedRef = useRef<Map<string, number>>(new Map());
  const openedCountRef = useRef(0);
  const highlightRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  /** PRO-021: [first row index, offset] per offset the rows channel used; the last offset is sent back as `d`. */
  const clockRef = useRef<ShiftClock>([]);

  const elapsed = useCallback(() => baseRef.current + (sinceRef.current !== null ? Date.now() - sinceRef.current : 0), []);

  /** The server ended the training: freeze the clock, stop polling, and tell the page why. */
  const halt = useCallback((why: ServerEnd) => {
    if (sinceRef.current !== null) { baseRef.current += Date.now() - sinceRef.current; sinceRef.current = null; }
    endedRef.current = true;
    setIsStreaming(false);
    setDebriefDue(false);
    setServerEnd(why);
  }, []);

  const poll = useCallback(async () => {
    const c = connRef.current;
    if (!c || inflightRef.current || endedRef.current) return;
    inflightRef.current = true;
    const gen = genRef.current;
    // CODE-010: a request that hangs is abandoned after POLL_TIMEOUT_MS; the next poll asks again.
    const ac = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ac ? setTimeout(() => ac.abort(), POLL_TIMEOUT_MS) : null;
    try {
      const f = fetchImpl ?? fetch;
      const from = cursorRef.current;
      const held = clockRef.current[clockRef.current.length - 1]?.[1];
      const res = await f(`/api/dashboard/shift/${encodeURIComponent(c.id)}/rows?after=${from}&elapsed=${Math.floor(elapsed())}${held != null ? `&d=${held}` : ""}`, {
        cache: "no-store", headers: shiftHeaders(c), ...(ac ? { signal: ac.signal } : {}),
      });
      if (gen !== genRef.current) return;
      const endedBy = serverEndOf(res.status);
      if (endedBy) { halt(endedBy); return; }
      if (!res.ok) return;
      const d = await res.json() as { rows?: WireRow[]; cursor?: number; delta?: number; deals?: number; debrief?: boolean; ended?: boolean };
      if (gen !== genRef.current) return;
      if (serverEndOf(res.status, d)) { halt("ended"); return; }
      if (typeof d.delta === "number") clockRef.current = noteClock(clockRef.current, from, d.delta);
      if (typeof d.cursor === "number" && d.cursor >= cursorRef.current) cursorRef.current = d.cursor;
      if (typeof d.deals === "number") setDeals(d.deals);
      setDebriefDue(!!d.debrief);
      const rows = Array.isArray(d.rows) ? d.rows : [];
      if (rows.length) {
        setEvents(prev => mergeByTime(rows, prev, MAX_ROWS));
        setNewIds(new Set(rows.map(r => r.id)));
        if (highlightRef.current) clearTimeout(highlightRef.current);
        highlightRef.current = setTimeout(() => setNewIds(new Set()), 1_800);
      }
    } catch { /* offline for a moment, or timed out: the next poll asks again from the same cursor */ }
    finally {
      if (timer) clearTimeout(timer);
      // CODE-010: an older training's late answer must not unlock the polls of the one running now.
      if (gen === genRef.current) inflightRef.current = false;
    }
  }, [elapsed, fetchImpl, halt]);

  // Poll while streaming.
  useEffect(() => {
    if (!isStreaming) return;
    void poll();
    const t = setInterval(() => { void poll(); }, pollMs);
    return () => clearInterval(t);
  }, [isStreaming, pollMs, poll, startGen]);

  useEffect(() => () => { if (highlightRef.current) clearTimeout(highlightRef.current); }, []);

  const pause = useCallback(() => {
    if (sinceRef.current !== null) { baseRef.current += Date.now() - sinceRef.current; sinceRef.current = null; }
    setIsStreaming(false);
  }, []);
  const resume = useCallback(() => {
    if (!connRef.current || endedRef.current) return;
    if (sinceRef.current === null) sinceRef.current = Date.now();
    setIsStreaming(true);
  }, []);

  const start = useCallback((conn: ShiftConn) => {
    genRef.current += 1;
    connRef.current = conn;
    cursorRef.current = 0;
    clockRef.current = [];
    baseRef.current = 0;
    sinceRef.current = Date.now();
    xpRef.current = 0;
    openedRef.current = new Map();
    openedCountRef.current = 0;
    inflightRef.current = false;
    endedRef.current = false;
    setServerEnd(null);
    setEvents([]);
    setNewIds(new Set());
    setDeals(1);
    setDebriefDue(false);
    setSessionXp(0);
    setEventsOpenedCount(0);
    setIsStreaming(true);
    setStartGen(g => g + 1);
  }, []);

  const stop = useCallback(() => {
    if (sinceRef.current !== null) { baseRef.current += Date.now() - sinceRef.current; sinceRef.current = null; }
    genRef.current += 1;
    connRef.current = null;
    setIsStreaming(false);
    setDebriefDue(false);
  }, []);

  const clearFeed = useCallback(() => {
    if (connRef.current && !endedRef.current) return;     // never under a running training
    setEvents([]);
    setNewIds(new Set());
  }, []);

  const setToken = useCallback((token: string) => {
    if (connRef.current) connRef.current = { ...connRef.current, token };
  }, []);

  const addXp = useCallback((xp: number) => {
    if (xp === 0) return;
    xpRef.current = Math.max(0, xpRef.current + xp);
    setSessionXp(xpRef.current);
  }, []);

  const recordEventOpened = useCallback((eventId?: string) => {
    openedCountRef.current += 1;
    setEventsOpenedCount(openedCountRef.current);
    if (eventId && !openedRef.current.has(eventId)) openedRef.current.set(eventId, Date.now());
  }, []);

  return {
    events, isStreaming, newIds, deals, debriefDue, serverEnd,
    pause, resume, start, stop, clearFeed,
    conn: () => connRef.current, setToken, elapsed, pollNow: () => { void poll(); },
    sessionXp, addXp, eventsOpenedCount, recordEventOpened,
    openedMap: () => Object.fromEntries(openedRef.current),
    clock: () => encodeClock(clockRef.current),
  };
}
