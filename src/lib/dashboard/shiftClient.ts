/**
 * The solo dashboard's calls to its training's server routes, and the rules the page applies to their answers
 * (client-safe: no server imports). Kept out of page.tsx so each rule is tested on its own.
 *  - CODE-003: the next attack is dealt with retries, and a deal that cannot be made is reported, never lost.
 *  - CODE-004: the end-of-training report is built from the server's facts, also when /end answers an error that
 *    carries them, else from a snapshot of the page's own counts taken before anything is cleared.
 *  - CODE-012: a failure says what failed (a refused start, a closed EDR case), not "check your connection".
 */
import { CLOCK_HEADER } from "./shiftClock";

/** The training the page streams (mirrors useLiveEvents' ShiftConn). */
export interface ShiftConnLike { id: string; token?: string }

/** A route's answer: `status` 0 when the request never got one (offline, aborted). */
export interface ShiftCallResult<T> { ok: boolean; status: number; data: T | null }


/** Call /api/dashboard/shift/[id]/<action>. Never throws; the JSON body is read for every status. */
export async function shiftRequest<T>(
  conn: ShiftConnLike,
  action: string,
  init: { method?: "GET" | "POST"; body?: Record<string, unknown>; query?: string; clock?: string; timeoutMs?: number } = {},
  fetchImpl: typeof fetch = fetch,
): Promise<ShiftCallResult<T>> {
  const ac = init.timeoutMs && typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = ac ? setTimeout(() => ac.abort(), init.timeoutMs) : null;
  try {
    const res = await fetchImpl(`/api/dashboard/shift/${encodeURIComponent(conn.id)}/${action}${init.query ? `?${init.query}` : ""}`, {
      method: init.method ?? "GET", cache: "no-store",
      headers: {
        "Content-Type": "application/json",
        ...(conn.token ? { "x-shift-token": conn.token } : {}),
        ...(init.clock ? { [CLOCK_HEADER]: init.clock } : {}),
      },
      ...(init.body ? { body: JSON.stringify(init.body) } : {}),
      ...(ac ? { signal: ac.signal } : {}),
    });
    let data: T | null = null;
    try { data = await res.json() as T; } catch { data = null; }
    return { ok: res.ok, status: res.status, data };
  } catch {
    return { ok: false, status: 0, data: null };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Delays between the attempts to deal the next attack (CODE-003). */
export const DEAL_RETRY_DELAYS_MS = [1_500, 4_000];

/**
 * "dealt": the next attack is on its way. "refused": the server will not deal one now and retrying cannot change
 * that (409: no more attacks / the incident is still open; 401, 404, 410: the training is over, which the feed
 * reports itself). "failed": no answer or a server error after every retry; the page offers a Retry.
 */
export type DealOutcome = "dealt" | "refused" | "failed";

export async function dealWithRetry(
  call: () => Promise<ShiftCallResult<unknown>>,
  opts: { delays?: number[]; sleep?: (ms: number) => Promise<void> } = {},
): Promise<{ outcome: DealOutcome; last: ShiftCallResult<unknown> }> {
  const delays = opts.delays ?? DEAL_RETRY_DELAYS_MS;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>(r => setTimeout(r, ms)));
  let last: ShiftCallResult<unknown> = { ok: false, status: 0, data: null };
  for (let i = 0; i <= delays.length; i++) {
    if (i > 0) await sleep(delays[i - 1]);
    last = await call();
    if (last.ok) return { outcome: "dealt", last };
    if ([401, 404, 409, 410].includes(last.status)) return { outcome: "refused", last };
  }
  return { outcome: "failed", last };
}

/** What the page knows of the training itself, copied before the page clears it (CODE-004). */
export interface LocalTrainingSnapshot<M, G> {
  caught: number;
  missed: M[];
  graded: G[];
  xp: number;
}
export function snapshotTraining<M, G>(src: { credited: ReadonlySet<unknown>; missed: readonly M[]; graded: readonly G[]; xp: number }): LocalTrainingSnapshot<M, G> {
  return { caught: src.credited.size, missed: [...src.missed], graded: [...src.graded], xp: src.xp };
}

export interface ServerFactsLike<M> { presented: number; caught: number; missed: M[]; xp: number; detectRate: number; avgCatchMs: number | null; edrReview?: unknown }

/** The server's facts from an /end answer, whatever its status (a 500/503 still carries them). */
export function factsOfEnd<M>(r: ShiftCallResult<{ facts?: ServerFactsLike<M> }> | null): ServerFactsLike<M> | null {
  const f = r?.data?.facts;
  return f && typeof f === "object" && typeof f.caught === "number" && typeof f.presented === "number" ? f : null;
}

/** The end-of-training numbers: the server's facts, else the page's snapshot. */
export function endOfTrainingNumbers<M, G>(facts: ServerFactsLike<M> | null, snap: LocalTrainingSnapshot<M, G>) {
  return {
    caught: facts ? facts.caught : snap.caught,
    presented: facts ? facts.presented : snap.caught,
    missed: facts ? facts.missed : snap.missed,
    xp: facts ? facts.xp : snap.xp,
    avgCatchMs: facts?.avgCatchMs ?? null,
    graded: snap.graded,
  };
}

/** CODE-012: why a training could not start, in words the learner can act on (no em dashes). */
export function startFailureMessage(status: number, body: unknown): string {
  const server = typeof (body as { error?: unknown } | null)?.error === "string" ? (body as { error: string }).error.trim() : "";
  if (status === 401) return "Your sign-in expired. Sign in again to start a training.";
  if (status === 429) return server || "Too many trainings started in the last hour. Try again later.";
  if (status >= 400 && status < 500 && server) return server;
  if (status >= 500) return "The training server had a problem. Try again in a moment.";
  return "Couldn't start the training. Check your connection and try again.";
}

/** CODE-012: why a live EDR decision was not graded. */
export function edrDecisionFailureMessage(status: number): string {
  if (status === 404) return "This case is closed: the incident it belonged to is over. Open the EDR console again from the SOC Dashboard.";
  if (status === 410) return "This training has ended, so the call is not recorded. Start a new training on the SOC Dashboard.";
  if (status === 401) return "Your sign-in expired. Sign in again, then open the EDR console from the SOC Dashboard.";
  if (status === -1) return "Keep the SOC Dashboard tab with your training open: the call is recorded through it.";
  if (status === 0) return "Couldn't reach the training server. Check your connection and decide again.";
  return "The call could not be recorded. Try again in a moment.";
}

/** The running training, kept in a ref from Start until its report is built (PRO-104). */
export interface RunningTraining<D = string> { startedAt: number; difficulty: D; company: string; conn: ShiftConnLike }

/** How long the page waits for /end before it builds the report from its own counts (a cold start can take a minute). */
export const END_TIMEOUT_MS = 15_000;

/**
 * Close the running training and gather its end-of-training report (CODE-001, CODE-004, PRO-104). It reads the
 * training from `holder` (a ref set at Start, never render state, so a stale closure cannot lose it) and claims
 * it at once, so whichever end path runs first gets the one report. It freezes and stops the feed BEFORE the /end
 * call (no row lands after the end), snapshots the page's counts before any await (the caller clears them right
 * after), and uses the server's facts when /end returns them, an error answer included. Null only when no
 * training is running.
 */
export async function closeTrainingFlow<M, G, D>(
  holder: { current: RunningTraining<D> | null },
  live: { conn(): ShiftConnLike | null; elapsed(): number; clock(): string; stop(): void; eventsOpenedCount: number; sessionXp: number },
  local: { credited: ReadonlySet<unknown>; missed: readonly M[]; graded: readonly G[] },
  request: typeof shiftRequest = shiftRequest,
) {
  const training = holder.current;
  if (!training) return null;
  holder.current = null;
  const conn = live.conn() ?? training.conn;
  const elapsed = Math.floor(live.elapsed());
  const clock = live.clock();
  const opened = live.eventsOpenedCount;
  const snap = snapshotTraining<M, G>({ credited: local.credited, missed: local.missed, graded: local.graded, xp: live.sessionXp });
  live.stop();
  const r = await request<{ facts?: ServerFactsLike<M>; history?: string }>(conn, "end", {
    method: "POST", body: { elapsed, eventsOpenedCount: opened }, clock, timeoutMs: END_TIMEOUT_MS,
  });
  const facts = factsOfEnd<M>(r);
  return {
    training, elapsed, opened, facts,
    history: typeof r.data?.history === "string" ? r.data.history : undefined,
    numbers: endOfTrainingNumbers(facts, snap),
  };
}

/** CODE-102: a threat-intel lookup that has not answered by then has failed (the panel offers a retry). */
export const INTEL_TIMEOUT_MS = 20_000;

/**
 * CODE-102: ask the training's server for a value's threat-intel report. "failed" for no connection, an error
 * status, a timeout or an answer without a `report` field: the caller never opens the drawer on a failure
 * (which would otherwise build a report in the browser that knows nothing of the story).
 */
export async function lookupIntel<R>(
  conn: ShiftConnLike | null,
  q: { type: string; value: string },
  elapsed: number,
  clock: string,
  request: typeof shiftRequest = shiftRequest,
): Promise<{ result: "ok" | "failed"; report: R | null }> {
  if (!conn) return { result: "failed", report: null };
  const r = await request<{ report?: R | null }>(conn, "intel", {
    method: "POST", body: { type: q.type, value: q.value, elapsed: Math.floor(elapsed) }, clock, timeoutMs: INTEL_TIMEOUT_MS,
  });
  if (!r.ok || !r.data || typeof r.data !== "object" || !("report" in r.data)) return { result: "failed", report: null };
  return { result: "ok", report: r.data.report ?? null };
}
