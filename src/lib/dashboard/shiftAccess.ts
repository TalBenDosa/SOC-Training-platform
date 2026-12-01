import "server-only";
/**
 * Stage B2: the route side of a solo training. Every /api/dashboard/shift/[id]/* route opens the training
 * here: a signed-in learner's recorded shift (dashboard_shifts, service role, their own row only) or a
 * guest's signed token (id "guest", token in the x-shift-token header), and gets one handle with its plan,
 * its timeline and the elapsed time the browser may claim. The browser's elapsed time (streamed, so it
 * stops while the feed is paused) is bounded by the wall clock since the training started, so a browser can
 * slow its feed down but never pull a row before its time.
 */
import { NextResponse } from "next/server";
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { OrgCompanyContent } from "@/lib/content/publicContent";
import { getAuthedUser, type AuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { loadShift, orgCompanyFor, ShiftSchemaMissing, type ShiftRow } from "./shiftStore";
import { dbPlan, guestPlan, timelineOf } from "./shiftRuntime";
import { HORIZON_MS, SHIFT_T0, type ShiftPlan, type Timeline, type TimelineRow } from "./shiftTimeline";
import { decodeGuestToken, encodeGuestToken, type GuestShift } from "./shiftToken";
import { ledgerNote, ledgerRead } from "./guestLedger";
import { CLOCK_HEADER, CLOCK_SNAP_MS, clockDelta, parseClock } from "./shiftClock";
import { isBuiltInCompany } from "./soloShift";

export const NO_STORE = { "Cache-Control": "no-store" } as const;
export const GUEST_ID = "guest";
export const TOKEN_HEADER = "x-shift-token";

export interface DbShift { kind: "db"; admin: SupabaseClient; user: AuthedUser; row: ShiftRow }
export interface GuestShiftRef { kind: "guest"; guest: GuestShift }

export interface ShiftHandle {
  ref: DbShift | GuestShiftRef;
  plan: ShiftPlan;
  org: OrgCompanyContent | null;
  /** Wall-clock start (ms). */
  startedAt: number;
  ended: boolean;
  timeline: () => Timeline;
  /** The elapsed ms the browser claims, bounded by the wall clock since the start and the training's length. */
  bound: (claimed: unknown) => number;
  /** Frame-to-wall offset for rows sent at `elapsed` now (the feed's clock stops while it is paused). */
  delta: (elapsed: number) => number;
  /**
   * PRO-021: the offset of each row as the rows channel sent it, from the clock the browser sends back
   * (shiftClock.ts), clamped to what the channel could have sent for that row. Without a clock (an old
   * client), the offset at `elapsed` now.
   */
  rowDelta: (clock: unknown, elapsed: number) => (row: TimelineRow) => number;
  /** PRO-021: the offset for a rows response: the one the browser holds (`held`) while it is still current. */
  pollDelta: (held: unknown, elapsed: number) => number;
}

const fail = (status: number, error: string) => NextResponse.json({ error }, { status, headers: NO_STORE });

/** Bound a browser-claimed elapsed time. */
export function boundElapsed(claimed: unknown, startedAt: number, now = Date.now()): number {
  const n = typeof claimed === "number" ? claimed : typeof claimed === "string" ? Number(claimed) : NaN;
  const c = Number.isFinite(n) ? n : 0;
  return Math.max(0, Math.min(c, now - startedAt, HORIZON_MS));
}

/** The clock a request carries: the x-shift-clock header, else the body's or the query's `clock`. */
export function clockOf(req: Request, body?: Record<string, unknown>): unknown {
  return req.headers.get(CLOCK_HEADER) ?? body?.clock ?? new URL(req.url).searchParams.get("clock");
}

/** An ended training: refused by every route but /end and /rows (PRO-022, CODE-011). */
export const GUEST_ENDED = 410;

/**
 * Open the training `id` for this request, or the response to send instead. A guest's token is read through
 * the in-process ledger (guestLedger.ts, best effort). An ended training, a guest's or a recorded one, is
 * refused (410) unless `allowEnded` (/end, which repeats its facts, and /rows, which answers {ended:true}):
 * CODE-011, so a closed training gains no debrief, miss, EDR case or IT answer.
 *
 * CODE-102: a threat-intel lookup (POST .../intel) is also served after the end, while the training's rows are
 * still on the analyst's screen: it is read-only and answers only for rows released by then. Once ended, the
 * elapsed time a request may claim is capped at the end, so nothing released later can be asked about.
 */
export const READABLE_AFTER_END = new RegExp("^/api/dashboard/shift/[^/]+/intel/?$");

export async function openShift(req: Request, id: string, token?: unknown, opts: { allowEnded?: boolean } = {}): Promise<ShiftHandle | NextResponse> {
  let ref: DbShift | GuestShiftRef;
  let plan: ShiftPlan | null;
  let startedAt: number;
  let ended = false;
  /** Elapsed ms at the end of an ended training (the cap on what a request may claim). */
  let endCap = Infinity;
  let pathname = "";
  try { pathname = new URL(req.url).pathname; } catch { /* a relative URL: no path rule */ }
  opts = { ...opts, allowEnded: opts.allowEnded || READABLE_AFTER_END.test(pathname) };
  let org: OrgCompanyContent | null = null;
  if (id === GUEST_ID) {
    const decoded = decodeGuestToken(token ?? req.headers.get(TOKEN_HEADER));
    if (!decoded) return fail(404, "This training is not running.");
    if (!isBuiltInCompany(decoded.c)) return fail(404, "Unknown company.");
    const guest = ledgerRead(decoded);
    if (guest.e != null && !opts.allowEnded) return fail(GUEST_ENDED, "This training has ended.");
    ref = { kind: "guest", guest };
    plan = guestPlan(guest);
    startedAt = guest.t;
    ended = guest.e != null;
    if (guest.e != null) endCap = guest.e;
  } else {
    const user = await getAuthedUser();
    if (!user) return NextResponse.json({ error: "Sign in to record your training.", guest: true }, { status: 401, headers: NO_STORE });
    const admin = getSupabaseAdminClient();
    if (!admin) return fail(503, "Training records are not available.");
    let row: ShiftRow | null;
    try { row = await loadShift(admin, id, user.id); }
    catch (e) { return e instanceof ShiftSchemaMissing ? fail(503, "Training records are not set up yet.") : fail(500, "Could not open the training."); }
    if (!row) return fail(404, "This training is not running.");
    plan = dbPlan(row);
    // A training started before the server ran the feed cannot be streamed: start a new one.
    if (!plan) return fail(409, "This training was started by an older version. Start a new training.");
    if (row.ended_at && !opts.allowEnded) return fail(GUEST_ENDED, "This training has ended.");
    if (!isBuiltInCompany(row.company_id)) {
      org = await orgCompanyFor(admin, user, row.company_id);
      if (!org) return fail(404, "Unknown company.");
    }
    ref = { kind: "db", admin, user, row };
    startedAt = Date.parse(row.started_at);
    ended = !!row.ended_at;
    if (row.ended_at) endCap = Math.max(0, Date.parse(row.ended_at) - startedAt);
  }
  const p = plan;
  const delta = (elapsed: number) => Date.now() - elapsed - SHIFT_T0;
  return {
    ref, plan: p, org, startedAt, ended,
    timeline: () => timelineOf(p, org),
    bound: claimed => Math.min(boundElapsed(claimed, startedAt), endCap),
    delta,
    rowDelta: (clock, elapsed) => {
      const now = Date.now();
      const epochs = parseClock(clock);
      const fallback = now - elapsed - SHIFT_T0;
      return row => {
        // The rows channel sent this row at some poll with elapsed >= its release and wall time <= now, after
        // the start: its offset lies in [start - T0, now - release - T0].
        const d = clockDelta(epochs, row.n) ?? fallback;
        return Math.max(startedAt - SHIFT_T0, Math.min(d, now - row.releaseAt - SHIFT_T0));
      };
    },
    pollDelta: (held, elapsed) => {
      const cur = delta(elapsed);
      const n = typeof held === "string" && /^-?\d{1,15}$/.test(held) ? Number(held) : typeof held === "number" ? held : NaN;
      // Network latency moves `cur` a little either way between polls: within the snap the held offset stays.
      return Number.isSafeInteger(n) && n >= startedAt - SHIFT_T0 && Math.abs(cur - n) <= CLOCK_SNAP_MS ? n : cur;
    },
  };
}

/**
 * CODE-107: a guest training's fingerprint for the EDR tab's token request: a one-way digest of its seed and
 * start, the same for every case of the training, telling nothing of its story or its token.
 */
export function trainingFingerprint(seed: string, startedAt: number): string {
  return createHash("sha256").update(`hts-edr-training:${seed}:${startedAt}`).digest("hex").slice(0, 20);
}

/** The guest token after a change (a deal, a credited report, the end), noted in the ledger (PRO-022). */
export const guestTokenOf = (g: GuestShift) => { ledgerNote(g); return encodeGuestToken(g); };

/** Read a JSON body as an object (an empty or malformed body is {}). */
export async function bodyOf(req: Request): Promise<Record<string, unknown>> {
  try { const b = await req.json(); return b && typeof b === "object" && !Array.isArray(b) ? b as Record<string, unknown> : {}; }
  catch { return {}; }
}

/** Has story k been caught (a passing report credited it)? */
export function storyCaught(h: ShiftHandle, k: number): boolean {
  return h.ref.kind === "db" ? !!h.ref.row.stories[k]?.caughtAt : h.ref.guest.deals[k]?.ce != null;
}

/**
 * CODE-005: the wall time (ms) the first attack row of story k reached the feed, from the offset the rows
 * channel sent it with (PRO-021 clock): streamed time and wall time are never mixed, so a pause between the
 * row and the report (the report form pauses the feed) does not move it. Null before the attack is on screen.
 */
export function injectedWallAt(h: ShiftHandle, tl: Timeline, k: number, clock: unknown, elapsed: number): number | null {
  let first: TimelineRow | null = null;
  for (const r of tl.rows) {
    if (r.story === k && r.attack && r.releaseAt <= elapsed && (!first || r.releaseAt < first.releaseAt)) first = r;
  }
  return first ? SHIFT_T0 + first.releaseAt + h.rowDelta(clock, elapsed)(first) : null;
}

/** Is the newest story's missed-attack debrief due (uncaught, and the grace after its last row passed)? */
export function debriefDue(h: ShiftHandle, elapsed: number): boolean {
  const tl = h.timeline();
  const k = tl.plan.stories.length - 1;
  const at = tl.marks[k]?.debriefAt;
  return k >= 0 && at != null && at <= elapsed && !storyCaught(h, k);
}
