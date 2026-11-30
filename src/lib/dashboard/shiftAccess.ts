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
import type { SupabaseClient } from "@supabase/supabase-js";
import type { OrgCompanyContent } from "@/lib/content/publicContent";
import { getAuthedUser, type AuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { loadShift, orgCompanyFor, ShiftSchemaMissing, type ShiftRow } from "./shiftStore";
import { dbPlan, guestPlan, timelineOf } from "./shiftRuntime";
import { HORIZON_MS, SHIFT_T0, type ShiftPlan, type Timeline } from "./shiftTimeline";
import { decodeGuestToken, encodeGuestToken, type GuestShift } from "./shiftToken";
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
}

const fail = (status: number, error: string) => NextResponse.json({ error }, { status, headers: NO_STORE });

/** Bound a browser-claimed elapsed time. */
export function boundElapsed(claimed: unknown, startedAt: number, now = Date.now()): number {
  const n = typeof claimed === "number" ? claimed : typeof claimed === "string" ? Number(claimed) : NaN;
  const c = Number.isFinite(n) ? n : 0;
  return Math.max(0, Math.min(c, now - startedAt, HORIZON_MS));
}

/** Open the training `id` for this request, or the response to send instead. */
export async function openShift(req: Request, id: string, token?: unknown): Promise<ShiftHandle | NextResponse> {
  let ref: DbShift | GuestShiftRef;
  let plan: ShiftPlan | null;
  let startedAt: number;
  let ended = false;
  let org: OrgCompanyContent | null = null;
  if (id === GUEST_ID) {
    const guest = decodeGuestToken(token ?? req.headers.get(TOKEN_HEADER));
    if (!guest) return fail(404, "This training is not running.");
    if (!isBuiltInCompany(guest.c)) return fail(404, "Unknown company.");
    ref = { kind: "guest", guest };
    plan = guestPlan(guest);
    startedAt = guest.t;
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
    if (!isBuiltInCompany(row.company_id)) {
      org = await orgCompanyFor(admin, user, row.company_id);
      if (!org) return fail(404, "Unknown company.");
    }
    ref = { kind: "db", admin, user, row };
    startedAt = Date.parse(row.started_at);
    ended = !!row.ended_at;
  }
  const p = plan;
  return {
    ref, plan: p, org, startedAt, ended,
    timeline: () => timelineOf(p, org),
    bound: claimed => boundElapsed(claimed, startedAt),
    delta: elapsed => Date.now() - elapsed - SHIFT_T0,
  };
}

/** The guest token after a change (a deal, a credited report). */
export const guestTokenOf = (g: GuestShift) => encodeGuestToken(g);

/** Read a JSON body as an object (an empty or malformed body is {}). */
export async function bodyOf(req: Request): Promise<Record<string, unknown>> {
  try { const b = await req.json(); return b && typeof b === "object" && !Array.isArray(b) ? b as Record<string, unknown> : {}; }
  catch { return {}; }
}

/** Has story k been caught (a passing report credited it)? */
export function storyCaught(h: ShiftHandle, k: number): boolean {
  return h.ref.kind === "db" ? !!h.ref.row.stories[k]?.caughtAt : h.ref.guest.deals[k]?.ce != null;
}

/** Is the newest story's missed-attack debrief due (uncaught, and the grace after its last row passed)? */
export function debriefDue(h: ShiftHandle, elapsed: number): boolean {
  const tl = h.timeline();
  const k = tl.plan.stories.length - 1;
  const at = tl.marks[k]?.debriefAt;
  return k >= 0 && at != null && at <= elapsed && !storyCaught(h, k);
}
