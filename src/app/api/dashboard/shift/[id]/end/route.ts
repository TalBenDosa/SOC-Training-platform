/**
 * POST /api/dashboard/shift/[id]/end: close a solo training, and return the facts of its end-of-training
 * report. Body: { elapsed, eventsOpenedCount?, durationMs? }. A guest's training is closed by an ended token
 * (PRO-022): the response carries it, and every other guest route refuses it.
 *
 * Every number that matters comes from the server's own record (Stage B2, SEC-012, GRADE-015): an attack
 * is presented once its first row reached the feed (the timeline's openAt by the browser's bounded elapsed
 * time), caught when a report against it passed here, its catch time is the elapsed time of that report
 * minus its openAt, an attack on screen and never caught is missed (its debrief joins the report; ENG-012: not one
 * that opened in the last five minutes of the training), and XP
 * follows the dashboard's rule per caught story plus the mission bonus. The browser adds only the rows it
 * opened, clamped. A signed-in training writes its dashboard_sessions row once (a repeat returns the row
 * already written); a guest's training is reported and written nowhere.
 */
import { NextResponse } from "next/server";
import { getAuthedUser } from "@/lib/auth/apiGuard";
import { getSupabaseAdminClient } from "@/lib/supabase/admin";
import { shiftTotals, type ShiftStory } from "@/lib/dashboard/soloShift";
import { loadShift, ShiftSchemaMissing } from "@/lib/dashboard/shiftStore";
import { edrReviewOf } from "@/lib/dashboard/edrDecisions";
import { bodyOf, clockOf, guestTokenOf, NO_STORE, openShift, storyCaught, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import { guestHistorySeal, missedDebriefOf } from "@/lib/dashboard/shiftRuntime";
import { storyCounts, trainingComplete } from "@/lib/dashboard/shiftTimeline";

export const runtime = "nodejs";

const clampInt = (v: unknown, max: number): number => {
  const n = typeof v === "number" && Number.isFinite(v) ? Math.round(v) : 0;
  return Math.min(Math.max(n, 0), max);
};

/** The end-of-training facts from the server's view of the shift. */
function factsOf(h: ShiftHandle, elapsed: number) {
  const tl = h.timeline();
  const delta = h.delta(elapsed);
  const n = tl.plan.stories.length;
  const presentedIdx: number[] = [], caughtIdx: number[] = [], catchMs: number[] = [];
  for (let k = 0; k < n; k++) {
    const caught = storyCaught(h, k);
    // ENG-012: an uncaught attack that opened in the last LATE_OPEN_GRACE_MS of the training is neither presented
    // nor missed (no analyst could have closed it in time); a caught one always counts.
    if (caught || storyCounts(tl, k, elapsed)) presentedIdx.push(k);
    if (caught) {
      caughtIdx.push(k);
      const ce = h.ref.kind === "db" ? h.ref.row.stories[k]?.caughtElapsed : h.ref.guest.deals[k]?.ce;
      const open = tl.marks[k]?.openAt;
      if (ce != null && open != null && ce >= open) catchMs.push(ce - open);
    }
  }
  const missed = presentedIdx.filter(k => !caughtIdx.includes(k)).map(k => {
    const d = missedDebriefOf(tl, k, elapsed, delta);
    return { title: d.title, techniques: d.techniques, tell: d.tell };
  });
  const stories: Pick<ShiftStory, "caughtAt" | "bestScore">[] = tl.plan.stories.map((_, k) => h.ref.kind === "db"
    ? { caughtAt: h.ref.row.stories[k]?.caughtAt ?? null, bestScore: h.ref.row.stories[k]?.bestScore ?? null }
    : { caughtAt: h.ref.guest.deals[k]?.ce != null ? "x" : null, bestScore: h.ref.guest.deals[k]?.b ?? null });
  // ENG-012: every dealt attack caught and no further attack could be dealt in time: secured, with full credit.
  const closedOut = h.ref.kind === "db" ? h.ref.row.stories.some(s => s.closedOut) : h.ref.guest.z === 1;
  const lastCatch = Math.max(-1, ...(h.ref.kind === "db" ? h.ref.row.stories.map(s => s.caughtElapsed ?? -1) : h.ref.guest.deals.map(x => x.ce ?? -1)));
  const complete = trainingComplete(caughtIdx.length, n, closedOut, lastCatch >= 0 ? lastCatch : null);
  const totals = shiftTotals(stories as ShiftStory[], 0, k => presentedIdx.includes(k), complete);
  return {
    presented: presentedIdx.length, caught: caughtIdx.length, missed, xp: totals.xp, detectRate: totals.detectRate,
    avgCatchMs: catchMs.length ? Math.round(catchMs.reduce((a, b) => a + b, 0) / catchMs.length) : null,
  };
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  // An ended guest training may ask again (its facts are repeated); every other route refuses it (PRO-022).
  const h = await openShift(req, id, undefined, { allowEnded: true });
  if (h instanceof NextResponse) {
    // A training started before B2 (no seeds kept): close it the B1 way so it is never left open.
    if (h.status === 409) return legacyEnd(req, id);
    return h.status === 401 ? NextResponse.json({ saved: false, guest: true }, { status: 401 }) : h;
  }
  const body = await bodyOf(req);
  // A guest training ended once stays ended where it ended.
  const endedAt = h.ref.kind === "guest" ? h.ref.guest.e : undefined;
  const elapsed = endedAt ?? h.bound(body.elapsed);
  // CODE-301: the end of the training reviews every EDR call made in it.
  const facts = { ...factsOf(h, elapsed), edrReview: edrReviewOf(h, clockOf(req, body)) };
  if (h.ref.kind === "guest") {
    // PRO-022: the training is closed: the token returned is marked ended (refused by every other guest route)
    // and noted in the in-process ledger (best effort), so the token the page held stops serving rows and
    // grading on this process too. `history` is the sealed anti-repeat history the page keeps instead of tokens.
    const g = endedAt != null ? h.ref.guest : { ...h.ref.guest, e: elapsed };
    return NextResponse.json({ saved: false, guest: true, facts, token: guestTokenOf(g), history: guestHistorySeal(g) }, { headers: NO_STORE });
  }

  const { admin, user, row } = h.ref;
  try {
    if (row.ended_at) return NextResponse.json({ saved: !!row.session_id, sessionId: row.session_id, facts }, { headers: NO_STORE });
    const now = Date.now();
    const opened = clampInt(body.eventsOpenedCount, 20_000);
    // Close first, so a repeated call never writes a second row.
    const { data: closed, error: closeErr } = await admin.from("dashboard_shifts")
      .update({ ended_at: new Date(now).toISOString() }).eq("id", row.id).is("ended_at", null).select("id");
    if (closeErr) throw new Error(closeErr.message);
    if (!closed?.length) return NextResponse.json({ saved: false, facts }, { headers: NO_STORE });
    // A training with nothing in it (closed before any attack and without a single row opened) is not a session.
    if (facts.presented === 0 && facts.caught === 0 && opened === 0) return NextResponse.json({ saved: false, empty: true, facts }, { headers: NO_STORE });
    if (!row.org_id) return NextResponse.json({ saved: false, facts }, { headers: NO_STORE });
    const { data: ins, error } = await admin.from("dashboard_sessions").insert({
      user_id: user.id, org_id: row.org_id,
      played_at: new Date(now).toISOString(),
      xp_earned: facts.xp,
      detect_rate: facts.detectRate,
      fn_count: facts.missed.length,
      avg_catch_ms: facts.avgCatchMs,
      attacks_caught_count: facts.caught,
      attacks_presented_count: facts.presented,
      events_opened_count: opened,
      duration_ms: Math.min(elapsed, now - h.startedAt),
    }).select("id").single();
    if (error) throw new Error(error.message);
    const sessionId = (ins as { id: string }).id;
    await admin.from("dashboard_shifts").update({ session_id: sessionId }).eq("id", row.id);
    return NextResponse.json({ saved: true, sessionId, facts }, { headers: NO_STORE });
  } catch (e) {
    if (e instanceof ShiftSchemaMissing) return NextResponse.json({ saved: false, facts }, { status: 503 });
    console.error("[dashboard/shift/end] failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ saved: false, facts }, { status: 500 });
  }
}

/** Close a B1 shift (dealt before the server ran the feed): its counts from the wall-clock opensAt, as B1 did. */
async function legacyEnd(req: Request, id: string) {
  const user = await getAuthedUser();
  if (!user) return NextResponse.json({ saved: false, guest: true }, { status: 401 });
  const admin = getSupabaseAdminClient();
  if (!admin) return NextResponse.json({ saved: false }, { status: 503 });
  const body = await bodyOf(req);
  try {
    const shift = await loadShift(admin, id, user.id);
    if (!shift) return NextResponse.json({ saved: false, error: "Unknown training." }, { status: 404 });
    if (shift.ended_at) return NextResponse.json({ saved: !!shift.session_id, sessionId: shift.session_id });
    const now = Date.now();
    const totals = shiftTotals(shift.stories, now);
    const sinceStart = now - Date.parse(shift.started_at);
    const opened = clampInt(body.eventsOpenedCount, 20_000);
    const fn = clampInt(body.fnCount, 10_000);
    const { data: closed, error: closeErr } = await admin.from("dashboard_shifts")
      .update({ ended_at: new Date(now).toISOString() }).eq("id", shift.id).is("ended_at", null).select("id");
    if (closeErr) throw new Error(closeErr.message);
    if (!closed?.length) return NextResponse.json({ saved: false });
    if (totals.presented === 0 && totals.caught === 0 && opened === 0 && fn === 0) return NextResponse.json({ saved: false, empty: true });
    if (!shift.org_id) return NextResponse.json({ saved: false });
    const { data: row, error } = await admin.from("dashboard_sessions").insert({
      user_id: user.id, org_id: shift.org_id, played_at: new Date(now).toISOString(),
      xp_earned: totals.xp, detect_rate: totals.detectRate, fn_count: fn, avg_catch_ms: null,
      attacks_caught_count: totals.caught, attacks_presented_count: totals.presented,
      events_opened_count: opened, duration_ms: Math.min(clampInt(body.durationMs, 6 * 3600 * 1000) || sinceStart, sinceStart),
    }).select("id").single();
    if (error) throw new Error(error.message);
    const sessionId = (row as { id: string }).id;
    await admin.from("dashboard_shifts").update({ session_id: sessionId }).eq("id", shift.id);
    return NextResponse.json({ saved: true, sessionId, ...totals });
  } catch (e) {
    if (e instanceof ShiftSchemaMissing) return NextResponse.json({ saved: false }, { status: 503 });
    console.error("[dashboard/shift/end] failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ saved: false }, { status: 500 });
  }
}
