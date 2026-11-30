/**
 * GET /api/dashboard/shift/[id]/rows?after=<cursor>&elapsed=<ms>: the feed's one channel (Stage B2, SEC-001).
 *
 * Returns the rows of the training that are due by the browser's streamed elapsed time (bounded by the wall
 * clock since the start, so a browser can slow its feed but never get a row early), attack and noise alike,
 * every one through the same sanitizer (feedWire.ts): the same keys, an opaque id, no answer field. `cursor`
 * is where the next poll continues. `debrief` says an uncaught attack's Learning-Moment debrief may now be
 * fetched; `deals` is how many attacks the training has dealt (the browser keys its report drafts by it).
 * A guest sends its token in the x-shift-token header and uses the id "guest".
 *
 * PRO-021: `delta` is the offset the rows were moved to wall time by. The browser sends the one it holds
 * back as `d`, and it is kept while it is current (shiftAccess.ts pollDelta), so the offset changes only
 * across a pause; the browser keeps one epoch per change (shiftClock.ts) and sends that clock with every
 * after-the-fact request, which then shows each row at the time it was sent with.
 */
import { NextResponse } from "next/server";
import { debriefDue, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";
import { dueRows } from "@/lib/dashboard/shiftTimeline";
import { byKey, toWire } from "@/lib/dashboard/feedWire";

export const runtime = "nodejs";
export const maxDuration = 30;

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  if (h.ended) return NextResponse.json({ rows: [], cursor: 0, ended: true }, { headers: NO_STORE });
  const url = new URL(req.url);
  const elapsed = h.bound(url.searchParams.get("elapsed"));
  const after = Number(url.searchParams.get("after") ?? 0);
  const tl = h.timeline();
  const { rows, cursor } = dueRows(tl, Number.isFinite(after) ? after : 0, elapsed);
  const delta = h.pollDelta(url.searchParams.get("d"), elapsed);
  const wire = rows.map(r => toWire(r, h.plan.company, delta)).sort(byKey);
  return NextResponse.json({
    rows: wire, cursor, elapsed, delta, deals: h.plan.stories.length, debrief: debriefDue(h, elapsed),
  }, { headers: NO_STORE });
}
