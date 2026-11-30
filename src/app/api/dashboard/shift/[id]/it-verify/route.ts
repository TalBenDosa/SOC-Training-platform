/**
 * POST /api/dashboard/shift/[id]/it-verify: "Verify with IT" on a solo feed row (Stage B2, TOOL-003, INT-001).
 * Body: { rowId, elapsed, clock? } (or the clock in the x-shift-clock header). The row is named by its opaque id and must already be in the feed. The answer is
 * computed here from the row's full record and, for an attack row, its story step's verdict (never from an id
 * prefix the browser could read), so the IT answer always matches the ground truth and never rides on the row.
 */
import { NextResponse } from "next/server";
import { itVerifyAnswer } from "@/lib/sim/itVerify";
import { storyStepVerdict } from "@/lib/sim/storyTruth";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { bodyOf, clockOf, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";

export const runtime = "nodejs";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const elapsed = h.bound(body.elapsed);
  const rowId = typeof body.rowId === "string" ? body.rowId.slice(0, 64) : "";
  const row = h.timeline().rows.find(r => r.key === rowId && r.releaseAt <= elapsed);
  if (!row) return NextResponse.json({ error: "Unknown log." }, { status: 404, headers: NO_STORE });
  // The desk answers about the row the learner sees: at the time the feed showed it (PRO-021), not re-timed
  // by the pauses since, so the window IT names always holds the row.
  const at = Date.parse(row.event.ts ?? "");
  const ev = Number.isFinite(at) ? withRebasedTime(row.event, new Date(at + h.rowDelta(clockOf(req, body), elapsed)(row)).toISOString()) : row.event;
  const answer = row.story !== null ? itVerifyAnswer(ev, storyStepVerdict(row.event), { realistic: true }) : itVerifyAnswer(ev);
  if (!answer) return NextResponse.json({ error: "IT has nothing to verify on this log." }, { status: 404, headers: NO_STORE });
  return NextResponse.json(answer, { headers: NO_STORE });
}
