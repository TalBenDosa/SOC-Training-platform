/**
 * The solo dashboard's live EDR case (Stage B2, SEC-004).
 *
 * GET /api/dashboard/shift/[id]/edr?elapsed=<ms>: the endpoint view of the incident on screen, built from its
 * rows already in the feed, WITHOUT its answer: no process verdicts or notes, no payload, no explanation, and
 * a title made of the host and its first detection, never the story's title. Null before an attack with
 * endpoint telemetry is in the feed. The page stashes this for the EDR tab; localStorage never holds an answer.
 *
 * POST /api/dashboard/shift/[id]/edr: { choice, elapsed, clock? } grades the decision (lib/edr/grade) on the server and
 * returns the case with its answer for the reveal.
 */
import { NextResponse } from "next/server";
import type { TelemetryEvent } from "@/lib/sim/types";
import type { EdrInvestigation } from "@/lib/edr/investigations";
import { buildInvestigationFromStory } from "@/lib/edr/fromLiveStory";
import { gradeEdrDecision } from "@/lib/edr/grade";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { bodyOf, clockOf, GUEST_ID, NO_STORE, openShift, trainingFingerprint, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import { openStoryIndex, releasedStoryRows } from "@/lib/dashboard/shiftRuntime";

export const runtime = "nodejs";
export const maxDuration = 30;

/**
 * The open incident's case at `elapsed`: full (with its answer) or as the browser may hold it. Each row keeps
 * the time the feed showed it at (PRO-021: the browser's clock, shiftClock.ts), so the endpoint timeline and
 * the SIEM rows agree to the second however long the feed was paused since.
 */
function liveCase(h: ShiftHandle, elapsed: number, withAnswer: boolean, clock: unknown): EdrInvestigation | null {
  const tl = h.timeline();
  const k = openStoryIndex(tl, elapsed);
  if (k < 0) return null;
  const deltaOf = h.rowDelta(clock, elapsed);
  const events: TelemetryEvent[] = releasedStoryRows(tl, k, elapsed).filter(r => r.placed).map(r => {
    const e = r.placed!;
    const at = Date.parse(e.ts ?? "");
    const moved = Number.isFinite(at) ? withRebasedTime(e, new Date(at + deltaOf(r)).toISOString()) : e;
    // Before the decision the case's timeline must not read the authored description, which states the conclusion.
    return withAnswer ? moved : { ...moved, description: undefined };
  });
  if (!events.length) return null;
  let inv: EdrInvestigation | null;
  try { inv = buildInvestigationFromStory({ ...tl.stories[k], events }); } catch { inv = null; }
  if (!inv) return null;
  const first = inv.detections[0];
  const title = `${inv.host.name}: ${first?.name ?? "endpoint activity"}`;
  const summary = `The endpoint view of ${inv.host.name}, from its telemetry already in your SOC Dashboard feed. Walk the process tree, decide what it is, and act.`;
  if (withAnswer) return { ...inv, title, summary };
  return {
    ...inv, title, summary,
    processes: inv.processes.map(p => ({ ...p, verdict: "benign" as const, note: undefined })),
    answer: { pid: -1, explanation: "" },
    decide: {
      shift: h.ref.kind === "db" ? h.ref.row.id : GUEST_ID, elapsed, ...(typeof clock === "string" && clock ? { clock } : {}),
      ...(h.ref.kind === "guest" ? { training: trainingFingerprint(h.ref.guest.s, h.ref.guest.t) } : {}),
    },
  };
}

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const elapsed = h.bound(new URL(req.url).searchParams.get("elapsed"));
  // CODE-013: the case carries no token (the page stores it for the EDR tab); a guest's EDR tab asks the
  // dashboard tab for the token it holds in memory (shiftTokenChannel.ts) when it grades the decision.
  const inv = liveCase(h, elapsed, false, clockOf(req));
  return NextResponse.json({ investigation: inv }, { headers: NO_STORE });
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const elapsed = h.bound(body.elapsed);
  const choice = typeof body.choice === "number" && Number.isInteger(body.choice) ? body.choice : NaN;
  if (!Number.isFinite(choice)) return NextResponse.json({ error: "choice is required." }, { status: 400, headers: NO_STORE });
  const inv = liveCase(h, elapsed, true, clockOf(req, body));
  if (!inv) return NextResponse.json({ error: "No endpoint case is open." }, { status: 404, headers: NO_STORE });
  const { correct, exact } = gradeEdrDecision(inv, choice);
  return NextResponse.json({ correct, exact, investigation: inv }, { headers: NO_STORE });
}
