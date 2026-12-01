/**
 * GET /api/dashboard/shift/[id]/debrief?elapsed=<ms>: the Learning-Moment debrief of an attack that ran
 * uncaught (Stage B2). Served only once it is due (the attack's last row reached the feed and the grace
 * passed without a passing report), so what the attack was, its techniques and its tell never reach the
 * browser earlier. A signed-in learner's miss is recorded here, once (it no longer comes from the browser):
 * the write is conditional on the story's missedAt still being unset in the stored row, so overlapping
 * requests record one miss (CODE-009), under the organisation the training ran in (CODE-008). An ended
 * training is refused by openShift (410, CODE-011).
 */
import { NextResponse } from "next/server";
import { recordIncident } from "@/lib/progress/record";
import { saveStoriesIfUnset } from "@/lib/dashboard/shiftStore";
import { clockOf, debriefDue, injectedWallAt, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";
import { missedDebriefOf } from "@/lib/dashboard/shiftRuntime";

export const runtime = "nodejs";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const elapsed = h.bound(new URL(req.url).searchParams.get("elapsed"));
  if (!debriefDue(h, elapsed)) return NextResponse.json({ error: "No debrief is due." }, { status: 409, headers: NO_STORE });
  const tl = h.timeline();
  const k = tl.plan.stories.length - 1;
  const clock = clockOf(req);
  const debrief = missedDebriefOf(tl, k, elapsed, h.rowDelta(clock, elapsed));
  if (h.ref.kind === "db" && !h.ref.row.stories[k]?.missedAt) {
    const { admin, user, row } = h.ref;
    try {
      const st = row.stories[k];
      // CODE-007 (open, needs a migration): this still writes the whole array read at request start, so a
      // report credited between the read and this write can lose its caughtAt. Fix: a per-story jsonb_set RPC.
      const won = await saveStoriesIfUnset(admin, row.id, row.stories.map((s, i) => (i === k ? { ...s, missedAt: new Date().toISOString() } : s)), k, "missedAt");
      if (won) {
        await recordIncident(admin, {
          userId: user.id, orgId: row.org_id ?? user.orgId, outcome: "missed",
          incident: { shiftKey: row.id, incidentKey: `${row.id}:${k}`, storyId: st.storyId, injectedAt: injectedWallAt(h, tl, k, clock, elapsed) },
          company: row.company_id, title: debrief.title, mitre: debrief.techniques, missedTell: debrief.tell,
        });
      }
    } catch (e) { console.error("[dashboard/shift/debrief] record failed:", e instanceof Error ? e.message : e); }
  }
  return NextResponse.json({ debrief }, { headers: NO_STORE });
}
