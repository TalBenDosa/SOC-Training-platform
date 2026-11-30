/**
 * GET /api/dashboard/shift/[id]/debrief?elapsed=<ms>: the Learning-Moment debrief of an attack that ran
 * uncaught (Stage B2). Served only once it is due (the attack's last row reached the feed and the grace
 * passed without a passing report), so what the attack was, its techniques and its tell never reach the
 * browser earlier. A signed-in learner's miss is recorded here, once (it no longer comes from the browser).
 */
import { NextResponse } from "next/server";
import { recordIncident } from "@/lib/progress/record";
import { saveStories } from "@/lib/dashboard/shiftStore";
import { clockOf, debriefDue, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";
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
  const debrief = missedDebriefOf(tl, k, elapsed, h.rowDelta(clockOf(req), elapsed));
  if (h.ref.kind === "db" && !h.ref.row.stories[k]?.missedAt) {
    const { admin, user, row } = h.ref;
    try {
      const st = row.stories[k];
      await saveStories(admin, row.id, row.stories.map((s, i) => (i === k ? { ...s, missedAt: new Date().toISOString() } : s)));
      await recordIncident(admin, {
        userId: user.id, orgId: user.orgId, outcome: "missed",
        incident: { shiftKey: row.id, incidentKey: `${row.id}:${k}`, storyId: st.storyId, injectedAt: tl.marks[k].openAt != null ? Date.now() - (elapsed - tl.marks[k].openAt!) : null },
        company: row.company_id, title: debrief.title, mitre: debrief.techniques, missedTell: debrief.tell,
      });
    } catch (e) { console.error("[dashboard/shift/debrief] record failed:", e instanceof Error ? e.message : e); }
  }
  return NextResponse.json({ debrief }, { headers: NO_STORE });
}
