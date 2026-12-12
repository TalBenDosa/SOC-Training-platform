/**
 * POST /api/dashboard/shift/[id]/next: deal the next attack of a running solo training (after a passing
 * report, or after the debrief of a missed attack). Body: { elapsed }.
 *
 * Stage B2: the response is { ok } (a guest also gets its new token and its sealed history): the story never leaves the server, and
 * its rows reach the browser through the rows channel when they are due, 2-3 minutes after the deal
 * (SEC-001). SEC-009: a deal is refused while the newest attack is neither caught nor past its debrief, so a
 * script cannot stack attacks; never more than MAX_STORIES_PER_SHIFT, never a story this shift already dealt, and
 * never an attack that would open after minute 22 of the training (ENG-012). Then the answer is { done, secured }:
 * the training has no more attacks, and when every dealt attack was caught it is complete and the company secured.
 */
import { NextResponse } from "next/server";
import { randomUUID } from "node:crypto";
import { buildBuiltInStory, dealOrgStory, isBuiltInCompany, MAX_STORIES_PER_SHIFT, pickBuiltInStoryId } from "@/lib/dashboard/soloShift";
import { recentStoryIds, saveStories, ShiftSchemaMissing } from "@/lib/dashboard/shiftStore";
import { dbPlan, guestHistorySeal, guestPlan, shiftStoryEntry, timelineOf } from "@/lib/dashboard/shiftRuntime";
import { LAST_OPEN_MS, type ShiftPlan } from "@/lib/dashboard/shiftTimeline";
import { bodyOf, debriefDue, guestTokenOf, NO_STORE, openShift, storyCaught, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import { secureCompany } from "@/lib/dashboard/secureCompany";

export const runtime = "nodejs";
export const maxDuration = 30;

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  if (h.ended) return NextResponse.json({ error: "This training is not running." }, { status: 404, headers: NO_STORE });
  const body = await bodyOf(req);
  const elapsed = h.bound(body.elapsed);
  const k = h.plan.stories.length - 1;
  if (h.plan.stories.length >= MAX_STORIES_PER_SHIFT) {
    return NextResponse.json({ error: "This training has no more attacks." }, { status: 409, headers: NO_STORE });
  }
  if (k >= 0 && !storyCaught(h, k) && !debriefDue(h, elapsed)) {
    return NextResponse.json({ error: "Finish the current incident first." }, { status: 409, headers: NO_STORE });
  }
  try {
    if (h.ref.kind === "guest") {
      const g = { ...h.ref.guest, deals: [...h.ref.guest.deals, { at: elapsed }] };
      if (!opensInTime(guestPlan(g), h.org)) {
        const z = { ...h.ref.guest, z: 1 as const };
        return NextResponse.json({ done: true, secured: allCaught(h), token: guestTokenOf(z) }, { headers: NO_STORE });
      }
      // `history`: the sealed anti-repeat history the page keeps in place of tokens (PRO-022).
      return NextResponse.json({ ok: true, token: guestTokenOf(g), history: guestHistorySeal(g) }, { headers: NO_STORE });
    }
    const { admin, user, row } = h.ref;
    const own = row.stories.map(s => s.storyId).reverse();
    const seed = randomUUID();
    let story;
    if (isBuiltInCompany(row.company_id)) {
      // ENG-002: this training's deals first (newest first), then every earlier deal; the 2nd attack counts the 1st,
      // and never repeats a story of this training while the pool holds another (VAR-A01).
      const recent = [...own, ...(await recentStoryIds(admin, user.id, { excludeShiftId: row.id }))];
      story = buildBuiltInStory(row.company_id, pickBuiltInStoryId(row.company_id, row.difficulty, recent, seed, own), seed);
    } else {
      if (!h.org) return NextResponse.json({ error: "Unknown company." }, { status: 404, headers: NO_STORE });
      story = dealOrgStory(h.org, seed);
    }
    // CODE-007 (open, needs a migration): appends to the array read at request start, so a report credited
    // meanwhile can lose its caughtAt. Fix: a per-story jsonb_set RPC.
    const stories = [...row.stories, shiftStoryEntry(story, seed, elapsed, Date.now())];
    const plan = dbPlan({ ...row, stories });
    if (plan && !opensInTime(plan, h.org)) {
      // No more attacks this training: noted on the newest story, so the end of the training reads it.
      const last = row.stories.length - 1;
      if (last >= 0 && !row.stories[last].closedOut) await saveStories(admin, row.id, row.stories.map((s, i) => (i === last ? { ...s, closedOut: true } : s)));
      let secured = allCaught(h);
      if (secured) {
        try { await secureCompany(admin, user, row.company_id, row.org_id ?? user.orgId); }
        catch (e) { secured = false; console.error("[dashboard/shift/next] secure company failed:", e instanceof Error ? e.message : e); }
      }
      return NextResponse.json({ done: true, secured }, { headers: NO_STORE });
    }
    if (!(await saveStories(admin, row.id, stories))) {
      return NextResponse.json({ error: "This training has ended." }, { status: 410, headers: NO_STORE });
    }
    return NextResponse.json({ ok: true }, { headers: NO_STORE });
  } catch (e) {
    if (e instanceof ShiftSchemaMissing) return NextResponse.json({ error: "Training records are not set up yet." }, { status: 503 });
    console.error("[dashboard/shift/next] failed:", e instanceof Error ? e.message : e);
    return NextResponse.json({ error: "Could not deal the next attack." }, { status: 500 });
  }
}

/**
 * ENG-012: the new attack's first row reaches the feed by minute 22 of the training (built with the deal: the
 * timeline is cached per plan, so the rows channel's next poll reuses this build).
 */
function opensInTime(plan: ShiftPlan, org: Parameters<typeof timelineOf>[1]): boolean {
  const k = plan.stories.length - 1;
  const at = timelineOf(plan, org).marks[k]?.openAt;
  return at != null && at <= LAST_OPEN_MS;
}
/** Every attack this training dealt was caught (at least one). */
const allCaught = (h: ShiftHandle): boolean => h.plan.stories.length > 0 && h.plan.stories.every((_, k) => storyCaught(h, k));
