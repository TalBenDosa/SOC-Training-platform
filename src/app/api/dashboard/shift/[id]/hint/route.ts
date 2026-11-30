/**
 * GET /api/dashboard/shift/[id]/hint?elapsed=<ms>: the "Stuck?" panel's Tier 2 tactic and Tier 3 source
 * category for the training's current incident (Stage B2). Asked only when the learner reveals Tier 2.
 *
 * PRO-023: the answer depends only on the attack DEALT, never on whether its rows have reached the feed:
 * the tiers name the newest dealt story's tactic and source category from the moment it is dealt, with the
 * same shape and the same work at all times, so asking cannot tell "no attack yet" from "attack on screen".
 * Null only for a training with nothing dealt (none today: every training deals its first attack at start).
 */
import { NextResponse } from "next/server";
import { NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";
import { deriveCategory, deriveTactic } from "@/app/(app)/dashboard/hintTiers";

export const runtime = "nodejs";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const tl = h.timeline();
  const k = tl.plan.stories.length - 1;
  if (k < 0) return NextResponse.json({ tactic: null, category: null }, { headers: NO_STORE });
  const story = tl.stories[k];
  return NextResponse.json({ tactic: deriveTactic(story), category: deriveCategory(story) }, { headers: NO_STORE });
}
