/**
 * GET /api/dashboard/shift/[id]/hint?elapsed=<ms>: the "Stuck?" panel's Tier 2 tactic and Tier 3 source
 * category for the incident on screen (Stage B2). Asked only when the learner reveals Tier 2; before an
 * attack is in the feed both are null and the panel shows its generic tiers.
 */
import { NextResponse } from "next/server";
import { NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";
import { openStoryIndex } from "@/lib/dashboard/shiftRuntime";
import { deriveCategory, deriveTactic } from "@/app/(app)/dashboard/hintTiers";

export const runtime = "nodejs";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const elapsed = h.bound(new URL(req.url).searchParams.get("elapsed"));
  const tl = h.timeline();
  const k = openStoryIndex(tl, elapsed);
  if (k < 0) return NextResponse.json({ tactic: null, category: null }, { headers: NO_STORE });
  const story = tl.stories[k];
  return NextResponse.json({ tactic: deriveTactic(story), category: deriveCategory(story) }, { headers: NO_STORE });
}
