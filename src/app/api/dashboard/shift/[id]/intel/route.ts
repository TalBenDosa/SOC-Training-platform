/**
 * POST /api/dashboard/shift/[id]/intel: a threat-intel lookup from the solo feed (Stage B2). Body:
 * { type: "hash" | "ip" | "domain", value, elapsed }. The page used to hold the IOC truth table of every story
 * of the shift; now it asks per lookup and receives the one entry for that value (or none), keyed by its
 * digest, which the Threat Intel drawer reads exactly as before.
 */
import { NextResponse } from "next/server";
import { iocDigest, type IocTruth, type IocType } from "@/lib/edr/iocIntel";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import { bodyOf, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";

export const runtime = "nodejs";

const TYPES: IocType[] = ["hash", "ip", "domain"];

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const type = TYPES.find(t => t === body.type);
  const value = typeof body.value === "string" ? body.value.slice(0, 512) : "";
  if (!type || !value) return NextResponse.json({ error: "type and value are required." }, { status: 400, headers: NO_STORE });
  const elapsed = h.bound(body.elapsed);
  const tl = h.timeline();
  // The stories dealt so far (as the page's table held them): an IOC reads the same on every row of its story.
  const dealt = tl.stories.filter((_, k) => tl.plan.stories[k].dealAt <= elapsed);
  const truth = storyIocTruth(dealt.flatMap(s => s.events));
  const digest = iocDigest(type, value);
  const entry = truth?.entries[digest];
  const out: IocTruth = { version: 1, entries: entry ? { [digest]: entry } : {} };
  return NextResponse.json({ truth: out }, { headers: NO_STORE });
}
