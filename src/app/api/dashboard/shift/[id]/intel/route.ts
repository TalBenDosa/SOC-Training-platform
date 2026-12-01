/**
 * POST /api/dashboard/shift/[id]/intel: a threat-intel lookup from the solo feed (Stage B2). Body:
 * { type: "hash" | "ip" | "domain", value, elapsed, clock? }.
 *
 * Answers only for a value that is in a row already in the feed, and returns the lookup as the analyst
 * reads it (lib/edr/intelReport): the multi-engine scan, the abuse record, network / WHOIS / certificate
 * facts and the relations read from the rows already released. No verdict, no role and no truth entry
 * leave the server: the analyst interprets counts, labels and dates.
 *
 * Every row is read as the browser holds it (CODE-106): the wire projection the rows channel sends, with its
 * native record and without the answer fields, in the analyst's own clock (CODE-101). Every date of the
 * lookup anchors to the day the value first reached the feed, so attack and noise values share one frame.
 * The story's own truth (server-side) decides the numbers and the role-driven labels (Tal, 2026-12-01).
 */
import { NextResponse } from "next/server";
import { normalizeIoc, type IocType } from "@/lib/edr/iocIntel";
import { firstSeenDay, intelReport, valueInRows } from "@/lib/edr/intelReport";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import type { TelemetryEvent } from "@/lib/sim/types";
import { toWire } from "@/lib/dashboard/feedWire";
import { bodyOf, clockOf, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";

export const runtime = "nodejs";

const TYPES: IocType[] = ["hash", "ip", "domain"];

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  // CODE-102: readable after the end while the rows are on screen (capped at the end by `bound`).
  const h = await openShift(req, id, undefined, { allowEnded: true });
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const type = TYPES.find(t => t === body.type);
  const value = typeof body.value === "string" ? body.value.slice(0, 512) : "";
  if (!type || !value || !normalizeIoc(type, value)) return NextResponse.json({ error: "type and value are required." }, { status: 400, headers: NO_STORE });
  const elapsed = h.bound(body.elapsed);
  const tl = h.timeline();
  const deltaOf = h.rowDelta(clockOf(req, body), elapsed);
  // What the browser holds: the wire rows already released, in its clock.
  const rows = tl.rows.filter(r => r.releaseAt <= elapsed).map(r => toWire(r, h.plan.company, deltaOf(r)) as unknown as TelemetryEvent);
  // Only what the analyst can see: a value from no released row gets no answer.
  if (!valueInRows(type, value, rows)) return NextResponse.json({ report: null }, { headers: NO_STORE });
  // The stories dealt so far: an IOC reads the same on every row of its story.
  const dealt = tl.stories.filter((_, k) => tl.plan.stories[k].dealAt <= elapsed);
  const truth = storyIocTruth(dealt.flatMap(s => s.events));
  const report = intelReport(type, value, { truth, related: rows, refDay: firstSeenDay(type, value, rows) });
  return NextResponse.json({ report }, { headers: NO_STORE });
}
