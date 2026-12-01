/**
 * POST /api/dashboard/shift/[id]/intel: a threat-intel lookup from the solo feed (Stage B2). Body:
 * { type: "hash" | "ip" | "domain", value, elapsed, clock? }.
 *
 * Answers only for a value that is in a row already in the feed, and returns the lookup as the analyst
 * reads it (lib/edr/intelReport): the multi-engine scan, the abuse record, network / WHOIS / certificate
 * facts and the relations read from the rows already released. No verdict, no role and no truth entry
 * leave the server (2026-12-01): the analyst interprets counts, labels and dates. The IOC truth of the
 * stories dealt so far decides the numbers, so an IOC reads the same on every row of its story.
 */
import { NextResponse } from "next/server";
import { normalizeIoc, type IocType } from "@/lib/edr/iocIntel";
import { intelReport, valueInRows } from "@/lib/edr/intelReport";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import type { TelemetryEvent } from "@/lib/sim/types";
import { bodyOf, clockOf, NO_STORE, openShift } from "@/lib/dashboard/shiftAccess";

export const runtime = "nodejs";

const TYPES: IocType[] = ["hash", "ip", "domain"];

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const type = TYPES.find(t => t === body.type);
  const value = typeof body.value === "string" ? body.value.slice(0, 512) : "";
  if (!type || !value || !normalizeIoc(type, value)) return NextResponse.json({ error: "type and value are required." }, { status: 400, headers: NO_STORE });
  const elapsed = h.bound(body.elapsed);
  const tl = h.timeline();
  const released = tl.rows.filter(r => r.releaseAt <= elapsed);
  const events: TelemetryEvent[] = released.map(r => r.event);
  // Only what the analyst can see: a value from no released row gets no answer.
  if (!valueInRows(type, value, events)) return NextResponse.json({ report: null }, { headers: NO_STORE });
  // The stories dealt so far (as the page's table held them): an IOC reads the same on every row of its story.
  const dealt = tl.stories.filter((_, k) => tl.plan.stories[k].dealAt <= elapsed);
  const truth = storyIocTruth(dealt.flatMap(s => s.events));
  // Relation dates in the frame the analyst sees the rows in (PRO-021).
  const deltaOf = h.rowDelta(clockOf(req, body), elapsed);
  const shiftByEvent = new Map<TelemetryEvent, number>(released.map(r => [r.event, deltaOf(r)]));
  // No event: the report reads the value against the released row that says most about what it is (PRO-101/102).
  const report = intelReport(type, value, { truth, related: events, shiftOf: e => shiftByEvent.get(e) ?? 0 });
  return NextResponse.json({ report }, { headers: NO_STORE });
}
