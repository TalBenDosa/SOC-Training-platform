/**
 * The solo dashboard's EDR (Stage B2, SEC-004; one product with the feed, Tal 2026-12-01).
 *
 * GET /api/dashboard/shift/[id]/edr?elapsed=<ms>[&host=<name>][&tz=<IANA zone>]: the endpoint view of every host
 * that has endpoint rows in the feed so far, attack and noise alike (a real EDR covers the whole fleet), each
 * built from that host's feed rows exactly as the rows channel sent them (feedWire.ts: same values, same times),
 * WITHOUT any answer: no process verdicts or notes, no payload, no story, a title made of the host and its first
 * detection. `investigation` is the host the console opens on: `host` when asked (the row's "Open in EDR"),
 * else the host of the newest endpoint detection, else of the newest endpoint row; null before any endpoint row.
 * `tz` is the trainee's time zone, so the console prints the clock the feed prints. Each case says whether a call
 * was already made on its host (`decide.decided`). The page stashes this for the EDR tab; localStorage never
 * holds an answer.
 *
 * POST /api/dashboard/shift/[id]/edr: { choice, elapsed, host?, clock? } records the analyst's call on that host
 * (CODE-301): once per training and host (409 after), answered with { recorded: true } only (and a guest's new
 * token). Nothing says whether the call was right: every call is reviewed with the next credited incident report
 * and at the end of the training (edrDecisions.ts edrReviewOf).
 */
import { NextResponse } from "next/server";
import type { EdrInvestigation } from "@/lib/edr/investigations";
import { validClockZone, withClockZone } from "@/lib/edr/fromLiveStory";
import { buildHostCase, hostKey } from "@/lib/edr/hostView";
import { bodyOf, clockOf, GUEST_ID, guestTokenOf, NO_STORE, openShift, trainingFingerprint, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import { decidedOn, fleetAt, guestWith, storiesWith, type EdrDecision } from "@/lib/dashboard/edrDecisions";
import { saveStories } from "@/lib/dashboard/shiftStore";

export const runtime = "nodejs";
export const maxDuration = 30;

function decideOf(h: ShiftHandle, elapsed: number, clock: unknown, host: string, tz: string | undefined): NonNullable<EdrInvestigation["decide"]> {
  return {
    shift: h.ref.kind === "db" ? h.ref.row.id : GUEST_ID, elapsed, host,
    ...(typeof clock === "string" && clock ? { clock } : {}),
    ...(tz ? { tz } : {}),
    ...(decidedOn(h, host) ? { decided: true } : {}),
    ...(h.ref.kind === "guest" ? { training: trainingFingerprint(h.ref.guest.s, h.ref.guest.t) } : {}),
  };
}

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const url = new URL(req.url);
  const elapsed = h.bound(url.searchParams.get("elapsed"));
  const tz = validClockZone(url.searchParams.get("tz"));
  const clock = clockOf(req);
  // CODE-013: the case carries no token (the page stores it for the EDR tab); a guest's EDR tab asks the
  // dashboard tab for the token it holds in memory (shiftTokenChannel.ts) when it records a call.
  const fleet = fleetAt(h, elapsed, clock);
  const asked = url.searchParams.get("host");
  const focus = (asked && fleet.hosts.find(x => hostKey(x.name) === hostKey(asked))?.name) || fleet.focus;
  const investigations = withClockZone(tz, () => fleet.hosts
    .map(s => buildHostCase(fleet.wire, s.name))
    .filter((x): x is EdrInvestigation => !!x)
    .map(inv => ({ ...inv, decide: decideOf(h, elapsed, clock, inv.host.name, tz) })));
  const investigation = (focus && investigations.find(i => hostKey(i.host.name) === hostKey(focus))) || investigations[0] || null;
  return NextResponse.json({ investigation, investigations, hosts: fleet.hosts, focus: investigation?.host.name ?? null }, { headers: NO_STORE });
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const h = await openShift(req, id);
  if (h instanceof NextResponse) return h;
  const body = await bodyOf(req);
  const elapsed = h.bound(body.elapsed);
  const choice = typeof body.choice === "number" && Number.isInteger(body.choice) ? body.choice : NaN;
  if (!Number.isFinite(choice)) return NextResponse.json({ error: "choice is required." }, { status: 400, headers: NO_STORE });
  const clock = clockOf(req, body);
  const fleet = fleetAt(h, elapsed, clock);
  // An older page names no host: the host the console opened on (the newest endpoint detection's).
  const asked = typeof body.host === "string" && body.host && body.host.length <= 128 ? body.host : fleet.focus;
  const host = asked ? fleet.hosts.find(x => hostKey(x.name) === hostKey(asked))?.name ?? null : null;
  if (!host || !buildHostCase(fleet.wire, host)) return NextResponse.json({ error: "No endpoint case is open." }, { status: 404, headers: NO_STORE });
  if (decidedOn(h, host)) {
    return NextResponse.json({ error: "You already made the call on this host. It is reviewed with your incident report.", recorded: true }, { status: 409, headers: NO_STORE });
  }
  const d: EdrDecision = { host, choice, elapsed };
  if (h.ref.kind === "guest") {
    // The guest's token carries its calls (and the in-process ledger keeps them, best effort, PRO-022).
    return NextResponse.json({ recorded: true, token: guestTokenOf(guestWith(h.ref.guest, d)) }, { headers: NO_STORE });
  }
  try {
    if (!(await saveStories(h.ref.admin, h.ref.row.id, storiesWith(h.ref.row.stories, d)))) {
      return NextResponse.json({ error: "This training has ended." }, { status: 410, headers: NO_STORE });
    }
  } catch {
    return NextResponse.json({ error: "Could not record the call." }, { status: 500, headers: NO_STORE });
  }
  return NextResponse.json({ recorded: true }, { headers: NO_STORE });
}
