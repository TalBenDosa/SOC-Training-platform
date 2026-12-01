/**
 * The solo dashboard's EDR (Stage B2, SEC-004; one product with the feed, Tal 2026-12-01).
 *
 * GET /api/dashboard/shift/[id]/edr?elapsed=<ms>[&host=<name>][&tz=<IANA zone>]: the endpoint view of every host
 * that has endpoint rows in the feed so far, attack and noise alike (a real EDR covers the whole fleet), each
 * built from that host's feed rows exactly as the rows channel sent them (feedWire.ts: same values, same times),
 * WITHOUT any answer: no process verdicts or notes, no payload, no story, a title made of the host and its first
 * detection. `investigation` is the host the console opens on: `host` when asked (the row's "Open in EDR"),
 * else the host of the newest endpoint detection, else of the newest endpoint row; null before any endpoint row.
 * `tz` is the trainee's time zone, so the console prints the clock the feed prints. The page stashes this for
 * the EDR tab; localStorage never holds an answer.
 *
 * POST /api/dashboard/shift/[id]/edr: { choice, elapsed, host?, clock?, tz? } grades the decision on that host on
 * the server (lib/edr/grade) and returns its case with the answer for the reveal: a host an attack ran on is
 * graded against that attack; any other host is benign (resolving it is the right call).
 */
import { NextResponse } from "next/server";
import type { TelemetryEvent } from "@/lib/sim/types";
import type { EdrInvestigation } from "@/lib/edr/investigations";
import { buildInvestigationFromStory, validClockZone, withClockZone } from "@/lib/edr/fromLiveStory";
import { gradeEdrDecision } from "@/lib/edr/grade";
import { buildHostCase, endpointHosts, focusHost, hostKey, isEndpointRow, type EdrHostSummary } from "@/lib/edr/hostView";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { toWire } from "@/lib/dashboard/feedWire";
import type { WireRow } from "@/app/(app)/dashboard/wireRow";
import { bodyOf, clockOf, GUEST_ID, NO_STORE, openShift, trainingFingerprint, type ShiftHandle } from "@/lib/dashboard/shiftAccess";
import type { TimelineRow } from "@/lib/dashboard/shiftTimeline";

export const runtime = "nodejs";
export const maxDuration = 30;

/** At most this many hosts are built per request (the newest first): a shift's fleet is far smaller. */
const MAX_HOSTS = 40;

interface Fleet { rows: TimelineRow[]; wire: WireRow[]; hosts: EdrHostSummary[]; focus: string | null }

/**
 * The feed as the trainee has it at `elapsed`, for the hosts with endpoint rows: every released row that names
 * such a host, through the feed's own sanitizer with the offset the rows channel sent it at (PRO-021).
 */
function fleetAt(h: ShiftHandle, elapsed: number, clock: unknown): Fleet {
  const tl = h.timeline();
  const released = tl.rows.filter(r => r.releaseAt <= elapsed);
  const endpoint = new Set(released.filter(r => isEndpointRow(r.event)).map(r => hostKey(r.event.hostname)));
  const rows = released.filter(r => endpoint.has(hostKey(r.event.hostname)));
  const deltaOf = h.rowDelta(clock, elapsed);
  const wire = rows.map(r => toWire(r, h.plan.company, deltaOf(r)));
  return { rows, wire, hosts: endpointHosts(wire).slice(0, MAX_HOSTS), focus: focusHost(wire) };
}

function decideOf(h: ShiftHandle, elapsed: number, clock: unknown, host: string, tz: string | undefined): NonNullable<EdrInvestigation["decide"]> {
  return {
    shift: h.ref.kind === "db" ? h.ref.row.id : GUEST_ID, elapsed, host,
    ...(typeof clock === "string" && clock ? { clock } : {}),
    ...(tz ? { tz } : {}),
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
  // dashboard tab for the token it holds in memory (shiftTokenChannel.ts) when it grades the decision.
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

/** The benign reveal of a host no attack ran on. */
const BENIGN_EXPLANATION = "Nothing on this host is a payload. Its activity is the host's ordinary work: correlate it with the change records, the account's normal behaviour and the other sources, and resolve it as benign rather than containing the host.";

/**
 * The graded case of `host`: the processes the trainee saw (built from the feed's rows), with the verdicts, notes
 * and payload of the attack that ran on it (the newest story with attack rows on the host), or benign.
 */
function revealedHostCase(h: ShiftHandle, elapsed: number, clock: unknown, host: string): EdrInvestigation | null {
  const fleet = fleetAt(h, elapsed, clock);
  const seen = buildHostCase(fleet.wire, host);
  if (!seen) return null;
  const k = hostKey(host);
  const onHost = fleet.rows.filter(r => hostKey(r.event.hostname) === k);
  const attackStories = [...new Set(onHost.filter(r => r.story !== null && r.attack && !r.mirror).map(r => r.story as number))];
  const story = attackStories.length ? Math.max(...attackStories) : null;
  const benign = { ...seen, answer: { pid: -1, explanation: BENIGN_EXPLANATION } };
  if (story === null) return benign;
  const deltaOf = h.rowDelta(clock, elapsed);
  const truthEvents: TelemetryEvent[] = onHost.map(r => {
    const at = Date.parse(r.event.ts ?? "");
    return Number.isFinite(at) ? withRebasedTime(r.event, new Date(at + deltaOf(r)).toISOString()) : r.event;
  });
  let truth: EdrInvestigation | null;
  try { truth = buildInvestigationFromStory({ ...h.timeline().stories[story], events: truthEvents }); } catch { truth = null; }
  if (!truth) return benign;
  const byPid = new Map(truth.processes.map(p => [p.pid, p]));
  return {
    ...seen,
    processes: seen.processes.map(p => {
      const t = byPid.get(p.pid);
      return t ? { ...p, verdict: t.verdict, note: t.note } : p;
    }),
    ...(truth.iocTruth ? { iocTruth: truth.iocTruth } : {}),
    answer: truth.answer,
  };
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
  const tz = validClockZone(body.tz);
  // An older page names no host: the host the console opened on (the newest endpoint detection's).
  const host = typeof body.host === "string" && body.host && body.host.length <= 128 ? body.host : fleetAt(h, elapsed, clock).focus;
  const inv = host ? withClockZone(tz, () => revealedHostCase(h, elapsed, clock, host)) : null;
  if (!inv) return NextResponse.json({ error: "No endpoint case is open." }, { status: 404, headers: NO_STORE });
  const { correct, exact } = gradeEdrDecision(inv, choice);
  return NextResponse.json({ correct, exact, investigation: inv }, { headers: NO_STORE });
}
