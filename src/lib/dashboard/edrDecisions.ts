import "server-only";
/**
 * CODE-301: the solo EDR's calls are commitments, not probes. A call on a host (isolate, flag a process, resolve
 * as benign) is recorded once per training and host on the server (the recorded shift's stories, or the guest
 * token and the in-process ledger) and answered only with "recorded": no right or wrong, no verdicts, no payload.
 * Every call made so far is reviewed with the next credited incident report and at the end of the training,
 * graded then against what the host showed when the call was made.
 */
import type { TelemetryEvent } from "@/lib/sim/types";
import type { EdrInvestigation } from "@/lib/edr/investigations";
import { buildInvestigationFromStory, withClockZone } from "@/lib/edr/fromLiveStory";
import { CONTAIN_CHOICE, gradeEdrDecision } from "@/lib/edr/grade";
import { buildHostCase, endpointHosts, focusHost, hostKey, isEndpointRow, type EdrHostSummary } from "@/lib/edr/hostView";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import type { WireRow } from "@/app/(app)/dashboard/wireRow";
import { toWire } from "./feedWire";
import type { ShiftHandle } from "./shiftAccess";
import type { TimelineRow } from "./shiftTimeline";
import type { ShiftStory } from "./soloShift";
import type { GuestShift } from "./shiftToken";
import type { EdrReviewItem } from "@/lib/edr/edrReview";

/** At most this many hosts are built per request (the newest first): a shift's fleet is far smaller. */
const MAX_HOSTS = 40;

export interface Fleet { rows: TimelineRow[]; wire: WireRow[]; hosts: EdrHostSummary[]; focus: string | null }

/**
 * The feed as the trainee has it at `elapsed`, for the hosts with endpoint rows: every released row that names
 * such a host, through the feed's own sanitizer with the offset the rows channel sent it at (PRO-021).
 */
export function fleetAt(h: ShiftHandle, elapsed: number, clock: unknown): Fleet {
  const tl = h.timeline();
  const released = tl.rows.filter(r => r.releaseAt <= elapsed);
  const endpoint = new Set(released.filter(r => isEndpointRow(r.event)).map(r => hostKey(r.event.hostname)));
  const rows = released.filter(r => endpoint.has(hostKey(r.event.hostname)));
  const deltaOf = h.rowDelta(clock, elapsed);
  const wire = rows.map(r => toWire(r, h.plan.company, deltaOf(r)));
  return { rows, wire, hosts: endpointHosts(wire).slice(0, MAX_HOSTS), focus: focusHost(wire) };
}

/** The benign reveal of a host no attack ran on. */
const BENIGN_EXPLANATION = "Nothing on this host is a payload. Its activity is the host's ordinary work: correlate it with the change records, the account's normal behaviour and the other sources, and resolve it as benign rather than containing the host.";

/**
 * The graded case of `host` at `elapsed`: the processes the trainee saw (built from the feed's rows), with the
 * verdicts, notes and payload of the attack that ran on it (the newest story with attack rows on the host), or
 * benign. Server only: it is sent only in a review, after the call and after a credited report or the end.
 */
export function revealedHostCase(h: ShiftHandle, elapsed: number, clock: unknown, host: string): EdrInvestigation | null {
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

export interface EdrDecision { host: string; choice: number; elapsed: number }

/** Every call recorded for this training, oldest first. */
export function decisionsOf(h: ShiftHandle): EdrDecision[] {
  if (h.ref.kind === "db") return h.ref.row.stories.flatMap(s => s.edr ?? []);
  return h.ref.guest.deals.flatMap(d => (d.x ?? []).map(([host, choice, elapsed]) => ({ host, choice, elapsed })));
}

/** Has a call been made on `host` in this training? */
export const decidedOn = (h: ShiftHandle, host: string) => decisionsOf(h).some(d => hostKey(d.host) === hostKey(host));

/** The recorded shift's stories with the call added to the newest story. */
export function storiesWith(stories: ShiftStory[], d: EdrDecision): ShiftStory[] {
  return stories.map((s, i) => (i === stories.length - 1 ? { ...s, edr: [...(s.edr ?? []), d] } : s));
}

/** The guest training with the call added to the newest deal. */
export function guestWith(g: GuestShift, d: EdrDecision): GuestShift {
  return { ...g, deals: g.deals.map((x, i) => (i === g.deals.length - 1 ? { ...x, x: [...(x.x ?? []), [d.host, d.choice, d.elapsed] as [string, number, number]] } : x)) };
}

export type { EdrReviewItem };

/** The review of every call made so far (after a credited report, or at the end of the training). */
export function edrReviewOf(h: ShiftHandle, clock: unknown, tz?: string): EdrReviewItem[] {
  const out: EdrReviewItem[] = [];
  for (const d of decisionsOf(h)) {
    const inv = withClockZone(tz, () => revealedHostCase(h, d.elapsed, clock, d.host));
    if (!inv) continue;
    const { correct, exact } = gradeEdrDecision(inv, d.choice);
    const picked = inv.processes.find(p => p.pid === d.choice);
    const payload = inv.answer.pid >= 0 ? inv.processes.find(p => p.pid === inv.answer.pid) : undefined;
    out.push({
      host: inv.host.name,
      call: d.choice === CONTAIN_CHOICE ? "Isolated the host" : d.choice === -1 ? "Resolved as benign" : `Flagged ${picked?.name ?? "a process"} (pid ${d.choice})`,
      correct, exact,
      payload: payload ? { pid: payload.pid, name: payload.name } : null,
      explanation: inv.answer.explanation,
    });
  }
  return out;
}
