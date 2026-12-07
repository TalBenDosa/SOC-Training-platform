/**
 * Tier-3 cases (Tal, 2026-12-04, research/team-reports/t3-case-scope-ux.md). A shift runs several attacks
 * at once, so Tier-3 works one named case at a time: each hand-off it takes (from Tier-2, or from Tier-1 when
 * there is no Tier-2) or a case it opens itself (from the feed or an IOC search) opens a case. All four
 * Tier-3 steps read the active case only, and each close-out is graded against that case's own attack.
 *
 * A case opens with a `t3.scope.entity` write that carries `case_open: true` (the case id is that event's
 * seq). Later Tier-3 writes carry `case_seq`. Older shifts have no case_open: they stay one implicit case,
 * and every function here then returns the events unchanged. Pure: no I/O.
 */
import type { Ev, RosterMember } from "./types";
import { asStr, hostKey } from "./format";
import { buildRegister, entityKey } from "./t3Case";
import { actionInbox } from "./actionInbox";
import { escalationStates, isOpenEscalation } from "./projections";

/** Who opened a case: Tier-3 itself (feed, IOC search) or a hand-off from another tier. */
export type CaseKind = "self" | "handoff";

export interface T3CaseInfo {
  seq: number;
  /** 1-based, in the order the cases were opened. */
  n: number;
  host: string;
  /** Where it came from, e.g. "Tier-2 hand-off from Dana". */
  from: string;
  summary: string;
  by: string | null;
  at: string | null;
  label: string;
  kind: CaseKind;
  /** Who handed it over (user id), when it came from another tier. */
  source: string | null;
  /** The hand-off this case was taken from: the log's event id and which request (Tier-1 escalation or Tier-2 hand-off). */
  handoff: { eventId: string; kind: "tier1" | "tier2" } | null;
  /** The severity written when the case opened (hand-off report or the live-feed case form); null on older cases. */
  severity: T3Severity | null;
}

/** The Tier-3 writes that belong to one case. */
export const T3_CASE_TYPES = new Set(["t3.scope.entity", "t3.scan", "t3.readiness", "forensic.report", "t3.closeout", "forensic.finding"]);
/** Events about one host: they belong to every case that holds the host. */
const HOST_TYPES = new Set(["edr.host_isolated", "edr.host_released", "containment.executed", "forensic.collected", "rtr.action", "isolation.requested", "isolation.approved", "isolation.denied"]);

const pl = (e: Ev) => (e.payload ?? {}) as Record<string, unknown>;
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : typeof v === "string" && v.trim() && Number.isFinite(Number(v)) ? Number(v) : null);
const hostOfEvent = (e: Ev) => { const p = pl(e); return asStr(p.host) || asStr(p.hostname) || asStr(p.entity); };

export function t3CasesOf(events: Ev[]): T3CaseInfo[] {
  const out: T3CaseInfo[] = [];
  // Older cases do not carry case_handoff: the take wrote the acknowledgement right before opening the case.
  const lastAck = new Map<string, { eventId: string; kind: "tier1" | "tier2"; seq: number }>();
  for (const e of events) {
    if (e.type === "escalation.acknowledged" || e.type === "elevation.acknowledged") {
      const eid = asStr(pl(e).event_id);
      if (eid && e.actor_id) lastAck.set(e.actor_id, { eventId: eid, kind: e.type === "elevation.acknowledged" ? "tier2" : "tier1", seq: e.seq });
      continue;
    }
    if (e.type !== "t3.scope.entity") continue;
    const p = pl(e);
    if (p.case_open !== true) continue;
    const host = asStr(p.entity).trim();
    const n = out.length + 1;
    const from = asStr(p.case_from).slice(0, 120);
    const kind = caseKindOf(p.case_kind, from);
    const ack = e.actor_id ? lastAck.get(e.actor_id) : undefined;
    const handoff = asStr(p.case_handoff)
      ? { eventId: asStr(p.case_handoff), kind: (p.case_handoff_kind === "tier2" ? "tier2" : "tier1") as "tier1" | "tier2" }
      : kind === "handoff" && ack && e.seq - ack.seq <= 3 ? { eventId: ack.eventId, kind: ack.kind } : null;
    out.push({ seq: e.seq, n, host, from, summary: asStr(p.case_summary).slice(0, 300), by: e.actor_id, at: e.occurred_at ?? null, label: host ? `Case ${n} · ${host}` : `Case ${n}`,
      kind, source: asStr(p.case_source) || null, handoff, severity: asStr(p.case_severity) ? severityOf(p.case_severity) : null });
  }
  return out;
}

/**
 * The request a hand-off case was taken from (the Tier-1 escalation or the Tier-2 hand-off), so the case list can
 * show who sent it, what they wrote, the evidence they left and the severity they set (Tal, 2026-12-07).
 */
export function caseHandoffRequest(events: Ev[], c: Pick<T3CaseInfo, "seq" | "handoff">): Ev | null {
  if (!c.handoff) return null;
  const type = c.handoff.kind === "tier2" ? "elevation.requested" : "escalation.requested";
  let found: Ev | null = null;
  for (const e of events) {
    if (e.seq >= c.seq) break;
    if (e.type === type && asStr(pl(e).event_id) === c.handoff.eventId) found = e;
  }
  return found;
}

/** case_kind when written (2026-12-05), else read from case_from: "Opened from ..." is Tier-3's own case. */
export function caseKindOf(kind: unknown, from: string): CaseKind {
  if (kind === "self" || kind === "handoff") return kind;
  return /^opened from\b/i.test(from.trim()) ? "self" : "handoff";
}

/** The case an event belongs to: its own seq when it opens one, its case_seq, else the case open at the time. */
export function caseSeqOf(e: Ev, cases: T3CaseInfo[]): number | null {
  if (!cases.length) return null;
  const p = pl(e);
  if (e.type === "t3.scope.entity" && p.case_open === true) return e.seq;
  const tagged = num(p.case_seq);
  if (tagged != null && cases.some(c => c.seq === tagged)) return tagged;
  let at: number | null = null;
  for (const c of cases) if (c.seq <= e.seq) at = c.seq;
  return at ?? cases[0].seq;
}

/** The hosts and accounts in a case: its root host, every entity Tier-3 added to it, and hosts of its findings. */
export function caseMembership(events: Ev[], caseSeq: number, cases = t3CasesOf(events)): { hosts: Set<string>; accounts: Set<string> } {
  const hosts = new Set<string>(), accounts = new Set<string>();
  const root = cases.find(c => c.seq === caseSeq);
  if (root?.host) hosts.add(entityKey(root.host, "host"));
  for (const e of events) {
    const p = pl(e);
    if (e.type === "t3.scope.entity" && caseSeqOf(e, cases) === caseSeq) {
      const entity = asStr(p.entity).trim();
      if (!entity) continue;
      if (p.entity_kind === "account") accounts.add(entityKey(entity, "account")); else hosts.add(entityKey(entity, "host"));
    } else if (e.type === "forensic.finding" && num(p.case_seq) === caseSeq) {
      const h = asStr(p.host).trim();
      if (h) hosts.add(entityKey(h, "host"));
    }
  }
  return { hosts, accounts };
}

/**
 * The shift as one case sees it: Tier-3 writes of that case only, and host events of its hosts only.
 * Everything else (feed, chat, other roles) passes through, so the existing Tier-3 functions
 * (register, readiness, next step, report draft, close-out) work on it unchanged.
 */
export function eventsForCase(events: Ev[], caseSeq: number | null): Ev[] {
  const cases = t3CasesOf(events);
  if (caseSeq == null || !cases.some(c => c.seq === caseSeq)) return events;
  const { hosts } = caseMembership(events, caseSeq, cases);
  const inCase = (h: string) => !!h && hosts.has(hostKey(h));
  return events.filter(e => {
    if (e.type === "forensic.finding") {
      const tag = num(pl(e).case_seq);
      return tag === caseSeq || inCase(asStr(pl(e).host)) || (tag == null && !asStr(pl(e).host) && caseSeqOf(e, cases) === caseSeq);
    }
    if (T3_CASE_TYPES.has(e.type)) return caseSeqOf(e, cases) === caseSeq;
    if (HOST_TYPES.has(e.type)) { const h = hostOfEvent(e); return !h || inCase(h); }
    return true;
  });
}

/** Host keys of a case, for grading its close-out against the right attack. */
export function caseHostKeys(events: Ev[], caseSeq: number): Set<string> {
  return caseMembership(events, caseSeq).hosts;
}

/** The case a close-out (or any Tier-3 event) belongs to, or null on a shift without cases. */
export function caseOfEvent(events: Ev[], e: Ev): number | null {
  return caseSeqOf(e, t3CasesOf(events));
}

/** A host already at the root of a case that has no close-out yet: open that case again instead of a new one. */
export function openCaseForHost(events: Ev[], host: string): T3CaseInfo | null {
  const cases = t3CasesOf(events);
  const closed = new Set(events.filter(e => e.type === "t3.closeout").map(e => caseSeqOf(e, cases)));
  return cases.find(c => hostKey(c.host) === hostKey(host) && !closed.has(c.seq)) ?? null;
}

/** The fields that open a case, added to the first t3.scope.entity write of a hand-off. */
export function caseOpenFields(from: string, summary = "", meta: { kind?: CaseKind; source?: string | null } = {}): Record<string, unknown> {
  const kind = meta.kind ?? caseKindOf(null, from);
  return { case_open: true, case_from: from.slice(0, 120), case_kind: kind, ...(meta.source ? { case_source: meta.source } : {}), ...(summary ? { case_summary: summary.slice(0, 300) } : {}) };
}

/**
 * Tag a Tier-3 write with its case before it is sent (page actR, Tier-3 seat only).
 * - A write that opens a case for a host already at the root of an open case joins that case instead.
 * - With no case yet, the first host Tier-3 adds opens one ("Opened from an IOC search").
 * - Any other case write carries the active case.
 */
export function tagT3Payload(type: string, payload: Record<string, unknown>, events: Ev[], active: number | null): { payload: Record<string, unknown>; switchTo: number | null } {
  if (!T3_CASE_TYPES.has(type)) return { payload, switchTo: null };
  if (type === "t3.scope.entity" && payload.case_open === true) {
    const existing = openCaseForHost(events, asStr(payload.entity));
    if (!existing) return { payload, switchTo: null };
    const rest = { ...payload };
    delete rest.case_open; delete rest.case_from; delete rest.case_summary; delete rest.case_kind; delete rest.case_source;
    return { payload: { ...rest, case_seq: existing.seq }, switchTo: existing.seq };
  }
  if (num(payload.case_seq) != null) return { payload, switchTo: null };
  const cases = t3CasesOf(events);
  if (!cases.length) {
    if (type === "t3.scope.entity" && payload.entity_kind !== "account" && asStr(payload.entity).trim() && payload.state !== "removed")
      return { payload: { ...payload, ...caseOpenFields("Opened from an IOC search", "", { kind: "self" }) }, switchTo: null };
    return { payload, switchTo: null };
  }
  const seq = active != null && cases.some(c => c.seq === active) ? active : cases[cases.length - 1].seq;
  return { payload: { ...payload, case_seq: seq }, switchTo: null };
}

/** A hand-off Tier-3 has not taken yet (spec: research/team-reports/t3-cases-overview-spec.md). */
export interface T3WaitingItem {
  kind: "tier2" | "tier1";
  /** The log it is about (event_id), and the request event. */
  eventId: string; seq: number;
  /** Who handed it over, and when. */
  by: string | null; at: string | null;
  host: string; text: string;
  /** The account on the log, used to open the case when the log names no host (a cloud or SaaS log). */
  account?: string;
  /** The open case this host is already in: taking the item adds to that case instead of opening one. */
  joins: number | null;
  /** The severity the sender set on the hand-off (Tier-1's report, carried by Tier-2): low, medium, high or critical. */
  severity: T3Severity;
}

export type T3Severity = "critical" | "high" | "medium" | "low";
const SEV_RANK: Record<T3Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
/** A hand-off's severity as one of the four levels; anything missing or unknown reads as medium (the report's default). */
export function severityOf(raw: unknown): T3Severity {
  const s = asStr(raw).trim().toLowerCase();
  return s === "critical" || s === "high" || s === "low" ? s : "medium";
}

/**
 * Everything waiting for this Tier-3, most severe first and, within a severity, oldest first (Tal, 2026-12-07:
 * "work from the most severe to the easiest"): Tier-2 hand-offs not taken (the same rule as
 * "Action required"), and, when the team has no Tier-2, Tier-1 escalations nobody acknowledged.
 */
export function waitingForT3(events: Ev[], me: { id: string; role: string }, roster: RosterMember[]): T3WaitingItem[] {
  if (me.role !== "t3") return [];
  const out: T3WaitingItem[] = [];
  const bySeq = new Map(events.map(e => [e.seq, e]));
  const joinOf = (host: string) => (host ? openCaseForHost(events, host)?.seq ?? null : null);
  for (const it of actionInbox(events, me, roster)) {
    if (it.kind !== "elevation" || it.taken) continue;
    const req = bySeq.get(it.seq);
    const host = it.host ?? "";
    out.push({ kind: "tier2", eventId: it.eventId ?? "", seq: it.seq, by: req?.actor_id ?? null, at: req?.occurred_at ?? null, host, text: it.text, joins: joinOf(host), severity: severityOf(req ? pl(req).severity : undefined) });
  }
  const hasT2 = roster.some(m => m.role === "t2" && m.status !== "left");
  if (!hasT2) {
    for (const st of escalationStates(events).values()) {
      if (st.rounds < 1 || !isOpenEscalation(st)) continue;
      const p = pl(st.request);
      const host = asStr(p.hostname) || asStr((p.snapshot as Record<string, unknown> | undefined)?.hostname);
      const text = asStr(p.summary) || asStr(p.reason) || asStr((p.snapshot as Record<string, unknown> | undefined)?.description) || "Tier-1 escalated an alert";
      const snap = (p.snapshot ?? {}) as Record<string, unknown>;
      const account = asStr(snap.user_email) || asStr((snap.user as Record<string, unknown> | undefined)?.email) || asStr(p.user_email);
      out.push({ kind: "tier1", eventId: st.eid, seq: st.request.seq, by: st.request.actor_id, at: st.request.occurred_at ?? null, host, text: text.slice(0, 300), joins: joinOf(host), severity: severityOf(p.severity), ...(account ? { account } : {}) });
    }
  }
  return out.sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || a.seq - b.seq);
}

/**
 * The hosts Tier-3's Evidence step lists when no case is active (Tal, 2026-12-06): only a host that was
 * handed to Tier-3 (a Tier-2 hand-off, or a Tier-1 escalation when the team has no Tier-2), or that a
 * Tier-3 put into an investigation itself. Hosts collected from by a Tier-3 stay, so evidence never vanishes.
 * Never every host in the shift: Tier-3 does not pick up work nobody gave it.
 */
export function t3EvidenceHosts(events: Ev[], me: { id: string; role: string }, roster: RosterMember[], feed: Ev[] = []): string[] {
  const out = new Map<string, string>();
  const add = (h: string) => { const k = hostKey(h); if (k && !out.has(k)) out.set(k, h); };
  for (const it of waitingForT3(events, me, roster)) add(it.host);
  // Hand-offs already taken stay listed: the host was given to Tier-3 either way.
  const hostOfEid = new Map(feed.map(f => [asStr((f.payload as { id?: unknown } | null)?.id), asStr((f.payload as { hostname?: unknown } | null)?.hostname)]));
  const hasT2 = roster.some(m => m.role === "t2" && m.status !== "left");
  for (const e of events) {
    const p = (e.payload ?? {}) as Record<string, unknown>;
    if (e.type === "elevation.requested") add(asStr(p.hostname) || hostOfEid.get(asStr(p.event_id)) || "");
    else if (e.type === "escalation.requested" && !hasT2) add(asStr(p.hostname) || asStr((p.snapshot as Record<string, unknown> | undefined)?.hostname) || hostOfEid.get(asStr(p.event_id)) || "");
  }
  for (const r of buildRegister(events)) if (r.kind === "host") add(r.entity);
  const t3s = new Set(roster.filter(m => m.role === "t3").map(m => m.user_id));
  for (const e of events) if (e.type === "forensic.collected" && e.actor_id && t3s.has(e.actor_id)) add(asStr((e.payload as { host?: unknown } | null)?.host));
  return [...out.values()].filter(h => !h.includes("@") && !/^\d+\.\d+\.\d+\.\d+$/.test(h));
}

/**
 * The writes that take a waiting item, in order: the acknowledgement, then the host into a case
 * (tagT3Payload joins an open case for the same host). The same writes "Take the case" in
 * Action required and the Tier-1 queue send, so every route to a hand-off records the same thing.
 */
export function takeWrites(item: T3WaitingItem, nameOf: (u: string | null) => string): { type: string; payload: Record<string, unknown> }[] {
  const writes: { type: string; payload: Record<string, unknown> }[] = [
    item.kind === "tier2"
      ? { type: "elevation.acknowledged", payload: { event_id: item.eventId } }
      : { type: "escalation.acknowledged", payload: { event_id: item.eventId } },
  ];
  // Taking always opens (or joins) a case (Tal, 2026-12-06: a hand-off on a log with no host vanished and
  // opened nothing). The case is on the host; with no host, on the log's account; with neither, a case with no host yet.
  const from = item.kind === "tier2" ? `Tier-2 hand-off from ${nameOf(item.by)}` : `Tier-1 escalation from ${nameOf(item.by)}`;
  const entity = item.host || item.account || "";
  const entity_kind = item.host || !item.account ? "host" : "account";
  const reason = item.kind === "tier2" ? "Hand-off from Tier-2" : "Escalation from Tier-1";
  writes.push({ type: "t3.scope.entity", payload: { entity, entity_kind, state: "suspected", reason, ...caseOpenFields(from, item.text, { kind: "handoff", source: item.by }),
    ...(item.eventId ? { case_handoff: item.eventId, case_handoff_kind: item.kind } : {}), case_severity: item.severity } });
  // The log's account goes into the case too (Tal, 2026-12-07: no adding by hand what the hand-off already names).
  if (item.host && item.account) writes.push({ type: "t3.scope.entity", payload: { entity: item.account, entity_kind: "account", state: "suspected", reason } });
  return writes;
}

/**
 * The Tier-1 escalations a Tier-3 took into this case (Tal, 2026-12-05: with no Tier-2 on the team, sending a
 * case's close-out also resolves them, as Tier-2's Resolve did). An escalation counts when it is still open in
 * its current round, a Tier-3 acknowledged it, and that Tier-3's next write for the escalation's host landed in
 * this case (the take writes the acknowledgement, then the host into a case). Returns event ids.
 */
export function tier1EscalationsOfCase(events: Ev[], caseSeq: number): string[] {
  const cases = t3CasesOf(events);
  if (!cases.some(c => c.seq === caseSeq)) return [];
  const out: string[] = [];
  for (const st of escalationStates(events).values()) {
    if (st.rounds < 1 || st.request.role !== "t1" || !st.acked || st.resolved || st.bounced) continue;
    const p = pl(st.request);
    const host = hostKey(asStr(p.hostname) || asStr((p.snapshot as Record<string, unknown> | undefined)?.hostname));
    if (!host) continue;
    const ack = events.find(e => e.type === "escalation.acknowledged" && e.role === "t3" && e.seq > st.request.seq && asStr(pl(e).event_id) === st.eid);
    if (!ack) continue;
    const write = events.find(e => e.type === "t3.scope.entity" && e.seq > ack.seq && e.actor_id === ack.actor_id && pl(e).entity_kind !== "account" && hostKey(asStr(pl(e).entity)) === host);
    if (write && caseSeqOf(write, cases) === caseSeq) out.push(st.eid);
  }
  return out;
}

/** Tier-2's case console is Tier-2's only (Tal, 2026-12-05): a Tier-3 takes every hand-off from "Your cases". */
export function showsT2Console(role: string | null | undefined): role is "t2" {
  return role === "t2";
}
