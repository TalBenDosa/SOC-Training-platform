/**
 * Tier-3 case work (team training): the scope register, sweeps, the containment-readiness
 * verdict, and the "phase / next step" the Tier-3 status bar shows.
 *
 * PURE and client-safe: everything is derived from the session events the player can see.
 * The register is shared by every Tier-3 in the session (one technical truth per shift).
 * Spec: research/t3-manager/T3-INTERFACE-SPEC.md (stages A and B).
 *
 * Events (migration 0112, Tier-3 only, running):
 *   t3.scan          { indicator, kind, hosts: [{host, count, first_ms, last_ms}], rows }
 *   t3.scope.entity  { entity, entity_kind: "host"|"account", state, confidence?, reason?, cites?: number[] }
 *   t3.readiness     { verdict: "ready"|"not_ready"|"unknown", blockers: string[], reason }
 * A Tier-3 host_status finding (forensic.finding) also moves a host: compromised => confirmed,
 * not_compromised => cleared, undetermined => cannot_check. For hosts this is the only way the
 * screen changes a status (one place, always backed by a finding); accounts keep the register edit.
 */
import type { Ev } from "./types";
import { asStr, hostKey } from "./format";

export type EntityKind = "host" | "account";
export type EntityState = "suspected" | "confirmed" | "cleared" | "cannot_check";
export type Confidence = "low" | "moderate" | "high";
export type IndicatorKind = "ip" | "hash" | "domain" | "process" | "account" | "text";
export type Verdict = "ready" | "not_ready" | "unknown";

export const STATE_LABEL: Record<EntityState, string> = {
  suspected: "Suspected", confirmed: "Compromised", cleared: "Clean", cannot_check: "Can't check",
};

export interface RegisterEntry {
  key: string;              // hostKey / lowercased account
  entity: string;           // as first written
  kind: EntityKind;
  state: EntityState;
  confidence: Confidence | null;
  reason: string;
  /** Seqs of the scans and findings that back the current state. */
  cites: number[];
  by: string | null;
  seq: number;              // last change
  atMs: number | null;
  /** Where the latest state came from. */
  source: "register" | "finding";
}

export interface ScanHit { host: string; count: number; first_ms: number | null; last_ms: number | null }
export interface ScanRecord { seq: number; by: string | null; atMs: number | null; indicator: string; kind: IndicatorKind; hosts: ScanHit[]; rows: number }

const msOf = (e: Ev) => (e.occurred_at ? Date.parse(e.occurred_at) : NaN);
const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : typeof v === "string" && /^\d+$/.test(v) ? Number(v) : null);
const isState = (v: unknown): v is EntityState => v === "suspected" || v === "confirmed" || v === "cleared" || v === "cannot_check";
const isConf = (v: unknown): v is Confidence => v === "low" || v === "moderate" || v === "high";
export const entityKey = (entity: string, kind: EntityKind) => (kind === "host" ? hostKey(entity) : entity.trim().toLowerCase());

// ── indicators and sweeps ───────────────────────────────────────────────────

/** Recognise what an indicator is, so the sweep and the report can name it. */
export function indicatorKind(raw: string): IndicatorKind {
  const s = raw.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) || /^[0-9a-f:]{6,}$/i.test(s) && s.includes(":")) return "ip";
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(s)) return "hash";
  if (/\.(exe|dll|ps1|bat|cmd|vbs|js|hta|scr|msi|lnk)$/i.test(s)) return "process";
  if (/@/.test(s) || /\\/.test(s)) return "account";
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(s)) return "domain";
  return "text";
}

/**
 * Sweep the feed the team can see for one indicator: every host whose logs mention it, with how
 * often and when. Matching is a case-insensitive substring over the log's public fields, the
 * same text an analyst would search in the SIEM. At least 3 characters.
 */
export function sweepFeed(feed: Ev[], indicator: string): { hosts: ScanHit[]; rows: number } {
  const q = indicator.trim().toLowerCase();
  if (q.length < 3) return { hosts: [], rows: 0 };
  const byHost = new Map<string, ScanHit>();
  let rows = 0;
  for (const fe of feed) {
    const p = (fe.payload ?? {}) as Record<string, unknown>;
    let text: string;
    try { text = JSON.stringify(p).toLowerCase(); } catch { continue; }
    if (!text.includes(q)) continue;
    rows++;
    const host = asStr(p.hostname).trim();
    if (!host) continue;
    const k = hostKey(host);
    const t = msOf(fe);
    const cur = byHost.get(k) ?? { host, count: 0, first_ms: null, last_ms: null };
    cur.count++;
    if (Number.isFinite(t)) {
      cur.first_ms = cur.first_ms == null ? t : Math.min(cur.first_ms, t);
      cur.last_ms = cur.last_ms == null ? t : Math.max(cur.last_ms, t);
    }
    byHost.set(k, cur);
  }
  return { hosts: [...byHost.values()].sort((a, b) => b.count - a.count || a.host.localeCompare(b.host)), rows };
}

export function scansOf(events: Ev[]): ScanRecord[] {
  return events.filter(e => e.type === "t3.scan").map(e => {
    const p = (e.payload ?? {}) as Record<string, unknown>;
    const hosts = (Array.isArray(p.hosts) ? p.hosts : []).map(h => {
      const o = (h ?? {}) as Record<string, unknown>;
      return { host: asStr(o.host), count: num(o.count) ?? 0, first_ms: num(o.first_ms), last_ms: num(o.last_ms) };
    }).filter(h => h.host);
    const ind = asStr(p.indicator);
    return { seq: e.seq, by: e.actor_id, atMs: Number.isFinite(msOf(e)) ? msOf(e) : null, indicator: ind, kind: (asStr(p.kind) || indicatorKind(ind)) as IndicatorKind, hosts, rows: num(p.rows) ?? 0 };
  });
}

// ── the register ────────────────────────────────────────────────────────────

/** The shared scope register: the latest state of every host and account, in first-seen order. */
export function buildRegister(events: Ev[]): RegisterEntry[] {
  const out = new Map<string, RegisterEntry>();
  for (const e of events) {
    const p = (e.payload ?? {}) as Record<string, unknown>;
    const at = Number.isFinite(msOf(e)) ? msOf(e) : null;
    if (e.type === "t3.scope.entity") {
      const entity = asStr(p.entity).trim();
      const kind: EntityKind = p.entity_kind === "account" ? "account" : "host";
      if (!entity) continue;
      const key = entityKey(entity, kind);
      if (p.state === "removed") { out.delete(key); continue; }
      if (!isState(p.state)) continue;
      const prev = out.get(key);
      // Taking a case, opening one from the feed or a new IOC hit only ever ADD a host as suspected:
      // they never send back a host that already has a status (2026-12-04 review). A new finding moves it.
      if (p.state === "suspected" && prev && prev.state !== "suspected") continue;
      const cites = (Array.isArray(p.cites) ? p.cites : []).map(num).filter((x): x is number => x != null);
      out.set(key, {
        key, entity: prev?.entity ?? entity, kind, state: p.state,
        confidence: isConf(p.confidence) ? p.confidence : null, reason: asStr(p.reason).slice(0, 400),
        cites, by: e.actor_id, seq: e.seq, atMs: at, source: "register",
      });
    } else if (e.type === "forensic.finding" && p.kind === "host_status") {
      const host = asStr(p.host).trim();
      if (!host) continue;
      const state: EntityState | null = p.status === "compromised" ? "confirmed" : p.status === "not_compromised" ? "cleared" : p.status === "undetermined" ? "cannot_check" : null;
      if (!state) continue;
      const key = entityKey(host, "host");
      const prev = out.get(key);
      out.set(key, {
        key, entity: prev?.entity ?? host, kind: "host", state,
        confidence: isConf(p.confidence) ? p.confidence : null, reason: asStr(p.summary).slice(0, 400),
        cites: [e.seq], by: e.actor_id, seq: e.seq, atMs: at, source: "finding",
      });
    }
  }
  return [...out.values()];
}

/** Why a state change cannot be saved yet (empty = allowed). Confirming and clearing need evidence. */
export function stateChangeProblem(next: EntityState, cites: number[], reason: string): string | null {
  const r = reason.trim();
  if (next === "confirmed" && !cites.length) return "Marking it compromised needs proof: tick a finding, or an IOC search that found it on this host.";
  if (next === "cleared" && !cites.length && r.length < 10) return "Marking it clean needs proof: tick a finding, or say why in at least 10 characters (e.g. the change ticket).";
  if (next === "cannot_check" && r.length < 5) return "Say why it can't be checked (e.g. no EDR on this host).";
  return null;
}

// ── readiness, phase, next step ─────────────────────────────────────────────

export interface Blocker { id: string; text: string; severity: "block" | "warn"; entity?: string }

/**
 * What stands between the team and a safe containment, derived from the register:
 * suspected entities, hosts in scope with no memory capture, no sweep at all yet,
 * and (as a warning) hosts nobody can check.
 */
export function readinessBlockers(events: Ev[], register = buildRegister(events), scans = scansOf(events), edrHosts?: Set<string>): Blocker[] {
  const out: Blocker[] = [];
  // Memory is the evidence to keep before a kill. A host with no EDR or Sysmon telemetry cannot give a
  // memory capture in this simulator, so there a triage package is enough (otherwise the step never clears).
  const collected = new Set(events.filter(e => e.type === "forensic.collected").filter(e => {
    const p = e.payload as { kind?: unknown; host?: unknown };
    return p.kind !== "triage" || (!!edrHosts && !edrHosts.has(hostKey(asStr(p.host))));
  }).map(e => hostKey(asStr((e.payload as { host?: unknown }).host))));
  for (const r of register) {
    if (r.state === "suspected") out.push({ id: `sus:${r.key}`, text: `${r.entity} is still suspected`, severity: "block", entity: r.entity });
    if (r.kind === "host" && r.state === "confirmed" && !collected.has(r.key)) out.push({ id: `mem:${r.key}`, text: edrHosts && !edrHosts.has(r.key) ? `No evidence collected from ${r.entity}` : `No memory capture from ${r.entity}`, severity: "block", entity: r.entity });
    if (r.state === "cannot_check") out.push({ id: `blind:${r.key}`, text: `${r.entity} can't be checked: say so in your update`, severity: "warn", entity: r.entity });
  }
  if (register.some(r => r.state === "confirmed") && !scans.length) out.push({ id: "noscan", text: "No IOC search yet: search an IOC from the compromised host on every host", severity: "block" });
  if (!register.length) out.push({ id: "empty", text: "Nothing in scope yet", severity: "block" });
  return out;
}

export interface ReadinessRecord { seq: number; by: string | null; atMs: number | null; verdict: Verdict; blockers: string[]; reason: string }
export function readinessOf(events: Ev[]): ReadinessRecord[] {
  return events.filter(e => e.type === "t3.readiness").map(e => {
    const p = (e.payload ?? {}) as Record<string, unknown>;
    const v = p.verdict === "ready" || p.verdict === "not_ready" ? p.verdict : "unknown";
    return { seq: e.seq, by: e.actor_id, atMs: Number.isFinite(msOf(e)) ? msOf(e) : null, verdict: v, blockers: (Array.isArray(p.blockers) ? p.blockers : []).map(asStr).filter(Boolean), reason: asStr(p.reason) };
  });
}

export type Phase = "waiting" | "collecting" | "scoping" | "verdict" | "signed";
export const PHASE_LABEL: Record<Phase, string> = {
  waiting: "Waiting for a case", collecting: "Collecting evidence", scoping: "Mapping affected hosts", verdict: "Finish the case", signed: "With the SOC Manager",
};
/** With no SOC Manager on the team, Tier-3 decides containment itself (Tal, 2026-12-04). */
export const PHASE_LABEL_NO_MANAGER: Record<Phase, string> = { ...PHASE_LABEL, verdict: "Decide containment", signed: "Decision recorded" };
export const phaseLabel = (p: Phase, noManager = false) => (noManager ? PHASE_LABEL_NO_MANAGER : PHASE_LABEL)[p];
export const PHASE_ORDER: Phase[] = ["collecting", "scoping", "verdict", "signed"];

export interface NextStep { phase: Phase; text: string; target: "inbox" | "case" | "evidence" | "readiness" | "report" | "closeout" | null; host?: string }

/**
 * The one thing the Tier-3 should do now. `pendingHandoffs` = hand-offs from Tier-2 not taken yet.
 * A verdict signed before the register last changed no longer counts: the case moved on.
 */
export function nextStep(events: Ev[], opts: { pendingHandoffs?: number; consults?: number; reviews?: number; edrHosts?: Set<string>; noManager?: boolean; caseOpen?: boolean } = {}): NextStep {
  const register = buildRegister(events);
  const scans = scansOf(events);
  const blockers = readinessBlockers(events, register, scans, opts.edrHosts);
  const verdicts = readinessOf(events);
  const lastVerdict = verdicts[verdicts.length - 1];
  const lastChange = Math.max(0, ...register.map(r => r.seq), ...scans.map(s => s.seq));
  const signedFresh = !!lastVerdict && lastVerdict.seq > lastChange;
  const own = (): NextStep | null =>
    opts.consults ? { phase: "waiting", text: `Answer ${opts.consults} question${opts.consults === 1 ? "" : "s"} from Tier-2`, target: "inbox" }
    : opts.reviews ? { phase: "waiting", text: `Review ${opts.reviews} closed alert${opts.reviews === 1 ? "" : "s"}: agree, or reopen a miss`, target: "inbox" }
    : null;
  if (!register.length) {
    // A case with nothing in it yet (a hand-off on a log with no host): find the host first.
    if (opts.caseOpen) return { phase: "scoping", text: "Find the host: search an IOC from the hand-off", target: "case" };
    if (opts.pendingHandoffs) return { phase: "waiting", text: `Take the hand-off waiting for you (${opts.pendingHandoffs})`, target: "case" };
    return own() ?? { phase: "waiting", text: "No case yet: take a hand-off in step 1, or open one from the live feed.", target: "case" };
  }
  const mem = blockers.find(b => b.id.startsWith("mem:"));
  if (mem) return { phase: "collecting", text: opts.edrHosts && !opts.edrHosts.has(hostKey(mem.entity ?? "")) ? `Collect a triage package from ${mem.entity}` : `Capture memory on ${mem.entity} before anyone isolates it or kills a process`, target: "evidence", host: mem.entity };
  if (blockers.some(b => b.id === "noscan")) return { phase: "scoping", text: "Search an IOC from the compromised host on every host", target: "case" };
  const sus = register.filter(r => r.state === "suspected");
  if (sus.length) {
    const h = sus.find(r => r.kind === "host");
    return h
      ? { phase: "scoping", text: `Record a finding on ${h.entity}: compromised, clean or can't check${sus.length > 1 ? ` (${sus.length - 1} more suspected)` : ""}`, target: "evidence", host: h.entity }
      : { phase: "scoping", text: `Decide ${sus.length} suspected account${sus.length === 1 ? "" : "s"}: compromised or clean, with proof`, target: "case" };
  }
  // Everything checked is clean and no close-out yet: the case ends as a false positive (Tal, 2026-12-06).
  if (!register.some(r => r.state === "confirmed") && register.some(r => r.kind === "host") && register.filter(r => r.kind === "host").every(r => r.state === "cleared") && !events.some(e => e.type === "t3.closeout"))
    return { phase: "verdict", text: "Every host is clean: close the case as a false positive (step 3)", target: "closeout" };
  if (!signedFresh) return { phase: "verdict", text: opts.noManager ? "Decide whether it is safe to contain, and record it" : "Tell the SOC Manager whether it is safe to contain", target: "readiness" };
  if (opts.pendingHandoffs) return { phase: "signed", text: `Take the hand-off waiting for you (${opts.pendingHandoffs})`, target: "case" };
  // Stage E: once containment started, write the root cause, eradication and one detection.
  const contained = events.some(e => e.type === "edr.host_isolated" || e.type === "containment.executed");
  if (contained && !events.some(e => e.type === "t3.closeout")) return { phase: "signed", text: "Write the close-out: how they got in, what to remove, one detection", target: "closeout" };
  const mine = own();
  if (mine) return { ...mine, phase: "signed" };
  return { phase: "signed", text: opts.noManager ? "Record a new decision when the case changes: what changed and what is still unknown" : "Keep the manager updated: what changed and what is still unknown", target: "report" };
}

/** The draft for the report to the SOC Manager, written from the register. */
export function reportDraft(events: Ev[], edrHosts?: Set<string>): { summary: string; ready: Verdict | null; why: string } {
  const register = buildRegister(events);
  const scans = scansOf(events);
  const conf = register.filter(r => r.state === "confirmed").map(r => r.entity);
  const sus = register.filter(r => r.state === "suspected").map(r => r.entity);
  const blind = register.filter(r => r.state === "cannot_check").map(r => r.entity);
  const cleared = register.filter(r => r.state === "cleared").map(r => r.entity);
  const parts: string[] = [];
  if (conf.length) parts.push(`Compromised: ${conf.join(", ")}.`);
  if (cleared.length) parts.push(`Clean: ${cleared.join(", ")}.`);
  if (scans.length) parts.push(`Searched ${scans.length} IOC${scans.length === 1 ? "" : "s"} on every host (${scans.slice(-3).map(s => s.indicator).join(", ")}).`);
  if (sus.length) parts.push(`Not yet known: ${sus.join(", ")} still suspected.`);
  if (blind.length) parts.push(`Can't check: ${blind.join(", ")}.`);
  const last = readinessOf(events).pop();
  const blockers = readinessBlockers(events, register, scans, edrHosts).filter(b => b.severity === "block");
  // The last answer is offered again only while nothing changed since it: after a new host or search
  // the analyst has to answer again (2026-12-04 review), so a stale "safe to contain" is never re-sent.
  const lastChange = Math.max(0, ...register.map(r => r.seq), ...scans.map(s => s.seq));
  const fresh = !!last && last.seq > lastChange;
  return {
    summary: parts.join(" ").slice(0, 1500),
    ready: fresh ? last!.verdict : null,
    why: (fresh && last?.reason) || (blockers.length ? blockers.map(b => b.text).join("; ").slice(0, 400) : ""),
  };
}

/** When the last report promised the next update (ms), or null. */
export function updateDueMs(events: Ev[], meId?: string | null): number | null {
  const reports = events.filter(e => e.type === "forensic.report" && (!meId || e.actor_id === meId));
  const last = reports[reports.length - 1];
  if (!last) return null;
  const at = msOf(last);
  const min = num((last.payload as { next_update_min?: unknown }).next_update_min);
  return Number.isFinite(at) && min ? at + min * 60_000 : null;
}

/** Hosts (hostKey) that have EDR or Sysmon telemetry in the feed: only they can give a memory capture. */
export function edrHostsOf(feed: Ev[]): Set<string> {
  const out = new Set<string>();
  for (const e of feed) {
    const p = (e.payload ?? {}) as { hostname?: unknown; source?: unknown };
    if ((p.source === "edr" || p.source === "sysmon") && asStr(p.hostname)) out.add(hostKey(asStr(p.hostname)));
  }
  return out;
}
