import type { RosterMember, Ev } from "@/lib/team/types";
import { CLAIM_TTL_MS } from "@/lib/team/projections";
import { asStr, hostKey } from "@/lib/team/format";
import { pausedSpans, activeMs, addActive } from "@/lib/team/pauses";
import { computeManagerReview } from "./managerReview";
import { computeForensicReview, type UserForensics } from "./forensicReview";
import { isolationRequests } from "@/lib/team/isolationApproval";
import { buildRegister, readinessOf } from "@/lib/team/t3Case";
import { closeoutsOf, vectorOfTechnique, PERSISTENCE_TECH } from "@/lib/team/t3Closeout";
import { caseHostKeys, caseSeqOf, t3CasesOf } from "@/lib/team/t3Cases";
import { eventMatchesSearch } from "@/app/(app)/dashboard/eventSearch";
import type { LiveEvent } from "@/app/(app)/dashboard/useLiveEvents";

// ── After-action report — derived entirely from the event log (isomorphic: no React,
// no server-only imports, so the server computes it once and the client can re-run it).
//
// 2026-09-27 live-playtest fix round (docs/team-review/LIVE-PLAYTEST-2026-09-27-team.md,
// P0-1 + "P1 — הוגנות הניקוד"): detection is scored per INCIDENT (the answer key's
// `incident_id`), `suspicious` is partial credit, precision is a smooth band judged per
// incident, help-desk is scored on the decision, take-overs/overload need real load,
// unopened-log dispositions are down-weighted, T3/TI/T2 cells measure substance, timings
// use the right escalation, and curveballs need supporting telemetry to be "handled".

// Work-division thresholds: an analyst is "overloaded" at ≥3 concurrent open cases
// (matches the existing amber load styling), and NIMS/ICS puts effective span of
// control at 3–7 direct reports — beyond 7 a single coordinator loses oversight.
export const OVERLOAD_CASES = 3;
/** Bumped whenever the report's shape/semantics change (cached reports older than this are stale). */
export const REPORT_VERSION = 7;   // 7: 2026-11 review (self-opened cases, ghosts, containment per incident, shift truth, isolation requests) · 3: per-event SLA, misses, team triage metrics · 4: EDR host isolation judged · 5: SOC-Manager Command Review · 6: 2026-10-18 measurement fixes (fair share, walked-past per incident, Tier-1-only disposition measures, read-first, inject answers)
/**
 * The Action-required box (inject answers) shipped after the four Team Training exercises of
 * 2026-10-08..17. Sessions that started earlier had no way to answer an update or a management
 * request, so the cells that judge those answers stay unmeasured for them.
 */
export const ACTION_INBOX_SINCE_MS = Date.parse("2026-10-18T12:00:00.000Z");
// (QA M3 pause-aware timing — like H2 — applies to reports built from now on; no bump, so a
// cached report keeps matching the XP already awarded from it. Without pauses nothing changes.)

// ── Scoring weights (documented here so the debrief can explain every number) ──────
/** `suspicious` = a LOW-CONFIDENCE LEAD. On a real attack log it earns partial credit —
 *  the analyst flagged it, just without full confidence; it is never a hard miss. */
export const SUSPICIOUS_CREDIT_ON_ATTACK = 0.75;
/** `suspicious` on a benign log is a MILD penalty (half credit): noise was raised as a
 *  lead but not called an attack. A blanket "mark everything suspicious" strategy lands
 *  at ≈50–55% accuracy — below the 75% band — so hedging can't game the score. */
export const SUSPICIOUS_CREDIT_ON_BENIGN = 0.5;
/** Escalating the legitimate "control" log of a REAL incident (right incident, wrong log)
 *  earns half credit in escalation precision, unless the same analyst also escalated one
 *  of that incident's malicious logs (then it is a duplicate, counted once at full). */
export const RELATED_CONTROL_CREDIT = 0.5;
/** A disposition on a log the analyst never opened (no event.opened / click for that id
 *  by that user) is a guess, not triage: it keeps only this share of its credit. Applied
 *  only when the session HAS click telemetry (legacy logs without it aren't penalised). */
export const UNOPENED_DISPOSITION_WEIGHT = 0.5;
/** An average read time under this many seconds is clicking through, not reading:
 *  Time-to-triage is then capped at 4/12 so raw speed isn't rewarded. */
export const MIN_EVIDENCE_DWELL_S = 5;
/** An overload episode (≥ OVERLOAD_CASES open at once) must last at least this long before
 *  it counts for the Manager's "Load balancing" (a 29-second spike is not overload). */
export const OVERLOAD_MIN_MS = 60_000;
/** A card needs at least this many MEASURED criteria to show a percentage; below it the
 *  card reads "insufficient evidence" instead of an inflated 100%. */
export const MIN_MEASURED_CELLS = 2;

const ATTACK_VERDICTS = new Set(["tp", "escalate"]);

// ── Balanced disposition accuracy (Tal, 2026-10-07 — report P0 fairness) ──────────────
// Most of the feed is noise, so a plain "share of logs judged right" let an analyst who
// stamps everything benign score high while walking past the attack. The T1 card now
// averages TWO halves: attack handling (severity-weighted — a missed Critical costs four
// times a missed Low, and an attack log you OPENED and left, with nobody else catching it,
// counts as a miss) and accuracy on benign logs. Full marks need at least one attack log
// handled: with no attack log in your work the cell is capped at 8/12.
const SEV_WEIGHT: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 1, info: 1 };
const sevWeight = (s: string) => SEV_WEIGHT[(s || "").toLowerCase().trim()] ?? 1;
/** An attack log you opened and left, from an incident the team DID detect through another
 *  log, is a missed piece of evidence rather than a missed attack: it weighs half. */
export const DETECTED_INCIDENT_MISS_WEIGHT = 0.5;
// ── Share of the load (Tal, 2026-10-07): passivity used to cost nothing — an analyst who
// barely touched the feed got "insufficient evidence" or a score built on three logs. Each
// Tier-1 is now measured against a fair share of the queue: the logs that reached the feed
// divided by the Tier-1 analysts on the roster. 90% of a fair share or more = full marks,
// 10% or less = 0, linear in between. (Carrying more than your share caps at full marks.)
// 2026-10-18 review: the fair share was the WHOLE feed ÷ Tier-1s (~83 logs each in a 27-minute
// exercise, so every Tier-1 scored 0). It now counts the logs that needed triage: medium+ alerts,
// attack rows and anything a teammate triaged; 70% of that share = full marks.
const LOAD_SHARE_FULL = 70, LOAD_SHARE_ZERO = 10;
/** A disposition made after reading the log for less than this is a blind call (review: 0.5 s average dwell). */
export const BLIND_CALL_MS = 3000;

// ── "Good catch" model (Tal, 2026-10-03). An incident is built from several logs, so a
// binary "someone flagged one log" over-credits a shallow catch. Catch quality is graded
// per incident: a detection FLOOR, then TIMELINESS (MTTD vs an SLA by severity), SCOPE
// COVERAGE (how much of the incident's logs/hosts/techniques the team actually surfaced),
// and VERDICT quality (a firm TP beats a hedged "suspicious"). Thresholds are defaults and
// live here so they are easy to tune.
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 0, info: 0 };
/** Time-to-detect SLA per max-severity of the incident, in seconds. */
const SLA_SEC: Record<string, number> = { critical: 300, high: 900, medium: 1800, low: 3600 };
/** An alert that needs escalation must reach Tier-2 within 15 minutes (Tal, 2026-10-26). */
export const ESCALATION_SLA_SEC = 900;
const sevRank = (s: string) => SEV_RANK[s.toLowerCase().trim()] ?? 0;
const slaForSev = (s: string) => SLA_SEC[s.toLowerCase().trim()] ?? 1800;
/** A catch is "caught well" only at or above these; "partial" needs one of them. */
const SCOPE_GOOD = 60, SCOPE_PARTIAL = 40;
export type IncidentGrade = "missed" | "noticed" | "partial" | "caught_well" | "not_reached";
/** Something that happened this close to the end of the shift is not judged as a miss (Sdema review 2026-10-25). */
export const END_GRACE_MS = 5 * 60_000;
/** Triage SLA per severity — the same table the live alert queue uses (minutes). */
const SLA_MIN: Record<string, number> = { critical: 1, high: 3, medium: 10 };
const slaSecFor = (sev: string) => (SLA_MIN[sev] ?? 30) * 60;
const REPORTED_CAP = 20;
const MISS_CAP = 8;
const VALID_VERDICTS = new Set(["true_positive", "false_positive", "benign", "suspicious"]);

/** One measurable criterion (Tal, 2026-10-27): the score is derived from a measured value (a time, a %,
 *  a count) against a stated target, and the card shows both so every number can be checked. */
export interface RubricCell { label: string; score: number | null; note?: string;
  /** What was measured this shift, e.g. "3m 20s (median of 2 attacks)" or "86%". */
  value?: string;
  /** The target that earns full marks, e.g. "≤ 5 min" or "≥ 90%". */
  target?: string }
/** One log an analyst acted on — escalated, or triaged when high/critical — against its SLA. */
export interface ReportedItem {
  label: string; severity: string; kind: "escalation" | "triage";
  arrivedS: number | null; actedS: number | null; responseS: number | null;
  /** Triage SLA for the log's severity (seconds) — the same table as the live alert queue. */
  slaS: number; withinSla: boolean | null;
  /** Ground truth: a real attack log, a control step of a real incident, or benign. */
  truth: "attack" | "related" | "benign";
  /** Escalations only: what Tier-2 did with it. */
  outcome?: "resolved" | "acknowledged" | "bounced" | "open";
  /** Escalations only: opened and acknowledged by the same person (no hand-off, no SLA judgement). */
  selfOpened?: boolean;
  verdict?: string;
}
/** A log worth talking about in the debrief (a miss / a false alarm). */
export interface MissItem { label: string; severity: string; arrivedS: number | null; detail?: string;
  /** The log's MITRE technique (answer key, revealed after the shift): links the miss to a practice room. */
  technique?: string;
  /** Server-added (practiceLinks.ts): the room that practices this technique. */
  practice?: { id: string; title: string } }
/** An attack (incident) nobody caught, shown by its main log (Tal, 2026-10-27): the team is measured
 *  per attack, not per log, and escalating any one of its logs would have caught it. */
export interface MissedAttack {
  name: string;
  /** The main log: the attack's highest-severity log (the earliest of those). */
  label: string; severity: string; host: string; arrivedS: number | null;
  technique?: string;
  /** The attack's other logs: related, any one of them was a fair place to start the escalation. */
  relatedLogs: number; hosts: string[];
  /** Someone looked at one of its logs and the standing call is benign / false positive. */
  calledBenign: boolean;
  practice?: { id: string; title: string };
}
/** One EDR network isolation (0082), judged against the answer key. */
export interface IsolationItem {
  host: string; by: string | null; atS: number | null;
  /** 0104: the request behind the isolation, and who approved it after how long (running time). */
  requestedS?: number | null; approvedBy?: string | null; approvalDelayS?: number | null;
  /** When the host was released again (by anyone), if it was. */
  releasedS: number | null;
  /** compromised = the host carried at least one real attack log; clean = it never did. */
  verdict: "compromised" | "clean";
  /** Isolating a compromised host is right; isolating a clean one disrupted the business for nothing. */
  correct: boolean;
  /** Compromised hosts: first attack log on the host → the isolation (seconds, ≥ 0). */
  timeToIsolateS: number | null;
}
/** A compromised host nobody isolated. */
export interface MissedHost { host: string; attackLogs: number; firstAttackS: number | null }
export interface UserReport {
  user_id: string; name: string; role: string;
  opened: number; avgDwellS: number | null; dispCount: number; dispCorrect: number;
  /** Balanced disposition accuracy: mean of attackHandling and benignAcc (either alone when only one exists). */
  dispAcc: number | null;
  /** Attack half, severity-weighted: attack logs you flagged (TP / suspicious / escalated) vs those you called benign or opened and left. */
  attackHandling: number | null;
  /** Benign half: benign/control logs you judged correctly (suspicious = half). */
  benignAcc: number | null;
  /** Tier-1 only: distinct logs you triaged (verdict or escalation) as % of a fair share of the feed. */
  loadSharePct: number | null;
  /** Distinct logs judged, and those whose final verdict is wrong (QA H2: XP counts distinct work, wrong calls cost). */
  dispDistinct: number; dispWrong: number;
  /** Distinct dispositions on logs this analyst never opened (0 when the session has no click telemetry). */
  dispUnopened: number;
  escCount: number; escQuality: number | null; acks: number; contReq: number; contDecided: number;
  roleActions: number; firstActionS: number | null; contribution: number;
  rubric: RubricCell[]; rubricPct: number | null;
  /** How many rubric cells were actually measured; < MIN_MEASURED_CELLS ⇒ insufficientEvidence. */
  measuredCells: number; insufficientEvidence: boolean;
  // ── v3: per-event SLA + misses ──
  /** Escalations + high/critical triage, oldest first (capped at REPORTED_CAP). */
  reported: ReportedItem[];
  slaMet: number; slaTotal: number; slaPct: number | null;
  /** Attack logs this analyst called benign / false positive (latest verdict). */
  falseNegatives: MissItem[];
  /** Attack logs this analyst opened, took no action on — and nobody else handled either. */
  walkedPast: MissItem[];
  /** Dispositions made within BLIND_CALL_MS of opening the log (Tier-1). */
  blindCalls?: number;
  /** Benign logs (not part of any incident) this analyst escalated or called a true positive. */
  falseAlarms: MissItem[];
  // ── v4: EDR host isolation ──
  /** Hosts this analyst isolated in EDR (first isolation per host), each judged. */
  isolations: IsolationItem[];
  isoCorrect: number; isoPct: number | null;
  /** Tier-3 forensic work graded against the truth (null when the player did none). */
  forensic: UserForensics | null;
}
export interface IncidentReport {
  id: string; label: string; attackEvents: number;
  /** 0104: the incident's attack hosts and how many of them were isolated (contained = all of them). */
  hostsTotal?: number; hostsIsolated?: number;
  /** 0104: the shift ended before any of its alert rows fired (not judged as missed). */
  notReached?: boolean;
  /** The attack's name (storyline title, or the first log of a standalone attack). */
  name?: string;
  /** MTTR for this incident: first log to contained (isolation / executed containment / case resolved). */
  respondS?: number | null;
  detected: boolean; escalated: boolean; contained: boolean;
  firstSeenS: number | null; detectS: number | null; dwellS: number | null;
  /** How much of the incident the team surfaced (built from several logs). */
  scopeCoverage: number | null; hostCoverage: number | null; techCoverage: number | null;
  /** Timeliness inputs + overall catch grade. slaMet: reached Tier-2 (escalated / host isolated) within slaSec. */
  maxSeverity: string; slaSec: number; slaMet: boolean | null;
  handlingScore: number; grade: IncidentGrade;
}
export interface InjectResult {
  kind: string; text: string; expected: string; objective: string;
  decoy: boolean; scored: boolean; handled: boolean;
  /** false ⇒ the log holds nothing to judge this inject against (e.g. a twist with no supporting telemetry). */
  evaluable: boolean; note?: string;
}

/** 0104: one isolation request (isolation.requested), its answer and whether isolating that host was right. */
export interface IsolationRequestItem {
  host: string; requestedBy: string | null; requestedS: number | null; reason: string;
  state: "pending" | "approved" | "denied";
  answeredBy: string | null; answeredS: number | null;
  /** Request to answer, running time (pending: to the end of the shift). */
  delayS: number | null;
  verdict: "compromised" | "clean";
  /** Asking to isolate a compromised host is right; a clean one is a needless outage. */
  requestRight: boolean;
  /** The approver's call: approving a compromised host or denying a clean one. Null while pending. */
  answerRight: boolean | null;
}
/** 0104: what the server planned vs what fired (built by serverReport from session_injects). */
export interface ShiftPlanRow {
  incident: string | null; attack: boolean; name?: string;
  status: "fired" | "skipped" | "pending"; skipReason: string | null;
  /** Seeded at the start (false = recycled noise added during the shift). */
  planned: boolean;
}
export interface ShiftPlan { plannedMs: number | null; rows: ShiftPlanRow[] }
/** 0104: the shift's truth for the top of the report. */
export interface ShiftTruth {
  plannedMs: number | null; ranMs: number; endedEarly: boolean; endReason: string | null;
  plannedRows: number; firedRows: number; unfiredRows: number; unfiredAttackRows: number;
  /** Feed rows the server held back because their host was isolated. */
  preventedByIsolation: number;
  /** Attacks with no row fired at all, and attacks stopped before any alert row fired. */
  attacksNeverStarted: { id: string; name: string }[];
  attacksNotReached: { id: string; name: string; firedRows: number; unfiredRows: number }[];
}
export interface PauseSummary { totalS: number; count: number; list: { atS: number | null; durationS: number; reason: string; by: string | null }[] }
export interface HotWash {
  rows: { tS: number; track: "attack" | "response"; label: string; who: string | null }[];
  moments: { tS: number; title: string; note: string; who: string | null }[];
  firstAttackS: number | null; firstEscalationS: number | null; dwellS: number | null;
  contained: boolean; containedS: number | null; denied: boolean;
}
export interface HandoffChain {
  eid: string; title: string; status: "closed" | "open" | "dropped"; selfOpened: boolean;
  steps: { type: string; who: string | null; atS: number | null; dS: number | null }[];
}

const ROLE_ACTION_TYPES = new Set(["t3.closeout", "t3.scan", "t3.scope.entity", "t3.readiness", "consult.asked", "consult.answered", "review.verdict", "forensic.collected", "forensic.finding", "forensic.report", "rtr.action", "inject.responded", "hunt.logged", "rule.published", "rule.tuned", "intel.published", "handover.noted", "decision.logged", "evidence.pinned", "case.status_set", "case.assigned", "note.added", "containment.executed", "scope.set", "scope.confirmed", "sitrep.sent", "ticket.answered", "escalation.resolved", "elevation.requested", "report.submitted", "decision.answered", "incident.declared", "incident.severity_changed", "stakeholder.replied", "stakeholder.report_sent", "containment.advised", "isolation.requested", "isolation.approved", "isolation.denied"]);

// ── small helpers ──────────────────────────────────────────────────────────────
const eidOf = (e: Ev) => { const v = (e.payload as { event_id?: unknown } | null)?.event_id; return v == null ? "" : String(v); };
const tsOf = (e: Ev): number | null => (e.occurred_at ? Date.parse(e.occurred_at) : null);
const wordCount = (s: string) => s.trim().split(/\s+/).filter(Boolean).length;
const clamp01 = (x: number) => Math.max(0, Math.min(1, x));
const bandHigh = (v: number, a: number, b: number, c: number) => (v >= a ? 12 : v >= b ? 8 : v >= c ? 4 : 0);
const bandLow = (v: number, a: number, b: number, c: number) => (v <= a ? 12 : v <= b ? 8 : v <= c ? 4 : 0);
/** Continuous 0–12 (integer) between `zero` and `full` — no cliff where one extra miss drops a band to 0. */
/** Minutes → "3m 20s" / "45s" for the measured value of a timing criterion. */
const fmtMin = (min: number) => { const sec = Math.max(0, Math.round(min * 60)); return sec < 60 ? `${sec}s` : `${Math.floor(sec / 60)}m ${String(sec % 60).padStart(2, "0")}s`; };
const timeVal = (min: number | null, n: number, what: string) => (min == null ? undefined : `${fmtMin(min)}${n > 1 ? ` (median of ${n} ${what})` : ""}`);
const pctVal = (v: number | null | undefined, of?: string) => (v == null ? undefined : `${v}%${of ? ` ${of}` : ""}`);
const smoothBand = (v: number, zero: number, full: number) => Math.round(12 * clamp01((v - zero) / (full - zero)));
function median(xs: number[]): number | null { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); const m = Math.floor(s.length / 2); return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; }
const pct = (num: number, den: number) => (den ? Math.round((num / den) * 100) : null);

/** MITRE ids in free text ("T1078.004, T1098" → ["T1078.004","T1098"]). */
function techIds(v: unknown): string[] { return String(v ?? "").toUpperCase().match(/T\d{4}(?:\.\d{3})?/g) ?? []; }
const techBase = (t: string) => t.slice(0, 5);
// Bounded quantifiers (RFC label ≤63, TLD ≤24, hash ≤128) so a long hyphen-heavy string
// can't trigger catastrophic backtracking — a 16 KB finding was ~110 ms/run, and 500 of them
// blew past the report route's 60 s maxDuration (Phase 9 P9-01). Callers also slice the text.
const IOC_LIKE = /(?:\d{1,3}\.){3}\d{1,3}|\b[a-f0-9]{32,128}\b|\b[a-z0-9-]{1,63}\.[a-z]{2,24}\b|#\d+/i;
/** Guard any free-text before an unbounded-ish regex / scan (Phase 9 P9-01). */
const clip = (v: unknown, n = 2000) => String(v ?? "").slice(0, n);
const TRIVIAL = /^(n\/?a|none|unknown|tbd|test|todo|x+|-+|\?+|\.+|asdf|na|no|yes|idk)$/i;
/** Non-trivial text: long enough, has letters, not a placeholder. */
function substantive(v: unknown, minWords = 1, minLen = 3): boolean {
  const s = String(v ?? "").trim();
  return s.length >= minLen && /[a-z]/i.test(s) && !TRIVIAL.test(s) && wordCount(s) >= minWords;
}

// ── entity tokens (for "does this text cite the case?") ────────────────────────
const ENTITY_RAW_KEY = /(^|[._])(domain|hostname|host|dstip|srcip|dst_ip|src_ip|ip|sha256|md5|query|email|user|username|computer_name|devicename)$/i;
function addTok(out: Set<string>, v: unknown) {
  if (typeof v !== "string" && typeof v !== "number") return;
  const s = String(v).trim().toLowerCase();
  if (s.length < 3) return;
  out.add(s);
  // user@domain → also the local part ("m.torres") and the domain ("mailout-nexacorp.com").
  if (s.includes("@")) { const [local, dom] = s.split("@"); if (local && local.length >= 3) out.add(local); if (dom && dom.length >= 4) out.add(dom); }
  // DOMAIN\user → user
  if (s.includes("\\")) { const u = s.split("\\").pop() ?? ""; if (u.length >= 3) out.add(u); }
  // ws-eng-2093.nexacorp.com → ws-eng-2093 (host FQDN vs short name)
  if (/^[a-z][a-z0-9-]*\.[a-z0-9.-]+$/.test(s)) { const short = s.split(".")[0]; if (short.length >= 5 && /[\d-]/.test(short)) out.add(short); }
}
function entityTokens(p: Record<string, unknown>): Set<string> {
  const out = new Set<string>();
  for (const k of ["hostname", "user_email", "src_ip", "dst_ip", "dest_ip"]) addTok(out, p[k]);
  const obj = (v: unknown) => (v && typeof v === "object" ? v as Record<string, unknown> : null);
  const u = obj(p.user); if (u) { addTok(out, u.email); addTok(out, u.name); }
  const n = obj(p.network); if (n) { addTok(out, n.domain); addTok(out, n.ip); }
  const f = obj(p.file); if (f) addTok(out, f.sha256);
  const d = obj(p.dns); if (d) { addTok(out, d.query); addTok(out, obj(d.question)?.name); }
  const pr = obj(p.process); if (pr) addTok(out, pr.user);
  const raw = obj(p.raw); if (raw) for (const [k, v] of Object.entries(raw)) if (ENTITY_RAW_KEY.test(k)) addTok(out, v);
  return out;
}
const mentions = (text: string, tokens: Iterable<string>) => { const t = text.toLowerCase(); for (const k of tokens) if (t.includes(k)) return true; return false; };
const countMentions = (text: string, tokens: string[]) => { const t = text.toLowerCase(); return tokens.filter(k => t.includes(k)).length; };

// ── quality scorers ─────────────────────────────────────────────────────────────
function escQualityScore(p: Record<string, unknown>): number {
  // T1-4/5: structured report quality — summary + mechanism-bearing observations
  // (word count) + requested_action + severity + at least one IOC. `what`/`why`
  // are back-compat aliases of summary/observations.
  let s = 0;
  if (String(p.summary ?? p.what ?? "").trim()) s += 30;
  const whyWords = wordCount(String(p.observations ?? p.why ?? ""));
  s += whyWords >= 20 ? 25 : whyWords >= 10 ? 15 : whyWords > 0 ? 8 : 0;
  if (String(p.requested_action ?? "").trim()) s += 15;
  if (p.severity || p.impact) s += 15;
  if (Array.isArray(p.iocs) ? p.iocs.length > 0 : false) s += 15;
  return Math.min(100, s);
}
/** T3 hunt quality — substance over count. Hypothesis naming a real case entity (25) ·
 *  a finding citing case entities (35) · a MITRE technique matching the case — a
 *  sub-technique or parent of an observed one counts (T1078.004 ≈ T1078) (25) · a
 *  conclusion BACKED by a finding (15; no free points for the default "confirmed").
 *  A REFUTED / INCONCLUSIVE hunt with evidence gets the full technique credit —
 *  disproving a wrong hypothesis is real hunting even if its technique isn't in the case.
 *  Entities match by full value, email local-part (m.torres) and short host name. */
function huntQualityScore(p: Record<string, unknown>, caseEntities: string[], caseTechBases: Set<string>): number {
  const hyp = clip(p.hypothesis).trim();
  const finding = clip(p.finding).trim();
  const conclusion = clip(p.conclusion, 64).trim().toLowerCase();
  let s = 0;
  const hypWords = wordCount(hyp);
  if (hypWords >= 12 && mentions(hyp, caseEntities)) s += 25; else if (hypWords >= 8) s += 12;
  const findWords = wordCount(finding);
  const findCited = countMentions(finding, caseEntities);
  if (findWords >= 15 && findCited >= 2) s += 35; else if (findWords >= 10 && findCited >= 1) s += 18; else if (finding) s += 5;
  const techs = techIds(p.technique);
  const refutedOrInc = conclusion === "refuted" || conclusion === "inconclusive";
  const hasEvidence = findCited >= 1 || IOC_LIKE.test(finding);
  if (techs.length && techs.some(t => caseTechBases.has(techBase(t)))) s += 25;
  else if (techs.length && refutedOrInc && hasEvidence) s += 25;
  else if (techs.length) s += 12;
  if (["confirmed", "refuted", "inconclusive"].includes(conclusion) && findWords >= 10) s += 15;
  return Math.min(100, s);
}
/** T2 incident-report quality (deterministic, same spirit as escQualityScore). */
function reportQualityScore(p: Record<string, unknown>): number {
  // Spread the score so the 0/4/8/12 bands are all reachable ABOVE the submit floor
  // (summary + ≥12-word findings + recommendation). Depth climbs it (G2); a cited
  // indicator in the findings earns a substance bonus (G5, partial).
  let s = 0;
  if (clip(p.summary, 400).trim()) s += 15;
  const findings = clip(p.findings).trim();
  const findingWords = wordCount(findings);
  s += findingWords >= 60 ? 40 : findingWords >= 35 ? 30 : findingWords >= 20 ? 20 : findingWords >= 12 ? 12 : findingWords > 0 ? 5 : 0;
  if (clip(p.verdict, 64).trim()) s += 10;
  const recWords = wordCount(clip(p.recommendation));
  s += recWords >= 12 ? 20 : recWords > 0 ? 10 : 0;
  // Bounded quantifiers (Phase 9 P9-01) — findings is already clipped to 2 KB.
  const hasIoc = /(?:\d{1,3}\.){3}\d{1,3}|\b[a-f0-9]{16,128}\b|\b[a-z0-9-]{1,63}\.[a-z]{2,24}\b|\b[A-Z]{2,}[-_][A-Z0-9-]{1,64}\b/.test(findings);
  if (hasIoc) s += 15;
  return Math.min(100, s);
}

// ── help-desk tickets: the correct DECISION ─────────────────────────────────────
// A ticket's expected decision comes from the answer key: an explicit
// `expected_decision` if present, else inferred from expected_response/text — a
// social-engineering ticket (read back an MFA code, "never", "refuse", vishing…)
// must be REJECTED; anything else with an expected response is "handled".
// Inference is deliberately narrow (a manual ticket like "user says they don't have VPN
// access" must NOT read as a refusal): refusal verbs in the EXPECTED RESPONSE, or a
// request in the ticket to read back / share a one-time code.
const RE_REJECT_RESPONSE = /\b(never|refuse[sd]?|reject(ed)?|decline|(do not|don't) (read|share|give|disclose|provide|send)|social[- ]engineering attempt)\b/i;
const RE_REJECT_TICKET = /\b(read(ing)? (it |them )?back|share|give|tell)\b[^.]{0,40}\b(mfa|otp|one[- ]time|verification) code/i;
function expectedTicketDecision(p: Record<string, unknown>): "handled" | "rejected" | null {
  const ex = asStr(p.expected_decision).toLowerCase();
  if (ex === "handled" || ex === "rejected") return ex;
  if (RE_REJECT_RESPONSE.test(asStr(p.expected_response)) || RE_REJECT_TICKET.test(asStr(p.text))) return "rejected";
  return asStr(p.expected_response) ? "handled" : null;
}
const normDecision = (d: unknown): "handled" | "rejected" => (/reject|refus|deny|denied|escalat/i.test(asStr(d)) ? "rejected" : "handled");

// ── per-role success rubric (0/4/8/12) ──────────────────────────────────────────
// A criterion with nothing to measure this shift scores `null` and is
// EXCLUDED from the % — and a card with fewer than MIN_MEASURED_CELLS measured cells
// shows "insufficient evidence" rather than a % built on one or zero criteria.
function rubricPercent(cells: RubricCell[]): number | null {
  const scored = cells.filter(c => c.score != null);
  if (scored.length < MIN_MEASURED_CELLS) return null;
  return Math.round((scored.reduce((s, c) => s + (c.score ?? 0), 0) / (scored.length * 12)) * 100);
}

interface RubricCtx {
  role: string; dispAcc: number | null; dispNoAttack: boolean;
  /** Attack logs this T1 marked TP/suspicious that nobody ever escalated (QA-TEAM-2). */
  attackNotHandedOff: number; loadSharePct: number | null; loadHandled: number; loadFair: number; escAckRate: number | null; escPrecision: number | null; escQuality: number | null;
  triageMin: number | null; dwellTooShort: boolean; ackLatencyMin: number | null; approvalLatencyMin: number | null;
  huntCount: number; huntTech: number; huntQuality: number | null; noteCount: number; elevAnsweredPct: number | null;
  rulePublished: number; ruleMatched: number; ruleTechniques: number; ruleDocRate: number | null;
  intelAttrib: number | null; intelNext: number | null; iocPrecision: number | null;
  contReason: number | null; contQuality: number | null; reportAcc: number | null; isoPct: number | null;
  scopeSetDims: number; scopeConfirmDims: number; scopeConfirmed: boolean;
  /** 0112 Tier-3 scope register vs the truth: mean of recall and precision on hosts (null = not used / nothing to find). */
  scopeAcc: number | null; scopeFound: number; scopeAttack: number; scopeRight: number; scopeConfirmedN: number;
  /** 0112 readiness verdicts judged against the hosts the attack had reached when signed. */
  readinessCorrect: number; readinessJudged: number;
  /** Stage C: the open lead's outcome (null = no lead), and consult / closure-review calls judged against the truth. */
  leadOutcome: "right" | "wrong" | "open" | null; leadDetail: string; authorityCorrect: number; authorityJudged: number;
  /** Stage E: the close-out graded item by item against the story (null = none sent). */
  closeoutPct: number | null; closeoutDetail: string;
  decisionCount: number; decisionRationaleRate: number | null;
  helpdeskPct: number | null; helpdeskDupOnly: boolean; sitrepCount: number; reportQuality: number | null;
  huntToConfirmMin: number | null; caseOwnedMin: number | null; mgmtRespondedRate: number | null;
  backupCount: number; loadBalanceRate: number | null; correctionsCount: number;
  forensic: UserForensics | null;
  /** Share of this analyst's dispositions made after reading the log ≥ BLIND_CALL_MS (null = no telemetry / none). */
  readFirstPct: number | null; blindCalls: number;
  /** Update injects (decoy / twist) answered right ÷ those that reached the shift while seated. */
  updatesPct: number | null; updatesAnswered: number; updatesTotal: number;
  /** Tier-2 / Tier-3 with no SOC Manager on the team: management requests answered with a status in 15 min. */
  mgmtNoMgrPct: number | null;
  // ── Measurable timings (Tal, 2026-10-27), each a median in minutes over n attacks / cases ──
  /** Tier-1: an attack's first log in the feed → your first catch of it (verdict TP / suspicious, escalation), attacks you caught first. */
  detectMin: number | null; detectN: number;
  /** Tier-1: an attack's highest-severity log in the feed → your escalation, attacks you escalated first. */
  escalateMin: number | null; escalateN: number;
  /** Tier-2: your acknowledgment → your containment (host isolated / containment requested); an open case counts until the end. */
  containMin: number | null; containN: number;
  /** Tier-2: your acknowledgment → your incident report on that case. */
  reportMin: number | null; reportN: number;
  attackHandling: number | null; benignAcc: number | null; escCount: number; reportCount: number; isoCount: number; contReqCount: number;
  /** Tier-1 isolation recommendations (Tal, 2026-10-27): the host carried real attack activity. */
  isoRecN: number; isoRecRight: number;
  /** 0104: isolation requests this approver answered with a judgeable call, and the right ones. */
  isoAnswerN: number; isoAnswerRight: number;
}
/** Tier-3 forensic cells: added only when the analyst did forensic work (a hunt-only Tier-3 is not penalised). */
function forensicCells(f: UserForensics | null): RubricCell[] {
  if (!f) return [];
  return [
    { label: "Forensic findings right", score: f.graded ? bandHigh(f.accPct ?? 0, 85, 60, 35) : null, value: f.graded ? `${f.accPct ?? 0}% of ${f.graded}` : undefined, target: "≥ 85%", note: "each finding checked against what really happened: right + a cited row that shows it counts fully, a right call without evidence counts half" },
    { label: "Findings backed by evidence", score: f.confirmed + f.guess ? bandHigh(f.supportedPct ?? 0, 90, 60, 30) : null, value: pctVal(f.supportedPct), target: "≥ 90%", note: "right findings whose cited rows (from evidence taken before the finding) actually show it" },
    { label: "Evidence preserved before a kill", score: f.destructiveKills ? bandHigh(f.preservationPct ?? 0, 100, 50, 1) : null, value: f.destructiveKills ? `${f.preservedKills} of ${f.destructiveKills} kills` : undefined, target: "100%", note: "attacker processes you killed through RTR: was memory captured first?" },
    { label: "Confidence calibration", score: f.highTotal ? bandHigh(f.calibrationPct ?? 0, 100, 75, 50) : null, value: f.highTotal ? `${f.highRight} of ${f.highTotal} high-confidence right` : undefined, target: "100%", note: "your high-confidence findings that were right" },
    { label: "Reporting to the SOC Manager", score: f.reportPoints, value: f.reportPoints != null ? `${Math.round((f.reportPoints / 12) * 100)}%` : undefined, note: "a report sent; READY only once every attacked host in play had a confirmed status; the promised next update delivered" },
  ];
}
/** Every analyst judges each update inject (Action-required box): a decoy is "not an incident", a twist changes the case. */
function updatesCell(c: RubricCtx): RubricCell {
  return { label: "Updates judged right", score: c.updatesPct == null ? null : bandHigh(c.updatesPct, 100, 66, 33), target: "100%",
    value: c.updatesPct == null ? undefined : `${c.updatesAnswered} of ${c.updatesTotal}`,
    note: "a decoy is not an incident, a twist changes the case" };
}
function isolationAnswerCell(c: RubricCtx): RubricCell[] {
  if (!c.isoAnswerN) return [];
  return [{ label: "Isolation approvals right", score: bandHigh(Math.round((c.isoAnswerRight / c.isoAnswerN) * 100), 100, 75, 50), value: `${c.isoAnswerRight} of ${c.isoAnswerN}`, target: "100%",
    note: "isolation requests you answered: approving a host with real attack activity, or denying a clean one, is right" }];
}
function isolationCell(c: RubricCtx): RubricCell {
  return { label: "Host isolation accuracy", score: c.isoPct == null ? null : bandHigh(c.isoPct, 100, 75, 50), value: c.isoPct == null ? undefined : `${c.isoPct}% of ${c.isoCount} host${c.isoCount === 1 ? "" : "s"}`, target: "100%",
    note: "each host you isolated in EDR, judged: a host with real attack activity was right to isolate; a clean host is a needless business outage" };
}
// Every criterion is a measured quantity with a target (Tal, 2026-10-27): times are medians in
// minutes, rates are percentages of the work the analyst did. Bands: full marks at the target,
// then two steps down (12 / 8 / 4 / 0).
function roleRubric(c: RubricCtx): RubricCell[] {
  const bonus = (label: string, n: number, what: string, note: string): RubricCell =>
    ({ label, score: n ? bandHigh(n, 2, 1, 1) : null, value: n ? `${n} ${what}` : undefined, target: "≥ 2", note });
  switch (c.role) {
    case "t1": {
      const triage = c.triageMin == null ? null : bandLow(c.triageMin, 5, 10, 15);
      return [
        { label: "Time to detect", score: c.detectMin == null ? null : bandLow(c.detectMin, 5, 10, 15), value: timeVal(c.detectMin, c.detectN, "attacks"), target: "≤ 5 min",
          note: "from an attack's first log in the feed to your first catch of it (true positive / suspicious verdict or escalation); attacks a teammate caught before you are not counted" },
        { label: "Time to escalate", score: c.escalateMin == null ? null : bandLow(c.escalateMin, 5, 10, 15), value: timeVal(c.escalateMin, c.escalateN, "attacks"), target: `≤ 5 min (SLA ${ESCALATION_SLA_SEC / 60} min)`,
          note: "from an attack's highest-severity log in the feed to your escalation of it; attacks a teammate escalated before you are not counted" },
        { label: "Time to triage", score: triage == null ? null : c.dwellTooShort ? Math.min(triage, 4) : triage, value: c.triageMin == null ? undefined : `${fmtMin(c.triageMin)} (median)`, target: "≤ 5 min",
          note: c.dwellTooShort ? `capped: average read time under ${MIN_EVIDENCE_DWELL_S}s, speed without reading isn't triage` : "a high / critical log landing in the feed → your verdict on it" },
        { label: "Verdict accuracy", score: c.dispAcc == null ? null : c.dispNoAttack ? Math.min(8, bandHigh(c.dispAcc, 90, 75, 50)) : bandHigh(c.dispAcc, 90, 75, 50), target: "≥ 90%",
          value: c.dispAcc == null ? undefined : `${c.dispAcc}% (attacks ${c.attackHandling != null ? `${c.attackHandling}%` : "none"} · benign ${c.benignAcc != null ? `${c.benignAcc}%` : "none"})`,
          note: c.dispNoAttack ? "capped at 8: no attack log in your work, full marks need a correct call on an attack log" : "average of attack handling (severity-weighted; an attack log you opened and left counts as a miss) and benign accuracy; suspicious = partial credit; unopened logs count at reduced weight" },
        c.attackNotHandedOff > 0 && c.escPrecision == null
          ? { label: "Escalation precision", score: 0, value: `${c.attackNotHandedOff} attack log${c.attackNotHandedOff === 1 ? "" : "s"} never escalated`, target: "≥ 80%", note: `you marked ${c.attackNotHandedOff} real attack log${c.attackNotHandedOff === 1 ? "" : "s"} as malicious and never escalated ${c.attackNotHandedOff === 1 ? "it" : "them"}: Tier-2 never saw the incident` }
          : { label: "Escalation precision", score: c.escPrecision == null ? null : smoothBand(c.escPrecision, 10, 80), value: c.escPrecision == null ? undefined : `${c.escPrecision}% of ${c.escCount} escalation${c.escCount === 1 ? "" : "s"} real`, target: "≥ 80%", note: "per incident: of what you escalated, how much was a real incident (duplicates of one incident count once)" },
        { label: "Isolation recommendations right", score: c.isoRecN ? bandHigh(Math.round((c.isoRecRight / c.isoRecN) * 100), 100, 75, 50) : null, value: c.isoRecN ? `${c.isoRecRight} of ${c.isoRecN}` : undefined, target: "100%",
          note: "hosts you recommended isolating in an escalation: right when the host carried real attack activity (isolation itself is the senior analyst's call)" },
        { label: "Escalation card completeness", score: c.escQuality == null ? null : bandHigh(c.escQuality, 90, 70, 40), value: pctVal(c.escQuality), target: "≥ 90%", note: "the escalation card's fields and evidence filled in" },
        { label: "Share of the load", score: c.loadSharePct == null ? null : smoothBand(c.loadSharePct, LOAD_SHARE_ZERO, LOAD_SHARE_FULL), target: `≥ ${LOAD_SHARE_FULL}% of a fair share`,
          value: c.loadSharePct == null ? undefined : `${c.loadHandled} of ~${Math.round(c.loadFair)} logs (${c.loadSharePct}%)`, note: "logs you triaged vs a fair share of the logs that needed triage; logs a teammate handled never count against you" },
        { label: "Read before deciding", score: c.readFirstPct == null ? null : bandHigh(c.readFirstPct, 90, 70, 40), value: pctVal(c.readFirstPct, "of your verdicts"), target: "≥ 90%",
          note: c.readFirstPct == null ? "verdicts given after reading the log for at least 3 seconds" : `${c.blindCalls} of your verdicts came within ${BLIND_CALL_MS / 1000}s of opening the log` },
        { label: "Help-desk tickets right", score: c.helpdeskPct == null ? null : bandHigh(c.helpdeskPct, 100, 66, 33), value: pctVal(c.helpdeskPct), target: "100%", note: c.helpdeskDupOnly ? "a second answer to an already-answered ticket earns nothing" : "the right call (verify / refuse) on the tickets injected, not how many you clicked" },
        updatesCell(c),
        bonus("Backup for a teammate", c.backupCount, "take-over" + (c.backupCount === 1 ? "" : "s"), "took over an alert from an overloaded teammate, or rescued a stale claim; a plain collision earns nothing"),
        bonus("Self-correction", c.correctionsCount, "verdict" + (c.correctionsCount === 1 ? "" : "s") + " fixed", "caught and fixed your own verdict: no-fault, scores for you"),
      ];
    }
    case "t2": return [
      { label: "Time to acknowledge", score: c.ackLatencyMin == null ? null : bandLow(c.ackLatencyMin, 2, 5, 10), value: c.ackLatencyMin == null ? undefined : `${fmtMin(c.ackLatencyMin)} (median)`, target: "≤ 2 min",
        note: "a Tier-1 escalation → a Tier-2/3 picking it up; one nobody picked up counts until the end of the shift" },
      { label: "Time to contain", score: c.containMin == null ? null : bandLow(c.containMin, 5, 10, 20), value: timeVal(c.containMin, c.containN, "cases"), target: "≤ 5 min",
        note: "from when the case reached you (you opened one of its attack logs, or picked up or opened the case) → your containment (isolation requested or containment requested); a case on an attacked host nobody contained counts until the end of the shift" },
      { label: "Time to report", score: c.reportMin == null ? null : bandLow(c.reportMin, 10, 20, 30), value: timeVal(c.reportMin, c.reportN, "cases"), target: "≤ 10 min",
        note: "from when the case reached you → your incident report on it" },
      isolationCell(c),
      { label: "Scope coverage", score: c.scopeSetDims >= 3 ? 12 : c.scopeSetDims >= 2 ? 8 : c.scopeSetDims >= 1 ? 4 : null, value: c.scopeSetDims ? `${c.scopeSetDims} of 3` : undefined, target: "3 of 3", note: "hosts, users and techniques set in your scope" },
      { label: "Containment with a reason", score: c.contReason == null ? null : bandHigh(c.contReason, 90, 60, 30), value: c.contReason == null ? undefined : `${c.contReason}% of ${c.contReqCount}`, target: "≥ 90%", note: "containment requests that say why" },
      { label: "Containment quality", score: c.contQuality == null ? null : bandHigh(c.contQuality, 85, 60, 35), value: pctVal(c.contQuality), target: "≥ 85%", note: "a denied or later re-targeted request lowers it; executed after approval raises it" },
      { label: "Report completeness", score: c.reportQuality == null ? null : bandHigh(c.reportQuality, 85, 60, 35), value: c.reportQuality == null ? undefined : `${c.reportQuality}%${c.reportCount > 1 ? ` (avg of ${c.reportCount})` : ""}`, target: "≥ 85%", note: "summary, findings depth, verdict, recommendation and a cited indicator" },
      { label: "Report verdict accuracy", score: c.reportAcc == null ? null : bandHigh(c.reportAcc, 90, 65, 40), value: pctVal(c.reportAcc), target: "≥ 90%", note: "your report's verdict vs the incident's ground truth" },
      updatesCell(c),
      ...(c.mgmtNoMgrPct != null ? [{ label: "Management requests answered", score: bandHigh(c.mgmtNoMgrPct, 100, 50, 1), value: `${c.mgmtNoMgrPct}%`, target: "100% within 15 min", note: "with no SOC Manager on the team, Tier-2 answers management with a status" }] : []),
      bonus("Backup for a teammate", c.backupCount, "case" + (c.backupCount === 1 ? "" : "s"), "picked up a case while a teammate was overloaded"),
    ];
    // Tier-3 role spec (2026-12-04): the hunt form is no longer on the Tier-3 screen, so the hunt cells
    // (hypothesis to conclusion, hunt quality, technique attribution, the old confirmed-scope count) show only
    // for older sessions that logged hunts; otherwise they were always empty.
    case "t3": return [
      ...(c.huntCount ? [{ label: "Hypothesis to conclusion", score: c.huntToConfirmMin == null ? null : bandLow(c.huntToConfirmMin, 5, 12, 20), value: c.huntToConfirmMin == null ? undefined : `${fmtMin(c.huntToConfirmMin)} (median)`, target: "≤ 5 min", note: "the hunt that led to each scope confirmation → the confirmation (early proactive hunts don't count against you)" }] : []),
      // 0112: the scope register is graded against the truth; the old field count stays for sessions without it.
      ...(c.scopeAcc != null
        ? [{ label: "Scope accuracy", score: bandHigh(c.scopeAcc, 90, 70, 45), value: `${c.scopeAcc}%: found ${c.scopeFound} of ${c.scopeAttack}, ${c.scopeRight} of ${c.scopeConfirmedN} right`, target: "≥ 90%", note: "hosts marked compromised in the affected-hosts list vs the hosts the attack really reached (found, and marked correctly)" }]
        : c.scopeConfirmed ? [{ label: "Confirmed scope", score: c.scopeConfirmDims >= 3 ? 12 : c.scopeConfirmDims >= 2 ? 8 : c.scopeConfirmDims >= 1 ? 4 : 0, value: `${c.scopeConfirmDims} of 3`, target: "3 of 3", note: "hosts, users and techniques confirmed" }] : []),
      { label: "Readiness verdict", score: c.readinessJudged ? bandHigh(Math.round((100 * c.readinessCorrect) / c.readinessJudged), 100, 66, 33) : null, value: c.readinessJudged ? `${c.readinessCorrect} of ${c.readinessJudged} correct` : undefined, target: "all correct", note: "\"safe to contain\" only when every host the attack had reached was marked compromised; \"not yet\" while one was still missing" },
      ...(c.huntCount ? [{ label: "Hunt quality", score: c.huntQuality == null ? null : bandHigh(c.huntQuality, 75, 55, 30), value: c.huntQuality == null ? undefined : `${c.huntQuality}%${c.huntCount > 1 ? ` (avg of ${c.huntCount})` : ""}`, target: "≥ 75%", note: "substance + cited evidence + matching technique (sub-technique/parent ok) + backed conclusion" },
      { label: "Technique attribution", score: c.huntCount ? bandHigh(Math.round((c.huntTech / c.huntCount) * 100), 90, 60, 30) : null, value: c.huntCount ? `${c.huntTech} of ${c.huntCount} hunts` : undefined, target: "≥ 90%", note: "hunts tagged with a valid MITRE technique id" }] : []),
      { label: "Elevations answered", score: c.elevAnsweredPct == null ? null : bandHigh(c.elevAnsweredPct, 100, 66, 33), value: pctVal(c.elevAnsweredPct), target: "100%", note: "its host decided in the affected-hosts list (compromised, clean or can't check) answers it" },
      ...(c.closeoutPct != null ? [{ label: "Root cause & eradication", score: bandHigh(c.closeoutPct, 80, 60, 35), value: `${c.closeoutPct}%`, target: "≥ 80%", note: c.closeoutDetail }] : []),
      ...(c.leadOutcome ? [{ label: "Open lead", score: c.leadOutcome === "right" ? 12 : 0, value: c.leadDetail, target: "resolved correctly", note: "the host the previous shift left: confirmed if it was compromised, cleared with evidence if it was clean" }] : []),
      // Stage C: judged consults and closure reviews replace the old note count when there are any.
      c.authorityJudged
        ? { label: "Professional authority", score: bandHigh(Math.round((100 * c.authorityCorrect) / c.authorityJudged), 85, 65, 40), value: `${c.authorityCorrect} of ${c.authorityJudged} right`, target: "≥ 85%", note: "your consult answers against the truth (shifts before 2026-12-04 also count closure reviews: reopening a real miss counts, reopening a correct closure does not)" }
        : { label: "Guidance to Tier-2", score: c.noteCount ? bandHigh(c.noteCount, 3, 2, 1) : null, value: c.noteCount ? `${c.noteCount} note${c.noteCount === 1 ? "" : "s"}` : undefined, target: "≥ 3" },
      isolationCell(c),
      updatesCell(c),
      ...forensicCells(c.forensic),
      ...isolationAnswerCell(c),
    ];
    case "lead":
    // In the 4-role model the SOC Manager IS the incident coordinator.
    case "mgr": return [
      { label: "Time to organize the team", score: c.caseOwnedMin == null ? null : bandLow(c.caseOwnedMin, 3, 8, 15), value: c.caseOwnedMin == null ? undefined : fmtMin(c.caseOwnedMin), target: "≤ 3 min", note: "shift start → the first case assigned to an owner" },
      { label: "Time to approve containment", score: c.approvalLatencyMin == null ? null : bandLow(c.approvalLatencyMin, 3, 7, 12), value: c.approvalLatencyMin == null ? undefined : `${fmtMin(c.approvalLatencyMin)} (median)`, target: "≤ 3 min", note: "a containment or isolation request → your answer" },
      ...isolationAnswerCell(c),
      { label: "Decisions with a rationale", score: c.decisionCount === 0 ? null : c.decisionRationaleRate == null ? 4 : bandHigh(c.decisionRationaleRate, 90, 60, 30), value: c.decisionCount ? `${c.decisionRationaleRate ?? 0}% of ${c.decisionCount}` : undefined, target: "≥ 90%" },
      { label: "SITREPs sent", score: c.sitrepCount === 0 ? null : bandHigh(c.sitrepCount, 3, 2, 1), value: c.sitrepCount ? String(c.sitrepCount) : undefined, target: "≥ 3" },
      ...(c.role === "mgr" ? [{ label: "Overload rebalanced", score: c.loadBalanceRate == null ? null : bandHigh(c.loadBalanceRate, 100, 50, 1), value: pctVal(c.loadBalanceRate), target: "100%", note: `analysts who stayed overloaded for ≥${OVERLOAD_MIN_MS / 1000}s that you nudged so the team rebalanced` }] : []),
      { label: "Management requests answered", score: c.mgmtRespondedRate == null ? null : bandHigh(c.mgmtRespondedRate, 100, 50, 1), value: pctVal(c.mgmtRespondedRate), target: "100% within 15 min", note: "each management request answered by a SITREP within 15 minutes" },
    ];
    case "de": return [
      { label: "Rule matches on the attack", score: c.rulePublished ? bandHigh(c.ruleMatched, 3, 2, 1) : 0, value: `${c.ruleMatched} match${c.ruleMatched === 1 ? "" : "es"}`, target: "≥ 3" },
      { label: "ATT&CK techniques covered", score: c.rulePublished ? bandHigh(c.ruleTechniques, 3, 2, 1) : null, value: c.rulePublished ? String(c.ruleTechniques) : undefined, target: "≥ 3" },
      { label: "Rules documented", score: c.ruleDocRate == null ? null : bandHigh(c.ruleDocRate, 90, 60, 30), value: pctVal(c.ruleDocRate), target: "≥ 90%" },
    ];
    case "ti": return [
      { label: "Attribution accuracy", score: c.intelAttrib == null ? null : bandHigh(c.intelAttrib, 90, 60, 30), value: pctVal(c.intelAttrib), target: "≥ 90%", note: "a real actor/campaign AND a technique or IOC that matches what the attack actually did, not just non-empty fields" },
      { label: "Next-step prediction", score: c.intelNext == null ? null : bandHigh(c.intelNext, 90, 60, 30), value: pctVal(c.intelNext), target: "≥ 90%", note: "your prediction matched a technique / tactic / entity that showed up AFTER you published" },
      { label: "IOC precision", score: c.iocPrecision == null ? null : bandHigh(c.iocPrecision, 90, 60, 30), value: pctVal(c.iocPrecision), target: "≥ 90%", note: "published IOCs that appear in the attack telemetry (an unverified decoy costs)" },
    ];
    default: return [];
  }
}

/** A feed row only the server writes about an isolation (0104): telemetry, never graded. */
const isStatusRow = (e: Ev) => (e.payload as { kind?: unknown } | null)?.kind === "containment_status";
/** An alert row: a vendor detection, not raw telemetry (0104: an attack stopped before one fired is "not reached"). */
export function isAlertRow(p: Record<string, unknown>): boolean {
  if (p.is_detection === true) return true;
  const et = asStr(p.event_type).toLowerCase();
  if (/alert|detection|anomaly|signature|incident/.test(et)) return true;
  return /^alert:/i.test(asStr(p.description).trim());
}
/**
 * A seat that never played (0104): removed before the shift started, or left without
 * one recorded action. It is not scored and not shown as a player.
 */
export function isGhostMember(m: RosterMember, events: Ev[]): boolean {
  if (m.status !== "left") return false;
  const started = events.find(e => e.type === "session.started");
  const removed = events.filter(e => e.type === "member.removed" && String((e.payload as { user_id?: unknown }).user_id ?? "") === m.user_id);
  if (started && removed.some(e => e.seq < started.seq)) return true;
  const LOBBY = new Set(["member.ready", "member.unready", "event.opened"]);
  return !events.some(e => e.actor_id === m.user_id && !LOBBY.has(e.type));
}

export function computeReport(rawEvents: Ev[], roster: RosterMember[], opts: { sessionId?: string; publicEvents?: Ev[] | null; plan?: ShiftPlan | null } = {}) {
  // A JSON-null payload on any single event must not crash the whole report — one bad row
  // would otherwise make GET /report a permanent 500 and block XP (Phase 9 P9-04).
  const events: Ev[] = rawEvents.map(e => (e.payload == null ? { ...e, payload: {} } : e));
  const started = events.find(e => e.type === "session.started");
  const startedMs = started?.occurred_at ? Date.parse(started.occurred_at)
    : events.length ? Math.min(...events.filter(e => e.occurred_at).map(e => Date.parse(e.occurred_at!))) : Date.now();
  // QA M3: every timing below is RUNNING time — paused spans (session.paused →
  // resumed / ended) are cut out, so a pause never breaches an SLA, ages a claim or
  // inflates MTTD / ack / triage latency (nobody can act while paused).
  const spans = pausedSpans(events);
  const runMs = (a: number, b: number) => activeMs(a, b, spans);
  const relS = (t: number | null) => (t == null || !Number.isFinite(t) ? null : Math.max(0, Math.round(runMs(startedMs, t) / 1000)));
  const feed = events.filter(e => e.type === "feed.event" && !isStatusRow(e));
  const fid = (e: Ev) => String((e.payload as { id?: string }).id ?? e.seq);

  // ── Ground truth (contract 1). A missing verdict ⇒ benign; a malicious event without
  // an incident_id ⇒ its own incident ("solo:<id>", legacy = one incident per attack event).
  interface Truth { isAttack: boolean; incident: string | null; supports: string | null; ts: number | null; label: string; tokens: Set<string>; technique: string; tactic: string; severity: string; host: string; attack: string }
  const truth = new Map<string, Truth>();
  for (const fe of feed) {
    const p = fe.payload as Record<string, unknown>;
    const id = fid(fe);
    const isAttack = ATTACK_VERDICTS.has(asStr(p.expected_verdict));
    truth.set(id, {
      isAttack, incident: asStr(p.incident_id) || (isAttack ? `solo:${id}` : null), supports: asStr(p.supports_inject) || null,
      ts: tsOf(fe), label: asStr(p.description) || asStr(p.event_type) || "event", tokens: entityTokens(p),
      technique: String(p.mitre_technique ?? ""), tactic: String(p.mitre_tactic ?? ""),
      severity: asStr(p.severity), host: asStr(p.hostname), attack: asStr(p.attack_name),
    });
  }
  const attackIds = new Set([...truth].filter(([, t]) => t.isAttack).map(([k]) => k));
  const incidents = new Map<string, { id: string; label: string; attackEids: string[]; firstSeen: number | null; name: string }>();
  for (const [eid, t] of truth) {
    if (!t.isAttack || !t.incident) continue;
    let inc = incidents.get(t.incident);
    if (!inc) { inc = { id: t.incident, label: t.label, attackEids: [], firstSeen: t.ts, name: t.attack }; incidents.set(t.incident, inc); }
    if (!inc.name && t.attack) inc.name = t.attack;
    inc.attackEids.push(eid);
    if (t.ts != null && (inc.firstSeen == null || t.ts < inc.firstSeen)) { inc.firstSeen = t.ts; inc.label = t.label; }
  }
  /** The REAL incident (one with ≥1 malicious log) this log belongs to — control steps included. */
  const incidentOfEid = (eid: string) => { const inc = truth.get(eid)?.incident; return inc && incidents.has(inc) ? inc : null; };

  // Tokens that show up in >30% of a realistic feed (the company domain, a shared DC IP)
  // don't identify anything — drop them so "cites the case" means something.
  const tokenFreq = new Map<string, number>();
  for (const t of truth.values()) for (const k of t.tokens) tokenFreq.set(k, (tokenFreq.get(k) ?? 0) + 1);
  const isCommon = (k: string) => feed.length >= 20 && (tokenFreq.get(k) ?? 0) > feed.length * 0.3;
  const caseEntities = [...new Set([...attackIds].flatMap(id => [...truth.get(id)!.tokens]))].filter(k => !isCommon(k));
  const caseTechBases = new Set<string>();
  for (const id of attackIds) for (const x of techIds(truth.get(id)!.technique)) caseTechBases.add(techBase(x));

  // ── Valid dispositions only: a real verdict value on a real feed log (a stray
  // `probably_fine` or an unknown id must neither score nor fake a self-correction).
  const telemetry = events.some(e => e.type === "event.opened");
  const isValidDisp = (e: Ev) => e.type === "disposition.set" && VALID_VERDICTS.has(asStr((e.payload as { verdict?: unknown }).verdict)) && (truth.size === 0 || truth.has(eidOf(e)));
  const dispEvents = events.filter(isValidDisp);
  const verdictOf = (e: Ev) => asStr((e.payload as { verdict?: unknown }).verdict);
  const verdictCredit = (eid: string, v: string): number => {
    const atk = attackIds.has(eid);
    if (v === "suspicious") return atk ? SUSPICIOUS_CREDIT_ON_ATTACK : SUSPICIOUS_CREDIT_ON_BENIGN;
    if (atk) return v === "true_positive" ? 1 : 0;
    return v === "false_positive" || v === "benign" ? 1 : 0;
  };

  // ── Escalation timing maps. MTTR is measured from the FIRST escalation of a log; an
  // ack/approval is paired with the latest request AT OR BEFORE it (so a re-escalation
  // raised after a resolve can't make the delta negative, and a bounce→re-escalate
  // is timed from the request that was actually acknowledged).
  const escReq = events.filter(e => e.type === "escalation.requested");
  // A log Tier-1 added to an open case from the queue (Sdema review 2026-10-25) is handed to Tier-2
  // as evidence of that case: it counts as triaged and handed off, never as a new escalation.
  const isAttach = (e: Ev) => e.type === "evidence.pinned" && !!asStr((e.payload as { case_event_id?: unknown }).case_event_id);
  const attachReq = events.filter(isAttach);
  const attachedEids = new Set(attachReq.map(eidOf));
  const validEid = (eid: string) => !!eid && eid !== "undefined" && eid !== "null";
  const timesByEid = (type: string) => {
    const m = new Map<string, number[]>();
    for (const e of events) { if (e.type !== type) continue; const eid = eidOf(e); const t = tsOf(e); if (!validEid(eid) || t == null) continue; if (!m.has(eid)) m.set(eid, []); m.get(eid)!.push(t); }
    for (const v of m.values()) v.sort((a, b) => a - b);
    return m;
  };
  const escTimes = timesByEid("escalation.requested");
  // A case a Tier-2 / Tier-3 opened themselves (0092): they acknowledge it the same moment, so
  // it is no hand-off, and it must not count toward acknowledge latency / team MTTA.
  // 0104: also any escalation acknowledged by the person who opened it (8 of 9 in the 2026-11 review):
  // it is no hand-off for loop closure, SLA, acknowledgement rate or overload.
  const selfOpened = new Set(escReq.filter(e => e.role === "t2" || e.role === "t3").map(eidOf));
  {
    const requester = new Map<string, string>();
    for (const e of events) {
      if (e.type === "escalation.requested") requester.set(eidOf(e), e.actor_id ?? "");
      else if (e.type === "escalation.acknowledged" && e.actor_id && requester.get(eidOf(e)) === e.actor_id) selfOpened.add(eidOf(e));
    }
  }
  const contTimes = timesByEid("containment.requested");
  const reqBefore = (m: Map<string, number[]>, eid: string, t: number): number | null => {
    const ts = m.get(eid); if (!ts?.length) return null;
    let best: number | null = null; for (const x of ts) if (x <= t) best = x;
    return best ?? ts[0];
  };
  const feedTs = new Map<string, number | null>([...truth].map(([k, t]) => [k, t.ts]));
  const feedSev = new Map<string, string>(feed.map(e => [fid(e), String((e.payload as { severity?: string }).severity ?? "")]));

  // ── Per-incident detection (P0-1). An incident is DETECTED when any of its malicious
  // logs was escalated, or marked true_positive / suspicious (standing verdict).
  const escalatedAttack = new Map<string, number>();
  for (const e of [...escReq, ...attachReq]) { const eid = eidOf(e); if (!attackIds.has(eid)) continue; const t = tsOf(e) ?? Infinity; if (!escalatedAttack.has(eid) || t < escalatedAttack.get(eid)!) escalatedAttack.set(eid, t); }
  const standing = new Map<string, { eid: string; v: string; t: number | null }>();
  for (const d of dispEvents) standing.set(`${d.actor_id ?? ""}\u0000${eidOf(d)}`, { eid: eidOf(d), v: verdictOf(d), t: tsOf(d) });
  const markedAttack = new Map<string, number>();
  for (const s of standing.values()) {
    if (!attackIds.has(s.eid) || (s.v !== "true_positive" && s.v !== "suspicious")) continue;
    const t = s.t ?? Infinity; if (!markedAttack.has(s.eid) || t < markedAttack.get(s.eid)!) markedAttack.set(s.eid, t);
  }
  // Best standing verdict per attack log: a firm true_positive beats a hedged suspicious
  // (feeds each incident's verdict quality in the "good catch" grade).
  const attackVerdictKind = new Map<string, "tp" | "susp">();
  for (const s of standing.values()) {
    if (!attackIds.has(s.eid)) continue;
    if (s.v === "true_positive") attackVerdictKind.set(s.eid, "tp");
    else if (s.v === "suspicious" && !attackVerdictKind.has(s.eid)) attackVerdictKind.set(s.eid, "susp");
  }
  /** A malicious log is "surfaced" when the team escalated it or gave it a TP/suspicious verdict. */
  const flaggedAttack = (eid: string) => escalatedAttack.has(eid) || markedAttack.has(eid);

  // ── v4: EDR host isolation (0082). A host is COMPROMISED when it carried at least one
  // real attack log; isolating it is right, isolating a clean host is a needless outage.
  const attackHosts = new Map<string, { host: string; logs: number; first: number | null; incidents: Set<string> }>();
  for (const fe of feed) {
    const t = truth.get(fid(fe)); const h = asStr((fe.payload as { hostname?: unknown }).hostname).trim();
    if (!t?.isAttack || !h) continue;
    const k = hostKey(h);
    const cur = attackHosts.get(k) ?? { host: h, logs: 0, first: null, incidents: new Set<string>() };
    cur.logs++;
    if (t.ts != null && (cur.first == null || t.ts < cur.first)) cur.first = t.ts;
    if (t.incident) cur.incidents.add(t.incident);
    attackHosts.set(k, cur);
  }
  const isoHost = (e: Ev) => asStr((e.payload as { host?: unknown }).host).trim();
  const isoEvents = events.filter(e => (e.type === "edr.host_isolated" || e.type === "edr.host_released") && isoHost(e))
    .sort((a, b) => a.seq - b.seq);
  const isoItems: IsolationItem[] = [];
  isoEvents.forEach((e, i) => {
    if (e.type !== "edr.host_isolated") return;
    const host = isoHost(e); const k = hostKey(host);
    const release = isoEvents.slice(i + 1).find(x => x.type === "edr.host_released" && hostKey(isoHost(x)) === k);
    const atk = attackHosts.get(k); const at = tsOf(e);
    // 0104: the request this isolation came from (payload.request_seq), and its approver.
    const ip = e.payload as { request_seq?: unknown; approved_by?: unknown };
    const reqEv = ip.request_seq != null ? events.find(x => x.type === "isolation.requested" && x.seq === Number(ip.request_seq)) : undefined;
    const reqAt = reqEv ? tsOf(reqEv) : null;
    isoItems.push({
      host, by: e.actor_id, atS: relS(at), releasedS: release ? relS(tsOf(release)) : null,
      ...(reqEv ? { requestedS: relS(reqAt), approvedBy: ip.approved_by != null ? String(ip.approved_by) : null,
        approvalDelayS: reqAt != null && at != null ? Math.max(0, Math.round(runMs(reqAt, at) / 1000)) : null } : {}),
      verdict: atk ? "compromised" : "clean", correct: !!atk,
      timeToIsolateS: atk && atk.first != null && at != null ? Math.max(0, Math.round(runMs(atk.first, at) / 1000)) : null,
    });
  });
  /** First isolation per host (by anyone) — the team view; a re-isolation after a release isn't a new decision. */
  const isoFirstByHost = new Map<string, IsolationItem>();
  for (const it of isoItems) if (!isoFirstByHost.has(hostKey(it.host))) isoFirstByHost.set(hostKey(it.host), it);
  // When an incident's host was first isolated (a correct EDR isolation is a detection and a
  // handling action in its own right: Sdema review 2026-10-25, two correctly isolated incidents
  // were graded "missed" because nobody had also escalated a log).
  const isolatedAtByIncident = new Map<string, number>();
  for (const e of isoEvents) {
    if (e.type !== "edr.host_isolated") continue;
    const atk = attackHosts.get(hostKey(isoHost(e))); const at = tsOf(e);
    if (!atk || at == null) continue;
    for (const inc of atk.incidents) { const cur = isolatedAtByIncident.get(inc); if (cur == null || at < cur) isolatedAtByIncident.set(inc, at); }
  }
  // 0104: an incident is CONTAINED by isolation only when every one of its attack hosts was
  // isolated (one isolated host of a two-host attack is not containment). Time = the last of them.
  const incidentHosts = new Map<string, Set<string>>();
  for (const [k, h] of attackHosts) for (const inc of h.incidents) { if (!incidentHosts.has(inc)) incidentHosts.set(inc, new Set()); incidentHosts.get(inc)!.add(k); }
  const firstIsoAt = new Map<string, number>();
  for (const e of isoEvents) { if (e.type !== "edr.host_isolated") continue; const k = hostKey(isoHost(e)); const at = tsOf(e); if (at != null && !firstIsoAt.has(k)) firstIsoAt.set(k, at); }
  const allIsolatedAt = (inc: string): number | null => {
    const hs = incidentHosts.get(inc); if (!hs || hs.size === 0) return null;
    let last = -Infinity; for (const k of hs) { const t = firstIsoAt.get(k); if (t == null) return null; last = Math.max(last, t); }
    return Number.isFinite(last) ? last : null;
  };
  // Hand-off escalations of attack logs (0104: a self-opened case is no hand-off for the SLA).
  const handOffAttack = new Map<string, number>();
  for (const e of [...escReq.filter(x => !selfOpened.has(eidOf(x))), ...attachReq]) { const eid = eidOf(e); if (!attackIds.has(eid)) continue; const t = tsOf(e) ?? Infinity; if (!handOffAttack.has(eid) || t < handOffAttack.get(eid)!) handOffAttack.set(eid, t); }
  // 0104: attacks the shift ended before (no alert row fired, planned rows never fired).
  const planRows = opts.plan?.rows ?? [];
  const unfiredByIncident = new Map<string, number>();
  for (const r of planRows) if (r.attack && r.incident && r.status !== "fired" && (r.skipReason == null || r.skipReason === "shift_ended")) unfiredByIncident.set(r.incident, (unfiredByIncident.get(r.incident) ?? 0) + 1);
  const alertFiredByIncident = new Set<string>();
  for (const fe of feed) { const tr = truth.get(fid(fe)); if (tr?.isAttack && tr.incident && isAlertRow(fe.payload as Record<string, unknown>)) alertFiredByIncident.add(tr.incident); }
  // The shift's last moment (latest event or the end), needed before endTs is derived below.
  const shiftEndMs = events.reduce((m, e) => Math.max(m, e.occurred_at ? Date.parse(e.occurred_at) : 0), startedMs);
  const incidentList: IncidentReport[] = [...incidents.values()].map(inc => {
    const minOf = (m: Map<string, number>) => { let best: number | null = null; for (const id of inc.attackEids) { const v = m.get(id); if (v != null && (best == null || v < best)) best = v; } return best; };
    const escTs = minOf(escalatedAttack); const markTs = minOf(markedAttack);
    const isoTs = isolatedAtByIncident.get(inc.id) ?? null;
    const escalated = escTs != null;
    // Isolating a compromised host means Tier-2/3 had the incident in hand: it counts as reached.
    const reached = escalated || isoTs != null;
    const detected = reached || markTs != null;
    // Detection time = the EARLIEST detecting action, whether a TP/suspicious mark or an
    // escalation. The T1 flow requires a verdict BEFORE escalating, so using the escalation
    // time alone would charge the analyst's report-writing time against the SLA (Phase 9 P9-02).
    const detTs = [escTs, markTs, isoTs].filter((t): t is number => t != null && Number.isFinite(t))
      .reduce<number | null>((a, b) => (a == null || b < a ? b : a), null);
    const allIsoTs = allIsolatedAt(inc.id);
    const execTs = events.filter(e => e.type === "containment.executed" && incidentOfEid(eidOf(e)) === inc.id).map(tsOf).filter((x): x is number => x != null);
    const contained = execTs.length > 0 || allIsoTs != null;
    const hostsTotal = incidentHosts.get(inc.id)?.size ?? 0;
    const hostsIsolated = [...(incidentHosts.get(inc.id) ?? [])].filter(k => firstIsoAt.has(k)).length;
    const notReached = !detected && unfiredByIncident.has(inc.id) && !alertFiredByIncident.has(inc.id);
    const detS = detTs != null ? relS(detTs) : null;
    const dwellS = detTs != null && inc.firstSeen != null ? Math.max(0, Math.round(runMs(inc.firstSeen, detTs) / 1000)) : null;

    // ── "Good catch" grade — the incident is built from several logs, so measure how much
    // of it the team surfaced (across logs, hosts AND techniques), not just whether one log
    // was flagged.
    const totalLogs = inc.attackEids.length;
    const flaggedEids = inc.attackEids.filter(flaggedAttack);
    const scopeCoverage = totalLogs ? Math.round((100 * flaggedEids.length) / totalLogs) : null;
    const hostsOf = (eids: string[]) => new Set(eids.map(e => hostKey(truth.get(e)?.host ?? "")).filter(Boolean));
    const techsOf = (eids: string[]) => new Set(eids.flatMap(e => [...techIds(truth.get(e)?.technique ?? "")].map(techBase)).filter(Boolean));
    const allHosts = hostsOf(inc.attackEids), flagHosts = hostsOf(flaggedEids);
    const allTechs = techsOf(inc.attackEids), flagTechs = techsOf(flaggedEids);
    const hostCoverage = allHosts.size ? Math.round((100 * flagHosts.size) / allHosts.size) : null;
    const techCoverage = allTechs.size ? Math.round((100 * flagTechs.size) / allTechs.size) : null;
    // Blend the coverage axes the incident actually has (log coverage is always present;
    // host/technique coverage only when the incident spans >0 of them).
    const covAxes = [scopeCoverage, hostCoverage, techCoverage].filter((x): x is number => x != null);
    const coverage = covAxes.length ? Math.round(covAxes.reduce((a, b) => a + b, 0) / covAxes.length) : (scopeCoverage ?? 0);
    const maxSeverity = inc.attackEids.reduce((best, e) => { const s = truth.get(e)?.severity ?? ""; return sevRank(s) > sevRank(best) ? s : best; }, "");
    const slaSec = ESCALATION_SLA_SEC;
    // Judge the SLA from when the incident's MAX-severity activity first appeared, not from an
    // earlier low-severity recon log — otherwise a kill chain whose first log looks benign is
    // always "past SLA" (Phase 9 P9-05). dwellS (MTTD) is still measured from the first log.
    const slaAnchor = inc.attackEids.reduce<number | null>((a, e) => {
      const t = truth.get(e); if (!t || t.ts == null || !Number.isFinite(t.ts) || sevRank(t.severity) !== sevRank(maxSeverity)) return a;
      return a == null || t.ts < a ? t.ts : a;
    }, null) ?? inc.firstSeen;
    // SLA (Tal, 2026-10-26): an incident that needs escalation reaches Tier-2 (escalated, or its host
    // isolated) within ESCALATION_SLA_SEC of its first alert. A mark alone does not meet it; an incident
    // that surfaced in the last SLA window and was not reached yet is not judged.
    const handTs = minOf(handOffAttack);
    const reachTs = [handTs, isoTs].filter((t): t is number => t != null).reduce<number | null>((a, b) => (a == null || b < a ? b : a), null);
    const slaDwellS = reachTs != null && slaAnchor != null ? Math.max(0, Math.round(runMs(slaAnchor, reachTs) / 1000)) : null;
    const slaOpen = slaAnchor != null && runMs(slaAnchor, shiftEndMs) < slaSec * 1000;
    // 0104: reached only through a case its own analyst opened = no hand-off to judge (neither met nor missed).
    const selfOnly = reachTs == null && escTs != null;
    const slaMet = notReached || selfOnly ? null : slaDwellS != null ? slaDwellS <= slaSec : slaOpen ? null : false;
    // MTTR: from the first log to the incident contained (isolation, executed containment, or its case resolved).
    const containTs = [allIsoTs,
      ...events.filter(e => (e.type === "containment.executed" || e.type === "escalation.resolved") && incidentOfEid(eidOf(e)) === inc.id).map(tsOf)]
      .filter((t): t is number => t != null).reduce<number | null>((a, b) => (a == null || b < a ? b : a), null);
    const respondS = containTs != null && inc.firstSeen != null ? Math.max(0, Math.round(runMs(inc.firstSeen, containTs) / 1000)) : null;
    const verdictQ = inc.attackEids.some(e => attackVerdictKind.get(e) === "tp") ? 1
      : inc.attackEids.some(e => attackVerdictKind.get(e) === "susp") || isoTs != null ? 0.5
        : escalated ? 0.25 : 0;
    const timeliness = slaDwellS == null ? 0 : slaDwellS <= slaSec ? 1 : slaDwellS <= 2 * slaSec ? 0.6 : 0.3;
    // QA-TEAM-2: in a tiered SOC an incident nobody escalated never reached Tier-2, so
    // no scoping and no containment could follow. A verdict alone caps the grade.
    const handlingScore = !detected ? 0
      : Math.min(reached ? 100 : 55, Math.round(40 + 20 * timeliness + 25 * (coverage / 100) + 15 * verdictQ));
    const grade: IncidentGrade = notReached ? "not_reached" : !detected ? "missed"
      : (reached && slaMet === true && coverage >= SCOPE_GOOD && verdictQ >= 1) ? "caught_well"
        : (coverage >= SCOPE_PARTIAL || slaMet === true || verdictQ >= 0.5) ? "partial"
          : "noticed";

    return {
      id: inc.id, label: inc.label.slice(0, 140), name: inc.name || undefined, attackEvents: inc.attackEids.length, detected, escalated, contained,
      hostsTotal, hostsIsolated, ...(notReached ? { notReached: true } : {}),
      firstSeenS: relS(inc.firstSeen), detectS: detS, dwellS, respondS,
      scopeCoverage, hostCoverage, techCoverage, maxSeverity, slaSec, slaMet, handlingScore, grade,
    };
  }).sort((a, b) => (a.firstSeenS ?? 0) - (b.firstSeenS ?? 0));
  const incidentsDetected = incidentList.filter(i => i.detected).length;
  const notReachedIds = new Set(incidentList.filter(i => i.notReached).map(i => i.id));
  const incidentRecall = pct(incidentsDetected, incidentList.length - notReachedIds.size);
  // Graded "good catch" tallies for the team headline.
  const incidentsCaughtWell = incidentList.filter(i => i.grade === "caught_well").length;
  const incidentsPartial = incidentList.filter(i => i.grade === "partial").length;
  const incidentsNoticed = incidentList.filter(i => i.grade === "noticed").length;
  const incidentsMissed = incidentList.filter(i => i.grade === "missed").length;
  const avgScopeCoverage = incidentList.length ? Math.round(incidentList.reduce((s, i) => s + (i.scopeCoverage ?? 0), 0) / incidentList.length) : null;
  const avgHandlingScore = incidentList.length ? Math.round(incidentList.reduce((s, i) => s + i.handlingScore, 0) / incidentList.length) : null;
  // The incident clock for the team headline: MTTD (first log to detection), MTTR (first log to contained), SLA met.
  const incMttdS = median(incidentList.map(i => i.dwellS).filter((x): x is number => x != null));
  const incMttrS = median(incidentList.map(i => i.respondS).filter((x): x is number => x != null));
  const slaJudgedInc = incidentList.filter(i => i.slaMet != null);
  const incSlaMet = slaJudgedInc.filter(i => i.slaMet).length;

  /** Escalation precision judged per INCIDENT: every distinct target is one row — a real
   *  incident (1, however many of its logs you escalated), the control log of a real
   *  incident (RELATED_CONTROL_CREDIT unless the incident is already credited), or a
   *  benign log (0). */
  const precisionOf = (escs: Ev[]): number | null => {
    const credit = new Map<string, number>();
    for (const e of escs) {
      const eid = eidOf(e);
      if (attackIds.has(eid)) { credit.set(`inc:${truth.get(eid)!.incident}`, 1); continue; }
      const inc = incidentOfEid(eid);
      if (inc) { const k = `inc:${inc}`; credit.set(k, Math.max(credit.get(k) ?? 0, RELATED_CONTROL_CREDIT)); continue; }
      credit.set(`evt:${eid}`, 0);
    }
    const vals = [...credit.values()];
    return vals.length ? Math.round((vals.reduce((s, n) => s + n, 0) / vals.length) * 100) : null;
  };

  // 0104: a seat removed before the start, or that left with no action, is not a player (ghost).
  const ghosts = new Set(roster.filter(r => isGhostMember(r, events)).map(r => r.user_id));
  const players = roster.filter(r => r.role !== "instructor" && r.role !== "observer" && !ghosts.has(r.user_id));

  // ── Work-division / backup metrics (one ordered pass over the log) ────────────
  // Reconstructs each analyst's live load to detect: (a) T1 take-overs — credited ONLY
  // when the previous holder was overloaded (≥ OVERLOAD_CASES) or their claim had gone
  // stale (> CLAIM_TTL_MS, an abandoned alert); a plain collision earns nothing — the
  // same spirit as (b) T2/T3 backup (acking while a same-role peer is overloaded); and
  // (c) overload EPISODES lasting ≥ OVERLOAD_MIN_MS, for the Manager's load balancing.
  const roleByUser = new Map(players.map(p => [p.user_id, p.role]));
  const takeoverByUser = new Map<string, number>();
  const backupAckByUser = new Map<string, number>();
  const liveLoad = new Map<string, number>();
  const overloadSince = new Map<string, number>();
  const episodes = new Map<string, { start: number; end: number }[]>();
  const claimHolder = new Map<string, { by: string; at: number }>(); // live claims
  const staleClaim = new Map<string, { by: string; at: number }>();  // expired, never released
  const caseOwner = new Map<string, string>();
  const bump = (u: string, d: number, ts: number) => {
    if (!u) return;
    const before = liveLoad.get(u) ?? 0; const v = Math.max(0, before + d); liveLoad.set(u, v);
    if (before < OVERLOAD_CASES && v >= OVERLOAD_CASES) overloadSince.set(u, ts);
    if (before >= OVERLOAD_CASES && v < OVERLOAD_CASES) { const s = overloadSince.get(u); if (s != null) { if (!episodes.has(u)) episodes.set(u, []); episodes.get(u)!.push({ start: s, end: ts }); } overloadSince.delete(u); }
  };
  let lastTs = startedMs;
  for (const e of events) {
    const ts = e.occurred_at ? Date.parse(e.occurred_at) : lastTs; lastTs = Math.max(lastTs, ts);
    for (const [eid, c] of claimHolder) if (runMs(c.at, ts) > CLAIM_TTL_MS) { bump(c.by, -1, addActive(c.at, CLAIM_TTL_MS, spans)); claimHolder.delete(eid); staleClaim.set(eid, c); }
    if (e.type === "alert.claimed") {
      const eid = eidOf(e); if (!eid) continue; const who = e.actor_id ?? "";
      const live = claimHolder.get(eid); const stale = staleClaim.get(eid);
      const prev = live ?? stale;
      if (prev && prev.by !== who) {
        const prevOverloaded = !!live && (liveLoad.get(live.by) ?? 0) >= OVERLOAD_CASES;
        const wasStale = !live && !!stale;
        if (prevOverloaded || wasStale) takeoverByUser.set(who, (takeoverByUser.get(who) ?? 0) + 1);
        if (live) bump(live.by, -1, ts);
      }
      staleClaim.delete(eid);
      if (!live || live.by !== who) bump(who, 1, ts);
      claimHolder.set(eid, { by: who, at: ts }); // re-claim refreshes the TTL
    } else if (e.type === "alert.released" || e.type === "disposition.set" || e.type === "escalation.requested") {   // same claim-ending rule as the server + activeClaims
      const eid = eidOf(e); if (!eid) continue;
      const prev = claimHolder.get(eid)?.by;
      if (prev) { bump(prev, -1, ts); claimHolder.delete(eid); }
      staleClaim.delete(eid);
    } else if (e.type === "escalation.acknowledged") {
      const eid = eidOf(e); const who = e.actor_id ?? ""; if (!eid) continue;
      if (selfOpened.has(eid)) continue;   // 0104: a case you opened yourself is no hand-off and no overload
      // Explicit backup take-over (0073 `takeover: true`) moves the case — same rule
      // as the live board's openLoadByUser; a plain second ack no longer happens.
      const prevOwner = caseOwner.get(eid);
      if (prevOwner) {
        if (!(e.payload as { takeover?: unknown }).takeover || prevOwner === who) continue;
        if (liveLoad.get(prevOwner) != null && (liveLoad.get(prevOwner) ?? 0) >= OVERLOAD_CASES) backupAckByUser.set(who, (backupAckByUser.get(who) ?? 0) + 1);
        bump(prevOwner, -1, ts); caseOwner.set(eid, who); bump(who, 1, ts);
        continue;
      }
      let teammateOverloaded = false; // a SAME-ROLE peer already drowning
      for (const [u, l] of liveLoad) if (u !== who && l >= OVERLOAD_CASES && roleByUser.get(u) === roleByUser.get(who)) { teammateOverloaded = true; break; }
      if (teammateOverloaded) backupAckByUser.set(who, (backupAckByUser.get(who) ?? 0) + 1);
      caseOwner.set(eid, who); bump(who, 1, ts);
    } else if (e.type === "escalation.resolved" || e.type === "escalation.bounced") {
      const eid = eidOf(e); const owner = eid ? caseOwner.get(eid) : undefined;
      if (owner) { bump(owner, -1, ts); caseOwner.delete(eid); }
    }
  }
  const ended = events.find(e => e.type === "session.ended");
  const endTs = Math.max(lastTs, ended?.occurred_at ? Date.parse(ended.occurred_at) : 0);
  for (const [u, s] of overloadSince) { if (!episodes.has(u)) episodes.set(u, []); episodes.get(u)!.push({ start: s, end: endTs }); }
  const realEpisodes = new Map([...episodes].map(([u, eps]) => [u, eps.filter(ep => runMs(ep.start, ep.end) >= OVERLOAD_MIN_MS)] as const).filter(([, eps]) => eps.length > 0));
  const backupByUser = new Map<string, number>();
  for (const p of players) backupByUser.set(p.user_id, (takeoverByUser.get(p.user_id) ?? 0) + (backupAckByUser.get(p.user_id) ?? 0));
  // Manager load balancing: of the analysts with a REAL overload episode, how many were
  // nudged during it (or within 5 min after)? Scores RESPONDING to overload, not volume.
  const NUDGE_GRACE = 5 * 60000;
  const nudges = events.filter(e => e.type === "coordination.nudge").map(e => ({ target: String((e.payload as { target?: string }).target), at: tsOf(e) }));
  const overloadedUsers = [...realEpisodes.keys()];
  const respondedTo = overloadedUsers.filter(u => nudges.some(n => n.target === u && (n.at == null || realEpisodes.get(u)!.some(ep => n.at! >= ep.start && n.at! <= addActive(ep.end, NUDGE_GRACE, spans)))));
  const loadBalanceRate = pct(respondedTo.length, overloadedUsers.length);

  // ── Help-desk tickets: the FIRST answer per ticket is judged on its decision; a later
  // answer to the same ticket earns nothing. Tickets = staff.inject kind "ticket".
  const tickets = events.filter(e => e.type === "staff.inject" && asStr((e.payload as { kind?: unknown }).kind) === "ticket")
    .map(e => ({ seq: e.seq, ts: tsOf(e), expected: expectedTicketDecision(e.payload) }));
  const ticketFirst = new Map<number, { actor: string; correct: boolean; ts: number | null; decision: string }>();
  const dupAnswersBy = new Map<string, number>();
  for (const a of events.filter(e => e.type === "ticket.answered")) {
    const p = a.payload as { ticket_seq?: unknown; decision?: unknown };
    let tk = p.ticket_seq != null ? tickets.find(t => t.seq === Number(p.ticket_seq)) : undefined;
    if (!tk && p.ticket_seq == null) { const at = tsOf(a); tk = tickets.find(t => !ticketFirst.has(t.seq) && (at == null || t.ts == null || t.ts <= at)) ?? tickets.find(t => t.ts == null || at == null || t.ts <= at); }
    if (!tk) continue;
    const who = a.actor_id ?? "";
    if (ticketFirst.has(tk.seq)) { dupAnswersBy.set(who, (dupAnswersBy.get(who) ?? 0) + 1); continue; }
    const decision = normDecision(p.decision);
    ticketFirst.set(tk.seq, { actor: who, correct: tk.expected == null || tk.expected === decision, ts: tsOf(a), decision });
  }
  const unansweredTickets = tickets.filter(t => !ticketFirst.has(t.seq)).length;

  // ── Elevations → hunts (T3). A hunt carrying the elevation's `event_id` answers it;
  // a legacy hunt with no event_id answers the latest elevation its author acked.
  const elevFirst = new Map<string, number | null>();
  for (const e of events) if (e.type === "elevation.requested") { const eid = eidOf(e); if (validEid(eid) && !elevFirst.has(eid)) elevFirst.set(eid, tsOf(e)); }
  const elevAckers = new Map<string, Set<string>>();
  const ackedInOrder = new Map<string, string[]>();
  const answeredBy = new Map<string, Set<string>>();
  for (const e of events) {
    const u = e.actor_id ?? "";
    if (e.type === "elevation.acknowledged") {
      const eid = eidOf(e); if (!elevFirst.has(eid)) continue;
      if (!elevAckers.has(eid)) elevAckers.set(eid, new Set()); elevAckers.get(eid)!.add(u);
      if (!ackedInOrder.has(u)) ackedInOrder.set(u, []); ackedInOrder.get(u)!.push(eid);
    } else if (e.type === "hunt.logged") {
      const set = answeredBy.get(u) ?? new Set<string>();
      const linked = eidOf(e);
      if (validEid(linked)) { if (elevFirst.has(linked)) set.add(linked); }
      else { const cand = [...(ackedInOrder.get(u) ?? [])].reverse().find(x => !set.has(x)); if (cand) set.add(cand); }
      answeredBy.set(u, set);
    } else if ((e.type === "t3.scope.entity" && ["confirmed", "cleared", "cannot_check"].includes(String((e.payload as { state?: unknown }).state)) && (e.payload as { entity_kind?: unknown }).entity_kind !== "account")
      || (e.type === "forensic.finding" && (e.payload as { kind?: unknown }).kind === "host_status")) {
      // 0112: resolving the elevated log's host in the scope register (confirmed, cleared or cannot check), or a host verdict on it, answers the elevation.
      const h = hostKey(asStr((e.payload as { entity?: unknown; host?: unknown }).entity) || asStr((e.payload as { host?: unknown }).host));
      if (!h) continue;
      const set = answeredBy.get(u) ?? new Set<string>();
      for (const eid of ackedInOrder.get(u) ?? []) if (!set.has(eid) && hostKey(truth.get(eid)?.host ?? "") === h) set.add(eid);
      answeredBy.set(u, set);
    }
  }
  const answeredAny = new Set([...answeredBy.values()].flatMap(s => [...s]));

  // ── Containment requests (T2 quality) — team-wide, ordered.
  const contEvents = events.filter(e => e.type === "containment.requested" || e.type === "containment.approved" || e.type === "containment.denied" || e.type === "containment.executed");
  const normTarget = (v: unknown) => asStr(v).trim().toLowerCase();
  /** 0.5 pending · 0.75 approved · 1.0 executed after approval · 0 denied; a request later
   *  re-targeted on the same case (a different target) is capped at 0.25. */
  const containmentCredit = (req: Ev): number => {
    const eid = eidOf(req); const idx = contEvents.indexOf(req); const target = normTarget((req.payload as { target?: unknown }).target);
    let credit = 0.5; let approved = false; let retargeted = false;
    for (let i = idx + 1; i < contEvents.length; i++) {
      const x = contEvents[i]; if (eidOf(x) !== eid) continue;
      if (x.type === "containment.requested") { if (normTarget((x.payload as { target?: unknown }).target) !== target) retargeted = true; break; }
      if (x.type === "containment.denied" && !approved) { credit = 0; break; }
      if (x.type === "containment.approved") { approved = true; credit = 0.75; }
      if (x.type === "containment.executed" && approved) { credit = 1; }
    }
    return retargeted ? Math.min(credit, 0.25) : credit;
  };
  const reportVerdictClass = (v: unknown) => { const s = asStr(v).toLowerCase(); return ["true_positive", "escalate", "suspicious", "tp"].includes(s) ? "attack" : ["false_positive", "benign", "fp"].includes(s) ? "benign" : null; };
  const caseTruth = (eid: string) => (!truth.has(eid) ? null : attackIds.has(eid) || incidentOfEid(eid) ? "attack" : "benign");

  // Bounced + acknowledged ⇒ the handoff loop was CLOSED (a bounce is an explicit answer).
  const escAckedIds = new Set(events.filter(e => e.type === "escalation.acknowledged").map(eidOf));
  const escBouncedIds = new Set(events.filter(e => e.type === "escalation.bounced").map(eidOf));
  const escResolvedIds = new Set(events.filter(e => e.type === "escalation.resolved").map(eidOf));

  // Team-wide action counts (for firstAction / contribution only).
  const mgmtInjects = events.filter(e => e.type === "staff.inject" && String((e.payload as { kind?: string }).kind) === "mgmt_pressure");
  const tms = (es: Ev[]) => es.map(e => (e.occurred_at ? Date.parse(e.occurred_at) : NaN)).filter(n => Number.isFinite(n));

  // ── v3: first triage action per log (any analyst) + per-log SLA ───────────────
  // "Triaged" = the first disposition OR escalation anyone made on the log.
  const firstTriage = new Map<string, number>();
  for (const e of events) {
    if (e.type !== "disposition.set" && e.type !== "escalation.requested" && !isAttach(e)) continue;
    if (e.type === "disposition.set" && !isValidDisp(e)) continue;
    const eid = eidOf(e); const t = tsOf(e); if (!truth.has(eid) || t == null) continue;
    if (!firstTriage.has(eid) || t < firstTriage.get(eid)!) firstTriage.set(eid, t);
  }
  const sevOf = (eid: string) => (feedSev.get(eid) || "informational").toLowerCase();
  const labelOf = (eid: string) => (truth.get(eid)?.label ?? "event").slice(0, 140);
  const truthClass = (eid: string): "attack" | "related" | "benign" => attackIds.has(eid) ? "attack" : incidentOfEid(eid) ? "related" : "benign";
  const missItem = (eid: string, detail?: string): MissItem => { const tech = techIds(truth.get(eid)?.technique ?? "")[0]; return { label: labelOf(eid), severity: sevOf(eid), arrivedS: relS(feedTs.get(eid) ?? null), ...(detail ? { detail } : {}), ...(tech ? { technique: tech } : {}) }; };
  const escalatedBy = new Map<string, Set<string>>();   // eid → who escalated it
  for (const e of escReq) { const eid = eidOf(e); if (!escalatedBy.has(eid)) escalatedBy.set(eid, new Set()); escalatedBy.get(eid)!.add(e.actor_id ?? ""); }
  const caughtByAnyone = (eid: string) => escalatedBy.has(eid) || attachedEids.has(eid) || markedAttack.has(eid);
  const escOutcome = (eid: string): ReportedItem["outcome"] =>
    escResolvedIds.has(eid) ? "resolved" : escBouncedIds.has(eid) ? "bounced" : escAckedIds.has(eid) ? "acknowledged" : "open";

  const detectedIncidents = new Set(incidentList.filter(i => i.detected).map(i => i.id));
  const t1Count = players.filter(p => p.role === "t1" && p.status !== "left").length || players.filter(p => p.role === "t1").length;
  // Logs that needed triage: medium+ severity, attack rows, or triaged by anyone (fair-share base).
  const triageWorthy = [...feedSev.keys()].filter(eid => ["medium", "high", "critical"].includes((feedSev.get(eid) || "").toLowerCase()) || attackIds.has(eid) || firstTriage.has(eid)).length;
  // Update injects with their real kind (mergeAnswers restores false_lead / twist).
  const updateInjects = events.filter(e => e.type === "staff.inject" && ["false_lead", "twist"].includes(asStr((e.payload as { kind?: unknown }).kind)))
    .map(e => ({ seq: e.seq, kind: asStr((e.payload as { kind?: unknown }).kind), ts: tsOf(e) }));
  /** Time left after something fired before the shift ended: under END_GRACE_MS it is too late to judge (Sdema review 2026-10-25). */
  const tooLate = (t: number | null) => t != null && runMs(t, endTs) < END_GRACE_MS;
  // Tier-3 forensic work, graded against the truth (views rebuilt from what the players saw).
  const forensic = computeForensicReview({ events, publicEvents: opts.publicEvents ?? null, sessionId: opts.sessionId ?? "", attackIds, roster: players, endMs: endTs, relS });
  // Per attack: the team's first catch, first escalation, its highest-severity log time (the SLA
  // anchor), whether it touched a host and whether it was contained (the per-analyst timings).
  const incDetectAt = new Map<string, number>(); const incEscalateAt = new Map<string, number>(); const incAnchor = new Map<string, number>();
  for (const [eid, t] of [...escalatedAttack, ...markedAttack]) { const inc = incidentOfEid(eid); if (inc && Number.isFinite(t) && t < (incDetectAt.get(inc) ?? Infinity)) incDetectAt.set(inc, t); }
  for (const e of escReq) { const inc = attackIds.has(eidOf(e)) ? incidentOfEid(eidOf(e)) : null; const t = tsOf(e); if (inc && t != null && t < (incEscalateAt.get(inc) ?? Infinity)) incEscalateAt.set(inc, t); }
  for (const inc of incidents.values()) {
    const top = Math.max(...inc.attackEids.map(e => sevRank(truth.get(e)?.severity ?? "")));
    const ts = inc.attackEids.filter(e => sevRank(truth.get(e)?.severity ?? "") === top).map(e => truth.get(e)?.ts).filter((t): t is number => t != null && Number.isFinite(t));
    const a = ts.length ? Math.min(...ts) : inc.firstSeen; if (a != null) incAnchor.set(inc.id, a);
  }
  const incHasHost = new Set([...attackHosts.values()].flatMap(h => [...h.incidents]));
  // 0104: every isolation request, its answer and the delay, judged by the isolation rule.
  const isoRequests: IsolationRequestItem[] = isolationRequests(events).map(r => {
    const at = r.at ? Date.parse(r.at) : null; const ans = r.answeredAt ? Date.parse(r.answeredAt) : null;
    const compromised = attackHosts.has(hostKey(r.host));
    return {
      host: r.host, requestedBy: r.requestedBy, requestedS: relS(at), reason: r.reason.slice(0, 300), state: r.state,
      answeredBy: r.answeredBy, answeredS: relS(ans),
      delayS: at == null ? null : Math.max(0, Math.round(runMs(at, ans ?? endTs) / 1000)),
      verdict: compromised ? "compromised" : "clean", requestRight: compromised,
      answerRight: r.state === "pending" ? null : r.state === "approved" ? compromised : !compromised,
    };
  });
  const incContained = new Set(incidentList.filter(i => i.contained).map(i => i.id));
  const perUser: UserReport[] = players.map(m => {
    const mine = events.filter(e => e.actor_id === m.user_id);
    // event.opened carries { event_id, dwell_ms }; count DISTINCT ids opened, max dwell per id.
    const openedEvents = mine.filter(e => e.type === "event.opened");
    const dwellByEid = new Map<string, number>();
    for (const e of openedEvents) {
      const eid = eidOf(e); if (!eid) continue;
      const d = Number((e.payload as { dwell_ms?: number }).dwell_ms ?? 0);
      dwellByEid.set(eid, Math.max(dwellByEid.get(eid) ?? 0, Number.isFinite(d) ? d : 0));
    }
    const opened = dwellByEid.size || openedEvents.length;
    const dwellVals = [...dwellByEid.values()].filter(d => d > 0);
    const avgDwellS = dwellVals.length ? Math.round(dwellVals.reduce((s, d) => s + d, 0) / dwellVals.length / 1000) : null;

    // Accuracy over DISTINCT logs keeping the LATEST verdict (a wrong→right correction
    // never costs score). corrections = logs first called at zero credit and later
    // fixed to ≥ half credit (e.g. benign→suspicious on an attack is a real correction).
    const disp = mine.filter(isValidDisp);
    const latestVerdict = new Map<string, string>();
    const everZero = new Set<string>(); const corrected = new Set<string>();
    for (const d of disp) {
      const eid = eidOf(d); const v = verdictOf(d); const c = verdictCredit(eid, v);
      if (c === 0) everZero.add(eid); else if (everZero.has(eid) && c >= 0.5) corrected.add(eid);
      latestVerdict.set(eid, v);
    }
    const distinctDisp = latestVerdict.size;
    let credit = 0; let dispCorrect = 0; let dispUnopened = 0; let dispWrong = 0;
    for (const [eid, v] of latestVerdict) {
      const c = verdictCredit(eid, v); if (c === 1) dispCorrect++; else if (c === 0) dispWrong++;
      const wasOpened = !telemetry || dwellByEid.has(eid);
      if (!wasOpened) dispUnopened++;
      credit += c * (wasOpened ? 1 : UNOPENED_DISPOSITION_WEIGHT);
    }
    const correctionsCount = corrected.size;

    // Balanced accuracy (see SEV_WEIGHT). Escalating an attack log is an attack call (full
    // credit) even without a separate verdict; a benign/control log keeps its verdict credit.
    const myHandOffs = mine.filter(e => e.type === "escalation.requested" || isAttach(e));
    const myAttackEsc = new Set(myHandOffs.map(eidOf).filter(eid => attackIds.has(eid)));
    const openFactor = (eid: string) => (!telemetry || dwellByEid.has(eid) ? 1 : UNOPENED_DISPOSITION_WEIGHT);
    let atkNum = 0, atkDen = 0, benNum = 0, benDen = 0;
    const atkHandled = new Set<string>([...myAttackEsc, ...[...latestVerdict.keys()].filter(eid => attackIds.has(eid))]);
    for (const eid of atkHandled) {
      const w = sevWeight(truth.get(eid)?.severity ?? "");
      const c = myAttackEsc.has(eid) ? 1 : verdictCredit(eid, latestVerdict.get(eid)!);
      atkNum += w * c * openFactor(eid); atkDen += w;
    }
    // Opened an attack log, took no action, and nobody else caught it: a weighted miss, counted
    // ONCE per incident at its most severe log (2026-10-18 review: an analyst who correctly called
    // two attack logs scored 0 because every other log of the attacks he opened counted as a miss,
    // which punished reading). A missed piece of an incident the team did detect weighs half.
    const walkedInc = new Map<string, number>();
    for (const eid of dwellByEid.keys()) {
      if (!attackIds.has(eid) || atkHandled.has(eid) || caughtByAnyone(eid)) continue;
      const inc = incidentOfEid(eid);
      const key = inc ?? `solo:${eid}`;
      if (inc && [...atkHandled].some(h => incidentOfEid(h) === inc)) continue;   // you already acted on this incident
      const w = sevWeight(truth.get(eid)?.severity ?? "") * (inc && detectedIncidents.has(inc) ? DETECTED_INCIDENT_MISS_WEIGHT : 1);
      walkedInc.set(key, Math.max(walkedInc.get(key) ?? 0, w));
    }
    for (const w of walkedInc.values()) atkDen += w;
    // QA-TEAM-3: escalating a benign log is a wrong call whatever its verdict (it used
    // to cost only the 1-of-9 precision cell, so flooding Tier-2 scored ~78%).
    const myBenignEsc = new Set(myHandOffs.map(eidOf).filter(eid => truth.has(eid) && !attackIds.has(eid)));
    for (const [eid, v] of latestVerdict) {
      if (attackIds.has(eid)) continue;
      benNum += (myBenignEsc.has(eid) ? 0 : verdictCredit(eid, v)) * openFactor(eid); benDen += 1;
    }
    for (const eid of myBenignEsc) if (!latestVerdict.has(eid)) benDen += 1;
    // QA-TEAM-2: real attack logs this analyst called malicious that NOBODY escalated.
    const attackNotHandedOff = [...latestVerdict].filter(([eid, v]) => attackIds.has(eid)
      && (v === "true_positive" || v === "suspicious") && !escalatedAttack.has(eid)).length;
    // Disposition accuracy is Tier-1's measure (only Tier-1 dispositions logs): a Tier-2 / Tier-3
    // reads the feed to investigate and is judged on reports, scope and hunts instead (2026-10-18:
    // a Tier-2 with a perfect incident report showed "attack handling 0").
    const isT1 = m.role === "t1";
    const attackHandling = isT1 && atkDen ? Math.round((atkNum / atkDen) * 100) : null;
    const benignAcc = isT1 && benDen ? Math.round((benNum / benDen) * 100) : null;
    const dispAcc = attackHandling != null && benignAcc != null ? Math.round((attackHandling + benignAcc) / 2)
      : attackHandling ?? benignAcc;
    const dispNoAttack = attackHandling == null && benignAcc != null;
    // Share of the load (Tier-1): distinct logs you triaged vs a fair share of the logs that needed triage.
    const loadHandled = new Set<string>([...latestVerdict.keys(), ...myHandOffs.map(eidOf).filter(eid => truth.has(eid))]).size;
    const loadFair = isT1 && t1Count > 0 ? triageWorthy / t1Count : 0;
    // Blind calls: dispositions made within BLIND_CALL_MS of opening the log (or never opened).
    const blindCalls = telemetry ? [...latestVerdict.keys()].filter(eid => (dwellByEid.get(eid) ?? 0) < BLIND_CALL_MS).length : 0;
    const readFirstPct = telemetry && latestVerdict.size ? Math.round(((latestVerdict.size - blindCalls) / latestVerdict.size) * 100) : null;
    // Update injects this analyst judged right (inject.responded), of those fired while seated.
    const inboxEra = startedMs >= ACTION_INBOX_SINCE_MS;
    const responseTo = (u: { seq: number }) => events.find(x => x.type === "inject.responded" && x.actor_id === m.user_id && Number((x.payload as { inject_seq?: unknown }).inject_seq) === u.seq);
    // Judged: what the analyst answered, and a twist they left unanswered with time to act. A decoy
    // left alone is not a mistake (not escalating it is the right behaviour), and an update fired in
    // the last minutes of the shift is not judged unless they answered it.
    const myUpdates = (inboxEra && ["t1", "t2", "t3", "de", "ti"].includes(m.role) ? updateInjects : [])
      .filter(u => !!responseTo(u) || (u.kind !== "false_lead" && !tooLate(u.ts)));
    const updatesAnswered = myUpdates.filter(u => {
      const r = responseTo(u);
      const d = r ? asStr((r.payload as { decision?: unknown }).decision) : "";
      return u.kind === "false_lead" ? d === "benign" : d === "rescope" || d === "investigate";
    }).length;
    const updatesPct = myUpdates.length ? pct(updatesAnswered, myUpdates.length) : null;
    const noMgr = !players.some(p => (p.role === "mgr" || p.role === "lead") && p.status !== "left");
    const mgmtNoMgrPct = inboxEra && noMgr && m.role === "t2" && mgmtInjects.length
      ? pct(mgmtInjects.filter(it => { const at = tsOf(it); return events.some(x => x.type === "inject.responded" && x.actor_id === m.user_id && Number((x.payload as { inject_seq?: unknown }).inject_seq) === it.seq && at != null && tsOf(x) != null && runMs(at, tsOf(x)!) <= 15 * 60000); }).length, mgmtInjects.length)
      : null;
    const loadSharePct = loadFair > 0 ? Math.round((loadHandled / loadFair) * 100) : null;
    const dwellTooShort = telemetry && avgDwellS != null && avgDwellS < MIN_EVIDENCE_DWELL_S && distinctDisp > 0;

    const esc = mine.filter(e => e.type === "escalation.requested");
    const escQuality = esc.length ? Math.round(esc.reduce((s, e) => s + escQualityScore(e.payload), 0) / esc.length) : null;
    // QA H2/M6: activity counts DISTINCT work — the same log re-judged, the same escalation
    // re-acknowledged, the same action repeated, a free-text note: none of them farm XP.
    const acks = new Set(mine.filter(e => e.type === "escalation.acknowledged").map(eidOf)).size;
    const myContReq = mine.filter(e => e.type === "containment.requested");
    const contDecided = new Set(mine.filter(e => e.type === "containment.approved" || e.type === "containment.denied").map(eidOf)).size;
    const roleActions = new Set(mine.filter(e => ROLE_ACTION_TYPES.has(e.type) && e.type !== "note.added").map(e => `${e.type}:${eidOf(e)}`)).size;
    const actionTimes = mine.filter(e => e.occurred_at && e.type !== "member.ready").map(e => Date.parse(e.occurred_at!));
    const firstActionS = actionTimes.length ? relS(Math.min(...actionTimes)) : null;
    const contribution = Math.min(100, opened * 3 + distinctDisp * 6 + esc.length * 15 + acks * 10 + myContReq.length * 15 + contDecided * 20 + roleActions * 15);

    const escPrecision = esc.length ? precisionOf(esc) : null;
    const handEsc = esc.filter(e => !selfOpened.has(eidOf(e)));
    const escAckRate = handEsc.length ? pct(handEsc.filter(e => { const id = eidOf(e); return escAckedIds.has(id) || escBouncedIds.has(id); }).length, handEsc.length) : null;
    const triageMin = median(disp.map(d => {
      const eid = eidOf(d); const sev = feedSev.get(eid); if (sev !== "high" && sev !== "critical") return null;
      const ft = feedTs.get(eid); const dt = tsOf(d);
      return ft != null && dt != null ? runMs(ft, dt) / 60000 : null;
    }).filter((x): x is number => x != null && x >= 0));
    const ackedWaits = mine.filter(e => e.type === "escalation.acknowledged" && !selfOpened.has(eidOf(e))).map(e => {
      const at = tsOf(e); if (at == null) return null; const rt = reqBefore(escTimes, eidOf(e), at);
      return rt != null ? runMs(rt, at) / 60000 : null;
    }).filter((x): x is number => x != null && x >= 0);
    // An escalation no Tier-2/3 ever picked up waited until the end: that wait is the case team's
    // (it used to count against nobody), unless it arrived in the last minutes of the shift.
    const unpickedWaits = m.role === "t2" || m.role === "t3"
      ? [...escTimes.entries()].filter(([eid]) => !selfOpened.has(eid) && !escAckedIds.has(eid) && !escBouncedIds.has(eid) && !escResolvedIds.has(eid))
        .map(([, ts]) => ts[0]).filter(t => !tooLate(t)).map(t => runMs(t, endTs) / 60000)
      : [];
    const ackLatencyMin = median([...ackedWaits, ...unpickedWaits]);
    const myIsoAnswers = isoRequests.filter(r => r.answeredBy === m.user_id);
    const approvalLatencyMin = median([...mine.filter(e => e.type === "containment.approved").map(e => {
      const at = tsOf(e); if (at == null) return null; const rt = reqBefore(contTimes, eidOf(e), at);
      return rt != null ? runMs(rt, at) / 60000 : null;
    }), ...myIsoAnswers.map(r => (r.delayS != null ? r.delayS / 60 : null))].filter((x): x is number => x != null && x >= 0));

    // T3 hunts.
    const hunts = mine.filter(e => e.type === "hunt.logged");
    const huntTech = hunts.filter(e => techIds((e.payload as { technique?: unknown }).technique).length > 0).length;
    const huntQuality = hunts.length ? Math.round(hunts.reduce((s, e) => s + huntQualityScore(e.payload, caseEntities, caseTechBases), 0) / hunts.length) : null;
    const noteCount = mine.filter(e => e.type === "note.added").length;
    const myAnswered = answeredBy.get(m.user_id) ?? new Set<string>();
    const myAckedElev = [...elevAckers].filter(([, us]) => us.has(m.user_id)).map(([k]) => k);
    const orphanElev = [...elevFirst.keys()].filter(k => !elevAckers.has(k) && !answeredAny.has(k));
    const elevDenom = new Set([...myAckedElev, ...myAnswered, ...orphanElev]);
    const elevAnsweredPct = pct([...elevDenom].filter(k => myAnswered.has(k)).length, elevDenom.size);

    // DE rules.
    const rules = mine.filter(e => e.type === "rule.published");
    const ruleMatched = rules.reduce((s, e) => s + Number((e.payload as { matched?: number }).matched ?? 0), 0);
    const ruleTechniques = new Set(rules.map(e => String((e.payload as { technique?: string }).technique ?? "")).filter(Boolean)).size;
    const ruleDocRate = rules.length ? pct(rules.filter(e => String((e.payload as { keyword?: string }).keyword ?? "").trim()).length, rules.length) : null;

    // TI — substance, not non-empty fields.
    const intel = mine.filter(e => e.type === "intel.published");
    const intelAttrib = intel.length ? pct(intel.filter(e => {
      const p = e.payload as Record<string, unknown>;
      if (!substantive(p.actor)) return false;
      const related = techIds(p.technique).some(t => caseTechBases.has(techBase(t)))
        || mentions(`${asStr(p.technique)} ${asStr(p.ioc)}`, caseEntities);
      return related;
    }).length, intel.length) : null;
    const nextEvaluable = intel.map(e => {
      const at = tsOf(e);
      const later = [...attackIds].map(id => truth.get(id)!).filter(t => at == null || t.ts == null || t.ts > at);
      if (!later.length) return null; // nothing arrived afterwards — can't judge this prediction
      const p = e.payload as Record<string, unknown>;
      const nx = asStr(p.next_expected);
      if (!substantive(nx, 3)) return false;
      const laterBases = new Set(later.flatMap(t => techIds(t.technique).map(techBase)));
      const laterTactics = [...new Set(later.map(t => t.tactic.trim().toLowerCase()).filter(s => s.length >= 5))];
      const laterTokens = [...new Set(later.flatMap(t => [...t.tokens]))].filter(k => !isCommon(k));
      return techIds(nx).some(t => laterBases.has(techBase(t))) || mentions(nx, laterTactics) || mentions(nx, laterTokens);
    }).filter((x): x is boolean => x != null);
    const intelNext = nextEvaluable.length ? pct(nextEvaluable.filter(Boolean).length, nextEvaluable.length) : null;
    const withIoc = intel.filter(e => asStr((e.payload as { ioc?: unknown }).ioc).trim().length >= 3);
    const attackTokenSet = new Set(caseEntities);
    const iocPrecision = withIoc.length ? pct(withIoc.filter(e => {
      const ioc = asStr((e.payload as { ioc?: unknown }).ioc).trim().toLowerCase();
      return attackTokenSet.has(ioc) || caseEntities.some(k => k.length >= 6 && (k.includes(ioc) || ioc.includes(k)));
    }).length, withIoc.length) : null;

    // T2 containment + report.
    const contReason = myContReq.length ? pct(myContReq.filter(e => String((e.payload as { reason?: string }).reason ?? "").trim().length >= 10).length, myContReq.length) : null;
    const contQuality = myContReq.length ? Math.round((myContReq.reduce((s, e) => s + containmentCredit(e), 0) / myContReq.length) * 100) : null;
    const reports = mine.filter(e => e.type === "report.submitted");
    const reportQuality = reports.length ? Math.round(reports.reduce((s, e) => s + reportQualityScore(e.payload), 0) / reports.length) : null;
    const judged = reports.map(e => { const t = caseTruth(eidOf(e)); const v = reportVerdictClass((e.payload as { verdict?: unknown }).verdict); return t && v ? t === v : null; }).filter((x): x is boolean => x != null);
    const reportAcc = judged.length ? pct(judged.filter(Boolean).length, judged.length) : null;

    // Scope (dims = hosts/users/techniques filled in this user's best scope event).
    const dimsOf = (e: Ev) => { const p = e.payload as { hosts?: string[]; users?: string[]; techniques?: string[] }; return (p.hosts?.length ? 1 : 0) + (p.users?.length ? 1 : 0) + (p.techniques?.length ? 1 : 0); };
    const scopeSets = mine.filter(e => e.type === "scope.set");
    const scopeConfirms = mine.filter(e => e.type === "scope.confirmed");
    const scopeSetDims = scopeSets.length ? Math.max(...scopeSets.map(dimsOf)) : 0;
    const scopeConfirmDims = scopeConfirms.length ? Math.max(...scopeConfirms.map(dimsOf)) : 0;
    // 0112: the shared Tier-3 scope register, graded for every Tier-3 who worked it.
    let scopeAcc: number | null = null, scopeFound = 0, scopeRight = 0, scopeConfirmedN = 0, readinessCorrect = 0, readinessJudged = 0;
    const attackHostsUntil = (t: number) => new Set([...truth.values()].filter(x => x.isAttack && x.host && (x.ts == null || x.ts <= t)).map(x => hostKey(x.host)));
    const allAttackHosts = attackHostsUntil(Infinity);
    const workedRegister = m.role === "t3" && mine.some(e => e.type === "t3.scope.entity" || (e.type === "forensic.finding" && (e.payload as { kind?: unknown }).kind === "host_status"));
    if (workedRegister && allAttackHosts.size) {
      const conf = new Set(buildRegister(events).filter(r => r.kind === "host" && r.state === "confirmed").map(r => r.key));
      scopeConfirmedN = conf.size;
      scopeFound = [...allAttackHosts].filter(h => conf.has(h)).length;
      scopeRight = [...conf].filter(h => allAttackHosts.has(h)).length;
      const recall = (100 * scopeFound) / allAttackHosts.size;
      const precision = conf.size ? (100 * scopeRight) / conf.size : 0;
      scopeAcc = Math.round((recall + precision) / 2);
    }
    // Stage C: the open lead (truth merged after the session ends) and judged consults / closure reviews.
    let leadOutcome: "right" | "wrong" | "open" | null = null, leadDetail = "";
    const leadEv = m.role === "t3" ? events.find(e => e.type === "staff.inject" && (e.payload as { kind?: unknown }).kind === "t3_lead") : undefined;
    const leadTruth = leadEv ? asStr((leadEv.payload as { lead_truth?: unknown }).lead_truth) : "";
    if (leadEv && (leadTruth === "compromised" || leadTruth === "clean")) {
      const lh = hostKey(asStr((leadEv.payload as { host?: unknown }).host));
      const st = buildRegister(events).find(r => r.kind === "host" && r.key === lh)?.state ?? null;
      const right = (leadTruth === "compromised" && st === "confirmed") || (leadTruth === "clean" && st === "cleared");
      leadOutcome = !st || st === "suspected" ? "open" : right ? "right" : "wrong";
      leadDetail = `${st ? st.replace("_", " ") : "not opened"}; it was ${leadTruth}`;
    }
    // Stage E: each case's latest close-out by this Tier-3, item by item against that case's own attack
    // (2026-12-04: a shift runs several attacks; before cases, every close-out was judged against the first one).
    let closeoutPct: number | null = null, closeoutDetail = "";
    const attackTruth = [...truth.entries()].filter(([, t]) => t.isAttack).sort((a, b) => (a[1].ts ?? Infinity) - (b[1].ts ?? Infinity));
    const myCloseouts = m.role === "t3" ? closeoutsOf(events).filter(x => x.by === m.user_id) : [];
    if (myCloseouts.length && attackTruth.length) {
      const t3cases = t3CasesOf(events);
      const evBySeq = new Map(events.map(e => [e.seq, e]));
      const latestByCase = new Map<number | "shift", (typeof myCloseouts)[number]>();
      for (const x of myCloseouts) { const ev = evBySeq.get(x.seq); latestByCase.set((ev && caseSeqOf(ev, t3cases)) ?? "shift", x); }
      const incidents = [...new Set(attackTruth.map(([, t]) => t.incident))];
      // The attack a case is about: the one with the most rows on the case's hosts (and its first host).
      const incidentOf = (caseKey: number | "shift", firstHost: string) => {
        const hosts = caseKey === "shift" ? new Set<string>() : caseHostKeys(events, caseKey);
        if (firstHost) hosts.add(hostKey(firstHost));
        let best = attackTruth[0][1].incident, bestN = 0;
        for (const inc of incidents) {
          const n = attackTruth.filter(([, t]) => t.incident === inc && t.host && hosts.has(hostKey(t.host))).length;
          if (n > bestN) { best = inc; bestN = n; }
        }
        return best;
      };
      const parts: { label: string; pct: number; detail: string }[] = [];
      for (const [caseKey, co] of latestByCase) {
        const incident = incidentOf(caseKey, co.firstHost);
        const items: [string, number][] = [];
          const primary = attackTruth.filter(([, t]) => t.incident === incident);
        const pz = primary[0][1];
        const ia = primary.find(([, t]) => /initial.?access/i.test(t.tactic)) ?? primary[0];
        const vTruth = vectorOfTechnique(ia[1].technique);
        if (vTruth && co.vector !== "cannot_determine") items.push(["entry vector", co.vector === vTruth ? 1 : 0]);
        if (pz.host && co.vector !== "cannot_determine") items.push(["first host", hostKey(co.firstHost) === hostKey(pz.host) ? 1 : 0]);
        const payloadOf = new Map(feed.map(fe => [fid(fe), fe.payload as Record<string, unknown>]));
        const attackText = primary.map(([eid]) => { try { return JSON.stringify(payloadOf.get(eid) ?? {}).toLowerCase(); } catch { return ""; } });
        const accountsTruth = new Set<string>();
        for (const [eid] of primary) {
          const p = payloadOf.get(eid) ?? {}; const u = (p.user ?? {}) as Record<string, unknown>; const pr = (p.process ?? {}) as Record<string, unknown>;
          for (const v of [p.user_email, u.email, u.name, pr.user]) { const s2 = asStr(v).toLowerCase().trim(); if (s2.length >= 3 && !/^(system|nt authority|local service|network service)/.test(s2)) accountsTruth.add(s2); }
        }
        const hitAcct = (a: string) => { const k = a.toLowerCase().trim(); return k.length >= 3 && [...accountsTruth].some(t => t.includes(k) || k.includes(t)); };
        if (co.reset.length || accountsTruth.size) {
          const right = co.reset.filter(hitAcct).length;
          const precision = co.reset.length ? right / co.reset.length : 0;
          const recall = accountsTruth.size ? Math.min(1, right / accountsTruth.size) : (co.reset.length ? 0 : 1);
          items.push(["accounts to reset", (precision + recall) / 2]);
        }
        if (co.block.length) items.push(["indicators to block", co.block.filter(b => b.length >= 3 && attackText.some(t => t.includes(b.toLowerCase()))).length / co.block.length]);
        if (primary.some(([, t]) => PERSISTENCE_TECH.test(t.technique))) {
          const removed = events.filter(e => co.remove.includes(e.seq) && e.type === "forensic.finding");
          const attackHosts = new Set(primary.map(([, t]) => hostKey(t.host)).filter(Boolean));
          items.push(["persistence removed", removed.length && removed.every(e => attackHosts.has(hostKey(asStr((e.payload as { host?: unknown }).host)))) ? 1 : 0]);
        }
        if (co.detection.trim().length >= 3) {
          let atk = 0, ben = 0;
          for (const fe of feed) {
            if (!eventMatchesSearch(fe.payload as unknown as LiveEvent, co.detection)) continue;
            if (truth.get(fid(fe))?.isAttack) atk++; else ben++;
          }
          items.push(["detection", atk === 0 ? 0 : ben === 0 ? 1 : ben <= atk ? 0.5 : 0]);
        }
        if (!items.length) continue;
        const caseN = caseKey === "shift" ? null : t3cases.find(c => c.seq === caseKey)?.n ?? null;
        parts.push({ label: caseN ? `Case ${caseN}` : "", pct: (100 * items.reduce((a2, [, v]) => a2 + v, 0)) / items.length,
          detail: items.map(([k, v]) => `${k} ${v >= 1 ? "right" : v > 0 ? "partly right" : "wrong"}`).join(", ") });
      }
      if (parts.length) {
        closeoutPct = Math.round(parts.reduce((a2, x) => a2 + x.pct, 0) / parts.length);
        closeoutDetail = parts.map(x => (x.label ? `${x.label}: ${x.detail}` : x.detail)).join("; ");
      }
    }
    let authorityCorrect = 0, authorityJudged = 0;
    const consultEid = new Map(events.filter(e => e.type === "consult.asked").map(e => [e.seq, asStr((e.payload as { event_id?: unknown }).event_id)]));
    for (const e of mine) {
      const p = e.payload as Record<string, unknown>;
      let eid = "", call: boolean | null = null;
      if (e.type === "consult.answered" && (p.answer === "infected" || p.answer === "not_infected")) { eid = consultEid.get(Number(p.consult_seq)) ?? ""; call = p.answer === "infected"; }
      else if (e.type === "review.verdict" && (p.decision === "reopen" || p.decision === "agree")) { eid = asStr(p.event_id); call = p.decision === "reopen"; }
      const t = eid ? truth.get(eid) : undefined;
      if (call == null || !t) continue;
      authorityJudged++;
      if (call === t.isAttack) authorityCorrect++;
    }
    for (const v of readinessOf(events).filter(r => r.by === m.user_id && r.verdict !== "unknown")) {
      const seen = attackHostsUntil(v.atMs ?? Infinity);
      if (!seen.size) continue;
      const confAt = new Set(buildRegister(events.filter(e => e.seq <= v.seq)).filter(r => r.kind === "host" && r.state === "confirmed").map(r => r.key));
      const covered = [...seen].every(h => confAt.has(h));
      readinessJudged++;
      if ((v.verdict === "ready") === covered) readinessCorrect++;
    }
    const decisions = mine.filter(e => e.type === "decision.logged");
    const decisionRationaleRate = decisions.length ? pct(decisions.filter(e => String((e.payload as { rationale?: string }).rationale ?? "").trim().length >= 5).length, decisions.length) : null;

    // Help-desk: correct first answers ÷ (my first answers + tickets nobody answered).
    const myFirst = [...ticketFirst.values()].filter(a => a.actor === m.user_id);
    const helpDenom = myFirst.length + (m.role === "t1" ? unansweredTickets : 0);
    const helpdeskPct = helpDenom ? pct(myFirst.filter(a => a.correct).length, helpDenom) : null;
    const helpdeskDupOnly = !myFirst.length && (dupAnswersBy.get(m.user_id) ?? 0) > 0;

    const sitrepCount = mine.filter(e => e.type === "sitrep.sent").length;
    // T3 hypothesis→conclusion: per scope confirmation, the LATEST hunt before it → it.
    const huntTs = tms(hunts).sort((a, b) => a - b);
    const huntToConfirmMin = median(tms(scopeConfirms).map(ct => { let best: number | null = null; for (const h of huntTs) if (h <= ct) best = h; return best != null ? runMs(best, ct) / 60000 : null; }).filter((x): x is number => x != null));
    const caseAssigns = mine.filter(e => e.type === "case.assigned");
    const caseOwnedMin = tms(caseAssigns).length ? Math.max(0, runMs(startedMs, Math.min(...tms(caseAssigns))) / 60000) : null;
    // Mgmt pressure: each inject paired one-to-one with a DISTINCT following SITREP (≤15 min).
    const injTs = tms(mgmtInjects).sort((a, b) => a - b);
    const sitrepPool = tms(mine.filter(e => e.type === "sitrep.sent")).sort((a, b) => a - b);
    const MGMT_WINDOW = 15 * 60000;
    let mgmtAnswered = 0;
    for (const it of injTs) { const idx = sitrepPool.findIndex(st => st >= it && runMs(it, st) <= MGMT_WINDOW); if (idx !== -1) { mgmtAnswered++; sitrepPool.splice(idx, 1); } }
    const mgmtRespondedRate = pct(mgmtAnswered, mgmtInjects.length);

    // ── v3: SLA per reported event ──
    const firstEsc = new Map<string, number>();
    for (const e of esc) { const eid = eidOf(e); const t = tsOf(e); if (!truth.has(eid) || t == null) continue; if (!firstEsc.has(eid) || t < firstEsc.get(eid)!) firstEsc.set(eid, t); }
    const firstDispHigh = new Map<string, { t: number; v: string }>();
    for (const d of disp) {
      const eid = eidOf(d); const t = tsOf(d); const sev = sevOf(eid);
      if (t == null || firstEsc.has(eid) || (sev !== "high" && sev !== "critical")) continue;
      if (!firstDispHigh.has(eid) || t < firstDispHigh.get(eid)!.t) firstDispHigh.set(eid, { t, v: verdictOf(d) });
    }
    const asItem = (eid: string, t: number, kind: ReportedItem["kind"], verdict?: string): ReportedItem => {
      const arr = feedTs.get(eid) ?? null; const sev = sevOf(eid); const slaS = slaSecFor(sev);
      const responseS = arr != null ? Math.max(0, Math.round(runMs(arr, t) / 1000)) : null;
      return {
        label: labelOf(eid), severity: sev, kind, arrivedS: relS(arr), actedS: relS(t), responseS, slaS,
        withinSla: responseS == null || (kind === "escalation" && selfOpened.has(eid)) ? null : responseS <= slaS, truth: truthClass(eid),
        ...(kind === "escalation" ? { outcome: escOutcome(eid), ...(selfOpened.has(eid) ? { selfOpened: true } : {}) } : {}), ...(verdict ? { verdict } : {}),
      };
    };
    const reportedAll = [
      ...[...firstEsc].map(([eid, t]) => asItem(eid, t, "escalation")),
      ...[...firstDispHigh].map(([eid, x]) => asItem(eid, x.t, "triage", x.v)),
    ].sort((a, b) => (a.actedS ?? 0) - (b.actedS ?? 0));
    const slaJudged = reportedAll.filter(r => r.withinSla != null);
    const slaMet = slaJudged.filter(r => r.withinSla).length;

    // ── v3: misses ──
    const falseNegatives = [...latestVerdict].filter(([eid, v]) => attackIds.has(eid) && (v === "benign" || v === "false_positive"))
      .map(([eid, v]) => missItem(eid, `called it ${v.replace("_", " ")}`));
    const walkedPast = [...dwellByEid.keys()].filter(eid => attackIds.has(eid) && !latestVerdict.has(eid) && !firstEsc.has(eid) && !caughtByAnyone(eid))
      .map(eid => { const inc = incidentOfEid(eid); return missItem(eid, inc && detectedIncidents.has(inc)
        ? "opened, no action — the incident was caught through another log, but this evidence was never marked"
        : "opened, no action — and nobody else caught it"); });
    const alarmEids = new Set<string>([
      ...[...firstEsc.keys()].filter(eid => truthClass(eid) === "benign"),
      ...[...latestVerdict].filter(([eid, v]) => v === "true_positive" && truthClass(eid) === "benign").map(([eid]) => eid),
    ]);
    const falseAlarms = [...alarmEids].map(eid => missItem(eid, firstEsc.has(eid) ? "escalated a benign log" : "called a benign log a true positive"));

    // ── Measurable timings (Tal, 2026-10-27) ──
    // Tier-1 detect / escalate: per attack, counted only when this analyst was first (or tied) to do it.
    const myDetect = new Map<string, number>(); const myEscalate = new Map<string, number>();
    const firstAt = (mp: Map<string, number>, inc: string | null, t: number | null) => { if (!inc || t == null) return; if (!mp.has(inc) || t < mp.get(inc)!) mp.set(inc, t); };
    for (const [k, sv] of standing) if (k.startsWith(`${m.user_id}\u0000`) && attackIds.has(sv.eid) && (sv.v === "true_positive" || sv.v === "suspicious")) firstAt(myDetect, incidentOfEid(sv.eid), sv.t);
    for (const e of esc) if (attackIds.has(eidOf(e))) { firstAt(myDetect, incidentOfEid(eidOf(e)), tsOf(e)); firstAt(myEscalate, incidentOfEid(eidOf(e)), tsOf(e)); }
    const detectTimes = [...myDetect].filter(([inc, t]) => t <= (incDetectAt.get(inc) ?? Infinity)).map(([inc, t]) => { const f = incidents.get(inc)?.firstSeen; return f != null ? Math.max(0, runMs(f, t)) / 60000 : null; }).filter((x): x is number => x != null);
    const escalateTimes = [...myEscalate].filter(([inc, t]) => t <= (incEscalateAt.get(inc) ?? Infinity)).map(([inc, t]) => { const a = incAnchor.get(inc); return a != null ? Math.max(0, runMs(a, t)) / 60000 : null; }).filter((x): x is number => x != null);
    // Tier-2 contain / report: per attack case this analyst acknowledged.
    const myAck = new Map<string, number>();
    for (const e of mine) if (e.type === "escalation.acknowledged") firstAt(myAck, incidentOfEid(eidOf(e)), tsOf(e));
    // 0104: a case you opened yourself is yours from that moment too.
    for (const e of esc) if (selfOpened.has(eidOf(e))) firstAt(myAck, incidentOfEid(eidOf(e)), tsOf(e));
    const myContainAt = new Map<string, number>();
    for (const e of mine) {
      if (e.type === "containment.requested") firstAt(myContainAt, incidentOfEid(eidOf(e)), tsOf(e));
      else if (e.type === "edr.host_isolated" || e.type === "isolation.requested") for (const inc of attackHosts.get(hostKey(isoHost(e)))?.incidents ?? []) firstAt(myContainAt, inc, tsOf(e));
    }
    // When each case REACHED this analyst (0104): the first of their opening one of its attack logs,
    // acknowledging or opening the case, or acting on it. A late self-acknowledgement no longer
    // restarts the clock (review: "Time to contain 0s" for a host isolated 1:40 before the ack).
    const myReach = new Map<string, number>(myAck);
    for (const e of openedEvents) if (attackIds.has(eidOf(e))) firstAt(myReach, incidentOfEid(eidOf(e)), tsOf(e));
    for (const [inc, ct] of myContainAt) if (myAck.has(inc)) firstAt(myReach, inc, ct);
    const myReportAt = new Map<string, number>();
    for (const e of mine) if (e.type === "report.submitted") firstAt(myReportAt, incidentOfEid(eidOf(e)), tsOf(e));
    const containTimes = m.role === "t2" ? [...myAck].map(([inc]) => {
      const at = myReach.get(inc)!;
      const ct = myContainAt.get(inc);
      if (ct != null) return Math.max(0, runMs(at, ct)) / 60000;
      // Nobody contained an attack case on a real host: the wait runs to the end of the shift.
      return incHasHost.has(inc) && !incContained.has(inc) && !tooLate(at) ? runMs(at, endTs) / 60000 : null;
    }).filter((x): x is number => x != null) : [];
    const reportTimes = m.role === "t2" ? [...myAck].map(([inc]) => { const at = myReach.get(inc)!; const rt = myReportAt.get(inc); return rt != null && rt >= at ? runMs(at, rt) / 60000 : null; }).filter((x): x is number => x != null) : [];

    // Tier-1 isolation recommendations, one per host (Tal, 2026-10-27).
    const isoRecs = [...new Set(esc.filter(e => (e.payload as { recommend_isolation?: unknown }).recommend_isolation === true).map(e => asStr((e.payload as { hostname?: unknown }).hostname).trim()).filter(Boolean))];

    // ── v4: hosts this analyst isolated (first isolation per host), judged.
    const myIso: IsolationItem[] = [];
    for (const it of isoItems) if (it.by === m.user_id && !myIso.some(x => hostKey(x.host) === hostKey(it.host))) myIso.push(it);
    // 0104: a request is the analyst's decision, approved or not: judged by the same rule.
    const myIsoHosts = new Map<string, boolean>(myIso.map(x => [hostKey(x.host), x.correct]));
    for (const r of isoRequests) if (r.requestedBy === m.user_id && !myIsoHosts.has(hostKey(r.host))) myIsoHosts.set(hostKey(r.host), r.requestRight);
    const isoCorrect = [...myIsoHosts.values()].filter(Boolean).length;
    const isoPct = pct(isoCorrect, myIsoHosts.size);
    const isoAnswerN = myIsoAnswers.filter(r => r.answerRight != null).length;
    const isoAnswerRight = myIsoAnswers.filter(r => r.answerRight === true).length;

    const rubric = roleRubric({
      role: m.role, dispAcc, dispNoAttack, attackNotHandedOff, loadSharePct, loadHandled, loadFair, escAckRate, escPrecision, escQuality, triageMin, dwellTooShort, ackLatencyMin, approvalLatencyMin,
      huntCount: hunts.length, huntTech, huntQuality, noteCount, elevAnsweredPct,
      rulePublished: rules.length, ruleMatched, ruleTechniques, ruleDocRate,
      intelAttrib, intelNext, iocPrecision, contReason, contQuality, reportAcc, isoPct,
      scopeSetDims, scopeConfirmDims, scopeConfirmed: scopeConfirms.length > 0,
      scopeAcc, scopeFound, scopeAttack: allAttackHosts.size, scopeRight, scopeConfirmedN, readinessCorrect, readinessJudged,
      leadOutcome, leadDetail, authorityCorrect, authorityJudged, closeoutPct, closeoutDetail,
      decisionCount: decisions.length, decisionRationaleRate,
      helpdeskPct, helpdeskDupOnly, sitrepCount, reportQuality,
      huntToConfirmMin, caseOwnedMin, mgmtRespondedRate,
      backupCount: backupByUser.get(m.user_id) ?? 0, loadBalanceRate, correctionsCount,
      forensic: forensic?.perUser[m.user_id] ?? null,
      readFirstPct, blindCalls, updatesPct, updatesAnswered, updatesTotal: myUpdates.length, mgmtNoMgrPct,
      detectMin: isT1 ? median(detectTimes) : null, detectN: detectTimes.length,
      escalateMin: isT1 ? median(escalateTimes) : null, escalateN: escalateTimes.length,
      containMin: median(containTimes), containN: containTimes.length, reportMin: median(reportTimes), reportN: reportTimes.length,
      isoRecN: isoRecs.length, isoRecRight: isoRecs.filter(h => attackHosts.has(hostKey(h))).length,
      attackHandling, benignAcc, escCount: esc.length, reportCount: reports.length, isoCount: myIsoHosts.size, contReqCount: myContReq.length,
      isoAnswerN, isoAnswerRight,
    });
    const measuredCells = rubric.filter(c => c.score != null).length;
    return {
      user_id: m.user_id, name: m.name, role: m.role, opened, avgDwellS,
      dispCount: disp.length, dispCorrect, dispAcc, attackHandling, benignAcc, loadSharePct, dispUnopened, dispDistinct: distinctDisp, dispWrong,
      escCount: esc.length, escQuality, acks, contReq: myContReq.length, contDecided, roleActions, firstActionS, contribution,
      rubric, rubricPct: rubricPercent(rubric),
      measuredCells, insufficientEvidence: rubric.length > 0 && measuredCells < MIN_MEASURED_CELLS,
      reported: reportedAll.slice(0, REPORTED_CAP),
      slaMet, slaTotal: slaJudged.length, slaPct: pct(slaMet, slaJudged.length),
      falseNegatives: falseNegatives.slice(0, MISS_CAP),
      // "Opened, no action" is a Tier-1 miss; a Tier-2 / Tier-3 reads logs to investigate.
      walkedPast: isT1 ? walkedPast.slice(0, MISS_CAP) : [],
      blindCalls,
      falseAlarms: falseAlarms.slice(0, MISS_CAP),
      isolations: myIso.slice(0, MISS_CAP), isoCorrect, isoPct,
      forensic: forensic?.perUser[m.user_id] ?? null,
    };
  });


  // ── Team detection. MTTD = the FIRST correct escalation of any malicious log.
  // MTTD matches per-incident detection: the earliest escalation OR TP/suspicious mark of any
  // attack log (was escalation-only, which showed "detected 1/1" next to "MTTD —" — Phase 9 P9-F).
  const firstDetect = Math.min(...[...escalatedAttack.values(), ...markedAttack.values()].filter(Number.isFinite), Infinity);
  const detected = incidentList.length ? incidentsDetected > 0 : escalatedAttack.size > 0;
  // MTTD is measured from the first attack log reaching the feed, not from shift start — a warm-up
  // of benign traffic before the attack must not be charged to the team (diagnostic P1).
  const firstAttackFeedMs = Math.min(...[...attackIds].map(id => feedTs.get(id)).filter((t): t is number => t != null), Infinity);
  // 0104: never spans two attacks. The median over incidents of each one's own first log → its own detection.
  void firstAttackFeedMs;
  const timeToDetectS = incMttdS != null ? Math.round(incMttdS)
    : Number.isFinite(firstDetect) && !incidentList.length ? relS(firstDetect) : null;
  // Team disposition accuracy over DISTINCT logs (latest verdict, suspicious = partial).
  const teamLatestVerdict = new Map<string, string>();
  for (const d of dispEvents) teamLatestVerdict.set(eidOf(d), verdictOf(d));
  const dispDistinct = teamLatestVerdict.size;
  const teamCredit = [...teamLatestVerdict].reduce((s, [eid, v]) => s + verdictCredit(eid, v), 0);

  // Handoff loop closure: an escalated log is CLOSED once a Tier-2 acknowledged, bounced
  // (an explicit answer back to T1) or resolved it. Set-based, junk ids excluded.
  const escEidSet = new Set(escReq.map(eidOf).filter(eid => validEid(eid) && !selfOpened.has(eid)));
  const loopClosurePct = pct([...escEidSet].filter(id => escAckedIds.has(id) || escBouncedIds.has(id) || escResolvedIds.has(id)).length, escEidSet.size);

  // MTTR: median Δ(FIRST escalation → escalation.resolved) per resolved log.
  const mttrS = median(events.filter(e => e.type === "escalation.resolved").map(e => {
    const rt = escTimes.get(eidOf(e))?.[0]; const at = tsOf(e);
    return rt != null && at != null ? runMs(rt, at) / 1000 : null;
  }).filter((x): x is number => x != null && x >= 0));
  // Handoff latency (team MTTA): per log, first ack − the request it acknowledged.
  const ackFirstTs = new Map<string, number>();
  for (const e of events.filter(x => x.type === "escalation.acknowledged" && !selfOpened.has(eidOf(x)))) { const eid = eidOf(e); const at = tsOf(e); if (at != null && !ackFirstTs.has(eid)) ackFirstTs.set(eid, at); }
  const handoffLatS = median([...ackFirstTs].map(([eid, at]) => { const rt = reqBefore(escTimes, eid, at); return rt != null ? runMs(rt, at) / 1000 : null; }).filter((x): x is number => x != null && x >= 0));

  // ── Evaluable MSEL injects ─────────────────────────────────────────────────────
  // mgmt pressure → a SITREP within 15 min (one-to-one). ticket → the first answer's
  // DECISION must be right. twist → handled only if a response references the inject's
  // supporting telemetry (feed events with supports_inject = its MSEL id) or the team
  // re-scopes after that telemetry lands; no supporting telemetry ⇒ "not evaluable".
  // false_lead (decoy) → handled when nobody escalated its supporting benign events.
  const INJECT_WINDOW = 15 * 60000;
  const sitrepAts = tms(events.filter(e => e.type === "sitrep.sent")).sort((a, b) => a - b);
  const usedS = new Set<number>();
  const supportsByKey = new Map<string, string[]>();
  for (const [eid, t] of truth) if (t.supports) { if (!supportsByKey.has(t.supports)) supportsByKey.set(t.supports, []); supportsByKey.get(t.supports)!.push(eid); }
  const scopeChanges: number[] = [];
  let prevSig = "";
  for (const e of events) {
    if (e.type !== "scope.set" && e.type !== "scope.confirmed") continue;
    const p = e.payload as { hosts?: unknown[]; users?: unknown[]; techniques?: unknown[] };
    const sig = JSON.stringify([p.hosts ?? [], p.users ?? [], p.techniques ?? []]);
    const at = tsOf(e); if (sig !== prevSig && at != null) scopeChanges.push(at);
    prevSig = sig;
  }
  const RESPONSE_TYPES = new Set(["inject.responded", "escalation.requested", "elevation.requested", "hunt.logged", "report.submitted", "containment.requested", "note.added", "scope.set", "scope.confirmed", "case.status_set", "intel.published", "decision.logged", "sitrep.sent", "evidence.pinned"]);
  const NOT_EVALUABLE = "not evaluable — no supporting telemetry for it in the feed";
  // A role must exist to own a management inject — with no SOC Manager / Lead / Tier-3 in the room,
  // a CISO/Legal/Exec SITREP request is skipped, not counted missed (diagnostic P1).
  // 2026-10-18: with no SOC Manager, Tier-2 owns a management request (Action-required box), so it is scored.
  const hasSenior = players.some(p => ["mgr", "lead", "ti", "t3", "t2"].includes(p.role));
  // Written answers to an inject (Action-required box, 0098): { inject_seq, decision, note }.
  const responsesTo = (seq: number) => events.filter(x => x.type === "inject.responded" && Number((x.payload as { inject_seq?: unknown }).inject_seq) === seq)
    .map(x => ({ decision: asStr((x.payload as { decision?: unknown }).decision), ts: tsOf(x), actor: x.actor_id ?? "" }));
  // Decision cards (kind "decision") are the SOC Manager's and are graded in the Command Review.
  const injectResults: InjectResult[] = events.filter(e => e.type === "staff.inject" && asStr((e.payload as { kind?: unknown }).kind) !== "decision").map(e => {
    const p = e.payload as { id?: string; original_id?: string; kind?: string; text?: string; expected_response?: string; linked_objective?: string };
    const kind = String(p.kind ?? ""); const at = tsOf(e);
    const base = { kind, text: asStr(p.text), expected: asStr(p.expected_response), objective: asStr(p.linked_objective), decoy: false, evaluable: true };
    if (kind === "announcement") return { ...base, scored: false, handled: true };
    const key = asStr(p.original_id) || asStr(p.id);
    // Only a scripted MSEL row (it carries an id) may fall back to msel_<kind> telemetry —
    // an instructor-typed curveball must not borrow the script's logs from another time.
    const sup = supportsByKey.get(key) ?? (key ? supportsByKey.get(`msel_${kind}`) : undefined) ?? [];
    const supSet = new Set(sup);
    if (kind === "false_lead") {
      const resp = responsesTo(e.seq);
      if (!sup.length && !resp.length) return { ...base, decoy: true, scored: false, handled: false, evaluable: false, note: NOT_EVALUABLE };
      // Answering "real" / "changes our case" to a decoy is chasing it, like escalating its telemetry.
      const callsBenign = resp.filter(r => r.decision === "benign").length, callsReal = resp.length - callsBenign;
      const chased = escReq.some(x => supSet.has(eidOf(x))) || callsReal > callsBenign;
      // Handling a decoy is an EXPLICIT call, not silence: the team must answer it "not an incident"
      // (or disposition its telemetry benign / FP) AND not escalate it. Doing nothing is not "handled".
      const dispositionedBenign = dispEvents.some(x => supSet.has(eidOf(x)) && ["benign", "false_positive"].includes(verdictOf(x)));
      const answered = callsBenign > 0 || (at != null && sitrepAts.some(t => t >= at && runMs(at, t) <= INJECT_WINDOW));
      const acted = dispositionedBenign || answered;
      return { ...base, decoy: true, scored: true, handled: acted && !chased,
        note: chased ? "the team treated the decoy as real (over-escalation)" : acted ? "the team identified it as benign" : "no explicit call — the decoy was neither answered nor dispositioned benign" };
    }
    if (kind === "twist") {
      // A written answer that takes the new telemetry seriously handles the twist.
      const took = responsesTo(e.seq).some(r => r.decision === "rescope" || r.decision === "investigate");
      if (took) return { ...base, scored: true, handled: true, note: "answered as a change to the case" };
      if (!sup.length) return { ...base, scored: false, handled: false, evaluable: false, note: NOT_EVALUABLE };
      const tokens = [...new Set(sup.flatMap(id => [...truth.get(id)!.tokens]))].filter(k => !isCommon(k));
      const supTimes = sup.map(id => truth.get(id)!.ts).filter((x): x is number => x != null);
      const firstSup = supTimes.length ? Math.min(...supTimes) : null;
      const from = at ?? -Infinity;
      const until = addActive(Math.max(at ?? 0, firstSup ?? 0), INJECT_WINDOW, spans);
      const inWin = (t: number | null) => t != null && t >= from && t <= until;
      const referenced = events.some(x => {
        if (!x.actor_id || !inWin(tsOf(x))) return false;
        if (x.type === "disposition.set") return supSet.has(eidOf(x)) && ["true_positive", "suspicious"].includes(verdictOf(x));
        if (!RESPONSE_TYPES.has(x.type)) return false;
        return supSet.has(eidOf(x)) || mentions(JSON.stringify(x.payload ?? {}), tokens);
      });
      const rescoped = !referenced && firstSup != null && scopeChanges.some(t => inWin(t) && t >= firstSup);
      return { ...base, scored: true, handled: referenced || rescoped, note: referenced ? "a response referenced the new telemetry" : rescoped ? "the team re-scoped after the new telemetry landed" : "no response referenced the new telemetry" };
    }
    if (kind === "ticket") {
      const tk = ticketFirst.get(e.seq);
      if (!tk) return { ...base, scored: true, handled: false, note: "the ticket was never answered" };
      const onTime = at == null || tk.ts == null || runMs(at, tk.ts) <= INJECT_WINDOW;
      return { ...base, scored: true, handled: tk.correct && onTime, note: !tk.correct ? `answered "${tk.decision}" — the wrong call` : onTime ? `answered "${tk.decision}" — the right call` : "answered after the 15-min window" };
    }
    if (kind === "t3_lead") {
      // Stage C: the Tier-3 open lead is handled when its host ends confirmed (compromised) or cleared (clean).
      const lt = asStr((e.payload as { lead_truth?: unknown }).lead_truth);
      const st = buildRegister(events).find(r => r.kind === "host" && r.key === hostKey(asStr((e.payload as { host?: unknown }).host)))?.state ?? null;
      if (lt !== "compromised" && lt !== "clean") return { ...base, scored: false, handled: false, evaluable: false, note: NOT_EVALUABLE };
      const ok = (lt === "compromised" && st === "confirmed") || (lt === "clean" && st === "cleared");
      return { ...base, scored: true, handled: ok, note: !st || st === "suspected" ? "the lead was never resolved" : ok ? `resolved correctly (${st})` : `marked ${st.replace("_", " ")}, but the host was ${lt}` };
    }
    if (kind === "mgmt_pressure" && !hasSenior) return { ...base, scored: false, handled: false, evaluable: false, note: "no SOC Manager / senior in the team to own this — skipped" };
    let handled = at != null && responsesTo(e.seq).some(r => r.decision === "status" && r.ts != null && runMs(at, r.ts) <= INJECT_WINDOW);
    if (!handled && at != null) { const idx = sitrepAts.findIndex((t, i) => !usedS.has(i) && t >= at && runMs(at, t) <= INJECT_WINDOW); if (idx !== -1) { usedS.add(idx); handled = true; } }
    return { ...base, scored: true, handled };
  });
  const scoredInjects = injectResults.filter(i => i.scored);
  const injectsHandled = scoredInjects.filter(i => i.handled).length;

  // ── Shared-picture coherence: CONTESTED when two analysts gave contradictory
  // verdict classes (attack vs benign) on the same log. `suspicious` is neither.
  const vClass = (v: string) => v === "true_positive" ? "attack" : (v === "false_positive" || v === "benign") ? "benign" : "other";
  const verdictsByEid = new Map<string, Map<string, string>>();
  for (const d of dispEvents) {
    const eid = eidOf(d); const who = d.actor_id ?? "";
    if (!verdictsByEid.has(eid)) verdictsByEid.set(eid, new Map());
    verdictsByEid.get(eid)!.set(who, vClass(verdictOf(d)));
  }
  const contestedList: { eid: string; label: string; calls: { actor: string; cls: string }[] }[] = [];
  for (const [eid, mm] of verdictsByEid) {
    const classes = new Set([...mm.values()]);
    if (mm.size >= 2 && classes.has("attack") && classes.has("benign")) contestedList.push({ eid, label: truth.get(eid)?.label ?? "event", calls: [...mm.entries()].map(([actor, cls]) => ({ actor, cls })) });
  }

  // ── v3: team triage metrics ────────────────────────────────────────────────────
  const attackList = [...attackIds];
  const attackSlaJudged = attackList.filter(eid => feedTs.get(eid) != null);
  const attackInSla = attackSlaJudged.filter(eid => { const ft = firstTriage.get(eid); const at = feedTs.get(eid)!; return ft != null && runMs(at, ft) / 1000 <= slaSecFor(sevOf(eid)); }).length;
  const highCrit = [...truth.keys()].filter(eid => { const s = sevOf(eid); return s === "high" || s === "critical"; });
  const highTriaged = highCrit.filter(eid => firstTriage.has(eid));
  const mtttS = median(highTriaged.map(eid => { const at = feedTs.get(eid); return at != null ? runMs(at, firstTriage.get(eid)!) / 1000 : null; }).filter((x): x is number => x != null && x >= 0));
  // Attack logs nobody touched — the team's blind spots. An incident may still have been
  // caught through another of its logs; the note says so.
  const incidentDetected = new Map(incidentList.map(i => [i.id, i.detected] as const));
  const missedAttackLogs = attackList.filter(eid => !firstTriage.has(eid) && !notReachedIds.has(truth.get(eid)?.incident ?? ""))
    .sort((a, b) => (feedTs.get(a) ?? 0) - (feedTs.get(b) ?? 0))
    .map(eid => { const inc = truth.get(eid)?.incident; const caught = inc ? incidentDetected.get(inc) : false; return missItem(eid, caught ? "its incident was caught through another log" : "its incident was not caught"); });
  // The same blind spots per attack (Tal, 2026-10-27): only attacks nobody caught, each by its main log.
  const missedAttacks: MissedAttack[] = [...incidents.values()].filter(inc => incidentDetected.get(inc.id) === false && !notReachedIds.has(inc.id)).map(inc => {
    const main = inc.attackEids.reduce((best, e) => {
      const d = sevRank(sevOf(e)) - sevRank(sevOf(best));
      return d > 0 || (d === 0 && (feedTs.get(e) ?? Infinity) < (feedTs.get(best) ?? Infinity)) ? e : best;
    });
    const t = truth.get(main)!; const tech = techIds(t.technique)[0];
    return {
      name: (inc.name || inc.label).slice(0, 140), label: labelOf(main), severity: sevOf(main), host: t.host, arrivedS: relS(feedTs.get(main) ?? null),
      ...(tech ? { technique: tech } : {}),
      relatedLogs: inc.attackEids.length - 1,
      calledBenign: inc.attackEids.some(e => { const v = teamLatestVerdict.get(e); return v === "benign" || v === "false_positive"; }),
      hosts: [...new Set(inc.attackEids.map(e => truth.get(e)?.host ?? "").filter(Boolean))],
    };
  }).sort((a, b) => (a.arrivedS ?? 0) - (b.arrivedS ?? 0));
  // Team false negatives: attack logs whose standing call (latest verdict by anyone) is
  // benign / false positive and that nobody escalated.
  const teamFalseNegatives = [...teamLatestVerdict].filter(([eid, v]) => attackIds.has(eid) && (v === "benign" || v === "false_positive") && !escalatedBy.has(eid) && !attachedEids.has(eid))
    .map(([eid, v]) => missItem(eid, `standing call: ${v.replace("_", " ")}`));
  const falseAlarmEscalations = [...escalatedBy.keys()].filter(eid => truth.has(eid) && truthClass(eid) === "benign").map(eid => missItem(eid, "escalated, but benign"));
  // Workload split: share of all triage actions (dispositions + escalations) done by the busiest analyst.
  const triageActionsBy = new Map<string, number>();
  for (const e of events) {
    if ((e.type === "disposition.set" && isValidDisp(e)) || e.type === "escalation.requested") {
      const u = e.actor_id ?? ""; if (!roleByUser.has(u)) continue;
      triageActionsBy.set(u, (triageActionsBy.get(u) ?? 0) + 1);
    }
  }
  const triageTotal = [...triageActionsBy.values()].reduce((a, b) => a + b, 0);
  const busiest = [...triageActionsBy].sort((a, b) => b[1] - a[1])[0];
  const triagers = triageActionsBy.size;

  const caseStatusEvt = [...events].reverse().find(e => e.type === "case.status_set");
  // MTTC: Δ(the containment request it executed → containment.executed), median seconds.
  const execEvents = events.filter(e => e.type === "containment.executed");
  const mttcS = median(execEvents.map(e => { const xt = tsOf(e); if (xt == null) return null; const rt = reqBefore(contTimes, eidOf(e), xt); return rt != null ? runMs(rt, xt) / 1000 : null; })
    .filter((x): x is number => x != null && x >= 0));
  // MTTI: first attack log on a compromised host → its isolation, median seconds.
  const mttiS = median([...isoFirstByHost.values()].map(x => x.timeToIsolateS).filter((x): x is number => x != null));
  const team = {
    version: REPORT_VERSION,
    logs: feed.length, attacks: attackIds.size, detected, timeToDetectS,
    incidentsTotal: incidentList.length, incidentsDetected, incidentRecall, incidents: incidentList.slice(0, 12),
    // ── "Good catch" grading (per incident, built from several logs) ──
    incidentsCaughtWell, incidentsPartial, incidentsNoticed, incidentsMissed,
    avgScopeCoverage, avgHandlingScore,
    // 0104: acknowledged counts hand-offs only; a case opened and acknowledged by the same person is self-opened.
    escalations: escReq.length, acknowledged: events.filter(e => e.type === "escalation.acknowledged" && !selfOpened.has(eidOf(e))).length,
    selfOpened: new Set(escReq.map(eidOf).filter(eid => selfOpened.has(eid))).size,
    containmentReq: events.filter(e => e.type === "containment.requested").length + isoRequests.length,
    // 0104: incidents contained (every attack host isolated, or a containment executed), of those that reached the feed.
    contained: incidentList.filter(i => i.contained).length,
    containedOf: incidentList.filter(i => !i.notReached).length,
    containmentApproved: events.filter(e => e.type === "containment.approved").length + isoRequests.filter(r => r.state === "approved").length,
    isolationRequests: isoRequests.slice(0, 20),
    executed: execEvents.length, mttcS: mttcS != null ? Math.round(mttcS) : null,
    dispTotal: dispDistinct, dispAcc: dispDistinct ? Math.round((teamCredit / dispDistinct) * 100) : null,
    loopClosure: loopClosurePct,
    mttrS: mttrS != null ? Math.round(mttrS) : null,
    handoffLatS: handoffLatS != null ? Math.round(handoffLatS) : null,
    injects: injectResults, injectsScored: scoredInjects.length, injectsHandled,
    contested: contestedList.length, contestedList: contestedList.slice(0, 6),
    caseStatus: (caseStatusEvt?.payload as { status?: string })?.status ?? "—",
    evidencePinned: events.filter(e => e.type === "evidence.pinned").length,
    // ── v3 ──
    attackSlaPct: pct(attackInSla, attackSlaJudged.length), attackSlaMet: attackInSla, attackSlaTotal: attackSlaJudged.length,
    highCritTotal: highCrit.length, highCritTriaged: highTriaged.length, highCritCoverage: pct(highTriaged.length, highCrit.length),
    mtttS: mtttS != null ? Math.round(mtttS) : null,
    missedAttackCount: missedAttackLogs.length, missedAttackLogs: missedAttackLogs.slice(0, 10), missedAttacks,
    falseNegativeCount: teamFalseNegatives.length, falseNegatives: teamFalseNegatives.slice(0, MISS_CAP),
    falseAlarmCount: falseAlarmEscalations.length, falseAlarms: falseAlarmEscalations.slice(0, MISS_CAP),
    triageActions: triageTotal, triagers,
    busiestShare: busiest && triageTotal ? pct(busiest[1], triageTotal) : null,
    busiestName: busiest ? (players.find(pl => pl.user_id === busiest[0])?.name ?? null) : null,
    // ── v4: EDR host isolation ──
    isolations: [...isoFirstByHost.values()].slice(0, 12),
    isoTotal: isoFirstByHost.size,
    isoCorrect: [...isoFirstByHost.values()].filter(x => x.correct).length,
    isoPct: pct([...isoFirstByHost.values()].filter(x => x.correct).length, isoFirstByHost.size),
    compromisedHosts: attackHosts.size,
    // ── Tier-3 forensics: hosts examined, every finding judged, reports to the manager ──
    forensic: forensic ? { hosts: forensic.hosts.slice(0, 16), findings: forensic.findings.slice(0, 40), reports: forensic.reports.slice(0, 20) } : null,
    mttiS: mttiS != null ? Math.round(mttiS) : null,
    // ── The incident clock (Tal, 2026-10-26): MTTD / MTTR per incident (median) and the 15-min escalation SLA ──
    incMttdS: incMttdS != null ? Math.round(incMttdS) : null,
    incMttrS: incMttrS != null ? Math.round(incMttrS) : null,
    incSlaMet, incSlaJudged: slaJudgedInc.length, escalationSlaMin: ESCALATION_SLA_SEC / 60,
    hostsLeftOnline: [...attackHosts].filter(([k]) => !isoFirstByHost.has(k))
      .sort((a, b) => (a[1].first ?? 0) - (b[1].first ?? 0))
      .map(([, h]): MissedHost => ({ host: h.host, attackLogs: h.logs, firstAttackS: relS(h.first) })).slice(0, 10),
  };
  // ── 0104: the shift's truth, the pauses and the timelines, all on running time ──
  const pauseList = spans.map(sp => {
    const ev = events.find(e => e.type === "session.paused" && tsOf(e) === sp.start);
    const pl = (ev?.payload ?? {}) as { reason?: unknown; by?: unknown };
    return { atS: relS(sp.start), durationS: Math.round((sp.end - sp.start) / 1000), reason: asStr(pl.reason) || "manual", by: pl.by != null ? String(pl.by) : null };
  });
  const pauses: PauseSummary = { totalS: pauseList.reduce((s, x) => s + x.durationS, 0), count: pauseList.length, list: pauseList.slice(0, 20) };
  const endReason = asStr((ended?.payload as { reason?: unknown } | undefined)?.reason) || null;
  const ranMs = Math.max(0, runMs(startedMs, endTs));
  const plan = opts.plan ?? null;
  const plannedRowsAll = (plan?.rows ?? []).filter(r => r.planned);
  const incName = (id: string) => (incidents.get(id)?.name || plan?.rows.find(r => r.incident === id && r.name)?.name || id).slice(0, 140);
  const firedByInc = new Map<string, number>(); const unfiredByInc = new Map<string, number>();
  for (const r of plannedRowsAll) {
    if (!r.attack || !r.incident) continue;
    if (r.status === "fired") firedByInc.set(r.incident, (firedByInc.get(r.incident) ?? 0) + 1);
    else if (r.skipReason == null || r.skipReason === "shift_ended") unfiredByInc.set(r.incident, (unfiredByInc.get(r.incident) ?? 0) + 1);
  }
  const shift: ShiftTruth | null = plan ? {
    plannedMs: plan.plannedMs, ranMs,
    endedEarly: plan.plannedMs != null && ranMs < plan.plannedMs - 60_000,
    endReason,
    plannedRows: plannedRowsAll.length,
    firedRows: plannedRowsAll.filter(r => r.status === "fired").length,
    unfiredRows: plannedRowsAll.filter(r => r.status !== "fired" && (r.skipReason == null || r.skipReason === "shift_ended")).length,
    unfiredAttackRows: plannedRowsAll.filter(r => r.attack && r.status !== "fired" && (r.skipReason == null || r.skipReason === "shift_ended")).length,
    preventedByIsolation: (plan.rows ?? []).filter(r => (r.skipReason ?? "").startsWith("isolated:")).length,
    attacksNeverStarted: [...unfiredByInc.keys()].filter(id => !firedByInc.has(id) && !incidents.has(id)).map(id => ({ id, name: incName(id) })),
    attacksNotReached: incidentList.filter(i => i.notReached).map(i => ({ id: i.id, name: incName(i.id), firedRows: firedByInc.get(i.id) ?? i.attackEvents, unfiredRows: unfiredByInc.get(i.id) ?? 0 })),
  } : null;

  // Hot-wash (pause-aware): attack activity vs the team's response. An EDR isolation is containment.
  const HOT_LABEL: Record<string, string> = {
    "escalation.requested": "escalated", "escalation.acknowledged": "acknowledged", "escalation.bounced": "bounced back",
    "elevation.requested": "elevated to Tier-3", "containment.requested": "requested containment", "containment.approved": "approved containment",
    "containment.denied": "denied containment", "containment.executed": "executed containment", "isolation.requested": "asked to isolate a host",
    "isolation.approved": "approved an isolation", "isolation.denied": "denied an isolation", "edr.host_isolated": "host isolated in EDR",
    "edr.host_released": "host released", "decision.logged": "logged a decision", "sitrep.sent": "sent a SITREP", "scope.confirmed": "confirmed scope",
    "report.submitted": "filed an incident report", "incident.declared": "declared an incident",
  };
  const hotRows: HotWash["rows"] = [];
  for (const e of events) {
    const at = relS(tsOf(e)); if (at == null) continue;
    if (e.type === "feed.event" && !isStatusRow(e) && attackIds.has(fid(e))) hotRows.push({ tS: at, track: "attack", label: (truth.get(fid(e))?.label ?? "attack activity").slice(0, 140), who: null });
    else if (HOT_LABEL[e.type] && (e.actor_id || e.type === "edr.host_isolated")) {
      const host = e.type.startsWith("edr.") || e.type.startsWith("isolation.") ? asStr((e.payload as { host?: unknown }).host) : "";
      hotRows.push({ tS: at, track: "response", label: host ? `${HOT_LABEL[e.type]}: ${host}` : HOT_LABEL[e.type], who: e.actor_id });
    }
  }
  hotRows.sort((a, b) => a.tS - b.tS);
  const firstEscEv = events.find(e => e.type === "escalation.requested");
  const firstAttackS = Number.isFinite(firstAttackFeedMs) ? relS(firstAttackFeedMs) : null;
  const firstContain = events.find(e => e.type === "edr.host_isolated" || e.type === "containment.executed");
  const firstIsoReq = events.find(e => e.type === "isolation.requested");
  const firstDecision = events.find(e => e.type === "containment.approved" || e.type === "containment.denied" || e.type === "isolation.approved" || e.type === "isolation.denied");
  const moments: HotWash["moments"] = [];
  const firstEscS = firstEscEv ? relS(tsOf(firstEscEv)) : null;
  if (firstEscEv && firstEscS != null) moments.push({ tS: firstEscS, title: selfOpened.has(eidOf(firstEscEv)) ? "First case opened (self-opened)" : "First escalation", note: firstAttackS != null && firstEscS >= firstAttackS ? `${fmtMin((firstEscS - firstAttackS) / 60)} after the first attack log reached the feed.` : "", who: firstEscEv.actor_id });
  if (firstIsoReq) moments.push({ tS: relS(tsOf(firstIsoReq)) ?? 0, title: "Isolation requested", note: asStr((firstIsoReq.payload as { host?: unknown }).host), who: firstIsoReq.actor_id });
  if (firstDecision) moments.push({ tS: relS(tsOf(firstDecision)) ?? 0, title: /approved/.test(firstDecision.type) ? (firstDecision.type.startsWith("isolation") ? "Isolation approved" : "Containment approved") : (firstDecision.type.startsWith("isolation") ? "Isolation denied" : "Containment denied"), note: "", who: firstDecision.actor_id });
  if (firstContain) moments.push({ tS: relS(tsOf(firstContain)) ?? 0, title: "Host isolated", note: asStr((firstContain.payload as { host?: unknown }).host), who: firstContain.actor_id });
  moments.sort((a, b) => a.tS - b.tS);
  const hotWash: HotWash = {
    rows: hotRows.slice(0, 200), moments,
    firstAttackS, firstEscalationS: firstEscS,
    dwellS: firstAttackS != null && firstEscS != null && firstEscS >= firstAttackS ? firstEscS - firstAttackS : null,
    contained: !!firstContain, containedS: firstContain ? relS(tsOf(firstContain)) : null,
    denied: !firstContain && events.some(e => e.type === "containment.denied" || e.type === "isolation.denied"),
  };

  // Hand-off chains per escalated log, with pause-aware hop delays.
  const HOP = new Set(["escalation.requested", "escalation.acknowledged", "escalation.bounced", "elevation.requested", "elevation.acknowledged",
    "containment.requested", "containment.approved", "containment.denied", "containment.executed", "escalation.resolved"]);
  const chainsByEid = new Map<string, Ev[]>();
  for (const e of events) { if (!HOP.has(e.type)) continue; const eid = eidOf(e); if (!validEid(eid)) continue; if (!chainsByEid.has(eid)) chainsByEid.set(eid, []); chainsByEid.get(eid)!.push(e); }
  const handoffChains: HandoffChain[] = [];
  for (const [eid, hops] of chainsByEid) {
    const start = hops.find(h => h.type === "escalation.requested"); if (!start) continue;
    const sorted = [...hops].sort((a, b) => a.seq - b.seq);
    const acked = sorted.some(h => h.type === "escalation.acknowledged");
    const closed = sorted.some(h => h.type === "escalation.resolved" || h.type === "containment.executed" || h.type === "escalation.bounced");
    let prev = tsOf(start);
    const steps = sorted.map(h => { const at = tsOf(h); const dS = prev != null && at != null ? Math.max(0, Math.round(runMs(prev, at) / 1000)) : null; prev = at ?? prev; return { type: h.type, who: h.actor_id, atS: relS(at), dS }; });
    const sp = start.payload as { summary?: unknown; what?: unknown };
    handoffChains.push({ eid, title: (asStr(sp.summary) || asStr(sp.what) || "escalated case").slice(0, 140), status: closed ? "closed" : !acked ? "dropped" : "open", selfOpened: selfOpened.has(eid), steps });
  }
  handoffChains.sort((a, b) => (a.status === "dropped" ? 0 : 1) - (b.status === "dropped" ? 0 : 1) || b.steps.length - a.steps.length);
  // Stage D (0114): containment began while an infected host was missing from the confirmed scope, and
  // the attacker came back from it. null = it did not happen.
  const rcEv = feed.find(fe => asStr((fe.payload as { recompromise?: unknown }).recompromise));
  const recompromise = rcEv ? { host: asStr((rcEv.payload as { hostname?: unknown }).hostname) || asStr((rcEv.payload as { recompromise?: unknown }).recompromise), atS: relS(tsOf(rcEv)) } : null;
  const teamOut = { ...team, pauses, shift, hotWash, handoffChains: handoffChains.slice(0, 12), ghosts: ghosts.size, recompromise };

  // SOC Manager: a separate Command Review (decision quality, stakeholders, reporting), not the analyst card.
  const isolatedAt = new Map<string, number>();
  for (const e of isoEvents) {
    if (e.type !== "edr.host_isolated") continue;
    const k = hostKey(isoHost(e)); const t = tsOf(e);
    if (t != null && !isolatedAt.has(k)) isolatedAt.set(k, t);
  }
  const managerReview = computeManagerReview({
    events, roster: roster.filter(r => !ghosts.has(r.user_id)), startedMs, endMs: endTs, runMs, relS,
    truthOf: eid => truth.get(eid),
    incidents: incidentList.map(i => ({ id: i.id, maxSeverity: i.maxSeverity, known: i.escalated || i.contained })),
    avgHandlingScore, handoffLatS, isolatedAt, hostKey, loadBalanceRate,
  });
  return { team: teamOut, perUser, managerReview };
}
