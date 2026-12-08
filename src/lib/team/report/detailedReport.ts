/**
 * The detailed shift report (owner request 2026-12-03, after the first government exercise: "it is
 * not clear what each user did in the shift, there is no detail"). Built from the REVEALED log (the
 * answers joined back after the shift ended) for a team admin: what attacks ran and what each one is,
 * every action each player took with whether it was right, what reached the team from outside and who
 * answered, and the team's operational conclusions (what went well, what to improve).
 *
 * Pure: no React, no fetch. Times are running time (pauses cut out), like every other time in the
 * report. Nothing here is shown in the live room.
 */
import type { Ev, RosterMember } from "@/lib/team/types";
import { asStr, hostKey } from "@/lib/team/format";
import { activeMs, pausedSpans } from "@/lib/team/pauses";
import { techniqueById, tacticById, TACTICS } from "@/lib/mitre/attack";
import { DEFAULT_SLA, type SlaTargets } from "@/lib/team/sla";

export type Outcome = "right" | "partial" | "wrong" | "info";
export interface PlayerAction { tS: number | null; what: string; target: string; outcome: Outcome; note?: string }
export interface PlayerDetail {
  userId: string; name: string; role: string;
  actions: PlayerAction[];
  /** Counts that summarise the player's shift. */
  counts: { decisions: number; right: number; wrong: number; undecided: number; cases: number; escalations: number };
  firstActionS: number | null;
  /** One-line plain summary of the player's shift. */
  summary: string;
}
export interface AttackTechnique { id: string; name: string; tactic: string; what: string }
export interface AttackDetail {
  incident: string; name: string;
  /** Tactics in the order they first showed, by name. */
  stages: string[];
  techniques: AttackTechnique[];
  patientZero: string | null; hosts: string[];
  firstLogS: number | null; firstCatchS: number | null; caughtBy: string | null;
  logs: number; logsActedOn: number;
  /** The attack's own logs in order (label + time), the steps a reader follows to understand it. */
  steps: { tS: number | null; label: string; acted: boolean }[];
  /**
   * The attack's steps in order, each once (Tal, 2026-12-07: the report shows the findings that mattered,
   * not a sample of logs): whether the team found it and when; `stage` is "" when the log has no ATT&CK tag.
   */
  findings: {
    stage: string; tS: number | null; label: string; found: boolean; foundS: number | null;
    /** Logs in this step: a run of the same kind of log (a password spray, a scan) is one step. */
    n: number;
    /** Of those logs, how many the team acted on. */
    actedN: number;
  }[];
  isolated: string[];
  outcome: "contained" | "caught" | "missed";
  /** Time to detect (first log → the team's first action on it) and to respond (first log → first
   *  containment of one of its hosts, a report or a resolved escalation on one of its logs), seconds. */
  detectS: number | null; respondS: number | null;
  /** Against the admin's SLA: met, breached, or breached because it never happened. */
  detectSla: "met" | "breached"; respondSla: "met" | "breached";
}
/** Team response metrics against the SLA the exercise admin set (Tal, 2026-12-03). */
export interface SlaSummary {
  targets: SlaTargets;
  /** Mean time to detect / respond over the attacks that were detected / responded to (seconds). */
  mttdS: number | null; mttrS: number | null;
  detectMet: number; respondMet: number; total: number;
}
export interface OutsideRequest { tS: number | null; kind: string; from: string; text: string; answeredBy: string | null; answeredById?: string | null; answeredS: number | null; outcome: Outcome; note?: string }
export interface DetailedReport {
  ranS: number | null;
  attacks: AttackDetail[];
  /** A bonus attack reached the feed (it is released only once every planned attack is caught). */
  bonusReleased: boolean;
  players: PlayerDetail[];
  outside: OutsideRequest[];
  conclusions: { good: string[]; improve: string[] };
  /** Every log the feed showed in the shift, attack and background together. */
  logsInFeed: number;
  sla: SlaSummary;
}

const ATTACK = new Set(["tp", "escalate"]);
const MALICIOUS_VERDICTS = new Set(["true_positive", "suspicious"]);
const p = (e: Ev) => (e.payload ?? {}) as Record<string, unknown>;
const ms = (e: Ev) => (e.occurred_at ? Date.parse(e.occurred_at) : NaN);
const cut = (s: string, n = 140) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);
const fmt = (s: number | null) => {
  if (s == null) return "-";
  const t = Math.max(0, Math.round(s));
  return `${Math.floor(t / 60)}:${String(t % 60).padStart(2, "0")}`;
};
const VERDICT_LABEL: Record<string, string> = { true_positive: "True positive", false_positive: "False positive", benign: "Benign", suspicious: "Suspicious" };
const RANK_OUTCOME: Record<string, Outcome> = { great: "right", good: "partial", okay: "partial", weak: "wrong" };
const RANK_WORD: Record<string, string> = { great: "the best answer", good: "a good answer, not the best", okay: "an acceptable answer", weak: "a weak answer" };
const tacticName = (t: string) => tacticById(t)?.name ?? TACTICS.find(x => x.name.toLowerCase() === t.toLowerCase())?.name ?? t;

/**
 * `viewer` set = a player's own copy (owner rule 2026-12-03: "each user sees only themselves and the
 * team data"): only the viewer's own player card, and every other player in the team-level parts
 * (who caught an attack, who answered a request, the conclusions) is shown as "a teammate". A team
 * admin (org admin of the session's org, or the platform owner) gets the full report (no viewer).
 */
export function buildDetailedReport(events: Ev[], roster: RosterMember[], opts: { viewer?: string; sla?: SlaTargets } = {}): DetailedReport {
  const viewer = opts.viewer;
  const targets = opts.sla ?? DEFAULT_SLA;
  const started = events.find(e => e.type === "session.started");
  const ended = [...events].reverse().find(e => e.type === "session.ended");
  const t0 = started ? ms(started) : NaN;
  const spans = pausedSpans(events);
  const rel = (e: Ev) => { const m = ms(e); return Number.isFinite(m) && Number.isFinite(t0) ? Math.max(0, Math.round(activeMs(t0, m, spans) / 1000)) : null; };
  const nameOf = (u: string | null | undefined) => roster.find(r => r.user_id === u)?.name ?? "Someone";
  /** A person's name in the team-level parts: the real name for a team admin, "you" / "a teammate" for a player. */
  const shown = (u: string | null | undefined) => !viewer ? nameOf(u) : u === viewer ? "you" : "a teammate";
  const cap = (x: string) => x.charAt(0).toUpperCase() + x.slice(1);

  // ── The feed: every log by id, with its truth ──
  const feed = new Map<string, Ev>();
  for (const e of events) if (e.type === "feed.event") { const id = asStr(p(e).id); if (id) feed.set(id, e); }
  const isAttack = (id: string) => { const f = feed.get(id); return !!f && ATTACK.has(asStr(p(f).expected_verdict)); };
  const label = (id: string) => { const f = feed.get(id); return f ? cut(asStr(p(f).description) || asStr(p(f).event_type) || "a log") : "a log"; };
  const attackHosts = new Set<string>();
  for (const f of feed.values()) if (ATTACK.has(asStr(p(f).expected_verdict))) { const h = asStr(p(f).hostname); if (h) attackHosts.add(hostKey(h)); }
  const hostIsAttacked = (h: string) => !!h && attackHosts.has(hostKey(h));

  // ── Attacks ──
  const byInc = new Map<string, Ev[]>();
  for (const f of feed.values()) {
    const q = p(f);
    if (!ATTACK.has(asStr(q.expected_verdict))) continue;
    const inc = asStr(q.incident_id) || `solo:${asStr(q.id)}`;
    byInc.set(inc, [...(byInc.get(inc) ?? []), f]);
  }
  const firstAct = new Map<string, { s: number | null; who: string | null }>();
  const touch = (eid: string, e: Ev) => { if (eid && !firstAct.has(eid)) firstAct.set(eid, { s: rel(e), who: e.actor_id }); };
  const isolated = new Set<string>();
  // Responses: the first containment per host, and the first report / resolved escalation per log.
  const isoAt = new Map<string, number>(), resolvedAt = new Map<string, number>();
  const first = (m: Map<string, number>, k: string, e: Ev) => { const s = rel(e); if (k && s != null && !m.has(k)) m.set(k, s); };
  for (const e of events) {
    const q = p(e), eid = asStr(q.event_id);
    if (e.type === "escalation.requested" || e.type === "elevation.requested" || e.type === "evidence.pinned" || e.type === "report.submitted") touch(eid, e);
    else if (e.type === "disposition.set" && MALICIOUS_VERDICTS.has(asStr(q.verdict))) touch(eid, e);
    else if (e.type === "edr.host_isolated" || e.type === "containment.executed") { const h = asStr(q.host) || asStr(q.target); if (h) { isolated.add(hostKey(h)); first(isoAt, hostKey(h), e); } }
    if (e.type === "report.submitted" || e.type === "escalation.resolved") first(resolvedAt, eid, e);
  }
  // The attack's steps, in order: a run of identical logs (a password spray) is one step. Stage tags are
  // sparse on authored stories, so a step names its stage only when its log (or its technique) has one.
  const keyFindings = (logs: Ev[]): AttackDetail["findings"] => {
    const out: AttackDetail["findings"] = [];
    // Same kind of log: the same event on the same host under the same technique. Three or more in a row
    // (a brute force, a spray, a scan) are one step; two identical descriptions in a row are one step too.
    const kind = (q: Record<string, unknown>) => [asStr(q.event_type), asStr(q.mitre_technique), hostKey(asStr(q.hostname))].join("|");
    let prevLabel = "";
    for (let i = 0; i < logs.length; i++) {
      const q = p(logs[i]), id = asStr(q.id), lab = label(id);
      let j = i + 1;
      if (asStr(q.event_type)) while (j < logs.length && kind(p(logs[j])) === kind(q)) j++;
      const run = j - i >= 3 ? logs.slice(i, j) : [logs[i]];
      const last = out[out.length - 1];
      const acts = run.map(l => firstAct.get(asStr(p(l).id))).filter((x): x is { s: number | null; who: string | null } => !!x);
      const firstS = acts.reduce<number | null>((m, x) => (x.s != null && (m == null || x.s < m) ? x.s : m), null);
      if (run.length === 1 && last && lab === prevLabel) {
        last.n++; if (acts.length) { last.actedN++; if (!last.found || (firstS ?? Infinity) < (last.foundS ?? Infinity)) { last.found = true; last.foundS = firstS; } }
        continue;
      }
      prevLabel = lab;
      const tac = asStr(q.mitre_tactic) || (techniqueById(asStr(q.mitre_technique))?.tactic ?? "");
      out.push({ stage: tac ? tacticName(tac) : "", tS: rel(logs[i]), label: lab, found: acts.length > 0, foundS: acts.length ? firstS : null, n: run.length, actedN: acts.length });
      i += run.length - 1;
    }
    return out;
  };
  const attacks: AttackDetail[] = [];
  for (const [incident, logs] of byInc) {
    logs.sort((a, b) => ms(a) - ms(b));
    const stages: string[] = [];
    const techniques: AttackTechnique[] = [];
    for (const l of logs) {
      const q = p(l);
      const tac = asStr(q.mitre_tactic);
      if (tac && !stages.includes(tacticName(tac))) stages.push(tacticName(tac));
      const tid = asStr(q.mitre_technique);
      if (tid && !techniques.some(t => t.id === tid)) {
        const t = techniqueById(tid) ?? techniqueById(tid.split(".")[0]);
        techniques.push({ id: tid, name: t?.name ?? tid, tactic: tac ? tacticName(tac) : (t ? tacticName(t.tactic) : ""), what: cut(t?.whatAttackerDoes || t?.description || "", 220) });
      }
    }
    const hosts: string[] = [];
    for (const l of logs) { const h = asStr(p(l).hostname); if (h && !hosts.some(x => hostKey(x) === hostKey(h))) hosts.push(h); }
    const acts = logs.map(l => firstAct.get(asStr(p(l).id))).filter((x): x is { s: number | null; who: string | null } => !!x).sort((a, b) => (a.s ?? Infinity) - (b.s ?? Infinity));
    const iso = hosts.filter(h => isolated.has(hostKey(h)));
    const firstLogS = rel(logs[0]);
    const responses = [...hosts.map(h => isoAt.get(hostKey(h))), ...logs.map(l => resolvedAt.get(asStr(p(l).id)))].filter((x): x is number => x != null);
    const since = (t: number | null | undefined) => (t == null || firstLogS == null ? null : Math.max(0, t - firstLogS));
    const detectS = since(acts[0]?.s), respondS = since(responses.length ? Math.min(...responses) : null);
    attacks.push({
      incident, name: asStr(p(logs[0]).attack_name) || label(asStr(p(logs[0]).id)), stages, techniques,
      patientZero: hosts[0] ?? null, hosts, firstLogS: rel(logs[0]),
      firstCatchS: acts[0]?.s ?? null, caughtBy: acts[0] ? shown(acts[0].who) : null,
      logs: logs.length, logsActedOn: acts.length,
      steps: logs.map(l => ({ tS: rel(l), label: label(asStr(p(l).id)), acted: firstAct.has(asStr(p(l).id)) })),
      findings: keyFindings(logs),
      isolated: iso, outcome: iso.length ? "contained" : acts.length ? "caught" : "missed",
      detectS, respondS,
      detectSla: detectS != null && detectS <= targets.detectMin * 60 ? "met" : "breached",
      respondSla: respondS != null && respondS <= targets.respondMin * 60 ? "met" : "breached",
    });
  }
  attacks.sort((a, b) => (a.firstLogS ?? Infinity) - (b.firstLogS ?? Infinity));

  // ── Outside requests (injects, stakeholder questions) and their answers ──
  const injBySeq = new Map<number, Ev>(), injById = new Map<string, Ev>();
  for (const e of events) if (e.type === "staff.inject" || e.type === "stakeholder.asked") { injBySeq.set(e.seq, e); const id = asStr(p(e).inject_id); if (id) injById.set(id, e); }
  const answers = new Map<number, Ev>();
  for (const e of events) {
    const q = p(e);
    let target: Ev | undefined;
    if (e.type === "decision.answered" || e.type === "stakeholder.replied") target = injById.get(asStr(q.inject_id));
    else if (e.type === "ticket.answered") target = injBySeq.get(Number(q.ticket_seq));
    else if (e.type === "inject.responded") target = injBySeq.get(Number(q.inject_seq)) ?? injById.get(asStr(q.inject_id));
    if (target && !answers.has(target.seq)) answers.set(target.seq, e);
  }
  const KIND_LABEL: Record<string, string> = { decision: "Decision for the SOC Manager", question: "Stakeholder question", ticket: "Help-desk ticket", update: "Update", t3_lead: "Open lead for Tier-3", false_lead: "Update", twist: "Update", announcement: "Announcement" };
  const outside: OutsideRequest[] = [];
  for (const e of injBySeq.values()) {
    const q = p(e);
    const kind = asStr(q.kind) || (e.type === "stakeholder.asked" ? "question" : "update");
    if (kind === "announcement") continue;
    const a = answers.get(e.seq);
    const key = (q.key ?? {}) as Record<string, unknown>;
    let outcome: Outcome = a ? "info" : "wrong", note: string | undefined;
    if (a && e.type === "staff.inject" && kind === "decision") {
      const opt = asStr(p(a).option);
      const rank = asStr(((key.ranks ?? {}) as Record<string, unknown>)[opt]);
      outcome = RANK_OUTCOME[rank] ?? "info";
      const chosen = (Array.isArray(q.options) ? q.options : []).find((o: { id?: string }) => o?.id === opt) as { label?: string } | undefined;
      note = `${chosen?.label ? `Chose: ${chosen.label}` : "Answered"}${rank ? ` (${RANK_WORD[rank] ?? rank})` : ""}`;
    } else if (a && a.type === "ticket.answered") {
      const want = asStr(q.expected_decision), got = asStr(p(a).decision);
      outcome = want ? (want === got ? "right" : "wrong") : "info";
      note = `Decision: ${got || "answered"}${want && want !== got ? ` (expected: ${want})` : ""}`;
    } else if (a) note = cut(asStr(p(a).text) || asStr(p(a).note) || asStr(p(a).decision) || "Answered", 120);
    if (!a && kind === "t3_lead") note = `Nobody recorded a decision on it${asStr(q.lead_truth) ? ` (the host was ${asStr(q.lead_truth)})` : ""}.`;
    const from = (q.from ?? {}) as { name?: string; role?: string };
    outside.push({
      tS: rel(e), kind: KIND_LABEL[kind] ?? "Update", from: from.name ? `${from.name}${from.role ? `, ${from.role}` : ""}` : "",
      text: cut(asStr(q.text), 220), answeredBy: a ? shown(a.actor_id) : null, answeredById: a ? a.actor_id : null, answeredS: a ? rel(a) : null, outcome, note,
    });
  }
  outside.sort((a, b) => (a.tS ?? Infinity) - (b.tS ?? Infinity));

  // ── Players ──
  const players: PlayerDetail[] = [];
  for (const m of roster) {
    if (m.role === "instructor" || m.role === "observer") continue;
    const mine = events.filter(e => e.actor_id === m.user_id);
    const actions: PlayerAction[] = [];
    const decided = new Set<string>();
    for (const e of mine) if (e.type === "disposition.set" || e.type === "escalation.requested" || e.type === "evidence.pinned") decided.add(asStr(p(e).event_id));
    const claims = new Map<string, { n: number; tS: number | null }>();
    for (const e of mine) if (e.type === "alert.claimed") { const id = asStr(p(e).event_id); const c = claims.get(id); claims.set(id, { n: (c?.n ?? 0) + 1, tS: c?.tS ?? rel(e) }); }
    let decisions = 0, right = 0, wrong = 0, cases = 0, escalations = 0;
    for (const e of mine) {
      const q = p(e), eid = asStr(q.event_id), t = rel(e);
      const atk = isAttack(eid);
      switch (e.type) {
        case "disposition.set": {
          const v = asStr(q.verdict), ok = atk ? MALICIOUS_VERDICTS.has(v) : !MALICIOUS_VERDICTS.has(v) || v === "suspicious";
          decisions++; if (ok) right++; else wrong++;
          actions.push({ tS: t, what: `Verdict: ${VERDICT_LABEL[v] ?? v}`, target: label(eid), outcome: ok ? (v === "suspicious" ? "partial" : "right") : "wrong",
            note: ok ? (atk ? "attack log" : "ordinary activity") : (atk ? "this was an attack log" : "this was ordinary activity") });
          break;
        }
        case "alert.claimed": break;   // summarised after the loop: one row per log taken without a verdict
        case "escalation.requested":
          escalations++; cases++;
          actions.push({ tS: t, what: "Opened a case (escalated)", target: label(eid), outcome: atk ? "right" : "wrong", note: [atk ? "real attack" : "not an attack", asStr(q.why) && !/^[0-9a-f]{32,}$/i.test(asStr(q.why)) ? `reason: ${cut(asStr(q.why), 80)}` : ""].filter(Boolean).join(" · ") });
          break;
        case "escalation.acknowledged": actions.push({ tS: t, what: "Took the case", target: label(eid), outcome: "info" }); break;
        case "escalation.bounced": actions.push({ tS: t, what: "Sent a case back", target: label(eid), outcome: atk ? "wrong" : "right" }); break;
        case "elevation.requested": actions.push({ tS: t, what: "Elevated to Tier-3", target: label(eid), outcome: atk ? "right" : "wrong" }); break;
        case "evidence.pinned": actions.push({ tS: t, what: "Pinned evidence to a case", target: label(eid), outcome: atk ? "right" : "partial" }); break;
        case "report.submitted": actions.push({ tS: t, what: "Wrote an incident report", target: cut(asStr(q.summary) || label(eid)), outcome: atk ? "right" : "partial" }); break;
        case "isolation.requested": { const h = asStr(q.host); actions.push({ tS: t, what: "Asked to isolate a host", target: h, outcome: hostIsAttacked(h) ? "right" : "wrong", note: cut(asStr(q.reason).replace(/\s+/g, " "), 120) }); break; }
        case "isolation.approved": { const h = asStr(q.host); actions.push({ tS: t, what: "Approved an isolation", target: h, outcome: hostIsAttacked(h) ? "right" : "wrong" }); break; }
        case "isolation.denied": { const h = asStr(q.host); actions.push({ tS: t, what: "Denied an isolation", target: h, outcome: hostIsAttacked(h) ? "wrong" : "right" }); break; }
        case "edr.host_isolated": case "containment.executed": { const h = asStr(q.host) || asStr(q.target); actions.push({ tS: t, what: "Isolated a host in EDR", target: h, outcome: hostIsAttacked(h) ? "right" : "wrong" }); break; }
        case "containment.requested": { const h = asStr(q.target); actions.push({ tS: t, what: `Requested containment (${asStr(q.containment_type) || "contain"})`, target: h, outcome: hostIsAttacked(h) || atk ? "right" : "wrong" }); break; }
        case "containment.approved": actions.push({ tS: t, what: "Approved a containment", target: asStr(q.target), outcome: "info" }); break;
        case "forensic.collected": actions.push({ tS: t, what: `Collected evidence (${asStr(q.kind) || "evidence"})`, target: asStr(q.host), outcome: hostIsAttacked(asStr(q.host)) ? "right" : "partial" }); break;
        case "forensic.finding": actions.push({ tS: t, what: "Recorded a forensic finding", target: cut(`${asStr(q.host)} ${asStr(q.status) || asStr(q.summary)}`.trim()), outcome: "info" }); break;
        case "forensic.report": actions.push({ tS: t, what: "Sent an update to the SOC Manager", target: cut(asStr(q.summary)), outcome: "info", note: q.readiness === "ready" ? "said it is safe to contain" : q.readiness === "not_ready" ? "said not yet" : undefined }); break;
        // Tier-3's own work (Tier-3 role spec, P6): IOC searches, the affected-hosts list, and the close-out.
        case "t3.scan": { const n = Array.isArray(q.hosts) ? q.hosts.length : 0; actions.push({ tS: t, what: "Searched an IOC on every host", target: cut(asStr(q.indicator)), outcome: "info", note: `${n} host${n === 1 ? "" : "s"} found` }); break; }
        case "t3.scope.entity": {
          const st = asStr(q.state); const h = asStr(q.entity); const isHost = q.entity_kind !== "account";
          if (st === "removed") break;
          const word = st === "confirmed" ? "compromised" : st === "cleared" ? "clean" : st === "cannot_check" ? "can't check" : "suspected";
          const outcome = !isHost || st === "suspected" || st === "cannot_check" ? "info" : (st === "confirmed") === hostIsAttacked(h) ? "right" : "wrong";
          actions.push({ tS: t, what: `Marked a ${isHost ? "host" : "account"} ${word}`, target: h, outcome });
          break;
        }
        // Reported messages (Tier-3, 2026-12-06): graded on the server when submitted.
        case "phish.decision": {
          const score = Number(q.score) || 0; const vr = q.verdict_right === true;
          const words: Record<string, string> = { malicious: "phishing", spam: "spam", legitimate: "legitimate", simulation: "an awareness test" };
          decisions++; if (vr) right++; else wrong++;
          const miss = Array.isArray(q.missing) ? q.missing.length : 0; const skip = Array.isArray(q.skipped) ? q.skipped.length : 0;
          // Evidence-backed grading (2026-12-08): a right verdict without cited identifiers is a guess.
          const guess = q.evidence_status === "guess";
          const wsRows = Array.isArray(q.worksheet_rows) ? (q.worksheet_rows as { right?: unknown }[]) : [];
          const wsRight = wsRows.filter(r => r.right === true).length;
          actions.push({ tS: t, what: `Reported message: called it ${words[asStr(q.verdict)] ?? asStr(q.verdict)}`, target: cut(asStr(q.subject)), outcome: vr ? (score >= 80 && !guess ? "right" : "partial") : "wrong",
            note: [`score ${score}/100`, vr ? (guess ? "right call, no evidence cited (a guess)" : "") : `it was ${words[asStr(q.expected_verdict)] ?? asStr(q.expected_verdict)}`,
              wsRows.length ? `worksheet ${wsRight}/${wsRows.length}` : "",
              miss ? `${miss} response step${miss === 1 ? "" : "s"} missing` : "", skip ? `${skip} check${skip === 1 ? "" : "s"} not run` : ""].filter(Boolean).join(" · ") });
          break;
        }
        case "t3.closeout": if (q.outcome === "false_positive") { const h = asStr(q.host); actions.push({ tS: t, what: "Closed a case as a false positive", target: h, outcome: h ? (hostIsAttacked(h) ? "wrong" : "right") : "info", note: cut(asStr(q.notes), 120) }); break; }
          actions.push({ tS: t, what: "Sent the close-out", target: cut([asStr(q.vector).replace(/_/g, " "), asStr(q.first_host)].filter(Boolean).join(" · ")), outcome: "info" }); break;
        case "review.verdict": actions.push({ tS: t, what: q.decision === "reopen" ? "Reopened a closed alert" : "Agreed with a closed alert", target: label(eid), outcome: q.decision === "reopen" ? (atk ? "right" : "wrong") : (atk ? "wrong" : "right") }); break;
        case "hunt.logged": actions.push({ tS: t, what: "Logged a hunt", target: cut(asStr(q.hypothesis) || asStr(q.summary) || asStr(q.query)), outcome: "info" }); break;
        case "scope.set": case "scope.confirmed": actions.push({ tS: t, what: e.type === "scope.set" ? "Set the incident scope" : "Confirmed the scope", target: cut(((q.hosts as string[] | undefined) ?? []).join(", ")), outcome: "info" }); break;
        case "incident.declared": actions.push({ tS: t, what: `Declared an incident (severity ${q.severity != null && q.severity !== "" ? String(q.severity) : "not set"})`, target: cut(asStr((q.case as { summary?: string } | undefined)?.summary) || asStr((q.case as { host?: string } | undefined)?.host)), outcome: "info" }); break;
        case "sitrep.sent": {
          // How the CISO read it (director, sitrep.ts): checked against the shift's cases and logs.
          const read = events.find(x => x.type === "stakeholder.asked" && Number(((x.payload as { sitrep?: { seq?: unknown } }).sitrep ?? {}).seq) === e.seq);
          const sr = read ? (read.payload as { sitrep: { score?: unknown; checks?: { ok?: boolean; label?: string; note?: string }[] } }).sitrep : null;
          const sc = sr ? Number(sr.score) || 0 : null;
          const missed = (sr?.checks ?? []).filter(c => !c.ok).map(c => c.note || c.label || "").filter(Boolean);
          actions.push({ tS: t, what: "Sent a SITREP", target: cut(asStr(q.situation)), outcome: sc == null ? "info" : sc >= 8 ? "right" : sc >= 5 ? "partial" : "wrong",
            ...(sc != null ? { note: [`score ${sc}/10`, ...missed].join(" · ") } : {}) });
          break;
        }
        case "decision.logged": actions.push({ tS: t, what: "Logged a decision", target: cut(asStr(q.decision) || asStr(q.text)), outcome: "info" }); break;
        case "coordination.nudge": actions.push({ tS: t, what: "Flagged a teammate as overloaded", target: shown(asStr(q.target)), outcome: "info" }); break;
        case "consult.asked": actions.push({ tS: t, what: "Asked Tier-3 for a consult", target: cut(asStr(q.question) || asStr(q.text)), outcome: "info" }); break;
        case "consult.answered": actions.push({ tS: t, what: "Answered a consult", target: cut(asStr(q.reason) || asStr(q.answer)), outcome: "info" }); break;
        case "decision.answered": case "ticket.answered": case "inject.responded": case "stakeholder.replied": case "stakeholder.report_sent": {
          const o = outside.find(x => x.answeredById === m.user_id && x.answeredS === t);
          actions.push({ tS: t, what: e.type === "stakeholder.report_sent" ? "Sent a stakeholder report" : `Answered: ${o?.kind ?? "a request"}`, target: cut(o?.text ?? asStr(q.text) ?? "", 120), outcome: o?.outcome ?? "info", note: o?.note });
          break;
        }
        case "message.sent": { const txt = asStr(q.text).trim(); if (txt) actions.push({ tS: t, what: "Team chat", target: `"${cut(txt, 110)}"`, outcome: "info" }); break; }
        default: break;
      }
    }
    let undecided = 0;
    for (const [id, c] of claims) {
      if (decided.has(id)) continue;
      undecided++;
      const atk = isAttack(id);
      actions.push({ tS: c.tS, what: c.n > 1 ? `Took a log ${c.n} times` : "Took a log", target: label(id), outcome: atk ? "wrong" : "partial", note: `no verdict${atk ? ", it was an attack log" : ""}` });
    }
    actions.sort((x, y) => (x.tS ?? Infinity) - (y.tS ?? Infinity));
    const working = actions.filter(a => a.what !== "Team chat");
    const firstActionS = working[0]?.tS ?? null;
    const parts: string[] = [];
    if (!working.length) parts.push("No recorded action in the shift.");
    else {
      if (cases) parts.push(`Opened ${cases} case${cases === 1 ? "" : "s"}${cases && working.filter(a => a.what.startsWith("Opened") && a.outcome === "right").length === cases ? ", all on real attacks" : ""}.`);
      if (decisions) parts.push(`${decisions} verdict${decisions === 1 ? "" : "s"}: ${right} right, ${wrong} wrong.`);
      if (undecided) parts.push(`Took ${undecided} log${undecided === 1 ? "" : "s"} without a verdict.`);
      const iso = working.filter(a => /isolat/i.test(a.what)); if (iso.length) parts.push(`${iso.length} isolation step${iso.length === 1 ? "" : "s"}, ${iso.filter(a => a.outcome === "right").length} right.`);
      const ans = working.filter(a => a.what.startsWith("Answered")); if (ans.length) parts.push(`Answered ${ans.length} outside request${ans.length === 1 ? "" : "s"}.`);
      if (firstActionS != null && firstActionS > 600) parts.push(`First action only at ${fmt(firstActionS)}.`);
    }
    players.push({ userId: m.user_id, name: m.name, role: m.role, actions, counts: { decisions, right, wrong, undecided, cases, escalations }, firstActionS, summary: parts.join(" ") });
  }
  const ROLE_ORDER = ["mgr", "lead", "t3", "t2", "t1", "ti", "de"];
  players.sort((a, b) => ROLE_ORDER.indexOf(a.role) - ROLE_ORDER.indexOf(b.role));

  // ── Team conclusions ──
  const good: string[] = [], improve: string[] = [];
  const caught = attacks.filter(a => a.outcome !== "missed");
  const firstAttack = attacks[0]?.firstLogS ?? null;
  const firstCatch = Math.min(...caught.map(a => a.firstCatchS ?? Infinity));
  if (Number.isFinite(firstCatch) && firstAttack != null) {
    const gap = firstCatch - firstAttack;
    (gap <= 180 ? good : improve).push(`First catch ${fmt(firstCatch)} into the shift, ${gap <= 180 ? "only " : ""}${fmt(gap)} after the first attack log arrived.`);
  }
  if (caught.length) good.push(`${caught.length} of ${attacks.length} attacks were caught: ${caught.map(a => a.name).join("; ")}.`);
  const contained = attacks.filter(a => a.outcome === "contained");
  const allActs = players.flatMap(pl => pl.actions.map(a => ({ ...a, who: shown(pl.userId), role: pl.role })));
  const wrongIso = allActs.filter(a => /^(Isolated a host|Approved an isolation|Asked to isolate)/.test(a.what) && a.outcome === "wrong");
  if (contained.length) good.push(`Containment on the right asset: ${contained.flatMap(a => a.isolated).join(", ")} was isolated${wrongIso.length ? "" : ", and no clean host was isolated"}.`);
  if (wrongIso.length) improve.push(`Isolation of a clean host: ${[...new Set(wrongIso.map(a => a.target))].join(", ")} had no attack activity. Isolate only what the evidence scopes in.`);
  const approve = allActs.find(a => a.what === "Approved an isolation"), request = allActs.find(a => a.what === "Asked to isolate a host");
  if (approve && request && approve.tS != null && request.tS != null && approve.tS - request.tS <= 60) good.push(`The isolation request was approved within ${approve.tS - request.tS}s: the approval chain did not slow containment.`);
  const cases = allActs.filter(a => a.what.startsWith("Opened a case"));
  if (cases.length && cases.every(a => a.outcome === "right")) good.push(`Every case opened (${cases.length}) was a real attack: no false alarms were escalated.`);
  const best = outside.filter(o => o.outcome === "right" && o.answeredBy);
  if (best.length) good.push(`Handled well under pressure: ${best.map(o => `${o.kind} at ${fmt(o.tS)}`).join(", ")}.`);
  const evid = allActs.filter(a => a.what.startsWith("Collected evidence") && a.outcome === "right");
  if (evid.length) good.push(`Evidence was preserved from the compromised host (${evid.map(a => a.what.replace(/^Collected evidence \((.*)\)$/, "$1")).join(", ")}) before any rebuild.`);

  // SLA (the admin's targets): an attack that was detected or answered late is a lesson of its own.
  for (const a of attacks) {
    if (a.detectS != null && a.detectSla === "breached") improve.push(`${a.name} was detected ${fmt(a.detectS)} after its first log, over the ${targets.detectMin}-minute detection SLA.`);
    // No response at all is already said below ("caught but never contained").
    if (a.respondS != null && a.respondSla === "breached") improve.push(`${a.name} got its first response ${fmt(a.respondS)} after its first log, over the ${targets.respondMin}-minute response SLA.`);
  }
  const met = attacks.filter(a => a.detectSla === "met" && a.respondSla === "met");
  if (attacks.length && met.length === attacks.length) good.push(`Every attack was detected within ${targets.detectMin} minutes and answered within ${targets.respondMin}: the team met its SLA.`);
  for (const a of attacks.filter(x => x.outcome === "missed")) improve.push(`Missed attack: ${a.name}. Its first log arrived at ${fmt(a.firstLogS)}${a.patientZero ? ` on ${a.patientZero}` : ""}, and nobody escalated any of its ${a.logs} logs.`);
  const caughtOnly = attacks.filter(a => a.outcome === "caught");
  for (const a of caughtOnly) improve.push(`${a.name} was caught but never contained${a.hosts.length ? ` (${a.hosts.join(", ")} stayed online)` : ""}.`);
  const wrongCalls = allActs.filter(a => a.what.startsWith("Verdict") && a.outcome === "wrong" && a.note?.includes("attack"));
  if (wrongCalls.length) improve.push(`${wrongCalls.length} attack log${wrongCalls.length === 1 ? " was" : "s were"} judged benign: ${wrongCalls.map(a => `"${cut(a.target, 70)}" (${a.who})`).join("; ")}.`);
  const totalDecisions = players.reduce((n, pl) => n + pl.counts.decisions, 0);
  const feedLogs = feed.size;
  if (feedLogs && totalDecisions < feedLogs * 0.2) improve.push(`Low triage volume: the team recorded ${totalDecisions} verdict${totalDecisions === 1 ? "" : "s"} on ${feedLogs} logs. Tier-1 should clear the queue, not only watch it.`);
  const undecidedPlayers = players.filter(pl => pl.counts.undecided >= 2);
  for (const pl of undecidedPlayers) improve.push(`${cap(shown(pl.userId))} took ${pl.counts.undecided} logs and released them without a verdict. A log you take should leave with a decision or an escalation.`);
  // Hand-offs: cases opened and taken by the same person never reached Tier-2.
  const t2 = roster.filter(r => r.role === "t2").map(r => r.user_id);
  const opened = events.filter(e => e.type === "escalation.requested");
  const selfTaken = opened.filter(e => events.some(x => x.type === "escalation.acknowledged" && asStr(p(x).event_id) === asStr(p(e).event_id) && x.actor_id === e.actor_id));
  if (t2.length && selfTaken.length && !events.some(e => e.type === "escalation.acknowledged" && t2.includes(e.actor_id ?? ""))) improve.push(`Hand-off gap: all ${selfTaken.length} cases were opened and taken by the same analyst; Tier-2 never took a case. The investigation ran outside the Tier-1 → Tier-2 → Manager chain.`);
  if (!events.some(e => e.type === "report.submitted" || e.type === "forensic.report") && opened.length) improve.push("No incident or forensic report reached the SOC Manager: decisions were made without a written picture of the case.");
  const declared = events.find(e => e.type === "incident.declared"), firstIso = events.find(e => e.type === "edr.host_isolated" || e.type === "containment.executed");
  if (declared && firstIso && (rel(declared) ?? 0) - (rel(firstIso) ?? 0) > 180) improve.push(`The incident was declared at ${fmt(rel(declared))}, ${fmt((rel(declared) ?? 0) - (rel(firstIso) ?? 0))} after a host was already isolated. Declare as soon as the first real case is confirmed.`);
  const unanswered = outside.filter(o => !o.answeredBy);
  if (unanswered.length) improve.push(`${unanswered.length} outside request${unanswered.length === 1 ? " was" : "s were"} never answered: ${unanswered.map(o => `${o.kind} at ${fmt(o.tS)}`).join(", ")}.`);
  // The SOC Manager waits for cases by design, so a late first action is not a slow start there.
  const idle = players.filter(pl => pl.role !== "mgr" && (pl.firstActionS == null || pl.firstActionS > 600));
  if (idle.length) improve.push(`Slow start: ${idle.map(pl => `${shown(pl.userId)} (${pl.firstActionS == null ? "no action" : `first action ${fmt(pl.firstActionS)}`})`).join(", ")}. Every seat should be working the queue in the first five minutes.`);

  for (const o of outside) delete o.answeredById;
  const mean = (xs: number[]) => (xs.length ? Math.round(xs.reduce((a, b) => a + b, 0) / xs.length) : null);
  const sla: SlaSummary = {
    targets,
    mttdS: mean(attacks.map(a => a.detectS).filter((x): x is number => x != null)),
    mttrS: mean(attacks.map(a => a.respondS).filter((x): x is number => x != null)),
    detectMet: attacks.filter(a => a.detectSla === "met").length,
    respondMet: attacks.filter(a => a.respondSla === "met").length,
    total: attacks.length,
  };
  const bonusReleased = [...feed.values()].some(f => { const b = p(f).bonus; return b === true || b === "true"; });
  return { ranS: ended ? rel(ended) : null, attacks, bonusReleased, players: viewer ? players.filter(pl => pl.userId === viewer) : players, outside, conclusions: { good, improve }, logsInFeed: feedLogs, sla };
}

export const fmtClock = fmt;

/** What the session was set up as; every field is optional (older sessions carry less). */
/** Said when a planned bonus attack never reached the feed. */
export const BONUS_HELD = "The bonus attack stayed held back: it is released only once the team has caught every planned attack (escalated it, or marked one of its logs a true positive).";

export interface ScenarioSetup {
  org?: string | null; industry?: string | null; difficulty?: string | null; console?: string | null; sla?: SlaTargets | null;
  /** The session planned a bonus attack (held until the team catches every planned attack). */
  bonusPlanned?: boolean;
}

const CONSOLE_LABEL: Record<string, string> = { edr: "the EDR console", sentinel: "the Sentinel console" };
const article = (w: string) => (/^[aeiou]/i.test(w) ? "an" : "a");

/** A short overview of the scenario: who the team played, what ran, what else pressed on them. Names no player. */
export function scenarioOverview(r: DetailedReport, setup: ScenarioSetup, players: number): { lead: string; attacks: string[] } {
  const level = setup.difficulty ? `${setup.difficulty} ` : "";
  const org = setup.org ? ` as the SOC of ${setup.org}${setup.industry && setup.industry !== "general" ? ` (${setup.industry})` : ""}` : "";
  const where = setup.console && CONSOLE_LABEL[setup.console] ? `, investigating in ${CONSOLE_LABEL[setup.console]}` : "";
  const shift = level ? `${article(level)} ${level}shift` : "a shift";
  const parts = [`${players} player${players === 1 ? "" : "s"} ran ${shift}${org}${where}.`];
  const n = r.attacks.length;
  parts.push(n === 0
    ? `No attack reached the feed; the ${r.logsInFeed} logs were ordinary background activity.`
    : `${n === 1 ? "One attack" : `${n} attacks`} ran at the same time as ordinary background activity, ${r.logsInFeed} logs in all.`);
  if (r.outside.length) {
    const who = [...new Set(r.outside.map(o => (o.from.includes(",") ? o.from.split(",").pop()!.trim() : "")).filter(Boolean))];
    parts.push(`${r.outside.length} request${r.outside.length === 1 ? "" : "s"} from outside the SOC${who.length ? ` (${who.join(", ")})` : ""} added pressure during the shift.`);
  }
  const attacks = r.attacks.map(a => {
    const where = a.patientZero ?? a.hosts[0];
    const first = a.steps[0]?.label;
    return `${a.name}${where ? ` on ${where}` : ""}${first ? `, starting with "${cut(first, 90)}"` : ""}.`;
  });
  return { lead: parts.join(" "), attacks };
}
