"use client";
import { useMemo, useState } from "react";
import { Card } from "@/components/ui/Card";
import { ArrowRight, Clock, ShieldCheck, ShieldAlert, ShieldQuestion } from "lucide-react";
import type { Ev } from "@/lib/team/types";
import { useServerNow } from "@/lib/team/clock";
import { buildRegister, edrHostsOf, nextStep, phaseLabel, PHASE_ORDER, readinessBlockers, readinessOf, scansOf, updateDueMs, type NextStep } from "@/lib/team/t3Case";
import { t3Waiting } from "@/lib/team/t3Work";
import { T3UpdateForm } from "./T3Toolkit";

/**
 * Tier-3 status bar (T3 interface spec, stage A): where the case stands, the one thing to do
 * next, and how long until the update promised to the SOC Manager is due.
 */
export interface CaseOption { seq: number; label: string; from: string; status: string }

export function T3StatusBar({ events, feed = [], meId, pendingHandoffs, onGo, noManager = false, cases = [], activeCase = null, onPickCase, waiting = 0, onShowWaiting }: {
  events: Ev[]; feed?: Ev[]; meId: string; pendingHandoffs: number; onGo: (step: NextStep) => void;
  /** No SOC Manager on the team: Tier-3 decides containment itself. */
  noManager?: boolean;
  /** The Tier-3 cases on this shift (one per hand-off taken) and the active one. */
  cases?: CaseOption[]; activeCase?: number | null; onPickCase?: (seq: number) => void;
  /** Hand-offs not taken yet, and where to see them (the "Waiting for you" list in step 1). */
  waiting?: number; onShowWaiting?: () => void;
}) {
  const step = useMemo(() => {
    const w = t3Waiting(events, feed);
    return nextStep(events, { pendingHandoffs, consults: w.consults, edrHosts: edrHostsOf(feed), noManager, caseOpen: activeCase != null });
  }, [events, feed, pendingHandoffs, noManager, activeCase]);
  const due = useMemo(() => updateDueMs(events, meId), [events, meId]);
  const now = useServerNow(due ? 5_000 : 30_000);
  const left = due ? Math.round((due - now) / 1000) : null;
  const tone = left == null ? "" : left < 0 ? "text-severity-high" : left < 120 ? "text-neon-amber" : "text-neon-green";
  const mmss = (s: number) => `${Math.floor(Math.abs(s) / 60)}:${String(Math.abs(s) % 60).padStart(2, "0")}`;
  const idx = PHASE_ORDER.indexOf(step.phase);
  return (
    <div data-tour="t3-status" className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-border bg-bg-elevated/80 px-3 py-2">
      <div className="flex items-center gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Case</span>
        {cases.length > 0 && onPickCase ? (
          <select aria-label="Active case" value={activeCase ?? ""} onChange={e => onPickCase(Number(e.target.value))}
            className="max-w-[18rem] truncate rounded-md border border-cyber-500/40 bg-bg px-2 py-1 text-xs font-semibold text-white focus:border-cyber-400 focus:outline-none">
            {cases.map(c => <option key={c.seq} value={c.seq}>{c.label}{c.from ? ` · ${c.from}` : ""} · {c.status}</option>)}
          </select>
        ) : null}
        {!(cases.length > 0 && onPickCase) && <span className="text-xs font-semibold text-white">{phaseLabel(step.phase, noManager)}</span>}
        {waiting > 0 && onShowWaiting && (
          <button type="button" onClick={onShowWaiting} className="rounded-full border border-neon-amber/50 bg-neon-amber/10 px-2 py-0.5 text-[11px] font-semibold text-neon-amber hover:bg-neon-amber/20">{waiting} waiting</button>
        )}
        <span className="flex gap-1" aria-hidden>
          {PHASE_ORDER.map((p, i) => <span key={p} className={`h-1.5 w-4 rounded-full ${i <= idx ? "bg-cyber-400" : "bg-slate-700"}`} />)}
        </span>
      </div>
      <button type="button" onClick={() => onGo(step)} className="group flex min-w-[18rem] flex-1 basis-[26rem] items-center gap-2 rounded-md border border-cyber-500/30 bg-cyber-500/10 px-2.5 py-1.5 text-left text-xs text-cyber-100 hover:border-cyber-400/60">
        <span className="shrink-0 text-[11px] font-semibold uppercase tracking-wider text-cyber-300">Your next step</span>
        <span className="min-w-0 flex-1">{step.text}</span>
        <ArrowRight className="h-3.5 w-3.5 shrink-0 transition-transform group-hover:translate-x-0.5" aria-hidden />
      </button>
      {left != null && (
        <span className={`flex items-center gap-1 text-xs tabular-nums ${tone}`} title={noManager ? "When you said you would review your containment decision" : "The next update you promised the SOC Manager"}>
          <Clock className="h-3.5 w-3.5" aria-hidden />
          {noManager ? (left < 0 ? `Decision review overdue by ${mmss(left)}` : `Decision review due in ${mmss(left)}`)
            : left < 0 ? `Update to the manager overdue by ${mmss(left)}` : `Update to the manager due in ${mmss(left)}`}
        </span>
      )}
    </div>
  );
}

/**
 * Step 3, "Update the manager" (Tier-3 role spec, 2026-12-04). One place to tell the manager whether
 * it is safe to contain: what still blocks containment (from the affected-hosts list), the update form itself
 * (Tal, 2026-12-05: no window), and the updates already sent. The form sends both the readiness verdict and
 * the update, so they are judged by one rule.
 */
export function T3UpdateView({ events, feed = [], meId, nameOf, act, onSent, noManager = false, caseLabel, resolveOnSend = [] }: {
  events: Ev[]; feed?: Ev[]; meId: string; nameOf: (u: string | null) => string;
  act: (t: string, p: Record<string, unknown>) => Promise<boolean>; onSent: (msg: string) => void;
  /** The active case ("Case 2 · WS-FIN-2847"): the answer is about this case only. */
  caseLabel?: string;
  /** No SOC Manager on the team: Tier-3 decides containment itself, and the decision goes to the shift log and the report. */
  noManager?: boolean;
  resolveOnSend?: string[];
}) {
  const edr = useMemo(() => edrHostsOf(feed), [feed]);
  const register = useMemo(() => buildRegister(events), [events]);
  const scans = useMemo(() => scansOf(events), [events]);
  const blockers = useMemo(() => readinessBlockers(events, register, scans, edr), [events, register, scans, edr]);
  const hard = blockers.filter(b => b.severity === "block");
  const last = readinessOf(events).at(-1) ?? null;
  const lastChange = Math.max(0, ...register.map(r => r.seq), ...scans.map(s => s.seq));
  const stale = !!last && last.seq < lastChange;
  const mine = events.filter(e => e.type === "forensic.report" && e.actor_id === meId);
  const Icon = last?.verdict === "ready" ? ShieldCheck : last?.verdict === "not_ready" ? ShieldAlert : ShieldQuestion;
  const word = (v: string) => (v === "ready" ? "Safe to contain" : v === "not_ready" ? "Not yet" : "Can't tell yet");
  // A fresh form (with a fresh draft) after each send and for each case.
  const [round, setRound] = useState(0);
  return (
    <Card className={hard.length ? "border-neon-amber/30" : "border-neon-green/30"}>
      <div data-tour="t3-readiness" className="space-y-3">
        <div>
          <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Icon className="h-4 w-4 text-cyber-300" aria-hidden /> {noManager ? `Real attack: decide containment and close${caseLabel ? ` ${caseLabel}` : ""}` : `Real attack: hand the case to the SOC Manager${caseLabel ? ` (${caseLabel})` : ""}`}</h2>
          {noManager
            ? <p className="mt-1 text-[11px] text-slate-400">No SOC Manager on this shift: you decide, and you approve your teammates&apos; isolation requests. To isolate, open the host in EDR from step 2. Your decision goes to Team activity and the final report.</p>
            : <p className="mt-1 text-[11px] text-slate-400">One hand-over: the SOC Manager takes the case from here (containment, reporting, closing the incident). &quot;Not yet&quot; while an isolation waits puts a decision card on their desk.</p>}
        </div>
        {last && (
          <p className="text-[11px] text-slate-300">Last answer: <strong className="text-white">{word(last.verdict)}</strong>, by <bdi>{nameOf(last.by)}</bdi>{last.reason ? <>: <bdi>{last.reason}</bdi></> : null}
            {stale && <span className="ml-1 text-neon-amber">The affected hosts changed since: send a new update.</span>}</p>
        )}
        <div>
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">What still blocks containment</p>
          {blockers.length > 0 ? (
            <ul className="mt-1 space-y-1">
              {blockers.map(b => <li key={b.id} className={`text-[11px] ${b.severity === "block" ? "text-neon-amber" : "text-slate-300"}`}>{b.severity === "block" ? "Open: " : "Note: "}{b.text}</li>)}
            </ul>
          ) : <p className="mt-1 text-[11px] text-neon-green">Nothing: every host and account is decided, and an IOC was searched on every host.</p>}
        </div>
        <T3UpdateForm key={`${caseLabel ?? ""}#${round}`} events={events} feed={feed} act={act} noManager={noManager} resolveOnSend={resolveOnSend} onSent={msg => { onSent(msg); setRound(r => r + 1); }} />
        {mine.length > 0 && (
          <div>
            <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">{noManager ? "Decisions you recorded" : "Updates you sent"} ({mine.length})</p>
            <ul className="mt-1 space-y-1">
              {mine.slice().reverse().slice(0, 5).map(r => { const p = r.payload as Record<string, unknown>; return (
                <li key={r.seq} className="rounded border border-border bg-bg px-2 py-1 text-[11px] text-slate-300">
                  <span className="text-slate-400">{r.occurred_at ? new Date(r.occurred_at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""}</span>{" "}
                  <strong className="text-slate-100">{word(String(p.readiness ?? ""))}</strong>: <bdi>{String(p.summary ?? "").slice(0, 160)}</bdi>
                </li>
              ); })}
            </ul>
          </div>
        )}
      </div>
    </Card>
  );
}
