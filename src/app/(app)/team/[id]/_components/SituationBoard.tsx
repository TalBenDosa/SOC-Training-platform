"use client";
import { useState, useMemo } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import type { LiveEvent } from "@/app/(app)/dashboard/useLiveEvents";
import { ArrowUpRight, ShieldAlert, Siren, ShieldOff, Users } from "lucide-react";
import type { RosterMember, Ev } from "@/lib/team/types";
import { sevColor, asStr } from "@/lib/team/format";
import { OVERLOAD_CASES } from "@/lib/team/report/computeReport";
import { ROLE_LABEL, Metric } from "./shared";
import { useServerNow } from "@/lib/team/clock";
import { openLoadByUser, escalationStates, isOpenEscalation, isolationState } from "@/lib/team/projections";

const MAX_SPAN = 7;
const ORDER = { waiting: 0, progress: 1, bounced: 2, resolved: 3 } as const;
const STATE_TONE = {
  waiting: "border-neon-amber/50 bg-neon-amber/10 text-neon-amber",
  progress: "border-cyber-500/40 bg-cyber-500/10 text-cyber-200",
  bounced: "border-border text-slate-400",
  resolved: "border-neon-green/40 bg-neon-green/10 text-neon-green",
} as const;
export function SituationBoard({ liveFeed, events, feed, nameOf, roster, online, act, onOpenEscalations }: { liveFeed: LiveEvent[]; events: Ev[]; feed: Ev[]; nameOf: (u: string | null) => string; roster: RosterMember[]; online: Set<string>; act: (t: string, p: Record<string, unknown>) => Promise<boolean>; onOpenEscalations?: () => void }) {
  const pulse = useMemo(() => {
    let high = 0, med = 0, low = 0;
    for (const e of liveFeed) { const l = e.ruleLevel ?? 3; if (l >= 10) high++; else if (l >= 7) med++; else low++; }
    return { high, med, low, total: liveFeed.length };
  }, [liveFeed]);
  const bySource = useMemo(() => {
    const m = new Map<string, number>();
    for (const e of liveFeed) { const s = e.feed_source ?? (e.source || "other"); m.set(s, (m.get(s) ?? 0) + 1); }
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6);
  }, [liveFeed]);
  const feedById = useMemo(() => new Map(feed.map(e => [String((e.payload as { id?: string }).id ?? e.seq), e.payload as Record<string, unknown>])), [feed]);
  // One row per escalated log (its current round) with the state machine: open →
  // taken (owner) → resolved, or bounced back to Tier-1 — a bounced case is NOT open
  // (Manager playtest: "oldest unacked" warned from T+13 to the end on bounced rows).
  const escStates = useMemo(() => escalationStates(events), [events]);
  const escs = useMemo(() => [...escStates.values()].filter(s => s.rounds > 0).map(s => s.request).sort((a, b) => a.seq - b.seq), [escStates]);
  // B11: command awareness — team presence + per-analyst open load + live MTTA +
  // oldest-unacked, so the Manager commands from state instead of waiting for a request.
  // C5: ages on the server clock (re-rendered every 15s, so "oldest unacked" climbs live).
  const now = useServerNow(15_000);
  const team = useMemo(() => {
    const players = roster.filter(r => r.role !== "instructor" && r.role !== "observer");
    const ackEvents = events.filter(e => e.type === "escalation.acknowledged");
    const escTs = new Map(escs.map(e => [String((e.payload as { event_id?: string }).event_id), e.occurred_at ? Date.parse(e.occurred_at) : null]));
    const mttas = ackEvents.map(e => { const id = String((e.payload as { event_id?: string }).event_id); const rt = escTs.get(id); const at = e.occurred_at ? Date.parse(e.occurred_at) : null; return rt != null && at != null ? (at - rt) / 60000 : null; }).filter((x): x is number => x != null && x >= 0);
    const mtta = mttas.length ? Math.round((mttas.reduce((a, b) => a + b, 0) / mttas.length) * 10) / 10 : null;
    // A3: the room's ONE open-work projection — active T1 soft-claims (claimed, not
    // released / dispositioned, not stale) + first-acked unresolved T2/T3 cases. The
    // AAR replays the same rule, so the Manager is scored on what this board showed.
    const loadByUser = openLoadByUser(events, now);
    const stOf = (e: Ev) => escStates.get(String((e.payload as { event_id?: string }).event_id));
    const unacked = escs.filter(e => { const s = stOf(e); return !!s && isOpenEscalation(s); });
    const bounced = escs.filter(e => stOf(e)?.bounced).length;
    const oldestUnacked = unacked.length ? Math.max(...unacked.map(e => e.occurred_at ? Math.max(0, Math.floor((now - Date.parse(e.occurred_at)) / 60000)) : 0)) : null;
    return { players, loadByUser, mtta, oldestUnacked, openCount: unacked.length, bounced, onlineCount: players.filter(p => online.has(p.user_id)).length };
  }, [roster, events, escs, escStates, online, now]);
  // Active mutual-monitoring (Salas): online analysts carrying ≥ OVERLOAD_CASES open
  // cases — the Manager nudges the team to rebalance instead of only watching load.
  const overloaded = useMemo(() => team.players
    .filter(p => online.has(p.user_id) && (team.loadByUser.get(p.user_id) ?? 0) >= OVERLOAD_CASES)
    .map(p => ({ ...p, load: team.loadByUser.get(p.user_id) ?? 0 }))
    .sort((a, b) => b.load - a.load), [team, online]);
  // Targets already nudged (button reflects it; the prompt clears when load drops).
  const nudgedTargets = useMemo(() => new Set(events.filter(e => e.type === "coordination.nudge").map(e => String((e.payload as { target?: string }).target))), [events]);
  const [nudgeBusy, setNudgeBusy] = useState<string | null>(null);
  async function nudge(uid: string, load: number) { setNudgeBusy(uid); await act("coordination.nudge", { target: uid, reason: "overloaded", load }); setNudgeBusy(null); }
  const spanWarn = team.onlineCount > MAX_SPAN; // NIMS/ICS span-of-control guard
  // Containment the analysts did from the EDR console (Sdema review 2026-10-25: three correct
  // isolations never reached the Manager, who approved a reimage without knowing a host was cut off).
  const contained = useMemo(() => [...isolationState(events).values()].sort((a, b) => b.seq - a.seq), [events]);
  // Every case the team raised, the ones still waiting for an owner first, each with what it is about.
  // The board used to show counters only ("0 waiting, 2 in progress", "Pickup time 0m"), which said
  // nothing a manager could act on (Tal, 2026-11-29).
  const cases = escs.map(e => {
    const p = e.payload as { what?: string; summary?: string; event_id?: string; hostname?: string; snapshot?: { hostname?: unknown } };
    const st = escStates.get(String(p.event_id));
    const fe = feedById.get(String(p.event_id)) as { severity?: string; hostname?: string } | undefined;
    const mins = e.occurred_at ? Math.max(0, Math.floor((now - Date.parse(e.occurred_at)) / 60000)) : 0;
    const state: "waiting" | "progress" | "bounced" | "resolved" = !st ? "waiting" : st.resolved ? "resolved" : st.bounced ? "bounced" : st.acked ? "progress" : "waiting";
    return { seq: e.seq, summary: asStr(p.summary) || asStr(p.what) || "Escalated alert", host: asStr(p.hostname) || asStr(p.snapshot?.hostname) || asStr(fe?.hostname),
      severity: fe?.severity, by: e.actor_id, owner: st?.owner ?? null, mins, state };
  }).sort((a, b) => (ORDER[a.state] - ORDER[b.state]) || (b.mins - a.mins));
  // The quiet-shift view: alerts nobody opened, teammates with no recent action, the minutes so far.
  const quiet = useMemo(() => {
    const touched = new Set<string>();
    const last = new Map<string, number>();
    for (const e of events) {
      if (!e.actor_id) continue;
      const eid = (e.payload as { event_id?: unknown } | null)?.event_id; if (typeof eid === "string") touched.add(eid);
      const t = e.occurred_at ? Date.parse(e.occurred_at) : NaN; if (Number.isFinite(t)) last.set(e.actor_id, Math.max(last.get(e.actor_id) ?? 0, t));
    }
    const untouched = liveFeed.filter(e => (e.ruleLevel ?? 0) >= 10 && !touched.has(String((e as { id?: unknown }).id ?? ""))).length;
    const startEv = events.find(e => e.type === "session.started");
    const started = startEv?.occurred_at ? Date.parse(startEv.occurred_at) : NaN;
    const idle = team.players.filter(p => p.role !== "mgr" && p.role !== "lead" && online.has(p.user_id) && now - (last.get(p.user_id) ?? (Number.isFinite(started) ? started : now)) >= 5 * 60_000).map(p => p.name);
    return { untouched, idle, mins: Number.isFinite(started) ? Math.max(0, Math.floor((now - started) / 60000)) : null };
  }, [events, liveFeed, team.players, online, now]);
  const waitingN = cases.filter(c => c.state === "waiting").length;
  const progressN = cases.filter(c => c.state === "progress").length;
  const SHOWN = 6;
  return (
    <div className="space-y-3">
      <Card>
        <h2 className="flex items-center gap-2 text-sm font-bold text-white"><ArrowUpRight className="h-4 w-4 text-neon-amber" /> Cases the team raised
          <span className="ml-auto font-mono text-[11px] font-normal text-slate-400">{cases.length === 0 ? "none yet" : `${waitingN} waiting for an owner · ${progressN} being worked`}</span></h2>
        {cases.length === 0 ? (
          <div className="mt-2 space-y-2 text-xs text-slate-300">
            <p className="text-slate-400">No escalation yet{quiet.mins != null ? `, ${quiet.mins} minutes into the shift` : ""}. When Tier-1 escalates an alert it shows here with its host, who owns it and how long it has waited.</p>
            {/* Tal 2026-12-06: with no escalation the manager had nothing to do. A manager on a quiet shift
                checks the queue, the people and management, from what the board itself shows. */}
            <div className="rounded-lg border border-cyber-500/30 bg-cyber-500/[0.05] px-3 py-2">
              <p className="text-[11px] font-semibold uppercase tracking-widest text-cyber-300">While it&apos;s quiet</p>
              <ul className="mt-1 list-disc space-y-1 pl-4">
                <li>{quiet.untouched > 0 ? <><b className="text-white">{quiet.untouched}</b> high-severity alert{quiet.untouched === 1 ? "" : "s"} in the queue that nobody has opened yet. Ask Tier-1 in Team chat who is on {quiet.untouched === 1 ? "it" : "them"}, or look in Logs.</> : "Every high-severity alert so far has been looked at. Scan Logs for anything Tier-1 may have passed over."}</li>
                <li>{quiet.idle.length > 0 ? <>No action for 5+ minutes: <bdi className="text-white">{quiet.idle.join(", ")}</bdi>. Check in with them in Team chat.</> : "Everyone online has acted in the last 5 minutes."}</li>
                <li>Management will ask for status. Report only what a case shows: on a quiet shift that is what the team is watching and that nothing is confirmed yet.</li>
              </ul>
            </div>
          </div>
        ) : (
          <ul className="mt-2 space-y-1.5">
            {cases.slice(0, SHOWN).map(c => (
              <li key={c.seq} className={`rounded border px-2 py-1.5 text-xs ${c.state === "waiting" ? "border-neon-amber/40 bg-neon-amber/[0.05]" : "border-border/60 bg-bg"}`}>
                <div className="flex items-start gap-2">
                  <span className={`mt-1 h-1.5 w-1.5 shrink-0 rounded-full ${sevColor(c.severity)}`} aria-hidden />
                  <span className="min-w-0 flex-1 break-words text-slate-200">{c.host && <b className="mr-1 font-mono text-slate-100"><bdi>{c.host}</bdi></b>}<bdi>{c.summary}</bdi></span>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] font-semibold ${STATE_TONE[c.state]}`}>
                    {c.state === "waiting" ? `waiting ${c.mins}m` : c.state === "progress" ? "being worked" : c.state}
                  </span>
                </div>
                <p className="mt-0.5 pl-3.5 text-[11px] text-slate-400">
                  Raised by <bdi>{nameOf(c.by)}</bdi>{c.owner ? <> · owner <bdi className="text-slate-300">{nameOf(c.owner)}</bdi></> : c.state === "waiting" ? <> · <span className="text-neon-amber">nobody owns it yet</span></> : null}
                </p>
              </li>
            ))}
          </ul>
        )}
        {onOpenEscalations && cases.length > 0 && (
          <Button variant="outline" size="sm" className="mt-2" onClick={onOpenEscalations}>{cases.length > SHOWN ? `Open all ${cases.length} cases` : "Open the cases with their reports"}</Button>
        )}
      </Card>
      <Card>
        <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Users className="h-4 w-4 text-cyber-300" /> Your team
          <span className={`ml-auto font-mono text-[11px] font-normal ${spanWarn ? "text-neon-amber" : "text-slate-400"}`}>{team.onlineCount} of {team.players.length} online{team.mtta != null && team.mtta > 0 ? ` · cases picked up in ${team.mtta}m on average` : ""}</span></h2>
        <div className="mt-2">
          <div className="grid gap-x-6 gap-y-1 xl:grid-cols-2">
            {team.players.length === 0 ? <span className="text-[11px] text-slate-500">no analysts assigned</span> : team.players.map(m => { const load = team.loadByUser.get(m.user_id) ?? 0; const on = online.has(m.user_id); return (
              <div key={m.user_id} className="flex items-center gap-2 text-[11px]">
                <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${on ? "bg-neon-green" : "bg-slate-600"}`} title={on ? "online" : "offline"} />
                <bdi className="min-w-0 flex-1 truncate text-slate-300">{m.name}</bdi>
                <span className="shrink-0 font-mono text-[11px] uppercase text-slate-500">{ROLE_LABEL[m.role] ?? m.role}</span>
                <span className={`shrink-0 rounded border px-1 py-0.5 font-mono text-[11px] ${load >= 3 ? "border-neon-amber/50 bg-neon-amber/10 text-neon-amber" : "border-border text-slate-400"}`}>{load} open</span>
              </div>
            ); })}
          </div>
        </div>
        <details className="mt-3 rounded-lg border border-border/60 px-2.5 py-1.5">
          <summary className="cursor-pointer text-[11px] font-semibold text-slate-300">Feed statistics <span className="font-normal text-slate-400">({pulse.total} logs, {pulse.high} high)</span></summary>
        <div className="mt-2 grid grid-cols-4 gap-2">
          <Metric label="Logs" value={String(pulse.total)} />
          <Metric label="High" value={String(pulse.high)} tone={pulse.high > 0 ? "warn" : undefined} />
          <Metric label="Medium" value={String(pulse.med)} />
          <Metric label="Low" value={String(pulse.low)} />
        </div>
        <div className="mt-3">
          <p className="mb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">Top sources</p>
          <div className="flex flex-wrap gap-1">
            {bySource.length === 0 ? <span className="text-[11px] text-slate-400">none yet</span> : bySource.map(([s, n]) => (
              <span key={s} className="rounded bg-white/5 px-1.5 py-0.5 font-mono text-[11px] text-slate-300">{s} · {n}</span>
            ))}
          </div>
        </div>
        </details>
        {spanWarn && <p className="mt-3 flex items-center gap-1.5 rounded-lg border border-neon-amber/40 bg-neon-amber/[0.08] px-2.5 py-1.5 text-[11px] text-neon-amber"><ShieldAlert className="h-3.5 w-3.5 shrink-0" /> {team.onlineCount} analysts online, beyond a span of control of about 7. Consider splitting coordination or pausing intake.</p>}
      </Card>
      {overloaded.length > 0 && (
        <Card className="border-neon-amber/40">
          <h3 className="flex items-center gap-2 text-sm font-bold text-white"><Siren className="h-4 w-4 text-neon-amber" /> Rebalance load</h3>
          <p className="mt-0.5 text-[11px] text-slate-400">These analysts are overloaded. Nudge the team to pick up the slack.</p>
          <div className="mt-2 space-y-1.5">
            {overloaded.map(m => (
              <div key={m.user_id} className="flex items-center gap-2 rounded border border-neon-amber/30 bg-neon-amber/[0.06] px-2 py-1.5 text-[11px]">
                <span className="min-w-0 flex-1 truncate text-slate-200"><bdi>{m.name}</bdi> <span className="font-mono text-[11px] uppercase text-slate-500">{ROLE_LABEL[m.role] ?? m.role}</span></span>
                <span className="shrink-0 rounded border border-neon-amber/50 bg-neon-amber/10 px-1 py-0.5 font-mono text-[11px] font-bold text-neon-amber">{m.load} open</span>
                <Button variant="outline" size="sm" className="ml-1" disabled={nudgeBusy === m.user_id} onClick={() => nudge(m.user_id, m.load)}>{nudgedTargets.has(m.user_id) ? "Nudge again" : "Nudge"}</Button>
              </div>
            ))}
          </div>
        </Card>
      )}
      <Card>
        <h3 className="flex items-center gap-2 text-sm font-bold text-white"><ShieldOff className="h-4 w-4 text-neon-green" /> Contained hosts
          <span className="ml-auto font-mono text-[11px] font-normal text-slate-400">{contained.filter(c => c.isolated).length} isolated now</span></h3>
        {contained.length === 0 ? <p className="mt-2 text-xs text-slate-400">No host has been isolated from the EDR console yet.</p> : (
          <div className="mt-2 space-y-1.5">
            {contained.map(c => {
              const mins = c.at ? Math.max(0, Math.floor((now - Date.parse(c.at)) / 60000)) : null;
              return (
                <div key={c.host} className="flex items-center gap-2 rounded border border-border/60 bg-bg px-2 py-1.5 text-xs">
                  <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${c.isolated ? "bg-neon-green" : "bg-slate-500"}`} aria-hidden />
                  <bdi className="min-w-0 flex-1 truncate font-mono text-slate-200">{c.host}</bdi>
                  <span className="shrink-0 text-[11px] text-slate-400">{c.isolated ? "isolated" : "released"} by <bdi>{nameOf(c.by)}</bdi>{mins != null ? `, ${mins}m ago` : ""}</span>
                </div>
              );
            })}
          </div>
        )}
      </Card>
    </div>
  );
}
