"use client";
import { useMemo } from "react";
import { Card } from "@/components/ui/Card";
import { ClipboardCheck, ListChecks, Monitor, User } from "lucide-react";
import type { Ev } from "@/lib/team/types";
import { buildRegister, STATE_LABEL, type EntityState } from "@/lib/team/t3Case";
import { closeoutsOf, VECTOR_LABEL } from "@/lib/team/t3Closeout";

/**
 * What Tier-3 produces, as the SOC Manager reads it (Tier-3 role spec, 2026-12-04, decisions 1 and 4).
 * Read-only: the manager decides isolation from the affected-hosts list, and receives the close-out.
 */
const TONE: Record<EntityState, string> = {
  confirmed: "border-severity-critical/50 text-severity-critical", suspected: "border-neon-amber/50 text-neon-amber",
  cleared: "border-neon-green/40 text-neon-green", cannot_check: "border-border text-slate-300",
};
const ORDER: EntityState[] = ["confirmed", "suspected", "cannot_check", "cleared"];

export function T3AffectedHostsCard({ events, nameOf }: { events: Ev[]; nameOf: (u: string | null) => string }) {
  const register = useMemo(() => buildRegister(events), [events]);
  if (!register.length) return null;
  const rows = [...register].sort((a, b) => ORDER.indexOf(a.state) - ORDER.indexOf(b.state));
  const n = (s: EntityState) => register.filter(r => r.state === s).length;
  return (
    <Card className="border-cyber-500/40">
      <p className="flex items-center gap-1.5 text-sm font-bold text-white"><ListChecks className="h-4 w-4 text-cyber-300" aria-hidden /> Affected hosts and accounts (from Tier-3)</p>
      <p className="mt-0.5 text-[11px] text-slate-400">How far the attack got, as Tier-3 has proven it. {n("confirmed")} compromised · {n("suspected")} still suspected · {n("cleared")} clean{n("cannot_check") ? ` · ${n("cannot_check")} can't check` : ""}. Isolating while a host is still suspected can leave the attacker a way back.</p>
      <ul className="mt-2 space-y-1">
        {rows.map(r => (
          <li key={r.key} className="flex flex-wrap items-center gap-2 text-xs">
            {r.kind === "host" ? <Monitor className="h-3.5 w-3.5 text-slate-400" aria-label="host" /> : <User className="h-3.5 w-3.5 text-slate-400" aria-label="account" />}
            <span className="font-mono text-slate-100">{r.entity}</span>
            <span className={`rounded border px-1.5 text-[11px] font-semibold ${TONE[r.state]}`}>{STATE_LABEL[r.state]}</span>
            {r.reason && <span className="min-w-0 flex-1 truncate text-[11px] text-slate-400" title={r.reason}><bdi>{r.reason}</bdi></span>}
            <span className="ml-auto text-[11px] text-slate-500"><bdi>{nameOf(r.by)}</bdi></span>
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function T3CloseoutCard({ events, nameOf }: { events: Ev[]; nameOf: (u: string | null) => string }) {
  const last = closeoutsOf(events).at(-1);
  if (!last) return null;
  const removed = events.filter(e => last.remove.includes(e.seq)).map(e => String((e.payload as { summary?: unknown }).summary ?? "")).filter(Boolean);
  return (
    <Card className="border-neon-green/40">
      <p className="flex items-center gap-1.5 text-sm font-bold text-white"><ClipboardCheck className="h-4 w-4 text-neon-green" aria-hidden /> {last.outcome === "false_positive" ? "Tier-3 closed a case: false positive" : "Tier-3 handed you the case"}</p>
      <p className="mt-0.5 text-[11px] text-slate-400">{last.outcome === "false_positive" ? <>Closed by <bdi>{nameOf(last.by)}</bdi>. Nothing for you to do.</> : <>From <bdi>{nameOf(last.by)}</bdi>. It is yours now: decide containment, report up, and close the incident.</>}</p>
      <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
        {last.outcome !== "false_positive" && <><dt className="text-slate-400">Way in</dt><dd className="text-slate-100">{VECTOR_LABEL[last.vector]}</dd></>}
        {last.firstHost && <><dt className="text-slate-400">First host</dt><dd className="font-mono text-slate-100">{last.firstHost}</dd></>}
        {removed.length > 0 && <><dt className="text-slate-400">Remove</dt><dd className="text-slate-200"><bdi>{removed.join("; ")}</bdi></dd></>}
        {last.reset.length > 0 && <><dt className="text-slate-400">Reset accounts</dt><dd className="font-mono text-slate-200">{last.reset.join(", ")}</dd></>}
        {last.block.length > 0 && <><dt className="text-slate-400">Block</dt><dd className="font-mono text-slate-200">{last.block.join(", ")}</dd></>}
        {last.detection && <><dt className="text-slate-400">New detection</dt><dd className="font-mono text-slate-200"><bdi>{last.detection}</bdi></dd></>}
        {last.notes && <><dt className="text-slate-400">{last.outcome === "false_positive" ? "Why benign" : "What Tier-3 knows"}</dt><dd className="text-slate-200"><bdi>{last.notes}</bdi></dd></>}
      </dl>
    </Card>
  );
}
