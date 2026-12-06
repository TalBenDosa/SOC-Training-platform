"use client";
import { Gauge } from "lucide-react";
import type { WorkloadPreview, WorkloadLevel, TierLoad } from "@/lib/team/workloadPreview";

export interface WorkloadAlternative { kind: string; label: string; preview: WorkloadPreview }

const TONE: Record<WorkloadLevel, string> = {
  ok: "border-neon-green/40 bg-neon-green/[0.06] text-neon-green",
  busy: "border-neon-amber/40 bg-neon-amber/[0.08] text-neon-amber",
  over: "border-neon-amber/50 bg-neon-amber/[0.10] text-neon-amber",
};
const pct = (t: TierLoad) => (t.pct == null ? null : Math.round(t.pct * 100));

/**
 * Staff-only lobby note: the exercise is built ahead of time and its real work is measured per tier
 * (load-preview). Information only (Tal, 2026-12-06): it never blocks the start, because the admin
 * controls the log pace live from the Log pace card. A busy shift says so in one line and how to ease it.
 */
export function WorkloadCheck({ preview, alternatives, loading }: {
  preview: WorkloadPreview | null; alternatives: WorkloadAlternative[]; loading: boolean;
}) {
  if (!preview) return <p className="mt-2 text-xs text-slate-500">{loading ? "Measuring the team's workload…" : ""}</p>;
  const t1 = pct(preview.tier1), t2 = pct(preview.tier2);
  const heavy = preview.level !== "ok";
  const busiest = (t1 ?? 0) >= (t2 ?? 0) ? `Tier-1 needs about ${t1}% of their time` : `Tier-2/3 needs about ${t2}% of their time`;
  return (
    <div className={`mt-2 rounded-lg border px-3 py-2.5 text-sm ${TONE[preview.level]}`} role="status">
      <p className="flex items-center gap-2 font-semibold"><Gauge className="h-4 w-4" aria-hidden /> {heavy ? "A busy shift for this team" : "Fits the team"}</p>
      <p className="mt-1 text-slate-300">
        {heavy
          ? <>{busiest} to handle everything. You can still start. To ease it, make the log pace calmer once the shift runs{alternatives.length ? <>, or plan {alternatives.map(a => a.label).join(" / ")}</> : null}.</>
          : <>Tier-1 {t1 == null ? "has nobody" : `about ${t1}%`} of their time, Tier-2/3 {t2 == null ? "has nobody" : `about ${t2}%`}.</>}
      </p>
      <details className="mt-1 text-xs text-slate-400">
        <summary className="cursor-pointer select-none text-slate-500 hover:text-slate-300">How this is measured</summary>
        <p className="mt-1">Built ahead of time: {preview.feedRows} logs over {preview.shiftMin} min ({preview.logsPerMin} per minute), {preview.alertRows} high-severity alerts, {preview.incidents} incident{preview.incidents === 1 ? "" : "s"} to escalate, attacks {preview.attackShare}% of the feed. Reading a log takes about 25 s, an alert about 1 min, a good escalation about 5 min, a case about 10 min; 100% is the whole shift with some breathing room.</p>
        {heavy && alternatives.length > 0 && (
          <ul className="mt-1 space-y-0.5">
            {alternatives.map(a => <li key={a.kind}>With {a.label}: Tier-1 {pct(a.preview.tier1) ?? "-"}%, Tier-2/3 {pct(a.preview.tier2) ?? "-"}%, {a.preview.logsPerMin} logs per minute</li>)}
          </ul>
        )}
      </details>
    </div>
  );
}
