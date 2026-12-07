"use client";
import { useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { FolderOpen, Inbox } from "lucide-react";
import type { CaseKind, T3Severity, T3WaitingItem } from "@/lib/team/t3Cases";

/** Severity chip on a waiting hand-off: the list is sorted by it, most severe first. */
const SEV_CHIP: Record<T3Severity, string> = {
  critical: "border-severity-critical/60 bg-severity-critical/15 text-severity-critical",
  high: "border-severity-high/60 bg-severity-high/15 text-severity-high",
  medium: "border-severity-medium/60 bg-severity-medium/15 text-severity-medium",
  low: "border-severity-low/60 bg-severity-low/15 text-severity-low",
};
import type { Ev } from "@/lib/team/types";
import { elevationHandoff, escalationHandoff } from "@/lib/team/handoff";
import { HandoffDetail } from "./HandoffDetail";

/**
 * Tier-3 "Your cases" (Tal, 2026-12-05, research/team-reports/t3-cases-overview-spec.md): every case on
 * the shift in one table (who opened it, its hosts, its stage, the next step) and one list of the
 * hand-offs still waiting, whichever tier sent them. It sits at the top of step 1, and it is the one place a
 * Tier-3 reads and takes a hand-off (Tal, 2026-12-05: "See the hand-off" moved here from Action required).
 */
export interface CaseRow {
  seq: number; label: string; host: string;
  kind: CaseKind; by: string | null; source: string | null; from: string; at: string | null;
  status: string; closed: boolean; closedAt: string | null;
  hosts: { confirmed: number; suspected: number; cleared: number; cannot: number };
  next: string | null;
}

const hhmm = (iso: string | null) => (iso ? new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "");

/** The "Opened by" tag and line for a case. */
export function openedBy(r: Pick<CaseRow, "kind" | "by" | "source" | "from">, meId: string, nameOf: (u: string | null) => string): { tag: "You" | "Hand-off" | "Teammate"; text: string } {
  if (r.kind === "self") {
    if (r.by && r.by !== meId) return { tag: "Teammate", text: `Opened by ${nameOf(r.by)}` };
    const rest = r.from.replace(/^opened\s+/i, "").trim();
    return { tag: "You", text: rest ? `You, ${rest}` : "You" };
  }
  const from = r.from || "Hand-off";
  return { tag: "Hand-off", text: r.source && !/\sfrom\s/i.test(from) ? `${from} from ${nameOf(r.source)}` : from };
}

const TAG_CLS: Record<string, string> = {
  You: "border-cyber-400/50 bg-cyber-500/15 text-cyber-200",
  "Hand-off": "border-neon-amber/50 bg-neon-amber/10 text-neon-amber",
  Teammate: "border-slate-500/50 bg-slate-700/40 text-slate-200",
};
const Tag = ({ t }: { t: string }) => <span className={`shrink-0 rounded border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wide ${TAG_CLS[t] ?? TAG_CLS.Teammate}`}>{t}</span>;

export function T3CasesOverview({ rows, waiting, activeSeq, meId, nameOf, onPick, onTake, now = Date.now(), events = [], sessionId }: {
  rows: CaseRow[]; waiting: T3WaitingItem[]; activeSeq: number | null; meId: string;
  nameOf: (u: string | null) => string; onPick: (seq: number) => void;
  /** Take a waiting hand-off ("Take the case"); resolves when done. */
  onTake: (item: T3WaitingItem) => Promise<void>;
  now?: number;
  /** The shift's events, to show a waiting hand-off in full under its line. */
  events?: Ev[]; sessionId?: string;
}) {
  const open = rows.filter(r => !r.closed).sort((a, b) => b.seq - a.seq);
  const closed = rows.filter(r => r.closed).sort((a, b) => b.seq - a.seq);
  const [expanded, setExpanded] = useState(false);
  const [showClosed, setShowClosed] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);
  const [shown, setShown] = useState<number | null>(null);
  const labelOf = (seq: number | null) => rows.find(r => r.seq === seq)?.label.split(" · ")[0] ?? "the open case";

  const counts = [`${open.length} open`, `${closed.length} closed`];
  // One open case, nothing closed, nothing waiting: a single line is enough.
  const compact = open.length === 1 && !closed.length && !waiting.length && !expanded;
  const foldClosed = rows.length > 3 && !showClosed;

  async function take(it: T3WaitingItem) {
    setBusy(it.seq);
    try { await onTake(it); } finally { setBusy(null); }
  }

  if (compact) {
    const r = open[0];
    return (
      <div data-tour="t3-cases" role="region" aria-label="Your cases" className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-bg-elevated/60 px-3 py-1.5 text-[11px] text-slate-300">
        <FolderOpen className="h-3.5 w-3.5 text-cyber-300" aria-hidden />
        <span><strong className="text-white">1 case open:</strong> {r.label} · {r.status}</span>
        <button type="button" onClick={() => setExpanded(true)} className="ml-auto text-cyber-300 underline-offset-2 hover:underline">Show your cases</button>
      </div>
    );
  }

  const row = (r: CaseRow) => {
    const o = openedBy(r, meId, nameOf);
    const active = r.seq === activeSeq;
    return (
      <tr key={r.seq} data-case={r.seq} onClick={active ? undefined : () => onPick(r.seq)}
        className={`border-t border-border align-top ${r.closed ? "opacity-60" : ""} ${active ? "bg-cyber-500/10" : "cursor-pointer hover:bg-white/[0.03]"}`}>
        <td className={`py-1.5 pl-2 pr-2 ${active ? "border-l-2 border-cyber-400" : "border-l-2 border-transparent"}`}>
          <span className="whitespace-nowrap font-mono text-white">{r.label}</span>
        </td>
        <td className="py-1.5 pr-2"><span className="flex items-start gap-1.5"><Tag t={o.tag} /><span className="text-slate-300">{o.text}{r.at ? ` · ${hhmm(r.at)}` : ""}</span></span></td>
        <td className="py-1.5 pr-2 text-slate-300">
          {r.hosts.confirmed} compromised · {r.hosts.suspected} suspected · {r.hosts.cleared} clean{r.hosts.cannot ? ` · ${r.hosts.cannot} can't check` : ""}
        </td>
        <td className="py-1.5 pr-2 text-slate-200">{r.closed ? `Closed${r.closedAt ? ` at ${hhmm(r.closedAt)}` : ""}` : r.status}</td>
        <td className="py-1.5 pr-2 text-slate-400">{r.closed ? "" : r.next ?? ""}</td>
        <td className="py-1.5 pr-2 text-right">
          {active
            ? <span className="rounded bg-cyber-500/20 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyber-200">Active</span>
            : <Button size="sm" variant="outline" onClick={e => { e.stopPropagation(); onPick(r.seq); }}>Open</Button>}
        </td>
      </tr>
    );
  };

  return (
    <div data-tour="t3-cases" role="region" aria-label="Your cases">
      <Card className="border-cyber-500/30">
        <h3 className="flex items-center gap-2 text-sm font-bold text-white"><FolderOpen className="h-4 w-4 text-cyber-300" aria-hidden /> Your cases</h3>
        <p className="mt-0.5 text-[11px] text-slate-400">
          {counts.join(" · ")}{waiting.length ? <> · <span className="font-semibold text-neon-amber">{waiting.length} waiting for you</span></> : null}
        </p>

        {rows.length === 0 ? (
          <p className="mt-2 text-[11px] text-slate-300">No case yet. A case opens when you take a hand-off below, open one from the live feed, or add a host from an IOC search.</p>
        ) : (
          <div className="mt-2 overflow-x-auto">
            <table className="w-full text-left text-[11px]">
              <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                <tr><th className="py-1 pl-2.5 pr-2 font-semibold">Case</th><th className="py-1 pr-2 font-semibold">Opened by</th><th className="py-1 pr-2 font-semibold">Hosts</th><th className="py-1 pr-2 font-semibold">Stage</th><th className="py-1 pr-2 font-semibold">Next</th><th className="py-1 pr-2"><span className="sr-only">Action</span></th></tr>
              </thead>
              <tbody>
                {open.map(row)}
                {!foldClosed && closed.map(row)}
              </tbody>
            </table>
            {closed.length > 0 && rows.length > 3 && (
              <button type="button" onClick={() => setShowClosed(v => !v)} className="mt-1 text-[11px] text-cyber-300 underline-offset-2 hover:underline">
                {showClosed ? "Hide closed cases" : `Show ${closed.length} closed case${closed.length === 1 ? "" : "s"}`}
              </button>
            )}
          </div>
        )}

        <div id="t3-waiting" className="mt-3 scroll-mt-24 border-t border-border pt-2">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold text-white"><Inbox className="h-3.5 w-3.5 text-neon-amber" aria-hidden /> Waiting for you ({waiting.length})</h4>
          {waiting.length === 0 ? (
            <p className="mt-1 text-[11px] text-slate-400">{rows.length ? "Nothing else is waiting for you." : "Nothing is waiting for you. Watch the live feed, or search an IOC."}</p>
          ) : (
            <ul className="mt-1.5 space-y-1.5">
              {waiting.map(it => {
                const mins = it.at ? Math.floor((now - Date.parse(it.at)) / 60_000) : 0;
                const req = shown === it.seq ? events.find(e => e.seq === it.seq) : undefined;
                return (
                  <li key={`${it.kind}-${it.seq}`} className="flex flex-wrap items-start gap-2 rounded-lg border border-border bg-bg px-2.5 py-1.5 text-xs">
                    <Tag t="Hand-off" />
                    <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wide ${SEV_CHIP[it.severity]}`} title="Severity set in the hand-off report">{it.severity}</span>
                    <div className="min-w-0 flex-1">
                      <p className="text-slate-200">{it.kind === "tier2" ? "Tier-2 hand-off" : "Tier-1 escalation"} from {nameOf(it.by)}{it.at ? ` · ${hhmm(it.at)}` : ""}{mins >= 5 ? <span className="ml-1 text-neon-amber">Waiting {mins} min</span> : null}</p>
                      <p className="mt-0.5 truncate text-[11px] text-slate-400" title={it.text}><bdi>{it.text}</bdi></p>
                      {it.host && <p className="mt-0.5 text-[11px] text-slate-400">Host: <span className="font-mono text-slate-200">{it.host}</span></p>}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Button size="sm" variant="primary" disabled={busy === it.seq} onClick={() => void take(it)}>
                        {it.joins != null ? `Add to ${labelOf(it.joins)}` : "Take the case"}
                      </Button>
                      {events.length > 0 && <Button size="sm" variant="outline" aria-expanded={shown === it.seq} onClick={() => setShown(s => (s === it.seq ? null : it.seq))}>{shown === it.seq ? "Hide the hand-off" : "See the hand-off"}</Button>}
                    </div>
                    {req && <div className="mt-1.5 w-full"><HandoffDetail handoff={it.kind === "tier2" ? elevationHandoff(req, events, { nameOf }) : escalationHandoff(req, events, { nameOf })} sessionId={sessionId} /></div>}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </Card>
    </div>
  );
}
