"use client";
import { useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { FolderOpen, Inbox } from "lucide-react";
import type { CaseKind, T3Severity, T3WaitingItem } from "@/lib/team/t3Cases";
import { imagesOf } from "./teamImages";

/** Severity chip on a waiting hand-off: the list is sorted by it, most severe first. */
const SEV_CHIP: Record<T3Severity, string> = {
  critical: "border-severity-critical/60 bg-severity-critical/15 text-severity-critical",
  high: "border-severity-high/60 bg-severity-high/15 text-severity-high",
  medium: "border-severity-medium/60 bg-severity-medium/15 text-severity-medium",
  low: "border-severity-low/60 bg-severity-low/15 text-severity-low",
};
import type { Ev } from "@/lib/team/types";
import { elevationHandoff, escalationHandoff, type Handoff } from "@/lib/team/handoff";
import { HandoffDetail } from "./HandoffDetail";

/**
 * Tier-3 "Your cases" (Tal, 2026-12-05; redesigned 2026-12-07 after a live exercise: "my cases - where did
 * they come from? who escalated? what did he write? what evidence did he leave? what severity?").
 * One card per case, most severe first: severity, where it came from and who sent it, the sender's own
 * words, the evidence they left (the full hand-off one click away), what is affected, and the next step.
 * Hand-offs still waiting sit above in the same card shape. No filler text.
 */
export interface CaseRow {
  seq: number; label: string; host: string;
  kind: CaseKind; by: string | null; source: string | null; from: string; at: string | null;
  status: string; closed: boolean; closedAt: string | null;
  /** Hosts and accounts in the case register. */
  hosts: { confirmed: number; suspected: number; cleared: number; cannot: number };
  next: string | null;
  /** Severity set in the hand-off (or when the case was opened); null when nobody set one. */
  severity?: T3Severity | null;
  /** The hand-off request this case came from, to show what the sender wrote and left. */
  handoff?: { kind: "tier1" | "tier2"; req: Ev } | null;
  /** The sender's summary, or the case's own one-liner. */
  summary?: string | null;
}

const SEV_RANK: Record<T3Severity, number> = { critical: 4, high: 3, medium: 2, low: 1 };
const sevRank = (s: T3Severity | null | undefined) => (s ? SEV_RANK[s] : 0);
const SevChip = ({ s }: { s: T3Severity | null | undefined }) =>
  s ? <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase tracking-wide ${SEV_CHIP[s]}`} title="Severity set in the hand-off">{s}</span> : null;

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
/** "3 IOCs · 1 log · 2 screenshots": what the sender left, from the hand-off itself. */
export function evidenceLine(h: Handoff): string {
  const imgs = imagesOf(h.images).length;
  const parts = [h.iocs.length ? plural(h.iocs.length, "IOC") : "", h.logs.length ? plural(h.logs.length, "log") : "", imgs ? plural(imgs, "screenshot") : ""].filter(Boolean);
  return parts.length ? parts.join(" · ") : "No evidence attached";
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
  /** The shift's events, to show a hand-off in full. */
  events?: Ev[]; sessionId?: string;
}) {
  // Most severe first, then newest: the order Tal works them in.
  const open = rows.filter(r => !r.closed).sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.seq - a.seq);
  const closed = rows.filter(r => r.closed).sort((a, b) => b.seq - a.seq);
  const [showClosed, setShowClosed] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);
  /** Which hand-off is unfolded: "w<seq>" for a waiting one, "c<seq>" for a case. */
  const [shown, setShown] = useState<string | null>(null);
  const labelOf = (seq: number | null) => rows.find(r => r.seq === seq)?.label.split(" · ")[0] ?? "the open case";
  const toggle = (k: string) => setShown(s => (s === k ? null : k));
  const handoffOf = (kind: "tier1" | "tier2", req: Ev) => (kind === "tier2" ? elevationHandoff(req, events, { nameOf }) : escalationHandoff(req, events, { nameOf }));

  async function take(it: T3WaitingItem) {
    setBusy(it.seq);
    try { await onTake(it); } finally { setBusy(null); }
  }

  const readBtn = (k: string) => (
    <button type="button" aria-expanded={shown === k} onClick={e => { e.stopPropagation(); toggle(k); }} className="text-[11px] text-cyber-300 underline-offset-2 hover:underline">
      {shown === k ? "Hide the hand-off" : "Read the full hand-off"}
    </button>
  );

  const caseCard = (r: CaseRow) => {
    const o = openedBy(r, meId, nameOf);
    const active = r.seq === activeSeq;
    const h = r.handoff ? handoffOf(r.handoff.kind, r.handoff.req) : null;
    const k = `c${r.seq}`;
    const affected = `${r.hosts.confirmed} compromised · ${r.hosts.suspected} suspected · ${r.hosts.cleared} clean${r.hosts.cannot ? ` · ${r.hosts.cannot} can't check` : ""}`;
    return (
      <li key={r.seq} data-case={r.seq}
        className={`rounded-lg border px-3 py-2 text-xs ${r.closed ? "border-border opacity-60" : active ? "border-cyber-400/70 bg-cyber-500/10" : "border-border bg-bg"}`}>
        <div className="flex flex-wrap items-center gap-2">
          <SevChip s={r.severity} />
          <span className="font-mono font-semibold text-white">{r.label}</span>
          <span className="ml-auto">
            {active
              ? <span className="rounded bg-cyber-500/20 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-cyber-200">Active</span>
              : <Button size="sm" variant="outline" onClick={() => onPick(r.seq)}>Open</Button>}
          </span>
        </div>
        <p className="mt-1 flex items-center gap-1.5 text-[11px] text-slate-300"><Tag t={o.tag} /><span>{o.text}{r.at ? ` · ${hhmm(r.at)}` : ""}</span></p>
        {r.summary && <p className="mt-1 line-clamp-2 text-slate-100" title={r.summary}><bdi>{r.summary}</bdi></p>}
        <dl className="mt-1.5 grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[11px]">
          {h && <><dt className="text-slate-500">Evidence</dt><dd className="flex flex-wrap items-center gap-2 text-slate-300"><span>{evidenceLine(h)}</span>{readBtn(k)}</dd></>}
          <dt className="text-slate-500">Affected</dt><dd className="text-slate-300">{affected}</dd>
          <dt className="text-slate-500">{r.closed ? "Closed" : "Stage"}</dt><dd className="text-slate-200">{r.closed ? (r.closedAt ? `at ${hhmm(r.closedAt)}` : r.status) : r.status}</dd>
          {!r.closed && r.next && <><dt className="text-slate-500">Next</dt><dd className="text-slate-200">{r.next}</dd></>}
        </dl>
        {h && shown === k && <div className="mt-2 border-t border-border pt-2"><HandoffDetail handoff={h} sessionId={sessionId} /></div>}
      </li>
    );
  };

  return (
    <div data-tour="t3-cases" role="region" aria-label="Your cases">
      <Card className="border-cyber-500/30">
        <h3 className="flex items-center gap-2 text-sm font-bold text-white"><FolderOpen className="h-4 w-4 text-cyber-300" aria-hidden /> Your cases</h3>
        <p className="mt-0.5 text-[11px] text-slate-400">
          {`${open.length} open · ${closed.length} closed`}{waiting.length ? <> · <span className="font-semibold text-neon-amber">{waiting.length} waiting for you</span></> : null}
        </p>

        {waiting.length > 0 && (
          <div id="t3-waiting" className="mt-2 scroll-mt-24">
            <h4 className="flex items-center gap-1.5 text-xs font-semibold text-white"><Inbox className="h-3.5 w-3.5 text-neon-amber" aria-hidden /> Waiting for you</h4>
            <ul className="mt-1.5 space-y-1.5">
              {waiting.map(it => {
                const mins = it.at ? Math.floor((now - Date.parse(it.at)) / 60_000) : 0;
                const k = `w${it.seq}`;
                const req = shown === k ? events.find(e => e.seq === it.seq) : undefined;
                return (
                  <li key={`${it.kind}-${it.seq}`} data-waiting={it.seq} className="rounded-lg border border-neon-amber/40 bg-bg px-3 py-2 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <SevChip s={it.severity} />
                      <span className="text-slate-200">{it.kind === "tier2" ? "Tier-2 hand-off" : "Tier-1 escalation"} from {nameOf(it.by)}{it.at ? ` · ${hhmm(it.at)}` : ""}</span>
                      {mins >= 5 && <span className="text-neon-amber">Waiting {mins} min</span>}
                      <span className="ml-auto">
                        <Button size="sm" variant="primary" disabled={busy === it.seq} onClick={() => void take(it)}>
                          {it.joins != null ? `Add to ${labelOf(it.joins)}` : "Take the case"}
                        </Button>
                      </span>
                    </div>
                    <p className="mt-1 line-clamp-2 text-slate-100" title={it.text}><bdi>{it.text}</bdi></p>
                    <div className="mt-1 flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                      {it.host && <span>Host <span className="font-mono text-slate-200">{it.host}</span></span>}
                      {events.length > 0 && readBtn(k)}
                    </div>
                    {req && <div className="mt-2 border-t border-border pt-2"><HandoffDetail handoff={handoffOf(it.kind, req)} sessionId={sessionId} /></div>}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {rows.length === 0 ? (
          !waiting.length && <p className="mt-2 text-[11px] text-slate-300">No case yet. Take a hand-off when one arrives, or open one from the live feed.</p>
        ) : (
          <ul className={`space-y-1.5 ${waiting.length ? "mt-3 border-t border-border pt-2" : "mt-2"}`}>
            {open.map(caseCard)}
            {(showClosed || rows.length <= 3) && closed.map(caseCard)}
          </ul>
        )}
        {closed.length > 0 && rows.length > 3 && (
          <button type="button" onClick={() => setShowClosed(v => !v)} className="mt-1 text-[11px] text-cyber-300 underline-offset-2 hover:underline">
            {showClosed ? "Hide closed cases" : `Show ${plural(closed.length, "closed case")}`}
          </button>
        )}
      </Card>
    </div>
  );
}
