"use client";
/**
 * Reported messages for the Tier-3 seat (Tal, 2026-12-06): a few user reports reach Tier-3 one at a time
 * during the shift. Each arrival pops up a small card ("Open" or "Later"); the "Reported messages" tab holds
 * the window. The goal is variety in the role, not load, so the shift deals two or three and never two at once.
 * Everything comes from /api/team/sessions/[id]/phish: the reports that have arrived, the checks already run
 * and the decisions; checks and decisions are recorded and graded there.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import { Mail, X } from "lucide-react";
import type { Lookup, PublicPhishReport, StepKey } from "@/lib/team/phish/public";
import { PhishReportWindow, type PhishDecisionInput, type PhishDecisionResult, type PhishReportState } from "./PhishReportWindow";

interface Row { report: PublicPhishReport; arrived_ms: number; checks: { step: StepKey; result: Lookup | null }[]; decision: PhishDecisionResult | null }
interface Data { reports: Row[]; total: number; next_due_in_ms: number | null; open: boolean }

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, headers: { "Content-Type": "application/json" }, cache: "no-store" });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error((j as { error?: string }).error || "Something went wrong. Try again.");
  return j as T;
}

export function T3PhishCenter({ sessionId, meId, show, onOpen, onCount, onError }: {
  sessionId: string; meId: string;
  /** The "Reported messages" tab is open. */
  show: boolean;
  /** Switch to the tab (from the pop-up). */
  onOpen: () => void;
  /** Reports waiting for a decision (the tab badge). */
  onCount: (n: number) => void;
  onError: (msg: string) => void;
}) {
  const url = `/api/team/sessions/${sessionId}/phish`;
  const [data, setData] = useState<Data | null>(null);
  const [popup, setPopup] = useState<PublicPhishReport | null>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const seenKey = `phish-seen-${sessionId}-${meId}`;
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const load = useCallback(async () => {
    try {
      const d = await call<Data>(url);
      setData(d);
      let seen: string[] = [];
      try { seen = JSON.parse(localStorage.getItem(seenKey) ?? "[]"); } catch { /* storage blocked */ }
      const fresh = d.reports.filter(r => !seen.includes(r.report.id) && !r.decision);
      if (fresh.length) {
        setPopup(fresh[fresh.length - 1].report);
        try { localStorage.setItem(seenKey, JSON.stringify([...seen, ...fresh.map(r => r.report.id)])); } catch { /* storage blocked */ }
      }
      return d;
    } catch { return null; }   // a missed poll is retried; not worth a banner
  }, [url, seenKey]);

  // Poll: right after the next report is due, and at least every 30 s (pauses move the due time).
  useEffect(() => {
    let alive = true;
    const tick = async () => {
      const d = await load();
      if (!alive) return;
      const wait = d?.open === false ? null : Math.min(30_000, Math.max(2_000, (d?.next_due_in_ms ?? 30_000) + 1_500));
      if (wait != null) timer.current = setTimeout(tick, wait);
    };
    void tick();
    return () => { alive = false; if (timer.current) clearTimeout(timer.current); };
  }, [load]);

  const waiting = data?.reports.filter(r => !r.decision).length ?? 0;
  useEffect(() => { onCount(waiting); }, [waiting, onCount]);

  const lookup = async (id: string, step: StepKey) => {
    const j = await call<{ result: Lookup | null }>(url, { method: "POST", body: JSON.stringify({ report_id: id, step }) });
    setData(x => x && { ...x, reports: x.reports.map(r => r.report.id === id && !r.checks.some(c => c.step === step) ? { ...r, checks: [...r.checks, { step, result: j.result }] } : r) });
    return j.result;
  };
  const onDecide = async (id: string, d: PhishDecisionInput): Promise<PhishDecisionResult | null> => {
    try {
      const j = await call<{ decision: PhishDecisionResult }>(url, { method: "POST", body: JSON.stringify({ report_id: id, decision: d }) });
      setData(x => x && { ...x, reports: x.reports.map(r => r.report.id === id ? { ...r, decision: j.decision } : r) });
      return j.decision;
    } catch (e) { onError((e as Error).message); return null; }
  };

  const initial: Record<string, PhishReportState> = Object.fromEntries((data?.reports ?? []).map(r => [r.report.id, { checks: r.checks, decision: r.decision }]));
  const reports = (data?.reports ?? []).map(r => r.report).reverse();   // newest first

  return (
    <>
      {popup && (
        <div role="status" aria-live="assertive" className="fixed bottom-20 right-4 z-50 w-[22rem] rounded-xl border border-neon-amber/60 bg-bg-elevated p-4 shadow-2xl shadow-black/50">
          <button type="button" aria-label="Close" onClick={() => setPopup(null)} className="absolute right-2 top-2 text-slate-400 hover:text-white"><X className="h-4 w-4" /></button>
          <p className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-widest text-neon-amber"><Mail className="h-4 w-4" aria-hidden /> New reported message</p>
          <p className="mt-2 text-[12px] text-slate-300"><b className="text-white">{popup.reporter}</b> pressed &quot;Report phishing&quot; on:</p>
          <p className="mt-1 truncate text-sm font-semibold text-white">{popup.message.subject}</p>
          <p className="mt-1 text-[11px] italic text-slate-400">&quot;{popup.reportNote}&quot;</p>
          <div className="mt-3 flex gap-2">
            <button type="button" onClick={() => { setFocusId(popup.id); setPopup(null); onOpen(); }} className="rounded bg-cyber-500 px-3 py-1.5 text-xs font-bold text-black">Open</button>
            <button type="button" onClick={() => setPopup(null)} className="rounded border border-border px-3 py-1.5 text-xs text-slate-300 hover:text-white">Later</button>
          </div>
        </div>
      )}
      {show && (
        <section aria-label="Reported messages" className="space-y-3">
          <p className="rounded-lg border border-border bg-bg-elevated/40 px-3 py-2 text-[11px] text-slate-400">
            Users report suspicious email with &quot;Report phishing&quot;. Read each message as the user saw it, run the checks you need, fill the authentication worksheet, decide what it is with the evidence that proves it, and answer the user. It sits beside your case work: a few arrive during the shift.
          </p>
          {reports.length === 0
            ? <p className="rounded-lg border border-border bg-bg-elevated/40 p-4 text-sm text-slate-400">No reported messages yet. When a user reports one, it pops up here.</p>
            : <PhishReportWindow key={reports.map(r => r.id).join(",")} reports={reports} lookup={lookup} onDecide={onDecide} initial={initial} focusId={focusId} onError={onError} />}
        </section>
      )}
    </>
  );
}
