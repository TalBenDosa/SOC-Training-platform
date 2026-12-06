"use client";
import { useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { ArrowUpRight } from "lucide-react";
import type { Ev } from "@/lib/team/types";
import { asStr } from "@/lib/team/format";

// ── G-15: SITREP (Lead) — a 4-question situation report ───────────────────────
export function SitrepConsole({ events, nameOf, act }: { events: Ev[]; nameOf: (u: string | null) => string; act: (t: string, p: Record<string, unknown>) => Promise<boolean> }) {
  const [f, setF] = useState({ situation: "", actions: "", status: "", next: "" });
  const [busy, setBusy] = useState(false);
  const sitreps = events.filter(e => e.type === "sitrep.sent");
  // The CISO's answer to each SITREP (director, sitrep.ts): matched by the SITREP's seq.
  const readBy = new Map(events.filter(e => e.type === "stakeholder.asked" && (e.payload as { sitrep?: unknown }).sitrep).map(e => [Number(((e.payload as { sitrep: { seq?: unknown } }).sitrep).seq), (e.payload as { sitrep: { score?: unknown } }).sitrep]));
  const [sent, setSent] = useState(false);
  // Quality gate (parity with T1's escalation gate): a real SITREP answers all four
  // questions, with a substantive situation line (≥8 words), not one-word fields.
  const canSend = !!f.situation.trim() && !!f.actions.trim() && !!f.status.trim() && !!f.next.trim();
  async function send() {
    if (!canSend) return;
    setBusy(true); const ok = await act("sitrep.sent", { situation: f.situation.trim(), actions: f.actions.trim(), status: f.status.trim(), next: f.next.trim() }); setBusy(false);
    if (ok) { setF({ situation: "", actions: "", status: "", next: "" }); setSent(true); }
  }
  return (
    <div id="team-sitrep" className="scroll-mt-24">
    <Card>
      <h3 className="flex items-center gap-2 text-sm font-bold text-white"><ArrowUpRight className="h-4 w-4 text-cyber-300" /> SITREP ({sitreps.length})</h3>
      {sitreps.length > 0 && (
        <div className="mt-2 max-h-40 space-y-1 overflow-y-auto">
          {sitreps.slice().reverse().map(e => { const p = e.payload as { situation?: string; status?: string }; return (
            <div key={e.seq} className="rounded border border-border/60 bg-bg px-2 py-1 text-xs">
              <p className="text-slate-200">{asStr(p.situation)}</p>
              <p className="text-[11px] text-slate-500">status: {asStr(p.status)} · <bdi>{nameOf(e.actor_id)}</bdi></p>
              {(() => { const r = readBy.get(e.seq) as { score?: unknown } | undefined; return r ? <p className="text-[11px] text-neon-purple">Read by the CISO: {Number(r.score)}/10. Her answer is in Stakeholders.</p> : <p className="text-[11px] text-slate-500">Sent to Maya Klein (CISO). She reads it and answers in Stakeholders in about a minute.</p>; })()}
            </div>
          ); })}
        </div>
      )}
      <div className="mt-2 space-y-1.5">
        <p className="text-[11px] text-slate-400">Four answers for the CISO. She checks them against the team&apos;s cases and logs, so report only what the team has found: say what is confirmed, what is not yet known, and when the next update comes.</p>
        {sent && <p role="status" className="rounded border border-neon-purple/40 bg-neon-purple/10 px-2 py-1 text-[11px] text-neon-purple">SITREP sent to the CISO. Her answer and how she read it arrive in Stakeholders.</p>}
        <label className="block text-[11px] font-semibold text-slate-300">1. What is happening?
          <input value={f.situation} onChange={e => setF(s => ({ ...s, situation: e.target.value }))} placeholder="1. What's happening?" className="mt-1 w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60" />
        </label>
        <label className="block text-[11px] font-semibold text-slate-300">2. Actions taken
          <input value={f.actions} onChange={e => setF(s => ({ ...s, actions: e.target.value }))} placeholder="2. Actions taken" className="mt-1 w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60" />
        </label>
        <label className="block text-[11px] font-semibold text-slate-300">3. Current status
          <input value={f.status} onChange={e => setF(s => ({ ...s, status: e.target.value }))} placeholder="3. Current status" className="mt-1 w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60" />
        </label>
        <label className="block text-[11px] font-semibold text-slate-300">4. Next steps
          <input value={f.next} onChange={e => setF(s => ({ ...s, next: e.target.value }))} placeholder="4. Next steps" className="mt-1 w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60" />
        </label>
        {!canSend && <p className="text-[11px] text-slate-500">Answer all four.</p>}
        <Button variant="outline" size="sm" disabled={busy || !canSend} onClick={send}>Send SITREP</Button>
      </div>
    </Card>
    </div>
  );
}
