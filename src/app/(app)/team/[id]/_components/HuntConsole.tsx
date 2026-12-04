"use client";
import { useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { DetailPanelBody } from "@/app/(app)/dashboard/EventFeed";
import { ThreatIntelDrawer, type ThreatQuery } from "@/components/threat-intel/ThreatIntelDrawer";
import { ArrowUpRight, Check, ShieldAlert, ChevronDown, Search } from "lucide-react";
import type { Ev, ScopeState } from "@/lib/team/types";
import { asStr } from "@/lib/team/format";
import type { ScopeSnapshot } from "@/lib/team/projections";
import { enrichSnapshot } from "./shared";
import { ScopeConsole } from "./ScopeConsole";
import { huntProblems, starterHypotheses } from "@/lib/team/huntQuality";
import { elevationHandoff } from "@/lib/team/handoff";
import { HandoffDetail } from "./HandoffDetail";

// ── T3 threat-hunt console ───────────────────────────────────────────────────
export function HuntConsole({ events, sessionId, consoleName = "EDR", canEdr, scope, scopes, incidents = [], incidentOf, elevations, elevAcked, nameOf, act, onEdr, onPivot, platforms = [], elevationsOnly = false }: {
  /** The room's event log: an elevation shows the whole hand-off, with the Tier-1 escalation behind it. */
  events?: Ev[]; sessionId?: string;
  scope: ScopeState; scopes?: Map<string, ScopeSnapshot>; incidents?: string[]; incidentOf?: Map<string, string>;
  elevations: Ev[]; elevAcked: Set<string>; nameOf: (u: string | null) => string;
  act: (t: string, p: Record<string, unknown>) => Promise<boolean>; onEdr?: (description?: string, host?: string) => void;
  /** Where this session investigates: "EDR" or "XDR". */
  consoleName?: string;
  canEdr?: (host?: string) => boolean;
  onPivot?: (field: "user" | "host" | "ip", value: string) => void;
  /** Platforms the organization runs: tailors the starter hypotheses. */
  platforms?: string[];
  /** Tier-3 inbox (T3 interface spec, stage A): only the hand-offs from Tier-2. The hunt and scope
   *  forms are replaced by the Case tab's sweep and scope register. */
  elevationsOnly?: boolean;
}) {
  // event_id = the elevation this hunt answers (T3 playtest: hunts weren't linked to the
  // hand-off); incident = the optional incident label so findings group per incident.
  const [f, setF] = useState({ hypothesis: "", finding: "", technique: "", conclusion: "confirmed", event_id: "", incident: "" });
  const [busy, setBusy] = useState(false);
  const [busyElev, setBusyElev] = useState<string | null>(null);
  const [openElev, setOpenElev] = useState<number | null>(null);
  const [threatQuery, setThreatQuery] = useState<ThreatQuery | null>(null); // A3: live threat-intel enrichment
  // 2026-10-18 review: one hunt in four exercises, and it was a message to a user.
  const problems = huntProblems(f);
  const starters = starterHypotheses(platforms);
  async function log() {
    if (problems.length) return;
    const { event_id, incident, ...rest } = f;
    setBusy(true); const ok = await act("hunt.logged", { ...rest, event_id: event_id || undefined, incident: incident.trim() || undefined }); setBusy(false);
    if (ok) setF(s => ({ hypothesis: "", finding: "", technique: "", conclusion: "confirmed", event_id: s.event_id, incident: s.incident }));
  }
  if (elevationsOnly && !elevations.length) return null;
  return (
    <div className="space-y-4">
      {/* Routed work handed down from Tier-2 — deep-hunt these specifically */}
      {elevations.length > 0 && (
        <Card className="border-neon-amber/30">
          <h3 className="flex items-center gap-2 text-sm font-bold text-white"><ArrowUpRight className="h-4 w-4 text-neon-amber" /> {elevationsOnly ? `Your inbox: hand-offs from Tier-2 (${elevations.length})` : `Elevations for you (${elevations.length})`}</h3>
          <p className="mt-1 text-[11px] text-slate-400">{elevationsOnly ? "Tier-2 handed these to you. Take one: its host goes into step 1 (Case) as suspected." : "Tier-2 handed these down for a deep hunt."}</p>
          <div className="mt-2 space-y-2">
            {elevations.slice().reverse().map(e => {
              const p = e.payload as { event_id?: string; summary?: string; severity?: string; hostname?: string; entity?: string; snapshot?: Record<string, unknown>; hunt_ask?: string; t2_verdict?: string; t2_findings?: string; t2_recommendation?: string };
              const eid = String(p.event_id); const b = busyElev === e.seq + ""; const snap = enrichSnapshot(p.snapshot); const isOpen = openElev === e.seq;
              const done = elevAcked.has(eid);
              return (
                <div key={e.seq} className="rounded-lg border border-border bg-bg px-3 py-2">
                  {/* The full hand-off at once (owner, 2026-11-08): Tier-2's summary, verdict, what to hunt,
                      findings, recommendation, indicators, the log's key fields, and the Tier-1 escalation behind it. */}
                  <HandoffDetail handoff={elevationHandoff(e, events ?? elevations, { nameOf })} sessionId={sessionId} />
                  {snap && (
                    <button onClick={() => setOpenElev(isOpen ? null : e.seq)} aria-expanded={isOpen} className="mt-1 flex items-center gap-1 text-[11px] text-cyber-300 underline-offset-2 hover:underline">
                      <ChevronDown className={`h-3.5 w-3.5 transition-transform ${isOpen ? "" : "-rotate-90"}`} /> {isOpen ? "Hide the log" : "View the full log (raw event + JSON)"}
                    </button>
                  )}
                  {snap && isOpen && <div className="mt-2 rounded-lg border border-border/60 bg-bg-elevated/40"><DetailPanelBody event={snap} onThreatQuery={setThreatQuery} onPivot={onPivot} /></div>}
                  {!done && <Button variant="outline" size="sm" className="mt-2" disabled={b} onClick={async () => {
                    setBusyElev(e.seq + "");
                    const ok = await act("elevation.acknowledged", { event_id: eid });
                    // Stage B: taking a hand-off puts its host in the scope register as a suspect.
                    const host = p.hostname || asStr((p.snapshot as { hostname?: unknown } | undefined)?.hostname);
                    if (ok && elevationsOnly && host) await act("t3.scope.entity", { entity: host, entity_kind: "host", state: "suspected", reason: "Hand-off from Tier-2" });
                    setBusyElev(null);
                  }}><Check className="mr-1 h-3.5 w-3.5" /> {elevationsOnly ? "Take the case" : "Take the hunt"}</Button>}
                  {done && (elevationsOnly
                    ? <p className="mt-1 text-[11px] text-neon-green">✓ taken: work its host in the Case tab (collect, sweep, confirm or clear)</p>
                    : <p className="mt-1 flex items-center gap-2 text-[11px] text-neon-green">✓ taken: record findings below{f.event_id !== eid && <button onClick={() => setF(s => ({ ...s, event_id: eid, incident: s.incident || incidentOf?.get(eid) || "" }))} className="text-cyber-300 underline-offset-2 hover:underline">link my next finding to this →</button>}</p>)}
                </div>
              );
            })}
          </div>
        </Card>
      )}
      {!elevationsOnly && <>
      <Card>
        <div className="flex items-center justify-between gap-2">
          <h3 className="flex items-center gap-2 text-sm font-bold text-white"><ShieldAlert className="h-4 w-4 text-cyber-300" /> Threat hunt (Tier-3)</h3>
          {onEdr && (canEdr?.() ?? true) && <Button variant="outline" size="sm" onClick={() => onEdr()}><Search className="mr-1 h-3.5 w-3.5" /> Investigate in {consoleName}</Button>}
        </div>
        <p className="mt-1 text-[11px] text-slate-400">Beyond the queue: form a hypothesis, hunt the feed, record what you found. Don&apos;t wait for an elevation: start from one of these.</p>
        <div className="mt-1.5 flex flex-wrap gap-1">
          {starters.map(st => (
            <button key={st.hypothesis} type="button" onClick={() => setF(s => ({ ...s, hypothesis: st.hypothesis, technique: s.technique || st.technique }))}
              className="rounded border border-border bg-bg px-1.5 py-0.5 text-left text-[11px] text-slate-300 hover:border-cyber-500/50 hover:text-white focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyber-400/60"
              title={`${st.technique}: start a hunt from this hypothesis`}>{st.hypothesis}</button>
          ))}
        </div>
        <div className="mt-2 space-y-2">
          {/* Link the finding to the elevation it answers + an optional incident label */}
          <div className="flex gap-1.5">
            <select aria-label="Elevation this finding answers" value={f.event_id} onChange={e => { const v = e.target.value; setF(s => ({ ...s, event_id: v, incident: s.incident || (v && incidentOf?.get(v)) || "" })); }} className="min-w-0 flex-1 rounded-lg border border-border bg-bg px-2 py-1.5 text-xs text-slate-200 focus:outline-none">
              <option value="">answers: own hunt (no elevation)</option>
              {elevations.map(e => { const p = e.payload as { event_id?: string; summary?: string }; return <option key={e.seq} value={String(p.event_id)}>answers: {asStr(p.summary).slice(0, 60) || `elevation #${e.seq}`}</option>; })}
            </select>
            <input aria-label="Incident (optional)" value={f.incident} onChange={e => setF(s => ({ ...s, incident: e.target.value }))} list="hunt-incidents" placeholder="Incident (optional)" className="w-36 rounded-lg border border-border bg-bg px-2 py-1.5 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
            <datalist id="hunt-incidents">{incidents.map(i => <option key={i} value={i} />)}</datalist>
          </div>
          <input aria-label="Hypothesis" value={f.hypothesis} onChange={e => setF(s => ({ ...s, hypothesis: e.target.value }))} placeholder="Hypothesis: name the entities (e.g. 'lateral movement from FIN-WS-07 to DC01 via SMB')" className="w-full rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
          <textarea aria-label="Finding and evidence" value={f.finding} onChange={e => setF(s => ({ ...s, finding: e.target.value }))} placeholder="Finding / evidence: cite the hosts, users, IPs, hashes or techniques you verified it against" rows={2} className="w-full resize-y rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
          <div className="flex gap-1.5">
            <input aria-label="MITRE technique" value={f.technique} onChange={e => setF(s => ({ ...s, technique: e.target.value }))} placeholder="MITRE technique (e.g. T1021.002)" className="flex-1 rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none" />
            <select aria-label="Conclusion" value={f.conclusion} onChange={e => setF(s => ({ ...s, conclusion: e.target.value }))} className="rounded-lg border border-border bg-bg px-2 py-1.5 text-sm text-slate-200 focus:outline-none">
              <option value="confirmed">confirmed</option>
              <option value="refuted">refuted</option>
              <option value="inconclusive">inconclusive</option>
            </select>
          </div>
          <p className="text-[11px] text-slate-500">Scored on substance: a hypothesis that names real entities, a finding that cites the evidence, a valid in-case technique, and a clear conclusion. A disproved (refuted) hypothesis with evidence counts fully. Findings land in the Shared Case for the whole team.</p>
          {problems.length > 0 && (f.hypothesis.trim() || f.finding.trim()) && <p className="text-[11px] text-neon-amber">{problems[0]}</p>}
          <Button variant="primary" size="sm" disabled={busy || problems.length > 0} onClick={log}>Log hunt finding</Button>
        </div>
      </Card>
      {/* G-10: Tier-3 owns the FINAL scope — confirm or amend what Tier-2 proposed */}
      <ScopeConsole scope={scope} scopes={scopes} incidents={incidents} mode="confirm" act={act} />
      </>}
      {/* A3: live threat-intel enrichment when a hash/IP/domain is checked in a log */}
      {threatQuery && <ThreatIntelDrawer key="t3-threat" query={threatQuery} onClose={() => setThreatQuery(null)} />}
    </div>
  );
}
