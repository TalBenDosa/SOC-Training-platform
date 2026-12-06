"use client";
import { pausedSpans } from "@/lib/team/pauses";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { Gavel, Megaphone, Phone, Mail, MessageSquare, User, Clock } from "lucide-react";
import type { Ev } from "@/lib/team/types";
import { asStr } from "@/lib/team/format";
import { useServerNow } from "@/lib/team/clock";
import { requestPhase, LATE_GRACE_S } from "@/lib/team/manager/timing";
import { confirmedAt } from "@/lib/team/manager/state";
import { ChoiceGroup } from "./ChoiceGroup";
import { confirmedCases, reportedIncidents, casesOutsideIncident, INCIDENT_CASE_KIND, type IncidentCase } from "@/lib/team/incidentCases";

/**
 * The SOC Manager's command desk: declare the incident and its severity, and decide the
 * decision cards the director raises from what is really happening in the session
 * (CISO / Legal / the business on one side, the manager's own analysts on the other).
 * Feedback (rank, the best option and why, the effect on the four impact indicators)
 * arrives from the server only after a card is decided or expires.
 */

type Rank = "great" | "good" | "okay" | "weak";
interface Indicators { continuity: number; trust: number; capacity: number; regulatory: number }
interface Feedback {
  inject_id: string; card: string; state: "open" | "answered" | "expired";
  option?: string | null; confidence?: string | null; rank?: Rank | null; best?: string; score?: number;
  notes?: Record<string, string>; delta?: Partial<Indicators>; objective?: string;
}
interface CardBody {
  inject_id: string; card: string; audience: string; pillar: string;
  from?: { name?: string; role?: string }; channel?: string; text?: string;
  options?: { id: string; label: string }[]; deadline_s?: number;
  /** The containment request this card is about (it is decided under Escalations). */
  about?: { target?: string };
}

const DIRECTOR_POLL_MS = 20_000;
export const SEVERITY: { v: number; label: string; hint: string }[] = [
  { v: 1, label: "Sev-1", hint: "critical: data loss, critical asset, ransomware, spreading" },
  { v: 2, label: "Sev-2", hint: "high: confirmed compromise, contained to a few hosts" },
  { v: 3, label: "Sev-3", hint: "medium: suspicious activity, not yet confirmed" },
  { v: 4, label: "Sev-4", hint: "low: minor, no business impact" },
];
const RANK_STYLE: Record<Rank, string> = {
  great: "border-neon-green/50 bg-neon-green/10 text-neon-green",
  good: "border-cyber-500/50 bg-cyber-500/10 text-cyber-200",
  okay: "border-neon-amber/50 bg-neon-amber/10 text-neon-amber",
  weak: "border-severity-critical/50 bg-severity-critical/10 text-severity-critical",
};
const RANK_LABEL: Record<Rank, string> = { great: "Best call", good: "Good call", okay: "Acceptable", weak: "Costly call" };
const IND_LABEL: Record<keyof Indicators, string> = { continuity: "Business continuity", trust: "Stakeholder trust", capacity: "Team capacity", regulatory: "Regulatory exposure" };
const channelIcon = (c?: string) => (c === "call" ? Phone : c === "email" ? Mail : c === "chat" ? MessageSquare : User);
const fmtDelta = (d?: Partial<Indicators>) => Object.entries(d ?? {}).filter(([, v]) => v).map(([k, v]) => `${IND_LABEL[k as keyof Indicators]} ${Number(v) > 0 ? "+" : ""}${v}`).join(" · ");

export function CommandDesk({ sessionId, events, act, running, onOpenEscalations, onReported, nameOf }: { sessionId: string; events: Ev[]; act: (t: string, p: Record<string, unknown>) => Promise<boolean>; running: boolean; onOpenEscalations?: () => void;
  /** The incident was just reported: the page opens the first report to management, about that case. */
  onReported?: (c: IncidentCase | null, severity: number) => void;
  nameOf?: (u: string | null) => string }) {
  const now = useServerNow(1_000);
  const cards = useMemo(() => events.filter(e => e.type === "staff.inject" && asStr((e.payload as { kind?: unknown }).kind) === "decision"), [events]);
  const answered = useMemo(() => new Map(events.filter(e => e.type === "decision.answered").map(e => [asStr((e.payload as { inject_id?: unknown }).inject_id), e])), [events]);
  const declared = events.find(e => e.type === "incident.declared");
  const sevNow = [...events].reverse().find(e => e.type === "incident.declared" || e.type === "incident.severity_changed");
  const severity = sevNow ? Number((sevNow.payload as { severity?: unknown }).severity) : null;

  // ── The director: ask the server whether the session now warrants a card ──
  useEffect(() => {
    if (!running) return;
    let stop = false;
    const tick = () => { if (!stop && document.visibilityState === "visible") void fetch(`/api/team/sessions/${sessionId}/director`, { method: "POST" }).catch(() => {}); };
    const first = setTimeout(tick, 4_000);
    const iv = setInterval(tick, DIRECTOR_POLL_MS);
    return () => { stop = true; clearTimeout(first); clearInterval(iv); };
  }, [sessionId, running]);

  // ── Feedback for decided / expired cards ──
  const [fb, setFb] = useState<{ cards: Feedback[]; indicators: Indicators } | null>(null);
  const decidedCount = cards.filter(c => answered.has(asStr((c.payload as { inject_id?: unknown }).inject_id))).length;
  // Running time: a pause stops the card's clock (QA-TEAM-4).
  const pauses = useMemo(() => pausedSpans(events, now), [events, now]);
  const phaseOf = (e: Ev, p: CardBody) => requestPhase(e.occurred_at ? Date.parse(e.occurred_at) : now, Number(p.deadline_s) || 240, now, pauses);
  const expiredCount = cards.filter(c => { const p = c.payload as unknown as CardBody; return !answered.has(p.inject_id) && phaseOf(c, p) === "closed"; }).length;
  const loadFb = useCallback(async () => {
    try {
      const r = await fetch(`/api/team/sessions/${sessionId}/manager`, { cache: "no-store" });
      if (r.ok) setFb(await r.json());
    } catch { /* next change retries */ }
  }, [sessionId]);
  useEffect(() => { void loadFb(); }, [loadFb, decidedCount, expiredCount, cards.length]);
  const fbOf = (id: string) => fb?.cards.find(c => c.inject_id === id);

  // Open and late cards stay on the desk (with whatever was typed); only a closed one moves down.
  const open = cards.map(c => ({ e: c, p: c.payload as unknown as CardBody })).filter(({ e, p }) => !answered.has(p.inject_id) && phaseOf(e, p) !== "closed");
  const past = cards.map(c => ({ e: c, p: c.payload as unknown as CardBody })).filter(({ p }) => !open.some(o => o.p.inject_id === p.inject_id)).reverse();

  return (
    <div data-command-desk className="scroll-mt-24 space-y-4">
    <Card className="border-neon-purple/40">
      <h3 className="flex items-center gap-2 text-sm font-bold text-white"><Megaphone className="h-4 w-4 text-neon-purple" aria-hidden /> Report an incident to management</h3>
      <div data-tour="desk-incident"><IncidentControl events={events} declared={!!declared} severity={severity} act={act} confirmed={confirmedAt(events) != null} onReported={onReported} nameOf={nameOf} /></div>
    </Card>
    <Card className="border-neon-purple/40">
      <h3 className="flex items-center gap-2 text-sm font-bold text-white"><Gavel className="h-4 w-4 text-neon-purple" aria-hidden /> Decisions waiting for you
        {open.length > 0 && <span className="rounded-full bg-neon-purple/30 px-1.5 font-mono text-[11px] text-white">{open.length}</span>}</h3>
      {fb && cards.length > 0 && <div data-tour="desk-impact"><IndicatorStrip ind={fb.indicators} /></div>}
      <div className="mt-2 space-y-2">
        {open.length === 0 && past.length === 0 && (
          <p className="text-[11px] leading-relaxed text-slate-400">Nothing to decide right now. Requests from the CISO, Legal and the business, and disagreements inside your team, land here when the shift raises them. Each has a deadline.</p>
        )}
        {open.map(({ e, p }) => <OpenCard key={p.inject_id} e={e} p={p} now={now} act={act} onDone={loadFb} onOpenEscalations={onOpenEscalations} />)}
        {past.map(({ p }) => <PastCard key={p.inject_id} p={p} answer={answered.get(p.inject_id)} fb={fbOf(p.inject_id)} />)}
      </div>
    </Card>
    </div>
  );
}

const TIER: Record<string, string> = { t1: "Tier-1", t2: "Tier-2", t3: "Tier-3" };

function IncidentControl({ events, declared, severity, act, confirmed, onReported, nameOf }: {
  events: Ev[]; declared: boolean; severity: number | null; act: (t: string, p: Record<string, unknown>) => Promise<boolean>; confirmed: boolean;
  onReported?: (c: IncidentCase | null, severity: number) => void; nameOf?: (u: string | null) => string;
}) {
  const [sev, setSev] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [changing, setChanging] = useState<string | null>(null);   // the incident whose severity is being changed
  const [apart, setApart] = useState<Record<string, number | null>>({});   // case -> severity picked for a separate incident
  const [joinTo, setJoinTo] = useState<Record<string, string>>({});
  const [picked, setPicked] = useState<string | null>(null);
  const [early, setEarly] = useState(false);
  const [joinWhy, setJoinWhy] = useState<Record<string, string>>({});
  const cases = useMemo(() => confirmedCases(events), [events]);
  const incidents = useMemo(() => reportedIncidents(events), [events]);
  const outside = useMemo(() => casesOutsideIncident(events), [events]);
  const chosen = cases.find(c => c.eid === picked) ?? (cases.length === 1 ? cases[0] : null);
  const who = (c: { by: string | null; byRole: string | null }) => `${nameOf ? nameOf(c.by) : "an analyst"} (${TIER[c.byRole ?? ""] ?? "analyst"})`;
  // 2026-10-18 review: Sev-1 was declared on a Tier-1 escalation Tier-2 had not looked at (a false alarm).
  async function declare() {
    if (sev == null || (!chosen && !early)) return;
    if (!chosen && !confirmed && !confirm("Tier-2 / Tier-3 haven't confirmed any escalation yet (no attack report, elevation or containment request). Report the incident anyway?")) return;
    const c: IncidentCase | null = chosen ? { eid: chosen.eid, host: chosen.host, summary: chosen.summary } : null;
    setBusy(true);
    const ok = await act("incident.declared", { severity: sev, ...(c ? { case: { event_id: c.eid, host: c.host, summary: c.summary.slice(0, 300) } } : {}) });
    setBusy(false);
    if (ok) onReported?.(c, sev);
  }
  /** A case confirmed after the first report, reported as an incident of its own. */
  async function reportApart(c: IncidentCase) {
    const lvl = apart[c.eid];
    if (lvl == null) return;
    setBusy(true);
    const ok = await act("incident.declared", { severity: lvl, case: { event_id: c.eid, host: c.host, summary: c.summary.slice(0, 300) } });
    setBusy(false);
    if (ok) onReported?.(c, lvl);
  }
  async function change() {
    const inc = incidents.find(i => i.id === changing);
    if (!inc || !reason.trim() || sev == null || sev === inc.severity) return;
    setBusy(true); const ok = await act("incident.severity_changed", { severity: sev, reason: reason.trim(), incident: inc.id }); setBusy(false);
    if (ok) { setChanging(null); setReason(""); }
  }
  async function join(c: IncidentCase) {
    const why = (joinWhy[c.eid] ?? "").trim();
    if (!why) return;
    setBusy(true);
    const inc = incidents.find(i => i.id === joinTo[c.eid]) ?? incidents[0];
    const ok = await act("decision.logged", { decision: `Added ${c.host || "a case"} to ${incidents.length > 1 ? `incident ${inc?.number}` : "the reported incident"}: ${c.summary.slice(0, 160)}`, rationale: why.slice(0, 400), kind: INCIDENT_CASE_KIND, incident: inc?.id, event_id: c.eid, host: c.host, summary: c.summary.slice(0, 300) });
    setBusy(false);
    if (ok) setJoinWhy(w => ({ ...w, [c.eid]: "" }));
  }
  const input = "mt-1 w-full rounded border border-border bg-bg-elevated px-2 py-1 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60";
  const pick = <ChoiceGroup legend="Severity" options={SEVERITY.map(s => ({ value: s.v, label: s.label, hint: s.hint }))} value={sev} onChange={setSev} />;
  const sevRows = (
    <fieldset className="space-y-1">
      <legend className="mb-1 text-[11px] font-semibold text-slate-300">How severe is it?</legend>
      {SEVERITY.map(o => (
        <label key={o.v} className={`flex cursor-pointer items-start gap-2 rounded border px-2 py-1.5 text-xs transition ${sev === o.v ? "border-neon-purple/60 bg-neon-purple/10 text-white" : "border-border bg-bg text-slate-300 hover:border-slate-500"}`}>
          <input type="radio" name="incident-severity" value={o.v} checked={sev === o.v} onChange={() => setSev(o.v)} className="mt-0.5" />
          <span><b className="font-mono">{o.label}</b> <span className="text-slate-400">{o.hint}</span></span>
        </label>
      ))}
    </fieldset>
  );
  if (!declared) return (
    <div className="mt-2 space-y-2">
      <p className="text-xs leading-relaxed text-slate-300">No incident reported yet. Report a case once Tier-2 or Tier-3 confirm it is a real attack.</p>
      {cases.length === 0 ? (
        <div className="rounded border border-border bg-bg px-2 py-1.5 text-[11px] text-slate-400">
          <p>Waiting: no case confirmed by Tier-2 / Tier-3 yet. Confirmed cases appear here to choose from.</p>
          {!early && <button type="button" onClick={() => setEarly(true)} className="mt-1 text-cyber-300 underline-offset-2 hover:underline">Report without a confirmed case</button>}
        </div>
      ) : (
        <fieldset className="space-y-1">
          <legend className="mb-1 text-[11px] font-semibold text-slate-300">Which case are you reporting?</legend>
          {cases.map(c => (
            <label key={c.eid} className={`flex cursor-pointer items-start gap-2 rounded border px-2 py-1.5 text-xs transition ${chosen?.eid === c.eid ? "border-neon-purple/60 bg-neon-purple/10 text-white" : "border-border bg-bg text-slate-300 hover:border-slate-500"}`}>
              <input type="radio" name="incident-case" value={c.eid} checked={chosen?.eid === c.eid} onChange={() => setPicked(c.eid)} className="mt-0.5" />
              <span className="min-w-0">
                <span className="block break-words">{c.host && <b className="mr-1 font-mono text-slate-100"><bdi>{c.host}</bdi></b>}<bdi>{c.summary}</bdi></span>
                <span className="block text-[11px] text-slate-400">Confirmed by <bdi>{who(c)}</bdi>: {c.how}</span>
              </span>
            </label>
          ))}
        </fieldset>
      )}
      {(cases.length > 0 || early) && sevRows}
      {(cases.length > 0 || early) && (
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="primary" size="sm" disabled={busy || sev == null || (!chosen && !early)} onClick={declare}><Megaphone className="mr-1 h-3.5 w-3.5" aria-hidden /> Report incident</Button>
          {(sev == null || (!chosen && !early)) && <span className="text-[11px] text-slate-400">{!chosen && !early ? "Choose the case" : "Pick a severity"} to report.</span>}
        </div>
      )}
      <p className="text-[11px] leading-relaxed text-slate-400">Reporting tells management there is an incident. Your first report to them opens, and from then on the CISO, Legal and the business ask you questions under Stakeholders. You can change the severity later.</p>
    </div>
  );
  const sevChip = (n: number | null) => <span className={`rounded px-2 py-0.5 font-mono text-xs font-bold ${n === 1 ? "bg-severity-critical/20 text-severity-critical" : n === 2 ? "bg-severity-high/20 text-severity-high" : "bg-neon-amber/15 text-neon-amber"}`}>Sev-{n ?? severity}</span>;
  return (
    <div className="mt-2 space-y-2">
      {incidents.map(inc => (
        <div key={inc.id} className="rounded-lg border border-border bg-bg px-2.5 py-2">
          <div className="flex flex-wrap items-center gap-2">
            {sevChip(inc.severity)}
            <span className="text-[11px] text-slate-400">{incidents.length > 1 ? `incident ${inc.number}, reported to management` : "incident reported to management"}</span>
            {changing !== inc.id && <button type="button" onClick={() => { setSev(inc.severity ?? 2); setReason(""); setChanging(inc.id); }} className="ml-auto text-[11px] text-cyber-300 underline">Change severity</button>}
          </div>
          {inc.cases.length > 0 ? (
            <ul className="mt-1.5 space-y-1">
              {inc.cases.map(c => (
                <li key={c.eid} className="break-words text-xs text-slate-200">{c.host && <b className="mr-1 font-mono text-slate-100"><bdi>{c.host}</bdi></b>}<bdi>{c.summary}</bdi></li>
              ))}
            </ul>
          ) : <p className="mt-1.5 text-[11px] text-slate-400">Reported without a confirmed case.</p>}
          {changing === inc.id && (
            <div className="mt-2 space-y-1.5">
              {pick}
              <label className="block text-[11px] text-slate-300">Why (what changed in the picture)?
                <input value={reason} maxLength={300} onChange={e => setReason(e.target.value)} placeholder="e.g. exfiltration confirmed from the file server" className={input} />
              </label>
              <div className="flex gap-1.5">
                <Button variant="outline" size="sm" disabled={busy || !reason.trim() || sev == null || sev === inc.severity} onClick={change}>{sev == null ? "Pick a severity" : `Set Sev-${sev}`}</Button>
                <Button variant="ghost" size="sm" onClick={() => setChanging(null)}>Cancel</Button>
              </div>
            </div>
          )}
        </div>
      ))}
      {outside.length > 0 && (
        <div className="space-y-1.5 rounded-lg border border-neon-amber/40 bg-neon-amber/[0.06] px-2.5 py-2">
          <p className="text-[11px] font-semibold text-neon-amber">Confirmed since your report ({outside.length})</p>
          <p className="text-[11px] text-slate-300">Same incident, or a new one? Add it to an incident you reported, with the reason, or report it as a separate incident.</p>
          {outside.map(c => (
            <div key={c.eid} className="space-y-1.5 rounded border border-border bg-bg px-2 py-1.5">
              <div>
                <p className="break-words text-xs text-slate-200">{c.host && <b className="mr-1 font-mono text-slate-100"><bdi>{c.host}</bdi></b>}<bdi>{c.summary}</bdi></p>
                <p className="text-[11px] text-slate-400">Confirmed by <bdi>{who(c)}</bdi>: {c.how}</p>
              </div>
              <div className="rounded border border-border/60 px-2 py-1.5">
                <p className="text-[11px] font-semibold text-slate-300">Same incident</p>
                {incidents.length > 1 && (
                  <label className="mt-1 block text-[11px] text-slate-300">Which incident
                    <select value={joinTo[c.eid] ?? incidents[0].id} onChange={e => setJoinTo(j => ({ ...j, [c.eid]: e.target.value }))} className={input}>
                      {incidents.map(i => <option key={i.id} value={i.id}>Incident {i.number}{i.cases[0]?.host ? `: ${i.cases[0].host}` : ""}</option>)}
                    </select>
                  </label>
                )}
                <label className="mt-1 block text-[11px] text-slate-300">Why it belongs to it
                  <input value={joinWhy[c.eid] ?? ""} maxLength={400} onChange={e => setJoinWhy(w => ({ ...w, [c.eid]: e.target.value }))} placeholder="e.g. same account, minutes after the first host" className={input} />
                </label>
                <Button variant="outline" size="sm" className="mt-1.5" disabled={busy || !(joinWhy[c.eid] ?? "").trim()} onClick={() => join(c)}>{incidents.length > 1 ? "Add to that incident" : "Add to this incident"}</Button>
              </div>
              <div className="rounded border border-border/60 px-2 py-1.5">
                <p className="text-[11px] font-semibold text-slate-300">A separate incident</p>
                <div className="mt-1"><ChoiceGroup legend={`Severity of the new incident for ${c.host || "this case"}`} options={SEVERITY.map(o => ({ value: o.v, label: o.label, hint: o.hint }))} value={apart[c.eid] ?? null} onChange={v => setApart(a => ({ ...a, [c.eid]: v }))} /></div>
                {apart[c.eid] != null && <p className="mt-1 text-[11px] text-slate-400">{SEVERITY.find(o => o.v === apart[c.eid])?.hint}</p>}
                <Button variant="outline" size="sm" className="mt-1.5" disabled={busy || apart[c.eid] == null} onClick={() => reportApart(c)}><Megaphone className="mr-1 h-3.5 w-3.5" aria-hidden /> Report as a new incident</Button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function IndicatorStrip({ ind }: { ind: Indicators }) {
  return (
    <div className="mt-2 grid grid-cols-[repeat(auto-fit,minmax(10.5rem,1fr))] gap-x-3 gap-y-1" aria-label="Impact indicators">
      {(Object.keys(IND_LABEL) as (keyof Indicators)[]).map(k => (
        <div key={k} className="flex items-center justify-between gap-1.5 text-[11px]">
          <span className="min-w-0 truncate text-slate-400">{IND_LABEL[k]}</span>
          <span className="flex gap-0.5" aria-label={`${ind[k]} of 5`}>
            {[0, 1, 2, 3, 4].map(i => <span key={i} className={`h-1.5 w-3 rounded-sm ${i < ind[k] ? (ind[k] <= 1 ? "bg-severity-critical" : ind[k] <= 2 ? "bg-neon-amber" : "bg-neon-green") : "bg-slate-700"}`} />)}
          </span>
        </div>
      ))}
    </div>
  );
}

function OpenCard({ e, p, now, act, onDone, onOpenEscalations }: { e: Ev; p: CardBody; now: number; act: (t: string, p: Record<string, unknown>) => Promise<boolean>; onDone: () => void; onOpenEscalations?: () => void }) {
  const [option, setOption] = useState<string | null>(null);
  // No default: a pre-selected "medium" turned the calibration table into noise.
  const [confidence, setConfidence] = useState<"low" | "medium" | "high" | null>(null);
  const [rationale, setRationale] = useState("");
  const [busy, setBusy] = useState(false);
  const deadline = (e.occurred_at ? Date.parse(e.occurred_at) : now) + (Number(p.deadline_s) || 240) * 1000;
  const late = now > deadline;
  const left = late ? Math.max(0, Math.round((deadline + LATE_GRACE_S * 1000 - now) / 1000)) : Math.max(0, Math.round((deadline - now) / 1000));
  const Icon = channelIcon(p.channel);
  // 2026-10-18 review: decisions were logged with no reason; the review and a regulator ask for one.
  const RATIONALE_MIN = 10;
  const why = rationale.trim();
  async function submit() {
    if (!option || !confidence || why.length < RATIONALE_MIN) return;
    setBusy(true);
    const ok = await act("decision.answered", { inject_id: p.inject_id, option, confidence, rationale: rationale.trim().slice(0, 400) });
    setBusy(false);
    if (ok) onDone();
  }
  return (
    <div className={`rounded-lg border p-2.5 ${late ? "border-neon-amber/60 bg-neon-amber/[0.06]" : "border-neon-purple/50 bg-neon-purple/[0.06]"}`}>
      <div className="flex items-center gap-2 text-[11px]">
        <Icon className="h-3.5 w-3.5 text-neon-purple" aria-hidden />
        <span className="font-semibold text-white"><bdi>{asStr(p.from?.name)}</bdi></span>
        <span className="text-slate-400">{asStr(p.from?.role)} · {p.audience === "internal" ? "your team" : "stakeholder"}</span>
        <span className={`ml-auto flex items-center gap-1 font-mono ${late || left <= 30 ? "text-severity-critical" : "text-neon-amber"}`} aria-live="off"><Clock className="h-3 w-3" aria-hidden />{late && <span className="font-sans font-semibold">Late · </span>}{Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span>
      </div>
      {late && <p className="mt-1 text-[11px] text-neon-amber">The deadline passed. You can still decide in the next {Math.ceil(LATE_GRACE_S / 60)} minutes; it will count as late.</p>}
      <p className="mt-1.5 text-sm leading-relaxed text-slate-100"><bdi>{asStr(p.text)}</bdi></p>
      <fieldset className="mt-2 space-y-1">
        <legend className="sr-only">Your decision</legend>
        {(p.options ?? []).map(o => (
          <label key={o.id} className={`flex cursor-pointer items-start gap-2 rounded border px-2 py-1.5 text-xs transition ${option === o.id ? "border-neon-purple/60 bg-neon-purple/10 text-white" : "border-border bg-bg text-slate-300 hover:border-slate-500"}`}>
            <input type="radio" name={`card-${p.inject_id}`} value={o.id} checked={option === o.id} onChange={() => setOption(o.id)} className="mt-0.5" />
            <span>{o.label}</span>
          </label>
        ))}
      </fieldset>
      {p.about?.target && (
        <p className="mt-2 flex flex-wrap items-center gap-1.5 rounded border border-border bg-bg px-2 py-1 text-[11px] text-slate-300">
          This is about the containment request for <bdi className="font-mono text-slate-100">{p.about.target}</bdi>. Decide here, then approve or deny the request itself.
          {onOpenEscalations && <button type="button" onClick={onOpenEscalations} className="text-cyber-300 underline-offset-2 hover:underline">Open the request</button>}
        </p>
      )}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <span className="text-[11px] text-slate-300">How sure are you?</span>
        <ChoiceGroup legend="How sure are you?" size="xs" tone="cyan" value={confidence} onChange={setConfidence}
          options={[{ value: "low", label: "Low" }, { value: "medium", label: "Medium" }, { value: "high", label: "High" }]} />
      </div>
      <label className="mt-2 block text-[11px] text-slate-300">Why this call? <span className="text-slate-400">(required, goes into your decision log)</span>
        <input value={rationale} maxLength={400} onChange={ev => setRationale(ev.target.value)} placeholder="For example: the scope is not confirmed, so I can't call it contained" className="mt-1 w-full rounded border border-border bg-bg px-2 py-1 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/60" />
      </label>
      <div className="mt-2 flex items-center gap-2">
        <Button variant="primary" size="sm" disabled={busy || !option || !confidence || why.length < RATIONALE_MIN} onClick={submit}>Decide</Button>
        {(!option || !confidence || why.length < RATIONALE_MIN) && <span className="text-xs font-medium text-neon-amber">{!option ? "Choose an option" : !confidence ? "Say how sure you are" : `Write why in a short sentence (${RATIONALE_MIN - why.length} more character${RATIONALE_MIN - why.length === 1 ? "" : "s"})`} to decide.</span>}
      </div>
    </div>
  );
}

function PastCard({ p, answer, fb }: { p: CardBody; answer?: Ev; fb?: Feedback }) {
  const chosen = answer ? asStr((answer.payload as { option?: unknown }).option) : null;
  const label = (id?: string | null) => p.options?.find(o => o.id === id)?.label ?? "";
  const rank = fb?.rank ?? null;
  return (
    <details className="rounded-lg border border-border bg-bg px-2.5 py-1.5 text-xs" open={!!fb && fb.state !== "open" && !!rank && rank !== "great"}>
      <summary className="flex cursor-pointer items-center gap-2">
        <span className="font-semibold text-slate-200"><bdi>{asStr(p.from?.name)}</bdi></span>
        <span className="min-w-0 flex-1 truncate text-slate-400"><bdi>{asStr(p.text)}</bdi></span>
        {!answer ? <span className="rounded border border-severity-critical/40 px-1.5 text-[11px] text-severity-critical">no decision</span>
          : rank ? <span className={`rounded border px-1.5 text-[11px] ${RANK_STYLE[rank]}`}>{RANK_LABEL[rank]}</span>
            : <span className="text-[11px] text-slate-500">decided</span>}
      </summary>
      <div className="mt-1.5 space-y-1 border-t border-border/60 pt-1.5">
        {chosen ? <p className="text-slate-300">You chose: <b className="text-slate-100">{label(chosen)}</b>{fb?.notes?.[chosen] && <span className="text-slate-400"> {fb.notes[chosen]}</span>}</p>
          : <p className="text-severity-critical">No decision was made in time.</p>}
        {fb?.best && fb.best !== chosen && <p className="text-slate-300">Best: <b className="text-neon-green">{label(fb.best)}</b>{fb.notes?.[fb.best] && <span className="text-slate-400"> {fb.notes[fb.best]}</span>}</p>}
        {fb?.objective && <p className="text-[11px] text-slate-500">What this tests: {fb.objective}</p>}
        {fb?.delta && fmtDelta(fb.delta) && <p className="text-[11px] text-slate-400">Impact: {fmtDelta(fb.delta)}</p>}
      </div>
    </details>
  );
}

/** Decision cards still waiting for the manager (open or late), for the "Needs you" cluster. */
export function openDecisionCards(events: Ev[], now: number): number {
  const answered = new Set(events.filter(e => e.type === "decision.answered").map(e => asStr((e.payload as { inject_id?: unknown }).inject_id)));
  return events.filter(e => e.type === "staff.inject" && asStr((e.payload as { kind?: unknown }).kind) === "decision"
    && !answered.has(asStr((e.payload as { inject_id?: unknown }).inject_id))
    && requestPhase(e.occurred_at ? Date.parse(e.occurred_at) : now, Number((e.payload as { deadline_s?: unknown }).deadline_s) || 240, now, pausedSpans(events, now)) !== "closed").length;
}
