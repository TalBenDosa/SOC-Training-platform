"use client";
/**
 * Standalone EDR console — investigate a host the way an analyst does on
 * CrowdStrike Falcon / Defender for Endpoint: walk the process ANCESTRY tree,
 * read command lines, look up hashes, then decide (isolate the payload, or
 * resolve as benign). Data is self-contained (src/lib/edr/investigations.ts);
 * "Look up hash" resolves through the same threat-intel logic as the TI drawer
 * (src/lib/edr/iocIntel.ts — real hashDatabase samples first, then the scenario's
 * IOC truth table), so the two surfaces never disagree on one hash. The RTR shell
 * is src/lib/edr/rtr.ts over the host's normal background (hostBaseline.ts).
 */
import { useEffect, useMemo, useRef, useState } from "react";
import { Topbar } from "@/components/nav/Topbar";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import {
  Cpu, ShieldAlert, ShieldCheck, ChevronRight, ChevronDown, FileSearch, Ban, CheckCircle2,
  XCircle, Clock, Network, FileWarning, Fingerprint, MonitorX, Terminal, AlertTriangle,
} from "lucide-react";
import { buildProcessTree, incidentScore, type EdrInvestigation, type EdrProcess } from "@/lib/edr/investigations";
import { hashIntel } from "@/lib/edr/iocIntel";
import { hashScanLine, type IntelReport } from "@/lib/edr/intelReport";
import { CONTAIN_CHOICE, gradeEdrDecision } from "@/lib/edr/grade";
import { runRtrCommand } from "@/lib/edr/rtr";
import { processModules } from "@/lib/edr/modules";
import { sampleFromPath, peInfo, stringsOutput, flossOutput, capaOutput, candidateIocs, classifyIndicator, labLookup, type SampleEvidence, type LabIntel } from "@/lib/edr/staticLab";
import { isLinuxHost } from "@/lib/edr/hostBaseline";
import { isContained, setContained } from "@/lib/edr/containment";
import type { TeamIsolation } from "@/lib/team/useTeamIsolation";
import { NO_APPROVER, NO_APPROVER_HELP, SELF_APPROVER_LINE, isNoApprover, isSelfApprover, waitingForApproval } from "@/lib/team/isolationApproval";
import { alertKey, newAlerts, readAckedAlerts, unacknowledged, writeAckedAlerts } from "@/lib/edr/alerts";
import type { EdrDetection } from "@/lib/edr/investigations";
import { publishShiftToken, requestShiftToken } from "@/lib/dashboard/shiftTokenChannel";
import { edrDecisionFailureMessage } from "@/lib/dashboard/shiftClient";

const SEV_STYLE: Record<string, string> = {
  critical: "border-severity-critical/40 bg-severity-critical/10 text-severity-critical",
  high: "border-severity-high/40 bg-severity-high/10 text-severity-high",
  medium: "border-neon-amber/40 bg-neon-amber/10 text-neon-amber",
  low: "border-cyber-500/40 bg-cyber-500/10 text-cyber-300",
};

/**
 * The EDR console for the whole set of open incidents. With more than one, it
 * opens on an Incidents management page (pick which to investigate); with one it
 * goes straight into that case. `initialCaseId` opens a specific incident directly
 * (the scenario "Investigate in EDR" pivot). `embedded` drops the page chrome
 * (Topbar + page container) so it sits inside a panel/drawer.
 */
export function EdrConsole({ investigations, initialCaseId, embedded = false, teamIsolation = null, liveAlerts = false }: {
  investigations: EdrInvestigation[];
  initialCaseId?: string;
  embedded?: boolean;
  /** Team-SOC session: isolation is the TEAM's state, recorded in the session log and scored. */
  teamIsolation?: TeamIsolation | null;
  /** Live shift: new detections are marked NEW (and counted on the dashboard's EDR button)
   *  until the analyst opens them from the Detections list. */
  liveAlerts?: boolean;
}) {
  const [caseId, setCaseId] = useState<string | null>(
    initialCaseId ?? (investigations.length === 1 ? investigations[0].id : null),
  );
  const [acked, setAcked] = useState<Set<string>>(() => new Set());
  // Detections the analyst already opened (per browser): they lose their NEW mark, and the
  // dashboard's "Investigate in EDR" count drops (it follows EDR_ACK_KEY).
  useEffect(() => { if (liveAlerts) setAcked(readAckedAlerts()); }, [liveAlerts]);
  const pending = useMemo(
    () => (liveAlerts ? unacknowledged(investigations, acked) : []),
    [investigations, acked, liveAlerts],
  );
  const markSeen = (key: string) => setAcked(prev => {
    if (prev.has(key)) return prev;
    const next = new Set(prev); next.add(key);
    writeAckedAlerts(next);
    return next;
  });
  // A tab in the background still says there is something to look at.
  useEffect(() => {
    if (!liveAlerts) return;
    const base = document.title.replace(/^\(\d+\) EDR alert · /, "");
    // One alert per incident (its behaviors are counted inside the console).
    const alerts = newAlerts(investigations, acked).length;
    document.title = alerts ? `(${alerts}) EDR alert · ${base}` : base;
  }, [pending.length, liveAlerts, investigations, acked]);
  // More than one incident and none opened yet (or none at all yet, or the opened one is
  // gone) → the Incidents management page.
  if (caseId === null || investigations.length === 0 || !investigations.some(i => i.id === caseId)) {
    // A solo shift's live EDR lists every host with endpoint telemetry (its fleet), not incidents.
    return <IncidentsList investigations={investigations} onOpen={setCaseId} embedded={embedded} fleet={investigations.some(i => !!i.decide)} />;
  }
  const inv = investigations.find(i => i.id === caseId) ?? investigations[0];
  return (
    <CaseConsole
      newKeys={liveAlerts ? new Set(pending.map(a => a.key)) : null}
      onSeen={markSeen}
      // A live case keeps its id ("live") while its telemetry grows; a NEW incident (another
      // story) gets a fresh console instead of the previous one's selection.
      key={`${inv.id}:${inv.title}`}
      inv={inv}
      embedded={embedded}
      teamIsolation={teamIsolation}
      onBack={investigations.length > 1 ? () => setCaseId(null) : undefined}
    />
  );
}

/**
 * The Incidents management page — one row per open incident, each isolated as its
 * own case (SPEC-edr-scenario-integration §6.1). Score/band/techniques/detection
 * count are derived from the incident's own detections. Clicking one opens its
 * full investigation.
 */
function IncidentsList({ investigations, onOpen, embedded, fleet = false }: {
  investigations: EdrInvestigation[];
  onOpen: (id: string) => void;
  embedded?: boolean;
  /** The hosts reporting in a live shift (newest activity first) rather than a set of incidents. */
  fleet?: boolean;
}) {
  return (
    <div>
      {!embedded && <Topbar title="EDR Console" subtitle={fleet ? "Endpoints: pick a host to investigate" : "Incidents: pick one to investigate"} />}
      <div className={embedded ? "space-y-3" : "container mx-auto max-w-[1000px] px-6 py-6 space-y-3"}>
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-cyber-300" />
          <h2 className="text-sm font-bold text-white">{fleet ? "Endpoints" : "Incidents"}</h2>
          <span className="rounded-full border border-border bg-bg-elevated px-2 py-0.5 text-[10px] text-slate-400">{investigations.length} {fleet ? "reporting" : "open"}</span>
        </div>
        {investigations.length === 0 && (
          // A live shift whose attack has not touched an endpoint yet: like a real console,
          // nothing to show until a host's activity is detected (and reaches the SIEM).
          <div className="rounded-xl border border-dashed border-border bg-bg-elevated/50 px-4 py-8 text-center">
            <p className="text-sm font-semibold text-slate-200">No endpoint detections yet</p>
            <p className="mt-1 text-xs text-slate-400">A host appears here once its activity is detected. Keep watching the SIEM feed; this page updates on its own.</p>
          </div>
        )}
        {investigations.map(inv => {
          const { score, band, techniques } = incidentScore(inv.detections);
          const bandStyle = band === "Critical" ? "text-severity-critical" : band === "High" ? "text-severity-high" : band === "Medium" ? "text-neon-amber" : "text-neon-green";
          return (
            <button key={inv.id} onClick={() => onOpen(inv.id)}
              className="flex w-full items-center gap-4 rounded-xl border border-border bg-bg-elevated px-4 py-3 text-left transition hover:border-cyber-500/40">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-border bg-bg"><Cpu className="h-5 w-5 text-cyber-300" /></span>
              <div className="min-w-0 flex-1">
                <p className="text-sm font-bold text-white">{inv.host.name} <span className="ml-1 font-mono text-[11px] font-normal text-slate-400">{inv.host.ip}</span></p>
                <p className="truncate text-[11px] text-slate-400">{inv.summary}</p>
                {techniques.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {techniques.slice(0, 5).map(t => (
                      <span key={t} className="rounded border border-neon-purple/30 bg-neon-purple/10 px-1.5 py-0.5 font-mono text-[9px] font-bold text-neon-purple">{t}</span>
                    ))}
                  </div>
                )}
              </div>
              <div className="shrink-0 text-center">
                <p className={`font-mono text-xl font-bold leading-none ${bandStyle}`}>{score}</p>
                <p className="text-[9px] uppercase tracking-wider text-slate-500">{band}</p>
              </div>
              <div className="shrink-0 text-center">
                <p className="text-sm font-bold text-white">{inv.detections.length}</p>
                <p className="text-[9px] uppercase tracking-wider text-slate-500">detections</p>
              </div>
              <ChevronRight className="h-4 w-4 shrink-0 text-slate-500" />
            </button>
          );
        })}
      </div>
    </div>
  );
}

function CaseConsole({ inv: caseInv, onBack, embedded = false, teamIsolation = null, newKeys = null, onSeen }: {
  inv: EdrInvestigation; onBack?: () => void; embedded?: boolean; teamIsolation?: TeamIsolation | null;
  /** Live shift: alert keys not opened yet (NEW in the Detections list). */
  newKeys?: Set<string> | null;
  onSeen?: (key: string) => void;
}) {
  // A solo-dashboard live case arrives without its answer (SEC-004): after the decision the server's graded
  // case (verdicts, notes, the payload and its explanation) replaces it for the reveal.
  const [revealed, setRevealed] = useState<EdrInvestigation | null>(null);
  const inv = revealed ?? caseInv;
  const { roots, childrenOf } = useMemo(() => buildProcessTree(inv.processes), [inv]);
  const detByPid = useMemo(() => {
    const m = new Map<number, typeof inv.detections>();
    for (const d of inv.detections) { const l = m.get(d.pid) ?? []; l.push(d); m.set(d.pid, l); }
    return m;
  }, [inv]);

  const [selPid, setSelPid] = useState<number | null>(inv.detections[0]?.pid ?? roots[0]?.pid ?? null);
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set(inv.processes.map(p => p.pid))); // all open
  // Detections list: sorted by threat severity (worst first) or by time (newest first).
  const [detSort, setDetSort] = useState<"time" | "severity">("severity");
  const detRows = useMemo(() => {
    const SEV = ["critical", "high", "medium", "low"];
    const rows = inv.detections.map(d => ({
      d, key: alertKey(inv, d),
      at: inv.timeline.find(t => t.kind === "detection" && t.pid === d.pid)?.at
        ?? inv.processes.find(p => p.pid === d.pid)?.startedAt ?? "-",
      proc: inv.processes.find(p => p.pid === d.pid),
    }));
    const byTime = (a: typeof rows[number], b: typeof rows[number]) => b.at.localeCompare(a.at);
    return rows.sort(detSort === "time" ? byTime : (a, b) => SEV.indexOf(a.d.severity) - SEV.indexOf(b.d.severity) || byTime(a, b));
  }, [inv, detSort]);
  const openDetection = (d: EdrDetection, key: string) => {
    setSelPid(d.pid);
    setExpanded(new Set(inv.processes.map(p => p.pid)));
    onSeen?.(key);
  };
  // Isolation is shared with the SOC Dashboard: containing here marks the host
  // "Contained" there too. Seed from the store so a host isolated on either
  // surface stays isolated on both.
  // In a Team-SOC session the isolation is the TEAM's (0082): it is read from and
  // written to the session log, so teammates see it and the after-action report
  // judges whether isolating this host was right.
  const [localIsolated, setLocalIsolated] = useState(() => !teamIsolation && isContained(inv.host.name));
  const isolated = teamIsolation ? !!teamIsolation.state.get(inv.host.name.toLowerCase())?.isolated : localIsolated;
  const [isoBusy, setIsoBusy] = useState(false);
  const [isoErr, setIsoErr] = useState<string | null>(null);
  const canContain = !teamIsolation || teamIsolation.canContain;
  // Team session (owner, 2026-11-07): isolating needs the senior on shift's approval. The analyst
  // sends a request with a short reason; the server isolates the host when it is approved.
  const isoReq = teamIsolation?.requests?.get(inv.host.name.toLowerCase()) ?? null;
  const isoPending = isoReq?.state === "pending";
  const [askOpen, setAskOpen] = useState(false);
  const [askReason, setAskReason] = useState("");
  const isolate = (next: boolean) => {
    if (teamIsolation) {
      if (!canContain) { setIsoErr("Isolation is the senior analyst's call (Tier-2 / Tier-3). Escalate this host from the feed and tick \"Recommend isolating\" in the escalation."); return; }
      if (isoBusy) return;
      if (next) { if (!isoPending) setAskOpen(true); return; }   // isolate: ask first
      setIsoBusy(true); setIsoErr(null);
      void teamIsolation.set(inv.host.name, false, inv.title).then(err => { setIsoBusy(false); setIsoErr(err); });
      return;
    }
    setLocalIsolated(next); setContained(inv.host.name, next);
    // Isolating the host IS the analyst's call on it (Tal, 2026-11-23): it does not depend on the
    // process selected in the tree. Releasing the host later does not undo the call.
    if (next && !decided && !recorded) decide(CONTAIN_CHOICE);
  };
  const sendIsolationRequest = () => {
    if (!teamIsolation || isoBusy || !askReason.trim()) return;
    setIsoBusy(true); setIsoErr(null);
    void teamIsolation.request(inv.host.name, askReason.trim(), inv.title).then(err => {
      setIsoBusy(false); setIsoErr(err);
      if (!err) { setAskOpen(false); setAskReason(""); }
    });
  };
  const [hashResult, setHashResult] = useState<Record<number, { label: string; bad: boolean }>>({});
  const [decided, setDecided] = useState<null | { correct: boolean; exact: boolean; choice: number }>(null);
  /**
   * CODE-301: a solo shift's live case records the call on the server, once per host, and says nothing about
   * whether it was right: the review comes with the next credited incident report or the end of the training.
   * `choice` is null when the call was made earlier (in another tab or before a reload).
   */
  const [recorded, setRecorded] = useState<null | { choice: number | null }>(() => (caseInv.decide?.decided ? { choice: null } : null));
  // When this case was opened: the time to a verdict on the learner's Progress page.
  const openedAtRef = useRef(Date.now());
  // a11y: the decision buttons unmount when the verdict shows, so move focus to
  // the result heading (otherwise focus drops to <body> and nothing is announced).
  const resultRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => { if (decided || recorded) resultRef.current?.focus(); }, [decided, recorded]);
  const [tab, setTab] = useState<"overview" | "network" | "files" | "registry" | "modules">("overview");
  const [rtr, setRtr] = useState<{ cmd: string; out: string }[]>([]);
  const [rtrIn, setRtrIn] = useState("");
  // Static Analysis Lab: files pulled off the host with `get` land here (the "Sample Locker"),
  // and the analyst triages each on an isolated VM with simulated PE/strings/FLOSS/capa output.
  const [samples, setSamples] = useState<SampleEvidence[]>([]);
  const [activeSample, setActiveSample] = useState<string | null>(null);
  const [labTab, setLabTab] = useState<"file" | "strings" | "floss" | "capa">("file");
  // Threat-intel lookups made from the lab (newest first): anything found can be verified.
  const [labIntel, setLabIntel] = useState<LabIntel[]>([]);
  const [labQuery, setLabQuery] = useState("");
  const [labErr, setLabErr] = useState<string | null>(null);
  // E-06: RTR takes real (simulated) action against host state. A process the EDR
  // already killed/quarantined in this case is gone from the host from the start;
  // `kill` removes a live one; `contain` cuts the network. `ps`/`netstat` are derived
  // from this state so the shell can never contradict a timeline that says the payload
  // was already quarantined. Seed from the case's prevention detections.
  const seedKilled = (i: EdrInvestigation) => {
    const s = new Set<number>();
    for (const d of i.detections)
      if (/kill|quarantine|prevention/i.test(d.technique) || /quarantin|killed|terminated|prevention/i.test(d.name)) s.add(d.pid);
    return s;
  };
  const [killed, setKilled] = useState<Set<number>>(() => seedKilled(inv));
  // Reset the shell + killed state + collected samples when switching to another case.
  useEffect(() => { setRtr([]); setKilled(seedKilled(inv)); setSamples([]); setActiveSample(null); setLabIntel([]); setLabErr(null); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [inv.id]);
  // Browsers often refuse window.close() on a tab they didn't script-open (this
  // one is opened via a normal <a target="_blank">), and the refusal is SILENT.
  // Track it so we can escalate the "switch back manually" instruction instead of
  // leaving the student clicking a dead button.
  const [closeBlocked, setCloseBlocked] = useState(false);

  const sel = inv.processes.find(p => p.pid === selPid) ?? null;
  const toggle = (pid: number) => setExpanded(s => { const n = new Set(s); n.has(pid) ? n.delete(pid) : n.add(pid); return n; });
  // Which detail tabs the selected process shows. Overview/Network/Files/Modules are always
  // there (every process has modules); Registry only when the process wrote to the registry.
  type DetailTab = "overview" | "network" | "files" | "registry" | "modules";
  const detailTabs: DetailTab[] = sel
    ? ["overview", "network", "files", ...(sel.registry?.length ? ["registry" as const] : []), "modules"]
    : ["overview"];
  // Switching to another process resets to Overview, so a tab the new process lacks
  // (e.g. Registry) is never left selected with nothing to show.
  useEffect(() => { setTab("overview"); }, [selPid]);

  // Incident Workbench roll-up — the "full picture" a Falcon incident gives:
  // one score, the ATT&CK techniques seen on this host, and the affected
  // entities, all derived from the detections already on the investigation.
  // #23: derived from THIS investigation's detections (shared with the Incidents list)
  // — the band is never lower than the worst detection, so a case whose detections are
  // Critical and mapped to T1059.001 / T1003.001 reads that way, not "40 · High · none".
  const workbench = useMemo(() => incidentScore(inv.detections), [inv]);
  const bandStyle = workbench.band === "Critical" ? "text-severity-critical" : workbench.band === "High" ? "text-severity-high" : workbench.band === "Medium" ? "text-neon-amber" : "text-neon-green";

  // RTR-lite: a simulated Real Time Response shell (src/lib/edr/rtr.ts) answering from
  // the case's data over the host's normal background, with live kill/contain state.
  function runRtr(raw: string) {
    const res = runRtrCommand(raw, { inv, killed, isolated });
    if (!res) return;
    if (res.clear) { setRtr([]); return; }
    let out = res.out;
    if (res.kill != null) {
      setKilled(s => { const n = new Set(s); n.add(res.kill!); return n; });
      const proc = inv.processes.find(p => p.pid === res.kill);
      void teamIsolation?.recordRtr?.({ host: inv.host.name, action: "kill", pid: res.kill, name: proc?.name });
    } else if (/^\s*get\s+\S/i.test(raw)) {
      const path = raw.trim().replace(/^get\s+/i, "");
      void teamIsolation?.recordRtr?.({ host: inv.host.name, action: "get", path: path.slice(0, 260) });
      // A PE pulled off the host opens in the Static Analysis Lab below (the "Sample Locker").
      const sref = sampleFromPath(inv, path);
      if (sref?.isPe) {
        setSamples(prev => {
          if (prev.some(e => e.sample.path.toLowerCase() === sref.path.toLowerCase())) { setActiveSample(prev.find(e => e.sample.path.toLowerCase() === sref.path.toLowerCase())!.id); return prev; }
          const id = `SMP-${String(prev.length + 1).padStart(3, "0")}`;
          setActiveSample(id);
          setLabTab("file");
          return [...prev, { id, collectedAt: new Date().toLocaleTimeString("en-GB", { hour12: false }), host: inv.host.name, sample: sref }];
        });
        out = `${res.out}\n  -> Collected to the Sample Locker. Triage it in the Static Analysis Lab below.`;
      }
    }
    if (res.contain) isolate(true);
    setRtr(r => [...r, { cmd: raw.trim(), out }]);
  }

  function decide(choice: number /* pid, -1 benign, -2 contain the host */) {
    if (caseInv.decide) { void decideOnServer(choice, caseInv.decide); return; }
    // The verdict rule lives in lib/edr/grade (shared with the server, which re-grades
    // before storing the result on the learner's Progress page).
    const { correct, exact } = gradeEdrDecision(inv, choice);
    setDecided({ correct, exact, choice });
    afterDecision(choice);
  }

  /**
   * Stage B2: the live dashboard case is graded by the shift's server, which returns the revealed case. A guest's
   * token is asked of the dashboard tab (CODE-013: it is never stored). CODE-012: a decision the server did not
   * grade says why instead of leaving a dead button.
   */
  const [decideErr, setDecideErr] = useState<string | null>(null);
  /** CODE-104: a live case's hash lookup goes through the shift's intel route (the drawer's own answer). */
  async function lookUpHashOnServer(pid: number, sha: string, d: NonNullable<EdrInvestigation["decide"]>) {
    const fail = () => setHashResult(m => ({ ...m, [pid]: { label: "Lookup failed. Try again.", bad: false } }));
    try {
      let token: string | null = null;
      if (d.shift === "guest") { token = await requestShiftToken({ training: d.training }); if (!token) { fail(); return; } }
      const res = await fetch(`/api/dashboard/shift/${encodeURIComponent(d.shift)}/intel`, {
        method: "POST", headers: { "Content-Type": "application/json", ...(token ? { "x-shift-token": token } : {}) },
        body: JSON.stringify({ type: "hash", value: sha, elapsed: d.elapsed, ...(d.clock ? { clock: d.clock } : {}) }),
      });
      if (!res.ok) { fail(); return; }
      const r = (await res.json() as { report: IntelReport | null }).report;
      setHashResult(m => ({ ...m, [pid]: r ? { label: hashScanLine(r), bad: (r.reputation?.malicious ?? 0) >= 3 } : { label: "No record for this hash.", bad: false } }));
    } catch { fail(); }
  }
  async function decideOnServer(choice: number, d: NonNullable<EdrInvestigation["decide"]>) {
    setDecideErr(null);
    try {
      let token: string | null = null;
      if (d.shift === "guest") {
        token = await requestShiftToken({ training: d.training });
        if (!token) { setDecideErr(edrDecisionFailureMessage(-1)); return; }
      }
      const res = await fetch(`/api/dashboard/shift/${encodeURIComponent(d.shift)}/edr`, {
        method: "POST", headers: { "Content-Type": "application/json", ...(token ? { "x-shift-token": token } : {}) },
        body: JSON.stringify({ choice, elapsed: d.elapsed, ...(d.clock ? { clock: d.clock } : {}), ...(d.host ? { host: d.host } : {}), ...(d.tz ? { tz: d.tz } : {}) }),
      });
      if (res.status === 409) { setRecorded({ choice: null }); return; }
      if (!res.ok) { setDecideErr(edrDecisionFailureMessage(res.status)); return; }
      const r = await res.json() as { recorded?: boolean; token?: string };
      // A guest's calls ride in its token: hand the new one to the dashboard tab that holds the training.
      if (r.token && d.training) publishShiftToken(d.training, r.token);
      setRecorded({ choice });
      afterDecision(choice);
    } catch { setDecideErr(edrDecisionFailureMessage(0)); }
  }

  function afterDecision(choice: number) {
    // Standalone practice cases go to the learner's own record (0101). Team sessions are
    // judged by the after-action report; a scenario's embedded console by its own grader.
    if (!embedded && !teamIsolation) {
      void fetch("/api/me/edr-results", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ caseId: inv.id, choice, durationMs: Date.now() - openedAtRef.current }),
      }).catch(() => { /* best effort: the result on screen is unaffected */ });
    }
    // Flag that the student investigated on the endpoint, so the Dashboard can
    // remind them to actually FILE the incident report — investigating without
    // writing it up is the classic half-finished ticket. localStorage so the
    // write fires a `storage` event in the Dashboard tab.
    try {
      localStorage.setItem("soc_edr_investigated", "1");
      window.dispatchEvent(new CustomEvent("soc:edr-investigated"));
    } catch { /* ignore */ }
  }

  return (
    <div>
      {!embedded && <Topbar title="EDR Console" subtitle="Investigate the endpoint: walk the tree, decide" />}
      <div className={embedded ? "space-y-4" : "container mx-auto max-w-[1200px] px-6 py-6 space-y-4"}>
        {/* back-to-incidents (when more than one) + host header */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            {onBack && (
              <button onClick={onBack}
                className="inline-flex items-center gap-1 rounded-lg border border-border bg-bg-elevated px-3 py-1.5 text-xs font-medium text-slate-300 transition hover:text-white">
                <ChevronRight className="h-3.5 w-3.5 rotate-180" /> Incidents
              </button>
            )}
            <span className="rounded-lg border border-cyber-500/40 bg-cyber-500/10 px-3 py-1.5 text-xs font-medium text-cyber-200">
              {inv.host.name}
            </span>
          </div>
          <div className="flex max-w-sm flex-col items-end gap-1">
            {teamIsolation && isoPending && !isolated ? (
              <Button variant="outline" size="sm" disabled title="The senior on shift answers the request">
                <MonitorX className="mr-1.5 h-4 w-4" /> {waitingForApproval(teamIsolation.approverFor(isoReq?.requestedBy ?? null)).replace(/\.$/, "")}
              </Button>
            ) : (
              <Button variant={isolated ? "outline" : "primary"} size="sm" disabled={isoBusy || !canContain || askOpen} onClick={() => isolate(!isolated)}
                title={canContain ? undefined : "Tier-1 investigates; Tier-2 / Tier-3 decide on isolation"}>
                <MonitorX className="mr-1.5 h-4 w-4" /> {isoBusy ? "Saving…" : isolated ? "Host isolated ✓ (release)" : teamIsolation ? "Request isolation" : "Isolate host"}
              </Button>
            )}
            {teamIsolation && askOpen && !isolated && (
              <div className="w-80 max-w-full rounded-lg border border-neon-amber/40 bg-bg-elevated p-2.5 text-left">
                <label htmlFor="edr-iso-reason" className="text-[11px] font-semibold text-slate-200">Why isolate <bdi className="font-mono">{inv.host.name}</bdi>?</label>
                <p className="mt-0.5 text-[11px] text-slate-400">{(() => { const who = teamIsolation.approverFor(teamIsolation.meId); return isSelfApprover(who) ? SELF_APPROVER_LINE : isNoApprover(who) ? `${NO_APPROVER}. ${NO_APPROVER_HELP}` : `${who} approves or denies. The host is isolated when they approve.`; })()}</p>
                <textarea id="edr-iso-reason" value={askReason} onChange={e => setAskReason(e.target.value)} rows={2} maxLength={500} dir="auto" autoFocus
                  placeholder="The evidence, in one line (for example: reverse shell to 104.248.93.41:4444 from node.exe)"
                  className="mt-1.5 w-full resize-y rounded border border-border bg-bg px-2 py-1 text-xs text-slate-200 placeholder:text-slate-500 focus:border-cyber-500/50 focus:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/50" />
                <div className="mt-1.5 flex justify-end gap-1.5">
                  <Button variant="outline" size="sm" onClick={() => { setAskOpen(false); setIsoErr(null); }}>Cancel</Button>
                  <Button variant="primary" size="sm" disabled={isoBusy || !askReason.trim()} onClick={sendIsolationRequest}>{isoBusy ? "Sending…" : "Send request"}</Button>
                </div>
              </div>
            )}
            {teamIsolation && isoReq && !isoPending && !askOpen && (
              <span role="status" className={`max-w-xs text-right text-[11px] ${isoReq.state === "approved" ? "text-neon-green" : "text-neon-amber"}`}>
                {isoReq.state === "approved"
                  ? <>Isolation approved by <bdi>{teamIsolation.nameOf(isoReq.answeredBy)}</bdi>.</>
                  : <>Isolation denied by <bdi>{teamIsolation.nameOf(isoReq.answeredBy)}</bdi>{isoReq.denyReason ? <>: <bdi>{isoReq.denyReason}</bdi></> : "."}</>}
              </span>
            )}
            {teamIsolation && isoPending && !isolated && <span className="max-w-xs text-right text-[11px] text-slate-400">Your reason: <bdi>{isoReq?.reason}</bdi></span>}
            {teamIsolation && !isoErr && !askOpen && !isoReq && <span className="text-[11px] text-slate-400">{canContain ? "Isolation needs the approval of the senior on shift. Recorded for the after-action report." : "Tier-1: investigate here, then escalate and recommend isolation. The senior analyst (Tier-2 / Tier-3) decides."}</span>}
            {isoErr && <span role="alert" className="max-w-xs text-right text-[11px] text-neon-amber">{isoErr}</span>}
          </div>
        </div>

        <Card className="border-cyber-500/20">
          {/* Incident title — the description of the event under investigation, so the
              analyst always sees WHAT they're investigating at the top of the console. */}
          {inv.title && <p className="mb-3 flex items-start gap-2 border-b border-border/50 pb-3 text-sm font-semibold text-cyber-200"><FileSearch className="mt-0.5 h-4 w-4 shrink-0 text-cyber-400" />{inv.title}</p>}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-border bg-bg"><Cpu className="h-5 w-5 text-cyber-300" /></span>
              <div>
                <p className="text-sm font-bold text-white">{inv.host.name} <span className="ml-1 font-mono text-[11px] font-normal text-slate-400">{inv.host.ip}</span></p>
                <p className="text-[11px] text-slate-400">{inv.host.os} · signed-in: <span className="font-mono">{inv.host.user}</span></p>
              </div>
            </div>
            <span className={`rounded-full border px-2.5 py-1 text-[10px] font-bold uppercase tracking-wider ${isolated ? "border-neon-amber/40 bg-neon-amber/10 text-neon-amber" : "border-neon-green/30 bg-neon-green/10 text-neon-green"}`}>
              {isolated ? "Contained: network isolated" : "Online"}
            </span>
          </div>
          <p className="mt-3 text-[13px] text-slate-300">{inv.summary}</p>
        </Card>

        {/* Incident Workbench — one incident, scored, with the ATT&CK picture */}
        <Card className="border-border">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
            <div className="flex items-center gap-3">
              <div className="text-center">
                <p className={`font-mono text-2xl font-bold leading-none ${bandStyle}`}>{workbench.score}</p>
                <p className="text-[9px] uppercase tracking-wider text-slate-500">score</p>
              </div>
              <div>
                <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Incident severity</p>
                <p className={`text-sm font-bold ${bandStyle}`}>{workbench.band}</p>
              </div>
            </div>
            <div className="h-8 w-px bg-border" />
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Behaviors</p>
              <p className="text-sm font-bold text-white">{inv.detections.length}</p>
            </div>
            <div>
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">Affected</p>
              <p className="text-sm font-mono text-slate-200">{inv.host.name} · {inv.host.user}</p>
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-[10px] font-semibold uppercase tracking-[0.16em] text-slate-500">ATT&amp;CK techniques</p>
              <div className="mt-1 flex flex-wrap gap-1">
                {workbench.techniques.length ? workbench.techniques.map(t => (
                  <span key={t} className="rounded border border-neon-purple/30 bg-neon-purple/10 px-1.5 py-0.5 font-mono text-[10px] font-bold text-neon-purple">{t}</span>
                )) : <span className="text-[11px] text-slate-500">none</span>}
              </div>
            </div>
          </div>
        </Card>

        {/* The detection's behaviors: every IOA the sensor raised on this host, sortable by threat severity
            or by time; opening one selects its process in the tree (and clears NEW). */}
        {detRows.length > 0 && (
          <Card className="p-0">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
              <h2 id="edr-detections-heading" className="flex items-center gap-2 text-sm font-bold text-white">
                <ShieldAlert className="h-4 w-4 text-severity-critical" /> Detection behaviors
                <span className="rounded-full border border-border bg-bg px-2 py-0.5 text-[10px] font-medium text-slate-400">{detRows.length}</span>
                {newKeys && detRows.some(r => newKeys.has(r.key)) && (
                  <span className="rounded-full bg-severity-critical px-2 py-0.5 text-[10px] font-bold text-white">{detRows.filter(r => newKeys.has(r.key)).length} new</span>
                )}
              </h2>
              <div role="group" aria-label="Sort detections" className="flex overflow-hidden rounded-md border border-border text-[11px] font-semibold">
                {(["severity", "time"] as const).map(k => (
                  <button key={k} type="button" aria-pressed={detSort === k} onClick={() => setDetSort(k)}
                    className={`px-2.5 py-1 ${detSort === k ? "bg-cyber-500/15 text-cyber-200" : "text-slate-400 hover:text-white"}`}>
                    {k === "severity" ? "By severity" : "By time"}
                  </button>
                ))}
              </div>
              <p className="w-full text-[11px] text-slate-400">
                One detection for this attack on <bdi className="font-mono">{inv.host.name}</bdi>: each row is a behavior, a step of the
                process tree that tripped an indicator of attack (IOA). The sensor adds them as the chain runs.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table aria-labelledby="edr-detections-heading" className="w-full text-left text-xs">
                <thead className="text-[10px] uppercase tracking-wider text-slate-500">
                  <tr>
                    <th className="px-4 py-2 font-semibold">Time</th>
                    <th className="px-2 py-2 font-semibold">Severity</th>
                    <th className="px-2 py-2 font-semibold">Detection</th>
                    <th className="px-2 py-2 font-semibold">Technique</th>
                    <th className="px-4 py-2 font-semibold">Process</th>
                  </tr>
                </thead>
                <tbody>
                  {detRows.map(({ d, key, at, proc }) => {
                    const isNew = !!newKeys?.has(key);
                    return (
                      <tr key={key} onClick={() => openDetection(d, key)}
                        className={`cursor-pointer border-t border-border/50 transition hover:bg-bg-hover ${isNew ? "bg-severity-critical/5" : selPid === d.pid ? "bg-cyber-500/5" : ""}`}>
                        <td className="whitespace-nowrap px-4 py-2 font-mono text-slate-300">{at}</td>
                        <td className="px-2 py-2"><span className={`rounded border px-1.5 py-0.5 text-[10px] font-bold uppercase ${SEV_STYLE[d.severity] ?? SEV_STYLE.high}`}>{d.severity}</span></td>
                        <td className="px-2 py-2">
                          <button type="button" onClick={e => { e.stopPropagation(); openDetection(d, key); }} className="text-left font-semibold text-white hover:underline">
                            {d.name}
                          </button>
                          {isNew && <span className="ml-2 rounded bg-severity-critical px-1.5 py-0.5 text-[9px] font-bold uppercase text-white">New</span>}
                        </td>
                        <td className="px-2 py-2 font-mono text-[11px] text-neon-purple">{/^T\d{4}/.test(d.technique) ? d.technique : "-"}</td>
                        <td className="whitespace-nowrap px-4 py-2 font-mono text-[11px] text-slate-300">{proc ? `${proc.name} (${proc.pid})` : d.pid}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </Card>
        )}

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[1.15fr_1fr]">
          {/* process tree */}
          <Card className="p-0">
            <h2 id="edr-process-tree-heading" className="border-b border-border px-4 py-3 text-sm font-bold text-white">Process tree</h2>
            <ul aria-labelledby="edr-process-tree-heading" className="max-h-[460px] overflow-auto p-2 font-mono text-[12px]">
              {roots.map(r => (
                <TreeNode key={r.pid} p={r} depth={0} childrenOf={childrenOf} expanded={expanded} toggle={toggle}
                  selPid={selPid} setSel={setSelPid} detByPid={detByPid} reveal={decided !== null} />
              ))}
            </ul>
          </Card>

          {/* detail + timeline */}
          <div className="space-y-4">
            {sel && (
              <Card className="p-0">
                <div className="flex items-center justify-between border-b border-border px-4 py-3">
                  <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Terminal className="h-4 w-4 text-cyber-300" /> {sel.name} <span className="font-mono text-[11px] font-normal text-slate-400">pid {sel.pid}</span></h2>
                  {!sel.signed && <span className="rounded border border-severity-high/40 bg-severity-high/10 px-2 py-0.5 text-[10px] font-bold text-severity-high">UNSIGNED</span>}
                </div>
                {/* tabs: Overview / Network / Files (Falcon execution-details style) */}
                <div role="tablist" aria-label="Process details" className="flex gap-1 border-b border-border px-3 pt-2 text-[11px]"
                  onKeyDown={e => {
                    // WAI-ARIA tabs: Left/Right (and Home/End) move between tabs.
                    const order = detailTabs;
                    const i = order.indexOf(tab);
                    let next: number | null = null;
                    if (e.key === "ArrowRight") next = (i + 1) % order.length;
                    else if (e.key === "ArrowLeft") next = (i - 1 + order.length) % order.length;
                    else if (e.key === "Home") next = 0;
                    else if (e.key === "End") next = order.length - 1;
                    if (next === null) return;
                    e.preventDefault();
                    setTab(order[next]);
                    document.getElementById(`edr-tab-${order[next]}`)?.focus();
                  }}>
                  {detailTabs.map(t => (
                    <button key={t} type="button" role="tab" id={`edr-tab-${t}`} aria-selected={tab === t} aria-controls="edr-tabpanel"
                      tabIndex={tab === t ? 0 : -1} onClick={() => setTab(t)}
                      className={`rounded-t px-2.5 py-1.5 font-medium capitalize transition ${tab === t ? "bg-bg text-cyber-300" : "text-slate-400 hover:text-white"}`}>
                      {t}{t === "network" && sel.network?.length ? ` (${sel.network.length})` : ""}{t === "files" && sel.files?.length ? ` (${sel.files.length})` : ""}{t === "registry" && sel.registry?.length ? ` (${sel.registry.length})` : ""}
                    </button>
                  ))}
                </div>

                <div role="tabpanel" id="edr-tabpanel" aria-labelledby={`edr-tab-${tab}`} tabIndex={0}>
                {tab === "overview" && (
                  <div className="space-y-2 px-4 py-3 text-[12px]">
                    <Field label="Command line"><code className="break-all text-slate-200">{sel.cmdline}</code></Field>
                    <Field label="Image path"><code className="break-all text-slate-400">{sel.path}</code></Field>
                    {sel.originalFileName && (
                      <Field label="Original name"><code className="break-all text-slate-300">{sel.originalFileName}</code> <span className="text-[10px] text-slate-500">(PE OriginalFileName)</span></Field>
                    )}
                    <Field label="User"><span className="font-mono text-slate-300">{sel.user}</span></Field>
                    <Field label="Started"><span className="font-mono text-slate-300">{sel.startedAt}</span>{sel.startedAt === "-" && sel.firstSeenAt && <span className="ml-2 text-[10px] text-slate-500">(started before the telemetry window; first seen {sel.firstSeenAt})</span>}</Field>
                    <Field label="Signed"><span className={sel.signed ? "text-neon-green" : "text-severity-high"}>{sel.signed ? "Yes" : "No, not signed"}</span></Field>
                    {sel.sha256 && (
                      <div className="pt-1">
                        <div className="flex items-center gap-2">
                          <Fingerprint className="h-3.5 w-3.5 text-slate-500" />
                          <code className="break-all text-[11px] text-slate-400">{sel.sha256}</code>
                        </div>
                        <div className="mt-2 flex items-center gap-2">
                          <Button variant="outline" size="sm" onClick={() => {
                            const pid = sel.pid, sha = sel.sha256!;
                            // CODE-104: the live dashboard case asks the shift's intel route, the same report the
                            // drawer shows; elsewhere the case's own truth table answers. Counts, never a verdict word.
                            if (caseInv.decide) { void lookUpHashOnServer(pid, sha, caseInv.decide); return; }
                            const flagged = sel.verdict === "malicious" || sel.verdict === "suspicious" || !!detByPid.get(sel.pid)?.length;
                            const h = hashIntel(sha, { truth: inv.iocTruth, process: { signed: sel.signed, flagged } });
                            const r = { reputation: h.reputation, file: { signer: h.signer, prevalence: h.prevalence } };
                            setHashResult(m => ({ ...m, [pid]: { label: hashScanLine(r), bad: h.reputation.malicious >= 3 } }));
                          }}><FileSearch className="mr-1.5 h-3.5 w-3.5" /> Look up hash</Button>
                          <span role="status">
                            {hashResult[sel.pid] && (
                              <span className={`text-[12px] font-bold ${hashResult[sel.pid].bad ? "text-severity-critical" : "text-slate-400"}`}>
                                {hashResult[sel.pid].label}
                              </span>
                            )}
                          </span>
                        </div>
                      </div>
                    )}
                    {(() => { const ioa = detByPid.get(sel.pid)?.[0] as { ioa?: string } | undefined; return ioa?.ioa ? (
                      <p className="mt-2 rounded-lg border border-severity-high/25 bg-severity-high/5 px-3 py-2 text-[12px] text-slate-300"><span className="font-bold text-severity-high">IOA</span> · {ioa.ioa}</p>
                    ) : null; })()}
                    {decided && sel.note && (
                      <p className="mt-1 rounded-lg border border-border bg-bg px-3 py-2 text-[12px] text-slate-300"><span className="text-slate-500">why:</span> {sel.note}</p>
                    )}
                  </div>
                )}

                {tab === "network" && (
                  <div className="px-4 py-3 text-[12px]">
                    {sel.network?.length ? (
                      <table className="w-full text-left"><tbody className="divide-y divide-border/50">
                        {/* Time-ordered so a browser's requests read as a chain —
                            the entry site, its 3xx redirect hops (amber), and the
                            final fetch that pulled the payload. */}
                        {[...sel.network].sort((a, b) => a.ts.localeCompare(b.ts)).map((c, i) => (
                          <tr key={i}>
                            <td className="py-1.5 pr-2 font-mono text-slate-500">{c.ts}</td>
                            <td className="py-1.5 pr-2 font-mono">
                              <span className={c.direction === "inbound" ? "text-neon-amber" : "text-slate-500"} title={c.direction}>{c.direction === "inbound" ? "◄ in" : "out ►"}</span>
                            </td>
                            <td className="py-1.5 pr-2 font-mono">
                              <span className="text-slate-400">{(c.proto ?? "tcp").toUpperCase()}</span>
                              {c.application && <span className="text-cyber-300">/{c.application}</span>}
                              {c.method && <span className="text-slate-400"> {c.method}</span>}
                              {c.status != null && (
                                <span className={c.status >= 300 && c.status < 400 ? "text-neon-amber" : "text-slate-500"}> {c.status}</span>
                              )}
                            </td>
                            <td className="py-1.5 pr-2 font-mono text-slate-200">{c.remote_ip}:{c.remote_port}</td>
                            <td className="py-1.5 font-mono text-cyber-300 break-all">{c.domain ?? c.url ?? ""}</td>
                          </tr>
                        ))}
                      </tbody></table>
                    ) : <p className="text-slate-500">No network activity recorded for this process.</p>}
                  </div>
                )}

                {tab === "files" && (
                  <div className="px-4 py-3 text-[12px]">
                    {sel.files?.length ? (
                      <div className="space-y-1.5">
                        {sel.files.map((f, i) => (
                          <div key={i} className="flex items-start gap-2">
                            <span className="font-mono text-slate-500">{f.ts}</span>
                            <span className={`rounded px-1 text-[10px] font-bold uppercase ${f.action === "write" ? "bg-neon-amber/15 text-neon-amber" : "bg-slate-700 text-slate-300"}`}>{f.action}</span>
                            <code className="break-all text-slate-300">{f.path}</code>
                          </div>
                        ))}
                      </div>
                    ) : <p className="text-slate-500">No file activity recorded for this process.</p>}
                  </div>
                )}

                {tab === "registry" && (
                  <div className="px-4 py-3 text-[12px]">
                    {sel.registry?.length ? (
                      <div className="space-y-2">
                        {sel.registry.map((r, i) => (
                          <div key={i} className="rounded border border-border/60 bg-bg/40 px-2.5 py-2">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-slate-500">{r.ts}</span>
                              <span className="rounded bg-neon-amber/15 px-1 text-[10px] font-bold uppercase text-neon-amber">{r.action}</span>
                            </div>
                            <code className="mt-1 block break-all text-slate-200">{r.path}</code>
                            {r.details != null && <div className="mt-0.5 text-slate-400">= <code className="break-all text-slate-300">{r.details}</code></div>}
                            {r.previous != null && <div className="text-[11px] text-slate-500">was: <code className="break-all">{r.previous}</code></div>}
                          </div>
                        ))}
                        <p className="text-[11px] text-slate-500">Registry writes this process made (Sysmon Event 13). This is the record that answers who changed a key and when &mdash; <code>reg query</code> only shows the current state.</p>
                      </div>
                    ) : <p className="text-slate-500">No registry activity recorded for this process.</p>}
                  </div>
                )}

                {tab === "modules" && (
                  <div className="px-4 py-3 text-[12px]">
                    <div className="space-y-0.5 font-mono text-[11px]">
                      {processModules(sel, { host: inv.host.name, fileFacts: inv.fileFacts, linux: isLinuxHost(inv.host), sizeOf: path => sampleFromPath(inv, path)?.sizeBytes }).map((m, i) => {
                        const suspicious = !m.signed && /\\AppData\\|\\Temp\\|\\ProgramData\\/i.test(m.path);
                        return (
                          <div key={i} className={`flex items-start gap-2 rounded px-1 py-0.5 ${suspicious ? "bg-severity-high/10" : ""}`}>
                            <span className={`w-[70px] shrink-0 font-bold ${m.signed ? "text-neon-green" : "text-severity-high"}`}>{m.signed ? "Signed" : "UNSIGNED"}</span>
                            <span className="min-w-0 flex-1 break-all text-slate-300">{m.path}
                              <span className="ml-1.5 text-slate-500">{m.signed ? (m.signer ?? "") : "(no signature)"}</span>
                            </span>
                          </div>
                        );
                      })}
                    </div>
                    {isLinuxHost(inv.host)
                      ? <p className="mt-2 text-[11px] text-slate-500">Linux host: this view lists Windows PE modules only, and the sensor collected no shared-object list for this process.</p>
                      : <p className="mt-2 text-[11px] text-slate-500">Loaded modules (Sysmon Event 7 / ListDLLs). The tell is an unsigned DLL from a user-writable path (AppData / Temp), or a system-named DLL loaded from the app&apos;s own folder instead of System32.</p>}
                  </div>
                )}
                </div>
              </Card>
            )}

            <Card className="p-0">
              <h2 className="border-b border-border px-4 py-3 text-sm font-bold text-white">Timeline</h2>
              <div className="max-h-[220px] space-y-1.5 overflow-auto px-4 py-3">
                {inv.timeline.map((t, i) => (
                  <div key={i} className="flex items-start gap-2 text-[12px]">
                    <span className="font-mono text-[11px] text-slate-500">{t.at}</span>
                    <TimelineIcon kind={t.kind} />
                    <span className="text-slate-300">{t.text}</span>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        </div>

        {/* RTR-lite — simulated Real Time Response shell */}
        <Card className="p-0">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
            <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Terminal className="h-4 w-4 text-neon-green" /> Real Time Response: {inv.host.name}</h2>
            <div className="flex flex-wrap gap-1">
              {["ps", "netstat", isLinuxHost(inv.host) ? "netstat -tulpn" : "netstat -ano", "reg query Run", "schtasks /query", "sc query", "wmi", "help"].map(c => (
                <button key={c} onClick={() => runRtr(c)} className="rounded border border-border bg-bg px-2 py-0.5 font-mono text-[10px] text-slate-400 transition hover:text-white">{c}</button>
              ))}
            </div>
          </div>
          <div role="log" aria-live="polite" aria-label={`Real Time Response output: ${inv.host.name}`} tabIndex={0}
            className="max-h-[240px] overflow-auto bg-black/40 px-4 py-3 font-mono text-[11.5px] leading-relaxed">
            {rtr.length === 0 && <p className="text-slate-500">Connected to {inv.host.name}. Type <span className="text-slate-300">help</span>, or use the quick commands above. RTR runs on the endpoint: <span className="text-neon-amber">kill</span>, <span className="text-neon-amber">get</span> and <span className="text-neon-amber">contain</span> take real action.</p>}
            {rtr.map((l, i) => (
              <div key={i} className="mb-2">
                <p className="text-neon-green">{inv.host.name}&gt; <span className="text-slate-200">{l.cmd}</span></p>
                <pre className="whitespace-pre-wrap text-slate-400">{l.out}</pre>
              </div>
            ))}
          </div>
          <form onSubmit={e => { e.preventDefault(); runRtr(rtrIn); setRtrIn(""); }} className="flex items-center gap-2 border-t border-border px-4 py-2.5">
            <span aria-hidden="true" className="font-mono text-[12px] text-neon-green">&gt;</span>
            <input value={rtrIn} onChange={e => setRtrIn(e.target.value)} placeholder="ps · netstat [-ano] · kill <pid> · get <path> · reg query Run · schtasks /query · sc query · wmi"
              className="flex-1 bg-transparent font-mono text-[12px] text-white placeholder-slate-500 focus:outline-none" aria-label={`RTR command for ${inv.host.name}`} />
            <Button type="submit" variant="outline" size="sm">Run</Button>
          </form>
        </Card>

        {/* Static Analysis Lab — simulated PE/strings/FLOSS/capa triage of a pulled sample */}
        {samples.length > 0 && (() => {
          const ev = samples.find(e => e.id === activeSample) ?? samples[samples.length - 1];
          const s = ev.sample;
          const body = labTab === "file" ? peInfo(s) : labTab === "strings" ? stringsOutput(s) : labTab === "floss" ? flossOutput(s) : capaOutput(s);
          const iocs = candidateIocs(s);
          const labTabs = [["file", "File info"], ["strings", "strings"], ["floss", "FLOSS"], ["capa", "capa"]] as const;
          const look = (type: "hash" | "ip" | "domain", value: string) => {
            const r = labLookup(inv, s, type, value);
            setLabErr(null);
            setLabIntel(prev => [r, ...prev.filter(x => !(x.type === r.type && x.value === r.value))].slice(0, 6));
          };
          const lookFree = () => {
            const c = classifyIndicator(labQuery, s);
            if (!c) { setLabErr("Paste a SHA-256 (or the MD5 shown above), an IPv4 address, a domain or a URL."); return; }
            look(c.type, c.value); setLabQuery("");
          };
          return (
            <Card className="p-0">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-4 py-3">
                <h2 className="flex items-center gap-2 text-sm font-bold text-white"><FileSearch className="h-4 w-4 text-cyber-300" /> Static Analysis Lab <span className="text-[11px] font-normal text-slate-500">isolated VM, no network</span></h2>
                {samples.length > 1 && (
                  <select value={ev.id} onChange={e => setActiveSample(e.target.value)} aria-label="Collected sample"
                    className="rounded border border-border bg-bg px-2 py-1 font-mono text-[11px] text-slate-300">
                    {samples.map(x => <option key={x.id} value={x.id}>{x.id} · {x.sample.name}</option>)}
                  </select>
                )}
              </div>
              {/* chain of custody */}
              <div className="border-b border-border/60 bg-bg/40 px-4 py-2 font-mono text-[10.5px] text-slate-400">
                <span className="text-slate-300">{ev.id}</span> · {s.name} · collected {ev.collectedAt} from {ev.host} · 7z, password: <span className="text-slate-300">infected</span>
                <div className="break-all">SHA-256 {s.sha256} · {s.signed ? <span className="text-neon-green">signed</span> : <span className="font-bold text-severity-high">UNSIGNED</span>}
                  <button type="button" onClick={() => look("hash", s.sha256)} className="ml-2 rounded border border-border bg-bg px-1.5 py-0.5 font-sans text-[10px] font-semibold text-cyber-300 transition hover:text-white">Look up hash</button>
                </div>
              </div>
              <div role="tablist" aria-label="Static analysis tool" className="flex gap-1 border-b border-border px-3 pt-2 text-[11px]">
                {labTabs.map(([k, label]) => (
                  <button key={k} type="button" role="tab" aria-selected={labTab === k} onClick={() => setLabTab(k)}
                    className={`rounded-t px-2.5 py-1.5 font-medium transition ${labTab === k ? "bg-bg text-cyber-300" : "text-slate-400 hover:text-white"}`}>{label}</button>
                ))}
              </div>
              <div className="overflow-x-auto bg-black/40 px-4 py-3">
                <pre className="whitespace-pre font-mono text-[11.5px] leading-relaxed text-slate-300">{body}</pre>
              </div>
              {/* IOC pivot: extraction only, the verdict is the analyst's after a SIEM pivot */}
              <div className="border-t border-border px-4 py-3">
                <p className="text-[11px] font-bold uppercase tracking-wider text-slate-400">Network indicators to pivot on</p>
                {iocs.length ? (
                  <ul className="mt-1.5 space-y-1">
                    {iocs.map((c, i) => (
                      <li key={i} className="flex items-center gap-2 font-mono text-[12px]">
                        <span className="rounded bg-slate-700 px-1 text-[9px] uppercase text-slate-300">{c.type}</span>
                        <code className="text-slate-200">{c.value}</code>
                        <button type="button" onClick={() => look(c.type, c.value)} className="rounded border border-border bg-bg px-1.5 py-0.5 font-sans text-[10px] font-semibold text-cyber-300 transition hover:text-white">Look up</button>
                      </li>
                    ))}
                  </ul>
                ) : <p className="mt-1 text-[12px] text-slate-500">No network indicators in this sample.</p>}
                <p className="mt-2 text-[11px] text-neon-amber">Not every string is an IOC: CRL/OCSP URLs and OIDs are normal PKI noise. Pivot each indicator in the SIEM to confirm it was contacted before you block or escalate.</p>
              </div>

              {/* Threat-intel verification: any value found in the tools can be checked */}
              <div className="border-t border-border px-4 py-3">
                <p className="text-[11px] font-bold uppercase tracking-wider text-slate-400">Verify an indicator (threat intel)</p>
                <form onSubmit={e => { e.preventDefault(); lookFree(); }} className="mt-1.5 flex items-center gap-2">
                  <input value={labQuery} onChange={e => setLabQuery(e.target.value)} aria-label="Indicator to look up"
                    placeholder="Paste a hash, IP, domain or URL from strings / FLOSS / File info"
                    className="min-w-0 flex-1 rounded border border-border bg-bg px-2 py-1.5 font-mono text-[12px] text-white placeholder-slate-500 focus:border-cyber-500 focus:outline-none" />
                  <Button type="submit" variant="outline" size="sm">Look up</Button>
                </form>
                <div role="status" aria-live="polite">
                  {labErr && <p className="mt-1.5 text-[11px] text-severity-high">{labErr}</p>}
                </div>
                {labIntel.length > 0 && (
                  <div className="mt-2 space-y-2">
                    {labIntel.map(r => {
                      const v = r.data.verdict;
                      const tone = v === "malicious" ? "border-severity-critical/40 bg-severity-critical/5" : v === "suspicious" ? "border-neon-amber/40 bg-neon-amber/5" : "border-border bg-bg/40";
                      const badge = v === "malicious" ? "bg-severity-critical/20 text-severity-critical" : v === "suspicious" ? "bg-neon-amber/20 text-neon-amber" : v === "internal" ? "bg-slate-700 text-slate-300" : "bg-neon-green/15 text-neon-green";
                      return (
                        <div key={`${r.type}:${r.value}`} className={`rounded border px-3 py-2 text-[11.5px] ${tone}`}>
                          <div className="flex flex-wrap items-center gap-2">
                            <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${badge}`}>{v}</span>
                            <span className="rounded bg-slate-700 px-1 text-[9px] uppercase text-slate-300">{r.type}</span>
                            <code className="break-all text-slate-200">{r.value}</code>
                          </div>
                          {r.type === "hash" && (
                            <div className="mt-1 space-y-0.5 text-slate-300">
                              <div>{r.data.detected} / {r.data.total} engines{r.data.malwareFamily ? ` · family ${r.data.malwareFamily}` : ""}{r.data.malwareName ? ` · ${r.data.malwareName}` : ""}</div>
                              <div className="text-slate-400">{r.data.fileType}{r.data.fileName ? ` · ${r.data.fileName}` : ""} · first seen {r.data.firstSeen}{r.data.tags.length ? ` · tags: ${r.data.tags.join(", ")}` : ""}</div>
                              {r.data.engines.filter(e => e.detected).slice(0, 4).map(e => <div key={e.name} className="font-mono text-[10.5px] text-slate-400">{e.name}: {e.result}</div>)}
                            </div>
                          )}
                          {r.type === "ip" && (
                            <div className="mt-1 space-y-0.5 text-slate-300">
                              <div>{r.data.verdict === "internal" ? r.data.isp : `Abuse confidence ${r.data.confidence}% · ${r.data.totalReports} reports`}</div>
                              {r.data.verdict !== "internal" && <div className="text-slate-400">{r.data.asn} · {r.data.isp} · {r.data.country} · {r.data.usageType}</div>}
                              {r.data.categories.length > 0 && <div className="text-slate-400">categories: {r.data.categories.join(", ")}</div>}
                            </div>
                          )}
                          {r.type === "domain" && (
                            <div className="mt-1 space-y-0.5 text-slate-300">
                              <div>{r.data.detectionCount} / {r.data.total} vendors flag it · registered {r.data.creationDate} ({r.data.ageDays} days old)</div>
                              <div className="text-slate-400">registrar {r.data.registrar}{r.data.categories.length ? ` · ${r.data.categories.join(", ")}` : ""}</div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                    <p className="text-[10.5px] text-slate-500">Simulated threat intel: the same answer every lookup surface in the platform gives for this indicator. A verdict is one input; confirm contact in the SIEM before acting.</p>
                  </div>
                )}
              </div>
            </Card>
          );
        })()}

        {/* decision */}
        <Card className={decided ? (decided.correct ? "border-neon-green/40" : "border-severity-high/40") : "border-cyber-500/30"}>
          {caseInv.decide && recorded ? (
            <>
              <h2 ref={resultRef} tabIndex={-1} className="flex items-center gap-2 text-sm font-bold text-white"><ShieldCheck className="h-4 w-4 text-cyber-300" /> Call recorded</h2>
              <p className="mt-1 text-[13px] text-slate-300">
                {recorded.choice === null ? <>You already made the call on <bdi className="font-mono">{inv.host.name}</bdi>.</>
                  : recorded.choice === CONTAIN_CHOICE ? <>You contained <bdi className="font-mono">{inv.host.name}</bdi>.</>
                  : recorded.choice === -1 ? <>You resolved <bdi className="font-mono">{inv.host.name}</bdi> as benign.</>
                  : <>You flagged pid {recorded.choice} on <bdi className="font-mono">{inv.host.name}</bdi> as the payload.</>}
                {" "}Like on the job, nothing tells you here whether it was right: your calls are reviewed with your next accepted incident report, and all of them at the end of the training.
              </p>
              <div className="mt-3">
                <button
                  onClick={() => { try { window.close(); } catch { /* ignore */ } setTimeout(() => setCloseBlocked(true), 250); }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-neon-purple px-3.5 py-2 text-xs font-bold text-white shadow transition hover:brightness-110"
                >
                  <FileWarning className="h-4 w-4" /> Done: return to the Dashboard and file your report
                </button>
              </div>
              {closeBlocked && <p className="mt-2 text-[11px] font-semibold text-neon-amber">This tab couldn&apos;t close automatically: switch back to your SOC Dashboard tab to write the incident report.</p>}
            </>
          ) : !decided ? (
            <>
              <h2 className="flex items-center gap-2 text-sm font-bold text-white"><ShieldAlert className="h-4 w-4 text-cyber-300" /> Your call</h2>
              <p className="mt-1 text-[13px] text-slate-400">If this is an attack, <strong>contain the host</strong> or flag the process you judge to be the <strong>payload</strong>. If it is benign activity, resolve it as a false positive.</p>
              {caseInv.decide && <p className="mt-1 text-[12px] text-slate-500">One call per host, and it is final: it is reviewed with your incident report.</p>}
              <div className="mt-3 flex flex-wrap items-center gap-2">
                {!teamIsolation && (
                  <Button variant="primary" size="sm" onClick={() => isolate(true)}>
                    <MonitorX className="mr-1.5 h-4 w-4" /> Contain {inv.host.name}
                  </Button>
                )}
                <Button variant={teamIsolation ? "primary" : "outline"} size="sm" disabled={selPid === null} onClick={() => decide(selPid!)}>
                  <Ban className="mr-1.5 h-4 w-4" /> Flag {sel ? `${sel.name} (pid ${sel.pid})` : "selected"} as payload
                </Button>
                <span className="text-[11px] text-slate-500">or</span>
                <Button variant="outline" size="sm" onClick={() => decide(-1)}>
                  <ShieldCheck className="mr-1.5 h-4 w-4" /> Resolve as benign / false positive
                </Button>
              </div>
              {decideErr && <p role="alert" className="mt-2 text-[12px] text-severity-high">{decideErr}</p>}
            </>
          ) : (
            <>
              <h2 ref={resultRef} tabIndex={-1} className={`flex items-center gap-2 text-sm font-bold ${decided.correct ? "text-neon-green" : "text-severity-high"}`}>
                {decided.correct ? <CheckCircle2 className="h-4 w-4" /> : <XCircle className="h-4 w-4" />}
                {decided.correct ? "Correct" : "Not quite"}
              </h2>
              {decided.correct && !decided.exact && (() => {
                const payload = inv.processes.find(p => p.pid === inv.answer.pid);
                return (
                  <p className="mt-2 text-[13px] text-slate-200">
                    {decided.choice === CONTAIN_CHOICE ? <>Containing <bdi className="font-mono">{inv.host.name}</bdi> was the right call: this is an attack.</> : <>Right call: that process is part of the attack chain.</>}
                    {payload && <> The payload itself is <bdi className="font-mono">{payload.name}</bdi> (pid {payload.pid}): name it in your report.</>}
                  </p>
                );
              })()}
              {!decided.correct && decided.choice === CONTAIN_CHOICE && (
                <p className="mt-2 text-[13px] text-slate-200">Isolating <bdi className="font-mono">{inv.host.name}</bdi> cut a user off for activity that is benign: over-containment has a cost too.</p>
              )}
              <p className="mt-2 text-[13px] text-slate-200">{inv.answer.explanation}</p>
              <p className="mt-2 text-[11px] text-slate-500">The process tree is now color-coded by verdict, and each node&apos;s reasoning is shown in its detail panel.</p>
              {/* The investigation isn't done until it's written up. This runs in
                  its own tab, so send them BACK to the Dashboard tab to file the
                  report: the one place they're actually graded. */}
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button
                  onClick={() => { try { window.close(); } catch { /* ignore */ } setTimeout(() => setCloseBlocked(true), 250); }}
                  className="inline-flex items-center gap-1.5 rounded-md bg-neon-purple px-3.5 py-2 text-xs font-bold text-white shadow transition hover:brightness-110"
                >
                  <FileWarning className="h-4 w-4" /> Done: return to the Dashboard and file your report
                </button>
                {!caseInv.decide && <Button variant="outline" size="sm" onClick={() => { setDecided(null); setRevealed(null); }}>Investigate again</Button>}
              </div>
              <p className={`mt-2 text-[11px] ${closeBlocked ? "font-semibold text-neon-amber" : "text-neon-amber"}`}>
                {closeBlocked
                  ? "This tab couldn't close automatically: switch back to your SOC Dashboard tab (or press Ctrl/Cmd+W) to write the incident report. Your findings only count once it's submitted."
                  : "Switch back to your SOC Dashboard tab to write the incident report: your findings only count once it's submitted."}
              </p>
            </>
          )}
        </Card>
      </div>
    </div>
  );
}

function TreeNode({ p, depth, childrenOf, expanded, toggle, selPid, setSel, detByPid, reveal }: {
  p: EdrProcess; depth: number; childrenOf: Map<number, EdrProcess[]>; expanded: Set<number>;
  toggle: (pid: number) => void; selPid: number | null; setSel: (pid: number) => void;
  detByPid: Map<number, { technique: string; name: string; severity: string }[]>; reveal: boolean;
}) {
  const kids = childrenOf.get(p.pid) ?? [];
  const open = expanded.has(p.pid);
  const dets = detByPid.get(p.pid) ?? [];
  const verdictColor = reveal
    ? p.verdict === "malicious" ? "text-severity-critical"
      : p.verdict === "abused" ? "text-cyber-300"        // signed binary being abused — distinct from malware-red
      : p.verdict === "suspicious" ? "text-neon-amber"
      : "text-slate-300"
    : "text-slate-200";
  const selected = selPid === p.pid;
  const groupId = `edr-proc-children-${p.pid}`;
  // a11y: the row is a plain container; selecting is a real <button aria-pressed>
  // (keyboard-operable, named by its text) and the expand chevron is a sibling
  // button — never nested — so both are reachable with Tab and Enter/Space.
  return (
    <li>
      <div
        onClick={() => setSel(p.pid)}
        style={{ paddingLeft: depth * 16 + 4 }}
        className={`flex cursor-pointer items-center gap-1.5 rounded px-1.5 py-1 transition ${selected ? "bg-cyber-500/15" : "hover:bg-white/[0.03]"}`}
      >
        {kids.length > 0 ? (
          <button type="button" onClick={e => { e.stopPropagation(); toggle(p.pid); }} className="shrink-0 text-slate-500"
            aria-expanded={open} aria-controls={open ? groupId : undefined}
            aria-label={`${open ? "Collapse" : "Expand"} ${p.name} (pid ${p.pid})`}>
            {open ? <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" /> : <ChevronRight aria-hidden="true" className="h-3.5 w-3.5" />}
          </button>
        ) : <span className="w-3.5 shrink-0" />}
        <button type="button" aria-pressed={selected}
          onClick={e => { e.stopPropagation(); setSel(p.pid); }}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left">
          <span className={`truncate font-medium ${verdictColor}`}>{p.name}</span>
          <span className="shrink-0 text-[10px] text-slate-500"><span className="sr-only">pid </span>{p.pid}</span>
          {!p.signed && <span className="shrink-0 rounded bg-severity-high/15 px-1 text-[9px] font-bold text-severity-high">unsigned</span>}
          {/* After the decision the tree is colour-coded by verdict; the text badges
              carry the same meaning for anyone who can't rely on colour (1.4.1). */}
          {reveal && p.verdict === "malicious" && <span className="shrink-0 rounded bg-severity-critical/15 px-1 text-[9px] font-bold text-severity-critical">malicious</span>}
          {reveal && p.verdict === "suspicious" && <span className="shrink-0 rounded bg-neon-amber/15 px-1 text-[9px] font-bold text-neon-amber">suspicious</span>}
          {reveal && p.verdict === "abused" && <span className="shrink-0 rounded bg-cyber-500/15 px-1 text-[9px] font-bold text-cyber-300">abused</span>}
          {dets.length > 0 && (
            <span className={`shrink-0 rounded border px-1 text-[9px] font-bold ${SEV_STYLE[dets[0].severity]}`}>
              <span aria-hidden="true">⚠ </span><span className="sr-only">detection: </span>{dets[0].technique}
            </span>
          )}
        </button>
      </div>
      {open && kids.length > 0 && (
        <ul id={groupId}>
          {kids.map(k => (
            <TreeNode key={k.pid} p={k} depth={depth + 1} childrenOf={childrenOf} expanded={expanded} toggle={toggle}
              selPid={selPid} setSel={setSel} detByPid={detByPid} reveal={reveal} />
          ))}
        </ul>
      )}
    </li>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-baseline gap-2">
      <span className="w-24 shrink-0 text-[10px] uppercase tracking-wider text-slate-500">{label}</span>
      <span className="min-w-0 flex-1">{children}</span>
    </div>
  );
}

function TimelineIcon({ kind }: { kind: string }) {
  const cls = "h-3.5 w-3.5 shrink-0 mt-0.5";
  if (kind === "network") return <Network className={`${cls} text-cyber-300`} />;
  if (kind === "file") return <FileWarning className={`${cls} text-neon-amber`} />;
  if (kind === "detection") return <AlertTriangle className={`${cls} text-severity-high`} />;
  return <Clock className={`${cls} text-slate-500`} />;
}
