"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { lsGet, lsSet, lsRemove, ssGet, ssSet, ssRemove } from "@/lib/storage/safeStorage";
import { useAuth } from "@/lib/auth/AuthContext";
import { parseStoredReport, setDashboardOwner } from "@/lib/dashboard/learnerStorage";
import type { EdrInvestigation } from "@/lib/edr/investigations";
import { Topbar } from "@/components/nav/Topbar";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import type { Difficulty } from "./simData";
import { shiftHeaders, useLiveEvents, type ServerEnd, type ShiftConn } from "./useLiveEvents";
import { useTrainingCountdown } from "./useTrainingCountdown";
import { closeTrainingFlow, dealWithRetry, lookupIntel, shiftRequest, startFailureMessage, type RunningTraining } from "@/lib/dashboard/shiftClient";
import { answerShiftTokenRequests, EDR_CASE_KEY, EDR_FOCUS_KEY, edrTabAlive } from "@/lib/dashboard/shiftTokenChannel";
import { isEndpointRow, newEndpointDetections, seenEndpointDetections } from "@/lib/edr/endpointRows";
import { EdrPivotContext, type EdrPivot } from "./edrPivotContext";
import { EdrAlertPopup } from "./EdrAlertPopup";
import { parseEdrReview } from "@/lib/edr/edrReview";
import type { WireRow } from "./wireRow";
import { EventFeed, mitreLabel } from "./EventFeed";
import { visibleMitreOptions, withMitreToken } from "./eventSearch";
import { DecoderButton } from "@/components/dashboard/Decoder";
import { getClearedCompanies, addClearedCompany, appendDashboardSession, setLastSession, getRoomProgress } from "@/lib/storage/progress";
import Link from "next/link";
import { WorkflowGuide } from "./WorkflowGuide";
import { HintPanel, type HintLoader } from "./HintPanel";
import { SavedSearches, type FilterSnapshot } from "./SavedSearches";
import { SiemStats } from "./SiemStats";
import { CompanySelector } from "./CompanySelector";
import { IncidentReportModal, type ReportDraft } from "./IncidentReportModal";
import type { IncidentReportResponse } from "@/app/api/dashboard/incident-report/route";
import { useProgressSnapshot } from "@/lib/storage/useProgressSnapshot";
import { AttackChainBoard } from "./AttackChainBoard";
import { CompanyClearedModal } from "./CompanyClearedModal";
import { SessionReportModal } from "./SessionReportModal";
import { buildSessionReport, SESSION_LIMIT_MS, SESSION_WARN_MS, type GradedReport, type MissedAttack, type SessionEnd, type SessionReport } from "@/lib/dashboard/sessionReport";
import { startDashboardTour } from "./OnboardingTour";
import { useFocusTrap } from "@/lib/a11y/useFocusTrap";
import { COMPANY_PROFILES, NEXACORP_PROFILE } from "@/lib/sim/companyProfilesMeta";
import type { CompanyProfile } from "@/lib/sim/companyProfilesMeta";
import { containedHosts, EDR_CONTAINMENT_EVENT } from "@/lib/edr/containment";
import { setTrainingActive } from "@/lib/sim/trainingSession";
import { NativeLogProvider, type NativeRenderer } from "@/lib/logs/native/NativeLogContext";
import { IntelReportContext, IntelServedContext, intelReportKey } from "@/components/threat-intel/intelReportContext";
import { normalizeIoc } from "@/lib/edr/iocIntel";
import type { IntelReport } from "@/lib/edr/intelReport";
import { ItVerifyContext } from "./itVerifyContext";
import { IntelLookupContext, type IntelLookup } from "./intelLookupContext";
import {
  BookOpen, Building2, Clock, Cpu, FileText, Filter, GraduationCap, Info, Pause, Play,
  RefreshCw, Search, ShieldCheck, Siren, Star, Target, X, Zap,
} from "lucide-react";

const COMPANY_KEY       = "soc_selected_company_v1";  // device-local UI preference (which company is open)
const COMPANY_ORDER     = ["nexacorp", "rocketstack", "medcore", "globallogis", "quantumbank"];

// Auto-advance rule: this many passing reports in one training and the
// company is secured AUTOMATICALLY and the next one unlocks - this replaces the
// manual "End Session → Secure This Company" gate.
const ADVANCE_CATCHES   = 2;
const MISSION_BONUS_XP  = 250;         // session-XP reward for completing the mission
/** The last end-of-training report, reopened from the idle header (device-local copy). */
const LAST_REPORT_KEY   = "soc_last_training_report_v1";
/** The response-time target of one incident (a coaching benchmark, not a deadline). */
const RESPONSE_TARGET_SECONDS = 900;


// The analyst's ONE deliverable per company: a passing incident report. It
// already grades attack identification + evidence + action + impact holistically
// (see /api/dashboard/incident-report), so there's no separate "classify N
// events" gate. Its ground truth is built in ./groundTruth (scoped to the active
// incident's already-injected attack events).

// ─── Source filter options ─────────────────────────────────────────────────────

const SOURCES = [
  { value: "all",        label: "All Sources" },
  { value: "edr",        label: "EDR" },
  { value: "ad",         label: "Active Directory" },
  { value: "windows_security", label: "Windows Security" },
  { value: "windows_system", label: "Windows System" },
  { value: "o365",       label: "Office 365" },
  { value: "gws",        label: "Google Workspace" },
  { value: "okta",       label: "Okta" },
  { value: "firewall",   label: "Firewall" },
  { value: "dns",        label: "DNS" },
  { value: "cloudtrail", label: "Cloud Trail" },
  { value: "cloud_azure", label: "Azure Activity Log" },
  { value: "vpn",        label: "VPN" },
  { value: "sysmon",     label: "Sysmon" },
  { value: "proxy",      label: "Proxy" },
];

// ─── SOC Welcome / Briefing modal ────────────────────────────────────────────

const WELCOME_KEY = "soc_welcome_seen_v1";
/** The window name of the EDR tab: every "open in EDR" reuses the one tab. */
const EDR_TAB = "hts-edr";
/** The EDR tab follows the feed at most this often (CODE-303). */
const EDR_FOLLOW_MS = 5_000;

/**
 * The single onboarding entry point for the dashboard. The 10-step SIEM tour is
 * offered here as a CHOICE rather than auto-opening on a timer - previously both
 * appeared at once (two stacked dark overlays, 13 screens before the analyst
 * could touch anything), which is what made onboarding feel cluttered.
 */
function SOCWelcomeModal({ onStart, onTakeTour, onDismiss }: { onStart: () => void; onTakeTour: () => void; onDismiss: () => void }) {
  // a11y: modal dialog - focus trapped inside, Escape dismisses it.
  const dialogRef = useRef<HTMLDivElement>(null);
  useFocusTrap(true, dialogRef, { onEscape: onDismiss });
  return (
    // Overlay is fixed and scrollable so the card never pushes the page (no jump).
    // data-blocks-announcements: the plan-announcement popup waits until this closes.
    <div data-blocks-announcements className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/80 p-4 py-[7vh] backdrop-blur-sm">
      {/* Card is capped at viewport height and scrolls internally if needed. */}
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="soc-welcome-title" tabIndex={-1}
        className="relative w-full max-w-[30rem] max-h-[86vh] overflow-y-auto rounded-2xl border border-border bg-bg-elevated shadow-2xl shadow-black/60">

        {/* Top accent bar */}
        <div className="sticky top-0 z-10 h-[3px] w-full bg-gradient-to-r from-cyber-500 via-neon-purple to-severity-critical" />

        <div className="px-7 pb-7 pt-6">
          {/* Header */}
          <div className="flex items-center gap-3">
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-cyber-500/15 border border-cyber-500/30">
              <Siren className="h-5 w-5 text-cyber-300" />
            </span>
            <div className="min-w-0">
              <p className="text-[10px] font-semibold uppercase tracking-[0.18em] text-cyber-500">Shift briefing</p>
              <h2 id="soc-welcome-title" className="text-[17px] font-bold leading-tight text-white">You&apos;re the SOC analyst on shift</h2>
            </div>
          </div>

          {/* Mission - the one thing that must land */}
          <p className="mt-5 text-[13px] leading-relaxed text-slate-300">
            Once you start, security events stream in one by one. <span className="font-semibold text-white">Most are normal.</span> A real
            attack is hidden among them - <span className="font-semibold text-white">find it and report it.</span>
          </p>

          {/* 4 steps - flat list, no nested boxes, scannable at a glance */}
          <ol className="mt-5 space-y-3.5">
            {[
              { n: "1", title: "Watch the feed", body: "Click any row to open its full raw log." },
              { n: "2", title: "Investigate yourself", body: "There's no “is this bad?” button - read the evidence and decide." },
              { n: "3", title: "Report the incident", body: "Press Report Incident and write what happened. The report is graded." },
              { n: "4", title: "30 minutes, then your report", body: "Each training runs up to 30 minutes and ends with a report: your success metrics and where to improve." },
            ].map(({ n, title, body }) => (
              <li key={n} className="flex gap-3">
                <span className="mt-px flex h-[22px] w-[22px] shrink-0 items-center justify-center rounded-full border border-cyber-500/40 bg-cyber-500/15 font-mono text-[11px] font-bold text-cyber-300">
                  {n}
                </span>
                <div className="min-w-0">
                  <p className="text-[13px] font-semibold leading-snug text-white">{title}</p>
                  <p className="mt-0.5 text-[12px] leading-relaxed text-slate-400">{body}</p>
                </div>
              </li>
            ))}
          </ol>

          {/* Severity legend - the one visual cue worth learning up front */}
          <div className="mt-5 flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-border/50 bg-bg/50 px-4 py-3">
            <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">Severity</span>
            {[
              // The scale only (F-05): severity is where to start reading, never a verdict.
              { v: "4", label: "3-6 low",     cls: "border-slate-500/50 bg-slate-600/50 text-slate-300" },
              { v: "8", label: "7-9 medium",  cls: "border-slate-500/50 bg-slate-600/50 text-slate-300" },
              { v: "12", label: "10-15 high", cls: "border-slate-500/50 bg-slate-600/50 text-slate-300" },
            ].map(({ v, label, cls }) => (
              <span key={v} className="flex items-center gap-1.5 text-[12px] text-slate-300">
                <span className={cn("inline-flex h-5 w-5 items-center justify-center rounded border font-mono text-[10px] font-bold", cls)}>{v}</span>
                {label}
              </span>
            ))}
            <span className="w-full text-[11px] text-slate-400">A starting point, not a verdict: real attacks often hide in low-level rows.</span>
          </div>

          {/* CTAs - start now, or take the guided tour first */}
          <div className="mt-6 flex flex-col-reverse gap-2 sm:flex-row sm:items-center sm:justify-between">
            <button
              onClick={onTakeTour}
              className="rounded-lg border border-border-strong px-4 py-2.5 text-[13px] font-semibold text-slate-300 transition hover:border-cyber-500/50 hover:text-white"
            >
              Take the guided tour
            </button>
            <button
              onClick={onStart}
              className="flex items-center justify-center gap-2 rounded-lg bg-cyber-500 px-6 py-2.5 text-[13px] font-bold text-on-accent shadow transition hover:bg-cyber-400"
            >
              <Zap className="h-4 w-4" />
              Start my shift
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

// ─── Start Training modal ─────────────────────────────────────────────────────

// Difficulty is defined in ./simData (a leaf module) to avoid an import cycle;
// re-exported here so existing `import { Difficulty } from ".../dashboard/page"`
// consumers keep working.
export type { Difficulty };

// Difficulty describes only the CHALLENGE - never which attack is coming.
// The attack type is chosen at random and kept hidden; the analyst must find it.
const DIFFICULTIES: { id: Difficulty; label: string; blurb: string; accent: string }[] = [
  // What the levels really change (F7): the noise volume and how subtle the attack is. Timing is the same.
  { id: "easy",   label: "Easy",   blurb: "A calmer feed and a simpler, single-host attack. The right first training.", accent: "text-neon-green" },
  { id: "medium", label: "Medium", blurb: "A busier feed. The attack blends into normal activity - read carefully.", accent: "text-severity-medium" },
  { id: "hard",   label: "Hard",   blurb: "Heavy noise and a subtle, multi-step attack. For confident analysts.", accent: "text-severity-critical" },
];

function StartTrainingModal({
  onStart,
  onClose,
  initial = "easy",
  companies,
  companyId,
}: {
  onStart: (difficulty: Difficulty, companyId: string) => void;
  onClose: () => void;
  /** The level the dialog opens on: the analyst's last level, else Easy (foundation-tier single-host attacks
   *  are the right first practical). The analyst still picks before the training starts. */
  initial?: Difficulty;
  /** The organisations open to this analyst. With more than one, the dialog asks which (Stage A, 2026-11-18:
   *  one setup screen instead of a separate selector before the first shift). */
  companies: { id: string; name: string }[];
  companyId: string;
}) {
  const [selected, setSelected] = useState<Difficulty>(initial);
  const [company, setCompany] = useState(companyId);
  // a11y: modal dialog - focus trapped inside, Escape closes, focus returns to the trigger.
  const dialogRef = useRef<HTMLDivElement>(null);
  useFocusTrap(true, dialogRef, { onEscape: onClose });

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-bg/80 backdrop-blur-sm">
      <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="start-training-title" tabIndex={-1}
        className="w-full max-w-lg rounded-xl border border-border bg-bg-elevated p-6 shadow-2xl">
        <div className="flex items-center justify-between">
          <h2 id="start-training-title" className="text-lg font-bold text-white">Start Training Session</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 text-slate-400 hover:text-white">
            <X aria-hidden="true" className="h-5 w-5" />
          </button>
        </div>

        <p className="mt-2 text-sm text-slate-400">
          Pick a difficulty. A fresh session begins with normal activity - and somewhere in it, an attack.
          You won&apos;t be told what it is: watch the feed, spot it, and report it.
        </p>

        {companies.length > 1 && (
          <label className="mt-5 block">
            <span className="text-xs font-semibold text-slate-300">Organization</span>
            <select
              id="start-training-company"
              value={company}
              onChange={e => setCompany(e.target.value)}
              className="mt-1.5 w-full rounded-lg border border-border bg-bg px-3 py-2 text-sm text-slate-200 focus:border-cyber-500/60 focus:outline-none"
            >
              {companies.map(c => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          </label>
        )}

        <div className="mt-5 space-y-3" role="group" aria-label="Difficulty">
          {DIFFICULTIES.map((d) => (
            <button
              key={d.id}
              type="button"
              aria-pressed={selected === d.id}
              onClick={() => setSelected(d.id)}
              className={cn(
                "w-full rounded-lg border p-4 text-left transition",
                selected === d.id
                  ? "border-cyber-500/60 bg-cyber-500/10"
                  : "border-border bg-bg hover:border-border-strong"
              )}
            >
              <span className={cn("font-semibold", selected === d.id ? "text-white" : d.accent)}>{d.label}</span>
              <p className="mt-1 text-xs text-slate-400">{d.blurb}</p>
            </button>
          ))}
        </div>

        <div className="mt-6 flex justify-end gap-3">
          <Button variant="secondary" size="sm" onClick={onClose}>Cancel</Button>
          <Button variant="primary" size="sm" onClick={() => { onStart(selected, company); onClose(); }}>
            <Zap className="h-4 w-4" /> Start Session
          </Button>
        </div>
      </div>
    </div>
  );
}

// ─── Dashboard page ───────────────────────────────────────────────────────────

function getCompanyProfile(id: string): CompanyProfile {
  return (COMPANY_PROFILES.find(c => c.id === id) ?? NEXACORP_PROFILE) as CompanyProfile;
}
/** A college-authored company as the browser may see it: its profile only (SEC-008: never its story). */
interface OrgCompanyProfile { id: string; name: string; industry?: string; hq?: string; size?: number; architecture?: { sources?: string[] } }
/** The Learning-Moment debrief of an attack that ran uncaught, as the server serves it once it is due. */
interface DebriefPayload { title: string; techniques: string[]; tell: string; steps: { ts: string; text: string }[] }
/** A guest's earlier training tokens (they name no story): the server reads them for the draw's anti-repeat. */
const GUEST_HISTORY_KEY = "soc_dash_guest_history_v1";

/** Returns the source filter options relevant for the given company. */
function getSourcesForCompany(id: string): { value: string; label: string }[] {
  const profile = id === "nexacorp"
    ? NEXACORP_PROFILE
    : (COMPANY_PROFILES.find(c => c.id === id) ?? NEXACORP_PROFILE);
  const active: string[] = profile.architecture?.sources ?? [];
  return [
    { value: "all", label: "All Sources" },
    ...SOURCES.filter(s => s.value !== "all" && active.includes(s.value)),
  ];
}

// ─── a11y helpers ─────────────────────────────────────────────────────────────

/** Modal overlay with dialog semantics + focus trap (Escape → onEscape). */
function TrappedDialog({ className, labelledBy, onEscape, children }: {
  className: string; labelledBy: string; onEscape?: () => void; children: React.ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useFocusTrap(true, ref, { onEscape });
  return (
    <div ref={ref} className={className} role="dialog" aria-modal="true" aria-labelledby={labelledBy} tabIndex={-1}>
      {children}
    </div>
  );
}

const ANNOUNCE_GAP_MS = 10_000;

/**
 * ONE visually hidden, polite live region for the whole dashboard (WCAG 4.1.3).
 * New feed events are summarised in batches ("3 new events, 1 high severity"),
 * at most once every ~10 s and only while the feed is streaming; changes to the
 * Session XP chip ride along in the same throttled message. Never announces every
 * event, and never announces EDR alerts here (EdrAlertPopup raises every EDR alert, noise and attack alike).
 */
function LiveAnnouncer({ events, isStreaming, sessionXp }: {
  events: { id: string; ruleLevel: number }[];
  isStreaming: boolean;
  sessionXp: number;
}) {
  const [message, setMessage] = useState("");
  const seenRef = useRef<Set<string> | null>(null);
  const pendingRef = useRef({ count: 0, high: 0 });
  const lastXpRef = useRef(sessionXp);
  const lastFlushRef = useRef(0);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const streamingRef = useRef(isStreaming);
  streamingRef.current = isStreaming;
  const latestRef = useRef({ sessionXp });
  latestRef.current = { sessionXp };

  const flush = () => {
    timerRef.current = null;
    const parts: string[] = [];
    const { count, high } = pendingRef.current;
    pendingRef.current = { count: 0, high: 0 };
    if (count > 0 && streamingRef.current) {
      parts.push(`${count} new event${count > 1 ? "s" : ""}${high > 0 ? `, ${high} high severity` : ""}`);
    }
    const { sessionXp: xp } = latestRef.current;
    if (xp !== lastXpRef.current) {
      if (xp > lastXpRef.current) parts.push(`Session XP ${xp} (+${xp - lastXpRef.current})`);
      lastXpRef.current = xp;
    }
    if (parts.length === 0) return;
    lastFlushRef.current = Date.now();
    const next = parts.join(". ") + ".";
    // identical text twice in a row is not re-announced - nudge it
    setMessage(m => (m === next ? next + "\u00a0" : next));
  };
  const schedule = () => {
    if (timerRef.current) return;
    const wait = Math.max(0, lastFlushRef.current + ANNOUNCE_GAP_MS - Date.now());
    timerRef.current = setTimeout(flush, wait);
  };

  useEffect(() => {
    const seen = seenRef.current;
    if (seen === null) { seenRef.current = new Set(events.map(e => e.id)); return; } // initial fill: silent
    let count = 0, high = 0;
    for (const e of events) {
      if (seen.has(e.id)) continue;
      seen.add(e.id);
      count++;
      if (e.ruleLevel >= 10) high++;
    }
    if (seen.size > 5000) seenRef.current = new Set(events.map(e => e.id)); // bound memory over a long shift
    if (count === 0 || !isStreaming) return;
    pendingRef.current = { count: pendingRef.current.count + count, high: pendingRef.current.high + high };
    schedule();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [events]);

  useEffect(() => {
    if (sessionXp !== lastXpRef.current) schedule();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sessionXp]);

  useEffect(() => () => { if (timerRef.current) clearTimeout(timerRef.current); }, []);

  return <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">{message}</div>;
}

export default function DashboardPage() {
  // ── All state up-front ────────────────────────────────────────────────────
  // Readiness signal (PM audit F6): the dashboard is self-paced and stays open,
  // but a learner who has cleared 0 rooms is about to read real production logs
  // with no scaffolding. We show a soft, dismissible "start with the basics"
  // banner - not a lock (the freedom to explore early is intentional). `ready`
  // defaults to true so the banner never flashes before we've read progress.
  const [roomReady,           setRoomReady]           = useState(true);
  const [readinessDismissed,  setReadinessDismissed]  = useState(true);
  const [showTrainingModal,   setShowTrainingModal]   = useState(false);
  const [showWelcome,         setShowWelcome]         = useState(false);
  const [showCompanySelector, setShowCompanySelector] = useState(false);
  const [selectedCompanyId,   setSelectedCompanyId]   = useState("nexacorp");
  // Stage B2: the server runs the training (its story never reaches this page). A threat-intel lookup asks
  // the server for that one value's report (counts, labels, dates; no verdict); the answers collected so far
  // are what the drawer shows.
  const [intelReports, setIntelReports] = useState<Record<string, IntelReport | null> | null>(null);
  // Session clock - set when a training session starts, cleared when it ends.
  // Drives the "session active" indicator so the analyst always knows whether
  // a graded session is running and how long they've been on shift.
  const [sessionStartedAt,    setSessionStartedAt]    = useState<number | null>(null);
  const [sessionDifficulty,   setSessionDifficulty]   = useState<Difficulty | null>(null);
  const [sessionElapsed,      setSessionElapsed]      = useState(0);
  const [showReportModal,     setShowReportModal]     = useState(false);
  const [showChainBoard,      setShowChainBoard]      = useState(false);
  // Writing the incident report auto-pauses the live feed (a real analyst stops
  // watching to write up the ticket). pausedForReport marks that WE paused it,
  // so on close we offer to resume; showResumePrompt is that "continue?" dialog.
  const [pausedForReport,     setPausedForReport]     = useState(false);
  const [showResumePrompt,    setShowResumePrompt]    = useState(false);

  // ─── 30-minute training and its report (Tal, 2026-11-12) ──────────────────
  // A Dashboard training runs at most SESSION_LIMIT_MS. It ends on time, when the company is
  // secured, or when the analyst ends it, and every end shows the training report: success
  // metrics against their targets and where to improve (src/lib/dashboard/sessionReport.ts).
  const [trainingReport,      setTrainingReport]      = useState<SessionReport | null>(null);
  const [lastReport,          setLastReport]          = useState<SessionReport | null>(null);
  /** Time ran out while a report was being written: the feed stops, the report can still be filed. */
  const [timeUp,              setTimeUp]              = useState(false);
  const timeUpRef            = useRef(false);
  /** The report shown after a secured company: closing it moves on to the next company. */
  const advanceAfterReportRef = useRef(false);
  const pendingReportRef     = useRef<SessionReport | null>(null);
  const gradedRef            = useRef<GradedReport[]>([]);
  const missedRef            = useRef<MissedAttack[]>([]);
  const edrIncidentsRef      = useRef<Set<string>>(new Set());
  // F15: the last report belongs to the learner signed in now. Read it once auth has resolved (after the
  // owner check, so a previous learner's copy on a shared PC is already gone), and never trust its shape.
  const { user: authUser, loading: authLoading } = useAuth();
  useEffect(() => {
    if (authLoading) return;
    setDashboardOwner(authUser?.id ?? null);
    setLastReport(parseStoredReport(lsGet(LAST_REPORT_KEY)));
  }, [authLoading, authUser?.id]);

  // ─── Company progression ──────────────────────────────────────────────────
  // Cleared companies persist through the storage facade → DB (user_progress.
  // cleared_companies) for signed-in users, localStorage for guests. Previously
  // this read/wrote raw localStorage, which for a signed-in user NEVER reached
  // the DB (silent progress loss across devices) - QA finding, same class as the
  // scenario/room/dashboard persistence migration.
  // PRO-111: read after mount (and again when progress loads, below), never during the first render: the
  // server renders with no storage, so reading it here made the Companies counter a hydration mismatch.
  const [clearedCompanies, setClearedCompanies] = useState<string[]>([]);
  // Unlocked is DERIVED, not separately stored: a company is open iff it is the
  // first one or its predecessor in COMPANY_ORDER has been cleared. (The old
  // UNLOCKED_KEY was never in the facade/DB at all.)
  const unlockedCompanies = useMemo(
    () => COMPANY_ORDER.filter((_, i) => i === 0 || clearedCompanies.includes(COMPANY_ORDER[i - 1])),
    [clearedCompanies],
  );
  const [showClearedModal, setShowClearedModal] = useState(false);
  /** ENG-012: the training was complete with fewer than ADVANCE_CATCHES catches (no further attack could be dealt). */
  const [clearedComplete, setClearedComplete] = useState<number | null>(null);
  /** ENG-012: the server dealt no further attack this training (it would have opened too late). */
  const [noMoreAttacks, setNoMoreAttacks] = useState(false);
  const showClearedRef = useRef(false);
  showClearedRef.current = showClearedModal;

  // ─── Session summary modal ────────────────────────────────────────────────

  // ─── Hosts contained in the EDR console ───────────────────────────────────
  // Shared state with /edr: isolating a host there marks it "Contained" here,
  // so the two surfaces read as one product (SIEM + EDR). Reactive to the EDR's
  // own event and to cross-tab storage writes.
  const [edrContained, setEdrContained] = useState<string[]>([]);
  useEffect(() => {
    const sync = () => setEdrContained(containedHosts());
    sync();
    window.addEventListener(EDR_CONTAINMENT_EVENT, sync);
    window.addEventListener("storage", sync);
    return () => {
      window.removeEventListener(EDR_CONTAINMENT_EVENT, sync);
      window.removeEventListener("storage", sync);
    };
  }, []);

  // Did the student investigate in the EDR this shift? If so, nudge them to
  // actually file the incident report (set on the /edr decision; cleared on a
  // fresh shift and once the report passes). Reactive so returning from /edr
  // shows the reminder immediately.
  const [edrInvestigated, setEdrInvestigated] = useState(false);
  // True while the analyst is investigating the live case in the EDR console -
  // set when they open it, cleared when they finish there (the EDR decision
  // flips soc_edr_investigated), on a new incident, or by a safety cap so an
  // abandoned EDR tab can't freeze the response clock forever. Reactive (state,
  // not a ref) so both the SLA pause AND the "paused" badge update live.
  const [investigatingInEdr, setInvestigatingInEdr] = useState(false);
  const edrPauseCapRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    // The EDR runs in a separate tab, so the "student investigated" signal
    // arrives via the localStorage `storage` event (fires in OTHER tabs). Also
    // re-check on focus, for when they alt-tab back to the Dashboard.
    const sync = () => {
      try {
        const done = lsGet("soc_edr_investigated") === "1";
        setEdrInvestigated(done);
        // Finished in EDR → resume the clock; they now write the report (which
        // pauses it again). Keeps a walked-away EDR tab from freezing it.
        if (done) { setInvestigatingInEdr(false); if (edrPauseCapRef.current) { clearTimeout(edrPauseCapRef.current); edrPauseCapRef.current = null; } }
      } catch { /* ignore */ }
    };
    sync();
    window.addEventListener("storage", sync);
    window.addEventListener("soc:edr-investigated", sync);
    window.addEventListener("focus", sync);
    return () => {
      window.removeEventListener("storage", sync);
      window.removeEventListener("soc:edr-investigated", sync);
      window.removeEventListener("focus", sync);
    };
  }, []);

  // ─── Progress counters (session-scoped, reset on company switch) ─────────
  const [reportPassed,    setReportPassed]    = useState(false);
  // Timestamps of attacks caught this run - drives the "2 attacks in 30 minutes →
  // auto-advance" rule. caughtInWindow mirrors the count within the window for UI.
  const caughtTimesRef = useRef<number[]>([]);
  const [caughtInWindow, setCaughtInWindow] = useState(0);
  /** Server-measured response times of this training's credited catches (the stats strip's average). */
  const catchMsRef = useRef<number[]>([]);
  const [avgCatchMs, setAvgCatchMs] = useState<number | null>(null);
  /** The training could not be started (the server was unreachable): said with a retry. */
  /** CODE-012: why the training could not start (the server's own words for a refusal), false when it did. */
  const [startFailed, setStartFailed] = useState<string | false>(false);
  /** CODE-003: the next attack could not be dealt after its retries (a Retry is offered). */
  const [dealFailed, setDealFailed] = useState(false);
  /** CODE-001: the server ended the training (closed elsewhere, or the sign-in lapsed): said above the feed. */
  const [serverEndNotice, setServerEndNotice] = useState<null | ServerEnd>(null);
  /**
   * CODE-102: the training whose rows are on screen, kept after it ends so its rows can still be looked up in
   * threat intel (cleared when the feed is cleared or a new training starts).
   */
  const lastConnRef = useRef<ShiftConn | null>(null);
  /** CODE-107: the fingerprint of this tab's guest training, from its EDR case (the EDR tab asks with it). */
  const edrTrainingRef = useRef<string | null>(null);
  /** PRO-104: the running training, from Start until its report is built (a ref: no stale closure can lose it). */
  const trainingRef = useRef<RunningTraining<Difficulty | null> | null>(null);
  // Time left (ms) to catch the next attack before the oldest catch rolls out of
  // the 30-min window - null when there are no catches in the window yet.

  // Filters
  const [severityFilter, setSeverityFilter] = useState<"all" | "low" | "medium" | "high">("all");
  const [sourceFilter,   setSourceFilter]   = useState("all");
  const [userFilter,     setUserFilter]     = useState("all");
  const [hostFilter,     setHostFilter]     = useState("all");
  const [ipFilter,       setIpFilter]       = useState("all");
  const [mitreFilter,    setMitreFilter]    = useState("all");
  const [search,         setSearch]         = useState("");
  // Row 2 (User/Host/IP/MITRE) is hidden by default - beginners rarely need it
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const advancedFilterCount =
    (userFilter !== "all" ? 1 : 0) + (hostFilter !== "all" ? 1 : 0) +
    (ipFilter !== "all" ? 1 : 0) + (mitreFilter !== "all" ? 1 : 0);

  // ── live hook declared here so ALL handlers below can reference it ────────
  // Static pool mode: shuffle from benignEvents so the feed shows diverse sources
  // (EDR, O365, Firewall, Sysmon, etc.) not just AD.
  // liveRef lets onStoryComplete (called from inside the hook) reach live.startStory.
  const liveRef = useRef<import("./useLiveEvents").LiveEventsApi | null>(null);
  // Have we already armed the NEXT attack for the current incident? Reset when a
  // new incident opens (see the effect below). This enforces ONE incident at a
  // time: the next attack is armed only when the student files a passing report
  // (handleReportPassed), never automatically when a story finishes injecting.
  const armedNextRef = useRef(false);
  /** The passing report that secures the company: closing that report secures it (F1). */
  const advancePendingRef = useRef(false);
  /** Every training and every report stands alone (Tal, 2026-11-18): the report text is held in memory for
   *  this training's open incident only; a submit or the end of the training drops it. */
  const trainingIdRef  = useRef(0);
  const reportDraftRef = useRef<{ key: string; draft: ReportDraft } | null>(null);
  /** The page reloaded during a training, which ended it (F4): say so above the feed until the next start. */
  /** PRO-025: "recorded" for a training the server recorded, "unrecorded" for a guest's (or one it could not record). */
  const [reloadNotice, setReloadNotice] = useState<false | "recorded" | "unrecorded">(false);
  /**
   * Stage B1/B2: the server-side training. A signed-in learner's is recorded (dashboard_shifts); a guest's,
   * or one the records could not take, runs on the same server feed through a signed token and is not
   * recorded (said above the feed). The page never holds the story: it streams rows and asks the server.
   */
  const [serverShiftId, setServerShiftId] = useState<string | null>(null);
  /** A training the server runs but does not record: said above the feed. */
  const [unrecorded, setUnrecorded] = useState(false);
  /** The deals the learner has credited a passing report for (one incident at a time: the newest deal). */
  const creditedDealsRef = useRef<Set<number>>(new Set());
  /** The Learning-Moment debrief the server served (null when none is showing). */
  const [debrief, setDebrief] = useState<DebriefPayload | null>(null);
  /** The attack chain board's rows, returned by the grader after a credited pass. */
  const [attackChain, setAttackChain] = useState<WireRow[] | null>(null);
  /** The decoys seen this training, returned by the grader after a pass. */
  const [decoysSeen, setDecoysSeen] = useState<{ label: string; source: string; fp_explanation: string }[]>([]);
  /** Response-time coaching of the last passing report (server-measured). */
  const [lastResponseMs, setLastResponseMs] = useState<number | null>(null);

  // Per-org authored live-feed environments (migration 0044): their profiles only, read through the server
  // (SEC-008: the browser never reads content_companies, whose rows carried the attack story).
  const [orgCompanies, setOrgCompanies] = useState<OrgCompanyProfile[]>([]);
  useEffect(() => {
    let alive = true;
    fetch("/api/dashboard/org-companies", { cache: "no-store" })
      .then(r => (r.ok ? r.json() : null))
      .then((d: { companies?: OrgCompanyProfile[] } | null) => { if (alive && Array.isArray(d?.companies)) setOrgCompanies(d.companies); })
      .catch(() => { /* a guest or an offline page keeps the built-in companies */ });
    return () => { alive = false; };
  }, []);
  const orgCompanyMap = useMemo(() => new Map(orgCompanies.map(c => [c.id, c])), [orgCompanies]);
  const orgCompanyProfiles = useMemo(
    () => orgCompanies.map(c => ({ ...(c as unknown as CompanyProfile), events: [] })),
    [orgCompanies],
  );

  // Profiles are light (companyProfilesMeta) and stay in the initial bundle.
  const resolveProfile = (id: string): CompanyProfile => {
    const o = orgCompanyMap.get(id);
    if (o) return { ...(o as unknown as CompanyProfile), events: [] };
    return getCompanyProfile(id);
  };
  const resolveSources = (id: string): { value: string; label: string }[] => {
    const o = orgCompanyMap.get(id);
    if (!o) return getSourcesForCompany(id);
    const active = o.architecture?.sources ?? [];
    return [{ value: "all", label: "All Sources" }, ...SOURCES.filter(s => s.value !== "all" && active.includes(s.value))];
  };

  // Native-format logs: the server renders each row's record in its product's own format (wire row `native`).
  const nativeRender = useMemo<NativeRenderer>(() => ev => (ev as WireRow).native ?? null, []);
  const selectedCompany = useMemo(() => resolveProfile(selectedCompanyId), [selectedCompanyId, orgCompanyMap]); // eslint-disable-line react-hooks/exhaustive-deps

  const live = useLiveEvents();
  liveRef.current = live;

  /** A request to the running training's server routes (null when the training or the network is gone). */
  const shiftCall = async <T,>(action: string, init: { method?: "GET" | "POST"; body?: Record<string, unknown>; query?: string } = {}): Promise<T | null> => {
    const c = live.conn();
    if (!c) return null;
    // PRO-021: the offsets the rows arrived with, so every after-the-fact view shows the feed's own times.
    const r = await shiftRequest<T>(c, action, { ...init, clock: live.clock() });
    return r.ok ? r.data : null;
  };
  const elapsedQ = () => `elapsed=${Math.floor(live.elapsed())}`;

  // Verify with IT, a threat-intel lookup and the hint tiers: asked of the server, row by opaque id.
  const itVerify = useMemo(() => async (rowId: string) => {
    const r = await shiftCall<{ result: "confirmed" | "unverified"; message: string }>("it-verify", { method: "POST", body: { rowId, elapsed: Math.floor(live.elapsed()) } });
    if (!r) throw new Error("unavailable");
    return r;
  }, [serverShiftId]); // eslint-disable-line react-hooks/exhaustive-deps
  const intelLookup = useMemo<IntelLookup>(() => async (q: Parameters<IntelLookup>[0]) => {
    // CODE-102: also after the end (the rows stay on screen), with a timeout; a failure is reported, never hidden.
    const running = live.conn();
    if (running) lastConnRef.current = running;
    const { result, report } = await lookupIntel<IntelReport>(running ?? lastConnRef.current, q, live.elapsed(), live.clock());
    // An answer with no record stores null (the drawer says so); a failure stores nothing (the panel offers Retry).
    if (result === "ok") {
      const key = intelReportKey(q.type, normalizeIoc(q.type, q.value));
      setIntelReports(m => ({ ...(m ?? {}), [key]: report, ...(report ? { [intelReportKey(report.type, report.value)]: report } : {}) }));
    }
    return result;
  }, [serverShiftId]); // eslint-disable-line react-hooks/exhaustive-deps
  const intelServed = useMemo(() => ({ retry: intelLookup }), [intelLookup]);
  const loadHint = useMemo<HintLoader>(() => async () => {
    const r = await shiftCall<{ tactic: string | null; category: string | null }>("hint", { query: elapsedQ() });
    return { tactic: r?.tactic ?? null, category: (r?.category ?? null) as Awaited<ReturnType<HintLoader>>["category"] };
  }, [serverShiftId]); // eslint-disable-line react-hooks/exhaustive-deps

  // SIEM + EDR are one product (Tal, 2026-12-01: "the EDR event must match the event"). The server builds the
  // endpoint view of every host with endpoint rows in the feed, attack and noise alike, from those rows as the
  // feed received them, and sends it WITHOUT any answer (SEC-004). The page stashes it for the EDR tab
  // (localStorage holds that answer-free fleet only) and follows it while the tab is in use.
  const edrFollowRef = useRef(false);
  /** The host the analyst asked the EDR to open (a row's "Investigate this host in EDR"), null for the header's. */
  const edrFocusRef = useRef<string | null>(null);
  /** CODE-303: only the newest request writes the stash, so an older (slower) answer never overwrites a newer one. */
  const edrSeqRef = useRef(0);
  /** The open request the EDR tab is waiting for (its marker is pending until a newer-or-equal answer lands). */
  const edrPendingRef = useRef<{ host: string | null; nonce: string } | null>(null);
  const refreshEdrCase = async (host: string | null): Promise<EdrInvestigation | null> => {
    const seq = ++edrSeqRef.current;
    let tz = "";
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone ?? ""; } catch { /* the server's clock then */ }
    const q = `${elapsedQ()}${host ? `&host=${encodeURIComponent(host)}` : ""}${tz ? `&tz=${encodeURIComponent(tz)}` : ""}`;
    const r = await shiftCall<{ investigation: EdrInvestigation | null; investigations?: EdrInvestigation[]; focus?: string | null }>("edr", { query: q });
    if (seq !== edrSeqRef.current) return null;   // a newer request owns the stash and the marker
    const inv = r?.investigation ?? null;
    const list = r?.investigations ?? (inv ? [inv] : []);
    if (inv?.decide?.training) edrTrainingRef.current = inv.decide.training;
    try {
      if (r) {
        if (list.length) lsSet(EDR_CASE_KEY, JSON.stringify(list));
        else lsRemove(EDR_CASE_KEY);
      }
      // The EDR tab waits on this marker (no tab race): the host to open, once the fleet above is stored. The
      // newest answer settles the newest open request (asked for the same host).
      const pending = edrPendingRef.current;
      if (pending) {
        edrPendingRef.current = null;
        lsSet(EDR_FOCUS_KEY, JSON.stringify({ host: pending.host ?? r?.focus ?? null, nonce: pending.nonce, pending: false, ...(r ? {} : { failed: true }) }));
      }
    } catch { /* storage blocked: the EDR tab stays on what it has */ }
    return inv;
  };
  // The "new EDR detections" count: endpoint detections that ARRIVED since the console was last opened, noise
  // and attack alike (counted by row, not by event time: a row's time is when it happened, which is earlier
  // than when the feed received it).
  const [edrSeen, setEdrSeen] = useState<ReadonlySet<string>>(() => new Set());
  const edrAlertCount = useMemo(
    () => newEndpointDetections(live.events, edrSeen),
    [live.events, edrSeen],
  );
  const followTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const lastFollowRef = useRef(0);
  /** Endpoint rows in the feed: the EDR tab is refreshed when this grows. */
  const endpointRowCount = useMemo(() => live.events.filter(isEndpointRow).length, [live.events]);
  /** Open the EDR console on `host` (null: the newest endpoint detection's host). The tab is opened by the caller. */
  const openEdr = (host: string | null) => {
    setEdrSeen(seenEndpointDetections(live.events));
    edrFollowRef.current = true;
    edrFocusRef.current = host;
    const nonce = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    edrPendingRef.current = { host, nonce };
    try { lsSet(EDR_FOCUS_KEY, JSON.stringify({ host, nonce, pending: true })); } catch { /* the tab falls back to the stash */ }
    lastFollowRef.current = Date.now();
    void refreshEdrCase(host).then(inv => {
      if (!inv) return;
      // Defer any missed-attack debrief while they investigate in EDR. A safety cap
      // releases it after 20 min so an abandoned EDR tab can't hold it forever.
      setInvestigatingInEdr(true);
      if (edrPauseCapRef.current) clearTimeout(edrPauseCapRef.current);
      edrPauseCapRef.current = setTimeout(() => setInvestigatingInEdr(false), 1_200_000);
    });
  };
  /** A feed row's "Investigate this host in EDR": every endpoint row with a host, noise and attack alike. */
  const soloEdrPivot = useMemo<EdrPivot>(() => ({
    canOpen: ev => sessionStartedAt !== null && isEndpointRow(ev as WireRow),
    open: ev => {
      if (!ev.hostname) return;
      window.open(`/edr?case=live&host=${encodeURIComponent(ev.hostname)}`, EDR_TAB);
      openEdr(ev.hostname);
    },
  }), [sessionStartedAt, live.events]); // eslint-disable-line react-hooks/exhaustive-deps

  // E-09: the "contained in EDR" banner reflects only THIS shift's hosts (those in the feed).
  const sessionContained = useMemo(() => {
    if (edrContained.length === 0) return [];
    const hosts = new Set<string>();
    for (const e of live.events) if (e.hostname) hosts.add(e.hostname);
    return edrContained.filter(h => hosts.has(h));
  }, [edrContained, live.events]);

  // A new attack dealt: the per-incident state resets, so each incident is a discrete "handle it, report it,
  // next" unit (the deal count is all the page knows of an incident).
  const prevDealsRef = useRef(0);
  useEffect(() => {
    if (live.deals === prevDealsRef.current) return;
    prevDealsRef.current = live.deals;
    setReportPassed(false);
    armedNextRef.current = false;
    setInvestigatingInEdr(false);
    if (edrPauseCapRef.current) { clearTimeout(edrPauseCapRef.current); edrPauseCapRef.current = null; }
    try { lsRemove("soc_edr_investigated"); } catch { /* ignore */ }
    setEdrInvestigated(false);
  }, [live.deals]); // eslint-disable-line react-hooks/exhaustive-deps

  // The server says an uncaught attack's debrief is due: unless the analyst is working (report or EDR open),
  // pause the feed and show what it was (fetched now, never earlier).
  /** The deal whose debrief was shown (one debrief per attack, even while the next deal is on its way). */
  const debriefDealRef = useRef(0);
  // CODE-009: keyed on whether a training runs, not on its start time (which used to move every paused second
  // and re-sent the request each second).
  const sessionRunning = sessionStartedAt !== null;
  useEffect(() => {
    if (!live.debriefDue || debrief || !sessionRunning || showReportModal || investigatingInEdr) return;
    if (debriefDealRef.current === live.deals) return;
    let alive = true;
    const deal = live.deals;
    void shiftCall<{ debrief: DebriefPayload }>("debrief", { query: elapsedQ() }).then(r => {
      if (!alive || !r?.debrief || debriefDealRef.current === deal) return;
      debriefDealRef.current = deal;
      live.pause();
      setDebrief(r.debrief);
      missedRef.current.push({ title: r.debrief.title, techniques: r.debrief.techniques, tell: r.debrief.tell });
    });
    return () => { alive = false; };
  }, [live.debriefDue, debrief, sessionRunning, showReportModal, investigatingInEdr]); // eslint-disable-line react-hooks/exhaustive-deps

  // While the EDR tab is open, follow the fleet as new endpoint rows arrive (other rows change no host view):
  // CODE-303, coalesced to one request at most every few seconds, and stopped once the EDR tab is gone (it
  // writes a heartbeat while open).
  useEffect(() => {
    if (!edrFollowRef.current || sessionStartedAt === null || endpointRowCount === 0 || followTimerRef.current) return;
    const wait = Math.max(0, lastFollowRef.current + EDR_FOLLOW_MS - Date.now());
    followTimerRef.current = setTimeout(() => {
      followTimerRef.current = null;
      if (!edrFollowRef.current) return;
      if (!edrTabAlive()) { edrFollowRef.current = false; return; }
      lastFollowRef.current = Date.now();
      void refreshEdrCase(edrFocusRef.current);
    }, wait);
  }, [endpointRowCount]); // eslint-disable-line react-hooks/exhaustive-deps


  // ── Mark dashboard activity (for streak + last-session), but do NOT feed the
  //    rank pool ─────────────────────────────────────────────────────────────
  // PM audit F3: the dashboard is the one ungated surface, so its practice XP
  // must not move Rank/level (which the B2B leaderboard reads). The session is
  // still recorded - appendDashboardSession() in useLiveEvents persists it for
  // history, stats, and the streak; migration 0035 keeps that XP out of
  // profiles.xp server-side. We only stamp last-session here so the optimistic
  // local rank stays in agreement with the server-authoritative total.
  const prevSessionXpRef = useRef(0);
  useEffect(() => {
    const delta = live.sessionXp - prevSessionXpRef.current;
    if (delta > 0 && typeof window !== "undefined") {
      setLastSession(new Date().toISOString());
    }
    prevSessionXpRef.current = live.sessionXp;
  }, [live.sessionXp]);

  // ── Readiness (F6): has this learner cleared any room yet? ─────────────────
  // Re-read when the account's progress finishes loading (P5-14): a single read
  // at mount saw the pre-hydration (empty) store, so an experienced student was
  // greeted with "New here? Start with the fundamentals".
  const progressSnap = useProgressSnapshot();
  useEffect(() => {
    setClearedCompanies(getClearedCompanies());
    try {
      const rp = getRoomProgress() as Record<string, { completedAt?: string }>;
      const anyDone = Object.values(rp).some(r => !!r.completedAt);
      setRoomReady(anyDone);
    } catch { setRoomReady(true); /* fail open - never nag on corrupt data */ }
    if (typeof window !== "undefined") {
      setReadinessDismissed(lsGet("soc:dashboard-readiness-dismissed") === "1");
    }
  }, [progressSnap.version, progressSnap.ready]);
  const dismissReadiness = () => {
    setReadinessDismissed(true);
    try { lsSet("soc:dashboard-readiness-dismissed", "1"); } catch { /* ignore */ }
  };

  // ── On mount: restore saved company + pick the opening modal ──────────────
  // The feed stays IDLE - no story is armed and nothing streams until the
  // student presses Start Training. That's the whole gate: no logs, and no
  // telemetry to the EDR, before the shift begins.
  useEffect(() => {
    if (typeof window === "undefined") return;
    const saved       = lsGet(COMPANY_KEY);
    const seenWelcome  = lsGet(WELCOME_KEY);

    if (saved && saved !== "nexacorp") setSelectedCompanyId(saved);

    // Clean slate: a fresh Dashboard load has no live shift, so lock the EDR
    // and drop any stale cross-tab handoff from a previous session. This is what
    // keeps a lingering localStorage flag from leaving /edr reachable.
    setTrainingActive(false);
    try {
      lsRemove(EDR_CASE_KEY);
      lsRemove(EDR_FOCUS_KEY);
      lsRemove("soc_edr_investigated");
    } catch { /* ignore */ }

    // First visit: the briefing. Its "Start my shift" opens the setup dialog (organisation + level) and
    // that dialog's Start begins the shift: two clicks to the first log, no separate company selector.
    if (!seenWelcome) setShowWelcome(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);   // intentionally runs once on mount only

  // ── Handlers ─────────────────────────────────────────────────────────────
  /** The one way to set up a training: organisation (when more than one is open) + level, then Start. */
  const openSetup = () => { setStartFailed(false); setShowTrainingModal(true); };
  const handleCloseWelcome = () => {
    lsSet(WELCOME_KEY, "1");
    setShowWelcome(false);
    openSetup();
  };
  /** Escape on the briefing dismisses it without opening the setup (the analyst may want to look around). */
  const dismissWelcome = () => { lsSet(WELCOME_KEY, "1"); setShowWelcome(false); };

  /** Briefing → guided tour. Dismiss the modal FIRST so the two never overlap. */
  const handleTakeTour = () => {
    lsSet(WELCOME_KEY, "1");
    setShowWelcome(false);
    startDashboardTour();
  };

  /** A shift that ends closes what was open for it: the attack-chain board, the resume prompt,
   *  the debrief, and the EDR tab's handoff (that tab locks on the training flag). */
  const closeShiftWindows = () => {
    setShowChainBoard(false);
    setShowResumePrompt(false);
    setInvestigatingInEdr(false);
    setDebrief(null);
    edrFollowRef.current = false;
    try { lsRemove(EDR_CASE_KEY); lsRemove(EDR_FOCUS_KEY); } catch { /* ignore */ }
  };

  // ── A guest's training history: sealed by the server (it names no story and cannot be replayed as a
  //    training), kept only for the next draw's anti-repeat (PRO-022: no old guest tokens in storage) ──
  const rememberGuestHistory = (sealed: unknown) => {
    if (typeof sealed !== "string" || !sealed) return;
    try { lsSet(GUEST_HISTORY_KEY, JSON.stringify(sealed)); } catch { /* storage blocked: the next draw simply has no history */ }
  };
  const guestHistory = (): string | undefined => {
    try {
      const raw = lsGet(GUEST_HISTORY_KEY);
      const v = raw ? JSON.parse(raw) as unknown : null;
      if (typeof v === "string") return v;
      // An older page kept a list of tokens here: dropped, never sent again.
      if (raw) lsRemove(GUEST_HISTORY_KEY);
    } catch { /* ignore */ }
    return undefined;
  };

  /**
   * Close the running training on the server and build its end-of-training report from the server's own facts
   * (presented, caught, missed, catch time, XP: SEC-012, GRADE-015). Null when no training runs. The page's own
   * pieces (graded reports, rows opened, EDR investigations) join them.
   */
  const closeTraining = async (endedBy: SessionEnd): Promise<SessionReport | null> => {
    // PRO-104 / CODE-001 / CODE-004: the training comes from a ref (never this render's state), the feed stops
    // before /end, and the page's counts are copied before the caller clears them (shiftClient.ts).
    lastConnRef.current = live.conn() ?? trainingRef.current?.conn ?? lastConnRef.current;
    const closed = await closeTrainingFlow<MissedAttack, GradedReport, Difficulty | null>(trainingRef, live, {
      credited: creditedDealsRef.current, missed: missedRef.current, graded: gradedRef.current,
    });
    if (!closed) return null;
    const { training, elapsed, opened, numbers } = closed;
    rememberGuestHistory(closed.history);
    const endedAt = Date.now();
    const report = buildSessionReport({
      company: training.company, difficulty: training.difficulty,
      // The report's duration is the training's own (streamed) time, as the countdown showed it (CODE-006).
      startedAt: endedAt - Math.min(elapsed, SESSION_LIMIT_MS),
      endedAt, endedBy,
      presented: numbers.presented, caught: numbers.caught,
      missed: numbers.missed, reports: numbers.graded,
      eventsOpened: opened, responseTargetSec: RESPONSE_TARGET_SECONDS, edrInvestigations: edrIncidentsRef.current.size,
      xp: numbers.xp,
    });
    // CODE-301: the server's review of every EDR call of the training.
    const review = parseEdrReview(closed.facts?.edrReview);
    if (review.length) report.edrReview = review;
    // History, stats and the streak (a guest's in this browser; a signed-in learner's row is the server's).
    appendDashboardSession({
      type: "dashboard", date: new Date().toISOString(), xpEarned: report.facts.xp,
      detectRate: report.facts.presented > 0 ? Math.round((report.facts.caught / report.facts.presented) * 100) : 0,
      fnCount: report.facts.missed.length, avgCatchMs: numbers.avgCatchMs,
      attacksCaughtCount: report.facts.caught, attacksPresentedCount: report.facts.presented,
      eventsOpenedCount: opened, durationMs: elapsed,
    }, Number.MAX_SAFE_INTEGER);
    return report;
  };
  /** Leaving the page mid-training closes it on the server (best effort, no report on screen). */
  const endBeacon = () => {
    const c = liveRef.current?.conn();
    if (!c) return;
    try {
      void fetch(`/api/dashboard/shift/${encodeURIComponent(c.id)}/end`, {
        method: "POST", keepalive: true, headers: { "Content-Type": "application/json", ...shiftHeaders(c) },
        body: JSON.stringify({ elapsed: Math.floor(liveRef.current?.elapsed() ?? 0), eventsOpenedCount: liveRef.current?.eventsOpenedCount ?? 0 }),
      }).catch(() => { /* the server closes an abandoned training on its own */ });
    } catch { /* ignore */ }
    liveRef.current?.stop();
  };

  const handleSelectCompany = (id: string) => {
    // Switching company ends the running shift: it is closed and reported first.
    if (trainingRef.current) void closeTraining("manual").then(showTrainingReport);
    reportDraftRef.current = null;
    setSelectedCompanyId(id);
    lsSet(COMPANY_KEY, id);
    setShowCompanySelector(false);
    setSourceFilter("all");
    setReportPassed(false);
    caughtTimesRef.current = [];
    creditedDealsRef.current.clear();
    setCaughtInWindow(0);
    // Picking a company does NOT start the feed - it waits for Start Training.
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);
    closeShiftWindows();
    if (sessionStartedAt === null) live.stop();
    // PRO-111: nothing of the previous company's training stays on screen (its rows, an open record, banners).
    live.clearFeed();
    lastConnRef.current = null;
    setEdrInvestigated(false);
    setAttackChain(null);
    setDealFailed(false);
    setNoMoreAttacks(false);
  };

  const hasActiveFilters =
    severityFilter !== "all" || sourceFilter !== "all" ||
    userFilter !== "all" || hostFilter !== "all" ||
    ipFilter !== "all" || mitreFilter !== "all" || search !== "";

  const clearAllFilters = () => {
    setSeverityFilter("all"); setSourceFilter("all");
    setUserFilter("all"); setHostFilter("all");
    setIpFilter("all"); setMitreFilter("all");
    setSearch("");
  };

  // Snapshot of the live filter state - what a saved-search preset captures.
  const filterSnapshot: FilterSnapshot = {
    search, severityFilter, sourceFilter, userFilter, hostFilter, ipFilter, mitreFilter,
  };
  // Apply a saved preset back onto the filter state (and reveal row 2 if it
  // carries any advanced filter, so the applied state is actually visible).
  const applyFilterSnapshot = (s: FilterSnapshot) => {
    setSearch(s.search);
    setSeverityFilter(s.severityFilter);
    setSourceFilter(s.sourceFilter);
    setUserFilter(s.userFilter);
    setHostFilter(s.hostFilter);
    setIpFilter(s.ipFilter);
    setMitreFilter(s.mitreFilter);
    if (s.userFilter !== "all" || s.hostFilter !== "all" || s.ipFilter !== "all" || s.mitreFilter !== "all") {
      setShowAdvancedFilters(true);
    }
  };

  // No "Threat Level" KPI (F-05, Stage A): it rose when the attack's rows landed, a gauge of
  // "is the attack here now" that the no-hints design does not allow.

  // Dynamic filter options - populated from whatever is currently in the feed
  const filterOptions = useMemo(() => {
    const users  = Array.from(new Set(live.events.map(e => e.user_email).filter(Boolean))) as string[];
    const hosts  = Array.from(new Set(live.events.map(e => e.hostname).filter(Boolean)))  as string[];
    const ips    = Array.from(new Set(live.events.map(e => e.src_ip).filter(Boolean)))    as string[];
    // Only techniques a row SHOWS (a detection's tag), never a raw log's hidden mapping (TOOL-001).
    const mitres = visibleMitreOptions(live.events, mitreFilter);
    return { users, hosts, ips, mitres };
  }, [live.events, mitreFilter]);

  // ── Company progression helpers ───────────────────────────────────────────
  const nextCompanyId = COMPANY_ORDER[COMPANY_ORDER.indexOf(selectedCompanyId) + 1] ?? null;
  const nextCompany   = nextCompanyId ? COMPANY_PROFILES.find(c => c.id === nextCompanyId) ?? null : null;

  const handleClearCompany = () => {
    // The server already secured it (GRADE-015: user_progress.cleared_companies is written by the grader for a
    // signed-in learner); this mirrors it locally so the next company unlocks at once (a guest's stays local).
    addClearedCompany(selectedCompanyId);
    setClearedCompanies(getClearedCompanies());
    setShowClearedModal(true);
  };

  const handleClearedContinue = () => {
    setShowClearedModal(false);
    // The secured shift's report first; closing it moves on to the next company.
    if (pendingReportRef.current) {
      advanceAfterReportRef.current = true;
      showTrainingReport(pendingReportRef.current);
      pendingReportRef.current = null;
      return;
    }
    if (nextCompanyId) handleSelectCompany(nextCompanyId);
  };

  const showTrainingReport = (r: SessionReport | null) => {
    if (!r) return;
    setTrainingReport(r);
    setLastReport(r);
    try { lsSet(LAST_REPORT_KEY, JSON.stringify(r)); } catch { /* ignore */ }
  };
  /** End the training now (time is up, or the analyst ends it) and show its report. */
  const finishTraining = (endedBy: SessionEnd) => {
    advancePendingRef.current = false;
    reportDraftRef.current = null;     // the training ended: its report text goes with it
    void closeTraining(endedBy).then(showTrainingReport);
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);
    closeShiftWindows();
    setShowReportModal(false);
    setPausedForReport(false);
    setReportPassed(false);      // PRO-111: "Report Submitted" belongs to the training that ended
    setDealFailed(false);
    setNoMoreAttacks(false);
    caughtTimesRef.current = [];
    creditedDealsRef.current.clear();
    setCaughtInWindow(0);
    timeUpRef.current = false;
    setTimeUp(false);
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
  };
  /** Time is up: a report being written can still be filed (the feed stops); otherwise the training ends now. */
  const onTimeUpRef = useRef<() => void>(() => {});
  onTimeUpRef.current = () => {
    if (showReportModal) { setTimeUp(true); live.pause(); return; }
    finishTraining("time");
  };
  const closeTrainingReport = () => {
    setTrainingReport(null);
    if (advanceAfterReportRef.current) {
      advanceAfterReportRef.current = false;
      // F12: Mission Complete said "Start <next>": after its report, the next organisation's setup opens.
      if (nextCompanyId) { handleSelectCompany(nextCompanyId); openSetup(); }
    }
  };
  const newTrainingFromReport = () => {
    const next = advanceAfterReportRef.current ? nextCompanyId : null;
    advanceAfterReportRef.current = false;
    setTrainingReport(null);
    if (next) handleSelectCompany(next);
    // A new training starts from the level choice, never silently on the last level (QA 2026-11-12).
    openSetup();
  };

  /** The training secured the company (the server said so on its second credited catch, or when every dealt attack
   *  was caught and no further attack could be dealt, ENG-012): end the shift and show Mission Complete, then the
   *  training report. */
  const autoAdvanceCompany = () => {
    live.addXp(MISSION_BONUS_XP);  // reward the completed mission (session XP)
    const caughtNow = creditedDealsRef.current.size;
    const complete = caughtNow < ADVANCE_CATCHES;
    setClearedComplete(complete ? caughtNow : null);
    setNoMoreAttacks(false);
    // PRO-024: a company secured before needs no Company Secured window again: the training report shows at once.
    const securedBefore = clearedCompanies.includes(selectedCompanyId);
    void closeTraining(complete ? "complete" : "secured").then(r => {
      // Mission Complete may already be closed: then the report shows at once.
      if (showClearedRef.current) pendingReportRef.current = r; else showTrainingReport(r);
    });
    timeUpRef.current = false;
    setTimeUp(false);
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);   // lock the EDR console again
    closeShiftWindows();
    // F1: nothing of the shift stays open behind Mission Complete (report drawer, its pause, the chain).
    reportDraftRef.current = null;
    setShowReportModal(false);
    setPausedForReport(false);
    setReportPassed(false);      // PRO-111
    setDealFailed(false);
    setAttackChain(null);
    caughtTimesRef.current = [];
    creditedDealsRef.current.clear();
    setCaughtInWindow(0);
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
    if (!securedBefore) handleClearCompany();       // Company-Secured modal → unlock next
  };

  // ── Start training ─────────────────────────────────────────────────────────────
  /** The training's next attack (after a pass, or a debrief): dealt by the server, which never sends it. */
  const dealNext = async (fromReport = false): Promise<boolean> => {
    const c = live.conn();
    if (!c) return false;
    setDealFailed(false);
    // CODE-003: a network blip or a cold start must not end the training's attacks: retried, then a Retry.
    const { outcome, last } = await dealWithRetry(() => {
      const now = live.conn();
      return now ? shiftRequest(now, "next", { method: "POST", body: { elapsed: Math.floor(live.elapsed()) }, clock: live.clock() }) : Promise.resolve({ ok: false, status: 410, data: null });
    });
    const r = last.data as { ok?: boolean; token?: string; history?: string; done?: boolean; secured?: boolean } | null;
    if (outcome === "dealt" && r?.done) {
      // ENG-012: no further attack this training (it would open too late). Every dealt attack caught: complete.
      if (r.token) live.setToken(r.token);
      if (r.secured) {
        // From the passed report: closing it secures the company (F1, one window at a time); otherwise at once.
        if (fromReport) advancePendingRef.current = true; else autoAdvanceCompany();
      } else {
        setNoMoreAttacks(true);
      }
      return false;
    }
    if (outcome === "dealt") {
      if (r?.token) live.setToken(r.token);
      rememberGuestHistory(r?.history);
      live.pollNow();
      return true;
    }
    // The next deal may be asked again (a Retry, or the next passing report / debrief).
    armedNextRef.current = false;
    if (outcome === "failed" && live.conn()) setDealFailed(true);
    return false;
  };
  const retryDeal = () => {
    if (armedNextRef.current) return;
    armedNextRef.current = true;
    void dealNext();
  };

  const handleStartTraining = async (difficulty: Difficulty, companyOverride?: string) => {
    const company = companyOverride ?? selectedCompanyId;
    if (companyOverride && companyOverride !== selectedCompanyId) setSelectedCompanyId(companyOverride);
    // Stage B2: every training is run by the server, a guest's too (a signed token, recorded nowhere).
    let started: { shiftId?: string; token?: string; history?: string; recorded?: boolean } | null = null;
    let failStatus = 0;
    let failBody: unknown = null;
    try {
      const res = await fetch("/api/dashboard/shift", {
        method: "POST", headers: { "Content-Type": "application/json" }, cache: "no-store",
        // Signed in too (ENG-008): the server reads it only if it cannot record this training.
        body: JSON.stringify({ companyId: company, difficulty, history: guestHistory() }),
      });
      if (res.ok) started = await res.json();
      else { failStatus = res.status; failBody = await res.json().catch(() => null); }
    } catch { started = null; }
    // CODE-012: a refusal says why (too many trainings, unknown company, sign-in), not "check your connection".
    if (!started?.shiftId || (started.shiftId === "guest" && !started.token)) { setStartFailed(startFailureMessage(failStatus, failBody)); return; }
    setStartFailed(false);
    const conn: ShiftConn = started.shiftId === "guest" ? { id: "guest", token: started.token } : { id: started.shiftId };
    trainingRef.current = { startedAt: Date.now(), difficulty, company: resolveProfile(company).name, conn };
    lastConnRef.current = conn;
    edrTrainingRef.current = null;
    setDealFailed(false);
    setNoMoreAttacks(false);
    setServerEndNotice(null);
    setServerShiftId(started.recorded ? started.shiftId : null);
    // A signed-in learner whose training the server could not record is told so above the feed.
    setUnrecorded(!!authUser && !started.recorded);
    rememberGuestHistory(started.history);
    const startedAt = Date.now();
    setReloadNotice(false);
    advancePendingRef.current = false;
    trainingIdRef.current += 1;        // a new training: no report text carries over
    reportDraftRef.current = null;
    setSessionStartedAt(startedAt);
    setSessionDifficulty(difficulty);
    setSessionElapsed(0);
    gradedRef.current = [];
    missedRef.current = [];
    edrIncidentsRef.current = new Set();
    catchMsRef.current = [];
    timeUpRef.current = false;
    setTimeUp(false);
    // Open the shift: this is the ONLY thing that starts the feed and unlocks the EDR console.
    setTrainingActive(true);
    armedNextRef.current = false;   // fresh session - next attack arms only after the first report
    caughtTimesRef.current = [];
    creditedDealsRef.current.clear();
    setCaughtInWindow(0);
    // Clean per-shift page state (QA-DASH-5).
    setReportPassed(false);
    setShowReportModal(false);
    setShowChainBoard(false);
    setPausedForReport(false);
    setShowResumePrompt(false);
    setInvestigatingInEdr(false);
    setDebrief(null);
    debriefDealRef.current = 0;
    setAttackChain(null);
    setDecoysSeen([]);
    setIntelReports(null);
    setLastResponseMs(null);
    setEdrSeen(new Set());
    edrFollowRef.current = false;
    edrFocusRef.current = null;
    edrPendingRef.current = null;
    if (edrPauseCapRef.current) { clearTimeout(edrPauseCapRef.current); edrPauseCapRef.current = null; }
    prevDealsRef.current = 1;
    try {
      lsRemove("soc_edr_investigated");
      lsRemove(EDR_CASE_KEY);
      lsRemove(EDR_FOCUS_KEY);
    } catch { /* ignore */ }
    setEdrInvestigated(false);
    live.start(conn);
    // F4: a refresh mid-shift ends the training honestly (the marker says one was running).
    // `r`: whether the server records this training (PRO-025: the reload notice says so truthfully).
    try { ssSet("soc_dash_session", JSON.stringify({ c: company, d: difficulty, t: startedAt, r: !!started.recorded })); } catch { /* ignore */ }
  };

  // QA-DASH-8: leaving the Dashboard (tab hidden for good, or unmount) closes the running training.
  useEffect(() => {
    const save = () => { endBeacon(); setTrainingActive(false); };
    window.addEventListener("pagehide", save);
    return () => { window.removeEventListener("pagehide", save); save(); };
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // F4 (Stage A, 2026-11-18): a page refresh mid-shift ENDS that training honestly (the server closes it). A true
  // resume can now be built on the server's record (B2), but it is not part of this change.
  const resumedRef = useRef(false);
  useEffect(() => {
    if (resumedRef.current) return;
    resumedRef.current = true;
    let saved: { c?: string; d?: Difficulty; t?: number; r?: boolean } | null = null;
    try {
      const raw = ssGet("soc_dash_session");
      if (raw) saved = JSON.parse(raw);
    } catch { saved = null; }
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
    if (saved && typeof saved.c === "string" && (saved.d === "easy" || saved.d === "medium" || saved.d === "hard")) {
      if (saved.c !== selectedCompanyId) setSelectedCompanyId(saved.c);
      setReloadNotice(saved.r === true ? "recorded" : "unrecorded");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /**
   * Dismiss the positive "Learning Moment" debrief and CONTINUE the shift. This is never a fail: no XP is
   * clawed back. The next attack is dealt (it reaches the feed 2-3 minutes later) and the feed resumes.
   */
  const handleContinueFromDebrief = async () => {
    setDebrief(null);
    if (!armedNextRef.current) {
      armedNextRef.current = true;
      await dealNext();
    }
    live.resume(); // the debrief paused the feed; pick the shift back up
  };

  // ── Report ⇄ feed pause/resume ────────────────────────────────────────────
  /** Open the incident report - auto-pause the live feed while they write. */
  const openReport = () => {
    if (live.isStreaming) { live.pause(); setPausedForReport(true); }
    setShowReportModal(true);
  };
  /** Close the report - if we paused the feed for it, ask before resuming. */
  const closeReport = () => {
    setShowReportModal(false);
    setShowChainBoard(false);
    // The report that secured the company: closing it secures it (F1, one window at a time).
    if (advancePendingRef.current) { advancePendingRef.current = false; autoAdvanceCompany(); return; }
    // Time ran out while the report was open: closing it ends the training.
    if (timeUpRef.current) { finishTraining("time"); return; }
    // No training running (F1): nothing to resume.
    if (sessionStartedAt === null) { setPausedForReport(false); return; }
    if (pausedForReport) setShowResumePrompt(true);
  };
  const resumeShift = () => {
    setPausedForReport(false); setShowResumePrompt(false);
    if (sessionStartedAt !== null) live.resume();   // never restart a feed with no training (F1)
  };
  const stayPaused  = () => { setPausedForReport(false); setShowResumePrompt(false); };

  // Each incident the analyst took into the EDR console (the training report counts them).
  useEffect(() => {
    if (edrInvestigated && sessionStartedAt !== null) edrIncidentsRef.current.add(String(live.deals));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edrInvestigated]);

  // The 30-minute countdown reads the feed's own clock (CODE-006): it stops while the feed is paused, also in a
  // background tab whose timers the browser throttles, and it is the clock the server bounds.
  const countedSec = useTrainingCountdown(sessionRunning, () => live.elapsed(), SESSION_LIMIT_MS, () => {
    if (!timeUpRef.current) { timeUpRef.current = true; onTimeUpRef.current(); }
  });
  useEffect(() => { setSessionElapsed(countedSec); }, [countedSec]);

  // CODE-001: the server ended the training (closed in another tab or by the page's own beacon, gone, or the
  // sign-in lapsed): close it here too, with its report, and say why.
  useEffect(() => {
    if (!live.serverEnd) return;
    setServerEndNotice(live.serverEnd);
    // CODE-108: the report says the server ended it (or the sign-in lapsed), never "You ended the training".
    if (trainingRef.current) finishTraining(live.serverEnd === "signed-out" ? "signed-out" : "server");
  }, [live.serverEnd]); // eslint-disable-line react-hooks/exhaustive-deps

  // CODE-013: a guest's EDR tab asks this tab for the training's token (never stored).
  // CODE-107: only for an ask about this tab's own training.
  useEffect(() => answerShiftTokenRequests(() => {
    const token = liveRef.current?.conn()?.token;
    return token && edrTrainingRef.current ? { token, training: edrTrainingRef.current } : null;
  }, token => liveRef.current?.setToken(token)), []);

  // Time left of the 30-minute training (a countdown), amber in its last five minutes.
  const remainingSec = Math.max(0, SESSION_LIMIT_MS / 1000 - sessionElapsed);
  const sessionClock = `${String(Math.floor(remainingSec / 60)).padStart(2, "0")}:${String(remainingSec % 60).padStart(2, "0")}`;
  const timeLow = remainingSec <= SESSION_WARN_MS / 1000;

  // Is the viewport wide enough to show the console and the report drawer
  // side by side? Tracked in state (not a Tailwind breakpoint class) because
  // the shift is applied as an inline pixel value - see the wrapper below.
  const [isWideViewport, setIsWideViewport] = useState(false);
  useEffect(() => {
    const mq = window.matchMedia("(min-width: 1024px)");
    const update = () => setIsWideViewport(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const handleXpAward = (_delta: number) => {
    // Stub - AttackChainBoard requires an onXpAward prop but doesn't currently
    // award XP itself; it's a read-only reconstruction view after a catch.
  };

  return (
    /* While the incident-report drawer is open the whole console shifts left by
       the drawer's width instead of sitting underneath it. Overlaying still hid
       the right-hand table columns (LEVEL / RULE ID) exactly when the analyst
       needs them to quote evidence. Pushing re-flows the feed into the
       remaining space so NO log data is ever covered. Only from lg up - below
       that the drawer is full-width and side-by-side isn't possible anyway. */
    <div
      className="transition-[padding] duration-300 ease-out"
      style={{ paddingRight: showReportModal && isWideViewport ? 480 : 0 }}
    >
      <LiveAnnouncer events={live.events} isStreaming={live.isStreaming} sessionXp={live.sessionXp} />
      {/* The red EDR alert pop-up: every EDR product alert, noise and attack alike (Tal, 2026-12-01). */}
      <EdrAlertPopup
        events={live.events}
        active={sessionStartedAt !== null}
        onInvestigate={host => { window.open(`/edr?case=live&host=${encodeURIComponent(host)}`, EDR_TAB); openEdr(host); }}
      />

      {showWelcome && <SOCWelcomeModal onStart={handleCloseWelcome} onTakeTour={handleTakeTour} onDismiss={dismissWelcome} />}

      {showCompanySelector && (
        <CompanySelector
          currentId={selectedCompanyId}
          onSelect={handleSelectCompany}
          onClose={() => setShowCompanySelector(false)}
          sessionActive={sessionStartedAt !== null}
          unlockedIds={[...unlockedCompanies, ...orgCompanyProfiles.map(c => c.id)]}
          clearedIds={clearedCompanies}
          extraCompanies={orgCompanyProfiles}
        />
      )}

      {showTrainingModal && (
        <StartTrainingModal
          companies={[...COMPANY_PROFILES.filter(c => unlockedCompanies.includes(c.id)), ...orgCompanyProfiles].map(c => ({ id: c.id, name: c.name }))}
          companyId={selectedCompanyId}
          onStart={(d, c) => {
            if (c !== selectedCompanyId) { lsSet(COMPANY_KEY, c); setSourceFilter("all"); }
            void handleStartTraining(d, c);
          }}
          initial={(() => { const d = sessionDifficulty ?? lastReport?.facts.difficulty; return d === "medium" || d === "hard" ? d : "easy"; })()}
          onClose={() => setShowTrainingModal(false)}
        />
      )}

      <Topbar
        title={`SOC Dashboard - ${selectedCompany.name}`}
        subtitle={`${selectedCompany.industry} · ${selectedCompany.hq} · ${selectedCompany.size.toLocaleString()} employees`}
        actions={
          <div className="flex items-center gap-2">
            {/* The SIEM tour is opt-in (it no longer auto-opens over the shift
                briefing), so it needs a permanent, discoverable way back in. */}
            <button
              onClick={startDashboardTour}
              title="Replay the SIEM dashboard tour"
              className="flex items-center gap-1.5 rounded border border-border bg-bg px-2.5 py-1.5 text-xs text-slate-300 hover:bg-bg-hover transition"
            >
              <BookOpen className="h-3.5 w-3.5 text-slate-400" />
              Tour
            </button>
            <button
              onClick={() => setShowCompanySelector(true)}
              className="flex items-center gap-1.5 rounded border border-border bg-bg px-2.5 py-1.5 text-xs text-slate-300 hover:bg-bg-hover transition"
            >
              <Building2 className="h-3.5 w-3.5 text-slate-400" />
              Switch Company
            </button>
            {/* Pivot from the SIEM feed into the EDR console (opens in a new tab,
                SIEM + EDR side by side). It carries a red count of new EDR detections,
                like a real console's alert bell (Tal, 2026-10-21): since Stage B2 it counts
                every endpoint detection in the feed since the console was last opened, noise
                and attack alike (the page no longer knows which is which). When an incident
                with endpoint telemetry is on screen, the console opens on that host's case,
                which the server sends without its answer. */}
            {sessionStartedAt !== null && (
              <a
                href="/edr?case=live"
                // One EDR tab: opening it again (here or from a row) brings that tab to the host asked for.
                target={EDR_TAB}
                onClick={() => { if (typeof window !== "undefined") openEdr(null); }}
                className={cn(
                  "relative flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-xs font-semibold transition",
                  edrAlertCount > 0
                    ? "border-severity-critical/60 bg-severity-critical/10 text-white hover:bg-severity-critical/20"
                    : "border-cyber-500/50 bg-cyber-500/10 text-cyber-200 hover:bg-cyber-500/20",
                )}
                title={edrAlertCount > 0 ? `${edrAlertCount} new EDR detection${edrAlertCount > 1 ? "s" : ""}: open the EDR console` : "Open the EDR console in a new tab"}
                aria-label={edrAlertCount > 0 ? `Investigate in EDR, ${edrAlertCount} new detection${edrAlertCount > 1 ? "s" : ""}` : undefined}
              >
                <Cpu className="h-3.5 w-3.5" />
                Investigate in EDR
                {edrAlertCount > 0 && (
                  <span aria-hidden="true" className="absolute -right-2 -top-2 flex h-5 min-w-5 items-center justify-center">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-severity-critical opacity-60 motion-reduce:animate-none" />
                    <span className="relative inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-severity-critical px-1 text-[10px] font-bold leading-none text-white ring-2 ring-bg">
                      {edrAlertCount > 9 ? "9+" : edrAlertCount}
                    </span>
                  </span>
                )}
              </a>
            )}
            {/* Report Incident - the key action, and the only place the analyst
                is graded. Solid CTA throughout; no pulse/hint tied to whether
                they've "caught" anything - that would leak the answer. */}
            {/* F13: there is nothing to report before a training starts (an idle report used to "pass" on nothing). */}
            <button
              id="report-incident-btn"
              onClick={openReport}
              disabled={sessionStartedAt === null && !showReportModal}
              title={sessionStartedAt === null ? "Start a training first" : undefined}
              className={cn(
                "flex items-center gap-1.5 rounded-md px-3.5 py-2 text-xs font-bold shadow transition disabled:cursor-not-allowed disabled:opacity-50",
                reportPassed
                  ? "bg-neon-green text-bg hover:bg-neon-green/90"
                  : "bg-neon-purple text-white hover:brightness-110",
              )}
            >
              <FileText className="h-4 w-4" />
              {reportPassed ? "Report Submitted ✓" : "Report Incident"}
            </button>
            {/* One control (F5 / F-04): Start Training while idle; during a training, "End & report" in the
                status bar ends it first, so a running training is never silently replaced. */}
            {sessionStartedAt === null && (
              <Button variant="primary" size="sm" onClick={openSetup}>
                <Target className="h-4 w-4" /> Start Training
              </Button>
            )}
          </div>
        }
      />

      <div className="container mx-auto max-w-[1600px] px-6 py-6 space-y-6">

        {/* Readiness signal (F6) - soft, dismissible, non-blocking. Shown only to
            a learner who has cleared 0 rooms: the live feed is real production
            telemetry with no scaffolding, so we point them at the graded path
            first without locking them out. */}
        {progressSnap.ready && !roomReady && !readinessDismissed && (
          <div className="flex items-start gap-3 rounded-lg border border-cyber-500/30 bg-cyber-500/5 px-4 py-3">
            <GraduationCap className="mt-0.5 h-5 w-5 shrink-0 text-cyber-300" />
            <div className="flex-1 text-sm">
              <p className="font-semibold text-white">New here? Start with the fundamentals.</p>
              <p className="mt-0.5 text-slate-400">
                This is a live feed of realistic, simulated production logs - no hints. You&apos;ll get far more out of it
                after a few graded rooms build the basics. You can still explore now.
              </p>
              <Link href="/rooms" className="mt-2 inline-flex items-center gap-1.5 text-xs font-semibold text-cyber-300 hover:text-cyber-200">
                <BookOpen className="h-3.5 w-3.5" /> Go to Learning Rooms
              </Link>
            </div>
            <button type="button" onClick={dismissReadiness} aria-label="Dismiss" className="shrink-0 rounded p-1 text-slate-500 hover:text-slate-300">
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>
        )}

        {/* No learning-plan tasks here (Tal, 2026-10-28): the dashboard is for practice,
            and the plan lives on its own pages. */}

        {/* Session status bar - one compact row instead of the old KPI grid + XP banner */}
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 rounded-lg border border-border bg-bg-elevated px-5 py-3">
          <span className="flex items-center gap-2 text-xs text-slate-400">
            <Star className="h-4 w-4 text-cyber-300" />
            <span className="font-semibold text-white">Session XP</span>
            <span className="font-mono text-sm font-bold text-cyber-300">{live.sessionXp}</span>
          </span>
          <span className="flex items-center gap-2 text-xs text-slate-400">
            <BookOpen className="h-3.5 w-3.5 text-slate-400" />
            <span className="font-semibold text-white">Companies</span>
            <span className="font-mono text-sm font-bold text-neon-purple">{clearedCompanies.length}/{COMPANY_ORDER.length}</span>
          </span>
          {/* Reflected from the EDR console: a host contained there shows as
              contained here too - one shared response state across both surfaces. */}
          {sessionContained.length > 0 && (
            <span
              className="flex items-center gap-1.5 rounded-full border border-neon-amber/40 bg-neon-amber/10 px-2.5 py-1 text-[11px] font-semibold text-neon-amber"
              title={`Contained in EDR: ${sessionContained.join(", ")}`}
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              {sessionContained.length === 1 ? `${sessionContained[0]} contained in EDR` : `${sessionContained.length} hosts contained in EDR`}
            </span>
          )}
          {/* Session state - the analyst should never have to guess whether a
              graded session is running. Live pulse + elapsed clock when active,
              an explicit idle hint when not. */}
          {sessionStartedAt !== null ? (
            <span className="ml-auto flex items-center gap-2.5 rounded-full border border-neon-green/40 bg-neon-green/10 px-3.5 py-1.5">
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-neon-green opacity-70" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-neon-green" />
              </span>
              <span className="text-[11px] font-bold uppercase tracking-wider text-neon-green">Session active</span>
              {sessionDifficulty && (
                <span className="rounded border border-neon-green/30 px-1.5 py-px text-[10px] font-semibold uppercase text-neon-green/80">
                  {sessionDifficulty}
                </span>
              )}
              {/* The one value to watch: larger than the rest, and the last five minutes say so in words too (F20). */}
              <span className={cn("font-mono text-sm font-bold tabular-nums", timeLow ? "text-neon-amber" : "text-white")} title="Time left in this 30-minute training">
                {sessionClock} left{timeLow && remainingSec > 0 ? " - file your report" : ""}
              </span>
              {/* Progress toward securing the company: 2 passing reports in this training. Framed as
                  positive progress (consistent with the no-fail debrief philosophy elsewhere). */}
              <span
                className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1.5 py-px text-[10px] font-bold uppercase tracking-wider text-cyber-300"
                title={`Catch ${ADVANCE_CATCHES} attacks in this 30-minute training to secure the company and unlock the next one`}
              >
                Caught {Math.min(caughtInWindow, ADVANCE_CATCHES)}/{ADVANCE_CATCHES}
              </span>
              {/* The one control while a training runs (Start Training is idle-only): end it and see the report. */}
              <button
                type="button"
                onClick={() => finishTraining("manual")}
                className="rounded border border-border px-2 py-px text-[10px] font-bold uppercase tracking-wider text-slate-300 transition hover:bg-white/5 hover:text-white"
                title="End this training now and see your training report"
              >
                End &amp; report
              </button>
            </span>
          ) : (
            <span className="ml-auto flex items-center gap-2 text-xs text-slate-400">
              <span className="h-2 w-2 rounded-full bg-slate-600" />
              No active session - press
              <span className="font-semibold text-slate-400">Start Training</span>
              {lastReport && (
                <button type="button" onClick={() => setTrainingReport(lastReport)} className="ml-1 flex items-center gap-1 rounded border border-border px-2 py-0.5 font-semibold text-slate-300 transition hover:bg-white/5 hover:text-white">
                  <FileText className="h-3 w-3" /> Last training report
                </button>
              )}
            </span>
          )}
        </div>

        {reloadNotice && sessionStartedAt === null && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-cyber-500/40 bg-cyber-500/5 px-5 py-3">
            <RefreshCw className="h-4 w-4 shrink-0 text-cyber-300" aria-hidden="true" />
            <p className="text-sm text-slate-200">
              {reloadNotice === "recorded"
                ? "The page reloaded, so your training ended. What you did in it was saved to your progress."
                : "The page reloaded, so your training ended. It was a practice training, so it was not recorded."}
            </p>
            <button
              type="button"
              onClick={() => { setReloadNotice(false); openSetup(); }}
              className="ml-auto rounded-md bg-cyber-500 px-3 py-1.5 text-xs font-bold text-on-accent transition hover:bg-cyber-400"
            >
              Start a new training
            </button>
          </div>
        )}

        {unrecorded && sessionStartedAt !== null && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-border bg-bg-panel px-5 py-3">
            <Info className="h-4 w-4 shrink-0 text-slate-400" aria-hidden="true" />
            <p className="text-sm text-slate-300">The training server could not be reached, so this training runs as practice: your reports are graded but not saved to your progress.</p>
          </div>
        )}

        {serverEndNotice && sessionStartedAt === null && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-neon-amber/50 bg-neon-amber/10 px-5 py-3">
            <Info className="h-4 w-4 shrink-0 text-neon-amber" aria-hidden="true" />
            <p className="text-sm text-slate-200">
              {serverEndNotice === "signed-out"
                ? "Your sign-in expired, so the training stopped. Sign in again, then start a new training."
                : serverEndNotice === "outdated"
                  ? "This training was started by an older version of the dashboard and can no longer run. Start a new training."
                  : "This training was closed on the server (for example in another tab), so the feed stopped."}
            </p>
            <button
              type="button"
              onClick={() => { setServerEndNotice(null); openSetup(); }}
              className="ml-auto rounded-md bg-cyber-500 px-3 py-1.5 text-xs font-bold text-on-accent transition hover:bg-cyber-400"
            >
              Start a new training
            </button>
          </div>
        )}

        {noMoreAttacks && sessionStartedAt !== null && !timeUp && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-cyber-500/40 bg-cyber-500/10 px-5 py-3">
            <Clock className="h-4 w-4 shrink-0 text-cyber-300" aria-hidden="true" />
            <p className="text-sm text-slate-200">No further attacks this shift: there is not enough time left for another one. Finish your open work, then end the training when you are ready.</p>
          </div>
        )}

        {dealFailed && sessionStartedAt !== null && (
          <div role="alert" className="flex flex-wrap items-center gap-3 rounded-lg border border-severity-critical/50 bg-severity-critical/10 px-5 py-3">
            <Siren className="h-4 w-4 shrink-0 text-severity-critical" aria-hidden="true" />
            <p className="text-sm text-slate-200">The next attack could not be dealt: the training server did not answer. The feed goes on; retry to get the next incident.</p>
            <button
              type="button"
              onClick={retryDeal}
              className="ml-auto rounded-md bg-neon-purple px-3 py-1.5 text-xs font-bold text-white transition hover:brightness-110"
            >
              Retry
            </button>
          </div>
        )}

        {timeUp && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-neon-amber/50 bg-neon-amber/10 px-5 py-3">
            <Clock className="h-4 w-4 shrink-0 text-neon-amber" />
            <p className="text-sm text-slate-200">The 30 minutes are up and the feed has stopped. Submit the report you are writing, then close it to see your training report.</p>
          </div>
        )}

        {/* The training server could not be reached: a visible retry instead of a silent dead-end. */}
        {startFailed && sessionStartedAt === null && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-severity-critical/50 bg-severity-critical/10 px-5 py-3">
            <Siren className="h-4 w-4 shrink-0 text-severity-critical" />
            <p className="text-sm text-slate-200">{startFailed}</p>
            <button
              onClick={openSetup}
              className="ml-auto rounded-md bg-neon-purple px-3 py-1.5 text-xs font-bold text-white transition hover:brightness-110"
            >
              Retry
            </button>
          </div>
        )}

        {/* Don't-forget-the-report reminder - shows once the student has
            investigated on the endpoint but not yet filed a passing report. */}
        {edrInvestigated && !reportPassed && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-neon-amber/40 bg-neon-amber/10 px-5 py-3">
            <FileText className="h-4 w-4 shrink-0 text-neon-amber" />
            <p className="text-sm text-slate-200">
              You investigated this attack on the endpoint - <span className="font-semibold text-white">now file your incident report</span> to close the ticket.
            </p>
            <button
              onClick={openReport}
              className="ml-auto rounded-md bg-neon-purple px-3 py-1.5 text-xs font-bold text-white transition hover:brightness-110"
            >
              Report Incident
            </button>
          </div>
        )}

        {/* Learning-Moment debrief - a POSITIVE teaching pause, never a penalty.
            When an attack completes uncaught (after a generous grace, and never
            mid-investigation), the feed pauses behind this modal so the analyst
            reads the pattern; dismissing it resumes the shift and arms the next
            attack. No "failed", no "training stopped", no red alarm - instructive
            blue/cyber tone, one clear "Continue the shift" action. */}
        {debrief && (() => {
          // The server sends the attack's earliest rows (up to six), in order: the opening moves worth learning to catch.
          const teachingEvents = debrief.steps;
          return (
            <TrappedDialog
              className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm"
              labelledBy="learning-moment-title" onEscape={handleContinueFromDebrief}
            >
              <div className="max-h-[88vh] w-full max-w-2xl overflow-y-auto rounded-2xl border border-cyber-500/40 bg-bg-elevated shadow-2xl shadow-cyber-500/10">
                <div className="h-1 w-full bg-gradient-to-r from-cyber-500 via-neon-purple to-neon-green" />

                <div className="border-b border-border px-7 py-7 text-center">
                  <span className="mx-auto flex h-16 w-16 items-center justify-center rounded-full bg-cyber-500/10 ring-2 ring-cyber-500/40">
                    <GraduationCap className="h-8 w-8 text-cyber-300" />
                  </span>
                  <p className="mt-4 text-[11px] font-semibold uppercase tracking-[0.2em] text-cyber-300">Learning Moment</p>
                  <h2 id="learning-moment-title" className="mt-2 text-2xl font-bold text-white">
                    One slipped past
                  </h2>
                  <p className="mx-auto mt-3 max-w-lg text-sm leading-relaxed text-slate-300">
                    This attack unfolded without a report. Here&apos;s the pattern so you catch it next
                    time - that&apos;s how analysts sharpen.
                  </p>
                  <p className="mt-4 inline-block rounded-full bg-neon-green/10 px-3 py-1 text-xs font-medium text-neon-green">
                    No points lost - the shift keeps going
                  </p>
                </div>

                <div className="space-y-4 px-7 py-6">
                  {/* What it was */}
                  <div className="rounded-lg border border-cyber-500/20 bg-cyber-500/5 px-4 py-3">
                    <p className="text-[10px] font-bold uppercase tracking-wider text-cyber-300">What it was</p>
                    <p className="mt-1 text-sm font-semibold text-white">{debrief.title}</p>
                    {debrief.techniques.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {debrief.techniques.map(t => (
                          <span key={t} className="inline-flex items-center rounded border border-neon-purple/30 bg-neon-purple/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-neon-purple">
                            {t}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* The tell */}
                  <div className="rounded-lg border border-neon-amber/20 bg-neon-amber/5 px-4 py-3">
                    <p className="text-[10px] font-bold uppercase tracking-wider text-neon-amber">The tell to watch for next time</p>
                    <p className="mt-1 text-sm leading-relaxed text-slate-200">{debrief.tell}</p>
                  </div>

                  {/* How it unfolded */}
                  {teachingEvents.length > 0 && (
                    <div>
                      <p className="text-xs font-semibold uppercase tracking-widest text-slate-400">How it unfolded</p>
                      <ol className="mt-3 space-y-3">
                        {teachingEvents.map((e, i) => (
                          <li key={i} className="flex gap-3">
                            <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyber-500/15 font-mono text-[10px] text-cyber-300">
                              {i + 1}
                            </span>
                            <div className="min-w-0">
                              <span className="font-mono text-[11px] text-slate-400">{new Date(e.ts).toLocaleTimeString("en-GB")}</span>
                              <p className="text-xs leading-relaxed text-slate-300">{e.text}</p>
                            </div>
                          </li>
                        ))}
                      </ol>
                    </div>
                  )}
                </div>

                <div className="border-t border-border px-7 py-5">
                  <Button variant="primary" size="lg" className="w-full" onClick={handleContinueFromDebrief}>
                    <Play className="mr-2 h-4 w-4" /> Continue the shift
                  </Button>
                </div>
              </div>
            </TrappedDialog>
          );
        })()}

        {/* Analyst workflow - persistent "what do I do now?" strip */}
        <WorkflowGuide reportPassed={reportPassed} />

        {/* Tiered, opt-in nudges for a stuck analyst - only while a shift runs.
            Methodology only; never reveals the IOC/verdict/technique (HintPanel). */}
        {sessionStartedAt !== null && (
          <HintPanel
            // Keyed to the current deal (QA-DASH-9): a new attack resets the tiers. The
            // server answers Tier 2/3 from the attack dealt, the same before and after its
            // first row reaches the feed, so asking never says an attack started (PRO-023).
            loadHint={serverShiftId || live.conn() ? loadHint : null}
            resetKey={sessionStartedAt === null ? null : `${trainingIdRef.current}:${live.deals}`}
          />
        )}

        {/* Live Event Feed */}
        <div className="flex gap-4 items-start">
          <div className="min-w-0 flex-1">
          <Card padded={false} className="overflow-hidden">
          {/* Feed header */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3">
            <div className="flex items-center gap-3">
              {/* Pulsing green only while the feed is actually streaming; a
                  static amber dot (no ping) when paused, so the indicator never
                  claims "live" while stopped. */}
              <span className="relative flex h-2 w-2" title={live.isStreaming ? "Live - streaming" : "Paused"} aria-hidden="true">
                {live.isStreaming && (
                  <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-neon-green opacity-75" />
                )}
                <span className={cn(
                  "relative inline-flex h-2 w-2 rounded-full",
                  live.isStreaming ? "bg-neon-green" : "bg-neon-amber"
                )} />
              </span>
              <div>
                <h3 className="text-sm font-semibold text-white">Live Event Feed<span className="sr-only">{live.isStreaming ? " (streaming)" : " (paused)"}</span></h3>
                <p className="text-[10px] text-slate-400">Click a row to expand and read the full log</p>
              </div>
            </div>

            {/* Controls */}
            <div className="flex items-center gap-2">
              {/* Search */}
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
                <input
                  type="search"
                  aria-label="Search events"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search events…"
                  className="h-8 w-52 rounded border border-border bg-bg pl-8 pr-3 text-xs text-slate-200 placeholder-slate-500 focus:border-cyber-500/50 focus:outline-none"
                />
              </div>

              {/* Start / pause / resume. Before a shift exists there is nothing to resume: the
                  button reads "Start" and opens the same Start Training dialog the empty feed
                  points to (a user report: "Press Start Training" next to a "Resume" button). */}
              <button
                onClick={sessionStartedAt === null ? openSetup : live.isStreaming ? live.pause : live.resume}
                className="flex items-center gap-1.5 rounded border border-border bg-bg px-2.5 py-1.5 text-xs text-slate-300 hover:bg-bg-hover"
              >
                {sessionStartedAt === null
                  ? <><Play className="h-3.5 w-3.5 text-neon-green" /> Start</>
                  : live.isStreaming
                    ? <><Pause className="h-3.5 w-3.5" /> Pause</>
                    : <><Play  className="h-3.5 w-3.5 text-neon-green" /> Resume</>}
              </button>
              {/* No "clear and restart" icon (F5): it silently replaced a running training and dropped its report.
                  A new training starts from "End & report", then "New training". */}
            </div>
          </div>

          {/* Filter bar - row 1: level + source */}
          <div className="flex flex-wrap items-center gap-3 border-b border-border/60 bg-bg/60 px-5 py-2.5">
            <Filter className="h-3.5 w-3.5 shrink-0 text-slate-400" />
            <span id="dash-level-label" className="text-[10px] font-semibold uppercase tracking-widest text-slate-400">Level:</span>

            <div className="flex gap-1" role="group" aria-labelledby="dash-level-label">
              {(["all", "low", "medium", "high"] as const).map((lv) => (
                <button
                  key={lv}
                  type="button"
                  aria-pressed={severityFilter === lv}
                  onClick={() => setSeverityFilter(lv)}
                  className={cn(
                    "rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider transition",
                    // One neutral "selected" tone for every level (F-05): a red "High" invited "only read the red ones".
                    severityFilter === lv
                      ? "border-cyber-500/60 bg-cyber-500/15 text-cyber-300"
                      : "border-border text-slate-400 hover:border-border-strong hover:text-slate-300"
                  )}
                >
                  {lv === "all" ? "All" : lv === "low" ? "3-6 Low" : lv === "medium" ? "7-9 Med" : "10-15 High"}
                </button>
              ))}
            </div>

            <span aria-hidden="true" className="text-[10px] text-slate-400">|</span>

            <select
              aria-label="Filter events by source"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              className="h-6 rounded border border-border bg-bg px-2 text-[10px] text-slate-300 focus:border-cyber-500/50 focus:outline-none"
            >
              {resolveSources(selectedCompanyId).map(s => (
                <option key={s.value} value={s.value}>{s.label}</option>
              ))}
            </select>

            <DecoderButton className="ml-auto h-6 py-0 text-[10px]" />

            <button
              type="button"
              aria-expanded={showAdvancedFilters}
              onClick={() => setShowAdvancedFilters(v => !v)}
              className={cn(
                "rounded border px-2 py-0.5 text-[10px] font-semibold transition",
                advancedFilterCount > 0
                  ? "border-cyber-500/50 bg-cyber-500/10 text-cyber-300"
                  : "border-border text-slate-400 hover:text-slate-300 hover:border-border-strong"
              )}
            >
              {showAdvancedFilters ? "− Fewer filters" : `+ More filters${advancedFilterCount > 0 ? ` (${advancedFilterCount})` : ""}`}
            </button>
            {hasActiveFilters && (
              <button
                onClick={clearAllFilters}
                className="flex items-center gap-1 rounded border border-severity-high/40 bg-severity-high/10 px-2 py-0.5 text-[10px] font-semibold text-severity-high hover:bg-severity-high/20 transition"
              >
                <X className="h-3 w-3" /> Clear filters
              </button>
            )}
          </div>

          {/* Filter bar - row 2: user / host / IP / MITRE (progressive disclosure) */}
          {showAdvancedFilters && (
          <div className="flex flex-wrap items-center gap-2 border-b border-border/60 bg-bg-elevated px-5 py-2.5">

            {/* User - blue */}
            <div className={cn(
              "flex items-center gap-1.5 rounded-md border px-2.5 py-1 transition",
              userFilter !== "all"
                ? "border-neon-blue/60 bg-neon-blue/10"
                : "border-border/60 bg-bg hover:border-border-strong"
            )}>
              <span className="text-[9px] font-semibold uppercase tracking-wider text-slate-400">User</span>
              <select
                aria-label="Filter events by user"
                value={userFilter}
                onChange={(e) => setUserFilter(e.target.value)}
                className={cn(
                  "bg-transparent text-[11px] font-mono font-semibold focus:outline-none cursor-pointer",
                  userFilter !== "all" ? "text-neon-blue" : "text-slate-300"
                )}
              >
                <option value="all">All</option>
                {filterOptions.users.sort().map(u => (
                  <option key={u} value={u}>{u}</option>
                ))}
              </select>
            </div>

            {/* Host - green */}
            <div className={cn(
              "flex items-center gap-1.5 rounded-md border px-2.5 py-1 transition",
              hostFilter !== "all"
                ? "border-neon-green/60 bg-neon-green/10"
                : "border-border/60 bg-bg hover:border-border-strong"
            )}>
              <span className="text-[9px] font-semibold uppercase tracking-wider text-slate-400">Host</span>
              <select
                aria-label="Filter events by host"
                value={hostFilter}
                onChange={(e) => setHostFilter(e.target.value)}
                className={cn(
                  "bg-transparent text-[11px] font-mono font-semibold focus:outline-none cursor-pointer",
                  hostFilter !== "all" ? "text-neon-green" : "text-slate-300"
                )}
              >
                <option value="all">All</option>
                {filterOptions.hosts.sort().map(h => (
                  <option key={h} value={h}>{h}</option>
                ))}
              </select>
            </div>

            {/* IP - amber */}
            <div className={cn(
              "flex items-center gap-1.5 rounded-md border px-2.5 py-1 transition",
              ipFilter !== "all"
                ? "border-neon-amber/60 bg-neon-amber/10"
                : "border-border/60 bg-bg hover:border-border-strong"
            )}>
              <span className="text-[9px] font-semibold uppercase tracking-wider text-slate-400">IP</span>
              <select
                aria-label="Filter events by source IP"
                value={ipFilter}
                onChange={(e) => setIpFilter(e.target.value)}
                className={cn(
                  "bg-transparent text-[11px] font-mono font-semibold focus:outline-none cursor-pointer",
                  ipFilter !== "all" ? "text-neon-amber" : "text-slate-300"
                )}
              >
                <option value="all">All</option>
                {filterOptions.ips.sort().map(ip => (
                  <option key={ip} value={ip}>{ip}</option>
                ))}
              </select>
            </div>

            {/* MITRE - purple */}
            <div className={cn(
              "flex items-center gap-1.5 rounded-md border px-2.5 py-1 transition",
              mitreFilter !== "all"
                ? "border-neon-purple/60 bg-neon-purple/10"
                : "border-border/60 bg-bg hover:border-border-strong"
            )}>
              <span className="text-[9px] font-semibold uppercase tracking-wider text-slate-400">MITRE</span>
              <select
                aria-label="Filter events by MITRE technique"
                value={mitreFilter}
                onChange={(e) => setMitreFilter(e.target.value)}
                className={cn(
                  "bg-transparent text-[11px] font-mono font-semibold focus:outline-none cursor-pointer",
                  mitreFilter !== "all" ? "text-neon-purple" : "text-slate-300"
                )}
              >
                <option value="all">All</option>
                {filterOptions.mitres.map(t => (
                  <option key={t} value={t}>{mitreLabel(t)}</option>
                ))}
              </select>
            </div>

            <span className="ml-auto text-[10px] text-slate-400 font-mono">
              {filterOptions.users.length}u · {filterOptions.hosts.length}h · {filterOptions.ips.length} IPs
            </span>
          </div>
          )}

          {/* Saved searches - named presets over the query + dropdown filters */}
          <SavedSearches current={filterSnapshot} onApply={applyFilterSnapshot} />

          <SiemStats
            events={live.events}
            avgCatchMs={avgCatchMs}
          />

          {/* The actual feed - pure investigation surface. No alert queue, no
              per-row grading - the analyst reads the logs, forms their own
              conclusion, and states it once in the Incident Report, where it's
              actually graded. */}
          <IntelReportContext.Provider value={intelReports}>
          <IntelServedContext.Provider value={intelServed}>
          {/* CODE-102: lookups stay open while the training's rows are on screen, also after it ended. */}
          <IntelLookupContext.Provider value={live.events.length > 0 ? intelLookup : null}>
          <ItVerifyContext.Provider value={sessionStartedAt !== null ? itVerify : null}>
          <NativeLogProvider value={nativeRender}>
          <EdrPivotContext.Provider value={soloEdrPivot}>
          <EventFeed
            events={live.events}
            newIds={live.newIds}
            severityFilter={severityFilter}
            sourceFilter={sourceFilter}
            userFilter={userFilter}
            hostFilter={hostFilter}
            ipFilter={ipFilter}
            // The MITRE pick filters as a `mitre:` token, which matches only rows that show the technique.
            mitreFilter="all"
            search={withMitreToken(search, mitreFilter)}
            onXp={live.addXp}
            onRowOpened={live.recordEventOpened}
            // The empty-feed line names the control the student actually sees: "Start" before
            // a shift, "Resume" for a shift paused before its first event (2026-10-17 report:
            // "Press Start Training" shown beside a "Resume" button).
            emptyMessage={sessionStartedAt === null
              ? "Press Start to begin your shift."
              : live.isStreaming
                ? "Shift started. The first events will appear in a few seconds."
                : "The feed is paused. Press Resume to continue your shift."}
          />
          </EdrPivotContext.Provider>
          </NativeLogProvider>
          </ItVerifyContext.Provider>
          </IntelLookupContext.Provider>
          </IntelServedContext.Provider>
          </IntelReportContext.Provider>
        </Card>
          </div>
        </div>

      </div>


      {/* ── Incident Report Modal ───────────────────────────────────── */}
      {showReportModal && (() => {
        const draftKey = `${trainingIdRef.current}:${live.deals}`;
        return (
          <IncidentReportModal
            companyName={selectedCompany.name}
            companyId={selectedCompanyId}
            incidentId={draftKey}
            decoys={decoysSeen}
            // Response-time coaching, measured by the server from the attack's first row to the passing report.
            responseMs={lastResponseMs}
            responseTargetSeconds={RESPONSE_TARGET_SECONDS}
            // Stage B2: the report names only its training and the clock; the server finds the incident on screen.
            submitContext={() => {
              const c = live.conn();
              return c ? { shiftId: c.id, token: c.token, elapsed: Math.floor(live.elapsed()), opened: live.openedMap(), clock: live.clock() } : null;
            }}
            shiftId={serverShiftId}
            onClose={closeReport}
            onReconstructChain={attackChain ? () => setShowChainBoard(true) : undefined}
            draft={reportDraftRef.current?.key === draftKey ? reportDraftRef.current.draft : null}
            onDraftChange={(d) => { reportDraftRef.current = d ? { key: draftKey, draft: d } : null; }}
            onGraded={(res: IncidentReportResponse) => {
              if (res.token) live.setToken(res.token);
              gradedRef.current.push({
                incidentId: `deal-${live.deals}`,
                title: `Incident ${live.deals}`,
                score: res.score, passed: res.passed, subScores: res.subScores,
                injectedAt: res.injectedAt ?? null, firstOpenedAt: res.firstOpenedAt ?? null, at: Date.now(),
              });
              if (res.passed) {
                if (res.decoys) setDecoysSeen(res.decoys);
                if (res.responseMs != null) setLastResponseMs(res.responseMs);
              }
            }}
            onPassed={async (res: IncidentReportResponse) => {
              // Report filed - clear the EDR "don't forget" reminder.
              try { lsRemove("soc_edr_investigated"); } catch { /* ignore */ }
              setEdrInvestigated(false);
              setReportPassed(true);
              // GRADE-015: only a catch the server credited counts (a pass that matched no incident on screen, or a
              // repeat on an incident already closed, adds nothing). One count per deal.
              const deal = live.deals;
              if (!res.credited || creditedDealsRef.current.has(deal)) return;
              creditedDealsRef.current.add(deal);
              if (Array.isArray(res.chain) && res.chain.length) setAttackChain(res.chain as WireRow[]);
              if (res.responseMs != null) {
                catchMsRef.current.push(res.responseMs);
                setAvgCatchMs(Math.round(catchMsRef.current.reduce((a, b) => a + b, 0) / catchMsRef.current.length));
              }
              // Session XP for the catch (the dashboard's rule; the training report's XP is the server's).
              live.addXp(Math.max(25, Math.round(res.score * 1.5)));
              caughtTimesRef.current = [...caughtTimesRef.current, Date.now()];
              setCaughtInWindow(caughtTimesRef.current.length);
              // The server secured the company on this catch: closing this report secures it here (F1, one window
              // at a time: the grade first, then Mission Complete, then the training report).
              // PRO-024: also when the company was secured before: the server counted the mission bonus, so the
              // training ends here as secured (header XP and the training report agree, no "file your report").
              if (res.secured) {
                advancePendingRef.current = true;
                return;
              }
              // The 30 minutes are up: no next attack, closing the report ends the training.
              if (timeUpRef.current) return;
              // ONE incident at a time: only now, with the current one reported, is the next attack dealt.
              if (!armedNextRef.current) {
                armedNextRef.current = true;
                await dealNext(true);
              }
            }}
          />
        );
      })()}

      {/* ── Attack Chain Board (LO-3 / Upgrade 5) ───────────────────── */}
      {/* F6: opt-in from the passed report ("Reconstruct the attack chain"), never popped over the grade.
          Its rows come from the grader after the pass (the page never knew which rows were the attack). */}
      {showChainBoard && attackChain && (
        <AttackChainBoard
          events={attackChain}
          onClose={() => setShowChainBoard(false)}
          onXpAward={handleXpAward}
        />
      )}

      {/* ── Company Cleared Modal ──────────────────────────────────────── */}
      {showClearedModal && (
        <CompanyClearedModal
          clearedCompanyName={selectedCompany.name}
          nextCompanyName={nextCompany?.name ?? null}
          xpAwarded={MISSION_BONUS_XP}
          attacksCaught={clearedComplete ?? ADVANCE_CATCHES}
          complete={clearedComplete != null}
          onContinue={handleClearedContinue}
        />
      )}

      {/* ── End-of-training report ─────────────────────────────────────── */}
      {trainingReport && !showClearedModal && (
        <SessionReportModal
          report={trainingReport}
          companyName={trainingReport.facts.company}
          onClose={closeTrainingReport}
          onNewTraining={trainingReport.facts.difficulty ? newTrainingFromReport : undefined}
        />
      )}

      {/* ── Resume-shift prompt - after closing the report, the feed is still
          paused; ask before resuming so the analyst isn't dropped back into a
          moving feed unexpectedly. ─────────────────────────────────────────── */}
      {showResumePrompt && (
        <TrappedDialog className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm" labelledBy="resume-shift-title" onEscape={stayPaused}>
          <div className="w-full max-w-sm rounded-2xl border border-border bg-bg-elevated p-6 shadow-2xl">
            <div className="flex items-center gap-3">
              <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-neon-green/30 bg-neon-green/10">
                <Play className="h-5 w-5 text-neon-green" />
              </span>
              <div>
                <h2 id="resume-shift-title" className="text-base font-bold text-white">Resume the shift?</h2>
                <p className="mt-0.5 text-xs text-slate-400">The live feed is paused while you wrote the report.</p>
              </div>
            </div>
            <div className="mt-5 flex justify-end gap-2">
              <button onClick={stayPaused} className="rounded-md border border-border px-3 py-2 text-xs font-semibold text-slate-300 transition hover:bg-white/5">
                Stay paused
              </button>
              <button onClick={resumeShift} className="flex items-center gap-1.5 rounded-md bg-neon-green px-4 py-2 text-xs font-bold text-bg transition hover:bg-neon-green/90">
                <Play className="h-3.5 w-3.5" /> Continue
              </button>
            </div>
          </div>
        </TrappedDialog>
      )}

    </div>
  );
}
