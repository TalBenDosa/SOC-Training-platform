"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { lsGet, lsSet, lsRemove, ssGet, ssSet, ssRemove } from "@/lib/storage/safeStorage";
import { useAuth } from "@/lib/auth/AuthContext";
import { parseStoredReport, setDashboardOwner } from "@/lib/dashboard/learnerStorage";
import { EDR_ACK_KEY, readAckedAlerts, unacknowledged } from "@/lib/edr/alerts";
import type { AttackStory } from "./attackStories";
import { Topbar } from "@/components/nav/Topbar";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { cn } from "@/lib/utils";
import { loadSimData, type SimData, type Difficulty } from "./simData";
import { useLiveEvents } from "./useLiveEvents";
import { EventFeed, mitreLabel } from "./EventFeed";
import { visibleMitreOptions, withMitreToken } from "./eventSearch";
import { DecoderButton } from "@/components/dashboard/Decoder";
import { getClearedCompanies, addClearedCompany, setLastSession, getRoomProgress } from "@/lib/storage/progress";
import Link from "next/link";
import { WorkflowGuide } from "./WorkflowGuide";
import { HintPanel } from "./HintPanel";
import { SavedSearches, type FilterSnapshot } from "./SavedSearches";
import { SiemStats } from "./SiemStats";
import { CompanySelector } from "./CompanySelector";
import { IncidentReportModal, type ReportDraft } from "./IncidentReportModal";
import { useProgressSnapshot } from "@/lib/storage/useProgressSnapshot";
import { AttackChainBoard } from "./AttackChainBoard";
import { CompanyClearedModal } from "./CompanyClearedModal";
import { SessionReportModal } from "./SessionReportModal";
import { describeEvent } from "@/lib/sim/describeEvent";
import { buildSessionReport, SESSION_LIMIT_MS, SESSION_WARN_MS, type GradedReport, type MissedAttack, type SessionEnd, type SessionReport } from "@/lib/dashboard/sessionReport";
import { startDashboardTour } from "./OnboardingTour";
import { useFocusTrap } from "@/lib/a11y/useFocusTrap";
import { COMPANY_PROFILES, NEXACORP_PROFILE } from "@/lib/sim/companyProfilesMeta";
import type { CompanyProfile } from "@/lib/sim/companyProfilesMeta";
import type { TelemetryEvent } from "@/lib/sim/types";
import { fetchOrgCompanies, type OrgCompanyContent } from "@/lib/content/publicContent";
import { containedHosts, EDR_CONTAINMENT_EVENT } from "@/lib/edr/containment";
import { setTrainingActive } from "@/lib/sim/trainingSession";
import { incidentGroundTruth } from "./groundTruth";
import { NativeLogProvider, type NativeRenderer } from "@/lib/logs/native/NativeLogContext";
import { IocTruthContext } from "@/components/threat-intel/iocTruthContext";
import { storyIocTruth } from "@/lib/sim/storyTruth";
import { companyFeedPool, feedCompanyProfile, feedStoryEvents } from "./feedPool";
import { mergeRecent } from "./recentStories";
import { PRODUCT_LABEL, type Stack } from "@/lib/logs/native/stack";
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
            <span className="text-xs font-semibold text-slate-300">Organisation</span>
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

// The company's noise pool lives in ./feedPool (pure, shared with the realism tests).
function getCompanyEvents(sim: SimData, id: string) { return companyFeedPool(sim, id); }
function getCompanyProfile(id: string) { return feedCompanyProfile(id); }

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
 * event, and never announces EDR alerts (that would announce the attack: QA-DASH-6).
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
  // Session attack story - picked client-side in the mount effect (localStorage
  // anti-repeat memory is unavailable during SSR). All stories injected this
  // session are tracked so the incident-report grader gets true ground truth.
  const [sessionStory,     setSessionStory]     = useState<AttackStory | null>(null);

  const [injectedStories,  setInjectedStories]  = useState<AttackStory[]>([]);
  // The IOC truth table of every story this shift has run: a hash / IP / domain lookup
  // answers from the whole story (the dropper reads malicious on its execution row too),
  // and an IOC looked up after the next story started still reads as it did.
  const iocTruth = useMemo(() => storyIocTruth(injectedStories.flatMap(s => s.events)), [injectedStories]);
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
  const [clearedCompanies, setClearedCompanies] = useState<string[]>(() => getClearedCompanies());
  // Unlocked is DERIVED, not separately stored: a company is open iff it is the
  // first one or its predecessor in COMPANY_ORDER has been cleared. (The old
  // UNLOCKED_KEY was never in the facade/DB at all.)
  const unlockedCompanies = useMemo(
    () => COMPANY_ORDER.filter((_, i) => i === 0 || clearedCompanies.includes(COMPANY_ORDER[i - 1])),
    [clearedCompanies],
  );
  const [showClearedModal, setShowClearedModal] = useState(false);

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
  // Incidents already counted toward the auto-advance rule - dedup so a
  // re-submitted passing report can't double-count, double-award XP, or re-arm.
  const countedIncidentIdsRef = useRef<Set<string>>(new Set());
  const [caughtInWindow, setCaughtInWindow] = useState(0);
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
  const [reloadNotice, setReloadNotice] = useState(false);
  /**
   * Stage B1: the server-side training (dashboard_shifts). The server dealt its stories and keeps their
   * answers; reports carry its id and are graded against them, and its end writes the session row.
   * Null for a guest, or when the server could not be reached (then the training is practice only).
   */
  const serverShiftRef = useRef<string | null>(null);
  const [serverShiftId, setServerShiftId] = useState<string | null>(null);
  /** A signed-in training (or part of one) the server could not record: said above the feed. */
  const [unrecorded, setUnrecorded] = useState(false);
  // Story completion no longer auto-arms the next attack - that let a second
  // incident pile on while the student was still working the first. An uncaught
  // story simply ends (no popup, no halt - the feed keeps streaming); a caught
  // one arms its successor from the report handler instead.
  const handleStoryComplete = () => { /* intentionally does nothing - see handleReportPassed */ };
  // Memoize the pool/profile lookups: getCompanyEvents filters ~8000 benign
  // events, and without memoization it ran on EVERY render and handed a fresh
  // array identity to useLiveEvents each pass - which re-triggered the hook's
  // effects and was the root cause of the "setState during render" warning.
  // Per-org authored live-feed environments (migration 0044). RLS returns only
  // this org's published companies; they merge into the selector, benign pool,
  // source filter and story picker below via the org-aware resolvers.
  const [orgCompanies, setOrgCompanies] = useState<OrgCompanyContent[]>([]);
  // Keep the in-flight fetch so "Start Training" can await org content before
  // resolving the pool - a returning org-user who clicks fast (before this
  // resolves) would otherwise silently get the generic built-in pool instead of
  // their org's authored environment.
  const orgLoadRef = useRef<Promise<OrgCompanyContent[]> | null>(null);
  useEffect(() => {
    const p = fetchOrgCompanies();
    orgLoadRef.current = p;
    p.then(setOrgCompanies).catch(() => {});
  }, []);
  const orgCompanyMap = useMemo(() => new Map(orgCompanies.map(c => [c.profile.id, c])), [orgCompanies]);
  const orgCompanyProfiles = useMemo(
    () => orgCompanies.map(c => ({ ...(c.profile as unknown as CompanyProfile), events: c.benignEvents as TelemetryEvent[] })),
    [orgCompanies],
  );

  // Org-aware lookups: an authored company id resolves from the DB content,
  // everything else falls through to the static built-ins unchanged.
  // The heavy simulation data (benign + attack event pools, story registry) is
  // loaded lazily - it's not in the dashboard's first-load bundle. `sim` is null
  // until the analyst starts a shift (or signals intent to); every event/story
  // resolver takes it explicitly so the type system enforces "loaded before use".
  const [sim, setSim] = useState<SimData | null>(null);
  // True when the lazy sim-data chunk failed to load (offline / chunk-hash swap
  // after a redeploy). Drives a visible retry banner instead of a silent
  // dead-end - see loadSimData() in simData.ts, which resets so a retry works.
  const [simLoadFailed, setSimLoadFailed] = useState(false);
  const ensureSim = async (): Promise<SimData> => {
    if (sim) return sim;
    try {
      const s = await loadSimData();
      setSim(s);
      setSimLoadFailed(false);
      return s;
    } catch (e) {
      setSimLoadFailed(true);
      throw e;
    }
  };

  const resolveEvents = (s: SimData, orgMap: Map<string, OrgCompanyContent>, id: string): TelemetryEvent[] => {
    const o = orgMap.get(id);
    if (o) return (o.benignEvents as TelemetryEvent[]);   // E-12: DNS noise is kept
    return getCompanyEvents(s, id);
  };
  // Profiles are light (companyProfilesMeta) and stay in the initial bundle - no
  // sim needed, so the Topbar/selector/source-filter render immediately.
  const resolveProfile = (id: string): CompanyProfile => {
    const o = orgCompanyMap.get(id);
    if (o) return { ...(o.profile as unknown as CompanyProfile), events: o.benignEvents as TelemetryEvent[] };
    return getCompanyProfile(id) as CompanyProfile;
  };
  const resolveSources = (id: string): { value: string; label: string }[] => {
    const o = orgCompanyMap.get(id);
    if (!o) return getSourcesForCompany(id);
    const active = o.profile.architecture?.sources ?? [];
    return [{ value: "all", label: "All Sources" }, ...SOURCES.filter(s => s.value !== "all" && active.includes(s.value))];
  };
  const resolveStory = (s: SimData, orgMap: Map<string, OrgCompanyContent>, id: string, difficulty?: Difficulty, edrOverride?: string, accept?: (st: AttackStory) => boolean): AttackStory => {
    const o = orgMap.get(id);
    // L-03: pass the company's declared EDR so the attack arrives on the product it
    // actually runs (SentinelOne for MedCore, Sophos for GlobalLogis, …) instead of
    // always CrowdStrike.
    // QA phase 7 (info): a malformed college-authored story threw here and took
    // the whole dashboard down - fall back to a built-in story for the company.
    if (o) {
      try { return s.instantiateStory(o.story as unknown as AttackStory, resolveEvents(s, orgMap, id), (o.profile.architecture as { edr?: string } | undefined)?.edr, id); }
      catch (e) { console.error(`[dashboard] org story for ${id} failed to build - using a built-in one:`, e); }
    }
    const edr = edrOverride ?? getCompanyProfile(id).architecture?.edr;
    return s.instantiateStory(s.pickStoryForCompany(id, difficulty, accept && (st => accept(s.instantiateStory(st, getCompanyEvents(s, id), edr, id)))), getCompanyEvents(s, id), edr, id);
  };

  // Empty until sim loads; the real pool is handed to the feed via live.reset()
  // at Start Training, so the feed (idle until then) never needs this early.
  // Native-format logs (docs/log-schemas): the 32 source modules load lazily once
  // the simulation has, and render each event as the session's chosen products emit it.
  const [nativeMod, setNativeMod] = useState<typeof import("@/lib/logs/native") | null>(null);
  const [sessionStack, setSessionStack] = useState<Stack>({});
  const stackRef = useRef<Stack>({});
  const ensureNative = async () => {
    if (nativeMod) return nativeMod;
    const m = await import("@/lib/logs/native");
    setNativeMod(m);
    return m;
  };
  /** The company pool as the chosen products would log it (records they can't produce are dropped). */
  const stackedPool = (events: TelemetryEvent[], company: string, stack: Stack, nm: typeof nativeMod) =>
    nm ? events.filter(e => nm.fitsStack(e, company, stack)).map(e => nm.applyStack(e, company, stack)) : events;
  /** A story every event of which the chosen products can really show (drawn only from those), relabelled for them. */
  const stackedStory = (s: SimData, orgMap: Map<string, OrgCompanyContent>, company: string, difficulty: Difficulty | undefined, stack: Stack, nm: typeof nativeMod): AttackStory => {
    const edr = stack.edr ? PRODUCT_LABEL[stack.edr] : undefined;
    if (!nm) return resolveStory(s, orgMap, company, difficulty, edr);
    // With the company's own products only the lock rule applies: a story written about
    // another vendor's artifacts (PRODUCT_LOCKS) is not drawn where it'd be shown as a different product.
    const chosen = Object.keys(stack).length > 0;
    const st = resolveStory(s, orgMap, company, difficulty, edr, x => (chosen ? nm.storyFitsStack(x.events, company, stack) : nm.storyHonoursLocks(x.events, company)));
    return { ...st, events: feedStoryEvents(st.events, company).map(e => nm.applyStack(e, company, stack)) };
  };
  const eventPool       = useMemo(() => (sim ? stackedPool(resolveEvents(sim, orgCompanyMap, selectedCompanyId), selectedCompanyId, sessionStack, nativeMod) : []), [sim, selectedCompanyId, orgCompanyMap, sessionStack, nativeMod]); // eslint-disable-line react-hooks/exhaustive-deps
  // The learner's server-side history (dashboard_incidents): the draw avoids storylines met on any device.
  useEffect(() => {
    let alive = true;
    fetch("/api/me/incidents", { cache: "no-store" })
      .then(r => (r.ok ? r.json() : null))
      .then((d: { storyIds?: unknown } | null) => {
        if (alive && d && Array.isArray(d.storyIds)) mergeRecent(d.storyIds.filter((x): x is string => typeof x === "string"));
      })
      .catch(() => { /* a guest or an offline page keeps this browser's own memory */ });
    return () => { alive = false; };
  }, []);
  useEffect(() => {
    if (!sim || nativeMod) return;
    let alive = true;
    import("@/lib/logs/native").then(m => { if (alive) setNativeMod(m); }).catch(() => { /* legacy rendering stays */ });
    return () => { alive = false; };
  }, [sim, nativeMod]);
  const nativeRender = useMemo<NativeRenderer | null>(
    () => (nativeMod ? ev => nativeMod.nativeView(ev, selectedCompanyId, sessionStack) : null),
    [nativeMod, selectedCompanyId, sessionStack],
  );
  const selectedCompany = useMemo(() => resolveProfile(selectedCompanyId), [selectedCompanyId, orgCompanyMap]); // eslint-disable-line react-hooks/exhaustive-deps

  const live = useLiveEvents({
    eventPool,
    // Stage B1: a saved shift closes its server training, which writes the session row from its own counts.
    onSessionEnd: rec => {
      const id = serverShiftRef.current;
      if (!id) return;
      serverShiftRef.current = null;
      void fetch(`/api/dashboard/shift/${id}/end`, {
        method: "POST", keepalive: true, headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fnCount: rec.fnCount, eventsOpenedCount: rec.eventsOpenedCount, avgCatchMs: rec.avgCatchMs, durationMs: rec.durationMs }),
      }).catch(() => { /* the shift stays open on the server and is never counted */ });
    },
    // Ordinary noise per level: Hard's "heavy noise" is a busier feed than Easy's readable pace (QA 2026-11-12:
    // Hard showed fewer rows than Easy with one interval for all levels).
    intervalMs: sessionDifficulty === "hard" ? 35_000 : sessionDifficulty === "medium" ? 55_000 : 90_000,
    story:      sessionStory,
    onStoryComplete: handleStoryComplete,
    // Pause the response clock while the analyst is genuinely working the case:
    // the report modal is open, OR the EDR console is in play. That time is not
    // held against them (there is no fail - only the coaching metric).
    isInvestigating: () => showReportModal || investigatingInEdr,
    autoStart:  false,    // nothing streams until the student presses Start Training
  });
  liveRef.current = live;

  // The story of the ACTIVE incident and its events already in the feed. The EDR
  // case and the hints key off these, never off `sessionStory`: after a passing
  // report the next story is armed before any of its logs appear, and the EDR /
  // hints must not light up for it early (QA-DASH-9).
  const incidentStory    = live.activeIncident?.story ?? null;
  const incidentInjected = live.activeIncident?.injected ?? null;

  // Endpoint view of the active incident, built ONLY from its events already
  // injected into the feed (never a future phase). Null before the incident
  // opens and for pure identity/cloud attacks (no process tree).
  const liveEdrInvestigation = useMemo(
    () => {
      if (!sim || !incidentStory || !incidentInjected || incidentInjected.length === 0) return null;
      try { return sim.buildInvestigationFromStory({ ...incidentStory, events: incidentInjected }); }
      catch (e) { console.error("[dashboard] EDR view build failed - static console instead:", e); return null; }
    },
    [sim, incidentStory, incidentInjected],
  );

  // SIEM + EDR are one product: while a shift runs, the EDR tab follows the feed. Each time a
  // new log of the active incident reaches the SIEM, the endpoint view is re-stashed (an open
  // /edr?case=live tab picks it up through the storage event), and it is cleared between
  // incidents, so the EDR never shows a host before its activity is in the feed.
  useEffect(() => {
    if (sessionStartedAt === null) return;
    try {
      if (liveEdrInvestigation) lsSet("edr_live_investigation", JSON.stringify(liveEdrInvestigation));
      else lsRemove("edr_live_investigation");
    } catch { /* storage blocked: the EDR tab stays on what it has */ }
  }, [liveEdrInvestigation, sessionStartedAt]);

  // Notification count on "Investigate in EDR" (Tal, 2026-10-21): detections of the active
  // incident that have reached the feed and the analyst hasn't acknowledged in the EDR tab.
  // Acknowledging there (red cards) writes EDR_ACK_KEY, and the storage event lowers it here.
  const [edrAcked, setEdrAcked] = useState<Set<string>>(() => new Set());
  useEffect(() => {
    setEdrAcked(readAckedAlerts());
    const onStorage = (ev: StorageEvent) => { if (ev.key === EDR_ACK_KEY) setEdrAcked(readAckedAlerts()); };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);
  // One alert per incident, like a real EDR's detection (lib/edr/alerts.ts newAlerts); its new
  // behaviors are named in the button's tooltip.
  const edrNewBehaviors = useMemo(
    () => (liveEdrInvestigation ? unacknowledged([liveEdrInvestigation], edrAcked).length : 0),
    [liveEdrInvestigation, edrAcked],
  );
  const edrAlertCount = edrNewBehaviors > 0 ? 1 : 0;

  // E-09: the "contained in EDR" banner must reflect only THIS shift's hosts. A host
  // contained in a past standalone /edr practice case (FIN-WS-07, RES-SRV-02, …) is
  // stored in shared containment state and otherwise lingered on the Dashboard before
  // a shift even started, showing a host that matches no company's naming with 0 XP.
  // Surface a containment only when its host appears in the current live telemetry.
  const sessionContained = useMemo(() => {
    if (edrContained.length === 0) return [];
    const hosts = new Set<string>();
    for (const e of live.events) if (e.hostname) hosts.add(e.hostname);
    for (const e of sessionStory?.events ?? []) if (e.hostname) hosts.add(e.hostname);
    return edrContained.filter(h => hosts.has(h));
  }, [edrContained, live.events, sessionStory]);

  // When a FRESH incident opens, reset the per-incident state so the student
  // works it cleanly: report button ready again, EDR reminder cleared, and the
  // next-attack arming re-enabled. This is what makes each incident a discrete
  // "handle it, report it, next" unit instead of a running pile.
  const prevIncidentIdRef = useRef<string | null>(null);
  useEffect(() => {
    const id = live.activeIncident?.id ?? null;
    if (id && id !== prevIncidentIdRef.current) {
      prevIncidentIdRef.current = id;
      setReportPassed(false);
      armedNextRef.current = false;
      setInvestigatingInEdr(false); // new incident → the EDR pause resets
      if (edrPauseCapRef.current) { clearTimeout(edrPauseCapRef.current); edrPauseCapRef.current = null; }
      try { lsRemove("soc_edr_investigated"); } catch { /* ignore */ }
      setEdrInvestigated(false);
    }
  }, [live.activeIncident]);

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
      lsRemove("edr_live_investigation");
      lsRemove("soc_edr_investigated");
    } catch { /* ignore */ }

    // First visit: the briefing. Its "Start my shift" opens the setup dialog (organisation + level) and
    // that dialog's Start begins the shift: two clicks to the first log, no separate company selector.
    if (!seenWelcome) setShowWelcome(true);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);   // intentionally runs once on mount only

  // ── Handlers ─────────────────────────────────────────────────────────────
  /** The one way to set up a training: organisation (when more than one is open) + level, then Start. */
  const openSetup = () => { loadSimData().catch(() => {}); setShowTrainingModal(true); };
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
   *  and the EDR tab's handoff (that tab locks on the training flag). */
  const closeShiftWindows = () => {
    setShowChainBoard(false);
    setShowResumePrompt(false);
    setInvestigatingInEdr(false);
    try { lsRemove("edr_live_investigation"); } catch { /* ignore */ }
  };

  const handleSelectCompany = (id: string) => {
    // Switching company ends the running shift: report it and save it first (QA-DASH-8; once per
    // shift, so the save already made by an auto-advance is not repeated).
    const shiftReport = sessionStartedAt !== null ? collectReport("manual") : null;
    reportDraftRef.current = null;
    live.endSession();
    setSelectedCompanyId(id);
    lsSet(COMPANY_KEY, id);
    setShowCompanySelector(false);
    setSourceFilter("all");
    setReportPassed(false);
    caughtTimesRef.current = [];
    countedIncidentIdsRef.current.clear();
    setCaughtInWindow(0);
    // Picking a company does NOT start the feed - it waits for Start Training.
    // If a shift was running, end it so nothing streams for the new company
    // until the student explicitly starts again.
    setSessionStory(null);
    setInjectedStories([]);
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);
    closeShiftWindows();
    live.pause();
    showTrainingReport(shiftReport);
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
    // Persist through the facade → DB; unlocked is derived, so clearing the
    // company automatically opens the next one via the useMemo above.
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

  /** The shift as it stands, as an end-of-training report (null when no training is running). */
  const collectReport = (endedBy: SessionEnd): SessionReport | null => {
    if (sessionStartedAt === null) return null;
    const snap = live.snapshot();
    return buildSessionReport({
      company: selectedCompany.name, difficulty: sessionDifficulty, startedAt: sessionStartedAt,
      endedAt: Math.min(Date.now(), sessionStartedAt + SESSION_LIMIT_MS), endedBy,
      presented: snap.presented, caught: snap.caught, missed: [...missedRef.current], reports: [...gradedRef.current],
      eventsOpened: snap.opened, responseTargetSec: live.responseTargetSeconds, edrInvestigations: edrIncidentsRef.current.size, xp: snap.xp,
    });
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
    const r = collectReport(endedBy);
    live.endSession();
    live.pause();
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);
    closeShiftWindows();
    setShowReportModal(false);
    setPausedForReport(false);
    caughtTimesRef.current = [];
    countedIncidentIdsRef.current.clear();
    setCaughtInWindow(0);
    timeUpRef.current = false;
    setTimeUp(false);
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
    showTrainingReport(r);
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

  /** The student caught ADVANCE_CATCHES attacks in this training - end the
   *  shift and secure the company AUTOMATICALLY. This is the sole progression path
   *  now that "End Session" is gone: performance advances you, not a button. */
  const autoAdvanceCompany = () => {
    live.addXp(MISSION_BONUS_XP);  // reward the completed mission (session XP)
    pendingReportRef.current = collectReport("secured");   // shown after the Company Secured modal
    timeUpRef.current = false;
    setTimeUp(false);
    live.endSession();          // record the run (history / streak / stats)
    live.pause();               // freeze the feed
    setSessionStartedAt(null);
    setSessionDifficulty(null);
    setTrainingActive(false);   // lock the EDR console again
    closeShiftWindows();
    // F1: nothing of the shift stays open behind Mission Complete (report drawer, its pause, the chain).
    reportDraftRef.current = null;
    setShowReportModal(false);
    setPausedForReport(false);
    live.clearLastAttackChain();
    caughtTimesRef.current = [];
    countedIncidentIdsRef.current.clear();
    setCaughtInWindow(0);
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
    handleClearCompany();       // secure → Company-Secured modal → unlock next
  };

  // ── Start training ─────────────────────────────────────────────────────────────
  /** POST to a /api/dashboard/shift route; null on any failure (the caller falls back to an unrecorded story). */
  const postShift = async <T,>(url: string, body: Record<string, unknown>): Promise<T | null> => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 10_000);
    try {
      const res = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal: ctl.signal, cache: "no-store" });
      return res.ok ? (await res.json() as T) : null;
    } catch { return null; }
    finally { clearTimeout(timer); }
  };

  /** The training's next attack: from the server when it runs this training (Stage B1), else dealt here. */
  const dealNextStory = async (): Promise<AttackStory> => {
    const id = serverShiftRef.current;
    if (id) {
      const r = await postShift<{ story?: AttackStory }>(`/api/dashboard/shift/${id}/next`, {});
      if (r?.story?.events?.length) return r.story;
      setUnrecorded(true);
    }
    const s = await ensureSim();
    return stackedStory(s, orgCompanyMap, selectedCompanyId, sessionDifficulty ?? undefined, stackRef.current, await ensureNative().catch(() => null));
  };

  const handleStartTraining = async (difficulty: Difficulty, companyOverride?: string, stackOverride?: Stack, resumeStartedAt?: number) => {
    // `companyOverride` is set only by the on-refresh resume (see the mount effect
    // below); normal starts use the currently-selected company.
    const company = companyOverride ?? selectedCompanyId;
    if (companyOverride && companyOverride !== selectedCompanyId) setSelectedCompanyId(companyOverride);
    // A new Start (or a Reset) ends the shift that was running: save it before the
    // hook's reset() zeroes its counters (QA-DASH-8; no-op for an idle / saved shift).
    live.endSession();
    // Fresh session for the current company at the chosen difficulty. A new
    // attack story is picked at RANDOM within the difficulty's complexity
    // tier and kept hidden - the objective text never reveals the attack
    // type, so the analyst must find it themselves. Easy is restricted to
    // single-host "foundation" stories (see attackStories.ts) so a student's
    // first attacks are never a full lateral-movement/credential-theft chain.
    // Await the lazy sim data (usually already preloaded when the modal opened).
    // If it can't load (offline / stale chunk), bail - simLoadFailed drives a
    // visible retry banner; loadSimData() resets so pressing Start again retries.
    let s: SimData;
    try {
      s = await ensureSim();
    } catch {
      return;
    }
    // Ensure org content finished loading so an org company resolves to its own
    // authored environment, not the generic built-in pool (fast-click race).
    const orgs = orgLoadRef.current ? await orgLoadRef.current.catch(() => orgCompanies) : orgCompanies;
    const orgMap = new Map(orgs.map(c => [c.profile.id, c]));
    // The company's own security products: picking the company already fixes them, so the
    // Live SOC no longer offers a product picker (an older per-browser choice is ignored).
    const stack = stackOverride ?? {};
    stackRef.current = stack;
    setSessionStack(stack);
    const nm = await ensureNative().catch(() => null);
    // Stage B1: a signed-in learner's training is dealt by the server, which keeps the answer.
    serverShiftRef.current = null;
    setServerShiftId(null);
    setUnrecorded(false);
    let story: AttackStory | null = null;
    if (authUser) {
      const r = await postShift<{ shiftId?: string; story?: AttackStory }>("/api/dashboard/shift", { companyId: company, difficulty });
      if (r?.shiftId && r.story?.events?.length) {
        serverShiftRef.current = r.shiftId;
        setServerShiftId(r.shiftId);
        story = r.story;
      } else {
        setUnrecorded(true);
      }
    }
    if (!story) story = stackedStory(s, orgMap, company, difficulty, stack, nm);
    setSessionStory(story);
    setInjectedStories([story]);
    const startedAt = resumeStartedAt ?? Date.now();
    setReloadNotice(false);
    advancePendingRef.current = false;
    trainingIdRef.current += 1;        // a new training: no report text carries over
    reportDraftRef.current = null;
    setSessionStartedAt(startedAt);
    setSessionDifficulty(difficulty);
    setSessionElapsed(Math.floor((Date.now() - startedAt) / 1000));
    gradedRef.current = [];
    missedRef.current = [];
    edrIncidentsRef.current = new Set();
    timeUpRef.current = false;
    setTimeUp(false);
    // Open the shift: this is the ONLY thing that starts the feed and unlocks
    // the EDR console. Clear any EDR-report reminder from a previous shift.
    setTrainingActive(true);
    armedNextRef.current = false;   // fresh session - next attack arms only after the first report
    caughtTimesRef.current = [];    // fresh catch window for the auto-advance rule
    countedIncidentIdsRef.current.clear();
    setCaughtInWindow(0);
    // Clean per-shift page state (QA-DASH-5): a Reset mid-shift must not keep the
    // previous shift's report / chain board / EDR pause around.
    setReportPassed(false);
    setShowReportModal(false);
    setShowChainBoard(false);
    setPausedForReport(false);
    setShowResumePrompt(false);
    setInvestigatingInEdr(false);
    if (edrPauseCapRef.current) { clearTimeout(edrPauseCapRef.current); edrPauseCapRef.current = null; }
    prevIncidentIdRef.current = null;
    try {
      lsRemove("soc_edr_investigated");
      lsRemove("edr_live_investigation");
    } catch { /* ignore */ }
    setEdrInvestigated(false);
    live.reset(stackedPool(resolveEvents(s, orgMap, company), company, stack, nm), story);
    // L-09: remember the active shift so a page refresh resumes it instead of
    // dropping the feed back to an idle 0-event dashboard. Session-scoped: it
    // lives only for this tab and is cleared when the shift is secured.
    try { ssSet("soc_dash_session", JSON.stringify({ c: company, d: difficulty, st: stack, t: startedAt })); } catch { /* ignore */ }
  };

  // QA-DASH-8: a shift with activity is saved when the tab is hidden for good or
  // the dashboard unmounts (navigating away). endSession saves each shift once.
  useEffect(() => {
    // Leaving the Dashboard ends the shift, so the EDR tab it opened closes too (a refresh
    // mid-shift turns the flag back on when the session resumes, L-09 below).
    const save = () => { liveRef.current?.endSession(); setTrainingActive(false); };
    window.addEventListener("pagehide", save);
    return () => { window.removeEventListener("pagehide", save); save(); };
  }, []);

  // F4 (Stage A, 2026-11-18): a page refresh mid-shift ENDS that training honestly. The old "resume" kept
  // the 30-minute clock but rolled a new attack and zeroed the catches, reports and counters (and let a
  // refresh re-roll a hard attack). The interrupted shift was already saved on pagehide; the analyst is
  // told so and starts a new training in one click. A true resume needs the server-side shift record (Stage B).
  const resumedRef = useRef(false);
  useEffect(() => {
    if (resumedRef.current) return;
    resumedRef.current = true;
    let saved: { c?: string; d?: Difficulty; t?: number } | null = null;
    try {
      const raw = ssGet("soc_dash_session");
      if (raw) saved = JSON.parse(raw);
    } catch { saved = null; }
    try { ssRemove("soc_dash_session"); } catch { /* ignore */ }
    if (saved && typeof saved.c === "string" && (saved.d === "easy" || saved.d === "medium" || saved.d === "hard")) {
      if (saved.c !== selectedCompanyId) setSelectedCompanyId(saved.c);
      setReloadNotice(true);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /**
   * Dismiss the positive "Learning Moment" debrief and CONTINUE the shift. This
   * is never a fail: no XP is clawed back and the session is not halted. We
   * clear the debrief, resume streaming, and arm the next attack (after a short
   * breather) so the analyst keeps practising with the pattern fresh in mind.
   */
  const handleContinueFromDebrief = async () => {
    live.clearMissedAttack();
    live.dismissIncident();
    if (!armedNextRef.current) {
      armedNextRef.current = true;
      const nextStory = await dealNextStory();
      setSessionStory(nextStory);
      setInjectedStories(prev => [...prev, nextStory]);
      live.startStory(nextStory, 120_000 + Math.floor(Math.random() * 60_000)); // 2-3 min breather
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

  // The training report's inputs that the hook does not count: each missed attack, and each
  // incident the analyst took into the EDR console.
  useEffect(() => {
    const m = live.missedIncident;
    if (m && sessionStartedAt !== null) missedRef.current.push({ title: m.title, techniques: m.techniques, tell: m.tell });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live.missedIncident]);
  useEffect(() => {
    const id = live.activeIncident?.id;
    if (edrInvestigated && id) edrIncidentsRef.current.add(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [edrInvestigated]);

  // Tick the session clock once a second while a session is running.
  useEffect(() => {
    if (sessionStartedAt === null) return;
    const id = setInterval(() => {
      const now = Date.now();
      // The training clock stops while the feed is paused (a report being written, a debrief, the analyst's own
      // pause): only streaming time counts toward the 30 minutes (QA 2026-11-12: four minutes were lost while
      // writing the report). The start moves forward by the paused second, and the refresh marker with it.
      if (liveRef.current && !liveRef.current.isStreaming && !timeUpRef.current) {
        setSessionStartedAt(s => (s === null ? s : s + 1000));
        try {
          const raw = ssGet("soc_dash_session");
          const m = raw ? JSON.parse(raw) as { t?: number } : null;
          if (m && typeof m.t === "number") ssSet("soc_dash_session", JSON.stringify({ ...m, t: m.t + 1000 }));
        } catch { /* ignore */ }
        return;
      }
      setSessionElapsed(Math.min(Math.floor((now - sessionStartedAt) / 1000), SESSION_LIMIT_MS / 1000));
      if (now - sessionStartedAt >= SESSION_LIMIT_MS && !timeUpRef.current) { timeUpRef.current = true; onTimeUpRef.current(); }
    }, 1000);
    return () => clearInterval(id);
  }, [sessionStartedAt]);

  // P5-24: the report's grading evidence - including serializing the WHOLE feed -
  // is computed only while the report is open and only when the feed changes. It
  // used to run inline in render, i.e. on every 1-second session-clock tick.
  const reportEvidence = useMemo(() => {
    if (!showReportModal) return null;
    // Ground truth (QA-DASH-2 / QA-DASH-3) = the ACTIVE incident's attack events
    // that are ALREADY in the feed: no future phase, no earlier story of the shift,
    // no high-severity background noise, no baseline / decoy rows, and no plain
    // system / browser / Office process names. Before the attack starts it is empty.
    const inc = live.activeIncident;
    const { realIndicators, storyTitle, storyMitre } = incidentGroundTruth(inc
      ? { title: inc.story?.title ?? inc.title, storyMitre: inc.story?.mitre ?? [], injected: inc.injected }
      : null);
    // Full serialized evidence (raw blocks included) so the grader's
    // fabrication check treats ANY IP/email/hash the student cites that is
    // visible in a log - including MD5/SHA1, private host IPs, and vendor-keyed
    // raw fields the discrete extractIndicators list doesn't enumerate - as
    // real, never "fabricated". Mirrors the scenario grader's eventsBlob.
    // R-02: serialize the ENTIRE feed the student actually saw on screen, not
    // just the ground-truth attack subset. The grader's fabrication check treats
    // any value present in evidenceText as real - so a hash/IP/user quoted from
    // ANY visible event (a blocked-malware detection, a failed-auth line, a
    // firewall block - every source, not only EDR) counts as genuine evidence
    // and is never wrongly flagged "fabricated". Only truly invented values,
    // absent from the whole feed, are caught.
    const evidenceText = JSON.stringify(live.events);
    // Decoys the student saw this session - benign events carrying a written
    // fp_explanation that, until now, was authored but never surfaced anywhere
    // in the UI. Shown only AFTER a passing report (see the modal) as a
    // "why these were false positives" debrief. Deduped by explanation text
    // (the same decoy type recurs in the feed) and capped so the modal stays
    // readable.
    const decoysSeen = (() => {
      const seen = new Set<string>();
      const out: { label: string; source: string; fp_explanation: string }[] = [];
      for (const e of live.events) {
        if (!e.fp_explanation || seen.has(e.fp_explanation)) continue;
        seen.add(e.fp_explanation);
        // The row's own factual line names it (an authored description cut at its first "." became "O365 a").
        const line = describeEvent(e, { fieldsOnly: true, preferFields: true });
        const label = (line.length > 90 ? `${line.slice(0, 87)}...` : line) || e.event_type || e.source;
        out.push({ label, source: e.source, fp_explanation: e.fp_explanation });
      }
      return out.slice(0, 6);
    })();
    return { realIndicators, evidenceText, storyTitle, storyMitre, decoysSeen };
  }, [showReportModal, live.events, live.activeIncident]);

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
                SIEM + EDR side by side). It carries a red notification count of new,
                unacknowledged EDR detections, like a real console's alert bell (Tal,
                2026-10-21, replacing QA-DASH-6's "no badge"): a detection only counts
                once its log is in the feed, never before. When the active incident has
                endpoint telemetry, the console opens on that host's case. */}
            {sessionStartedAt !== null && (
              <a
                href="/edr?case=live"
                target="_blank"
                rel="noopener"
                onClick={() => {
                  if (typeof window === "undefined") return;
                  if (liveEdrInvestigation) {
                    lsSet("edr_live_investigation", JSON.stringify(liveEdrInvestigation));
                    // Pause the response clock (and defer any "missed" verdict)
                    // while they investigate in EDR. Safety cap resumes it after
                    // 20 min so an abandoned EDR tab can't freeze it forever.
                    setInvestigatingInEdr(true);
                    if (edrPauseCapRef.current) clearTimeout(edrPauseCapRef.current);
                    edrPauseCapRef.current = setTimeout(() => setInvestigatingInEdr(false), 1_200_000);
                  } else {
                    try { lsRemove("edr_live_investigation"); } catch { /* ignore */ }
                  }
                }}
                className={cn(
                  "relative flex items-center gap-1.5 rounded border px-2.5 py-1.5 text-xs font-semibold transition",
                  edrAlertCount > 0
                    ? "border-severity-critical/60 bg-severity-critical/10 text-white hover:bg-severity-critical/20"
                    : "border-cyber-500/50 bg-cyber-500/10 text-cyber-200 hover:bg-cyber-500/20",
                )}
                title={edrAlertCount > 0 ? `New EDR detection (${edrNewBehaviors} new behavior${edrNewBehaviors > 1 ? "s" : ""}): open the EDR console` : "Open the EDR console in a new tab"}
                aria-label={edrAlertCount > 0 ? `Investigate in EDR, new detection with ${edrNewBehaviors} new behavior${edrNewBehaviors > 1 ? "s" : ""}` : undefined}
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
            <p className="text-sm text-slate-200">The page reloaded, so your training ended. What you did in it was saved to your progress.</p>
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

        {timeUp && (
          <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-neon-amber/50 bg-neon-amber/10 px-5 py-3">
            <Clock className="h-4 w-4 shrink-0 text-neon-amber" />
            <p className="text-sm text-slate-200">The 30 minutes are up and the feed has stopped. Submit the report you are writing, then close it to see your training report.</p>
          </div>
        )}

        {/* Sim-data load failure - visible retry instead of a silent dead-end.
            loadSimData() resets its cache on failure, so Retry genuinely re-attempts. */}
        {simLoadFailed && (
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-severity-critical/50 bg-severity-critical/10 px-5 py-3">
            <Siren className="h-4 w-4 shrink-0 text-severity-critical" />
            <p className="text-sm text-slate-200">
              Couldn&apos;t load the training data - check your connection and try again.
            </p>
            <button
              onClick={() => { setSimLoadFailed(false); loadSimData().then(setSim).catch(() => setSimLoadFailed(true)); }}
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
        {live.missedAttack && live.missedIncident && (() => {
          const debrief = live.missedIncident;
          const ids = new Set(live.activeIncident?.eventIds ?? []);
          // live.events is newest-first; sort chronologically and keep the
          // EARLIEST six so the opening moves (the ones worth learning to catch)
          // read top-to-bottom.
          const teachingEvents = live.events
            .filter(e => ids.has(e.id))
            .sort((a, b) => new Date(a.ts).getTime() - new Date(b.ts).getTime())
            .slice(0, 6);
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
                          <li key={e.id} className="flex gap-3">
                            <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyber-500/15 font-mono text-[10px] text-cyber-300">
                              {i + 1}
                            </span>
                            <div className="min-w-0">
                              <span className="font-mono text-[11px] text-slate-400">{new Date(e.ts).toLocaleTimeString("en-GB")}</span>
                              <p className="text-xs leading-relaxed text-slate-300">{e.description ?? e.displayDescription}</p>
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
            // Keyed to the ACTIVE incident (QA-DASH-9): before the attack's first
            // log, and after a pass while the next story is only armed, the nudges
            // stay story-agnostic instead of describing an attack not yet in the feed.
            story={incidentStory}
            resetKey={live.activeIncident?.id ?? null}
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
            avgCatchMs={live.avgCatchMs}
          />

          {/* The actual feed - pure investigation surface. No alert queue, no
              per-row grading - the analyst reads the logs, forms their own
              conclusion, and states it once in the Incident Report, where it's
              actually graded. */}
          <IocTruthContext.Provider value={iocTruth}>
          <NativeLogProvider value={nativeRender}>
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
          </NativeLogProvider>
          </IocTruthContext.Provider>
        </Card>
          </div>
        </div>

      </div>


      {/* ── Incident Report Modal ───────────────────────────────────── */}
      {showReportModal && reportEvidence && (() => {
        const { realIndicators, evidenceText, storyTitle, storyMitre, decoysSeen } = reportEvidence;
        return (
          <IncidentReportModal
            companyName={selectedCompany.name}
            companyId={selectedCompanyId}
            incidentId={live.activeIncident?.id ?? "none"}
            realIndicators={realIndicators}
            evidenceText={evidenceText}
            attackTitle={storyTitle}
            attackMitreTechniques={storyMitre}
            decoys={decoysSeen}
            // Response-time coaching data. Prefer the recorded response time; if
            // the report is filed before an explicit catch, fall back to the
            // current elapsed clock (seconds → ms). Coaching only - not graded.
            responseMs={live.lastResponseMs ?? (live.attackTimerSeconds != null ? live.attackTimerSeconds * 1000 : null)}
            responseTargetSeconds={live.responseTargetSeconds}
            // QA-DASH-15: a pass only closes something when an incident is open and
            // not yet credited; otherwise the modal says so instead of "unlocked".
            creditsIncident={!!live.activeIncident && !countedIncidentIdsRef.current.has(live.activeIncident.id)}
            incidentContext={live.incidentContext}
            shiftId={serverShiftId}
            onClose={closeReport}
            onReconstructChain={live.lastAttackChain ? () => setShowChainBoard(true) : undefined}
            draft={reportDraftRef.current?.key === `${trainingIdRef.current}:${live.activeIncident?.id ?? "none"}` ? reportDraftRef.current.draft : null}
            onDraftChange={(d) => {
              const key = `${trainingIdRef.current}:${live.activeIncident?.id ?? "none"}`;
              reportDraftRef.current = d ? { key, draft: d } : null;
            }}
            onGraded={(res) => {
              const ctx = live.incidentContext() as { incidentKey?: string; injectedAt?: number; firstOpenedAt?: number | null } | null;
              gradedRef.current.push({
                incidentId: ctx?.incidentKey ?? live.activeIncident?.id ?? `no-incident-${gradedRef.current.length}`,
                title: ctx ? storyTitle || "Incident" : "Report with no attack in the feed",
                score: res.score, passed: res.passed, subScores: res.subScores,
                injectedAt: ctx?.injectedAt ?? null, firstOpenedAt: ctx?.firstOpenedAt ?? null, at: Date.now(),
              });
            }}
            onPassed={async (score: number) => {
              // Report filed - clear the EDR "don't forget" reminder.
              try { lsRemove("soc_edr_investigated"); } catch { /* ignore */ }
              setEdrInvestigated(false);

              // Dedup: count each incident exactly once. The modal's submit stays
              // interactive after a pass, so a re-submitted passing report must not
              // double-count toward auto-advance, re-award XP, or re-arm an attack.
              const incidentId = live.activeIncident?.id ?? null;
              // No active incident to attribute the catch to (e.g. the report modal
              // was left open until this incident rolled out and none is live) -
              // nothing to reward, count, or re-arm. Guards a stale re-submit from
              // re-awarding XP when the dedup key (incident.id) is absent.
              if (!incidentId) return;
              // Only now is there something the pass actually closes (QA-DASH-15).
              setReportPassed(true);
              if (countedIncidentIdsRef.current.has(incidentId)) return;
              countedIncidentIdsRef.current.add(incidentId);

              // A passing report IS the catch - register it for real. Without
              // this, markCaught() was never called from anywhere: the SLA
              // never cleared on a correct report, avgCatchMs/attacksCaughtCount
              // stayed permanently empty, and the miss-timer would still fire
              // later and count a genuinely-caught attack as missed.
              const caughtIds = live.activeIncident?.eventIds ?? [];
              if (caughtIds.length > 0) live.markCaught(caughtIds[0]);

              // Reward the catch with SESSION XP proportional to the report score
              // so the XP chip moves on every good report (was: 0 until the mission
              // bonus at advance). Session-scoped via live.addXp - per PM audit F3 /
              // migration 0035 the dashboard's XP never touches rank/profiles.xp.
              live.addXp(Math.max(25, Math.round(score * 1.5)));

              // Auto-advance rule: only a real incident counts. Record this catch's
              // time, keep only those inside the rolling window, and if the student
              // has now caught ADVANCE_CATCHES in this training, secure the
              // company automatically and stop.
              // F8: the rule is simply ADVANCE_CATCHES passing reports in this training (the training is
              // already capped at 30 minutes; a wall-clock window counted report-writing pauses against it).
              if (incidentId) {
                caughtTimesRef.current = [...caughtTimesRef.current, Date.now()];
                setCaughtInWindow(caughtTimesRef.current.length);
                if (caughtTimesRef.current.length >= ADVANCE_CATCHES && !clearedCompanies.includes(selectedCompanyId)) {
                  // F1: the company is secured when the analyst CLOSES this report, so the grade is read first
                  // and the windows follow one at a time (Mission Complete, then the training report), never stacked.
                  advancePendingRef.current = true;
                  return; // advancing - don't arm another attack for this (now secured) company
                }
              }
              // The 30 minutes are up: no next attack, closing the report ends the training.
              if (timeUpRef.current) return;
              // ONE incident at a time: only now - with the current one reported -
              // do we arm the NEXT attack, and only once per incident. It lands
              // after a short breather so the student is never juggling two.
              if (!armedNextRef.current) {
                armedNextRef.current = true;
                const nextStory = await dealNextStory();
                setSessionStory(nextStory);
                setInjectedStories(prev => [...prev, nextStory]);
                live.startStory(nextStory, 120_000 + Math.floor(Math.random() * 60_000)); // 2-3 min
              }
            }}
          />
        );
      })()}

      {/* ── Attack Chain Board (LO-3 / Upgrade 5) ───────────────────── */}
      {/* F6: opt-in from the passed report ("Reconstruct the attack chain"), never popped over the grade. */}
      {showChainBoard && live.lastAttackChain && (
        <AttackChainBoard
          events={live.lastAttackChain}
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
          attacksCaught={ADVANCE_CATCHES}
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
