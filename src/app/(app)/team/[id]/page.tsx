"use client";
/**
 * Team-SOC lobby + exercise room (Phase 0.4).
 *
 * LOBBY: live presence + ready-check (§13.11).
 * RUNNING: the shared real-telemetry feed (identical for everyone — driven by
 * pg_cron + Broadcast-from-Database, with a DB reconcile safety-net so no member
 * ever misses a log) PLUS role consoles: T1 dispositions + structured escalation,
 * T2/T3 escalation inbox → acknowledge → request containment, Lead approve/deny.
 * Every action is an apply_session_action event, so the whole team sees the same
 * incident AND the same coordination, live.
 */
import { useEffect, useRef, useState, useCallback, useMemo } from "react";
import { useParams } from "next/navigation";
import Link from "next/link";
import type { RealtimeChannel } from "@supabase/supabase-js";
import { Topbar } from "@/components/nav/Topbar";
import { Card } from "@/components/ui/Card";
import { Button } from "@/components/ui/Button";
import { usePageTitle } from "@/lib/hooks/usePageTitle";
import { getSupabaseBrowserClient } from "@/lib/supabase/client";
import { EventFeed } from "@/app/(app)/dashboard/EventFeed";
import { ItVerifyContext, type TeamItVerifier } from "@/app/(app)/dashboard/itVerifyContext";
import { EscalateCopyContext } from "@/app/(app)/dashboard/escalateCopyContext";
import { EdrPivotContext, type EdrPivot } from "@/app/(app)/dashboard/edrPivotContext";
import { OpenCaseModal } from "./_components/OpenCaseModal";
import { enrichEvent, severityBase, type LiveEvent } from "@/app/(app)/dashboard/liveEventEnrich";
import type { TelemetryEvent } from "@/lib/sim/types";
import { buildTeamEdrCases } from "@/lib/edr/teamCases";
import { useTeamIocTruth } from "@/lib/team/useTeamIocTruth";
import { IocTruthContext } from "@/components/threat-intel/iocTruthContext";
import { Loader2, AlertTriangle, CheckCircle2, Circle, Radio, Play, ShieldCheck, ArrowLeft, Users, UserMinus, PauseCircle, LogOut, Cpu } from "lucide-react";
import type { RosterMember, SessionMeta, Me, Ev, Ioc } from "@/lib/team/types";
import { asStr, detectIocType, friendlyActionError, hashString, actionErrorCode, hostKey, type ActOutcome, type ActionErrorCode } from "@/lib/team/format";
import { deriveReadyMap } from "@/lib/team/lobbyReady";
import { withRebasedTime } from "@/lib/sim/rebaseTime";
import { useTeamHeartbeat } from "@/lib/team/useTeamHeartbeat";
import { markTeamSessionEnded } from "@/lib/team/edrLock";
import { WorkloadCheck, type WorkloadAlternative } from "./_components/WorkloadCheck";
import type { WorkloadPreview } from "@/lib/team/workloadPreview";
import { calibrateFromDateHeader, noteServerTimestamp, useServerNow } from "@/lib/team/clock";
import { buildAlertQueue, nextAlertFor, feedEventId } from "@/lib/team/alertQueue";
import { attachedByCase, attachedLogs, flattenGroups, groupQueueByHost, hostKeyOf, openCasesByHost, touchedHostsOf } from "@/lib/team/hostCases";
import { TriageHosts } from "./_components/TriageHosts";
import { teamLoad, withShiftMinutes, type Difficulty } from "@/lib/team/load";
import { loadWithPlan } from "@/lib/team/attackPlan";
import { activeClaims, escalationStates, workingCaseEid, containmentRequests, scopeByIncident, latestScope, incidentLabels, incidentByEvent, openLoadByUser, isolationState } from "@/lib/team/projections";
import { pausedSpans } from "@/lib/team/pauses";
import { feedSourceOf, PRODUCT_LABEL, STACK_CHOICES, type Stack } from "@/lib/logs/native/stack";
import { INDUSTRY_CHOICES, PLATFORM_CHOICES } from "@/lib/team/environment";
import { advanceWatermark } from "@/lib/team/eventLog";
import { ROLE_LABEL, CONTAINMENT_RULE } from "./_components/shared";
import { roleDirective, RoleGuideModal } from "./_components/RoleGuideModal";
import { GuidedTour, tourLength } from "./_components/GuidedTour";
import { tourFor, forSentinel } from "./_components/teamTours";
import { incidentForCase, useSentinelIncidents } from "@/lib/team/useSentinelIncidents";
import { sentinelWindowName, showSentinelWindow, siemWindowName } from "@/lib/team/twoWindows";
import { xdrValue } from "@/lib/sentinel/xdrBrand";
import { SharedCase, caseHeadline } from "./_components/SharedCase";
import { ShiftBar, ShiftClockView, EndCountdown, type BarNotice } from "./_components/ShiftBar";
import { openPresenceNotices, openEndRequest, shiftClock } from "./_components/shiftClock";
import { SeatBoard, TeamLine } from "./_components/SeatBoard";
import { IsolationApprovals, isolationRequestsForMe, canAnswerFor } from "./_components/IsolationApprovals";
import { useDrafts, saveDraft } from "./_components/drafts";
import { waitingCounts, titleWithCount } from "@/lib/team/teamWindowCounts";
import { isolationRequests } from "@/lib/team/isolationApproval";
import { sanitizeIsolationPolicy } from "@/lib/team/isolationApproval";
import { latestRequestByHost, requestIsolation, approverNames } from "@/lib/team/useIsolationRequest";
import { actionInbox } from "@/lib/team/actionInbox";
import { T1Console } from "./_components/T1Console";
import { T2Console } from "./_components/T2Console";
import { LeadConsole } from "./_components/LeadConsole";
import { AddMemberPanel } from "./_components/AddMemberPanel";
import { InstructorPanel } from "./_components/InstructorPanel";
import { RemoveMemberButton } from "./_components/RemoveMemberButton";
import { ActionInbox } from "./_components/ActionInbox";
import { InjectFeed } from "./_components/InjectFeed";
import { PaceDial } from "./_components/PaceDial";
import { DEConsole } from "./_components/DEConsole";
import { TIConsole } from "./_components/TIConsole";
import { MgrConsole } from "./_components/MgrConsole";
import { worstSeverity } from "@/lib/team/incidentCases";
import { CommandDesk, openDecisionCards } from "./_components/CommandDesk";
import { EscalationsPanel, waitingEscalations, waitingForTeam, pendingApprovals } from "./_components/EscalationsPanel";
import { StakeholderWindow, openStakeholderQuestions } from "./_components/StakeholderWindow";
import { StakeholderReportModal, ReportsSent, type ReportSeed, type ReportDraft } from "./_components/StakeholderReportModal";
import { ContainmentAdvice } from "./_components/ContainmentAdvice";
import { ForensicWorkbench, FindingsBoard } from "./_components/ForensicWorkbench";
import { TimelineExplorer, IntelLookup, ForensicReportsCard } from "./_components/T3Toolkit";
import { T3CaseTab } from "./_components/T3CaseTab";
import { T3StatusBar } from "./_components/T3StatusBar";
import { T3CasesOverview, type CaseRow } from "./_components/T3CasesOverview";
import { T3AffectedHostsCard, T3CloseoutCard } from "./_components/T3ManagerCards";
import { T3WorkInbox, ConsultAsk } from "./_components/T3WorkInbox";
import { T3PhishCenter } from "./_components/T3PhishCenter";
import { T3FinishTab } from "./_components/T3FinishTab";
import { buildRegister, edrHostsOf, nextStep, phaseLabel, type NextStep } from "@/lib/team/t3Case";
import { caseHandoffRequest, eventsForCase, severityOf, showsT2Console, t3CasesOf, t3EvidenceHosts, tagT3Payload, takeWrites, tier1EscalationsOfCase, waitingForT3, type T3WaitingItem } from "@/lib/team/t3Cases";
import { TeamReport } from "./_components/TeamReport";
import { FeedFilterBar } from "./_components/FeedFilterBar";
import { SituationBoard } from "./_components/SituationBoard";
import { SecondaryPanels } from "./_components/SecondaryPanels";
import { WarRoom } from "./_components/WarRoom";
import type { QueueStats } from "./_components/QueueBoard";
import { TeamIntel } from "./_components/TeamIntel";
import { NativeLogProvider, type NativeRenderer } from "@/lib/logs/native/NativeLogContext";
import { teamRoomGate } from "../_lib/gating";
import { TEAM_ENGLISH_ONLY_MESSAGE, payloadHasNonEnglish } from "@/lib/dashboard/reportLanguage";

const OPEN_CASE_COPY = { title: "Open a case on this log", hint: "You found it: start the case yourself and own it", cta: "Open a case →" };

export default function TeamRoomPage() {
  const { id } = useParams<{ id: string }>();
  // "Verify with IT": the log carries no answer key, so IT's reply comes from the server.
  const itVerify = useCallback<TeamItVerifier>(async (eventId) => {
    const r = await fetch(`/api/team/sessions/${id}/it-verify`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ event_id: eventId }) });
    if (!r.ok) throw new Error(`it-verify ${r.status}`);
    return r.json();
  }, [id]);
  usePageTitle("Team session");

  const [session, setSession] = useState<SessionMeta | null>(null);
  const [roster, setRoster] = useState<RosterMember[]>([]);
  const [me, setMe] = useState<Me | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  // QA M1: the server says I was removed from this session (403 { removed }) — the room is closed to me.
  const [removed, setRemoved] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [edrNote, setEdrNote] = useState<string | null>(null);
  // A blocked pop-up: the notice offers a plain link to the same named window (a link click is never blocked).
  const [blockedSentinelUrl, setBlockedSentinelUrl] = useState<string | null>(null); // B8: EDR open feedback (shown in any phase, incl. running)

  const [online, setOnline] = useState<Set<string>>(new Set());
  // Lobby readiness is DERIVED from the server's event log (+ the roster status at load) — see
  // readyMap below. Presence used to overwrite it on every sync with each client's own tracked
  // flag (m[0].ready — often stale or not yet updated), so a ready mark vanished whenever anyone
  // joined or clicked and players had to click again (prod logs: repeated member.ready per user).
  const [pendingReady, setPendingReady] = useState<boolean | null>(null);
  // P5-10: presence re-tracks on every (re)subscribe. It must send MY CURRENT
  // ready state — the subscribe callback is created once, so reading the roster
  // there sent the state from page load and flipped the lobby back on reconnect.
  const [phase, setPhase] = useState<"lobby" | "running" | "ended">("lobby");
  const [countdown, setCountdown] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);

  // event log (ALL types), deduped by seq
  const [events, setEvents] = useState<Ev[]>([]);
  const [dismissedNudgeSeq, setDismissedNudgeSeq] = useState(0); // latest rebalance-nudge the viewer closed
  const [showGuide, setShowGuide] = useState(false);
  // First-use guided tour of the role's screen (spotlight + "where to click"), started from the guide.
  const [tourOn, setTourOn] = useState(false);
  // Session-lifecycle UX: who just left (transient popups), whether staff has
  // temporarily dismissed the "training halted" overlay to reassign/end, and why
  // the session closed (for the ended screen).
  const [leftNotices, setLeftNotices] = useState<{ key: string; name: string; role: string }[]>([]);
  const [haltDismissed, setHaltDismissed] = useState(false);
  const [endReason, setEndReason] = useState<string | null>(null);
  // DB-persisted pause (survives reload, shows as 'paused' in the list). Distinct
  // from the presence-derived halt, which is what DRIVES the auto pause/resume.
  const [paused, setPaused] = useState(false);
  const [, setPausedReason] = useState<string | null>(null);   // kept for the lifecycle reconcile
  const [, setPausedDetail] = useState<string | null>(null);
  const [haltConfirmed, setHaltConfirmed] = useState(false); // coverage broken past the debounce (a notice only)
  const haltTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const prevOnlineRef = useRef<Set<string>>(new Set());
  // Realtime-health signals so the DB reconcile pull only runs when realtime is
  // down/silent (scale: the pull is otherwise O(online users) queries forever).
  const lastRealtimeAtRef = useRef(0);
  const channelHealthyRef = useRef(false);
  const countdownIvRef = useRef<ReturnType<typeof setInterval> | null>(null);
  // G-04 feed filters (surfaced controls + click-to-pivot state).
  const [fSeverity, setFSeverity] = useState<"all" | "low" | "medium" | "high">("all");
  const [fSource, setFSource] = useState("all");
  const [fSearch, setFSearch] = useState("");
  const [fUser, setFUser] = useState("all");
  const [fHost, setFHost] = useState("all");
  const [fIp, setFIp] = useState("all");
  const [iocDraft, setIocDraft] = useState<Ioc[]>([]); // T1-5: shared IOC clipboard (feed "+IOC" → T1 report)
  // T1 log-anchored escalation: the selected event id + whether the report modal is open.
  // Lifted here so the 🚩 button on a LOG (feed DetailPanel) can drive T1Console's report.
  const [t1Sel, setT1Sel] = useState<string>("");
  // Tier-1 queue = a VIEW of the SIEM table ("Needs triage"), not a separate card.
  // 2026-11 review: Tier-1 sat on one row for 9 minutes and the queue was likely unused, so Tier-1 starts in it.
  const [feedView, setFeedView] = useState<"all" | "triage">("triage");
  // "Take next alert" opens the log's row in the feed (a new nonce opens it again).
  const [openFeed, setOpenFeed] = useState<{ id: string; nonce: number } | null>(null);
  // The shift bar: the Shared case opens under it; notices a player dismissed stay dismissed.
  const [caseOpen, setCaseOpen] = useState(false);
  const [dismissed, setDismissed] = useState<Set<string>>(() => new Set());
  const dismiss = useCallback((k: string) => setDismissed(s => new Set(s).add(k)), []);
  const [hostsOpen, setHostsOpen] = useState(false);
  // Ending: the exercise admin chooses "in 2 minutes" (default) or "now"; a trainee Manager asks the exercise admin.
  const [endAsk, setEndAsk] = useState<{ warn: string } | null>(null);
  const [pauseAsk, setPauseAsk] = useState(false);
  const [endNote, setEndNote] = useState<string | null>(null);
  // Lobby: the briefing is open on the first visit, folded after; a pop-up test for the Sentinel window.
  const [briefOpen, setBriefOpen] = useState(true);
  const [popupTest, setPopupTest] = useState<null | "ok" | "blocked">(null);
  // Heights of the sticky Topbar and shift bar, so the sticky columns sit under them.
  const [topH, setTopH] = useState(68);
  const [barH, setBarH] = useState(0);
  const barRef = useRef<HTMLDivElement>(null);
  // The SOC Manager menu sticks under the shift bar (Tal 2026-12-06: scrolled a little, the menu slid
  // under the bar and "Logs" seemed gone), so the sticky columns sit under it too.
  const [navH, setNavH] = useState(0);
  const navRef = useRef<HTMLElement>(null);
  // Tier-3: most of the work is forensics, so the workbench is the default; the live feed is one tab away.
  const [t3View, setT3View] = useState<"case" | "evidence" | "update" | "feed" | "phish">("case");
  // Reported messages waiting for this Tier-3 (the tab badge).
  const [phishWaiting, setPhishWaiting] = useState(0);
  // Step 2 shows either what was collected from a host, or every log of the hosts in the case.
  const [t3EvView, setT3EvView] = useState<"collected" | "logs">("collected");
  // The host the Evidence tab opens on when the Case tab or the status bar sends the analyst there.
  const [t3FocusHost, setT3FocusHost] = useState<string | null>(null);
  const [t3Sent, setT3Sent] = useState<string | null>(null);
  useEffect(() => { if (!t3Sent) return; const t = setTimeout(() => setT3Sent(null), 7000); return () => clearTimeout(t); }, [t3Sent]);
  // Read by openEdr, which is declared before the incident list exists.
  const sentinelIncidentFor = useRef<(host?: string, caseEid?: string) => string | undefined>(() => undefined);
  // SOC Manager menu: the situation board, the raw logs (to back up the analysts), every
  // escalation, the stakeholder report and the stakeholder window.
  const [mgrView, setMgrView] = useState<"board" | "logs" | "escalations" | "stakeholders" | "reporting">("board");
  const [reportSeed, setReportSeed] = useState<ReportSeed | null>(null);
  // The report form keeps its draft between openings (closing it never throws work away).
  const [reportDraft, setReportDraft] = useState<ReportDraft | null>(null);
  // "Needs you": a short notice when a decision card, a stakeholder question or a containment
  // request arrives, so the manager notices it from any view (also announced to screen readers).
  const [mgrNotice, setMgrNotice] = useState<{ text: string; go: "desk" | "stakeholders" | "escalations" | "board" } | null>(null);
  const lastNoticeSeq = useRef<number | null>(null);
  const [queueWithMedium, setQueueWithMedium] = useState(false);
  const [pulledNote, setPulledNote] = useState<string | null>(null);
  useEffect(() => { if (!pulledNote) return; const t = setTimeout(() => setPulledNote(null), 4000); return () => clearTimeout(t); }, [pulledNote]);
  const [t1ReportOpen, setT1ReportOpen] = useState(false);
  // QA M4: the logs this analyst has opened — threat intel is only looked up for IOCs in hand.
  const [openedIds, setOpenedIds] = useState<Set<string>>(() => new Set());
  const markOpened = useCallback((eid?: string) => {
    if (!eid) return;
    setOpenedIds(prev => (prev.has(eid) ? prev : new Set(prev).add(eid)));
  }, []);
  const seqSeen = useRef<Set<number>>(new Set());
  const maxSeqRef = useRef(0);
  // C1: contiguous watermark — every seq ≤ it has been seen. The pull cursor is this
  // (not the max), so a missed broadcast below the head is re-fetched, never lost.
  const contigRef = useRef(0);
  const pullRef = useRef<(() => Promise<void>) | null>(null);
  const gapTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const channelRef = useRef<RealtimeChannel | null>(null);
  // C6: connection health for the "Live / Reconnecting / Degraded" pill.
  const [socketLive, setSocketLive] = useState(false);
  const [pullHealthy, setPullHealthy] = useState(true);
  const errorTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const nameOf = useCallback((uid: string | null) => uid ? (roster.find(r => r.user_id === uid)?.name ?? uid.slice(0, 8)) : "system", [roster]);

  // Friendly, auto-clearing error banner (C6).
  const showError = useCallback((msg: string) => {
    setError(msg);
    if (errorTimerRef.current) clearTimeout(errorTimerRef.current);
    errorTimerRef.current = setTimeout(() => setError(e => (e === msg ? null : e)), 8000);
  }, []);
  useEffect(() => () => { if (errorTimerRef.current) clearTimeout(errorTimerRef.current); }, []);

  const requestPull = useCallback((delay = 300) => {
    if (gapTimerRef.current) return;                     // debounce: one pull per burst
    gapTimerRef.current = setTimeout(() => { gapTimerRef.current = null; void pullRef.current?.(); }, delay);
  }, []);
  useEffect(() => () => { if (gapTimerRef.current) clearTimeout(gapTimerRef.current); }, []);

  const mergeEvents = useCallback((incoming: Ev[]) => {
    const fresh = incoming.filter(e => typeof e.seq === "number" && !seqSeen.current.has(e.seq));
    if (fresh.length === 0) return;
    fresh.forEach(e => { seqSeen.current.add(e.seq); if (e.seq > maxSeqRef.current) maxSeqRef.current = e.seq; });
    contigRef.current = advanceWatermark(seqSeen.current, contigRef.current);
    if (maxSeqRef.current > contigRef.current) requestPull();   // a hole below the head → fill it
    setEvents(prev => [...prev, ...fresh].sort((a, b) => a.seq - b.seq));
  }, [requestPull]);

  const startCountdown = useCallback(() => {
    if (countdownIvRef.current) return; // already counting down (start() + our own session.started broadcast)
    setCountdown(3);
    let n = 3;
    countdownIvRef.current = setInterval(() => {
      n -= 1;
      if (n <= 0) { if (countdownIvRef.current) clearInterval(countdownIvRef.current); countdownIvRef.current = null; setCountdown(null); setPhase("running"); }
      else setCountdown(n);
    }, 1000);
  }, []);
  // Clear the countdown interval on unmount so it can't setState on a dead tree.
  useEffect(() => () => { if (countdownIvRef.current) clearInterval(countdownIvRef.current); }, []);

  // ── initial load ──────────────────────────────────────────────────────────
  useEffect(() => {
    let cancelled = false;
    (async () => {
      const sentAt = Date.now();
      // P5-07: a network drop used to throw here and leave "Loading…" forever.
      const res = await fetch(`/api/team/sessions/${id}`).catch(() => null);
      if (!res) { if (!cancelled) { setError("Couldn't reach the server: check your connection and reload."); setLoading(false); } return; }
      calibrateFromDateHeader(res.headers.get("date"), sentAt, Date.now());   // C5: server clock offset
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        if (!cancelled) { if (body?.removed) setRemoved(body.error ?? "You were removed from this session."); else setError(body?.error ?? "Failed to load."); setLoading(false); }
        return;
      }
      const data = await res.json();
      if (cancelled) return;
      setSession(data.session); setRoster(data.roster); setMe(data.me);
      // A session paused AFTER it started resumes into the running screen (blocked
      // by the halt overlay); paused-before-start stays in the lobby.
      const st = data.session.status as string;
      const started = !!data.session.started_at;
      setPhase(st === "running" ? "running" : st === "paused" ? (started ? "running" : "lobby") : st === "lobby" ? "lobby" : "ended");
      setPaused(st === "paused" && started);
      if (st === "paused" && started) { setPausedReason(data.session.pause_reason ?? null); setPausedDetail(data.session.pause_detail ?? null); }
      setLoading(false);
    })();
    return () => { cancelled = true; };
  }, [id]);

  const isCoordSeat = me?.role === "mgr" || me?.role === "lead";
  useEffect(() => {
    if (!isCoordSeat || phase !== "running") return;
    const arrivals = events.filter(e => (e.type === "staff.inject" && (e.payload as { kind?: unknown }).kind === "decision") || e.type === "stakeholder.asked" || e.type === "containment.requested" || e.type === "forensic.report" || e.type === "edr.host_isolated");
    const maxSeq = arrivals.reduce((m, e) => Math.max(m, e.seq), 0);
    if (lastNoticeSeq.current == null) { lastNoticeSeq.current = maxSeq; return; }   // history is not news
    const fresh = arrivals.filter(e => e.seq > (lastNoticeSeq.current ?? 0));
    lastNoticeSeq.current = Math.max(lastNoticeSeq.current, maxSeq);
    const last = fresh[fresh.length - 1];
    if (!last) return;
    const from = (last.payload as { from?: { name?: string; role?: string } }).from;
    const one = last.type === "stakeholder.asked" ? { text: `${from?.name ?? "A stakeholder"} (${from?.role ?? "stakeholder"}) is asking you a question.`, go: "stakeholders" as const }
      : last.type === "containment.requested" ? { text: `${nameOf(last.actor_id)} asks you to approve a containment.`, go: "escalations" as const }
      : last.type === "forensic.report" ? { text: `${nameOf(last.actor_id)} (Tier-3) sent you a forensic report.`, go: "board" as const }
      : last.type === "edr.host_isolated" ? { text: `${nameOf(last.actor_id)} isolated ${String((last.payload as { host?: unknown }).host ?? "a host")} from the EDR console.`, go: "board" as const }
        : { text: `New decision for you: ${from?.name ?? "your team"}.`, go: "desk" as const };
    // Two items arriving together (a decision card and a stakeholder question in the same tick)
    // used to show only the last one, and the other went unnoticed (trainee report 2026-10-23).
    const notice = fresh.length > 1 ? { text: `${fresh.length} new items need you: ${one.text.replace(/\.$/, "")}, and ${fresh.length - 1} more. See the waiting counts on the tabs.`, go: one.go } : one;
    setMgrNotice(notice);
    const t = setTimeout(() => setMgrNotice(n => (n === notice ? null : n)), 20_000);
    return () => clearTimeout(t);
  }, [events, isCoordSeat, phase]); // eslint-disable-line react-hooks/exhaustive-deps

  // First-use role guide: pop it once per role when the exercise goes live.
  useEffect(() => {
    if (phase !== "running" || !me?.role) return;
    try {
      const key = `team-guide-seen-${me.role}`;
      if (!localStorage.getItem(key)) { setShowGuide(true); localStorage.setItem(key, "1"); }
    } catch { /* private mode: just skip the auto-popup */ }
  }, [phase, me?.role]);

  // ── event log sync: initial load + gap-filling reconcile, in EVERY phase ──
  //    Lobby too (C2): a client that missed the one session.started broadcast used
  //    to sit in the lobby while the shift ran. The cursor is the contiguous
  //    watermark (C1), so any hole below the head is re-fetched.
  useEffect(() => {
    const sb = getSupabaseBrowserClient();
    if (!sb) return;
    let stop = false;
    let failures = 0;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const pull = async () => {
      // Paginate by seq cursor in 1000-row pages (PostgREST caps a single query at ~1000 rows).
      let cursor = contigRef.current;
      try {
        for (let guard = 0; guard < 60 && !stop; guard++) {
          const { data, error: pullErr } = await sb.from("session_events").select("seq, type, actor_id, role, payload, occurred_at").eq("session_id", id).gt("seq", cursor).order("seq").limit(1000);
          if (pullErr) throw pullErr;
          if (stop || !data || data.length === 0) break;
          mergeEvents(data as Ev[]);
          cursor = (data[data.length - 1] as Ev).seq;
          if (data.length < 1000) break;
        }
        failures = 0; setPullHealthy(true);
      } catch {
        failures++; setPullHealthy(false);
      }
    };
    pullRef.current = pull;
    void pull();
    if (phase === "ended") return () => { stop = true; if (pullRef.current === pull) pullRef.current = null; };
    // Realtime broadcast is the primary delivery. Reconcile from the DB only when the
    // channel is unhealthy, silent for a while, or a gap is known — plus a slow lobby
    // poll for session.started. Exponential backoff + jitter so a realtime outage
    // doesn't make every client poll in lockstep.
    const schedule = () => {
      const base = phase === "lobby" ? 15000 : 10000;
      const delay = Math.min(60000, base * 2 ** failures) * (0.8 + Math.random() * 0.4);
      timer = setTimeout(async () => {
        if (stop) return;
        const needs = phase === "lobby" || !channelHealthyRef.current
          || Date.now() - lastRealtimeAtRef.current > 25000 || contigRef.current < maxSeqRef.current;
        if (needs) await pull();
        schedule();
      }, delay);
    };
    schedule();
    const onVisible = () => { if (document.visibilityState === "visible") void pull(); };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      stop = true;
      if (timer) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisible);
      if (pullRef.current === pull) pullRef.current = null;
    };
  }, [phase, id, mergeEvents]);

  // ── realtime: presence + broadcast ─────────────────────────────────────────
  useEffect(() => {
    if (!me) return;
    const sb = getSupabaseBrowserClient();
    if (!sb) return;
    let cancelled = false;
    let createdChannel: RealtimeChannel | null = null;
    // C5: keep the realtime socket's JWT fresh — a ~1h token expiry would otherwise
    // silently drop this client from presence and trip false coverage/owner halts.
    const { data: authSub } = sb.auth.onAuthStateChange((_evt, session) => {
      const t = session?.access_token;
      if (t) { try { sb.realtime.setAuth(t); } catch { /* socket not ready yet */ } }
    });
    (async () => {
      const { data: sess } = await sb.auth.getSession();
      const token = sess.session?.access_token;
      if (token) sb.realtime.setAuth(token);
      if (cancelled) return; // C4: unmounted before we got here — don't create a channel
      const channel = sb.channel(`session:${id}`, { config: { private: true, presence: { key: me.id } } });
      createdChannel = channel;
      channelRef.current = channel;
      channel
        .on("presence", { event: "sync" }, () => {
          lastRealtimeAtRef.current = Date.now(); // realtime is alive
          const state = channel.presenceState() as Record<string, { ready?: boolean }[]>;
          setOnline(new Set(Object.keys(state)));
        })
        .on("broadcast", { event: "session_event" }, ({ payload }) => {
          lastRealtimeAtRef.current = Date.now(); // realtime is alive → the reconcile pull can stay idle
          const p = payload as Ev & { actor_id?: string };
          noteServerTimestamp((p as { occurred_at?: string }).occurred_at);   // C5: tighten the server clock
          // Defence in depth (the realtime write policy is presence-only, so clients
          // can't broadcast at all): never trust a seq far beyond our log head — one
          // forged huge seq would otherwise blind the gap-fill pull for the session.
          if (typeof p.seq === "number" && maxSeqRef.current > 0 && p.seq > maxSeqRef.current + 1000) return;
          if (p.type === "session.started") { setSession(s => s ? { ...s, status: "running" } : s); startCountdown(); }
          else if (p.type === "session.ended") { setSession(s => s ? { ...s, status: "ended" } : s); setCountdown(null); setPhase("ended"); const rr = (p.payload as { reason?: string })?.reason; if (rr) setEndReason(rr); }
          else if (p.type === "session.paused") { setSession(s => s ? { ...s, status: "paused" } : s); setPaused(true); const pl = p.payload as { reason?: string; detail?: string }; setPausedReason(pl?.reason ?? "manual"); setPausedDetail(pl?.detail ?? null); }
          else if (p.type === "session.resumed") { setSession(s => s ? { ...s, status: "running" } : s); setPaused(false); setPausedReason(null); setPausedDetail(null); }
          if (typeof p.seq === "number") mergeEvents([{ seq: p.seq, type: p.type, actor_id: p.actor_id ?? null, role: p.role ?? null, payload: p.payload ?? {}, occurred_at: (p as { occurred_at?: string }).occurred_at }]);
        })
        .subscribe(async status => {
          channelHealthyRef.current = status === "SUBSCRIBED";
          setSocketLive(status === "SUBSCRIBED");
          if (status === "SUBSCRIBED") {
            lastRealtimeAtRef.current = Date.now();
            // C1: every (re)join may have missed broadcasts — fill the gap immediately.
            void pullRef.current?.();
            await channel.track({ online: true });
          }
        });
      // C4: if we unmounted while awaiting/subscribing, tear the just-created channel down now.
      if (cancelled) { sb.removeChannel(channel); if (channelRef.current === channel) channelRef.current = null; createdChannel = null; }
    })();
    return () => {
      cancelled = true;
      try { authSub?.subscription?.unsubscribe(); } catch { /* already gone */ }
      const ch = createdChannel ?? channelRef.current;
      if (ch) getSupabaseBrowserClient()?.removeChannel(ch);
      if (channelRef.current === ch) channelRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, me?.id]);

  // ── action helper ───────────────────────────────────────────────────────────
  // I8: the SAME action repeated back-to-back within 2s (double-click) reuses its
  // key, so the server returns the first row instead of writing a duplicate. Any
  // different action in between gets a fresh key — ready → unready → ready or
  // claim → release → claim must all go through (a time-bucket key replayed them).
  const lastIntentRef = useRef<{ sig: string; key: string; at: number } | null>(null);
  // Tier-3 cases (2026-12-04): every Tier-3 write carries its case (t3Cases.ts). A ref keeps actR stable.
  const t3TagRef = useRef<{ on: boolean; events: Ev[]; active: number | null }>({ on: false, events: [], active: null });
  const [t3CasePick, setT3CasePick] = useState<number | null>(null);
  // actR: the full outcome incl. the server's rejection code, so a console can
  // RECOVER (claim_held / case_owned → offer an explicit take-over). `handled` codes
  // don't raise the banner — the caller renders its own inline prompt for them.
  const actR = useCallback(async (type: string, payload: Record<string, unknown>, opts?: { handled?: ActionErrorCode[] }): Promise<ActOutcome> => {
    const sb = getSupabaseBrowserClient();
    const quiet = type === "event.opened";               // click telemetry never raises a banner
    if (!sb) { if (!quiet) showError("Not connected: reload the page."); return { ok: false, code: null }; }
    // Written work is English only, as in the solo report (reportLanguage.ts); team chat stays free.
    if (payloadHasNonEnglish(type, payload)) { showError(TEAM_ENGLISH_ONLY_MESSAGE); return { ok: false, code: null, message: TEAM_ENGLISH_ONLY_MESSAGE }; }
    let caseSwitch: number | null = null;
    if (t3TagRef.current.on) { const t = tagT3Payload(type, payload, t3TagRef.current.events, t3TagRef.current.active); payload = t.payload; caseSwitch = t.switchTo; }
    const sig = `${type}:${hashString(JSON.stringify(payload ?? {}))}`;
    const now = Date.now();
    const last = lastIntentRef.current;
    const idem = last && last.sig === sig && now - last.at < 2000
      ? last.key
      : `${sig}:${now.toString(36)}${Math.random().toString(36).slice(2, 8)}`;
    lastIntentRef.current = { sig, key: idem, at: now };
    const { data, error: e } = await sb.rpc("apply_session_action", { p_session: id, p_type: type, p_payload: payload, p_idempotency_key: idem });
    if (e) {
      const code = actionErrorCode(e.message);
      if (!quiet && !(code && opts?.handled?.includes(code))) showError(friendlyActionError(e.message));
      return { ok: false, code, message: friendlyActionError(e.message) };
    }
    // C1: merge our own row straight away — our action must never depend on its broadcast.
    const row = data as Ev | null;
    if (row && typeof row.seq === "number") {
      mergeEvents([{ seq: row.seq, type: row.type, actor_id: row.actor_id ?? null, role: row.role ?? null, payload: row.payload ?? {}, occurred_at: row.occurred_at }]);
      // A case this Tier-3 just opened (or joined again) becomes the active case.
      if (caseSwitch != null) setT3CasePick(caseSwitch);
      else if (type === "t3.scope.entity" && payload.case_open === true) setT3CasePick(row.seq);
    }
    if (!quiet) setError(null);
    return { ok: true, code: null };
  }, [id, mergeEvents, showError]);
  // The boolean form every other caller uses (unchanged contract).
  const act = useCallback(async (type: string, payload: Record<string, unknown>) => (await actR(type, payload)).ok, [actR]);

  async function setReady(ready: boolean) {
    setBusy(true); setError(null); setPendingReady(ready);   // flip the button at once
    await act(ready ? "member.ready" : "member.unready", {}).catch(() => false);
    // actR merged the server's own row on success, so the derived readyMap already holds the
    // truth; on failure the error banner shows and the button falls back to the server state.
    setPendingReady(null); setBusy(false);
  }
  // P5-07: a rejected fetch (network drop) used to skip setBusy(false) and leave
  // Start / End / Pause disabled for the rest of a live exercise.
  const NET_ERR = "Couldn't reach the server: check your connection and try again.";
  async function start() {
    setBusy(true); setError(null);
    const res = await fetch(`/api/team/sessions/${id}/start`, { method: "POST" }).catch(() => null);
    setBusy(false);
    if (!res) { setError(NET_ERR); return; }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) { setError(data?.error ?? "Could not start."); return; }
    setNote("Exercise starting…"); startCountdown();
  }
  // End (2026-11 review: End threw everyone into the review mid-sentence). The server ends the shift
  // two minutes after "scheduled" so everyone can send what they are writing; "now" skips the wait;
  // "cancel" stops a scheduled end. A trainee SOC Manager asks the exercise admin first when one is online.
  async function postEnd(mode: "scheduled" | "now" | "cancel") {
    setBusy(true); setError(null);
    const res = await fetch(`/api/team/sessions/${id}/end`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ mode }) }).catch(() => null);
    setBusy(false);
    if (!res) { setError(NET_ERR); return false; }
    if (!res.ok) { setError((await res.json().catch(() => ({})))?.error ?? "Could not end the shift."); return false; }
    if (mode === "now") setPhase("ended");
    return true;
  }
  async function end() {
    if (phase === "lobby") { if (confirm("Close this session for the whole team? It cannot be reopened.")) await postEnd("now"); return; }
    if (me?.role === "mgr" && !me.is_staff && instructor && online.has(instructor.user_id)) {
      const ok = await act("message.sent", { text: "The SOC Manager asks to end the shift.", kind: "end_request" });
      if (ok) setEndNote("You asked the exercise admin to end the shift. The shift goes on until they decide.");
      return;
    }
    // Staff see what ending skips: planned attacks that never reached the feed (2026-10-18 review).
    let warn = "";
    if (me?.is_staff) {
      const sch = await fetch(`/api/team/sessions/${id}/schedule`).then(r => (r.ok ? r.json() : null)).catch(() => null) as { pending?: { kind: string }[] } | null;
      const planned = (sch?.pending ?? []).filter(p => p.kind === "planned").length;
      if (planned > 0) warn = `${planned} planned attack${planned === 1 ? " has" : "s have"} not started yet and won't be part of the review. Use "Attacks still to come", then Now, to release ${planned === 1 ? "it" : "them"} first.`;
    }
    setEndAsk({ warn });
  }
  async function pauseSession(p: boolean) {
    setBusy(true); setError(null);
    const res = await fetch(`/api/team/sessions/${id}/pause`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ paused: p, reason: "manual" }) }).catch(() => null);
    setBusy(false);
    if (!res) { setError(NET_ERR); return; }
    if (!res.ok) { setError((await res.json().catch(() => ({})))?.error ?? "Could not update the session."); return; }
    setPaused(p); setPausedReason(p ? "manual" : null); setPausedDetail(null); // optimistic; broadcast confirms for all
  }

  // ── derived ─────────────────────────────────────────────────────────────────
  // Observers watch only — they never "ready up", so they must not count toward the
  // ready-check (otherwise an observer wedges Start forever) nor the coverage set.
  const readyMap = useMemo(() => deriveReadyMap(roster, events, me, pendingReady), [roster, events, me, pendingReady]);
  const players = roster.filter(r => r.role !== "instructor" && r.role !== "observer" && r.status !== "left");   // a removed no-show never wedges Start
  const allReady = players.length > 0 && players.every(p => readyMap[p.user_id]);
  // Only the SOC Manager / Lead can send a SITREP — without one, management requests can't be answered.
  const hasManager = roster.some(r => (r.role === "mgr" || r.role === "lead") && r.status !== "left");
  const iAmPlayer = !!(me && me.role && me.role !== "instructor" && me.role !== "observer");
  const iAmReady = !!(me && readyMap[me.id]);
  // Who may run what (owner decision 2026-11): is_staff is a team admin of this org (server-decided).
  const gate = teamRoomGate(me);
  // Run and play (Tal 2026-12-06): an exercise admin in a playing seat sees the room as a player does
  // (no real inject kinds, no private chats) and keeps only Pause, End and the pace dial.
  const playerMe = me?.plays ? { ...me, is_staff: false } : me;
  const canRunSession = gate.canRunShift; // who may pause / end
  // QA M1 (staff view): invitees whose access to the organisation expired can never mark ready.
  const lapsedPlayers = players.filter(p => p.lapsed);
  // QA L3: the products the session runs on (the categories changed from the company's own).
  // The named organization's industry and platforms (Microsoft workplace always present).
  const envLine = session?.env ? [INDUSTRY_CHOICES.find(i => i.id === session.env!.industry)?.label, "Microsoft 365 & Windows endpoints",
    ...PLATFORM_CHOICES.filter(p => session.env!.platforms.includes(p.id)).map(p => p.label)].filter(Boolean).join(" · ") : "";
  const stackLine = STACK_CHOICES.map(c => { const v = session?.stack?.[c.category]; return v ? `${c.label}: ${PRODUCT_LABEL[v as keyof typeof PRODUCT_LABEL] ?? v}` : null; }).filter(Boolean).join(" · ");
  // v2 (migration 0071): coverage / instructor-left pauses are decided SERVER-side
  // from heartbeats; this browser only reports presence and renders the result.
  const v2 = (session?.schema_version ?? 1) >= 2;
  const beatUnstable = useTeamHeartbeat(v2 && phase !== "ended" ? id : null);

  // C3: roster/role changes arrive as member.* events — refresh roster + my role
  // live (a reassigned seat used to need every client to reload). session.started
  // also refreshes the session meta: /start is where schema_version is (re)confirmed,
  // and a lobby client holding a stale v1 meta would skip heartbeats — the server
  // tick would then pause the room as "instructor left".
  const refreshSessionMeta = useCallback(async () => {
    const res = await fetch(`/api/team/sessions/${id}`);
    if (!res.ok) {
      // M1: removed mid-session → close the room for me (the server already refuses my reads/writes).
      if (res.status === 403) { const b = await res.json().catch(() => null); if (b?.removed) setRemoved(b.error ?? "You were removed from this session."); }
      return;
    }
    const data = await res.json().catch(() => null);
    if (data?.roster) setRoster(data.roster);
    if (data?.me) setMe(data.me);
    const ver = data?.session?.schema_version;
    if (typeof ver === "number") setSession(s => s ? { ...s, schema_version: ver } : s);
  }, [id]);
  const metaChangeSeq = useMemo(() => {
    let s = 0;
    for (const e of events) if (e.type === "member.added" || e.type === "member.role_changed" || e.type === "member.removed" || e.type === "session.started") s = e.seq;
    return s;
  }, [events]);
  useEffect(() => { if (metaChangeSeq > 0) void refreshSessionMeta(); }, [metaChangeSeq, refreshSessionMeta]);

  // ── Session-lifecycle: presence-based coverage & auto-close ──────────────────
  const instructor = useMemo(() => roster.find(r => r.role === "instructor") ?? null, [roster]);
  // Core relay = Tier-1 (triage) → Tier-2 (investigate). A core role ASSIGNED to the team with nobody
  // online is shown as a notice in the shift bar (nothing pauses any more, 2026-11).
  const CORE_ROLES: ("t1" | "t2")[] = ["t1", "t2"];
  // Don't evaluate coverage until presence has synced me in — otherwise the empty
  // initial online-set would false-trigger a halt the instant the run begins.
  const presenceReady = !!(me && online.has(me.id));
  const anyPlayerOnline = players.some(p => online.has(p.user_id));
  const uncoveredCore = (phase === "running" && presenceReady)
    ? CORE_ROLES.filter(r => roster.some(m => m.role === r) && !roster.some(m => m.role === r && online.has(m.user_id)))
    : [];
  const haltReason = (phase === "running" && presenceReady)
    ? (!anyPlayerOnline
        ? "Everyone has left the exercise."
        : uncoveredCore.length > 0
          ? `No ${uncoveredCore.map(r => ROLE_LABEL[r]).join(" and no ")} online right now.`
          : null)
    : null;
  // 2026-11: automatic pauses are gone (the server refuses any pause reason but "manual"). The
  // overlay shows only when the session is really paused by a person; who is missing is a
  // non-blocking notice in the shift bar (presence.notice from the server, or this browser's view).
  const haltActive = phase === "running" && paused;
  const pausedBy = useMemo(() => { let ev: Ev | null = null; for (const e of events) if (e.type === "session.paused") ev = e; return ev?.actor_id ?? null; }, [events]);
  const haltMessage = paused ? (pausedBy ? `Paused by ${roster.find(r => r.user_id === pausedBy)?.name ?? "the exercise admin"}.` : "The shift is paused.") : "";
  // The halt overlay is a blocking alert dialog: move focus into it when it appears
  // (no trap — it may coexist with another modal's trap; aria-modal hides the rest).
  const haltRef = useRef<HTMLDivElement>(null);
  const haltOpen = haltActive && !haltDismissed;
  useEffect(() => { if (haltOpen) haltRef.current?.focus(); }, [haltOpen]);
  // Debounce coverage loss: only confirm a halt if it persists ~12s (matches the
  // spirit of the owner-left grace). Resume/clear is immediate.
  useEffect(() => {
    if (!haltReason) {
      if (haltTimerRef.current) { clearTimeout(haltTimerRef.current); haltTimerRef.current = null; }
      setHaltConfirmed(false);
      return;
    }
    if (haltConfirmed || haltTimerRef.current) return;
    haltTimerRef.current = setTimeout(() => { haltTimerRef.current = null; setHaltConfirmed(true); }, 12000);
    return () => { if (haltTimerRef.current) { clearTimeout(haltTimerRef.current); haltTimerRef.current = null; } };
  }, [haltReason, haltConfirmed]);

  // who-just-left popups: diff the online set against the previous sync.
  useEffect(() => {
    if (phase === "ended") return;
    const cur = online, prev = prevOnlineRef.current;
    const dropped = roster.filter(m => prev.has(m.user_id) && !cur.has(m.user_id));
    if (dropped.length > 0) {
      setLeftNotices(ns => [...ns, ...dropped.map(m => ({ key: `${m.user_id}-${Date.now()}`, name: m.name, role: ROLE_LABEL[m.role] ?? m.role }))].slice(-4));
    }
    prevOnlineRef.current = new Set(cur);
  }, [online, roster, phase]);
  // auto-expire the oldest leave-popup so the stack clears itself.
  useEffect(() => {
    if (leftNotices.length === 0) return;
    const t = setTimeout(() => setLeftNotices(ns => ns.slice(1)), 8000);
    return () => clearTimeout(t);
  }, [leftNotices]);
  // when the halt clears, drop any staff "dismiss" of the overlay.
  useEffect(() => { if (!haltActive) setHaltDismissed(false); }, [haltActive]);

  // C1: reconcile lifecycle from the event log so a missed broadcast can't strand a
  // client on the wrong screen. The 6s reconcile pull merges the session.* event;
  // this then corrects phase/paused/reason to match the latest lifecycle event.
  useEffect(() => {
    let latest: Ev | null = null;
    for (const e of events) if (typeof e.type === "string" && e.type.startsWith("session.")) latest = e; // events are seq-sorted asc
    if (!latest) return;
    const pl = (latest.payload ?? {}) as { reason?: string; detail?: string };
    if (latest.type === "session.ended") {
      if (phase !== "ended") { setPhase("ended"); setCountdown(null); if (pl.reason) setEndReason(pl.reason); }
    } else if (latest.type === "session.paused") {
      if (!paused) { setPaused(true); setPausedReason(pl.reason ?? "manual"); setPausedDetail(pl.detail ?? null); }
    } else if (latest.type === "session.resumed") {
      if (paused) { setPaused(false); setPausedReason(null); setPausedDetail(null); }
    } else if (latest.type === "session.started") {
      // only if we clearly MISSED the start (no countdown running) — never cut a live countdown short.
      if (phase === "lobby" && countdown === null) setPhase("running");
    }
  }, [events, phase, paused, countdown]);

  const feed = useMemo(() => events.filter(e => e.type === "feed.event"), [events]);
  // A player's seat and last action (Tier-2/3 takeover rule).
  const personOf = useMemo(() => {
    const role = new Map(roster.map(m => [m.user_id, m.role]));
    const last = new Map<string, number>();
    for (const e of events) if (e.actor_id && e.type !== "event.opened" && e.occurred_at) last.set(e.actor_id, Date.parse(e.occurred_at));
    return (u: string) => ({ role: role.get(u) ?? null, lastActMs: last.get(u) ?? null });
  }, [roster, events]);
  // Help-desk tickets nobody has answered yet (Tier-1's to answer — fix 6).
  const openTickets = useMemo(() => {
    const answered = new Set(events.filter(e => e.type === "ticket.answered").map(e => String((e.payload as { ticket_seq?: unknown }).ticket_seq)));
    return events.filter(e => e.type === "staff.inject" && (e.payload as { kind?: unknown }).kind === "ticket" && !answered.has(String(e.seq))).length;
  }, [events]);
  // G-07 escalation state machine — per ROUND (a bounced/resolved log can be escalated
  // again) with the owner = first acknowledger or an explicit take-over (P0-3).
  // `escalations` = the current round of each escalated log (one inbox row per log).
  const escStates = useMemo(() => escalationStates(events), [events]);
  const escalations = useMemo(() => [...escStates.values()].filter(s => s.rounds > 0).map(s => s.request).sort((a, b) => a.seq - b.seq), [escStates]);
  // Explicit Tier-2 → Tier-3 elevations (deep hunt). A separate queue so T3 gets
  // work handed to it, not just a shared inbox.
  const elevations = useMemo(() => events.filter(e => e.type === "elevation.requested"), [events]);
  // Event-ids already escalated to Tier-3 — so T2's button shows an "escalated" state.
  const elevatedIds = useMemo(() => new Set(elevations.map(e => String((e.payload as { event_id?: string }).event_id))), [elevations]);
  // Which escalations already have a T2 incident report (§5 hard gate on resolve/containment).
  const reportedIds = useMemo(() => new Set(events.filter(e => e.type === "report.submitted").map(e => String((e.payload as { event_id?: string }).event_id))), [events]);
  // A2: the filed report per case (findings/verdict/recommendation) so a T2→T3 elevation can carry it.
  const reportByEid = useMemo(() => { const m = new Map<string, { verdict?: string; findings?: string; recommendation?: string; summary?: string }>(); for (const e of events) if (e.type === "report.submitted") m.set(String((e.payload as { event_id?: string }).event_id), e.payload as { verdict?: string; findings?: string; recommendation?: string; summary?: string }); return m; }, [events]);
  // Silent-failure guard (F6): attack activity streaming and NOBODY escalated yet.
  // v2: the server emits a spoiler-free hint.nudge (the browser no longer holds the
  // answer key, and a nudge timed to one log would point at it). v1 legacy sessions
  // still carry the key in their payloads, so they keep the old client-side rule.
  const nowTick = useServerNow(15_000);
  // The tab title counts what waits for THIS player, for every role, so it shows in a background tab
  // and next to the Sentinel window (which counts the same way, teamWindowCounts.ts).
  const myWaiting = useMemo(() => {
    if (!me || phase !== "running") return 0;
    const members = roster.map(m => ({ user_id: m.user_id, role: m.role, status: m.status, active: online.has(m.user_id) }));
    const w = waitingCounts(events, { meId: me.id, role: me.role, isStaff: me.is_staff && !me.plays, members, chatReadSeq: Number.MAX_SAFE_INTEGER });
    let n = w.approvals + actionInbox(events, { id: me.id, role: me.role }, roster).length;
    if (me.role === "t2" || me.role === "t3") n += w.escalations + w.approved;
    if (me.role === "mgr" || me.role === "lead") n += openDecisionCards(events, nowTick) + openStakeholderQuestions(events, nowTick) + waitingEscalations(events) - pendingApprovals(events);
    if (me.is_staff && openEndRequest(events)) n += 1;
    return Math.max(0, n);
  }, [me, phase, roster, online, events, nowTick]);
  useEffect(() => {
    document.title = titleWithCount(document.title, myWaiting);
    return () => { document.title = titleWithCount(document.title, 0); };
  }, [myWaiting]);
  const guidingNudge = useMemo((): string | null => {
    if (events.some(e => e.type === "escalation.requested")) return null;
    if (v2) {
      let hint: Ev | null = null;
      for (const e of events) if (e.type === "hint.nudge") hint = e;
      return hint ? (asStr((hint.payload as { text?: unknown }).text) || "Nobody has escalated anything yet: re-check the high-severity logs.") : null;
    }
    const firstAttack = feed.find(e => { const v = (e.payload as { expected_verdict?: string }).expected_verdict; return v === "tp" || v === "escalate"; });
    if (!firstAttack?.occurred_at) return null;
    const mins = Math.floor((nowTick - Date.parse(firstAttack.occurred_at)) / 60000);
    return mins >= 3 ? `High-signal activity has been in the feed for ~${mins} min with no escalation yet. Is the team watching the right log? Triage it and escalate if it's real.` : null;
  }, [feed, events, v2, nowTick]);
  // G-09 + P0-4: containment requests keyed by REQUEST seq (a new request after a
  // denial is its own pending row; approve/deny/execute apply per request).
  const containments = useMemo(() => containmentRequests(events), [events]);
  // G-10: latest working scope (T2 sets, T3 confirms). `confirmed` only while the
  // LATEST scope event is the confirmation (it used to stick after a later scope.set).
  // Per-incident scopes + incident labels power the per-incident case view.
  const scopes = useMemo(() => scopeByIncident(events), [events]);
  const scopeState = useMemo(() => { const s = latestScope(events); return s ? { hosts: s.hosts, users: s.users, techniques: s.techniques, confirmed: s.confirmed, by: s.by } : null; }, [events]);
  const incidents = useMemo(() => incidentLabels(events), [events]);
  const incidentOf = useMemo(() => incidentByEvent(events), [events]);
  const dispositions = useMemo(() => new Map(events.filter(e => e.type === "disposition.set").map(e => [String(e.payload.event_id), String(e.payload.verdict)])), [events]);
  // G-04b: per-row triage state for the shared feed badges (reflects the player's own
  // actions — claimed/dispositioned/escalated — never ground truth).
  const escalatedIds = useMemo(() => new Set(events.filter(e => e.type === "escalation.requested").map(e => String((e.payload as { event_id?: string }).event_id))), [events]);
  // Who takes Tier-1's escalations on this shift: Tier-3 when no Tier-2 is on the team (Tal, 2026-12-04:
  // a T1+T3 shift labelled every escalation "Tier-2"). And who sent each one: a case Tier-2 or Tier-3 opened
  // is not an escalation to Tier-2.
  const noManager = !roster.some(m => (m.role === "mgr" || m.role === "lead") && m.status !== "left");
  const caseTier: "Tier-2" | "Tier-3" = roster.some(m => m.role === "t2" && m.status !== "left") ? "Tier-2" : "Tier-3";
  // Tier-3 works one case at a time; every step reads the active case only (t3-case-scope-ux.md).
  const t3Cases = useMemo(() => t3CasesOf(events), [events]);
  const t3CaseSeq = t3Cases.some(c => c.seq === t3CasePick) ? t3CasePick : (t3Cases.at(-1)?.seq ?? null);
  const t3Active = t3Cases.find(c => c.seq === t3CaseSeq) ?? null;
  const t3Events = useMemo(() => eventsForCase(events, t3CaseSeq), [events, t3CaseSeq]);
  const [t3ShowAll, setT3ShowAll] = useState(false);
  // Step 2 lists the active case's hosts only (Tal, 2026-12-05), the same as its host logs. Null on a shift without cases.
  const t3CaseHosts = useMemo(() => (t3Active ? buildRegister(t3Events).filter(r => r.kind === "host").map(r => r.entity) : null), [t3Active, t3Events]);
  // No active case: only hosts handed to Tier-3 or put into an investigation by a Tier-3 (Tal, 2026-12-06).
  const t3EvHosts = useMemo(() => t3CaseHosts ?? (me?.role === "t3" ? t3EvidenceHosts(events, { id: me.id, role: me.role }, roster, feed) : null), [t3CaseHosts, me?.role, me?.id, events, roster, feed]);
  // With no Tier-2, the close-out also resolves the Tier-1 escalations taken into the case (Tal, 2026-12-05).
  const t3ResolveOnClose = useMemo(() => (caseTier === "Tier-3" && t3CaseSeq != null ? tier1EscalationsOfCase(events, t3CaseSeq) : []), [caseTier, events, t3CaseSeq]);
  useEffect(() => { t3TagRef.current = { on: me?.role === "t3", events, active: t3CaseSeq }; }, [me?.role, events, t3CaseSeq]);
  // "Your cases" (t3-cases-overview-spec.md): one row per case, with its hosts, stage and next step.
  const t3CaseRows = useMemo<CaseRow[]>(() => {
    if (me?.role !== "t3") return [];
    const edr = edrHostsOf(feed);
    return t3Cases.map(c => {
      const ev = eventsForCase(events, c.seq);
      const close = ev.find(e => e.type === "t3.closeout");
      const step = nextStep(ev, { edrHosts: edr, noManager });
      // Hosts AND accounts: a case on an account showed "0 compromised" while its account was compromised.
      const hosts = { confirmed: 0, suspected: 0, cleared: 0, cannot: 0 };
      const reg = buildRegister(ev);
      for (const r of reg) { if (r.state === "confirmed") hosts.confirmed++; else if (r.state === "suspected") hosts.suspected++; else if (r.state === "cleared") hosts.cleared++; else hosts.cannot++; }
      const req = caseHandoffRequest(events, c);
      const rp = (req?.payload ?? {}) as { severity?: unknown; summary?: unknown };
      const severity = c.severity ?? (req ? severityOf(rp.severity) : null);
      // A case with nothing in it yet (a hand-off on a log with no host or account) is not "waiting for a case".
      const empty = !reg.length && !close;
      return { seq: c.seq, label: c.label, host: c.host, kind: c.kind, by: c.by, source: c.source, from: c.from, at: c.at,
        severity, handoff: req && c.handoff ? { kind: c.handoff.kind, req } : null, summary: (typeof rp.summary === "string" && rp.summary.trim()) || c.summary,
        status: close ? ((close.payload as { outcome?: unknown }).outcome === "false_positive" ? "Closed: false positive" : noManager ? "Closed: attack" : "With the SOC Manager") : empty ? "Mapping affected hosts" : phaseLabel(step.phase, noManager), closed: !!close, closedAt: close?.occurred_at ?? null, hosts,
        next: close ? null : empty ? "Add the host or account this case is about: search an IOC below" : step.text };
    });
  }, [me?.role, t3Cases, events, feed, noManager]);
  const t3CaseOptions = useMemo(() => t3CaseRows.map(r => ({ seq: r.seq, label: r.label, from: r.kind === "self" ? (r.by && r.by !== me?.id ? "Teammate" : "You") : "Hand-off", status: r.status, closed: r.closed })), [t3CaseRows, me?.id]);
  // Hand-offs not taken yet, from Tier-2, or from Tier-1 when the team has no Tier-2.
  const t3Waiting = useMemo(() => (me ? waitingForT3(events, { id: me.id, role: me.role ?? "" }, roster) : []), [events, me, roster]);
  const firstEscalation = useMemo(() => { const m = new Map<string, Ev>(); for (const e of events) if (e.type === "escalation.requested") { const k = String((e.payload as { event_id?: string }).event_id); if (!m.has(k)) m.set(k, e); } return m; }, [events]);
  // QA-TEAM-5: a log Tier-2 bounced back belongs to Tier-1 again. Until someone re-triages
  // it (a new verdict after the bounce) or re-escalates it, it goes back in the triage queue
  // with its SLA age instead of vanishing from every queue.
  const bouncedPending = useMemo(() => {
    const lastBounce = new Map<string, number>(); const lastTouch = new Map<string, number>();
    for (const e of events) {
      const eid = String((e.payload as { event_id?: string }).event_id ?? "");
      if (!eid) continue;
      if (e.type === "escalation.bounced") lastBounce.set(eid, e.seq);
      else if (e.type === "escalation.requested" || e.type === "disposition.set" || e.type === "escalation.resolved") lastTouch.set(eid, e.seq);
    }
    return new Set([...lastBounce].filter(([eid, seq]) => (lastTouch.get(eid) ?? -1) < seq).map(([eid]) => eid));
  }, [events]);
  const queueEscalated = useMemo(() => new Set([...escalatedIds].filter(eid => !bouncedPending.has(eid))), [escalatedIds, bouncedPending]);
  const queueDispositions = useMemo(() => {
    if (!bouncedPending.size) return dispositions;
    const m = new Map(dispositions); for (const eid of bouncedPending) m.delete(eid); return m;
  }, [dispositions, bouncedPending]);
  // Threat-intel truth — built on the server, because this feed carries no answer key
  // (without it an attacker's hash / C2 looked up clean). QA M4: asked only for the IOCs
  // of the logs in this analyst's hands — the ones they opened, plus escalated cases.
  const iocInHand = useMemo(() => feed.filter(f => { const k = String((f.payload as { id?: unknown }).id ?? f.seq); return openedIds.has(k) || escalatedIds.has(k); }), [feed, openedIds, escalatedIds]);
  const iocTruth = useTeamIocTruth(id, iocInHand);
  useEffect(() => { if (t1Sel) markOpened(t1Sel); }, [t1Sel, markOpened]);   // T1Console records the open itself
  // Work-division: the latest overload nudge from the coordinator, shown to the whole
  // team so idle analysts pick up slack, until dismissed or superseded. Keyed on seq
  // (not server occurred_at) so a timestamp-parse/skew can't silently suppress it.
  const activeNudge = useMemo(() => {
    let latest: Ev | null = null;
    for (const e of events) if (e.type === "coordination.nudge") latest = e;
    if (!latest || (latest.seq ?? 0) <= dismissedNudgeSeq) return null;
    return latest;
  }, [events, dismissedNudgeSeq]);
  // A3/C5: the ONE claims projection (shared with T1 + the Situation Board), aged on
  // the server clock so a skewed laptop can't expire a teammate's claim early.
  const claimByEid = useMemo(() => activeClaims(events, nowTick), [events, nowTick]);
  // QA M3: paused time never ages an alert toward its SLA (nor a claim — activeClaims).
  const pauseSpans = useMemo(() => pausedSpans(events, nowTick), [events, nowTick]);
  // The Tier-1 alert queue — computed over the WHOLE feed (the SIEM table only renders
  // the latest 120 logs, so an old un-triaged alert used to show only in the queue).
  // A log Tier-1 added to an open case is handled: it leaves the queue like an escalated one.
  const attached = useMemo(() => attachedLogs(events), [events]);
  const addedByCase = useMemo(() => attachedByCase(events), [events]);
  const queueHandled = useMemo(() => { const s = new Set(queueEscalated); for (const k of attached.keys()) s.add(k); return s; }, [queueEscalated, attached]);
  const alertQueue = useMemo(() => buildAlertQueue({ feed, dispositions: queueDispositions, escalated: queueHandled, claims: claimByEid, nowMs: nowTick, withMedium: queueWithMedium, pauses: pauseSpans }),
    [feed, queueDispositions, queueHandled, claimByEid, nowTick, queueWithMedium, pauseSpans]);
  const queueByEid = useMemo(() => new Map(alertQueue.map(q => [q.eid, q])), [alertQueue]);
  // Hosts already isolated from the EDR console: a Tier-1 row on one says so (Sdema review
  // 2026-10-25: Tier-1 spent ten minutes escalating a host Tier-2 had already isolated).
  const isoByHost = useMemo(() => isolationState(events), [events]);
  // The latest isolation request per host (owner, 2026-11-07: isolating needs the senior on shift).
  const isoRequestByHost = useMemo(() => latestRequestByHost(isolationRequests(events)), [events]);
  // Cases with evidence pinned to them: the case stepper's Investigate step is done.
  const pinnedIds = useMemo(() => new Set(events.filter(e => e.type === "evidence.pinned").map(e => String((e.payload as { case_event_id?: unknown; event_id?: unknown }).case_event_id ?? (e.payload as { event_id?: unknown }).event_id))), [events]);
  const hostByEid = useMemo(() => new Map(feed.map(e => [feedEventId(e), String((e.payload as { hostname?: unknown }).hostname ?? "").trim().toLowerCase()])), [feed]);
  // The queue by host and case (Sdema review 2026-10-25): a host nobody has touched goes on top,
  // a host already in a case or isolated goes last and its alerts are added to that case.
  const hostCases = useMemo(() => openCasesByHost(events), [events]);
  const touchedHosts = useMemo(() => touchedHostsOf(events, hostByEid), [events, hostByEid]);
  const hostGroups = useMemo(() => groupQueueByHost(alertQueue, { hostOf: e => String((e.payload as { hostname?: unknown }).hostname ?? ""), cases: hostCases, isolation: isoByHost, touchedHosts }),
    [alertQueue, hostCases, isoByHost, touchedHosts]);
  const orderedQueue = useMemo(() => flattenGroups(hostGroups), [hostGroups]);
  const rowStatus = useCallback((rid?: string) => {
    if (!rid) return null;
    const key = rid.startsWith("ev_") ? rid.slice(3) : rid; // LiveEvent.id → sel-id scheme
    const disposed = dispositions.get(key);
    const c = claimByEid.get(key);
    const claim: "me" | "other" | undefined = c ? (c.by === me?.id ? "me" : "other") : undefined;
    const claimBy = c && claim === "other" ? nameOf(c.by) : undefined;
    const escalated = escalatedIds.has(key);
    const escEv = escalated ? firstEscalation.get(key) : undefined;
    const escalatedLabel = escEv && (escEv.role === "t2" || escEv.role === "t3")
      ? `Case opened by ${escEv.actor_id === me?.id ? "you" : nameOf(escEv.actor_id)} (${escEv.role === "t3" ? "Tier-3" : "Tier-2"})`
      : escalated ? `Escalated to ${caseTier}` : undefined;
    const q = queueByEid.get(key);
    const triage = q ? { mins: q.mins, breached: q.breached, orphan: q.orphan } : undefined;
    const iso = isoByHost.get(hostByEid.get(key) ?? "");
    const contained = iso?.isolated ? { by: nameOf(iso.by) } : undefined;
    const hc = hostCases.get(hostByEid.get(key) ?? "");
    const hostCase = hc && hc.caseEid !== key ? { owner: hc.owner ? nameOf(hc.owner) : null, label: hc.label, host: hc.host } : undefined;
    const att = attached.get(key);
    const attachedTo = att ? { by: att.by === me?.id ? "you" : nameOf(att.by) } : undefined;
    if (!disposed && !claim && !escalated && !triage && !contained && !hostCase && !attachedTo) return null;
    return { disposed, claim, claimBy, escalated, escalatedLabel, triage, contained, hostCase, attached: attachedTo };
  }, [dispositions, claimByEid, escalatedIds, firstEscalation, caseTier, queueByEid, me?.id, nameOf, isoByHost, hostByEid, hostCases, attached]);

  // The SOC queue at a glance (QueueBoard): waiting / investigating / past SLA / escalated / closed.
  const queueStats = useMemo<QueueStats>(() => {
    // Every alert someone took counts, whatever its severity (the queue itself is high+).
    const inv = [...claimByEid.values()];
    const who = new Map<string, number>();
    for (const c of inv) { const n = c.by === me?.id ? "you" : nameOf(c.by); who.set(n, (who.get(n) ?? 0) + 1); }
    const resolved = new Set(events.filter(e => e.type === "escalation.resolved").map(e => String((e.payload as { event_id?: string }).event_id)));
    const waiting = alertQueue.filter(q => !claimByEid.has(q.eid));
    return {
      inQueue: waiting.length,
      oldestMins: waiting.length ? Math.max(...waiting.map(q => q.mins)) : null,
      investigating: inv.length,
      byWho: [...who.entries()].map(([name, n]) => ({ name, n })).sort((a, b) => b.n - a.n),
      breached: alertQueue.filter(q => q.breached).length,
      orphans: alertQueue.filter(q => q.orphan).length,
      // open = escalated, not resolved and not bounced back to Tier-1 (QA-TEAM-5)
      escalatedOpen: [...escalatedIds].filter(eid => !resolved.has(eid) && !bouncedPending.has(eid)).length,
      escalatedTotal: escalatedIds.size,
      closed: [...dispositions.values()].filter(v => v === "false_positive" || v === "benign").length,
      verdictNotEscalated: [...dispositions.entries()].filter(([eid, v]) => (v === "true_positive" || v === "suspicious") && !escalatedIds.has(eid) && !attached.has(eid)).length,
      withMedium: queueWithMedium,
    };
  }, [alertQueue, claimByEid, events, escalatedIds, bouncedPending, dispositions, queueWithMedium, nameOf, me?.id, attached]);
  const activity = useMemo(() => events.filter(e => ["sentinel.incident_updated", "sentinel.bookmark_added", "escalation.requested", "escalation.acknowledged", "escalation.bounced", "escalation.resolved", "elevation.requested", "containment.requested", "containment.approved", "containment.denied", "containment.executed", "edr.host_isolated", "edr.host_released", "disposition.set", "hunt.logged", "rule.published", "intel.published", "handover.noted", "decision.logged", "sitrep.sent", "report.submitted", "evidence.pinned", "case.status_set", "case.assigned", "scope.set", "scope.confirmed", "t3.scan", "t3.scope.entity", "t3.readiness", "t3.closeout", "staff.inject", "ticket.answered"].includes(e.type)), [events]);
  // The team feed rendered with the REAL dashboard EventFeed — enrich each shared
  // event into a LiveEvent so it looks and behaves exactly like the single-player
  // Live SOC dashboard (rule levels, source badges, raw formatting, threat-intel).
  // Normalise the required fields + guard each event so one malformed payload can
  // never crash the whole feed (real telemetry always has these; be defensive).
  const toLive = useCallback((e: Ev): LiveEvent => {
    const p = e.payload as Record<string, unknown>;
    const norm0 = {
      ...p,
      id: typeof p.id === "string" ? p.id : `ev_${e.seq}`,
      ts: typeof p.ts === "string" ? p.ts : (e.occurred_at ?? new Date().toISOString()),
      source: typeof p.source === "string" ? p.source : "siem",
      event_type: typeof p.event_type === "string" && p.event_type ? p.event_type : "informational",
      severity: typeof p.severity === "string" ? p.severity : "informational",
    } as unknown as TelemetryEvent;
    // Re-time every log to when it actually streamed in (raw{} shifted by the same
    // delta), like the single-player feed. Authored template dates used to set the
    // attack logs apart from the noise by date alone.
    const norm = e.occurred_at ? withRebasedTime(norm0, e.occurred_at) : norm0;
    // Keyed on the log's seq (not its position in a sliding window) so a log keeps
    // the same rule id in every view and as newer logs arrive.
    try { return enrichEvent(norm, e.seq); }
    catch { return { ...norm, ruleLevel: severityBase(String(norm.severity)), ruleId: "RULE-0000", displayDescription: asStr(p.description) || asStr(p.event_type) || "event" } as unknown as LiveEvent; }
  }, []);
  // P5-23: a log's enriched row never changes once it has arrived, so it is built
  // ONCE per seq and reused. Rebuilding all 120 rows on every session event gave
  // them new identities, which defeated the memoised (animated) feed rows.
  const liveCacheRef = useRef({ key: "", rows: new Map<number, LiveEvent>() });
  // A detection the session's SIEM reads from Microsoft Graph says so on its row. EDR sessions: no key, same rows.
  const feedCompany = session?.company_id ?? "";
  const feedStackJson = JSON.stringify(session?.stack ?? {});
  // An XDR session (config value "sentinel"): the SIEM analytics are the console's own, so a row
  // that names Microsoft Sentinel reads as XDR (xdrBrand.ts). Display only: payloads stay as stored.
  const xdrFeed = session?.console === "sentinel";
  const toLiveCached = useCallback((e: Ev): LiveEvent => {
    const key = `${feedCompany}|${feedStackJson}|${xdrFeed}`;
    if (liveCacheRef.current.key !== key) liveCacheRef.current = { key, rows: new Map() };
    const hit = liveCacheRef.current.rows.get(e.seq);
    if (hit) return hit;
    const built = toLive(e);
    const feedSource = feedSourceOf(built, feedCompany, JSON.parse(feedStackJson) as Stack);
    const row0 = feedSource ? { ...built, feed_source: feedSource } : built;
    const row = xdrFeed ? xdrValue(row0) : row0;
    liveCacheRef.current.rows.set(e.seq, row);
    return row;
  }, [toLive, feedCompany, feedStackJson, xdrFeed]);
  const liveFeed = useMemo<LiveEvent[]>(() => feed.slice(-120).map(toLiveCached), [feed, toLiveCached]);
  // "Needs triage" view: the queue's logs, most urgent first, rendered as ordinary SIEM rows.
  const triageFeed = useMemo<LiveEvent[]>(() => orderedQueue.map(q => toLiveCached(q.e)), [orderedQueue, toLiveCached]);

  // Stable row handlers (P5-23): inline lambdas were new on every render.
  const feedRef = useRef(feed);
  feedRef.current = feed;
  const onFeedRowOpened = useCallback((eid?: string, dwellMs?: number) => {
    // I5: only the CLOSE carries the dwell the AAR uses; open (dwell 0) AND close — a
    // verdict given with the row still open counts as read.
    // M4: once the open is recorded, the log's IOCs may be looked up.
    void act("event.opened", { event_id: eid, dwell_ms: Math.max(0, dwellMs ?? 0) }).then(() => markOpened(eid));
  }, [act, markOpened]);
  const onFeedPivot = useCallback((field: "user" | "host" | "ip", value: string) => {
    if (field === "user") setFUser(value); else if (field === "host") setFHost(value); else setFIp(value);
  }, []);
  const onFeedAddIoc = useCallback((value: string) => {
    setIocDraft(d => d.some(x => x.value.toLowerCase() === value.toLowerCase()) ? d : [...d, { type: detectIocType(value), value, source: "picked" }]);
  }, []);
  const onFeedEscalate = useCallback((ev: LiveEvent) => {
    // Map the LiveEvent back to T1Console's sel id (same scheme as the dropdown).
    const raw = feedRef.current.find(f => {
      const p = f.payload as { id?: string };
      const lid = typeof p.id === "string" ? p.id : `ev_${f.seq}`;
      return lid === ev.id;
    });
    if (!raw) return;
    const rp = raw.payload as { id?: string };
    setT1Sel(String(rp.id ?? raw.seq));
    // Indicators are NOT auto-seeded — the analyst adds them (＋IOC on the log's
    // fields, or free text) so choosing the evidence is part of the exercise.
    setT1ReportOpen(true);
  }, []);
  // Tier-1 closes an alert from its open log (false positive / benign + an optional note),
  // releasing the claim so the row leaves the queue. Same events as the Tier-1 console.
  const onFeedCloseAlert = useCallback(async (ev: LiveEvent, verdict: "false_positive" | "benign", note: string): Promise<string | null> => {
    const raw = feedRef.current.find(f => {
      const p = f.payload as { id?: string };
      return (typeof p.id === "string" ? p.id : `ev_${f.seq}`) === ev.id;
    });
    if (!raw) return "Couldn't find this alert in the feed.";
    const eid = String((raw.payload as { id?: string }).id ?? raw.seq);
    const r = await actR("disposition.set", note ? { event_id: eid, verdict, note } : { event_id: eid, verdict }, { handled: ["claim_held"] });
    if (!r.ok) return r.code === "claim_held"
      ? "A teammate is investigating this alert. Agree it in the team chat, or take it over from your Tier-1 console."
      : (r.message ?? "Couldn't close the alert. Try again.");
    await act("alert.released", { event_id: eid });
    return null;
  }, [actR, act]);
  // Tier-1 adds logs to the open case on their host (Sdema review 2026-10-25): evidence for the
  // case owner, no new escalation and no verdict per log. Releases the analyst's own claim.
  const addToCase = useCallback(async (eids: string[]): Promise<string | null> => {
    let failed = 0;
    for (const eid of eids) {
      const raw = feedRef.current.find(f => feedEventId(f) === eid);
      const c = raw ? hostCases.get(hostKeyOf((raw.payload as { hostname?: unknown }).hostname)) : undefined;
      if (!raw || !c) { failed++; continue; }
      const label = (asStr((raw.payload as { description?: unknown }).description) || asStr((raw.payload as { event_type?: unknown }).event_type) || `log #${raw.seq}`).slice(0, 140);
      const r = await actR("evidence.pinned", { event_id: eid, case_event_id: c.caseEid, host: c.host, label, summary: label, attached: true });
      if (!r.ok) { failed++; continue; }
      if (claimByEid.get(eid)?.by === me?.id) await act("alert.released", { event_id: eid });
    }
    return failed ? `${failed} log${failed === 1 ? "" : "s"} could not be added. Try again.` : null;
  }, [hostCases, actR, act, claimByEid, me?.id]);
  const onFeedAddToCase = useCallback((ev: LiveEvent) => {
    const raw = feedRef.current.find(f => { const p = f.payload as { id?: string }; return (typeof p.id === "string" ? p.id : `ev_${f.seq}`) === ev.id; });
    return raw ? addToCase([feedEventId(raw)]) : Promise.resolve("Couldn't find this alert in the feed.");
  }, [addToCase]);
  // Tier-2 / Tier-3 open a case on a log they found themselves (0092).
  const [caseLog, setCaseLog] = useState<Ev | null>(null);
  const onFeedOpenCase = useCallback((ev: LiveEvent) => {
    const raw = feedRef.current.find(f => {
      const p = f.payload as { id?: string };
      return (typeof p.id === "string" ? p.id : `ev_${f.seq}`) === ev.id;
    });
    if (raw) setCaseLog(raw);
  }, []);
  // A log shared in the team chat: show it in the feed (and select it on the Tier-1 console).
  const openSharedLog = useCallback((eid: string, label: string) => {
    if (label) setFSearch(label);
    if (me?.role === "t1") setT1Sel(eid);
    document.querySelector("[data-tour=feed]")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }, [me?.role]);
  // 2026-11 review: "Take next alert" opened the escalation form before the log was read. It now
  // claims the alert and opens its log in the feed (Needs triage view); the console follows it.
  const takeAlert = useCallback((next: { eid: string; e: Ev } | null, label: string) => {
    if (!next) { setPulledNote("Nothing unclaimed right now: every open alert is being worked."); return; }
    setT1Sel(next.eid); setFeedView("triage"); setT1ReportOpen(false);
    setOpenFeed(o => ({ id: toLiveCached(next.e).id, nonce: (o?.nonce ?? 0) + 1 }));
    void actR("alert.claimed", { event_id: next.eid }, { handled: ["claim_held"] });
    setPulledNote(`${label} #${next.e.seq}: its log is open below and claimed for you.`);
  }, [toLiveCached, actR]);
  const takeNextAlert = useCallback(() => {
    // Host order: a host nobody has touched first, a host already in a case last.
    takeAlert(me ? nextAlertFor(orderedQueue, claimByEid, me.id) : null, "Took");
  }, [orderedQueue, claimByEid, me, takeAlert]);
  // Distinct sources present in the feed → populate the G-04 source filter.
  const feedSources = useMemo(() => [...new Set(liveFeed.map(e => e.feed_source ?? e.source).filter(Boolean))].sort(), [liveFeed]);

  // G-05: "Investigate in EDR" — reconstruct the SAME attack from the team feed's
  // endpoint telemetry (reusing the single-player builder) and deep-link into the
  // /edr console pre-loaded on the process tree. Returns null for pure identity/
  // cloud attacks with no endpoint telemetry → we tell the analyst instead of
  // opening an empty console.
  // Hosts with endpoint (EDR / Sysmon) telemetry in the feed: "Investigate in EDR" is offered
  // only for those. A case on a host the scenario has no EDR for (a DC seen only through its
  // Security log) used to show the button and answer with an error (Tal, 2026-10-08).
  const endpointEvs = useMemo(() => feed.filter(e => { const s = (e.payload as { source?: unknown }).source; return s === "edr" || s === "sysmon" || s === "windows_security" || s === "linux_audit"; }), [feed]);
  const isSentinel = session?.console === "sentinel";
  // The investigation console of a "sentinel" session is XDR, this platform's own console (owner, 2026-11-08).
  const consoleName = isSentinel ? "XDR" : "EDR";
  const edrHosts = useMemo(() => {
    const evs = endpointEvs.map(e => e.payload as unknown as TelemetryEvent);
    const candidates = [...new Set(endpointEvs
      .filter(e => { const s = (e.payload as { source?: unknown }).source; return s === "edr" || s === "sysmon"; })
      .map(e => asStr((e.payload as { hostname?: unknown }).hostname)).filter(Boolean))];
    // Same builder the click uses: a host whose endpoint rows name no process opens nothing.
    return new Set(candidates.filter(h => buildTeamEdrCases(evs, { sessionId: id, hosts: [h] }).length > 0).map(hostKey));
  }, [endpointEvs, id]);
  const canEdr = useCallback((host?: string) => {
    if (isSentinel) return feed.length > 0;   // Sentinel holds every source, not only endpoints
    if (host) return edrHosts.has(hostKey(host));
    const escHosts = escalations.map(e => asStr((e.payload as { snapshot?: { hostname?: unknown } }).snapshot?.hostname)).filter(Boolean);
    return escHosts.length ? escHosts.some(h => edrHosts.has(hostKey(h))) : edrHosts.size > 0;
  }, [edrHosts, escalations, isSentinel, feed.length]);
  // This tab is the session's SIEM window: Sentinel's link back brings it forward.
  useEffect(() => { if (isSentinel) window.name = siemWindowName(id); }, [isSentinel, id]);
  const openSentinel = useCallback((target?: { host?: string; incident?: string }) => {
    const q = new URLSearchParams({ team: id, u: me?.id ?? "anon" });
    if (me?.role) q.set("r", me.role);
    if (target?.host) q.set("host", target.host);
    if (target?.incident) q.set("incident", target.incident);
    if (!showSentinelWindow(id, `/xdr?${q}`, target)) { setBlockedSentinelUrl(`/xdr?${q}`); setEdrNote("This browser blocked the XDR window. Open it with the link, or allow pop-ups for this site."); return; }
    setBlockedSentinelUrl(null);
    setEdrNote(null);
  }, [id, me?.id, me?.role]);
  const openEdr = useCallback((description?: string, host?: string, caseEid?: string) => {
    if (isSentinel) { openSentinel({ host, incident: sentinelIncidentFor.current(host, caseEid) }); return; }
    try {
      // Same re-timing as the feed rows, so EDR shows the times the team saw.
      const evs = feed.map(e => { const t = e.payload as unknown as TelemetryEvent; return e.occurred_at ? withRebasedTime(t, e.occurred_at) : t; });
      // ONE case per host: the clicked case's host, or (console-header button) every
      // endpoint host the team escalated — never "whichever host is busiest in the feed".
      const hosts = host ? [host] : [...new Set(escalations.map(e => asStr((e.payload as { snapshot?: { hostname?: unknown } }).snapshot?.hostname)).filter(Boolean))];
      const cases = buildTeamEdrCases(evs, { sessionId: id, hosts, description, iocTruth });
      if (!cases.length) {
        setEdrNote(host
          ? `No endpoint (EDR/Sysmon) telemetry for ${host} in this shift yet: nothing to open in the EDR console.`
          : "No endpoint (EDR/Sysmon) telemetry in this incident yet: nothing to open in the EDR console.");
        return;
      }
      // B8: per-analyst key + ?u= so a second analyst opening EDR doesn't clobber the
      // first one's stashed investigation (was a shared, last-write-wins origin key).
      const uid = me?.id ?? "anon";
      localStorage.setItem(`edr_live_investigation_${uid}`, JSON.stringify(cases.length === 1 ? cases[0] : cases));
      // NOT the "noopener" feature: with it window.open() returns null even when the tab
      // DID open, which showed a false "Pop-up blocked". Cut the opener link by hand.
      const w = window.open(`/edr?case=live&team=${id}&u=${encodeURIComponent(uid)}${me?.role ? `&r=${encodeURIComponent(me.role)}` : ""}`, "_blank");
      if (!w) { setEdrNote("Pop-up blocked: allow pop-ups for this site, then click “Investigate in EDR” again."); return; }
      try { w.opener = null; } catch { /* cross-origin guard: nothing to cut */ }
      setEdrNote(null);
    } catch { setEdrNote("Couldn't open the EDR console for this incident."); }
  }, [feed, escalations, id, me?.id, me?.role, iocTruth, isSentinel, openSentinel]);

  // EDR alerts in the team feed (Tal, 2026-10-09): endpoint detections on hosts the EDR console
  // can open. They light up the "Investigate in EDR" button above the feed with a count, and a
  // NEW one pops a short corner notice (like the single-user dashboard's EDR button). An alert is
  // what the analyst's own EDR would raise, so this leaks no verdict.
  const sentinelIncidents = useSentinelIncidents(isSentinel && phase !== "lobby", feed, session);
  sentinelIncidentFor.current = (host, caseEid) => incidentForCase(sentinelIncidents, { eventId: caseEid, host });
  const edrAlerts = useMemo(() => isSentinel ? sentinelIncidents.map(i => ({ seq: i.number, host: i.title, title: i.title })) : feed.flatMap(e => {
    const p = e.payload as { source?: unknown; is_detection?: unknown; event_type?: unknown; hostname?: unknown; description?: unknown };
    const host = asStr(p.hostname);
    const isAlert = p.source === "edr" && (p.is_detection === true || /alert|detection|quarantine/.test(asStr(p.event_type)));
    return isAlert && host && edrHosts.has(hostKey(host)) ? [{ seq: e.seq, host, title: asStr(p.description) || "Endpoint detection" }] : [];
  }), [feed, edrHosts, isSentinel, sentinelIncidents]);
  const edrSeen = useRef<number | null>(null);
  const [edrToast, setEdrToast] = useState<{ seq: number; host: string; title: string } | null>(null);

  // When the exercise ends every window opened during it closes (trainee report 2026-10-23: the
  // stakeholder report and a "Legal counsel is asking you a question" notice stayed open over the
  // shift review, and the EDR tab stayed usable). The role consoles unmount with the phase; these
  // page-level dialogs and notices do not, so they close here, and the EDR tabs are told to lock.
  useEffect(() => {
    if (phase !== "ended") return;
    setReportSeed(null); setT1ReportOpen(false); setCaseLog(null);
    setShowGuide(false); setTourOn(false); setMgrNotice(null); setEdrToast(null); setEdrNote(null); setLeftNotices([]);
    markTeamSessionEnded(id);
    try { localStorage.removeItem(`edr_live_investigation_${me?.id ?? "anon"}`); } catch { /* storage blocked */ }
  }, [phase, id, me?.id]);
  useEffect(() => {
    const newest = edrAlerts[edrAlerts.length - 1];
    if (edrSeen.current === null) { edrSeen.current = newest?.seq ?? 0; return; }   // joining mid-shift: no backlog pop-ups
    if (newest && newest.seq > edrSeen.current) { edrSeen.current = newest.seq; setEdrToast(newest); }
  }, [edrAlerts]);
  useEffect(() => {
    if (!edrToast) return;
    const t = setTimeout(() => setEdrToast(null), 15_000);
    return () => clearTimeout(t);
  }, [edrToast]);
  const edrPivot = useMemo<EdrPivot>(() => ({
    canOpen: ev => !!ev.hostname && (isSentinel || edrHosts.has(hostKey(ev.hostname))),
    open: ev => openEdr(asStr(ev.description) || "Endpoint alert", ev.hostname),
    consoleName: isSentinel ? consoleName : undefined,
  }), [edrHosts, openEdr, isSentinel, consoleName]);


  // The shift's load for the team currently in the lobby — the same numbers /start
  // will seed from (src/lib/team/load.ts), so the instructor sees them before starting.
  // The instructor's attack plan (staff only) fixes the concurrent attack count when set.
  const lobbyLoad = session && ["easy", "medium", "hard"].includes(session.difficulty)
    ? (session.attack_plan ? loadWithPlan(withShiftMinutes(teamLoad(session.difficulty as Difficulty, roster), session.shift_min ?? null), { ...session.attack_plan, bonus: session.attack_plan.bonus !== false }) : withShiftMinutes(teamLoad(session.difficulty as Difficulty, roster), session.shift_min ?? null)) : null;
  const chosenAttacks = session?.attack_plan?.slots.filter(Boolean).length ?? 0;
  // Staff: the exercise built ahead of time and its real work measured per tier (load-preview).
  // Re-measured when the roster changes; above 100% Start needs an explicit confirmation.
  const [wl, setWl] = useState<{ preview: WorkloadPreview; alternatives: WorkloadAlternative[] } | null>(null);
  const [wlLoading, setWlLoading] = useState(false);
  const rosterKey = roster.map(m => `${m.user_id}:${m.role}:${m.status}`).sort().join("|");
  useEffect(() => {
    if (phase !== "lobby" || !me?.is_staff) return;
    let stop = false;
    setWlLoading(true);
    const t = setTimeout(() => {
      fetch(`/api/team/sessions/${id}/load-preview`, { cache: "no-store" })
        .then(r => (r.ok ? r.json() : null))
        .then(d => { if (!stop && d?.preview) setWl({ preview: d.preview, alternatives: d.alternatives ?? [] }); })
        .catch(() => {})
        .finally(() => { if (!stop) setWlLoading(false); });
    }, 600);
    return () => { stop = true; clearTimeout(t); };
  }, [phase, me?.is_staff, id, rosterKey, session?.shift_min]);

  // Native-format logs (docs/log-schemas), rendered for the session's company stack.
  // The 32 source modules load lazily once the shift is running.
  const [nativeMod, setNativeMod] = useState<typeof import("@/lib/logs/native") | null>(null);
  useEffect(() => {
    if (phase !== "running" || nativeMod) return;
    let alive = true;
    import("@/lib/logs/native").then(m => { if (alive) setNativeMod(m); }).catch(() => { /* legacy rendering stays */ });
    return () => { alive = false; };
  }, [phase, nativeMod]);
  const companyForNative = session?.company_id ?? "nexacorp";
  const stackForNative = (session as { stack?: Record<string, string> } | null)?.stack;
  const stackKey = JSON.stringify(stackForNative ?? {});
  // A named organization renders under its own domain / realm (FQDNs, UPNs, tenant names).
  const tenantDomain = session?.tenant?.domain, tenantRealm = session?.tenant?.netbios;
  const xdrNative = session?.console === "sentinel";
  const nativeRender = useMemo<NativeRenderer | null>(
    () => (nativeMod ? ev => {
      const v = nativeMod.nativeView(ev, companyForNative, JSON.parse(stackKey), tenantDomain && tenantRealm ? { domain: tenantDomain, netbios: tenantRealm } : undefined);
      return v && xdrNative ? xdrValue(v) : v;
    } : null),
    [nativeMod, companyForNative, stackKey, tenantDomain, tenantRealm, xdrNative],
  );

  // The sticky Topbar's and shift bar's heights: the sticky columns sit right under them.
  useEffect(() => {
    if (phase !== "running") return;
    const head = document.querySelector<HTMLElement>("header.sticky");
    const ro = new ResizeObserver(() => { setTopH(Math.round(head?.getBoundingClientRect().height ?? 68)); setBarH(Math.round(barRef.current?.getBoundingClientRect().height ?? 0)); setNavH(Math.round(navRef.current?.getBoundingClientRect().height ?? 0)); });
    if (head) ro.observe(head);
    if (barRef.current) ro.observe(barRef.current);
    if (navRef.current) ro.observe(navRef.current);
    return () => ro.disconnect();
  }, [phase, loading, me?.role]);
  // The briefing is open on the first visit to this lobby, folded afterwards.
  useEffect(() => {
    try { const k = `team-briefing-seen-${id}`; if (localStorage.getItem(k)) setBriefOpen(false); else localStorage.setItem(k, "1"); } catch { /* storage blocked: keep it open */ }
  }, [id]);
  // The stakeholder report in progress is kept as a draft too (shown with the player's card at the end).
  useEffect(() => {
    if (!me?.id) return;
    const text = reportDraft ? Object.entries(reportDraft).filter(([, v]) => typeof v === "string" && v.trim()).map(([k, v]) => `${k.replace(/_/g, " ")}: ${v}`).join("\n") : "";
    const t = setTimeout(() => saveDraft(id, me.id, "stakeholder-report", "Stakeholder report you were writing", text), 600);
    return () => clearTimeout(t);
  }, [reportDraft, id, me?.id]);
  const myDrafts = useDrafts(id, me?.id);

  if (loading) return <div className="flex items-center gap-2 p-6 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" /> Loading…</div>;
  if (removed) return (
    <div className="p-6"><div className="flex items-start gap-2 rounded-lg border border-neon-amber/40 bg-neon-amber/[0.08] px-4 py-3 text-sm text-neon-amber"><UserMinus className="mt-0.5 h-4 w-4 shrink-0" />
      <span>{removed} Anything you did before that still counts in the shift review. Ask the exercise admin if this was a mistake: they can add you back.</span></div>
      <Link href="/team" className="mt-3 inline-flex items-center gap-1 text-sm text-cyber-300"><ArrowLeft className="h-4 w-4" /> Back to team training</Link></div>
  );
  // Endpoint alerts and the investigation console, for the analysts (muted until an EDR alert arrives).
  // Tier-3 opens EDR from the host itself (step 2), one way in (Tier-3 role spec, 2026-12-04).
  const edrButton = me && (me.role === "t1" || me.role === "t2") ? (() => {
                      const last = edrAlerts[edrAlerts.length - 1];
                      // Sentinel: the case this analyst works opens its own incident; with no case of
                      // their own, the incident list (2026-11-08 review: it opened the latest incident).
                      const workEid = isSentinel ? workingCaseEid(events, me.id) : null;
                      const workReq = workEid ? escStates.get(workEid)?.request : undefined;
                      const workSummary = workReq ? asStr((workReq.payload as { summary?: unknown }).summary) || asStr((workReq.payload as { what?: unknown }).what) : "";
                      const workHost = workReq ? asStr((workReq.payload as { hostname?: unknown }).hostname) || asStr((workReq.payload as { snapshot?: { hostname?: unknown } }).snapshot?.hostname) : "";
                      return (
                        <div data-tour="edr-button" className="flex shrink-0 items-center gap-2">
                          <button type="button" data-investigate-header disabled={!isSentinel && !last} onClick={() => { if (isSentinel) openSentinel(workEid ? { host: workHost || undefined, incident: incidentForCase(sentinelIncidents, { eventId: workEid, host: workHost || undefined }) } : undefined); else if (last) openEdr(last.title, last.host); }}
                            title={isSentinel ? (workEid ? `Open the incident of your case: ${workSummary || "your case"}` : sentinelIncidents.length ? "Open the incident list" : "Open XDR. No incidents yet.") : last ? `Latest EDR alert: ${last.title} (${last.host})` : "No endpoint alerts yet: this lights up when an EDR alert reaches the feed"}
                            className={`relative flex items-center gap-1.5 rounded border px-2.5 py-1 text-xs font-semibold transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/50 ${last || isSentinel ? "border-cyber-500/50 bg-cyber-500/10 text-cyber-200 hover:bg-cyber-500/20" : "cursor-not-allowed border-border bg-bg text-slate-400"}`}>
                            <Cpu className="h-3.5 w-3.5" aria-hidden /> Investigate in {consoleName}
                            {edrAlerts.length > 0 && (
                              <span className="absolute -right-2 -top-2 flex h-5 min-w-[1.25rem] items-center justify-center rounded-full bg-severity-critical px-1 text-[11px] font-bold text-white shadow ring-2 ring-bg-elevated">
                                {edrAlerts.length}<span className="sr-only"> {isSentinel ? "incident" : "endpoint alert"}{edrAlerts.length > 1 ? "s" : ""}</span>
                              </span>
                            )}
                          </button>
                        </div>
                      );
                    })() : null;

  if (error && !session) return (
    <div className="p-6"><div className="flex items-center gap-2 rounded-lg border border-severity-high/40 bg-severity-high/10 px-4 py-3 text-sm text-severity-high"><AlertTriangle className="h-4 w-4" />{error}</div>
      <Link href="/team" className="mt-3 inline-flex items-center gap-1 text-sm text-cyber-300"><ArrowLeft className="h-4 w-4" /> Back</Link></div>
  );

  return (
    <IocTruthContext.Provider value={iocTruth}>
    <ItVerifyContext.Provider value={itVerify}>
    <EscalateCopyContext.Provider value={me?.role === "t2" || me?.role === "t3" ? { ...OPEN_CASE_COPY, tier: caseTier } : { title: `Escalate this log to ${caseTier}`, hint: "Flag it and write a short report - case info + indicators", tier: caseTier }}>
    <EdrPivotContext.Provider value={me?.role === "t1" || me?.role === "t2" ? edrPivot : null}>
    <NativeLogProvider value={nativeRender}>
    <div>
      {/* 2026-11 review: the global "Report a problem" pill covered answer fields. In the room it shrinks to
          a small icon in the corner; the side column keeps room under its last input (pb-14). */}
      {phase !== "ended" && <style>{`button.fixed[aria-label="Report a problem"]{bottom:.5rem;right:.5rem;padding:.4rem;opacity:.8}button.fixed[aria-label="Report a problem"] span{display:none}`}</style>}
      <Topbar title={phase === "running" ? "Live team exercise" : phase === "ended" ? "Shift review" : "Team lobby"} subtitle={session ? `${session.tenant?.name ?? session.company_id} · ${session.difficulty}` : ""} />
      {/* Running: use the WHOLE screen width (a customer saw the centre column clipped
          with a sideways scroll on a laptop): no max-width cap, slimmer side padding. */}
      <div className={`mx-auto ${phase === "running" ? "w-full max-w-none px-4 xl:px-6" : "container max-w-[1100px] px-6"} ${phase === "running" ? "py-3 space-y-3" : "py-6 space-y-5"}`}>
        {phase !== "running" && <Link href="/team" className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-white"><ArrowLeft className="h-3.5 w-3.5" /> Team training</Link>}
        {error && <div role="alert" className="flex items-center gap-2 rounded-lg border border-severity-high/40 bg-severity-high/10 px-4 py-2 text-sm text-severity-high"><AlertTriangle className="h-4 w-4" />{error}</div>}
        {note && phase !== "running" && <div className="rounded-lg border border-neon-green/30 bg-neon-green/10 px-4 py-3 text-sm text-neon-green">{note}</div>}

        {/* 3-2-1 countdown: one assertive announcement per number. The region stays
            mounted so the first number ("3") is announced too; the big visual is hidden from AT. */}
        <p className="sr-only" role="status" aria-live="assertive" aria-atomic="true">{countdown !== null ? `Exercise starts in ${countdown}` : ""}</p>
        {countdown !== null && (
          <div aria-hidden="true" className="fixed inset-0 z-50 flex items-center justify-center bg-black/70">
            <div className="text-center"><p className="text-sm uppercase tracking-[0.3em] text-cyber-300">Exercise starts in</p><p className="mt-2 font-mono text-8xl font-black text-white">{countdown}</p></div>
          </div>
        )}

        {showGuide && me && (() => { const t = tourFor(me.role, setMgrView, { noManager, noTier2: caseTier === "Tier-3" }); return <RoleGuideModal role={me.role} isSentinel={isSentinel} noManager={noManager} onClose={() => setShowGuide(false)}
          tourLabel={t ? tourLength(t.steps) : undefined}
          onStartTour={(phase === "running" || phase === "lobby") && t ? () => { setShowGuide(false); setTourOn(true); } : undefined} />; })()}
        {tourOn && me && (() => {
          const t = tourFor(me.role, setMgrView, { noManager, noTier2: caseTier === "Tier-3" });
          if (!t) return null;
          // In the lobby the screen is not there yet: every step shows as a centred card that says so.
          const steps = (isSentinel ? forSentinel(t.steps) : t.steps).map(st => (phase === "lobby" && st.target ? { ...st, absent: "You will see this on your screen once the shift starts." } : st));
          return <GuidedTour title={t.title} steps={steps} onClose={() => { setTourOn(false); try { localStorage.setItem(`team-tour-seen-${me.role}`, "1"); } catch { /* storage blocked */ } }} />;
        })()}

        {/* Paused by a person (the only pause left, 2026-11): blocks play until resumed. */}
        {haltActive && !haltDismissed && (
          <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 px-6">
            <div ref={haltRef} role="alertdialog" aria-modal="true" aria-labelledby="team-halt-title" aria-describedby="team-halt-msg" tabIndex={-1} className="max-w-md rounded-xl border border-neon-amber/40 bg-bg-elevated p-6 text-center shadow-2xl">
              <PauseCircle className="mx-auto h-10 w-10 text-neon-amber" aria-hidden="true" />
              <h3 id="team-halt-title" className="mt-3 text-lg font-bold text-white">Training paused</h3>
              <p id="team-halt-msg" className="mt-1 text-sm text-neon-amber">{haltMessage}</p>
              <p className="mt-2 text-xs text-slate-400">The shift clock is stopped and nothing is lost. It stays paused until it is resumed.</p>
              {canRunSession && (
                <div className="mt-4 flex flex-wrap justify-center gap-2">
                  {me?.is_staff && <Button variant="outline" size="sm" onClick={() => setHaltDismissed(true)}>Manage (reassign)</Button>}
                  <Button variant="primary" size="sm" disabled={busy} onClick={() => pauseSession(false)}>Resume</Button>
                  <Button variant="outline" size="sm" disabled={busy} onClick={end}><LogOut className="mr-1 h-3.5 w-3.5" /> End shift</Button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* Pause stops the clock and the feed for the whole team: one stray click used to do it (Tal, 2026-11-28). */}
        {pauseAsk && (
          <div className="fixed inset-0 z-[55] flex items-center justify-center bg-black/70 px-4" onClick={() => setPauseAsk(false)}>
            <div role="dialog" aria-modal="true" aria-labelledby="pause-ask-title" className="w-full max-w-md rounded-xl border border-border bg-bg-elevated p-5 shadow-2xl" onClick={e => e.stopPropagation()}
              onKeyDown={e => { if (e.key === "Escape") setPauseAsk(false); }}>
              <h2 id="pause-ask-title" className="text-base font-bold text-white">Pause the shift for the whole team?</h2>
              <p className="mt-1.5 text-sm text-slate-300">The clock and the log feed stop for everyone until you resume. Paused time is not counted in the review.</p>
              <div className="mt-4 flex flex-wrap gap-2">
                <Button variant="primary" size="sm" autoFocus disabled={busy} onClick={async () => { setPauseAsk(false); await pauseSession(true); }}>Pause the shift</Button>
                <Button variant="outline" size="sm" className="ml-auto" onClick={() => setPauseAsk(false)}>Cancel</Button>
              </div>
            </div>
          </div>
        )}

        {/* End the shift: in two minutes (default, so everyone can send their work) or now. */}
        {endAsk && (
          <div className="fixed inset-0 z-[55] flex items-center justify-center bg-black/70 px-4" onClick={() => setEndAsk(null)}>
            <div role="dialog" aria-modal="true" aria-labelledby="end-ask-title" className="w-full max-w-md rounded-xl border border-border bg-bg-elevated p-5 shadow-2xl" onClick={e => e.stopPropagation()}
              onKeyDown={e => { if (e.key === "Escape") setEndAsk(null); }}>
              <h2 id="end-ask-title" className="text-base font-bold text-white">End the shift for the whole team?</h2>
              <p className="mt-1.5 text-sm text-slate-300">Everyone sees a two-minute warning to send what they are writing. Anything unsent is kept as a draft and shown with each player&apos;s card in the review.</p>
              {endAsk.warn && <p className="mt-2 rounded border border-neon-amber/40 bg-neon-amber/[0.07] px-2 py-1.5 text-xs text-neon-amber">{endAsk.warn}</p>}
              <div className="mt-4 flex flex-wrap gap-2">
                <Button variant="primary" size="sm" autoFocus disabled={busy} onClick={async () => { if (await postEnd("scheduled")) setEndAsk(null); }}>End in 2 minutes</Button>
                <Button variant="outline" size="sm" disabled={busy} onClick={async () => { if (await postEnd("now")) setEndAsk(null); }}>End now</Button>
                <Button variant="outline" size="sm" className="ml-auto" onClick={() => setEndAsk(null)}>Cancel</Button>
              </div>
            </div>
          </div>
        )}

        {/* ── LOBBY ── */}
        {phase === "lobby" && (
          <>
            {/* E-21 (QA phase 7): the lobby had no connection indicator — a dropped
                socket looked like "nobody else is ready". */}
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span aria-live="polite">{socketLive && !beatUnstable
                ? <span className="inline-flex items-center gap-1.5 text-neon-green"><Radio className="h-3.5 w-3.5" /> Connected to the lobby</span>
                : <span className="inline-flex items-center gap-1.5 text-neon-amber"><Loader2 className="h-3.5 w-3.5 animate-spin" /> Reconnecting: ready states may be out of date</span>}</span>
              {/* The role guide and the tour are here before the shift, not only once it runs. */}
              {me?.role && <Button variant="outline" size="sm" className="ml-auto" onClick={() => setShowGuide(true)}>Role guide and tour</Button>}
            </div>
            {/* Mission briefing: objectives and how you are scored, up front (no spoilers). Open on the
                first visit, folded after, so the roster and the ready button are not pushed down. */}
            <Card className="border-cyber-500/30">
              <details open={briefOpen} onToggle={e => setBriefOpen((e.currentTarget as HTMLDetailsElement).open)}>
                <summary className="flex cursor-pointer items-center gap-2 rounded text-sm font-bold text-white focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyber-400/50">
                  <ShieldCheck className="h-4 w-4 text-cyber-300" aria-hidden /> Shift briefing
                  <span className="text-xs font-normal text-slate-400">{briefOpen ? "" : "(open to read again)"}</span>
                </summary>
                <p className="mt-2 text-sm text-slate-300">A live SOC shift on a shared feed: expect a mix of noise and real activity. About {lobbyLoad?.shiftMin ?? 30} minutes of live telemetry; work the cases to closure. Work as one team, tier to tier.</p>
                {isSentinel && (
                  <div className="mt-2 rounded-lg border border-cyber-500/40 bg-cyber-500/[0.06] px-3 py-2 text-xs text-slate-200">
                    <p><b className="text-white">Two windows.</b> This shift investigates in XDR, the investigation console, in a second browser window. This team room stays your SIEM window: the alert queue, the cases and the team chat. Investigate in XDR opens that second window, or brings it forward. Allow pop-ups for this site before the shift starts.</p>
                    <div className="mt-1.5 flex flex-wrap items-center gap-2">
                      <Button variant="outline" size="sm" onClick={() => { const w = window.open("about:blank", "team-popup-test", "width=360,height=200"); if (!w) setPopupTest("blocked"); else { try { w.close(); } catch { /* already closed */ } setPopupTest("ok"); } }}>Test pop-ups</Button>
                      {popupTest && <span role="status" className={popupTest === "ok" ? "text-neon-green" : "text-neon-amber"}>{popupTest === "ok" ? "Pop-ups work: XDR will open." : "Pop-ups are blocked: allow them for this site in the address bar, then test again."}</span>}
                    </div>
                  </div>
                )}
                <p className="mt-2 text-xs text-slate-400"><span className="font-semibold text-slate-300">Security products:</span> {stackLine ? `${stackLine}; the rest are the company's own.` : "the company's own."}</p>
                {envLine && <p className="mt-0.5 text-xs text-slate-400"><span className="font-semibold text-slate-300">Environment:</span> {envLine}</p>}
                <div className="mt-2 grid gap-2 sm:grid-cols-3">
                  {[["Keep the queue clean", "judge every alert: close the noise, do not let it pile up"],
                    ["Escalate with evidence", "hand off with a clear report and the indicators, not a hunch"],
                    ["Contain the right asset", "report and scope first, then ask; the senior on shift approves"]].map(([t, d]) => (
                    <div key={t} className="rounded-lg border border-border bg-bg px-2.5 py-2">
                      <p className="text-xs font-semibold text-cyber-200">{t}</p>
                      <p className="mt-0.5 text-xs text-slate-400">{d}</p>
                    </div>
                  ))}
                </div>
                <p className="mt-2 text-xs text-slate-300"><b className="text-slate-200">The containment rule:</b> {CONTAINMENT_RULE}</p>
                <p className="mt-2 text-xs text-slate-400">Scored per role on a visible 0/4/8/12 rubric across the same three dimensions: <b className="text-slate-300">accuracy</b>, <b className="text-slate-300">timeliness</b> and <b className="text-slate-300">coordination</b>. No hidden scoring, and it is no-fault: catching and fixing your own mistake scores <b className="text-slate-300">for</b> you.</p>
              </details>
            </Card>
            <Card>
              <div className="flex items-center justify-between">
                <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Users className="h-4 w-4 text-cyber-300" /> Team roster</h2>
                <span className="font-mono text-xs text-slate-400">{players.filter(p => readyMap[p.user_id]).length}/{players.length} ready</span>
              </div>
              <div className="mt-3 space-y-1.5">
                {roster.filter(m => m.status !== "left").map(m => {
                  const isOn = online.has(m.user_id); const rdy = !!readyMap[m.user_id]; const isMe = me?.id === m.user_id;
                  return (
                    <div key={m.user_id} className={`flex items-center gap-3 rounded-lg border px-3 py-2 ${rdy ? "border-neon-green/30 bg-neon-green/[0.05]" : "border-border"}`}>
                      <span className={`h-2 w-2 shrink-0 rounded-full ${isOn ? "bg-neon-green" : "bg-slate-600"}`} title={isOn ? "connected" : "not connected"} aria-hidden="true" />
                      <span className="min-w-0 flex-1 truncate text-sm text-slate-200"><span className="sr-only">{isOn ? "Connected: " : "Not connected: "}</span><bdi>{m.name}</bdi>{isMe && <span className="ml-1 text-xs text-cyber-300">(you)</span>}
                        <span className="ml-2 rounded border border-border px-1.5 py-0.5 font-mono text-[11px] text-slate-400">{ROLE_LABEL[m.role] ?? m.role}</span></span>
                      {m.role === "instructor" ? <span className="inline-flex items-center gap-1 text-xs text-neon-amber"><ShieldCheck className="h-3.5 w-3.5" /> runs it</span>
                        : m.user_id === (session as { created_by?: string | null } | null)?.created_by ? <span className="inline-flex items-center gap-1 text-xs text-neon-amber"><ShieldCheck className="h-3.5 w-3.5" /> runs it and plays</span>
                        : rdy ? <span className="inline-flex items-center gap-1 text-xs font-semibold text-neon-green"><CheckCircle2 className="h-3.5 w-3.5" /> ready</span>
                        : m.lapsed ? <span className="inline-flex items-center gap-1 text-xs text-severity-high" title="Their access to your organization has expired: they can't mark ready."><AlertTriangle className="h-3.5 w-3.5" /> access expired</span>
                        : <span className="inline-flex items-center gap-1 text-xs text-slate-400"><Circle className="h-3.5 w-3.5" /> not ready</span>}
                      {me?.is_staff && m.role !== "instructor" && !isMe && <RemoveMemberButton sessionId={id} userId={m.user_id} name={m.name} onError={showError} />}
                    </div>
                  );
                })}
              </div>
            </Card>

            {/* Shift load, sized to this team (load.ts). Pace for everyone; the attack
                count only for staff: telling analysts how many attacks to find is a hint. */}
            {lobbyLoad && (
              <Card>
                <h2 className="flex items-center gap-2 text-sm font-bold text-white"><Radio className="h-4 w-4 text-cyber-300" /> Shift pace</h2>
                <p className="mt-1 text-xs text-slate-400">
                  About <b className="text-slate-200">{wl?.preview.logsPerMin ?? lobbyLoad.logsPerMin} logs per minute</b> for {lobbyLoad.triageAnalysts === 1 ? "one Tier-1 analyst" : `${lobbyLoad.triageAnalysts} Tier-1 analysts`} over about {wl?.preview.shiftMin ?? lobbyLoad.shiftMin} minutes. {me?.is_staff ? "Once the shift runs, you make it calmer or busier from the Log pace card." : "The pace is sized to your team."}
                </p>
                {me?.is_staff && <WorkloadCheck preview={wl?.preview ?? null} alternatives={wl?.alternatives ?? []} loading={wlLoading} />}
                {me?.is_staff && (
                  <p className="mt-2 rounded-lg border border-border bg-bg px-2.5 py-1.5 text-xs text-slate-400">
                    <span className="font-semibold text-slate-300">Staff only:</span> {lobbyLoad.players} player{lobbyLoad.players === 1 ? "" : "s"}: {lobbyLoad.stories} concurrent attack stor{lobbyLoad.stories === 1 ? "y" : "ies"}{session?.attack_plan?.count ? " (your choice)" : ""}{chosenAttacks ? `, ${chosenAttacks} chosen, ${Math.max(0, lobbyLoad.stories - chosenAttacks)} random` : ""}{session?.attack_plan?.bonus !== false ? " (+1 bonus attack once all are caught)" : ""}, plus {lobbyLoad.poolAttacks} standalone attack{lobbyLoad.poolAttacks === 1 ? "" : "s"} on {session?.difficulty}. Final numbers are fixed when you start.
                  </p>
                )}
              </Card>
            )}

            {me?.is_staff && (
              <Card className="border-cyber-500/30">
                <p className="text-sm font-bold text-white">Team set-up</p>
                {lapsedPlayers.length > 0 && (
                  <p className="mt-1 flex items-center gap-1 text-xs text-severity-high"><AlertTriangle className="h-3.5 w-3.5" /> <bdi>{lapsedPlayers.map(p => p.name).join(", ")}</bdi> can&apos;t mark ready: access to your organization has expired. Remove {lapsedPlayers.length === 1 ? "them" : "them all"} to start.</p>
                )}
                {!hasManager && (
                  <p className="mt-1 flex items-center gap-1 text-xs text-neon-amber"><AlertTriangle className="h-3.5 w-3.5" /> No SOC Manager or Lead on this team: CISO, Legal and executive requests will go unanswered, and a Tier-3 or you approve isolations. Add one below.</p>
                )}
                {/* Grow the team before (or during) the shift — add a member to a role */}
                <AddMemberPanel sessionId={id} roster={roster} />
              </Card>
            )}

            {/* Ready and Start stay in reach (2026-11 review: both were below the fold at 1280x720). */}
            {(iAmPlayer || me?.is_staff) && (
              <div className="sticky bottom-0 z-20 -mx-6 border-t border-border bg-bg-elevated/95 px-6 py-3 backdrop-blur sm:pr-48">
                <div className="flex flex-wrap items-center gap-3">
                  {iAmPlayer && (<>
                    <p className="min-w-0 flex-1 text-sm text-slate-300">You are <b className="text-white">{ROLE_LABEL[me!.role!] ?? me!.role}</b>. Marking ready confirms the rules of engagement: fight the problem, not the scenario; no-fault; your actions are measured for learning.</p>
                    {iAmReady
                      ? <Button variant="outline" size="sm" disabled={busy} onClick={() => setReady(false)}>{busy ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" /> : <CheckCircle2 className="mr-1.5 h-4 w-4" />} I&apos;m ready (undo)</Button>
                      : <Button variant="primary" size="sm" disabled={busy} onClick={() => setReady(true)}>{busy ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" /> : <CheckCircle2 className="mr-1.5 h-4 w-4" />} I&apos;m ready</Button>}
                  </>)}
                  {me?.is_staff && (<>
                    <p className="min-w-0 flex-1 text-sm text-slate-300">{allReady ? "All players are ready." : `${players.filter(p => readyMap[p.user_id]).length} of ${players.length} ready. Start unlocks when every player is ready; remove a no-show to start without them.`}</p>
                    <Button variant="primary" size="sm" disabled={busy || !allReady} onClick={start}>{busy ? <Loader2 className="mr-1.5 h-4 w-4 animate-spin" /> : <Play className="mr-1.5 h-4 w-4" />} Confirm &amp; start</Button>
                    <Button variant="outline" size="sm" disabled={busy} onClick={end}>Close session</Button>
                  </>)}
                </div>
              </div>
            )}
          </>
        )}

        {/* ── RUNNING ── */}
        {phase === "running" && me && (
          <>
            {(() => {
              // ── The shift bar: one compact sticky bar (status, clock, role, queue, controls), the team
              // line, and every notice docked as one line (2026-11 review: banners, toasts and tiles
              // stacked over the feed and covered inputs).
              const startedAtIso = (session as { started_at?: string | null } | null)?.started_at ?? null;
              const clockMeta = (session as { clock?: { planned_ms?: number } } | null)?.clock;
              const plannedMs = typeof clockMeta?.planned_ms === "number" ? clockMeta.planned_ms : ((session?.shift_min ?? lobbyLoad?.shiftMin ?? 30) * 60_000);
              const clk = shiftClock(events, { startedAt: startedAtIso, plannedMs, now: nowTick });
              const head = caseHeadline(events, feed);
              const isPlayer = me.role !== "instructor" && me.role !== "observer";
              const notices: BarNotice[] = [];
              const btn = (label: string, onClick: () => void, primary = false) => <Button key={label} size="sm" variant={primary ? "primary" : "outline"} className="h-7 px-2 text-xs" onClick={onClick}>{label}</Button>;
              if (clk.endsAt) notices.push({ key: "end", tone: "warn", urgent: true,
                text: <>The shift ends in <EndCountdown endsAt={clk.endsAt} />. Send what you are writing now: anything unsent is kept as a draft and shown with your card in the review.</>,
                actions: canRunSession ? btn("Cancel the end", () => { void postEnd("cancel"); }) : undefined });
              else if (clk.overtime && !dismissed.has("overtime")) notices.push({ key: "overtime", tone: "info", text: "The planned shift time is reached. No new attacks start now; the feed only repeats ordinary activity. Finish what you are working on: the shift ends when the exercise admin ends it.", onDismiss: () => dismiss("overtime") });
              const endReq = me.is_staff ? openEndRequest(events) : null;
              if (endReq && !dismissed.has(`endreq-${endReq.seq}`)) notices.push({ key: `endreq-${endReq.seq}`, tone: "warn", urgent: true,
                text: <><bdi>{nameOf(endReq.actor_id)}</bdi> (SOC Manager) asks to end the shift.</>,
                actions: <>{btn("End in 2 minutes", () => { void postEnd("scheduled"); }, true)}{btn("Not yet", () => { dismiss(`endreq-${endReq.seq}`); void act("message.sent", { text: "The exercise admin asks to keep the shift going for now.", kind: "end_request_declined" }); })}</> });
              if (endNote) notices.push({ key: "endnote", tone: "good", text: endNote, onDismiss: () => setEndNote(null) });
              // Tal 2026-12-06: a stakeholder question sat in the Stakeholders tab unseen until it expired.
              // While one waits, the bar says who is asking and opens the answer box in one click.
              if ((me.role === "mgr" || me.role === "lead") && mgrView !== "stakeholders") {
                const nQ = openStakeholderQuestions(events, nowTick);
                if (nQ > 0) {
                  const replied = new Set(events.filter(e => e.type === "stakeholder.replied").map(e => String((e.payload as { inject_id?: unknown }).inject_id ?? "")));
                  const q = [...events].reverse().find(e => e.type === "stakeholder.asked" && !replied.has(String((e.payload as { inject_id?: unknown }).inject_id ?? "")));
                  const who = q ? `${String((q.payload as { from?: { name?: unknown } }).from?.name ?? "A stakeholder")} (${String((q.payload as { from?: { role?: unknown } }).from?.role ?? "")})` : "A stakeholder";
                  notices.push({ key: "stakeq", tone: "alert", urgent: true,
                    text: nQ === 1 ? <><bdi>{who}</bdi> is waiting for your answer. It has a time limit.</> : `${nQ} stakeholder questions are waiting for your answer.`,
                    actions: btn("Answer now", () => { setMgrView("stakeholders"); requestAnimationFrame(() => document.getElementById("team-stakeholders")?.scrollIntoView({ behavior: "smooth", block: "start" })); }, true) });
                }
              }
              const isoForMe = isolationRequestsForMe(events, roster, online, me.id);
              if (isoForMe.length) notices.push({ key: "iso", tone: "alert", urgent: true,
                text: isoForMe.length === 1 ? <><bdi>{nameOf(isoForMe[0].requestedBy)}</bdi> wants to isolate <b className="font-mono"><bdi>{isoForMe[0].host}</bdi></b>: your approval.</> : `${isoForMe.length} isolation requests wait for your approval.`,
                actions: btn("Answer", () => document.querySelector("[data-tour=isolation-approvals]")?.scrollIntoView({ behavior: "smooth", block: "center" }), true) });
              const coach = [...events].reverse().find(e => e.type === "message.sent" && (e.payload as { kind?: unknown; to?: unknown }).kind === "coach" && (e.payload as { to?: unknown }).to === me.id);
              if (coach && !dismissed.has(`coach-${coach.seq}`)) notices.push({ key: `coach-${coach.seq}`, tone: "warn", text: <><b>Coach:</b> <bdi>{asStr((coach.payload as { text?: unknown }).text)}</bdi> <span className="text-slate-400">(only you see this)</span></>, onDismiss: () => dismiss(`coach-${coach.seq}`) });
              // Who is missing: the server's notice (it replaced the automatic pauses), else this browser's view.
              const pres = openPresenceNotices(events);
              for (const n of pres) if (!dismissed.has(`pres-${n.seq}`)) notices.push({ key: `pres-${n.seq}`, tone: "warn", onDismiss: () => dismiss(`pres-${n.seq}`),
                text: n.kind === "owner_left" ? "The exercise admin dropped out of the live room. The shift goes on."
                  : n.kind === "everyone_left" ? "No player is online. The shift goes on."
                  : `${n.missing.length ? `No ${n.missing.map(r => ROLE_LABEL[r] ?? r).join(" and no ")} online` : (n.detail || "Part of the team is offline")}. The shift goes on: cover their work.` });
              if (!pres.length && haltConfirmed && haltReason) notices.push({ key: "halt", tone: "warn", text: `${haltReason} The shift goes on.` });
              if (paused && haltDismissed) notices.push({ key: "paused", tone: "warn", text: `${haltMessage} Reassign the seat below, then resume.`, actions: canRunSession ? btn("Resume", () => { void pauseSession(false); }, true) : undefined });
              if (guidingNudge && isPlayer && !dismissed.has(`nudge-${guidingNudge}`)) notices.push({ key: "nudge", tone: "warn", text: <><b>Heads up:</b> {guidingNudge}</>, onDismiss: () => dismiss(`nudge-${guidingNudge}`) });
              if (activeNudge) {
                const pl = activeNudge.payload as { target?: string; load?: number };
                const targetRole = roster.find(r => r.user_id === pl.target)?.role;
                const queue = targetRole === "t1" ? "The Tier-1 alert queue" : targetRole === "t2" || targetRole === "t3" ? "The investigation queue" : "A teammate's queue";
                const mine = pl.target === me.id;
                const myLoad = mine ? (openLoadByUser(events, nowTick).get(me.id) ?? (typeof pl.load === "number" ? pl.load : 0)) : 0;
                notices.push({ key: "rebalance", tone: "info", onDismiss: () => setDismissedNudgeSeq(activeNudge.seq ?? 0),
                  text: mine ? <><b>You carry {myLoad > 0 ? myLoad : "several"} open case{myLoad === 1 ? "" : "s"}</b>: <bdi>{nameOf(activeNudge.actor_id)}</bdi> asks you to hand one off or release a claim you are not working.</>
                    : <><b>{queue}</b> is backing up: <bdi>{nameOf(activeNudge.actor_id)}</bdi> asks the team to rebalance. If you are light, take the next case.</> });
              }
              if (me.role === "t1" && openTickets > 0) notices.push({ key: "ticket", tone: "warn", text: openTickets === 1 ? "A help-desk ticket is waiting for you: Tier-1 answers these." : `${openTickets} help-desk tickets are waiting for you: Tier-1 answers these.`,
                actions: btn("Answer now", () => document.querySelector("[data-tour=action-inbox]")?.scrollIntoView({ behavior: "smooth", block: "start" })) });
              if (edrToast && (me.role === "t1" || me.role === "t2" || me.role === "t3")) notices.push({ key: `edr-${edrToast.seq}`, tone: "info", onDismiss: () => setEdrToast(null),
                text: <><b>{isSentinel ? "New XDR incident" : "New EDR alert"}</b>{!isSentinel && <> on <bdi className="font-mono">{edrToast.host}</bdi></>}: <bdi>{edrToast.title}</bdi></>,
                actions: btn(`Investigate in ${consoleName}`, () => { if (isSentinel) openSentinel({ incident: sentinelIncidents.find(i => i.number === edrToast.seq)?.id }); else openEdr(edrToast.title, edrToast.host); setEdrToast(null); }, true) });
              if (mgrNotice && (me.role === "mgr" || me.role === "lead")) notices.push({ key: "mgr", tone: "info", onDismiss: () => setMgrNotice(null), text: <bdi>{mgrNotice.text}</bdi>,
                actions: btn("Open", () => { if (mgrNotice.go === "desk") document.querySelector("[data-command-desk]")?.scrollIntoView({ behavior: "smooth", block: "start" }); else setMgrView(mgrNotice.go); setMgrNotice(null); }) });
              if (t3Sent) notices.push({ key: "t3sent", tone: "good", text: t3Sent, onDismiss: () => setT3Sent(null) });
              if (edrNote) notices.push({ key: "edrnote", tone: "warn", text: edrNote, onDismiss: () => { setEdrNote(null); setBlockedSentinelUrl(null); }, urgent: true,
                actions: blockedSentinelUrl ? <a key="open-sentinel" href={blockedSentinelUrl} target={sentinelWindowName(id)} rel="opener" onClick={() => { setEdrNote(null); setBlockedSentinelUrl(null); }}
                  className="inline-flex h-7 items-center rounded-md bg-cyber-500 px-2 text-xs font-semibold text-slate-950 hover:bg-cyber-400 focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyber-300">Open XDR</a> : undefined });
              for (const n of leftNotices) notices.push({ key: n.key, tone: "warn", text: <><b><bdi>{n.name}</bdi></b> ({n.role}) left the session.</>, onDismiss: () => setLeftNotices(ns => ns.filter(x => x.key !== n.key)) });
              const startedMs = startedAtIso ? Date.parse(startedAtIso) : null;
              return (
                <ShiftBar ref={barRef} top={topH}
                  status={socketLive && pullHealthy
                    ? <span className="inline-flex items-center gap-1 text-neon-green"><Radio className="h-3.5 w-3.5 animate-pulse motion-reduce:animate-none" aria-hidden /> Live</span>
                    : socketLive
                      ? <span className="inline-flex items-center gap-1 text-neon-amber" title="Realtime is up but the catch-up sync is failing: some logs may arrive late."><AlertTriangle className="h-3.5 w-3.5" aria-hidden /> Syncing</span>
                      : <span className="inline-flex items-center gap-1 text-neon-amber" title="Reconnecting to the live room: missed logs are fetched automatically."><Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Reconnecting</span>}
                  clock={<><ShiftClockView events={events} startedAt={startedAtIso} plannedMs={plannedMs} />{beatUnstable && <span className="rounded border border-neon-amber/40 px-1 text-[11px] text-neon-amber" title="Your presence pings are not reaching the server.">Connection unstable</span>}</>}
                  role={<span className="rounded border border-cyber-500/40 bg-cyber-500/10 px-1.5 py-0.5 font-mono text-[11px] font-bold uppercase text-cyber-300">{ROLE_LABEL[me.role ?? ""] ?? (me.is_staff ? "Exercise admin" : "Observer")}</span>}
                  stats={me.role === "t3" ? undefined : <span data-tour="queue-board" className="text-[11px] text-slate-400" title="The SOC queue: alerts waiting with nobody on them, past their triage SLA, escalated and open, closed by Tier-1">
                    <b className="text-slate-200">{queueStats.inQueue}</b> waiting{queueStats.oldestMins ? ` (oldest ${queueStats.oldestMins}m)` : ""} · <b className={queueStats.breached ? "text-severity-high" : "text-slate-200"}>{queueStats.breached}</b> past SLA · <b className="text-neon-amber">{queueStats.escalatedOpen}</b> escalated · <b className="text-neon-green">{queueStats.closed}</b> closed</span>}
                  controls={<>
                    <span data-tour="shared-case"><Button size="sm" variant="outline" className="h-7 px-2 text-xs" aria-expanded={caseOpen} aria-controls="shared-case-panel" onClick={() => setCaseOpen(o => !o)}>
                      Shared case <span className={`ml-1 rounded px-1 font-mono text-[11px] uppercase ${head.status === "closed" ? "text-neon-green" : "text-neon-amber"}`}>{head.status}</span>{head.isolated ? <span className="ml-1 text-[11px] text-neon-green">{head.isolated} isolated</span> : null}
                    </Button></span>
                    <span data-tour="guide-button"><Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => setShowGuide(true)}>Guide</Button></span>
                    {canRunSession && (paused
                      ? <Button variant="outline" size="sm" className="h-7 px-2 text-xs" disabled={busy} onClick={() => pauseSession(false)}>Resume</Button>
                      : <Button variant="outline" size="sm" className="h-7 px-2 text-xs" disabled={busy} onClick={() => setPauseAsk(true)}><PauseCircle className="mr-1 h-3.5 w-3.5" aria-hidden /> Pause</Button>)}
                    {canRunSession && !clk.endsAt && <Button variant="outline" size="sm" className="h-7 px-2 text-xs" disabled={busy} onClick={end}>{me.role === "mgr" && !me.is_staff && instructor && online.has(instructor.user_id) ? "Ask to end" : "End shift"}</Button>}
                  </>}
                  team={<div className="flex flex-wrap items-center gap-x-4 gap-y-0.5">
                    {/* Tier-3 works from its own step bar; the one-line role summary only added text there (Tal, 2026-12-07). */}
                    {me.role !== "t3" && <p data-tour="role-banner" className="min-w-0 truncate text-[11px] text-slate-300" title={roleDirective(me.role, caseTier, noManager)}>{roleDirective(me.role, caseTier, noManager)}</p>}
                    <TeamLine events={events} roster={roster} online={online} now={nowTick} startedAt={startedMs} meId={me.id} />
                  </div>}
                  notices={notices} />
              );
            })()}

            {/* Shared case: opens under the shift bar from its button (G-02). */}
            <div id="shared-case-panel"><SharedCase sessionId={id} events={events} feed={feed} roster={roster} me={me} act={act} nameOf={nameOf} barless open={caseOpen} onOpenChange={setCaseOpen} /></div>

            {(me.role === "lead" || me.role === "mgr") && (() => {
              const waitingEsc = waitingForTeam(events);   // approvals are answered at the side, and counted there
              const openQs = openStakeholderQuestions(events, nowTick);
              const openCards = openDecisionCards(events, nowTick);
              const approvals = pendingApprovals(events) + isolationRequestsForMe(events, roster, online, me.id).length;
              const declaredNow = events.some(e => e.type === "incident.declared");
              const lastUpdate = [...events].reverse().find(e => e.type === "sitrep.sent" || e.type === "stakeholder.report_sent");
              const declEv = events.find(e => e.type === "incident.declared");
              const sinceUpdateMin = declEv ? Math.floor((nowTick - Date.parse((lastUpdate ?? declEv).occurred_at ?? new Date(nowTick).toISOString())) / 60000) : 0;
              const updateDue = !!declEv && sinceUpdateMin >= 10;
              const VIEWS: { v: typeof mgrView; label: string; badge?: number | string; sr?: string; tone?: "amber" | "purple" }[] = [
                { v: "board", label: "Situation board" },
                { v: "logs", label: "Logs" },
                { v: "escalations", label: "Escalations", badge: waitingEsc || undefined, sr: `${waitingEsc} waiting` },
                { v: "stakeholders", label: "Stakeholders", badge: openQs || undefined, sr: `${openQs} questions waiting`, tone: "purple" },
                { v: "reporting", label: "Reporting", badge: updateDue ? `${sinceUpdateMin}m` : undefined, sr: `${sinceUpdateMin} minutes since your last update` },
              ];
              const onTabKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
                const i = VIEWS.findIndex(x => x.v === mgrView);
                const to = e.key === "ArrowRight" ? (i + 1) % VIEWS.length : e.key === "ArrowLeft" ? (i - 1 + VIEWS.length) % VIEWS.length : e.key === "Home" ? 0 : e.key === "End" ? VIEWS.length - 1 : -1;
                if (to < 0) return;
                e.preventDefault();
                setMgrView(VIEWS[to].v);
                requestAnimationFrame(() => document.getElementById(`mgr-tab-${VIEWS[to].v}`)?.focus());
              };
              const chip = (n: number, label: string, onClick: () => void, tone: string) => n > 0 && (
                <button type="button" onClick={onClick} className={`flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold transition hover:brightness-125 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-400 ${tone}`}>
                  <span className="font-mono">{n}</span> {label}
                </button>
              );
              return (
                <nav ref={navRef} data-tour="mgr-menu" aria-label="SOC Manager menu" style={{ top: topH + barH + 4 }} className="z-20 flex flex-wrap items-center gap-1 rounded-lg border border-border bg-bg-elevated/95 p-1 backdrop-blur lg:sticky">
                  <div role="tablist" aria-label="Manager views" className="flex flex-wrap gap-1" onKeyDown={onTabKey}>
                    {VIEWS.map(t => (
                      <button key={t.v} id={`mgr-tab-${t.v}`} type="button" role="tab" aria-selected={mgrView === t.v} aria-controls="mgr-panel" tabIndex={mgrView === t.v ? 0 : -1} onClick={() => setMgrView(t.v)}
                        className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-400 ${mgrView === t.v ? "border border-neon-purple/50 bg-neon-purple/15 text-white" : "border border-transparent text-slate-400 hover:text-slate-200"}`}>
                        {t.label}
                        {t.badge ? <span className={`rounded-full px-1.5 font-mono text-[11px] ${t.tone === "purple" ? "bg-neon-purple/30 text-white" : "bg-neon-amber/20 text-neon-amber"}`} aria-hidden>{t.badge}</span> : null}
                        {t.badge ? <span className="sr-only">, {t.sr}</span> : null}
                      </button>
                    ))}
                  </div>
                  <div className="ml-auto flex flex-wrap items-center gap-1.5">
                    {(openCards + openQs + approvals > 0 || updateDue) && <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">Needs you</span>}
                    {chip(openCards, openCards === 1 ? "decision" : "decisions", () => document.querySelector("[data-command-desk]")?.scrollIntoView({ behavior: "smooth", block: "start" }), "border-neon-purple/50 bg-neon-purple/15 text-white")}
                    {chip(openQs, openQs === 1 ? "question" : "questions", () => setMgrView("stakeholders"), "border-neon-purple/50 bg-neon-purple/15 text-white")}
                    {chip(approvals, approvals === 1 ? "approval" : "approvals", () => document.getElementById("mgr-approvals")?.scrollIntoView({ behavior: "smooth", block: "start" }), "border-neon-amber/50 bg-neon-amber/10 text-neon-amber")}
                    {updateDue && chip(sinceUpdateMin, "min since your last update", () => setMgrView("reporting"), "border-neon-amber/50 bg-neon-amber/10 text-neon-amber")}
                    <button data-tour="report-button" type="button" disabled={!declaredNow} onClick={() => setReportSeed({ hosts: [], lines: [] })}
                      className="rounded-md border border-neon-purple/40 px-3 py-1.5 text-xs font-semibold text-neon-purple transition hover:bg-neon-purple/10 focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-400 disabled:cursor-not-allowed disabled:opacity-60">
                      {declaredNow ? "Report to stakeholders" : "Report to stakeholders (report the incident first)"}
                    </button>
                  </div>
                </nav>
              );
            })()}

            {/* Running layout: wide page, and Tier-2/3 — whose work is reading escalated
                logs and writing reports in the role column: get an even split instead
                of a narrow side rail. The left column is sticky so the feed and the team
                chat stay in view while the role column scrolls (no empty half-page). */}
            {/* 2026-11 review: Tier-2 and Tier-3 get 60/40 (feed / console), not 50/50. */}
            <div style={{ "--col-top": `${topH + barH + (me.role === "lead" || me.role === "mgr" ? navH + 8 : 0) + 8}px` } as React.CSSProperties}
              className={`grid gap-4 ${me.role === "t3" && t3View !== "feed" ? "lg:grid-cols-[minmax(0,1.7fr)_minmax(340px,1fr)]" : me.role === "t2" || me.role === "t3" ? "lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]" : "lg:grid-cols-[minmax(0,1fr)_minmax(360px,32%)]"}`}>
              {/* Left column: raw feed for analysts; a summaries-only Situation Board
                  for the coordinator SEAT (Lead/Mgr): §3.7 keeps coordinators OUT of
                  raw (G-08). Decided by the seat, not org rights (U9): a Manager who
                  also has instructor rights still commands from summaries. The
                  instructor seat (role "instructor") keeps the raw feed for oversight. */}
              {/* overflow-x-hidden: overflow-y:auto alone silently turns X into a scroll
                  container too, which is how the feed ended up clipped + sideways-scrolled. */}
              <div data-tour={me.role === "lead" || me.role === "mgr" ? "mgr-view" : undefined}
                {...(me.role === "lead" || me.role === "mgr" ? { id: "mgr-panel", role: "tabpanel", "aria-labelledby": `mgr-tab-${mgrView}` } : {})} className="min-w-0 space-y-3 lg:sticky lg:top-[var(--col-top)] lg:flex lg:h-[calc(100vh_-_var(--col-top)_-_0.5rem)] lg:flex-col lg:self-start lg:overflow-y-auto lg:overflow-x-hidden lg:pr-1">
                {(me.role === "lead" || me.role === "mgr") && mgrView === "board" ? (
                  <>
                    <SituationBoard liveFeed={liveFeed} events={events} feed={feed} nameOf={nameOf} roster={roster} online={online} act={act} onOpenEscalations={() => setMgrView("escalations")} />
                    <ForensicReportsCard events={events} nameOf={nameOf} />
                    <T3AffectedHostsCard events={events} nameOf={nameOf} />
                    <T3CloseoutCard events={events} nameOf={nameOf} />
                    {events.some(e => e.type === "forensic.finding") && <FindingsBoard events={events} nameOf={nameOf} compact />}
                    <TeamIntel events={events} nameOf={nameOf} />
                    <InjectFeed sessionId={id} events={events} me={playerMe!} nameOf={nameOf} act={act} hasManager={hasManager} mgmtTier={caseTier}
                      onWriteSitrep={() => { setMgrView("reporting"); setTimeout(() => document.querySelector<HTMLInputElement>("#team-sitrep input")?.focus(), 150); }} />
                    <SecondaryPanels activity={activity} nameOf={nameOf} />
                  </>
                ) : (me.role === "lead" || me.role === "mgr") && mgrView === "escalations" ? (
                  <>
                    <EscalationsPanel sessionId={id} events={events} nameOf={nameOf} onAddToReport={(host, line) => setReportSeed({ hosts: host ? [host] : [], lines: [line] })} />
                  </>
                ) : (me.role === "lead" || me.role === "mgr") && mgrView === "stakeholders" ? (
                  <StakeholderWindow sessionId={id} events={events} act={act} declared={events.some(e => e.type === "incident.declared")} />
                ) : (me.role === "lead" || me.role === "mgr") && mgrView === "reporting" ? (
                  <>
                    <LeadConsole events={events} nameOf={nameOf} act={act} parts={["sitrep", "log"]} />
                    <ReportsSent events={events} />
                    {me.role === "mgr" && <MgrConsole roster={roster} events={events} act={act} />}
                  </>
                ) : (
                  <>
                    {me.role === "t3" && (() => {
                      // Tier-3 role spec (Tal, 2026-12-04): four numbered steps that follow the work, then two side tools.
                      const T3_STEPS = [["case", "1", "Case", "Take a case, map the hosts"], ["evidence", "2", "Evidence", "Collect and prove"], ["update", "3", "Finish the case", noManager ? "False positive or attack: you close it" : "False positive: close · Attack: to the manager"]] as const;
                      const T3_SIDE = [["feed", "Live feed"], ["phish", "Reported messages"]] as const;
                      const order = [...T3_STEPS.map(s => s[0]), ...T3_SIDE.map(s => s[0])];
                      const onKey = (e: React.KeyboardEvent<HTMLDivElement>) => {
                        const i = order.indexOf(t3View);
                        const to = e.key === "ArrowRight" ? (i + 1) % order.length : e.key === "ArrowLeft" ? (i - 1 + order.length) % order.length : -1;
                        if (to < 0) return; e.preventDefault(); setT3View(order[to]); requestAnimationFrame(() => document.getElementById(`t3-tab-${order[to]}`)?.focus());
                      };
                      // Every hand-off waiting for this Tier-3 (Tier-2, or Tier-1 with no Tier-2 on the team).
                      const pendingHandoffs = t3Waiting.length;
                      const go = (st: NextStep) => {
                        if (st.target === "case") setT3View("case");
                        else if (st.target === "closeout") setT3View("update");
                        else if (st.target === "evidence") { setT3View("evidence"); setT3EvView("collected"); if (st.host) setT3FocusHost(st.host); }
                        else if (st.target === "readiness" || st.target === "report") setT3View("update");
                        else ["t3-inbox", "t3-work"].map(x => document.getElementById(x)).find(el => el && el.offsetHeight > 0)?.scrollIntoView({ behavior: "smooth", block: "start" });
                      };
                      const tabCls = (on: boolean) => `rounded-md px-3 py-1.5 text-left text-xs transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-cyber-400 ${on ? "border border-cyber-500/50 bg-cyber-500/15 text-white" : "border border-transparent text-slate-400 hover:text-slate-200"}`;
                      return (<>
                        <T3StatusBar events={t3Events} feed={feed} meId={me.id} pendingHandoffs={pendingHandoffs} onGo={go} noManager={noManager}
                          cases={t3CaseOptions} activeCase={t3CaseSeq} onPickCase={setT3CasePick}
                          waiting={t3Waiting.length} onShowWaiting={() => { setT3View("case"); requestAnimationFrame(() => document.getElementById("t3-waiting")?.scrollIntoView({ behavior: "smooth", block: "center" })); }} />
                        <nav data-tour="t3-views" aria-label="Tier-3 navigation" className="sticky top-0 z-20 flex flex-wrap items-center gap-1 rounded-lg border border-border bg-bg-elevated p-1 before:pointer-events-none before:absolute before:inset-x-[-4px] before:-top-3 before:h-3 before:bg-bg before:content-['']">
                          <div role="tablist" aria-label="Tier-3 steps and tools" className="flex flex-wrap items-center gap-1" onKeyDown={onKey}>
                            {T3_STEPS.map(([v, n, label, hint]) => (
                              <button key={v} id={`t3-tab-${v}`} type="button" role="tab" aria-selected={t3View === v} tabIndex={t3View === v ? 0 : -1} onClick={() => setT3View(v)} className={tabCls(t3View === v)}>
                                <span className="flex items-center gap-1.5 font-semibold"><span className={`flex h-4 w-4 items-center justify-center rounded-full font-mono text-[10px] ${t3View === v ? "bg-cyber-400 text-slate-950" : "bg-slate-700 text-slate-200"}`}>{n}</span>{label}</span>
                                <span className="block pl-[1.375rem] text-[10px] font-normal text-slate-400">{hint}</span>
                              </button>
                            ))}
                            <span className="mx-1 h-6 w-px bg-border" aria-hidden />
                            {T3_SIDE.map(([v, label]) => (
                              <button key={v} id={`t3-tab-${v}`} type="button" role="tab" aria-selected={t3View === v} tabIndex={t3View === v ? 0 : -1} onClick={() => setT3View(v)} className={`${tabCls(t3View === v)} font-semibold`}>{label}{v === "phish" && phishWaiting > 0 && <span className="ml-1.5 rounded-full bg-neon-amber/20 px-1.5 font-mono text-[11px] text-neon-amber" aria-label={`${phishWaiting} waiting`}>{phishWaiting}</span>}</button>
                            ))}
                          </div>
                          {isSentinel && <button type="button" data-tour="t3-edr" onClick={() => openSentinel()} className="ml-auto rounded-md border border-cyber-500/50 bg-cyber-500/10 px-3 py-1.5 text-xs font-semibold text-cyber-200 hover:bg-cyber-500/20">Open XDR</button>}
                        </nav>
                        {phase === "running" && <T3PhishCenter sessionId={id} meId={me.id} show={t3View === "phish"} onOpen={() => setT3View("phish")} onCount={setPhishWaiting} onError={showError} />}
                      </>);
                    })()}
                    {me.role === "t3" && t3View === "case" ? (
                      <>
                      <T3CasesOverview rows={t3CaseRows} waiting={t3Waiting} activeSeq={t3CaseSeq} meId={me.id} nameOf={nameOf} onPick={setT3CasePick} events={events} sessionId={id}
                        onTake={async (it: T3WaitingItem) => { for (const w of takeWrites(it, nameOf)) if (!(await act(w.type, w.payload))) break; }} />
                      <T3CaseTab events={t3ShowAll ? events : t3Events} feed={feed} meId={me.id} nameOf={nameOf} act={act} noManager={noManager} onOpenEvidence={h => { setT3FocusHost(h); setT3EvView("collected"); setT3View("evidence"); }}
                        scopeToggle={t3Active && t3Cases.length > 1 ? { showAll: t3ShowAll, onToggle: () => setT3ShowAll(v => !v), caseLabel: t3Active.label.split(" · ")[0] } : undefined}
                        intel={<IntelLookup feed={feed} events={events} truth={iocTruth} onSeen={eid => onFeedRowOpened(eid, 0)} />} />
                      </>
                    ) : me.role === "t3" && t3View === "evidence" ? (
                      <div className="space-y-3" data-tour="workbench">
                        <div role="tablist" aria-label="Evidence view" className="flex flex-wrap gap-1 rounded-lg border border-border bg-bg-elevated/40 p-1"
                          onKeyDown={e => { if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return; e.preventDefault(); const to = t3EvView === "collected" ? "logs" : "collected"; setT3EvView(to); requestAnimationFrame(() => document.getElementById(`t3-ev-${to}`)?.focus()); }}>
                          {([["collected", "Collected from hosts", "memory and triage you took"], ["logs", "Logs of hosts in this case", "every log, in time order"]] as const).map(([v, label, hint]) => (
                            <button key={v} id={`t3-ev-${v}`} type="button" role="tab" aria-selected={t3EvView === v} tabIndex={t3EvView === v ? 0 : -1} onClick={() => setT3EvView(v)}
                              className={`rounded-md px-3 py-1 text-left text-xs ${t3EvView === v ? "bg-cyber-500/15 text-white" : "text-slate-400 hover:text-slate-200"}`}>
                              <span className="block font-semibold">{label}</span><span className="block text-[10px] text-slate-400">{hint}</span></button>
                          ))}
                        </div>
                        {t3EvView === "collected"
                          ? <ForensicWorkbench sessionId={id} feed={feed} events={events} meId={me.id} nameOf={nameOf} act={act} onEdr={h => openEdr(undefined, h)} focusHost={t3FocusHost} hosts={t3EvHosts} noManager={noManager} />
                          : <TimelineExplorer sessionId={id} meId={me.id} feed={feed} events={t3Events} bare hosts={t3EvHosts} />}
                      </div>
                    ) : me.role === "t3" && t3View === "phish" ? null : me.role === "t3" && t3View === "update" ? (
                      <T3FinishTab key={t3CaseSeq ?? "shift"} events={t3Events} feed={feed} meId={me.id} nameOf={nameOf} act={act} onSent={msg => setT3Sent(msg)} noManager={noManager} caseInfo={t3Active}
                        otherOpen={t3CaseOptions.filter(c => c.seq !== t3CaseSeq && !c.closed).map(c => ({ seq: c.seq, label: c.label }))} onPickCase={setT3CasePick} resolveOnSend={t3ResolveOnClose} />
                    ) : (<>
                    {(me.role === "lead" || me.role === "mgr") && (
                      <p className="rounded-lg border border-border bg-bg-elevated/40 px-3 py-2 text-[11px] text-slate-400">The raw logs, read-only, so you can back up your analysts and check what they report. Triage and escalation stay with the analysts.</p>
                    )}
                    {/* Tier-1: the alert queue is a view of this SIEM, not a separate panel */}

                    {me.role === "t1" && (
                      <div data-tour="siem-view" className="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-bg-elevated/40 px-2 py-1.5">
                        <div role="tablist" aria-label="SIEM view" className="flex gap-1">
                          <button role="tab" aria-selected={feedView === "all"} onClick={() => setFeedView("all")}
                            className={`rounded px-2.5 py-1 text-[11px] font-semibold transition ${feedView === "all" ? "border border-cyber-500/40 bg-cyber-500/15 text-cyber-300" : "border border-transparent text-slate-400 hover:text-slate-200"}`}>
                            All events
                          </button>
                          <button role="tab" aria-selected={feedView === "triage"} onClick={() => setFeedView("triage")}
                            className={`flex items-center gap-1.5 rounded px-2.5 py-1 text-[11px] font-semibold transition ${feedView === "triage" ? "border border-cyber-500/40 bg-cyber-500/15 text-cyber-300" : "border border-transparent text-slate-400 hover:text-slate-200"}`}>
                            Needs triage
                            <span className={`rounded-full px-1.5 font-mono text-[11px] ${alertQueue.some(q => q.orphan) ? "bg-severity-high/20 text-severity-high" : "bg-slate-700/60 text-slate-200"}`}>{alertQueue.length}</span>
                          </button>
                        </div>
                        <label className="flex items-center gap-1 text-[11px] text-slate-400" title="Early signs of an attack often arrive as medium: include them in Needs triage">
                          <input type="checkbox" checked={queueWithMedium} onChange={e => setQueueWithMedium(e.target.checked)} className="h-3 w-3" /> include medium
                        </label>
                        {alertQueue.some(q => q.linked) && (
                          <span className="text-[11px] text-cyber-300" title="Logs of any severity about a host, user or address the team already escalated">
                            {alertQueue.filter(q => q.linked).length} linked to escalated alerts
                          </span>
                        )}
                        {pulledNote && <span role="status" className="text-[11px] text-neon-green">{pulledNote}</span>}
                        <span className="ml-auto flex items-center gap-2">
                          {hostGroups.length > 0 && feedView === "triage" && <Button variant="outline" size="sm" className="h-7 px-2 text-xs" aria-expanded={hostsOpen} onClick={() => setHostsOpen(o => !o)}>By host ({hostGroups.length})</Button>}
                          {edrButton}
                          <Button variant="primary" size="sm" className="h-7 px-2.5 text-xs" disabled={alertQueue.length === 0} onClick={takeNextAlert}>Take next alert</Button>
                        </span>
                      </div>
                    )}
                    {me.role === "t1" && feedView === "triage" && hostsOpen && hostGroups.length > 0 && (
                      <TriageHosts caseTier={caseTier} groups={hostGroups} nameOf={nameOf} meId={me.id} claims={claimByEid} activeHost={fHost}
                        onShowHost={h => setFHost(fHost === h ? "all" : h)} onAddToCase={addToCase}
                        onTakeHost={g => takeAlert(nextAlertFor(g.items, claimByEid, me.id), `Took (${g.host})`)} />
                    )}
                    {/* G-04: surfaced feed filters + active click-to-pivot chips */}
                    <div className="flex flex-wrap items-center gap-2">
                    {me.role !== "t1" && edrButton}
                    <div data-tour="filters" className="min-w-0 flex-1"><FeedFilterBar
                      severity={fSeverity} setSeverity={setFSeverity}
                      source={fSource} setSource={setFSource} sources={feedSources}
                      search={fSearch} setSearch={setFSearch}
                      pivots={[["user", fUser, setFUser], ["host", fHost, setFHost], ["ip", fIp, setFIp]]}
                    /></div>
                    </div>
                    <div data-tour="feed" className="lg:flex lg:min-h-[24rem] lg:flex-1 lg:flex-col"><EventFeed fill
                      events={me.role === "t1" && feedView === "triage" ? triageFeed : liveFeed}
                      sortable={!(me.role === "t1" && feedView === "triage")}
                      openEvent={me.role === "t1" ? openFeed : null}
                      emptyMessage={me.role === "t1" && feedView === "triage" ? `Nothing needs triage: every ${queueWithMedium ? "medium or higher" : "high or critical"} alert has a call. Keep watching All events.` : "Waiting for the first logs…"}
                      severityFilter={fSeverity} sourceFilter={fSource} search={fSearch}
                      userFilter={fUser} hostFilter={fHost} ipFilter={fIp}
                      // I5: only the CLOSE carries the dwell the AAR uses — the open event was pure overhead.
                      onRowOpened={onFeedRowOpened}
                      onPivot={onFeedPivot}
                      onAddIoc={me.role === "t1" ? onFeedAddIoc : undefined}
                      rowStatus={rowStatus}
                      onCloseAlert={me.role === "t1" ? onFeedCloseAlert : undefined}
                      onAddToCase={me.role === "t1" ? onFeedAddToCase : undefined}
                      onEscalate={me.role === "t1" ? onFeedEscalate : me.role === "t2" || me.role === "t3" ? onFeedOpenCase : undefined}
                    /></div>
                    </>)}
                  </>
                )}
              </div>
              {/* YOUR ROLE — the dominant role panel(s), then secondary panels tabbed (G-03) */}
              <div className={`min-w-0 space-y-4 pb-14 ${me.role === "lead" || me.role === "mgr" ? "order-first lg:order-none lg:sticky lg:top-[var(--col-top)] lg:max-h-[calc(100vh_-_var(--col-top)_-_0.5rem)] lg:self-start lg:overflow-y-auto lg:pr-1" : ""}`}>
                {/* Injects waiting for THIS player's answer, above the console (2026-10-18 review: none were handled). */}
                {/* Isolation requests waiting for THIS viewer's answer: in the page flow at the side, never over the feed. */}
                {/* Everything waiting for the manager's yes or no, in one place (Tal, 2026-11-29): host isolations and
                    account / indicator containment used to sit in two places with two looks, and the count missed one. */}
                {(me.role === "mgr" || me.role === "lead") && phase === "running" ? (() => {
                  const n = isolationRequestsForMe(events, roster, online, me.id).length + pendingApprovals(events);
                  return n === 0 ? null : (
                    <section id="mgr-approvals" aria-label="Approvals waiting for you" className="scroll-mt-24 space-y-2 rounded-lg border border-neon-amber/40 bg-neon-amber/[0.04] p-2">
                      <h3 className="flex items-center gap-2 px-1 text-sm font-bold text-white">Approvals waiting for you
                        <span className="rounded-full bg-neon-amber/20 px-1.5 font-mono text-[11px] text-neon-amber">{n}</span></h3>
                      <IsolationApprovals sessionId={id} events={events} roster={roster} online={online} me={me} nameOf={nameOf} onError={showError} />
                      <LeadConsole sessionId={id} events={events} nameOf={nameOf} act={act} parts={["approvals"]} hideWhenEmpty compact />
                    </section>
                  );
                })() : <IsolationApprovals sessionId={id} events={events} roster={roster} online={online} me={me} nameOf={nameOf} onError={showError} />}
                {/* 0108: account containment waiting for THIS viewer, when they are the senior on shift (a Tier-3 with no
                    Manager) or the exercise admin. The Manager / Lead answers in their own Escalations view. */}
                {(me.role === "t3" || me.role === "instructor") && phase === "running" && (
                  <LeadConsole sessionId={id} events={events} nameOf={nameOf} act={act} parts={["approvals"]} canAnswer={canAnswerFor(roster, online, me.id)} hideWhenEmpty />
                )}
                {["t1", "t2", "t3", "de", "ti"].includes(me.role ?? "") && phase === "running" && <div id={me.role === "t3" ? "t3-inbox" : undefined} className="scroll-mt-24 empty:hidden"><ActionInbox events={events} me={me} roster={roster} act={act} sessionId={id} nameOf={nameOf} /></div>}
                {me.role === "t1" && <div data-tour="t1-console"><T1Console sessionId={id} feed={feed} dispositions={dispositions} events={events} meId={me.id} iocDraft={iocDraft} setIocDraft={setIocDraft} nameOf={nameOf} act={act} actR={actR} sel={t1Sel} setSel={setT1Sel} reportOpen={t1ReportOpen} setReportOpen={setT1ReportOpen} caseTier={caseTier} /></div>}
                {/* Tier-3's side column: questions from Tier-2, and its view on a teammate's containment request.
                    Hand-offs are read and taken in "Your cases" (step 1) only (Tal, 2026-12-05). */}
                {me.role === "t3" && phase === "running" && <div id="t3-work" className="scroll-mt-24 empty:hidden"><T3WorkInbox events={events} feed={feed} nameOf={nameOf} act={act} /></div>}
                {me.role === "t2" && phase === "running" && roster.some(m => m.role === "t3" && m.status !== "left") && <ConsultAsk events={events} feed={feed} meId={me.id} nameOf={nameOf} act={act} />}
                {/* With no SOC Manager the Tier-3 is the approver: the same request already waits in its approvals (Tal, 2026-12-05). */}
                {me.role === "t3" && !noManager && <div data-tour="containment-advice" className="empty:hidden"><ContainmentAdvice events={events} meId={me.id} nameOf={nameOf} act={act} /></div>}
                {/* Tier-2's console is Tier-2's only: a Tier-3 takes every hand-off, Tier-1's too, from "Your cases" (Tal, 2026-12-05). */}
                {showsT2Console(me.role) && <div data-tour="t2-console"><T2Console events={events} consoleName={consoleName} hasTier3={roster.some(m => m.role === "t3" && m.status !== "left")} personOf={personOf} canEdr={canEdr} sessionId={id} role={me.role} meId={me.id} escalations={escalations} escState={escStates} reportedIds={reportedIds} reportByEid={reportByEid} elevatedIds={elevatedIds} containments={containments} scope={scopeState} scopes={scopes} incidents={incidents} incidentOf={incidentOf} nameOf={nameOf} act={act} actR={actR} onEdr={openEdr} onPivot={onFeedPivot} pauses={pauseSpans} addedByCase={addedByCase}
                  pinnedIds={pinnedIds} isolation={isoByHost} isoRequests={isoRequestByHost} approverFor={rid => approverNames(roster, rid, online, sanitizeIsolationPolicy((session as { isolation_policy?: unknown } | null)?.isolation_policy))}
                  onRequestIsolation={(host, reason, incident, caseId) => requestIsolation(id, { host, reason, incident, case: caseId })} /></div>}
                {/* SOC Manager now holds the coordinator authority (approve containment,
                    decision log, SITREP) as well as shift management. 'lead'/'de' branches
                    stay for backward-compatibility with older sessions; 'ti' is a live seat. */}
                {/* The incident report first: the case, its severity and the decision cards the director raises from what is really happening. */}
                {(me.role === "lead" || me.role === "mgr") && <div data-tour="command-desk"><CommandDesk sessionId={id} events={events} act={act} running={phase === "running"} onOpenEscalations={() => setMgrView("escalations")} nameOf={nameOf} onReported={(c, sev) => { setReportDraft(null); setReportSeed({ hosts: c?.host ? [c.host] : [], lines: c?.summary ? [c.summary] : [], severity: sev }); }} /></div>}
                {me.role === "t2" && <div data-tour="containment-advice" className="empty:hidden"><ContainmentAdvice events={events} meId={me.id} nameOf={nameOf} act={act} /></div>}
                {/* The manager's consoles live behind the menu (one view at a time, no visual overload). */}
                {me.role === "de" && <DEConsole liveFeed={liveFeed} events={events} act={act} />}
                {me.role === "ti" && <TIConsole events={events} feed={feed} nameOf={nameOf} act={act} />}
                {/* QA L4 + owner decision 2026-11: a team admin in the instructor seat, or one with no seat in
                    this session, gets the Seats board and the panel; injects only from the instructor seat. */}
                {gate.runsRoom && <SeatBoard events={events} roster={roster} online={online} now={nowTick} startedAt={(session as { started_at?: string | null } | null)?.started_at ? Date.parse((session as { started_at?: string }).started_at!) : null} act={act} nameOf={nameOf} />}
                {gate.runsRoom && <div data-tour="instructor-panel"><InstructorPanel sessionId={id} roster={roster} online={online} events={events} act={act} isStaff={gate.admin} nameOf={nameOf} canInject={gate.canInject} onError={showError} /></div>}
                {/* The team chat sits with the role panels, never under the feed: a chat under the
                    log list covered the log being read (Tal, 2026-10-08). It folds to one line. */}
                {gate.admin && me.plays && <PaceDial sessionId={id} onError={showError} playing />}
                <div data-tour="chat"><WarRoom sessionId={id} events={events} me={playerMe!} nameOf={nameOf} act={act} onOpenLog={openSharedLog} /></div>
                {/* Team intel — its own visible card (was buried in a folded tab) */}
                {!(me.role === "lead" || me.role === "mgr") && <TeamIntel events={events} nameOf={nameOf} />}
                {/* G-14: injects / announcements / help-desk tickets — visible to everyone */}                {!(me.role === "lead" || me.role === "mgr") && <InjectFeed sessionId={id} events={events} me={playerMe!} nameOf={nameOf} act={act} hasManager={hasManager} mgmtTier={caseTier} />}
                {/* The team's action log, folded so the role panel stays dominant (chat moved out, left column) */}

                {!(me.role === "lead" || me.role === "mgr") && <SecondaryPanels activity={activity} nameOf={nameOf} />}
              </div>
            </div>
          </>
        )}

        {phase === "ended" && me && (
          <>
            {endReason === "owner_left" && <div className="flex items-center gap-2 rounded-lg border border-neon-amber/40 bg-neon-amber/[0.08] px-4 py-3 text-sm text-neon-amber"><LogOut className="h-4 w-4 shrink-0" /> The exercise admin left the live room, so the session was closed automatically.</div>}
            {myDrafts.length > 0 && (
              <Card className="border-neon-amber/40">
                <h2 className="text-sm font-bold text-white">Your unsent drafts ({myDrafts.length})</h2>
                <p className="mt-0.5 text-xs text-slate-400">What you were writing when the shift ended. Kept in this browser only, for your debrief: it was not sent to the team and is not scored.</p>
                <ul className="mt-2 space-y-2">
                  {myDrafts.map(d => (
                    <li key={d.key} className="rounded-lg border border-border bg-bg px-3 py-2">
                      <p className="text-xs font-semibold text-slate-200"><bdi>{d.label}</bdi></p>
                      <p dir="auto" className="mt-1 whitespace-pre-wrap break-words text-xs text-slate-300">{d.text}</p>
                    </li>
                  ))}
                </ul>
              </Card>
            )}
            <TeamReport sessionId={id} events={events} roster={roster} me={me} setup={session ? { org: session.tenant?.name ?? null, industry: session.env?.industry && session.env.industry !== "general" ? INDUSTRY_CHOICES.find(i => i.id === session.env?.industry)?.label ?? null : null, difficulty: session.difficulty, console: session.console ?? null, sla: session.sla ?? null, bonusPlanned: session.attack_plan?.bonus !== false } : undefined} />
          </>
        )}
      </div>
    </div>
      {reportSeed && (me?.role === "mgr" || me?.role === "lead") && (
        <StakeholderReportModal events={events} seed={reportSeed} onClose={() => setReportSeed(null)} act={act}
          draft={reportDraft} onDraft={setReportDraft}
          onSent={msg => { setReportDraft(null); if (me?.id) saveDraft(id, me.id, "stakeholder-report", "", ""); setMgrNotice({ text: msg, go: "stakeholders" }); }}
          severity={reportSeed.severity ?? worstSeverity(events)} />
      )}
      {caseLog && (me?.role === "t2" || me?.role === "t3") && (
        <OpenCaseModal log={caseLog} role={me.role} onClose={() => setCaseLog(null)} act={act} actR={actR} sessionId={id} meId={me.id} />
      )}
    </NativeLogProvider>
    </EdrPivotContext.Provider>
    </EscalateCopyContext.Provider>
    </ItVerifyContext.Provider>
    </IocTruthContext.Provider>
  );
}

