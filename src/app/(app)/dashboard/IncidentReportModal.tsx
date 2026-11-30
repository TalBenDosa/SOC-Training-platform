"use client";
import { ApiError, messageFromResponse, userMessageFor } from "@/lib/http/apiError";
import { lsGet, lsSet } from "@/lib/storage/safeStorage";
import { useState, useEffect, useRef } from "react";
import { X, FileText, Shield, AlertTriangle, CheckCircle2, Loader2 } from "lucide-react";
import { cn } from "@/lib/utils";
import { Term } from "@/components/ui/Term";
import type { IncidentReportResponse } from "@/app/api/dashboard/incident-report/route";
import { ENGLISH_ONLY_MESSAGE, isEnglishOnly } from "@/lib/dashboard/reportLanguage";
import { MAX_REPORT_ATTEMPTS } from "@/lib/dashboard/reportRules";

type Phase = "form" | "grading" | "result";

/** Format a millisecond duration as "Xm Ys" for the response-time coaching line. */
function fmtDuration(ms: number): string {
  const total = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${m}m ${s}s`;
}

function ScoreRing({ score }: { score: number }) {
  const radius = 36;
  const circ   = 2 * Math.PI * radius;
  const offset = circ - (score / 100) * circ;
  const color  = score >= 80 ? "#22c55e" : score >= 60 ? "#3b82f6" : score >= 40 ? "#f59e0b" : "#ef4444";

  return (
    <svg width="96" height="96" viewBox="0 0 96 96" role="img" aria-label={`Score ${score} out of 100`}>
      <circle cx="48" cy="48" r={radius} fill="none" stroke="#1e293b" strokeWidth="8" />
      <circle
        cx="48" cy="48" r={radius}
        fill="none"
        stroke={color}
        strokeWidth="8"
        strokeDasharray={`${circ} ${circ}`}
        strokeDashoffset={offset}
        strokeLinecap="round"
        transform="rotate(-90 48 48)"
        style={{ transition: "stroke-dashoffset 0.8s ease" }}
      />
      <text x="48" y="44" textAnchor="middle" fill={color} fontSize="20" fontWeight="bold" fontFamily="monospace">
        {score}
      </text>
      <text x="48" y="60" textAnchor="middle" fill="#8190a5" fontSize="10" fontFamily="sans-serif">
        / 100
      </text>
    </svg>
  );
}

interface Props {
  companyName: string;
  companyId: string;
  /** The open incident ("none" before the attack starts): the draft belongs to it alone. */
  incidentId: string;
  /** Real indicator values from the actual attack - grader ground truth */
  realIndicators: string[];
  /**
   * Serialized ground-truth attack events (raw included). The grader treats any
   * IP/email/hash the student cites that appears in this text as REAL - so a
   * value visible in a log's raw block (an MD5, a private host IP, a vendor-keyed
   * field) is never mis-flagged as "fabricated" just because it wasn't in the
   * discrete realIndicators list. Mirrors the scenario grader's eventsBlob.
   */
  evidenceText?: string;
  attackTitle: string | null;
  /** MITRE technique IDs the real attack used - sent to grader as ground truth */
  attackMitreTechniques?: string[];
  /**
   * Benign "decoy" events the student saw this session, each with the written
   * explanation of why it is a false positive. Revealed only in the passed
   * state as a teaching debrief (never before/on failure - see render).
   */
  decoys?: { label: string; source: string; fp_explanation: string }[];
  /** Response time (ms) for this incident - from the attack's first phase to the
   *  catch / this report. Surfaced as a coaching point below; it NEVER affects
   *  pass/fail or the score. null when unmeasured. */
  responseMs?: number | null;
  /** Response-time target in seconds - the coaching benchmark (default 15 min). */
  responseTargetSeconds?: number;
  /** True when a passing report would close and credit an open incident. False
   *  when no incident is open (the attack has not started) or it was already
   *  credited: the result then says so instead of "objective unlocked". */
  creditsIncident?: boolean;
  /** The active incident's context for the learner's Progress page (story, severity,
   *  response timestamps). Sent with the report; it never affects the grade. */
  incidentContext?: () => Record<string, unknown> | null;
  /** The server-dealt training (Stage B1): with it the report is graded against the answer the server kept. */
  shiftId?: string | null;
  onClose: () => void;
  onPassed: (score: number) => void;
  /** Every graded attempt, passed or not (the end-of-training report collects them). */
  onGraded?: (result: IncidentReportResponse) => void;
  /** Opens the attack-chain board for the incident just caught (F6: on request, never over the grade). */
  onReconstructChain?: () => void;
  /** The text written so far for THIS training's open incident (memory only), or null for an empty form. */
  draft?: ReportDraft | null;
  /** Every change of the text; null once the report is submitted (the next one starts empty). */
  onDraftChange?: (d: ReportDraft | null) => void;
}

/** What the analyst has typed into the report form (kept in memory only, never in browser storage). */
export interface ReportDraft { guided: boolean; gWhat: string; gIocs: string; gAction: string; gImpact: string; summary: string }

export function IncidentReportModal({
  companyName,
  companyId,
  incidentId,
  realIndicators,
  evidenceText,
  attackTitle,
  attackMitreTechniques,
  decoys = [],
  responseMs = null,
  responseTargetSeconds = 900,
  creditsIncident = true,
  incidentContext,
  shiftId = null,
  onClose,
  onPassed,
  onGraded,
  onReconstructChain,
  draft = null,
  onDraftChange,
}: Props) {
  // Every training and every report stands alone (Tal, 2026-11-18). The text lives only in memory, held by
  // the page for THIS training's open incident, so closing the drawer to re-check the feed keeps it. It is
  // never written to the browser's storage, and it is gone once a report is submitted (pass or fail) or the
  // training ends: the next report always opens an empty template.
  void companyId; void incidentId;
  useEffect(() => {
    // Drafts the earlier versions saved in the browser are removed (no trace of an old report).
    try {
      for (const k of Object.keys(localStorage)) {
        if (k.startsWith("soc_report_draft_") || k.startsWith("soc_report_timeline_")) localStorage.removeItem(k);
      }
    } catch { /* storage blocked: nothing was saved there either */ }
  }, []);

  const [phase,   setPhase]   = useState<Phase>("form");
  // When the report was opened: "time to write the report" on the Progress page.
  const openedAtRef = useRef(Date.now());
  const [error,   setError]   = useState<string | null>(null);
  const [summary, setSummary] = useState(draft?.summary ?? "");
  const [result,  setResult]  = useState<IncidentReportResponse | null>(null);
  const [passed,  setPassed]  = useState(false);
  // Whether THIS submission credited an incident: captured at submit time, since
  // the parent's prop flips to false the moment the pass is counted.
  const [credited, setCredited] = useState(false);

  // Guided mode: 4 labelled fields matching the grading rubric, concatenated
  // into the summary on submit - beginners get structure, the API is unchanged.
  const [guided, setGuided] = useState(() => {
    if (draft) return draft.guided;
    if (typeof window !== "undefined" && lsGet("soc_report_mode_v1") === "free") return false;
    return true;
  });
  const [gWhat,   setGWhat]   = useState(draft?.gWhat ?? "");
  const [gIocs,   setGIocs]   = useState(draft?.gIocs ?? "");
  const [gAction, setGAction] = useState(draft?.gAction ?? "");
  const [gImpact, setGImpact] = useState(draft?.gImpact ?? "");

  const setMode = (g: boolean) => {
    setGuided(g);
    if (typeof window !== "undefined") lsSet("soc_report_mode_v1", g ? "guided" : "free");
  };

  // Hand the text to the page (memory only) on every change, until this report is submitted.
  const submittedRef = useRef(false);
  useEffect(() => {
    if (submittedRef.current) return;
    onDraftChange?.({ guided, gWhat, gIocs, gAction, gImpact, summary });
  }, [guided, gWhat, gIocs, gAction, gImpact, summary]);   // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    // F-11: only the top layer reacts. A window above the drawer (Decoder, a dialog) that handled
    // Escape marks it defaultPrevented, and Escape inside another dialog is that dialog's own.
    const handler = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented) return;
      const t = e.target as HTMLElement | null;
      if (t?.closest?.("[role='dialog'][aria-modal='true']")) return;
      onClose();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, [onClose]);

  // a11y: this is a deliberately NON-modal drawer (the feed beside it must stay
  // clickable while the analyst writes), so focus is not trapped - but focus
  // moves into it on open (the first field autoFocuses) and returns to whatever
  // opened it (normally "Report Incident") when it closes.
  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    return () => { if (previous && document.contains(previous)) previous.focus(); };
  }, []);

  // Move focus to the verdict when grading finishes so it is announced.
  const resultRef = useRef<HTMLDivElement>(null);
  useEffect(() => { if (phase === "result") resultRef.current?.focus(); }, [phase]);

  const buildGuidedSummary = () => [
    gWhat.trim()   && `What happened: ${gWhat.trim()}`,
    gIocs.trim()   && `Evidence (IOCs): ${gIocs.trim()}`,
    gAction.trim() && `Recommended action: ${gAction.trim()}`,
    gImpact.trim() && `Business impact: ${gImpact.trim()}`,
  ].filter(Boolean).join("\n");

  const effectiveSummary = guided ? buildGuidedSummary() : summary;
  // All four guided fields are required - they mirror the four rubric components
  // (identification, evidence, action, impact), and the grader docks points for a
  // missing action or impact, so the form must not let them be skipped. This keeps
  // the form and the score saying the same thing (L-10).
  // Reports are English only (reportLanguage.ts): the form says so on the field and holds Submit.
  const englishOk = isEnglishOnly(guided ? [gWhat, gIocs, gAction, gImpact].join(" ") : summary);
  const canSubmit = englishOk && (guided
    ? gWhat.trim().length >= 10 && gIocs.trim().length >= 3 &&
      gAction.trim().length >= 5 && gImpact.trim().length >= 5
    : summary.trim().length >= 30);

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setError(null);
    setPhase("grading");
    const submittedSummary = effectiveSummary;
    const willCredit = creditsIncident;

    try {
      const res = await fetch("/api/dashboard/incident-report", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          company: companyName,
          summary: submittedSummary,
          attackTitle: attackTitle ?? undefined,
          attackMitreTechniques: attackMitreTechniques ?? [],
          realIndicators,
          evidenceText,
          incident: (() => {
            const ctx = incidentContext?.();
            return ctx ? { ...ctx, reportOpenedAt: openedAtRef.current } : undefined;
          })(),
          // Stage B1: which training and which of its attacks the report is about.
          storyId: (incidentContext?.()?.storyId as string | null | undefined) ?? undefined,
          ...(shiftId ? { shiftId } : {}),
        }),
      });

      if (!res.ok) throw new ApiError(await messageFromResponse(res), res.status);
      const data: IncidentReportResponse = await res.json();
      setResult(data);
      onGraded?.(data);
      setPassed(data.passed);
      setCredited(data.passed && willCredit);
      // Submitted: this report is done, so its text is dropped (the next report opens empty).
      submittedRef.current = true;
      onDraftChange?.(null);
      if (data.passed) onPassed(data.score);
      setPhase("result");
    } catch (e) {
      // NEVER fail-open. A network/grader failure must not award a pass - that
      // would let a junk report of sufficient length "secure the company". The
      // server always returns a deterministic heuristic grade even when the LLM
      // is down, so reaching here means the request itself failed. Send the
      // analyst back to the form with a retry prompt; their draft is preserved.
      setError(`Couldn't grade the report - ${userMessageFor(e)} Your report is saved below.`);   // E-09
      setPhase("form");
    }
  };

  return (
    /* Docked as a side drawer, NOT a centered modal with a blocking backdrop.
       The report explicitly asks the analyst to quote IOCs from the logs
       "exactly" - so covering the event feed while they write made the task
       self-defeating. With no full-screen overlay the feed stays visible AND
       clickable: rows can still be expanded to re-read raw fields mid-write,
       which is how a real analyst works (SIEM on one side, case ticket on the
       other). Full width on narrow screens where side-by-side isn't possible. */
    <div className="fixed inset-y-0 right-0 z-50 flex w-full max-w-full lg:w-[480px]"
      role="dialog" aria-modal="false" aria-labelledby="incident-report-title">
      <div className="relative flex h-full w-full flex-col border-l border-border bg-bg-elevated shadow-2xl shadow-black/60">
        <div className="h-1 w-full shrink-0 bg-gradient-to-r from-cyber-500 via-neon-purple to-neon-green" />

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-4">

          {/* Header */}
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-3">
              <FileText className="h-5 w-5 text-cyber-300 shrink-0" />
              <div>
                <p className="text-[9px] font-bold uppercase tracking-[0.2em] text-slate-400">Tier-1 Analyst Report</p>
                <h2 id="incident-report-title" className="text-sm font-bold text-white">Incident Report - {companyName}</h2>
              </div>
            </div>
            <button type="button" onClick={onClose} aria-label="Close incident report" className="rounded p-1 text-slate-400 hover:text-white transition">
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>

          {/* ── FORM phase ── */}
          {phase === "form" && (
            <>
              {error && (
                <div className="rounded border border-severity-high/40 bg-severity-high/10 px-3 py-2.5 text-sm text-severity-high" role="alert">
                  {error}
                </div>
              )}
              {/* Instructions */}
              <div className="rounded border border-neon-amber/20 bg-neon-amber/5 px-3 py-2.5">
                <p className="text-[10px] text-neon-amber font-semibold uppercase tracking-wider mb-1">What to include</p>
                <p className="text-[10px] text-slate-400 leading-relaxed">
                  Describe: <span className="text-slate-300">what attack occurred</span> · <span className="text-slate-300">which <Term k="ioc">IOCs</Term> from the logs prove it (real IPs, users, hosts - quote them exactly)</span> · <span className="text-slate-300">what action to take</span> · <span className="text-slate-300">business impact</span>
                </p>
                {/* Only true on lg+ where the drawer is 480px and the feed sits
                    beside it. On mobile the drawer is full-width and covers the
                    feed, so this promise would be false - hide it there. */}
                <p className="mt-2 hidden text-[10px] text-slate-400 lg:block">
                  The feed stays live beside you - click any row to re-read its raw fields while you write.
                </p>
              </div>

              {/* Mode toggle */}
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <p id="ir-summary-label" className="text-[10px] font-semibold uppercase tracking-[0.15em] text-slate-400">Incident Summary</p>
                  {(gWhat || gIocs || gAction || gImpact || summary) && (
                    <span className="text-[9px] text-slate-400">· kept while you check the feed, until you submit or the training ends</span>
                  )}
                </div>
                <div className="flex rounded border border-border/60 overflow-hidden" role="group" aria-label="Report mode">
                  <button
                    type="button"
                    aria-pressed={guided}
                    onClick={() => setMode(true)}
                    className={cn("px-2.5 py-1 text-[10px] font-semibold transition",
                      guided ? "bg-cyber-500/20 text-cyber-300" : "text-slate-400 hover:text-slate-300")}
                  >
                    Guided
                  </button>
                  <button
                    type="button"
                    aria-pressed={!guided}
                    onClick={() => setMode(false)}
                    className={cn("px-2.5 py-1 text-[10px] font-semibold transition",
                      !guided ? "bg-cyber-500/20 text-cyber-300" : "text-slate-400 hover:text-slate-300")}
                  >
                    Free text
                  </button>
                </div>
              </div>

              {/* Guided mode - 4 fields mirroring the grading rubric */}
              {guided ? (
                <div className="space-y-2.5">
                  {[
                    { label: "What happened?", req: true, value: gWhat, set: setGWhat, rows: 2,
                      // Structure, not a model answer (F-05): a concrete example attack biased every report toward it.
                      ph: "Name the specific attack technique and the stage you saw it reach." },
                    { label: "Evidence - which IOCs prove it?", req: true, value: gIocs, set: setGIocs, rows: 2,
                      ph: "Quote the exact values from the logs: IPs, users, hosts, processes, domains or hashes." },
                    { label: "Recommended action", req: true, value: gAction, set: setGAction, rows: 2,
                      ph: "What should be done now: contain, block, reset, escalate, and on what." },
                    { label: "Business impact", req: true, value: gImpact, set: setGImpact, rows: 2,
                      ph: "What is at risk for the organisation: data, systems, operations, customers, regulation." },
                  ].map((f, i) => (
                    <div key={f.label}>
                      <p id={`ir-guided-label-${i}`} className="mb-1 text-[10px] font-semibold text-slate-400">
                        {f.label} {f.req && <span className="text-neon-amber" aria-hidden="true">*</span>}{f.req && <span className="sr-only">(required)</span>}
                      </p>
                      <textarea
                        aria-labelledby={`ir-guided-label-${i}`}
                        aria-required={f.req}
                        rows={f.rows}
                        value={f.value}
                        onChange={e => f.set(e.target.value)}
                        autoFocus={i === 0}
                        aria-invalid={!isEnglishOnly(f.value) || undefined}
                        aria-describedby={!isEnglishOnly(f.value) ? `ir-guided-lang-${i}` : undefined}
                        className={cn("w-full resize-none rounded border bg-bg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none leading-relaxed",
                          isEnglishOnly(f.value) ? "border-border/60 focus:border-cyber-500/40" : "border-neon-amber/60")}
                        placeholder={f.ph}
                      />
                      {!isEnglishOnly(f.value) && (
                        <p id={`ir-guided-lang-${i}`} className="mt-1 text-[11px] text-neon-amber">{ENGLISH_ONLY_MESSAGE}</p>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                /* Free-text mode - the classic single textarea */
                <div>
                  <div className="flex items-center justify-end mb-1.5">
                    <span id="ir-summary-count" className={cn("text-[9px] font-mono", summary.length < 30 ? "text-slate-400" : "text-neon-green")}>
                      {summary.length} chars {summary.length < 30 ? `(min 30)` : ""}
                    </span>
                  </div>
                  <textarea
                    aria-labelledby="ir-summary-label"
                    aria-describedby={isEnglishOnly(summary) ? "ir-summary-count" : "ir-summary-count ir-summary-lang"}
                    aria-invalid={!isEnglishOnly(summary) || undefined}
                    aria-required
                    rows={6}
                    value={summary}
                    onChange={e => setSummary(e.target.value)}
                    autoFocus
                    className={cn("w-full resize-none rounded border bg-bg px-3 py-2.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none leading-relaxed",
                      isEnglishOnly(summary) ? "border-border/60 focus:border-cyber-500/40" : "border-neon-amber/60")}
                    placeholder="Write it as one ticket: what attack technique it is and how far it got, the exact evidence from the logs (IPs, users, hosts, processes), the action to take now, and what is at risk for the organisation."
                  />
                  {!isEnglishOnly(summary) && (
                    <p id="ir-summary-lang" className="mt-1 text-[11px] text-neon-amber">{ENGLISH_ONLY_MESSAGE}</p>
                  )}
                </div>
              )}

              <div className="flex items-center justify-between pt-1">
                <button type="button" onClick={onClose} className="text-xs text-slate-400 hover:text-slate-300 transition">
                  Cancel
                </button>
                <button
                  onClick={handleSubmit}
                  disabled={!canSubmit}
                  className={cn(
                    "flex items-center gap-2 rounded border px-4 py-2 text-xs font-bold transition",
                    canSubmit
                      ? "border-cyber-500/40 bg-cyber-500/10 text-cyber-300 hover:bg-cyber-500/20"
                      : "border-border/40 text-slate-400 cursor-not-allowed opacity-50"
                  )}
                >
                  <FileText className="h-3.5 w-3.5" /> Submit Report
                </button>
              </div>
            </>
          )}

          {/* ── GRADING phase ── */}
          {phase === "grading" && (
            <div className="py-8 flex flex-col items-center gap-5" role="status">
              <Loader2 aria-hidden="true" className="h-8 w-8 text-cyber-300 animate-spin" />
              <div className="text-center space-y-1">
                <p className="text-sm font-semibold text-white">Grading your report…</p>
                <p className="text-[11px] text-slate-400">Checking attack identification, IOC coverage, and recommended actions</p>
              </div>
            </div>
          )}

          {/* ── RESULT phase ── */}
          {phase === "result" && result && (
            <div className="space-y-4">
              {/* R-04 / QA-DASH-15: the deterministic grader is what runs when no AI
                  key is configured (production today), so say plainly what it checks.
                  No "full review pending": there is no later review that changes it. */}
              {result.graded_by === "deterministic" && (
                <div className="rounded-lg border border-neon-amber/30 bg-neon-amber/5 px-4 py-2.5 flex items-start gap-2">
                  <AlertTriangle className="h-4 w-4 text-neon-amber mt-0.5 shrink-0" />
                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    <span className="font-bold text-neon-amber">Automated check.</span>{" "}
                    The score has three parts: whether you named the attack the logs show (40),
                    whether the values you quote are this attack&apos;s own (30), and whether you
                    state a response and the business impact (30). It does <em>not</em> read your
                    reasoning, so how well you explain the chain is not scored here.
                  </p>
                </div>
              )}
              {/* Stage B1: a passing report the server could not match to its own record is graded but not kept.
                  Never shown on a failed report: it would tell whether an attack is on screen (GRADE-012). */}
              {shiftId && passed && result.recorded === false && (
                <p className="rounded-lg border border-border bg-bg-panel px-4 py-2 text-[11px] text-slate-400">
                  This report was graded but not recorded: it could not be matched to an attack of this training.
                </p>
              )}
              {/* Score + pass/fail header */}
              <div ref={resultRef} tabIndex={-1} className={cn(
                "rounded-lg border p-4 flex items-center gap-5",
                passed
                  ? "border-neon-green/30 bg-neon-green/5"
                  : "border-severity-critical/30 bg-severity-critical/5"
              )}>
                <ScoreRing score={result.score} />
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    {passed
                      ? <CheckCircle2 className="h-4 w-4 text-neon-green shrink-0" />
                      : <AlertTriangle className="h-4 w-4 text-severity-critical shrink-0" />
                    }
                    <span className={cn("text-sm font-bold", passed ? "text-neon-green" : "text-severity-critical")}>
                      {passed ? "Report Passed" : "Report Did Not Pass"}
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-400">
                    {passed ? "Pass mark: 60/100, you met it." : `Pass mark: 60/100. You can revise and resubmit; an incident accepts up to ${MAX_REPORT_ATTEMPTS} reports.`}
                  </p>
                </div>
              </div>

              {/* Feedback */}
              <div className="rounded border border-border/40 bg-bg px-4 py-3 space-y-3">
                <p className="text-xs text-slate-200 leading-relaxed">{result.feedback}</p>

                {result.strengths.length > 0 && (
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-wider text-neon-green mb-1">Strengths</p>
                    {result.strengths.map((s, i) => (
                      <p key={i} className="text-[10px] text-slate-300 flex items-start gap-1.5">
                        <CheckCircle2 className="h-3 w-3 text-neon-green mt-0.5 shrink-0" />{s}
                      </p>
                    ))}
                  </div>
                )}

                {result.gaps.length > 0 && (
                  <div>
                    <p className="text-[9px] font-bold uppercase tracking-wider text-neon-amber mb-1">To Improve</p>
                    {result.gaps.map((g, i) => (
                      <p key={i} className="text-[10px] text-slate-300 flex items-start gap-1.5">
                        <AlertTriangle className="h-3 w-3 text-neon-amber mt-0.5 shrink-0" />{g}
                      </p>
                    ))}
                  </div>
                )}
              </div>

              {/* Response-time coaching - a gentle pace note, NEVER part of the
                  grade. Within target → a positive note; over target → a soft
                  "areas to improve" nudge. The live feed is practice, so time is
                  only ever coaching (see useLiveEvents: no miss, no penalty). */}
              {responseMs != null && (() => {
                const targetMs  = responseTargetSeconds * 1000;
                const within    = responseMs <= targetMs;
                const targetMin = Math.round(responseTargetSeconds / 60);
                const overBy    = fmtDuration(responseMs - targetMs);
                return (
                  <div className={cn(
                    "rounded border px-4 py-3 space-y-1.5",
                    within ? "border-neon-green/25 bg-neon-green/5" : "border-neon-amber/25 bg-neon-amber/5"
                  )}>
                    <div className="flex items-center gap-1.5">
                      {within
                        ? <CheckCircle2 className="h-3.5 w-3.5 text-neon-green shrink-0" />
                        : <AlertTriangle className="h-3.5 w-3.5 text-neon-amber shrink-0" />}
                      <p className={cn(
                        "text-[10px] font-bold uppercase tracking-wider",
                        within ? "text-neon-green" : "text-neon-amber"
                      )}>
                        {within ? "Response time" : "Areas to improve"}
                      </p>
                    </div>
                    <p className="text-xs font-semibold text-slate-200">
                      Response time: {fmtDuration(responseMs)}
                    </p>
                    <p className={cn("text-[10px] leading-relaxed", within ? "text-neon-green" : "text-neon-amber")}>
                      {within
                        ? `Good pace - within the ${targetMin}-minute response target.`
                        : `Response time exceeded the ${targetMin}-minute target by ${overBy} - work on faster triage next shift.`}
                    </p>
                    <p className="text-[9px] text-slate-500">Coaching only - this does not affect your score.</p>
                  </div>
                );
              })()}

              {/* Decoy debrief - only after a PASS. Recognising false positives is
                  half of SOC work; these benign events looked suspicious this
                  session, and this is the context that clears each one. Withheld
                  on a failed report so it can't be used to deduce the real attack
                  by elimination before a resubmit. */}
              {passed && decoys.length > 0 && (
                <div className="rounded border border-cyber-500/25 bg-cyber-500/5 px-4 py-3 space-y-2">
                  <div className="flex items-center gap-1.5">
                    <Shield className="h-3.5 w-3.5 text-cyber-300 shrink-0" />
                    <p className="text-[10px] font-bold uppercase tracking-wider text-cyber-300">
                      False Positives You Saw - Why They Were Benign
                    </p>
                  </div>
                  <p className="text-[10px] text-slate-400 leading-relaxed">
                    Not every alarming log is an attack. These events looked suspicious but were
                    legitimate - clearing them correctly is as important as catching the real intrusion.
                  </p>
                  <div className="space-y-1.5 pt-0.5">
                    {decoys.map((d, i) => (
                      <div key={i} className="rounded border border-border/30 bg-bg px-2.5 py-2">
                        <div className="flex items-center gap-1.5 mb-1">
                          <span className="inline-flex items-center rounded border border-slate-500/30 bg-slate-500/10 px-1.5 py-0.5 text-[8px] font-semibold uppercase tracking-wider text-slate-300">
                            {d.source.replace(/_/g, " ")}
                          </span>
                          <span className="text-[10px] font-medium text-slate-200">{d.label}</span>
                        </div>
                        <p className="text-[10px] text-slate-400 leading-relaxed">{d.fp_explanation}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Action buttons */}
              <div className="space-y-2">
                {passed && credited && (
                  <div className="rounded border border-neon-green/30 bg-neon-green/5 px-4 py-2.5 flex items-center gap-2">
                    <Shield className="h-4 w-4 text-neon-green shrink-0" />
                    <p className="text-[11px] text-neon-green font-semibold">
                      Incident closed and credited to your shift. Catches count toward securing {companyName} automatically.
                    </p>
                  </div>
                )}
                {passed && !credited && (
                  <div className="rounded border border-border/50 bg-bg/40 px-4 py-2.5 flex items-center gap-2">
                    <Shield className="h-4 w-4 text-slate-400 shrink-0" />
                    <p className="text-[11px] text-slate-300">
                      This incident is already closed and credited, so this report adds nothing. Keep monitoring the feed.
                    </p>
                  </div>
                )}

                {passed && credited && onReconstructChain && (
                  <button
                    type="button"
                    onClick={onReconstructChain}
                    className="w-full rounded border border-neon-purple/40 bg-neon-purple/10 py-2 text-xs font-bold text-neon-purple hover:bg-neon-purple/20 transition"
                  >
                    Reconstruct the attack chain
                  </button>
                )}

                {!passed && (
                  <button
                    onClick={() => { setPhase("form"); setResult(null); }}
                    className="w-full rounded border border-neon-amber/40 bg-neon-amber/8 py-2 text-xs font-bold text-neon-amber hover:bg-neon-amber/15 transition"
                  >
                    Revise Report & Resubmit
                  </button>
                )}

                <button
                  onClick={onClose}
                  className="w-full rounded border border-cyber-500/40 bg-cyber-500/10 py-2.5 text-xs font-bold text-cyber-300 hover:bg-cyber-500/20 transition"
                >
                  {passed ? "Close & Continue Monitoring" : "Close - Keep Monitoring"}
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
