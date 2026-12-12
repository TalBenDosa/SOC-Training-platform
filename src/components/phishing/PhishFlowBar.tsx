"use client";
/**
 * The flow bar (ONBOARDING-SPEC A2 to A5): the four steps, the learner's own status (marks, verdict,
 * actions) and the one primary button, Decide. On xl it sits under the top bar and stays pinned; below
 * xl it is a strip fixed to the bottom of the screen. Step states follow only what the learner did,
 * never what the case holds: no counter of findings, no "ready" state, neutral colours.
 */
import { useEffect, useRef, useState } from "react";
import { ArrowRight, Check, ChevronUp, Loader2, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { FLOW_STEPS } from "@/lib/phishing/tour";
import { HowItWorksMenu } from "./HowItWorksMenu";
import { SHEET_ID } from "./PhishDecisionSheet";

export type StepState = "current" | "done" | "upcoming";
export interface MarkItem { spot: string; label: string; tags: string[] }

export interface FlowBarProps {
  states: StepState[];
  nMarks: number;
  marks: MarkItem[];
  /** "message", "text message" or "page". */
  thing: string;
  verdict: string | null;
  nActions: number;
  sheetOpen: boolean;
  busy: boolean;
  score: number | null;
  onStep: (n: 1 | 2 | 3 | 4) => void;
  onDecide: () => void;
  onTour: () => void;
  onDemo: () => void; onWelcome?: () => void;
  practice: boolean;
  pulse: boolean;
}

function decideLabel(p: FlowBarProps): string {
  if (p.score !== null) return "Debrief";
  if (p.sheetOpen) return "Hide panel";
  return p.verdict ? "Review and close" : "Decide";
}

/** The marks count, announced politely at most once a second. */
function useThrottledCount(n: number): number {
  const [shown, setShown] = useState(n);
  const last = useRef(0);
  useEffect(() => {
    const wait = Math.max(0, 1000 - (Date.now() - last.current));
    const t = setTimeout(() => { last.current = Date.now(); setShown(n); }, wait);
    return () => clearTimeout(t);
  }, [n]);
  return shown;
}

function DecideButton(p: FlowBarProps & { full?: boolean }) {
  const ghost = p.sheetOpen && p.score === null;
  return (
    <button type="button" data-tour="decide" onClick={p.onDecide} disabled={p.busy}
      aria-controls={p.score === null ? SHEET_ID : undefined} aria-expanded={p.score === null ? p.sheetOpen : undefined}
      className={cn("inline-flex shrink-0 items-center justify-center gap-1.5 rounded-lg px-3.5 py-2 text-[13px] font-semibold transition-colors disabled:opacity-60",
        ghost ? "border border-border text-slate-200 hover:bg-white/5" : "bg-cyber-500 text-on-accent hover:bg-cyber-400", p.full && "py-2.5")}>
      {p.busy ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : null}
      {decideLabel(p)}
      {!ghost && !p.busy && <ArrowRight className="h-4 w-4" aria-hidden />}
    </button>
  );
}

function MarksPopover({ marks, thing, onClose }: { marks: MarkItem[]; thing: string; onClose: () => void }) {
  return (
    <div role="dialog" aria-label="Your marks" className="absolute left-0 top-full z-50 mt-2 w-[320px] rounded-xl border border-border-strong bg-bg-elevated p-3 shadow-2xl">
      <div className="mb-2 flex items-center justify-between">
        <span className="text-[10.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">Your marks</span>
        <button type="button" aria-label="Close" onClick={onClose} className="rounded p-1 text-slate-500 hover:bg-white/5 hover:text-white"><X className="h-3.5 w-3.5" /></button>
      </div>
      {marks.length === 0 ? <p className="text-[12px] text-slate-400">Nothing marked yet. Click any part of the {thing} to mark it.</p> : (
        <ul className="max-h-[280px] space-y-1.5 overflow-y-auto">
          {marks.map(m => (
            <li key={m.spot} className="rounded-md border border-border bg-bg/60 px-2 py-1.5">
              <div className="truncate text-[12px] text-slate-200" title={m.label}>{m.label}</div>
              <div className="text-[11px] text-slate-400">{m.tags.join(" · ")}</div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function PhishFlowBar(p: FlowBarProps) {
  const [marksOpen, setMarksOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const marksRef = useRef<HTMLDivElement>(null);
  const announced = useThrottledCount(p.nMarks);
  useEffect(() => {
    if (!marksOpen) return;
    const away = (e: MouseEvent) => { if (marksRef.current && !marksRef.current.contains(e.target as Node)) setMarksOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setMarksOpen(false); };
    window.addEventListener("mousedown", away); window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("mousedown", away); window.removeEventListener("keydown", esc); };
  }, [marksOpen]);
  const cur = Math.max(1, p.states.lastIndexOf("current") + 1 || p.states.filter(s => s === "done").length);
  const verdictText = p.verdict ?? "not chosen";

  return (
    <>
      {/* xl: pinned under the top bar */}
      <nav aria-label="Investigation progress" data-flowbar
        className="sticky top-[64px] z-30 hidden h-[52px] items-center gap-3 rounded-xl border border-border bg-bg-panel/95 px-3 backdrop-blur xl:flex">
        <ol className="flex min-w-0 items-center gap-1">
          {FLOW_STEPS.map((s, i) => {
            const st = p.states[i];
            return (
              <li key={s.n} className="flex items-center">
                {i > 0 && <span aria-hidden className="mx-1 h-px w-4 bg-border" />}
                <button type="button" onClick={() => p.onStep(s.n)} aria-current={st === "current" ? "step" : undefined}
                  className={cn("inline-flex items-center gap-2 rounded-lg px-2 py-1.5 text-[12.5px] font-medium transition-colors hover:bg-white/5",
                    st === "current" ? "text-white" : st === "done" ? "text-slate-300" : "text-slate-500")}>
                  <span aria-hidden className={cn("flex h-5 w-5 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold",
                    st === "current" ? "bg-cyber-500/15 text-cyber-200 ring-1 ring-cyber-400" : st === "done" ? "bg-white/10 text-slate-200" : "border border-border text-slate-500")}>
                    {st === "done" ? <Check className="h-3 w-3" /> : s.n}
                  </span>
                  <span className="whitespace-nowrap"><span className="2xl:hidden">{s.short}</span><span className="hidden 2xl:inline">{s.name}</span></span>
                  {st === "done" && <span className="sr-only">(done)</span>}
                </button>
              </li>
            );
          })}
        </ol>
        <span aria-hidden className="h-6 w-px shrink-0 bg-border" />
        <div data-tour="stepbar" className="flex min-w-0 items-center gap-2 text-[12px] tabular-nums text-slate-300">
          <div ref={marksRef} className="relative">
            <button type="button" aria-haspopup="dialog" aria-expanded={marksOpen} onClick={() => setMarksOpen(o => !o)}
              className="whitespace-nowrap rounded-md border border-border px-2 py-1 hover:bg-white/5">Marks {p.nMarks}</button>
            {marksOpen && <MarksPopover marks={p.marks} thing={p.thing} onClose={() => setMarksOpen(false)} />}
          </div>
          <span className="whitespace-nowrap text-slate-200">Verdict: {verdictText}</span>
          <span className="whitespace-nowrap">Actions {p.nActions}</span>
          {p.score !== null && <span className="whitespace-nowrap rounded-md border border-border px-2 py-1 text-slate-100">Score {p.score}</span>}
          <span className="sr-only" aria-live="polite">Marks {announced}</span>
        </div>
        <div className="ml-auto flex items-center gap-2">
          <HowItWorksMenu onTour={p.onTour} onDemo={p.onDemo} onWelcome={p.onWelcome} onPractice={p.practice} pulse={p.pulse} />
          <DecideButton {...p} />
        </div>
      </nav>

      {/* below xl: a strip fixed to the bottom */}
      <nav aria-label="Investigation progress" data-flowbar-mobile
        className="fixed inset-x-0 bottom-0 z-30 border-t border-border bg-bg-panel/95 pb-[env(safe-area-inset-bottom)] backdrop-blur xl:hidden">
        {moreOpen && (
          <div className="space-y-3 border-b border-border px-4 py-3">
            <ol className="grid grid-cols-2 gap-1.5">
              {FLOW_STEPS.map((s, i) => (
                <li key={s.n}>
                  <button type="button" onClick={() => { setMoreOpen(false); p.onStep(s.n); }} aria-current={p.states[i] === "current" ? "step" : undefined}
                    className={cn("flex min-h-[44px] w-full items-center gap-2 rounded-lg border px-2.5 text-left text-[12.5px]",
                      p.states[i] === "current" ? "border-cyber-400/60 text-white" : p.states[i] === "done" ? "border-border text-slate-300" : "border-border text-slate-500")}>
                    <span aria-hidden className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-white/5 text-[11px] font-semibold">{p.states[i] === "done" ? <Check className="h-3 w-3" /> : s.n}</span>
                    {s.name}
                  </button>
                </li>
              ))}
            </ol>
            <div data-tour="stepbar" className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] tabular-nums text-slate-300">
              <span>Marks {p.nMarks}</span><span className="text-slate-200">Verdict: {verdictText}</span><span>Actions {p.nActions}</span>
              {p.score !== null && <span className="text-slate-100">Score {p.score}</span>}
            </div>
            <HowItWorksMenu onTour={p.onTour} onDemo={p.onDemo} onWelcome={p.onWelcome} onPractice={p.practice} pulse={p.pulse} compact />
          </div>
        )}
        <div className="flex h-14 items-center gap-3 px-4">
          <button type="button" aria-expanded={moreOpen} onClick={() => setMoreOpen(o => !o)}
            className="flex min-h-[44px] min-w-0 flex-1 items-center gap-2 text-left text-[12.5px] tabular-nums text-slate-200">
            <ChevronUp className={cn("h-4 w-4 shrink-0 text-slate-400 transition-transform", !moreOpen && "rotate-180")} aria-hidden />
            <span className="truncate">Step {cur} of 4 · {p.nMarks === 1 ? "1 mark" : `${p.nMarks} marks`}</span>
          </button>
          <DecideButton {...p} />
        </div>
      </nav>
    </>
  );
}
