"use client";
/**
 * HintPanel - tiered, in-flow "nudges" for a stuck analyst.
 *
 * Design principle (sacred): NO hints in the raw logs and NO premature answer.
 * These nudges are META methodology guidance shown in a SEPARATE, opt-in panel.
 * They are never injected into any event `raw`, and they never name the exact
 * IOC, the verdict, or the precise MITRE technique id.
 *
 * The student opens the panel by choice ("Need a nudge?") and reveals hints one
 * tier at a time:
 *   Tier 1 - pure methodology, story-agnostic (how to hunt in any feed).
 *   Tier 2 - narrows by the active story's MITRE TACTIC only (not the technique,
 *            not the IOC).
 *   Tier 3 - points at the CATEGORY of source/host to examine (not the exact
 *            host, IP, user, or verdict).
 *
 * No penalty: consistent with the dashboard's no-fail philosophy, requesting a
 * nudge never docks XP. Hint usage is tracked locally only (for the student's
 * own awareness) - no DB, no migration.
 *
 * Reset: the parent passes `resetKey` (the active incident / story id). When it
 * changes - a new attack arms, or a new shift starts - the panel closes and the
 * revealed tiers reset to zero.
 */
import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
import { Lightbulb, ChevronRight, X } from "lucide-react";
import { tacticById } from "@/lib/mitre/attack";
import { CATEGORY_HINT, TACTIC_HINT, type SourceCategory } from "./hintTiers";

/** The open incident's Tier 2 / Tier 3 inputs, asked of the server when the learner reveals Tier 2 (Stage B2). */
export type HintLoader = () => Promise<{ tactic: string | null; category: SourceCategory | null }>;

interface Props {
  /** Asks the server for the open incident's tactic and source category; absent → generic tiers. */
  loadHint?: HintLoader | null;
  /** Changes when a new attack arms / new session starts → resets hint state. */
  resetKey: string | null;
}

export function HintPanel({ loadHint, resetKey }: Props) {
  const [open, setOpen] = useState(false);
  // How many tiers have been revealed (0 = none yet). Max 3.
  const [revealed, setRevealed] = useState(0);
  const [hint, setHint] = useState<{ tactic: string | null; category: SourceCategory | null } | null>(null);

  // Reset when a new attack arms / new session starts.
  useEffect(() => {
    setOpen(false);
    setRevealed(0);
    setHint(null);
  }, [resetKey]);

  // Tier 2 and 3 are read from the server when the learner asks for them, never before.
  useEffect(() => {
    if (revealed < 2 || hint || !loadHint) return;
    let alive = true;
    loadHint().then(h => { if (alive) setHint(h); }).catch(() => { if (alive) setHint({ tactic: null, category: null }); });
    return () => { alive = false; };
  }, [revealed, hint, loadHint]);

  const tactic = hint?.tactic ? tacticById(hint.tactic) : null;
  const category = hint?.category ?? null;

  // Build the tier list. Tier 2/3 fall back to generic guidance if the story
  // metadata can't supply a specific tactic/category - never a dead button.
  const tiers: { label: string; body: string }[] = [
    {
      label: "Tier 1 · Methodology",
      body: "Scan for the one event whose severity, parent process, timing, or geo looks out of place versus the routine noise. Then pivot: pick the host, user, or IP that appears in more than one alert and follow that thread across sources.",
    },
    {
      label: "Tier 2 · Attack stage",
      body: tactic
        ? `${TACTIC_HINT[tactic.id] ?? `This centers on ${tactic.name}.`} (MITRE tactic: ${tactic.name}.)`
        : "Ask which stage of an intrusion the standout event belongs to - initial access, execution, credential access, or exfiltration - and hunt for the events on either side of it.",
    },
    {
      label: "Tier 3 · Where to look",
      body: category
        ? CATEGORY_HINT[category]
        : "Narrow to the single log source carrying the most severe event, and read every entry from that source around the same timeframe.",
    },
  ];

  return (
    <div className="rounded-lg border border-neon-amber/25 bg-neon-amber/[0.04] px-4 py-2.5">
      <div className="flex flex-wrap items-center gap-3">
        <span className="text-[9px] font-bold uppercase tracking-[0.2em] text-slate-400">
          Stuck?
        </span>
        <span className="text-[11px] text-slate-400">
          Optional nudges - they point you at where to look, never at the verdict, and asking costs nothing.
        </span>
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          className={cn(
            "ml-auto flex items-center gap-1.5 rounded px-2 py-1 text-[11px] font-semibold transition",
            open ? "text-neon-amber hover:bg-neon-amber/10" : "text-neon-amber/90 hover:bg-neon-amber/10"
          )}
        >
          <Lightbulb className="h-3.5 w-3.5 shrink-0" />
          {open ? "Hide nudges" : "Need a nudge?"}
          {revealed > 0 && (
            <span className="rounded-full bg-neon-amber/15 px-1.5 py-0.5 font-mono text-[9px] text-neon-amber">
              {revealed}/3
            </span>
          )}
        </button>
      </div>

      {open && (
        <div className="mt-2 space-y-2" aria-live="polite">
          {tiers.slice(0, revealed).map((tier, i) => (
            <div key={i} className="rounded border border-border/50 bg-[#0b0a06] px-3 py-2">
              <div className="mb-1 flex items-center gap-2">
                <span className="flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-neon-amber/15 font-mono text-[9px] font-bold text-neon-amber">
                  {i + 1}
                </span>
                <span className="text-[9px] font-bold uppercase tracking-wider text-neon-amber/80">
                  {tier.label}
                </span>
              </div>
              <p className="text-[11px] leading-relaxed text-slate-300">{tier.body}</p>
            </div>
          ))}

          {revealed < tiers.length ? (
            <button
              onClick={() => setRevealed((n) => Math.min(n + 1, tiers.length))}
              className="flex items-center gap-1.5 rounded border border-neon-amber/40 bg-neon-amber/10 px-2.5 py-1 text-[11px] font-semibold text-neon-amber transition hover:bg-neon-amber/20"
            >
              <ChevronRight className="h-3.5 w-3.5" />
              {revealed === 0 ? "Show first hint" : "Show next hint"}
              <span className="font-mono text-[9px] opacity-70">({revealed + 1}/{tiers.length})</span>
            </button>
          ) : (
            <div className="flex items-center gap-2">
              <span className="text-[10px] text-slate-500">
                All nudges shown - the rest is your call. State it in the Incident Report.
              </span>
              <button
                onClick={() => { setRevealed(0); setOpen(false); }}
                className="flex items-center gap-1 rounded border border-border/60 px-2 py-0.5 text-[10px] text-slate-400 transition hover:text-slate-300"
              >
                <X className="h-3 w-3" /> Reset
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
