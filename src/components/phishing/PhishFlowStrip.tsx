"use client";
/**
 * "How an investigation works" (ONBOARDING-SPEC E): the same four steps as the flow bar on a case
 * page, so the learner recognises them there. Expanded for a new learner, one line for a returning one.
 */
import { useState } from "react";
import { BookOpenText, ChevronDown, MousePointerClick, Search, Gavel } from "lucide-react";
import { cn } from "@/lib/utils";
import { FLOW_STEPS } from "@/lib/phishing/tour";

const ICONS = [BookOpenText, MousePointerClick, Search, Gavel] as const;

export function PhishFlowStrip({ collapsed: startCollapsed }: { collapsed: boolean }) {
  const [open, setOpen] = useState(false);
  const collapsed = startCollapsed && !open;
  if (collapsed) {
    return (
      <button type="button" aria-expanded={false} onClick={() => setOpen(true)}
        className="inline-flex items-center gap-2 text-[12.5px] text-slate-400 hover:text-white">
        <span><span className="font-semibold text-slate-300">How an investigation works:</span> {FLOW_STEPS.map(s => s.short).join(", ")}</span>
        <ChevronDown className="h-3.5 w-3.5" aria-hidden />
      </button>
    );
  }
  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <h2 id="phish-flow-strip" className="text-[11.5px] font-semibold uppercase tracking-[0.14em] text-slate-400">How an investigation works</h2>
        {startCollapsed && (
          <button type="button" aria-expanded onClick={() => setOpen(false)} className="inline-flex items-center gap-1 text-[12px] text-slate-400 hover:text-white">
            Hide<ChevronDown className="h-3.5 w-3.5 rotate-180" aria-hidden />
          </button>
        )}
      </div>
      <ol aria-labelledby="phish-flow-strip" className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {FLOW_STEPS.map((s, i) => {
          const Icon = ICONS[i];
          return (
            <li key={s.n} className={cn("relative rounded-xl border border-border bg-bg/50 px-3 py-3")}>
              <div className="flex items-center gap-2">
                <span aria-hidden className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyber-500/15 text-[11px] font-semibold text-cyber-200 ring-1 ring-cyber-400/60">{s.n}</span>
                <Icon className="h-4 w-4 text-cyber-300" aria-hidden />
                <span className="text-[13px] font-semibold text-white">{s.name}</span>
              </div>
              <p className="mt-1 text-[12px] leading-relaxed text-slate-400">{s.line}</p>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
