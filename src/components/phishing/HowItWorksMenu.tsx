"use client";
/**
 * "How it works" (ONBOARDING-SPEC C3): a small menu, available at every level, that replays the tour,
 * plays the welcome film or the demo, or opens the practice case. Replaying never changes the device's "seen" flag.
 */
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { CircleHelp, Clapperboard, Compass, GraduationCap, PlayCircle } from "lucide-react";
import { cn } from "@/lib/utils";
import { PHISH_TUTORIAL_ID } from "@/lib/phishing/tutorial";

export function HowItWorksMenu({ onTour, onDemo, onWelcome, onPractice = true, pulse, compact, className }: {
  onTour?: () => void; onDemo: () => void; onWelcome?: () => void; onPractice?: boolean; pulse?: boolean; compact?: boolean; className?: string;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const btn = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    root.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const away = (e: MouseEvent) => { if (root.current && !root.current.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { setOpen(false); btn.current?.focus(); return; }
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      const items = [...(root.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
      const i = items.indexOf(document.activeElement as HTMLElement);
      e.preventDefault();
      items[(i + (e.key === "ArrowDown" ? 1 : items.length - 1)) % items.length]?.focus();
    };
    window.addEventListener("mousedown", away); window.addEventListener("keydown", key);
    return () => { window.removeEventListener("mousedown", away); window.removeEventListener("keydown", key); };
  }, [open]);
  const item = "flex w-full items-center gap-2 rounded-md px-2.5 py-2 text-left text-[12.5px] text-slate-200 hover:bg-white/5 focus:bg-white/5 outline-none";
  const pick = (f: () => void) => () => { setOpen(false); f(); };
  return (
    <div ref={root} className={cn("relative", className)}>
      <button ref={btn} type="button" data-how-it-works aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(o => !o)}
        className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border border-border px-2.5 py-1.5 text-[12.5px] font-medium text-slate-200 hover:bg-white/5",
          pulse && "phish-coach-pulse", compact && "w-full justify-center py-2.5")}>
        <CircleHelp className="h-4 w-4" aria-hidden />How it works
      </button>
      {open && (
        <div role="menu" aria-label="How it works" className={cn("absolute z-50 mt-1.5 w-[230px] rounded-xl border border-border-strong bg-bg-elevated p-1.5 shadow-2xl", compact ? "bottom-full left-0 mb-1.5" : "right-0")}>
          {onTour && <button type="button" role="menuitem" className={item} onClick={pick(onTour)}><Compass className="h-4 w-4 text-cyber-300" aria-hidden />Take the tour</button>}
          {onWelcome && <button type="button" role="menuitem" className={item} onClick={pick(onWelcome)}><Clapperboard className="h-4 w-4 text-cyber-300" aria-hidden />Watch the welcome film</button>}
          <button type="button" role="menuitem" className={item} onClick={pick(onDemo)}><PlayCircle className="h-4 w-4 text-cyber-300" aria-hidden />Watch the demo</button>
          {onPractice && <Link role="menuitem" href={`/phishing/${PHISH_TUTORIAL_ID}?tour=1`} className={item} onClick={() => setOpen(false)}><GraduationCap className="h-4 w-4 text-cyber-300" aria-hidden />Try the practice case</Link>}
        </div>
      )}
    </div>
  );
}
