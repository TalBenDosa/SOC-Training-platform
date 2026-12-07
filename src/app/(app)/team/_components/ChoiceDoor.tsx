"use client";
/**
 * A large choice card for the Team Training start screen (Tal, 2026-12-07: an admin chooses between a new
 * exercise and the exercise reports instead of landing on the form). Same look as the front-door cards
 * (components/public/Gateway.tsx Door): icon tile, mono label, big title, one line, a call to action.
 */
import { ArrowRight, type LucideIcon } from "lucide-react";

const ACCENT = {
  cyan: { ring: "hover:border-cyan-400/70 focus-visible:border-cyan-400", glow: "bg-[radial-gradient(ellipse_at_top,rgba(34,211,238,0.22),transparent_70%)]", icon: "text-cyan-300 bg-cyan-400/10 ring-cyan-400/30", cta: "text-cyan-300" },
  violet: { ring: "hover:border-violet-400/70 focus-visible:border-violet-400", glow: "bg-[radial-gradient(ellipse_at_top,rgba(167,139,250,0.24),transparent_70%)]", icon: "text-violet-300 bg-violet-400/10 ring-violet-400/30", cta: "text-violet-300" },
} as const;

export function ChoiceDoor({ icon: Icon, label, title, text, cta, accent, onClick }: {
  icon: LucideIcon; label: string; title: string; text: string; cta: string; accent: keyof typeof ACCENT; onClick: () => void;
}) {
  const a = ACCENT[accent];
  return (
    <button type="button" onClick={onClick}
      className={`group relative flex flex-col overflow-hidden rounded-2xl border border-white/10 bg-bg-elevated/70 p-7 text-left backdrop-blur transition duration-300 hover:-translate-y-1 focus-visible:outline-none sm:p-8 ${a.ring}`}>
      <span aria-hidden className={`pointer-events-none absolute inset-0 opacity-0 transition duration-300 group-hover:opacity-100 ${a.glow}`} />
      <span className="relative flex items-center gap-4">
        <span className={`flex h-14 w-14 items-center justify-center rounded-2xl ring-1 ${a.icon}`}><Icon className="h-7 w-7" aria-hidden /></span>
        <span className="font-mono text-xs font-bold uppercase tracking-[0.25em] text-slate-400">{label}</span>
      </span>
      <span className="relative mt-6 text-3xl font-black tracking-tight text-white sm:text-4xl">{title}</span>
      <span className="relative mt-3 text-base leading-relaxed text-slate-300">{text}</span>
      <span className={`relative mt-7 inline-flex items-center gap-2 text-base font-bold ${a.cta}`}>
        {cta} <ArrowRight className="h-5 w-5 transition group-hover:translate-x-1" aria-hidden />
      </span>
    </button>
  );
}
