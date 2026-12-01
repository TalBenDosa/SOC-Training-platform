"use client";
/**
 * CODE-301: the analyst's EDR calls, reviewed after a credited incident report and at the end of the training.
 * A real EDR never says whether a call was right; the review is the shift lead going over them afterwards.
 */
import { CheckCircle2, XCircle } from "lucide-react";
import type { EdrReviewItem } from "@/lib/edr/edrReview";

export function EdrReviewList({ items, title = "Your EDR calls, reviewed" }: { items: EdrReviewItem[]; title?: string }) {
  if (!items.length) return null;
  return (
    <section aria-label={title} className="rounded-lg border border-border bg-bg-elevated/60 p-3">
      <h3 className="text-xs font-bold uppercase tracking-wider text-slate-400">{title}</h3>
      <ul className="mt-2 space-y-2">
        {items.map((it, i) => (
          <li key={`${it.host}-${i}`} className="text-xs text-slate-200">
            <p className="flex items-center gap-1.5 font-semibold">
              {it.correct ? <CheckCircle2 className="h-3.5 w-3.5 text-neon-green" aria-hidden="true" /> : <XCircle className="h-3.5 w-3.5 text-severity-high" aria-hidden="true" />}
              <bdi className="font-mono">{it.host}</bdi>: {it.call}. <span className={it.correct ? "text-neon-green" : "text-severity-high"}>{it.correct ? "Right call." : "Not the right call."}</span>
            </p>
            <p className="mt-0.5 text-slate-400">
              {it.payload ? <>The payload was <bdi className="font-mono">{it.payload.name}</bdi> (pid {it.payload.pid}). </> : null}
              {it.explanation}
            </p>
          </li>
        ))}
      </ul>
    </section>
  );
}
