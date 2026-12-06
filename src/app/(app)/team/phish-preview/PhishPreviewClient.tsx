"use client";
import { gradePhishDecision, lookupPhish, publicReport, type PhishSample } from "@/lib/team/phish/library";
import { PhishReportWindow } from "../[id]/_components/PhishReportWindow";

/** Preview only: the checks and the grade run in the browser against the full samples (the answer key is shown here anyway). */
export function PhishPreviewClient({ samples }: { samples: PhishSample[] }) {
  const find = (id: string) => samples.find(x => x.id === id);
  return (
    <PhishReportWindow
      reports={samples.map(publicReport)}
      answers={samples}
      lookup={(id, step) => { const s = find(id); return s ? lookupPhish(s, step) : null; }}
      onDecide={async (id, d, steps) => {
        const s = find(id); if (!s) return null;
        const g = gradePhishDecision(s, d.verdict, d.actions, steps);
        return { score: g.score, verdict_right: g.verdictRight, expected_verdict: s.verdict, missing: g.missing, extra: g.extra, skipped: g.skipped };
      }}
    />
  );
}
