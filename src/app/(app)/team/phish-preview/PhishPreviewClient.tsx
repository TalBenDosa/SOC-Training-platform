"use client";
import { lookupPhish, publicReport, type PhishSample } from "@/lib/team/phish/library";
import { PhishReportWindow } from "../[id]/_components/PhishReportWindow";

/** Preview only: the lookups run in the browser against the full samples (the answer key is shown here anyway). */
export function PhishPreviewClient({ samples }: { samples: PhishSample[] }) {
  return (
    <PhishReportWindow
      reports={samples.map(publicReport)}
      answers={samples}
      lookup={(id, step) => { const s = samples.find(x => x.id === id); return s ? lookupPhish(s, step) : null; }}
    />
  );
}
