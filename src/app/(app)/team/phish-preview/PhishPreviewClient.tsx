"use client";
import { publicReport, type PhishSample } from "@/lib/team/phish/public";
import { PhishReportWindow } from "../[id]/_components/PhishReportWindow";
import { previewDecide, previewLookup } from "./actions";

/**
 * Preview only: checks and grading run in server actions (actions.ts), so the library stays out of the client
 * bundle. The answer key comes in as props (this page shows it anyway, and is never served in production).
 */
export function PhishPreviewClient({ samples, company, seed }: { samples: PhishSample[]; company: string; seed: string }) {
  return (
    <PhishReportWindow
      reports={samples.map(publicReport)}
      answers={samples}
      lookup={(id, step) => previewLookup(company, seed, id, step)}
      onDecide={(id, d, steps) => previewDecide(company, seed, id, d, steps)}
    />
  );
}
