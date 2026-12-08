"use server";
/**
 * Server side of the dev-only preview: checks and grading run here, against the full samples, so the preview's
 * client bundle never carries the library (and its answers). Refused in production, like the page itself.
 */
import { gradePhishDecision, lookupPhish, phishLibrary, type Lookup, type PhishDecisionInput, type PhishDecisionResult, type StepKey } from "@/lib/team/phish/library";

const sample = (company: string, seed: string, id: string) => {
  if (process.env.VERCEL_ENV === "production") throw new Error("Not available.");
  return phishLibrary(company, undefined, seed).find(x => x.id === id) ?? null;
};

export async function previewLookup(company: string, seed: string, id: string, step: StepKey): Promise<Lookup | null> {
  const s = sample(company, seed, id);
  return s ? lookupPhish(s, step) : null;
}

export async function previewDecide(company: string, seed: string, id: string, d: PhishDecisionInput, steps: StepKey[]): Promise<PhishDecisionResult | null> {
  const s = sample(company, seed, id);
  if (!s) return null;
  const g = gradePhishDecision(s, d, steps);
  return {
    score: g.score, verdict_right: g.verdictRight, expected_verdict: s.verdict, missing: g.missing, extra: g.extra, skipped: g.skipped,
    evidence_status: g.status, evidence_valid: g.valid, evidence_key: s.answer.evidence.refs, evidence_need: s.answer.evidence.need,
    worksheet_rows: g.rows, summary: s.answer.summary, signs: s.answer.signs,
  };
}
