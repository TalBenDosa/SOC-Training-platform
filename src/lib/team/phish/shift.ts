/**
 * Reported messages inside a Team Training shift (Tal, 2026-12-06): a few user reports reach Tier-3 one at a
 * time, spread over the shift, each with a pop-up. The goal is variety in the Tier-3 role, not load: two
 * reports in a shift up to 40 minutes, three in a longer one, never two at once.
 *
 * Pure and deterministic from the session id, so the server deals the same reports on every request and the
 * answers never leave it. Each sample is rebuilt so its last moment (the report, or the last click or sign-in)
 * is the minute it reaches Tier-3: nothing in the message, the trace or the click log lies in the future.
 */
import { domainsInLookup, lookupPhish, phishLibrary, publicReport, senderDomains, type PhishSample, type PhishVerdict, type ResponseAction, type StepKey } from "./library";

export const PHISH_EVENT_CHECK = "phish.check";
export const PHISH_EVENT_DECISION = "phish.decision";

function hash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return h >>> 0;
}

/** How many reports a shift of this length gets. */
export function phishCount(shiftMin: number): number {
  return shiftMin > 40 ? 3 : 2;
}

/** When each report reaches Tier-3, in running (un-paused) shift milliseconds. */
export function phishDueMs(shiftMin: number, sessionId: string): number[] {
  const planned = Math.max(10, shiftMin) * 60_000;
  const marks = phishCount(shiftMin) === 3 ? [0.16, 0.45, 0.72] : [0.22, 0.6];
  const jitter = (i: number) => ((hash(`${sessionId}:due:${i}`) % 1000) / 1000 - 0.5) * 0.08;   // up to +-4% of the shift
  return marks.map((m, i) => Math.max(3 * 60_000, Math.round(planned * (m + jitter(i)))));
}

function lastMoment(s: PhishSample): number {
  const times = [Date.parse(s.reportedAt), ...s.investigation.clicks.flatMap(c => [Date.parse(c.at), c.signIn ? Date.parse(c.signIn.at) : NaN])].filter(Number.isFinite);
  return Math.max(...times);
}

/** The samples this shift deals, in arrival order: the first is always an attack, the mix stays unpredictable. */
export function phishPicks(sessionId: string, companyId: string, n: number): number[] {
  const lib = phishLibrary(companyId, new Date("2026-12-06T09:00:00Z"), sessionId);
  const mal = lib.map((s, i) => [s, i] as const).filter(([s]) => s.verdict === "malicious").map(([, i]) => i);
  const fine = lib.map((s, i) => [s, i] as const).filter(([s]) => s.verdict !== "malicious").map(([, i]) => i);
  const order = (xs: number[], tag: string) => [...xs].sort((a, b) => hash(`${sessionId}:${tag}:${a}`) - hash(`${sessionId}:${tag}:${b}`));
  const m = order(mal, "m"), f = order(fine, "f");
  const out = [m[0]];
  // The second report is a look-alike about half the time; a third is the other kind.
  const secondFine = hash(`${sessionId}:kind`) % 2 === 0;
  if (n >= 2) out.push(secondFine ? f[0] : m[1]);
  if (n >= 3) out.push(secondFine ? m[1] : f[0]);
  return out;
}

export interface DealtReport { sample: PhishSample; dueMs: number }

/**
 * The reports of a shift. `startedAt` is the shift's start; a report's clock time is the start plus its due
 * time (pauses are ignored for the message's own dates, which only need to sit before the report).
 */
export function phishDeal(sessionId: string, companyId: string, startedAt: string, shiftMin: number): DealtReport[] {
  const start = Date.parse(startedAt);
  const dues = phishDueMs(shiftMin, sessionId);
  const picks = phishPicks(sessionId, companyId, dues.length);
  const probeBase = new Date("2026-12-06T09:00:00Z");
  const probe = phishLibrary(companyId, probeBase, sessionId);
  return picks.map((k, i) => {
    const offset = probeBase.getTime() - lastMoment(probe[k]);
    const sample = phishLibrary(companyId, new Date(start + dues[i] + offset), sessionId)[k];
    return { sample, dueMs: dues[i] };
  });
}

export const VERDICTS: readonly PhishVerdict[] = ["malicious", "spam", "legitimate", "simulation"];
export const ACTIONS: readonly ResponseAction[] = ["purge", "block_sender", "block_url", "reset_users", "check_hosts", "notify_user"];

/** A step key the analyst may run on this sample (anything else is refused). */
export function validStep(s: PhishSample, step: string, knownDomains: string[]): step is StepKey {
  if (step === "headers" || step === "trace" || step === "clicks") return true;
  if (step.startsWith("link:")) return s.message.links.some(l => l.id === step.slice(5));
  if (step.startsWith("sbx:")) return s.message.links.some(l => l.id === step.slice(4));
  if (step.startsWith("att:")) return s.message.attachments.some(a => a.name === step.slice(4));
  if (step.startsWith("domain:")) return knownDomains.includes(step.slice(7));
  return false;
}

/**
 * Domains the analyst can look up now: the sender fields (From, Reply-To, Return-Path, DKIM d=), plus every
 * domain a check already run has named (a decoded link, a sandbox redirect or form target, a proxy row or the
 * sign-in address). A domain only appears once the analyst has found it.
 */
export function knownDomains(s: PhishSample, steps: StepKey[]): string[] {
  const found = steps.filter(st => st.startsWith("link:") || st.startsWith("sbx:") || st.startsWith("att:") || st === "clicks").flatMap(st => domainsInLookup(lookupPhish(s, st)));
  return [...new Set([...senderDomains(publicReport(s)), ...found])];
}
