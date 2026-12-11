/**
 * Learner progress for /phishing, kept on the device for the list page (start here, continue,
 * level complete, first score). XP is not read from here: the grade route credits it on the
 * server from the first attempt (W2-6).
 */
const KEY = "hts:phishing:v1";
/** `first` = the first attempt's score (W1-8): the card shows it, since later attempts come after the debrief. */
export interface PhishProgress { first?: number; best: number; attempts: number; last: number }

export function readPhishProgress(): Record<string, PhishProgress> {
  if (typeof window === "undefined") return {};
  try {
    const v: unknown = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    return v && typeof v === "object" ? (v as Record<string, PhishProgress>) : {};
  } catch { return {}; }
}
/** The score the card shows: the first attempt's (entries written before `first` existed show their best). */
export const firstScore = (p: PhishProgress): number => p.first ?? p.best;

export function recordPhishAttempt(id: string, score: number): void {
  try {
    const all = readPhishProgress();
    const prev = all[id];
    all[id] = { first: prev ? prev.first ?? prev.best : score, best: Math.max(prev?.best ?? 0, score), attempts: (prev?.attempts ?? 0) + 1, last: score };
    localStorage.setItem(KEY, JSON.stringify(all));
  } catch { /* storage full or blocked: progress is a convenience */ }
}
