/** Learner progress for /phishing, kept on the device (no account data, no server write). */
const KEY = "hts:phishing:v1";
export interface PhishProgress { best: number; attempts: number; last: number }

export function readPhishProgress(): Record<string, PhishProgress> {
  if (typeof window === "undefined") return {};
  try { return JSON.parse(localStorage.getItem(KEY) ?? "{}") ?? {}; } catch { return {}; }
}
export function recordPhishAttempt(id: string, score: number): void {
  try {
    const all = readPhishProgress();
    const prev = all[id];
    all[id] = { best: Math.max(prev?.best ?? 0, score), attempts: (prev?.attempts ?? 0) + 1, last: score };
    localStorage.setItem(KEY, JSON.stringify(all));
  } catch { /* storage full or blocked: progress is a convenience */ }
}
