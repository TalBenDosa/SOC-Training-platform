/**
 * The response targets the exercise admin expects from the team (Tal, 2026-12-03), set in the
 * Session Builder and measured per attack in the detailed report (MTTD / MTTR against them).
 *  - detectMin: from an attack's first log to the team's first action on it.
 *  - respondMin: from an attack's first log to the first response (containment, a report, a resolved escalation).
 *
 * The targets follow the shift length (Tal, 2026-12-06: "a 20 minute exercise with a 20 minute response
 * SLA is a contradiction"). Every attack starts within the first half of the shift, so the last one has
 * half the shift left: the response target is at most half the shift, and detection comes before response.
 */
export interface SlaTargets { detectMin: number; respondMin: number }

export const DETECT_CHOICES = [3, 5, 10, 15] as const;
export const RESPOND_CHOICES = [5, 10, 15, 20, 30] as const;
/** Sessions created before the targets were stored keep the target their report was read against. */
export const DEFAULT_SLA: SlaTargets = { detectMin: 10, respondMin: 20 };

/** The targets an admin may pick for a shift of `shiftMin` minutes. */
export function slaChoicesFor(shiftMin: number): { detect: number[]; respond: number[] } {
  const respond = RESPOND_CHOICES.filter(m => m <= shiftMin / 2);
  const detect = DETECT_CHOICES.filter(m => m <= shiftMin / 4);
  return { detect: detect.length ? detect : [DETECT_CHOICES[0]], respond: respond.length ? respond : [RESPOND_CHOICES[0]] };
}

/** The suggested targets for a shift: 20 min -> 5 / 10, 30 -> 5 / 15, 45 -> 10 / 20, 60 -> 15 / 30. */
export function defaultSlaFor(shiftMin: number): SlaTargets {
  const { detect, respond } = slaChoicesFor(shiftMin);
  const respondMin = respond[respond.length - 1];
  const detectMin = [...detect].reverse().find(d => d <= respondMin / 2) ?? detect[0];
  return { detectMin, respondMin };
}

/** True when the pair fits the shift: both on the lists for its length and detection before response. */
export function slaFitsShift(s: SlaTargets, shiftMin: number): boolean {
  const { detect, respond } = slaChoicesFor(shiftMin);
  return detect.includes(s.detectMin) && respond.includes(s.respondMin) && s.detectMin < s.respondMin;
}

const pick = (v: unknown, choices: readonly number[]) => { const n = Number(v); return choices.includes(n) ? n : null; };

/**
 * A clean SLA from client input, or null when it is not valid. With `shiftMin`, a pair that does not fit
 * that shift is replaced by the shift's suggested targets.
 */
export function sanitizeSla(v: unknown, shiftMin?: number): SlaTargets | null {
  const o = (v ?? {}) as { detectMin?: unknown; respondMin?: unknown };
  const detectMin = pick(o.detectMin, DETECT_CHOICES), respondMin = pick(o.respondMin, RESPOND_CHOICES);
  if (shiftMin != null) {
    const s = detectMin != null && respondMin != null ? { detectMin, respondMin } : null;
    return s && slaFitsShift(s, shiftMin) ? s : defaultSlaFor(shiftMin);
  }
  if (detectMin == null || respondMin == null) return null;
  return { detectMin, respondMin };
}

/** The session's SLA (config.sla); sessions without one get the default. */
export const slaOf = (config: unknown): SlaTargets => sanitizeSla((config as { sla?: unknown } | null)?.sla) ?? DEFAULT_SLA;
